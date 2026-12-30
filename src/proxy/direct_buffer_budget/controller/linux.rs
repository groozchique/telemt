//! Linux memory inputs for the Direct controller. Re-resolve membership for each
//! sample so a migration or remount does not leave a cached cgroup behind.

use super::SystemMemorySample;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hierarchy {
    V1,
    V2,
}

pub(super) fn read_sample(root: &Path) -> SystemMemorySample {
    let proc = root.join("proc");
    let meminfo = fs::read_to_string(proc.join("meminfo")).unwrap_or_default();
    let status = fs::read_to_string(proc.join("self/status")).unwrap_or_default();
    let mut total = kib_field(&meminfo, "MemTotal:").filter(|&value| value != 0);
    let mut available = kib_field(&meminfo, "MemAvailable:");

    if let Some(group) = memory_group(&proc) {
        let (limit_file, usage_file) = match group.hierarchy {
            Hierarchy::V1 => ("memory.limit_in_bytes", "memory.usage_in_bytes"),
            Hierarchy::V2 => ("memory.max", "memory.current"),
        };
        // Walk only the visible subtree. Ancestor usage includes sibling groups,
        // so the tightest limit and the least headroom can be at different levels.
        let mount = root.join(group.mount);
        for relative in group.relative.ancestors() {
            let dir = mount.join(relative);
            if group.hierarchy == Hierarchy::V1
                && relative != group.relative
                && read_number(&dir.join("memory.use_hierarchy")) == Some(0)
            {
                break;
            }
            // v2 "max" is nonnumeric. Ignore the large v1 unlimited sentinel too.
            let Some(limit) = read_number(&dir.join(limit_file)).filter(|&n| n < 1 << 60) else {
                continue;
            };
            total = Some(total.unwrap_or(limit).min(limit));
            if let Some(usage) = read_number(&dir.join(usage_file)) {
                let effective_usage = match group.hierarchy {
                    Hierarchy::V2 => {
                        let reclaimable =
                            read_stat_field(&dir.join("memory.stat"), "inactive_file").unwrap_or(0);
                        usage.saturating_sub(reclaimable)
                    }
                    Hierarchy::V1 => usage,
                };
                let free = limit.saturating_sub(effective_usage);
                available = Some(available.unwrap_or(free).min(free));
            }
        }
    }

    SystemMemorySample {
        total_bytes: total,
        // An unreadable usage counter cannot invalidate a known ceiling.
        available_bytes: available.unwrap_or_default().min(total.unwrap_or(u64::MAX)),
        process_rss_bytes: kib_field(&status, "VmRSS:").unwrap_or_default(),
    }
}

fn read_number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn read_stat_field(path: &Path, key: &str) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    stat_field(&raw, key)
}

fn stat_field(raw: &str, key: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        if name == key {
            fields.next()?.parse::<u64>().ok()
        } else {
            None
        }
    })
}

fn kib_field(raw: &str, key: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let value = line.strip_prefix(key)?.split_whitespace().next()?;
        value.parse::<u64>().ok()?.checked_mul(1024)
    })
}

fn contains_memory(controllers: &[u8]) -> bool {
    controllers
        .split(|&b| b == b',')
        .any(|name| name == b"memory")
}

fn absolute(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

fn membership(raw: &[u8]) -> Option<(Hierarchy, &Path)> {
    let mut unified = None;
    for line in raw.split(|&b| b == b'\n') {
        let mut fields = line.splitn(3, |&b| b == b':');
        let (Some(id), Some(controllers), Some(name)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some(id) = std::str::from_utf8(id)
            .ok()
            .and_then(|id| id.parse::<u32>().ok())
        else {
            continue;
        };
        let path = Path::new(OsStr::from_bytes(name));
        if id == 0 && controllers.is_empty() && absolute(path) {
            unified = Some((Hierarchy::V2, path));
        } else if id != 0 && contains_memory(controllers) {
            // In a hybrid setup an explicit v1 memory controller owns accounting.
            return absolute(path).then_some((Hierarchy::V1, path));
        }
    }
    unified
}

struct MemoryGroup {
    hierarchy: Hierarchy,
    mount: PathBuf,
    relative: PathBuf,
}

fn memory_group(proc: &Path) -> Option<MemoryGroup> {
    let groups = fs::read(proc.join("self/cgroup")).ok()?;
    let (hierarchy, path) = membership(&groups)?;
    let mut mounts = BufReader::new(fs::File::open(proc.join("self/mountinfo")).ok()?);
    let mut line = Vec::new();
    let mut best = None;
    let mut root_depth = usize::MAX;
    loop {
        line.clear();
        if mounts.read_until(b'\n', &mut line).ok()? == 0 {
            break;
        }
        let Some((root, mount)) = memory_mount(line.trim_ascii_end(), hierarchy) else {
            continue;
        };
        let Ok(relative) = path.strip_prefix(&root) else {
            continue;
        };
        // A bind mount may hide a limiting ancestor. Prefer the widest visible
        // subtree and stop scanning as soon as the hierarchy root is visible.
        let depth = root.components().count();
        if depth < root_depth {
            best = Some(MemoryGroup {
                hierarchy,
                mount: mount.strip_prefix("/").ok()?.to_owned(),
                relative: relative.to_owned(),
            });
            root_depth = depth;
            if root == Path::new("/") {
                break;
            }
        }
    }
    best
}

fn memory_mount(line: &[u8], hierarchy: Hierarchy) -> Option<(PathBuf, PathBuf)> {
    let mut fields = line.split(|&b| b == b' ');
    let root = fields.nth(3)?;
    let mount = fields.next()?;
    // The optional fields before the filesystem type vary by mount.
    fields.find(|field| *field == b"-")?;
    match (hierarchy, fields.next()?) {
        (Hierarchy::V2, b"cgroup2") => {}
        (Hierarchy::V1, b"cgroup") if contains_memory(fields.nth(1)?) => {}
        _ => return None,
    }
    Some((mount_path(root)?, mount_path(mount)?))
}

// Only mountinfo escapes path fields. The membership path is already literal.
fn mount_path(mut raw: &[u8]) -> Option<PathBuf> {
    let mut path = Vec::with_capacity(raw.len());
    while let Some((&byte, rest)) = raw.split_first() {
        raw = rest;
        if byte == b'\\' {
            let (escape, rest) = raw.split_at_checked(3)?;
            raw = rest;
            path.push(match escape {
                b"040" => b' ',
                b"011" => b'\t',
                b"012" => b'\n',
                b"134" => b'\\',
                _ => return None,
            });
        } else {
            path.push(byte);
        }
    }
    let path = PathBuf::from(OsString::from_vec(path));
    absolute(&path).then_some(path)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod stat_tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_memory_stat_inactive_file() {
        let sample = "\
anon 134217728
file 536870912
active_file 134217728
inactive_file 402653184
slab 33554432
";
        assert_eq!(stat_field(sample, "inactive_file"), Some(402_653_184));
        assert_eq!(stat_field(sample, "active_file"), Some(134_217_728));
        assert_eq!(stat_field(sample, "missing_field"), None);
    }

    #[test]
    fn v2_headroom_subtracts_inactive_file_from_memory_current() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |rel: &str, data: &str| {
            let path = root.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        };

        let mib: u64 = 1024 * 1024;
        write("proc/self/cgroup", "0::/\n");
        write(
            "proc/self/mountinfo",
            "32 24 0:27 / /sys/fs/cgroup rw shared:8 - cgroup2 cgroup rw\n",
        );
        write(
            "proc/meminfo",
            "MemTotal: 4194304 kB\nMemAvailable: 3145728 kB\n",
        );
        write("proc/self/status", "VmRSS: 512 kB\n");
        write("sys/fs/cgroup/memory.max", &(1024 * mib).to_string());
        write("sys/fs/cgroup/memory.current", &(900 * mib).to_string());
        write(
            "sys/fs/cgroup/memory.stat",
            &format!("anon {}\ninactive_file {}\n", 200 * mib, 400 * mib),
        );

        let sample = read_sample(root);
        assert_eq!(sample.total_bytes, Some(1024 * mib));
        // Effective usage = 900 - 400 = 500 MiB => headroom = 1024 - 500 = 524 MiB.
        assert_eq!(sample.available_bytes, 524 * mib);

        // saturating_sub prevents underflow if inactive_file exceeds memory.current.
        write(
            "sys/fs/cgroup/memory.stat",
            &format!("inactive_file {}\n", 1200 * mib),
        );
        let sample = read_sample(root);
        assert_eq!(sample.available_bytes, 1024 * mib);
    }
}
