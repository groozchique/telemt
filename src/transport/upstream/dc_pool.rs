//! Pre-warmed Direct-DC raw `TcpStream` pool.

use super::*;

pub(super) const POOL_MAX_AGE: Duration = Duration::from_secs(20);
pub(super) const POOL_REFRESH_INTERVAL: Duration = Duration::from_secs(7);
pub(super) const POOL_MAX_SIZE_PER_DC: usize = 64;

struct PooledConn {
    stream: TcpStream,
    created_at: Instant,
}

#[derive(Default)]
pub(super) struct DirectDcPool {
    buckets: parking_lot::Mutex<HashMap<(usize, SocketAddr), Vec<PooledConn>>>,
}

impl DirectDcPool {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// LIFO pop of a live, non-expired raw Direct-DC socket.
    pub(super) fn pop(&self, upstream_idx: usize, target: SocketAddr) -> Option<UpstreamStream> {
        let mut guard = self.buckets.lock();
        let key = (upstream_idx, target);
        let bucket = guard.get_mut(&key)?;

        let mut selected = None;
        while let Some(conn) = bucket.pop() {
            if conn.created_at.elapsed() >= POOL_MAX_AGE {
                continue;
            }
            let mut probe = [0u8; 1];
            match conn.stream.try_read(&mut probe) {
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    selected = Some(UpstreamStream::Tcp(conn.stream));
                    break;
                }
                // Ok(0) = FIN, Ok(_) = unexpected stray bytes, other Err = dead socket.
                Ok(_) | Err(_) => continue,
            }
        }

        if bucket.is_empty() {
            guard.remove(&key);
        }
        selected
    }

    /// Store a freshly dialed raw TCP socket if the bucket is below `max_size`.
    pub(super) fn push(
        &self,
        upstream_idx: usize,
        target: SocketAddr,
        stream: TcpStream,
        max_size: usize,
    ) {
        if max_size == 0 {
            return;
        }
        let mut guard = self.buckets.lock();
        let bucket = guard.entry((upstream_idx, target)).or_default();
        bucket.retain(|c| c.created_at.elapsed() < POOL_MAX_AGE);
        if bucket.len() < max_size {
            bucket.push(PooledConn {
                stream,
                created_at: Instant::now(),
            });
        }
    }

    /// Remove all expired connections across every bucket.
    pub(super) fn prune(&self) {
        let mut guard = self.buckets.lock();
        guard.retain(|_, bucket| {
            bucket.retain(|c| c.created_at.elapsed() < POOL_MAX_AGE);
            !bucket.is_empty()
        });
    }

    /// Number of non-expired connections currently buffered for `(upstream_idx, target)`.
    pub(super) fn live_count(&self, upstream_idx: usize, target: SocketAddr) -> usize {
        let guard = self.buckets.lock();
        guard
            .get(&(upstream_idx, target))
            .map(|bucket| {
                bucket
                    .iter()
                    .filter(|c| c.created_at.elapsed() < POOL_MAX_AGE)
                    .count()
            })
            .unwrap_or(0)
    }
}

impl UpstreamManager {
    fn resolve_pool_dc_target(
        dc_idx: i16,
        config: &UpstreamConfig,
        dc_pref: IpPreference,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        dc_overrides: &HashMap<String, Vec<String>>,
    ) -> Option<SocketAddr> {
        let dc_key = dc_idx.to_string();
        if let Some(addrs) = dc_overrides.get(&dc_key) {
            let parsed: Vec<SocketAddr> = addrs
                .iter()
                .filter_map(|s| s.parse::<SocketAddr>().ok())
                .filter(|addr| {
                    if addr.is_ipv6() {
                        ipv6_enabled
                    } else {
                        ipv4_enabled
                    }
                })
                .collect();

            if let Some(addr) = parsed
                .iter()
                .copied()
                .find(|a| a.is_ipv6() == prefer_ipv6)
                .or_else(|| parsed.first().copied())
            {
                return Self::resolve_runtime_dc_target(addr, Some(dc_idx), config, dc_pref).ok();
            }
        }

        let base = if prefer_ipv6 && ipv6_enabled {
            Self::dc_table_addr(dc_idx, true, TG_DATACENTER_PORT)
        } else if ipv4_enabled {
            Self::dc_table_addr(dc_idx, false, TG_DATACENTER_PORT)
        } else if ipv6_enabled {
            Self::dc_table_addr(dc_idx, true, TG_DATACENTER_PORT)
        } else {
            None
        }?;

        Self::resolve_runtime_dc_target(base, Some(dc_idx), config, dc_pref).ok()
    }

    pub(super) async fn refresh_direct_dc_pool_once(
        &self,
        target_size: usize,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        dc_overrides: &HashMap<String, Vec<String>>,
    ) {
        self.dc_pool.prune();

        let direct_upstreams: Vec<(
            usize,
            UpstreamConfig,
            Arc<AtomicUsize>,
            [IpPreference; NUM_DCS],
        )> = {
            let guard = self.upstreams.read().await;
            guard
                .iter()
                .enumerate()
                .filter(|(_, u)| {
                    u.healthy && matches!(u.config.upstream_type, UpstreamType::Direct { .. })
                })
                .map(|(idx, u)| (idx, u.config.clone(), u.bind_rr.clone(), u.dc_ip_pref))
                .collect()
        };

        let dial_timeout =
            Duration::from_secs(self.tg_connect_timeout_secs).min(Duration::from_secs(3));
        let mut dial_tasks = Vec::new();

        for (idx, config, bind_rr, dc_ip_pref) in direct_upstreams {
            let (u_v4, u_v6) = Self::resolve_probe_dc_families(&config, ipv4_enabled, ipv6_enabled);
            let u_prefer_v6 = config.prefer_ipv6(prefer_ipv6);

            for dc_idx in 1..=(NUM_DCS as i16) {
                let dc_pref = UpstreamState::dc_array_idx(dc_idx)
                    .map(|di| dc_ip_pref[di])
                    .unwrap_or(IpPreference::Unknown);
                let has_override = dc_overrides
                    .get(&dc_idx.to_string())
                    .is_some_and(|list| !list.is_empty());
                if dc_pref == IpPreference::Unavailable && !has_override {
                    continue;
                }
                let Some(target) = Self::resolve_pool_dc_target(
                    dc_idx,
                    &config,
                    dc_pref,
                    u_prefer_v6,
                    u_v4,
                    u_v6,
                    dc_overrides,
                ) else {
                    continue;
                };

                let have = self.dc_pool.live_count(idx, target);
                let deficit = target_size.saturating_sub(have);
                if deficit == 0 {
                    continue;
                }

                let config = config.clone();
                let bind_rr = bind_rr.clone();
                dial_tasks.push(async move {
                    for _ in 0..deficit {
                        match self
                            .connect_via_upstream(
                                idx,
                                &config,
                                target,
                                Some(bind_rr.clone()),
                                dial_timeout,
                            )
                            .await
                        {
                            Ok((UpstreamStream::Tcp(stream), _)) => {
                                self.dc_pool.push(idx, target, stream, target_size);
                            }
                            Ok(_) => break,
                            Err(e) => {
                                debug!(
                                    upstream = idx,
                                    dc = dc_idx,
                                    target = %target,
                                    error = %e,
                                    "Direct-DC pool pre-warm dial failed"
                                );
                                break;
                            }
                        }
                    }
                });
            }
        }

        futures_util::future::join_all(dial_tasks).await;
    }

    /// Background task keeping pre-warmed raw TCP connections ready for healthy Direct upstreams.
    pub async fn run_direct_dc_pool_refresher(
        &self,
        pool_size: usize,
        prefer_ipv6: bool,
        ipv4_enabled: bool,
        ipv6_enabled: bool,
        dc_overrides: HashMap<String, Vec<String>>,
    ) {
        let target_size = pool_size.min(POOL_MAX_SIZE_PER_DC);
        if target_size == 0 {
            return;
        }

        tokio::time::sleep(Duration::from_secs(1)).await;

        loop {
            self.refresh_direct_dc_pool_once(
                target_size,
                prefer_ipv6,
                ipv4_enabled,
                ipv6_enabled,
                &dc_overrides,
            )
            .await;
            tokio::time::sleep(POOL_REFRESH_INTERVAL).await;
        }
    }
}
