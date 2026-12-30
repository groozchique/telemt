use super::*;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const AUTH_PROBE_EVICTION_BATCH_SIZE: usize = 16;
const AUTH_PROBE_EVICTION_MAX_ROUNDS: usize = 4;

static AUTH_PROBE_EVICTION_SHARD_CURSOR: AtomicUsize = AtomicUsize::new(0);

fn encode_saturation_deadline_ms(epoch: Instant, blocked_until: Instant) -> u64 {
    let elapsed = blocked_until.saturating_duration_since(epoch);
    let ms = elapsed.as_nanos().div_ceil(1_000_000) as u64;
    ms.saturating_add(1)
}

fn auth_probe_saturation_fast_path_maybe_active(
    epoch: Instant,
    until_ms: &AtomicU64,
    now: Instant,
) -> bool {
    let deadline_ms = until_ms.load(Ordering::Acquire);
    if deadline_ms == 0 {
        return false;
    }
    let Some(elapsed) = now.checked_duration_since(epoch) else {
        return true;
    };
    let now_ms = (elapsed.as_millis() as u64).saturating_add(1);
    now_ms < deadline_ms
}

pub(crate) struct AuthProbeState {
    pub(super) fail_streak: u32,
    pub(super) blocked_until: Instant,
    pub(super) last_seen: Instant,
}

#[derive(Clone, Copy)]
pub(crate) struct AuthProbeSaturationState {
    pub(super) fail_streak: u32,
    pub(super) blocked_until: Instant,
    pub(super) last_seen: Instant,
}
pub(super) fn unknown_sni_warn_state_lock_in(
    shared: &ProxySharedState,
) -> std::sync::MutexGuard<'_, Option<Instant>> {
    shared
        .handshake
        .unknown_sni_warn_next_allowed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(super) fn should_emit_unknown_sni_warn_in(shared: &ProxySharedState, now: Instant) -> bool {
    let mut guard = unknown_sni_warn_state_lock_in(shared);
    if let Some(next_allowed) = *guard
        && now < next_allowed
    {
        return false;
    }
    *guard = Some(now + Duration::from_secs(UNKNOWN_SNI_WARN_COOLDOWN_SECS));
    true
}

pub(super) fn normalize_auth_probe_ip(peer_ip: IpAddr) -> IpAddr {
    crate::proxy::shared_state::pending_handshake_bucket_ip(peer_ip)
}

pub(super) fn auth_probe_backoff(fail_streak: u32) -> Duration {
    if fail_streak < AUTH_PROBE_BACKOFF_START_FAILS {
        return Duration::ZERO;
    }
    let shift = (fail_streak - AUTH_PROBE_BACKOFF_START_FAILS).min(10);
    let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let ms = AUTH_PROBE_BACKOFF_BASE_MS
        .saturating_mul(multiplier)
        .min(AUTH_PROBE_BACKOFF_MAX_MS);
    Duration::from_millis(ms)
}

pub(super) fn auth_probe_state_expired(state: &AuthProbeState, now: Instant) -> bool {
    let retention = Duration::from_secs(AUTH_PROBE_TRACK_RETENTION_SECS);
    now.duration_since(state.last_seen) > retention
}

pub(super) fn auth_probe_eviction_offset_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
) -> usize {
    let hasher_state = &shared.handshake.auth_probe_eviction_hasher;
    let mut hasher = hasher_state.build_hasher();
    peer_ip.hash(&mut hasher);
    now.hash(&mut hasher);
    hasher.finish() as usize
}

pub(super) fn auth_probe_scan_start_offset_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
    state_len: usize,
    scan_limit: usize,
) -> usize {
    if state_len == 0 || scan_limit == 0 {
        return 0;
    }

    auth_probe_eviction_offset_in(shared, peer_ip, now) % state_len
}

pub(super) fn auth_probe_is_throttled_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
) -> bool {
    let peer_ip = normalize_auth_probe_ip(peer_ip);
    let state = &shared.handshake.auth_probe;
    let Some(entry) = state.get(&peer_ip) else {
        return false;
    };
    if auth_probe_state_expired(&entry, now) {
        drop(entry);
        if state
            .remove_if(&peer_ip, |_, current| {
                auth_probe_state_expired(current, now)
            })
            .is_some()
        {
            shared.handshake.auth_probe_slots.release();
        }
        return false;
    }
    now < entry.blocked_until
}

pub(super) fn auth_probe_saturation_grace_exhausted_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
) -> bool {
    let peer_ip = normalize_auth_probe_ip(peer_ip);
    let state = &shared.handshake.auth_probe;
    let Some(entry) = state.get(&peer_ip) else {
        return false;
    };
    if auth_probe_state_expired(&entry, now) {
        drop(entry);
        if state
            .remove_if(&peer_ip, |_, current| {
                auth_probe_state_expired(current, now)
            })
            .is_some()
        {
            shared.handshake.auth_probe_slots.release();
        }
        return false;
    }

    entry.fail_streak >= AUTH_PROBE_BACKOFF_START_FAILS + AUTH_PROBE_SATURATION_GRACE_FAILS
}

pub(super) fn auth_probe_should_apply_preauth_throttle_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
) -> bool {
    if !auth_probe_is_throttled_in(shared, peer_ip, now) {
        return false;
    }

    if !auth_probe_saturation_is_throttled_in(shared, now) {
        return true;
    }

    auth_probe_saturation_grace_exhausted_in(shared, peer_ip, now)
}

pub(super) fn auth_probe_saturation_is_throttled_in(
    shared: &ProxySharedState,
    now: Instant,
) -> bool {
    if !auth_probe_saturation_fast_path_maybe_active(
        shared.handshake.auth_probe_saturation_epoch,
        &shared.handshake.auth_probe_saturation_until_ms,
        now,
    ) {
        return false;
    }

    let mut guard = shared
        .handshake
        .auth_probe_saturation
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let Some(state) = guard.as_mut() else {
        shared
            .handshake
            .auth_probe_saturation_until_ms
            .store(0, Ordering::Release);
        return false;
    };

    if now.duration_since(state.last_seen) > Duration::from_secs(AUTH_PROBE_TRACK_RETENTION_SECS) {
        *guard = None;
        shared
            .handshake
            .auth_probe_saturation_until_ms
            .store(0, Ordering::Release);
        return false;
    }

    if now < state.blocked_until {
        return true;
    }

    false
}

pub(super) fn auth_probe_note_saturation_in(shared: &ProxySharedState, now: Instant) {
    let mut guard = shared
        .handshake
        .auth_probe_saturation
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    let blocked_until = match guard.as_mut() {
        Some(state)
            if now.saturating_duration_since(state.last_seen)
                <= Duration::from_secs(AUTH_PROBE_SATURATION_STREAK_RESET_SECS) =>
        {
            state.fail_streak = state.fail_streak.saturating_add(1);
            state.last_seen = now;
            state.blocked_until = now + auth_probe_backoff(state.fail_streak);
            state.blocked_until
        }
        _ => {
            let fail_streak = AUTH_PROBE_BACKOFF_START_FAILS;
            let blocked_until = now + auth_probe_backoff(fail_streak);
            *guard = Some(AuthProbeSaturationState {
                fail_streak,
                blocked_until,
                last_seen: now,
            });
            blocked_until
        }
    };
    shared.handshake.auth_probe_saturation_until_ms.store(
        encode_saturation_deadline_ms(shared.handshake.auth_probe_saturation_epoch, blocked_until),
        Ordering::Release,
    );
}

pub(super) fn auth_probe_note_expensive_invalid_scan_in(
    shared: &ProxySharedState,
    now: Instant,
    validation_checks: usize,
    overload: bool,
) {
    if overload || validation_checks < EXPENSIVE_INVALID_SCAN_SATURATION_THRESHOLD {
        return;
    }

    // Require a burst within a short window so a single stray scan cannot
    // trip global saturation when >=256 users are configured.
    let window = Duration::from_secs(EXPENSIVE_INVALID_SCAN_BURST_WINDOW_SECS);
    let triggered = {
        let mut guard = shared
            .handshake
            .expensive_invalid_scan_burst
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = match *guard {
            Some((window_start, count)) if now.saturating_duration_since(window_start) < window => {
                let next = count.saturating_add(1);
                *guard = Some((window_start, next));
                next
            }
            _ => {
                *guard = Some((now, 1));
                1
            }
        };
        count >= EXPENSIVE_INVALID_SCAN_BURST_THRESHOLD
    };

    if triggered {
        auth_probe_note_saturation_in(shared, now);
    }
}

pub(super) fn auth_probe_record_failure_in(
    shared: &ProxySharedState,
    peer_ip: IpAddr,
    now: Instant,
) {
    let peer_ip = normalize_auth_probe_ip(peer_ip);
    let state = &shared.handshake.auth_probe;
    auth_probe_record_failure_with_state_and_budget_in(
        shared,
        state,
        Some(&shared.handshake.auth_probe_slots),
        peer_ip,
        now,
    );
}

pub(super) fn auth_probe_record_failure_with_state_in(
    shared: &ProxySharedState,
    state: &DashMap<IpAddr, AuthProbeState>,
    peer_ip: IpAddr,
    now: Instant,
) {
    let peer_ip = normalize_auth_probe_ip(peer_ip);
    auth_probe_record_failure_with_state_and_budget_in(shared, state, None, peer_ip, now);
}

fn evict_auth_probe_bounded(
    state: &DashMap<IpAddr, AuthProbeState>,
    slots: Option<&crate::slot_budget::SlotBudget>,
    now: Instant,
    batch_limit: usize,
    use_rotating_shard: bool,
) -> (usize, usize) {
    if batch_limit == 0 {
        return (0, 0);
    }

    let shards = state.shards();
    let shard_count = shards.len();
    if shard_count == 0 {
        return (0, 0);
    }

    let start_shard = if use_rotating_shard {
        AUTH_PROBE_EVICTION_SHARD_CURSOR.fetch_add(1, Ordering::Relaxed) % shard_count
    } else {
        0
    };

    let mut stale_keys = Vec::new();
    let mut candidates: Vec<(IpAddr, u32, Instant)> = Vec::with_capacity(batch_limit);
    let mut scanned = 0usize;

    for offset in 0..shard_count {
        if scanned >= AUTH_PROBE_PRUNE_SCAN_LIMIT {
            break;
        }
        let shard_idx = (start_shard + offset) % shard_count;
        let shard = shards[shard_idx].read();
        #[allow(unsafe_code)]
        // SAFETY: `shard` holds the shard's read lock for the entire duration
        // of `RawTable::iter` and every `Bucket::as_ref` dereference; the table
        // is not mutated or dropped until after the loop and `drop(shard)`.
        let raw_iter = unsafe { shard.iter() };
        for bucket in raw_iter {
            scanned += 1;
            #[allow(unsafe_code)]
            // SAFETY: `bucket` was yielded by `raw_iter` while `shard` holds
            // the read guard, so the entry reference is valid and immutable.
            let (ip, shared_entry) = unsafe { bucket.as_ref() };
            let entry = shared_entry.get();
            if auth_probe_state_expired(entry, now) {
                stale_keys.push(*ip);
            } else {
                let cand = (*ip, entry.fail_streak, entry.last_seen);
                if candidates.len() < batch_limit {
                    candidates.push(cand);
                } else if let Some((worst_idx, worst)) = candidates
                    .iter()
                    .enumerate()
                    .max_by(|(_, a), (_, b)| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)))
                    && (cand.1 < worst.1 || (cand.1 == worst.1 && cand.2 < worst.2))
                {
                    candidates[worst_idx] = cand;
                }
            }
            if scanned >= AUTH_PROBE_PRUNE_SCAN_LIMIT {
                break;
            }
        }
        drop(shard);
    }

    let mut expired_removed = 0usize;
    for stale_key in stale_keys {
        if state
            .remove_if(&stale_key, |_, current| {
                auth_probe_state_expired(current, now)
            })
            .is_some()
        {
            expired_removed += 1;
            if let Some(slots) = slots {
                slots.release();
            }
        }
    }

    if state.len() < AUTH_PROBE_TRACK_MAX_ENTRIES {
        return (expired_removed, 0);
    }

    candidates.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));

    let mut fresh_evicted = 0usize;
    for (evict_key, evict_fail_streak, evict_last_seen) in candidates {
        if state
            .remove_if(&evict_key, |_, current| {
                current.fail_streak == evict_fail_streak && current.last_seen == evict_last_seen
            })
            .is_some()
        {
            fresh_evicted += 1;
            if let Some(slots) = slots {
                slots.release();
            }
        }
    }

    (expired_removed, fresh_evicted)
}

fn auth_probe_record_failure_with_state_and_budget_in(
    shared: &ProxySharedState,
    state: &DashMap<IpAddr, AuthProbeState>,
    slots: Option<&crate::slot_budget::SlotBudget>,
    peer_ip: IpAddr,
    now: Instant,
) {
    let make_new_state = || AuthProbeState {
        fail_streak: 1,
        blocked_until: now + auth_probe_backoff(1),
        last_seen: now,
    };

    let update_existing = |entry: &mut AuthProbeState| {
        if auth_probe_state_expired(entry, now) {
            *entry = make_new_state();
        } else {
            entry.fail_streak = entry.fail_streak.saturating_add(1);
            entry.last_seen = now;
            entry.blocked_until = now + auth_probe_backoff(entry.fail_streak);
        }
    };

    match state.entry(peer_ip) {
        Entry::Occupied(mut entry) => {
            update_existing(entry.get_mut());
            return;
        }
        Entry::Vacant(_) => {}
    }

    if state.len() >= AUTH_PROBE_TRACK_MAX_ENTRIES {
        for _ in 0..AUTH_PROBE_EVICTION_MAX_ROUNDS {
            let state_len = state.len();
            if state_len < AUTH_PROBE_TRACK_MAX_ENTRIES {
                break;
            }

            let (use_rotating_window, batch_limit) = if state_len <= AUTH_PROBE_PRUNE_SCAN_LIMIT {
                (false, 1)
            } else {
                (true, AUTH_PROBE_EVICTION_BATCH_SIZE)
            };

            let (expired_removed, fresh_evicted) =
                evict_auth_probe_bounded(state, slots, now, batch_limit, use_rotating_window);

            if fresh_evicted > 0
                || (expired_removed == 0 && state.len() >= AUTH_PROBE_TRACK_MAX_ENTRIES)
            {
                auth_probe_note_saturation_in(shared, now);
            }

            if state.len() < AUTH_PROBE_TRACK_MAX_ENTRIES {
                break;
            }
            if expired_removed == 0 && fresh_evicted == 0 {
                break;
            }
        }
    }

    let slot = if let Some(slots) = slots {
        let Some(slot) = slots.try_acquire() else {
            auth_probe_note_saturation_in(shared, now);
            return;
        };
        Some(slot)
    } else {
        None
    };
    match state.entry(peer_ip) {
        Entry::Occupied(mut entry) => {
            update_existing(entry.get_mut());
        }
        Entry::Vacant(entry) => {
            entry.insert(make_new_state());
            if let Some(slot) = slot {
                slot.commit();
            }
        }
    }
}

pub(super) fn auth_probe_record_success_in(shared: &ProxySharedState, peer_ip: IpAddr) {
    let peer_ip = normalize_auth_probe_ip(peer_ip);
    let state = &shared.handshake.auth_probe;
    if state.remove(&peer_ip).is_some() {
        shared.handshake.auth_probe_slots.release();
    }
}

#[cfg(test)]
mod testing;
#[cfg(test)]
pub(crate) use testing::*;

#[cfg(test)]
pub(crate) fn auth_probe_saturation_state_for_testing_in_shared(
    shared: &ProxySharedState,
) -> &Mutex<Option<AuthProbeSaturationState>> {
    shared
        .handshake
        .auth_probe_saturation_until_ms
        .store(u64::MAX, Ordering::Release);
    testing::auth_probe_saturation_state_for_testing_in_shared(shared)
}

#[cfg(test)]
pub(crate) fn auth_probe_saturation_state_lock_for_testing_in_shared(
    shared: &ProxySharedState,
) -> std::sync::MutexGuard<'_, Option<AuthProbeSaturationState>> {
    shared
        .handshake
        .auth_probe_saturation_until_ms
        .store(u64::MAX, Ordering::Release);
    testing::auth_probe_saturation_state_lock_for_testing_in_shared(shared)
}

#[cfg(test)]
pub(crate) fn clear_auth_probe_state_for_testing_in_shared(shared: &ProxySharedState) {
    testing::clear_auth_probe_state_for_testing_in_shared(shared);
    shared
        .handshake
        .auth_probe_saturation_until_ms
        .store(0, Ordering::Release);
}

#[inline]
pub(super) fn find_matching_tls_domain<'a>(config: &'a ProxyConfig, sni: &str) -> Option<&'a str> {
    config.censorship.matching_tls_domain(sni)
}

pub(super) async fn maybe_apply_server_hello_delay(config: &ProxyConfig) {
    if config.censorship.server_hello_delay_max_ms == 0 {
        return;
    }

    let min = config.censorship.server_hello_delay_min_ms;
    let max = config.censorship.server_hello_delay_max_ms.max(min);
    let delay_ms = if max == min {
        max
    } else {
        crate::proxy::masking::sample_lognormal_percentile_bounded(min, max, &mut rand::rng())
    };

    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn normalize_auth_probe_ip_unmaps_ipv4_mapped_and_masks_native_ipv6() {
        let mapped_a: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        let mapped_b: IpAddr = "::ffff:198.51.100.2".parse().unwrap();
        let v4_a: IpAddr = "198.51.100.1".parse().unwrap();
        let v4_b: IpAddr = "198.51.100.2".parse().unwrap();

        let norm_a = normalize_auth_probe_ip(mapped_a);
        let norm_b = normalize_auth_probe_ip(mapped_b);
        assert_eq!(norm_a, v4_a);
        assert_eq!(norm_b, v4_b);
        assert_ne!(norm_a, norm_b);
        assert_ne!(norm_a, IpAddr::V6(Ipv6Addr::UNSPECIFIED));

        let v6_same_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_same_b: IpAddr = "2001:db8:abcd:1234:ffff::2".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:abcd:1235::1".parse().unwrap();
        let v6_prefix: IpAddr = "2001:db8:abcd:1234::".parse().unwrap();
        let v6_other_prefix: IpAddr = "2001:db8:abcd:1235::".parse().unwrap();

        assert_eq!(normalize_auth_probe_ip(v6_same_a), v6_prefix);
        assert_eq!(normalize_auth_probe_ip(v6_same_b), v6_prefix);
        assert_eq!(normalize_auth_probe_ip(v6_other), v6_other_prefix);
        assert_ne!(
            normalize_auth_probe_ip(v6_same_a),
            normalize_auth_probe_ip(v6_other)
        );
    }

    #[test]
    fn shard_local_eviction_reclaims_batch_and_advances_cursor() {
        let shared = ProxySharedState::new();
        let state: DashMap<IpAddr, AuthProbeState> = DashMap::new();
        let now = Instant::now();
        let initial_entries = AUTH_PROBE_PRUNE_SCAN_LIMIT + 512;

        for idx in 0..initial_entries {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                40,
                ((idx >> 8) & 0xff) as u8,
                (idx & 0xff) as u8,
            ));
            state.insert(
                ip,
                AuthProbeState {
                    fail_streak: 1 + (idx % 5) as u32,
                    blocked_until: now,
                    last_seen: now + Duration::from_millis(idx as u64),
                },
            );
        }

        let cursor_before = AUTH_PROBE_EVICTION_SHARD_CURSOR.load(Ordering::Relaxed);
        let newcomer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99));
        auth_probe_record_failure_with_state_in(shared.as_ref(), &state, newcomer, now);
        let cursor_after = AUTH_PROBE_EVICTION_SHARD_CURSOR.load(Ordering::Relaxed);

        assert!(state.contains_key(&newcomer));
        assert!(
            state.len() < initial_entries,
            "shard-local batch eviction should reclaim multiple entries from large map (before={initial_entries}, after={})",
            state.len()
        );
        assert_ne!(
            cursor_before, cursor_after,
            "shard-local eviction must advance the rotating shard cursor"
        );
    }

    #[test]
    fn shard_indexed_eviction_covers_entire_large_map_beyond_1792() {
        let state: DashMap<IpAddr, AuthProbeState> = DashMap::new();
        let now = Instant::now();
        let expired_time = now - Duration::from_secs(AUTH_PROBE_TRACK_RETENTION_SECS + 5);
        let total_entries = 3_000usize;
        let mut expired_ips = Vec::new();

        for idx in 0..total_entries {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                41,
                ((idx >> 8) & 0xff) as u8,
                (idx & 0xff) as u8,
            ));
            let is_expired = idx % 10 == 0;
            if is_expired {
                expired_ips.push(ip);
            }
            state.insert(
                ip,
                AuthProbeState {
                    fail_streak: if is_expired { 1 } else { 5 },
                    blocked_until: now,
                    last_seen: if is_expired { expired_time } else { now },
                },
            );
        }

        let shard_count = state.shards().len();
        assert!(shard_count > 0);
        for _ in 0..shard_count {
            let _ =
                evict_auth_probe_bounded(&state, None, now, AUTH_PROBE_EVICTION_BATCH_SIZE, true);
        }

        let remaining_expired = expired_ips
            .iter()
            .filter(|ip| state.contains_key(*ip))
            .count();
        assert_eq!(
            remaining_expired, 0,
            "rotating shard-indexed eviction must reach and expire entries across all shards of a 3,000-entry map"
        );
    }

    #[test]
    fn saturation_fast_path_atomic_tracks_active_and_expired_windows() {
        let epoch = Instant::now();
        let fast_until = AtomicU64::new(0);
        let now = Instant::now();

        assert!(!auth_probe_saturation_fast_path_maybe_active(
            epoch,
            &fast_until,
            now
        ));

        let active_deadline = now + Duration::from_millis(50);
        fast_until.store(
            encode_saturation_deadline_ms(epoch, active_deadline),
            Ordering::Release,
        );
        assert!(auth_probe_saturation_fast_path_maybe_active(
            epoch,
            &fast_until,
            now
        ));
        assert!(!auth_probe_saturation_fast_path_maybe_active(
            epoch,
            &fast_until,
            active_deadline + Duration::from_millis(2)
        ));

        let shared = ProxySharedState::new();
        auth_probe_note_saturation_in(shared.as_ref(), now);
        assert!(
            shared
                .handshake
                .auth_probe_saturation_until_ms
                .load(Ordering::Acquire)
                > 0,
            "auth_probe_note_saturation_in must publish deadline to per-instance lock-free atomic"
        );
    }

    #[test]
    fn saturation_fast_path_isolated_across_shared_state_instances() {
        let shared_a = ProxySharedState::new();
        let shared_b = ProxySharedState::new();
        let now = Instant::now();

        assert!(!auth_probe_saturation_is_throttled_in(
            shared_a.as_ref(),
            now
        ));
        assert!(!auth_probe_saturation_is_throttled_in(
            shared_b.as_ref(),
            now
        ));

        auth_probe_note_saturation_in(shared_a.as_ref(), now);

        assert!(
            auth_probe_saturation_is_throttled_in(shared_a.as_ref(), now),
            "instance A must be throttled after noting saturation"
        );
        assert!(
            !auth_probe_saturation_is_throttled_in(shared_b.as_ref(), now),
            "instance B must not be throttled by instance A's saturation"
        );
        assert_eq!(
            shared_b
                .handshake
                .auth_probe_saturation_until_ms
                .load(Ordering::Acquire),
            0,
            "instance B fast-path atomic must remain untouched by instance A"
        );

        let after_a_window = now + Duration::from_millis(AUTH_PROBE_BACKOFF_MAX_MS + 50);
        auth_probe_note_saturation_in(shared_b.as_ref(), now);
        assert!(
            auth_probe_saturation_is_throttled_in(shared_b.as_ref(), now),
            "instance B must be independently throttled"
        );
        assert!(
            !auth_probe_saturation_is_throttled_in(shared_a.as_ref(), after_a_window),
            "instance A must expire independently without clobbering instance B"
        );
        assert!(
            auth_probe_saturation_is_throttled_in(shared_b.as_ref(), now),
            "instance B must remain throttled after instance A expires"
        );
    }
}
