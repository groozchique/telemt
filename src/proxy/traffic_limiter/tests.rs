use super::*;
use crate::config::CidrRateLimitKey;

mod bucket_contention;
mod cidr_cleanup;

impl DirectionBucket {
    pub(crate) fn should_force_reserve_failure(&self) -> bool {
        self.reserve_cas_attempts.fetch_add(1, Ordering::Relaxed);
        let remaining = self.forced_reserve_failures.load(Ordering::Relaxed);
        remaining > 0
            && self
                .forced_reserve_failures
                .compare_exchange(
                    remaining,
                    remaining - 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    pub(crate) fn should_force_refund_failure(&self) -> bool {
        self.refund_cas_attempts.fetch_add(1, Ordering::Relaxed);
        let remaining = self.forced_refund_failures.load(Ordering::Relaxed);
        remaining > 0
            && self
                .forced_refund_failures
                .compare_exchange(
                    remaining,
                    remaining - 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    pub(crate) fn force_reserve_failures(&self, failures: usize) {
        self.reserve_cas_attempts.store(0, Ordering::Relaxed);
        self.forced_reserve_failures
            .store(failures as u64, Ordering::Relaxed);
    }

    pub(crate) fn force_refund_failures(&self, failures: usize) {
        self.refund_cas_attempts.store(0, Ordering::Relaxed);
        self.forced_refund_failures
            .store(failures as u64, Ordering::Relaxed);
    }

    pub(crate) fn reserve_cas_attempts(&self) -> u64 {
        self.reserve_cas_attempts.load(Ordering::Relaxed)
    }

    pub(crate) fn refund_cas_attempts(&self) -> u64 {
        self.refund_cas_attempts.load(Ordering::Relaxed)
    }
}

fn rate(up_bps: u64, down_bps: u64) -> RateLimitBps {
    RateLimitBps { up_bps, down_bps }
}

fn reserve_at(
    bucket: &Arc<DirectionBucket>,
    epoch: u64,
    cap: u64,
    requested: u64,
) -> Result<Option<DirectionDebit>, BucketReserveError> {
    bucket.try_reserve_at(epoch, cap, requested, &mut ReserveCasBudget::new())
}

#[test]
fn stale_runtime_cannot_overwrite_newer_rate_policy() {
    let limiter = TrafficLimiter::new();
    let mut newer = HashMap::new();
    newer.insert("alice".to_string(), rate(2_000, 3_000));
    assert!(limiter.apply_policy_from_source(2, newer, HashMap::new()));

    let mut stale = HashMap::new();
    stale.insert("alice".to_string(), rate(1_000, 1_000));
    assert!(!limiter.apply_policy_from_source(1, stale, HashMap::new()));

    let policy = limiter.policy.load_full();
    assert_eq!(policy.source_generation, 2);
    assert_eq!(policy.user_limits["alice"].up_bps, 2_000);
    assert_eq!(policy.user_limits["alice"].down_bps, 3_000);
}

#[test]
fn active_runtime_can_publish_same_generation_rate_update() {
    let limiter = TrafficLimiter::new();
    assert!(limiter.apply_policy_from_source(4, HashMap::new(), HashMap::new()));
    let mut updated = HashMap::new();
    updated.insert("alice".to_string(), rate(4_000, 5_000));

    assert!(limiter.apply_policy_from_source(4, updated, HashMap::new()));

    let policy = limiter.policy.load_full();
    assert_eq!(policy.source_generation, 4);
    assert_eq!(policy.user_limits["alice"].up_bps, 4_000);
}

#[test]
fn lease_acquisition_and_refresh_do_not_wait_for_policy_publication_lock() {
    let limiter = TrafficLimiter::new();
    let mut initial = HashMap::new();
    initial.insert("alice".to_string(), rate(1_000, 1_000));
    limiter.apply_policy(initial, HashMap::new());
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();

    let mut updated = HashMap::new();
    updated.insert("alice".to_string(), rate(2_000, 2_000));
    limiter.apply_policy(updated, HashMap::new());

    let publication = limiter.policy_update.lock();
    let (completed_tx, completed_rx) = std::sync::mpsc::channel();
    let acquire_limiter = Arc::clone(&limiter);
    let acquire_tx = completed_tx.clone();
    let acquire = std::thread::spawn(move || {
        let _lease = acquire_limiter
            .acquire_lease("bob", "203.0.113.8".parse().unwrap())
            .unwrap();
        acquire_tx.send(()).unwrap();
    });
    let refresh = std::thread::spawn(move || {
        let _ = lease.try_consume(RateDirection::Up, 1);
        completed_tx.send(()).unwrap();
    });

    let first_completed = completed_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .is_ok();
    let second_completed = completed_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .is_ok();
    drop(publication);
    acquire.join().unwrap();
    refresh.join().unwrap();

    assert!(first_completed && second_completed);
}

#[test]
fn explicit_cidr_rule_wins_over_auto_template() {
    let limiter = TrafficLimiter::new();
    let mut cidr_limits = HashMap::new();
    cidr_limits.insert(CidrRateLimitKey::AutoV4(24), rate(1_000, 0));
    cidr_limits.insert(
        CidrRateLimitKey::Network("203.0.113.7/32".parse().unwrap()),
        rate(2_000, 0),
    );

    limiter.apply_policy(HashMap::new(), cidr_limits);
    let policy = limiter.policy.load_full();
    let matched = policy.match_cidr("203.0.113.7".parse().unwrap()).unwrap();

    match matched {
        CidrPolicyMatch::Explicit(rule) => assert_eq!(rule.key.as_str(), "203.0.113.7/32"),
        CidrPolicyMatch::Auto { .. } => panic!("explicit CIDR must have priority"),
    }
}

#[test]
fn auto_template_uses_longest_prefix() {
    let limiter = TrafficLimiter::new();
    let mut cidr_limits = HashMap::new();
    cidr_limits.insert(CidrRateLimitKey::AutoV4(24), rate(1_000, 0));
    cidr_limits.insert(CidrRateLimitKey::AutoV4(32), rate(2_000, 0));

    limiter.apply_policy(HashMap::new(), cidr_limits);
    let policy = limiter.policy.load_full();
    let matched = policy.match_cidr("203.0.113.129".parse().unwrap()).unwrap();

    match matched {
        CidrPolicyMatch::Auto { key, limits } => {
            assert_eq!(key, "auto:4:203.0.113.129/32");
            assert_eq!(limits.up_bps, 2_000);
        }
        CidrPolicyMatch::Explicit(_) => panic!("auto-template match expected"),
    }
}

#[test]
fn dual_auto_template_maps_v6_prefix_by_four() {
    let limiter = TrafficLimiter::new();
    let mut cidr_limits = HashMap::new();
    cidr_limits.insert(CidrRateLimitKey::AutoDual(32), rate(1_000, 0));

    limiter.apply_policy(HashMap::new(), cidr_limits);
    let policy = limiter.policy.load_full();
    let matched = policy.match_cidr("2001:db8::1".parse().unwrap()).unwrap();

    match matched {
        CidrPolicyMatch::Auto { key, .. } => {
            assert_eq!(key, "auto:6:2001:db8::1/128");
        }
        CidrPolicyMatch::Explicit(_) => panic!("auto-template match expected"),
    }
}

#[test]
fn auto_cidr_bucket_key_canonicalizes_network_address() {
    assert_eq!(
        auto_cidr_bucket_key("203.0.113.129".parse().unwrap(), 24).unwrap(),
        "auto:4:203.0.113.0/24"
    );
    assert_eq!(
        auto_cidr_bucket_key("2001:db8::abcd".parse().unwrap(), 64).unwrap(),
        "auto:6:2001:db8::/64"
    );
}

#[test]
fn refund_from_an_old_epoch_does_not_reduce_the_current_epoch() {
    let bucket = Arc::new(DirectionBucket::default());
    let old_debit = reserve_at(&bucket, 7, 100, 80).unwrap().unwrap();
    let current_debit = reserve_at(&bucket, 8, 100, 60).unwrap().unwrap();

    drop(old_debit);

    assert_eq!(bucket.used_at(8), Some(60));
    assert_eq!(bucket.refund_cas_attempts(), 0);
    assert_eq!(
        bucket
            .contention
            .refund_exhausted_total
            .load(Ordering::Relaxed),
        0
    );
    drop(current_debit);
}

#[test]
fn concurrent_rollover_cannot_publish_multiple_epoch_budgets() {
    const CONTENDERS: usize = 32;

    let bucket = Arc::new(DirectionBucket::default());
    let barrier = Arc::new(std::sync::Barrier::new(CONTENDERS));
    let mut threads = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let bucket = Arc::clone(&bucket);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            reserve_at(&bucket, 9, 100, 100)
                .unwrap()
                .map(|mut debit| debit.commit_all())
                .unwrap_or(0)
        }));
    }

    let granted = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .sum::<u64>();
    assert_eq!(granted, 100);
    assert_eq!(bucket.used_at(9), Some(100));
}

#[test]
fn scheduler_pressure_never_exceeds_a_packed_epoch_budget() {
    const CONTENDERS: usize = 4;
    const EPOCHS: usize = 10_000;

    let bucket = Arc::new(DirectionBucket::default());
    let barrier = Arc::new(std::sync::Barrier::new(CONTENDERS));
    let mut threads = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let bucket = Arc::clone(&bucket);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            let mut grants = Vec::with_capacity(EPOCHS);
            for epoch in 1..=EPOCHS as u64 {
                barrier.wait();
                let granted = reserve_at(&bucket, epoch, 100, 100)
                    .unwrap()
                    .map(|mut debit| debit.commit_all())
                    .unwrap_or(0);
                grants.push(granted);
                barrier.wait();
            }
            grants
        }));
    }

    let grants = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect::<Vec<_>>();
    for epoch_index in 0..EPOCHS {
        let granted = grants
            .iter()
            .map(|thread_grants| thread_grants[epoch_index])
            .sum::<u64>();
        assert_eq!(granted, 100);
    }
}

#[test]
fn stale_policy_revision_cannot_restore_an_old_rate() {
    let bucket = UserBucket::new(
        2,
        rate(2_000, 3_000),
        Arc::new(CasContentionMetrics::default()),
        Arc::new(CasContentionMetrics::default()),
    );

    bucket.set_rates(3, rate(4_000, 5_000));
    bucket.set_rates(2, rate(6_000, 7_000));

    assert_eq!(bucket.rates.get(RateDirection::Up), 4_000);
    assert_eq!(bucket.rates.get(RateDirection::Down), 5_000);
}

#[test]
fn dropped_debit_refunds_only_its_packed_epoch() {
    let bucket = Arc::new(DirectionBucket::default());
    let debit = reserve_at(&bucket, 11, 100, 80).unwrap().unwrap();

    drop(debit);

    assert_eq!(bucket.used_at(11), Some(0));
    assert!(matches!(
        reserve_at(&bucket, PACKED_EPOCH_MAX + 1, 100, 1),
        Err(BucketReserveError::StaleEpoch)
    ));
}

#[test]
fn concurrent_first_use_counts_one_active_cidr_user() {
    const CONTENDERS: usize = 32;

    let bucket = Arc::new(CidrDirectionBucket::default());
    let user = Arc::new(CidrUserDirectionState::default());
    let barrier = Arc::new(std::sync::Barrier::new(CONTENDERS));
    let mut threads = Vec::with_capacity(CONTENDERS);
    for _ in 0..CONTENDERS {
        let bucket = Arc::clone(&bucket);
        let user = Arc::clone(&user);
        let barrier = Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            user.ensure_active(13, &bucket.active_users, &mut ReserveCasBudget::new())
        }));
    }
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();

    assert!(results.iter().any(|result| *result == Ok(true)));
    assert!(results.iter().all(|result| matches!(
        result,
        Ok(true)
            | Err(BucketReserveError::Contended)
            | Err(BucketReserveError::RefundContended)
            | Err(BucketReserveError::ReserveAndRefundContended)
    )));
    let leaked = bucket
        .active_users
        .contention
        .refund_exhausted_total
        .load(Ordering::Relaxed);
    assert_eq!(bucket.active_users.used_at(13), Some(1 + leaked));
    assert!(1 + leaked <= CONTENDERS as u64);
    assert_eq!(user.used.used_at(13), Some(0));
}

#[test]
fn configured_rate_maximum_fits_the_packed_epoch_budget() {
    assert_eq!(bytes_per_epoch(100_000_000_000), 250_000_000);
    assert!(bytes_per_epoch(100_000_000_000) <= PACKED_USAGE_MASK);
}

#[test]
fn dropped_traffic_reservation_refunds_user_and_cidr_debits() {
    let limiter = TrafficLimiter::new();
    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(400_000, 400_000));
    let mut cidr_limits = HashMap::new();
    cidr_limits.insert(
        CidrRateLimitKey::Network("203.0.113.0/24".parse().unwrap()),
        rate(400_000, 400_000),
    );
    limiter.apply_policy(user_limits, cidr_limits);
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();

    let reservation = lease.try_reserve(RateDirection::Down, 800);
    assert_eq!(reservation.result().granted, 800);
    let epoch = reservation.user.as_ref().unwrap().epoch;
    assert_eq!(reservation.cidr.as_ref().unwrap().epoch, epoch);
    assert_eq!(reservation.cidr_user.as_ref().unwrap().epoch, epoch);
    drop(reservation);

    let binding = lease.binding.load_full();
    let user_bucket = binding.user_bucket.as_ref().unwrap();
    let cidr_bucket = binding.cidr_bucket.as_ref().unwrap();
    let cidr_user = binding.cidr_user_share.as_ref().unwrap();
    assert_eq!(user_bucket.down.used_at(epoch), Some(0));
    assert_eq!(cidr_bucket.down.used.used_at(epoch), Some(0));
    assert_eq!(cidr_user.down.used.used_at(epoch), Some(0));
}

#[test]
fn partial_traffic_settlement_charges_only_committed_bytes() {
    let limiter = TrafficLimiter::new();
    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(400_000, 400_000));
    limiter.apply_policy(user_limits, HashMap::new());
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();

    let reservation = lease.try_reserve(RateDirection::Down, 800);
    let epoch = reservation.user.as_ref().unwrap().epoch;
    reservation.settle_written(300);

    assert_eq!(
        lease
            .binding
            .load_full()
            .user_bucket
            .as_ref()
            .unwrap()
            .down
            .used_at(epoch),
        Some(300)
    );
}

#[test]
fn active_lease_observes_policy_removal() {
    let limiter = TrafficLimiter::new();
    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(1, 0));
    limiter.apply_policy(user_limits, HashMap::new());
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();
    assert!(lease.binding.load().user_bucket.is_some());

    limiter.apply_policy(HashMap::new(), HashMap::new());

    assert_eq!(lease.try_consume(RateDirection::Up, 2).granted, 2);
    assert!(lease.binding.load().user_bucket.is_none());
}

#[test]
fn active_lease_observes_policy_addition() {
    let limiter = TrafficLimiter::new();
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();
    assert!(lease.binding.load().user_bucket.is_none());

    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(1, 0));
    limiter.apply_policy(user_limits, HashMap::new());

    assert_eq!(lease.try_consume(RateDirection::Up, 2).granted, 1);
    assert!(lease.binding.load().user_bucket.is_some());
}

#[test]
fn reservation_refund_stays_with_retired_binding() {
    let limiter = TrafficLimiter::new();
    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(400_000, 400_000));
    limiter.apply_policy(user_limits, HashMap::new());
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();

    let reservation = lease.try_reserve(RateDirection::Down, 800);
    let old_bucket = Arc::clone(
        reservation
            ._binding
            .as_ref()
            .expect("the original policy must retain a binding")
            .user_bucket
            .as_ref()
            .expect("the original policy must bind a user bucket"),
    );
    let epoch = reservation.user.as_ref().unwrap().epoch;
    limiter.apply_policy(HashMap::new(), HashMap::new());
    assert_eq!(lease.try_consume(RateDirection::Down, 1).granted, 1);
    assert!(lease.binding.load().user_bucket.is_none());

    drop(reservation);

    assert_eq!(old_bucket.down.used_at(epoch), Some(0));
}

#[test]
fn unlimited_fast_path_hot_reload_transitions_empty_rules_empty() {
    let limiter = TrafficLimiter::new();
    assert!(!limiter.has_any_rules.load(Ordering::Acquire));

    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();
    assert!(Arc::ptr_eq(
        &lease.binding.load_full(),
        &limiter.empty_binding
    ));

    // Empty policy: unlimited fast-path grants immediately without retaining a binding.
    let fast_res = lease.try_reserve(RateDirection::Up, 16_384);
    assert_eq!(fast_res.result().granted, 16_384);
    assert!(!fast_res.result().blocked_user);
    assert!(!fast_res.result().blocked_cidr);
    assert!(fast_res._binding.is_none());
    fast_res.settle_written(16_384);

    // Hot-reload empty -> user rule: the same lease enforces immediately.
    let mut user_limits = HashMap::new();
    user_limits.insert("alice".to_string(), rate(1, 0));
    limiter.apply_policy(user_limits, HashMap::new());
    assert!(limiter.has_any_rules.load(Ordering::Acquire));

    let user_res = lease.try_reserve(RateDirection::Up, 100);
    assert_eq!(user_res.result().granted, 1);
    assert!(user_res._binding.is_some());
    assert_eq!(limiter.metrics_snapshot().user_active_leases, 1);
    user_res.settle_written(1);

    // Hot-reload user rule -> empty: old binding retires, active_leases drops, fast-path resumes.
    limiter.apply_policy(HashMap::new(), HashMap::new());
    assert!(!limiter.has_any_rules.load(Ordering::Acquire));

    let clear_res = lease.try_reserve(RateDirection::Up, 16_384);
    assert_eq!(clear_res.result().granted, 16_384);
    assert!(clear_res._binding.is_none());
    assert!(lease.binding.load().user_bucket.is_none());
    assert_eq!(limiter.metrics_snapshot().user_active_leases, 0);
    assert!(!lease.has_bound_buckets.load(Ordering::Acquire));
    clear_res.settle_written(16_384);

    // Hot-reload empty -> CIDR rule -> empty on the same lease.
    let mut cidr_limits = HashMap::new();
    cidr_limits.insert(
        CidrRateLimitKey::Network("203.0.113.0/24".parse().unwrap()),
        rate(0, 1),
    );
    limiter.apply_policy(HashMap::new(), cidr_limits);
    assert!(limiter.has_any_rules.load(Ordering::Acquire));

    let cidr_res = lease.try_reserve(RateDirection::Down, 100);
    assert_eq!(cidr_res.result().granted, 1);
    assert!(cidr_res._binding.is_some());
    assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 1);
    cidr_res.settle_written(1);

    limiter.apply_policy(HashMap::new(), HashMap::new());
    assert!(!limiter.has_any_rules.load(Ordering::Acquire));

    let post_cidr_clear = lease.try_reserve(RateDirection::Down, 16_384);
    assert_eq!(post_cidr_clear.result().granted, 16_384);
    assert!(post_cidr_clear._binding.is_none());
    assert!(lease.binding.load().cidr_bucket.is_none());
    assert_eq!(limiter.metrics_snapshot().cidr_active_leases, 0);
    post_cidr_clear.settle_written(16_384);

    // Verify fast-path stays active on subsequent requests after retirement.
    let steady_fast = lease.try_reserve(RateDirection::Down, 32_768);
    assert_eq!(steady_fast.result().granted, 32_768);
    assert!(steady_fast._binding.is_none());
    steady_fast.settle_written(32_768);
}

#[test]
fn empty_limiter_and_lease_drop_without_arc_cycle() {
    let limiter = TrafficLimiter::new();
    let weak = Arc::downgrade(&limiter);
    let lease = limiter
        .acquire_lease("alice", "203.0.113.7".parse().unwrap())
        .unwrap();
    assert!(Arc::ptr_eq(
        &lease.binding.load_full(),
        &limiter.empty_binding
    ));

    drop(lease);
    drop(limiter);

    assert!(
        weak.upgrade().is_none(),
        "empty_binding must not form a reference cycle with TrafficLimiter"
    );
}
