use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;

use super::{QuotaReserveError, UserQuotaSnapshot};
use crate::proxy::user_admission::UserIncarnation;

// Cap retired incarnation tombstones so ephemeral user churn cannot grow `users` without bound
// while preserving recent `high_water` fences for recreation and out-of-order retirement checks.
const MAX_RETIRED_TOMBSTONES: usize = 4096;

// Cold calendar metadata and its bounded work index never enter reserve/charge.
mod schedule;
use schedule::{QuotaSchedule, ScheduleWork};
pub(crate) use schedule::{QuotaScheduleCheckpoint, QuotaScheduleStatus};

/// Process-scoped per-user quota accounting shared by runtime generations.
#[derive(Default)]
pub struct QuotaStore {
    users: DashMap<String, Arc<QuotaUserSlot>>,
    retired_tombstones: Mutex<VecDeque<(String, UserIncarnation)>>,
    mutation: Arc<tokio::sync::Mutex<()>>,
    schedule_work: Mutex<ScheduleWork>,
    schedule_notify: tokio::sync::Notify,
}

struct QuotaUserSlot {
    state: Mutex<QuotaSlotState>,
}

#[derive(Default)]
struct QuotaSlotState {
    high_water: UserIncarnation,
    current: Option<QuotaAccount>,
    startup_seed: Option<UserQuotaSnapshot>,
    removed: bool,
}

struct QuotaAccount {
    incarnation: UserIncarnation,
    counters: Arc<UserQuotaCounters>,
}

/// Exact quota ownership pinned to one authenticated user incarnation.
#[derive(Clone)]
pub(crate) struct UserQuotaHandle {
    incarnation: UserIncarnation,
    counters: Arc<UserQuotaCounters>,
}

/// Atomically replaceable quota state for one configured user.
pub(crate) struct UserQuotaCounters {
    generation: ArcSwap<QuotaGeneration>,
    schedule: Mutex<QuotaSchedule>,
}

struct QuotaGeneration {
    used_bytes: AtomicU64,
    last_reset_epoch_secs: u64,
}

/// Owns a quota debit until the corresponding I/O outcome is known.
#[must_use = "quota reservations must be committed or settled"]
pub(crate) struct QuotaReservation {
    generation: Arc<QuotaGeneration>,
    reserved_bytes: u64,
    total_after_reserve: u64,
}

impl QuotaStore {
    fn slot(&self, user: &str) -> Arc<QuotaUserSlot> {
        if let Some(existing) = self.users.get(user) {
            return Arc::clone(existing.value());
        }
        Arc::clone(
            self.users
                .entry(user.to_string())
                .or_insert_with(|| {
                    Arc::new(QuotaUserSlot {
                        state: Mutex::new(QuotaSlotState::default()),
                    })
                })
                .value(),
        )
    }

    fn with_slot<R>(&self, user: &str, mut f: impl FnMut(&mut QuotaSlotState) -> R) -> R {
        loop {
            let slot = self.slot(user);
            let mut state = slot.state.lock();
            if !state.removed {
                return f(&mut state);
            }
        }
    }

    fn record_retired_tombstone(&self, user: &str, high_water: UserIncarnation) {
        let evicted = {
            let mut tombstones = self.retired_tombstones.lock();
            tombstones.push_back((user.to_owned(), high_water));
            if tombstones.len() > MAX_RETIRED_TOMBSTONES {
                tombstones.pop_front()
            } else {
                None
            }
        };
        if let Some((victim, retired_high_water)) = evicted {
            self.users.remove_if(&victim, |_, slot| {
                let mut state = slot.state.lock();
                if state.current.is_none()
                    && state.startup_seed.is_none()
                    && state.high_water == retired_high_water
                {
                    state.removed = true;
                    true
                } else {
                    false
                }
            });
        }
    }

    pub(crate) fn current_or_legacy_handle(&self, user: &str) -> UserQuotaHandle {
        self.with_slot(user, |state| {
            if let Some(account) = &state.current {
                return UserQuotaHandle {
                    incarnation: account.incarnation,
                    counters: Arc::clone(&account.counters),
                };
            }
            if state.high_water > 0 {
                // A late compatibility caller can use detached counters, but only
                // a new authenticated incarnation may publish this name again.
                return UserQuotaHandle {
                    incarnation: state.high_water,
                    counters: Arc::default(),
                };
            }
            let seed = state.startup_seed.take().unwrap_or(UserQuotaSnapshot {
                used_bytes: 0,
                last_reset_epoch_secs: 0,
            });
            let counters = Arc::new(UserQuotaCounters::from_snapshot(&seed));
            let incarnation = state.high_water;
            state.current = Some(QuotaAccount {
                incarnation,
                counters: Arc::clone(&counters),
            });
            UserQuotaHandle {
                incarnation,
                counters,
            }
        })
    }

    pub(crate) fn user(&self, user: &str) -> Arc<UserQuotaCounters> {
        self.current_or_legacy_handle(user).counters
    }

    /// Returns the quota account owned by the exact current incarnation.
    pub(crate) fn handle_exact(
        &self,
        user: &str,
        incarnation: UserIncarnation,
    ) -> Option<UserQuotaHandle> {
        let slot = self.users.get(user)?;
        let state = slot.state.lock();
        let account = state.current.as_ref()?;
        (account.incarnation == incarnation).then(|| UserQuotaHandle {
            incarnation,
            counters: Arc::clone(&account.counters),
        })
    }

    /// Creates a quota account for a new username lifetime without inheriting a retired account.
    pub(crate) fn activate_fresh(&self, user: &str, incarnation: UserIncarnation) {
        self.with_slot(user, |state| {
            if incarnation <= state.high_water {
                return;
            }
            let schedule = if state.high_water == 0 {
                state
                    .current
                    .as_ref()
                    .map(|account| account.counters.schedule.lock().clone())
                    .unwrap_or_default()
            } else {
                QuotaSchedule::default()
            };
            let snapshot = if state.high_water == 0 {
                state
                    .current
                    .as_ref()
                    .map(|account| account.counters.snapshot())
                    .or_else(|| state.startup_seed.take())
            } else {
                state.startup_seed = None;
                None
            }
            .unwrap_or(UserQuotaSnapshot {
                used_bytes: 0,
                last_reset_epoch_secs: 0,
            });
            state.high_water = state.high_water.max(incarnation);
            let counters = Arc::new(UserQuotaCounters::from_snapshot(&snapshot));
            *counters.schedule.lock() = schedule;
            state.current = Some(QuotaAccount {
                incarnation,
                counters,
            });
        });
    }

    /// Advances a credential incarnation while preserving usage captured at the transition.
    pub(crate) fn advance_preserving_usage(&self, user: &str, incarnation: UserIncarnation) {
        self.with_slot(user, |state| {
            if incarnation <= state.high_water {
                return;
            }
            let schedule = state
                .current
                .as_ref()
                .map(|account| account.counters.schedule.lock().clone())
                .unwrap_or_default();
            let snapshot = state
                .current
                .as_ref()
                .map(|account| account.counters.snapshot())
                .or_else(|| state.startup_seed.take())
                .unwrap_or(UserQuotaSnapshot {
                    used_bytes: 0,
                    last_reset_epoch_secs: 0,
                });
            state.high_water = incarnation;
            let counters = Arc::new(UserQuotaCounters::from_snapshot(&snapshot));
            *counters.schedule.lock() = schedule;
            state.current = Some(QuotaAccount {
                incarnation,
                counters,
            });
        });
    }

    /// Retires quota ownership without affecting a newer incarnation.
    pub(crate) fn retire_through(&self, user: &str, incarnation: UserIncarnation) {
        if incarnation == 0 && !self.users.contains_key(user) {
            self.schedule_retired(user, false);
            return;
        }
        let outcome = self.with_slot(user, |state| {
            if incarnation < state.high_water {
                return None;
            }
            let was_live = state.current.is_some() || state.startup_seed.is_some();
            let prev_high_water = state.high_water;
            state.high_water = incarnation;
            let retained_metadata = state.current.as_ref().is_some_and(|account| {
                account.counters.schedule.lock().checkpoint != QuotaScheduleCheckpoint::default()
            });
            state.current = None;
            state.startup_seed = None;
            Some((retained_metadata, was_live || incarnation > prev_high_water))
        });
        if let Some((retained_metadata, track_tombstone)) = outcome {
            self.schedule_retired(user, retained_metadata);
            if track_tombstone {
                self.record_retired_tombstone(user, incarnation);
            }
        }
    }

    pub(crate) fn used(&self, user: &str) -> u64 {
        self.users
            .get(user)
            .and_then(|slot| {
                let state = slot.state.lock();
                state
                    .current
                    .as_ref()
                    .map(|account| account.counters.used())
                    .or_else(|| state.startup_seed.as_ref().map(|seed| seed.used_bytes))
            })
            .unwrap_or(0)
    }

    pub(crate) fn load(&self, user: &str, used_bytes: u64, last_reset_epoch_secs: u64) {
        self.with_slot(user, |state| {
            let snapshot = UserQuotaSnapshot {
                used_bytes,
                last_reset_epoch_secs,
            };
            if let Some(account) = &state.current {
                account.replace_from_snapshot(&snapshot);
            } else if state.high_water == 0 {
                state.startup_seed = Some(snapshot);
            }
        });
    }

    pub(crate) fn reset(&self, user: &str, now_epoch_secs: u64) -> UserQuotaSnapshot {
        self.current_or_legacy_handle(user).reset(now_epoch_secs)
    }

    pub(crate) fn remove(&self, user: &str) {
        let (retained_metadata, high_water) = self.with_slot(user, |state| {
            state.high_water = state.high_water.saturating_add(1);
            let retained_metadata = state.current.as_ref().is_some_and(|account| {
                account.counters.schedule.lock().checkpoint != QuotaScheduleCheckpoint::default()
            });
            state.current = None;
            state.startup_seed = None;
            (retained_metadata, state.high_water)
        });
        self.schedule_retired(user, retained_metadata);
        self.record_retired_tombstone(user, high_water);
    }

    pub(crate) fn snapshot(&self) -> HashMap<String, UserQuotaSnapshot> {
        let mut out = HashMap::new();
        for entry in self.users.iter() {
            let state = entry.value().state.lock();
            let snapshot = if let Some(account) = state.current.as_ref() {
                account.counters.snapshot()
            } else if let Some(seed) = state.startup_seed.as_ref() {
                seed.clone()
            } else {
                continue;
            };
            if snapshot.used_bytes == 0 && snapshot.last_reset_epoch_secs == 0 {
                continue;
            }
            out.insert(entry.key().clone(), snapshot);
        }
        out
    }

    /// Validates delayed admission without pinning counters or creating a legacy owner.
    pub(crate) fn current_incarnation(&self, user: &str) -> Option<UserIncarnation> {
        let slot = self.users.get(user)?;
        let state = slot.state.lock();
        if state.removed {
            return None;
        }
        Some(state.current.as_ref()?.incarnation)
    }
}

impl Default for UserQuotaCounters {
    fn default() -> Self {
        Self {
            schedule: Mutex::new(QuotaSchedule::default()),
            generation: ArcSwap::from_pointee(QuotaGeneration {
                used_bytes: AtomicU64::new(0),
                last_reset_epoch_secs: 0,
            }),
        }
    }
}

impl UserQuotaCounters {
    fn from_snapshot(snapshot: &UserQuotaSnapshot) -> Self {
        Self {
            schedule: Mutex::new(QuotaSchedule::default()),
            generation: ArcSwap::from_pointee(QuotaGeneration {
                used_bytes: AtomicU64::new(snapshot.used_bytes),
                last_reset_epoch_secs: snapshot.last_reset_epoch_secs,
            }),
        }
    }

    fn snapshot(&self) -> UserQuotaSnapshot {
        let generation = self.generation.load_full();
        UserQuotaSnapshot {
            used_bytes: generation.used_bytes.load(Ordering::Relaxed),
            last_reset_epoch_secs: generation.last_reset_epoch_secs,
        }
    }

    fn replace(&self, used_bytes: u64, last_reset_epoch_secs: u64) {
        self.generation.store(Arc::new(QuotaGeneration {
            used_bytes: AtomicU64::new(used_bytes),
            last_reset_epoch_secs,
        }));
    }

    #[inline]
    pub(crate) fn used(&self) -> u64 {
        self.generation.load().used_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn charge(&self, bytes: u64) -> u64 {
        self.generation
            .load_full()
            .used_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes)
    }

    #[inline]
    pub(crate) fn try_reserve(
        &self,
        bytes: u64,
        limit: u64,
    ) -> Result<QuotaReservation, QuotaReserveError> {
        let generation = self.generation.load_full();
        let current = generation.used_bytes.load(Ordering::Relaxed);
        if bytes > limit.saturating_sub(current) {
            return Err(QuotaReserveError::LimitExceeded);
        }

        let next = current.saturating_add(bytes);
        match generation.used_bytes.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => Ok(QuotaReservation {
                generation,
                reserved_bytes: bytes,
                total_after_reserve: next,
            }),
            Err(_) => Err(QuotaReserveError::Contended),
        }
    }
}

impl QuotaAccount {
    fn replace_from_snapshot(&self, snapshot: &UserQuotaSnapshot) {
        self.counters
            .replace(snapshot.used_bytes, snapshot.last_reset_epoch_secs);
    }
}

impl UserQuotaHandle {
    /// Returns the immutable incarnation owned by this handle.
    pub(crate) fn incarnation(&self) -> UserIncarnation {
        self.incarnation
    }

    #[inline]
    pub(crate) fn used(&self) -> u64 {
        self.counters.used()
    }

    #[inline]
    pub(crate) fn charge(&self, bytes: u64) -> u64 {
        self.counters.charge(bytes)
    }

    #[inline]
    pub(crate) fn try_reserve(
        &self,
        bytes: u64,
        limit: u64,
    ) -> Result<QuotaReservation, QuotaReserveError> {
        self.counters.try_reserve(bytes, limit)
    }

    /// Resets only the quota incarnation captured by this handle.
    pub(crate) fn reset(&self, now_epoch_secs: u64) -> UserQuotaSnapshot {
        self.counters.replace(0, now_epoch_secs);
        UserQuotaSnapshot {
            used_bytes: 0,
            last_reset_epoch_secs: now_epoch_secs,
        }
    }
}

impl QuotaReservation {
    /// Returns the number of bytes held by this reservation.
    pub(crate) fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Commits the complete reservation and returns the generation-local total.
    pub(crate) fn commit(mut self) -> u64 {
        self.reserved_bytes = 0;
        self.total_after_reserve
    }

    /// Commits part of the reservation and refunds the remainder.
    pub(crate) fn settle(mut self, committed_bytes: u64) {
        let committed_bytes = committed_bytes.min(self.reserved_bytes);
        refund_generation(
            self.generation.as_ref(),
            self.reserved_bytes - committed_bytes,
        );
        self.reserved_bytes = 0;
    }
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        refund_generation(self.generation.as_ref(), self.reserved_bytes);
    }
}

fn refund_generation(generation: &QuotaGeneration, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let mut current = generation.used_bytes.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_sub(bytes);
        match generation.used_bytes.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tombstone_tests {
    use super::*;

    #[test]
    fn retired_tombstones_are_bounded_without_evicting_active_users() {
        let store = QuotaStore::default();
        store.activate_fresh("active", 1);
        store.handle_exact("active", 1).unwrap().charge(99);

        // Recreate once so an older tombstone entry exists in the FIFO queue.
        store.activate_fresh("recreated", 1);
        store.retire_through("recreated", 2);
        store.activate_fresh("recreated", 3);
        store.handle_exact("recreated", 3).unwrap().charge(42);

        for idx in 0..(MAX_RETIRED_TOMBSTONES + 256) {
            let name = format!("ephemeral-{idx}");
            store.activate_fresh(&name, 1);
            store.retire_through(&name, 2);
        }

        assert!(store.users.len() <= MAX_RETIRED_TOMBSTONES + 2);
        assert_eq!(store.handle_exact("active", 1).unwrap().used(), 99);
        assert_eq!(store.handle_exact("recreated", 3).unwrap().used(), 42);
    }

    #[test]
    fn newer_tombstone_is_not_evicted_by_older_queue_entry() {
        let store = QuotaStore::default();
        store.activate_fresh("churned", 1);
        store.retire_through("churned", 2);
        store.activate_fresh("churned", 3);
        store.retire_through("churned", 4);

        for idx in 0..(MAX_RETIRED_TOMBSTONES - 1) {
            let name = format!("fill-{idx}");
            store.activate_fresh(&name, 1);
            store.retire_through(&name, 2);
        }

        // The older ("churned", 2) entry was popped, while ("churned", 4) remains live.
        store.activate_fresh("churned", 3);
        assert!(store.handle_exact("churned", 3).is_none());
    }
}
