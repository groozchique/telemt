use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::*;

struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[test]
fn downlink_reservation_preserves_one_uplink_and_websocket_batch() {
    let limits = WebLimitsConfig::default();
    let uplink_bytes = limits
        .max_body_bytes
        .saturating_add(limits.max_frames_per_body.saturating_mul(QUEUE_ITEM_COST));
    let downlink_bytes = limits
        .pending_bytes_global
        .saturating_sub(limits.control_bytes_global)
        .saturating_sub(uplink_bytes)
        .saturating_sub(limits.carrier_batch_bytes);
    let budget = WebDataBudget::new(limits);

    assert!(budget.try_reserve_queue([1; 32], downlink_bytes, 1, false, true));
    assert!(!budget.try_reserve_queue([1; 32], 1, 1, false, true));
}

#[test]
fn item_limit_rejection_does_not_request_websocket_eviction() {
    let limits = WebLimitsConfig::default();
    let rejected_items = limits.pending_items_global.saturating_add(1);
    let budget = WebDataBudget::new(limits);
    let _websocket = budget
        .try_reserve_websocket([1; 32], 1, WebSocketBudgetClass::Data)
        .unwrap();

    assert!(!budget.try_reserve_queue([2; 32], 1, rejected_items, false, false));
    assert!(!budget.take_pressure());
}

#[test]
fn websocket_byte_conflict_requests_pressure_eviction() {
    let limits = WebLimitsConfig::default();
    let data_bytes = limits
        .pending_bytes_global
        .saturating_sub(limits.control_bytes_global);
    let budget = WebDataBudget::new(limits);
    let _websocket = budget
        .try_reserve_websocket([1; 32], 1, WebSocketBudgetClass::Data)
        .unwrap();

    assert!(!budget.try_reserve_queue([2; 32], data_bytes, 1, false, false));
    assert!(budget.take_pressure());
}

#[test]
fn quiet_queue_release_updates_accounting_before_notification_dispatch() {
    let budget = WebDataBudget::new(WebLimitsConfig::default());
    assert!(budget.try_reserve_queue([1; 32], 64, 1, false, false));
    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    let mut context = Context::from_waker(&waker);
    let mut notified = Box::pin(budget.notify.notified());
    assert!(matches!(
        notified.as_mut().poll(&mut context),
        Poll::Pending
    ));

    let notify = budget.release_queue_quiet([1; 32], 64, 1, false);

    assert_eq!(budget.snapshot().queue_bytes, 0);
    assert_eq!(budget.snapshot().queue_items, 0);
    assert_eq!(counter.0.load(Ordering::Acquire), 0);
    notify.notify_waiters();
    assert_eq!(counter.0.load(Ordering::Acquire), 1);
}

#[test]
fn release_skips_notify_without_waiters_and_wakes_registered_waiter() {
    let budget = WebDataBudget::new(WebLimitsConfig::default());
    assert!(budget.try_reserve_queue([1; 32], 64, 1, false, false));
    assert!(
        budget
            .release_queue_quiet_if_waiters([1; 32], 64, 1, false)
            .is_none()
    );

    assert!(budget.try_reserve_queue([1; 32], 64, 1, false, false));
    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    let mut context = Context::from_waker(&waker);
    let wait_handle = budget.notify();
    let mut notified = Box::pin(wait_handle.notified());
    assert!(matches!(
        notified.as_mut().poll(&mut context),
        Poll::Pending
    ));

    let notify = budget
        .release_queue_quiet_if_waiters([1; 32], 64, 1, false)
        .expect("registered waiter must receive a wake handle");
    assert_eq!(counter.0.load(Ordering::Acquire), 0);
    notify.notify_waiters();
    assert_eq!(counter.0.load(Ordering::Acquire), 1);

    drop(notify);
    drop(notified);
    drop(wait_handle);
    assert!(budget.try_reserve_queue([1; 32], 64, 1, false, false));
    assert!(
        budget
            .release_queue_quiet_if_waiters([1; 32], 64, 1, false)
            .is_none()
    );
}

#[test]
fn combined_release_and_control_reserve_updates_accounting_and_wakes_waiter() {
    let limits = WebLimitsConfig::default();
    let control_limit = limits.control_bytes_global;
    let control_bytes = 268usize;
    let budget = WebDataBudget::new(limits);
    assert!(budget.try_reserve_queue([1; 32], 1024, 1, false, false));

    let counter = Arc::new(WakeCounter(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&counter));
    let mut context = Context::from_waker(&waker);
    let wait_handle = budget.notify();
    let mut notified = Box::pin(wait_handle.notified());
    assert!(matches!(
        notified.as_mut().poll(&mut context),
        Poll::Pending
    ));

    let (reserved, notify) =
        budget.release_data_and_try_reserve_control([1; 32], 1024, 1, control_bytes, 1);
    assert!(reserved);
    let snap = budget.snapshot();
    assert_eq!(snap.queue_bytes, control_bytes);
    assert_eq!(snap.queue_items, 1);
    assert_eq!(snap.queue_control_bytes, control_bytes);
    assert_eq!(snap.queue_control_items, 1);
    assert_eq!(snap.owners, 1);
    assert_eq!(counter.0.load(Ordering::Acquire), 0);
    let notify = notify.expect("registered waiter must receive wake handle");
    notify.notify_waiters();
    assert_eq!(counter.0.load(Ordering::Acquire), 1);
    drop(notify);

    // Exhaust control budget and verify data release still commits and notifies on reserve failure.
    assert!(budget.try_reserve_queue([2; 32], control_limit - control_bytes, 1, true, false));
    assert!(budget.try_reserve_queue([3; 32], 512, 1, false, false));
    let mut notified_again = Box::pin(wait_handle.notified());
    assert!(matches!(
        notified_again.as_mut().poll(&mut context),
        Poll::Pending
    ));

    let (reserved, notify) =
        budget.release_data_and_try_reserve_control([3; 32], 512, 1, control_bytes, 1);
    assert!(!reserved);
    let snap = budget.snapshot();
    assert_eq!(snap.queue_bytes, control_limit);
    assert_eq!(snap.queue_items, 2);
    assert_eq!(snap.queue_control_bytes, control_limit);
    assert_eq!(snap.queue_control_items, 2);
    assert_eq!(snap.owners, 2);
    let notify = notify.expect("failed follow-up reserve must still wake on data release");
    notify.notify_waiters();
    assert_eq!(counter.0.load(Ordering::Acquire), 2);
}

#[test]
fn websocket_reservation_rejects_request_exceeding_limit_on_empty_budget() {
    let limits = WebLimitsConfig::default();
    let base_limit = watermark(
        limits.websocket_bytes_global,
        limits.websocket_admission_watermark_pct,
    );
    let data_limit = watermark(
        limits.websocket_bytes_global,
        limits.websocket_eviction_watermark_pct,
    );
    let budget = WebDataBudget::new(limits);

    assert!(
        budget
            .try_reserve_websocket([1; 32], base_limit + 1, WebSocketBudgetClass::Base)
            .is_none()
    );
    assert!(
        budget
            .try_reserve_websocket([1; 32], data_limit + 1, WebSocketBudgetClass::Data)
            .is_none()
    );
    assert_eq!(budget.snapshot().websocket_bytes, 0);
    assert!(!budget.take_pressure());
}

#[test]
fn websocket_reservation_failure_sets_pressure_only_when_websocket_bytes_nonzero() {
    let limits = WebLimitsConfig::default();
    let data_limit = watermark(
        limits.websocket_bytes_global,
        limits.websocket_eviction_watermark_pct,
    );
    let budget = WebDataBudget::new(limits);

    assert!(
        budget
            .try_reserve_websocket([1; 32], data_limit + 1, WebSocketBudgetClass::Data)
            .is_none()
    );
    assert!(!budget.has_websocket_bytes());
    assert!(!budget.take_pressure());

    let _held = budget
        .try_reserve_websocket([1; 32], 1, WebSocketBudgetClass::Data)
        .unwrap();
    assert!(budget.has_websocket_bytes());
    assert!(
        budget
            .try_reserve_websocket([2; 32], data_limit, WebSocketBudgetClass::Data)
            .is_none()
    );
    assert!(budget.take_pressure());
}
