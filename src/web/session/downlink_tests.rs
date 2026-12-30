use super::*;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use arc_swap::ArcSwap;

use crate::config::{
    ProxyConfig, WebCarrier, WebLimitsConfig, WebRuntimeProfile, WebSecretMode, WebTimeoutsConfig,
};
use crate::maestro::generation::test_runtime_generation;
use crate::web::manager::WebProcessRuntime;

struct SessionLockProbe {
    session: std::sync::Weak<WebSession>,
    lock_was_free: Arc<AtomicBool>,
}

impl Wake for SessionLockProbe {
    fn wake(self: Arc<Self>) {
        if let Some(session) = self.session.upgrade() {
            self.lock_was_free
                .store(session.state.try_lock().is_some(), Ordering::Release);
        }
    }
}

fn session() -> (Arc<WebSession>, Arc<WebProcessRuntime>) {
    session_with_limits(WebLimitsConfig::default())
}

fn queue_close(session: &WebSession) {
    session.with_state_effects(|state, effects| {
        assert!(session.queue_control_locked(state, effects, FrameType::Close, 1, &[]));
    });
}

#[tokio::test]
async fn queued_frame_notifies_only_after_releasing_session_lock() {
    let (session, manager) = session();
    let lock_was_free = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(SessionLockProbe {
        session: Arc::downgrade(&session),
        lock_was_free: Arc::clone(&lock_was_free),
    }));
    let mut context = Context::from_waker(&waker);
    let mut notified = Box::pin(session.down_notify.notified());
    assert!(matches!(
        notified.as_mut().poll(&mut context),
        Poll::Pending
    ));

    queue_close(&session);

    assert!(lock_was_free.load(Ordering::Acquire));
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn budget_release_notifies_only_after_session_accounting_and_unlock() {
    let (session, manager) = session();
    queue_close(&session);
    let lock_was_free = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(SessionLockProbe {
        session: Arc::downgrade(&session),
        lock_was_free: Arc::clone(&lock_was_free),
    }));
    let mut context = Context::from_waker(&waker);
    let mut notified = Box::pin(manager.budget_notify().notified_owned());
    assert!(matches!(
        notified.as_mut().poll(&mut context),
        Poll::Pending
    ));

    session.with_state_effects(|state, effects| {
        let bytes = state.pending_control_bytes;
        let items = state.pending_control_items;
        state.pending_urgent_frames.clear();
        state.pending_bulk_frames.clear();
        state.bulk_stream_frames.clear();
        state.pending_windows.clear();
        session.release_locked(state, effects, bytes, items, true);
        assert_eq!(state.pending_bytes, 0);
        assert_eq!(state.pending_items, 0);
    });

    assert!(lock_was_free.load(Ordering::Acquire));
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn staging_permit_wakes_waiter_after_batch_publication_and_unlock() {
    let (session, manager) = session();
    queue_close(&session);
    let body_len = session
        .state
        .lock()
        .pending_urgent_frames
        .front()
        .map(|frame| frame.encoded.len())
        .unwrap();
    let held = manager
        .try_downlink_staging_budget(session.limits.max_body_bytes_global - body_len)
        .unwrap();
    let semaphore = Arc::clone(held.semaphore());
    let lock_was_free = Arc::new(AtomicBool::new(false));
    let waker = Waker::from(Arc::new(SessionLockProbe {
        session: Arc::downgrade(&session),
        lock_was_free: Arc::clone(&lock_was_free),
    }));
    let mut context = Context::from_waker(&waker);
    let mut effects = DeferredSessionEffects::new();
    let mut state = session.state.lock();
    let batch = session
        .take_down_batch_locked(&mut state, &mut effects, 0)
        .unwrap();
    let mut waiter = Box::pin(semaphore.acquire_owned());
    assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
    assert!(state.unacked.replace(batch).is_none());
    drop(state);

    effects.finish();

    assert!(lock_was_free.load(Ordering::Acquire));
    drop(waiter);
    drop(held);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn downlink_replays_unacknowledged_batch_byte_for_byte() {
    let (session, manager) = session();
    queue_close(&session);
    let first = session.poll_down(0).await.unwrap();
    let replay = session.poll_down(0).await.unwrap();
    assert_eq!(first.next_cursor, 1);
    assert_eq!(replay.next_cursor, 1);
    assert_eq!(first.body, replay.body);
    drop(first);
    drop(replay);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn acknowledged_response_stays_resident_until_the_last_body_clone_drops() {
    let (session, manager) = session();
    queue_close(&session);
    let response = session.poll_down(0).await.unwrap();
    let retained = response.body.clone();
    session.with_state_effects(|state, effects| {
        session.release_unacked_locked(state, effects);
        assert_eq!(state.pending_bytes, 0);
    });
    assert!(session.resident.snapshot().bytes() > 0);
    drop(response);
    assert!(session.resident.snapshot().bytes() > 0);
    drop(retained);
    assert_eq!(session.resident.snapshot().bytes(), 0);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn invalid_or_overflowing_cursor_closes_session() {
    let (invalid, invalid_manager) = session();
    assert!(matches!(
        invalid.poll_down(1).await,
        Err(ManagerError::Protocol)
    ));
    assert!(invalid.state.lock().closed);
    invalid_manager.shutdown().await;

    let (overflow, overflow_manager) = session();
    {
        let mut state = overflow.state.lock();
        state.down_cursor = u64::MAX;
    }
    queue_close(&overflow);
    assert!(matches!(
        overflow.poll_down(u64::MAX).await,
        Err(ManagerError::Protocol)
    ));
    assert!(overflow.state.lock().closed);
    overflow_manager.shutdown().await;
}

#[tokio::test]
async fn newer_poll_supersedes_older_poll_without_closing_session() {
    let (session, manager) = session();
    let first_session = Arc::clone(&session);
    let first = tokio::spawn(async move { first_session.poll_down(0).await });
    while session.state.lock().down_epoch < 1 {
        tokio::task::yield_now().await;
    }
    let second_session = Arc::clone(&session);
    let second = tokio::spawn(async move { second_session.poll_down(0).await });
    while session.state.lock().down_epoch < 2 {
        tokio::task::yield_now().await;
    }
    let superseded = tokio::time::timeout(Duration::from_secs(1), first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(superseded.body.is_empty());
    assert_eq!(superseded.next_cursor, 0);
    assert!(!session.state.lock().closed);
    second.abort();
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn poll_queue_scheduler_pressure_preserves_single_batch_ownership() {
    const POLLS: usize = 256;

    let (session, manager) = session();
    let mut polls = tokio::task::JoinSet::new();
    for _ in 0..POLLS {
        let polling = Arc::clone(&session);
        polls.spawn(async move { polling.poll_down(0).await });
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while session.state.lock().down_epoch < POLLS as u64 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    queue_close(&session);

    let mut nonempty = 0usize;
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(result) = polls.join_next().await {
            let result = result.unwrap().unwrap();
            nonempty += usize::from(!result.body.is_empty());
        }
    })
    .await
    .unwrap();

    assert_eq!(nonempty, 1);
    assert!(!session.state.lock().closed);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn websocket_downlink_poll_does_not_extend_the_peer_lease() {
    let (session, manager) = session();
    session
        .state
        .lock()
        .activity
        .touch_peer(Instant::now() - Duration::from_secs(121));
    queue_close(&session);

    session.poll_down_websocket(0).await.unwrap();

    assert!(session.close_if_due(Instant::now()));
    manager.shutdown().await;
}

fn session_with_limits(limits: WebLimitsConfig) -> (Arc<WebSession>, Arc<WebProcessRuntime>) {
    let generation = test_runtime_generation(1, ProxyConfig::default());
    let manager = WebProcessRuntime::start(Arc::new(ArcSwap::from(generation)));
    let profile = Arc::new(WebRuntimeProfile {
        host: "proxy.example.com".to_string(),
        capability: [0; 32],
        shared: Arc::new(crate::config::WebRuntimeProfileShared {
            derivation_context: [0; 32],
            public_addr: SocketAddr::from(([203, 0, 113, 10], 443)),
            user: "alice".to_string(),
            secret_mode: WebSecretMode::Plain,
            carrier: WebCarrier::Https,
            carrier_negotiation_enabled: false,
            carrier_learning: false,
            carriers: Arc::from([WebCarrier::Https]),
            carrier_negotiation_deadlines_secs: [3, 5, 8, 12],
            credential_id: [0; 16],
            key_fingerprint: "0000000000000000".to_string(),
            max_sessions: 1,
            max_streams: 2,
            max_streams_per_session: 2,
        }),
    });
    let timeouts = WebTimeoutsConfig {
        long_poll_secs: 1,
        ..WebTimeoutsConfig::default()
    };
    let session = WebSession::new(
        Arc::downgrade(&manager),
        [1; 32],
        "192.0.2.10".parse().unwrap(),
        1,
        profile,
        [2; 32],
        WebCarrier::Https,
        1,
        [3; 32],
        None,
        crate::web::manager::CarrierClientClass::Legacy,
        None,
        false,
        false,
        limits,
        timeouts,
        None,
    );
    (session, manager)
}

fn insert_stream(state: &mut SessionState, stream_id: u32) {
    state.streams.insert(
        stream_id,
        super::super::StreamState {
            instance: u64::from(stream_id),
            inbound: std::collections::VecDeque::new(),
            receive_window: frame::INITIAL_STREAM_WINDOW,
            unreported_read_bytes: 0,
            send_credit: u64::from(frame::INITIAL_STREAM_WINDOW),
            down_queued_bytes: 0,
            read_waker: None,
            write_waker: None,
        },
    );
}

#[tokio::test]
async fn urgent_window_and_interactive_data_precede_bulk_data() {
    let (session, manager) = session();
    let bulk_payload = vec![0xAA; INTERACTIVE_DOWNLINK_BYTES];
    let interactive_payload = vec![0xBB; 100];

    let batch = session.with_state_effects(|state, effects| {
        insert_stream(state, 1);
        insert_stream(state, 2);
        assert!(session.queue_data_locked(state, effects, 1, &bulk_payload));
        assert!(session.release_and_queue_window_locked(state, effects, 0, 0, 2, 42));
        assert!(session.queue_data_locked(state, effects, 2, &interactive_payload));
        assert_eq!(state.pending_urgent_frames.len(), 2);
        assert_eq!(state.pending_bulk_frames.len(), 1);
        assert_eq!(state.bulk_stream_frames.get(&1), Some(&1));

        let batch = session.take_down_batch_locked(state, effects, 0).unwrap();
        assert_eq!(state.streams[&1].down_queued_bytes, 0);
        assert_eq!(state.streams[&2].down_queued_bytes, 0);
        assert!(state.bulk_stream_frames.is_empty());
        batch
    });

    let frames = frame::parse_all(&batch.body, &session.limits).unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].frame_type, FrameType::Window);
    assert_eq!(frames[0].stream_id, 2);
    assert_eq!(frames[0].payload, frame::window_payload(42));
    assert_eq!(frames[1].frame_type, FrameType::Data);
    assert_eq!(frames[1].stream_id, 2);
    assert_eq!(frames[1].payload, interactive_payload.as_slice());
    assert_eq!(frames[2].frame_type, FrameType::Data);
    assert_eq!(frames[2].stream_id, 1);
    assert_eq!(frames[2].payload, bulk_payload.as_slice());

    drop(batch);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn partial_urgent_drain_preserves_window_coalescing_indices() {
    let limits = WebLimitsConfig {
        max_frames_per_body: 1,
        ..WebLimitsConfig::default()
    };
    let (session, manager) = session_with_limits(limits);

    session.with_state_effects(|state, effects| {
        assert!(session.queue_control_locked(state, effects, FrameType::Close, 10, &[]));
        assert!(session.release_and_queue_window_locked(state, effects, 0, 0, 20, 10));
        assert!(session.release_and_queue_window_locked(state, effects, 0, 0, 30, 20));
        assert_eq!(state.pending_urgent_frames.len(), 3);

        let first = session.take_down_batch_locked(state, effects, 0).unwrap();
        let parsed = frame::parse_all(&first.body, &session.limits).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].frame_type, FrameType::Close);
        assert_eq!(parsed[0].stream_id, 10);
        assert_eq!(state.pending_windows.get(&20), Some(&0));
        assert_eq!(state.pending_windows.get(&30), Some(&1));

        assert!(session.release_and_queue_window_locked(state, effects, 0, 0, 20, 5));
        assert!(session.release_and_queue_window_locked(state, effects, 0, 0, 30, 7));
        assert_eq!(state.pending_urgent_frames.len(), 2);

        let second = session.take_down_batch_locked(state, effects, 1).unwrap();
        let parsed = frame::parse_all(&second.body, &session.limits).unwrap();
        assert_eq!(parsed[0].frame_type, FrameType::Window);
        assert_eq!(parsed[0].stream_id, 20);
        assert_eq!(parsed[0].payload, frame::window_payload(15));

        let third = session.take_down_batch_locked(state, effects, 2).unwrap();
        let parsed = frame::parse_all(&third.body, &session.limits).unwrap();
        assert_eq!(parsed[0].frame_type, FrameType::Window);
        assert_eq!(parsed[0].stream_id, 30);
        assert_eq!(parsed[0].payload, frame::window_payload(27));
        assert!(state.pending_windows.is_empty());
    });

    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn close_waits_behind_bulk_data_even_after_stream_removal() {
    let (session, manager) = session();
    let bulk_payload = vec![0xAA; INTERACTIVE_DOWNLINK_BYTES];

    let batch = session.with_state_effects(|state, effects| {
        insert_stream(state, 1);
        assert!(session.queue_data_locked(state, effects, 1, &bulk_payload));
        state.streams.remove(&1);
        assert!(session.queue_control_locked(state, effects, FrameType::Close, 1, &[]));
        assert!(session.queue_control_locked(state, effects, FrameType::Ping, 0, &[]));
        assert_eq!(state.pending_urgent_frames.len(), 1);
        assert_eq!(state.pending_bulk_frames.len(), 2);
        assert_eq!(state.bulk_stream_frames.get(&1), Some(&2));

        let batch = session.take_down_batch_locked(state, effects, 0).unwrap();
        assert!(state.bulk_stream_frames.is_empty());
        batch
    });

    let frames = frame::parse_all(&batch.body, &session.limits).unwrap();
    assert_eq!(frames.len(), 3);
    assert_eq!(frames[0].frame_type, FrameType::Ping);
    assert_eq!(frames[0].stream_id, 0);
    assert_eq!(frames[1].frame_type, FrameType::Data);
    assert_eq!(frames[1].stream_id, 1);
    assert_eq!(frames[1].payload, bulk_payload.as_slice());
    assert_eq!(frames[2].frame_type, FrameType::Close);
    assert_eq!(frames[2].stream_id, 1);

    drop(batch);
    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn small_data_stays_behind_bulk_until_drained_then_returns_interactive() {
    let (session, manager) = session();
    let bulk_payload = vec![0xAA; INTERACTIVE_DOWNLINK_BYTES];
    let tail_payload = vec![0xBB; 100];
    let other_payload = vec![0xCC; 100];
    let resumed_payload = vec![0xDD; 100];

    session.with_state_effects(|state, effects| {
        insert_stream(state, 1);
        insert_stream(state, 2);
        assert!(session.queue_data_locked(state, effects, 1, &bulk_payload));
        assert!(session.queue_data_locked(state, effects, 1, &tail_payload));
        assert!(session.queue_data_locked(state, effects, 2, &other_payload));
        assert_eq!(state.pending_urgent_frames.len(), 1);
        assert_eq!(
            state.bulk_stream_frames.get(&1).copied(),
            Some(state.pending_bulk_frames.len())
        );

        let batch = session.take_down_batch_locked(state, effects, 0).unwrap();
        let frames = frame::parse_all(&batch.body, &session.limits).unwrap();
        assert_eq!(frames[0].frame_type, FrameType::Data);
        assert_eq!(frames[0].stream_id, 2);
        assert_eq!(frames[0].payload, other_payload.as_slice());
        let stream1_bytes: Vec<u8> = frames[1..]
            .iter()
            .filter(|f| f.frame_type == FrameType::Data && f.stream_id == 1)
            .flat_map(|f| f.payload.iter().copied())
            .collect();
        let mut expected = bulk_payload.clone();
        expected.extend_from_slice(&tail_payload);
        assert_eq!(stream1_bytes, expected);
        assert_eq!(state.streams[&1].down_queued_bytes, 0);
        assert!(state.bulk_stream_frames.is_empty());

        assert!(session.queue_data_locked(state, effects, 1, &resumed_payload));
        assert_eq!(state.pending_urgent_frames.len(), 1);
        assert!(state.pending_bulk_frames.is_empty());
        assert!(state.bulk_stream_frames.is_empty());
        assert_eq!(state.streams[&1].down_queued_bytes, resumed_payload.len());
    });

    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn bulk_makes_progress_after_consecutive_urgent_only_batches() {
    let limits = WebLimitsConfig {
        max_frames_per_body: 1,
        ..WebLimitsConfig::default()
    };
    let (session, manager) = session_with_limits(limits);
    let bulk_payload = vec![0xAA; INTERACTIVE_DOWNLINK_BYTES];

    session.with_state_effects(|state, effects| {
        insert_stream(state, 1);
        assert!(session.queue_data_locked(state, effects, 1, &bulk_payload));
        for seq in 0..4 {
            assert!(session.queue_control_locked(state, effects, FrameType::Ping, 0, &[seq]));
        }

        // First 3 batches serve urgent frames; 4th must give bulk guaranteed progress.
        for cursor in 0..3u64 {
            let batch = session
                .take_down_batch_locked(state, effects, cursor)
                .unwrap();
            let frames = frame::parse_all(&batch.body, &session.limits).unwrap();
            assert_eq!(frames[0].frame_type, FrameType::Ping);
        }
        assert_eq!(state.urgent_only_batches, 3);

        let fourth = session.take_down_batch_locked(state, effects, 3).unwrap();
        let frames = frame::parse_all(&fourth.body, &session.limits).unwrap();
        assert_eq!(frames[0].frame_type, FrameType::Data);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].payload, bulk_payload.as_slice());
        assert_eq!(state.urgent_only_batches, 0);
        assert!(state.bulk_stream_frames.is_empty());

        let fifth = session.take_down_batch_locked(state, effects, 4).unwrap();
        let frames = frame::parse_all(&fifth.body, &session.limits).unwrap();
        assert_eq!(frames[0].frame_type, FrameType::Ping);
        assert_eq!(frames[0].payload, &[3]);
    });

    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}

#[tokio::test]
async fn anti_starvation_never_reorders_bulk_ahead_of_same_stream_urgent() {
    let limits = WebLimitsConfig {
        max_frames_per_body: 1,
        ..WebLimitsConfig::default()
    };
    let (session, manager) = session_with_limits(limits);
    let first_chunk = vec![0x11; 8 * 1024];
    let second_chunk = vec![0x22; 10 * 1024];

    session.with_state_effects(|state, effects| {
        insert_stream(state, 1);
        assert!(session.queue_data_locked(state, effects, 1, &first_chunk));
        assert!(session.queue_data_locked(state, effects, 1, &second_chunk));
        assert_eq!(state.pending_urgent_frames.len(), 1);
        assert_eq!(state.pending_bulk_frames.len(), 1);
        state.urgent_only_batches = 3;

        // Even at the anti-starvation threshold, stream 1's earlier urgent chunk goes first.
        let first = session.take_down_batch_locked(state, effects, 0).unwrap();
        let frames = frame::parse_all(&first.body, &session.limits).unwrap();
        assert_eq!(frames[0].frame_type, FrameType::Data);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].payload, first_chunk.as_slice());

        let second = session.take_down_batch_locked(state, effects, 1).unwrap();
        let frames = frame::parse_all(&second.body, &session.limits).unwrap();
        assert_eq!(frames[0].frame_type, FrameType::Data);
        assert_eq!(frames[0].stream_id, 1);
        assert_eq!(frames[0].payload, second_chunk.as_slice());
        assert_eq!(state.urgent_only_batches, 0);
    });

    session.close(super::SessionCloseReason::ApiClose);
    manager.shutdown().await;
}
