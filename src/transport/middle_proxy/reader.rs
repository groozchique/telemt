#![allow(clippy::too_many_arguments)]

use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

use crate::crypto::AesCbcDecryptor;
use crate::error::{ProxyError, Result};
use crate::protocol::constants::*;
use crate::stats::Stats;

use super::codec::{RpcChecksumMode, WriterCommand, build_control_payload, rpc_crc};
use super::fairness::{
    AdmissionDecision, DispatchAction, DispatchFeedback, PressureState, SchedulerDecision,
    WorkerFairnessConfig, WorkerFairnessSnapshot, WorkerFairnessState,
};
use super::registry::RouteResult;
use super::{ConnRegistry, MeResponse};
const DATA_ROUTE_MAX_ATTEMPTS: usize = 3;
const DATA_ROUTE_QUEUE_FULL_STARVATION_THRESHOLD: u8 = 3;
const FAIRNESS_DRAIN_BUDGET_PER_LOOP: usize = 128;
const PEER_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

fn should_close_on_fairshare_result(result: RouteResult) -> bool {
    matches!(result, RouteResult::NoConn | RouteResult::ChannelClosed)
}

fn should_close_on_route_result_for_ack(result: RouteResult) -> bool {
    matches!(result, RouteResult::NoConn | RouteResult::ChannelClosed)
}

fn is_data_route_queue_full(result: RouteResult) -> bool {
    matches!(
        result,
        RouteResult::QueueFullBase | RouteResult::QueueFullHigh
    )
}

fn should_close_on_queue_full_streak_with_policy(
    streak: u8,
    pressure_state: PressureState,
    backpressure_enabled: bool,
) -> bool {
    if !backpressure_enabled {
        return false;
    }

    if pressure_state < PressureState::Shedding {
        return false;
    }

    streak >= DATA_ROUTE_QUEUE_FULL_STARVATION_THRESHOLD
}

fn should_schedule_fairness_retry(fairness: &WorkerFairnessState) -> bool {
    // An empty DATA frame still needs a slot. Detached peer-close queues
    // retain their byte charges but run independently of this reader.
    fairness.runnable_flows() > 0
}

fn fairness_retry_delay(route_wait_ms: u64) -> Duration {
    Duration::from_millis(route_wait_ms.max(1))
}

async fn route_data_with_retry(
    reg: &ConnRegistry,
    conn_id: u64,
    flags: u32,
    data: Bytes,
    timeout_ms: u64,
) -> RouteResult {
    if timeout_ms > 0 {
        return reg
            .route_with_timeout(
                conn_id,
                MeResponse::Data {
                    flags,
                    data,
                    route_permit: None,
                },
                timeout_ms,
            )
            .await;
    }

    let mut attempt = 0usize;
    loop {
        let routed = reg
            .route_nowait(
                conn_id,
                MeResponse::Data {
                    flags,
                    data: data.clone(),
                    route_permit: None,
                },
            )
            .await;
        match routed {
            RouteResult::QueueFullBase | RouteResult::QueueFullHigh => {
                attempt = attempt.saturating_add(1);
                if attempt >= DATA_ROUTE_MAX_ATTEMPTS {
                    return routed;
                }
                tokio::task::yield_now().await;
            }
            _ => return routed,
        }
    }
}

#[inline]
fn route_feedback(result: RouteResult) -> DispatchFeedback {
    match result {
        RouteResult::Routed => DispatchFeedback::Routed,
        RouteResult::NoConn => DispatchFeedback::NoConn,
        RouteResult::ChannelClosed => DispatchFeedback::ChannelClosed,
        RouteResult::QueueFullBase | RouteResult::QueueFullHigh => DispatchFeedback::QueueFull,
    }
}

fn report_route_drop(result: RouteResult, stats: &Stats) {
    match result {
        RouteResult::NoConn => stats.increment_me_route_drop_no_conn(),
        RouteResult::ChannelClosed => stats.increment_me_route_drop_channel_closed(),
        RouteResult::QueueFullBase => {
            stats.increment_me_route_drop_queue_full();
            stats.increment_me_route_drop_queue_full_base();
        }
        RouteResult::QueueFullHigh => {
            stats.increment_me_route_drop_queue_full();
            stats.increment_me_route_drop_queue_full_high();
        }
        RouteResult::Routed => {}
    }
}

fn apply_fairness_metrics_delta(
    stats: &Stats,
    prev: &mut WorkerFairnessSnapshot,
    current: WorkerFairnessSnapshot,
) {
    if *prev == current {
        return;
    }
    stats.update_me_fair_active_flows_gauge_delta(
        prev.active_flows as u64,
        current.active_flows as u64,
    );
    stats.update_me_fair_queued_bytes_gauge_delta(
        prev.total_queued_bytes,
        current.total_queued_bytes,
    );
    stats.update_me_fair_standing_flows_gauge_delta(
        prev.standing_flows as u64,
        current.standing_flows as u64,
    );
    stats.update_me_fair_backpressured_flows_gauge_delta(
        prev.backpressured_flows as u64,
        current.backpressured_flows as u64,
    );
    if current.pressure_state != prev.pressure_state {
        stats.set_me_fair_pressure_state_gauge(current.pressure_state.as_u8() as u64);
    }
    stats.add_me_fair_scheduler_rounds_total(
        current
            .scheduler_rounds
            .saturating_sub(prev.scheduler_rounds),
    );
    stats.add_me_fair_deficit_grants_total(
        current.deficit_grants.saturating_sub(prev.deficit_grants),
    );
    stats.add_me_fair_deficit_skips_total(current.deficit_skips.saturating_sub(prev.deficit_skips));
    stats.add_me_fair_enqueue_rejects_total(
        current.enqueue_rejects.saturating_sub(prev.enqueue_rejects),
    );
    stats.add_me_fair_shed_drops_total(current.shed_drops.saturating_sub(prev.shed_drops));
    stats.add_me_fair_penalties_total(
        current
            .fairness_penalties
            .saturating_sub(prev.fairness_penalties),
    );
    stats.add_me_fair_downstream_stalls_total(
        current
            .downstream_stalls
            .saturating_sub(prev.downstream_stalls),
    );
    *prev = current;
}

struct FairnessMetricsGuard<'a> {
    stats: &'a Stats,
    prev: WorkerFairnessSnapshot,
}

impl<'a> FairnessMetricsGuard<'a> {
    fn new(stats: &'a Stats, initial: WorkerFairnessSnapshot) -> Self {
        Self {
            stats,
            prev: initial,
        }
    }

    fn sync(&mut self, current: WorkerFairnessSnapshot) {
        apply_fairness_metrics_delta(self.stats, &mut self.prev, current);
    }
}

impl Drop for FairnessMetricsGuard<'_> {
    fn drop(&mut self) {
        let zero = WorkerFairnessSnapshot {
            pressure_state: PressureState::Normal,
            active_flows: 0,
            total_queued_bytes: 0,
            standing_flows: 0,
            backpressured_flows: 0,
            ..self.prev
        };
        apply_fairness_metrics_delta(self.stats, &mut self.prev, zero);
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_fairness_scheduler(
    fairness: &mut WorkerFairnessState,
    deferred_data: Option<(u64, u32, Bytes)>,
    reg: &ConnRegistry,
    tx: &mpsc::Sender<WriterCommand>,
    data_route_queue_full_streak: &mut HashMap<u64, u8>,
    backpressure_enabled: bool,
    route_wait_ms: u64,
    stats: &Stats,
    now: Instant,
) {
    let mut deferred_stalled = Vec::new();
    drain_fairness_scheduler_with_deferred(
        fairness,
        deferred_data,
        &mut deferred_stalled,
        reg,
        tx,
        data_route_queue_full_streak,
        backpressure_enabled,
        route_wait_ms,
        stats,
        now,
    )
    .await;
    for cid in deferred_stalled {
        fairness.requeue_deferred_flow(cid);
    }
}

#[allow(clippy::too_many_arguments)]
async fn drain_fairness_scheduler_with_deferred(
    fairness: &mut WorkerFairnessState,
    deferred_data: Option<(u64, u32, Bytes)>,
    deferred_stalled: &mut Vec<u64>,
    reg: &ConnRegistry,
    tx: &mpsc::Sender<WriterCommand>,
    data_route_queue_full_streak: &mut HashMap<u64, u8>,
    backpressure_enabled: bool,
    route_wait_ms: u64,
    stats: &Stats,
    now: Instant,
) {
    if let Some((target_cid, ..)) = deferred_data.as_ref()
        && let Some(pos) = deferred_stalled.iter().position(|cid| cid == target_cid)
    {
        let cid = deferred_stalled.swap_remove(pos);
        fairness.requeue_deferred_flow(cid);
    }
    for _ in 0..FAIRNESS_DRAIN_BUDGET_PER_LOOP {
        let SchedulerDecision::Dispatch(candidate) = fairness.next_decision(now) else {
            break;
        };
        let cid = candidate.frame.conn_id;
        let pressure_state = candidate.pressure_state;
        let _flow_class = candidate.flow_class;
        let routed = route_data_with_retry(
            reg,
            cid,
            candidate.frame.flags,
            candidate.frame.data.clone(),
            route_wait_ms,
        )
        .await;
        if matches!(routed, RouteResult::Routed) {
            data_route_queue_full_streak.remove(&cid);
        } else {
            report_route_drop(routed, stats);
        }
        let action = fairness.apply_dispatch_feedback(cid, candidate, route_feedback(routed), now);
        // Pressure can recover before the end of this pass. Space freed by
        // shedding a predecessor cannot be used to admit its successor.
        let lost_prefix = action == DispatchAction::ShedFrame
            && deferred_data.as_ref().is_some_and(|(id, ..)| *id == cid);
        if is_data_route_queue_full(routed) {
            let streak = data_route_queue_full_streak.entry(cid).or_insert(0);
            *streak = streak.saturating_add(1);
            if should_close_on_queue_full_streak_with_policy(
                *streak,
                pressure_state,
                backpressure_enabled,
            ) {
                fairness.remove_flow(cid);
                data_route_queue_full_streak.remove(&cid);
                reg.unregister(cid).await;
                send_close_conn(tx, cid).await;
                continue;
            }
            if !lost_prefix
                && action != DispatchAction::CloseFlow
                && fairness.defer_active_flow(cid)
                && !deferred_stalled.contains(&cid)
            {
                deferred_stalled.push(cid);
            }
        }
        if lost_prefix
            || action == DispatchAction::CloseFlow
            || should_close_on_fairshare_result(routed)
        {
            fairness.remove_flow(cid);
            data_route_queue_full_streak.remove(&cid);
            reg.unregister(cid).await;
            send_close_conn(tx, cid).await;
        }
    }
    // Dispatch can close the flow itself. Never recreate it, retry
    // indefinitely or accept later DATA after an unrecoverable gap.
    if let Some((cid, flags, data)) = deferred_data
        && fairness.has_flow(cid)
        && fairness.enqueue_data(cid, flags, data, Instant::now()) != AdmissionDecision::Admit
    {
        report_route_drop(RouteResult::QueueFullHigh, stats);
        fairness.remove_flow(cid);
        data_route_queue_full_streak.remove(&cid);
        reg.unregister(cid).await;
        send_close_conn(tx, cid).await;
    }
}

async fn handle_removed_route(
    cid: u64,
    fairness: &mut WorkerFairnessState,
    streaks: &mut HashMap<u64, u8>,
    tx: &mpsc::Sender<WriterCommand>,
    stats: &Stats,
) {
    streaks.remove(&cid);
    // A detached peer close owns the FIFO until its drain task finishes.
    if !fairness.is_draining(cid) {
        let pending = fairness.has_pending_data(cid);
        fairness.remove_flow(cid);
        if pending {
            // Preserve the single failed dispatch and close a retry would produce.
            report_route_drop(RouteResult::NoConn, stats);
            send_close_conn(tx, cid).await;
        }
    }
    // FuturesUnordered can return an entire disconnect burst without yielding.
    tokio::task::consume_budget().await;
}

async fn handle_peer_close(
    cid: u64,
    reg: &ConnRegistry,
    fairness: &mut WorkerFairnessState,
    drains: &mut JoinSet<(u64, RouteResult)>,
) {
    if fairness.is_draining(cid) {
        return;
    }
    let needs_drain = fairness.has_pending_data(cid)
        || is_data_route_queue_full(reg.route_nowait(cid, MeResponse::Close).await);
    if needs_drain && let Some(frames) = fairness.take_peer_close_queue(cid) {
        let deadline = tokio::time::Instant::now() + PEER_CLOSE_DRAIN_TIMEOUT;
        if let Some(route) = reg.detach_for_peer_close(cid).await {
            // One task per retained fairshare slot. Dropping the reader aborts the set
            // and drops detached senders without signalling a successful close.
            drains.spawn(async move {
                let frames = frames.into_iter().map(|frame| (frame.flags, frame.data));
                let result = tokio::select! {
                    biased;
                    _ = tokio::time::sleep_until(deadline) => RouteResult::QueueFullHigh,
                    result = route.drain(frames) => result,
                };
                (cid, result)
            });
            return;
        }
    } else {
        reg.unregister(cid).await;
    }
    fairness.remove_flow(cid);
}

pub(crate) async fn reader_loop(
    mut rd: impl AsyncReadExt + Unpin,
    dk: [u8; 32],
    div: [u8; 16],
    crc_mode: RpcChecksumMode,
    reg: Arc<ConnRegistry>,
    enc_leftover: BytesMut,
    mut dec: BytesMut,
    tx: mpsc::Sender<WriterCommand>,
    ping_tracker: Arc<Mutex<HashMap<i64, Instant>>>,
    rtt_stats: Arc<Mutex<HashMap<u64, (f64, f64)>>>,
    stats: Arc<Stats>,
    writer_id: u64,
    degraded: Arc<AtomicBool>,
    writer_rtt_ema_ms_x10: Arc<AtomicU32>,
    route_backpressure_enabled: Arc<AtomicBool>,
    route_fairshare_enabled: Arc<AtomicBool>,
    reader_route_data_wait_ms: Arc<AtomicU64>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut decryptor = AesCbcDecryptor::new(&dk, &div);
    let mut dec_len = dec.len();
    if !enc_leftover.is_empty() {
        dec.extend_from_slice(&enc_leftover);
        let blocks = ((dec.len() - dec_len) / 16) * 16;
        if blocks > 0 {
            decryptor
                .decrypt_in_place(&mut dec[dec_len..dec_len + blocks])
                .map_err(|e| ProxyError::Crypto(format!("{e}")))?;
            dec_len += blocks;
        }
    }
    let mut process_initial = dec_len >= 12;
    let mut expected_seq: i32 = 0;
    let mut data_route_queue_full_streak = HashMap::<u64, u8>::new();
    let mut route_removals = FuturesUnordered::new();
    let mut peer_close_drains = JoinSet::new();
    let mut fairness = WorkerFairnessState::new(
        WorkerFairnessConfig {
            worker_id: (writer_id as u16).saturating_add(1),
            max_active_flows: reg.route_channel_capacity().saturating_mul(4).max(256),
            max_total_queued_bytes: (reg.route_channel_capacity() as u64)
                .saturating_mul(16 * 1024)
                .max(4 * 1024 * 1024),
            max_flow_queued_bytes: (reg.route_channel_capacity() as u64)
                .saturating_mul(2 * 1024)
                .clamp(64 * 1024, 2 * 1024 * 1024),
            backpressure_enabled: route_backpressure_enabled.load(Ordering::Relaxed),
            ..WorkerFairnessConfig::default()
        },
        Instant::now(),
    );
    let mut fairness_metrics = FairnessMetricsGuard::new(stats.as_ref(), fairness.snapshot());
    loop {
        let backpressure_enabled = route_backpressure_enabled.load(Ordering::Relaxed);
        let fairshare_enabled = route_fairshare_enabled.load(Ordering::Relaxed);
        fairness.set_backpressure_enabled(backpressure_enabled);
        let backlog_retry_enabled = should_schedule_fairness_retry(&fairness);
        let backlog_retry_delay =
            fairness_retry_delay(reader_route_data_wait_ms.load(Ordering::Relaxed));
        if std::mem::take(&mut process_initial) {
            if cancel.is_cancelled() {
                return Ok(());
            }
        } else {
            let mut retry_only = false;
            if dec.capacity().saturating_sub(dec.len()) < 16 * 1024 {
                dec.reserve(32 * 1024);
            }
            let n = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                Some(joined) = peer_close_drains.join_next(), if !peer_close_drains.is_empty() => {
                    let (cid, result) = joined.map_err(|_| ProxyError::Proxy("ME peer close task failed".into()))?;
                    report_route_drop(result, stats.as_ref());
                    fairness.remove_flow(cid);
                    fairness_metrics.sync(fairness.snapshot());
                    continue;
                }
                Some(cid) = route_removals.next(), if !route_removals.is_empty() => {
                    handle_removed_route(
                        cid,
                        &mut fairness,
                        &mut data_route_queue_full_streak,
                        &tx,
                        stats.as_ref(),
                    )
                    .await;
                    fairness_metrics.sync(fairness.snapshot());
                    continue;
                }
                res = rd.read_buf(&mut dec) => res.map_err(ProxyError::Io)?,
                _ = tokio::time::sleep(backlog_retry_delay), if backlog_retry_enabled => {
                    retry_only = true;
                    0usize
                },
            };
            if retry_only {
                let route_wait_ms = reader_route_data_wait_ms.load(Ordering::Relaxed);
                if fairness.has_pending() {
                    drain_fairness_scheduler(
                        &mut fairness,
                        None,
                        reg.as_ref(),
                        &tx,
                        &mut data_route_queue_full_streak,
                        backpressure_enabled,
                        route_wait_ms,
                        stats.as_ref(),
                        Instant::now(),
                    )
                    .await;
                } else if fairness.pressure_state() != PressureState::Normal {
                    let _ = fairness.next_decision(Instant::now());
                }
                fairness_metrics.sync(fairness.snapshot());
                continue;
            }
            if n == 0 {
                stats.increment_me_reader_eof_total();
                return Err(ProxyError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "ME socket closed by peer",
                )));
            }

            let blocks = ((dec.len() - dec_len) / 16) * 16;
            if blocks > 0 {
                decryptor
                    .decrypt_in_place(&mut dec[dec_len..dec_len + blocks])
                    .map_err(|e| ProxyError::Crypto(format!("{e}")))?;
                dec_len += blocks;
            }
        }

        let mut batch_now: Option<Instant> = None;
        let mut deferred_stalled: Vec<u64> = Vec::new();
        while dec_len >= 12 {
            let fl = u32::from_le_bytes(dec[0..4].try_into().unwrap()) as usize;
            if fl == 4 {
                let _ = dec.split_to(4);
                dec_len -= 4;
                continue;
            }
            if !(12..=(1 << 24)).contains(&fl) {
                warn!(frame_len = fl, "Invalid RPC frame len");
                return Err(ProxyError::Proxy(format!("Invalid RPC frame len: {fl}")));
            }
            if dec_len < fl {
                break;
            }

            let frame = dec.split_to(fl).freeze();
            dec_len -= fl;
            let pe = fl - 4;
            let ec = u32::from_le_bytes(frame[pe..pe + 4].try_into().unwrap());
            let actual_crc = rpc_crc(crc_mode, &frame[..pe]);
            if actual_crc != ec {
                stats.increment_me_crc_mismatch();
                warn!(
                    frame_len = fl,
                    expected_crc = format_args!("0x{ec:08x}"),
                    actual_crc = format_args!("0x{actual_crc:08x}"),
                    "CRC mismatch — CBC crypto desync, aborting ME connection"
                );
                return Err(ProxyError::Proxy("CRC mismatch (crypto desync)".into()));
            }

            let seq_no = i32::from_le_bytes(frame[4..8].try_into().unwrap());
            if seq_no != expected_seq {
                stats.increment_me_seq_mismatch();
                warn!(seq_no, expected = expected_seq, "ME RPC seq mismatch");
                return Err(ProxyError::SeqNoMismatch {
                    expected: expected_seq,
                    got: seq_no,
                });
            }
            expected_seq = expected_seq.wrapping_add(1);

            let payload = frame.slice(8..pe);
            if payload.len() < 4 {
                continue;
            }

            let pt = u32::from_le_bytes(payload[0..4].try_into().unwrap());
            let body = payload.slice(4..);

            let mut deferred_data = None;
            if pt == RPC_PROXY_ANS_U32 && body.len() >= 12 {
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let cid = u64::from_le_bytes(body[4..12].try_into().unwrap());
                let data = body.slice(12..);
                trace!(cid, flags, len = data.len(), "RPC_PROXY_ANS");

                if !peer_close_drains.is_empty() && fairness.is_draining(cid) {
                    stats.increment_me_route_drop_no_conn();
                    continue;
                }
                // A reload can disable fairshare while this flow still has a retry
                // queued. Keep its DATA in the same FIFO until that queue drains.
                let use_fairshare = fairshare_enabled
                    || ((fairness.runnable_flows() > 0 || !deferred_stalled.is_empty())
                        && fairness.has_pending_data(cid));
                if use_fairshare && fairness.needs_flow_drain(cid, data.len()) {
                    // Use this RPC's normal scheduler pass to make room. Only
                    // the current decoded frame waits, without a second queue.
                    deferred_data = Some((cid, flags, data));
                } else if use_fairshare {
                    if !fairness.has_flow(cid) {
                        // Other RPCs in this same read may have waited for a slot.
                        // Reclaim ready removals before testing admission again.
                        while let Some(Some(retired)) = route_removals.next().now_or_never() {
                            handle_removed_route(
                                retired,
                                &mut fairness,
                                &mut data_route_queue_full_streak,
                                &tx,
                                stats.as_ref(),
                            )
                            .await;
                        }
                        // Rejected routes can have a streak but no flow yet.
                        if !data_route_queue_full_streak.contains_key(&cid) {
                            let Some(removed) = reg.route_removal(cid) else {
                                report_route_drop(RouteResult::NoConn, stats.as_ref());
                                reg.unregister(cid).await;
                                send_close_conn(&tx, cid).await;
                                fairness_metrics.sync(fairness.snapshot());
                                continue;
                            };
                            route_removals.push(async move {
                                removed.cancelled().await;
                                cid
                            });
                        }
                    }
                    let now = *batch_now.get_or_insert_with(Instant::now);
                    let admission = fairness.enqueue_data(cid, flags, data, now);
                    if !matches!(admission, AdmissionDecision::Admit) {
                        report_route_drop(RouteResult::QueueFullHigh, stats.as_ref());
                        let close = match admission {
                            AdmissionDecision::RejectFrameTooLarge => true,
                            AdmissionDecision::RejectSaturated if backpressure_enabled => true,
                            _ => {
                                let streak = data_route_queue_full_streak.entry(cid).or_insert(0);
                                *streak = streak.saturating_add(1);
                                should_close_on_queue_full_streak_with_policy(
                                    *streak,
                                    fairness.pressure_state(),
                                    backpressure_enabled,
                                )
                            }
                        };
                        if close {
                            fairness.remove_flow(cid);
                            data_route_queue_full_streak.remove(&cid);
                            reg.unregister(cid).await;
                            send_close_conn(&tx, cid).await;
                        }
                    }
                } else {
                    let route_wait_ms = reader_route_data_wait_ms.load(Ordering::Relaxed);
                    let routed =
                        route_data_with_retry(reg.as_ref(), cid, flags, data, route_wait_ms).await;
                    if matches!(routed, RouteResult::Routed) {
                        // Keep the subscription marker across a live fairshare toggle.
                        if let Some(streak) = data_route_queue_full_streak.get_mut(&cid) {
                            *streak = 0;
                        }
                        continue;
                    }
                    // Ordinary routing retains no frame for a later retry. Once delivery
                    // fails, accepting another DATA frame would leave a gap in the stream.
                    report_route_drop(routed, stats.as_ref());
                    fairness.remove_flow(cid);
                    data_route_queue_full_streak.remove(&cid);
                    reg.unregister(cid).await;
                    send_close_conn(&tx, cid).await;
                    // Preserve the queue-full drain opportunity for pending fairshare work.
                    if !is_data_route_queue_full(routed) {
                        fairness_metrics.sync(fairness.snapshot());
                        continue;
                    }
                }
            } else if pt == RPC_SIMPLE_ACK_U32 && body.len() >= 12 {
                let cid = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let cfm = u32::from_le_bytes(body[8..12].try_into().unwrap());
                trace!(cid, cfm, "RPC_SIMPLE_ACK");

                if !peer_close_drains.is_empty() && fairness.is_draining(cid) {
                    stats.increment_me_route_drop_no_conn();
                    continue;
                }
                let routed = reg.route_nowait(cid, MeResponse::Ack(cfm)).await;
                if !matches!(routed, RouteResult::Routed) {
                    match routed {
                        RouteResult::NoConn => stats.increment_me_route_drop_no_conn(),
                        RouteResult::ChannelClosed => {
                            stats.increment_me_route_drop_channel_closed()
                        }
                        RouteResult::QueueFullBase => {
                            stats.increment_me_route_drop_queue_full();
                            stats.increment_me_route_drop_queue_full_base();
                        }
                        RouteResult::QueueFullHigh => {
                            stats.increment_me_route_drop_queue_full();
                            stats.increment_me_route_drop_queue_full_high();
                        }
                        RouteResult::Routed => {}
                    }
                    if should_close_on_route_result_for_ack(routed) {
                        reg.unregister(cid).await;
                        send_close_conn(&tx, cid).await;
                    }
                }
            } else if matches!(pt, RPC_CLOSE_EXT_U32 | RPC_CLOSE_CONN_U32) && body.len() >= 8 {
                let cid = u64::from_le_bytes(body[0..8].try_into().unwrap());
                if pt == RPC_CLOSE_EXT_U32 {
                    debug!(cid, "RPC_CLOSE_EXT from ME");
                } else {
                    debug!(cid, "RPC_CLOSE_CONN from ME");
                }
                data_route_queue_full_streak.remove(&cid);
                handle_peer_close(cid, reg.as_ref(), &mut fairness, &mut peer_close_drains).await;
            } else if pt == RPC_PING_U32 && body.len() >= 8 {
                let ping_id = i64::from_le_bytes(body[0..8].try_into().unwrap());
                trace!(ping_id, "RPC_PING -> RPC_PONG");
                let pong = build_control_payload(RPC_PONG_U32, ping_id as u64);
                match tx.try_send(WriterCommand::ControlAndFlush(pong)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        debug!(ping_id, "PONG dropped: writer command channel is full");
                    }
                    Err(TrySendError::Closed(_)) => {
                        warn!("PONG send failed: writer channel closed");
                        break;
                    }
                }
            } else if pt == RPC_PONG_U32 && body.len() >= 8 {
                let ping_id = i64::from_le_bytes(body[0..8].try_into().unwrap());
                stats.increment_me_keepalive_pong();
                if let Some(sent) = {
                    let mut guard = ping_tracker.lock().await;
                    guard.remove(&ping_id)
                } {
                    let now = *batch_now.get_or_insert_with(Instant::now);
                    let rtt = now.saturating_duration_since(sent).as_secs_f64() * 1000.0;
                    let mut stats = rtt_stats.lock().await;
                    let entry = stats.entry(writer_id).or_insert((rtt, rtt));
                    entry.1 = entry.1 * 0.8 + rtt * 0.2;
                    if rtt < entry.0 {
                        entry.0 = rtt;
                    } else {
                        // allow slow baseline drift upward to avoid stale minimum
                        entry.0 = entry.0 * 0.99 + rtt * 0.01;
                    }
                    let degraded_now = entry.1 > entry.0 * 2.0;
                    degraded.store(degraded_now, Ordering::Relaxed);
                    writer_rtt_ema_ms_x10.store(
                        (entry.1 * 10.0).clamp(0.0, u32::MAX as f64) as u32,
                        Ordering::Relaxed,
                    );
                    trace!(
                        writer_id,
                        rtt_ms = rtt,
                        ema_ms = entry.1,
                        base_ms = entry.0,
                        degraded = degraded_now,
                        "ME RTT sample"
                    );
                }
            } else {
                debug!(
                    rpc_type = format_args!("0x{pt:08x}"),
                    len = body.len(),
                    "Unknown RPC"
                );
            }

            if fairness.has_pending() || deferred_data.is_some() {
                let route_wait_ms = reader_route_data_wait_ms.load(Ordering::Relaxed);
                let now = *batch_now.get_or_insert_with(Instant::now);
                drain_fairness_scheduler_with_deferred(
                    &mut fairness,
                    deferred_data,
                    &mut deferred_stalled,
                    reg.as_ref(),
                    &tx,
                    &mut data_route_queue_full_streak,
                    backpressure_enabled,
                    route_wait_ms,
                    stats.as_ref(),
                    now,
                )
                .await;
                batch_now = None;
            } else if fairness.pressure_state() != PressureState::Normal {
                let now = *batch_now.get_or_insert_with(Instant::now);
                let _ = fairness.next_decision(now);
            }
            fairness_metrics.sync(fairness.snapshot());
        }
        for cid in deferred_stalled {
            fairness.requeue_deferred_flow(cid);
        }

        if dec.is_empty() && dec.capacity() > 64 * 1024 {
            dec = BytesMut::new();
        }
    }
}

#[cfg(test)]
#[path = "tests/reader_data_continuity.rs"]
mod data_continuity;

#[cfg(test)]
#[path = "tests/reader_peer_close.rs"]
mod peer_close_tests;

#[cfg(test)]
#[path = "tests/reader_fairshare_reload.rs"]
mod fairshare_reload;

#[cfg(test)]
#[path = "tests/reader_local_close.rs"]
mod local_close;

#[cfg(test)]
#[path = "tests/reader_flow_capacity.rs"]
mod flow_capacity;

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::time::{Duration, Instant};

    use bytes::{Bytes, BytesMut};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{Mutex, mpsc};
    use tokio_util::sync::CancellationToken;

    use super::{
        AdmissionDecision, FairnessMetricsGuard, MeResponse, PressureState, ProxyError,
        RouteResult, RpcChecksumMode, Stats, WorkerFairnessConfig, WorkerFairnessSnapshot,
        WorkerFairnessState, drain_fairness_scheduler, fairness_retry_delay,
        is_data_route_queue_full, reader_loop, route_data_with_retry,
        should_close_on_fairshare_result, should_close_on_queue_full_streak_with_policy,
        should_close_on_route_result_for_ack, should_schedule_fairness_retry,
    };
    use crate::transport::middle_proxy::ConnRegistry;

    #[test]
    fn fairshare_data_only_fatal_results_close_immediately() {
        assert!(!should_close_on_fairshare_result(RouteResult::Routed));
        assert!(!should_close_on_fairshare_result(
            RouteResult::QueueFullBase
        ));
        assert!(!should_close_on_fairshare_result(
            RouteResult::QueueFullHigh
        ));
        assert!(should_close_on_fairshare_result(RouteResult::NoConn));
        assert!(should_close_on_fairshare_result(RouteResult::ChannelClosed));
    }

    #[test]
    fn fairshare_data_queue_full_uses_starvation_threshold() {
        assert!(is_data_route_queue_full(RouteResult::QueueFullBase));
        assert!(is_data_route_queue_full(RouteResult::QueueFullHigh));
        assert!(!is_data_route_queue_full(RouteResult::NoConn));
        assert!(!should_close_on_queue_full_streak_with_policy(
            1,
            PressureState::Normal,
            true
        ));
        assert!(!should_close_on_queue_full_streak_with_policy(
            2,
            PressureState::Pressured,
            true
        ));
        assert!(!should_close_on_queue_full_streak_with_policy(
            3,
            PressureState::Pressured,
            true
        ));
        assert!(should_close_on_queue_full_streak_with_policy(
            3,
            PressureState::Shedding,
            true
        ));
        assert!(should_close_on_queue_full_streak_with_policy(
            u8::MAX,
            PressureState::Saturated,
            true
        ));
        assert!(!should_close_on_queue_full_streak_with_policy(
            u8::MAX,
            PressureState::Saturated,
            false
        ));
    }

    #[test]
    fn fairness_retry_tracks_runnable_frames_including_empty_data() {
        let now = std::time::Instant::now();
        for data in [Bytes::from_static(b"a"), Bytes::new()] {
            let mut fairness = WorkerFairnessState::new(Default::default(), now);
            assert!(!should_schedule_fairness_retry(&fairness));
            let len = data.len() as u64;
            assert_eq!(
                fairness.enqueue_data(1, 0, data, now),
                AdmissionDecision::Admit
            );
            assert!(should_schedule_fairness_retry(&fairness));
            let detached = fairness.take_peer_close_queue(1).unwrap();
            assert_eq!(detached.len(), 1);
            assert_eq!(fairness.snapshot().total_queued_bytes, len);
            assert!(!should_schedule_fairness_retry(&fairness));
        }
    }

    #[test]
    fn fairness_retry_delay_never_drops_below_one_millisecond() {
        assert_eq!(fairness_retry_delay(0), Duration::from_millis(1));
        assert_eq!(fairness_retry_delay(2), Duration::from_millis(2));
    }

    #[test]
    fn ack_queue_full_is_soft_dropped_without_forced_close() {
        assert!(!should_close_on_route_result_for_ack(RouteResult::Routed));
        assert!(!should_close_on_route_result_for_ack(
            RouteResult::QueueFullBase
        ));
        assert!(!should_close_on_route_result_for_ack(
            RouteResult::QueueFullHigh
        ));
        assert!(should_close_on_route_result_for_ack(RouteResult::NoConn));
        assert!(should_close_on_route_result_for_ack(
            RouteResult::ChannelClosed
        ));
    }

    #[tokio::test]
    async fn route_data_with_retry_returns_routed_when_channel_has_capacity() {
        let reg = ConnRegistry::with_route_channel_capacity(1);
        let (conn_id, mut rx) = reg.register().await;

        let routed = route_data_with_retry(&reg, conn_id, 0, Bytes::from_static(b"a"), 20).await;
        assert!(matches!(routed, RouteResult::Routed));
        match rx.recv().await {
            Some(MeResponse::Data { flags, data, .. }) => {
                assert_eq!(flags, 0);
                assert_eq!(data, Bytes::from_static(b"a"));
            }
            other => panic!("expected routed data response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn route_data_with_retry_stops_after_bounded_attempts() {
        let reg = ConnRegistry::with_route_channel_capacity(1);
        let (conn_id, _rx) = reg.register().await;

        assert!(matches!(
            reg.route_nowait(conn_id, MeResponse::Ack(1)).await,
            RouteResult::Routed
        ));

        let routed = route_data_with_retry(&reg, conn_id, 0, Bytes::from_static(b"a"), 0).await;
        assert!(matches!(
            routed,
            RouteResult::QueueFullBase | RouteResult::QueueFullHigh
        ));
    }

    #[tokio::test]
    async fn route_data_with_retry_with_timeout_waits_at_most_once() {
        let reg = ConnRegistry::with_route_channel_capacity(1);
        let (conn_id, _rx) = reg.register().await;

        assert!(matches!(
            reg.route_nowait(conn_id, MeResponse::Ack(1)).await,
            RouteResult::Routed
        ));

        let start = Instant::now();
        let routed = route_data_with_retry(&reg, conn_id, 0, Bytes::from_static(b"a"), 40).await;
        let elapsed = start.elapsed();
        assert!(matches!(
            routed,
            RouteResult::QueueFullBase | RouteResult::QueueFullHigh
        ));
        assert!(
            elapsed < Duration::from_millis(100),
            "single timed attempt must not multiply wait by DATA_ROUTE_MAX_ATTEMPTS (elapsed={elapsed:?})"
        );
    }

    #[test]
    fn fairness_metrics_delta_preserves_other_readers_and_cleans_up_on_drop() {
        let stats = Stats::new();

        let mut active_guard = FairnessMetricsGuard::new(&stats, WorkerFairnessSnapshot::default());
        let mut idle_guard = FairnessMetricsGuard::new(&stats, WorkerFairnessSnapshot::default());

        active_guard.sync(WorkerFairnessSnapshot {
            pressure_state: PressureState::Pressured,
            active_flows: 3,
            total_queued_bytes: 4096,
            standing_flows: 1,
            backpressured_flows: 2,
            scheduler_rounds: 5,
            ..WorkerFairnessSnapshot::default()
        });

        assert_eq!(stats.get_me_fair_active_flows_gauge(), 3);
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 4096);
        assert_eq!(stats.get_me_fair_standing_flows_gauge(), 1);
        assert_eq!(stats.get_me_fair_backpressured_flows_gauge(), 2);
        assert_eq!(
            stats.get_me_fair_pressure_state_gauge(),
            PressureState::Pressured.as_u8() as u64
        );

        idle_guard.sync(WorkerFairnessSnapshot::default());
        assert_eq!(stats.get_me_fair_active_flows_gauge(), 3);
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 4096);
        assert_eq!(stats.get_me_fair_standing_flows_gauge(), 1);
        assert_eq!(stats.get_me_fair_backpressured_flows_gauge(), 2);
        assert_eq!(
            stats.get_me_fair_pressure_state_gauge(),
            PressureState::Pressured.as_u8() as u64
        );

        idle_guard.sync(WorkerFairnessSnapshot {
            active_flows: 2,
            total_queued_bytes: 1024,
            ..WorkerFairnessSnapshot::default()
        });
        assert_eq!(stats.get_me_fair_active_flows_gauge(), 5);
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 5120);

        drop(active_guard);
        assert_eq!(stats.get_me_fair_active_flows_gauge(), 2);
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 1024);
        assert_eq!(stats.get_me_fair_standing_flows_gauge(), 0);
        assert_eq!(stats.get_me_fair_backpressured_flows_gauge(), 0);
        assert_eq!(
            stats.get_me_fair_pressure_state_gauge(),
            PressureState::Normal.as_u8() as u64
        );

        drop(idle_guard);
        assert_eq!(stats.get_me_fair_active_flows_gauge(), 0);
        assert_eq!(stats.get_me_fair_queued_bytes_gauge(), 0);
        assert_eq!(stats.get_me_fair_standing_flows_gauge(), 0);
        assert_eq!(stats.get_me_fair_backpressured_flows_gauge(), 0);
    }

    #[tokio::test]
    async fn drain_fairness_scheduler_routes_ready_flow_past_stalled_neighbor() {
        let reg = ConnRegistry::with_route_channel_capacity(8);
        let (slow_cid, _slow_rx) = reg.register().await;
        let (fast_cid, mut fast_rx) = reg.register().await;

        for seq in 0..8u32 {
            assert!(matches!(
                reg.route_nowait(slow_cid, MeResponse::Ack(seq)).await,
                RouteResult::Routed
            ));
        }

        let now = Instant::now();
        let mut fairness = WorkerFairnessState::new(WorkerFairnessConfig::default(), now);
        assert_eq!(
            fairness.enqueue_data(slow_cid, 0, Bytes::from_static(b"slow"), now),
            AdmissionDecision::Admit
        );
        for _ in 0..6 {
            assert_eq!(
                fairness.enqueue_data(fast_cid, 0, Bytes::from_static(b"fast"), now),
                AdmissionDecision::Admit
            );
        }

        let (tx, _rx) = mpsc::channel(8);
        let mut streak = HashMap::new();
        let stats = Stats::new();

        drain_fairness_scheduler(
            &mut fairness,
            None,
            &reg,
            &tx,
            &mut streak,
            true,
            0,
            &stats,
            Instant::now(),
        )
        .await;

        for _ in 0..6 {
            match fast_rx.try_recv() {
                Ok(MeResponse::Data { data, .. }) => assert_eq!(data, Bytes::from_static(b"fast")),
                other => {
                    panic!("expected fast flow frame to route without blocking, got {other:?}")
                }
            }
        }
        assert!(fast_rx.try_recv().is_err());

        let snapshot = fairness.snapshot();
        assert_eq!(snapshot.downstream_stalls, 1);
        assert_eq!(stats.get_me_route_drop_queue_full(), 1);
        assert_eq!(streak.get(&slow_cid).copied(), Some(1));
        assert!(fairness.has_pending());
        assert_eq!(snapshot.total_queued_bytes, 4);
    }

    #[tokio::test]
    async fn drain_fairness_scheduler_drains_healthy_neighbor_after_shed_drop() {
        let reg = ConnRegistry::with_route_channel_capacity(2);
        let (stalled_cid, _stalled_rx) = reg.register().await;
        let (healthy_cid, mut healthy_rx) = reg.register().await;

        for seq in 0..2u32 {
            assert!(matches!(
                reg.route_nowait(stalled_cid, MeResponse::Ack(seq)).await,
                RouteResult::Routed
            ));
        }

        let t0 = Instant::now() - Duration::from_millis(50);
        let mut cfg = WorkerFairnessConfig {
            max_total_queued_bytes: 16,
            max_flow_queued_bytes: 16,
            standing_queue_min_age: Duration::from_millis(10),
            standing_queue_min_backlog_bytes: 4,
            standing_stall_threshold: 1,
            max_consecutive_stalls_before_shed: 1,
            ..WorkerFairnessConfig::default()
        };
        cfg.pressure.evaluate_every_rounds = 1;
        cfg.pressure.transition_hysteresis_rounds = 1;
        cfg.pressure.queue_ratio_shedding_pct = 50;

        let mut fairness = WorkerFairnessState::new(cfg, t0);
        assert_eq!(
            fairness.enqueue_data(stalled_cid, 0, Bytes::from_static(b"shed"), t0),
            AdmissionDecision::Admit
        );
        assert_eq!(
            fairness.enqueue_data(healthy_cid, 0, Bytes::from_static(b"good"), t0),
            AdmissionDecision::Admit
        );
        assert_eq!(fairness.pressure_state(), PressureState::Shedding);

        let (tx, _rx) = mpsc::channel(8);
        let mut streak = HashMap::new();
        let stats = Stats::new();

        drain_fairness_scheduler(
            &mut fairness,
            None,
            &reg,
            &tx,
            &mut streak,
            true,
            0,
            &stats,
            Instant::now(),
        )
        .await;

        match healthy_rx.try_recv() {
            Ok(MeResponse::Data { data, .. }) => assert_eq!(data, Bytes::from_static(b"good")),
            other => panic!("expected healthy neighbor to drain after shed-drop, got {other:?}"),
        }
        let snapshot = fairness.snapshot();
        assert_eq!(snapshot.shed_drops, 1);
        assert_eq!(snapshot.total_queued_bytes, 0);
        assert!(!fairness.has_pending());
    }

    #[tokio::test]
    async fn reader_loop_aborts_on_invalid_rpc_frame_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(&[0xAA]).await.unwrap();
            sock
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let _peer = peer_task.await.unwrap();
        let (rd, _wr) = stream.into_split();

        let mut dec = BytesMut::new();
        dec.extend_from_slice(&8u32.to_le_bytes());
        dec.extend_from_slice(&[0u8; 8]);

        let (tx, _rx) = mpsc::channel(8);
        let err = reader_loop(
            rd,
            [0u8; 32],
            [0u8; 16],
            RpcChecksumMode::Crc32,
            Arc::new(ConnRegistry::with_route_channel_capacity(8)),
            BytesMut::new(),
            dec,
            tx,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Stats::new()),
            1,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicU64::new(5)),
            CancellationToken::new(),
        )
        .await
        .expect_err("invalid RPC frame length must abort reader_loop");

        match err {
            ProxyError::Proxy(msg) => assert!(
                msg.contains("Invalid RPC frame len: 8"),
                "unexpected error message: {msg}"
            ),
            other => panic!("expected ProxyError::Proxy, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn reader_loop_single_buffer_decrypts_fragmented_reads_padding_and_leftover() {
        use crate::crypto::AesCbcEncryptor;
        use crate::protocol::constants::RPC_PROXY_ANS_U32;
        use crate::transport::middle_proxy::codec::build_rpc_frame;

        fn build_proxy_ans_payload(flags: u32, conn_id: u64, data: &[u8]) -> Vec<u8> {
            let mut payload = Vec::with_capacity(16 + data.len());
            payload.extend_from_slice(&RPC_PROXY_ANS_U32.to_le_bytes());
            payload.extend_from_slice(&flags.to_le_bytes());
            payload.extend_from_slice(&conn_id.to_le_bytes());
            payload.extend_from_slice(data);
            payload
        }

        let dk = [0x23u8; 32];
        let div = [0x45u8; 16];
        let reg = Arc::new(ConnRegistry::with_route_channel_capacity(8));
        let (conn_id, mut conn_rx) = reg.register().await;

        let d0 = b"frame-zero-leftover!";
        let d1 = b"frame-one-split-across-chunk";
        let d2 = b"frame-two-multi-frame-ok";

        let mut plain = Vec::new();
        plain.extend_from_slice(&build_rpc_frame(
            0,
            &build_proxy_ans_payload(7, conn_id, d0),
            RpcChecksumMode::Crc32,
        ));
        plain.extend_from_slice(&4u32.to_le_bytes());
        plain.extend_from_slice(&build_rpc_frame(
            1,
            &build_proxy_ans_payload(9, conn_id, d1),
            RpcChecksumMode::Crc32,
        ));
        plain.extend_from_slice(&4u32.to_le_bytes());
        plain.extend_from_slice(&build_rpc_frame(
            2,
            &build_proxy_ans_payload(11, conn_id, d2),
            RpcChecksumMode::Crc32,
        ));
        while plain.len() % 16 != 0 {
            plain.extend_from_slice(&4u32.to_le_bytes());
        }

        let mut encrypted = plain;
        AesCbcEncryptor::new(&dk, &div)
            .encrypt_in_place(&mut encrypted)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stage_tx, mut stage_rx) = mpsc::channel::<()>(1);
        let wire = encrypted.clone();
        let peer_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.set_nodelay(true).unwrap();
            // First 21 bytes were passed via enc_leftover (16-byte block + 5-byte encrypted tail).
            // Send 5 + 11 + 7 + 11 bytes to finish frame 0 (48 B) while leaving 7 encrypted tail bytes.
            for range in [21..26, 26..37, 37..44, 44..55] {
                sock.write_all(&wire[range]).await.unwrap();
                sock.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            // Wait until reader_loop delivers frame 0 before sending the remaining multi-frame tail.
            stage_rx.recv().await;
            sock.write_all(&wire[55..]).await.unwrap();
            sock.flush().await.unwrap();
            sock
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (rd, _wr) = stream.into_split();
        let cancel = CancellationToken::new();
        let (tx, _rx) = mpsc::channel(8);

        let reader_handle = tokio::spawn(reader_loop(
            rd,
            dk,
            div,
            RpcChecksumMode::Crc32,
            reg,
            BytesMut::from(&encrypted[..21]),
            BytesMut::new(),
            tx,
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Mutex::new(HashMap::new())),
            Arc::new(Stats::new()),
            1,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(5)),
            cancel.clone(),
        ));

        match conn_rx.recv().await {
            Some(MeResponse::Data { flags, data, .. }) => {
                assert_eq!(flags, 7);
                assert_eq!(&data[..], d0);
            }
            other => panic!("expected frame 0 data, got {other:?}"),
        }

        // Release remaining ciphertext after frame 0 was split out of the single buffer.
        stage_tx.send(()).await.unwrap();

        match conn_rx.recv().await {
            Some(MeResponse::Data { flags, data, .. }) => {
                assert_eq!(flags, 9);
                assert_eq!(&data[..], d1);
            }
            other => panic!("expected frame 1 data, got {other:?}"),
        }
        match conn_rx.recv().await {
            Some(MeResponse::Data { flags, data, .. }) => {
                assert_eq!(flags, 11);
                assert_eq!(&data[..], d2);
            }
            other => panic!("expected frame 2 data, got {other:?}"),
        }

        cancel.cancel();
        let res = reader_handle.await.unwrap();
        assert!(
            res.is_ok(),
            "reader_loop should exit cleanly on cancel: {res:?}"
        );
        let _peer = peer_task.await.unwrap();
    }
}

async fn send_close_conn(tx: &mpsc::Sender<WriterCommand>, conn_id: u64) {
    let payload = build_control_payload(RPC_CLOSE_CONN_U32, conn_id);
    match tx.try_send(WriterCommand::ControlAndFlush(payload)) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            debug!(
                conn_id,
                "ME close_conn signal skipped: writer command channel is full"
            );
        }
        Err(TrySendError::Closed(_)) => {
            debug!(
                conn_id,
                "ME close_conn signal skipped: writer command channel is closed"
            );
        }
    }
}
