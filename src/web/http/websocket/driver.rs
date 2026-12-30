use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hyper_util::rt::TokioIo;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Message, Role, WebSocketConfig};
use tokio_util::sync::CancellationToken;

use super::ConnectionIo;
use crate::web::http::activity::UpgradeDeadlineLease;
use crate::web::manager::{WebProcessRuntime, WebSocketBudgetLease, WebSocketConnection};
use crate::web::session::{
    SessionCloseReason, WebSession, WebSocketLaneReservation, WebSocketProbeReservation,
};
use crate::web::trace::{TraceDirection, TraceWebSocketContext};

// Split 64 KiB read buffering evenly with ConnectionIo::WEBSOCKET_READ_BUFFER_BYTES
// so total fixed codec + connection read buffering stays within BASE_BUDGET_BYTES.
const READ_BUFFER_BYTES: usize = 32 * 1024;
const WRITE_BUFFER_BYTES: usize = 64 * 1024;

// Cancellation-safe message I/O and budget retries remain separate from carrier loops.
mod io;
// Per-lane carrier state remains isolated from the multiplexed driver.
mod lane;
use io::{UplinkStep, flush, read_message, record_message, send, try_process_multiplex};
use lane::run_lane;

// Upgrade ownership remains explicit across cancellation and reservation boundaries.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_upgraded(
    on_upgrade: hyper::upgrade::OnUpgrade,
    upgrade_deadline: Option<UpgradeDeadlineLease>,
    runtime: Arc<WebProcessRuntime>,
    session: Arc<WebSession>,
    connection: WebSocketConnection,
    mut lane_reservation: Option<WebSocketLaneReservation>,
    _probe_reservation: Option<WebSocketProbeReservation>,
    trace: Option<TraceWebSocketContext>,
    acknowledge_commit: bool,
) {
    let cancellation = connection.cancellation();
    let timeouts = session.timeouts().clone();
    let deadline = upgrade_deadline.as_ref().map_or_else(
        || tokio::time::Instant::now() + Duration::from_secs(timeouts.websocket_upgrade_secs),
        UpgradeDeadlineLease::deadline,
    );
    let upgraded = tokio::select! {
        biased;
        _ = cancellation.cancelled() => return,
        result = tokio::time::timeout_at(deadline, on_upgrade) => result,
    };
    drop(upgrade_deadline);
    let Ok(Ok(upgraded)) = upgraded else {
        return;
    };
    let Ok(parts) = upgraded.downcast::<TokioIo<ConnectionIo>>() else {
        return;
    };
    let mut io = parts.io.into_inner();
    io.enable_websocket(parts.read_buf);
    let limits = session.limits().clone();
    let config = WebSocketConfig::default()
        .read_buffer_size(READ_BUFFER_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(
            WRITE_BUFFER_BYTES
                .saturating_add(limits.carrier_batch_bytes)
                .saturating_add(1024),
        )
        .max_message_size(Some(limits.carrier_batch_bytes))
        .max_frame_size(Some(limits.carrier_batch_bytes));
    let mut socket = WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await;
    if !connection.mark_opened() {
        return;
    }
    if let Some(reservation) = lane_reservation.as_mut() {
        let _ = run_lane(
            &mut socket,
            &runtime,
            &session,
            &connection,
            reservation,
            cancellation.clone(),
            trace.as_ref(),
            acknowledge_commit,
        )
        .await;
    } else {
        let _ = run_multiplex(
            &mut socket,
            &runtime,
            &session,
            &connection,
            cancellation.clone(),
            trace.as_ref(),
            acknowledge_commit,
        )
        .await;
    }
    let eviction = Duration::from_secs(timeouts.websocket_eviction_secs);
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => {}
        _ = tokio::time::timeout(eviction, socket.close(None)) => {}
    }
    if let Some(reservation) = lane_reservation {
        session.close_websocket_lane(reservation);
    } else if !acknowledge_commit || session.is_carrier_committed() {
        session.close(SessionCloseReason::WebSocketEnded);
    }
}

type CarrierSocket = WebSocketStream<ConnectionIo>;

enum DataPlaneEvent<I, D> {
    Incoming(I),
    Down(D),
}

#[derive(Default)]
struct FairDataSelector {
    prefer_down: bool,
}

impl FairDataSelector {
    async fn select<I, D>(&mut self, incoming: I, down: D) -> DataPlaneEvent<I::Output, D::Output>
    where
        I: Future,
        D: Future,
    {
        let event = if self.prefer_down {
            tokio::select! {
                biased;
                down = down => DataPlaneEvent::Down(down),
                incoming = incoming => DataPlaneEvent::Incoming(incoming),
            }
        } else {
            tokio::select! {
                biased;
                incoming = incoming => DataPlaneEvent::Incoming(incoming),
                down = down => DataPlaneEvent::Down(down),
            }
        };
        self.prefer_down = matches!(event, DataPlaneEvent::Incoming(_));
        event
    }
}

struct PendingUplink {
    body: Bytes,
    _budget: Option<WebSocketBudgetLease>,
    started: Instant,
}

struct PendingDownlink {
    result: crate::web::session::PollResult,
}

#[allow(clippy::too_many_arguments)]
async fn send_downlink_body(
    socket: &mut CarrierSocket,
    runtime: &Arc<WebProcessRuntime>,
    connection: &WebSocketConnection,
    cancellation: &CancellationToken,
    trace: Option<&TraceWebSocketContext>,
    write_timeout: Duration,
    cursor: &mut u64,
    result: crate::web::session::PollResult,
    _budget: WebSocketBudgetLease,
) -> Result<(), ()> {
    let body = result.body;
    let started = Instant::now();
    if trace.is_some() {
        send(
            socket,
            Message::Binary(body.clone()),
            cancellation,
            write_timeout,
        )
        .await?;
        record_message(
            runtime,
            trace,
            TraceDirection::Response,
            "binary",
            &body,
            started,
        );
    } else {
        send(socket, Message::Binary(body), cancellation, write_timeout).await?;
    }
    connection.mark_progress();
    *cursor = result.next_cursor;
    Ok(())
}

fn reset_ping(
    ping_sleep: &mut Pin<&mut tokio::time::Sleep>,
    next_ping: &mut tokio::time::Instant,
    liveness_interval: Duration,
) {
    let deadline = tokio::time::Instant::now() + liveness_interval;
    if deadline != *next_ping {
        *next_ping = deadline;
        ping_sleep.as_mut().reset(deadline);
    }
}

fn arm_fragment_deadline(
    fragment_deadline: &mut Option<tokio::time::Instant>,
    fragment_sleep: &mut Pin<&mut tokio::time::Sleep>,
    timeout: Duration,
) {
    if fragment_deadline.is_none() {
        let deadline = tokio::time::Instant::now() + timeout;
        *fragment_deadline = Some(deadline);
        fragment_sleep.as_mut().reset(deadline);
    }
}

#[allow(clippy::too_many_arguments)]
async fn complete_uplink(
    socket: &mut CarrierSocket,
    runtime: &Arc<WebProcessRuntime>,
    session: &Arc<WebSession>,
    connection: &WebSocketConnection,
    cancellation: &CancellationToken,
    trace: Option<&TraceWebSocketContext>,
    acknowledge_commit: bool,
    close_on_ack_send_error: bool,
    write_timeout: Duration,
    liveness_interval: Duration,
    sequence: &mut u64,
    active: &mut bool,
    ping_sleep: &mut Pin<&mut tokio::time::Sleep>,
    next_ping: &mut tokio::time::Instant,
    progressed: bool,
) -> Result<(), ()> {
    if acknowledge_commit && *sequence == 1 {
        if !session.needs_websocket_commit_ack(connection.id()) {
            return Err(());
        }
        let started = Instant::now();
        if send(
            socket,
            Message::Binary(Bytes::new()),
            cancellation,
            write_timeout,
        )
        .await
        .is_err()
        {
            if close_on_ack_send_error {
                session.close(SessionCloseReason::Protocol);
            }
            return Err(());
        }
        record_message(
            runtime,
            trace,
            TraceDirection::Response,
            "carrier-ack",
            &[],
            started,
        );
        if !session.websocket_commit_ack_written(connection.id()) {
            session.close(SessionCloseReason::Protocol);
            return Err(());
        }
    } else if acknowledge_commit
        && *sequence > 1
        && progressed
        && !session.websocket_peer_after_commit_ack(connection.id())
    {
        return Err(());
    }
    if !*active && progressed {
        if !connection.mark_active() {
            return Err(());
        }
        *active = true;
    }
    *sequence = sequence.checked_add(1).ok_or(())?;
    connection.mark_peer_activity();
    reset_ping(ping_sleep, next_ping, liveness_interval);
    Ok(())
}

async fn run_multiplex(
    socket: &mut CarrierSocket,
    runtime: &Arc<WebProcessRuntime>,
    session: &Arc<WebSession>,
    connection: &WebSocketConnection,
    cancellation: CancellationToken,
    trace: Option<&TraceWebSocketContext>,
    acknowledge_commit: bool,
) -> Result<(), ()> {
    let mut sequence = 1u64;
    let mut cursor = 0u64;
    // The lease survives cancelled select branches and control frames interleaved
    // inside one fragmented data message.
    let mut read_budget = None;
    let liveness_interval = connection.liveness_interval();
    let mut next_ping = tokio::time::Instant::now() + liveness_interval;
    let open_deadline =
        tokio::time::Instant::now() + Duration::from_secs(session.timeouts().websocket_open_secs);
    let backpressure_timeout = Duration::from_secs(session.timeouts().websocket_backpressure_secs);
    let write_timeout = Duration::from_secs(session.timeouts().websocket_write_secs);
    let maximum_message = session.limits().carrier_batch_bytes;
    let mut active = false;
    let mut data_selector = FairDataSelector::default();
    let mut fragment_deadline: Option<tokio::time::Instant> = None;
    let mut pending_up: Option<PendingUplink> = None;
    let mut pending_down: Option<PendingDownlink> = None;
    let open_sleep = tokio::time::sleep_until(open_deadline);
    let ping_sleep = tokio::time::sleep_until(next_ping);
    let fragment_sleep = tokio::time::sleep_until(open_deadline);
    let pending_up_sleep = tokio::time::sleep_until(open_deadline);
    let pending_down_sleep = tokio::time::sleep_until(open_deadline);
    tokio::pin!(open_sleep);
    tokio::pin!(ping_sleep);
    tokio::pin!(fragment_sleep);
    tokio::pin!(pending_up_sleep);
    tokio::pin!(pending_down_sleep);
    loop {
        let event = if pending_up.is_some() || pending_down.is_some() {
            let budget_notify = runtime.budget_notify();
            let notified = budget_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(pending) = pending_up.as_ref() {
                match try_process_multiplex(session, sequence, &pending.body) {
                    UplinkStep::Applied(progressed) => {
                        let Some(pending) = pending_up.take() else {
                            return Err(());
                        };
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "binary",
                            &pending.body,
                            pending.started,
                        );
                        drop(pending);
                        complete_uplink(
                            socket,
                            runtime,
                            session,
                            connection,
                            &cancellation,
                            trace,
                            acknowledge_commit,
                            false,
                            write_timeout,
                            liveness_interval,
                            &mut sequence,
                            &mut active,
                            &mut ping_sleep,
                            &mut next_ping,
                            progressed,
                        )
                        .await?;
                        continue;
                    }
                    UplinkStep::Failed => {
                        let Some(pending) = pending_up.take() else {
                            return Err(());
                        };
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "binary",
                            &pending.body,
                            pending.started,
                        );
                        return Err(());
                    }
                    UplinkStep::Backpressure => {}
                }
            }
            if let Some(pending) = pending_down.as_ref() {
                if !socket.get_ref().websocket_has_inflight_read() {
                    read_budget = None;
                }
                let bytes = pending.result.body.len().max(1);
                if let Some(budget) =
                    runtime.try_websocket_data_budget(session.profile_key(), bytes)
                {
                    let Some(pending) = pending_down.take() else {
                        return Err(());
                    };
                    send_downlink_body(
                        socket,
                        runtime,
                        connection,
                        &cancellation,
                        trace,
                        write_timeout,
                        &mut cursor,
                        pending.result,
                        budget,
                    )
                    .await?;
                    continue;
                }
            }
            match (pending_up.is_some(), pending_down.is_some()) {
                (true, false) => {
                    let down = session.poll_down_websocket(cursor);
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return Err(()),
                        _ = &mut open_sleep, if !active => return Err(()),
                        _ = &mut fragment_sleep, if fragment_deadline.is_some() => return Err(()),
                        _ = &mut pending_up_sleep => {
                            let Some(pending) = pending_up.take() else {
                                return Err(());
                            };
                            record_message(
                                runtime,
                                trace,
                                TraceDirection::Request,
                                "binary",
                                &pending.body,
                                pending.started,
                            );
                            return Err(());
                        }
                        _ = &mut ping_sleep => DriverEvent::Liveness,
                        data = data_selector.select(notified, down) => {
                            match data {
                                DataPlaneEvent::Incoming(()) => continue,
                                DataPlaneEvent::Down(down) => {
                                    DriverEvent::Down(down.map_err(|_| ())?)
                                }
                            }
                        }
                    }
                }
                (false, true) => {
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return Err(()),
                        _ = &mut open_sleep, if !active => return Err(()),
                        _ = &mut fragment_sleep, if fragment_deadline.is_some() => return Err(()),
                        _ = &mut pending_down_sleep => {
                            runtime.telemetry().record_rejection(
                                crate::web::telemetry::WebRejectionReason::WebSocketBytesCapacity,
                            );
                            return Err(());
                        }
                        _ = &mut ping_sleep => DriverEvent::Liveness,
                        data = data_selector.select(
                            read_message(
                                socket,
                                runtime,
                                session.profile_key(),
                                &cancellation,
                                &mut read_budget,
                                maximum_message,
                                backpressure_timeout,
                                fragment_deadline,
                            ),
                            notified,
                        ) => {
                            match data {
                                DataPlaneEvent::Incoming(incoming) => {
                                    DriverEvent::Incoming(incoming?)
                                }
                                DataPlaneEvent::Down(()) => continue,
                            }
                        }
                    }
                }
                (true, true) => {
                    tokio::select! {
                        biased;
                        _ = cancellation.cancelled() => return Err(()),
                        _ = &mut open_sleep, if !active => return Err(()),
                        _ = &mut fragment_sleep, if fragment_deadline.is_some() => return Err(()),
                        _ = &mut pending_up_sleep => {
                            let Some(pending) = pending_up.take() else {
                                return Err(());
                            };
                            record_message(
                                runtime,
                                trace,
                                TraceDirection::Request,
                                "binary",
                                &pending.body,
                                pending.started,
                            );
                            return Err(());
                        }
                        _ = &mut pending_down_sleep => {
                            runtime.telemetry().record_rejection(
                                crate::web::telemetry::WebRejectionReason::WebSocketBytesCapacity,
                            );
                            return Err(());
                        }
                        _ = &mut ping_sleep => DriverEvent::Liveness,
                        _ = notified => continue,
                    }
                }
                (false, false) => continue,
            }
        } else {
            let down = session.poll_down_websocket(cursor);
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(()),
                _ = &mut open_sleep, if !active => return Err(()),
                _ = &mut fragment_sleep, if fragment_deadline.is_some() => return Err(()),
                _ = &mut ping_sleep => DriverEvent::Liveness,
                data = data_selector.select(
                    read_message(
                        socket,
                        runtime,
                        session.profile_key(),
                        &cancellation,
                        &mut read_budget,
                        maximum_message,
                        backpressure_timeout,
                        fragment_deadline,
                    ),
                    down,
                ) => {
                    match data {
                        DataPlaneEvent::Incoming(incoming) => DriverEvent::Incoming(incoming?),
                        DataPlaneEvent::Down(down) => DriverEvent::Down(down.map_err(|_| ())?),
                    }
                }
            }
        };
        if socket.get_ref().websocket_has_inflight_read() {
            arm_fragment_deadline(
                &mut fragment_deadline,
                &mut fragment_sleep,
                backpressure_timeout,
            );
        }
        match event {
            DriverEvent::Incoming((message, budget)) => {
                if budget.is_some() {
                    fragment_deadline = None;
                } else {
                    arm_fragment_deadline(
                        &mut fragment_deadline,
                        &mut fragment_sleep,
                        backpressure_timeout,
                    );
                }
                match message {
                    Message::Binary(body) => {
                        let started = Instant::now();
                        match try_process_multiplex(session, sequence, &body) {
                            UplinkStep::Applied(progressed) => {
                                record_message(
                                    runtime,
                                    trace,
                                    TraceDirection::Request,
                                    "binary",
                                    &body,
                                    started,
                                );
                                drop(budget);
                                complete_uplink(
                                    socket,
                                    runtime,
                                    session,
                                    connection,
                                    &cancellation,
                                    trace,
                                    acknowledge_commit,
                                    false,
                                    write_timeout,
                                    liveness_interval,
                                    &mut sequence,
                                    &mut active,
                                    &mut ping_sleep,
                                    &mut next_ping,
                                    progressed,
                                )
                                .await?;
                            }
                            UplinkStep::Backpressure => {
                                let deadline = tokio::time::Instant::now() + backpressure_timeout;
                                pending_up_sleep.as_mut().reset(deadline);
                                pending_up = Some(PendingUplink {
                                    body,
                                    _budget: budget,
                                    started,
                                });
                            }
                            UplinkStep::Failed => {
                                record_message(
                                    runtime,
                                    trace,
                                    TraceDirection::Request,
                                    "binary",
                                    &body,
                                    started,
                                );
                                return Err(());
                            }
                        }
                    }
                    Message::Pong(payload) => {
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "pong",
                            &payload,
                            Instant::now(),
                        );
                        if !session.record_websocket_peer_activity() {
                            return Err(());
                        }
                        connection.mark_peer_activity();
                        reset_ping(&mut ping_sleep, &mut next_ping, liveness_interval);
                    }
                    Message::Ping(payload) => {
                        let started = Instant::now();
                        flush(socket, &cancellation, write_timeout).await?;
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "ping",
                            &payload,
                            started,
                        );
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Response,
                            "pong",
                            &payload,
                            started,
                        );
                        if !session.record_websocket_peer_activity() {
                            return Err(());
                        }
                        connection.mark_peer_activity();
                        reset_ping(&mut ping_sleep, &mut next_ping, liveness_interval);
                    }
                    Message::Close(_) => {
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "close",
                            &[],
                            Instant::now(),
                        );
                        return Ok(());
                    }
                    Message::Text(text) => {
                        record_message(
                            runtime,
                            trace,
                            TraceDirection::Request,
                            "text",
                            text.as_bytes(),
                            Instant::now(),
                        );
                        return Err(());
                    }
                    Message::Frame(_) => return Err(()),
                }
            }
            DriverEvent::Down(result) => {
                if result.body.is_empty() {
                    let started = Instant::now();
                    send(
                        socket,
                        Message::Ping(Bytes::new()),
                        &cancellation,
                        write_timeout,
                    )
                    .await?;
                    record_message(
                        runtime,
                        trace,
                        TraceDirection::Response,
                        "ping",
                        &[],
                        started,
                    );
                    reset_ping(&mut ping_sleep, &mut next_ping, liveness_interval);
                    cursor = result.next_cursor;
                } else {
                    if !socket.get_ref().websocket_has_inflight_read() {
                        read_budget = None;
                    }
                    let bytes = result.body.len().max(1);
                    if let Some(budget) =
                        runtime.try_websocket_data_budget(session.profile_key(), bytes)
                    {
                        send_downlink_body(
                            socket,
                            runtime,
                            connection,
                            &cancellation,
                            trace,
                            write_timeout,
                            &mut cursor,
                            result,
                            budget,
                        )
                        .await?;
                    } else {
                        let deadline = tokio::time::Instant::now() + backpressure_timeout;
                        pending_down_sleep.as_mut().reset(deadline);
                        pending_down = Some(PendingDownlink { result });
                    }
                }
            }
            DriverEvent::Liveness => {
                let started = Instant::now();
                send(
                    socket,
                    Message::Ping(Bytes::new()),
                    &cancellation,
                    write_timeout,
                )
                .await?;
                record_message(
                    runtime,
                    trace,
                    TraceDirection::Response,
                    "ping",
                    &[],
                    started,
                );
                reset_ping(&mut ping_sleep, &mut next_ping, liveness_interval);
            }
        }
    }
}

enum DriverEvent {
    Incoming((Message, Option<WebSocketBudgetLease>)),
    Down(crate::web::session::PollResult),
    Liveness,
}

#[cfg(test)]
mod fairness_tests {
    use super::*;

    #[tokio::test]
    async fn continuously_ready_directions_alternate() {
        let mut selector = FairDataSelector::default();
        for expected_incoming in [true, false, true, false] {
            let event = selector
                .select(std::future::ready("incoming"), std::future::ready("down"))
                .await;
            assert_eq!(
                matches!(event, DataPlaneEvent::Incoming(_)),
                expected_incoming
            );
        }
    }
}
