use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;

use super::io::{UplinkStep, flush, read_message, record_message, send, try_process_lane};
use super::{
    CarrierSocket, DataPlaneEvent, DriverEvent, FairDataSelector, PendingDownlink, PendingUplink,
    arm_fragment_deadline, complete_uplink, reset_ping, send_downlink_body,
};
use crate::web::manager::{WebProcessRuntime, WebSocketConnection};
use crate::web::session::{WebSession, WebSocketLaneReservation};
use crate::web::trace::{TraceDirection, TraceWebSocketContext};

#[allow(clippy::too_many_arguments)]
/// Drives one exact WebSocket lane until its isolated failure boundary closes.
pub(super) async fn run_lane(
    socket: &mut CarrierSocket,
    runtime: &Arc<WebProcessRuntime>,
    session: &Arc<WebSession>,
    connection: &WebSocketConnection,
    reservation: &mut WebSocketLaneReservation,
    cancellation: CancellationToken,
    trace: Option<&TraceWebSocketContext>,
    acknowledge_commit: bool,
) -> Result<(), ()> {
    let mut sequence = 1u64;
    let mut cursor = 0u64;
    // Lane reads use the same cancellation-safe fragmented-message ownership.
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
                match try_process_lane(session, reservation, sequence, &pending.body) {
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
                            true,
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
                    let down =
                        session.poll_down_websocket_lane(reservation.lane_identity(), cursor);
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
            let down = session.poll_down_websocket_lane(reservation.lane_identity(), cursor);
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
                        match try_process_lane(session, reservation, sequence, &body) {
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
                                    true,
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
                if result.lane_closed {
                    return Ok(());
                }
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
