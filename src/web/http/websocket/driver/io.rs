use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;

use super::CarrierSocket;
use crate::web::manager::{ManagerError, WebProcessRuntime, WebSocketBudgetLease};
use crate::web::session::{WebSession, WebSocketLaneReservation};
use crate::web::trace::{TraceDirection, TraceWebSocketContext};

#[allow(clippy::too_many_arguments)]
pub(super) async fn read_message(
    socket: &mut CarrierSocket,
    runtime: &Arc<WebProcessRuntime>,
    owner: crate::web::manager::ProfileKey,
    cancellation: &CancellationToken,
    retained_budget: &mut Option<WebSocketBudgetLease>,
    maximum: usize,
    backpressure_timeout: Duration,
    inflight_deadline: Option<tokio::time::Instant>,
) -> Result<(Message, Option<WebSocketBudgetLease>), ()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => return Err(()),
        ready = socket.get_ref().readable() => ready.map_err(|_| ())?,
    }
    if retained_budget.is_none() {
        *retained_budget =
            Some(reserve_data(runtime, owner, maximum, cancellation, backpressure_timeout).await?);
    }
    let deadline =
        inflight_deadline.unwrap_or_else(|| tokio::time::Instant::now() + backpressure_timeout);
    let message = tokio::select! {
        biased;
        _ = cancellation.cancelled() => return Err(()),
        message = tokio::time::timeout_at(deadline, socket.next()) => {
            message.map_err(|_| ())?.ok_or(())?.map_err(|_| ())?
        }
    };
    if socket.get_ref().websocket_fragmented_message() {
        return Ok((message, None));
    }
    let mut budget = retained_budget.take().ok_or(())?;
    budget.shrink_to(message.len());
    Ok((message, Some(budget)))
}

async fn reserve_data(
    runtime: &Arc<WebProcessRuntime>,
    owner: crate::web::manager::ProfileKey,
    bytes: usize,
    cancellation: &CancellationToken,
    timeout: Duration,
) -> Result<WebSocketBudgetLease, ()> {
    match tokio::time::timeout(timeout, async {
        loop {
            if cancellation.is_cancelled() {
                return Err(());
            }
            let notify = runtime.budget_notify();
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(budget) = runtime.try_websocket_data_budget(owner, bytes.max(1)) {
                return Ok(budget);
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(()),
                _ = notified => {}
            }
        }
    })
    .await
    {
        Ok(result) => result,
        Err(_) => {
            runtime.telemetry().record_rejection(
                crate::web::telemetry::WebRejectionReason::WebSocketBytesCapacity,
            );
            Err(())
        }
    }
}

pub(super) enum UplinkStep {
    Applied(bool),
    Backpressure,
    Failed,
}

pub(super) fn try_process_multiplex(
    session: &Arc<WebSession>,
    sequence: u64,
    body: &[u8],
) -> UplinkStep {
    classify_uplink(session.process_websocket_multiplex(sequence, body))
}

pub(super) fn try_process_lane(
    session: &Arc<WebSession>,
    reservation: &mut WebSocketLaneReservation,
    sequence: u64,
    body: &[u8],
) -> UplinkStep {
    classify_uplink(session.process_websocket_lane(reservation, sequence, body))
}

fn classify_uplink(result: Result<bool, ManagerError>) -> UplinkStep {
    match result {
        Ok(progressed) => UplinkStep::Applied(progressed),
        Err(ManagerError::Backpressure) => UplinkStep::Backpressure,
        Err(_) => UplinkStep::Failed,
    }
}

pub(super) async fn send(
    socket: &mut CarrierSocket,
    message: Message,
    cancellation: &CancellationToken,
    timeout: Duration,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(()),
        result = tokio::time::timeout(timeout, socket.send(message)) => {
            result.map_err(|_| ())?.map_err(|_| ())
        }
    }
}

pub(super) async fn flush(
    socket: &mut CarrierSocket,
    cancellation: &CancellationToken,
    timeout: Duration,
) -> Result<(), ()> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(()),
        result = tokio::time::timeout(timeout, socket.flush()) => {
            result.map_err(|_| ())?.map_err(|_| ())
        }
    }
}

pub(super) fn record_message(
    runtime: &WebProcessRuntime,
    trace: Option<&TraceWebSocketContext>,
    direction: TraceDirection,
    message_type: &'static str,
    payload: &[u8],
    started: Instant,
) {
    let Some(trace) = trace else {
        return;
    };
    runtime.trace().record_websocket_message(
        trace,
        direction,
        message_type,
        payload,
        started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64,
    );
}
