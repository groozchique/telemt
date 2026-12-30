use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::resident::{OwnedBatchBody, PendingCounts, PendingResponseLease};
use super::{CarrierLane, DeferredSessionEffects, DownBatch, WebSession};
use crate::config::WebLimitsConfig;
use crate::web::manager::ManagerError;

/// Stages one bounded lane batch and transfers its accounting into response ownership.
pub(super) fn take_lane_down_batch(
    session: &WebSession,
    limits: &WebLimitsConfig,
    lane: &mut CarrierLane,
    effects: &mut DeferredSessionEffects,
    cursor: u64,
    carrier_health_eligible: bool,
) -> Result<DownBatch, ManagerError> {
    let next_cursor = lane
        .down_cursor
        .checked_add(1)
        .ok_or(ManagerError::Protocol)?;
    let mut count = 0usize;
    let mut body_len = 0usize;
    for queued in &lane.pending_frames {
        if count >= limits.max_frames_per_body
            || (count != 0
                && body_len.saturating_add(queued.encoded.len()) > limits.carrier_batch_bytes)
        {
            break;
        }
        body_len += queued.encoded.len();
        count += 1;
    }
    let Some(manager) = session.manager.upgrade() else {
        return Err(ManagerError::Closed);
    };
    let Some(staging) = manager.try_downlink_staging_budget(body_len) else {
        return Err(ManagerError::Backpressure);
    };
    effects.retain_staging_permit(staging);
    let mut data_bytes = 0usize;
    let mut data_items = 0usize;
    let mut control_bytes = 0usize;
    let mut control_items = 0usize;
    if let Some(index) = lane.pending_window_index {
        lane.pending_window_index = index.checked_sub(count);
    }
    let body = if count == 1
        && let Some(queued) = lane.pending_frames.pop_front()
    {
        if queued.control {
            control_bytes = queued.cost;
            control_items = 1;
        } else {
            data_bytes = queued.cost;
            data_items = 1;
        }
        queued.encoded.freeze()
    } else {
        let mut body = BytesMut::with_capacity(body_len);
        for _ in 0..count {
            let Some(queued) = lane.pending_frames.pop_front() else {
                break;
            };
            body.extend_from_slice(&queued.encoded);
            if queued.control {
                control_bytes += queued.cost;
                control_items += 1;
            } else {
                data_bytes += queued.cost;
                data_items += 1;
            }
        }
        body.freeze()
    };
    lane.down_cursor = next_cursor;
    let counts = PendingCounts {
        data_bytes,
        data_items,
        control_bytes,
        control_items,
    };
    let lease = PendingResponseLease::new(session, counts, Some(Arc::clone(&lane.resident)));
    let body = Bytes::from_owner(OwnedBatchBody::new(body, Arc::clone(&lease)));
    Ok(DownBatch {
        body,
        lease,
        base_cursor: cursor,
        next_cursor,
        data_bytes,
        data_items,
        control_bytes,
        control_items,
        carrier_health_eligible,
    })
}
