use std::sync::Arc;

use bytes::{Bytes, BytesMut};

use super::super::resident::{OwnedBatchBody, PendingCounts, PendingResponseLease};
use super::super::{DeferredSessionEffects, DownBatch, SessionState, WebSession};
use crate::web::frame::{self, FrameType};
use crate::web::manager::ManagerError;

const MAX_CONSECUTIVE_URGENT_ONLY_BATCHES: u8 = 3;

impl WebSession {
    /// Stages one multiplexed batch while retaining its transient permit.
    pub(super) fn take_down_batch_locked(
        &self,
        state: &mut SessionState,
        effects: &mut DeferredSessionEffects,
        cursor: u64,
    ) -> Result<DownBatch, ManagerError> {
        let next_cursor = state
            .down_cursor
            .checked_add(1)
            .ok_or(ManagerError::Protocol)?;
        let mut bulk_front_count = 0usize;
        let mut body_len = 0usize;
        if state.urgent_only_batches >= MAX_CONSECUTIVE_URGENT_ONLY_BATCHES
            && let Some(front_bulk) = state.pending_bulk_frames.front()
            && !state
                .pending_urgent_frames
                .iter()
                .any(|queued| queued.stream_id == front_bulk.stream_id)
        {
            body_len = front_bulk.encoded.len();
            bulk_front_count = 1;
        }
        let mut urgent_count = 0usize;
        for queued in &state.pending_urgent_frames {
            let total_count = bulk_front_count + urgent_count;
            if total_count >= self.limits.max_frames_per_body
                || (total_count != 0
                    && body_len.saturating_add(queued.encoded.len())
                        > self.limits.carrier_batch_bytes)
            {
                break;
            }
            body_len += queued.encoded.len();
            urgent_count += 1;
        }
        let mut bulk_tail_count = 0usize;
        if urgent_count == state.pending_urgent_frames.len() {
            for queued in state.pending_bulk_frames.iter().skip(bulk_front_count) {
                let total_count = bulk_front_count + urgent_count + bulk_tail_count;
                if total_count >= self.limits.max_frames_per_body
                    || (total_count != 0
                        && body_len.saturating_add(queued.encoded.len())
                            > self.limits.carrier_batch_bytes)
                {
                    break;
                }
                body_len += queued.encoded.len();
                bulk_tail_count += 1;
            }
        }
        let Some(manager) = self.manager.upgrade() else {
            return Err(ManagerError::Closed);
        };
        let Some(staging) = manager.try_downlink_staging_budget(body_len) else {
            return Err(ManagerError::Backpressure);
        };
        effects.retain_staging_permit(staging);
        let total_count = bulk_front_count + urgent_count + bulk_tail_count;
        let mut single_body: Option<Bytes> = None;
        let mut multi_body = if total_count > 1 {
            BytesMut::with_capacity(body_len)
        } else {
            BytesMut::new()
        };
        let mut data_bytes = 0usize;
        let mut data_items = 0usize;
        let mut control_bytes = 0usize;
        let mut control_items = 0usize;
        let mut account_popped =
            |queued: super::super::QueuedFrame,
             streams: &mut std::collections::HashMap<u32, super::super::StreamState>| {
                let encoded_len = queued.encoded.len();
                if total_count == 1 {
                    single_body = Some(queued.encoded.freeze());
                } else {
                    multi_body.extend_from_slice(&queued.encoded);
                }
                if queued.control {
                    control_bytes += queued.cost;
                    control_items += 1;
                } else {
                    data_bytes += queued.cost;
                    data_items += 1;
                    if queued.frame_type == FrameType::Data
                        && let Some(stream) = streams.get_mut(&queued.stream_id)
                    {
                        stream.down_queued_bytes = stream
                            .down_queued_bytes
                            .saturating_sub(encoded_len.saturating_sub(frame::HEADER_BYTES));
                    }
                }
            };
        for _ in 0..bulk_front_count {
            let Some(queued) = state.pending_bulk_frames.pop_front() else {
                break;
            };
            if let Some(remaining) = state.bulk_stream_frames.get_mut(&queued.stream_id) {
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    state.bulk_stream_frames.remove(&queued.stream_id);
                }
            }
            account_popped(queued, &mut state.streams);
        }
        for index in 0..urgent_count {
            let Some(queued) = state.pending_urgent_frames.get(index) else {
                break;
            };
            if queued.frame_type == FrameType::Window
                && state.pending_windows.get(&queued.stream_id) == Some(&index)
            {
                state.pending_windows.remove(&queued.stream_id);
            }
        }
        for _ in 0..urgent_count {
            let Some(queued) = state.pending_urgent_frames.pop_front() else {
                break;
            };
            account_popped(queued, &mut state.streams);
        }
        for index in state.pending_windows.values_mut() {
            *index = index.saturating_sub(urgent_count);
        }
        for _ in 0..bulk_tail_count {
            let Some(queued) = state.pending_bulk_frames.pop_front() else {
                break;
            };
            if let Some(remaining) = state.bulk_stream_frames.get_mut(&queued.stream_id) {
                *remaining = remaining.saturating_sub(1);
                if *remaining == 0 {
                    state.bulk_stream_frames.remove(&queued.stream_id);
                }
            }
            account_popped(queued, &mut state.streams);
        }
        if bulk_front_count + bulk_tail_count > 0 || state.pending_bulk_frames.is_empty() {
            state.urgent_only_batches = 0;
        } else {
            state.urgent_only_batches = state
                .urgent_only_batches
                .saturating_add(1)
                .min(MAX_CONSECUTIVE_URGENT_ONLY_BATCHES);
        }
        state.down_cursor = next_cursor;
        let counts = PendingCounts {
            data_bytes,
            data_items,
            control_bytes,
            control_items,
        };
        let lease = PendingResponseLease::new(self, counts, None);
        let body = single_body.unwrap_or_else(|| multi_body.freeze());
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
            carrier_health_eligible: state.negotiation_phase
                == super::super::SessionNegotiationPhase::Committed,
        })
    }

    /// Detaches one acknowledged response and defers writer wakes and lease drop.
    pub(super) fn release_unacked_locked(
        &self,
        state: &mut SessionState,
        effects: &mut DeferredSessionEffects,
    ) {
        let Some(batch) = state.unacked.take() else {
            return;
        };
        batch.lease.detach();
        self.release_local_locked(state, batch.data_bytes, batch.data_items, false);
        self.release_local_locked(state, batch.control_bytes, batch.control_items, true);
        for stream in state.streams.values_mut() {
            if let Some(waker) = stream.write_waker.take() {
                effects.wake(waker);
            }
        }
        effects.retain_batch(batch);
    }
}
