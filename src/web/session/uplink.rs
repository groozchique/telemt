use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use bytes::Bytes;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::backend::StreamCompletion;
use super::{
    DeferredSessionEffects, InboundChunk, PendingClass, QUEUE_ITEM_COST, SessionCloseReason,
    SessionState, StreamIdentity, StreamState, WebSession, inbound_queue_cost,
};
use crate::web::frame::{self, Frame, FrameType};
use crate::web::manager::{ManagerError, TokenHash};
use crate::web::telemetry::WebSessionLifecycleObservation;

#[derive(Clone, Copy, Default)]
pub(super) struct AppliedProgress {
    pub(super) accepted_open: bool,
    pub(super) accepted_data: bool,
}

impl AppliedProgress {
    pub(super) fn any(self) -> bool {
        self.accepted_open || self.accepted_data
    }
}

impl WebSession {
    /// Applies one exactly-once uplink batch.
    pub(crate) fn process_up(
        self: &Arc<Self>,
        sequence: u64,
        body: &[u8],
    ) -> Result<u64, ManagerError> {
        let (acknowledged, progressed) = self.process_up_inner(
            sequence,
            body,
            WebSessionLifecycleObservation::HttpActivityAfterGap,
            None,
        )?;
        if self.automatic_carrier && !progressed && !self.is_carrier_committed() {
            return Err(ManagerError::Backpressure);
        }
        Ok(acknowledged)
    }

    /// Applies one WebSocket uplink batch and reports actual carrier progress.
    pub(crate) fn process_websocket_multiplex(
        self: &Arc<Self>,
        sequence: u64,
        body: &[u8],
    ) -> Result<bool, ManagerError> {
        self.process_up_inner(
            sequence,
            body,
            WebSessionLifecycleObservation::WebSocketActivityAfterGap,
            None,
        )
        .map(|(_, progress)| progress)
    }

    /// Applies an admitted conveyor head without weakening the carrier commit gate.
    pub(super) fn process_claimed_up(
        self: &Arc<Self>,
        sequence: u64,
        body: &[u8],
        claim: &super::conveyor::ConveyorClaim,
        digest: TokenHash,
    ) -> Result<u64, ManagerError> {
        let (acknowledged, progressed) = self.process_up_inner(
            sequence,
            body,
            WebSessionLifecycleObservation::HttpActivityAfterGap,
            Some((claim, digest)),
        )?;
        if self.automatic_carrier && !progressed && !self.is_carrier_committed() {
            return Err(ManagerError::Backpressure);
        }
        Ok(acknowledged)
    }

    fn process_up_inner(
        self: &Arc<Self>,
        sequence: u64,
        body: &[u8],
        observation: WebSessionLifecycleObservation,
        claim: Option<(&super::conveyor::ConveyorClaim, TokenHash)>,
    ) -> Result<(u64, bool), ManagerError> {
        if !self.carrier().is_multiplexed() {
            return Err(ManagerError::Protocol);
        }
        if self.close_if_cancelled() {
            return Err(ManagerError::Closed);
        }
        if self
            .up_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ManagerError::Concurrent);
        }
        let _uplink = UplinkGuard(&self.up_active);
        let frames = match frame::parse_all(body, &self.limits) {
            Ok(frames) => frames,
            Err(_) => {
                self.close(SessionCloseReason::Protocol);
                return Err(ManagerError::Protocol);
            }
        };
        if frames
            .iter()
            .copied()
            .any(|value| frame::validate_client_shape(value).is_err())
        {
            self.close(SessionCloseReason::Protocol);
            return Err(ManagerError::Protocol);
        }
        let digest: TokenHash = if let Some((_, digest)) = claim {
            digest
        } else if self.carrier().uses_websocket() {
            [0u8; 32]
        } else {
            Sha256::digest(body).into()
        };
        let mut opened = Vec::new();
        let mut committed = false;
        let mut healthy = None;
        let mut effects = DeferredSessionEffects::new();
        let result = {
            let mut state = self.state.lock();
            if state.closed {
                return Err(ManagerError::Closed);
            }
            self.ensure_carrier_active_locked(&state)?;
            if let Some((claim, _)) = claim {
                claim.validate_locked(&state, &digest)?;
            }
            if !self.carrier().uses_websocket()
                && sequence == state.last_up_sequence
                && sequence != 0
            {
                return if bool::from(state.last_up_digest.ct_eq(&digest)) {
                    self.touch_peer_locked(&mut state, Instant::now(), observation);
                    Ok((sequence, false))
                } else {
                    drop(state);
                    self.close(SessionCloseReason::Protocol);
                    Err(ManagerError::Protocol)
                };
            }
            if sequence == 0 || sequence != state.last_up_sequence.saturating_add(1) {
                drop(state);
                self.close(SessionCloseReason::Protocol);
                return Err(ManagerError::Protocol);
            }
            let Some((reserve_bytes, reserve_items)) = validate_and_reserve_batch(&state, &frames)
            else {
                drop(state);
                self.close(SessionCloseReason::Protocol);
                return Err(ManagerError::Protocol);
            };
            self.touch_peer_locked(&mut state, Instant::now(), observation);
            if !self.reserve_locked(
                &mut state,
                reserve_bytes,
                reserve_items,
                PendingClass::Uplink,
            ) {
                return Err(ManagerError::Backpressure);
            }
            let mut unused_bytes = reserve_bytes;
            let mut unused_items = reserve_items;
            let mut progress = AppliedProgress::default();
            let applied = self.apply_batch_locked(
                &mut state,
                &frames,
                &mut effects,
                &mut opened,
                &mut None,
                &mut unused_bytes,
                &mut unused_items,
                &mut progress,
            );
            self.release_locked(&mut state, &mut effects, unused_bytes, unused_items, false);
            if !applied {
                Err(ManagerError::Closed)
            } else {
                state.last_up_sequence = sequence;
                state.last_up_digest = digest;
                state.conveyor.commit(None, sequence, digest);
                (committed, healthy) = self.record_uplink_progress_locked(&mut state, progress);
                Ok((sequence, progress.any()))
            }
        };
        effects.finish();
        if matches!(result, Err(ManagerError::Backpressure)) {
            return result;
        }
        if matches!(result, Err(ManagerError::Closed)) && self.close_if_cancelled() {
            drop(opened);
            return result;
        }
        if result.is_err() {
            self.close(SessionCloseReason::Protocol);
            drop(opened);
            return result;
        }
        if committed {
            self.finish_carrier_commit();
        }
        if let Some(claim) = healthy {
            self.finish_carrier_health(claim);
        }
        for completion in opened {
            self.spawn_stream(completion, false);
        }
        if let Some(manager) = self.manager.upgrade() {
            manager.record_up(body.len());
        }
        result
    }

    // Batch application keeps every transactional accumulator explicit.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_batch_locked(
        self: &Arc<Self>,
        state: &mut SessionState,
        frames: &[Frame<'_>],
        effects: &mut DeferredSessionEffects,
        opened: &mut Vec<StreamCompletion>,
        reserved_open: &mut Option<(u32, u16)>,
        unused_bytes: &mut usize,
        unused_items: &mut usize,
        progress: &mut AppliedProgress,
    ) -> bool {
        for value in frames {
            if value.stream_id == 0 {
                continue;
            }
            let was_closed = state.closed_streams.contains(&value.stream_id)
                || state.closing_streams.contains_key(&value.stream_id);
            match value.frame_type {
                FrameType::Open => {
                    let Some(stream) = next_stream_identity(state, value.stream_id) else {
                        return false;
                    };
                    let peer_port = match reserved_open.take() {
                        Some((reserved_stream_id, peer_port))
                            if reserved_stream_id == value.stream_id =>
                        {
                            peer_port
                        }
                        Some(reserved) => {
                            *reserved_open = Some(reserved);
                            return false;
                        }
                        None => {
                            let Some(peer_port) = self.reserve_stream_locked(state, effects) else {
                                self.remember_closed_locked(state, effects, value.stream_id);
                                if !self.queue_control_locked(
                                    state,
                                    effects,
                                    FrameType::Close,
                                    value.stream_id,
                                    &[],
                                ) {
                                    return false;
                                }
                                continue;
                            };
                            peer_port
                        }
                    };
                    if let Some(previous) = state.streams.insert(
                        value.stream_id,
                        StreamState {
                            instance: stream.instance,
                            inbound: VecDeque::new(),
                            receive_window: frame::INITIAL_STREAM_WINDOW,
                            unreported_read_bytes: 0,
                            send_credit: u64::from(frame::INITIAL_STREAM_WINDOW),
                            down_queued_bytes: 0,
                            read_waker: None,
                            write_waker: None,
                        },
                    ) {
                        effects.retain_stream(previous);
                    }
                    progress.accepted_open = true;
                    opened.push(self.own_stream_task(stream, peer_port));
                }
                FrameType::Data if !was_closed => {
                    let Some(stream) = state.streams.get_mut(&value.stream_id) else {
                        return false;
                    };
                    stream.receive_window -= value.payload.len() as u32;
                    stream.inbound.push_back(InboundChunk {
                        bytes: Bytes::copy_from_slice(value.payload),
                        offset: 0,
                    });
                    progress.accepted_data = true;
                    *unused_bytes =
                        unused_bytes.saturating_sub(value.payload.len() + QUEUE_ITEM_COST);
                    *unused_items = unused_items.saturating_sub(1);
                    if let Some(waker) = stream.read_waker.take() {
                        effects.wake(waker);
                    }
                }
                FrameType::Window if !was_closed => {
                    let Some(stream) = state.streams.get_mut(&value.stream_id) else {
                        return false;
                    };
                    let amount = frame::window_amount(value.payload).unwrap_or(0);
                    stream.send_credit = stream
                        .send_credit
                        .saturating_add(u64::from(amount))
                        .min(u64::from(u32::MAX));
                    if let Some(waker) = stream.write_waker.take() {
                        effects.wake(waker);
                    }
                }
                FrameType::Close if !was_closed => {
                    let Some(stream) = state.streams.remove(&value.stream_id) else {
                        return false;
                    };
                    state
                        .closing_streams
                        .insert(value.stream_id, stream.instance);
                    let (bytes, items) = inbound_queue_cost(&stream.inbound);
                    self.release_locked(state, effects, bytes, items, false);
                    if self.carrier().uses_lanes() {
                        self.drain_lane_pending_frames_locked(state, effects, value.stream_id);
                    }
                    self.remember_closed_locked(state, effects, value.stream_id);
                    if let Some(waker) = stream.read_waker {
                        effects.wake(waker);
                    }
                    if let Some(waker) = stream.write_waker {
                        effects.wake(waker);
                    }
                }
                FrameType::Data | FrameType::Window | FrameType::Close => {}
                _ => return false,
            }
        }
        true
    }

    fn reserve_stream_locked(
        &self,
        state: &mut SessionState,
        effects: &mut DeferredSessionEffects,
    ) -> Option<u16> {
        let manager = self.manager.upgrade()?;
        if state.active_peer_ports.len() >= self.profile.shared.max_streams_per_session {
            manager.record_stream_rejected_reason(
                crate::web::telemetry::WebRejectionReason::StreamSessionCapacity,
            );
            return None;
        }
        let (peer_port, notify) = manager.try_acquire_stream_quiet(
            self.profile_key,
            self.profile.shared.max_streams,
            self.client_ip,
            self.profile.shared.public_addr,
        );
        if let Some(notify) = notify {
            effects.notify(notify);
        }
        let peer_port = peer_port.ok()?;
        if state.active_peer_ports.insert(peer_port) {
            return Some(peer_port);
        }
        if let Some(notify) = manager.release_stream_quiet(
            self.profile_key,
            self.client_ip,
            self.profile.shared.public_addr,
            peer_port,
        ) {
            effects.notify(notify);
        }
        None
    }
}

fn next_stream_identity(state: &mut SessionState, stream_id: u32) -> Option<StreamIdentity> {
    let instance = state.next_stream_instance;
    state.next_stream_instance = instance.checked_add(1)?;
    Some(StreamIdentity {
        id: stream_id,
        instance,
    })
}

struct UplinkGuard<'a>(&'a AtomicBool);

impl Drop for UplinkGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) fn validate_and_reserve_batch(
    state: &SessionState,
    frames: &[Frame<'_>],
) -> Option<(usize, usize)> {
    if let [value] = frames {
        if value.stream_id == 0 {
            return (value.frame_type == FrameType::Pong).then_some((0, 0));
        }
        let was_closed = state.closed_streams.contains(&value.stream_id)
            || state.closing_streams.contains_key(&value.stream_id);
        return match value.frame_type {
            FrameType::Open => {
                (!was_closed && !state.streams.contains_key(&value.stream_id)).then_some((0, 0))
            }
            FrameType::Data if !was_closed => {
                let stream = state.streams.get(&value.stream_id)?;
                let payload_len = u32::try_from(value.payload.len()).ok()?;
                if payload_len > stream.receive_window {
                    return None;
                }
                Some((value.payload.len().saturating_add(QUEUE_ITEM_COST), 1))
            }
            FrameType::Window if !was_closed => {
                state.streams.get(&value.stream_id)?;
                frame::window_amount(value.payload).ok()?;
                Some((0, 0))
            }
            FrameType::Close if !was_closed => state
                .streams
                .contains_key(&value.stream_id)
                .then_some((0, 0)),
            FrameType::Data | FrameType::Window | FrameType::Close => Some((0, 0)),
            _ => None,
        };
    }
    if frames.is_empty() {
        return Some((0, 0));
    }
    let mut overlay: HashMap<u32, Option<u32>> = HashMap::new();
    let mut bytes = 0usize;
    let mut items = 0usize;
    for value in frames {
        if value.stream_id == 0 {
            if value.frame_type != FrameType::Pong {
                return None;
            }
            continue;
        }
        let id = value.stream_id;
        let was_closed = match overlay.get(&id) {
            Some(None) => true,
            Some(Some(_)) => false,
            None => state.closed_streams.contains(&id) || state.closing_streams.contains_key(&id),
        };
        match value.frame_type {
            FrameType::Open => {
                if was_closed {
                    return None;
                }
                let already_live = match overlay.get(&id) {
                    Some(Some(_)) => true,
                    Some(None) => false,
                    None => state.streams.contains_key(&id),
                };
                if already_live {
                    return None;
                }
                overlay.insert(id, Some(frame::INITIAL_STREAM_WINDOW));
            }
            FrameType::Data if !was_closed => {
                let receive_window = match overlay.entry(id) {
                    std::collections::hash_map::Entry::Occupied(entry) => {
                        entry.into_mut().as_mut()?
                    }
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let initial = state.streams.get(&id)?.receive_window;
                        entry.insert(Some(initial)).as_mut()?
                    }
                };
                let payload_len = u32::try_from(value.payload.len()).ok()?;
                if payload_len > *receive_window {
                    return None;
                }
                *receive_window -= payload_len;
                bytes = bytes.saturating_add(value.payload.len() + QUEUE_ITEM_COST);
                items = items.saturating_add(1);
            }
            FrameType::Window if !was_closed => {
                let is_live = match overlay.get(&id) {
                    Some(Some(_)) => true,
                    Some(None) => false,
                    None => state.streams.contains_key(&id),
                };
                if !is_live {
                    return None;
                }
                frame::window_amount(value.payload).ok()?;
            }
            FrameType::Close if !was_closed => {
                let is_live = match overlay.get(&id) {
                    Some(Some(_)) => true,
                    Some(None) => false,
                    None => state.streams.contains_key(&id),
                };
                if !is_live {
                    return None;
                }
                overlay.insert(id, None);
            }
            FrameType::Data | FrameType::Window | FrameType::Close => {}
            _ => return None,
        }
    }
    Some((bytes, items))
}

#[cfg(test)]
#[path = "uplink_tests.rs"]
mod tests;
