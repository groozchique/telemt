use std::io;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use tokio::io::ReadBuf;
use tokio::sync::Notify;

use super::{DeferredSessionEffects, QUEUE_ITEM_COST, SessionCloseReason, SessionState};
use super::{StreamIdentity, WebSession};
use crate::web::frame;

const WINDOW_UPDATE_THRESHOLD: u32 = 256 * 1024;

/// Distinguishes per-stream credit stalls from global queue-budget stalls.
pub(crate) enum WritePoll {
    Ready(io::Result<usize>),
    PendingCredit,
    PendingBudget,
}

enum ReadAttempt {
    Ready,
    Pending,
    Backpressure,
}

enum WriteAttempt {
    Ready(usize),
    PendingCredit,
    PendingBudget,
    Closed,
}

impl WebSession {
    /// Polls client-to-server bytes and returns consumed flow-control credit.
    pub(in crate::web) fn poll_read(
        &self,
        stream: StreamIdentity,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Cloning an arbitrary RawWaker may invoke caller code, so prepare it
        // before locking session state and drop any unused or replaced handle
        // after unlock.
        let mut waker_slot = Some(cx.waker().clone());
        let attempt = self.with_state_effects(|state, effects| {
            self.try_read_locked(state, effects, stream, output, &mut waker_slot)
        });
        drop(waker_slot);
        self.finish_read_attempt(attempt)
    }

    fn try_read_locked(
        &self,
        state: &mut SessionState,
        effects: &mut DeferredSessionEffects,
        stream: StreamIdentity,
        output: &mut ReadBuf<'_>,
        waker_slot: &mut Option<Waker>,
    ) -> ReadAttempt {
        let (has_pending_window, awaiting_first_downlink) = if self.carrier().uses_lanes() {
            state
                .carrier_lanes
                .get(&stream.id)
                .map_or((false, false), |lane| {
                    (
                        lane.pending_window_index.is_some(),
                        self.automatic_carrier && lane.down_cursor == 0 && lane.unacked.is_none(),
                    )
                })
        } else {
            (
                state.pending_windows.contains_key(&stream.id),
                self.automatic_carrier && state.down_cursor == 0 && state.unacked.is_none(),
            )
        };
        let (count, finished, window_credit) = {
            let Some(stream_state) = state
                .streams
                .get_mut(&stream.id)
                .filter(|state| state.instance == stream.instance)
            else {
                return ReadAttempt::Ready;
            };
            let Some(chunk) = stream_state.inbound.front_mut() else {
                install_waker(&mut stream_state.read_waker, waker_slot);
                return ReadAttempt::Pending;
            };
            let available = &chunk.bytes[chunk.offset..];
            let count = available.len().min(output.remaining());
            output.put_slice(&available[..count]);
            chunk.offset += count;
            let finished = chunk.offset == chunk.bytes.len();
            if finished {
                stream_state.inbound.pop_front();
            }
            stream_state.receive_window = stream_state.receive_window.saturating_add(count as u32);
            stream_state.unreported_read_bytes = stream_state
                .unreported_read_bytes
                .saturating_add(count as u32);
            let window_credit = if stream_state.unreported_read_bytes >= WINDOW_UPDATE_THRESHOLD
                || ((has_pending_window || awaiting_first_downlink)
                    && stream_state.unreported_read_bytes > 0)
            {
                std::mem::take(&mut stream_state.unreported_read_bytes)
            } else {
                0
            };
            (count, finished, window_credit)
        };
        let overhead = if finished { QUEUE_ITEM_COST } else { 0 };
        if window_credit == 0 {
            self.release_locked(
                state,
                effects,
                count + overhead,
                usize::from(finished),
                false,
            );
            return ReadAttempt::Ready;
        }
        if !self.release_and_queue_window_locked(
            state,
            effects,
            count + overhead,
            usize::from(finished),
            stream.id,
            window_credit,
        ) {
            return ReadAttempt::Backpressure;
        }
        ReadAttempt::Ready
    }

    fn finish_read_attempt(&self, attempt: ReadAttempt) -> Poll<io::Result<()>> {
        match attempt {
            ReadAttempt::Ready => Poll::Ready(Ok(())),
            ReadAttempt::Pending => Poll::Pending,
            ReadAttempt::Backpressure => {
                self.close(SessionCloseReason::Backpressure);
                Poll::Ready(Err(io::Error::other(
                    "WEB session control budget exhausted",
                )))
            }
        }
    }

    /// Polls server-to-client writes against stream credit and bounded queues.
    pub(in crate::web) fn poll_write(
        &self,
        stream: StreamIdentity,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> WritePoll {
        if input.is_empty() {
            return WritePoll::Ready(Ok(0));
        }
        // Cloning an arbitrary RawWaker may invoke caller code, so prepare it
        // before locking session state and drop any unused or replaced handle
        // after unlock.
        let mut waker_slot = Some(cx.waker().clone());
        let attempt = self.with_state_effects(|state, effects| {
            self.try_write_locked(state, effects, stream, input, &mut waker_slot)
        });
        drop(waker_slot);
        finish_write_attempt(attempt)
    }

    fn try_write_locked(
        &self,
        state: &mut SessionState,
        effects: &mut DeferredSessionEffects,
        stream: StreamIdentity,
        input: &[u8],
        waker_slot: &mut Option<Waker>,
    ) -> WriteAttempt {
        let Some(stream_state) = state
            .streams
            .get_mut(&stream.id)
            .filter(|state| state.instance == stream.instance)
        else {
            return WriteAttempt::Closed;
        };
        let count = input
            .len()
            .min(frame::DATA_CHUNK_BYTES)
            .min(self.limits.max_frame_payload_bytes)
            .min(if self.carrier().uses_lanes() {
                self.limits
                    .pending_bytes_per_lane
                    .saturating_sub(frame::HEADER_BYTES + QUEUE_ITEM_COST)
            } else {
                usize::MAX
            })
            .min(stream_state.send_credit as usize);
        if count == 0 {
            install_waker(&mut stream_state.write_waker, waker_slot);
            return WriteAttempt::PendingCredit;
        }
        if !self.queue_data_locked(state, effects, stream.id, &input[..count]) {
            if let Some(stream_state) = state
                .streams
                .get_mut(&stream.id)
                .filter(|state| state.instance == stream.instance)
            {
                install_waker(&mut stream_state.write_waker, waker_slot);
            }
            return WriteAttempt::PendingBudget;
        }
        let Some(stream_state) = state
            .streams
            .get_mut(&stream.id)
            .filter(|state| state.instance == stream.instance)
        else {
            return WriteAttempt::Closed;
        };
        stream_state.send_credit -= count as u64;
        state.activity.touch_progress(Instant::now());
        WriteAttempt::Ready(count)
    }

    /// Returns the process queue-capacity notification source while the manager lives.
    pub(in crate::web) fn budget_notify(&self) -> Option<Arc<Notify>> {
        self.manager
            .upgrade()
            .map(|manager| manager.budget_notify())
    }
}

fn install_waker(slot: &mut Option<Waker>, waker_slot: &mut Option<Waker>) {
    let Some(prepared) = waker_slot.as_ref() else {
        return;
    };
    if slot
        .as_ref()
        .is_some_and(|existing| existing.will_wake(prepared))
    {
        return;
    }
    if let Some(prepared) = waker_slot.take() {
        *waker_slot = slot.replace(prepared);
    }
}

fn finish_write_attempt(attempt: WriteAttempt) -> WritePoll {
    match attempt {
        WriteAttempt::Ready(count) => WritePoll::Ready(Ok(count)),
        WriteAttempt::PendingCredit => WritePoll::PendingCredit,
        WriteAttempt::PendingBudget => WritePoll::PendingBudget,
        WriteAttempt::Closed => WritePoll::Ready(Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "WEB logical stream is closed",
        ))),
    }
}

#[cfg(test)]
mod tests;
