//! Encrypted stream wrappers using AES-CTR
//!
//! This module provides stateful async stream wrappers that handle
//! encryption/decryption with proper partial read/write handling.
//!
//! Key design principles:
//! - Explicit state machines for all async operations
//! - Never lose data on partial reads/writes
//! - Honest reporting of bytes written (AsyncWrite contract)
//! - Bounded internal buffers with backpressure
//!
//! AES-CTR is a stream cipher: the keystream position must advance exactly by the
//! number of plaintext bytes that are *accepted* (written or buffered).
//!
//! This implementation guarantees:
//! - CTR state never "drifts"
//! - never accept plaintext unless we can guarantee that all corresponding ciphertext
//!   is either written to upstream or stored in our pending buffer
//! - when upstream is pending -> ciphertext is buffered/bounded and backpressure is applied
//!

#![allow(dead_code)]
//! =======================
//! Writer state machine
//! =======================
//!
//! ┌──────────┐    write buf      ┌──────────┐
//! │   Idle   │ --------------->  │ Flushing │
//! │          │ <---------------  │          │
//! └──────────┘      drained      └──────────┘
//!      │                               │
//!      │            errors             │
//!      ▼                               ▼
//! ┌────────────────────────────────────────┐
//! │                Poisoned                │
//! └────────────────────────────────────────┘
//!
//! Backpressure
//! - pending ciphertext buffer is bounded (configurable per connection)
//! - pending is full and upstream is pending
//!   -> poll_write returns Poll::Pending
//!   -> do not accept any plaintext
//!
//! Performance
//! - fast path when pending is empty: encrypt into scratch and try upstream
//!   - if upstream Pending/partial => move remainder into pending without re-encrypting
//! - when upstream is Pending but pending still has room: accept `to_accept` bytes and
//!   encrypt+append ciphertext directly into pending (in-place encryption of appended range)

//!   Encrypted stream wrappers using AES-CTR
//!
//! This module provides stateful async stream wrappers that handle
//! encryption/decryption with proper partial read/write handling.

use bytes::{Bytes, BytesMut};
use std::io::{self, ErrorKind, Result};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::trace;

use super::state::{StreamState, YieldBuffer};
use crate::crypto::AesCtr;

// ============= Constants =============

/// Default size for pending ciphertext buffer (bounded backpressure).
/// Actual limit is supplied at runtime from configuration.
const DEFAULT_MAX_PENDING_WRITE: usize = 64 * 1024;

/// Maximum scratch capacity retained after a completed write.
const MAX_RETAINED_SCRATCH_CAPACITY: usize = 18 * 1024;

// ============= CryptoReader State =============

#[derive(Debug)]
enum CryptoReaderState {
    /// Ready to read new data
    Idle,

    /// Have decrypted data ready to yield to caller
    Yielding { buffer: YieldBuffer },

    /// Stream encountered an error and cannot be used
    Poisoned { error: Option<io::Error> },
}

impl StreamState for CryptoReaderState {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn is_poisoned(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn state_name(&self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Yielding { .. } => "Yielding",
            Self::Poisoned { .. } => "Poisoned",
        }
    }
}

// ============= CryptoReader =============

/// Reader that decrypts data using AES-CTR with proper state machine.
pub struct CryptoReader<R> {
    upstream: R,
    decryptor: AesCtr,
    state: CryptoReaderState,
}

impl<R> CryptoReader<R> {
    pub fn new(upstream: R, decryptor: AesCtr) -> Self {
        Self {
            upstream,
            decryptor,
            state: CryptoReaderState::Idle,
        }
    }

    pub fn get_ref(&self) -> &R {
        &self.upstream
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.upstream
    }

    pub fn into_inner(self) -> R {
        self.upstream
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }

    pub fn state_name(&self) -> &'static str {
        self.state.state_name()
    }

    fn poison(&mut self, error: io::Error) {
        self.state = CryptoReaderState::Poisoned { error: Some(error) };
    }

    fn take_poison_error(&mut self) -> io::Error {
        match &mut self.state {
            CryptoReaderState::Poisoned { error } => error
                .take()
                .unwrap_or_else(|| io::Error::other("stream previously poisoned")),
            _ => io::Error::other("stream not poisoned"),
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for CryptoReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();

        #[allow(clippy::never_loop)]
        loop {
            match &mut this.state {
                CryptoReaderState::Poisoned { .. } => {
                    let err = this.take_poison_error();
                    return Poll::Ready(Err(err));
                }

                CryptoReaderState::Yielding { buffer } => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }

                    let to_copy = buffer.remaining().min(buf.remaining());
                    let dst = buf.initialize_unfilled_to(to_copy);
                    let copied = buffer.copy_to(dst);
                    buf.advance(copied);

                    if buffer.is_empty() {
                        this.state = CryptoReaderState::Idle;
                    }

                    return Poll::Ready(Ok(()));
                }

                CryptoReaderState::Idle => {
                    if buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }

                    // Read directly into caller buffer, decrypt in-place for the bytes read.
                    let before = buf.filled().len();

                    match Pin::new(&mut this.upstream).poll_read(cx, buf) {
                        Poll::Pending => return Poll::Pending,

                        Poll::Ready(Err(e)) => {
                            this.poison(io::Error::new(e.kind(), e.to_string()));
                            return Poll::Ready(Err(e));
                        }

                        Poll::Ready(Ok(())) => {
                            let after = buf.filled().len();
                            let bytes_read = after - before;

                            if bytes_read == 0 {
                                // EOF
                                return Poll::Ready(Ok(()));
                            }

                            let filled = buf.filled_mut();
                            this.decryptor.apply(&mut filled[before..after]);

                            trace!(
                                bytes_read,
                                state = this.state_name(),
                                "CryptoReader decrypted chunk"
                            );

                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> CryptoReader<R> {
    /// Read and decrypt exactly n bytes.
    pub async fn read_exact_decrypt(&mut self, n: usize) -> Result<Bytes> {
        use tokio::io::AsyncReadExt;

        if self.is_poisoned() {
            return Err(self.take_poison_error());
        }

        let mut result = BytesMut::with_capacity(n);

        // Drain Yielding buffer if present (rare, kept for completeness)
        if let CryptoReaderState::Yielding { buffer } = &mut self.state {
            let to_take = buffer.remaining().min(n);
            let mut temp = vec![0u8; to_take];
            buffer.copy_to(&mut temp);
            result.extend_from_slice(&temp);

            if buffer.is_empty() {
                self.state = CryptoReaderState::Idle;
            }
        }

        while result.len() < n {
            let mut temp = vec![0u8; n - result.len()];
            let read = self.read(&mut temp).await?;

            if read == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("expected {} bytes, got {}", n, result.len()),
                ));
            }

            result.extend_from_slice(&temp[..read]);
        }

        Ok(result.freeze())
    }

    /// Read up to max_size bytes, returning decrypted bytes as Bytes.
    pub async fn read_decrypt(&mut self, max_size: usize) -> Result<Bytes> {
        use tokio::io::AsyncReadExt;

        if self.is_poisoned() {
            return Err(self.take_poison_error());
        }

        if let CryptoReaderState::Yielding { buffer } = &mut self.state {
            let to_take = buffer.remaining().min(max_size);
            let mut temp = vec![0u8; to_take];
            buffer.copy_to(&mut temp);

            if buffer.is_empty() {
                self.state = CryptoReaderState::Idle;
            }

            return Ok(Bytes::from(temp));
        }

        let mut temp = vec![0u8; max_size];
        let read = self.read(&mut temp).await?;

        if read == 0 {
            return Ok(Bytes::new());
        }

        temp.truncate(read);
        Ok(Bytes::from(temp))
    }
}

// ============= Pending Ciphertext =============

/// Pending ciphertext buffer with explicit position and strict max size.
#[derive(Debug)]
struct PendingCiphertext {
    buf: BytesMut,
    pos: usize,
    max_len: usize,
}

impl PendingCiphertext {
    fn new(max_len: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            pos: 0,
            max_len,
        }
    }

    fn pending_len(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }

    fn pending_slice(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn remaining_capacity(&self) -> usize {
        self.max_len.saturating_sub(self.pending_len())
    }

    fn compact_consumed_prefix(&mut self) {
        if self.pos == 0 {
            return;
        }

        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            return;
        }

        let _ = self.buf.split_to(self.pos);
        self.pos = 0;
    }

    fn advance(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.buf.len());

        if self.pos == self.buf.len() {
            self.compact_consumed_prefix();
            return;
        }

        // Compact when a large prefix was consumed.
        if self.pos >= 16 * 1024 {
            self.compact_consumed_prefix();
        }
    }

    /// Replace the entire pending ciphertext by moving `src` in without copying.
    fn replace_with(&mut self, src: BytesMut) {
        debug_assert!(src.len() <= self.max_len);

        self.buf = src;
        self.pos = 0;
    }

    /// Append plaintext and encrypt appended range in-place.
    fn push_encrypted(&mut self, encryptor: &mut AesCtr, plaintext: &[u8]) -> Result<()> {
        if plaintext.is_empty() {
            return Ok(());
        }

        if plaintext.len() > self.remaining_capacity() {
            return Err(io::Error::new(
                ErrorKind::WouldBlock,
                "pending ciphertext buffer is full",
            ));
        }

        // Reclaim consumed prefix when physical storage is the only limiter.
        if self.pos > 0 && self.buf.len() + plaintext.len() > self.max_len {
            self.compact_consumed_prefix();
        }

        let start = self.buf.len();
        self.buf.reserve(plaintext.len());
        self.buf.extend_from_slice(plaintext);

        encryptor.apply(&mut self.buf[start..]);

        Ok(())
    }
}

// ============= CryptoWriter State =============

#[derive(Debug)]
enum CryptoWriterState {
    /// No pending ciphertext buffered.
    Idle,

    /// There is pending ciphertext to flush.
    Flushing { pending: PendingCiphertext },

    /// Stream encountered an error and cannot be used
    Poisoned { error: Option<io::Error> },
}

impl StreamState for CryptoWriterState {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn is_poisoned(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn state_name(&self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Flushing { .. } => "Flushing",
            Self::Poisoned { .. } => "Poisoned",
        }
    }
}

// ============= CryptoWriter =============

/// Writer that encrypts data using AES-CTR with correct async semantics.
pub struct CryptoWriter<W> {
    upstream: W,
    encryptor: AesCtr,
    state: CryptoWriterState,
    scratch: BytesMut,
    max_pending_write: usize,
}

impl<W> CryptoWriter<W> {
    pub fn new(upstream: W, encryptor: AesCtr, max_pending_write: usize) -> Self {
        let max_pending = if max_pending_write == 0 {
            DEFAULT_MAX_PENDING_WRITE
        } else {
            max_pending_write
        };
        Self {
            upstream,
            encryptor,
            state: CryptoWriterState::Idle,
            scratch: BytesMut::new(),
            max_pending_write: max_pending.max(4 * 1024),
        }
    }

    pub fn get_ref(&self) -> &W {
        &self.upstream
    }

    pub fn get_mut(&mut self) -> &mut W {
        &mut self.upstream
    }

    pub fn into_inner(self) -> W {
        self.upstream
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }

    pub fn state_name(&self) -> &'static str {
        self.state.state_name()
    }

    pub fn has_pending(&self) -> bool {
        matches!(self.state, CryptoWriterState::Flushing { .. })
    }

    pub fn pending_len(&self) -> usize {
        match &self.state {
            CryptoWriterState::Flushing { pending } => pending.pending_len(),
            _ => 0,
        }
    }

    pub fn has_retained_buffers(&self) -> bool {
        self.scratch.capacity() > 0
    }

    pub fn reclaim_idle_buffers(&mut self) {
        if matches!(self.state, CryptoWriterState::Idle) && self.scratch.capacity() > 0 {
            self.scratch = BytesMut::new();
        }
    }

    fn poison(&mut self, error: io::Error) {
        self.scratch = BytesMut::new();
        self.state = CryptoWriterState::Poisoned { error: Some(error) };
    }

    fn take_poison_error(&mut self) -> io::Error {
        match &mut self.state {
            CryptoWriterState::Poisoned { error } => error
                .take()
                .unwrap_or_else(|| io::Error::other("stream previously poisoned")),
            _ => io::Error::other("stream not poisoned"),
        }
    }

    /// Ensure we are in Flushing state and return mutable pending buffer.
    fn ensure_pending(state: &mut CryptoWriterState, max_pending: usize) -> &mut PendingCiphertext {
        if matches!(state, CryptoWriterState::Idle) {
            *state = CryptoWriterState::Flushing {
                pending: PendingCiphertext::new(max_pending),
            };
        }

        match state {
            CryptoWriterState::Flushing { pending } => pending,
            _ => unreachable!("ensure_pending guarantees Flushing state"),
        }
    }

    /// Select how many plaintext bytes can be accepted in buffering path
    fn select_to_accept_for_buffering(
        state: &CryptoWriterState,
        buf_len: usize,
        max_pending: usize,
    ) -> usize {
        if buf_len == 0 {
            return 0;
        }

        match state {
            CryptoWriterState::Flushing { pending } => buf_len.min(pending.remaining_capacity()),
            CryptoWriterState::Idle => buf_len.min(max_pending),
            CryptoWriterState::Poisoned { .. } => 0,
        }
    }

    /// Encrypt plaintext into scratch (CTR advances by plaintext.len()).
    fn encrypt_into_scratch(encryptor: &mut AesCtr, scratch: &mut BytesMut, plaintext: &[u8]) {
        scratch.clear();
        scratch.reserve(plaintext.len());
        scratch.extend_from_slice(plaintext);
        encryptor.apply(&mut scratch[..]);
    }

    /// Clear reusable scratch while releasing allocations inflated by large writes.
    fn recycle_scratch(scratch: &mut BytesMut) {
        if scratch.capacity() > MAX_RETAINED_SCRATCH_CAPACITY {
            *scratch = BytesMut::new();
        } else {
            scratch.clear();
        }
    }
}

impl<W: AsyncWrite + Unpin> CryptoWriter<W> {
    /// Flush as much pending ciphertext as possible
    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        loop {
            match &mut self.state {
                CryptoWriterState::Poisoned { .. } => {
                    let err = self.take_poison_error();
                    return Poll::Ready(Err(err));
                }

                CryptoWriterState::Idle => return Poll::Ready(Ok(())),

                CryptoWriterState::Flushing { pending } => {
                    if pending.is_empty() {
                        self.state = CryptoWriterState::Idle;
                        return Poll::Ready(Ok(()));
                    }

                    let data = pending.pending_slice();

                    match Pin::new(&mut self.upstream).poll_write(cx, data) {
                        Poll::Pending => {
                            trace!(
                                pending_len = pending.pending_len(),
                                pending_cap = pending.remaining_capacity(),
                                "CryptoWriter: upstream Pending while flushing pending ciphertext"
                            );
                            return Poll::Pending;
                        }

                        Poll::Ready(Err(e)) => {
                            self.poison(io::Error::new(e.kind(), e.to_string()));
                            return Poll::Ready(Err(e));
                        }

                        Poll::Ready(Ok(0)) => {
                            let err = io::Error::new(
                                ErrorKind::WriteZero,
                                "upstream returned 0 bytes written",
                            );
                            self.poison(io::Error::new(err.kind(), err.to_string()));
                            return Poll::Ready(Err(err));
                        }

                        Poll::Ready(Ok(n)) => {
                            pending.advance(n);
                            continue;
                        }
                    }
                }
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CryptoWriter<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let this = self.get_mut();

        // Poisoned?
        if matches!(this.state, CryptoWriterState::Poisoned { .. }) {
            let err = this.take_poison_error();
            return Poll::Ready(Err(err));
        }

        // Empty write is always OK
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // 1) If we have pending ciphertext, prioritize flushing it
        if matches!(this.state, CryptoWriterState::Flushing { .. }) {
            match this.poll_flush_pending(cx) {
                Poll::Ready(Ok(())) => {
                    // pending drained -> proceed
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Upstream blocked. Apply ideal backpressure
                    let to_accept = Self::select_to_accept_for_buffering(
                        &this.state,
                        buf.len(),
                        this.max_pending_write,
                    );

                    if to_accept == 0 {
                        trace!(
                            buf_len = buf.len(),
                            pending_len = this.pending_len(),
                            "CryptoWriter backpressure: pending full and upstream Pending -> Pending"
                        );
                        return Poll::Pending;
                    }

                    let plaintext = &buf[..to_accept];

                    // Disjoint borrows
                    let encryptor = &mut this.encryptor;
                    let pending = Self::ensure_pending(&mut this.state, this.max_pending_write);

                    if let Err(e) = pending.push_encrypted(encryptor, plaintext) {
                        if e.kind() == ErrorKind::WouldBlock {
                            return Poll::Pending;
                        }
                        return Poll::Ready(Err(e));
                    }

                    return Poll::Ready(Ok(to_accept));
                }
            }
        }

        // 2) Fast path: pending empty -> write-through
        debug_assert!(matches!(this.state, CryptoWriterState::Idle));

        let to_accept = buf.len().min(this.max_pending_write);
        let plaintext = &buf[..to_accept];

        Self::encrypt_into_scratch(&mut this.encryptor, &mut this.scratch, plaintext);

        // Drain scratch across multiple upstream writes (e.g., DRS-sized TLS records)
        // so writable sockets never stall remaining records until the next poll/flush.
        let mut written = 0;
        while written < this.scratch.len() {
            match Pin::new(&mut this.upstream).poll_write(cx, &this.scratch[written..]) {
                Poll::Pending => {
                    // Upstream blocked: buffer remaining ciphertext for accepted bytes.
                    let mut remainder = std::mem::take(&mut this.scratch);
                    if written > 0 {
                        let _ = remainder.split_to(written);
                    }

                    let pending = Self::ensure_pending(&mut this.state, this.max_pending_write);
                    pending.replace_with(remainder);

                    return Poll::Ready(Ok(to_accept));
                }

                Poll::Ready(Err(e)) => {
                    this.poison(io::Error::new(e.kind(), e.to_string()));
                    return Poll::Ready(Err(e));
                }

                Poll::Ready(Ok(0)) => {
                    let err =
                        io::Error::new(ErrorKind::WriteZero, "upstream returned 0 bytes written");
                    this.poison(io::Error::new(err.kind(), err.to_string()));
                    return Poll::Ready(Err(err));
                }

                Poll::Ready(Ok(n)) => {
                    written = written.saturating_add(n).min(this.scratch.len());
                }
            }
        }

        Self::recycle_scratch(&mut this.scratch);
        Poll::Ready(Ok(to_accept))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();

        if matches!(this.state, CryptoWriterState::Poisoned { .. }) {
            let err = this.take_poison_error();
            return Poll::Ready(Err(err));
        }

        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }

        Pin::new(&mut this.upstream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();

        if matches!(this.state, CryptoWriterState::Poisoned { .. }) {
            let err = this.take_poison_error();
            return Poll::Ready(Err(err));
        }

        match this.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        }

        Pin::new(&mut this.upstream).poll_shutdown(cx)
    }
}

impl<W: AsyncWrite + Unpin> CryptoWriter<W> {
    /// Encrypt `buf` in place and write all bytes to the upstream writer without
    /// copying through `self.scratch`.
    ///
    /// Cancelling the returned future after encryption begins poisons the writer
    /// so subsequent writes cannot desynchronize the AES-CTR keystream.
    pub async fn write_all_in_place(&mut self, buf: &mut [u8]) -> Result<()> {
        if matches!(self.state, CryptoWriterState::Poisoned { .. }) {
            return Err(self.take_poison_error());
        }

        if buf.is_empty() {
            return Ok(());
        }

        // Preserve strict ciphertext ordering if a prior AsyncWrite left pending bytes.
        std::future::poll_fn(|cx| self.poll_flush_pending(cx)).await?;

        self.encryptor.apply(buf);

        struct CancelPoisonGuard<'a, W> {
            writer: &'a mut CryptoWriter<W>,
            armed: bool,
        }

        impl<W> Drop for CancelPoisonGuard<'_, W> {
            fn drop(&mut self) {
                if self.armed {
                    self.writer.poison(io::Error::new(
                        ErrorKind::Interrupted,
                        "in-place encrypted write cancelled before completion",
                    ));
                }
            }
        }

        let mut guard = CancelPoisonGuard {
            writer: self,
            armed: true,
        };
        let mut written = 0usize;

        std::future::poll_fn(|cx| {
            while written < buf.len() {
                match Pin::new(&mut guard.writer.upstream).poll_write(cx, &buf[written..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        guard.writer.poison(io::Error::new(e.kind(), e.to_string()));
                        guard.armed = false;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        let err = io::Error::new(
                            ErrorKind::WriteZero,
                            "upstream returned 0 bytes written",
                        );
                        guard
                            .writer
                            .poison(io::Error::new(err.kind(), err.to_string()));
                        guard.armed = false;
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Ok(n)) => {
                        written = written.saturating_add(n).min(buf.len());
                    }
                }
            }

            guard.armed = false;
            Poll::Ready(Ok(()))
        })
        .await
    }
}

// ============= PassthroughStream =============

/// Passthrough stream for fast mode - no encryption/decryption
pub struct PassthroughStream<S> {
    inner: S,
}

impl<S> PassthroughStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PassthroughStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PassthroughStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_ctr() -> AesCtr {
        AesCtr::new(&[0x11; 32], 0x0102_0304_0506_0708_1112_1314_1516_1718)
    }

    #[test]
    fn pending_capacity_reclaims_after_partial_advance_without_compaction_threshold() {
        let mut pending = PendingCiphertext::new(1024);
        let mut ctr = test_ctr();
        let payload = vec![0x41; 900];
        pending.push_encrypted(&mut ctr, &payload).unwrap();

        // Keep position below compaction threshold to validate logical-capacity accounting.
        pending.advance(800);
        assert_eq!(pending.pending_len(), 100);
        assert_eq!(pending.remaining_capacity(), 924);
    }

    #[test]
    fn push_encrypted_respects_pending_limit() {
        let mut pending = PendingCiphertext::new(64);
        let mut ctr = test_ctr();

        pending.push_encrypted(&mut ctr, &[0x10; 64]).unwrap();
        let err = pending.push_encrypted(&mut ctr, &[0x20]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn push_encrypted_compacts_prefix_when_physical_buffer_would_overflow() {
        let mut pending = PendingCiphertext::new(64);
        let mut ctr = test_ctr();

        pending.push_encrypted(&mut ctr, &[0x22; 60]).unwrap();
        pending.advance(30);
        pending.push_encrypted(&mut ctr, &[0x33; 30]).unwrap();

        assert_eq!(pending.pending_len(), 60);
        assert!(pending.buf.len() <= 64);
    }

    #[test]
    fn pending_ciphertext_preserves_stream_order_across_drain_and_append() {
        let mut pending = PendingCiphertext::new(128);
        let mut ctr = test_ctr();

        let first = vec![0xA1; 80];
        let second = vec![0xB2; 40];

        pending.push_encrypted(&mut ctr, &first).unwrap();
        pending.advance(50);
        pending.push_encrypted(&mut ctr, &second).unwrap();

        let mut baseline_ctr = test_ctr();
        let mut baseline_plain = Vec::with_capacity(first.len() + second.len());
        baseline_plain.extend_from_slice(&first);
        baseline_plain.extend_from_slice(&second);
        baseline_ctr.apply(&mut baseline_plain);

        let expected = &baseline_plain[50..];
        assert_eq!(pending.pending_slice(), expected);
    }

    #[tokio::test]
    async fn crypto_writer_over_fake_tls_emits_phase1_drs_records_without_flush_stall() {
        use crate::protocol::constants::{TLS_RECORD_APPLICATION, TLS_VERSION};
        use crate::stream::FakeTlsWriter;
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let (client, mut peer) = duplex(64 * 1024);
        let mut writer = CryptoWriter::new(FakeTlsWriter::new(client), test_ctr(), 64 * 1024);

        let payload: Vec<u8> = (0usize..8192)
            .map(|i| (i.wrapping_mul(31) % 256) as u8)
            .collect();

        // Single write() without flush() must emit all Phase-1 DRS records immediately.
        let accepted = writer.write(&payload).await.unwrap();
        assert_eq!(accepted, payload.len());
        assert!(!writer.has_pending());
        assert!(!writer.get_ref().has_pending());

        let mut ciphertext = Vec::with_capacity(payload.len());
        let mut record_lengths = Vec::new();
        while ciphertext.len() < payload.len() {
            let mut header = [0u8; 5];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], TLS_RECORD_APPLICATION);
            assert_eq!(&header[1..3], &TLS_VERSION);

            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut body = vec![0u8; len];
            peer.read_exact(&mut body).await.unwrap();
            record_lengths.push(len);
            ciphertext.extend_from_slice(&body);
        }

        // 8192 / 1400 > 5 -> must produce at least 6 Phase-1 DRS records.
        assert!(
            record_lengths.len() >= 6,
            "expected multiple Phase-1 DRS records, got {:?}",
            record_lengths
        );
        for &len in &record_lengths[..record_lengths.len() - 1] {
            assert!(
                (1200..=1400).contains(&len),
                "non-final Phase-1 DRS record out of range: {len}"
            );
        }
        let last = *record_lengths.last().unwrap();
        assert!(
            (1..=1400).contains(&last),
            "final record out of range: {last}"
        );

        let mut decryptor = test_ctr();
        decryptor.apply(&mut ciphertext);
        assert_eq!(ciphertext, payload);
    }

    struct BudgetSink {
        bytes: Vec<u8>,
        allowance: usize,
        max_write: usize,
    }

    impl AsyncWrite for BudgetSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize>> {
            if self.allowance == 0 {
                return Poll::Pending;
            }
            let n = buf.len().min(self.allowance).min(self.max_write);
            self.bytes.extend_from_slice(&buf[..n]);
            self.allowance -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn crypto_writer_over_fake_tls_partial_pending_backpressure_preserves_order() {
        use crate::protocol::constants::{TLS_RECORD_APPLICATION, TLS_VERSION};
        use crate::stream::FakeTlsWriter;
        use std::task::Waker;

        let sink = BudgetSink {
            bytes: Vec::new(),
            allowance: 1000,
            max_write: 300,
        };
        let mut writer = CryptoWriter::new(FakeTlsWriter::new(sink), test_ctr(), 64 * 1024);
        let mut cx = Context::from_waker(Waker::noop());

        let first: Vec<u8> = (0usize..8192)
            .map(|i| (i.wrapping_mul(17) % 251) as u8)
            .collect();
        let second: Vec<u8> = (0usize..4096)
            .map(|i| (i.wrapping_mul(29) % 241) as u8)
            .collect();

        // First write drains part of the first DRS record and stalls on Pending.
        let r1 = Pin::new(&mut writer).poll_write(&mut cx, &first);
        assert!(matches!(r1, Poll::Ready(Ok(n)) if n == first.len()));
        assert!(writer.has_pending());
        assert!(writer.get_ref().has_pending());
        assert_eq!(writer.get_ref().get_ref().bytes.len(), 1000);

        // Second write while upstream is Pending buffers into CryptoWriter's pending queue.
        let r2 = Pin::new(&mut writer).poll_write(&mut cx, &second);
        assert!(matches!(r2, Poll::Ready(Ok(n)) if n == second.len()));
        assert!(writer.has_pending());

        // Partial budget release advances more records then blocks again.
        writer.get_mut().get_mut().allowance = 2500;
        writer.get_mut().get_mut().max_write = 400;
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        assert_eq!(writer.get_ref().get_ref().bytes.len(), 3500);

        // Full release drains everything cleanly.
        writer.get_mut().get_mut().allowance = usize::MAX;
        writer.get_mut().get_mut().max_write = 700;
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!writer.has_pending());
        assert!(!writer.get_ref().has_pending());

        // Parse TLS wire bytes and verify exact plaintext round-trip.
        let wire = &writer.get_ref().get_ref().bytes;
        let mut offset = 0;
        let mut ciphertext = Vec::new();
        while offset < wire.len() {
            assert!(wire.len() - offset >= 5, "truncated TLS header");
            assert_eq!(wire[offset], TLS_RECORD_APPLICATION);
            assert_eq!(&wire[offset + 1..offset + 3], &TLS_VERSION);
            let len = u16::from_be_bytes([wire[offset + 3], wire[offset + 4]]) as usize;
            assert!(
                (1..=1400).contains(&len),
                "unexpected Phase-1 record len: {len}"
            );
            assert!(wire.len() - offset - 5 >= len, "truncated TLS body");
            ciphertext.extend_from_slice(&wire[offset + 5..offset + 5 + len]);
            offset += 5 + len;
        }

        let mut decryptor = test_ctr();
        decryptor.apply(&mut ciphertext);

        let mut expected = Vec::with_capacity(first.len() + second.len());
        expected.extend_from_slice(&first);
        expected.extend_from_slice(&second);
        assert_eq!(ciphertext, expected);
    }

    struct PartialThenZeroWriter {
        first_chunk: Option<usize>,
    }

    impl AsyncWrite for PartialThenZeroWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize>> {
            if let Some(limit) = self.first_chunk.take() {
                Poll::Ready(Ok(buf.len().min(limit)))
            } else {
                Poll::Ready(Ok(0))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn crypto_writer_poisons_on_write_zero_after_partial_progress() {
        use tokio::io::AsyncWriteExt;

        let upstream = PartialThenZeroWriter {
            first_chunk: Some(1000),
        };
        let mut writer = CryptoWriter::new(upstream, test_ctr(), 64 * 1024);

        let err = writer.write(&vec![0x55; 4096]).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
        assert!(writer.is_poisoned());
    }

    #[test]
    fn crypto_writer_reclaim_idle_buffers_frees_idle_scratch_and_preserves_flushing_pending() {
        use std::task::Waker;

        let sink = BudgetSink {
            bytes: Vec::new(),
            allowance: usize::MAX,
            max_write: usize::MAX,
        };
        let mut writer = CryptoWriter::new(sink, test_ctr(), 64 * 1024);
        let mut cx = Context::from_waker(Waker::noop());

        let first = vec![0x3Au8; 1024];
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &first),
            Poll::Ready(Ok(1024))
        ));
        assert!(!writer.has_pending());
        assert!(writer.has_retained_buffers());

        // In Idle state, reclaim_idle_buffers releases scratch capacity down to 0.
        writer.reclaim_idle_buffers();
        assert!(!writer.has_retained_buffers());
        assert_eq!(writer.scratch.capacity(), 0);

        // Next write partially stalls -> enters Flushing state.
        writer.get_mut().allowance = 100;
        writer.get_mut().max_write = 100;
        let second = vec![0x7Cu8; 1024];
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &second),
            Poll::Ready(Ok(1024))
        ));
        assert!(writer.has_pending());
        assert_eq!(writer.pending_len(), 924);

        // Calling reclaim_idle_buffers while Flushing must not drop or corrupt pending ciphertext.
        writer.reclaim_idle_buffers();
        assert!(writer.has_pending());
        assert_eq!(writer.pending_len(), 924);

        writer.get_mut().allowance = usize::MAX;
        writer.get_mut().max_write = usize::MAX;
        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!writer.has_pending());

        let mut decrypted = writer.get_ref().bytes.clone();
        let mut decryptor = test_ctr();
        decryptor.apply(&mut decrypted);

        let mut expected = Vec::with_capacity(first.len() + second.len());
        expected.extend_from_slice(&first);
        expected.extend_from_slice(&second);
        assert_eq!(decrypted, expected);
    }

    #[tokio::test]
    async fn write_all_in_place_matches_write_all_with_zero_scratch() {
        struct ChunkedSink {
            bytes: Vec<u8>,
            max_chunk: usize,
            allowance: usize,
        }

        impl AsyncWrite for ChunkedSink {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize>> {
                let this = self.get_mut();
                if this.allowance == 0 {
                    return Poll::Pending;
                }
                let n = buf.len().min(this.max_chunk).min(this.allowance);
                this.bytes.extend_from_slice(&buf[..n]);
                this.allowance -= n;
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut writer = CryptoWriter::new(
            ChunkedSink {
                bytes: Vec::new(),
                max_chunk: 17,
                allowance: usize::MAX,
            },
            test_ctr(),
            64 * 1024,
        );
        let mut part1 = b"hello-in-place-first-frame-".to_vec();
        let mut part2 = vec![0x5Au8; 1024];
        let mut expected = Vec::new();
        expected.extend_from_slice(&part1);
        expected.extend_from_slice(&part2);

        writer.write_all_in_place(&mut part1).await.unwrap();
        writer.write_all_in_place(&mut part2).await.unwrap();
        assert_eq!(
            writer.scratch.capacity(),
            0,
            "write_all_in_place must not allocate CryptoWriter.scratch"
        );
        assert!(!writer.has_pending());

        let mut decrypted = writer.get_ref().bytes.clone();
        test_ctr().apply(&mut decrypted);
        assert_eq!(decrypted, expected);

        // Verify ordering when preceded by pending AsyncWrite ciphertext.
        let mut writer2 = CryptoWriter::new(
            ChunkedSink {
                bytes: Vec::new(),
                max_chunk: 64,
                allowance: 8,
            },
            test_ctr(),
            64 * 1024,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let queued = b"pending-prefix-1234567890";
        assert!(matches!(
            Pin::new(&mut writer2).poll_write(&mut cx, queued),
            Poll::Ready(Ok(n)) if n == queued.len()
        ));
        assert!(writer2.has_pending());

        writer2.get_mut().allowance = usize::MAX;
        let mut tail = b"-followed-by-in-place".to_vec();
        writer2.write_all_in_place(&mut tail).await.unwrap();

        let mut decrypted2 = writer2.get_ref().bytes.clone();
        test_ctr().apply(&mut decrypted2);
        let mut expected2 = queued.to_vec();
        expected2.extend_from_slice(b"-followed-by-in-place");
        assert_eq!(decrypted2, expected2);
    }

    #[test]
    fn write_all_in_place_cancel_poisons_writer() {
        struct PendingAfterFirst {
            written: usize,
        }

        impl AsyncWrite for PendingAfterFirst {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize>> {
                let this = self.get_mut();
                if this.written == 0 {
                    let n = buf.len().min(4);
                    this.written += n;
                    Poll::Ready(Ok(n))
                } else {
                    Poll::Pending
                }
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut writer = CryptoWriter::new(PendingAfterFirst { written: 0 }, test_ctr(), 64 * 1024);
        let mut payload = vec![0xAAu8; 32];
        let mut cx = Context::from_waker(std::task::Waker::noop());

        {
            let mut fut = Box::pin(writer.write_all_in_place(&mut payload));
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }

        assert!(writer.is_poisoned());
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"next"),
            Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted
        ));
    }

    #[test]
    fn crypto_writer_poll_shutdown_flushes_pending_and_preserves_poisoned() {
        use std::task::Waker;

        struct ShutdownBackpressureSink {
            bytes: Vec<u8>,
            allowance: usize,
            fail_write: bool,
            shutdown_called: bool,
        }

        impl AsyncWrite for ShutdownBackpressureSink {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<Result<usize>> {
                let this = self.get_mut();
                if this.fail_write {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::BrokenPipe,
                        "simulated write error",
                    )));
                }
                if this.allowance == 0 {
                    return Poll::Pending;
                }
                let n = buf.len().min(this.allowance);
                this.bytes.extend_from_slice(&buf[..n]);
                this.allowance -= n;
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
                self.get_mut().shutdown_called = true;
                Poll::Ready(Ok(()))
            }
        }

        let mut cx = Context::from_waker(Waker::noop());
        let payload = b"flush-pending-ciphertext-before-shutdown";

        // 1. Backpressure during shutdown flushes pending ciphertext before upstream shutdown.
        let mut writer = CryptoWriter::new(
            ShutdownBackpressureSink {
                bytes: Vec::new(),
                allowance: 8,
                fail_write: false,
                shutdown_called: false,
            },
            test_ctr(),
            64 * 1024,
        );
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, payload),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        assert!(writer.has_pending());

        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Pending
        ));
        assert!(writer.has_pending());
        assert!(!writer.get_ref().shutdown_called);

        writer.get_mut().allowance = usize::MAX;
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!writer.has_pending());
        assert!(writer.get_ref().shutdown_called);

        let mut decrypted = writer.get_ref().bytes.clone();
        test_ctr().apply(&mut decrypted);
        assert_eq!(decrypted, payload);

        // 2. Write error during shutdown poisons writer and preserves Poisoned state.
        let mut err_writer = CryptoWriter::new(
            ShutdownBackpressureSink {
                bytes: Vec::new(),
                allowance: 8,
                fail_write: false,
                shutdown_called: false,
            },
            test_ctr(),
            64 * 1024,
        );
        assert!(matches!(
            Pin::new(&mut err_writer).poll_write(&mut cx, payload),
            Poll::Ready(Ok(n)) if n == payload.len()
        ));
        err_writer.get_mut().fail_write = true;
        assert!(matches!(
            Pin::new(&mut err_writer).poll_shutdown(&mut cx),
            Poll::Ready(Err(e)) if e.kind() == ErrorKind::BrokenPipe
        ));
        assert!(err_writer.is_poisoned());
        assert!(!err_writer.get_ref().shutdown_called);

        assert!(matches!(
            Pin::new(&mut err_writer).poll_shutdown(&mut cx),
            Poll::Ready(Err(_))
        ));
        assert!(err_writer.is_poisoned());
        assert!(!err_writer.get_ref().shutdown_called);
    }
}
