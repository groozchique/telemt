//! Fake TLS 1.3 stream wrappers
//!
//! This module provides stateful async stream wrappers that handle TLS record
//! framing with proper partial read/write handling.
//!
//! These are "fake" TLS streams:
//! - We wrap raw bytes into syntactically valid TLS 1.3 records (Application Data).
//! - We DO NOT perform real TLS handshake/encryption.
//! - Real crypto for MTProto is handled by the crypto layer underneath.
//!
//! Why do we need this?
//! Telegram MTProto proxy "FakeTLS" mode uses a TLS-looking outer layer for
//! domain fronting / traffic camouflage. iOS Telegram clients are known to
//! produce slightly different TLS record sizing patterns than Android/Desktop,
//! including records that exceed MAX_TLS_PLAINTEXT_SIZE payload bytes by a small overhead.
//!
//! Key design principles:
//! - Explicit state machines for all async operations
//! - Never lose data on partial reads
//! - Atomic TLS record formation for writes

#![allow(dead_code)]
//! - Proper handling of all TLS record types
//!
//! Important nuance (Telegram FakeTLS):
//! - The TLS spec limits "plaintext fragments" to MAX_TLS_PLAINTEXT_SIZE bytes.
//! - However, the on-the-wire record length can exceed MAX_TLS_PLAINTEXT_SIZE because TLS 1.3
//!   uses AEAD and can include tag/overhead/padding.
//! - Telegram FakeTLS clients (notably iOS) may send Application Data records
//!   with length up to MAX_TLS_CIPHERTEXT_SIZE bytes (RFC 8446 §5.2).
//!
//! If you reject those (e.g. validate length <= MAX_TLS_PLAINTEXT_SIZE), you will see errors like:
//!   "TLS record too large: 16408 bytes"
//! and uploads from iOS will break (media/file sending), while small traffic
//! may still work.

use bytes::{Bytes, BytesMut};
use rand::RngExt;
use std::io::{self, Error, ErrorKind, Result};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::state::{HeaderBuffer, StreamState, YieldBuffer};
use crate::protocol::constants::{
    MAX_TLS_CIPHERTEXT_SIZE, MAX_TLS_PLAINTEXT_SIZE, TLS_RECORD_ALERT, TLS_RECORD_APPLICATION,
    TLS_RECORD_CHANGE_CIPHER, TLS_RECORD_HANDSHAKE, TLS_VERSION,
};

// ============= Constants =============

/// TLS record header size (type + version + length)
const TLS_HEADER_SIZE: usize = 5;

/// Maximum TLS fragment size we emit for Application Data.
/// Real TLS 1.3 allows up to 16384 + 256 bytes of ciphertext (incl. tag).
const MAX_TLS_PAYLOAD: usize = MAX_TLS_CIPHERTEXT_SIZE;

/// Maximum pending write buffer for one record remainder.
/// Note: we never queue unlimited amount of data here; state holds at most one record.
const MAX_PENDING_WRITE: usize = 64 * 1024;

/// Maximum record buffer capacity retained between writes for non-vectored sinks.
const MAX_RETAINED_RECORD_CAPACITY: usize = 4 * 1024;

// Dynamic Record Sizing (DRS) parameters matching teleproxy slow-start -> accel -> max ramp.
const DRS_PHASE1_END: u32 = 40;
const DRS_PHASE2_END: u32 = 60;
const DRS_SIZE_START: usize = 1450;
const DRS_SIZE_ACCEL: usize = 4096;
const DRS_SIZE_MAX: usize = 16144;
const DRS_NOISE_OFFSET: usize = 100;
const DRS_MIN_RECORD_SIZE: usize = 64;
const DRS_RESET_AFTER: Duration = Duration::from_secs(1);
const DRS_FALLBACK_SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// Inline per-connection Dynamic Record Sizing state (zero allocations, zero locks).
#[derive(Debug, Clone, Copy)]
struct DrsState {
    record_index: u32,
    last_record_at: Option<Instant>,
    rng_state: u64,
}

impl DrsState {
    fn new() -> Self {
        Self::with_seed(rand::rng().random::<u64>())
    }

    fn with_seed(seed: u64) -> Self {
        Self {
            record_index: 0,
            last_record_at: None,
            rng_state: if seed == 0 { DRS_FALLBACK_SEED } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_max_record_size(&mut self, now: Instant) -> usize {
        if self
            .last_record_at
            .is_some_and(|last| now.saturating_duration_since(last) > DRS_RESET_AFTER)
        {
            self.record_index = 0;
        }

        let base = if self.record_index < DRS_PHASE1_END {
            DRS_SIZE_START
        } else if self.record_index < DRS_PHASE2_END {
            DRS_SIZE_ACCEL
        } else {
            DRS_SIZE_MAX
        };

        let noise_span = (2 * DRS_NOISE_OFFSET + 1) as u64;
        let noise = (self.next_u64() % noise_span) as usize;
        let sized = base
            .saturating_add(noise)
            .saturating_sub(DRS_NOISE_OFFSET)
            .clamp(DRS_MIN_RECORD_SIZE, MAX_TLS_PAYLOAD);

        self.record_index = self.record_index.saturating_add(1);
        self.last_record_at = Some(now);
        sized
    }
}

// ============= TLS Record Types =============

/// Parsed TLS record header (5 bytes)
#[derive(Debug, Clone, Copy)]
struct TlsRecordHeader {
    /// Record type (0x17 = Application Data, 0x14 = Change Cipher, etc.)
    record_type: u8,
    /// TLS version bytes
    version: [u8; 2],
    /// Payload length
    length: u16,
}

impl TlsRecordHeader {
    /// Parse header from exactly 5 bytes.
    ///
    /// This currently never returns None, but is kept as Option to allow future
    /// stricter parsing rules without changing callers.
    fn parse(header: &[u8; 5]) -> Option<Self> {
        let record_type = header[0];
        let version = [header[1], header[2]];
        let length = u16::from_be_bytes([header[3], header[4]]);
        Some(Self {
            record_type,
            version,
            length,
        })
    }

    /// Validate the header.
    ///
    /// Nuances:
    /// - We accept TLS 1.0 header version for ClientHello-like records (0x03 0x01),
    ///   and TLS 1.2/1.3 style version bytes for the rest (we use TLS_VERSION = 0x03 0x03).
    /// - For Application Data, Telegram FakeTLS may send payload length up to
    ///   MAX_TLS_CIPHERTEXT_SIZE (16384 + 256).
    /// - For other record types we keep stricter bounds to avoid memory abuse.
    fn validate(&self) -> Result<()> {
        // Version precheck: only 0x0301 and 0x0303 are recognized at all.
        if self.version != [0x03, 0x01] && self.version != TLS_VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("Invalid TLS version: {:02x?}", self.version),
            ));
        }

        // Narrow FakeTLS wire profile: TLS 1.0 compatibility header is allowed
        // only on Handshake records (ClientHello compatibility quirk).
        if self.record_type != TLS_RECORD_HANDSHAKE && self.version != TLS_VERSION {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "invalid TLS version for record type 0x{:02x}: {:02x?}",
                    self.record_type, self.version
                ),
            ));
        }

        let len = self.length as usize;

        // Length checks depend on record type.
        // Telegram FakeTLS: ApplicationData may use ciphertext envelope limit,
        // while control records stay structurally strict to reduce probe surface.
        match self.record_type {
            TLS_RECORD_APPLICATION => {
                if len == 0 || len > MAX_TLS_CIPHERTEXT_SIZE {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "invalid TLS application data length: {} (min 1, max {})",
                            len, MAX_TLS_CIPHERTEXT_SIZE
                        ),
                    ));
                }
            }

            TLS_RECORD_CHANGE_CIPHER => {
                if len != 1 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("invalid TLS ChangeCipherSpec length: {} (expected 1)", len),
                    ));
                }
            }

            TLS_RECORD_ALERT => {
                if len != 2 {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("invalid TLS alert length: {} (expected 2)", len),
                    ));
                }
            }

            TLS_RECORD_HANDSHAKE => {
                if !(4..=MAX_TLS_PLAINTEXT_SIZE).contains(&len) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "invalid TLS handshake length: {} (min 4, max {})",
                            len, MAX_TLS_PLAINTEXT_SIZE
                        ),
                    ));
                }
            }

            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("unknown TLS record type: 0x{:02x}", self.record_type),
                ));
            }
        }

        Ok(())
    }

    /// Build header bytes
    fn to_bytes(self) -> [u8; 5] {
        [
            self.record_type,
            self.version[0],
            self.version[1],
            (self.length >> 8) as u8,
            self.length as u8,
        ]
    }
}

// ============= FakeTlsReader State =============

/// State machine states for FakeTlsReader
#[derive(Debug)]
enum TlsReaderState {
    /// Ready to read a new TLS record
    Idle,

    /// Reading the 5-byte TLS record header
    ReadingHeader {
        /// Header buffer (5 bytes)
        header: HeaderBuffer<TLS_HEADER_SIZE>,
    },

    /// Streaming TLS Application Data payload directly into caller's ReadBuf
    StreamingAppData { remaining: usize },

    /// Draining a control record body (ChangeCipherSpec or Alert) into a stack buffer
    SkippingControl { record_type: u8, remaining: usize },

    /// Have buffered data ready to yield to caller (e.g. coalesced handshake tail)
    Yielding { buffer: YieldBuffer },

    /// Stream encountered an error and cannot be used
    Poisoned { error: Option<io::Error> },
}

impl StreamState for TlsReaderState {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn is_poisoned(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn state_name(&self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::ReadingHeader { .. } => "ReadingHeader",
            Self::StreamingAppData { .. } => "StreamingAppData",
            Self::SkippingControl { .. } => "SkippingControl",
            Self::Yielding { .. } => "Yielding",
            Self::Poisoned { .. } => "Poisoned",
        }
    }
}

// ============= FakeTlsReader =============

/// Reader that unwraps TLS records (FakeTLS).
///
/// This wrapper is responsible ONLY for TLS record framing and skipping
/// non-data records (like CCS). It does not decrypt TLS: payload bytes are passed
/// directly into the caller's `ReadBuf` with zero per-record heap allocations.
///
/// State machine overview:
///
/// ┌──────────┐                    ┌───────────────┐
/// │   Idle   │ -----------------> │ ReadingHeader │
/// └──────────┘                    └───────┬───────┘
///      ▲                                  │
///      │                           header complete
///      │                          ┌───────┴───────┐
///      │                          ▼               ▼
///      │                ┌──────────────────┐ ┌──────────────────┐
///      │ <─ remaining=0 │ StreamingAppData │ │ SkippingControl  │
///      │                └──────────────────┘ │   (CCS / Alert)  │
///      │ <─────────────── CCS skipped ────── └──────────────────┘
///      │
///      │    errors / any state
///      ▼
/// ┌───────────────────────────────────────────────┐
/// │                    Poisoned                   │
/// └───────────────────────────────────────────────┘
///
/// NOTE: We must correctly handle partial reads from upstream:
/// - do not assume header arrives in one poll
/// - do not assume body arrives in one poll
/// - never lose already-read bytes
pub struct FakeTlsReader<R> {
    upstream: R,
    state: TlsReaderState,
}

impl<R> FakeTlsReader<R> {
    pub fn new(upstream: R) -> Self {
        Self {
            upstream,
            state: TlsReaderState::Idle,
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

    pub fn into_inner_with_pending_plaintext(mut self) -> (R, Vec<u8>) {
        let pending = match std::mem::replace(&mut self.state, TlsReaderState::Idle) {
            TlsReaderState::Yielding { buffer } => buffer.as_slice().to_vec(),
            _ => Vec::new(),
        };
        (self.upstream, pending)
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.is_poisoned()
    }
    pub fn state_name(&self) -> &'static str {
        self.state.state_name()
    }

    fn poison(&mut self, error: io::Error) {
        self.state = TlsReaderState::Poisoned { error: Some(error) };
    }

    fn take_poison_error(&mut self) -> io::Error {
        match &mut self.state {
            TlsReaderState::Poisoned { error } => error
                .take()
                .unwrap_or_else(|| io::Error::other("stream previously poisoned")),
            _ => io::Error::other("stream not poisoned"),
        }
    }
}

enum HeaderPollResult {
    Pending,
    Eof,
    Complete(TlsRecordHeader),
    Error(io::Error),
}

impl<R: AsyncRead + Unpin> AsyncRead for FakeTlsReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<Result<()>> {
        let this = self.get_mut();

        loop {
            // Take ownership of state to avoid borrow conflicts
            let state = std::mem::replace(&mut this.state, TlsReaderState::Idle);

            match state {
                // Poisoned state: always return the stored error
                TlsReaderState::Poisoned { error } => {
                    this.state = TlsReaderState::Poisoned { error: None };
                    let err =
                        error.unwrap_or_else(|| io::Error::other("stream previously poisoned"));
                    return Poll::Ready(Err(err));
                }

                // Yield buffered plaintext to caller
                TlsReaderState::Yielding { mut buffer } => {
                    if buf.remaining() == 0 {
                        this.state = TlsReaderState::Yielding { buffer };
                        return Poll::Ready(Ok(()));
                    }

                    let to_copy = buffer.remaining().min(buf.remaining());
                    let dst = buf.initialize_unfilled_to(to_copy);
                    let copied = buffer.copy_to(dst);
                    buf.advance(copied);

                    if buffer.is_empty() {
                        this.state = TlsReaderState::Idle;
                    } else {
                        this.state = TlsReaderState::Yielding { buffer };
                    }

                    return Poll::Ready(Ok(()));
                }

                // Start reading new record
                TlsReaderState::Idle => {
                    if buf.remaining() == 0 {
                        this.state = TlsReaderState::Idle;
                        return Poll::Ready(Ok(()));
                    }

                    this.state = TlsReaderState::ReadingHeader {
                        header: HeaderBuffer::new(),
                    };
                    // loop continues and will handle ReadingHeader
                }

                // Read TLS header (5 bytes)
                TlsReaderState::ReadingHeader { mut header } => {
                    let result = poll_read_header(&mut this.upstream, cx, &mut header);

                    match result {
                        HeaderPollResult::Pending => {
                            this.state = TlsReaderState::ReadingHeader { header };
                            return Poll::Pending;
                        }
                        HeaderPollResult::Eof => {
                            // Clean EOF at record boundary
                            this.state = TlsReaderState::Idle;
                            return Poll::Ready(Ok(()));
                        }
                        HeaderPollResult::Error(e) => {
                            this.poison(Error::new(e.kind(), e.to_string()));
                            return Poll::Ready(Err(e));
                        }
                        HeaderPollResult::Complete(parsed) => {
                            if let Err(e) = parsed.validate() {
                                this.poison(Error::new(e.kind(), e.to_string()));
                                return Poll::Ready(Err(e));
                            }

                            let length = parsed.length as usize;
                            match parsed.record_type {
                                TLS_RECORD_APPLICATION => {
                                    this.state =
                                        TlsReaderState::StreamingAppData { remaining: length };
                                }
                                TLS_RECORD_CHANGE_CIPHER | TLS_RECORD_ALERT => {
                                    this.state = TlsReaderState::SkippingControl {
                                        record_type: parsed.record_type,
                                        remaining: length,
                                    };
                                }
                                TLS_RECORD_HANDSHAKE => {
                                    // After FakeTLS handshake is done, we do not expect any Handshake records.
                                    let err = Error::new(
                                        ErrorKind::InvalidData,
                                        "unexpected TLS handshake record",
                                    );
                                    this.poison(Error::new(err.kind(), err.to_string()));
                                    return Poll::Ready(Err(err));
                                }
                                _ => {
                                    let err = Error::new(
                                        ErrorKind::InvalidData,
                                        format!(
                                            "unknown TLS record type: 0x{:02x}",
                                            parsed.record_type
                                        ),
                                    );
                                    this.poison(Error::new(err.kind(), err.to_string()));
                                    return Poll::Ready(Err(err));
                                }
                            }
                        }
                    }
                }

                // Stream Application Data directly into caller's ReadBuf
                TlsReaderState::StreamingAppData { mut remaining } => {
                    if remaining == 0 {
                        this.state = TlsReaderState::Idle;
                        continue;
                    }

                    if buf.remaining() == 0 {
                        this.state = TlsReaderState::StreamingAppData { remaining };
                        return Poll::Ready(Ok(()));
                    }

                    let to_read = remaining.min(buf.remaining());
                    let unfilled = buf.initialize_unfilled_to(to_read);
                    let mut sub = ReadBuf::new(unfilled);

                    match Pin::new(&mut this.upstream).poll_read(cx, &mut sub) {
                        Poll::Pending => {
                            this.state = TlsReaderState::StreamingAppData { remaining };
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            this.poison(Error::new(e.kind(), e.to_string()));
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                let err = Error::new(
                                    ErrorKind::UnexpectedEof,
                                    format!(
                                        "unexpected EOF in TLS body ({} bytes remaining)",
                                        remaining
                                    ),
                                );
                                this.poison(Error::new(err.kind(), err.to_string()));
                                return Poll::Ready(Err(err));
                            }

                            buf.advance(n);
                            remaining -= n;
                            if remaining == 0 {
                                this.state = TlsReaderState::Idle;
                            } else {
                                this.state = TlsReaderState::StreamingAppData { remaining };
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }

                // Drain control record body (CCS / Alert) into a tiny stack buffer
                TlsReaderState::SkippingControl {
                    record_type,
                    mut remaining,
                } => {
                    let mut discard = [0u8; 4];
                    while remaining > 0 {
                        let to_read = remaining.min(discard.len());
                        let mut sub = ReadBuf::new(&mut discard[..to_read]);

                        match Pin::new(&mut this.upstream).poll_read(cx, &mut sub) {
                            Poll::Pending => {
                                this.state = TlsReaderState::SkippingControl {
                                    record_type,
                                    remaining,
                                };
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => {
                                this.poison(Error::new(e.kind(), e.to_string()));
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {
                                let n = sub.filled().len();
                                if n == 0 {
                                    let err = Error::new(
                                        ErrorKind::UnexpectedEof,
                                        format!(
                                            "unexpected EOF in TLS body ({} bytes remaining)",
                                            remaining
                                        ),
                                    );
                                    this.poison(Error::new(err.kind(), err.to_string()));
                                    return Poll::Ready(Err(err));
                                }
                                remaining -= n;
                            }
                        }
                    }

                    match record_type {
                        TLS_RECORD_CHANGE_CIPHER => {
                            // CCS is expected in some clients, ignore it.
                            this.state = TlsReaderState::Idle;
                            continue;
                        }
                        TLS_RECORD_ALERT => {
                            // Treat TLS alert as EOF-like termination.
                            this.state = TlsReaderState::Idle;
                            return Poll::Ready(Ok(()));
                        }
                        _ => {
                            let err = Error::new(
                                ErrorKind::InvalidData,
                                format!("unknown TLS record type: 0x{:02x}", record_type),
                            );
                            this.poison(Error::new(err.kind(), err.to_string()));
                            return Poll::Ready(Err(err));
                        }
                    }
                }
            }
        }
    }
}

/// Poll to read and fill header buffer (standalone function to avoid borrow issues)
fn poll_read_header<R: AsyncRead + Unpin>(
    upstream: &mut R,
    cx: &mut Context<'_>,
    header: &mut HeaderBuffer<TLS_HEADER_SIZE>,
) -> HeaderPollResult {
    while !header.is_complete() {
        let unfilled = header.unfilled_mut();
        let mut read_buf = ReadBuf::new(unfilled);

        match Pin::new(&mut *upstream).poll_read(cx, &mut read_buf) {
            Poll::Pending => return HeaderPollResult::Pending,
            Poll::Ready(Err(e)) => return HeaderPollResult::Error(e),
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    // EOF
                    if header.as_slice().is_empty() {
                        return HeaderPollResult::Eof;
                    } else {
                        return HeaderPollResult::Error(Error::new(
                            ErrorKind::UnexpectedEof,
                            format!(
                                "unexpected EOF in TLS header (got {} of 5 bytes)",
                                header.as_slice().len()
                            ),
                        ));
                    }
                }
                header.advance(n);
            }
        }
    }

    let header_bytes = *header.as_array();
    match TlsRecordHeader::parse(&header_bytes) {
        Some(h) => HeaderPollResult::Complete(h),
        None => HeaderPollResult::Error(Error::new(
            ErrorKind::InvalidData,
            "failed to parse TLS header",
        )),
    }
}

impl<R: AsyncRead + Unpin> FakeTlsReader<R> {
    /// Read exactly n bytes through TLS layer.
    ///
    /// This accumulates data across multiple TLS ApplicationData records.
    /// If the final ApplicationData record extends beyond `n` bytes, any
    /// remaining bytes of that record are drained into `Yielding` so that
    /// `into_inner_with_pending_plaintext` can reframe a coalesced tail
    /// without leaving an unframed partial record on the raw transport.
    pub async fn read_exact(&mut self, n: usize) -> Result<Bytes> {
        if self.is_poisoned() {
            return Err(self.take_poison_error());
        }

        let mut result = vec![0u8; n];
        let mut filled = 0;

        while filled < n {
            let read = AsyncReadExt::read(self, &mut result[filled..]).await?;

            if read == 0 {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    format!("expected {} bytes, got {}", n, filled),
                ));
            }

            filled += read;
        }

        if let TlsReaderState::StreamingAppData { remaining } = self.state {
            if remaining > 0 {
                let mut tail = vec![0u8; remaining];
                let mut tail_filled = 0;
                while tail_filled < remaining {
                    let read = AsyncReadExt::read(self, &mut tail[tail_filled..]).await?;
                    if read == 0 {
                        let err = Error::new(
                            ErrorKind::UnexpectedEof,
                            format!(
                                "unexpected EOF in TLS body ({} bytes remaining)",
                                remaining - tail_filled
                            ),
                        );
                        self.poison(Error::new(err.kind(), err.to_string()));
                        return Err(err);
                    }
                    tail_filled += read;
                }
                self.state = TlsReaderState::Yielding {
                    buffer: YieldBuffer::new(Bytes::from(tail)),
                };
            } else {
                self.state = TlsReaderState::Idle;
            }
        }

        Ok(Bytes::from(result))
    }
}

// ============= FakeTlsWriter State =============

#[derive(Debug)]
enum TlsWriterState {
    /// Ready to accept new data
    Idle,

    /// Writing a complete TLS record (header + body), possibly partially
    WritingRecord {
        position: usize,
        payload_size: usize,
    },

    /// Stream encountered an error and cannot be used
    Poisoned { error: Option<io::Error> },
}

impl StreamState for TlsWriterState {
    fn is_terminal(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn is_poisoned(&self) -> bool {
        matches!(self, Self::Poisoned { .. })
    }

    fn state_name(&self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::WritingRecord { .. } => "WritingRecord",
            Self::Poisoned { .. } => "Poisoned",
        }
    }
}

// ============= FakeTlsWriter =============

/// Writer that wraps bytes into TLS 1.3 Application Data records.
///
/// Outgoing data is chunked with always-on Dynamic Record Sizing (DRS),
/// ramping record payload limits from MTU-sized slow-start through an
/// intermediate step up to near `MAX_TLS_CIPHERTEXT_SIZE`.
pub struct FakeTlsWriter<W> {
    upstream: W,
    state: TlsWriterState,
    record_buffer: BytesMut,
    drs: DrsState,
}

impl<W> FakeTlsWriter<W> {
    pub fn new(upstream: W) -> Self {
        Self {
            upstream,
            state: TlsWriterState::Idle,
            record_buffer: BytesMut::new(),
            drs: DrsState::new(),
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
        matches!(
            &self.state,
            TlsWriterState::WritingRecord { position, .. }
                if *position < self.record_buffer.len()
        )
    }

    fn poison(&mut self, error: io::Error) {
        self.record_buffer = BytesMut::new();
        self.state = TlsWriterState::Poisoned { error: Some(error) };
    }

    fn take_poison_error(&mut self) -> io::Error {
        match &mut self.state {
            TlsWriterState::Poisoned { error } => error
                .take()
                .unwrap_or_else(|| io::Error::other("stream previously poisoned")),
            _ => io::Error::other("stream not poisoned"),
        }
    }

    fn build_record(&mut self, data: &[u8]) {
        let header = TlsRecordHeader {
            record_type: TLS_RECORD_APPLICATION,
            version: TLS_VERSION,
            length: data.len() as u16,
        };

        self.record_buffer.clear();
        self.record_buffer.reserve(TLS_HEADER_SIZE + data.len());
        self.record_buffer.extend_from_slice(&header.to_bytes());
        self.record_buffer.extend_from_slice(data);
        debug_assert!(self.record_buffer.len() <= MAX_PENDING_WRITE);
    }
}

enum FlushResult {
    Complete(usize),
    Pending,
    Error(io::Error),
}

impl<W: AsyncWrite + Unpin> FakeTlsWriter<W> {
    fn recycle_record_buffer(&mut self) {
        if self.upstream.is_write_vectored()
            || self.record_buffer.capacity() > MAX_RETAINED_RECORD_CAPACITY
        {
            self.record_buffer = BytesMut::new();
        } else {
            self.record_buffer.clear();
        }
    }

    fn poll_flush_record_inner(
        upstream: &mut W,
        cx: &mut Context<'_>,
        record: &[u8],
        position: &mut usize,
    ) -> FlushResult {
        while *position < record.len() {
            let data = &record[*position..];
            match Pin::new(&mut *upstream).poll_write(cx, data) {
                Poll::Pending => return FlushResult::Pending,
                Poll::Ready(Err(e)) => return FlushResult::Error(e),
                Poll::Ready(Ok(0)) => {
                    return FlushResult::Error(Error::new(
                        ErrorKind::WriteZero,
                        "upstream returned 0 bytes written",
                    ));
                }
                Poll::Ready(Ok(n)) => *position += n,
            }
        }

        FlushResult::Complete(0)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for FakeTlsWriter<W> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<Result<usize>> {
        let this = self.get_mut();

        // Take ownership of state to avoid borrow conflicts.
        let state = std::mem::replace(&mut this.state, TlsWriterState::Idle);

        match state {
            TlsWriterState::Poisoned { error } => {
                this.state = TlsWriterState::Poisoned { error: None };
                let err = error.unwrap_or_else(|| Error::other("stream previously poisoned"));
                return Poll::Ready(Err(err));
            }

            TlsWriterState::WritingRecord {
                mut position,
                payload_size,
            } => {
                // Finish writing previous record before accepting new bytes.
                match Self::poll_flush_record_inner(
                    &mut this.upstream,
                    cx,
                    &this.record_buffer,
                    &mut position,
                ) {
                    FlushResult::Pending => {
                        this.state = TlsWriterState::WritingRecord {
                            position,
                            payload_size,
                        };
                        return Poll::Pending;
                    }
                    FlushResult::Error(e) => {
                        this.poison(Error::new(e.kind(), e.to_string()));
                        return Poll::Ready(Err(e));
                    }
                    FlushResult::Complete(_) => {
                        this.recycle_record_buffer();
                        this.state = TlsWriterState::Idle;
                        // continue to accept new buf below
                    }
                }
            }

            TlsWriterState::Idle => {
                this.state = TlsWriterState::Idle;
            }
        }

        // Now in Idle state
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Dynamic Record Sizing: ramp record payload limits across slow-start, accel, and bulk.
        let max_record_size = this.drs.next_max_record_size(Instant::now());
        let chunk_size = buf.len().min(max_record_size);
        let chunk = &buf[..chunk_size];

        if this.upstream.is_write_vectored() {
            let header_bytes = TlsRecordHeader {
                record_type: TLS_RECORD_APPLICATION,
                version: TLS_VERSION,
                length: chunk_size as u16,
            }
            .to_bytes();
            let total_len = TLS_HEADER_SIZE + chunk_size;
            let slices = [io::IoSlice::new(&header_bytes), io::IoSlice::new(chunk)];

            return match Pin::new(&mut this.upstream).poll_write_vectored(cx, &slices) {
                Poll::Ready(Ok(0)) => {
                    let err = Error::new(ErrorKind::WriteZero, "upstream returned 0 bytes written");
                    this.poison(Error::new(err.kind(), err.to_string()));
                    Poll::Ready(Err(err))
                }

                Poll::Ready(Ok(n)) if n >= total_len => Poll::Ready(Ok(chunk_size)),

                Poll::Ready(Ok(n)) => {
                    let remaining = total_len - n;
                    this.record_buffer.clear();
                    this.record_buffer.reserve(remaining);
                    if n < TLS_HEADER_SIZE {
                        this.record_buffer.extend_from_slice(&header_bytes[n..]);
                        this.record_buffer.extend_from_slice(chunk);
                    } else {
                        this.record_buffer
                            .extend_from_slice(&chunk[n - TLS_HEADER_SIZE..]);
                    }
                    debug_assert!(this.record_buffer.len() <= MAX_PENDING_WRITE);
                    this.state = TlsWriterState::WritingRecord {
                        position: 0,
                        payload_size: chunk_size,
                    };
                    Poll::Ready(Ok(chunk_size))
                }

                Poll::Ready(Err(e)) => {
                    this.poison(Error::new(e.kind(), e.to_string()));
                    Poll::Ready(Err(e))
                }

                Poll::Pending => {
                    this.record_buffer.clear();
                    this.record_buffer.reserve(total_len);
                    this.record_buffer.extend_from_slice(&header_bytes);
                    this.record_buffer.extend_from_slice(chunk);
                    debug_assert!(this.record_buffer.len() <= MAX_PENDING_WRITE);
                    this.state = TlsWriterState::WritingRecord {
                        position: 0,
                        payload_size: chunk_size,
                    };
                    Poll::Ready(Ok(chunk_size))
                }
            };
        }

        // Build the complete record (header + payload)
        this.build_record(chunk);

        match Pin::new(&mut this.upstream).poll_write(cx, &this.record_buffer) {
            Poll::Ready(Ok(0)) => {
                let err = Error::new(ErrorKind::WriteZero, "upstream returned 0 bytes written");
                this.poison(Error::new(err.kind(), err.to_string()));
                Poll::Ready(Err(err))
            }

            Poll::Ready(Ok(n)) if n >= this.record_buffer.len() => {
                this.recycle_record_buffer();
                Poll::Ready(Ok(chunk_size))
            }

            Poll::Ready(Ok(n)) => {
                this.state = TlsWriterState::WritingRecord {
                    position: n,
                    payload_size: chunk_size,
                };

                // We have accepted chunk_size bytes from caller.
                Poll::Ready(Ok(chunk_size))
            }

            Poll::Ready(Err(e)) => {
                this.poison(Error::new(e.kind(), e.to_string()));
                Poll::Ready(Err(e))
            }

            Poll::Pending => {
                this.state = TlsWriterState::WritingRecord {
                    position: 0,
                    payload_size: chunk_size,
                };

                Poll::Ready(Ok(chunk_size))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();

        let state = std::mem::replace(&mut this.state, TlsWriterState::Idle);

        match state {
            TlsWriterState::Poisoned { error } => {
                this.state = TlsWriterState::Poisoned { error: None };
                let err = error.unwrap_or_else(|| Error::other("stream previously poisoned"));
                return Poll::Ready(Err(err));
            }

            TlsWriterState::WritingRecord {
                mut position,
                payload_size,
            } => match Self::poll_flush_record_inner(
                &mut this.upstream,
                cx,
                &this.record_buffer,
                &mut position,
            ) {
                FlushResult::Pending => {
                    this.state = TlsWriterState::WritingRecord {
                        position,
                        payload_size,
                    };
                    return Poll::Pending;
                }
                FlushResult::Error(e) => {
                    this.poison(Error::new(e.kind(), e.to_string()));
                    return Poll::Ready(Err(e));
                }
                FlushResult::Complete(_) => {
                    this.recycle_record_buffer();
                    this.state = TlsWriterState::Idle;
                }
            },

            TlsWriterState::Idle => {
                this.state = TlsWriterState::Idle;
            }
        }

        Pin::new(&mut this.upstream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let this = self.get_mut();

        let state = std::mem::replace(&mut this.state, TlsWriterState::Idle);

        match state {
            TlsWriterState::WritingRecord {
                mut position,
                payload_size: _,
            } => {
                // Best-effort flush (do not block shutdown forever).
                let _ = Self::poll_flush_record_inner(
                    &mut this.upstream,
                    cx,
                    &this.record_buffer,
                    &mut position,
                );
                this.recycle_record_buffer();
                this.state = TlsWriterState::Idle;
            }
            _ => {
                this.state = TlsWriterState::Idle;
            }
        }

        Pin::new(&mut this.upstream).poll_shutdown(cx)
    }
}

impl<W: AsyncWrite + Unpin> FakeTlsWriter<W> {
    /// Write all data wrapped in TLS records.
    ///
    /// Convenience method that delegates record chunking to `poll_write` (DRS) and flushes.
    pub async fn write_all_tls(&mut self, data: &[u8]) -> Result<()> {
        AsyncWriteExt::write_all(self, data).await?;
        self.flush().await
    }
}

#[cfg(test)]
#[path = "tls_stream_size_adversarial_tests.rs"]
mod size_adversarial_tests;

// ============= Tests =============

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    // ============= Test Helpers =============

    /// Build a valid TLS Application Data record
    fn build_tls_record(data: &[u8]) -> Vec<u8> {
        let mut record = vec![
            TLS_RECORD_APPLICATION,
            TLS_VERSION[0],
            TLS_VERSION[1],
            (data.len() >> 8) as u8,
            data.len() as u8,
        ];
        record.extend_from_slice(data);
        record
    }

    /// Build a Change Cipher Spec record
    fn build_ccs_record() -> Vec<u8> {
        vec![
            TLS_RECORD_CHANGE_CIPHER,
            TLS_VERSION[0],
            TLS_VERSION[1],
            0x00,
            0x01, // length = 1
            0x01, // CCS byte
        ]
    }

    /// Mock reader that returns data in chunks
    struct ChunkedReader {
        data: VecDeque<u8>,
        chunk_size: usize,
    }

    impl ChunkedReader {
        fn new(data: &[u8], chunk_size: usize) -> Self {
            Self {
                data: data.iter().copied().collect(),
                chunk_size,
            }
        }
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<Result<()>> {
            if self.data.is_empty() {
                return Poll::Ready(Ok(()));
            }

            let to_read = self.chunk_size.min(self.data.len()).min(buf.remaining());
            for _ in 0..to_read {
                if let Some(byte) = self.data.pop_front() {
                    buf.put_slice(&[byte]);
                }
            }

            Poll::Ready(Ok(()))
        }
    }

    // ============= FakeTlsReader Tests =============

    #[tokio::test]
    async fn test_tls_reader_single_record() {
        let payload = b"Hello, TLS!";
        let record = build_tls_record(payload);

        let reader = ChunkedReader::new(&record, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf = tls_reader.read_exact(payload.len()).await.unwrap();
        assert_eq!(&buf[..], payload);
    }

    #[tokio::test]
    async fn test_tls_reader_multiple_records() {
        let payload1 = b"First record";
        let payload2 = b"Second record";

        let mut data = build_tls_record(payload1);
        data.extend_from_slice(&build_tls_record(payload2));

        let reader = ChunkedReader::new(&data, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf1 = tls_reader.read_exact(payload1.len()).await.unwrap();
        assert_eq!(&buf1[..], payload1);

        let buf2 = tls_reader.read_exact(payload2.len()).await.unwrap();
        assert_eq!(&buf2[..], payload2);
    }

    #[tokio::test]
    async fn test_tls_reader_partial_header() {
        // Read header byte by byte
        let payload = b"Test";
        let record = build_tls_record(payload);

        let reader = ChunkedReader::new(&record, 1); // 1 byte at a time!
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf = tls_reader.read_exact(payload.len()).await.unwrap();

        assert_eq!(&buf[..], payload);
    }

    #[tokio::test]
    async fn test_tls_reader_partial_body() {
        let payload = b"This is a longer payload that will be read in parts";
        let record = build_tls_record(payload);

        let reader = ChunkedReader::new(&record, 7); // Awkward chunk size
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf = tls_reader.read_exact(payload.len()).await.unwrap();

        assert_eq!(&buf[..], payload);
    }

    #[tokio::test]
    async fn test_tls_reader_skip_ccs() {
        // CCS record followed by application data
        let mut data = build_ccs_record();
        let payload = b"After CCS";
        data.extend_from_slice(&build_tls_record(payload));

        let reader = ChunkedReader::new(&data, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf = tls_reader.read_exact(payload.len()).await.unwrap();

        assert_eq!(&buf[..], payload);
    }

    #[tokio::test]
    async fn test_tls_reader_multiple_ccs() {
        // Multiple CCS records
        let mut data = build_ccs_record();
        data.extend_from_slice(&build_ccs_record());
        let payload = b"After multiple CCS";
        data.extend_from_slice(&build_tls_record(payload));

        let reader = ChunkedReader::new(&data, 3); // Small chunks
        let mut tls_reader = FakeTlsReader::new(reader);

        let buf = tls_reader.read_exact(payload.len()).await.unwrap();

        assert_eq!(&buf[..], payload);
    }

    #[tokio::test]
    async fn test_tls_reader_eof() {
        let reader = ChunkedReader::new(&[], 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = vec![0u8; 10];
        let read = tls_reader.read(&mut buf).await.unwrap();

        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn test_tls_reader_state_names() {
        let reader = ChunkedReader::new(&[], 100);
        let tls_reader = FakeTlsReader::new(reader);

        assert_eq!(tls_reader.state_name(), "Idle");
        assert!(!tls_reader.is_poisoned());
    }

    // ============= FakeTlsWriter Tests =============

    #[tokio::test]
    async fn test_tls_writer_single_write() {
        let (client, mut server) = duplex(4096);
        let mut writer = FakeTlsWriter::new(client);

        let payload = b"Hello, TLS!";
        writer.write_all(payload).await.unwrap();
        writer.flush().await.unwrap();

        // Read the TLS record from server
        let mut header = [0u8; 5];
        server.read_exact(&mut header).await.unwrap();

        assert_eq!(header[0], TLS_RECORD_APPLICATION);
        assert_eq!(&header[1..3], &TLS_VERSION);

        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        assert_eq!(length, payload.len());

        let mut body = vec![0u8; length];
        server.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, payload);
    }

    #[tokio::test]
    async fn test_tls_writer_large_data_chunking() {
        let (client, mut server) = duplex(65536);
        let mut writer = FakeTlsWriter::new(client);

        // Write data larger than MAX_TLS_PAYLOAD
        let payload: Vec<u8> = (0..20000).map(|i| (i % 256) as u8).collect();
        writer.write_all(&payload).await.unwrap();
        writer.flush().await.unwrap();

        // Read back - should be multiple records
        let mut received = Vec::new();
        let mut records_count = 0;

        while received.len() < payload.len() {
            let mut header = [0u8; 5];
            if server.read_exact(&mut header).await.is_err() {
                break;
            }

            assert_eq!(header[0], TLS_RECORD_APPLICATION);
            records_count += 1;

            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            assert!(length <= MAX_TLS_PAYLOAD);

            let mut body = vec![0u8; length];
            server.read_exact(&mut body).await.unwrap();
            received.extend_from_slice(&body);
        }

        assert_eq!(received, payload);
        assert!(records_count >= 2); // Should have multiple records
    }

    #[tokio::test]
    async fn test_tls_stream_roundtrip() {
        let (client, server) = duplex(4096);

        let mut writer = FakeTlsWriter::new(client);
        let mut reader = FakeTlsReader::new(server);

        let original = b"Hello, fake TLS!";
        writer.write_all_tls(original).await.unwrap();
        writer.flush().await.unwrap();

        let received = reader.read_exact(original.len()).await.unwrap();
        assert_eq!(&received[..], original);
    }

    #[tokio::test]
    async fn test_tls_stream_roundtrip_large() {
        let (client, server) = duplex(4096);

        let mut writer = FakeTlsWriter::new(client);
        let mut reader = FakeTlsReader::new(server);

        let original: Vec<u8> = (0..50000).map(|i| (i % 256) as u8).collect();

        // Write in background
        let write_data = original.clone();
        let write_handle = tokio::spawn(async move {
            writer.write_all_tls(&write_data).await.unwrap();
            writer.shutdown().await.unwrap();
        });

        // Read
        let mut received = Vec::new();
        let mut buf = vec![0u8; 1024];
        loop {
            let n = reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }

        write_handle.await.unwrap();
        assert_eq!(received, original);
    }

    #[tokio::test]
    async fn test_tls_writer_state_names() {
        let (client, _server) = duplex(4096);
        let writer = FakeTlsWriter::new(client);

        assert_eq!(writer.state_name(), "Idle");
        assert!(!writer.is_poisoned());
        assert!(!writer.has_pending());
    }

    // ============= Error Handling Tests =============

    #[tokio::test]
    async fn test_tls_reader_invalid_version() {
        let invalid_record = vec![
            TLS_RECORD_APPLICATION,
            0x04,
            0x00, // Invalid version
            0x00,
            0x05, // length = 5
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
        ];

        let reader = ChunkedReader::new(&invalid_record, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = vec![0u8; 5];
        let result = tls_reader.read(&mut buf).await;

        assert!(result.is_err());
        assert!(tls_reader.is_poisoned());
    }

    #[tokio::test]
    async fn test_tls_reader_unexpected_eof_header() {
        // Partial header
        let partial = vec![TLS_RECORD_APPLICATION, 0x03];

        let reader = ChunkedReader::new(&partial, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = vec![0u8; 10];
        let result = tls_reader.read(&mut buf).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_tls_reader_unexpected_eof_body() {
        // Valid header (length = 16) but truncated body (only 8 bytes)
        let mut record = vec![
            TLS_RECORD_APPLICATION,
            TLS_VERSION[0],
            TLS_VERSION[1],
            0x00,
            0x10, // length = 16
        ];
        record.extend_from_slice(&[0x5Au8; 8]); // Only 8 bytes of body

        let reader = ChunkedReader::new(&record, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = vec![0u8; 16];
        let first = tls_reader.read(&mut buf).await.unwrap();
        assert_eq!(first, 8);
        assert_eq!(&buf[..8], &[0x5Au8; 8]);
        assert_eq!(tls_reader.state_name(), "StreamingAppData");

        let err = tls_reader.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        assert!(tls_reader.is_poisoned());
    }

    #[tokio::test]
    async fn test_tls_reader_streaming_app_data_larger_than_read_buf() {
        let payload1: Vec<u8> = (0..100)
            .map(|i| (i as u8).wrapping_mul(3).wrapping_add(1))
            .collect();
        let payload2: Vec<u8> = (0..40)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(5))
            .collect();

        let mut wire = build_tls_record(&payload1);
        wire.extend_from_slice(&build_tls_record(&payload2));

        let reader = ChunkedReader::new(&wire, 256);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut got1 = Vec::new();
        let mut small = [0u8; 13];
        while got1.len() < payload1.len() {
            let n = tls_reader.read(&mut small).await.unwrap();
            assert!(n > 0);
            got1.extend_from_slice(&small[..n]);
            if got1.len() < payload1.len() {
                assert_eq!(tls_reader.state_name(), "StreamingAppData");
            }
        }
        assert_eq!(got1, payload1);
        assert_eq!(tls_reader.state_name(), "Idle");

        let mut got2 = Vec::new();
        while got2.len() < payload2.len() {
            let n = tls_reader.read(&mut small).await.unwrap();
            assert!(n > 0);
            got2.extend_from_slice(&small[..n]);
        }
        assert_eq!(got2, payload2);
        assert_eq!(tls_reader.state_name(), "Idle");
        assert_eq!(tls_reader.read(&mut small).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn test_tls_reader_interleaved_ccs_fragmented_app_data_and_alert_eof() {
        let part1 = b"first-fragmented-payload";
        let part2 = b"second-fragmented-payload";
        let alert = [
            TLS_RECORD_ALERT,
            TLS_VERSION[0],
            TLS_VERSION[1],
            0x00,
            0x02,
            0x01,
            0x00, // close_notify
        ];

        let mut wire = build_ccs_record();
        wire.extend_from_slice(&build_tls_record(part1));
        wire.extend_from_slice(&build_ccs_record());
        wire.extend_from_slice(&build_tls_record(part2));
        wire.extend_from_slice(&alert);
        wire.extend_from_slice(&build_tls_record(b"trailing-after-alert"));

        // 1-byte upstream chunks fragment every header, CCS, AppData, and 2-byte Alert.
        let reader = ChunkedReader::new(&wire, 1);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut received = Vec::new();
        let mut buf = [0u8; 7];
        loop {
            let n = tls_reader.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }

        let mut expected = part1.to_vec();
        expected.extend_from_slice(part2);
        assert_eq!(received, expected);
        assert_eq!(tls_reader.state_name(), "Idle");
        assert!(!tls_reader.is_poisoned());
    }

    #[tokio::test]
    async fn test_tls_reader_unexpected_eof_mid_streaming_poisons() {
        let mut wire = vec![
            TLS_RECORD_APPLICATION,
            TLS_VERSION[0],
            TLS_VERSION[1],
            0x00,
            0x20, // length = 32
        ];
        wire.extend_from_slice(&[0xABu8; 10]);

        let reader = ChunkedReader::new(&wire, 4);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = [0u8; 6];
        assert_eq!(tls_reader.read(&mut buf).await.unwrap(), 4);
        assert_eq!(tls_reader.state_name(), "StreamingAppData");
        assert_eq!(tls_reader.read(&mut buf).await.unwrap(), 4);
        assert_eq!(tls_reader.read(&mut buf).await.unwrap(), 2);

        let err = tls_reader.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        assert!(tls_reader.is_poisoned());

        // Subsequent reads stay poisoned.
        assert!(tls_reader.read(&mut buf).await.is_err());
    }

    #[tokio::test]
    async fn test_tls_reader_unexpected_handshake_rejects_at_header() {
        let record = [
            TLS_RECORD_HANDSHAKE,
            TLS_VERSION[0],
            TLS_VERSION[1],
            0x00,
            0x04, // valid handshake length, body intentionally omitted
        ];

        let reader = ChunkedReader::new(&record, 100);
        let mut tls_reader = FakeTlsReader::new(reader);

        let mut buf = [0u8; 8];
        let err = tls_reader.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        assert!(tls_reader.is_poisoned());
    }

    // ============= Header Parsing Tests =============

    #[test]
    fn test_tls_record_header_parse() {
        let header = [0x17, 0x03, 0x03, 0x01, 0x00];
        let parsed = TlsRecordHeader::parse(&header).unwrap();

        assert_eq!(parsed.record_type, TLS_RECORD_APPLICATION);
        assert_eq!(parsed.version, TLS_VERSION);
        assert_eq!(parsed.length, 256);
    }

    #[test]
    fn test_tls_record_header_validate() {
        let valid = TlsRecordHeader {
            record_type: TLS_RECORD_APPLICATION,
            version: TLS_VERSION,
            length: 100,
        };
        assert!(valid.validate().is_ok());

        let invalid_version = TlsRecordHeader {
            record_type: TLS_RECORD_APPLICATION,
            version: [0x04, 0x00],
            length: 100,
        };
        assert!(invalid_version.validate().is_err());

        let too_large = TlsRecordHeader {
            record_type: TLS_RECORD_APPLICATION,
            version: TLS_VERSION,
            length: 20000,
        };
        assert!(too_large.validate().is_err());
    }

    #[test]
    fn test_tls_record_header_to_bytes() {
        let header = TlsRecordHeader {
            record_type: TLS_RECORD_APPLICATION,
            version: TLS_VERSION,
            length: 0x1234,
        };

        let bytes = header.to_bytes();
        assert_eq!(bytes, [0x17, 0x03, 0x03, 0x12, 0x34]);
    }

    // ============= Dynamic Record Sizing Tests =============

    #[test]
    fn test_drs_phase_ranges_and_bounds() {
        let mut drs = DrsState::with_seed(0x1234_5678_9ABC_DEF0);
        let now = Instant::now();

        for _ in 0..DRS_PHASE1_END {
            let size = drs.next_max_record_size(now);
            assert!(
                (1350..=1550).contains(&size),
                "phase 1 size out of range: {size}"
            );
        }

        for _ in DRS_PHASE1_END..DRS_PHASE2_END {
            let size = drs.next_max_record_size(now);
            assert!(
                (3996..=4196).contains(&size),
                "phase 2 size out of range: {size}"
            );
        }

        for _ in 0..64 {
            let size = drs.next_max_record_size(now);
            assert!(
                (16044..=16244).contains(&size) && size <= MAX_TLS_PAYLOAD,
                "phase 3 size out of range: {size}"
            );
        }
    }

    #[test]
    fn test_drs_idle_reset_after_one_second() {
        let mut drs = DrsState::with_seed(0xDEAD_BEEF_CAFE_BABE);
        let t0 = Instant::now();

        // Advance past Phase 2 into Phase 3.
        for _ in 0..(DRS_PHASE2_END + 5) {
            let _ = drs.next_max_record_size(t0);
        }

        // Exact 1s boundary is not strictly greater than DRS_RESET_AFTER -> stay in Phase 3.
        let t_boundary = t0 + DRS_RESET_AFTER;
        let still_phase3 = drs.next_max_record_size(t_boundary);
        assert!(
            (16044..=16244).contains(&still_phase3),
            "expected Phase 3 at exact 1s boundary, got {still_phase3}"
        );

        // Strictly > 1s idle gap -> reset to Phase 1 slow-start.
        let t_reset = t_boundary + DRS_RESET_AFTER + Duration::from_millis(1);
        let reset_size = drs.next_max_record_size(t_reset);
        assert!(
            (1350..=1550).contains(&reset_size),
            "expected Phase 1 after >1s idle gap, got {reset_size}"
        );
        assert_eq!(drs.record_index, 1);
    }

    #[test]
    fn test_drs_noise_varies_and_handles_zero_seed() {
        let mut drs = DrsState::with_seed(0);
        assert_eq!(drs.rng_state, DRS_FALLBACK_SEED);

        let now = Instant::now();
        let mut unique = std::collections::HashSet::new();
        for _ in 0..DRS_PHASE1_END {
            let size = drs.next_max_record_size(now);
            assert!((1350..=1550).contains(&size));
            unique.insert(size);
        }

        assert!(
            unique.len() > 10,
            "DRS noise should vary across records, got only {} distinct sizes",
            unique.len()
        );
    }

    struct WriteZeroWriter;

    impl AsyncWrite for WriteZeroWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<Result<usize>> {
            Poll::Ready(Ok(0))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn test_tls_writer_write_zero_poisons_and_returns_error() {
        let mut writer = FakeTlsWriter::new(WriteZeroWriter);

        let err = writer.write(b"hello").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WriteZero);
        assert!(writer.is_poisoned());
        assert!(!writer.has_pending());

        // Subsequent writes fail because the stream is poisoned.
        assert!(writer.write(b"again").await.is_err());
    }

    #[derive(Debug, Clone, Copy)]
    enum VectoredStep {
        Full,
        Partial(usize),
        Pending,
    }

    struct VectoredMockWriter {
        written: Vec<u8>,
        steps: VecDeque<VectoredStep>,
        vectored_calls: usize,
    }

    impl VectoredMockWriter {
        fn new(steps: impl IntoIterator<Item = VectoredStep>) -> Self {
            Self {
                written: Vec::new(),
                steps: steps.into_iter().collect(),
                vectored_calls: 0,
            }
        }
    }

    impl AsyncWrite for VectoredMockWriter {
        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize>> {
            match self.steps.pop_front().unwrap_or(VectoredStep::Full) {
                VectoredStep::Pending => Poll::Pending,
                VectoredStep::Full => {
                    self.written.extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
                VectoredStep::Partial(limit) => {
                    let n = buf.len().min(limit);
                    self.written.extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
            }
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<Result<usize>> {
            self.vectored_calls += 1;
            let limit = match self.steps.pop_front().unwrap_or(VectoredStep::Full) {
                VectoredStep::Pending => return Poll::Pending,
                VectoredStep::Full => usize::MAX,
                VectoredStep::Partial(limit) => limit,
            };
            let mut remaining = limit;
            let mut total = 0usize;
            for slice in bufs {
                if remaining == 0 {
                    break;
                }
                let take = slice.len().min(remaining);
                self.written.extend_from_slice(&slice[..take]);
                total += take;
                remaining -= take;
            }
            Poll::Ready(Ok(total))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn test_tls_writer_vectored_full_write_zero_buffer_alloc() {
        use std::task::Waker;

        let mut writer = FakeTlsWriter::new(VectoredMockWriter::new([VectoredStep::Full]));
        let mut cx = Context::from_waker(Waker::noop());
        let payload = b"zero-copy vectored tls payload";

        let poll = Pin::new(&mut writer).poll_write(&mut cx, payload);
        assert!(matches!(poll, Poll::Ready(Ok(n)) if n == payload.len()));
        assert!(!writer.has_pending());
        assert_eq!(writer.record_buffer.capacity(), 0);
        assert_eq!(writer.get_ref().vectored_calls, 1);
        assert_eq!(writer.get_ref().written, build_tls_record(payload));
    }

    #[test]
    fn test_tls_writer_vectored_partial_in_header_and_payload() {
        use std::task::Waker;

        let mut writer = FakeTlsWriter::new(VectoredMockWriter::new([
            VectoredStep::Partial(2), // split inside 5-byte TLS header
            VectoredStep::Full,       // flush remaining header + payload
            VectoredStep::Partial(8), // 5-byte header + 3 bytes of payload
            VectoredStep::Full,       // flush remaining payload before next record
            VectoredStep::Full,       // write third record directly
        ]));
        let mut cx = Context::from_waker(Waker::noop());
        let p1 = b"header-split-record";
        let p2 = b"payload-split-record";
        let p3 = b"following-record";

        let r1 = Pin::new(&mut writer).poll_write(&mut cx, p1);
        assert!(matches!(r1, Poll::Ready(Ok(n)) if n == p1.len()));
        assert!(writer.has_pending());
        assert_eq!(writer.get_ref().written.len(), 2);

        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!writer.has_pending());
        assert_eq!(writer.record_buffer.capacity(), 0);

        let r2 = Pin::new(&mut writer).poll_write(&mut cx, p2);
        assert!(matches!(r2, Poll::Ready(Ok(n)) if n == p2.len()));
        assert!(writer.has_pending());

        // Next write flushes p2's tail, recycles record_buffer to 0, then writes p3 vectored.
        let r3 = Pin::new(&mut writer).poll_write(&mut cx, p3);
        assert!(matches!(r3, Poll::Ready(Ok(n)) if n == p3.len()));
        assert!(!writer.has_pending());
        assert_eq!(writer.record_buffer.capacity(), 0);
        assert_eq!(writer.get_ref().vectored_calls, 3);

        let mut expected = build_tls_record(p1);
        expected.extend_from_slice(&build_tls_record(p2));
        expected.extend_from_slice(&build_tls_record(p3));
        assert_eq!(writer.get_ref().written, expected);
    }

    #[test]
    fn test_tls_writer_vectored_initial_pending_then_flush() {
        use std::task::Waker;

        let mut writer = FakeTlsWriter::new(VectoredMockWriter::new([
            VectoredStep::Pending,
            VectoredStep::Full,
        ]));
        let mut cx = Context::from_waker(Waker::noop());
        let payload = b"pending-vectored-record";

        let r = Pin::new(&mut writer).poll_write(&mut cx, payload);
        assert!(matches!(r, Poll::Ready(Ok(n)) if n == payload.len()));
        assert!(writer.has_pending());
        assert!(writer.get_ref().written.is_empty());

        assert!(matches!(
            Pin::new(&mut writer).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!writer.has_pending());
        assert_eq!(writer.record_buffer.capacity(), 0);
        assert_eq!(writer.get_ref().vectored_calls, 1);
        assert_eq!(writer.get_ref().written, build_tls_record(payload));
    }
}

#[cfg(test)]
#[path = "tls_stream_pending_plaintext_security_tests.rs"]
mod pending_plaintext_security_tests;
