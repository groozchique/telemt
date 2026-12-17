use super::*;

pub(super) const USER_OCTETS_BATCH_FLUSH_BYTES: u64 = 64 * 1024;
pub(super) const USER_OCTETS_BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
/// Flush cross-frame S2C coalescing batches before exceeding a single FakeTLS DRS record (~16044 B min).
const ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES: usize = 16_000;

#[derive(Clone, Copy)]
pub(super) enum UserOctetsDirection {
    FromClient,
    ToClient,
}

/// Batches per-session user octet updates and flushes them on threshold, interval, or drop.
pub(super) struct SessionOctetsBatch<'a> {
    stats: &'a Stats,
    user_stats: &'a UserStats,
    direction: UserOctetsDirection,
    pending_bytes: u64,
    last_flush: Instant,
}

impl<'a> SessionOctetsBatch<'a> {
    pub(super) fn new(
        stats: &'a Stats,
        user_stats: &'a UserStats,
        direction: UserOctetsDirection,
    ) -> Self {
        Self::new_at(stats, user_stats, direction, Instant::now())
    }

    fn new_at(
        stats: &'a Stats,
        user_stats: &'a UserStats,
        direction: UserOctetsDirection,
        now: Instant,
    ) -> Self {
        Self {
            stats,
            user_stats,
            direction,
            pending_bytes: 0,
            last_flush: now,
        }
    }

    #[inline]
    pub(super) fn record(&mut self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.record_at(bytes, Instant::now());
    }

    #[inline]
    pub(super) fn has_pending(&self) -> bool {
        self.pending_bytes > 0
    }

    #[inline]
    fn record_at(&mut self, bytes: u64, now: Instant) {
        if bytes == 0 {
            return;
        }
        self.pending_bytes = self.pending_bytes.saturating_add(bytes);
        if self.pending_bytes >= USER_OCTETS_BATCH_FLUSH_BYTES
            || now.saturating_duration_since(self.last_flush) >= USER_OCTETS_BATCH_FLUSH_INTERVAL
        {
            self.flush_at(now);
        }
    }

    #[inline]
    pub(super) fn flush(&mut self) {
        self.flush_at(Instant::now());
    }

    fn flush_at(&mut self, now: Instant) {
        if self.pending_bytes == 0 {
            return;
        }
        let bytes = self.pending_bytes;
        self.pending_bytes = 0;
        self.last_flush = now;
        self.commit_bytes(bytes);
    }

    #[inline]
    fn commit_bytes(&self, bytes: u64) {
        match self.direction {
            UserOctetsDirection::FromClient => {
                self.stats
                    .add_user_octets_from_handle(self.user_stats, bytes);
            }
            UserOctetsDirection::ToClient => {
                self.stats.add_user_octets_to_handle(self.user_stats, bytes);
            }
        }
    }
}

impl Drop for SessionOctetsBatch<'_> {
    fn drop(&mut self) {
        if self.pending_bytes == 0 {
            return;
        }
        let bytes = self.pending_bytes;
        self.pending_bytes = 0;
        self.commit_bytes(bytes);
    }
}

#[derive(Clone, Copy)]
pub(super) struct MeD2cFlushPolicy {
    pub(super) max_frames: usize,
    pub(super) max_bytes: usize,
    pub(super) max_delay: Duration,
    pub(super) ack_flush_immediate: bool,
    pub(super) quota_soft_overshoot_bytes: u64,
    pub(super) frame_buf_shrink_threshold_bytes: usize,
}

impl MeD2cFlushPolicy {
    pub(super) fn from_config(config: &ProxyConfig) -> Self {
        Self {
            max_frames: config
                .general
                .me_d2c_flush_batch_max_frames
                .max(ME_D2C_FLUSH_BATCH_MAX_FRAMES_MIN),
            max_bytes: config
                .general
                .me_d2c_flush_batch_max_bytes
                .max(ME_D2C_FLUSH_BATCH_MAX_BYTES_MIN),
            max_delay: Duration::from_micros(config.general.me_d2c_flush_batch_max_delay_us),
            ack_flush_immediate: config.general.me_d2c_ack_flush_immediate,
            quota_soft_overshoot_bytes: config.general.me_quota_soft_overshoot_bytes,
            frame_buf_shrink_threshold_bytes: config
                .general
                .me_d2c_frame_buf_shrink_threshold_bytes
                .max(4096),
        }
    }
}

pub(super) fn classify_me_d2c_flush_reason(
    flush_immediately: bool,
    batch_frames: usize,
    max_frames: usize,
    batch_bytes: usize,
    max_bytes: usize,
    max_delay_fired: bool,
) -> MeD2cFlushReason {
    if flush_immediately {
        return MeD2cFlushReason::AckImmediate;
    }
    if batch_frames >= max_frames {
        return MeD2cFlushReason::BatchFrames;
    }
    if batch_bytes >= max_bytes {
        return MeD2cFlushReason::BatchBytes;
    }
    if max_delay_fired {
        return MeD2cFlushReason::MaxDelay;
    }
    MeD2cFlushReason::QueueDrain
}

pub(super) fn me_d2c_flush_reason_requires_client_flush(_reason: MeD2cFlushReason) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_flush_reasons_trigger_physical_flush() {
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::QueueDrain
        ));
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::AckImmediate
        ));
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::BatchFrames
        ));
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::BatchBytes
        ));
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::MaxDelay
        ));
        assert!(me_d2c_flush_reason_requires_client_flush(
            MeD2cFlushReason::Close
        ));
    }

    #[test]
    fn session_octets_batch_flushes_at_byte_threshold_and_on_drop() {
        let stats = Stats::new();
        let user = "batch-threshold-user";
        let user_stats = stats.get_or_create_user_stats_handle(user);
        let t0 = Instant::now();

        {
            let mut from_batch = SessionOctetsBatch::new_at(
                &stats,
                user_stats.as_ref(),
                UserOctetsDirection::FromClient,
                t0,
            );
            from_batch.record_at(10_000, t0);
            from_batch.record_at(USER_OCTETS_BATCH_FLUSH_BYTES - 10_001, t0);
            assert_eq!(
                user_stats.octets_from_client.load(Ordering::Relaxed),
                0,
                "bytes below 64 KiB within the flush interval must stay buffered"
            );

            // Crossing the 64 KiB threshold flushes the accumulated sum immediately.
            from_batch.record_at(1, t0);
            assert_eq!(
                user_stats.octets_from_client.load(Ordering::Relaxed),
                USER_OCTETS_BATCH_FLUSH_BYTES
            );

            // Remaining tail bytes flush on drop.
            from_batch.record_at(1234, t0);
            assert_eq!(
                user_stats.octets_from_client.load(Ordering::Relaxed),
                USER_OCTETS_BATCH_FLUSH_BYTES
            );
        }
        assert_eq!(
            user_stats.octets_from_client.load(Ordering::Relaxed),
            USER_OCTETS_BATCH_FLUSH_BYTES + 1234
        );

        {
            let mut to_batch = SessionOctetsBatch::new_at(
                &stats,
                user_stats.as_ref(),
                UserOctetsDirection::ToClient,
                t0,
            );
            to_batch.record_at(0, t0);
            to_batch.record_at(4096, t0);
            assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 0);
        }
        assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 4096);
        assert_eq!(
            stats.get_user_total_octets(user),
            USER_OCTETS_BATCH_FLUSH_BYTES + 1234 + 4096
        );
    }

    #[test]
    fn session_octets_batch_flushes_after_interval() {
        let stats = Stats::new();
        let user = "batch-interval-user";
        let user_stats = stats.get_or_create_user_stats_handle(user);
        let t0 = Instant::now();

        let mut batch = SessionOctetsBatch::new_at(
            &stats,
            user_stats.as_ref(),
            UserOctetsDirection::ToClient,
            t0,
        );
        batch.record_at(512, t0 + Duration::from_millis(999));
        assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 0);

        batch.record_at(256, t0 + USER_OCTETS_BATCH_FLUSH_INTERVAL);
        assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 768);

        // Next small write within the new 1s window buffers until drop.
        batch.record_at(
            128,
            t0 + USER_OCTETS_BATCH_FLUSH_INTERVAL + Duration::from_millis(500),
        );
        assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 768);
        drop(batch);
        assert_eq!(user_stats.octets_to_client.load(Ordering::Relaxed), 896);
    }
}

pub(super) fn observe_me_d2c_flush_event(
    stats: &Stats,
    reason: MeD2cFlushReason,
    batch_frames: usize,
    batch_bytes: usize,
    flush_duration_us: Option<u64>,
) {
    stats.increment_me_d2c_flush_reason(reason);
    if batch_frames > 0 || batch_bytes > 0 {
        stats.increment_me_d2c_batches_total();
        stats.add_me_d2c_batch_frames_total(batch_frames as u64);
        stats.add_me_d2c_batch_bytes_total(batch_bytes as u64);
        stats.observe_me_d2c_batch_frames(batch_frames as u64);
        stats.observe_me_d2c_batch_bytes(batch_bytes as u64);
    }
    if let Some(duration_us) = flush_duration_us {
        stats.observe_me_d2c_flush_duration_us(duration_us);
    }
}

pub(super) enum MeWriterResponseOutcome {
    Continue {
        frames: usize,
        bytes: usize,
        flush_immediately: bool,
    },
    Close,
}

/// Accounting targets committed only after buffered S2C bytes are written to the client.
pub(super) struct D2cCommitCtx<'a, 'b, 'c> {
    pub(super) stats: &'a Stats,
    pub(super) user: &'a str,
    pub(super) user_stats: Option<&'a UserStats>,
    pub(super) octets_batch: Option<&'b mut SessionOctetsBatch<'c>>,
    pub(super) bytes_me2c: &'a AtomicU64,
}

impl D2cCommitCtx<'_, '_, '_> {
    fn commit_data(&mut self, frames: u64, bytes: u64, mode: MeD2cWriteMode) {
        if frames == 0 {
            return;
        }
        self.bytes_me2c.fetch_add(bytes, Ordering::Relaxed);
        if let Some(octets_batch) = self.octets_batch.as_deref_mut() {
            octets_batch.record(bytes);
        } else if let Some(user_stats) = self.user_stats {
            self.stats.add_user_octets_to_handle(user_stats, bytes);
        } else {
            self.stats.add_user_octets_to(self.user, bytes);
        }
        self.stats.add_me_d2c_payload_bytes_total(bytes);
        for _ in 0..frames {
            self.stats.increment_me_d2c_data_frames_total();
            self.stats.increment_me_d2c_write_mode(mode);
        }
    }

    fn commit_acks(&self, frames: u64) {
        for _ in 0..frames {
            self.stats.increment_me_d2c_ack_frames_total();
        }
    }
}

#[inline]
fn record_single_quota_write_fail(stats: &Stats, quota_bytes: Option<u64>) {
    if let Some(qb) = quota_bytes {
        stats.add_quota_write_fail_bytes_total(qb);
        stats.increment_quota_write_fail_events_total();
    }
}

/// Accumulates framed ME->client payloads and 4-byte quickacks into a single
/// mutable buffer so they can be encrypted in place and written as one record
/// up to `ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES`.
pub(super) struct D2cWriteBatch {
    buf: Vec<u8>,
    pending_data_frames: u64,
    pending_data_bytes: u64,
    pending_ack_frames: u64,
    pending_quota_bytes: u64,
    pending_quota_events: u64,
}

impl D2cWriteBatch {
    pub(super) fn new() -> Self {
        Self {
            buf: Vec::new(),
            pending_data_frames: 0,
            pending_data_bytes: 0,
            pending_ack_frames: 0,
            pending_quota_bytes: 0,
            pending_quota_events: 0,
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub(super) fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    pub(super) fn reclaim_idle(&mut self) {
        self.buf = Vec::new();
    }

    pub(super) fn shrink_on_exit(&mut self, threshold: usize) {
        if self.buf.capacity() > threshold {
            self.buf.clear();
            self.buf.shrink_to(threshold);
        } else {
            self.buf.clear();
        }
    }

    pub(super) fn maybe_shrink_hysteresis(
        &mut self,
        threshold: usize,
        factor: usize,
        stats: &Stats,
    ) {
        let shrink_trigger = threshold.saturating_mul(factor);
        if self.buf.capacity() > shrink_trigger {
            let cap_before = self.buf.capacity();
            self.buf.shrink_to(threshold);
            let cap_after = self.buf.capacity();
            let bytes_freed = cap_before.saturating_sub(cap_after) as u64;
            stats.observe_me_d2c_frame_buf_shrink(bytes_freed);
        }
    }

    fn clear_pending_metrics(&mut self) {
        self.pending_data_frames = 0;
        self.pending_data_bytes = 0;
        self.pending_ack_frames = 0;
        self.pending_quota_bytes = 0;
        self.pending_quota_events = 0;
    }

    fn record_quota_write_fail(&mut self, stats: &Stats) {
        if self.pending_quota_events > 0 {
            stats.add_quota_write_fail_bytes_total(self.pending_quota_bytes);
            for _ in 0..self.pending_quota_events {
                stats.increment_quota_write_fail_events_total();
            }
            self.pending_quota_bytes = 0;
            self.pending_quota_events = 0;
        }
    }

    pub(super) async fn flush<W>(
        &mut self,
        client_writer: &mut CryptoWriter<W>,
        commit: &mut D2cCommitCtx<'_, '_, '_>,
        cancel: &CancellationToken,
    ) -> Result<()>
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        if self.buf.is_empty() {
            return Ok(());
        }

        let result =
            write_all_in_place_client_or_cancel(client_writer, self.buf.as_mut_slice(), cancel)
                .await;
        self.buf.clear();
        match result {
            Ok(()) => {
                let data_frames = self.pending_data_frames;
                let data_bytes = self.pending_data_bytes;
                let ack_frames = self.pending_ack_frames;
                self.clear_pending_metrics();
                commit.commit_data(data_frames, data_bytes, MeD2cWriteMode::Coalesced);
                commit.commit_acks(ack_frames);
                Ok(())
            }
            Err(err) => {
                self.record_quota_write_fail(commit.stats);
                self.clear_pending_metrics();
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn append_or_write_payload<W>(
        &mut self,
        client_writer: &mut CryptoWriter<W>,
        proto_tag: ProtoTag,
        flags: u32,
        data: &[u8],
        rng: &SecureRandom,
        commit: &mut D2cCommitCtx<'_, '_, '_>,
        quota_bytes: Option<u64>,
        cancel: &CancellationToken,
    ) -> Result<MeD2cWriteMode>
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let quickack = (flags & RPC_FLAG_QUICKACK) != 0;

        let header_res: Result<([u8; 4], usize, usize, usize)> = match proto_tag {
            ProtoTag::Abridged => {
                if !data.len().is_multiple_of(4) {
                    Err(ProxyError::Proxy(format!(
                        "Abridged payload must be 4-byte aligned, got {}",
                        data.len()
                    )))
                } else {
                    let len_words = data.len() / 4;
                    if len_words < 0x7f {
                        let mut first = len_words as u8;
                        if quickack {
                            first |= 0x80;
                        }
                        Ok((
                            [first, 0, 0, 0],
                            1usize,
                            0usize,
                            1usize.saturating_add(data.len()),
                        ))
                    } else if len_words < (1 << 24) {
                        let mut first = 0x7fu8;
                        if quickack {
                            first |= 0x80;
                        }
                        let lw = (len_words as u32).to_le_bytes();
                        Ok((
                            [first, lw[0], lw[1], lw[2]],
                            4usize,
                            0usize,
                            4usize.saturating_add(data.len()),
                        ))
                    } else {
                        Err(ProxyError::Proxy(format!(
                            "Abridged frame too large: {}",
                            data.len()
                        )))
                    }
                }
            }
            ProtoTag::Intermediate | ProtoTag::Secure => {
                let padding_res = if proto_tag == ProtoTag::Secure {
                    if !is_valid_secure_payload_len(data.len()) {
                        Err(ProxyError::Proxy(format!(
                            "Secure payload must be 4-byte aligned, got {}",
                            data.len()
                        )))
                    } else {
                        Ok(secure_padding_len(data.len(), rng))
                    }
                } else {
                    Ok(0)
                };
                match padding_res {
                    Ok(padding_len) => {
                        compute_intermediate_secure_wire_len(data.len(), padding_len, quickack).map(
                            |(len_val, total)| (len_val.to_le_bytes(), 4usize, padding_len, total),
                        )
                    }
                    Err(err) => Err(err),
                }
            }
        };

        let (header, header_len, padding_len, wire_len) = match header_res {
            Ok(parts) => parts,
            Err(err) => {
                let _ = self.flush(client_writer, commit, cancel).await;
                record_single_quota_write_fail(commit.stats, quota_bytes);
                return Err(err);
            }
        };

        if wire_len <= ME_D2C_SINGLE_WRITE_COALESCE_MAX_BYTES {
            if !self.buf.is_empty()
                && self.buf.len().saturating_add(wire_len) > ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES
                && let Err(err) = self.flush(client_writer, commit, cancel).await
            {
                record_single_quota_write_fail(commit.stats, quota_bytes);
                return Err(err);
            }

            self.buf.reserve(wire_len);
            self.buf.extend_from_slice(&header[..header_len]);
            self.buf.extend_from_slice(data);
            if padding_len > 0 {
                let start = self.buf.len();
                self.buf.resize(start + padding_len, 0);
                rng.fill(&mut self.buf[start..]);
            }
            self.pending_data_frames = self.pending_data_frames.saturating_add(1);
            self.pending_data_bytes = self.pending_data_bytes.saturating_add(data.len() as u64);
            if let Some(qb) = quota_bytes {
                self.pending_quota_bytes = self.pending_quota_bytes.saturating_add(qb);
                self.pending_quota_events = self.pending_quota_events.saturating_add(1);
            }
            if self.buf.len() >= ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES {
                self.flush(client_writer, commit, cancel).await?;
            }
            return Ok(MeD2cWriteMode::Coalesced);
        }

        // Oversized frame (> ME_D2C_SINGLE_WRITE_COALESCE_MAX_BYTES): flush earlier coalesced frames first to keep wire order.
        if let Err(err) = self.flush(client_writer, commit, cancel).await {
            record_single_quota_write_fail(commit.stats, quota_bytes);
            return Err(err);
        }

        let split_res = async {
            let mut hdr = header;
            write_all_in_place_client_or_cancel(client_writer, &mut hdr[..header_len], cancel)
                .await?;
            write_all_client_or_cancel(client_writer, data, cancel).await?;
            if padding_len > 0 {
                self.buf.clear();
                self.buf.resize(padding_len, 0);
                rng.fill(self.buf.as_mut_slice());
                let pad_res = write_all_in_place_client_or_cancel(
                    client_writer,
                    self.buf.as_mut_slice(),
                    cancel,
                )
                .await;
                self.buf.clear();
                pad_res?;
            }
            Ok(())
        }
        .await;

        if let Err(err) = split_res {
            record_single_quota_write_fail(commit.stats, quota_bytes);
            return Err(err);
        }

        commit.commit_data(1, data.len() as u64, MeD2cWriteMode::Split);
        Ok(MeD2cWriteMode::Split)
    }

    pub(super) async fn append_ack<W>(
        &mut self,
        client_writer: &mut CryptoWriter<W>,
        proto_tag: ProtoTag,
        confirm: u32,
        commit: &mut D2cCommitCtx<'_, '_, '_>,
        cancel: &CancellationToken,
    ) -> Result<()>
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        if !self.buf.is_empty()
            && self.buf.len().saturating_add(4) > ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES
        {
            self.flush(client_writer, commit, cancel).await?;
        }
        let bytes = if proto_tag == ProtoTag::Abridged {
            confirm.to_be_bytes()
        } else {
            confirm.to_le_bytes()
        };
        self.buf.extend_from_slice(&bytes);
        self.pending_ack_frames = self.pending_ack_frames.saturating_add(1);
        if self.buf.len() >= ME_D2C_CROSS_FRAME_COALESCE_MAX_BYTES {
            self.flush(client_writer, commit, cancel).await?;
        }
        Ok(())
    }
}

/// Consumes rate-limit budget without breaking coalescing when tokens are immediately
/// available; flushes any buffered S2C bytes only right before sleeping for refill.
#[allow(clippy::too_many_arguments)]
async fn wait_for_traffic_budget_flushing_batch<W>(
    lease: Option<&Arc<TrafficLease>>,
    direction: RateDirection,
    bytes: u64,
    cancel: &CancellationToken,
    write_batch: &mut D2cWriteBatch,
    client_writer: &mut CryptoWriter<W>,
    commit: &mut D2cCommitCtx<'_, '_, '_>,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    if bytes == 0 {
        return Ok(());
    }
    let Some(lease) = lease else {
        return Ok(());
    };
    let consume = lease.try_consume(direction, bytes);
    if consume.granted >= bytes {
        return Ok(());
    }
    if !write_batch.is_empty() {
        write_batch.flush(client_writer, commit, cancel).await?;
    }
    let remaining = bytes.saturating_sub(consume.granted);
    wait_for_traffic_budget_or_cancel(
        Some(lease),
        direction,
        remaining,
        cancel,
        commit.stats,
        None,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn process_me_writer_response<W>(
    response: MeResponse,
    client_writer: &mut CryptoWriter<W>,
    proto_tag: ProtoTag,
    rng: &SecureRandom,
    frame_buf: &mut Vec<u8>,
    stats: &Stats,
    user: &str,
    quota_user_stats: Option<&UserStats>,
    quota_limit: Option<u64>,
    quota_soft_overshoot_bytes: u64,
    bytes_me2c: &AtomicU64,
    conn_id: u64,
    ack_flush_immediate: bool,
    batched: bool,
) -> Result<MeWriterResponseOutcome>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let quota_handle = quota_limit.map(|_| stats.current_user_quota_handle(user));
    process_me_writer_response_with_traffic_lease(
        response,
        client_writer,
        proto_tag,
        rng,
        frame_buf,
        stats,
        user,
        quota_user_stats,
        quota_handle.as_ref(),
        quota_limit,
        quota_soft_overshoot_bytes,
        None,
        &CancellationToken::new(),
        bytes_me2c,
        conn_id,
        ack_flush_immediate,
        batched,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_me_writer_response_with_traffic_lease<W>(
    response: MeResponse,
    client_writer: &mut CryptoWriter<W>,
    proto_tag: ProtoTag,
    rng: &SecureRandom,
    frame_buf: &mut Vec<u8>,
    stats: &Stats,
    user: &str,
    quota_user_stats: Option<&UserStats>,
    quota_handle: Option<&UserQuotaHandle>,
    quota_limit: Option<u64>,
    quota_soft_overshoot_bytes: u64,
    traffic_lease: Option<&Arc<TrafficLease>>,
    cancel: &CancellationToken,
    bytes_me2c: &AtomicU64,
    conn_id: u64,
    ack_flush_immediate: bool,
    batched: bool,
) -> Result<MeWriterResponseOutcome>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut write_batch = D2cWriteBatch {
        buf: std::mem::take(frame_buf),
        pending_data_frames: 0,
        pending_data_bytes: 0,
        pending_ack_frames: 0,
        pending_quota_bytes: 0,
        pending_quota_events: 0,
    };
    let result = process_me_writer_response_with_batch(
        response,
        client_writer,
        proto_tag,
        rng,
        &mut write_batch,
        true,
        stats,
        user,
        quota_user_stats,
        None,
        quota_handle,
        quota_limit,
        quota_soft_overshoot_bytes,
        traffic_lease,
        cancel,
        bytes_me2c,
        conn_id,
        ack_flush_immediate,
        batched,
    )
    .await;
    *frame_buf = write_batch.buf;
    result
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn process_me_writer_response_with_batch<W>(
    response: MeResponse,
    client_writer: &mut CryptoWriter<W>,
    proto_tag: ProtoTag,
    rng: &SecureRandom,
    write_batch: &mut D2cWriteBatch,
    flush_each_frame: bool,
    stats: &Stats,
    user: &str,
    user_stats: Option<&UserStats>,
    octets_batch: Option<&mut SessionOctetsBatch<'_>>,
    quota_handle: Option<&UserQuotaHandle>,
    quota_limit: Option<u64>,
    quota_soft_overshoot_bytes: u64,
    traffic_lease: Option<&Arc<TrafficLease>>,
    cancel: &CancellationToken,
    bytes_me2c: &AtomicU64,
    conn_id: u64,
    ack_flush_immediate: bool,
    batched: bool,
) -> Result<MeWriterResponseOutcome>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut commit = D2cCommitCtx {
        stats,
        user,
        user_stats,
        octets_batch,
        bytes_me2c,
    };
    match response {
        MeResponse::Data { flags, data, .. } => {
            if batched {
                trace!(conn_id, bytes = data.len(), flags, "ME->C data (batched)");
            } else {
                trace!(conn_id, bytes = data.len(), flags, "ME->C data");
            }
            let data_len = data.len() as u64;
            if let (Some(limit), Some(quota_handle)) = (quota_limit, quota_handle) {
                let soft_limit = quota_soft_cap(limit, quota_soft_overshoot_bytes);
                match reserve_user_quota_with_yield(
                    quota_handle,
                    data_len,
                    soft_limit,
                    stats,
                    cancel,
                    None,
                )
                .await
                {
                    Ok(_) => {}
                    Err(err) => {
                        // Best-effort flush of earlier authorized frames before surfacing the error.
                        let _ = write_batch.flush(client_writer, &mut commit, cancel).await;
                        return match err {
                            MiddleQuotaReserveError::LimitExceeded => {
                                stats.increment_me_d2c_quota_reject_total(
                                    MeD2cQuotaRejectStage::PreWrite,
                                );
                                Err(ProxyError::DataQuotaExceeded {
                                    user: user.to_string(),
                                })
                            }
                            MiddleQuotaReserveError::Contended => Err(ProxyError::Proxy(
                                "ME D->C quota reservation contended".into(),
                            )),
                            MiddleQuotaReserveError::Cancelled => Err(ProxyError::Proxy(
                                "ME D->C quota reservation cancelled".into(),
                            )),
                            MiddleQuotaReserveError::DeadlineExceeded => Err(ProxyError::Proxy(
                                "ME D->C quota reservation deadline exceeded".into(),
                            )),
                        };
                    }
                }
            }
            let quota_bytes = quota_limit.map(|_| data_len);
            if let Err(err) = wait_for_traffic_budget_flushing_batch(
                traffic_lease,
                RateDirection::Down,
                data_len,
                cancel,
                write_batch,
                client_writer,
                &mut commit,
            )
            .await
            {
                record_single_quota_write_fail(commit.stats, quota_bytes);
                return Err(err);
            }

            let _write_mode = write_batch
                .append_or_write_payload(
                    client_writer,
                    proto_tag,
                    flags,
                    &data,
                    rng,
                    &mut commit,
                    quota_bytes,
                    cancel,
                )
                .await?;
            if flush_each_frame {
                write_batch
                    .flush(client_writer, &mut commit, cancel)
                    .await?;
            }

            Ok(MeWriterResponseOutcome::Continue {
                frames: 1,
                bytes: data.len(),
                flush_immediately: false,
            })
        }
        MeResponse::Ack(confirm) => {
            if batched {
                trace!(conn_id, confirm, "ME->C quickack (batched)");
            } else {
                trace!(conn_id, confirm, "ME->C quickack");
            }
            wait_for_traffic_budget_flushing_batch(
                traffic_lease,
                RateDirection::Down,
                4,
                cancel,
                write_batch,
                client_writer,
                &mut commit,
            )
            .await?;
            write_batch
                .append_ack(client_writer, proto_tag, confirm, &mut commit, cancel)
                .await?;
            if flush_each_frame {
                write_batch
                    .flush(client_writer, &mut commit, cancel)
                    .await?;
            }

            Ok(MeWriterResponseOutcome::Continue {
                frames: 1,
                bytes: 4,
                flush_immediately: ack_flush_immediate,
            })
        }
        MeResponse::Close => {
            if batched {
                debug!(conn_id, "ME sent close (batched)");
            } else {
                debug!(conn_id, "ME sent close");
            }
            Ok(MeWriterResponseOutcome::Close)
        }
    }
}

/// Computes the intermediate/secure wire length while rejecting lossy casts.
pub(in crate::proxy::middle_relay) fn compute_intermediate_secure_wire_len(
    data_len: usize,
    padding_len: usize,
    quickack: bool,
) -> Result<(u32, usize)> {
    let wire_len = data_len
        .checked_add(padding_len)
        .ok_or_else(|| ProxyError::Proxy("Frame length overflow".into()))?;
    let len_val = crate::protocol::framing::encode_intermediate_header(wire_len, quickack)
        .ok_or_else(|| {
            ProxyError::Proxy(format!("Intermediate/Secure frame too large: {wire_len}"))
        })?;
    let total = 4usize
        .checked_add(wire_len)
        .ok_or_else(|| ProxyError::Proxy("Frame buffer size overflow".into()))?;
    Ok((len_val, total))
}

#[cfg(test)]
pub(super) async fn write_client_payload<W>(
    client_writer: &mut CryptoWriter<W>,
    proto_tag: ProtoTag,
    flags: u32,
    data: &[u8],
    rng: &SecureRandom,
    frame_buf: &mut Vec<u8>,
    cancel: &CancellationToken,
) -> Result<MeD2cWriteMode>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let stats = Stats::new();
    let bytes_me2c = AtomicU64::new(0);
    let mut commit = D2cCommitCtx {
        stats: &stats,
        user: "",
        user_stats: None,
        octets_batch: None,
        bytes_me2c: &bytes_me2c,
    };
    let mut batch = D2cWriteBatch {
        buf: std::mem::take(frame_buf),
        pending_data_frames: 0,
        pending_data_bytes: 0,
        pending_ack_frames: 0,
        pending_quota_bytes: 0,
        pending_quota_events: 0,
    };
    batch.buf.clear();
    let mode_res = batch
        .append_or_write_payload(
            client_writer,
            proto_tag,
            flags,
            data,
            rng,
            &mut commit,
            None,
            cancel,
        )
        .await;
    let res = match mode_res {
        Ok(mode) => batch
            .flush(client_writer, &mut commit, cancel)
            .await
            .map(|()| mode),
        Err(err) => Err(err),
    };
    *frame_buf = batch.buf;
    res
}

pub(super) async fn write_all_in_place_client_or_cancel<W>(
    client_writer: &mut CryptoWriter<W>,
    bytes: &mut [u8],
    cancel: &CancellationToken,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ProxyError::MiddleClientWriterCancelled),
        result = client_writer.write_all_in_place(bytes) => result.map_err(ProxyError::Io),
    }
}

pub(super) async fn write_all_client_or_cancel<W>(
    client_writer: &mut CryptoWriter<W>,
    bytes: &[u8],
    cancel: &CancellationToken,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ProxyError::MiddleClientWriterCancelled),
        result = client_writer.write_all(bytes) => result.map_err(ProxyError::Io),
    }
}

pub(super) async fn flush_client_or_cancel<W>(
    client_writer: &mut CryptoWriter<W>,
    cancel: &CancellationToken,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ProxyError::MiddleClientWriterCancelled),
        result = client_writer.flush() => result.map_err(ProxyError::Io),
    }
}
