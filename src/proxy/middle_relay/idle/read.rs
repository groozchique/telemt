use bytes::BytesMut;

use super::*;

const MAX_INITIAL_FRAME_ALLOC: usize = 64 * 1024;
const MIN_FRAME_READ_SPARE: usize = 4 * 1024;

fn relay_pressure_eviction_error(forensics: &RelayForensicsState) -> ProxyError {
    info!(
        conn_id = forensics.conn_id,
        trace_id = format_args!("0x{:016x}", forensics.trace_id),
        user = %forensics.user,
        "Middle-relay pressure eviction for idle-candidate session"
    );
    ProxyError::Proxy(RELAY_PRESSURE_EVICTION_ERROR.to_string())
}

fn compute_hard_deadline(
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &RelayClientIdleState,
    session_started_at: Instant,
    last_downstream_activity_ms: u64,
) -> Instant {
    let mut deadline = idle_state.last_client_frame_at + idle_policy.hard_idle;
    if idle_policy.grace_after_downstream_activity.is_zero() {
        return deadline;
    }

    let downstream_at = session_started_at + Duration::from_millis(last_downstream_activity_ms);
    if downstream_at > idle_state.last_client_frame_at {
        let grace_deadline = downstream_at + idle_policy.grace_after_downstream_activity;
        if grace_deadline > deadline {
            deadline = grace_deadline;
        }
    }
    deadline
}

#[allow(clippy::too_many_arguments)]
fn next_idle_read_timeout(
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
    forensics: &RelayForensicsState,
    stats: &Stats,
    shared: &ProxySharedState,
    read_label: &'static str,
) -> Duration {
    if !idle_policy.enabled {
        return idle_policy.legacy_frame_read_timeout;
    }

    let now = Instant::now();
    let downstream_ms = last_downstream_activity_ms.load(Ordering::Relaxed);
    let hard_deadline =
        compute_hard_deadline(idle_policy, idle_state, session_started_at, downstream_ms);
    if !idle_state.soft_idle_marked
        && now.saturating_duration_since(idle_state.last_client_frame_at) >= idle_policy.soft_idle
    {
        idle_state.soft_idle_marked = true;
        if mark_relay_idle_candidate_in(shared, forensics.conn_id) {
            stats.increment_relay_idle_soft_mark_total();
        }
        info!(
            trace_id = format_args!("0x{:016x}", forensics.trace_id),
            conn_id = forensics.conn_id,
            user = %forensics.user,
            read_label,
            soft_idle_secs = idle_policy.soft_idle.as_secs(),
            hard_idle_secs = idle_policy.hard_idle.as_secs(),
            grace_secs = idle_policy.grace_after_downstream_activity.as_secs(),
            "Middle-relay soft idle mark"
        );
    }

    let soft_deadline = idle_state.last_client_frame_at + idle_policy.soft_idle;
    let next_deadline = if idle_state.soft_idle_marked {
        hard_deadline
    } else {
        soft_deadline.min(hard_deadline)
    };
    let remaining = next_deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        Duration::from_millis(1)
    } else {
        remaining
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_idle_read_timeout(
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
    forensics: &RelayForensicsState,
    stats: &Stats,
    shared: &ProxySharedState,
    read_label: &'static str,
) -> Result<()> {
    if !idle_policy.enabled {
        return Err(ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("middle-relay client frame read timeout while reading {read_label}"),
        )));
    }

    let now = Instant::now();
    let downstream_ms = last_downstream_activity_ms.load(Ordering::Relaxed);
    let hard_deadline =
        compute_hard_deadline(idle_policy, idle_state, session_started_at, downstream_ms);
    if now >= hard_deadline {
        if idle_state.soft_idle_marked {
            clear_relay_idle_candidate_in(shared, forensics.conn_id);
        }
        stats.increment_relay_idle_hard_close_total();
        let client_idle_secs = now
            .saturating_duration_since(idle_state.last_client_frame_at)
            .as_secs();
        let downstream_idle_secs = now
            .saturating_duration_since(session_started_at + Duration::from_millis(downstream_ms))
            .as_secs();
        warn!(
            trace_id = format_args!("0x{:016x}", forensics.trace_id),
            conn_id = forensics.conn_id,
            user = %forensics.user,
            read_label,
            client_idle_secs,
            downstream_idle_secs,
            soft_idle_secs = idle_policy.soft_idle.as_secs(),
            hard_idle_secs = idle_policy.hard_idle.as_secs(),
            grace_secs = idle_policy.grace_after_downstream_activity.as_secs(),
            "Middle-relay hard idle close"
        );
        return Err(ProxyError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "middle-relay hard idle timeout while reading {read_label}: client_idle_secs={client_idle_secs}, downstream_idle_secs={downstream_idle_secs}, soft_idle_secs={}, hard_idle_secs={}, grace_secs={}",
                idle_policy.soft_idle.as_secs(),
                idle_policy.hard_idle.as_secs(),
                idle_policy.grace_after_downstream_activity.as_secs(),
            ),
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_exact_with_policy<R>(
    client_reader: &mut CryptoReader<R>,
    buf: &mut [u8],
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
    forensics: &RelayForensicsState,
    stats: &Stats,
    shared: &ProxySharedState,
    read_label: &'static str,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut filled = 0usize;
    let mut pressure_rx: Option<watch::Receiver<u64>> = None;
    let mut pressure_watch_open = true;
    while filled < buf.len() {
        let timeout_window = next_idle_read_timeout(
            idle_policy,
            idle_state,
            last_downstream_activity_ms,
            session_started_at,
            forensics,
            stats,
            shared,
            read_label,
        );

        let read_res = if idle_policy.enabled && idle_state.soft_idle_marked {
            let rx = pressure_rx.get_or_insert_with(|| subscribe_relay_pressure_in(shared));
            if maybe_evict_idle_candidate_on_pressure_in(
                shared,
                forensics.conn_id,
                &mut idle_state.seen_pressure_seq,
                stats,
            ) {
                idle_state.soft_idle_marked = false;
                return Err(relay_pressure_eviction_error(forensics));
            }
            let sleep = tokio::time::sleep(timeout_window);
            tokio::pin!(sleep);
            tokio::select! {
                res = client_reader.read(&mut buf[filled..]) => Ok(res),
                _ = &mut sleep => Err(()),
                changed = rx.changed(), if pressure_watch_open => {
                    match changed {
                        Ok(()) => {
                            if maybe_evict_idle_candidate_on_pressure_in(
                                shared,
                                forensics.conn_id,
                                &mut idle_state.seen_pressure_seq,
                                stats,
                            ) {
                                idle_state.soft_idle_marked = false;
                                return Err(relay_pressure_eviction_error(forensics));
                            }
                        }
                        Err(_) => {
                            pressure_watch_open = false;
                        }
                    }
                    continue;
                }
            }
        } else {
            timeout(timeout_window, client_reader.read(&mut buf[filled..]))
                .await
                .map_err(|_| ())
        };

        match read_res {
            Ok(Ok(0)) => {
                return Err(ProxyError::Io(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )));
            }
            Ok(Ok(n)) => {
                filled = filled.saturating_add(n);
            }
            Ok(Err(e)) => return Err(ProxyError::Io(e)),
            Err(()) => {
                handle_idle_read_timeout(
                    idle_policy,
                    idle_state,
                    last_downstream_activity_ms,
                    session_started_at,
                    forensics,
                    stats,
                    shared,
                    read_label,
                )?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn read_exact_buf_with_policy<R>(
    client_reader: &mut CryptoReader<R>,
    buf: &mut BytesMut,
    target_len: usize,
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
    forensics: &RelayForensicsState,
    stats: &Stats,
    shared: &ProxySharedState,
    read_label: &'static str,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut pressure_rx: Option<watch::Receiver<u64>> = None;
    let mut pressure_watch_open = true;
    while buf.len() < target_len {
        let timeout_window = next_idle_read_timeout(
            idle_policy,
            idle_state,
            last_downstream_activity_ms,
            session_started_at,
            forensics,
            stats,
            shared,
            read_label,
        );
        let remaining = target_len - buf.len();
        let spare = buf.capacity().saturating_sub(buf.len());
        if spare < remaining.min(MIN_FRAME_READ_SPARE) {
            buf.reserve(remaining.min(MAX_INITIAL_FRAME_ALLOC));
        }

        let read_res = if idle_policy.enabled && idle_state.soft_idle_marked {
            let rx = pressure_rx.get_or_insert_with(|| subscribe_relay_pressure_in(shared));
            if maybe_evict_idle_candidate_on_pressure_in(
                shared,
                forensics.conn_id,
                &mut idle_state.seen_pressure_seq,
                stats,
            ) {
                idle_state.soft_idle_marked = false;
                return Err(relay_pressure_eviction_error(forensics));
            }
            let sleep = tokio::time::sleep(timeout_window);
            tokio::pin!(sleep);
            let mut limited = (&mut *client_reader).take(remaining as u64);
            tokio::select! {
                res = limited.read_buf(buf) => Ok(res),
                _ = &mut sleep => Err(()),
                changed = rx.changed(), if pressure_watch_open => {
                    match changed {
                        Ok(()) => {
                            if maybe_evict_idle_candidate_on_pressure_in(
                                shared,
                                forensics.conn_id,
                                &mut idle_state.seen_pressure_seq,
                                stats,
                            ) {
                                idle_state.soft_idle_marked = false;
                                return Err(relay_pressure_eviction_error(forensics));
                            }
                        }
                        Err(_) => {
                            pressure_watch_open = false;
                        }
                    }
                    continue;
                }
            }
        } else {
            let mut limited = (&mut *client_reader).take(remaining as u64);
            timeout(timeout_window, limited.read_buf(buf))
                .await
                .map_err(|_| ())
        };

        match read_res {
            Ok(Ok(0)) => {
                return Err(ProxyError::Io(std::io::Error::from(
                    std::io::ErrorKind::UnexpectedEof,
                )));
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(ProxyError::Io(e)),
            Err(()) => {
                handle_idle_read_timeout(
                    idle_policy,
                    idle_state,
                    last_downstream_activity_ms,
                    session_started_at,
                    forensics,
                    stats,
                    shared,
                    read_label,
                )?;
            }
        }
    }

    Ok(())
}

pub(crate) async fn read_client_payload_with_idle_policy_in<R>(
    client_reader: &mut CryptoReader<R>,
    proto_tag: ProtoTag,
    max_frame: usize,
    buffer_pool: &Arc<BufferPool>,
    forensics: &RelayForensicsState,
    frame_counter: &mut u64,
    stats: &Stats,
    shared: &ProxySharedState,
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
) -> Result<Option<(PooledBuffer, bool)>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    const LEGACY_MAX_CONSECUTIVE_ZERO_LEN_FRAMES: u32 = 4;

    let mut consecutive_zero_len_frames = 0u32;
    loop {
        let (len, quickack, raw_len_bytes) = match proto_tag {
            ProtoTag::Abridged => {
                let mut first = [0u8; 1];
                match read_exact_with_policy(
                    client_reader,
                    &mut first,
                    idle_policy,
                    idle_state,
                    last_downstream_activity_ms,
                    session_started_at,
                    forensics,
                    stats,
                    shared,
                    "abridged.first_len_byte",
                )
                .await
                {
                    Ok(()) => {}
                    Err(ProxyError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                }

                let quickack = (first[0] & 0x80) != 0;
                let len_words = if (first[0] & 0x7f) == 0x7f {
                    let mut ext = [0u8; 3];
                    read_exact_with_policy(
                        client_reader,
                        &mut ext,
                        idle_policy,
                        idle_state,
                        last_downstream_activity_ms,
                        session_started_at,
                        forensics,
                        stats,
                        shared,
                        "abridged.extended_len",
                    )
                    .await?;
                    u32::from_le_bytes([ext[0], ext[1], ext[2], 0]) as usize
                } else {
                    (first[0] & 0x7f) as usize
                };

                let len = len_words
                    .checked_mul(4)
                    .ok_or_else(|| ProxyError::Proxy("Abridged frame length overflow".into()))?;
                (len, quickack, None)
            }
            ProtoTag::Intermediate | ProtoTag::Secure => {
                let mut len_buf = [0u8; 4];
                match read_exact_with_policy(
                    client_reader,
                    &mut len_buf,
                    idle_policy,
                    idle_state,
                    last_downstream_activity_ms,
                    session_started_at,
                    forensics,
                    stats,
                    shared,
                    "len_prefix",
                )
                .await
                {
                    Ok(()) => {}
                    Err(ProxyError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Ok(None);
                    }
                    Err(e) => return Err(e),
                }
                let header = crate::protocol::framing::parse_intermediate_header(len_buf);
                (header.wire_len, header.quickack, Some(len_buf))
            }
        };

        if len == 0 {
            idle_state.on_client_tiny_frame(Instant::now());
            idle_state.tiny_frame_debt = idle_state
                .tiny_frame_debt
                .saturating_add(TINY_FRAME_DEBT_PER_TINY);
            if idle_state.tiny_frame_debt >= TINY_FRAME_DEBT_LIMIT {
                stats.increment_relay_protocol_desync_close_total();
                return Err(ProxyError::Proxy(format!(
                    "Tiny frame overhead limit exceeded: debt={}, conn_id={}",
                    idle_state.tiny_frame_debt, forensics.conn_id
                )));
            }

            if !idle_policy.enabled {
                consecutive_zero_len_frames = consecutive_zero_len_frames.saturating_add(1);
                if consecutive_zero_len_frames > LEGACY_MAX_CONSECUTIVE_ZERO_LEN_FRAMES {
                    stats.increment_relay_protocol_desync_close_total();
                    return Err(ProxyError::Proxy(
                        "Excessive zero-length abridged frames".to_string(),
                    ));
                }
            }
            continue;
        }
        if len < 4 && proto_tag != ProtoTag::Abridged {
            warn!(
                trace_id = format_args!("0x{:016x}", forensics.trace_id),
                conn_id = forensics.conn_id,
                user = %forensics.user,
                len,
                proto = ?proto_tag,
                "Frame too small — corrupt or probe"
            );
            stats.increment_relay_protocol_desync_close_total();
            return Err(ProxyError::Proxy(format!("Frame too small: {len}")));
        }
        if proto_tag == ProtoTag::Intermediate && len % 4 != 0 {
            warn!(
                trace_id = format_args!("0x{:016x}", forensics.trace_id),
                conn_id = forensics.conn_id,
                user = %forensics.user,
                len,
                proto = ?proto_tag,
                "Intermediate frame length not 4-byte aligned"
            );
            stats.increment_relay_protocol_desync_close_total();
            return Err(ProxyError::Proxy(format!(
                "Invalid intermediate frame alignment: {len}"
            )));
        }

        if len > max_frame {
            return Err(report_desync_frame_too_large_in(
                shared,
                forensics,
                proto_tag,
                *frame_counter,
                max_frame,
                len,
                raw_len_bytes,
                stats,
            ));
        }

        let secure_payload_len = if proto_tag == ProtoTag::Secure {
            match secure_payload_len_from_wire_len(len) {
                Some(payload_len) => payload_len,
                None => {
                    stats.increment_secure_padding_invalid();
                    stats.increment_relay_protocol_desync_close_total();
                    return Err(ProxyError::Proxy(format!(
                        "Invalid secure frame length: {len}"
                    )));
                }
            }
        } else {
            len
        };

        let mut payload = if len > MAX_INITIAL_FRAME_ALLOC {
            // Keep oversized frames unpooled and grow incrementally in
            // `read_exact_buf_with_policy` as bytes actually arrive.
            buffer_pool.acquire_sized(0)
        } else {
            buffer_pool.acquire_sized(len)
        };
        debug_assert!(payload.is_empty());
        read_exact_buf_with_policy(
            client_reader,
            &mut payload,
            len,
            idle_policy,
            idle_state,
            last_downstream_activity_ms,
            session_started_at,
            forensics,
            stats,
            shared,
            "payload",
        )
        .await?;

        // Secure Intermediate strips only non-aligned tail padding; full-word
        // padding is indistinguishable from payload in VersionD framing.
        if proto_tag == ProtoTag::Secure {
            payload.truncate(secure_payload_len);
        }
        *frame_counter += 1;
        let was_soft_idle = idle_state.soft_idle_marked;
        idle_state.on_client_frame(Instant::now());
        idle_state.tiny_frame_debt = idle_state.tiny_frame_debt.saturating_sub(1);
        if was_soft_idle {
            clear_relay_idle_candidate_in(shared, forensics.conn_id);
        }
        return Ok(Some((payload, quickack)));
    }
}

#[cfg(test)]
pub(crate) async fn read_client_payload_with_idle_policy<R>(
    client_reader: &mut CryptoReader<R>,
    proto_tag: ProtoTag,
    max_frame: usize,
    buffer_pool: &Arc<BufferPool>,
    forensics: &RelayForensicsState,
    frame_counter: &mut u64,
    stats: &Stats,
    idle_policy: &RelayClientIdlePolicy,
    idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
) -> Result<Option<(PooledBuffer, bool)>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let shared = ProxySharedState::new();
    read_client_payload_with_idle_policy_in(
        client_reader,
        proto_tag,
        max_frame,
        buffer_pool,
        forensics,
        frame_counter,
        stats,
        shared.as_ref(),
        idle_policy,
        idle_state,
        last_downstream_activity_ms,
        session_started_at,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn read_client_payload_legacy<R>(
    client_reader: &mut CryptoReader<R>,
    proto_tag: ProtoTag,
    max_frame: usize,
    frame_read_timeout: Duration,
    buffer_pool: &Arc<BufferPool>,
    forensics: &RelayForensicsState,
    frame_counter: &mut u64,
    stats: &Stats,
) -> Result<Option<(PooledBuffer, bool)>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let now = Instant::now();
    let shared = ProxySharedState::new();
    let mut idle_state = RelayClientIdleState::new(now);
    let last_downstream_activity_ms = AtomicU64::new(0);
    let idle_policy = RelayClientIdlePolicy::disabled(frame_read_timeout);
    read_client_payload_with_idle_policy_in(
        client_reader,
        proto_tag,
        max_frame,
        buffer_pool,
        forensics,
        frame_counter,
        stats,
        shared.as_ref(),
        &idle_policy,
        &mut idle_state,
        &last_downstream_activity_ms,
        now,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn read_client_payload<R>(
    client_reader: &mut CryptoReader<R>,
    proto_tag: ProtoTag,
    max_frame: usize,
    frame_read_timeout: Duration,
    buffer_pool: &Arc<BufferPool>,
    forensics: &RelayForensicsState,
    frame_counter: &mut u64,
    stats: &Stats,
) -> Result<Option<(PooledBuffer, bool)>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    read_client_payload_legacy(
        client_reader,
        proto_tag,
        max_frame,
        frame_read_timeout,
        buffer_pool,
        forensics,
        frame_counter,
        stats,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::AesCtr;
    use tokio::io::{AsyncWriteExt, duplex};

    fn make_forensics(conn_id: u64, started_at: Instant) -> RelayForensicsState {
        RelayForensicsState {
            trace_id: 0xC000_0000 + conn_id,
            conn_id,
            user: format!("read-test-user-{conn_id}"),
            peer: "127.0.0.1:50000".parse().unwrap(),
            peer_hash: hash_ip("127.0.0.1".parse().unwrap()),
            started_at,
            bytes_c2me: 0,
            bytes_me2c: Arc::new(AtomicU64::new(0)),
            desync_all_full: false,
        }
    }

    #[test]
    fn next_idle_read_timeout_sleeps_to_next_deadline_without_one_second_poll_cap() {
        let shared = ProxySharedState::new();
        let stats = Stats::new();
        let now = Instant::now();
        let forensics = make_forensics(77, now);
        let policy = RelayClientIdlePolicy {
            enabled: true,
            soft_idle: Duration::from_secs(120),
            hard_idle: Duration::from_secs(360),
            grace_after_downstream_activity: Duration::from_secs(30),
            legacy_frame_read_timeout: Duration::from_secs(360),
        };
        let mut idle_state = RelayClientIdleState::new(now);
        let downstream = AtomicU64::new(0);

        let before_soft = next_idle_read_timeout(
            &policy,
            &mut idle_state,
            &downstream,
            now,
            &forensics,
            &stats,
            shared.as_ref(),
            "len_prefix",
        );
        assert!(
            before_soft > Duration::from_secs(100),
            "timeout before soft idle must target soft_deadline directly, got {before_soft:?}"
        );
        assert!(!idle_state.soft_idle_marked);

        idle_state.soft_idle_marked = true;
        let after_soft = next_idle_read_timeout(
            &policy,
            &mut idle_state,
            &downstream,
            now,
            &forensics,
            &stats,
            shared.as_ref(),
            "len_prefix",
        );
        assert!(
            after_soft > Duration::from_secs(300),
            "timeout after soft idle must target hard_deadline directly, got {after_soft:?}"
        );
    }

    #[tokio::test]
    async fn read_buf_pipelined_frames_preserve_boundaries_and_sizing_tiers() {
        let (reader, mut writer) = duplex(256 * 1024);
        let key = [0x11u8; 32];
        let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));
        let mut enc = AesCtr::new(&key, 0);

        let small_payload: Vec<u8> = (0..128u32).map(|i| (i & 0xff) as u8).collect();
        let medium_payload: Vec<u8> = (0..8192u32).map(|i| ((i * 3) & 0xff) as u8).collect();
        let large_payload: Vec<u8> = (0..70_000u32).map(|i| ((i * 7) & 0xff) as u8).collect();

        let mut wire = Vec::new();
        for p in [&small_payload, &medium_payload, &large_payload] {
            wire.extend_from_slice(&(p.len() as u32).to_le_bytes());
            wire.extend_from_slice(p);
        }
        let encrypted = enc.encrypt(&wire);

        let writer_task = tokio::spawn(async move {
            // Deliver in uneven chunks to exercise multi-call read_buf loop.
            for chunk in encrypted.chunks(1021) {
                writer.write_all(chunk).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        });

        let buffer_pool = Arc::new(BufferPool::with_config(64 * 1024, 16));
        let stats = Stats::new();
        let now = Instant::now();
        let forensics = make_forensics(78, now);
        let mut frame_counter = 0u64;

        let (f1, _) = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024 * 1024,
            Duration::from_secs(5),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(f1.as_ref(), small_payload.as_slice());
        assert!(!f1.is_pooled());
        assert!(f1.capacity() <= 4096);

        let (f2, _) = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024 * 1024,
            Duration::from_secs(5),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(f2.as_ref(), medium_payload.as_slice());
        assert!(f2.is_pooled());

        let (f3, _) = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024 * 1024,
            Duration::from_secs(5),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(f3.as_ref(), large_payload.as_slice());
        assert!(!f3.is_pooled());

        let eof = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024 * 1024,
            Duration::from_secs(5),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await
        .unwrap();
        assert!(eof.is_none());
        assert_eq!(frame_counter, 3);
        drop((f1, f2, f3));
        assert_eq!(buffer_pool.stats().replaced_nonstandard, 0);
        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn read_buf_mid_payload_eof_returns_unexpected_eof() {
        let (reader, mut writer) = duplex(1024);
        let key = [0x22u8; 32];
        let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));
        let mut enc = AesCtr::new(&key, 0);

        let mut wire = Vec::new();
        wire.extend_from_slice(&32u32.to_le_bytes());
        wire.extend_from_slice(&[0xAA; 10]);
        writer.write_all(&enc.encrypt(&wire)).await.unwrap();
        drop(writer);

        let buffer_pool = Arc::new(BufferPool::new());
        let stats = Stats::new();
        let forensics = make_forensics(79, Instant::now());
        let mut frame_counter = 0u64;

        let res = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024,
            Duration::from_secs(2),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await;
        assert!(
            matches!(res, Err(ProxyError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
        );
    }

    #[tokio::test]
    async fn intermediate_rejects_non_4byte_aligned_frame() {
        let (reader, mut writer) = duplex(1024);
        let key = [0x33u8; 32];
        let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));
        let mut enc = AesCtr::new(&key, 0);

        let mut wire = Vec::new();
        wire.extend_from_slice(&5u32.to_le_bytes());
        wire.extend_from_slice(&[0x11; 5]);
        writer.write_all(&enc.encrypt(&wire)).await.unwrap();
        drop(writer);

        let buffer_pool = Arc::new(BufferPool::new());
        let stats = Stats::new();
        let forensics = make_forensics(80, Instant::now());
        let mut frame_counter = 0u64;

        let res = read_client_payload(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            1024,
            Duration::from_secs(2),
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
        )
        .await;
        assert!(matches!(
            res,
            Err(ProxyError::Proxy(ref msg)) if msg.contains("alignment")
        ));
        assert_eq!(stats.get_relay_protocol_desync_close_total(), 1);
    }

    #[tokio::test]
    async fn oversized_16mib_header_eof_does_not_preallocate_full_frame() {
        const SIXTEEN_MIB: usize = 16 * 1024 * 1024;
        let key = [0x44u8; 32];
        let buffer_pool = Arc::new(BufferPool::with_config(64 * 1024, 16));
        let stats = Stats::new();
        let shared = ProxySharedState::new();
        let now = Instant::now();
        let forensics = make_forensics(81, now);
        let idle_policy = RelayClientIdlePolicy::disabled(Duration::from_secs(2));
        let last_downstream = AtomicU64::new(0);

        // Direct check on `read_exact_buf_with_policy` with partial bytes + EOF
        // proves buffer capacity stays bounded at <= 128 KiB.
        {
            let (reader, mut writer) = duplex(4096);
            let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));
            let mut enc = AesCtr::new(&key, 0);
            writer
                .write_all(&enc.encrypt(&[0x5Au8; 512]))
                .await
                .unwrap();
            drop(writer);

            let mut idle_state = RelayClientIdleState::new(now);
            let mut payload = buffer_pool.acquire_sized(0);
            let res = read_exact_buf_with_policy(
                &mut crypto_reader,
                &mut payload,
                SIXTEEN_MIB,
                &idle_policy,
                &mut idle_state,
                &last_downstream,
                now,
                &forensics,
                &stats,
                shared.as_ref(),
                "payload",
            )
            .await;
            assert!(
                matches!(res, Err(ProxyError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
            );
            assert!(
                payload.capacity() <= 128 * 1024,
                "16 MiB partial/EOF frame must not pre-allocate full size, got {} bytes",
                payload.capacity()
            );
        }

        // End-to-end check on `read_client_payload` with 16 MiB header + EOF.
        {
            let (reader, mut writer) = duplex(1024);
            let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));
            let mut enc = AesCtr::new(&key, 0);
            let header = (SIXTEEN_MIB as u32).to_le_bytes();
            writer.write_all(&enc.encrypt(&header)).await.unwrap();
            drop(writer);

            let mut frame_counter = 0u64;
            let res = read_client_payload(
                &mut crypto_reader,
                ProtoTag::Intermediate,
                SIXTEEN_MIB,
                Duration::from_secs(2),
                &buffer_pool,
                &forensics,
                &mut frame_counter,
                &stats,
            )
            .await;
            assert!(
                matches!(res, Err(ProxyError::Io(ref e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
            );
            assert_eq!(buffer_pool.stats().replaced_nonstandard, 0);
        }
    }

    #[tokio::test]
    async fn soft_idle_session_evicts_promptly_on_pressure_before_hard_deadline() {
        let (reader, _writer) = duplex(1024);
        let key = [0x55u8; 32];
        let mut crypto_reader = CryptoReader::new(reader, AesCtr::new(&key, 0));

        let shared = ProxySharedState::new();
        clear_relay_idle_pressure_state_for_testing_in_shared(shared.as_ref());
        let stats = Stats::new();
        let buffer_pool = Arc::new(BufferPool::new());
        let now = Instant::now();
        let conn_id = 82u64;
        let forensics = make_forensics(conn_id, now);
        let idle_policy = RelayClientIdlePolicy {
            enabled: true,
            soft_idle: Duration::from_millis(30),
            hard_idle: Duration::from_secs(60),
            grace_after_downstream_activity: Duration::ZERO,
            legacy_frame_read_timeout: Duration::from_secs(60),
        };
        let mut idle_state = RelayClientIdleState::new(now);
        let last_downstream = AtomicU64::new(0);
        let mut frame_counter = 0u64;

        let shared_for_pressure = Arc::clone(&shared);
        let pressure_task = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if oldest_relay_idle_candidate_for_testing(shared_for_pressure.as_ref())
                    == Some(conn_id)
                {
                    note_relay_pressure_event_in(shared_for_pressure.as_ref());
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("session was not marked as soft-idle candidate in time");
        });

        let started = Instant::now();
        let res = read_client_payload_with_idle_policy_in(
            &mut crypto_reader,
            ProtoTag::Intermediate,
            64 * 1024,
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
            shared.as_ref(),
            &idle_policy,
            &mut idle_state,
            &last_downstream,
            now,
        )
        .await;
        let elapsed = started.elapsed();

        pressure_task.await.unwrap();
        assert!(
            elapsed < Duration::from_secs(2),
            "pressure eviction must wake promptly before 60s hard_deadline, took {elapsed:?}"
        );
        assert!(
            matches!(res, Err(ProxyError::Proxy(ref msg)) if msg == RELAY_PRESSURE_EVICTION_ERROR),
            "expected pressure eviction error, got err={:?}",
            res.err()
        );
        assert_eq!(stats.get_relay_pressure_evict_total(), 1);
        assert_eq!(
            oldest_relay_idle_candidate_for_testing(shared.as_ref()),
            None
        );
        assert!(!idle_state.soft_idle_marked);
    }
}
