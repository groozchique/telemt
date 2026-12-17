use super::*;

const ME_WRITER_IDLE_BUFFER_RECLAIM_DELAY: Duration = Duration::from_secs(1);

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_c2me_sender(
    mut c2me_rx: mpsc::Receiver<C2MeCommand>,
    me_pool_c2me: Arc<MePool>,
    conn_id: u64,
    success: HandshakeSuccess,
    peer: SocketAddr,
    translated_local_addr: SocketAddr,
    effective_tag_array: Option<[u8; 16]>,
) -> Result<()> {
    let mut sent_since_yield = 0usize;
    while let Some(cmd) = c2me_rx.recv().await {
        match cmd {
            C2MeCommand::Data {
                payload,
                flags,
                _permit,
            } => {
                me_pool_c2me
                    .send_proxy_req_pooled(
                        conn_id,
                        success.dc_idx,
                        peer,
                        translated_local_addr,
                        payload,
                        _permit,
                        flags,
                        effective_tag_array,
                    )
                    .await?;
                sent_since_yield = sent_since_yield.saturating_add(1);
                if should_yield_c2me_sender(sent_since_yield, !c2me_rx.is_empty()) {
                    sent_since_yield = 0;
                    tokio::task::yield_now().await;
                }
            }
            C2MeCommand::Close => {
                let _ = me_pool_c2me.send_close(conn_id).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_me_writer<W>(
    crypto_writer: CryptoWriter<W>,
    mut me_rx_task: mpsc::Receiver<MeResponse>,
    stats_clone: Arc<Stats>,
    rng_clone: Arc<SecureRandom>,
    user_clone: String,
    user_stats_me_writer: Arc<UserStats>,
    quota_handle_me_writer: Option<UserQuotaHandle>,
    quota_limit: Option<u64>,
    traffic_lease_me_writer: Option<Arc<TrafficLease>>,
    flow_cancel_me_writer: CancellationToken,
    last_downstream_activity_ms_clone: Arc<AtomicU64>,
    bytes_me2c_clone: Arc<AtomicU64>,
    d2c_flush_policy: MeD2cFlushPolicy,
    proto_tag: ProtoTag,
    session_started_at: Instant,
    conn_id: u64,
    mut stop_rx: oneshot::Receiver<()>,
) -> Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut writer = crypto_writer;
    let mut write_batch = D2cWriteBatch::new();
    let shrink_threshold = d2c_flush_policy.frame_buf_shrink_threshold_bytes;
    let mut idle_reclaim_armed = false;
    let mut d2c_octets_batch = SessionOctetsBatch::new(
        stats_clone.as_ref(),
        user_stats_me_writer.as_ref(),
        UserOctetsDirection::ToClient,
    );

    loop {
        tokio::select! {
            biased;
            _ = &mut stop_rx => {
                debug!(conn_id, "ME writer stop signal");
                write_batch.shrink_on_exit(shrink_threshold);
                return Ok(());
            }
            msg = me_rx_task.recv() => {
                let Some(first) = msg else {
                    debug!(conn_id, "ME channel closed");
                    write_batch.shrink_on_exit(shrink_threshold);
                    return Err(ProxyError::MiddleConnectionLost);
                };

                let mut batch_frames = 0usize;
                let mut batch_bytes = 0usize;
                let mut flush_immediately;
                let mut max_delay_fired = false;

                let first_is_downstream_activity =
                    matches!(&first, MeResponse::Data { .. } | MeResponse::Ack(_));
                match process_me_writer_response_with_batch(
                    first,
                    &mut writer,
                    proto_tag,
                    rng_clone.as_ref(),
                    &mut write_batch,
                    false,
                    stats_clone.as_ref(),
                    &user_clone,
                    Some(user_stats_me_writer.as_ref()),
                    Some(&mut d2c_octets_batch),
                    quota_handle_me_writer.as_ref(),
                    quota_limit,
                    d2c_flush_policy.quota_soft_overshoot_bytes,
                    traffic_lease_me_writer.as_ref(),
                    &flow_cancel_me_writer,
                    bytes_me2c_clone.as_ref(),
                    conn_id,
                    d2c_flush_policy.ack_flush_immediate,
                    false,
                ).await? {
                    MeWriterResponseOutcome::Continue { frames, bytes, flush_immediately: immediate } => {
                        if first_is_downstream_activity {
                            last_downstream_activity_ms_clone
                                .store(session_started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                        batch_frames = batch_frames.saturating_add(frames);
                        batch_bytes = batch_bytes.saturating_add(bytes);
                        flush_immediately = immediate;
                    }
                    MeWriterResponseOutcome::Close => {
                        let flush_started_at = if stats_clone.telemetry_policy().me_level.allows_debug() {
                            Some(Instant::now())
                        } else {
                            None
                        };
                        let mut commit = D2cCommitCtx {
                            stats: stats_clone.as_ref(),
                            user: &user_clone,
                            user_stats: Some(user_stats_me_writer.as_ref()),
                            octets_batch: Some(&mut d2c_octets_batch),
                            bytes_me2c: bytes_me2c_clone.as_ref(),
                        };
                        let _ = write_batch
                            .flush(&mut writer, &mut commit, &flow_cancel_me_writer)
                            .await;
                        let _ = flush_client_or_cancel(&mut writer, &flow_cancel_me_writer).await;
                        let flush_duration_us = flush_started_at.map(|started| {
                            started
                                .elapsed()
                                .as_micros()
                                .min(u128::from(u64::MAX)) as u64
                        });
                        observe_me_d2c_flush_event(
                            stats_clone.as_ref(),
                            MeD2cFlushReason::Close,
                            batch_frames,
                            batch_bytes,
                            flush_duration_us,
                        );
                        write_batch.shrink_on_exit(shrink_threshold);
                        return Ok(());
                    }
                }

                while !flush_immediately
                    && batch_frames < d2c_flush_policy.max_frames
                    && batch_bytes < d2c_flush_policy.max_bytes
                {
                    let Ok(next) = me_rx_task.try_recv() else {
                        break;
                    };

                    let next_is_downstream_activity =
                        matches!(&next, MeResponse::Data { .. } | MeResponse::Ack(_));
                    match process_me_writer_response_with_batch(
                        next,
                        &mut writer,
                        proto_tag,
                        rng_clone.as_ref(),
                        &mut write_batch,
                        false,
                        stats_clone.as_ref(),
                        &user_clone,
                        Some(user_stats_me_writer.as_ref()),
                        Some(&mut d2c_octets_batch),
                        quota_handle_me_writer.as_ref(),
                        quota_limit,
                        d2c_flush_policy.quota_soft_overshoot_bytes,
                        traffic_lease_me_writer.as_ref(),
                        &flow_cancel_me_writer,
                        bytes_me2c_clone.as_ref(),
                        conn_id,
                        d2c_flush_policy.ack_flush_immediate,
                        true,
                    ).await? {
                        MeWriterResponseOutcome::Continue { frames, bytes, flush_immediately: immediate } => {
                            if next_is_downstream_activity {
                                last_downstream_activity_ms_clone
                                    .store(session_started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                            }
                            batch_frames = batch_frames.saturating_add(frames);
                            batch_bytes = batch_bytes.saturating_add(bytes);
                            flush_immediately |= immediate;
                        }
                        MeWriterResponseOutcome::Close => {
                            let flush_started_at =
                                if stats_clone.telemetry_policy().me_level.allows_debug() {
                                    Some(Instant::now())
                                } else {
                                    None
                                };
                            let mut commit = D2cCommitCtx {
                                stats: stats_clone.as_ref(),
                                user: &user_clone,
                                user_stats: Some(user_stats_me_writer.as_ref()),
                                octets_batch: Some(&mut d2c_octets_batch),
                                bytes_me2c: bytes_me2c_clone.as_ref(),
                            };
                            let _ = write_batch
                                .flush(&mut writer, &mut commit, &flow_cancel_me_writer)
                                .await;
                            let _ =
                                flush_client_or_cancel(&mut writer, &flow_cancel_me_writer).await;
                            let flush_duration_us = flush_started_at.map(|started| {
                                started
                                    .elapsed()
                                    .as_micros()
                                    .min(u128::from(u64::MAX))
                                    as u64
                            });
                            observe_me_d2c_flush_event(
                                stats_clone.as_ref(),
                                MeD2cFlushReason::Close,
                                batch_frames,
                                batch_bytes,
                                flush_duration_us,
                            );
                            write_batch.shrink_on_exit(shrink_threshold);
                            return Ok(());
                        }
                    }
                }

                if !flush_immediately
                    && !d2c_flush_policy.max_delay.is_zero()
                    && batch_frames < d2c_flush_policy.max_frames
                    && batch_bytes < d2c_flush_policy.max_bytes
                {
                    stats_clone.increment_me_d2c_batch_timeout_armed_total();
                    match tokio::time::timeout(d2c_flush_policy.max_delay, me_rx_task.recv()).await {
                        Ok(Some(next)) => {
                            let next_is_downstream_activity =
                                matches!(&next, MeResponse::Data { .. } | MeResponse::Ack(_));
                            match process_me_writer_response_with_batch(
                                next,
                                &mut writer,
                                proto_tag,
                                rng_clone.as_ref(),
                                &mut write_batch,
                                false,
                                stats_clone.as_ref(),
                                &user_clone,
                                Some(user_stats_me_writer.as_ref()),
                                Some(&mut d2c_octets_batch),
                                quota_handle_me_writer.as_ref(),
                                quota_limit,
                                d2c_flush_policy.quota_soft_overshoot_bytes,
                                traffic_lease_me_writer.as_ref(),
                                &flow_cancel_me_writer,
                                bytes_me2c_clone.as_ref(),
                                conn_id,
                                d2c_flush_policy.ack_flush_immediate,
                                true,
                            ).await? {
                                MeWriterResponseOutcome::Continue { frames, bytes, flush_immediately: immediate } => {
                                    if next_is_downstream_activity {
                                        last_downstream_activity_ms_clone
                                            .store(session_started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    }
                                    batch_frames = batch_frames.saturating_add(frames);
                                    batch_bytes = batch_bytes.saturating_add(bytes);
                                    flush_immediately |= immediate;
                                }
                                MeWriterResponseOutcome::Close => {
                                    let flush_started_at = if stats_clone
                                        .telemetry_policy()
                                        .me_level
                                        .allows_debug()
                                    {
                                        Some(Instant::now())
                                    } else {
                                        None
                                    };
                                    let mut commit = D2cCommitCtx {
                                        stats: stats_clone.as_ref(),
                                        user: &user_clone,
                                        user_stats: Some(user_stats_me_writer.as_ref()),
                                        octets_batch: Some(&mut d2c_octets_batch),
                                        bytes_me2c: bytes_me2c_clone.as_ref(),
                                    };
                                    let _ = write_batch
                                        .flush(
                                            &mut writer,
                                            &mut commit,
                                            &flow_cancel_me_writer,
                                        )
                                        .await;
                                    let _ = flush_client_or_cancel(
                                        &mut writer,
                                        &flow_cancel_me_writer,
                                    )
                                    .await;
                                    let flush_duration_us = flush_started_at.map(|started| {
                                        started
                                            .elapsed()
                                            .as_micros()
                                            .min(u128::from(u64::MAX))
                                            as u64
                                    });
                                    observe_me_d2c_flush_event(
                                        stats_clone.as_ref(),
                                        MeD2cFlushReason::Close,
                                        batch_frames,
                                        batch_bytes,
                                        flush_duration_us,
                                    );
                                    write_batch.shrink_on_exit(shrink_threshold);
                                    return Ok(());
                                }
                            }

                            while !flush_immediately
                                && batch_frames < d2c_flush_policy.max_frames
                                && batch_bytes < d2c_flush_policy.max_bytes
                            {
                                let Ok(extra) = me_rx_task.try_recv() else {
                                    break;
                                };

                                let extra_is_downstream_activity =
                                    matches!(&extra, MeResponse::Data { .. } | MeResponse::Ack(_));
                                match process_me_writer_response_with_batch(
                                    extra,
                                    &mut writer,
                                    proto_tag,
                                    rng_clone.as_ref(),
                                    &mut write_batch,
                                    false,
                                    stats_clone.as_ref(),
                                    &user_clone,
                                    Some(user_stats_me_writer.as_ref()),
                                    Some(&mut d2c_octets_batch),
                                    quota_handle_me_writer.as_ref(),
                                    quota_limit,
                                    d2c_flush_policy.quota_soft_overshoot_bytes,
                                    traffic_lease_me_writer.as_ref(),
                                    &flow_cancel_me_writer,
                                    bytes_me2c_clone.as_ref(),
                                    conn_id,
                                    d2c_flush_policy.ack_flush_immediate,
                                    true,
                                ).await? {
                                    MeWriterResponseOutcome::Continue { frames, bytes, flush_immediately: immediate } => {
                                        if extra_is_downstream_activity {
                                            last_downstream_activity_ms_clone
                                                .store(session_started_at.elapsed().as_millis() as u64, Ordering::Relaxed);
                                        }
                                        batch_frames = batch_frames.saturating_add(frames);
                                        batch_bytes = batch_bytes.saturating_add(bytes);
                                        flush_immediately |= immediate;
                                    }
                                    MeWriterResponseOutcome::Close => {
                                        let flush_started_at = if stats_clone
                                            .telemetry_policy()
                                            .me_level
                                            .allows_debug()
                                        {
                                            Some(Instant::now())
                                        } else {
                                            None
                                        };
                                        let mut commit = D2cCommitCtx {
                                            stats: stats_clone.as_ref(),
                                            user: &user_clone,
                                            user_stats: Some(user_stats_me_writer.as_ref()),
                                            octets_batch: Some(&mut d2c_octets_batch),
                                            bytes_me2c: bytes_me2c_clone.as_ref(),
                                        };
                                        let _ = write_batch
                                            .flush(
                                                &mut writer,
                                                &mut commit,
                                                &flow_cancel_me_writer,
                                            )
                                            .await;
                                        let _ = flush_client_or_cancel(
                                            &mut writer,
                                            &flow_cancel_me_writer,
                                        )
                                        .await;
                                        let flush_duration_us = flush_started_at.map(|started| {
                                            started
                                                .elapsed()
                                                .as_micros()
                                                .min(u128::from(u64::MAX))
                                                as u64
                                        });
                                        observe_me_d2c_flush_event(
                                            stats_clone.as_ref(),
                                            MeD2cFlushReason::Close,
                                            batch_frames,
                                            batch_bytes,
                                            flush_duration_us,
                                        );
                                        write_batch.shrink_on_exit(shrink_threshold);
                                        return Ok(());
                                    }
                                }
                            }
                        }
                        Ok(None) => {
                            debug!(conn_id, "ME channel closed");
                            let mut commit = D2cCommitCtx {
                                stats: stats_clone.as_ref(),
                                user: &user_clone,
                                user_stats: Some(user_stats_me_writer.as_ref()),
                                octets_batch: Some(&mut d2c_octets_batch),
                                bytes_me2c: bytes_me2c_clone.as_ref(),
                            };
                            let _ = write_batch
                                .flush(&mut writer, &mut commit, &flow_cancel_me_writer)
                                .await;
                            let _ =
                                flush_client_or_cancel(&mut writer, &flow_cancel_me_writer).await;
                            write_batch.shrink_on_exit(shrink_threshold);
                            return Err(ProxyError::MiddleConnectionLost);
                        }
                        Err(_) => {
                            max_delay_fired = true;
                            stats_clone.increment_me_d2c_batch_timeout_fired_total();
                        }
                    }
                }

                let flush_reason = classify_me_d2c_flush_reason(
                    flush_immediately,
                    batch_frames,
                    d2c_flush_policy.max_frames,
                    batch_bytes,
                    d2c_flush_policy.max_bytes,
                    max_delay_fired,
                );
                let physical_flush =
                    me_d2c_flush_reason_requires_client_flush(flush_reason);
                let flush_started_at = if physical_flush
                    && stats_clone.telemetry_policy().me_level.allows_debug()
                {
                    Some(Instant::now())
                } else {
                    None
                };
                let mut commit = D2cCommitCtx {
                    stats: stats_clone.as_ref(),
                    user: &user_clone,
                    user_stats: Some(user_stats_me_writer.as_ref()),
                    octets_batch: Some(&mut d2c_octets_batch),
                    bytes_me2c: bytes_me2c_clone.as_ref(),
                };
                write_batch
                    .flush(&mut writer, &mut commit, &flow_cancel_me_writer)
                    .await?;
                if physical_flush {
                    flush_client_or_cancel(&mut writer, &flow_cancel_me_writer).await?;
                }
                let flush_duration_us = flush_started_at.map(|started| {
                    started
                        .elapsed()
                        .as_micros()
                        .min(u128::from(u64::MAX)) as u64
                });
                observe_me_d2c_flush_event(
                    stats_clone.as_ref(),
                    flush_reason,
                    batch_frames,
                    batch_bytes,
                    flush_duration_us,
                );
                write_batch.maybe_shrink_hysteresis(
                    d2c_flush_policy.frame_buf_shrink_threshold_bytes,
                    ME_D2C_FRAME_BUF_SHRINK_HYSTERESIS_FACTOR,
                    stats_clone.as_ref(),
                );
                idle_reclaim_armed = write_batch.capacity() > 0
                    || writer.has_retained_buffers()
                    || d2c_octets_batch.has_pending();
            }
            _ = tokio::time::sleep(ME_WRITER_IDLE_BUFFER_RECLAIM_DELAY), if idle_reclaim_armed => {
                write_batch.reclaim_idle();
                writer.reclaim_idle_buffers();
                d2c_octets_batch.flush();
                idle_reclaim_armed = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::AesCtr;
    use crate::stream::FakeTlsWriter;
    use bytes::Bytes;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;

    #[derive(Clone, Default)]
    struct WriteRecorder {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl WriteRecorder {
        fn snapshot(&self) -> Vec<Vec<u8>> {
            self.writes.lock().expect("recorder lock").clone()
        }

        fn flattened(&self) -> Vec<u8> {
            self.snapshot().into_iter().flatten().collect()
        }
    }

    impl AsyncWrite for WriteRecorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes
                .lock()
                .expect("recorder lock")
                .push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut merged = Vec::new();
            for slice in bufs {
                merged.extend_from_slice(slice);
            }
            let len = merged.len();
            self.writes.lock().expect("recorder lock").push(merged);
            Poll::Ready(Ok(len))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn test_policy(ack_flush_immediate: bool) -> MeD2cFlushPolicy {
        MeD2cFlushPolicy {
            max_frames: 64,
            max_bytes: 256 * 1024,
            max_delay: Duration::ZERO,
            ack_flush_immediate,
            quota_soft_overshoot_bytes: 0,
            frame_buf_shrink_threshold_bytes: 32 * 1024,
        }
    }

    fn strip_tls_records(wire: &[u8]) -> (usize, Vec<u8>) {
        let mut pos = 0usize;
        let mut records = 0usize;
        let mut payload = Vec::new();
        while pos < wire.len() {
            assert!(pos + 5 <= wire.len(), "truncated TLS record header");
            assert_eq!(wire[pos], 0x17);
            assert_eq!(&wire[pos + 1..pos + 3], &[0x03, 0x03]);
            let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            pos += 5;
            assert!(pos + len <= wire.len(), "truncated TLS record payload");
            payload.extend_from_slice(&wire[pos..pos + len]);
            pos += len;
            records += 1;
        }
        (records, payload)
    }

    #[tokio::test]
    async fn run_me_writer_coalesces_data_and_piggybacks_quickack_into_one_tls_record() {
        let recorder = WriteRecorder::default();
        let tls_writer = FakeTlsWriter::new(recorder.clone());
        let key = [0x42u8; 32];
        let writer = CryptoWriter::new(tls_writer, AesCtr::new(&key, 7), 64 * 1024);
        let (me_tx, me_rx) = mpsc::channel(16);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let stats = Arc::new(Stats::new());
        let user_stats = stats.get_or_create_user_stats_handle("alice");
        let bytes_me2c = Arc::new(AtomicU64::new(0));

        let f1 = Bytes::from_static(&[0x11; 32]);
        let f2 = Bytes::from_static(&[0x22; 48]);
        let ack_confirm = 0x1234_5678u32;

        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f1.clone(),
                route_permit: None,
            })
            .await
            .unwrap();
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f2.clone(),
                route_permit: None,
            })
            .await
            .unwrap();
        me_tx.send(MeResponse::Ack(ack_confirm)).await.unwrap();
        me_tx.send(MeResponse::Close).await.unwrap();

        run_me_writer(
            writer,
            me_rx,
            stats.clone(),
            Arc::new(SecureRandom::new()),
            "alice".to_string(),
            user_stats,
            None,
            None,
            None,
            CancellationToken::new(),
            Arc::new(AtomicU64::new(0)),
            bytes_me2c.clone(),
            test_policy(true),
            ProtoTag::Intermediate,
            Instant::now(),
            1,
            stop_rx,
        )
        .await
        .expect("run_me_writer should finish cleanly on Close");

        let writes = recorder.snapshot();
        assert_eq!(
            writes.len(),
            1,
            "Data+Data+Ack batch must coalesce into a single writev/TLS record"
        );
        let (record_count, mut ciphertext) = strip_tls_records(&recorder.flattened());
        assert_eq!(record_count, 1);
        AesCtr::new(&key, 7).apply(&mut ciphertext);

        let mut expected = Vec::new();
        expected.extend_from_slice(&(f1.len() as u32).to_le_bytes());
        expected.extend_from_slice(&f1);
        expected.extend_from_slice(&(f2.len() as u32).to_le_bytes());
        expected.extend_from_slice(&f2);
        expected.extend_from_slice(&ack_confirm.to_le_bytes());
        assert_eq!(ciphertext, expected);
        assert_eq!(
            bytes_me2c.load(Ordering::Relaxed),
            (f1.len() + f2.len()) as u64
        );
    }

    #[tokio::test]
    async fn run_me_writer_splits_at_16k_coalesce_cap_and_preserves_oversized_order() {
        let recorder = WriteRecorder::default();
        let key = [0x99u8; 32];
        let writer = CryptoWriter::new(recorder.clone(), AesCtr::new(&key, 11), 64 * 1024);
        let (me_tx, me_rx) = mpsc::channel(16);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let stats = Arc::new(Stats::new());
        let user_stats = stats.get_or_create_user_stats_handle("bob");
        let bytes_me2c = Arc::new(AtomicU64::new(0));

        // 10 KiB + 10 KiB exceeds 16 KiB cross-frame coalesce cap -> flushes p1 before appending p2.
        let p1 = Bytes::from(vec![0xA1u8; 10 * 1024]);
        let p2 = Bytes::from(vec![0xB2u8; 10 * 1024]);
        // Oversized 140 KiB Split frame (> 128 KiB single-write cap) -> flushes p2 before writing Split frame.
        let p3 = Bytes::from(vec![0xC3u8; 140 * 1024]);
        // Trailing small frame before Close -> flushed on Close.
        let p4 = Bytes::from(vec![0xD4u8; 64]);

        for payload in [&p1, &p2, &p3, &p4] {
            me_tx
                .send(MeResponse::Data {
                    flags: 0,
                    data: payload.clone(),
                    route_permit: None,
                })
                .await
                .unwrap();
        }
        me_tx.send(MeResponse::Close).await.unwrap();

        run_me_writer(
            writer,
            me_rx,
            stats.clone(),
            Arc::new(SecureRandom::new()),
            "bob".to_string(),
            user_stats,
            None,
            None,
            None,
            CancellationToken::new(),
            Arc::new(AtomicU64::new(0)),
            bytes_me2c,
            test_policy(false),
            ProtoTag::Intermediate,
            Instant::now(),
            2,
            stop_rx,
        )
        .await
        .expect("run_me_writer should finish cleanly on Close");

        let writes = recorder.snapshot();
        assert_eq!(
            writes[0].len(),
            4 + p1.len(),
            "p1 flushed before p2 exceeds 16000B cap"
        );
        assert_eq!(
            writes[1].len(),
            4 + p2.len(),
            "p2 flushed before oversized Split frame"
        );
        assert_eq!(
            writes.last().map(Vec::len),
            Some(4 + p4.len()),
            "p4 flushed on Close"
        );

        let mut decrypted = recorder.flattened();
        AesCtr::new(&key, 11).apply(&mut decrypted);

        let mut expected = Vec::new();
        for payload in [&p1, &p2, &p3, &p4] {
            expected.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            expected.extend_from_slice(payload);
        }
        assert_eq!(decrypted, expected);

        assert_eq!(stats.get_me_d2c_write_mode_coalesced_total(), 3);
        assert_eq!(stats.get_me_d2c_write_mode_split_total(), 1);
    }

    #[tokio::test]
    async fn run_me_writer_deferred_flush_failure_does_not_commit_metrics_and_records_quota_fail() {
        struct FailingWriter;

        impl AsyncWrite for FailingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "forced flush failure",
                )))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let key = [0x11u8; 32];
        let writer = CryptoWriter::new(FailingWriter, AesCtr::new(&key, 1), 64 * 1024);
        let (me_tx, me_rx) = mpsc::channel(8);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let stats = Arc::new(Stats::new());
        let user = "deferred-fail-user";
        let user_stats = stats.get_or_create_user_stats_handle(user);
        let quota_handle = stats.current_user_quota_handle(user);
        let bytes_me2c = Arc::new(AtomicU64::new(0));

        let f1 = Bytes::from_static(&[0xAA; 20]);
        let f2 = Bytes::from_static(&[0xBB; 28]);
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f1.clone(),
                route_permit: None,
            })
            .await
            .unwrap();
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f2.clone(),
                route_permit: None,
            })
            .await
            .unwrap();

        let err = run_me_writer(
            writer,
            me_rx,
            stats.clone(),
            Arc::new(SecureRandom::new()),
            user.to_string(),
            user_stats,
            Some(quota_handle),
            Some(1024),
            None,
            CancellationToken::new(),
            Arc::new(AtomicU64::new(0)),
            bytes_me2c.clone(),
            test_policy(false),
            ProtoTag::Intermediate,
            Instant::now(),
            3,
            stop_rx,
        )
        .await;

        assert!(matches!(err, Err(ProxyError::Io(_))));
        assert_eq!(bytes_me2c.load(Ordering::Relaxed), 0);
        assert_eq!(stats.get_user_total_octets(user), 0);
        assert_eq!(
            stats.get_quota_write_fail_bytes_total(),
            (f1.len() + f2.len()) as u64
        );
        assert_eq!(stats.get_quota_write_fail_events_total(), 2);
    }

    #[tokio::test]
    async fn run_me_writer_mid_batch_quota_reject_flushes_earlier_authorized_frame() {
        let recorder = WriteRecorder::default();
        let key = [0x22u8; 32];
        let writer = CryptoWriter::new(recorder.clone(), AesCtr::new(&key, 2), 64 * 1024);
        let (me_tx, me_rx) = mpsc::channel(8);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let stats = Arc::new(Stats::new());
        let user = "mid-batch-quota-user";
        let user_stats = stats.get_or_create_user_stats_handle(user);
        let quota_handle = stats.current_user_quota_handle(user);
        let bytes_me2c = Arc::new(AtomicU64::new(0));

        let f1 = Bytes::from_static(&[0x33; 16]);
        let f2 = Bytes::from_static(&[0x44; 32]);
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f1.clone(),
                route_permit: None,
            })
            .await
            .unwrap();
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f2,
                route_permit: None,
            })
            .await
            .unwrap();

        let err = run_me_writer(
            writer,
            me_rx,
            stats.clone(),
            Arc::new(SecureRandom::new()),
            user.to_string(),
            user_stats,
            Some(quota_handle),
            Some(20),
            None,
            CancellationToken::new(),
            Arc::new(AtomicU64::new(0)),
            bytes_me2c.clone(),
            test_policy(false),
            ProtoTag::Intermediate,
            Instant::now(),
            4,
            stop_rx,
        )
        .await;

        assert!(matches!(err, Err(ProxyError::DataQuotaExceeded { .. })));
        let mut decrypted = recorder.flattened();
        AesCtr::new(&key, 2).apply(&mut decrypted);
        let mut expected = Vec::new();
        expected.extend_from_slice(&(f1.len() as u32).to_le_bytes());
        expected.extend_from_slice(&f1);
        assert_eq!(decrypted, expected);
        assert_eq!(bytes_me2c.load(Ordering::Relaxed), f1.len() as u64);
        assert_eq!(stats.get_user_total_octets(user), f1.len() as u64);
        assert_eq!(stats.get_quota_write_fail_bytes_total(), 0);
        assert_eq!(stats.get_quota_write_fail_events_total(), 0);
    }

    #[tokio::test]
    async fn run_me_writer_flushes_buffered_frames_on_channel_eof_during_max_delay() {
        let recorder = WriteRecorder::default();
        let key = [0x33u8; 32];
        let writer = CryptoWriter::new(recorder.clone(), AesCtr::new(&key, 3), 64 * 1024);
        let (me_tx, me_rx) = mpsc::channel(8);
        let (_stop_tx, stop_rx) = oneshot::channel();
        let stats = Arc::new(Stats::new());
        let user = "max-delay-eof-user";
        let user_stats = stats.get_or_create_user_stats_handle(user);
        let bytes_me2c = Arc::new(AtomicU64::new(0));

        let f1 = Bytes::from_static(&[0x55; 24]);
        me_tx
            .send(MeResponse::Data {
                flags: 0,
                data: f1.clone(),
                route_permit: None,
            })
            .await
            .unwrap();
        drop(me_tx);

        let mut policy = test_policy(false);
        policy.max_delay = Duration::from_millis(200);

        let res = run_me_writer(
            writer,
            me_rx,
            stats.clone(),
            Arc::new(SecureRandom::new()),
            user.to_string(),
            user_stats,
            None,
            None,
            None,
            CancellationToken::new(),
            Arc::new(AtomicU64::new(0)),
            bytes_me2c.clone(),
            policy,
            ProtoTag::Intermediate,
            Instant::now(),
            5,
            stop_rx,
        )
        .await;

        assert!(matches!(res, Err(ProxyError::MiddleConnectionLost)));
        let mut decrypted = recorder.flattened();
        AesCtr::new(&key, 3).apply(&mut decrypted);
        let mut expected = Vec::new();
        expected.extend_from_slice(&(f1.len() as u32).to_le_bytes());
        expected.extend_from_slice(&f1);
        assert_eq!(decrypted, expected);
        assert_eq!(bytes_me2c.load(Ordering::Relaxed), f1.len() as u64);
    }
}
