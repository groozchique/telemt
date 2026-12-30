use super::*;

// Downstream ME->Client writer task.
mod tasks;
// Child-task ownership aborts relay tasks when the parent future is cancelled.
mod children;
// Conntrack close classification.
mod close_reason;

use children::RelayChildTasks;
use close_reason::classify_conntrack_close_reason;
use tasks::run_me_writer;

struct RelayConnLease {
    connection: Option<ConnLease>,
    conn_id: u64,
    shared: Arc<ProxySharedState>,
}

impl RelayConnLease {
    fn new(connection: ConnLease, shared: Arc<ProxySharedState>) -> Self {
        let conn_id = connection.conn_id();
        Self {
            connection: Some(connection),
            conn_id,
            shared,
        }
    }

    fn conn_id(&self) -> u64 {
        self.conn_id
    }

    async fn unregister(mut self) {
        let Some(connection) = self.connection.take() else {
            return;
        };
        clear_relay_idle_candidate_in(self.shared.as_ref(), connection.conn_id());
        connection.unregister().await;
    }
}

impl Drop for RelayConnLease {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.as_ref() {
            clear_relay_idle_candidate_in(self.shared.as_ref(), connection.conn_id());
        }
    }
}

enum ClientReadSelectOutcome {
    Payload(Result<Option<(PooledBuffer, bool)>>),
    WriterCompleted(std::result::Result<Result<()>, tokio::task::JoinError>),
    Cancelled,
    Cutover(RouteCutoverState),
}

#[allow(clippy::too_many_arguments)]
async fn select_next_client_payload_cancel_safe<R>(
    crypto_reader: &mut CryptoReader<R>,
    proto_tag: ProtoTag,
    frame_limit: usize,
    buffer_pool: &Arc<BufferPool>,
    forensics: &RelayForensicsState,
    frame_counter: &mut u64,
    stats: &Stats,
    shared: &ProxySharedState,
    relay_idle_policy: &RelayClientIdlePolicy,
    relay_idle_state: &mut RelayClientIdleState,
    last_downstream_activity_ms: &AtomicU64,
    session_started_at: Instant,
    me_writer: &mut AbortOnDropHandle<Result<()>>,
    session_cancel: &CancellationToken,
    route_rx: &mut watch::Receiver<RouteCutoverState>,
    route_watch_open: &mut bool,
    route_generation: u64,
) -> ClientReadSelectOutcome
where
    R: AsyncRead + Unpin + Send + 'static,
{
    // Pin the frame read across non-terminating route watch wakeups so partial
    // decrypted bytes are never dropped mid-frame.
    let read_fut = read_client_payload_with_idle_policy_in(
        crypto_reader,
        proto_tag,
        frame_limit,
        buffer_pool,
        forensics,
        frame_counter,
        stats,
        shared,
        relay_idle_policy,
        relay_idle_state,
        last_downstream_activity_ms,
        session_started_at,
    );
    tokio::pin!(read_fut);
    loop {
        tokio::select! {
            // A terminal child result must wake an otherwise idle client relay.
            joined = &mut *me_writer => {
                return ClientReadSelectOutcome::WriterCompleted(joined);
            }
            _ = session_cancel.cancelled() => {
                return ClientReadSelectOutcome::Cancelled;
            }
            changed = route_rx.changed(), if *route_watch_open => {
                match changed {
                    Ok(()) => {
                        if let Some(cutover) = affected_cutover_state(
                            route_rx,
                            RelayRouteMode::Middle,
                            route_generation,
                        ) {
                            return ClientReadSelectOutcome::Cutover(cutover);
                        }
                    }
                    Err(_) => {
                        *route_watch_open = false;
                    }
                }
            }
            payload_result = &mut read_fut => {
                return ClientReadSelectOutcome::Payload(payload_result);
            }
        }
    }
}

async fn close_middle_session_for_cutover(
    conn_id: u64,
    session_id: u64,
    cutover: RouteCutoverState,
    stats: &Arc<Stats>,
    me_pool: &Arc<MePool>,
    cached_writer: &mut Option<BoundWriterHandle>,
) -> ProxyError {
    let delay = cutover_stagger_delay(session_id, cutover.generation);
    warn!(
        conn_id,
        target_mode = cutover.mode.as_str(),
        cutover_generation = cutover.generation,
        delay_ms = delay.as_millis() as u64,
        "Cutover affected middle session, closing client connection"
    );
    let _cutover_park_lease = stats.acquire_middle_cutover_park_lease();
    tokio::time::sleep(delay).await;
    let _ = me_pool.send_close_cached(conn_id, cached_writer).await;
    ProxyError::RouteSwitched
}

/// Runs Middle-End relay with explicit kernel-conntrack close publication policy.
pub(crate) async fn handle_via_middle_proxy_with_conntrack<R, W>(
    mut crypto_reader: CryptoReader<R>,
    crypto_writer: CryptoWriter<W>,
    success: HandshakeSuccess,
    me_pool: Arc<MePool>,
    stats: Arc<Stats>,
    config: Arc<ProxyConfig>,
    buffer_pool: Arc<BufferPool>,
    local_addr: SocketAddr,
    rng: Arc<SecureRandom>,
    mut route_rx: watch::Receiver<RouteCutoverState>,
    route_snapshot: RouteCutoverState,
    session_id: u64,
    session_cancel: CancellationToken,
    shared: Arc<ProxySharedState>,
    conntrack_close_policy: ConntrackClosePolicy,
    quota_handle: UserQuotaHandle,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let user = success.user.clone();
    if session_cancel.is_cancelled() {
        return Err(ProxyError::UserDisabled { user });
    }

    let quota_limit = config.access.user_data_quota.get(&user).copied();
    let user_stats = stats.get_or_create_user_stats_handle(&user);
    let quota_handle = quota_limit.map(|_| quota_handle);
    let peer = success.peer;
    let traffic_lease = shared.traffic_limiter.acquire_lease(&user, peer.ip());
    let proto_tag = success.proto_tag;
    let pool_generation = me_pool.current_generation();

    debug!(
        user = %user,
        peer = %peer,
        dc = success.dc_idx,
        proto = ?proto_tag,
        mode = "middle_proxy",
        pool_generation,
        "Routing via Middle-End"
    );

    let Some((connection, me_rx)) = me_pool.register_connection().await else {
        return Err(ProxyError::MiddleConnectionLost);
    };
    let relay_connection = RelayConnLease::new(connection, Arc::clone(&shared));
    let conn_id = relay_connection.conn_id();
    let trace_id = session_id;
    let bytes_me2c = Arc::new(AtomicU64::new(0));
    let mut forensics = RelayForensicsState {
        trace_id,
        conn_id,
        user: user.clone(),
        peer,
        peer_hash: hash_ip_in(shared.as_ref(), peer.ip()),
        started_at: Instant::now(),
        bytes_c2me: 0,
        bytes_me2c: bytes_me2c.clone(),
        desync_all_full: config.general.desync_all_full,
    };

    stats.increment_user_connects(&user);
    let _me_connection_lease = stats.acquire_me_connection_lease();

    if let Some(cutover) =
        affected_cutover_state(&route_rx, RelayRouteMode::Middle, route_snapshot.generation)
    {
        let delay = cutover_stagger_delay(session_id, cutover.generation);
        warn!(
            conn_id,
            target_mode = cutover.mode.as_str(),
            cutover_generation = cutover.generation,
            delay_ms = delay.as_millis() as u64,
            "Cutover affected middle session before relay start, closing client connection"
        );
        let _cutover_park_lease = stats.acquire_middle_cutover_park_lease();
        tokio::time::sleep(delay).await;
        let _ = me_pool.send_close(conn_id).await;
        relay_connection.unregister().await;
        return Err(ProxyError::RouteSwitched);
    }

    // Prefer the hot-reloadable per-user ad tag over the global fallback.
    let user_tag: Option<Vec<u8>> = config
        .access
        .user_ad_tags
        .get(&user)
        .and_then(|s| hex::decode(s).ok())
        .filter(|v| v.len() == 16);
    let global_tag: Option<Vec<u8>> = config
        .general
        .ad_tag
        .as_ref()
        .and_then(|s| hex::decode(s).ok())
        .filter(|v| v.len() == 16);
    let effective_tag = user_tag.or(global_tag);

    let proto_flags = proto_flags_for_tag(proto_tag, effective_tag.is_some());
    let effective_tag_array = effective_tag
        .as_deref()
        .and_then(|tag| <[u8; 16]>::try_from(tag).ok());
    debug!(
        trace_id = format_args!("0x{:016x}", trace_id),
        user = %user,
        conn_id,
        peer_hash = format_args!("0x{:016x}", forensics.peer_hash),
        desync_all_full = forensics.desync_all_full,
        proto_flags = format_args!("0x{:08x}", proto_flags),
        pool_generation,
        "ME relay started"
    );

    let translated_local_addr = me_pool.translate_our_addr(local_addr);

    let frame_limit = config.general.max_client_frame;
    let mut relay_idle_policy = RelayClientIdlePolicy::from_config(&config);
    let mut pressure_caps_applied = false;
    if shared.conntrack_pressure_active() {
        relay_idle_policy.apply_pressure_caps(config.server.conntrack_control.profile);
        pressure_caps_applied = true;
    }
    let session_started_at = forensics.started_at;
    let mut relay_idle_state = RelayClientIdleState::new(session_started_at);
    relay_idle_state.seen_pressure_seq = relay_pressure_event_seq_in(shared.as_ref());
    let last_downstream_activity_ms = Arc::new(AtomicU64::new(0));

    let c2me_send_timeout = match config.general.me_c2me_send_timeout_ms {
        0 => None,
        timeout_ms => Some(Duration::from_millis(timeout_ms)),
    };
    let mut cached_writer: Option<BoundWriterHandle> = None;

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let flow_cancel = CancellationToken::new();
    let me_rx_task = me_rx;
    let stats_clone = stats.clone();
    let rng_clone = rng.clone();
    let user_clone = user.clone();
    let user_stats_me_writer = Arc::clone(&user_stats);
    let quota_handle_me_writer = quota_handle.clone();
    let traffic_lease_me_writer = traffic_lease.clone();
    let flow_cancel_me_writer = flow_cancel.clone();
    let last_downstream_activity_ms_clone = last_downstream_activity_ms.clone();
    let bytes_me2c_clone = bytes_me2c.clone();
    let d2c_flush_policy = MeD2cFlushPolicy::from_config(&config);
    let me_writer = AbortOnDropHandle::new(tokio::spawn(run_me_writer(
        crypto_writer,
        me_rx_task,
        stats_clone,
        rng_clone,
        user_clone,
        user_stats_me_writer,
        quota_handle_me_writer,
        quota_limit,
        traffic_lease_me_writer,
        flow_cancel_me_writer,
        last_downstream_activity_ms_clone,
        bytes_me2c_clone,
        d2c_flush_policy,
        proto_tag,
        session_started_at,
        conn_id,
        stop_rx,
    )));
    let mut child_tasks = RelayChildTasks {
        me_writer,
        flow_cancel: flow_cancel.clone(),
        stop_tx: Some(stop_tx),
    };

    let mut c2me_octets_batch = SessionOctetsBatch::new(
        stats.as_ref(),
        user_stats.as_ref(),
        UserOctetsDirection::FromClient,
    );

    let mut main_result: Result<()> = Ok(());
    let mut writer_completed = None;
    let mut client_closed = false;
    let mut frame_counter: u64 = 0;
    let mut route_watch_open = true;
    loop {
        if shared.conntrack_pressure_active() && !pressure_caps_applied {
            relay_idle_policy.apply_pressure_caps(config.server.conntrack_control.profile);
            pressure_caps_applied = true;
        }

        if relay_idle_policy.enabled
            && maybe_evict_idle_candidate_on_pressure_in(
                shared.as_ref(),
                conn_id,
                &mut relay_idle_state.seen_pressure_seq,
                stats.as_ref(),
            )
        {
            info!(
                conn_id,
                trace_id = format_args!("0x{:016x}", trace_id),
                user = %user,
                "Middle-relay pressure eviction for idle-candidate session"
            );
            let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
            main_result = Err(ProxyError::Proxy(
                super::idle::RELAY_PRESSURE_EVICTION_ERROR.to_string(),
            ));
            break;
        }

        if let Some(cutover) =
            affected_cutover_state(&route_rx, RelayRouteMode::Middle, route_snapshot.generation)
        {
            main_result = Err(close_middle_session_for_cutover(
                conn_id,
                session_id,
                cutover,
                &stats,
                &me_pool,
                &mut cached_writer,
            )
            .await);
            break;
        }

        let payload_result = match select_next_client_payload_cancel_safe(
            &mut crypto_reader,
            proto_tag,
            frame_limit,
            &buffer_pool,
            &forensics,
            &mut frame_counter,
            &stats,
            shared.as_ref(),
            &relay_idle_policy,
            &mut relay_idle_state,
            last_downstream_activity_ms.as_ref(),
            session_started_at,
            &mut child_tasks.me_writer,
            &session_cancel,
            &mut route_rx,
            &mut route_watch_open,
            route_snapshot.generation,
        )
        .await
        {
            ClientReadSelectOutcome::WriterCompleted(joined) => {
                writer_completed = Some(joined);
                break;
            }
            ClientReadSelectOutcome::Cancelled => {
                warn!(
                    user = %user,
                    conn_id,
                    "Disabled user middle session cancelled"
                );
                let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                main_result = Err(ProxyError::UserDisabled { user: user.clone() });
                break;
            }
            ClientReadSelectOutcome::Cutover(cutover) => {
                main_result = Err(close_middle_session_for_cutover(
                    conn_id,
                    session_id,
                    cutover,
                    &stats,
                    &me_pool,
                    &mut cached_writer,
                )
                .await);
                break;
            }
            ClientReadSelectOutcome::Payload(payload_result) => payload_result,
        };

        match payload_result {
            Ok(Some((payload, quickack))) => {
                trace!(conn_id, bytes = payload.len(), "C->ME frame");
                if let Err(err) = wait_for_traffic_budget_or_cancel(
                    traffic_lease.as_ref(),
                    RateDirection::Up,
                    payload.len() as u64,
                    &session_cancel,
                    stats.as_ref(),
                    None,
                )
                .await
                {
                    if matches!(err, ProxyError::TrafficBudgetWaitCancelled) {
                        warn!(
                            user = %user,
                            conn_id,
                            "Disabled user middle session cancelled"
                        );
                        let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                    }
                    main_result = Err(err);
                    break;
                }
                forensics.bytes_c2me = forensics.bytes_c2me.saturating_add(payload.len() as u64);
                if let (Some(limit), Some(quota_handle)) = (quota_limit, quota_handle.as_ref()) {
                    match reserve_user_quota_with_yield(
                        quota_handle,
                        payload.len() as u64,
                        limit,
                        stats.as_ref(),
                        &session_cancel,
                        None,
                    )
                    .await
                    {
                        Ok(_) => {}
                        Err(MiddleQuotaReserveError::LimitExceeded) => {
                            main_result = Err(ProxyError::DataQuotaExceeded { user: user.clone() });
                            break;
                        }
                        Err(MiddleQuotaReserveError::Contended) => {
                            main_result = Err(ProxyError::Proxy(
                                "ME C->ME quota reservation contended".into(),
                            ));
                            break;
                        }
                        Err(MiddleQuotaReserveError::Cancelled) => {
                            let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                            main_result = Err(ProxyError::Proxy(
                                "ME C->ME quota reservation cancelled".into(),
                            ));
                            break;
                        }
                        Err(MiddleQuotaReserveError::DeadlineExceeded) => {
                            main_result = Err(ProxyError::Proxy(
                                "ME C->ME quota reservation deadline exceeded".into(),
                            ));
                            break;
                        }
                    }
                }
                c2me_octets_batch.record(payload.len() as u64);
                let mut flags = proto_flags;
                if quickack {
                    flags |= RPC_FLAG_QUICKACK;
                }
                if payload.len() >= 8 && payload[..8].iter().all(|b| *b == 0) {
                    flags |= RPC_FLAG_NOT_ENCRYPTED;
                }
                // Send directly into the ME writer using the session-cached handle
                // while staying responsive to downstream exit, cancellation, and send timeout.
                let full_before = stats.get_me_c2me_send_full_total();
                let mut cancelled_during_send = false;
                let mut send_failed: Option<ProxyError> = None;
                {
                    let send_fut = async {
                        let direct = me_pool.send_proxy_req_pooled_cached(
                            conn_id,
                            success.dc_idx,
                            peer,
                            translated_local_addr,
                            payload,
                            flags,
                            effective_tag_array,
                            &mut cached_writer,
                        );
                        match c2me_send_timeout {
                            Some(send_timeout) => match timeout(send_timeout, direct).await {
                                Ok(res) => res,
                                Err(_) => {
                                    stats.increment_me_c2me_send_full_total();
                                    stats.increment_me_c2me_send_timeout_total();
                                    Err(ProxyError::Proxy("ME sender send timeout".into()))
                                }
                            },
                            None => direct.await,
                        }
                    };
                    tokio::select! {
                        biased;
                        joined = &mut child_tasks.me_writer => {
                            writer_completed = Some(joined);
                        }
                        _ = session_cancel.cancelled() => {
                            cancelled_during_send = true;
                        }
                        send_res = send_fut => {
                            if let Err(e) = send_res {
                                send_failed = Some(e);
                            }
                        }
                    }
                }
                if stats.get_me_c2me_send_full_total() > full_before {
                    note_relay_pressure_event_in(shared.as_ref());
                }
                if writer_completed.is_some() {
                    break;
                }
                if cancelled_during_send {
                    warn!(
                        user = %user,
                        conn_id,
                        "Disabled user middle session cancelled"
                    );
                    let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                    main_result = Err(ProxyError::UserDisabled { user: user.clone() });
                    break;
                }
                if let Some(e) = send_failed {
                    main_result = Err(e);
                    break;
                }
            }
            Ok(None) => {
                debug!(conn_id, "Client EOF");
                client_closed = true;
                let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                break;
            }
            Err(e) => {
                if matches!(
                    &e,
                    ProxyError::Proxy(msg) if msg == super::idle::RELAY_PRESSURE_EVICTION_ERROR
                ) {
                    let _ = me_pool.send_close_cached(conn_id, &mut cached_writer).await;
                }
                main_result = Err(e);
                break;
            }
        }
    }

    drop(c2me_octets_batch);
    drop(cached_writer);
    let mut writer_result = child_tasks.finish(writer_completed, stats.as_ref()).await;

    // A client-initiated close can unregister the ME channel before its writer exits.
    if client_closed && matches!(writer_result, Err(ProxyError::MiddleConnectionLost)) {
        writer_result = Ok(());
    }

    let result = match (main_result, writer_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(e),
    };

    debug!(
        user = %user,
        conn_id,
        trace_id = format_args!("0x{:016x}", trace_id),
        duration_ms = forensics.started_at.elapsed().as_millis() as u64,
        bytes_c2me = forensics.bytes_c2me,
        bytes_me2c = forensics.bytes_me2c.load(Ordering::Relaxed),
        frames_ok = frame_counter,
        "ME relay cleanup"
    );

    if conntrack_close_policy == ConntrackClosePolicy::Publish {
        let close_reason = classify_conntrack_close_reason(&result);
        let publish_result = shared.publish_conntrack_close_event(ConntrackCloseEvent {
            src: peer,
            dst: local_addr,
            reason: close_reason,
        });
        if !matches!(
            publish_result,
            ConntrackClosePublishResult::Sent | ConntrackClosePublishResult::Disabled
        ) {
            stats.increment_conntrack_close_event_drop_total();
        }
    }

    relay_connection.unregister().await;
    let pool_snapshot = buffer_pool.stats();
    stats.set_buffer_pool_gauges(
        pool_snapshot.pooled,
        pool_snapshot.allocated,
        pool_snapshot.allocated.saturating_sub(pool_snapshot.pooled),
    );
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RateLimitBps;
    use crate::crypto::AesCtr;
    use crate::proxy::traffic_limiter::TrafficLimiter;
    use std::collections::HashMap;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{ReadBuf, duplex};
    use tokio::sync::Notify;

    struct NotifyAfterFirstRead<R> {
        inner: R,
        first_read: Option<Arc<Notify>>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for NotifyAfterFirstRead<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(())))
                && buf.filled().len() > before
                && let Some(notify) = self.first_read.take()
            {
                notify.notify_one();
            }
            poll
        }
    }

    #[tokio::test]
    async fn c2me_read_is_cancel_safe_across_route_sender_drop_mid_frame() {
        let key = [0x42u8; 32];
        let iv = 7u128;
        let payload = b"hello-world!";
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(payload);
        let encrypted = AesCtr::new(&key, iv).encrypt(&frame);

        let (mut client_tx, server_rx) = duplex(1024);
        let first_read = Arc::new(Notify::new());
        let wrapped_rx = NotifyAfterFirstRead {
            inner: server_rx,
            first_read: Some(Arc::clone(&first_read)),
        };
        let mut crypto_reader = CryptoReader::new(wrapped_rx, AesCtr::new(&key, iv));

        let initial_route = RouteCutoverState {
            mode: RelayRouteMode::Middle,
            generation: 1,
            direct_since_epoch_secs: None,
        };
        let (route_tx, mut route_rx) = watch::channel(initial_route);
        let mut route_watch_open = true;

        client_tx
            .write_all(&encrypted[..2])
            .await
            .expect("first 2 bytes write must succeed");
        client_tx.flush().await.expect("first flush must succeed");

        tokio::spawn(async move {
            first_read.notified().await;
            drop(route_tx);
            tokio::time::sleep(Duration::from_millis(20)).await;
            client_tx
                .write_all(&encrypted[2..])
                .await
                .expect("remaining frame bytes write must succeed");
            client_tx.flush().await.expect("second flush must succeed");
        });

        let buffer_pool = Arc::new(BufferPool::new());
        let stats = Stats::new();
        let shared = ProxySharedState::new();
        let session_started_at = Instant::now();
        let forensics = RelayForensicsState {
            trace_id: 0xC200_0001,
            conn_id: 1,
            user: "cancel-safe-user".to_string(),
            peer: "127.0.0.1:50001".parse().expect("peer parse must succeed"),
            peer_hash: hash_ip_in(shared.as_ref(), "127.0.0.1".parse().expect("ip parse")),
            started_at: session_started_at,
            bytes_c2me: 0,
            bytes_me2c: Arc::new(AtomicU64::new(0)),
            desync_all_full: false,
        };
        let mut frame_counter = 0u64;
        let idle_policy = RelayClientIdlePolicy::disabled(Duration::from_secs(5));
        let mut idle_state = RelayClientIdleState::new(session_started_at);
        let last_downstream_activity_ms = AtomicU64::new(0);
        let mut me_writer = AbortOnDropHandle::new(tokio::spawn(async {
            std::future::pending::<()>().await;
            Ok(())
        }));
        let session_cancel = CancellationToken::new();

        let outcome = timeout(
            Duration::from_secs(2),
            select_next_client_payload_cancel_safe(
                &mut crypto_reader,
                ProtoTag::Intermediate,
                1024,
                &buffer_pool,
                &forensics,
                &mut frame_counter,
                &stats,
                shared.as_ref(),
                &idle_policy,
                &mut idle_state,
                &last_downstream_activity_ms,
                session_started_at,
                &mut me_writer,
                &session_cancel,
                &mut route_rx,
                &mut route_watch_open,
                initial_route.generation,
            ),
        )
        .await
        .expect("cancel-safe read must complete within timeout");

        assert!(
            !route_watch_open,
            "route_rx sender drop must close route watch branch"
        );
        match outcome {
            ClientReadSelectOutcome::Payload(Ok(Some((buf, quickack)))) => {
                assert!(!quickack);
                assert_eq!(buf.as_ref(), payload);
            }
            _ => panic!("expected intact frame payload after route sender drop"),
        }
        assert_eq!(frame_counter, 1);
        assert_eq!(stats.get_relay_protocol_desync_close_total(), 0);
    }

    #[tokio::test]
    async fn session_cancel_interrupts_upload_traffic_budget_wait_promptly() {
        let limiter = TrafficLimiter::new();
        let mut user_limits = HashMap::new();
        user_limits.insert(
            "upload-cancel-user".to_string(),
            RateLimitBps {
                up_bps: 8,
                down_bps: 0,
            },
        );
        limiter.apply_policy(user_limits, HashMap::new());
        let lease = limiter
            .acquire_lease("upload-cancel-user", "203.0.113.10".parse().unwrap())
            .expect("traffic lease must be acquired");
        let stats = Stats::new();
        let session_cancel = CancellationToken::new();
        let cancel_trigger = session_cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_trigger.cancel();
        });

        let started_at = Instant::now();
        let result = wait_for_traffic_budget_or_cancel(
            Some(&lease),
            RateDirection::Up,
            1024,
            &session_cancel,
            &stats,
            None,
        )
        .await;

        assert!(
            matches!(result, Err(ProxyError::TrafficBudgetWaitCancelled)),
            "expected TrafficBudgetWaitCancelled, got {result:?}"
        );
        assert!(
            started_at.elapsed() < Duration::from_millis(500),
            "upload traffic budget wait must cancel promptly"
        );
        assert_eq!(stats.get_flow_wait_middle_rate_limit_cancelled_total(), 1);
    }
}
