use super::*;

/// Handle fake TLS handshake
#[cfg(test)]
pub async fn handle_tls_handshake<R, W>(
    handshake: &[u8],
    reader: R,
    mut writer: W,
    peer: SocketAddr,
    config: &ProxyConfig,
    replay_checker: &ReplayChecker,
    rng: &SecureRandom,
    tls_cache: Option<Arc<TlsFrontCache>>,
) -> HandshakeResult<(FakeTlsReader<R>, FakeTlsWriter<W>, String), R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let shared = ProxySharedState::new();
    handle_tls_handshake_impl(
        handshake,
        reader,
        writer,
        peer,
        config,
        replay_checker,
        rng,
        tls_cache,
        shared.as_ref(),
        TlsResponseWriteOptions::default(),
    )
    .await
}

pub async fn handle_tls_handshake_with_shared<R, W>(
    handshake: &[u8],
    reader: R,
    writer: W,
    peer: SocketAddr,
    config: &ProxyConfig,
    replay_checker: &ReplayChecker,
    rng: &SecureRandom,
    tls_cache: Option<Arc<TlsFrontCache>>,
    shared: &ProxySharedState,
) -> HandshakeResult<(FakeTlsReader<R>, FakeTlsWriter<W>, String), R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    handle_tls_handshake_impl(
        handshake,
        reader,
        writer,
        peer,
        config,
        replay_checker,
        rng,
        tls_cache,
        shared,
        TlsResponseWriteOptions::default(),
    )
    .await
}

/// Handles FakeTLS with optional best-effort initial-response chunking.
pub(crate) async fn handle_tls_handshake_with_shared_and_options<R, W>(
    handshake: &[u8],
    reader: R,
    writer: W,
    peer: SocketAddr,
    config: &ProxyConfig,
    replay_checker: &ReplayChecker,
    rng: &SecureRandom,
    tls_cache: Option<Arc<TlsFrontCache>>,
    shared: &ProxySharedState,
    response_write_options: TlsResponseWriteOptions,
) -> HandshakeResult<(FakeTlsReader<R>, FakeTlsWriter<W>, String), R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    handle_tls_handshake_impl(
        handshake,
        reader,
        writer,
        peer,
        config,
        replay_checker,
        rng,
        tls_cache,
        shared,
        response_write_options,
    )
    .await
}

async fn handle_tls_handshake_impl<R, W>(
    handshake: &[u8],
    reader: R,
    mut writer: W,
    peer: SocketAddr,
    config: &ProxyConfig,
    replay_checker: &ReplayChecker,
    rng: &SecureRandom,
    tls_cache: Option<Arc<TlsFrontCache>>,
    shared: &ProxySharedState,
    response_write_options: TlsResponseWriteOptions,
) -> HandshakeResult<(FakeTlsReader<R>, FakeTlsWriter<W>, String), R, W>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    debug!(peer = %peer, handshake_len = handshake.len(), "Processing TLS handshake");

    let throttle_now = Instant::now();
    if auth_probe_should_apply_preauth_throttle_in(shared, peer.ip(), throttle_now) {
        maybe_apply_server_hello_delay(config).await;
        debug!(peer = %peer, "TLS handshake rejected by pre-auth probe throttle");
        return HandshakeResult::BadClient { reader, writer };
    }

    if handshake.len() < tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN + 1 {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        maybe_apply_server_hello_delay(config).await;
        debug!(peer = %peer, "TLS handshake too short");
        return HandshakeResult::BadClient { reader, writer };
    }

    let client_sni = tls::extract_sni_from_client_hello(handshake);
    let preferred_user_hint = client_sni
        .as_deref()
        .filter(|sni| config.access.users.contains_key(*sni));
    let matched_tls_domain = client_sni
        .as_deref()
        .and_then(|sni| find_matching_tls_domain(config, sni));

    let alpn_list = if config.censorship.alpn_enforce {
        tls::extract_alpn_from_client_hello(handshake)
    } else {
        Vec::new()
    };
    let selected_alpn = if config.censorship.alpn_enforce {
        if alpn_list.iter().any(|p| p == b"h2") {
            Some(b"h2".to_vec())
        } else if alpn_list.iter().any(|p| p == b"http/1.1") {
            Some(b"http/1.1".to_vec())
        } else if !alpn_list.is_empty() {
            maybe_apply_server_hello_delay(config).await;
            debug!(peer = %peer, "Client ALPN list has no supported protocol; using masking fallback");
            return HandshakeResult::BadClient { reader, writer };
        } else {
            None
        }
    } else {
        None
    };
    // Fail-closed to TLS 1.3 semantics when ClientHello version is ambiguous:
    // this avoids leaking certificate payload on malformed probes.
    let client_tls_version = tls::detect_client_hello_tls_version(handshake)
        .unwrap_or(tls::ClientHelloTlsVersion::Tls13);

    if client_sni.is_some() && matched_tls_domain.is_none() {
        let sni = client_sni.as_deref().unwrap_or_default();
        match config.censorship.unknown_sni_action {
            UnknownSniAction::Accept => {
                debug!(
                    peer = %peer,
                    sni = %sni,
                    unknown_sni = true,
                    unknown_sni_action = ?config.censorship.unknown_sni_action,
                    "TLS handshake accepted by unknown SNI policy"
                );
            }
            action @ (UnknownSniAction::Drop
            | UnknownSniAction::Mask
            | UnknownSniAction::RejectHandshake) => {
                auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
                // For Drop/Mask we apply the synthetic ServerHello delay so
                // the fail-closed path is timing-indistinguishable from the
                // success path. For RejectHandshake we deliberately skip the
                // delay: a stock modern nginx with `ssl_reject_handshake on;`
                // responds with the alert essentially immediately, so
                // injecting 8-24ms here would itself become a distinguisher
                // against the public baseline we are trying to blend into.
                if !matches!(action, UnknownSniAction::RejectHandshake) {
                    maybe_apply_server_hello_delay(config).await;
                }
                let log_now = Instant::now();
                if should_emit_unknown_sni_warn_in(shared, log_now) {
                    warn!(
                        peer = %peer,
                        sni = %sni,
                        unknown_sni = true,
                        unknown_sni_action = ?action,
                        "TLS handshake rejected by unknown SNI policy"
                    );
                } else {
                    info!(
                        peer = %peer,
                        sni = %sni,
                        unknown_sni = true,
                        unknown_sni_action = ?action,
                        "TLS handshake rejected by unknown SNI policy"
                    );
                }
                if matches!(action, UnknownSniAction::RejectHandshake) {
                    // TLS alert record layer:
                    //   0x15            ContentType.alert
                    //   0x03 0x03       legacy_record_version = TLS 1.2
                    //                   (matches what modern nginx emits in
                    //                   the first server -> client record,
                    //                   per RFC 8446 5.1 guidance)
                    //   0x00 0x02       length = 2
                    // Alert payload:
                    //   0x02            AlertLevel.fatal
                    //   0x70            AlertDescription.unrecognized_name (112, RFC 6066)
                    const TLS_ALERT_UNRECOGNIZED_NAME: [u8; 7] =
                        [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];
                    if let Err(e) = writer.write_all(&TLS_ALERT_UNRECOGNIZED_NAME).await {
                        debug!(
                            peer = %peer,
                            error = %e,
                            "Failed to write unrecognized_name TLS alert"
                        );
                    } else {
                        let _ = writer.flush().await;
                    }
                }
                return match action {
                    UnknownSniAction::Drop | UnknownSniAction::RejectHandshake => {
                        HandshakeResult::Error(ProxyError::UnknownTlsSni)
                    }
                    UnknownSniAction::Mask => HandshakeResult::BadClient { reader, writer },
                    UnknownSniAction::Accept => unreachable!(),
                };
            }
        }
    }

    if client_sni.is_none()
        && !config.censorship.tls_domain.is_empty()
        && matches!(
            config.censorship.unknown_sni_action,
            UnknownSniAction::RejectHandshake | UnknownSniAction::Mask
        )
    {
        debug!(
            peer = %peer,
            unknown_sni_action = ?config.censorship.unknown_sni_action,
            "TLS ClientHello without SNI routed to masking without auth scan"
        );
        return HandshakeResult::BadClient { reader, writer };
    }

    let Some(validation) = tls_validation::validate_tls_client(
        handshake,
        peer,
        config,
        shared,
        preferred_user_hint,
        &client_sni,
    )
    .await
    else {
        return HandshakeResult::BadClient { reader, writer };
    };
    let tls_validation::TlsClientValidation {
        digest: validation_digest,
        session_id: validation_session_id,
        session_id_len: validation_session_id_len,
        user: validated_user,
        secret: validated_secret,
        user_id: validated_user_id,
    } = validation;
    // Reserve the replay digest before any asynchronous policy work so a concurrent
    // duplicate cannot pass the check-to-commit window.
    let digest_half = &validation_digest[..tls::TLS_DIGEST_HALF_LEN];
    let Some(replay_claim) = replay_checker.claim_tls_digest(digest_half) else {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        maybe_apply_server_hello_delay(config).await;
        warn!(peer = %peer, "TLS replay attack detected (duplicate digest)");
        return HandshakeResult::BadClient { reader, writer };
    };

    let selected_tls_domain = matched_tls_domain.unwrap_or(config.censorship.tls_domain.as_str());
    let cached_entry = if config.censorship.tls_emulation {
        if let Some(cache) = tls_cache.as_ref() {
            let cached_entry = cache.get(selected_tls_domain).await;
            Some(cached_entry)
        } else {
            None
        }
    } else {
        None
    };

    let preferred_key_share_group = cached_entry
        .as_ref()
        .and_then(|cached_entry| emulator::profiled_server_hello_key_share_group(cached_entry));
    let Some(server_key_share) =
        tls::build_server_hello_key_share(handshake, preferred_key_share_group, rng)
    else {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        maybe_apply_server_hello_delay(config).await;
        debug!(
            peer = %peer,
            "TLS handshake rejected: ClientHello did not offer a usable TLS 1.3 key_share"
        );
        return HandshakeResult::BadClient { reader, writer };
    };

    let preferred_cipher_suite = if let Some(cached_entry) = cached_entry.as_ref() {
        if cached_entry.server_hello_template.cipher_suite == [0, 0] {
            [0x13, 0x01]
        } else {
            cached_entry.server_hello_template.cipher_suite
        }
    } else {
        [0x13, 0x01]
    };
    let Some(selected_cipher_suite) =
        tls::select_server_hello_cipher_suite(handshake, preferred_cipher_suite)
    else {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        maybe_apply_server_hello_delay(config).await;
        debug!(
            peer = %peer,
            "TLS handshake rejected: ClientHello did not offer a supported TLS 1.3 cipher suite"
        );
        return HandshakeResult::BadClient { reader, writer };
    };

    let cached = if let Some(cached_entry) = cached_entry {
        let use_full_cert_payload = if config.censorship.serverhello_compact
            && matches!(client_tls_version, tls::ClientHelloTlsVersion::Tls12)
        {
            if let Some(cache) = tls_cache.as_ref() {
                cache
                    .take_full_cert_budget_for_ip(
                        selected_tls_domain,
                        peer.ip(),
                        Duration::from_secs(config.censorship.tls_full_cert_ttl_secs),
                    )
                    .await
            } else {
                true
            }
        } else {
            true
        };
        Some((cached_entry, use_full_cert_payload))
    } else {
        None
    };

    // Commit only policy-valid handshakes; early returns release the pending claim.
    if !replay_claim.commit() {
        auth_probe_record_failure_in(shared, peer.ip(), Instant::now());
        warn!(peer = %peer, "TLS replay claim lost before commit");
        return HandshakeResult::BadClient { reader, writer };
    }

    let validation_session_id_slice = &validation_session_id[..validation_session_id_len];

    let response = if let Some((cached_entry, use_full_cert_payload)) = cached {
        emulator::build_emulated_server_hello(
            &validated_secret,
            &validation_digest,
            validation_session_id_slice,
            &cached_entry,
            use_full_cert_payload,
            config.censorship.serverhello_compact,
            client_tls_version,
            selected_cipher_suite,
            &server_key_share,
            rng,
            selected_alpn.clone(),
            config.censorship.tls_new_session_tickets,
        )
    } else {
        tls::build_server_hello_with_cipher(
            &validated_secret,
            &validation_digest,
            validation_session_id_slice,
            config.censorship.fake_cert_len,
            rng,
            selected_cipher_suite,
            &server_key_share,
            selected_alpn.clone(),
            config.censorship.tls_new_session_tickets,
        )
    };

    // Apply the same optional delay budget used by reject paths to reduce
    // distinguishability between success and fail-closed handshakes.
    maybe_apply_server_hello_delay(config).await;

    debug!(peer = %peer, response_len = response.len(), "Sending TLS ServerHello");

    if let Err(e) = write_tls_response(&mut writer, &response, response_write_options).await {
        warn!(peer = %peer, error = %e, "Failed to write TLS ServerHello");
        return HandshakeResult::Error(ProxyError::Io(e));
    }

    debug!(
        peer = %peer,
        user = %validated_user,
        "TLS handshake successful"
    );

    auth_probe_record_success_in(shared, peer.ip());

    if let Some(user_id) = validated_user_id {
        if let Some(entry) = config
            .runtime_user_auth()
            .and_then(|snapshot| snapshot.entry_by_id(user_id))
        {
            sticky_hint_record_success_in(shared, peer.ip(), entry.hint_key, client_sni.as_deref());
            record_recent_user_success_in(shared, entry.hint_key);
        }
    }

    HandshakeResult::Success((
        FakeTlsReader::new(reader),
        FakeTlsWriter::new(writer),
        validated_user,
    ))
}

fn split_server_hello_record(response: &[u8]) -> Option<(&[u8], &[u8])> {
    if response.len() < 5 || response[0] != TLS_RECORD_HANDSHAKE {
        return None;
    }
    let split_at = 5 + usize::from(u16::from_be_bytes([response[3], response[4]]));
    if split_at >= response.len() {
        return None;
    }
    Some(response.split_at(split_at))
}

async fn write_tls_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &[u8],
    options: TlsResponseWriteOptions,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    if let (Some(fd), Some(fragmentation)) = (options.socket_fd, options.fragmentation) {
        return crate::transport::socket::send_tcp_fragmented_fd(
            fd,
            response,
            usize::from(fragmentation.fragment_size),
            fragmentation.prefix,
        )
        .await;
    }

    #[cfg(target_os = "linux")]
    if let (Some(fd), Some((server_hello, rest))) =
        (options.socket_fd, split_server_hello_record(response))
    {
        return crate::transport::socket::send_tcp_segmented_fd(fd, server_hello, rest).await;
    }

    let _ = options;
    if let Some((server_hello, rest)) = split_server_hello_record(response) {
        writer.write_all(server_hello).await?;
        writer.flush().await?;
        writer.write_all(rest).await?;
        return writer.flush().await;
    }

    writer.write_all(response).await?;
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl RecordingWriter {
        fn new() -> Self {
            Self {
                writes: Vec::new(),
                flushes: 0,
            }
        }
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn tls_record(record_type: u8, body_len: usize, fill: u8) -> Vec<u8> {
        let mut record = Vec::with_capacity(5 + body_len);
        record.push(record_type);
        record.extend_from_slice(&[0x03, 0x03]);
        record.extend_from_slice(&(body_len as u16).to_be_bytes());
        record.resize(5 + body_len, fill);
        record
    }

    #[test]
    fn split_server_hello_record_cases() {
        let mut normal = tls_record(TLS_RECORD_HANDSHAKE, 122, 0x5A);
        let rest_normal = tls_record(0x14, 1, 0x01);
        normal.extend_from_slice(&rest_normal);
        let (head, tail) = split_server_hello_record(&normal).expect("normal split");
        assert_eq!(head.len(), 127);
        assert_eq!(tail, rest_normal.as_slice());

        let mut mlkem = tls_record(TLS_RECORD_HANDSHAKE, 1211, 0x5A);
        let rest_mlkem = tls_record(0x17, 256, 0xA5);
        mlkem.extend_from_slice(&rest_mlkem);
        let (head, tail) = split_server_hello_record(&mlkem).expect("mlkem split");
        assert_eq!(head.len(), 1216);
        assert_eq!(tail, rest_mlkem.as_slice());

        let non_handshake = tls_record(0x17, 200, 0xA5);
        assert!(split_server_hello_record(&non_handshake).is_none());

        assert!(split_server_hello_record(&[]).is_none());
        assert!(split_server_hello_record(&[TLS_RECORD_HANDSHAKE, 0x03, 0x03, 0x00]).is_none());

        let mut truncated = tls_record(TLS_RECORD_HANDSHAKE, 200, 0x5A);
        truncated.truncate(100);
        assert!(split_server_hello_record(&truncated).is_none());

        let single = tls_record(TLS_RECORD_HANDSHAKE, 122, 0x5A);
        assert!(split_server_hello_record(&single).is_none());
    }

    #[tokio::test]
    async fn write_tls_response_segments_valid_and_falls_back_on_malformed() {
        let mut response = tls_record(TLS_RECORD_HANDSHAKE, 122, 0x5A);
        response.extend_from_slice(&tls_record(0x14, 1, 0x01));
        response.extend_from_slice(&tls_record(0x17, 64, 0xA5));

        let mut writer = RecordingWriter::new();
        write_tls_response(&mut writer, &response, TlsResponseWriteOptions::default())
            .await
            .unwrap();
        assert_eq!(writer.writes.len(), 2);
        assert_eq!(writer.flushes, 2);
        assert_eq!(writer.writes[0], &response[..127]);
        assert_eq!(writer.writes[1], &response[127..]);

        let malformed = tls_record(0x17, 32, 0xCC);
        let mut writer = RecordingWriter::new();
        write_tls_response(&mut writer, &malformed, TlsResponseWriteOptions::default())
            .await
            .unwrap();
        assert_eq!(writer.writes.len(), 1);
        assert_eq!(writer.flushes, 1);
        assert_eq!(writer.writes[0], malformed);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn write_tls_response_tcp_without_fragmentation_uses_segmented_send() {
        use std::os::fd::AsRawFd;
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let mut response = tls_record(TLS_RECORD_HANDSHAKE, 122, 0x5A);
        response.extend_from_slice(&tls_record(0x14, 1, 0x01));
        response.extend_from_slice(&tls_record(0x17, 512, 0xA5));
        let expected = response.clone();

        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; expected.len()];
            client.read_exact(&mut buf).await.unwrap();
            buf
        });

        let options = TlsResponseWriteOptions::tcp(server.as_raw_fd(), None);
        write_tls_response(&mut server, &response, options)
            .await
            .unwrap();

        let received = reader.await.unwrap();
        assert_eq!(received, response);
    }
}
