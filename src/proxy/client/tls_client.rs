use super::*;

impl RunningClientHandler {
    pub(super) async fn handle_tls_client(
        mut self,
        first_bytes: [u8; 5],
        local_addr: SocketAddr,
    ) -> Result<HandshakeOutcome> {
        let peer = self.peer;

        if !self.config.general.modes.tls {
            debug!(peer = %peer, "TLS mode disabled");
            self.stats
                .increment_connects_bad_with_class("tls_mode_disabled");
            maybe_apply_mask_reject_delay(&self.config).await;
            let (reader, writer) = self.stream.into_split();
            return Ok(masking_outcome(
                reader,
                writer,
                first_bytes.to_vec(),
                peer,
                local_addr,
                self.config.clone(),
                self.upstream_manager.clone(),
                self.beobachten.clone(),
                self.shared.clone(),
            ));
        }

        let tls_len = u16::from_be_bytes([first_bytes[3], first_bytes[4]]) as usize;

        debug!(peer = %peer, tls_len = tls_len, "Reading TLS handshake");

        // RFC 8446 §5.1: TLS record payload MUST NOT exceed 2^14 (16_384) bytes.
        // Lower bound is a structural minimum for a valid TLS 1.3 ClientHello
        // (record header + handshake header + random + session_id + cipher_suites
        // + compression + at least one extension with SNI). The previous value of
        // 512 was implicitly coupled to TLS_REQUEST_LENGTH=517 from the official
        // Telegram MTProxy reference server, leaving only a 5-byte margin and
        // incorrectly rejecting compact but spec-compliant ClientHellos from
        // third-party clients or future Telegram versions.
        if !tls_clienthello_len_in_bounds(tls_len) {
            debug!(peer = %peer, tls_len = tls_len, max_tls_len = MAX_TLS_PLAINTEXT_SIZE, "TLS handshake length out of bounds");
            self.stats
                .increment_connects_bad_with_class("tls_clienthello_len_out_of_bounds");
            maybe_apply_mask_reject_delay(&self.config).await;
            let (reader, writer) = self.stream.into_split();
            return Ok(masking_outcome(
                reader,
                writer,
                first_bytes.to_vec(),
                peer,
                local_addr,
                self.config.clone(),
                self.upstream_manager.clone(),
                self.beobachten.clone(),
                self.shared.clone(),
            ));
        }

        let mut handshake = vec![0u8; 5 + tls_len];
        handshake[..5].copy_from_slice(&first_bytes);
        let body_read = match read_with_progress(&mut self.stream, &mut handshake[5..]).await {
            Ok(n) => n,
            Err(e) => {
                debug!(peer = %peer, error = %e, tls_len = tls_len, "TLS ClientHello body read failed; engaging masking fallback");
                self.stats
                    .increment_connects_bad_with_class("tls_clienthello_read_error");
                maybe_apply_mask_reject_delay(&self.config).await;
                let (reader, writer) = self.stream.into_split();
                return Ok(masking_outcome(
                    reader,
                    writer,
                    handshake[..5].to_vec(),
                    peer,
                    local_addr,
                    self.config.clone(),
                    self.upstream_manager.clone(),
                    self.beobachten.clone(),
                    self.shared.clone(),
                ));
            }
        };

        if body_read < tls_len {
            debug!(peer = %peer, got = body_read, expected = tls_len, "Truncated in-range TLS ClientHello; engaging masking fallback");
            self.stats
                .increment_connects_bad_with_class("tls_clienthello_truncated");
            maybe_apply_mask_reject_delay(&self.config).await;
            let initial_len = 5 + body_read;
            let (reader, writer) = self.stream.into_split();
            return Ok(masking_outcome(
                reader,
                writer,
                handshake[..initial_len].to_vec(),
                peer,
                local_addr,
                self.config.clone(),
                self.upstream_manager.clone(),
                self.beobachten.clone(),
                self.shared.clone(),
            ));
        }

        let config = self.config.clone();
        let replay_checker = self.replay_checker.clone();
        let stats = self.stats.clone();
        let buffer_pool = self.buffer_pool.clone();

        let (read_half, write_half) = self.stream.into_split();

        #[cfg(target_os = "linux")]
        let response_write_options =
            TlsResponseWriteOptions::tcp(self.raw_fd, self.tls_response_fragmentation);
        #[cfg(not(target_os = "linux"))]
        let response_write_options = TlsResponseWriteOptions::default();

        let (mut tls_reader, tls_writer, tls_user) =
            match handle_tls_handshake_with_shared_and_options(
                &handshake,
                read_half,
                write_half,
                peer,
                &config,
                &replay_checker,
                &self.rng,
                self.tls_cache.clone(),
                self.shared.as_ref(),
                response_write_options,
            )
            .await
            {
                HandshakeResult::Success(result) => result,
                HandshakeResult::BadClient { reader, writer } => {
                    stats.increment_connects_bad_with_class("tls_handshake_bad_client");
                    observe_and_record_tls_fingerprint_bad_or_probe(
                        stats.as_ref(),
                        &config,
                        peer.ip(),
                        &handshake,
                    );
                    return Ok(masking_outcome(
                        reader,
                        writer,
                        handshake,
                        peer,
                        local_addr,
                        config.clone(),
                        self.upstream_manager.clone(),
                        self.beobachten.clone(),
                        self.shared.clone(),
                    ));
                }
                HandshakeResult::Error(e) => {
                    observe_and_record_tls_fingerprint_bad_or_probe(
                        stats.as_ref(),
                        &config,
                        peer.ip(),
                        &handshake,
                    );
                    increment_bad_on_unknown_tls_sni(stats.as_ref(), &e);
                    return Err(e);
                }
            };
        observe_and_record_tls_fingerprint_auth_success(
            stats.as_ref(),
            &config,
            peer.ip(),
            &handshake,
            tls_user.as_str(),
        );

        debug!(peer = %peer, "Reading MTProto handshake through TLS");
        let mtproto_data = tls_reader.read_exact(HANDSHAKE_LEN).await?;
        let mtproto_handshake: [u8; HANDSHAKE_LEN] = mtproto_data[..]
            .try_into()
            .map_err(|_| ProxyError::InvalidHandshake("Short MTProto handshake".into()))?;

        let (crypto_reader, crypto_writer, success) = match handle_mtproto_handshake_with_shared(
            &mtproto_handshake,
            tls_reader,
            tls_writer,
            peer,
            &config,
            &replay_checker,
            true,
            Some(tls_user.as_str()),
            self.shared.as_ref(),
        )
        .await
        {
            HandshakeResult::Success(result) => result,
            HandshakeResult::BadClient { reader, writer } => {
                // MTProto failed after TLS ServerHello was already sent.
                // Switch fallback relay back to raw transport so the mask
                // backend receives valid TLS records (not unwrapped payload).
                let (reader, pending_plaintext) = reader.into_inner_with_pending_plaintext();
                let writer = writer.into_inner();
                let pending_record = if pending_plaintext.is_empty() {
                    Vec::new()
                } else {
                    wrap_tls_application_record(&pending_plaintext)
                };
                let reader =
                    tokio::io::AsyncReadExt::chain(std::io::Cursor::new(pending_record), reader);
                stats.increment_connects_bad_with_class("tls_mtproto_bad_client");
                debug!(
                    peer = %peer,
                    "Authenticated TLS session failed MTProto validation; engaging masking fallback"
                );
                return Ok(masking_outcome(
                    reader,
                    writer,
                    Vec::new(),
                    peer,
                    local_addr,
                    config.clone(),
                    self.upstream_manager.clone(),
                    self.beobachten.clone(),
                    self.shared.clone(),
                ));
            }
            HandshakeResult::Error(e) => return Err(e),
        };

        Ok(HandshakeOutcome::NeedsRelay(Box::pin(
            Self::handle_authenticated_static_with_shared(
                crypto_reader,
                crypto_writer,
                success,
                self.upstream_manager,
                self.stats,
                self.config,
                buffer_pool,
                self.rng,
                self.me_pool,
                self.me_pool_runtime,
                self.route_runtime.clone(),
                local_addr,
                peer,
                self.ip_tracker,
                self.shared,
            ),
        )))
    }
}

#[cfg(test)]
mod tls_client_mode_tests {
    use super::*;
    use crate::crypto::sha256_hmac;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::TcpListener;

    fn build_valid_faketls_client_hello(secret: &[u8], sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        let random_offset = 5 + 4 + 2;
        body.extend_from_slice(&[0u8; 32]); // ClientRandom placeholder
        body.push(32);
        body.extend_from_slice(&[0x42u8; 32]); // Session ID
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1);
        body.push(0);

        let host_bytes = sni.as_bytes();
        let mut sni_payload = Vec::new();
        sni_payload.extend_from_slice(&((host_bytes.len() + 3) as u16).to_be_bytes());
        sni_payload.push(0);
        sni_payload.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(host_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_payload.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_payload);
        // Pad with a dummy extension to exceed MIN_TLS_CLIENT_HELLO_SIZE.
        let pad_len = 512usize;
        extensions.extend_from_slice(&0x0015u16.to_be_bytes());
        extensions.extend_from_slice(&(pad_len as u16).to_be_bytes());
        extensions.extend(std::iter::repeat_n(0u8, pad_len));

        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let body_len = (body.len() as u32).to_be_bytes();
        handshake.extend_from_slice(&body_len[1..4]);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        let digest = sha256_hmac(secret, &record);
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let mut client_random = digest;
        let ts_bytes = ts.to_le_bytes();
        for i in 0..4 {
            client_random[28 + i] ^= ts_bytes[i];
        }
        record[random_offset..random_offset + 32].copy_from_slice(&client_random);
        record
    }

    #[tokio::test]
    async fn disabled_tls_mode_with_classic_enabled_routes_faketls_to_masking() {
        let mask_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mask_port = mask_listener.local_addr().unwrap().port();

        let backend = tokio::spawn(async move {
            let (mut sock, _) = mask_listener.accept().await.unwrap();
            let mut received = vec![0u8; 5];
            sock.read_exact(&mut received).await.unwrap();
            sock.write_all(b"MASK_OK").await.unwrap();
            let _ = sock.shutdown().await;
            received
        });

        let secret = [0xABu8; 16];
        let secret_hex = hex::encode(secret);
        let mut config = ProxyConfig::default();
        config.general.modes.tls = false;
        config.general.modes.classic = true;
        config.general.modes.secure = false;
        config.access.users.clear();
        config.access.users.insert("alice".to_string(), secret_hex);
        config.access.ignore_time_skew = true;
        config.censorship.tls_domain = "example.com".to_string();
        config.censorship.mask = true;
        config.censorship.mask_host = Some("127.0.0.1".to_string());
        config.censorship.mask_port = mask_port;
        config.censorship.mask_timing_normalization_enabled = false;
        config.censorship.mask_relay_timeout_ms = 1_000;
        config.censorship.mask_relay_idle_timeout_ms = 500;
        let config = Arc::new(config);
        let stats = Arc::new(Stats::new());

        let (server_side, mut client_side) = duplex(8192);
        let handler = tokio::spawn(handle_client_stream(
            server_side,
            "198.51.100.42:55000".parse().unwrap(),
            config,
            stats.clone(),
            Arc::new(UpstreamManager::new(
                vec![],
                1,
                1,
                1,
                10,
                1,
                false,
                stats.clone(),
            )),
            Arc::new(ReplayChecker::new(128, Duration::from_secs(60))),
            Arc::new(BufferPool::new()),
            Arc::new(SecureRandom::new()),
            None,
            Arc::new(RouteRuntimeController::new(RelayRouteMode::Direct)),
            None,
            Arc::new(UserIpTracker::new()),
            Arc::new(BeobachtenStore::new()),
            false,
        ));

        let client_hello = build_valid_faketls_client_hello(&secret, "example.com");
        client_side.write_all(&client_hello).await.unwrap();
        client_side.shutdown().await.unwrap();

        let mut reply = Vec::new();
        client_side.read_to_end(&mut reply).await.unwrap();

        let backend_first_bytes = tokio::time::timeout(Duration::from_secs(2), backend)
            .await
            .unwrap()
            .unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(2), handler)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            &backend_first_bytes[..3],
            &[0x16, 0x03, 0x01],
            "FakeTLS ClientHello must be forwarded to masking backend when modes.tls=false"
        );
        assert_eq!(
            reply, b"MASK_OK",
            "Client must receive masking backend response, never a FakeTLS ServerHello"
        );
        assert_eq!(stats.get_connects_bad(), 1);
    }
}
