use super::*;

async fn observed_budget(runtime: &WebProcessRuntime) -> u64 {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = serde_json::to_value(runtime.try_status()).unwrap();
            if let Some(bytes) = status["budget"]["websocket_bytes"].as_u64() {
                return bytes;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("WEB budget snapshot remained unavailable")
}

async fn wait_budget(runtime: &WebProcessRuntime, expected: u64) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if observed_budget(runtime).await == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("WEB budget did not settle at {expected} bytes"));
}

async fn assert_stable_budget(runtime: &WebProcessRuntime, expected: u64) {
    // Exclude the transient release between consecutive driver iterations.
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(observed_budget(runtime).await, expected);
    }
}

async fn expect_pong(socket: &mut WebSocketStream<TcpStream>, expected: &[u8]) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match socket.next().await.unwrap().unwrap() {
                Message::Pong(payload) if payload.as_ref() == expected => return,
                Message::Ping(_) => {
                    socket.flush().await.unwrap();
                }
                other => panic!("expected matching Pong, received {other:?}"),
            }
        }
    })
    .await
    .expect("WebSocket Pong timed out");
}

#[tokio::test]
async fn idle_websocket_does_not_reserve_maximum_message_budget() {
    let live = live_runtime_with_long_poll(WebCarrier::Websocket, 10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;
    socket
        .send(Message::Ping(Bytes::from_static(b"idle-budget")))
        .await
        .unwrap();
    expect_pong(&mut socket, b"idle-budget").await;
    let base = BASE_BUDGET_BYTES as u64;
    wait_budget(&live.runtime, base).await;
    assert_stable_budget(&live.runtime, base).await;
    let _ = socket.close(None).await;
    live.shutdown().await;
}

#[tokio::test]
async fn partial_header_retains_budget_until_message_completes() {
    let live = live_runtime_with_long_poll(WebCarrier::Websocket, 10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let maximum = live
        .runtime
        .active_generation()
        .config()
        .web
        .limits
        .carrier_batch_bytes as u64;
    let base = BASE_BUDGET_BYTES as u64;
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;
    let body = frame::encode(FrameType::Pong, 0, &[]);
    let wire = masked_message(0x02, &body, [1, 2, 3, 4]);

    socket.get_mut().write_all(&wire[..1]).await.unwrap();
    wait_budget(&live.runtime, base + maximum).await;
    assert_stable_budget(&live.runtime, base + maximum).await;

    let mut tail = wire[1..].to_vec();
    tail.extend_from_slice(&masked_message(0x09, b"header-complete", [5, 6, 7, 8]));
    socket.get_mut().write_all(&tail).await.unwrap();
    expect_pong(&mut socket, b"header-complete").await;
    wait_budget(&live.runtime, base).await;
    assert_stable_budget(&live.runtime, base).await;
    let _ = socket.close(None).await;
    live.shutdown().await;
}

#[tokio::test]
async fn fragmented_budget_survives_cancelled_read_and_control_frames() {
    let live = live_runtime_with_long_poll(WebCarrier::Websocket, 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let maximum = live
        .runtime
        .active_generation()
        .config()
        .web
        .limits
        .carrier_batch_bytes as u64;
    let base = BASE_BUDGET_BYTES as u64;
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;
    let body = frame::encode(FrameType::Pong, 0, &[]);
    let first = masked_frame(false, 0x02, &body[..4], [1, 2, 3, 4]);
    socket.get_mut().write_all(&first).await.unwrap();
    wait_budget(&live.runtime, base + maximum).await;

    // The outgoing liveness Ping cancels the pending outer select read branch.
    let message = tokio::time::timeout(Duration::from_secs(3), socket.next())
        .await
        .expect("server did not send its liveness Ping")
        .unwrap()
        .unwrap();
    assert!(matches!(message, Message::Ping(_)));
    socket.flush().await.unwrap();
    assert_stable_budget(&live.runtime, base + maximum).await;

    let middle_ping = masked_message(0x09, b"fragment-mid", [5, 6, 7, 8]);
    socket.get_mut().write_all(&middle_ping).await.unwrap();
    expect_pong(&mut socket, b"fragment-mid").await;
    assert_stable_budget(&live.runtime, base + maximum).await;

    let mut tail = masked_frame(true, 0x00, &body[4..], [9, 10, 11, 12]);
    tail.extend_from_slice(&masked_message(
        0x09,
        b"fragment-complete",
        [13, 14, 15, 16],
    ));
    socket.get_mut().write_all(&tail).await.unwrap();
    expect_pong(&mut socket, b"fragment-complete").await;
    wait_budget(&live.runtime, base).await;
    assert_stable_budget(&live.runtime, base).await;
    let _ = socket.close(None).await;
    live.shutdown().await;
}

#[tokio::test]
async fn incomplete_fragmented_message_aborts_at_deadline_despite_pings() {
    let live = live_runtime_with_long_poll(WebCarrier::Websocket, 10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let maximum = live
        .runtime
        .active_generation()
        .config()
        .web
        .limits
        .carrier_batch_bytes as u64;
    let base = BASE_BUDGET_BYTES as u64;
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;

    let first = masked_frame(false, 0x02, &[0x01], [1, 2, 3, 4]);
    socket.get_mut().write_all(&first).await.unwrap();
    wait_budget(&live.runtime, base + maximum).await;

    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        let mut counter = 0u8;
        loop {
            counter = counter.wrapping_add(1);
            let ping = masked_message(0x09, &[counter], [5, 6, 7, 8]);
            if socket.get_mut().write_all(&ping).await.is_err() {
                return;
            }
            match tokio::time::timeout(Duration::from_millis(200), socket.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) | Ok(Some(Ok(Message::Ping(_)))) => {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return,
                Ok(Some(Ok(other))) => panic!("unexpected WebSocket message: {other:?}"),
                Err(_) => {}
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "incomplete fragmented message was not aborted at fragment_deadline despite interleaved Pings"
    );
    drop(socket);
    wait_budget(&live.runtime, 0).await;
    live.shutdown().await;
}

#[tokio::test]
async fn silent_incomplete_fragment_aborts_at_backpressure_deadline() {
    let live = live_runtime_with_long_poll(WebCarrier::Websocket, 10);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let maximum = live
        .runtime
        .active_generation()
        .config()
        .web
        .limits
        .carrier_batch_bytes as u64;
    let base = BASE_BUDGET_BYTES as u64;
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;

    let first = masked_frame(false, 0x02, &[0x01], [1, 2, 3, 4]);
    socket.get_mut().write_all(&first).await.unwrap();
    wait_budget(&live.runtime, base + maximum).await;

    // With long_poll_secs = 10 and websocket_backpressure_secs = 2, a silent
    // incomplete fragment must abort at ~2s rather than waiting for liveness.
    let closed = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                Some(Ok(other)) => panic!("unexpected WebSocket message: {other:?}"),
            }
        }
    })
    .await;
    assert!(
        closed.is_ok(),
        "silent incomplete fragment did not abort at backpressure deadline"
    );
    drop(socket);
    wait_budget(&live.runtime, 0).await;
    live.shutdown().await;
}

#[tokio::test]
async fn partial_read_does_not_deadlock_downlink_under_tight_budget() {
    let mut config = runtime_config([31; 32], WebCarrier::Websocket);
    let base = BASE_BUDGET_BYTES;
    config.web.limits.carrier_batch_bytes = 65_536;
    let maximum = config.web.limits.carrier_batch_bytes;
    config.web.limits.websocket_admission_watermark_pct = 100;
    config.web.limits.websocket_eviction_watermark_pct = 100;
    config.web.limits.websocket_bytes_global = base + maximum;
    config.web.limits.pending_bytes_global = config
        .web
        .limits
        .pending_bytes_global
        .max(base + maximum + config.web.limits.control_bytes_global + 65_536);
    config.web.timeouts.long_poll_secs = 10;
    config.web.timeouts.websocket_write_secs = 2;
    config.web.timeouts.websocket_backpressure_secs = 3;
    config.web.timeouts.websocket_eviction_secs = 1;
    let generation = test_runtime_generation(1, config);
    let runtime = WebProcessRuntime::start(Arc::new(ArcSwap::from(Arc::clone(&generation))));
    let live = LiveRuntime {
        runtime,
        generation,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (session, _) = create_session(&live.runtime);
    let mut socket = upgrade(&listener, &live.runtime, &format!("tproxy-v1.{session}")).await;

    // Trigger an asynchronous downlink Close(1) via invalid handshake payload,
    // immediately followed by a 1-byte partial header that pins the entire budget.
    let mut trigger = Vec::new();
    trigger.extend_from_slice(&frame::encode(FrameType::Open, 1, &[]));
    trigger.extend_from_slice(&frame::encode(FrameType::Data, 1, &[0u8; 64]));
    let second_wire = masked_message(0x02, &frame::encode(FrameType::Pong, 0, &[]), [5, 6, 7, 8]);
    let mut wire = masked_message(0x02, &trigger, [1, 2, 3, 4]);
    wire.extend_from_slice(&second_wire[..1]);
    socket.get_mut().write_all(&wire).await.unwrap();

    wait_budget(&live.runtime, (base + maximum) as u64).await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Finishing the partial header releases read_budget and unblocks pending_down
    // without hitting the 3s backpressure timeout.
    socket.get_mut().write_all(&second_wire[1..]).await.unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), socket.next())
        .await
        .expect("downlink deadlocked under tight budget while partial read completed")
        .unwrap()
        .unwrap();
    assert!(matches!(response, Message::Binary(_)));

    let _ = socket.close(None).await;
    live.shutdown().await;
}
