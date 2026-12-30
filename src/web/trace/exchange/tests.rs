use super::*;

fn trace_store() -> Arc<WebTraceStore> {
    let policy = WebDebugConfig {
        enabled: true,
        body_capture: WebDebugBodyCapture::Prefix,
        body_prefix_bytes: 256,
        ..Default::default()
    };
    let limits = WebLimitsConfig {
        debug_records_capacity: 4,
        debug_bytes_global: 16 * 1024,
        ..Default::default()
    };
    WebTraceStore::new(policy, &limits)
}

#[test]
fn request_response_capture_redacts_credentials_and_omits_query() {
    let request_token = "request-token-0123456789";
    let capability = "capability-0123456789";
    let response_token = "response-token-0123456789";
    let request = hyper::Request::builder()
        .uri(format!("/?bridge={capability}"))
        .header("authorization", format!("Bearer {request_token}"))
        .body(())
        .unwrap();
    let store = trace_store();
    let exchange = store
        .begin_http(&request, "192.0.2.30".parse().unwrap())
        .unwrap();
    exchange.set_route(TraceRoute::Bridge);
    exchange.body_data(
        TraceDirection::Request,
        format!("{request_token}:{capability}").as_bytes(),
    );
    exchange.body_finished(TraceDirection::Request, TraceBodyState::Complete);

    let response = hyper::Response::builder()
        .status(hyper::StatusCode::OK)
        .header("x-session-token", response_token)
        .body(())
        .unwrap();
    exchange.response_ready(&response);
    exchange.body_data(TraceDirection::Response, response_token.as_bytes());
    exchange.body_finished(TraceDirection::Response, TraceBodyState::Complete);

    let records = store.snapshot_matching(|_| true);
    assert_eq!(records.len(), 1);
    let TraceRecordKind::Http(http) = &records[0].record.kind else {
        panic!("expected HTTP debug record");
    };
    assert_eq!(http.path, "/");
    assert_eq!(http.route, TraceRoute::Bridge);
    assert!(
        http.request_headers
            .iter()
            .any(|header| header.name == "authorization" && header.value.is_none())
    );
    assert!(
        http.response_headers
            .iter()
            .any(|header| header.name == "x-session-token" && header.value.is_none())
    );
    let request_body = http.request_body.as_ref().unwrap();
    let response_body = http.response_body.as_ref().unwrap();
    for secret in [request_token.as_bytes(), capability.as_bytes()] {
        assert!(
            !request_body
                .captured
                .windows(secret.len())
                .any(|value| value == secret)
        );
    }
    assert!(
        !response_body
            .captured
            .windows(response_token.len())
            .any(|value| value == response_token.as_bytes())
    );
}

#[test]
fn late_capture_after_commit_cannot_leak_debug_byte_budget() {
    let request = hyper::Request::builder().uri("/").body(()).unwrap();
    let store = trace_store();
    let exchange = store
        .begin_http(&request, "192.0.2.31".parse().unwrap())
        .unwrap();
    exchange.commit();
    let committed_bytes = store.status().used_bytes;

    exchange.register_redaction(&[0x41; 2048]);
    exchange.body_data(TraceDirection::Request, &[0x42; 2048]);
    exchange.record_frames(
        TraceDirection::Request,
        &[0; frame::HEADER_BYTES],
        &WebLimitsConfig::default(),
    );

    assert_eq!(store.status().used_bytes, committed_bytes);
    drop(exchange);
    assert_eq!(store.clear().leased_bytes, 0);
}

#[test]
fn full_body_capture_reserves_actual_chunk_bytes_not_carrier_ceiling() {
    let policy = WebDebugConfig {
        enabled: true,
        capture_headers: false,
        body_capture: WebDebugBodyCapture::Full,
        ..Default::default()
    };
    let limits = WebLimitsConfig {
        debug_records_capacity: 4,
        debug_bytes_global: 64 * 1024,
        max_body_bytes: 2 * 1024 * 1024,
        carrier_batch_bytes: 2 * 1024 * 1024,
        ..Default::default()
    };
    let store = WebTraceStore::new(policy, &limits);
    let request = hyper::Request::builder().uri("/").body(()).unwrap();
    let exchange = store
        .begin_http(&request, "192.0.2.32".parse().unwrap())
        .unwrap();
    exchange.set_route(TraceRoute::Uplink);
    let before_body = store.status().used_bytes;

    exchange.body_data(TraceDirection::Request, b"HELLO123");
    assert_eq!(store.status().used_bytes, before_body + 8);

    exchange.body_finished(TraceDirection::Request, TraceBodyState::Complete);
    exchange.body_finished(TraceDirection::Response, TraceBodyState::Complete);

    let records = store.snapshot_matching(|_| true);
    assert_eq!(records.len(), 1);
    let TraceRecordKind::Http(http) = &records[0].record.kind else {
        panic!("expected HTTP debug record");
    };
    let body = http.request_body.as_ref().unwrap();
    assert_eq!(body.captured.as_slice(), b"HELLO123");
    assert!(!body.truncated);
    assert_eq!(store.status().used_bytes, before_body + 8);
}

#[test]
fn record_frames_reserves_exact_parsed_frame_bytes() {
    let policy = WebDebugConfig {
        enabled: true,
        capture_headers: false,
        capture_frames: true,
        body_capture: WebDebugBodyCapture::Off,
        ..Default::default()
    };
    let limits = WebLimitsConfig {
        debug_records_capacity: 4,
        debug_bytes_global: 16 * 1024,
        max_frame_payload_bytes: 64 * 1024,
        max_frames_per_body: 4096,
        ..Default::default()
    };
    let store = WebTraceStore::new(policy, &limits);
    let request = hyper::Request::builder().uri("/").body(()).unwrap();
    let exchange = store
        .begin_http(&request, "192.0.2.33".parse().unwrap())
        .unwrap();
    let before_frames = store.status().used_bytes;

    let body = frame::encode(FrameType::Data, 1, &[0x5a; 32 * 1024]);
    exchange.record_frames(TraceDirection::Request, &body, &limits);
    assert_eq!(
        store.status().used_bytes,
        before_frames + std::mem::size_of::<TraceFrame>()
    );

    exchange.commit();
    let records = store.snapshot_matching(|_| true);
    assert_eq!(records.len(), 1);
    let TraceRecordKind::Http(http) = &records[0].record.kind else {
        panic!("expected HTTP debug record");
    };
    assert_eq!(http.frames.len(), 1);
    assert_eq!(http.frames[0].frame_type, Some("DATA"));
    assert_eq!(http.frames[0].payload_len, Some(32 * 1024));
}
