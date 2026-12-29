use super::*;
use std::sync::Arc;

use crate::stats::Stats;

const TEST_SHADOWSOCKS_URL: &str =
    "ss://2022-blake3-aes-256-gcm:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=@127.0.0.1:8388";

fn manager_with_dns(entries: &[String]) -> UpstreamManager {
    UpstreamManager::new(Vec::new(), 1, 1, 1, 1, 1, false, Arc::new(Stats::new()))
        .with_dns_overrides(entries)
        .unwrap()
}

#[tokio::test]
async fn generation_local_dns_overrides_are_isolated_and_case_insensitive() {
    let active = manager_with_dns(&["Front.Example:443:192.0.2.10".to_string()]);
    let candidate = manager_with_dns(&["front.example:443:[2001:db8::10]".to_string()]);

    assert_eq!(
        active.resolve_hostname("front.example", 443).await.unwrap(),
        "192.0.2.10:443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        candidate
            .resolve_hostname("FRONT.EXAMPLE", 443)
            .await
            .unwrap(),
        "[2001:db8::10]:443".parse::<SocketAddr>().unwrap()
    );

    candidate
        .update_dns_overrides(&["front.example:443:192.0.2.20".to_string()])
        .unwrap();
    assert_eq!(
        active.resolve_hostname("FRONT.EXAMPLE", 443).await.unwrap(),
        "192.0.2.10:443".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        candidate
            .resolve_hostname("front.example", 443)
            .await
            .unwrap(),
        "192.0.2.20:443".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn required_healthy_group_count_applies_three_group_threshold() {
    assert_eq!(UpstreamManager::required_healthy_group_count(0), 0);
    assert_eq!(UpstreamManager::required_healthy_group_count(1), 1);
    assert_eq!(UpstreamManager::required_healthy_group_count(2), 2);
    assert_eq!(UpstreamManager::required_healthy_group_count(3), 3);
    assert_eq!(UpstreamManager::required_healthy_group_count(5), 3);
}

#[test]
fn build_health_check_groups_merges_family_endpoints_with_preference() {
    let mut overrides = HashMap::new();
    overrides.insert(
        "2".to_string(),
        vec![
            "203.0.113.10:443".to_string(),
            "203.0.113.11:443".to_string(),
            "[2001:db8::10]:443".to_string(),
        ],
    );

    let groups = UpstreamManager::build_health_check_groups(true, true, &overrides);
    let dc2 = groups
        .iter()
        .find(|g| g.dc_idx == 2)
        .expect("dc2 must be present");

    assert!(dc2.v6_endpoints.iter().all(|addr| addr.is_ipv6()));
    assert!(dc2.v4_endpoints.iter().all(|addr| addr.is_ipv4()));
    assert!(
        dc2.v6_endpoints
            .contains(&"[2001:db8::10]:443".parse::<SocketAddr>().unwrap())
    );
    assert!(
        dc2.v4_endpoints
            .contains(&"203.0.113.10:443".parse::<SocketAddr>().unwrap())
    );
    assert!(
        dc2.v4_endpoints
            .contains(&"203.0.113.11:443".parse::<SocketAddr>().unwrap())
    );

    let ordered = UpstreamManager::health_check_endpoint_order(dc2, true);
    assert!(ordered[0].1.iter().all(|addr| addr.is_ipv6()));
    assert!(ordered[1].1.iter().all(|addr| addr.is_ipv4()));
}

#[test]
fn build_health_check_groups_keeps_multiple_endpoints_per_group() {
    let mut overrides = HashMap::new();
    overrides.insert(
        "9".to_string(),
        vec![
            "198.51.100.1:443".to_string(),
            "198.51.100.2:443".to_string(),
            "198.51.100.1:443".to_string(),
        ],
    );

    let groups = UpstreamManager::build_health_check_groups(true, false, &overrides);
    let dc9 = groups
        .iter()
        .find(|g| g.dc_idx == 9)
        .expect("override-only dc group must be present");

    assert_eq!(dc9.v4_endpoints.len(), 2);
    assert!(
        dc9.v4_endpoints
            .contains(&"198.51.100.1:443".parse::<SocketAddr>().unwrap())
    );
    assert!(
        dc9.v4_endpoints
            .contains(&"198.51.100.2:443".parse::<SocketAddr>().unwrap())
    );
    assert!(dc9.v6_endpoints.is_empty());
}

#[test]
fn hard_connect_error_classification_detects_connection_refused() {
    let error = ProxyError::ConnectionRefused {
        addr: "127.0.0.1:443".to_string(),
    };
    assert!(UpstreamManager::is_hard_connect_error(&error));
}

#[test]
fn hard_connect_error_classification_skips_timeouts() {
    let error = ProxyError::ConnectionTimeout {
        addr: "127.0.0.1:443".to_string(),
    };
    assert!(!UpstreamManager::is_hard_connect_error(&error));
}

#[test]
fn unscoped_selection_detects_default_route_upstream() {
    let mut upstream = UpstreamConfig {
        upstream_type: UpstreamType::Direct {
            interface: None,
            bind_addresses: None,
            bindtodevice: None,
        },
        weight: 1,
        enabled: true,
        scopes: String::new(),
        selected_scope: String::new(),
        ipv4: None,
        ipv6: None,
        prefer: None,
    };

    assert!(UpstreamManager::is_unscoped_upstream(&upstream));
    upstream.scopes = "local".to_string();
    assert!(!UpstreamManager::is_unscoped_upstream(&upstream));
    assert!(!UpstreamManager::should_check_in_default_dc_connectivity(
        true, &upstream
    ));
    assert!(UpstreamManager::should_check_in_default_dc_connectivity(
        false, &upstream
    ));
}

#[test]
fn resolve_bind_address_prefers_explicit_bind_ip() {
    let target = "203.0.113.10:443".parse::<SocketAddr>().unwrap();
    let bind = UpstreamManager::resolve_bind_address(
        &Some("198.51.100.20".to_string()),
        &Some(vec!["198.51.100.10".to_string()]),
        target,
        None,
        true,
    );

    assert_eq!(bind, Some("198.51.100.10".parse::<IpAddr>().unwrap()));
}

#[test]
fn resolve_bind_address_does_not_fallback_to_interface_when_bind_addresses_present() {
    let target = "203.0.113.10:443".parse::<SocketAddr>().unwrap();
    let bind = UpstreamManager::resolve_bind_address(
        &Some("198.51.100.20".to_string()),
        &Some(vec!["2001:db8::10".to_string()]),
        target,
        None,
        true,
    );

    assert_eq!(bind, None);
}

#[test]
fn api_snapshot_reports_shadowsocks_as_sanitized_route() {
    let manager = UpstreamManager::new(
        vec![UpstreamConfig {
            upstream_type: UpstreamType::Shadowsocks {
                url: TEST_SHADOWSOCKS_URL.to_string(),
                interface: None,
            },
            weight: 2,
            enabled: true,
            scopes: String::new(),
            selected_scope: String::new(),
            ipv4: None,
            ipv6: None,
            prefer: None,
        }],
        1,
        100,
        1000,
        10,
        1,
        false,
        Arc::new(Stats::new()),
    );

    let snapshot = manager.try_api_snapshot().expect("snapshot");
    assert_eq!(snapshot.summary.configured_total, 1);
    assert_eq!(snapshot.summary.shadowsocks_total, 1);
    assert_eq!(snapshot.upstreams.len(), 1);
    assert_eq!(
        snapshot.upstreams[0].route_kind,
        UpstreamRouteKind::Shadowsocks
    );
    assert_eq!(snapshot.upstreams[0].address, "127.0.0.1:8388");
}

// ============= dc_probe L7 MTProto tests =============

#[derive(Clone, Copy)]
enum MockDcBehavior {
    ValidResPq,
    MismatchedNonce,
    WrongConstructor,
    TransportError(i32),
    ImmediateEof,
    Blackhole,
}

async fn spawn_mock_dc_listener(behavior: MockDcBehavior) -> SocketAddr {
    use crate::crypto::AesCtr;
    use crate::protocol::constants::{
        HANDSHAKE_LEN, IV_LEN, KEY_LEN, PROTO_TAG_POS, ProtoTag, SKIP_LEN,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };

        match behavior {
            MockDcBehavior::ImmediateEof => return,
            MockDcBehavior::Blackhole => {
                std::future::pending::<()>().await;
                return;
            }
            _ => {}
        }

        let mut wire_nonce = [0u8; HANDSHAKE_LEN];
        if sock.read_exact(&mut wire_nonce).await.is_err() {
            return;
        }

        let enc_key_iv = &wire_nonce[SKIP_LEN..SKIP_LEN + KEY_LEN + IV_LEN];
        let dec_key_iv: Vec<u8> = enc_key_iv.iter().rev().copied().collect();

        let mut c2s_key = [0u8; 32];
        c2s_key.copy_from_slice(&enc_key_iv[..KEY_LEN]);
        let c2s_iv = u128::from_be_bytes(enc_key_iv[KEY_LEN..].try_into().unwrap());
        let mut srv_dec = AesCtr::new(&c2s_key, c2s_iv);
        srv_dec.apply(&mut wire_nonce);
        assert_eq!(
            &wire_nonce[PROTO_TAG_POS..PROTO_TAG_POS + 4],
            &ProtoTag::Intermediate.to_bytes()
        );

        let mut s2c_key = [0u8; 32];
        s2c_key.copy_from_slice(&dec_key_iv[..KEY_LEN]);
        let s2c_iv = u128::from_be_bytes(dec_key_iv[KEY_LEN..].try_into().unwrap());
        let mut srv_enc = AesCtr::new(&s2c_key, s2c_iv);

        let mut req = [0u8; 44];
        if sock.read_exact(&mut req).await.is_err() {
            return;
        }
        srv_dec.apply(&mut req);
        assert_eq!(&req[0..4], &40u32.to_le_bytes());
        assert_eq!(&req[4..12], &[0u8; 8]);
        assert_eq!(&req[20..24], &20u32.to_le_bytes());
        assert_eq!(&req[24..28], &0xbe7e_8ef1u32.to_le_bytes());
        let client_nonce = &req[28..44];

        match behavior {
            MockDcBehavior::TransportError(code) => {
                let mut resp = [0u8; 8];
                resp[0..4].copy_from_slice(&4u32.to_le_bytes());
                resp[4..8].copy_from_slice(&code.to_le_bytes());
                srv_enc.apply(&mut resp);
                let _ = sock.write_all(&resp).await;
            }
            MockDcBehavior::ValidResPq
            | MockDcBehavior::MismatchedNonce
            | MockDcBehavior::WrongConstructor => {
                let mut resp = [0u8; 44];
                resp[0..4].copy_from_slice(&40u32.to_le_bytes());
                // auth_key_id = 0 at [4..12]
                resp[12..20].copy_from_slice(&1u64.to_le_bytes());
                resp[20..24].copy_from_slice(&20u32.to_le_bytes());
                let ctor = if matches!(behavior, MockDcBehavior::WrongConstructor) {
                    0xdead_beefu32
                } else {
                    0x0516_2463u32
                };
                resp[24..28].copy_from_slice(&ctor.to_le_bytes());
                resp[28..44].copy_from_slice(client_nonce);
                if matches!(behavior, MockDcBehavior::MismatchedNonce) {
                    resp[28] ^= 0xff;
                }
                srv_enc.apply(&mut resp);
                let _ = sock.write_all(&resp).await;
            }
            MockDcBehavior::ImmediateEof | MockDcBehavior::Blackhole => unreachable!(),
        }
    });

    addr
}

#[tokio::test]
async fn dc_probe_accepts_valid_res_pq() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::ValidResPq).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    dc_probe::probe_dc_l7(&mut stream, 2).await.unwrap();
}

#[tokio::test]
async fn dc_probe_rejects_mismatched_nonce() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::MismatchedNonce).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let err = dc_probe::probe_dc_l7(&mut stream, 2).await.unwrap_err();
    assert!(err.to_string().contains("nonce mismatch"), "err={err}");
}

#[tokio::test]
async fn dc_probe_rejects_wrong_constructor() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::WrongConstructor).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let err = dc_probe::probe_dc_l7(&mut stream, 2).await.unwrap_err();
    assert!(err.to_string().contains("resPQ"), "err={err}");
}

#[tokio::test]
async fn dc_probe_rejects_transport_error_minus_404() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::TransportError(-404)).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let err = dc_probe::probe_dc_l7(&mut stream, 2).await.unwrap_err();
    assert!(err.to_string().contains("-404"), "err={err}");
}

#[tokio::test]
async fn dc_probe_rejects_immediate_eof() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::ImmediateEof).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(dc_probe::probe_dc_l7(&mut stream, 2).await.is_err());
}

#[tokio::test]
async fn dc_probe_times_out_on_blackhole() {
    let addr = spawn_mock_dc_listener(MockDcBehavior::Blackhole).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let res = tokio::time::timeout(
        Duration::from_millis(80),
        dc_probe::probe_dc_l7(&mut stream, 2),
    )
    .await;
    assert!(res.is_err(), "blackhole listener must time out");
}

// ============= dc_pool tests =============

#[tokio::test]
async fn dc_pool_pops_in_lifo_order() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    let accept_task = tokio::spawn(async move {
        let (_s1, _) = listener.accept().await.unwrap();
        let (_s2, _) = listener.accept().await.unwrap();
        (_s1, _s2)
    });

    let c1 = TcpStream::connect(target).await.unwrap();
    let c1_local = c1.local_addr().unwrap();
    let c2 = TcpStream::connect(target).await.unwrap();
    let c2_local = c2.local_addr().unwrap();
    let _servers = accept_task.await.unwrap();

    let pool = dc_pool::DirectDcPool::new();
    pool.push(0, target, c1, 4);
    pool.push(0, target, c2, 4);
    assert_eq!(pool.live_count(0, target), 2);

    let first = pool.pop(0, target).unwrap().into_tcp().unwrap();
    assert_eq!(first.local_addr().unwrap(), c2_local);

    let second = pool.pop(0, target).unwrap().into_tcp().unwrap();
    assert_eq!(second.local_addr().unwrap(), c1_local);

    assert!(pool.pop(0, target).is_none());
}

#[tokio::test]
async fn dc_pool_skips_and_prunes_expired_connections() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    let accept_task = tokio::spawn(async move {
        let (_s1, _) = listener.accept().await.unwrap();
        let (_s2, _) = listener.accept().await.unwrap();
        (_s1, _s2)
    });

    tokio::time::pause();

    let c1 = TcpStream::connect(target).await.unwrap();
    let pool = dc_pool::DirectDcPool::new();
    pool.push(0, target, c1, 4);
    assert_eq!(pool.live_count(0, target), 1);

    tokio::time::advance(dc_pool::POOL_MAX_AGE + Duration::from_secs(1)).await;
    assert_eq!(pool.live_count(0, target), 0);
    assert!(pool.pop(0, target).is_none());

    let c2 = TcpStream::connect(target).await.unwrap();
    let _servers = accept_task.await.unwrap();
    pool.push(0, target, c2, 4);
    tokio::time::advance(dc_pool::POOL_MAX_AGE + Duration::from_secs(1)).await;
    pool.prune();
    assert_eq!(pool.live_count(0, target), 0);
    assert!(pool.pop(0, target).is_none());
}

#[tokio::test]
async fn dc_pool_rejects_fin_and_stray_bytes_on_pop() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    let pool = dc_pool::DirectDcPool::new();

    // Case 1: peer closed with FIN
    let c_fin = TcpStream::connect(target).await.unwrap();
    let (srv_fin, _) = listener.accept().await.unwrap();
    drop(srv_fin);
    c_fin.readable().await.unwrap();
    pool.push(0, target, c_fin, 4);
    assert!(pool.pop(0, target).is_none());

    // Case 2: peer sent unexpected stray byte on raw socket
    let c_stray = TcpStream::connect(target).await.unwrap();
    let (mut srv_stray, _) = listener.accept().await.unwrap();
    srv_stray.write_all(&[0x42]).await.unwrap();
    c_stray.readable().await.unwrap();
    pool.push(0, target, c_stray, 4);
    assert!(pool.pop(0, target).is_none());
}

#[tokio::test]
async fn dc_pool_shares_bucket_between_positive_and_negative_dc() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    let accept_task = tokio::spawn(async move {
        let (_s1, _) = listener.accept().await.unwrap();
        let (_s2, _) = listener.accept().await.unwrap();
        (_s1, _s2)
    });

    let manager = UpstreamManager::new(
        vec![UpstreamConfig {
            upstream_type: UpstreamType::Direct {
                interface: None,
                bind_addresses: None,
                bindtodevice: None,
            },
            weight: 1,
            enabled: true,
            scopes: String::new(),
            selected_scope: String::new(),
            ipv4: None,
            ipv6: None,
            prefer: None,
        }],
        1,
        10,
        1000,
        5,
        1,
        false,
        Arc::new(Stats::new()),
    );

    let c1 = TcpStream::connect(target).await.unwrap();
    let c1_local = c1.local_addr().unwrap();
    let c2 = TcpStream::connect(target).await.unwrap();
    let c2_local = c2.local_addr().unwrap();
    let _servers = accept_task.await.unwrap();

    manager.dc_pool.push(0, target, c1, 4);
    manager.dc_pool.push(0, target, c2, 4);

    // Negative media DC (-2) pops from the same (0, target) bucket.
    let s_neg = manager
        .connect(target, Some(-2), None)
        .await
        .unwrap()
        .into_tcp()
        .unwrap();
    assert_eq!(s_neg.local_addr().unwrap(), c2_local);

    // Positive DC (+2) pops the remaining socket from the same bucket.
    let s_pos = manager
        .connect(target, Some(2), None)
        .await
        .unwrap()
        .into_tcp()
        .unwrap();
    assert_eq!(s_pos.local_addr().unwrap(), c1_local);
}

#[tokio::test]
async fn dc_pool_disabled_when_pool_size_is_zero() {
    use tokio::net::TcpListener;

    assert_eq!(
        crate::config::GeneralConfig::default().direct_dc_pool_size,
        0
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });
    let c = TcpStream::connect(target).await.unwrap();
    let _srv = accept_task.await.unwrap();

    let pool = dc_pool::DirectDcPool::new();
    pool.push(0, target, c, 0);
    assert_eq!(pool.live_count(0, target), 0);
    assert!(pool.pop(0, target).is_none());

    let manager =
        UpstreamManager::new(Vec::new(), 1, 10, 1000, 5, 1, false, Arc::new(Stats::new()));
    // Must return immediately when pool_size == 0.
    tokio::time::timeout(
        Duration::from_millis(100),
        manager.run_direct_dc_pool_refresher(0, false, true, false, HashMap::new()),
    )
    .await
    .expect("disabled refresher must return immediately");
}
