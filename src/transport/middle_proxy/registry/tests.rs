use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::Semaphore;

use super::{ConnMeta, ConnRegistry, RouteResult, WriterBindOutcome};
use crate::transport::middle_proxy::MeResponse;

fn writer_byte_budget() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(2049))
}

fn conn_meta() -> ConnMeta {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    ConnMeta {
        target_dc: 2,
        client_addr: addr,
        our_addr: addr,
        proto_flags: 0,
    }
}

#[tokio::test]
async fn preparing_replacement_allows_bind_and_idle_commit_revalidates() {
    let registry = ConnRegistry::new();
    let (writer_tx, _writer_rx) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx, writer_byte_budget())
        .await;
    let reservation = registry
        .try_reserve_writer_replacement(10)
        .await
        .expect("idle writer must be reservable");
    let (conn_id, _rx) = registry.register().await;

    assert_eq!(
        registry
            .bind_writer_with_outcome(conn_id, 10, conn_meta())
            .await,
        WriterBindOutcome::Bound
    );
    let mut registration = registry.prepare_writer_registration().await;
    assert!(!registration.prepare_replacement_commit(&reservation));
    drop(registration);
}

#[tokio::test]
async fn retiring_replacement_rejects_new_bind() {
    let registry = ConnRegistry::new();
    let (writer_tx, _writer_rx) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx, writer_byte_budget())
        .await;
    let mut reservation = registry
        .try_reserve_writer_replacement(10)
        .await
        .expect("idle writer must be reservable");
    let mut registration = registry.prepare_writer_registration().await;
    assert!(registration.prepare_replacement_commit(&reservation));
    drop(registration);
    reservation.mark_committed();
    let (conn_id, _rx) = registry.register().await;

    assert_eq!(
        registry
            .bind_writer_with_outcome(conn_id, 10, conn_meta())
            .await,
        WriterBindOutcome::WriterRetiring
    );
}

#[tokio::test]
async fn dropped_preparing_reservation_restores_writer_admission() {
    let registry = ConnRegistry::new();
    let (writer_tx, _writer_rx) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx, writer_byte_budget())
        .await;
    let reservation = registry
        .try_reserve_writer_replacement(10)
        .await
        .expect("idle writer must be reservable");
    assert!(registry.try_reserve_writer_replacement(10).await.is_none());

    drop(reservation);

    assert!(registry.try_reserve_writer_replacement(10).await.is_some());
}

#[tokio::test]
async fn writer_activity_snapshot_tracks_writer_and_dc_load() {
    let registry = ConnRegistry::new();

    let (conn_a, _rx_a) = registry.register().await;
    let (conn_b, _rx_b) = registry.register().await;
    let (conn_c, _rx_c) = registry.register().await;
    let (writer_tx_a, _writer_rx_a) = tokio::sync::mpsc::channel(8);
    let (writer_tx_b, _writer_rx_b) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx_a.clone(), writer_byte_budget())
        .await;
    registry
        .register_writer(20, writer_tx_b.clone(), writer_byte_budget())
        .await;

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    assert!(
        registry
            .bind_writer(
                conn_a,
                10,
                ConnMeta {
                    target_dc: 2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );
    assert!(
        registry
            .bind_writer(
                conn_b,
                10,
                ConnMeta {
                    target_dc: -2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );
    assert!(
        registry
            .bind_writer(
                conn_c,
                20,
                ConnMeta {
                    target_dc: 4,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );

    let snapshot = registry.writer_activity_snapshot().await;
    assert_eq!(snapshot.bound_clients_by_writer.get(&10), Some(&2));
    assert_eq!(snapshot.bound_clients_by_writer.get(&20), Some(&1));
    assert_eq!(snapshot.active_sessions_by_target_dc.get(&2), Some(&1));
    assert_eq!(snapshot.active_sessions_by_target_dc.get(&-2), Some(&1));
    assert_eq!(snapshot.active_sessions_by_target_dc.get(&4), Some(&1));
}

#[tokio::test]
async fn route_data_is_bounded_by_byte_permits_before_channel_capacity() {
    let registry = ConnRegistry::with_route_byte_permits_for_tests(4, 1);
    let (conn_id, mut rx) = registry.register().await;
    let routed = registry
        .route_nowait(
            conn_id,
            MeResponse::Data {
                flags: 0,
                data: Bytes::from_static(&[0xAA]),
                route_permit: None,
            },
        )
        .await;
    assert!(matches!(routed, RouteResult::Routed));

    let blocked = registry
        .route_nowait(
            conn_id,
            MeResponse::Data {
                flags: 0,
                data: Bytes::from_static(&[0xBB]),
                route_permit: None,
            },
        )
        .await;
    assert!(
        matches!(blocked, RouteResult::QueueFullHigh),
        "byte budget must reject data before count capacity is exhausted"
    );

    drop(rx.recv().await);

    let routed_after_drain = registry
        .route_nowait(
            conn_id,
            MeResponse::Data {
                flags: 0,
                data: Bytes::from_static(&[0xCC]),
                route_permit: None,
            },
        )
        .await;
    assert!(
        matches!(routed_after_drain, RouteResult::Routed),
        "receiving queued data must release byte permits"
    );
}

#[tokio::test]
async fn bind_writer_rebinds_conn_atomically() {
    let registry = ConnRegistry::new();
    let (conn_id, _rx) = registry.register().await;
    let (writer_tx_a, _writer_rx_a) = tokio::sync::mpsc::channel(8);
    let (writer_tx_b, _writer_rx_b) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx_a, writer_byte_budget())
        .await;
    registry
        .register_writer(20, writer_tx_b, writer_byte_budget())
        .await;

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let first_our_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let second_our_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 443);

    assert!(
        registry
            .bind_writer(
                conn_id,
                10,
                ConnMeta {
                    target_dc: 2,
                    client_addr,
                    our_addr: first_our_addr,
                    proto_flags: 1,
                },
            )
            .await
    );
    assert!(
        registry
            .bind_writer(
                conn_id,
                20,
                ConnMeta {
                    target_dc: 2,
                    client_addr,
                    our_addr: second_our_addr,
                    proto_flags: 2,
                },
            )
            .await
    );

    let writer = registry.get_writer(conn_id).await.expect("writer binding");
    assert_eq!(writer.writer_id, 20);

    let meta = registry.get_meta(conn_id).await.expect("conn meta");
    assert_eq!(meta.our_addr, second_our_addr);
    assert_eq!(meta.proto_flags, 2);

    let snapshot = registry.writer_activity_snapshot().await;
    assert_eq!(snapshot.bound_clients_by_writer.get(&10), Some(&0));
    assert_eq!(snapshot.bound_clients_by_writer.get(&20), Some(&1));
    assert!(
        registry
            .writer_idle_since_snapshot()
            .await
            .contains_key(&10)
    );
}

#[tokio::test]
async fn writer_lost_does_not_drop_rebound_conn() {
    let registry = ConnRegistry::new();
    let (conn_id, _rx) = registry.register().await;
    let (writer_tx_a, _writer_rx_a) = tokio::sync::mpsc::channel(8);
    let (writer_tx_b, _writer_rx_b) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx_a, writer_byte_budget())
        .await;
    registry
        .register_writer(20, writer_tx_b, writer_byte_budget())
        .await;

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    assert!(
        registry
            .bind_writer(
                conn_id,
                10,
                ConnMeta {
                    target_dc: 2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );
    assert!(
        registry
            .bind_writer(
                conn_id,
                20,
                ConnMeta {
                    target_dc: 2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 1,
                },
            )
            .await
    );

    let lost = registry.writer_lost(10).await;
    assert!(lost.is_empty());
    assert_eq!(
        registry
            .get_writer(conn_id)
            .await
            .expect("writer")
            .writer_id,
        20
    );

    let removed_writer = registry.unregister(conn_id).await;
    assert_eq!(removed_writer, Some(20));
    assert!(registry.is_writer_empty(20).await);
}

#[tokio::test]
async fn writer_lost_removes_bound_conn_from_registry_and_signals_close() {
    let registry = ConnRegistry::new();
    let (conn_id, mut rx) = registry.register().await;
    let removed = registry
        .route_removal(conn_id)
        .expect("registered route must provide removal token");
    let (writer_tx, _writer_rx) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx, writer_byte_budget())
        .await;

    assert!(registry.bind_writer(conn_id, 10, conn_meta()).await);

    let lost = registry.writer_lost(10).await;
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].conn_id, conn_id);
    assert!(removed.is_cancelled());
    assert!(registry.get_writer(conn_id).await.is_none());
    assert!(registry.get_meta(conn_id).await.is_none());
    assert_eq!(
        registry.route_nowait(conn_id, MeResponse::Ack(1)).await,
        RouteResult::NoConn
    );
    assert_eq!(registry.unregister(conn_id).await, None);
    let close = tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv()).await;
    assert!(matches!(close, Ok(Some(MeResponse::Close))));
}

#[tokio::test]
async fn bind_writer_rejects_unregistered_writer() {
    let registry = ConnRegistry::new();
    let (conn_id, _rx) = registry.register().await;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);

    assert!(
        !registry
            .bind_writer(
                conn_id,
                10,
                ConnMeta {
                    target_dc: 2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );
    assert!(registry.get_writer(conn_id).await.is_none());
}

#[tokio::test]
async fn non_empty_writer_ids_returns_only_writers_with_bound_clients() {
    let registry = ConnRegistry::new();
    let (conn_id, _rx) = registry.register().await;
    let (writer_tx_a, _writer_rx_a) = tokio::sync::mpsc::channel(8);
    let (writer_tx_b, _writer_rx_b) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, writer_tx_a, writer_byte_budget())
        .await;
    registry
        .register_writer(20, writer_tx_b, writer_byte_budget())
        .await;

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    assert!(
        registry
            .bind_writer(
                conn_id,
                10,
                ConnMeta {
                    target_dc: 2,
                    client_addr: addr,
                    our_addr: addr,
                    proto_flags: 0,
                },
            )
            .await
    );

    let non_empty = registry.non_empty_writer_ids(&[10, 20, 30]).await;
    assert!(non_empty.contains(&10));
    assert!(!non_empty.contains(&20));
    assert!(!non_empty.contains(&30));
}

#[tokio::test]
async fn leased_registration_removes_hot_route_before_async_cleanup() {
    let registry = Arc::new(ConnRegistry::with_route_and_cleanup_capacity(8, 1));
    let mut cleanup_rx = registry.take_cleanup_receiver().unwrap();
    let (lease, _rx) = registry.register_leased().await.unwrap();
    let conn_id = lease.conn_id();

    drop(lease);

    assert_eq!(
        registry.route_nowait(conn_id, MeResponse::Ack(1)).await,
        RouteResult::NoConn
    );
    assert_eq!(cleanup_rx.recv().await, Some(conn_id));
    registry.unregister(conn_id).await;
    assert!(registry.active_conn_ids().await.is_empty());
}

#[tokio::test]
async fn bound_writer_handle_invalidates_immediately_on_writer_lost() {
    let registry = ConnRegistry::new();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let budget = Arc::new(tokio::sync::Semaphore::new(64));
    registry.register_writer(77, tx, budget).await;
    let (conn_id, _me_rx) = registry.register().await;
    assert!(registry.bind_writer(conn_id, 77, conn_meta()).await);

    let handle = registry
        .get_bound_writer_handle(conn_id)
        .expect("bound connection should resolve cached handle");
    assert_eq!(handle.writer_id, 77);
    assert!(handle.is_alive());

    // Even while `_rx` is still alive, writer_lost must flip atomic liveness immediately.
    let _ = registry.writer_lost(77).await;
    assert!(
        !handle.is_alive(),
        "cached BoundWriterHandle must invalidate immediately on writer_lost"
    );
    assert!(registry.get_bound_writer_handle(conn_id).is_none());
}

#[tokio::test]
async fn bound_writer_handle_invalidates_on_unregister_and_rebind_while_writer_alive() {
    let registry = ConnRegistry::new();
    let (tx1, _rx1) = tokio::sync::mpsc::channel(8);
    let (tx2, _rx2) = tokio::sync::mpsc::channel(8);
    registry
        .register_writer(10, tx1, Arc::new(tokio::sync::Semaphore::new(64)))
        .await;
    registry
        .register_writer(20, tx2, Arc::new(tokio::sync::Semaphore::new(64)))
        .await;

    let (conn_id, _me_rx) = registry.register().await;
    assert!(registry.bind_writer(conn_id, 10, conn_meta()).await);
    let h1 = registry.get_bound_writer_handle(conn_id).unwrap();
    assert!(h1.is_alive());

    // Rebinding conn_id to writer 20 must invalidate h1 even though writer 10 stays alive.
    assert!(registry.bind_writer(conn_id, 20, conn_meta()).await);
    assert!(!h1.is_alive(), "old handle must invalidate on rebind");
    let h2 = registry.get_bound_writer_handle(conn_id).unwrap();
    assert_eq!(h2.writer_id, 20);
    assert!(h2.is_alive());

    // Unregistering conn_id must invalidate h2 even though writer 20 stays alive.
    registry.unregister(conn_id).await;
    assert!(!h2.is_alive(), "handle must invalidate on unregister");
    assert!(registry.get_bound_writer_handle(conn_id).is_none());
}
