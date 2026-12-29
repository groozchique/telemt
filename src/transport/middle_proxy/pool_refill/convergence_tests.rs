use super::*;
use crate::transport::middle_proxy::admission_test_support::unregistered_writer;
use crate::transport::middle_proxy::pool_writer_security_tests::make_pool;
use tokio::net::TcpListener;
use tokio::time::timeout;

// An explicit negative DC keeps one group without an automatically mirrored peer.
const DC: i32 = -2;
const DEADLINE: Duration = Duration::from_secs(5);

async fn set_endpoints(pool: &MePool, endpoints: &[SocketAddr]) {
    let pairs = endpoints
        .iter()
        .map(|addr| (addr.ip(), addr.port()))
        .collect();
    assert!(
        pool.update_proxy_maps(HashMap::from([(DC, pairs)]), None)
            .await
            .changed()
    );
}

#[tokio::test]
async fn current_refill_keeps_coverage_above_an_undersized_cap() {
    let pool = make_pool().await;
    pool.floor_runtime
        .me_adaptive_floor_max_active_writers_global
        .store(1, Ordering::Relaxed);
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], 2000)),
        SocketAddr::from(([127, 0, 0, 1], 2001)),
        SocketAddr::from(([127, 0, 0, 1], 2002)),
    ];
    set_endpoints(&pool, &addrs).await;

    let (writer, _rx) = unregistered_writer(
        &pool,
        1,
        DC,
        addrs[0],
        pool.current_generation(),
        WriterContour::Active,
    );
    let cancel = writer.cancel.clone();
    let tx = writer.tx.clone();
    let budget = writer.byte_budget.clone();
    let registration = pool.lifecycle.try_register().unwrap();
    pool.publish_prepared_writer(writer, tx, budget, registration, async move {
        cancel.cancelled().await;
    })
    .await;

    let target = RefillTargetKey {
        dc: DC,
        family: IpFamily::V4,
        generation: pool.current_generation(),
        endpoint_revision: pool.endpoint_snapshot.load().revision,
        contour: WriterContour::Active,
    };
    assert!(
        !pool
            .can_open_writer_for_contour(
                WriterContour::Active,
                WriterOpenIntent::Normal,
                DC,
                addrs[1],
            )
            .await
    );
    assert!(
        pool.can_open_writer_for_contour(
            WriterContour::Active,
            WriterOpenIntent::Refill(target),
            DC,
            addrs[1],
        )
        .await
    );
    let reservation = pool
        .reserve_writer_open(
            WriterContour::Active,
            WriterOpenIntent::Refill(target),
            DC,
            addrs[1],
        )
        .await;
    assert!(reservation.is_some());
    drop(reservation);
    assert!(pool.shutdown_until(DEADLINE).await);
}

#[tokio::test]
async fn superseded_fallback_stops_before_trying_another_candidate() {
    let mut pool = make_pool().await;
    Arc::get_mut(&mut Arc::get_mut(&mut pool).unwrap().reconnect_runtime)
        .unwrap()
        .me_reconnect_fast_retry_count = 1;

    let listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_0 = SocketAddr::from(([127, 0, 0, 1], 1));
    let addr_1 = listener_1.local_addr().unwrap();
    let addr_2 = listener_2.local_addr().unwrap();
    let alt = SocketAddr::from(([127, 0, 0, 1], 2));
    set_endpoints(&pool, &[addr_0, addr_1, addr_2]).await;

    // Quarantine addr_0 so refill goes directly into the fallback round over [addr_1, addr_2].
    pool.endpoint_quarantine
        .lock()
        .await
        .insert(addr_0, Instant::now() + Duration::from_secs(30));

    let target = RefillTargetKey {
        dc: DC,
        family: IpFamily::V4,
        generation: pool.current_generation(),
        endpoint_revision: pool.endpoint_snapshot.load().revision,
        contour: WriterContour::Active,
    };
    let refill_pool = pool.clone();
    let refill =
        tokio::spawn(async move { refill_pool.refill_writer_after_loss(addr_0, target).await });

    // Hold whichever fallback candidate is attempted first, then supersede via ABA revision bump.
    let (stream, other) = timeout(DEADLINE, async {
        tokio::select! {
            accepted = listener_1.accept() => (accepted.unwrap().0, &listener_2),
            accepted = listener_2.accept() => (accepted.unwrap().0, &listener_1),
        }
    })
    .await
    .unwrap();

    set_endpoints(&pool, &[alt]).await;
    set_endpoints(&pool, &[addr_0, addr_1, addr_2]).await;
    drop(stream);

    let outcome = timeout(DEADLINE, refill).await.unwrap().unwrap();
    assert_eq!(outcome, RefillOutcome::Obsolete);
    assert_eq!(pool.stats.get_me_writer_restored_fallback_total(), 0);
    assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
    assert!(
        timeout(Duration::from_millis(50), other.accept())
            .await
            .is_err(),
        "superseded fallback must not dial a second candidate"
    );
    assert!(pool.shutdown_until(DEADLINE).await);
}

#[tokio::test]
async fn stale_generation_refill_is_obsolete_without_counting_failure() {
    let pool = make_pool().await;
    let addr = SocketAddr::from(([127, 0, 0, 1], 2010));
    set_endpoints(&pool, &[addr]).await;

    let stale_target = RefillTargetKey {
        dc: DC,
        family: IpFamily::V4,
        generation: pool.current_generation() + 1,
        endpoint_revision: pool.endpoint_snapshot.load().revision,
        contour: WriterContour::Active,
    };
    assert_eq!(
        pool.refill_writer_after_loss(addr, stale_target).await,
        RefillOutcome::Obsolete
    );
    assert_eq!(pool.stats.get_me_refill_failed_total(), 0);
    assert!(pool.shutdown_until(DEADLINE).await);
}
