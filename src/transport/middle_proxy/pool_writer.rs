use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rand::RngExt;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::MeBindStaleMode;
use crate::crypto::SecureRandom;
use crate::error::{ProxyError, Result};
use crate::protocol::constants::{RPC_CLOSE_EXT_U32, RPC_PING_U32};

use super::codec::{RpcWriter, WriterCommand, build_control_payload};
use super::pool::{
    MePool, MeWriter, WriterContour, WriterOpenIntent, WriterOpenReservation, WriterRole,
};
use super::pool_lifecycle::MeTaskRegistration;
use super::reader::reader_loop;
use super::registry::WriterReplacementReservation;
use super::wire::build_proxy_req_payload;

// Writer admission, teardown, and drain-state transitions.
mod publication;
mod replacement;
mod runtime;
// Physical replacement overlap survives logical writer removal until transport destruction.
pub(super) mod overlap;
use overlap::WriterTransport;

// Recovery regressions exercise the serialized production publication boundary.
#[cfg(test)]
mod recovery_tests;

struct PreparedWriter<'a> {
    writer: MeWriter,
    tx: mpsc::Sender<WriterCommand>,
    byte_budget: Arc<tokio::sync::Semaphore>,
    task_registration: MeTaskRegistration<'a>,
    writer_task: WriterTransport,
    intent: WriterOpenIntent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Commit-time invariant applied to a transactional writer replacement.
pub(super) enum WriterReplacementPurpose {
    /// Replaces an idle writer before the upstream idle lifetime expires.
    IdleRefresh,
    /// Moves one idle slot from a donor above floor to a receiver below floor.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "Legacy purpose is exercised by commit-fence regression tests"
        )
    )]
    FloorRebalance {
        /// Minimum writer count that must remain in the donor group.
        donor_floor: usize,
        /// Target count above which the receiver no longer needs the slot.
        receiver_floor: usize,
    },
    /// Transfers one slot without taking a current donor below its protected base floor.
    CoverageTransfer {
        /// Endpoint and floor-policy authority captured before selecting the donor.
        authority: (u64, u64),
        /// Planned receiver target, revalidated against current policy at commit.
        receiver_floor: usize,
    },
    /// Replaces a stale-generation writer with an active-generation writer.
    GenerationConvergence,
    /// Rotates a single-endpoint shadow while retaining coverage.
    ShadowRotation,
    /// Replaces a writer after cryptographic secret rotation.
    SecretRotation,
}

impl WriterReplacementPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::IdleRefresh => "idle_refresh",
            Self::FloorRebalance { .. } => "floor_rebalance",
            Self::CoverageTransfer { .. } => "coverage_transfer",
            Self::GenerationConvergence => "generation_convergence",
            Self::ShadowRotation => "shadow_rotation",
            Self::SecretRotation => "secret_rotation",
        }
    }
}

const ME_ACTIVE_PING_SECS: u64 = 25;
const ME_ACTIVE_PING_JITTER_SECS: i64 = 5;
const ME_IDLE_KEEPALIVE_MAX_SECS: u64 = 5;
const ME_RPC_PROXY_REQ_RESPONSE_WAIT_MS: u64 = 700;
const ME_PING_TRACKER_CLEANUP_EVERY: u32 = 32;
const ME_SERVICE_SIGNAL_SEND_TIMEOUT_MS: u64 = 50;
const WRITER_BATCH_MAX_COMMANDS: usize = 32;
const WRITER_BATCH_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
enum WriterTeardownMode {
    Any,
    DrainingOnly,
}

fn is_me_peer_closed_error(error: &ProxyError) -> bool {
    matches!(error, ProxyError::Io(ioe) if ioe.kind() == ErrorKind::UnexpectedEof)
}

enum WriterLifecycleExit {
    Reader(Result<()>),
    Writer(Result<()>),
    Ping,
    Signal,
    Cancelled,
}

enum ServiceWriterCommandSendError {
    Closed,
    TimedOut,
}

async fn writer_command_loop(
    mut rx: mpsc::Receiver<WriterCommand>,
    mut rpc_writer: RpcWriter,
    cancel: CancellationToken,
) -> Result<()> {
    let mut inflight_permits = Vec::with_capacity(WRITER_BATCH_MAX_COMMANDS);
    let mut inflight_c2me_permits = Vec::with_capacity(WRITER_BATCH_MAX_COMMANDS);

    loop {
        let first = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(()),
            cmd = rx.recv() => cmd,
        };
        let Some(first) = first else {
            return Ok(());
        };

        rpc_writer.clear_batch();
        let mut flush_socket = false;
        let mut close_after_flush = false;
        let mut batch_commands = 0usize;
        let mut next_cmd = Some(first);

        while let Some(cmd) = next_cmd.take() {
            match cmd {
                WriterCommand::Data {
                    payload,
                    _permit,
                    mut writer_permit,
                } => {
                    writer_permit.mark_inflight();
                    rpc_writer.append_payload(&payload);
                    inflight_permits.push(writer_permit);
                    if let Some(permit) = _permit {
                        inflight_c2me_permits.push(permit);
                    }
                }
                WriterCommand::DataAndFlush(payload) => {
                    rpc_writer.append_payload(&payload);
                    flush_socket = true;
                }
                WriterCommand::ProxyReq(mut command) => {
                    if command.payload.len() % 4 != 0 {
                        warn!(
                            conn_id = command.conn_id,
                            payload_len = command.payload.len(),
                            "Dropping unaligned RPC_PROXY_REQ payload before ME batch append"
                        );
                        drop(command);
                    } else {
                        command.writer_permit.mark_inflight();
                        rpc_writer.append_proxy_req(&command);
                        inflight_permits.push(command.writer_permit);
                        if let Some(permit) = command._permit {
                            inflight_c2me_permits.push(permit);
                        }
                    }
                }
                WriterCommand::ControlAndFlush(payload) => {
                    rpc_writer.append_payload(&payload);
                    flush_socket = true;
                }
                WriterCommand::Close => {
                    close_after_flush = true;
                    break;
                }
            }

            batch_commands += 1;
            if batch_commands >= WRITER_BATCH_MAX_COMMANDS
                || rpc_writer.batch_len() >= WRITER_BATCH_MAX_BYTES
            {
                break;
            }

            match rx.try_recv() {
                Ok(cmd) => next_cmd = Some(cmd),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    close_after_flush = true;
                    break;
                }
            }
        }

        if rpc_writer.batch_len() > 0 {
            rpc_writer.flush_batch(flush_socket).await?;
        }
        inflight_permits.clear();
        inflight_c2me_permits.clear();

        if close_after_flush {
            return Ok(());
        }
    }
}

async fn send_service_writer_command(
    tx: &mpsc::Sender<WriterCommand>,
    cmd: WriterCommand,
) -> std::result::Result<(), ServiceWriterCommandSendError> {
    match tx.try_send(cmd) {
        Ok(()) => Ok(()),
        Err(TrySendError::Closed(_)) => Err(ServiceWriterCommandSendError::Closed),
        Err(TrySendError::Full(cmd)) => {
            let wait = Duration::from_millis(ME_SERVICE_SIGNAL_SEND_TIMEOUT_MS);
            match tokio::time::timeout(wait, tx.reserve()).await {
                Ok(Ok(permit)) => {
                    permit.send(cmd);
                    Ok(())
                }
                Ok(Err(_)) => Err(ServiceWriterCommandSendError::Closed),
                Err(_) => Err(ServiceWriterCommandSendError::TimedOut),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn ping_loop(
    pool_ping: std::sync::Weak<MePool>,
    writer_id: u64,
    tx_ping: mpsc::Sender<WriterCommand>,
    ping_tracker_ping: Arc<tokio::sync::Mutex<HashMap<i64, Instant>>>,
    stats_ping: Arc<crate::stats::Stats>,
    keepalive_enabled: bool,
    keepalive_interval: Duration,
    keepalive_jitter: Duration,
    cancel_ping_token: CancellationToken,
) {
    let mut ping_id: i64 = rand::random::<i64>();
    let mut cleanup_tick: u32 = 0;
    let idle_interval_cap = Duration::from_secs(ME_IDLE_KEEPALIVE_MAX_SECS);
    // Per-writer jittered start to avoid phase sync.
    let startup_jitter = if keepalive_enabled {
        let mut interval = keepalive_interval;
        let Some(pool) = pool_ping.upgrade() else {
            return;
        };
        if pool.registry.is_writer_empty(writer_id).await {
            interval = interval.min(idle_interval_cap);
        }
        let jitter_cap_ms = interval.as_millis() / 2;
        let effective_jitter_ms = keepalive_jitter.as_millis().min(jitter_cap_ms).max(1);
        Duration::from_millis(rand::rng().random_range(0..=effective_jitter_ms as u64))
    } else {
        let jitter =
            rand::rng().random_range(-ME_ACTIVE_PING_JITTER_SECS..=ME_ACTIVE_PING_JITTER_SECS);
        let wait = (ME_ACTIVE_PING_SECS as i64 + jitter).max(5) as u64;
        Duration::from_secs(wait)
    };
    tokio::select! {
        biased;
        _ = cancel_ping_token.cancelled() => return,
        _ = tokio::time::sleep(startup_jitter) => {}
    }
    loop {
        let wait = if keepalive_enabled {
            let mut interval = keepalive_interval;
            let Some(pool) = pool_ping.upgrade() else {
                return;
            };
            if pool.registry.is_writer_empty(writer_id).await {
                interval = interval.min(idle_interval_cap);
            }
            let jitter_cap_ms = interval.as_millis() / 2;
            let effective_jitter_ms = keepalive_jitter.as_millis().min(jitter_cap_ms).max(1);
            interval
                + Duration::from_millis(rand::rng().random_range(0..=effective_jitter_ms as u64))
        } else {
            let jitter =
                rand::rng().random_range(-ME_ACTIVE_PING_JITTER_SECS..=ME_ACTIVE_PING_JITTER_SECS);
            let secs = (ME_ACTIVE_PING_SECS as i64 + jitter).max(5) as u64;
            Duration::from_secs(secs)
        };
        tokio::select! {
            biased;
            _ = cancel_ping_token.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        let sent_id = ping_id;
        let payload = build_control_payload(RPC_PING_U32, sent_id as u64);
        {
            let mut tracker = ping_tracker_ping.lock().await;
            cleanup_tick = cleanup_tick.wrapping_add(1);
            if cleanup_tick.is_multiple_of(ME_PING_TRACKER_CLEANUP_EVERY) {
                let before = tracker.len();
                tracker.retain(|_, ts| ts.elapsed() < Duration::from_secs(120));
                let expired = before.saturating_sub(tracker.len());
                if expired > 0 {
                    stats_ping.increment_me_keepalive_timeout_by(expired as u64);
                }
            }
            tracker.insert(sent_id, std::time::Instant::now());
        }
        ping_id = ping_id.wrapping_add(1);
        stats_ping.increment_me_keepalive_sent();
        if let Err(error) =
            send_service_writer_command(&tx_ping, WriterCommand::ControlAndFlush(payload)).await
        {
            {
                let mut tracker = ping_tracker_ping.lock().await;
                tracker.remove(&sent_id);
            }
            stats_ping.increment_me_keepalive_failed();
            match error {
                ServiceWriterCommandSendError::Closed => {
                    debug!("ME ping failed, removing dead writer");
                    return;
                }
                ServiceWriterCommandSendError::TimedOut => {
                    debug!("ME ping skipped: writer command channel is full");
                    continue;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn rpc_proxy_req_signal_loop(
    pool_signal: std::sync::Weak<MePool>,
    writer_id: u64,
    tx_signal: mpsc::Sender<WriterCommand>,
    stats_signal: Arc<crate::stats::Stats>,
    cancel_signal: CancellationToken,
    keepalive_jitter_signal: Duration,
    rpc_proxy_req_every_secs: u64,
) {
    if rpc_proxy_req_every_secs == 0 {
        // Disabled service signal loop must stay parked until writer cancellation.
        // Returning immediately here would complete `select!` and tear down writer lifecycle.
        cancel_signal.cancelled().await;
        return;
    }

    let interval = Duration::from_secs(rpc_proxy_req_every_secs);
    let startup_jitter_ms = {
        let jitter_cap_ms = interval.as_millis() / 2;
        let effective_jitter_ms = keepalive_jitter_signal
            .as_millis()
            .min(jitter_cap_ms)
            .max(1);
        rand::rng().random_range(0..=effective_jitter_ms as u64)
    };

    tokio::select! {
        biased;
        _ = cancel_signal.cancelled() => return,
        _ = tokio::time::sleep(Duration::from_millis(startup_jitter_ms)) => {}
    }

    loop {
        let wait = {
            let jitter_cap_ms = interval.as_millis() / 2;
            let effective_jitter_ms = keepalive_jitter_signal
                .as_millis()
                .min(jitter_cap_ms)
                .max(1);
            interval
                + Duration::from_millis(rand::rng().random_range(0..=effective_jitter_ms as u64))
        };

        tokio::select! {
            biased;
            _ = cancel_signal.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }

        let Some(pool) = pool_signal.upgrade() else {
            return;
        };

        let Some(meta) = pool.registry.get_last_writer_meta(writer_id).await else {
            stats_signal.increment_me_rpc_proxy_req_signal_skipped_no_meta_total();
            continue;
        };

        let Some((conn_lease, mut service_rx)) = pool.register_connection().await else {
            return;
        };
        let conn_id = conn_lease.conn_id();
        // Service RPC_PROXY_REQ signal path is intentionally route-only:
        // do not bind synthetic conn_id into regular writer/client accounting.

        let payload = build_proxy_req_payload(
            conn_id,
            meta.client_addr,
            meta.our_addr,
            &[],
            pool.proxy_tag.as_deref(),
            meta.proto_flags,
        );

        if let Err(error) =
            send_service_writer_command(&tx_signal, WriterCommand::DataAndFlush(payload)).await
        {
            stats_signal.increment_me_rpc_proxy_req_signal_failed_total();
            conn_lease.unregister().await;
            match error {
                ServiceWriterCommandSendError::Closed => return,
                ServiceWriterCommandSendError::TimedOut => continue,
            }
        }

        stats_signal.increment_me_rpc_proxy_req_signal_sent_total();

        if matches!(
            tokio::time::timeout(
                Duration::from_millis(ME_RPC_PROXY_REQ_RESPONSE_WAIT_MS),
                service_rx.recv(),
            )
            .await,
            Ok(Some(_))
        ) {
            stats_signal.increment_me_rpc_proxy_req_signal_response_total();
        }

        let close_payload = build_control_payload(RPC_CLOSE_EXT_U32, conn_id);

        if let Err(error) =
            send_service_writer_command(&tx_signal, WriterCommand::ControlAndFlush(close_payload))
                .await
        {
            stats_signal.increment_me_rpc_proxy_req_signal_failed_total();
            conn_lease.unregister().await;
            match error {
                ServiceWriterCommandSendError::Closed => return,
                ServiceWriterCommandSendError::TimedOut => continue,
            }
        }

        stats_signal.increment_me_rpc_proxy_req_signal_close_sent_total();
        conn_lease.unregister().await;
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use bytes::Bytes;
    use socket2::SockRef;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    use super::*;
    use crate::crypto::{AesCbcDecryptor, AesCbcEncryptor};
    use crate::protocol::constants::{RPC_FLAG_EXTMODE2, RPC_FLAG_INTERMEDIATE, RPC_FLAG_MAGIC};
    use crate::stats::Stats;
    use crate::stream::BufferPool;
    use crate::transport::middle_proxy::codec::{
        ProxyReqCommand, RpcChecksumMode, WriterBytePermit, rpc_crc,
    };

    #[tokio::test]
    async fn writer_command_loop_coalesces_mixed_batch_into_single_encrypted_write_and_releases_permits()
     {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let mut peer = accept_task.await.unwrap();
        let (_rd, wr) = client.into_split();

        let key = [0x33u8; 32];
        let iv = [0x77u8; 16];
        let crc_mode = RpcChecksumMode::Crc32c;
        let rpc_writer = RpcWriter {
            writer: wr,
            cipher: AesCbcEncryptor::new(&key, &iv),
            seq_no: 0,
            crc_mode,
            frame_buf: Vec::new(),
        };

        let stats = Arc::new(Stats::default());
        let writer_budget = Arc::new(Semaphore::new(4));
        let c2me_budget = Arc::new(Semaphore::new(4));
        let buf_pool = Arc::new(BufferPool::with_config(256, 4));
        let (tx, rx) = mpsc::channel(8);

        let data_payload = Bytes::from_static(&[0x11u8; 12]);
        let conn_id = 0x1122_3344_5566_7788u64;
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        let our_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let proto_flags = RPC_FLAG_MAGIC | RPC_FLAG_EXTMODE2 | RPC_FLAG_INTERMEDIATE;
        let mut proxy_payload = buf_pool.get();
        proxy_payload.extend_from_slice(b"ABCD");
        let control_payload = build_control_payload(RPC_PING_U32, 0xCAFE_BABEu64);

        tx.send(WriterCommand::Data {
            payload: data_payload.clone(),
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        })
        .await
        .unwrap();
        tx.send(WriterCommand::ProxyReq(ProxyReqCommand {
            conn_id,
            client_addr,
            our_addr,
            proto_flags,
            proxy_tag: None,
            payload: proxy_payload,
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        }))
        .await
        .unwrap();
        tx.send(WriterCommand::ControlAndFlush(control_payload))
            .await
            .unwrap();
        tx.send(WriterCommand::Close).await.unwrap();

        assert_eq!(
            stats.get_me_writer_byte_budget_queued_bytes_gauge(),
            32 * 1024
        );
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);
        assert_eq!(writer_budget.available_permits(), 2);
        assert_eq!(c2me_budget.available_permits(), 2);

        writer_command_loop(rx, rpc_writer, CancellationToken::new())
            .await
            .expect("coalesced batch write should succeed");

        assert_eq!(stats.get_me_writer_byte_budget_queued_bytes_gauge(), 0);
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);
        assert_eq!(writer_budget.available_permits(), 4);
        assert_eq!(c2me_budget.available_permits(), 4);

        // 24B (Data) + 72B (ProxyReq) + 24B (ControlAndFlush) = 120B, padded once to 128B.
        // Separate per-frame padding would emit 32 + 80 + 32 = 144B across 3 writes.
        let mut wire = vec![0u8; 256];
        let n = peer.read(&mut wire).await.unwrap();
        assert_eq!(n, 128, "expected single coalesced 128-byte encrypted batch");
        assert_eq!(
            peer.read(&mut [0u8; 1]).await.unwrap(),
            0,
            "expected EOF after Close"
        );
        wire.truncate(n);

        AesCbcDecryptor::new(&key, &iv)
            .decrypt_in_place(&mut wire)
            .unwrap();

        let expected_proxy_payload =
            build_proxy_req_payload(conn_id, client_addr, our_addr, b"ABCD", None, proto_flags);
        let expected_payloads: [&[u8]; 3] = [
            data_payload.as_ref(),
            expected_proxy_payload.as_ref(),
            &control_payload,
        ];

        let mut offset = 0usize;
        for (expected_seq, expected_payload) in expected_payloads.iter().enumerate() {
            let fl = u32::from_le_bytes(wire[offset..offset + 4].try_into().unwrap()) as usize;
            let frame = &wire[offset..offset + fl];
            let seq = i32::from_le_bytes(frame[4..8].try_into().unwrap());
            let crc_offset = fl - 4;
            let wire_crc = u32::from_le_bytes(frame[crc_offset..fl].try_into().unwrap());
            assert_eq!(seq, expected_seq as i32);
            assert_eq!(wire_crc, rpc_crc(crc_mode, &frame[..crc_offset]));
            assert_eq!(&frame[8..crc_offset], *expected_payload);
            offset += fl;
        }
        assert_eq!(offset, 120);
        assert_eq!(
            &wire[120..128],
            &[0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]
        );
    }

    #[tokio::test]
    async fn writer_command_loop_releases_writer_byte_permits_and_gauges_on_write_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let peer = accept_task.await.unwrap();
        let (mut rd, wr) = client.into_split();

        // Force an immediate TCP RST so the kernel transitions the client socket to closed.
        SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        let _ = rd.read(&mut [0u8; 1]).await;

        let rpc_writer = RpcWriter {
            writer: wr,
            cipher: AesCbcEncryptor::new(&[0x44u8; 32], &[0x88u8; 16]),
            seq_no: 0,
            crc_mode: RpcChecksumMode::Crc32,
            frame_buf: Vec::new(),
        };

        let stats = Arc::new(Stats::default());
        let writer_budget = Arc::new(Semaphore::new(4));
        let c2me_budget = Arc::new(Semaphore::new(4));
        let buf_pool = Arc::new(BufferPool::with_config(256, 4));
        let (tx, rx) = mpsc::channel(8);

        let mut proxy_payload = buf_pool.get();
        proxy_payload.extend_from_slice(b"EFGH");

        tx.send(WriterCommand::Data {
            payload: Bytes::from_static(&[0x22u8; 12]),
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        })
        .await
        .unwrap();
        tx.send(WriterCommand::ProxyReq(ProxyReqCommand {
            conn_id: 99,
            client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 23456),
            our_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443),
            proto_flags: RPC_FLAG_MAGIC | RPC_FLAG_EXTMODE2 | RPC_FLAG_INTERMEDIATE,
            proxy_tag: None,
            payload: proxy_payload,
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        }))
        .await
        .unwrap();

        assert_eq!(
            stats.get_me_writer_byte_budget_queued_bytes_gauge(),
            32 * 1024
        );
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);

        let err = writer_command_loop(rx, rpc_writer, CancellationToken::new())
            .await
            .expect_err("batch write to reset peer must fail");
        assert!(
            matches!(err, ProxyError::Io(_)),
            "expected ProxyError::Io, got {err:?}"
        );
        assert_eq!(stats.get_me_writer_byte_budget_queued_bytes_gauge(), 0);
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);
        assert_eq!(writer_budget.available_permits(), 4);
        assert_eq!(c2me_budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn writer_command_loop_drops_unaligned_proxy_req_without_closing_writer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let mut peer = accept_task.await.unwrap();
        let (_rd, wr) = client.into_split();

        let key = [0x55u8; 32];
        let iv = [0x99u8; 16];
        let crc_mode = RpcChecksumMode::Crc32c;
        let rpc_writer = RpcWriter {
            writer: wr,
            cipher: AesCbcEncryptor::new(&key, &iv),
            seq_no: 0,
            crc_mode,
            frame_buf: Vec::new(),
        };

        let stats = Arc::new(Stats::default());
        let writer_budget = Arc::new(Semaphore::new(4));
        let c2me_budget = Arc::new(Semaphore::new(4));
        let buf_pool = Arc::new(BufferPool::with_config(256, 4));
        let (tx, rx) = mpsc::channel(8);

        let conn_id = 0xAABB_CCDD_EEFF_0011u64;
        let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 34567);
        let our_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let proto_flags = RPC_FLAG_MAGIC | RPC_FLAG_EXTMODE2 | RPC_FLAG_INTERMEDIATE;

        let mut bad_payload = buf_pool.get();
        bad_payload.extend_from_slice(b"12345");
        let mut good_payload = buf_pool.get();
        good_payload.extend_from_slice(b"ABCDEFGH");

        tx.send(WriterCommand::ProxyReq(ProxyReqCommand {
            conn_id: 1,
            client_addr,
            our_addr,
            proto_flags,
            proxy_tag: None,
            payload: bad_payload,
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        }))
        .await
        .unwrap();
        tx.send(WriterCommand::ProxyReq(ProxyReqCommand {
            conn_id,
            client_addr,
            our_addr,
            proto_flags,
            proxy_tag: None,
            payload: good_payload,
            _permit: Some(c2me_budget.clone().try_acquire_owned().unwrap()),
            writer_permit: WriterBytePermit::new(
                writer_budget.clone().try_acquire_owned().unwrap(),
                16 * 1024,
                stats.clone(),
            ),
        }))
        .await
        .unwrap();
        tx.send(WriterCommand::Close).await.unwrap();

        writer_command_loop(rx, rpc_writer, CancellationToken::new())
            .await
            .expect("unaligned ProxyReq must be dropped without failing writer loop");

        assert_eq!(stats.get_me_writer_byte_budget_queued_bytes_gauge(), 0);
        assert_eq!(stats.get_me_writer_byte_budget_inflight_bytes_gauge(), 0);
        assert_eq!(writer_budget.available_permits(), 4);
        assert_eq!(c2me_budget.available_permits(), 4);

        // Single valid ProxyReq: 4 (len) + 4 (seq) + 64 (56 base + 8 payload) + 4 (crc) = 76B -> padded to 80B.
        let mut wire = Vec::new();
        peer.read_to_end(&mut wire).await.unwrap();
        assert_eq!(wire.len(), 80);

        AesCbcDecryptor::new(&key, &iv)
            .decrypt_in_place(&mut wire)
            .unwrap();

        let expected_proxy_payload = build_proxy_req_payload(
            conn_id,
            client_addr,
            our_addr,
            b"ABCDEFGH",
            None,
            proto_flags,
        );
        let fl = u32::from_le_bytes(wire[0..4].try_into().unwrap()) as usize;
        assert_eq!(fl, 76);
        let seq = i32::from_le_bytes(wire[4..8].try_into().unwrap());
        assert_eq!(seq, 0);
        let crc_offset = fl - 4;
        let wire_crc = u32::from_le_bytes(wire[crc_offset..fl].try_into().unwrap());
        assert_eq!(wire_crc, rpc_crc(crc_mode, &wire[..crc_offset]));
        assert_eq!(&wire[8..crc_offset], expected_proxy_payload.as_ref());
        assert_eq!(&wire[76..80], &[0x04, 0x00, 0x00, 0x00]);
    }
}
