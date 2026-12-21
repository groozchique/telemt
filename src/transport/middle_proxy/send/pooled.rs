use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::error::TrySendError;
use tracing::warn;

use super::super::MePool;
use super::super::codec::{ProxyReqCommand, WriterCommand};
use super::super::registry::BoundWriterHandle;
use super::reservation::{
    WriterByteReserveError, WriterCommandReserveError, proxy_req_payload_from_command,
    proxy_req_resident_permits, proxy_tag_array, reserve_writer_bytes, reserve_writer_command_slot,
    writer_send_deadline,
};
use crate::error::{ProxyError, Result};
use crate::stream::PooledBuffer;

impl MePool {
    #[allow(clippy::too_many_arguments)]
    async fn recover_closed_writer_and_recache(
        self: &Arc<Self>,
        writer_id: u64,
        conn_id: u64,
        target_dc: i16,
        client_addr: SocketAddr,
        our_addr: SocketAddr,
        payload: &[u8],
        proto_flags: u32,
        tag: Option<&[u8]>,
        permit: Option<OwnedSemaphorePermit>,
        cached_writer: &mut Option<BoundWriterHandle>,
    ) -> Result<()> {
        *cached_writer = None;
        self.remove_writer_and_close_clients(writer_id).await;
        let res = self
            .send_proxy_req(
                conn_id,
                target_dc,
                client_addr,
                our_addr,
                payload,
                proto_flags,
                tag,
                permit,
            )
            .await;
        if res.is_ok() {
            *cached_writer = self.registry.get_bound_writer_handle(conn_id);
        }
        res
    }

    /// Send `RPC_PROXY_REQ` directly using a session-cached `BoundWriterHandle`,
    /// avoiding per-frame registry lookups on the steady-state C->ME hot path.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_proxy_req_pooled_cached(
        self: &Arc<Self>,
        conn_id: u64,
        target_dc: i16,
        client_addr: SocketAddr,
        our_addr: SocketAddr,
        payload: PooledBuffer,
        proto_flags: u32,
        tag_override: Option<[u8; 16]>,
        cached_writer: &mut Option<BoundWriterHandle>,
    ) -> Result<()> {
        if payload.len() % 4 != 0 {
            return Err(ProxyError::Proxy(format!(
                "ME RPC_PROXY_REQ payload length not 4-byte aligned: {}",
                payload.len()
            )));
        }
        let tag = tag_override.or_else(|| proxy_tag_array(self.proxy_tag.as_deref()));
        let Some((writer_byte_permits, writer_reserved_bytes)) = proxy_req_resident_permits(
            payload.capacity(),
            payload.len(),
            tag.as_ref().map(|tag| tag.as_slice()),
            proto_flags,
        ) else {
            self.stats.increment_me_writer_byte_budget_oversize_total();
            return Err(ProxyError::Proxy(
                "ME writer payload residency calculation overflow".into(),
            ));
        };
        if writer_byte_permits as usize > self.writer_lifecycle.writer_byte_budget_permits {
            self.stats.increment_me_writer_byte_budget_oversize_total();
            return Err(ProxyError::Proxy(
                "ME writer payload exceeds configured byte budget".into(),
            ));
        }

        if let Some(bound) = cached_writer.as_ref()
            && !bound.is_alive()
        {
            *cached_writer = None;
        }
        if cached_writer.is_none() {
            *cached_writer = self.registry.get_bound_writer_handle(conn_id);
        }

        if let Some(bound) = cached_writer.as_ref() {
            let deadline = writer_send_deadline(self.route_runtime.me_route_blocking_send_timeout);
            let writer_id = bound.writer_id;
            let writer_permit = match reserve_writer_bytes(
                &bound.byte_budget,
                writer_byte_permits,
                writer_reserved_bytes,
                deadline,
                &self.stats,
            )
            .await
            {
                Ok(permit) => permit,
                Err(WriterByteReserveError::TimedOut) => {
                    self.stats.increment_me_c2me_send_full_total();
                    self.stats.increment_me_c2me_send_timeout_total();
                    self.stats
                        .increment_me_writer_pick_full_total(self.writer_pick_mode());
                    return Err(ProxyError::Proxy(
                        "ME writer byte budget full within blocking send timeout".into(),
                    ));
                }
                Err(WriterByteReserveError::Closed) => {
                    warn!(writer_id, "ME writer byte budget closed");
                    return self
                        .recover_closed_writer_and_recache(
                            writer_id,
                            conn_id,
                            target_dc,
                            client_addr,
                            our_addr,
                            payload.as_ref(),
                            proto_flags,
                            tag.as_ref().map(|tag| tag.as_slice()),
                            None,
                            cached_writer,
                        )
                        .await;
                }
            };
            let command = WriterCommand::ProxyReq(ProxyReqCommand {
                conn_id,
                client_addr,
                our_addr: bound.our_addr,
                proto_flags,
                proxy_tag: tag,
                payload,
                _permit: None,
                writer_permit,
            });
            match bound.tx.try_send(command) {
                Ok(()) => {
                    self.note_hybrid_route_success();
                    return Ok(());
                }
                Err(TrySendError::Full(cmd)) => {
                    self.stats.increment_me_c2me_send_full_total();
                    self.stats.increment_me_c2me_send_high_water_total();
                    match reserve_writer_command_slot(&bound.tx, deadline).await {
                        Ok(permit) => {
                            permit.send(cmd);
                            self.note_hybrid_route_success();
                            return Ok(());
                        }
                        Err(WriterCommandReserveError::TimedOut) => {
                            self.stats.increment_me_c2me_send_timeout_total();
                            self.stats
                                .increment_me_writer_pick_full_total(self.writer_pick_mode());
                            return Err(ProxyError::Proxy(
                                "ME writer channel full within blocking send timeout".into(),
                            ));
                        }
                        Err(WriterCommandReserveError::Closed) => {
                            let Some((payload, _permit)) = proxy_req_payload_from_command(cmd)
                            else {
                                return Err(ProxyError::Proxy(
                                    "ME writer rejected unexpected command type".into(),
                                ));
                            };
                            warn!(writer_id, "ME writer channel closed");
                            return self
                                .recover_closed_writer_and_recache(
                                    writer_id,
                                    conn_id,
                                    target_dc,
                                    client_addr,
                                    our_addr,
                                    payload.as_ref(),
                                    proto_flags,
                                    tag.as_ref().map(|tag| tag.as_slice()),
                                    _permit,
                                    cached_writer,
                                )
                                .await;
                        }
                    }
                }
                Err(TrySendError::Closed(cmd)) => {
                    let Some((payload, _permit)) = proxy_req_payload_from_command(cmd) else {
                        return Err(ProxyError::Proxy(
                            "ME writer rejected unexpected command type".into(),
                        ));
                    };
                    warn!(writer_id, "ME writer channel closed");
                    return self
                        .recover_closed_writer_and_recache(
                            writer_id,
                            conn_id,
                            target_dc,
                            client_addr,
                            our_addr,
                            payload.as_ref(),
                            proto_flags,
                            tag.as_ref().map(|tag| tag.as_slice()),
                            _permit,
                            cached_writer,
                        )
                        .await;
                }
            }
        }

        let res = self
            .send_proxy_req(
                conn_id,
                target_dc,
                client_addr,
                our_addr,
                payload.as_ref(),
                proto_flags,
                tag.as_ref().map(|tag| tag.as_slice()),
                None,
            )
            .await;
        if res.is_ok() {
            *cached_writer = self.registry.get_bound_writer_handle(conn_id);
        }
        res
    }
}
