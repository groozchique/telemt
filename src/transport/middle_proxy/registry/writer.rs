use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{TryAcquireError, mpsc};

use super::super::codec::WriterCommand;
use super::super::{MeResponse, RouteBytePermit};
use super::replacement::WriterBindOutcome;
use super::{
    BoundConn, BoundWriterHandle, ConnMeta, ConnRegistry, ConnWriter, HotConnBinding, RouteResult,
    WriterActivitySnapshot,
};

impl ConnRegistry {
    fn set_writer_bound_count(&self, writer_id: u64, count: usize) {
        self.binding
            .bound_clients_by_writer
            .insert(writer_id, count);
        if count == 0 {
            self.binding
                .writer_idle_since_epoch_secs
                .entry(writer_id)
                .or_insert_with(Self::now_epoch_secs);
        } else {
            self.binding.writer_idle_since_epoch_secs.remove(&writer_id);
        }
    }

    fn adjust_active_target_dc(&self, target_dc: i16, delta: isize) {
        if target_dc == 0 || delta == 0 {
            return;
        }
        if delta > 0 {
            self.binding
                .active_sessions_by_target_dc
                .entry(target_dc)
                .and_modify(|count| *count = count.saturating_add(delta as usize))
                .or_insert(delta as usize);
            return;
        }

        let remove = if let Some(mut count) = self
            .binding
            .active_sessions_by_target_dc
            .get_mut(&target_dc)
        {
            let decrement = delta.unsigned_abs();
            *count = count.saturating_sub(decrement);
            *count == 0
        } else {
            false
        };
        if remove {
            self.binding.active_sessions_by_target_dc.remove(&target_dc);
        }
    }

    /// Registers one writer command route and its matching memory budget atomically.
    #[allow(dead_code)]
    pub async fn register_writer(
        &self,
        writer_id: u64,
        tx: mpsc::Sender<WriterCommand>,
        byte_budget: Arc<tokio::sync::Semaphore>,
    ) {
        self.prepare_writer_registration()
            .await
            .install(writer_id, tx, byte_budget);
    }

    /// Unregister connection, returning associated writer_id if any.
    pub async fn unregister(&self, id: u64) -> Option<u64> {
        self.remove_route_now(id);
        self.remove_binding(id).await
    }

    pub(in crate::transport::middle_proxy) async fn detach_for_peer_close(
        &self,
        id: u64,
    ) -> Option<super::DetachedRoute> {
        let route = self.remove_route_now(id);
        self.remove_binding(id).await;
        route
    }

    async fn remove_binding(&self, id: u64) -> Option<u64> {
        #[cfg(test)]
        self.unregister_calls.fetch_add(1, Ordering::Relaxed);
        let mut binding = self.binding.inner.lock().await;
        if let Some((_, hot)) = self.hot_binding.map.remove(&id) {
            hot.alive.store(false, Ordering::Release);
        }
        let previous_meta = binding.meta.remove(&id);
        if let Some(meta) = previous_meta.as_ref() {
            self.adjust_active_target_dc(meta.target_dc, -1);
        }
        if let Some(writer_id) = binding.writer_for_conn.remove(&id) {
            let next_count = if let Some(set) = binding.conns_for_writer.get_mut(&writer_id) {
                set.remove(&id);
                set.len()
            } else {
                0
            };
            self.set_writer_bound_count(writer_id, next_count);
            return Some(writer_id);
        }
        None
    }

    async fn attach_route_byte_permit(
        semaphore: &Arc<tokio::sync::Semaphore>,
        resp: MeResponse,
        timeout_ms: Option<u64>,
    ) -> std::result::Result<MeResponse, RouteResult> {
        let MeResponse::Data {
            flags,
            data,
            route_permit,
        } = resp
        else {
            return Ok(resp);
        };

        if route_permit.is_some() {
            return Ok(MeResponse::Data {
                flags,
                data,
                route_permit,
            });
        }

        let permits = Self::route_data_permits(data.len());
        let permit = match Arc::clone(semaphore).try_acquire_many_owned(permits) {
            Ok(permit) => permit,
            Err(TryAcquireError::Closed) => return Err(RouteResult::ChannelClosed),
            Err(TryAcquireError::NoPermits) => match timeout_ms {
                Some(0) => return Err(RouteResult::QueueFullHigh),
                Some(timeout_ms) => {
                    let acquire = Arc::clone(semaphore).acquire_many_owned(permits);
                    match tokio::time::timeout(Duration::from_millis(timeout_ms.max(1)), acquire)
                        .await
                    {
                        Ok(Ok(permit)) => permit,
                        Ok(Err(_)) => return Err(RouteResult::ChannelClosed),
                        Err(_) => return Err(RouteResult::QueueFullHigh),
                    }
                }
                None => Arc::clone(semaphore)
                    .acquire_many_owned(permits)
                    .await
                    .map_err(|_| RouteResult::ChannelClosed)?,
            },
        };

        Ok(MeResponse::Data {
            flags,
            data,
            route_permit: Some(RouteBytePermit::new(permit)),
        })
    }

    #[allow(dead_code)]
    pub async fn route(&self, id: u64, resp: MeResponse) -> RouteResult {
        let Some(entry) = self.routing.map.get(&id).map(|entry| entry.value().clone()) else {
            return RouteResult::NoConn;
        };

        let base_timeout_ms = self
            .route_backpressure_base_timeout_ms
            .load(Ordering::Relaxed)
            .max(1);
        let resp =
            match Self::attach_route_byte_permit(&entry.byte_budget, resp, Some(base_timeout_ms))
                .await
            {
                Ok(resp) => resp,
                Err(result) => return result,
            };

        match entry.tx.try_send(resp) {
            Ok(()) => RouteResult::Routed,
            Err(TrySendError::Closed(_)) => RouteResult::ChannelClosed,
            Err(TrySendError::Full(resp)) => {
                // Absorb short bursts without dropping/closing the session immediately.
                let high_timeout_ms = self
                    .route_backpressure_high_timeout_ms
                    .load(Ordering::Relaxed)
                    .max(base_timeout_ms);
                let high_watermark_pct = self
                    .route_backpressure_high_watermark_pct
                    .load(Ordering::Relaxed)
                    .clamp(1, 100);
                let used = self
                    .route_channel_capacity
                    .saturating_sub(entry.tx.capacity());
                let used_pct = if self.route_channel_capacity == 0 {
                    100
                } else {
                    (used.saturating_mul(100) / self.route_channel_capacity) as u8
                };
                let high_profile = used_pct >= high_watermark_pct;
                let timeout_ms = if high_profile {
                    high_timeout_ms
                } else {
                    base_timeout_ms
                };
                let timeout_dur = Duration::from_millis(timeout_ms);

                match tokio::time::timeout(timeout_dur, entry.tx.send(resp)).await {
                    Ok(Ok(())) => RouteResult::Routed,
                    Ok(Err(_)) => RouteResult::ChannelClosed,
                    Err(_) => {
                        if high_profile {
                            RouteResult::QueueFullHigh
                        } else {
                            RouteResult::QueueFullBase
                        }
                    }
                }
            }
        }
    }

    pub async fn route_nowait(&self, id: u64, resp: MeResponse) -> RouteResult {
        let Some(entry) = self.routing.map.get(&id) else {
            return RouteResult::NoConn;
        };
        let resp = match resp {
            MeResponse::Data {
                flags,
                data,
                route_permit: None,
            } => {
                let permits = Self::route_data_permits(data.len());
                let permit = match Arc::clone(&entry.byte_budget).try_acquire_many_owned(permits) {
                    Ok(permit) => permit,
                    Err(_) => return RouteResult::QueueFullHigh,
                };
                MeResponse::Data {
                    flags,
                    data,
                    route_permit: Some(RouteBytePermit::new(permit)),
                }
            }
            other => other,
        };

        match entry.tx.try_send(resp) {
            Ok(()) => RouteResult::Routed,
            Err(TrySendError::Closed(_)) => RouteResult::ChannelClosed,
            Err(TrySendError::Full(_)) => RouteResult::QueueFullBase,
        }
    }

    pub async fn route_with_timeout(
        &self,
        id: u64,
        resp: MeResponse,
        timeout_ms: u64,
    ) -> RouteResult {
        if timeout_ms == 0 {
            return self.route_nowait(id, resp).await;
        }

        let Some(entry) = self.routing.map.get(&id).map(|entry| entry.value().clone()) else {
            return RouteResult::NoConn;
        };
        let resp = match Self::attach_route_byte_permit(&entry.byte_budget, resp, Some(timeout_ms))
            .await
        {
            Ok(resp) => resp,
            Err(result) => return result,
        };

        match entry.tx.try_send(resp) {
            Ok(()) => RouteResult::Routed,
            Err(TrySendError::Closed(_)) => RouteResult::ChannelClosed,
            Err(TrySendError::Full(resp)) => {
                let high_watermark_pct = self
                    .route_backpressure_high_watermark_pct
                    .load(Ordering::Relaxed)
                    .clamp(1, 100);
                let used = self
                    .route_channel_capacity
                    .saturating_sub(entry.tx.capacity());
                let used_pct = if self.route_channel_capacity == 0 {
                    100
                } else {
                    (used.saturating_mul(100) / self.route_channel_capacity) as u8
                };
                let high_profile = used_pct >= high_watermark_pct;
                let timeout_dur = Duration::from_millis(timeout_ms.max(1));

                match tokio::time::timeout(timeout_dur, entry.tx.send(resp)).await {
                    Ok(Ok(())) => RouteResult::Routed,
                    Ok(Err(_)) => RouteResult::ChannelClosed,
                    Err(_) => {
                        if high_profile {
                            RouteResult::QueueFullHigh
                        } else {
                            RouteResult::QueueFullBase
                        }
                    }
                }
            }
        }
    }

    /// Atomically binds one client route while rejecting retiring writer generations.
    pub(in crate::transport::middle_proxy) async fn bind_writer_with_outcome(
        &self,
        conn_id: u64,
        writer_id: u64,
        meta: ConnMeta,
    ) -> WriterBindOutcome {
        let mut binding = self.binding.inner.lock().await;
        // ROUTING IS THE SOURCE OF TRUTH:
        // never keep/attach writer binding for a connection that is already
        // absent from the routing table.
        if !self.routing.map.contains_key(&conn_id) {
            return WriterBindOutcome::RouteMissing;
        }
        let Some(writer_route) = self.writers.map.get(&writer_id) else {
            return WriterBindOutcome::WriterMissing;
        };
        let writer_state = writer_route.replacement_state.load(Ordering::Acquire);
        if writer_state == super::WriterReplacementState::Retiring as u8
            || writer_state == super::WriterReplacementState::Draining as u8
        {
            return WriterBindOutcome::WriterRetiring;
        }
        drop(writer_route);

        let previous_writer_id = binding.writer_for_conn.insert(conn_id, writer_id);
        if let Some(previous_writer_id) = previous_writer_id
            && previous_writer_id != writer_id
        {
            let next_count =
                if let Some(set) = binding.conns_for_writer.get_mut(&previous_writer_id) {
                    set.remove(&conn_id);
                    set.len()
                } else {
                    0
                };
            self.set_writer_bound_count(previous_writer_id, next_count);
        }

        if let Some(previous_meta) = binding.meta.insert(conn_id, meta.clone()) {
            self.adjust_active_target_dc(previous_meta.target_dc, -1);
        }
        self.adjust_active_target_dc(meta.target_dc, 1);
        self.binding
            .last_meta_for_writer
            .insert(writer_id, meta.clone());
        let next_count = {
            let set = binding
                .conns_for_writer
                .entry(writer_id)
                .or_insert_with(HashSet::new);
            set.insert(conn_id);
            set.len()
        };
        self.set_writer_bound_count(writer_id, next_count);
        if let Some(prev) = self.hot_binding.map.insert(
            conn_id,
            HotConnBinding {
                writer_id,
                meta,
                alive: Arc::new(AtomicBool::new(true)),
            },
        ) {
            prev.alive.store(false, Ordering::Release);
        }
        WriterBindOutcome::Bound
    }

    /// Binds a test route and reports whether publication succeeded.
    #[cfg(test)]
    pub async fn bind_writer(&self, conn_id: u64, writer_id: u64, meta: ConnMeta) -> bool {
        matches!(
            self.bind_writer_with_outcome(conn_id, writer_id, meta)
                .await,
            WriterBindOutcome::Bound
        )
    }

    pub async fn get_last_writer_meta(&self, writer_id: u64) -> Option<ConnMeta> {
        self.binding
            .last_meta_for_writer
            .get(&writer_id)
            .map(|entry| entry.value().clone())
    }

    pub async fn writer_idle_since_snapshot(&self) -> HashMap<u64, u64> {
        self.binding
            .writer_idle_since_epoch_secs
            .iter()
            .map(|entry| (*entry.key(), *entry.value()))
            .collect()
    }

    pub(in crate::transport::middle_proxy) fn bound_clients_for_writer(
        &self,
        writer_id: u64,
    ) -> usize {
        self.binding
            .bound_clients_by_writer
            .get(&writer_id)
            .map(|entry| *entry.value())
            .unwrap_or(0)
    }

    pub async fn writer_idle_since_for_writer_ids(&self, writer_ids: &[u64]) -> HashMap<u64, u64> {
        let mut out = HashMap::<u64, u64>::with_capacity(writer_ids.len());
        for writer_id in writer_ids {
            if let Some(idle_since) = self
                .binding
                .writer_idle_since_epoch_secs
                .get(writer_id)
                .map(|entry| *entry.value())
            {
                out.insert(*writer_id, idle_since);
            }
        }
        out
    }

    pub(in crate::transport::middle_proxy) async fn writer_activity_snapshot(
        &self,
    ) -> WriterActivitySnapshot {
        WriterActivitySnapshot {
            bound_clients_by_writer: self
                .binding
                .bound_clients_by_writer
                .iter()
                .map(|entry| (*entry.key(), *entry.value()))
                .collect(),
            active_sessions_by_target_dc: self
                .binding
                .active_sessions_by_target_dc
                .iter()
                .map(|entry| (*entry.key(), *entry.value()))
                .collect(),
        }
    }

    pub async fn get_writer(&self, conn_id: u64) -> Option<ConnWriter> {
        if !self.routing.map.contains_key(&conn_id) {
            return None;
        }

        let writer_id = self
            .hot_binding
            .map
            .get(&conn_id)
            .map(|entry| entry.writer_id)?;
        self.writers.map.get(&writer_id).map(|entry| ConnWriter {
            writer_id,
            tx: entry.tx.clone(),
            byte_budget: entry.byte_budget.clone(),
        })
    }

    /// Returns the active writer and routing metadata from one hot-binding lookup.
    pub async fn get_writer_with_meta(&self, conn_id: u64) -> Option<(ConnWriter, ConnMeta)> {
        if !self.routing.map.contains_key(&conn_id) {
            return None;
        }

        let hot = self.hot_binding.map.get(&conn_id)?;
        let writer_id = hot.writer_id;
        let meta = hot.meta.clone();
        let writer = self.writers.map.get(&writer_id).map(|entry| ConnWriter {
            writer_id,
            tx: entry.tx.clone(),
            byte_budget: entry.byte_budget.clone(),
        })?;
        Some((writer, meta))
    }

    /// Returns whether `conn_id` still has an active client route registered.
    pub(crate) fn has_route(&self, conn_id: u64) -> bool {
        self.routing.map.contains_key(&conn_id)
    }

    /// Returns a session-cacheable handle to the currently bound writer for `conn_id`.
    pub(crate) fn get_bound_writer_handle(&self, conn_id: u64) -> Option<BoundWriterHandle> {
        if !self.routing.map.contains_key(&conn_id) {
            return None;
        }
        let hot = self.hot_binding.map.get(&conn_id)?;
        let writer_id = hot.writer_id;
        let our_addr = hot.meta.our_addr;
        let binding_alive = Arc::clone(&hot.alive);
        drop(hot);
        let handle = self
            .writers
            .map
            .get(&writer_id)
            .map(|entry| BoundWriterHandle {
                writer_id,
                tx: entry.tx.clone(),
                byte_budget: entry.byte_budget.clone(),
                our_addr,
                alive: Arc::clone(&entry.alive),
                binding_alive,
            })?;
        handle.is_alive().then_some(handle)
    }

    pub async fn active_conn_ids(&self) -> Vec<u64> {
        let binding = self.binding.inner.lock().await;
        binding.writer_for_conn.keys().copied().collect()
    }

    pub async fn writer_lost(&self, writer_id: u64) -> Vec<BoundConn> {
        let mut close_txs = Vec::<mpsc::Sender<MeResponse>>::new();
        let mut out = Vec::new();
        {
            let mut binding = self.binding.inner.lock().await;
            if let Some((_, route)) = self.writers.map.remove(&writer_id) {
                route.alive.store(false, Ordering::Release);
            }
            self.binding.last_meta_for_writer.remove(&writer_id);
            self.binding.writer_idle_since_epoch_secs.remove(&writer_id);
            self.binding.bound_clients_by_writer.remove(&writer_id);
            let conns = binding
                .conns_for_writer
                .remove(&writer_id)
                .unwrap_or_default()
                .into_iter()
                .collect::<Vec<_>>();

            for conn_id in conns {
                if binding.writer_for_conn.get(&conn_id).copied() != Some(writer_id) {
                    continue;
                }
                binding.writer_for_conn.remove(&conn_id);
                let meta = binding.meta.remove(&conn_id);
                if let Some(meta) = meta.as_ref() {
                    self.adjust_active_target_dc(meta.target_dc, -1);
                }
                if let Some(detached) = self.remove_route_now(conn_id) {
                    close_txs.push(detached.tx);
                }
                if let Some(m) = meta {
                    out.push(BoundConn { conn_id, meta: m });
                }
            }
        }

        for client_tx in close_txs {
            let _ = client_tx.try_send(MeResponse::Close);
        }

        out
    }

    #[allow(dead_code)]
    pub async fn get_meta(&self, conn_id: u64) -> Option<ConnMeta> {
        self.hot_binding
            .map
            .get(&conn_id)
            .map(|entry| entry.meta.clone())
    }

    pub async fn is_writer_empty(&self, writer_id: u64) -> bool {
        self.binding
            .bound_clients_by_writer
            .get(&writer_id)
            .map(|count| *count.value() == 0)
            .unwrap_or(true)
    }

    #[allow(dead_code)]
    pub async fn unregister_writer_if_empty(&self, writer_id: u64) -> bool {
        let mut binding = self.binding.inner.lock().await;
        let Some(conn_ids) = binding.conns_for_writer.get(&writer_id) else {
            // Writer is already absent from the registry.
            return true;
        };
        if !conn_ids.is_empty() {
            return false;
        }

        if let Some((_, route)) = self.writers.map.remove(&writer_id) {
            route.alive.store(false, Ordering::Release);
        }
        self.binding.last_meta_for_writer.remove(&writer_id);
        self.binding.writer_idle_since_epoch_secs.remove(&writer_id);
        self.binding.bound_clients_by_writer.remove(&writer_id);
        binding.conns_for_writer.remove(&writer_id);
        true
    }

    #[allow(dead_code)]
    pub(super) async fn non_empty_writer_ids(&self, writer_ids: &[u64]) -> HashSet<u64> {
        let mut out = HashSet::<u64>::with_capacity(writer_ids.len());
        for writer_id in writer_ids {
            if let Some(count) = self.binding.bound_clients_by_writer.get(writer_id)
                && *count.value() > 0
            {
                out.insert(*writer_id);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use tokio::sync::Semaphore;

    use super::{ConnRegistry, MeResponse, RouteResult};

    fn sample_data(len: usize) -> MeResponse {
        MeResponse::Data {
            flags: 0,
            data: Bytes::from(vec![0xAB; len]),
            route_permit: None,
        }
    }

    #[tokio::test]
    async fn attach_route_byte_permit_fast_path_acquires_without_waiting() {
        let sem = Arc::new(Semaphore::new(4));
        let resp = ConnRegistry::attach_route_byte_permit(&sem, sample_data(64), Some(50))
            .await
            .expect("fast path must acquire immediately");
        assert!(matches!(
            resp,
            MeResponse::Data {
                route_permit: Some(_),
                ..
            }
        ));
        assert_eq!(sem.available_permits(), 3);
        drop(resp);
        assert_eq!(sem.available_permits(), 4);
    }

    #[tokio::test]
    async fn attach_route_byte_permit_closed_semaphore_returns_channel_closed() {
        let sem = Arc::new(Semaphore::new(4));
        sem.close();
        for timeout_ms in [Some(0), Some(20), None] {
            let err = ConnRegistry::attach_route_byte_permit(&sem, sample_data(64), timeout_ms)
                .await
                .expect_err("closed semaphore must fail closed");
            assert!(matches!(err, RouteResult::ChannelClosed));
        }
    }

    #[tokio::test]
    async fn attach_route_byte_permit_no_permits_falls_through_to_timeout_or_wait() {
        let sem = Arc::new(Semaphore::new(1));
        let held = Arc::clone(&sem).try_acquire_owned().unwrap();

        let err_nowait = ConnRegistry::attach_route_byte_permit(&sem, sample_data(64), Some(0))
            .await
            .expect_err("zero timeout must return QueueFullHigh");
        assert!(matches!(err_nowait, RouteResult::QueueFullHigh));

        let err_timeout = ConnRegistry::attach_route_byte_permit(&sem, sample_data(64), Some(5))
            .await
            .expect_err("elapsed timeout must return QueueFullHigh");
        assert!(matches!(err_timeout, RouteResult::QueueFullHigh));

        let sem_for_wait = Arc::clone(&sem);
        let waiter = tokio::spawn(async move {
            ConnRegistry::attach_route_byte_permit(&sem_for_wait, sample_data(64), None).await
        });
        tokio::task::yield_now().await;
        drop(held);
        let resp = waiter
            .await
            .unwrap()
            .expect("unbounded wait must succeed once permit is released");
        assert!(matches!(
            resp,
            MeResponse::Data {
                route_permit: Some(_),
                ..
            }
        ));
    }
}
