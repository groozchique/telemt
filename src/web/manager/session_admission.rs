use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::state::{Bootstrap, ManagerState, allow_rate, detach_session_locked};
use super::{ProfileKey, WebProcessRuntime};
use crate::config::WebRuntimeProfile;
use crate::web::session::{SessionCloseReason, WebSession};
use crate::web::telemetry::WebRejectionReason;

const SOFT_EVICTION_MIN_IDLE: Duration = Duration::from_secs(5);

/// Applies process, profile (with stale soft eviction), address, and rate ceilings to one initial session.
pub(super) fn admit_initial(
    runtime: &WebProcessRuntime,
    state: &mut ManagerState,
    now: Instant,
    client_ip: IpAddr,
    profile_key: ProfileKey,
    profile: &WebRuntimeProfile,
) -> Result<Option<(Arc<WebSession>, Vec<Bootstrap>)>, ()> {
    if state.sessions.len() >= runtime.limits.max_sessions_global {
        runtime.record_limit_hit();
        runtime
            .telemetry
            .record_rejection(WebRejectionReason::SessionCapacity);
        return Err(());
    }
    let profile_used = state
        .sessions_per_profile
        .get(&profile_key)
        .copied()
        .unwrap_or(0);
    let victim = if profile_used >= profile.shared.max_sessions {
        let candidate = state
            .sessions
            .iter()
            .filter(|(_, session)| session.profile_key() == profile_key)
            .filter_map(|(hash, session)| {
                let min_idle = SOFT_EVICTION_MIN_IDLE.min(Duration::from_millis(
                    session.timeouts().reconnect_grace_secs.saturating_mul(500),
                ));
                session
                    .stale_eviction_last_peer(now, min_idle)
                    .map(|last_peer| (*hash, session.client_ip(), last_peer))
            })
            .min_by_key(|(_, _, last_peer)| *last_peer);
        let Some((victim_hash, victim_ip, _)) = candidate else {
            runtime.record_limit_hit();
            runtime
                .telemetry
                .record_rejection(WebRejectionReason::SessionCapacity);
            return Err(());
        };
        Some((victim_hash, victim_ip))
    } else {
        None
    };
    let victim_same_ip = victim.is_some_and(|(_, victim_ip)| victim_ip == client_ip);
    let ip_used = state
        .sessions_per_ip
        .get(&client_ip)
        .copied()
        .unwrap_or(0)
        .saturating_sub(usize::from(victim_same_ip));
    if ip_used >= runtime.limits.max_sessions_per_ip {
        runtime.record_limit_hit();
        runtime
            .telemetry
            .record_rejection(WebRejectionReason::SessionCapacity);
        return Err(());
    }
    if !allow_rate(
        &mut state.session_rate,
        now,
        runtime.limits.new_sessions_per_minute,
        runtime.limits.new_sessions_burst,
    ) {
        runtime.record_limit_hit();
        runtime
            .telemetry
            .record_rejection(WebRejectionReason::SessionRate);
        return Err(());
    }
    let evicted = victim.and_then(|(victim_hash, _)| {
        detach_session_locked(
            state,
            &runtime.limits,
            &runtime.telemetry,
            victim_hash,
            SessionCloseReason::PeerIdle,
        )
    });
    Ok(evicted)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use arc_swap::ArcSwap;
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    use crate::config::{
        ProxyConfig, WebCarrier, WebRuntimeConfig, WebRuntimeProfile, WebRuntimeProfileShared,
        WebSecretMode,
    };
    use crate::maestro::generation::{RuntimeGeneration, test_runtime_generation};
    use crate::proxy::user_admission::credential_id_from_hex;
    use crate::web::frame::{self, FrameType};
    use crate::web::manager::{CarrierRequest, ManagerError, TokenHash, WebProcessRuntime};

    fn make_profile(
        host: &str,
        user: &str,
        secret: &str,
        cap_byte: u8,
        max_sessions: usize,
    ) -> Arc<WebRuntimeProfile> {
        Arc::new(WebRuntimeProfile {
            host: host.to_string(),
            capability: [cap_byte; 32],
            shared: Arc::new(WebRuntimeProfileShared {
                derivation_context: [0; 32],
                public_addr: "203.0.113.10:443".parse().unwrap(),
                user: user.to_string(),
                secret_mode: WebSecretMode::Plain,
                carrier: WebCarrier::Https,
                carrier_negotiation_enabled: false,
                carrier_learning: true,
                carriers: Arc::from([WebCarrier::Https]),
                carrier_negotiation_deadlines_secs: [3, 5, 8, 12],
                credential_id: credential_id_from_hex(secret).unwrap(),
                key_fingerprint: "0000000000000000".to_string(),
                max_sessions,
                max_streams: 1024,
                max_streams_per_session: 1,
            }),
        })
    }

    fn setup_runtime(
        profiles: Vec<Arc<WebRuntimeProfile>>,
        users: &[(&str, &str)],
        max_sessions_global: usize,
        max_sessions_per_ip: usize,
    ) -> (Arc<WebProcessRuntime>, Arc<RuntimeGeneration>) {
        let mut config = ProxyConfig::default();
        config.web.enabled = true;
        config.web.timeouts.bootstrap_lifetime_secs = 120;
        config.web.timeouts.shutdown_secs = 1;
        config.web.limits.max_bootstraps_global = 1024;
        config.web.limits.max_bootstraps_per_ip = 512;
        config.web.limits.max_sessions_global = max_sessions_global;
        config.web.limits.max_sessions_per_ip = max_sessions_per_ip;
        config.web.limits.new_bootstraps_burst = 4096;
        config.web.limits.new_sessions_burst = 4096;
        let capabilities = profiles
            .iter()
            .map(|p| p.capability)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        config.web.runtime = Some(Arc::new(WebRuntimeConfig {
            snapshot_id: 0,
            wildcards: Default::default(),
            catch_all: None,
            vhosts: BTreeMap::new(),
            profiles,
            capabilities,
        }));
        let generation = test_runtime_generation(1, config);
        let user_map = users
            .iter()
            .map(|(u, s)| ((*u).to_string(), (*s).to_string()))
            .collect::<HashMap<_, _>>();
        generation
            .proxy_shared
            .apply_user_config(&user_map, &HashMap::new());
        let runtime = WebProcessRuntime::start(Arc::new(ArcSwap::from(Arc::clone(&generation))));
        (runtime, generation)
    }

    fn token_hash(token: &str) -> TokenHash {
        Sha256::digest(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token)
                .unwrap(),
        )
        .into()
    }

    fn create_session_for(
        runtime: &Arc<WebProcessRuntime>,
        profile: &Arc<WebRuntimeProfile>,
        ip: IpAddr,
    ) -> Result<TokenHash, ManagerError> {
        let bootstrap = runtime.issue_bootstrap(Arc::clone(profile), ip)?;
        let hello = frame::encode(FrameType::Hello, 0, &[1]);
        let created = runtime.create_session(
            token_hash(&bootstrap.token),
            &profile.host,
            ip,
            &hello,
            CarrierRequest::legacy([0; 32]),
            false,
        )?;
        Ok(token_hash(&created.token))
    }

    #[tokio::test]
    async fn stale_session_is_evicted_at_profile_limit() {
        let secret = "0123456789abcdef0123456789abcdef";
        let profile = make_profile("a.example.com", "alice", secret, 1, 1);
        let (runtime, generation) =
            setup_runtime(vec![Arc::clone(&profile)], &[("alice", secret)], 4, 4);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();

        let first = create_session_for(&runtime, &profile, ip1).unwrap();
        let first_session = runtime.get_session(first, &profile.host).unwrap();
        first_session.set_last_peer_for_test(Instant::now() - Duration::from_secs(6));

        let second = create_session_for(&runtime, &profile, ip2).unwrap();
        assert!(matches!(
            runtime.get_session(first, &profile.host),
            Err(ManagerError::Authentication)
        ));
        assert!(runtime.get_session(second, &profile.host).is_ok());
        assert_eq!(runtime.state.lock().sessions.len(), 1);

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }

    #[tokio::test]
    async fn stalest_of_two_sessions_is_evicted() {
        let secret = "0123456789abcdef0123456789abcdef";
        let profile = make_profile("a.example.com", "alice", secret, 1, 2);
        let (runtime, generation) =
            setup_runtime(vec![Arc::clone(&profile)], &[("alice", secret)], 4, 4);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let ip3: IpAddr = "192.0.2.3".parse().unwrap();

        let first = create_session_for(&runtime, &profile, ip1).unwrap();
        let second = create_session_for(&runtime, &profile, ip2).unwrap();
        let now = Instant::now();
        runtime
            .get_session(first, &profile.host)
            .unwrap()
            .set_last_peer_for_test(now - Duration::from_secs(12));
        runtime
            .get_session(second, &profile.host)
            .unwrap()
            .set_last_peer_for_test(now - Duration::from_secs(6));

        let third = create_session_for(&runtime, &profile, ip3).unwrap();
        assert!(matches!(
            runtime.get_session(first, &profile.host),
            Err(ManagerError::Authentication)
        ));
        assert!(runtime.get_session(second, &profile.host).is_ok());
        assert!(runtime.get_session(third, &profile.host).is_ok());

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }

    #[tokio::test]
    async fn fresh_session_is_not_evicted_at_profile_limit() {
        let secret = "0123456789abcdef0123456789abcdef";
        let profile = make_profile("a.example.com", "alice", secret, 1, 1);
        let (runtime, generation) =
            setup_runtime(vec![Arc::clone(&profile)], &[("alice", secret)], 4, 4);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();

        let first = create_session_for(&runtime, &profile, ip1).unwrap();
        assert!(matches!(
            create_session_for(&runtime, &profile, ip2),
            Err(ManagerError::Limit)
        ));
        assert!(runtime.get_session(first, &profile.host).is_ok());

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }

    #[tokio::test]
    async fn hard_global_cap_rejects_even_when_session_is_stale() {
        let secret = "0123456789abcdef0123456789abcdef";
        let profile = make_profile("a.example.com", "alice", secret, 1, 1);
        let (runtime, generation) =
            setup_runtime(vec![Arc::clone(&profile)], &[("alice", secret)], 1, 4);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();

        let first = create_session_for(&runtime, &profile, ip1).unwrap();
        runtime
            .get_session(first, &profile.host)
            .unwrap()
            .set_last_peer_for_test(Instant::now() - Duration::from_secs(10));

        assert!(matches!(
            create_session_for(&runtime, &profile, ip2),
            Err(ManagerError::Limit)
        ));
        assert!(runtime.get_session(first, &profile.host).is_ok());

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }

    #[tokio::test]
    async fn cross_profile_isolation_does_not_evict_other_profile() {
        let secret_a = "0123456789abcdef0123456789abcdef";
        let secret_b = "fedcba9876543210fedcba9876543210";
        let profile_a = make_profile("a.example.com", "alice", secret_a, 1, 1);
        let profile_b = make_profile("b.example.com", "bob", secret_b, 2, 1);
        let (runtime, generation) = setup_runtime(
            vec![Arc::clone(&profile_a), Arc::clone(&profile_b)],
            &[("alice", secret_a), ("bob", secret_b)],
            4,
            4,
        );
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let ip3: IpAddr = "192.0.2.3".parse().unwrap();

        let sess_a = create_session_for(&runtime, &profile_a, ip1).unwrap();
        let sess_b = create_session_for(&runtime, &profile_b, ip2).unwrap();
        runtime
            .get_session(sess_b, &profile_b.host)
            .unwrap()
            .set_last_peer_for_test(Instant::now() - Duration::from_secs(10));

        assert!(matches!(
            create_session_for(&runtime, &profile_a, ip3),
            Err(ManagerError::Limit)
        ));
        assert!(runtime.get_session(sess_a, &profile_a.host).is_ok());
        assert!(runtime.get_session(sess_b, &profile_b.host).is_ok());

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }

    #[tokio::test]
    async fn same_ip_max_sessions_per_ip_one_reclaims_stale_session() {
        let secret = "0123456789abcdef0123456789abcdef";
        let profile = make_profile("a.example.com", "alice", secret, 1, 1);
        let (runtime, generation) =
            setup_runtime(vec![Arc::clone(&profile)], &[("alice", secret)], 4, 1);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();

        let first = create_session_for(&runtime, &profile, ip).unwrap();
        runtime
            .get_session(first, &profile.host)
            .unwrap()
            .set_last_peer_for_test(Instant::now() - Duration::from_secs(6));

        let second = create_session_for(&runtime, &profile, ip).unwrap();
        assert!(matches!(
            runtime.get_session(first, &profile.host),
            Err(ManagerError::Authentication)
        ));
        assert!(runtime.get_session(second, &profile.host).is_ok());
        assert_eq!(runtime.state.lock().sessions_per_ip.get(&ip), Some(&1));

        runtime.shutdown().await;
        generation.stop_sessions().await;
        generation.stop_background_tasks().await;
    }
}
