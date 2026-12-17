use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::protocol::tls;

type HmacSha256 = Hmac<Sha256>;

/// Parsed TLS authentication material extracted from a ClientHello candidate.
#[derive(Clone, Copy)]
pub(super) struct ParsedTlsAuthMaterial {
    digest: [u8; tls::TLS_DIGEST_LEN],
    session_id: [u8; 32],
    session_id_len: usize,
    now: i64,
    ignore_time_skew: bool,
    boot_time_cap_secs: u32,
}

/// Successful TLS secret validation output used by the handshake state machine.
#[derive(Clone, Copy)]
pub(super) struct TlsCandidateValidation {
    pub(super) digest: [u8; tls::TLS_DIGEST_LEN],
    pub(super) session_id: [u8; 32],
    pub(super) session_id_len: usize,
}

/// Parse TLS auth digest and session-id material from a candidate handshake.
pub(super) fn parse_tls_auth_material(
    handshake: &[u8],
    ignore_time_skew: bool,
    replay_window_secs: u64,
) -> Option<ParsedTlsAuthMaterial> {
    if handshake.len() < tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN + 1 {
        return None;
    }

    let digest: [u8; tls::TLS_DIGEST_LEN] = handshake
        [tls::TLS_DIGEST_POS..tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN]
        .try_into()
        .ok()?;

    let session_id_len_pos = tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN;
    let session_id_len = usize::from(handshake.get(session_id_len_pos).copied()?);
    if session_id_len > 32 {
        return None;
    }
    let session_id_start = session_id_len_pos + 1;
    if handshake.len() < session_id_start + session_id_len {
        return None;
    }

    let mut session_id = [0u8; 32];
    session_id[..session_id_len]
        .copy_from_slice(&handshake[session_id_start..session_id_start + session_id_len]);

    let now = if !ignore_time_skew {
        let d = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        i64::try_from(d.as_secs()).ok()?
    } else {
        0_i64
    };

    let replay_window_u32 = u32::try_from(replay_window_secs).unwrap_or(u32::MAX);
    let boot_time_cap_secs = if ignore_time_skew {
        0
    } else {
        tls::BOOT_TIME_MAX_SECS
            .min(replay_window_u32)
            .min(tls::BOOT_TIME_COMPAT_MAX_SECS)
    };

    Some(ParsedTlsAuthMaterial {
        digest,
        session_id,
        session_id_len,
        now,
        ignore_time_skew,
        boot_time_cap_secs,
    })
}

fn compute_tls_hmac_zeroed_digest_with_mac(base_mac: &HmacSha256, handshake: &[u8]) -> [u8; 32] {
    let mut mac = base_mac.clone();
    mac.update(&handshake[..tls::TLS_DIGEST_POS]);
    mac.update(&[0u8; tls::TLS_DIGEST_LEN]);
    mac.update(&handshake[tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN..]);
    mac.finalize().into_bytes().into()
}

fn validate_tls_computed_digest(
    parsed: &ParsedTlsAuthMaterial,
    computed: [u8; 32],
) -> Option<TlsCandidateValidation> {
    if !bool::from(parsed.digest[..28].ct_eq(&computed[..28])) {
        return None;
    }

    let timestamp = u32::from_le_bytes([
        parsed.digest[28] ^ computed[28],
        parsed.digest[29] ^ computed[29],
        parsed.digest[30] ^ computed[30],
        parsed.digest[31] ^ computed[31],
    ]);

    if !parsed.ignore_time_skew {
        let is_boot_time = parsed.boot_time_cap_secs > 0 && timestamp < parsed.boot_time_cap_secs;
        if !is_boot_time {
            let time_diff = parsed.now - i64::from(timestamp);
            if !(tls::TIME_SKEW_MIN..=tls::TIME_SKEW_MAX).contains(&time_diff) {
                return None;
            }
        }
    }

    Some(TlsCandidateValidation {
        digest: parsed.digest,
        session_id: parsed.session_id,
        session_id_len: parsed.session_id_len,
    })
}

/// Validate a candidate secret against parsed TLS authentication material using a pre-keyed HMAC state.
pub(super) fn validate_tls_secret_candidate_with_mac(
    parsed: &ParsedTlsAuthMaterial,
    handshake: &[u8],
    base_mac: &HmacSha256,
) -> Option<TlsCandidateValidation> {
    if handshake.len() < tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN {
        return None;
    }
    let computed = compute_tls_hmac_zeroed_digest_with_mac(base_mac, handshake);
    validate_tls_computed_digest(parsed, computed)
}

/// Validate a candidate secret against parsed TLS authentication material.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn validate_tls_secret_candidate(
    parsed: &ParsedTlsAuthMaterial,
    handshake: &[u8],
    secret: &[u8],
) -> Option<TlsCandidateValidation> {
    let base_mac = HmacSha256::new_from_slice(secret).ok()?;
    validate_tls_secret_candidate_with_mac(parsed, handshake, &base_mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_handshake(secret: &[u8], timestamp: u32, session_id: &[u8]) -> Vec<u8> {
        let mut handshake = vec![0x42u8; 517];
        handshake[0] = 0x16;
        handshake[1] = 0x03;
        handshake[2] = 0x01;
        handshake[tls::TLS_DIGEST_POS..tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN].fill(0);
        let sid_len_pos = tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN;
        handshake[sid_len_pos] = session_id.len() as u8;
        handshake[sid_len_pos + 1..sid_len_pos + 1 + session_id.len()].copy_from_slice(session_id);

        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(&handshake);
        let mut digest: [u8; 32] = mac.finalize().into_bytes().into();
        let ts_bytes = timestamp.to_le_bytes();
        for i in 0..4 {
            digest[28 + i] ^= ts_bytes[i];
        }
        handshake[tls::TLS_DIGEST_POS..tls::TLS_DIGEST_POS + tls::TLS_DIGEST_LEN]
            .copy_from_slice(&digest);
        handshake
    }

    fn assert_same_validation(
        lhs: Option<TlsCandidateValidation>,
        rhs: Option<TlsCandidateValidation>,
    ) {
        match (lhs, rhs) {
            (Some(a), Some(b)) => {
                assert_eq!(a.digest, b.digest);
                assert_eq!(a.session_id, b.session_id);
                assert_eq!(a.session_id_len, b.session_id_len);
            }
            (None, None) => {}
            _ => panic!("validation mismatch: Some vs None"),
        }
    }

    #[test]
    fn prekeyed_mac_matches_secret_validation_across_cases() {
        let secret = [0xab; 16];
        let wrong_secret = [0xcd; 16];
        let session_id = [0x77; 16];
        let base_mac = HmacSha256::new_from_slice(&secret).unwrap();
        let wrong_mac = HmacSha256::new_from_slice(&wrong_secret).unwrap();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        // Valid current timestamp.
        let valid_hs = build_handshake(&secret, now, &session_id);
        let parsed = parse_tls_auth_material(&valid_hs, false, 3600).unwrap();
        let expected = validate_tls_secret_candidate(&parsed, &valid_hs, &secret);
        let actual = validate_tls_secret_candidate_with_mac(&parsed, &valid_hs, &base_mac);
        assert!(actual.is_some());
        assert_same_validation(expected, actual);

        // Wrong secret.
        let expected_wrong = validate_tls_secret_candidate(&parsed, &valid_hs, &wrong_secret);
        let actual_wrong = validate_tls_secret_candidate_with_mac(&parsed, &valid_hs, &wrong_mac);
        assert!(actual_wrong.is_none());
        assert_same_validation(expected_wrong, actual_wrong);

        // Boot-time timestamp (< boot_time_cap_secs).
        let boot_hs = build_handshake(&secret, 60, &session_id);
        let parsed_boot = parse_tls_auth_material(&boot_hs, false, 3600).unwrap();
        let expected_boot = validate_tls_secret_candidate(&parsed_boot, &boot_hs, &secret);
        let actual_boot = validate_tls_secret_candidate_with_mac(&parsed_boot, &boot_hs, &base_mac);
        assert!(actual_boot.is_some());
        assert_same_validation(expected_boot, actual_boot);

        // Skewed timestamp: rejected when !ignore_time_skew, accepted when ignore_time_skew.
        let skewed_hs = build_handshake(&secret, now.saturating_sub(100_000), &session_id);
        let parsed_strict = parse_tls_auth_material(&skewed_hs, false, 3600).unwrap();
        let expected_strict = validate_tls_secret_candidate(&parsed_strict, &skewed_hs, &secret);
        let actual_strict =
            validate_tls_secret_candidate_with_mac(&parsed_strict, &skewed_hs, &base_mac);
        assert!(actual_strict.is_none());
        assert_same_validation(expected_strict, actual_strict);

        let parsed_ignore = parse_tls_auth_material(&skewed_hs, true, 3600).unwrap();
        let expected_ignore = validate_tls_secret_candidate(&parsed_ignore, &skewed_hs, &secret);
        let actual_ignore =
            validate_tls_secret_candidate_with_mac(&parsed_ignore, &skewed_hs, &base_mac);
        assert!(actual_ignore.is_some());
        assert_same_validation(expected_ignore, actual_ignore);
    }
}
