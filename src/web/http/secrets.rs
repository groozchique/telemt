use hyper::{Request, header};

use super::capability::{canonical_credential, scan_capabilities};
use crate::config::WebRuntimeConfig;
use crate::web::manager::WebProcessRuntime;

/// Caps canonical candidate evaluations per request to bound HMAC/scan work on hostile headers.
const MAX_CREDENTIAL_CANDIDATE_CHECKS: usize = 256;
/// Caps total 43-char sliding windows inspected per request (covers non-canonical runs too).
const MAX_SLIDING_WINDOWS: usize = 16_384;

/// Request extension proving that metadata contains an authentic internal credential.
#[derive(Clone, Copy)]
struct InternalCredential;

/// Marks requests whose metadata contains a capability or process token.
pub(super) fn mark_internal_credential<B>(
    request: &mut Request<B>,
    config: &WebRuntimeConfig,
    runtime: &WebProcessRuntime,
) {
    let found = visit_metadata(request, |candidate| {
        bool::from(scan_capabilities(&config.capabilities, candidate).matched)
            || runtime.authentic_token(candidate)
            || runtime
                .wildcard
                .as_ref()
                .is_some_and(|cache| cache.contains(candidate))
    });
    if found {
        mark(request);
    }
}

/// Marks a request after a full selected-host capability scan authenticated metadata.
pub(super) fn mark<B>(request: &mut Request<B>) {
    request.extensions_mut().insert(InternalCredential);
}

/// Visits canonical raw or percent-decoded credential windows without allocating.
/// Stops scanning and returns `false` once `MAX_CREDENTIAL_CANDIDATE_CHECKS` candidates
/// or `MAX_SLIDING_WINDOWS` windows have been inspected so hostile headers cannot trigger
/// unbounded HMAC/scan work without turning benign oversized headers into a 404 oracle.
pub(super) fn visit_metadata<B>(
    request: &Request<B>,
    mut visit: impl FnMut(&[u8; 32]) -> bool,
) -> bool {
    let mut checks = 0usize;
    let mut windows = 0usize;
    let uri = request.uri();
    let headers = request.headers();
    uri.authority().is_some_and(|value| {
        visit_text(
            value.as_str().as_bytes(),
            &mut checks,
            &mut windows,
            &mut visit,
        )
    }) || uri.path_and_query().is_some_and(|value| {
        visit_text(
            value.as_str().as_bytes(),
            &mut checks,
            &mut windows,
            &mut visit,
        )
    }) || headers
        .get_all(header::AUTHORIZATION)
        .iter()
        .chain(headers.get_all("sec-websocket-protocol").iter())
        .any(|value| visit_text(value.as_bytes(), &mut checks, &mut windows, &mut visit))
        || headers.iter().any(|(name, value)| {
            if name == header::AUTHORIZATION || name.as_str() == "sec-websocket-protocol" {
                return false;
            }
            visit_text(
                name.as_str().as_bytes(),
                &mut checks,
                &mut windows,
                &mut visit,
            ) || visit_text(value.as_bytes(), &mut checks, &mut windows, &mut visit)
        })
}

/// Returns whether request metadata was authenticated before routing.
pub(super) fn has_internal_credential<B>(request: &Request<B>) -> bool {
    request.extensions().get::<InternalCredential>().is_some()
}

fn visit_text(
    text: &[u8],
    checks: &mut usize,
    windows: &mut usize,
    visit: &mut impl FnMut(&[u8; 32]) -> bool,
) -> bool {
    if *windows >= MAX_SLIDING_WINDOWS || *checks >= MAX_CREDENTIAL_CANDIDATE_CHECKS {
        return false;
    }
    let mut window = [0; 43];
    let mut run_len = 0usize;
    let mut offset = 0usize;
    while offset < text.len() {
        let (byte, consumed) = if text[offset] == b'%' && offset + 2 < text.len() {
            match (hex_value(text[offset + 1]), hex_value(text[offset + 2])) {
                (Some(high), Some(low)) => ((high << 4) | low, 3),
                _ => (text[offset], 1),
            }
        } else {
            (text[offset], 1)
        };
        offset += consumed;
        if base64url_byte(byte) {
            if run_len < window.len() {
                window[run_len] = byte;
                run_len += 1;
            } else {
                window.copy_within(1.., 0);
                window[42] = byte;
            }
            if run_len >= window.len() {
                if *windows >= MAX_SLIDING_WINDOWS || *checks >= MAX_CREDENTIAL_CANDIDATE_CHECKS {
                    return false;
                }
                *windows += 1;
                if let Some(candidate) = canonical_credential(&window) {
                    *checks += 1;
                    if visit(&candidate) {
                        return true;
                    }
                }
            }
        } else {
            run_len = 0;
        }
    }
    false
}

fn base64url_byte(value: u8) -> bool {
    value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_')
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "secrets/tests.rs"]
mod tests;

#[cfg(test)]
fn contains_secret(text: &[u8], config: &WebRuntimeConfig, runtime: &WebProcessRuntime) -> bool {
    let mut checks = 0usize;
    let mut windows = 0usize;
    visit_text(text, &mut checks, &mut windows, &mut |candidate| {
        bool::from(scan_capabilities(&config.capabilities, candidate).matched)
            || runtime.authentic_token(candidate)
    })
}

#[cfg(test)]
mod bounded_scan_tests {
    use super::*;

    #[test]
    fn visit_metadata_caps_candidate_checks_without_false_positives() {
        let oversized = Request::builder()
            .uri("/wrong")
            .header("x-dummy", "A".repeat(15 * 1024))
            .body(())
            .unwrap();
        let mut checks = 0usize;
        assert!(!visit_metadata(&oversized, |_| {
            checks += 1;
            false
        }));
        assert_eq!(checks, MAX_CREDENTIAL_CANDIDATE_CHECKS);

        let exact_cap = Request::builder()
            .uri("/wrong")
            .header("x-dummy", "A".repeat(42 + MAX_CREDENTIAL_CANDIDATE_CHECKS))
            .body(())
            .unwrap();
        let mut exact_checks = 0usize;
        assert!(!visit_metadata(&exact_cap, |_| {
            exact_checks += 1;
            false
        }));
        assert_eq!(exact_checks, MAX_CREDENTIAL_CANDIDATE_CHECKS);

        let over_cap = Request::builder()
            .uri("/wrong")
            .header("x-dummy", "A".repeat(43 + MAX_CREDENTIAL_CANDIDATE_CHECKS))
            .body(())
            .unwrap();
        let mut over_checks = 0usize;
        assert!(!visit_metadata(&over_cap, |_| {
            over_checks += 1;
            false
        }));
        assert_eq!(over_checks, MAX_CREDENTIAL_CANDIDATE_CHECKS);

        // Non-canonical 'B' run fails canonical_credential and stops at MAX_SLIDING_WINDOWS
        // without triggering a false-positive match.
        let non_canonical = Request::builder()
            .uri("/wrong")
            .header("x-dummy", "B".repeat(MAX_SLIDING_WINDOWS + 2048))
            .body(())
            .unwrap();
        let mut non_canonical_checks = 0usize;
        assert!(!visit_metadata(&non_canonical, |_| {
            non_canonical_checks += 1;
            false
        }));
        assert_eq!(non_canonical_checks, 0);
    }
}
