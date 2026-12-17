use super::*;
use bytes::Bytes;

#[tokio::test]
async fn coalesced_tail_after_read_exact_is_preserved_on_into_inner() {
    let prefix = b"0123456789abcdef";
    let tail = b"coalesced-tail-after-mtproto";
    let mut payload = Vec::with_capacity(prefix.len() + tail.len());
    payload.extend_from_slice(prefix);
    payload.extend_from_slice(tail);

    let mut wire = vec![
        TLS_RECORD_APPLICATION,
        TLS_VERSION[0],
        TLS_VERSION[1],
        (payload.len() >> 8) as u8,
        payload.len() as u8,
    ];
    wire.extend_from_slice(&payload);

    let mut reader = FakeTlsReader::new(std::io::Cursor::new(wire));
    let got = reader.read_exact(prefix.len()).await.unwrap();
    assert_eq!(&got[..], prefix);

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert_eq!(
        pending, tail,
        "coalesced application-data tail must survive into fallback path"
    );
}

#[test]
fn yielding_pending_plaintext_is_preserved_on_into_inner() {
    let sample = b"already-decoded-buffer";
    let mut reader = FakeTlsReader::new(tokio::io::empty());
    reader.state = TlsReaderState::Yielding {
        buffer: YieldBuffer::new(Bytes::copy_from_slice(sample)),
    };

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert_eq!(pending, sample);
}

#[test]
fn streaming_and_control_states_do_not_produce_pending_plaintext() {
    for state in [
        TlsReaderState::StreamingAppData { remaining: 64 },
        TlsReaderState::SkippingControl {
            record_type: TLS_RECORD_CHANGE_CIPHER,
            remaining: 1,
        },
        TlsReaderState::SkippingControl {
            record_type: TLS_RECORD_ALERT,
            remaining: 2,
        },
    ] {
        let mut reader = FakeTlsReader::new(tokio::io::empty());
        reader.state = state;

        let (_inner, pending) = reader.into_inner_with_pending_plaintext();
        assert!(
            pending.is_empty(),
            "streaming/control states buffer no decoded plaintext inside FakeTlsReader"
        );
    }
}

#[test]
fn partial_header_state_does_not_produce_plaintext() {
    let mut header = HeaderBuffer::<TLS_HEADER_SIZE>::new();
    let unfilled = header.unfilled_mut();
    unfilled[0] = TLS_RECORD_APPLICATION;
    header.advance(1);

    let mut reader = FakeTlsReader::new(tokio::io::empty());
    reader.state = TlsReaderState::ReadingHeader { header };

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert!(
        pending.is_empty(),
        "partial header bytes are not plaintext payload"
    );
}

#[test]
fn edge_zero_length_application_fragment_remains_empty_without_panics() {
    let mut reader = FakeTlsReader::new(tokio::io::empty());
    reader.state = TlsReaderState::StreamingAppData { remaining: 0 };

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert!(pending.is_empty());

    let mut yielding = FakeTlsReader::new(tokio::io::empty());
    yielding.state = TlsReaderState::Yielding {
        buffer: YieldBuffer::new(Bytes::new()),
    };
    let (_inner, pending) = yielding.into_inner_with_pending_plaintext();
    assert!(pending.is_empty());
}

#[test]
fn adversarial_poisoned_state_never_leaks_pending_bytes() {
    let mut reader = FakeTlsReader::new(tokio::io::empty());
    reader.state = TlsReaderState::Poisoned {
        error: Some(std::io::Error::other("poisoned by adversarial input")),
    };

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert!(
        pending.is_empty(),
        "poisoned state must fail-closed for fallback payload"
    );
}

#[test]
fn stress_large_application_fragment_survives_state_extraction() {
    let mut payload = vec![0u8; 96 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }

    let mut reader = FakeTlsReader::new(tokio::io::empty());
    reader.state = TlsReaderState::Yielding {
        buffer: YieldBuffer::new(Bytes::from(payload.clone())),
    };

    let (_inner, pending) = reader.into_inner_with_pending_plaintext();
    assert_eq!(
        pending, payload,
        "large pending application plaintext must be preserved exactly"
    );
}

#[test]
fn light_fuzz_state_matrix_preserves_pending_contract() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;

    for _ in 0..4096 {
        seed ^= seed << 7;
        seed ^= seed >> 9;
        seed ^= seed << 8;

        let len = (seed & 0x1ff) as usize;
        let mut payload = vec![0u8; len];
        for (idx, b) in payload.iter_mut().enumerate() {
            *b = (seed as u8).wrapping_add(idx as u8);
        }

        let mut reader = FakeTlsReader::new(tokio::io::empty());
        let expect_payload = match seed & 0x3 {
            0 => {
                reader.state = TlsReaderState::Yielding {
                    buffer: YieldBuffer::new(Bytes::from(payload.clone())),
                };
                true
            }
            1 => {
                reader.state = TlsReaderState::StreamingAppData { remaining: len };
                false
            }
            2 => {
                reader.state = TlsReaderState::SkippingControl {
                    record_type: TLS_RECORD_ALERT,
                    remaining: 2,
                };
                false
            }
            _ => {
                reader.state = TlsReaderState::SkippingControl {
                    record_type: TLS_RECORD_CHANGE_CIPHER,
                    remaining: 1,
                };
                false
            }
        };

        let (_inner, pending) = reader.into_inner_with_pending_plaintext();
        if expect_payload {
            assert_eq!(pending, payload);
        } else {
            assert!(pending.is_empty());
        }
    }
}
