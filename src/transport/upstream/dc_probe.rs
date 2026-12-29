//! L7 MTProto DC liveness probe (`req_pq_multi` -> `resPQ` over obfuscated2 + Intermediate).

use std::time::{SystemTime, UNIX_EPOCH};

use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProxyError, Result};
use crate::protocol::constants::{DC_IDX_POS, HANDSHAKE_LEN, PROTO_TAG_POS, ProtoTag};
use crate::protocol::obfuscation::is_valid_nonce;
use crate::proxy::handshake::encrypt_tg_nonce_with_ciphers;

const REQ_PQ_MULTI_CONSTRUCTOR: u32 = 0xbe7e_8ef1;
const RES_PQ_CONSTRUCTOR: u32 = 0x0516_2463;
const REQ_FRAME_LEN: usize = 44;
const MIN_RES_PQ_FRAME_LEN: usize = 40;
const MAX_RES_PQ_FRAME_LEN: usize = 4096;

/// Perform a 1-RTT L7 MTProto probe (`req_pq_multi` -> `resPQ`) over an already-connected stream.
pub(super) async fn probe_dc_l7<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    dc_idx: i16,
) -> Result<()> {
    let (mut nonce, client_nonce) = {
        let mut rng = rand::rng();
        let mut nonce = [0u8; HANDSHAKE_LEN];
        loop {
            rng.fill_bytes(&mut nonce);
            if is_valid_nonce(&nonce) {
                break;
            }
        }
        let mut client_nonce = [0u8; 16];
        rng.fill_bytes(&mut client_nonce);
        (nonce, client_nonce)
    };

    nonce[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&ProtoTag::Intermediate.to_bytes());
    let target_dc = if dc_idx == 0 { 2i16 } else { dc_idx };
    nonce[DC_IDX_POS..DC_IDX_POS + 2].copy_from_slice(&target_dc.to_le_bytes());

    let (encrypted_nonce, mut encryptor, mut decryptor) = encrypt_tg_nonce_with_ciphers(&nonce);

    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let msg_id = (unix_secs << 32) & !3u64;

    let mut frame = [0u8; REQ_FRAME_LEN];
    frame[0..4].copy_from_slice(&40u32.to_le_bytes());
    // frame[4..12] is auth_key_id = 0
    frame[12..20].copy_from_slice(&msg_id.to_le_bytes());
    frame[20..24].copy_from_slice(&20u32.to_le_bytes());
    frame[24..28].copy_from_slice(&REQ_PQ_MULTI_CONSTRUCTOR.to_le_bytes());
    frame[28..44].copy_from_slice(&client_nonce);

    encryptor.apply(&mut frame);

    let mut out = [0u8; HANDSHAKE_LEN + REQ_FRAME_LEN];
    out[..HANDSHAKE_LEN].copy_from_slice(&encrypted_nonce);
    out[HANDSHAKE_LEN..].copy_from_slice(&frame);

    stream.write_all(&out).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    decryptor.apply(&mut len_buf);
    let frame_len = u32::from_le_bytes(len_buf) as usize;

    if frame_len == 4 {
        let mut err_buf = [0u8; 4];
        stream.read_exact(&mut err_buf).await?;
        decryptor.apply(&mut err_buf);
        let code = i32::from_le_bytes(err_buf);
        return Err(ProxyError::InvalidHandshake(format!(
            "dcprobe: DC returned MTProto transport error {code}"
        )));
    }

    if !(MIN_RES_PQ_FRAME_LEN..=MAX_RES_PQ_FRAME_LEN).contains(&frame_len) {
        return Err(ProxyError::InvalidHandshake(format!(
            "dcprobe: invalid Intermediate response length {frame_len}"
        )));
    }

    let mut plain = vec![0u8; frame_len];
    stream.read_exact(&mut plain).await?;
    decryptor.apply(&mut plain);

    let auth_key_id = u64::from_le_bytes(plain[0..8].try_into().unwrap());
    if auth_key_id != 0 {
        return Err(ProxyError::InvalidHandshake(format!(
            "dcprobe: unexpected non-zero auth_key_id {auth_key_id:#x}"
        )));
    }

    let msg_len = u32::from_le_bytes(plain[16..20].try_into().unwrap()) as usize;
    if msg_len < 20 || 20 + msg_len > plain.len() {
        return Err(ProxyError::InvalidHandshake(format!(
            "dcprobe: invalid MTProto message length {msg_len} in {frame_len}-byte frame"
        )));
    }

    let constructor = u32::from_le_bytes(plain[20..24].try_into().unwrap());
    if constructor != RES_PQ_CONSTRUCTOR {
        return Err(ProxyError::InvalidHandshake(format!(
            "dcprobe: expected resPQ ({RES_PQ_CONSTRUCTOR:#010x}), got {constructor:#010x}"
        )));
    }

    if plain[24..40] != client_nonce {
        return Err(ProxyError::InvalidHandshake(
            "dcprobe: resPQ nonce mismatch".to_string(),
        ));
    }

    Ok(())
}
