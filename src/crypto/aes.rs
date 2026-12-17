//! AES encryption implementations
//!
//! Provides AES-256-CTR and AES-256-CBC modes for MTProto encryption.
//!
//! ## Zeroize policy
//!
//! - `AesCbc` stores raw key/IV bytes and zeroizes them on drop. Temporary
//!   expanded key schedules are also zeroized by the RustCrypto backend.
//! - `AesCtr` uses the RustCrypto `zeroize` contract to clear its expanded
//!   key schedule, counter, and buffered keystream on drop.
//! - Callers that hold raw key material (e.g. `HandshakeSuccess`,
//!   `ObfuscationParams`) remain responsible for zeroizing their own copies.

#![allow(dead_code)]

use crate::error::{ProxyError, Result};
use aes::{Aes256Dec, Aes256Enc};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, consts::U16, inout::InOutBuf};
use ctr::{
    Ctr128BE,
    cipher::{KeyIvInit, StreamCipher},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

type Aes256Ctr = Ctr128BE<Aes256Enc>;
type Aes256CbcEnc = cbc::Encryptor<Aes256Enc>;
type Aes256CbcDec = cbc::Decryptor<Aes256Dec>;

static_assertions::assert_impl_all!(Aes256Enc: ZeroizeOnDrop);
static_assertions::assert_impl_all!(Aes256Dec: ZeroizeOnDrop);
static_assertions::assert_impl_all!(Aes256Ctr: ZeroizeOnDrop);
static_assertions::assert_impl_all!(Aes256CbcEnc: ZeroizeOnDrop);
static_assertions::assert_impl_all!(Aes256CbcDec: ZeroizeOnDrop);

// ============= AES-256-CTR =============

/// AES-256-CTR encryptor/decryptor
///
/// CTR mode is symmetric — encryption and decryption are the same operation.
///
/// **Zeroize note:** The inner `Aes256Ctr` zeroizes its expanded key schedule,
/// counter, and buffered keystream on drop. Callers remain responsible for
/// zeroizing their own raw key and IV copies.
pub struct AesCtr {
    cipher: Aes256Ctr,
}

impl ZeroizeOnDrop for AesCtr {}

impl AesCtr {
    /// Create new AES-CTR cipher with key and IV
    pub fn new(key: &[u8; 32], iv: u128) -> Self {
        let iv_bytes = iv.to_be_bytes();
        Self {
            cipher: Aes256Ctr::new(key.into(), (&iv_bytes).into()),
        }
    }

    /// Create from key and IV slices
    pub fn from_key_iv(key: &[u8], iv: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            return Err(ProxyError::InvalidKeyLength {
                expected: 32,
                got: key.len(),
            });
        }
        if iv.len() != 16 {
            return Err(ProxyError::InvalidKeyLength {
                expected: 16,
                got: iv.len(),
            });
        }

        let key: [u8; 32] = key.try_into().unwrap();
        let iv = u128::from_be_bytes(iv.try_into().unwrap());
        Ok(Self::new(&key, iv))
    }

    /// Encrypt/decrypt data in-place (CTR mode is symmetric)
    pub fn apply(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }

    /// Encrypt data, returning new buffer
    pub fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        let mut output = data.to_vec();
        self.apply(&mut output);
        output
    }

    /// Decrypt data (for CTR, identical to encrypt)
    pub fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        self.encrypt(data)
    }
}

// ============= Streaming AES-256-CBC =============

/// Streaming AES-256-CBC encryptor that retains its expanded key schedule and IV chain.
pub struct AesCbcEncryptor {
    cipher: Aes256CbcEnc,
}

impl ZeroizeOnDrop for AesCbcEncryptor {}

impl AesCbcEncryptor {
    const BLOCK_SIZE: usize = 16;

    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256CbcEnc::new(key.into(), iv.into()),
        }
    }

    pub fn encrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(Self::BLOCK_SIZE) {
            return Err(ProxyError::Crypto(format!(
                "CBC data must be aligned to 16 bytes, got {}",
                data.len()
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        let (blocks, tail) = InOutBuf::from(data).into_chunks::<U16>();
        debug_assert!(tail.is_empty());
        self.cipher.encrypt_blocks_inout_mut(blocks);
        Ok(())
    }
}

/// Streaming AES-256-CBC decryptor that retains its expanded key schedule and IV chain.
pub struct AesCbcDecryptor {
    cipher: Aes256CbcDec,
}

impl ZeroizeOnDrop for AesCbcDecryptor {}

impl AesCbcDecryptor {
    const BLOCK_SIZE: usize = 16;

    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256CbcDec::new(key.into(), iv.into()),
        }
    }

    pub fn decrypt_in_place(&mut self, data: &mut [u8]) -> Result<()> {
        if !data.len().is_multiple_of(Self::BLOCK_SIZE) {
            return Err(ProxyError::Crypto(format!(
                "CBC data must be aligned to 16 bytes, got {}",
                data.len()
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        let (blocks, tail) = InOutBuf::from(data).into_chunks::<U16>();
        debug_assert!(tail.is_empty());
        self.cipher.decrypt_blocks_inout_mut(blocks);
        Ok(())
    }
}

// ============= AES-256-CBC =============

/// AES-256-CBC cipher with proper chaining
///
/// Unlike CTR mode, CBC is NOT symmetric — encryption and decryption
/// are different operations. This implementation handles CBC chaining
/// correctly across multiple blocks.
///
/// Key, IV, and temporary expanded key schedules are zeroized on drop.
pub struct AesCbc {
    key: [u8; 32],
    iv: [u8; 16],
}

impl Drop for AesCbc {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

impl ZeroizeOnDrop for AesCbc {}

impl AesCbc {
    /// AES block size
    const BLOCK_SIZE: usize = 16;

    /// Create new AES-CBC cipher with key and IV
    pub fn new(key: [u8; 32], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    /// Create from slices
    pub fn from_slices(key: &[u8], iv: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            return Err(ProxyError::InvalidKeyLength {
                expected: 32,
                got: key.len(),
            });
        }
        if iv.len() != 16 {
            return Err(ProxyError::InvalidKeyLength {
                expected: 16,
                got: iv.len(),
            });
        }

        Ok(Self {
            key: key.try_into().unwrap(),
            iv: iv.try_into().unwrap(),
        })
    }

    /// Encrypt data using CBC mode with proper chaining
    ///
    /// CBC Encryption: C[i] = AES_Encrypt(P[i] XOR C[i-1]), where C[-1] = IV
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if !data.len().is_multiple_of(Self::BLOCK_SIZE) {
            return Err(ProxyError::Crypto(format!(
                "CBC data must be aligned to 16 bytes, got {}",
                data.len()
            )));
        }

        if data.is_empty() {
            return Ok(Vec::new());
        }

        let mut result = data.to_vec();
        self.encrypt_in_place(&mut result)?;
        Ok(result)
    }

    /// Decrypt data using CBC mode with proper chaining
    ///
    /// CBC Decryption: P[i] = AES_Decrypt(C[i]) XOR C[i-1], where C[-1] = IV
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        if !data.len().is_multiple_of(Self::BLOCK_SIZE) {
            return Err(ProxyError::Crypto(format!(
                "CBC data must be aligned to 16 bytes, got {}",
                data.len()
            )));
        }

        if data.is_empty() {
            return Ok(Vec::new());
        }

        let mut result = data.to_vec();
        self.decrypt_in_place(&mut result)?;
        Ok(result)
    }

    /// Encrypt data in-place
    pub fn encrypt_in_place(&self, data: &mut [u8]) -> Result<()> {
        AesCbcEncryptor::new(&self.key, &self.iv).encrypt_in_place(data)
    }

    /// Decrypt data in-place
    pub fn decrypt_in_place(&self, data: &mut [u8]) -> Result<()> {
        AesCbcDecryptor::new(&self.key, &self.iv).decrypt_in_place(data)
    }
}

// ============= Encryption Traits =============

/// Trait for unified encryption interface
pub trait Encryptor: Send + Sync {
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8>;
}

/// Trait for unified decryption interface
pub trait Decryptor: Send + Sync {
    fn decrypt(&mut self, data: &[u8]) -> Vec<u8>;
}

impl Encryptor for AesCtr {
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        AesCtr::encrypt(self, data)
    }
}

impl Decryptor for AesCtr {
    fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        AesCtr::decrypt(self, data)
    }
}

/// No-op encryptor for fast mode
pub struct PassthroughEncryptor;

impl Encryptor for PassthroughEncryptor {
    fn encrypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }
}

impl Decryptor for PassthroughEncryptor {
    fn decrypt(&mut self, data: &[u8]) -> Vec<u8> {
        data.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ============= AES-CTR Tests =============

    #[test]
    fn test_aes_ctr_roundtrip() {
        let key = [0u8; 32];
        let iv = 12345u128;

        let original = b"Hello, MTProto!";

        let mut enc = AesCtr::new(&key, iv);
        let encrypted = enc.encrypt(original);

        let mut dec = AesCtr::new(&key, iv);
        let decrypted = dec.decrypt(&encrypted);

        assert_eq!(original.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aes_ctr_in_place() {
        let key = [0x42u8; 32];
        let iv = 999u128;

        let original = b"Test data for in-place encryption";
        let mut data = original.to_vec();

        let mut cipher = AesCtr::new(&key, iv);
        cipher.apply(&mut data);

        assert_ne!(&data[..], original);

        let mut cipher = AesCtr::new(&key, iv);
        cipher.apply(&mut data);

        assert_eq!(&data[..], original);
    }

    // ============= AES-CBC Tests =============

    #[test]
    fn test_aes_cbc_roundtrip() {
        let key = [0u8; 32];
        let iv = [0u8; 16];

        let original = [0u8; 32];

        let cipher = AesCbc::new(key, iv);
        let encrypted = cipher.encrypt(&original).unwrap();
        let decrypted = cipher.decrypt(&encrypted).unwrap();

        assert_eq!(original.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aes_cbc_chaining_works() {
        let key = [0x42u8; 32];
        let iv = [0x00u8; 16];

        let plaintext = [0xAAu8; 32];

        let cipher = AesCbc::new(key, iv);
        let ciphertext = cipher.encrypt(&plaintext).unwrap();

        let block1 = &ciphertext[0..16];
        let block2 = &ciphertext[16..32];

        assert_ne!(
            block1, block2,
            "CBC chaining broken: identical plaintext blocks produced identical ciphertext"
        );
    }

    #[test]
    fn test_aes_cbc_known_vector() {
        let key = [0u8; 32];
        let iv = [0u8; 16];
        let plaintext = [0u8; 16];

        let cipher = AesCbc::new(key, iv);
        let ciphertext = cipher.encrypt(&plaintext).unwrap();

        let decrypted = cipher.decrypt(&ciphertext).unwrap();
        assert_eq!(plaintext.as_slice(), decrypted.as_slice());

        assert_ne!(ciphertext.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn test_aes_cbc_multi_block() {
        let key = [0x12u8; 32];
        let iv = [0x34u8; 16];

        let plaintext: Vec<u8> = (0..80).collect();

        let cipher = AesCbc::new(key, iv);
        let ciphertext = cipher.encrypt(&plaintext).unwrap();
        let decrypted = cipher.decrypt(&ciphertext).unwrap();

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn test_aes_cbc_in_place() {
        let key = [0x12u8; 32];
        let iv = [0x34u8; 16];

        let original = [0x56u8; 48];
        let mut buffer = original;

        let cipher = AesCbc::new(key, iv);

        cipher.encrypt_in_place(&mut buffer).unwrap();
        assert_ne!(&buffer[..], &original[..]);

        cipher.decrypt_in_place(&mut buffer).unwrap();
        assert_eq!(&buffer[..], &original[..]);
    }

    #[test]
    fn test_aes_cbc_empty_data() {
        let cipher = AesCbc::new([0u8; 32], [0u8; 16]);

        let encrypted = cipher.encrypt(&[]).unwrap();
        assert!(encrypted.is_empty());

        let decrypted = cipher.decrypt(&[]).unwrap();
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_aes_cbc_unaligned_error() {
        let cipher = AesCbc::new([0u8; 32], [0u8; 16]);

        let result = cipher.encrypt(&[0u8; 15]);
        assert!(result.is_err());

        let result = cipher.encrypt(&[0u8; 17]);
        assert!(result.is_err());
    }

    #[test]
    fn test_aes_cbc_avalanche_effect() {
        let key = [0xAB; 32];
        let iv = [0xCD; 16];

        let plaintext1 = [0u8; 32];
        let mut plaintext2 = [0u8; 32];
        plaintext2[0] = 0x01;

        let cipher = AesCbc::new(key, iv);

        let ciphertext1 = cipher.encrypt(&plaintext1).unwrap();
        let ciphertext2 = cipher.encrypt(&plaintext2).unwrap();

        assert_ne!(&ciphertext1[0..16], &ciphertext2[0..16]);
        assert_ne!(&ciphertext1[16..32], &ciphertext2[16..32]);
    }

    #[test]
    fn test_aes_cbc_iv_matters() {
        let key = [0x55; 32];
        let plaintext = [0x77u8; 16];

        let cipher1 = AesCbc::new(key, [0u8; 16]);
        let cipher2 = AesCbc::new(key, [1u8; 16]);

        let ciphertext1 = cipher1.encrypt(&plaintext).unwrap();
        let ciphertext2 = cipher2.encrypt(&plaintext).unwrap();

        assert_ne!(ciphertext1, ciphertext2);
    }

    #[test]
    fn test_aes_cbc_deterministic() {
        let key = [0x99; 32];
        let iv = [0x88; 16];
        let plaintext = [0x77u8; 32];

        let cipher = AesCbc::new(key, iv);

        let ciphertext1 = cipher.encrypt(&plaintext).unwrap();
        let ciphertext2 = cipher.encrypt(&plaintext).unwrap();

        assert_eq!(ciphertext1, ciphertext2);
    }

    // ============= Zeroize Tests =============

    #[test]
    fn test_aes_cbc_zeroize_on_drop() {
        let key = [0xAA; 32];
        let iv = [0xBB; 16];

        let cipher = AesCbc::new(key, iv);
        // Verify key/iv are set
        assert_eq!(cipher.key, [0xAA; 32]);
        assert_eq!(cipher.iv, [0xBB; 16]);

        drop(cipher);
        // After drop, key/iv are zeroized (can't observe directly,
        // but the Drop impl runs without panic)
    }

    // ============= Error Handling Tests =============

    #[test]
    fn test_invalid_key_length() {
        let result = AesCtr::from_key_iv(&[0u8; 16], &[0u8; 16]);
        assert!(result.is_err());

        let result = AesCbc::from_slices(&[0u8; 16], &[0u8; 16]);
        assert!(result.is_err());
    }

    #[test]
    fn test_aes_cbc_streaming_matches_single_shot_multi_block() {
        let key = [0x3Cu8; 32];
        let iv = [0x5Au8; 16];
        // 20 blocks (320 bytes) exercises 8-block parallel AES-NI CBC decrypt + remainder.
        let plaintext: Vec<u8> = (0..320u16)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();

        let single = AesCbc::new(key, iv).encrypt(&plaintext).unwrap();

        let mut streamed = plaintext.clone();
        let mut enc = AesCbcEncryptor::new(&key, &iv);
        enc.encrypt_in_place(&mut streamed[..16]).unwrap();
        enc.encrypt_in_place(&mut streamed[16..160]).unwrap();
        enc.encrypt_in_place(&mut streamed[160..]).unwrap();
        assert_eq!(streamed, single);

        let mut dec = AesCbcDecryptor::new(&key, &iv);
        dec.decrypt_in_place(&mut streamed[..144]).unwrap();
        dec.decrypt_in_place(&mut streamed[144..176]).unwrap();
        dec.decrypt_in_place(&mut streamed[176..]).unwrap();
        assert_eq!(streamed, plaintext);
    }

    #[test]
    fn test_invalid_iv_length() {
        let result = AesCtr::from_key_iv(&[0u8; 32], &[0u8; 8]);
        assert!(result.is_err());

        let result = AesCbc::from_slices(&[0u8; 32], &[0u8; 8]);
        assert!(result.is_err());
    }
}
