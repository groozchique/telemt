//! Pseudorandom

#![allow(deprecated)]
#![allow(dead_code)]

use crate::crypto::AesCtr;
use rand::rngs::{StdRng, SysRng};
use rand::{Rng, RngExt, SeedableRng};
use std::cell::RefCell;
use zeroize::Zeroize;

const BUFFER_SIZE: usize = 512;

/// Cryptographically secure PRNG with per-thread AES-CTR buffering.
pub struct SecureRandom {
    _private: (),
}

struct SecureRandomInner {
    rng: StdRng,
    cipher: AesCtr,
    buffer: [u8; BUFFER_SIZE],
    pos: usize,
}

impl SecureRandomInner {
    fn new() -> Self {
        let mut rng =
            StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG unavailable for SecureRandom");

        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let iv: u128 = rng.random();

        let cipher = AesCtr::new(&key, iv);

        // Zeroize local key copy — cipher already consumed it
        key.zeroize();

        Self {
            rng,
            cipher,
            buffer: [0u8; BUFFER_SIZE],
            pos: BUFFER_SIZE,
        }
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut written = 0usize;
        while written < out.len() {
            if self.pos >= BUFFER_SIZE {
                self.rng.fill_bytes(&mut self.buffer);
                self.cipher.apply(&mut self.buffer);
                self.pos = 0;
            }

            let available = BUFFER_SIZE - self.pos;
            let take = (out.len() - written).min(available);
            let start = self.pos;
            let end = start + take;
            out[written..written + take].copy_from_slice(&self.buffer[start..end]);
            self.pos = end;
            written += take;
        }
    }
}

impl Drop for SecureRandomInner {
    fn drop(&mut self) {
        self.buffer.zeroize();
    }
}

thread_local! {
    static LOCAL_RNG: RefCell<SecureRandomInner> = RefCell::new(SecureRandomInner::new());
}

#[inline]
fn with_local_rng<R>(mut f: impl FnMut(&mut SecureRandomInner) -> R) -> R {
    match LOCAL_RNG.try_with(|cell| f(&mut cell.borrow_mut())) {
        Ok(value) => value,
        Err(_) => {
            // Fallback during thread-local destruction avoids panics on teardown.
            let mut fallback = SecureRandomInner::new();
            f(&mut fallback)
        }
    }
}

impl SecureRandom {
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Fill a caller-provided buffer with random bytes.
    pub fn fill(&self, out: &mut [u8]) {
        if out.is_empty() {
            return;
        }
        with_local_rng(|inner| inner.fill(out));
    }

    /// Generate random bytes
    pub fn bytes(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill(&mut out);
        out
    }

    /// Generate random number in range [0, max)
    pub fn range(&self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        with_local_rng(|inner| inner.rng.random_range(0..max))
    }

    /// Generate random bits
    pub fn bits(&self, k: usize) -> u64 {
        if k == 0 {
            return 0;
        }

        let bytes_needed = k.div_ceil(8).min(8);
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes[..bytes_needed]);

        let mut result = u64::from_le_bytes(bytes);
        if k < 64 {
            result &= (1u64 << k) - 1;
        }

        result
    }

    /// Choose random element from slice
    pub fn choose<'a, T>(&self, slice: &'a [T]) -> Option<&'a T> {
        if slice.is_empty() {
            None
        } else {
            Some(&slice[self.range(slice.len())])
        }
    }

    /// Shuffle slice in place
    pub fn shuffle<T>(&self, slice: &mut [T]) {
        if slice.len() <= 1 {
            return;
        }
        with_local_rng(|inner| {
            for i in (1..slice.len()).rev() {
                let j = inner.rng.random_range(0..=i);
                slice.swap(i, j);
            }
        });
    }

    /// Generate random u32
    pub fn u32(&self) -> u32 {
        with_local_rng(|inner| inner.rng.random())
    }

    /// Generate random u64
    pub fn u64(&self) -> u64 {
        with_local_rng(|inner| inner.rng.random())
    }
}

impl Default for SecureRandom {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_bytes_uniqueness() {
        let rng = SecureRandom::new();
        let a = rng.bytes(32);
        let b = rng.bytes(32);
        assert_ne!(a, b);
    }

    #[test]
    fn test_bytes_length() {
        let rng = SecureRandom::new();
        assert_eq!(rng.bytes(0).len(), 0);
        assert_eq!(rng.bytes(1).len(), 1);
        assert_eq!(rng.bytes(100).len(), 100);
        assert_eq!(rng.bytes(1000).len(), 1000);
    }

    #[test]
    fn test_range() {
        let rng = SecureRandom::new();

        for _ in 0..1000 {
            let n = rng.range(10);
            assert!(n < 10);
        }

        assert_eq!(rng.range(1), 0);
        assert_eq!(rng.range(0), 0);
    }

    #[test]
    fn test_bits() {
        let rng = SecureRandom::new();

        for _ in 0..100 {
            assert!(rng.bits(1) <= 1);
        }

        for _ in 0..100 {
            assert!(rng.bits(8) <= 255);
        }
    }

    #[test]
    fn test_choose() {
        let rng = SecureRandom::new();
        let items = vec![1, 2, 3, 4, 5];

        let mut seen = HashSet::new();
        for _ in 0..1000 {
            if let Some(&item) = rng.choose(&items) {
                seen.insert(item);
            }
        }

        assert_eq!(seen.len(), 5);

        let empty: Vec<i32> = vec![];
        assert!(rng.choose(&empty).is_none());
    }

    #[test]
    fn test_shuffle() {
        let rng = SecureRandom::new();
        let original = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

        let mut shuffled = original.clone();
        rng.shuffle(&mut shuffled);

        let mut sorted = shuffled.clone();
        sorted.sort();
        assert_eq!(sorted, original);

        assert_ne!(shuffled, original);
    }

    #[test]
    fn test_multithreaded_distinct_non_zero_output() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SecureRandom>();

        let rng = std::sync::Arc::new(SecureRandom::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let rng = std::sync::Arc::clone(&rng);
            handles.push(std::thread::spawn(move || {
                let mut samples = Vec::with_capacity(16);
                for _ in 0..16 {
                    let mut buf = [0u8; 32];
                    rng.fill(&mut buf);
                    assert!(buf.iter().any(|&b| b != 0));
                    let _ = rng.u64();
                    assert!(rng.range(17) < 17);
                    samples.push(buf);
                }
                // Cross buffer refill boundary (512B).
                let mut big = [0u8; 1088];
                rng.fill(&mut big);
                assert!(big.iter().any(|&b| b != 0));
                samples
            }));
        }

        let mut all_samples = HashSet::new();
        for handle in handles {
            for sample in handle.join().unwrap() {
                assert!(all_samples.insert(sample), "duplicate 32-byte RNG sample");
            }
        }
        assert_eq!(all_samples.len(), 8 * 16);
    }
}
