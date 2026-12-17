use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

#[allow(unused_imports)]
#[path = "../src/crypto/aes.rs"]
mod aes_impl;
#[allow(unused_imports)]
#[path = "../src/error.rs"]
mod error;

use aes_impl::{AesCbcDecryptor, AesCbcEncryptor, AesCtr};

fn bench_aes_ctr(c: &mut Criterion) {
    c.bench_function("aes_ctr_encrypt_64kb", |b| {
        let data = vec![0u8; 65536];
        b.iter(|| {
            let mut enc = AesCtr::new(&[0u8; 32], 0);
            black_box(enc.encrypt(black_box(data.as_slice())))
        })
    });
}

fn bench_aes_cbc(c: &mut Criterion) {
    c.bench_function("aes_cbc_encrypt_64kb", |b| {
        let mut enc = AesCbcEncryptor::new(&[0u8; 32], &[0u8; 16]);
        let mut data = vec![0u8; 65536];
        b.iter(|| {
            enc.encrypt_in_place(black_box(data.as_mut_slice()))
                .unwrap();
        })
    });
    c.bench_function("aes_cbc_decrypt_64kb", |b| {
        let mut dec = AesCbcDecryptor::new(&[0u8; 32], &[0u8; 16]);
        let mut data = vec![0u8; 65536];
        b.iter(|| {
            dec.decrypt_in_place(black_box(data.as_mut_slice()))
                .unwrap();
        })
    });
}

criterion_group!(benches, bench_aes_ctr, bench_aes_cbc);
criterion_main!(benches);
