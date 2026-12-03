// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Throughput of SHA-256, SHA-512, and CRC-32C on 64 MiB.
//!
//! Each line is one algorithm. The rate is decimal megabytes per second
//! (`10^6` bytes / second). The first pass warms the caches; the printed
//! number is the second pass.

use std::hint::black_box;
use std::time::Instant;

use cretula::crc32c::crc32c;
use cretula::hash::sha256::sha256;
use cretula::hash::sha512::sha512;

fn prefix(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    let n = bytes.len().min(8);
    buf[..n].copy_from_slice(&bytes[..n]);
    u64::from_le_bytes(buf)
}

fn report(name: &str, data: &[u8], mut f: impl FnMut(&[u8]) -> u64) {
    black_box(f(black_box(data)));
    let start = Instant::now();
    let out = f(black_box(data));
    let elapsed = start.elapsed();
    black_box(out);
    let mb_s = (data.len() as f64) / elapsed.as_secs_f64() / 1_000_000.0;
    println!("{name} {mb_s:.1} MB/s");
}

fn main() {
    const BYTES: usize = 64 * 1024 * 1024;
    let data = vec![0xA5u8; BYTES];
    report("SHA-256", &data, |block| {
        let digest = sha256(block);
        prefix(&digest)
    });
    report("SHA-512", &data, |block| {
        let digest = sha512(block);
        prefix(&digest)
    });
    report("CRC-32C", &data, |block| u64::from(crc32c(block)));
}
