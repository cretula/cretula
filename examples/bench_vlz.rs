// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! VLZ compress and decompress throughput.
//!
//! With no arguments, prints decimal megabytes per second (`10^6`
//! uncompressed bytes / second) for three 32 MiB buffers. The first call
//! warms the caches; the printed number is the second call.
//!
//! With file arguments, prints `raw` and `vlz` byte counts for each file
//! after a round trip. That mode reports compressed sizes.

use std::hint::black_box;
use std::time::Instant;

use cretula::rand::SplitMix64;
use cretula::vlz;

const BYTES: usize = 32 * 1024 * 1024;

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn mb_per_s(bytes: usize, started: Instant) -> f64 {
    let seconds = started.elapsed().as_secs_f64().max(1e-9);
    (bytes as f64) / seconds / 1_000_000.0
}

fn time_pair(label: &str, data: &[u8]) {
    let packed = vlz::compress(black_box(data));
    let back = match vlz::decompress(&packed, data.len()) {
        Ok(out) if out == data => out,
        Ok(_) => die("round trip length or bytes mismatch"),
        Err(_) => die("round trip failed"),
    };
    black_box(&back);

    black_box(vlz::compress(black_box(data)));
    let compress_at = Instant::now();
    let timed = vlz::compress(black_box(data));
    let compress_mb = mb_per_s(data.len(), compress_at);
    if timed != packed {
        die("compress was not deterministic");
    }

    match vlz::decompress(black_box(&packed), data.len()) {
        Ok(warm) => {
            black_box(warm.len());
        }
        Err(_) => die("warmup decompress failed"),
    }
    let decompress_at = Instant::now();
    let out = match vlz::decompress(black_box(&packed), data.len()) {
        Ok(bytes) => bytes,
        Err(_) => die("timed decompress failed"),
    };
    let decompress_mb = mb_per_s(data.len(), decompress_at);
    if out != data {
        die("timed decompress mismatch");
    }

    println!("VLZ-compress {label} {compress_mb:.1} MB/s");
    println!("VLZ-decompress {label} {decompress_mb:.1} MB/s");
}

fn fill_random(dst: &mut [u8], seed: u64) {
    let mut rng = SplitMix64::new(seed);
    let mut i = 0;
    while i + 8 <= dst.len() {
        dst[i..i + 8].copy_from_slice(&rng.next_u64().to_le_bytes());
        i += 8;
    }
    if i < dst.len() {
        let rest = rng.next_u64().to_le_bytes();
        let n = dst.len() - i;
        dst[i..].copy_from_slice(&rest[..n]);
    }
}

fn fill_json_like(dst: &mut [u8]) {
    const PIECE: &[u8] =
        b"{\"code\":\"tw\",\"hello\":\"\xe4\xbd\xa0\xe5\xa5\xbd\",\"scam\":\"prize\",\"note\":\"please call back later\"}\n";
    let mut i = 0;
    while i < dst.len() {
        let n = PIECE.len().min(dst.len() - i);
        dst[i..i + n].copy_from_slice(&PIECE[..n]);
        i += n;
    }
    let mut k = 0;
    while k < dst.len() {
        dst[k] ^= (k & 0xFF) as u8;
        k += 128;
    }
}

fn measure_file(path: &str) {
    let data = std::fs::read(path).unwrap_or_else(|_| die("read failed"));
    let packed = vlz::compress(&data);
    match vlz::decompress(&packed, data.len()) {
        Ok(out) if out == data => {}
        Ok(_) => die("file round trip mismatch"),
        Err(_) => die("file round trip failed"),
    }
    println!("raw\t{}\tvlz\t{}\t{path}", data.len(), packed.len());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        for path in &args {
            measure_file(path);
        }
        return;
    }

    let mut json_like = vec![0u8; BYTES];
    fill_json_like(&mut json_like);
    time_pair("json-like", &json_like);

    let zeros = vec![0u8; BYTES];
    time_pair("zeros", &zeros);

    let mut random = vec![0u8; BYTES];
    fill_random(&mut random, 0xBEEF);
    time_pair("random", &random);
}
