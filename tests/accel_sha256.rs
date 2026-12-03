// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SHA-256 on the path this process uses (hardware with `accel` on an
//! aarch64 CPU that reports the instructions) against the portable code:
//! NIST vectors, every length to 1024, split updates, and random lengths
//! up to 1 MiB. Where both sides are the portable code the same checks
//! still run.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::Instant;

use cretula::hash::sha256::{
    Fallback, Implementation, Sha256, implementation, sha256, sha256_software,
};
use cretula::rand::SplitMix64;

const MIB: usize = 1 << 20;

fn unhex(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn fill(rng: &mut SplitMix64, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
        let word = rng.next_u64().to_le_bytes();
        chunk.copy_from_slice(&word[..chunk.len()]);
    }
}

/// `data` fed to one hasher in pieces whose lengths come from `piece`.
fn split(data: &[u8], mut piece: impl FnMut(usize) -> usize) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let mut off = 0;
    while off < data.len() {
        let take = piece(data.len() - off).clamp(1, data.len() - off);
        hasher.update(&data[off..off + take]);
        off += take;
    }
    hasher.finalize()
}

fn expected_implementation() -> Implementation {
    let forced = std::env::var("CRETULA_OFF").is_ok_and(|v| v.contains('H'));
    #[cfg(all(feature = "accel", target_arch = "aarch64"))]
    {
        if forced {
            Implementation::Software(Fallback::Forced)
        } else if std::arch::is_aarch64_feature_detected!("sha2") {
            Implementation::Hardware
        } else {
            Implementation::Software(Fallback::NotDetected)
        }
    }
    #[cfg(not(all(feature = "accel", target_arch = "aarch64")))]
    {
        let _ = forced;
        Implementation::Software(Fallback::NotBuilt)
    }
}

#[test]
fn reports_where_it_hashes() {
    let got = implementation();
    println!("sha256 implementation: {got:?}");
    assert_eq!(got, expected_implementation());
}

#[test]
fn nist_vectors_on_both_paths() {
    let msg_448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let msg_896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let million = vec![b'a'; 1_000_000];
    let cases: [(&[u8], &str); 5] = [
        (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (msg_448, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        (msg_896, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
        (&million, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
    ];
    // Lengths on both sides of the length-field boundary, against digests
    // computed outside this crate (Python hashlib).
    let padding: [(usize, &str); 3] = [
        (55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"),
        (56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"),
        (64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
    ];
    for (len, hex) in padding {
        let data = vec![b'a'; len];
        let want = unhex(hex);
        assert_eq!(sha256(&data), want, "{len} x a");
        assert_eq!(sha256_software(&data), want, "{len} x a");
        assert_eq!(split(&data, |_| 7), want, "{len} x a in pieces");
    }
    for (data, hex) in cases {
        let want = unhex(hex);
        assert_eq!(sha256(data), want, "len {}", data.len());
        assert_eq!(sha256_software(data), want, "len {}", data.len());
        assert_eq!(split(data, |_| 1000), want, "len {}", data.len());
    }
}

#[test]
fn every_length_to_1024_with_split_updates() {
    let mut rng = SplitMix64::new(0xACCE_1001);
    let mut data = vec![0u8; 1024];
    fill(&mut rng, &mut data);
    for len in 0..=1024 {
        let msg = &data[..len];
        let want = sha256_software(msg);
        assert_eq!(sha256(msg), want, "len {len}");
        for size in [1, 7, 55, 56, 63, 64, 65, 128] {
            assert_eq!(split(msg, |_| size), want, "len {len} pieces of {size}");
        }
        assert_eq!(
            split(msg, |rest| 1 + rng.next_below(rest as u64) as usize),
            want,
            "len {len} random pieces"
        );
    }
}

/// `cases` random messages of 0 to 1 MiB (half of them at most 4 KiB),
/// at random offsets of a random pool; every eighth one also in random
/// pieces. Returns the number of messages compared.
fn random_lengths(cases: usize, seed: u64) -> usize {
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    let done: usize = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || {
                    let mut rng = SplitMix64::new(seed ^ (t as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
                    let mut pool = vec![0u8; 2 * MIB];
                    fill(&mut rng, &mut pool);
                    let mut n = 0;
                    for case in (t..cases).step_by(threads) {
                        if case % 64 == 0 {
                            let at = rng.next_below((pool.len() - 4096) as u64) as usize;
                            fill(&mut rng, &mut pool[at..at + 4096]);
                        }
                        let len = if rng.next_u64() & 1 == 0 {
                            rng.next_below(MIB as u64 + 1) as usize
                        } else {
                            rng.next_below(4097) as usize
                        };
                        let off = rng.next_below(MIB as u64) as usize;
                        let msg = &pool[off..off + len];
                        let want = sha256_software(msg);
                        assert_eq!(sha256(msg), want, "case {case} len {len} offset {off}");
                        if case % 8 == 0 {
                            let got = split(msg, |rest| 1 + rng.next_below(rest.min(70_000) as u64) as usize);
                            assert_eq!(got, want, "case {case} len {len} offset {off} in pieces");
                        }
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).sum()
    });
    assert_eq!(done, cases);
    done
}

#[test]
fn random_lengths_to_1_mib_sample() {
    random_lengths(2_000, 0xACCE_2002);
}

#[test]
#[ignore = "about 26 GB hashed twice; run in release with --ignored"]
fn random_lengths_to_1_mib_100k() {
    let n = random_lengths(100_000, 0xACCE_3003);
    println!("compared {n} random messages with {:?}", implementation());
}

#[test]
#[ignore = "timing only; run in release with --ignored --nocapture"]
fn throughput() {
    let mut rng = SplitMix64::new(0xACCE_4004);
    let mut data = vec![0u8; MIB];
    fill(&mut rng, &mut data);
    println!("sha256 implementation: {:?}", implementation());
    for (len, reps) in [(32usize, 200_000u32), (64, 200_000), (200, 100_000), (MIB, 40)] {
        let msg = &data[..len];
        for (name, f) in [("path", sha256 as fn(&[u8]) -> [u8; 32]), ("software", sha256_software)] {
            for _ in 0..3 {
                black_box(f(black_box(msg)));
            }
            let t = Instant::now();
            for _ in 0..reps {
                black_box(f(black_box(msg)));
            }
            let ns = t.elapsed().as_nanos() as f64 / f64::from(reps);
            println!(
                "len {len:>7} {name:>8}: {ns:>12.1} ns/hash {:>8.1} MB/s",
                len as f64 / ns * 1000.0
            );
        }
    }
}
