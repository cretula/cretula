// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `os_nonce` cuts nonces from one large read of the operating
//! system's random source. Every slice is handed out once, slices never
//! overlap, each read takes the next bytes of the source, and a source
//! that fails or runs short is an error with nothing stale handed out.

#[cfg(unix)]
use std::collections::BTreeSet;

#[cfg(unix)]
use cretula::record;
use cretula::record::{NONCE_LEN, NoncePool};

fn temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("n79d-nonce-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let p = dir.join("source");
    std::fs::write(&p, bytes).expect("write");
    p
}

/// Block `i` of the test source: 16 bytes no other block shares.
fn block(i: usize) -> [u8; NONCE_LEN] {
    let mut b = [0u8; NONCE_LEN];
    for (j, x) in b.iter_mut().enumerate() {
        *x = (i * 31 + j * 7 + 1) as u8;
    }
    b[0] = i as u8;
    b
}

#[test]
fn slices_are_the_source_in_order_once_each() {
    let src: Vec<u8> = (0..12).flat_map(block).collect();
    let p = temp("order", &src);
    // Four nonces per read: three reads cover the source exactly.
    let mut pool = NoncePool::new(&p, 4);
    for i in 0..12 {
        assert_eq!(pool.fresh().expect("nonce"), block(i), "nonce {i} is source block {i}");
    }
    // The source is used up: an error, again and again, never a repeat.
    assert!(pool.fresh().is_err(), "a used-up source is an error");
    assert!(pool.fresh().is_err(), "and stays one");
    let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
}

#[test]
fn a_short_or_missing_source_is_an_error() {
    let p = temp("short", &[7u8; 40]);
    let mut pool = NoncePool::new(&p, 4);
    assert!(pool.fresh().is_err(), "40 bytes cannot fill a read of 64");
    let missing = p.with_file_name("missing");
    assert!(NoncePool::new(&missing, 4).fresh().is_err());
    // One nonce per read works on the same 40 bytes: two nonces, then an
    // error.
    let mut one = NoncePool::new(&p, 1);
    assert_eq!(one.fresh().expect("first"), [7u8; NONCE_LEN]);
    assert_eq!(one.fresh().expect("second"), [7u8; NONCE_LEN]);
    assert!(one.fresh().is_err());
    let _ = std::fs::remove_dir_all(p.parent().expect("dir"));
}

#[cfg(unix)]
#[test]
fn os_nonces_never_repeat_across_reads() {
    let n = 3 * record::OS_POOL_NONCES + 5;
    let mut seen = BTreeSet::new();
    for _ in 0..n {
        let x = record::os_nonce().expect("os nonce");
        assert_ne!(x, [0u8; NONCE_LEN]);
        assert!(seen.insert(x), "a nonce came twice");
    }
    // Halves do not repeat either: slices do not overlap.
    let halves: BTreeSet<[u8; 8]> = seen.iter().flat_map(|x| [x[..8].try_into().expect("8"), x[8..].try_into().expect("8")]).collect();
    assert_eq!(halves.len(), 2 * n);
}

#[cfg(unix)]
#[test]
#[ignore = "speed benchmark: run in release with --ignored --nocapture"]
fn bench_os_nonce_one_step() {
    // Representative single-step field count (1,615).
    let mut v = Vec::new();
    for _ in 0..10 {
        let t = std::time::Instant::now();
        for _ in 0..1615 {
            std::hint::black_box(record::os_nonce().expect("nonce"));
        }
        v.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    v.sort_by(f64::total_cmp);
    println!("BENCH os_nonce x1615: min={:.3}ms median={:.3}ms max={:.3}ms", v[0], v[v.len() / 2], v[v.len() - 1]);
}
