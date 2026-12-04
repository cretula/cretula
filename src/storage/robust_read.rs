// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Byte-level rejection tests for the append-log superblock and `.vidx`.
//!
//! Both decoders are crate-private. The public open path is covered from
//! the integration suite. These tests only call the decoders.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;

use crate::crc32c::crc32c;
use crate::digest::Hash;
use crate::rand::SplitMix64;

use super::logfmt::{self, Index, Superblock};

const FLIPS: usize = 10_000;
const SB_LEN: usize = logfmt::SB_LEN;

fn sample_slot() -> Superblock {
    Superblock {
        txn: 0,
        log_len: logfmt::LOG_START,
        generation: 0,
        head_commit: Hash::ZERO,
        db_root: Hash::ZERO,
        store_uuid: [1; 16],
        genesis: Hash([2; 32]),
        time_ms: 0,
        head_frame: logfmt::LOG_START,
        local_hash: Hash([3; 32]),
        source: None,
    }
}

fn sample_index() -> Index {
    Index {
        store_uuid: [1; 16],
        genesis: Hash([2; 32]),
        generation: 1,
        txn: 0,
        log_len: logfmt::LOG_START,
        head_frame: logfmt::LOG_START,
        local_hash: Hash([3; 32]),
        ..Index::default()
    }
}

fn put(buf: &mut [u8], at: usize, src: &[u8]) -> bool {
    let end = at.saturating_add(src.len());
    let Some(slot) = buf.get_mut(at..end) else {
        return false;
    };
    if slot.len() != src.len() {
        return false;
    }
    slot.copy_from_slice(src);
    true
}

fn fix_slot_crc(buf: &mut [u8]) -> bool {
    let Some(body) = buf.get(..SB_LEN - 4) else {
        return false;
    };
    let crc = crc32c(body).to_le_bytes();
    put(buf, SB_LEN - 4, &crc)
}

/// `true` when the call did not panic and the predicate says the input was rejected.
fn rejected(bytes: &[u8], pred: &impl Fn(&[u8]) -> bool) -> Result<bool, ()> {
    let pred = AssertUnwindSafe(pred);
    match catch_unwind(move || pred(bytes)) {
        Ok(v) => Ok(v),
        Err(_) => Err(()),
    }
}

struct Count {
    err: usize,
    ok: usize,
    panic: usize,
}

fn tally(bytes: &[u8], pred: &impl Fn(&[u8]) -> bool, count: &mut Count) {
    match rejected(bytes, pred) {
        Ok(true) => count.err += 1,
        Ok(false) => count.ok += 1,
        Err(()) => count.panic += 1,
    }
}

fn max_varint() -> [u8; 10] {
    let mut out = [0xff; 10];
    if let Some(last) = out.get_mut(9) {
        *last = 0x01;
    }
    out
}

#[test]
fn superblock_rejects_damage() {
    let started = Instant::now();
    let raw = sample_slot().encode();
    assert_eq!(raw.len(), SB_LEN);
    let good = |b: &[u8]| matches!(Superblock::decode(b), Ok(Some(_)));
    let bad = |b: &[u8]| !good(b);
    assert!(matches!(rejected(&raw, &bad), Ok(false)));

    let mut trunc = Count { err: 0, ok: 0, panic: 0 };
    for n in 0..raw.len() {
        let Some(prefix) = raw.get(..n) else { continue };
        tally(prefix, &bad, &mut trunc);
    }
    assert_eq!(trunc.panic, 0);
    assert_eq!(trunc.ok, 0);
    assert_eq!(trunc.err, raw.len());

    let mut rng = SplitMix64::new(0x5B10_7);
    let mut flips = Count { err: 0, ok: 0, panic: 0 };
    for _ in 0..FLIPS {
        let mut buf = raw.clone();
        let at = usize::try_from(rng.next_below(buf.len() as u64)).unwrap_or(0);
        let bit = u32::try_from(rng.next_below(8)).unwrap_or(0);
        if let Some(byte) = buf.get_mut(at) {
            *byte ^= 1u8 << bit;
        }
        tally(&buf, &bad, &mut flips);
    }
    assert_eq!(flips.panic, 0);
    assert_eq!(flips.ok, 0, "a one-bit change of a checksummed slot stayed valid");
    assert_eq!(flips.err, FLIPS);

    let mut bombs = Count { err: 0, ok: 0, panic: 0 };
    let mut size = raw.clone();
    assert!(put(&mut size, 12, &u32::MAX.to_le_bytes()));
    assert!(fix_slot_crc(&mut size));
    tally(&size, &bad, &mut bombs);
    let mut minor = raw.clone();
    assert!(put(&mut minor, 10, &9u16.to_le_bytes()));
    assert!(fix_slot_crc(&mut minor));
    tally(&minor, &bad, &mut bombs);
    assert_eq!(bombs.panic, 0);
    assert_eq!(bombs.ok, 0);
    assert_eq!(bombs.err, 2);

    // A declared log length past any file is still a well-formed slot.
    // `open` is what rejects it; this decoder must not allocate that length.
    let mut huge = raw.clone();
    assert!(put(&mut huge, 24, &u64::MAX.to_le_bytes()));
    assert!(fix_slot_crc(&mut huge));
    assert!(matches!(rejected(&huge, &good), Ok(true)));

    let mut rng = SplitMix64::new(0x5B10_701);
    let mut random = Count { err: 0, ok: 0, panic: 0 };
    for n in 0..64 {
        tally(&fill(&mut rng, n), &bad, &mut random);
    }
    tally(&[0; SB_LEN], &bad, &mut random);
    tally(&[0xff; SB_LEN], &bad, &mut random);
    assert_eq!(random.panic, 0);
    assert_eq!(random.ok, 0);
    println!(
        "robust superblock ms={} trunc={} flips={} bombs={} random={}",
        started.elapsed().as_millis(),
        trunc.err,
        flips.err,
        bombs.err,
        random.err
    );
}

#[test]
fn vidx_rejects_damage() {
    let started = Instant::now();
    let ix = sample_index();
    let (raw, _) = logfmt::encode_vidx(&ix);
    let uuid = ix.store_uuid;
    let generation = ix.generation;
    let genesis = ix.genesis;
    let max_len = ix.log_len;
    let bad = |b: &[u8]| logfmt::decode_vidx(b, &uuid, generation, genesis, max_len).is_err();
    assert!(matches!(rejected(&raw, &bad), Ok(false)), "index sample did not decode");
    // Empty-index object count. The length bomb below overwrites this byte.
    assert_eq!(raw.get(176).copied(), Some(0));

    let mut trunc = Count { err: 0, ok: 0, panic: 0 };
    for n in 0..raw.len() {
        let Some(prefix) = raw.get(..n) else { continue };
        tally(prefix, &bad, &mut trunc);
    }
    assert_eq!(trunc.panic, 0);
    assert_eq!(trunc.ok, 0);
    assert_eq!(trunc.err, raw.len());

    let mut rng = SplitMix64::new(0x71D0_5EED);
    let mut flips = Count { err: 0, ok: 0, panic: 0 };
    for _ in 0..FLIPS {
        let mut buf = raw.clone();
        let at = usize::try_from(rng.next_below(buf.len() as u64)).unwrap_or(0);
        let bit = u32::try_from(rng.next_below(8)).unwrap_or(0);
        if let Some(byte) = buf.get_mut(at) {
            *byte ^= 1u8 << bit;
        }
        tally(&buf, &bad, &mut flips);
    }
    assert_eq!(flips.panic, 0);
    assert!(flips.err > 0);
    // A checksummed base rejects every one-bit change.
    assert_eq!(flips.ok, 0);

    let mut bombs = Count { err: 0, ok: 0, panic: 0 };
    let mut huge_base = raw.clone();
    assert!(put(&mut huge_base, 36, &u64::MAX.to_le_bytes()));
    tally(&huge_base, &bad, &mut bombs);

    assert!(raw.len() >= 176, "index header");
    let head = raw.get(..176).unwrap_or(&[]);
    assert_eq!(head.len(), 176);
    let mut body = head.to_vec();
    body.extend_from_slice(&max_varint());
    body.push(0);
    let base_len = u64::try_from(body.len().saturating_add(4)).unwrap_or(u64::MAX);
    assert!(put(&mut body, 36, &base_len.to_le_bytes()));
    let crc = crc32c(&body).to_le_bytes();
    body.extend_from_slice(&crc);
    tally(&body, &bad, &mut bombs);
    assert_eq!(bombs.panic, 0);
    assert_eq!(bombs.ok, 0);
    assert_eq!(bombs.err, 2);

    let mut rng = SplitMix64::new(0x71D0_5EE2);
    let mut random = Count { err: 0, ok: 0, panic: 0 };
    for n in 0..64 {
        tally(&fill(&mut rng, n), &bad, &mut random);
    }
    tally(b"CRETIDX1", &bad, &mut random);
    tally(&[0xff; 64], &bad, &mut random);
    assert_eq!(random.panic, 0);
    assert_eq!(random.ok, 0);
    println!(
        "robust vidx ms={} trunc={} flips={} bombs={} random={}",
        started.elapsed().as_millis(),
        trunc.err,
        flips.err,
        bombs.err,
        random.err
    );
}

fn fill(rng: &mut SplitMix64, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    for byte in &mut out {
        let Some(drawn) = u8::try_from(rng.next_below(256)).ok() else {
            continue;
        };
        *byte = drawn;
    }
    out
}
