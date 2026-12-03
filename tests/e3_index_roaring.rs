// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Roaring bitmaps against `BTreeSet`, the portable examples, and bad bytes.
//!
//! Fixed seed `0xE3_0002`. Decode of random bytes must return, not panic.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;

use cretula::index::{live_rows, Bitmap, ContainerKind, MAX_SEGMENT_ROWS};
use cretula::rand::SplitMix64;
use cretula::Error;

const SPEC: &[u8] = &[
    0x3b, 0x30, 0x01, 0x00, 0x02, 0x00, 0x00, 0x02, 0x00, 0x02, 0x00, 0x63, 0x00, 0x05, 0x00, 0x0a,
    0x00, 0xe8, 0x03, 0x01, 0x00, 0x00, 0x00, 0x63, 0x00,
];

const ONE_TWO_THREE: &[u8] = &[
    0x3a, 0x30, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x02, 0x00, 0x03, 0x00,
];

fn assert_corrupt(err: Error, what: &str) {
    match err {
        Error::Corrupt { what: got, .. } => assert_eq!(got, what, "{err}"),
        other => panic!("expected corrupt {what}, got {other}"),
    }
}

fn assert_limit(err: Error, what: &str) {
    match err {
        Error::Limit { what: got, .. } => assert_eq!(got, what),
        other => panic!("expected limit {what}, got {other}"),
    }
}

fn as_set(bm: &Bitmap) -> BTreeSet<u32> {
    bm.iter().collect()
}

fn from_set(set: &BTreeSet<u32>) -> Bitmap {
    Bitmap::from_values(set.iter().copied())
}

fn check_ops(a: &BTreeSet<u32>, b: &BTreeSet<u32>) {
    let ba = from_set(a);
    let bb = from_set(b);
    let inter: BTreeSet<u32> = a.intersection(b).copied().collect();
    let union: BTreeSet<u32> = a.union(b).copied().collect();
    let diff: BTreeSet<u32> = a.difference(b).copied().collect();
    assert_eq!(as_set(&ba.and(&bb)), inter);
    assert_eq!(as_set(&ba.or(&bb)), union);
    assert_eq!(as_set(&ba.andnot(&bb)), diff);
    assert_eq!(ba.and_cardinality(&bb), inter.len() as u64);
    assert_eq!(bb.and_cardinality(&ba), inter.len() as u64);
    assert_eq!(ba.and(&bb).encode(), from_set(&inter).encode());
    assert_eq!(ba.or(&bb).encode(), from_set(&union).encode());
    assert_eq!(ba.andnot(&bb).encode(), from_set(&diff).encode());
    assert_eq!(ba.cardinality(), a.len() as u64);
    assert_eq!(ba.or(&bb).cardinality(), union.len() as u64);
    let values: Vec<u32> = a.iter().copied().collect();
    for (rank, value) in values.iter().enumerate() {
        assert_eq!(ba.select(rank as u64), Some(*value));
    }
    assert_eq!(ba.select(values.len() as u64), None);
    if let Some(&mid) = values.get(values.len() / 2) {
        let got: Vec<u32> = ba.iter_from(mid).collect();
        let expect: Vec<u32> = values.iter().copied().filter(|v| *v >= mid).collect();
        assert_eq!(got, expect);
        if mid > 0 {
            let got: Vec<u32> = ba.iter_from(mid - 1).collect();
            let expect: Vec<u32> = values.iter().copied().filter(|v| *v >= mid - 1).collect();
            assert_eq!(got, expect);
        }
    }
    let bytes = ba.encode();
    let back = Bitmap::decode(&bytes).unwrap();
    assert_eq!(as_set(&back), *a);
    assert_eq!(back.encode(), bytes);
}

fn draw(rng: &mut SplitMix64, mode: u64) -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    match mode % 3 {
        0 => {
            let n = rng.next_below(500);
            for _ in 0..n {
                set.insert(rng.next_below(300_000) as u32);
            }
        }
        1 => {
            let start = rng.next_below(80_000) as u32;
            let len = rng.next_below(9_000) as u32;
            for v in start..start.saturating_add(len) {
                set.insert(v);
            }
        }
        _ => {
            let mut v = rng.next_below(4_000) as u32;
            let n = rng.next_below(8_000);
            for _ in 0..n {
                set.insert(v);
                v = v.saturating_add(2);
                if v > 180_000 {
                    break;
                }
            }
        }
    }
    set
}

fn evens(n: u32) -> Bitmap {
    Bitmap::from_values((0..n).filter(|v| v % 2 == 0))
}

fn kind_of(bm: &Bitmap, key: u16) -> ContainerKind {
    bm.containers()
        .into_iter()
        .find(|c| c.key == key)
        .expect("container")
        .kind
}

#[test]
fn prop_matches_btreeset() {
    let mut rng = SplitMix64::new(0xE3_0002);
    for i in 0..24 {
        let a = draw(&mut rng, i);
        let b = draw(&mut rng, i + 1);
        check_ops(&a, &b);
    }
}

/// Results of set operations go through the bitset canonicalization: a
/// container over 4096 values is runs while 2 + 4 × runs < 8192 bytes,
/// else a bitset; the same set built from sorted values encodes the same.
#[test]
fn operation_results_are_canonical_at_the_run_limit() {
    let full = Bitmap::from_range(0, 1 << 17).unwrap();
    for (runs, kind) in [(2047u32, ContainerKind::Run), (2048, ContainerKind::Bitmap)] {
        let set: BTreeSet<u32> = (0..runs).flat_map(|r| [5 * r, 5 * r + 1, 5 * r + 2]).collect();
        let bm = from_set(&set);
        for got in [bm.and(&full), bm.or(&bm), full.and(&bm), bm.andnot(&Bitmap::from_values([1u32 << 20]))] {
            assert_eq!(got.encode(), bm.encode(), "{runs} runs");
            assert_eq!(kind_of(&got, 0), kind, "{runs} runs");
        }
        assert_eq!(bm.and_cardinality(&full), set.len() as u64);
    }
    let mut rng = SplitMix64::new(0xE3_0003);
    for _ in 0..4 {
        let a: BTreeSet<u32> = (0..70_000u32).filter(|_| rng.next_below(3) != 0).collect();
        let b: BTreeSet<u32> = (0..70_000u32).filter(|_| rng.next_below(64) != 0).collect();
        check_ops(&a, &b);
    }
}

#[test]
fn portable_examples() {
    let spec = Bitmap::decode(SPEC).unwrap();
    let mut expect = BTreeSet::from([5, 10, 1000]);
    for v in 131_072..131_172 {
        expect.insert(v);
    }
    assert_eq!(as_set(&spec), expect);
    assert_eq!(spec.cardinality(), expect.len() as u64);
    assert_eq!(kind_of(&spec, 0), ContainerKind::Array);
    assert_eq!(kind_of(&spec, 2), ContainerKind::Run);
    assert_eq!(spec.encode(), Bitmap::from_values(expect.iter().copied()).encode());

    let small = Bitmap::from_values([1, 2, 3]);
    assert_eq!(small.encode(), ONE_TWO_THREE);
    assert_eq!(kind_of(&small, 0), ContainerKind::Array);
    assert_eq!(Bitmap::new().encode(), [0x3a, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}

#[test]
fn boundary_4096_4097() {
    let a = evens(8192);
    assert_eq!(a.cardinality(), 4096);
    assert_eq!(kind_of(&a, 0), ContainerKind::Array);
    let b = evens(8194);
    assert_eq!(b.cardinality(), 4097);
    assert_eq!(kind_of(&b, 0), ContainerKind::Bitmap);
    let run = Bitmap::from_range(0, 4096).unwrap();
    assert_eq!(kind_of(&run, 0), ContainerKind::Run);
    assert_eq!(run.cardinality(), 4096);
    let still = Bitmap::from_range(0, 4097).unwrap();
    assert_eq!(kind_of(&still, 0), ContainerKind::Run);
}

#[test]
fn boundary_65535_65536() {
    let bm = Bitmap::from_values([65_535, 65_536]);
    let info = bm.containers();
    assert_eq!(info.len(), 2);
    assert_eq!(info[0].key, 0);
    assert_eq!(info[1].key, 1);
    assert!(bm.contains(65_535));
    assert!(bm.contains(65_536));
    assert!(!bm.contains(65_534));
    let full = Bitmap::from_range(0, 65_536).unwrap();
    assert_eq!(full.cardinality(), 65_536);
    assert_eq!(kind_of(&full, 0), ContainerKind::Run);
    let across = Bitmap::from_range(65_534, 65_538).unwrap();
    assert_eq!(as_set(&across), BTreeSet::from([65_534, 65_535, 65_536, 65_537]));
}

#[test]
fn boundary_1023_1024_1025() {
    for n in [1023u32, 1024, 1025] {
        let bm = evens(n * 2);
        assert_eq!(bm.cardinality(), u64::from(n));
        assert_eq!(kind_of(&bm, 0), ContainerKind::Array);
        let back = Bitmap::decode(&bm.encode()).unwrap();
        assert_eq!(back.cardinality(), u64::from(n));
    }
}

#[test]
fn select_rank() {
    let bm = Bitmap::from_values([4, 9, 9, 70_000]);
    assert_eq!(bm.select(0), Some(4));
    assert_eq!(bm.select(1), Some(9));
    assert_eq!(bm.select(2), Some(70_000));
    assert_eq!(bm.select(3), None);
    let range = Bitmap::from_range(10, 20).unwrap();
    assert_eq!(range.select(0), Some(10));
    assert_eq!(range.select(9), Some(19));
    assert_eq!(range.select(10), None);
}

#[test]
fn row_limit() {
    assert!(Bitmap::try_from_rows([(1 << 24) - 1]).unwrap().contains((1 << 24) - 1));
    assert_limit(Bitmap::try_from_rows([1 << 24]).unwrap_err(), "segment rows");
    let empty = Bitmap::new();
    let live = live_rows(1 << 24, &empty).unwrap();
    assert_eq!(live.cardinality(), u64::from(1u32 << 24));
    assert_eq!(MAX_SEGMENT_ROWS, 1 << 24);
    assert_limit(live_rows((1 << 24) + 1, &empty).unwrap_err(), "segment rows");
    let dead = Bitmap::from_values([3, 4]);
    let rows = live_rows(10, &dead).unwrap();
    assert_eq!(rows.cardinality(), 8);
    assert!(!rows.contains(3));
    assert_corrupt(live_rows(4, &dead).unwrap_err(), "dead row");
    assert_eq!(live_rows(0, &empty).unwrap().cardinality(), 0);
}

#[test]
fn max_value_roundtrip() {
    let bm = Bitmap::from_values([0, u32::MAX]);
    assert_eq!(Bitmap::decode(&bm.encode()).unwrap(), bm);
    assert_eq!(bm.select(1), Some(u32::MAX));
    assert_eq!(bm.iter_from(u32::MAX).collect::<Vec<_>>(), vec![u32::MAX]);
}

#[test]
fn noncanonical_array_becomes_run() {
    let mut bytes = vec![0x3a, 0x30, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&9u16.to_le_bytes());
    bytes.extend_from_slice(&16u32.to_le_bytes());
    for v in 1u16..=10 {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    let bm = Bitmap::decode(&bytes).unwrap();
    assert_eq!(kind_of(&bm, 0), ContainerKind::Run);
    assert_eq!(as_set(&bm), (1..=10).collect());
    assert_eq!(bm.encode(), Bitmap::from_range(1, 11).unwrap().encode());
}

#[test]
fn adjacent_runs_coalesce() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&12_347u32.to_le_bytes());
    bytes.push(0x01);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&3u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    let bm = Bitmap::decode(&bytes).unwrap();
    assert_eq!(as_set(&bm), BTreeSet::from([0, 1, 2, 3]));
    assert_eq!(bm.containers()[0].kind, ContainerKind::Run);
    assert_eq!(bm.encode(), Bitmap::from_range(0, 4).unwrap().encode());
}

#[test]
fn rejects_truncated_and_trailing() {
    for n in 0..SPEC.len() {
        assert!(Bitmap::decode(&SPEC[..n]).is_err(), "prefix {n}");
    }
    for n in 0..ONE_TWO_THREE.len() {
        assert!(Bitmap::decode(&ONE_TWO_THREE[..n]).is_err(), "small prefix {n}");
    }
    let bits = evens(8194);
    assert_eq!(kind_of(&bits, 0), ContainerKind::Bitmap);
    let encoded = bits.encode();
    assert_eq!(encoded.len(), 16 + 8192);
    for n in 0..encoded.len() {
        assert!(Bitmap::decode(&encoded[..n]).is_err(), "bitmap prefix {n}");
    }
    let mut flipped = encoded.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xff;
    assert_corrupt(Bitmap::decode(&flipped).unwrap_err(), "roaring bitmap cardinality");
    let mut extra = Bitmap::new().encode();
    extra.push(0);
    assert_corrupt(Bitmap::decode(&extra).unwrap_err(), "roaring trailing");
    assert_corrupt(Bitmap::decode(&[0, 1, 2, 3]).unwrap_err(), "roaring cookie");
}

#[test]
fn rejects_bad_offset_keys_and_order() {
    let mut bumped = ONE_TWO_THREE.to_vec();
    bumped[12] = 0x11;
    assert_corrupt(Bitmap::decode(&bumped).unwrap_err(), "roaring offset");
    let same_key = [
        0x3a, 0x30, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    assert_corrupt(Bitmap::decode(&same_key).unwrap_err(), "roaring key order");
    let mut desc = ONE_TWO_THREE.to_vec();
    desc[16] = 3;
    desc[18] = 2;
    desc[20] = 1;
    assert_corrupt(Bitmap::decode(&desc).unwrap_err(), "roaring array order");
}

#[test]
fn rejects_overlapping_runs() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&12_347u32.to_le_bytes());
    bytes.push(0x01);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    bytes.extend_from_slice(&2u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    assert_corrupt(Bitmap::decode(&bytes).unwrap_err(), "roaring run overlap");

    let mut long = Vec::new();
    long.extend_from_slice(&12_347u32.to_le_bytes());
    long.push(0x01);
    long.extend_from_slice(&0u16.to_le_bytes());
    long.extend_from_slice(&1u16.to_le_bytes());
    long.extend_from_slice(&1u16.to_le_bytes());
    long.extend_from_slice(&u16::MAX.to_le_bytes());
    long.extend_from_slice(&1u16.to_le_bytes());
    assert_corrupt(Bitmap::decode(&long).unwrap_err(), "roaring run length");
}

#[test]
fn rejects_unsorted_input() {
    assert!(Bitmap::try_from_sorted(&[1, 1]).is_err());
    assert!(Bitmap::try_from_sorted(&[2, 1]).is_err());
    assert!(Bitmap::from_range(3, 2).is_err());
    assert_eq!(Bitmap::from_range(4, 4).unwrap().cardinality(), 0);
}

#[test]
fn three_container_kinds() {
    let mut values = vec![1u32, 3, 5];
    values.extend(65_536..65_536 + 80);
    let base = 2u32 << 16;
    for i in 0..4097u32 {
        values.push(base + i * 2);
    }
    let bm = Bitmap::from_values(values.iter().copied());
    assert_eq!(kind_of(&bm, 0), ContainerKind::Array);
    assert_eq!(kind_of(&bm, 1), ContainerKind::Run);
    assert_eq!(kind_of(&bm, 2), ContainerKind::Bitmap);
    assert_eq!(Bitmap::decode(&bm.encode()).unwrap(), bm);
}

#[test]
fn fuzz_decode_does_not_panic() {
    let mut rng = SplitMix64::new(0xE3_0002);
    for _ in 0..100_000 {
        let len = rng.next_below(64) as usize;
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }
        let _ = Bitmap::decode(&buf);
    }
    for len in [100usize, 256, 8_208] {
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }
        let _ = Bitmap::decode(&buf);
    }
}

#[test]
fn bench_10k_100k() {
    for &n in &[10_000u32, 100_000] {
        let runs = Bitmap::from_range(0, n).unwrap();
        let bits = evens(n);
        let odds = Bitmap::from_values((0..n).filter(|v| v % 2 == 1));
        let reps = if n == 10_000 { 30 } else { 8 };
        let cases = [
            ("and", "run_vs_bitmap", runs.and(&bits).cardinality()),
            ("or", "run_vs_bitmap", runs.or(&bits).cardinality()),
            ("cardinality", "run", runs.cardinality()),
            ("and", "bitmap_vs_bitmap", bits.and(&odds).cardinality()),
            ("or", "bitmap_vs_bitmap", bits.or(&odds).cardinality()),
        ];
        assert_eq!(cases[0].2, u64::from(n / 2));
        assert_eq!(cases[1].2, u64::from(n));
        assert_eq!(cases[2].2, u64::from(n));
        assert_eq!(cases[3].2, 0);
        assert_eq!(cases[4].2, u64::from(n));
        for (op, kind, expect) in cases {
            let started = Instant::now();
            for _ in 0..reps {
                let got = match (op, kind) {
                    ("and", "run_vs_bitmap") => black_box(runs.and(&bits)).cardinality(),
                    ("or", "run_vs_bitmap") => black_box(runs.or(&bits)).cardinality(),
                    ("cardinality", _) => black_box(runs.cardinality()),
                    ("and", _) => black_box(bits.and(&odds)).cardinality(),
                    _ => black_box(bits.or(&odds)).cardinality(),
                };
                assert_eq!(got, expect);
            }
            let us = started.elapsed().as_micros();
            println!("E3_T2_BENCH op={op} kind={kind} n={n} reps={reps} us={us}");
            assert!(us < 2_000_000, "{op} {kind} n={n} took {us} us");
        }
        let started = Instant::now();
        for _ in 0..reps {
            let count = black_box(runs.iter()).count();
            assert_eq!(count, n as usize);
        }
        let us = started.elapsed().as_micros();
        println!("E3_T2_BENCH op=iter kind=run n={n} reps={reps} us={us}");
        assert!(us < 2_000_000, "iter n={n} took {us} us");
    }
}
