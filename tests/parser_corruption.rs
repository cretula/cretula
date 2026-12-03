// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of VTB1 trust files and frozen pack frames.
//!
//! Seeds are fixed SplitMix64 streams. A clean sample is a `vtb1_vectors.json`
//! wire with `"expect": "ok"`, a 1.0 pack from [`build_pack`], or a formal
//! 1.1 Level frame built the same way as `e6b_frame`. Each mutated input is
//! one variant. Frame faults are classified as the reader classifies them:
//! a length past a cap is [`Error::Limit`], a short file or a bad checksum
//! or an overlap is [`Error::Corrupt`], a bad hash or trailer is
//! [`Error::Tampered`], and a bad version is [`Error::Unsupported`].
//! VTB1 uses [`BundleFault`] for the same split (size, checksum, framing).

#![allow(clippy::too_many_lines)]

use std::hint::black_box;
use std::ops::Range;

use cretula::build::{DumpSource, FreezeProfile, build_pack};
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{BundleFault, TrustBundle, MAX_TRUST_BUNDLE_LEN};
use cretula::evidence::{MAX_ANCHOR_LEN, MAX_SEAL_LEN};
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck};
use cretula::hash::sha256::sha256;
use cretula::rand::SplitMix64;
use cretula::record::Field;
use cretula::vtx::{self, Dump};
use cretula::{Error, Hash};

const VTB1_VARIANTS: u64 = 90_000;
const FORMAL_VARIANTS: u64 = 80_000;
const V10_VARIANTS: u64 = 40_000;

const SEED_VTB1: u64 = 0x5654_4231_0001;
const SEED_FORMAL: u64 = 0x5650_4B31_0101;
const SEED_V10: u64 = 0x5650_4B31_0100;

const BODY_MAX: u64 = 1 << 30;
const TRAILER_MAX: u64 = 8 << 10;
const SEAL_MAX: u64 = 4 << 10;
const MAX_SECTIONS: u64 = 64;
const HEADER_LEN: usize = 96;
const DIR_ENTRY: usize = 32;
const HASH_LEN: usize = 32;

#[test]
fn vtb1_vectors_and_corruption_stay_inside_the_frame_rules() {
    let started = std::time::Instant::now();
    let wires = ok_wires();
    assert!(wires.len() >= 8, "vtb1 ok wires {}", wires.len());
    let mut variants = wires.len() as u64;
    for wire in &wires {
        let got = TrustBundle::decode(black_box(wire)).expect("ok vector decodes");
        black_box(got.anchors().len() + got.seals().len());
        assert_eq!(frame_fault(wire), None, "ok vector is not a frame fault");
    }

    let huge = vec![0u8; MAX_TRUST_BUNDLE_LEN + 1];
    assert_eq!(decode_fault(&huge), BundleFault::TooLarge);
    variants += 1;
    let mut count_bomb = wires[0].clone();
    count_bomb[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    recrc(&mut count_bomb);
    assert_eq!(decode_fault(&count_bomb), BundleFault::Counts);
    variants += 1;
    let mut item_bomb = wires[0].clone();
    item_bomb[16..20].copy_from_slice(&u32::try_from(MAX_ANCHOR_LEN + 1).expect("len").to_le_bytes());
    recrc(&mut item_bomb);
    assert_eq!(decode_fault(&item_bomb), BundleFault::ItemTooLarge);
    variants += 1;

    let mut rng = SplitMix64::new(SEED_VTB1);
    let mut scratch = wires[0].clone();
    for round in 0..VTB1_VARIANTS {
        let base = &wires[rng.next_below(wires.len() as u64) as usize];
        if round % 2 == 0 {
            if scratch.len() != base.len() {
                scratch.resize(base.len(), 0);
            }
            scratch.copy_from_slice(base);
            let at = rng.next_below(scratch.len() as u64) as usize;
            scratch[at] ^= 1 << rng.next_below(8);
            expect_frame(&scratch);
        } else {
            let n = rng.next_below(base.len() as u64) as usize;
            expect_frame(&base[..n]);
        }
        variants += 1;
    }
    assert!(variants >= VTB1_VARIANTS);
    let elapsed = started.elapsed();
    eprintln!("vtb1 elapsed {elapsed:?} variants {variants}");
    assert!(elapsed.as_secs() < 60, "vtb1 {elapsed:?}");
}

#[test]
fn formal_level_frame_corruption_is_classified() {
    let started = std::time::Instant::now();
    let samples = vec![db_file(), level_file()];
    for sample in &samples {
        let got = Candidate::open(black_box(sample)).expect("clean formal frame");
        black_box((got.body_len(), got.trailer_len(), got.sections().len()));
        assert_eq!(got.minor(), 1);
        assert_eq!(got.flags(), 3);
    }
    let mut variants = samples.len() as u64;
    directed_formal(&samples[0], &mut variants);
    directed_formal(&samples[1], &mut variants);

    let mut rng = SplitMix64::new(SEED_FORMAL);
    for round in 0..FORMAL_VARIANTS {
        let clean = &samples[round as usize % samples.len()];
        apply_formal(clean, round, &mut rng);
        variants += 1;
    }
    assert!(variants >= FORMAL_VARIANTS);
    let elapsed = started.elapsed();
    eprintln!("formal elapsed {elapsed:?} variants {variants}");
    assert!(elapsed.as_secs() < 60, "formal {elapsed:?}");
}

fn frozen_err(bytes: &[u8]) -> Error {
    match Frozen::from_bytes(black_box(bytes), OpenCheck::Crc) {
        Ok(_) => panic!("1.0 frame was accepted"),
        Err(err) => err,
    }
}

#[test]
fn v10_frame_corruption_rejects_overlap_and_checksums() {
    let started = std::time::Instant::now();
    let pack = build_pack(&tiny_source(), &FreezeProfile::default()).expect("1.0 pack");
    assert!(pack.len() > HEADER_LEN + HASH_LEN);
    let opened = Frozen::from_bytes(black_box(&pack), OpenCheck::Crc).expect("clean 1.0");
    black_box(opened.len());
    let mut variants = 1u64;

    let overlapped = overlap_first_section(&pack);
    let err = frozen_err(&overlapped);
    assert_eq!(corrupt_what(err), "section overlap");
    variants += 1;

    let mut flipped = pack.clone();
    let body_len = flipped.len() - HASH_LEN;
    let dir_end = directory_end(&flipped);
    assert!(dir_end < body_len);
    flipped[dir_end] ^= 0x01;
    let digest = sha256(&flipped[..body_len]);
    flipped[body_len..].copy_from_slice(&digest);
    let err = frozen_err(&flipped);
    assert_eq!(corrupt_what(err), "section checksum");
    variants += 1;

    let mut many = pack.clone();
    many[84..88].copy_from_slice(&3_000_000u32.to_le_bytes());
    fix_header_crc(&mut many);
    let body = many.len() - HASH_LEN;
    let digest = sha256(&many[..body]);
    many[body..].copy_from_slice(&digest);
    let err = frozen_err(&many);
    assert_eq!(limit_of(err), ("pack sections", MAX_SECTIONS));
    variants += 1;

    let mut rng = SplitMix64::new(SEED_V10);
    let mut scratch = pack.clone();
    for round in 0..V10_VARIANTS {
        if round % 10 == 0 {
            let file = overlap_first_section(&pack);
            let err = frozen_err(&file);
            assert_eq!(corrupt_what(err), "section overlap");
        } else if round % 10 == 1 {
            let n = rng.next_below(pack.len() as u64) as usize;
            let sample = black_box(&pack[..n]);
            let err = frozen_err(sample);
            if n < HEADER_LEN + HASH_LEN {
                assert_eq!(corrupt_what(err), "pack is truncated");
            } else {
                assert_eq!(tampered_what(err), "pack hash");
            }
        } else {
            scratch.copy_from_slice(&pack);
            let at = rng.next_below(scratch.len() as u64) as usize;
            scratch[at] ^= 1 << rng.next_below(8);
            let err = frozen_err(&scratch);
            if at < 4 {
                assert_eq!(corrupt_what(err), "pack magic");
            } else if at < 8 {
                assert!(matches!(err, Error::Unsupported { .. }), "{err}");
            } else {
                assert_eq!(tampered_what(err), "pack hash");
            }
        }
        variants += 1;
    }
    assert!(variants >= V10_VARIANTS);
    let elapsed = started.elapsed();
    eprintln!("corruption variants: elapsed {elapsed:?}, variants {variants}");
    assert!(elapsed.as_secs() < 60, "corruption variants took {elapsed:?}");
}

fn directed_formal(clean: &[u8], variants: &mut u64) {
    let (dir_end, body_len, trailer_at) = layout(clean);

    let mut file = clean.to_vec();
    file[92..96].copy_from_slice(&(u32::try_from(BODY_MAX + 1).expect("body")).to_le_bytes());
    assert_eq!(limit_of(open_err(&file)), ("pack body", BODY_MAX));
    *variants += 1;

    let mut file = clean.to_vec();
    file[84..88].copy_from_slice(&65u32.to_le_bytes());
    fix_header_crc(&mut file);
    assert_eq!(limit_of(open_err(&file)), ("pack sections", MAX_SECTIONS));
    *variants += 1;

    let mut file = clean.to_vec();
    file[84..88].copy_from_slice(&3_000_000u32.to_le_bytes());
    fix_header_crc(&mut file);
    assert_eq!(limit_of(open_err(&file)), ("pack sections", MAX_SECTIONS));
    *variants += 1;

    let mut file = clean.to_vec();
    file[trailer_at + 8..trailer_at + 12].copy_from_slice(&8193u32.to_le_bytes());
    assert_eq!(limit_of(open_err(&file)), ("pack trailer", TRAILER_MAX));
    *variants += 1;

    let mut file = clean.to_vec();
    file[trailer_at + 14..trailer_at + 18].copy_from_slice(&4097u32.to_le_bytes());
    assert_eq!(limit_of(open_err(&file)), ("seal", SEAL_MAX));
    *variants += 1;

    let mut file = clean.to_vec();
    file[20] ^= 0x01;
    assert_eq!(corrupt_what(open_err(&file)), "header checksum");
    *variants += 1;

    let mut file = clean.to_vec();
    file[dir_end] ^= 0x01;
    rehash_formal(&mut file);
    assert_eq!(corrupt_what(open_err(&file)), "section checksum");
    *variants += 1;

    let mut file = clean.to_vec();
    file.push(0xa5);
    assert_eq!(tampered_what(open_err(&file)), "trailer trailing bytes");
    *variants += 1;

    let mut file = clean.to_vec();
    let n = (body_len - dir_end).min(8);
    let copy = file[dir_end..dir_end + n].to_vec();
    file.extend_from_slice(&copy);
    assert_eq!(tampered_what(open_err(&file)), "trailer trailing bytes");
    *variants += 1;

    let mut file = clean.to_vec();
    let kind = file[96..98].to_vec();
    file[96 + DIR_ENTRY..96 + DIR_ENTRY + 2].copy_from_slice(&kind);
    assert_eq!(corrupt_what(open_err(&file)), "section order");
    *variants += 1;

    assert_eq!(corrupt_what(open_err(&clean[..clean.len() - 1])), "pack is truncated");
    *variants += 1;
    assert_eq!(corrupt_what(open_err(&clean[..10])), "pack is truncated");
    *variants += 1;
}

fn apply_formal(clean: &[u8], round: u64, rng: &mut SplitMix64) {
    let (dir_end, body_len, trailer_at) = layout(clean);
    match round % 16 {
        0..=5 => {
            let mut file = clean.to_vec();
            flip_bit(&mut file, rng, 8..92);
            assert_eq!(corrupt_what(open_err(&file)), "header checksum");
        }
        6..=8 => {
            let n = rng.next_below(clean.len() as u64) as usize;
            assert_eq!(corrupt_what(open_err(&clean[..n])), "pack is truncated");
        }
        9 => {
            let mut file = clean.to_vec();
            flip_bit(&mut file, rng, 0..4);
            assert_eq!(corrupt_what(open_err(&file)), "pack magic");
        }
        10 => {
            let mut file = clean.to_vec();
            flip_bit(&mut file, rng, 4..8);
            assert!(matches!(open_err(&file), Error::Unsupported { .. }));
        }
        11 => {
            let mut file = clean.to_vec();
            file.push(0xa5);
            assert_eq!(tampered_what(open_err(&file)), "trailer trailing bytes");
        }
        12 => {
            let mut file = clean.to_vec();
            let n = (body_len - dir_end).clamp(1, 8);
            let copy = file[dir_end..dir_end + n].to_vec();
            file.extend_from_slice(&copy);
            assert_eq!(tampered_what(open_err(&file)), "trailer trailing bytes");
        }
        13 => {
            let mut file = clean.to_vec();
            flip_bit(&mut file, rng, trailer_at..trailer_at + 4);
            assert_eq!(tampered_what(open_err(&file)), "trailer magic");
        }
        14 => {
            let mut file = clean.to_vec();
            flip_bit(&mut file, rng, dir_end..body_len);
            assert_eq!(tampered_what(open_err(&file)), "pack hash");
        }
        _ => match (round / 16) % 6 {
            0 => {
                let mut file = clean.to_vec();
                file[92..96].copy_from_slice(&(u32::try_from(BODY_MAX + 1).expect("body")).to_le_bytes());
                assert_eq!(limit_of(open_err(&file)), ("pack body", BODY_MAX));
            }
            1 => {
                let mut file = clean.to_vec();
                file[84..88].copy_from_slice(&65u32.to_le_bytes());
                fix_header_crc(&mut file);
                assert_eq!(limit_of(open_err(&file)), ("pack sections", MAX_SECTIONS));
            }
            2 => {
                let mut file = clean.to_vec();
                file[trailer_at + 8..trailer_at + 12].copy_from_slice(&8193u32.to_le_bytes());
                assert_eq!(limit_of(open_err(&file)), ("pack trailer", TRAILER_MAX));
            }
            3 => {
                let mut file = clean.to_vec();
                file[trailer_at + 14..trailer_at + 18].copy_from_slice(&4097u32.to_le_bytes());
                assert_eq!(limit_of(open_err(&file)), ("seal", SEAL_MAX));
            }
            4 => {
                let mut file = clean.to_vec();
                let kind = file[96..98].to_vec();
                file[96 + DIR_ENTRY..96 + DIR_ENTRY + 2].copy_from_slice(&kind);
                assert_eq!(corrupt_what(open_err(&file)), "section order");
            }
            _ => {
                let mut file = clean.to_vec();
                file.insert(100, 0xab);
                let err = open_err(&file);
                assert!(
                    matches!(
                        err,
                        Error::Corrupt { .. }
                            | Error::Tampered { .. }
                            | Error::Limit { .. }
                            | Error::Unsupported { .. }
                            | Error::Invalid { .. }
                    ),
                    "middle insert: {err}"
                );
            }
        },
    }
}

fn open_err(file: &[u8]) -> Error {
    match Candidate::open(black_box(file)) {
        Ok(got) => panic!("formal frame accepted ({} bytes, body {})", file.len(), got.body_len()),
        Err(err) => err,
    }
}

fn expect_frame(bytes: &[u8]) {
    let want = frame_fault(bytes);
    let got = TrustBundle::decode(black_box(bytes));
    match (want, got) {
        (None, Ok(bundle)) => {
            black_box(bundle.anchors().len());
        }
        (None, Err(err)) => {
            assert!(
                matches!(err.fault, BundleFault::AnchorMalformed | BundleFault::SealMalformed),
                "frame accepted by the rules, decode returned {}",
                err.fault.code()
            );
        }
        (Some(fault), Err(err)) => {
            assert_eq!(err.fault, fault, "index {}", err.index);
        }
        (Some(fault), Ok(_)) => panic!("decode accepted {}", fault.code()),
    }
}

fn decode_fault(bytes: &[u8]) -> BundleFault {
    TrustBundle::decode(bytes).expect_err("refused").fault
}

/// First frame fault. `None` means the lengths, checksum, and item bounds
/// hold; a later canonical-item failure is not a frame fault.
fn frame_fault(bytes: &[u8]) -> Option<BundleFault> {
    if bytes.len() > MAX_TRUST_BUNDLE_LEN {
        return Some(BundleFault::TooLarge);
    }
    if bytes.len() < 20 {
        return Some(BundleFault::Truncated);
    }
    if &bytes[..4] != b"VTB1" {
        return Some(BundleFault::Magic);
    }
    if u16::from_le_bytes([bytes[4], bytes[5]]) != 1 {
        return Some(BundleFault::Version);
    }
    if u16::from_le_bytes([bytes[6], bytes[7]]) != 0 {
        return Some(BundleFault::Reserved);
    }
    let body_len = bytes.len() - 4;
    let stored = u32::from_le_bytes(bytes[body_len..].try_into().expect("crc"));
    if crc32c(&bytes[..body_len]) != stored {
        return Some(BundleFault::Crc);
    }
    let anchor_count = u32::from_le_bytes(bytes[8..12].try_into().expect("anchors"));
    let seal_count = u32::from_le_bytes(bytes[12..16].try_into().expect("seals"));
    let room = (body_len - 16) / 4;
    let total = u64::from(anchor_count) + u64::from(seal_count);
    if anchor_count == 0 || total > u64::try_from(room).expect("room") {
        return Some(BundleFault::Counts);
    }
    let anchors = anchor_count as usize;
    let seals = seal_count as usize;
    let mut pos = 16usize;
    for index in 0..anchors + seals {
        if pos + 4 > body_len {
            return Some(BundleFault::Truncated);
        }
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("len")) as usize;
        let max = if index < anchors { MAX_ANCHOR_LEN } else { MAX_SEAL_LEN };
        if len > max {
            return Some(BundleFault::ItemTooLarge);
        }
        pos += 4;
        if pos + len > body_len {
            return Some(BundleFault::Truncated);
        }
        pos += len;
    }
    if pos != body_len {
        return Some(BundleFault::TrailingBytes);
    }
    None
}

fn recrc(bytes: &mut [u8]) {
    let n = bytes.len() - 4;
    let crc = crc32c(&bytes[..n]);
    bytes[n..].copy_from_slice(&crc.to_le_bytes());
}

fn ok_wires() -> Vec<Vec<u8>> {
    let text = include_str!("ref_py/vtb1_vectors.json");
    let mut out = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = text[from..].find("\"wire_hex\"") {
        let start = from + rel;
        let q1 = text[start..].find(": \"").expect("wire colon") + start + 3;
        let q2 = text[q1..].find('"').expect("wire end") + q1;
        let hex = &text[q1..q2];
        let expect_at = text[q2..].find("\"expect\"").expect("expect") + q2;
        let e1 = text[expect_at..].find(": \"").expect("expect colon") + expect_at + 3;
        let e2 = text[e1..].find('"').expect("expect end") + e1;
        if &text[e1..e2] == "ok" {
            out.push(unhex(hex));
        }
        from = e2;
    }
    out
}

fn unhex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex");
    let bytes = hex.as_bytes();
    (0..bytes.len())
        .step_by(2)
        .map(|i| {
            let h = |b: u8| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("hex"),
            };
            (h(bytes[i]) << 4) | h(bytes[i + 1])
        })
        .collect()
}

fn overlap_first_section(file: &[u8]) -> Vec<u8> {
    let mut out = file.to_vec();
    let body_len = out.len() - HASH_LEN;
    let count = u32::from_le_bytes(out[84..88].try_into().expect("count"));
    assert!(count >= 2, "sections {count}");
    let off0 = u64_at(&out, 96 + 8) as usize;
    let off1 = u64_at(&out, 96 + DIR_ENTRY + 8) as usize;
    assert!(off1 < body_len, "no room to overlap");
    let new_len = (off1 + 1) - off0;
    put_u64(&mut out, 96 + 16, new_len as u64);
    let crc = crc32c(&out[off0..off0 + new_len]);
    put_u32(&mut out, 96 + 24, crc);
    let digest = sha256(&out[..body_len]);
    out[body_len..].copy_from_slice(&digest);
    out
}

fn directory_end(file: &[u8]) -> usize {
    let count = u32::from_le_bytes(file[84..88].try_into().expect("count")) as usize;
    HEADER_LEN + count * DIR_ENTRY
}

fn layout(file: &[u8]) -> (usize, usize, usize) {
    let dir_end = directory_end(file);
    let body_len = u32::from_le_bytes(file[92..96].try_into().expect("body")) as usize;
    (dir_end, body_len, body_len + HASH_LEN)
}

fn flip_bit(buf: &mut [u8], rng: &mut SplitMix64, range: Range<usize>) {
    assert!(range.start < range.end);
    let at = range.start + rng.next_below((range.end - range.start) as u64) as usize;
    buf[at] ^= 1 << rng.next_below(8);
}

fn fix_header_crc(file: &mut [u8]) {
    let crc = crc32c(&file[..88]);
    file[88..92].copy_from_slice(&crc.to_le_bytes());
}

fn rehash_formal(file: &mut [u8]) {
    let body_len = u32::from_le_bytes(file[92..96].try_into().expect("body")) as usize;
    let digest = sha256(&file[..body_len]);
    file[body_len..body_len + HASH_LEN].copy_from_slice(&digest);
}

fn corrupt_what(err: Error) -> &'static str {
    match err {
        Error::Corrupt { what, .. } => what,
        other => panic!("expected Corrupt, got {other} ({})", other.code()),
    }
}

fn tampered_what(err: Error) -> &'static str {
    match err {
        Error::Tampered { what } => what,
        other => panic!("expected Tampered, got {other} ({})", other.code()),
    }
}

fn limit_of(err: Error) -> (&'static str, u64) {
    match err {
        Error::Limit { what, max } => (what, max),
        other => panic!("expected Limit, got {other} ({})", other.code()),
    }
}

fn u64_at(file: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(file[at..at + 8].try_into().expect("u64"))
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn db_file() -> Vec<u8> {
    let ticket = HandTicket {
        generation: 7,
        root: Hash([0; 32]),
        profile_hash: Hash([0x51; 32]),
    };
    hand_file(&ticket, &required_sections(srcs_bytes(db_tree(), state_map([0; 32], &[]), 20)), &seal("release", 0x09), &seal("snapshot", 0x0a))
}

fn level_file() -> Vec<u8> {
    let db = [0x33; 32];
    let level_root = [0x44; 32];
    let srcs = srcs_bytes(level_tree(2), state_map(db, &[(0, [0x10; 32]), (2, level_root)]), 32);
    let ticket = HandTicket {
        generation: 8,
        root: Hash(level_root),
        profile_hash: Hash([0x52; 32]),
    };
    hand_file(&ticket, &required_sections(srcs), &seal("release", 0x09), &seal("snapshot", 0x0a))
}

struct HandTicket {
    generation: u64,
    root: Hash,
    profile_hash: Hash,
}

struct HandSection {
    kind: u16,
    required: bool,
    bytes: Vec<u8>,
}

fn required_sections(srcs: Vec<u8>) -> Vec<HandSection> {
    let specs = [
        (1u16, b"N".to_vec()),
        (2, b"P".to_vec()),
        (3, b"S".to_vec()),
        (4, b"R".to_vec()),
        (5, b"H".to_vec()),
        (7, b"F".to_vec()),
        (12, b"T".to_vec()),
        (13, srcs),
        (14, vec![0xff]),
        (15, vec![0xff]),
    ];
    specs
        .into_iter()
        .map(|(kind, bytes)| HandSection {
            kind,
            required: true,
            bytes,
        })
        .collect()
}

fn seal(scope: &str, sig: u8) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("scope".to_owned(), Value::Str(scope.to_owned())),
        ("root".to_owned(), Value::Bytes(vec![0x11; 32])),
        ("state".to_owned(), Value::Null),
        ("chain".to_owned(), Value::Str("cretula/v1/seal".to_owned())),
        ("prev".to_owned(), Value::Null),
        ("seq".to_owned(), Value::Int(1)),
        ("actor".to_owned(), Value::Str("owner".to_owned())),
        ("time_ms".to_owned(), Value::Int(1)),
        ("alg".to_owned(), Value::Str("ed25519".to_owned())),
        ("public_key".to_owned(), Value::Bytes(vec![0x22; 32])),
        ("signature".to_owned(), Value::Bytes(vec![sig; 64])),
    ]))
    .expect("seal")
}

fn srcs_bytes(tree: Value, state: Value, git_len: usize) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), tree),
        ("state".to_owned(), state),
        ("git".to_owned(), Value::Bytes(vec![0x33; git_len])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn db_tree() -> Value {
    Value::List(vec![Value::Str("db".to_owned())])
}

fn level_tree(level: i64) -> Value {
    Value::List(vec![Value::Str("level".to_owned()), Value::Int(level)])
}

fn state_map(db: [u8; 32], levels: &[(i64, [u8; 32])]) -> Value {
    Value::Map(vec![
        ("db_root".to_owned(), Value::Bytes(db.to_vec())),
        (
            "level_roots".to_owned(),
            Value::List(
                levels
                    .iter()
                    .map(|(level, hash)| Value::List(vec![Value::Int(*level), Value::Bytes(hash.to_vec())]))
                    .collect(),
            ),
        ),
    ])
}

fn hand_file(ticket: &HandTicket, sections: &[HandSection], release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let dir_len = sections.len() * DIR_ENTRY;
    let mut body = vec![0u8; HEADER_LEN + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = HEADER_LEN + index * DIR_ENTRY;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, if section.required { 1 } else { 0 });
        put_u32(&mut body, at + 4, 0);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, section.bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(&section.bytes));
        put_u32(&mut body, at + 28, 0);
        cursor += section.bytes.len();
    }
    for section in sections {
        body.extend_from_slice(&section.bytes);
    }
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, ticket.generation);
    body[20..52].copy_from_slice(&ticket.root.0);
    body[52..84].copy_from_slice(&ticket.profile_hash.0);
    put_u32(&mut body, 84, u32::try_from(sections.len()).expect("sections"));
    fix_header_crc(&mut body);
    let body_len = u32::try_from(body.len()).expect("body");
    put_u32(&mut body, 92, body_len);
    let digest = sha256(&body);
    let mut file = body;
    file.extend_from_slice(&digest);
    file.extend_from_slice(&hand_trailer(release, snapshot));
    file
}

fn hand_trailer(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    push_item(&mut out, 1, release);
    push_item(&mut out, 2, snapshot);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn push_item(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("item").to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn tiny_source() -> DumpSource {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "a1".to_owned(),
            fields: vec![Field {
                name: "title".to_owned(),
                nonce: [1; 16],
                value: Value::Str("hello".to_owned()),
            }],
        }],
    })
    .expect("dump");
    src
}
