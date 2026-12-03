// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! VLZ round trips and corrupt-block decoding.
//!
//! The 100_000-iteration tests are the E0 gate: every random block decodes
//! to itself, a second compression is byte-identical, and a mutated block
//! neither panics nor returns more bytes than the cap.

#![forbid(unsafe_code)]

use cretula::rand::SplitMix64;
use cretula::vlz;

fn roundtrip(input: &[u8]) {
    let once = vlz::compress(input);
    let twice = vlz::compress(input);
    assert_eq!(once, twice);
    assert_eq!(vlz::decompress(&once, input.len()).unwrap(), input);
}

#[test]
fn empty_input() {
    roundtrip(b"");
}

#[test]
fn one_byte() {
    roundtrip(&[0x5A]);
}

#[test]
fn all_same() {
    roundtrip(&[0x11u8; 2_048]);
}

#[test]
fn all_random() {
    let mut rng = SplitMix64::new(0x4655_5A5A);
    let mut input = vec![0u8; 1_024];
    for byte in &mut input {
        *byte = rng.next_u64() as u8;
    }
    roundtrip(&input);
}

#[test]
fn text() {
    roundtrip(
        b"{\"region\":\"tw\",\"hello\":\"ni hao\",\"scam\":\"prize\",\"note\":\"call back\"}\n",
    );
}

#[test]
fn roundtrip_100k_and_byte_identical() {
    let mut rng = SplitMix64::new(0x564C_5A31);
    let mut buf = vec![0u8; 8_192];
    for i in 0..100_000 {
        let len = if i % 1_000 == 0 {
            rng.next_below(8_193) as usize
        } else {
            rng.next_below(513) as usize
        };
        let data = &mut buf[..len];
        if i % 5 == 0 {
            let byte = rng.next_u64() as u8;
            for slot in data.iter_mut() {
                *slot = byte;
            }
        } else if i % 5 == 1 {
            let period = 1 + rng.next_below(8) as usize;
            for (j, slot) in data.iter_mut().enumerate() {
                *slot = (j % period) as u8;
            }
        } else {
            for slot in data.iter_mut() {
                *slot = rng.next_u64() as u8;
            }
        }
        roundtrip(data);
    }
}

fn samples() -> Vec<(usize, Vec<u8>)> {
    let mut rng = SplitMix64::new(0x1111_2222);
    let mut random = vec![0u8; 400];
    for byte in &mut random {
        *byte = rng.next_u64() as u8;
    }
    let text = b"hello region scam language ".repeat(12);
    let raws: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![b'a'],
        vec![0u8; 64],
        vec![3u8; 180],
        random,
        text,
        (0..240u16).map(|n| (n % 251) as u8).collect(),
    ];
    raws.into_iter().map(|raw| (raw.len(), vlz::compress(&raw))).collect()
}

#[test]
fn mutate_100k_does_not_panic_or_over_allocate() {
    let bases = samples();
    let mut rng = SplitMix64::new(0x4D55_5454);
    for _ in 0..100_000 {
        let pick = rng.next_below(bases.len() as u64) as usize;
        let (raw_len, packed) = &bases[pick];
        let mut data = packed.clone();
        let kind = rng.next_below(6);
        match kind {
            0 if !data.is_empty() => {
                let i = rng.next_below(data.len() as u64) as usize;
                data[i] = rng.next_u64() as u8;
            }
            1 if !data.is_empty() => {
                let i = rng.next_below(data.len() as u64) as usize;
                let bit = rng.next_below(8) as u32;
                data[i] ^= 1u8 << bit;
            }
            2 => {
                let i = rng.next_below(data.len() as u64 + 1) as usize;
                data.insert(i, rng.next_u64() as u8);
            }
            3 if data.len() > 1 => {
                let i = rng.next_below(data.len() as u64) as usize;
                data.remove(i);
            }
            4 if data.len() > 1 => {
                let n = rng.next_below(data.len() as u64) as usize;
                data.truncate(n);
            }
            5 if data.len() >= 12 => {
                data[4..12].fill(0xFF);
            }
            _ => {}
        }
        let max_output = *raw_len;
        match vlz::decompress(&data, max_output) {
            Ok(out) => assert!(out.len() <= max_output),
            Err(
                vlz::Error::OutputLimit
                | vlz::Error::BadMagic
                | vlz::Error::Truncated
                | vlz::Error::BadLength
                | vlz::Error::BadOffset
                | vlz::Error::Trailing,
            ) => {}
        }
        if kind == 5 && packed.len() >= 12 {
            assert_eq!(
                vlz::decompress(&data, max_output),
                Err(vlz::Error::OutputLimit)
            );
        }
    }
}
