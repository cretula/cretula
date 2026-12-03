// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Cross-check of `tests/ref_py/j1_hold_vectors.txt` (written by
//! `tests/ref_py/j1_hold_ref.py`) against the gate's `PurgeHeld` hold
//! (`e8-step-10`: key space `0x06`, blob `0x08`), and the fuzzed decoder.

#![cfg(feature = "store")]

use cretula::Hash;
use cretula::error::Error;
use cretula::evidence::PublicKey;
use cretula::j1_state::{GateKey, HoldLeaf, HoldState};

const VECTORS: &str = include_str!("ref_py/j1_hold_vectors.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn h(n: u8) -> Hash {
    Hash([n; 32])
}

fn rsa() -> PublicKey {
    let mut b = vec![0, 0, 0, 7];
    b.extend_from_slice(b"ssh-rsa");
    b.extend_from_slice(&[0, 0, 0, 3, 1, 0, 1, 0, 0, 2, 1, 0]);
    b.push(0xC3);
    b.extend_from_slice(&[0x5A; 510]);
    b.push(0x01);
    PublicKey::from_bytes(&b).expect("rsa key")
}

fn claim_id() -> String {
    "ab".repeat(32)
}

/// The engine's value of each `ok` case the reference names.
fn expected(name: &str) -> HoldLeaf {
    let t = |a: &str, b: &str, n: u8| (a.to_owned(), b.to_owned(), h(n));
    let (state, by, targets, signer) = match name {
        "open_unsigned" => (HoldState::Open, Hash::ZERO, vec![t("notes", "secret", 1)], None),
        "released_ed25519" => (HoldState::Released, h(9), vec![t("notes", "a", 2), t("notes", "b", 3)], Some(PublicKey::Ed25519([0x11; 32]))),
        "masked_rsa_no_target" => (HoldState::Masked, Hash::ZERO, vec![], Some(rsa())),
        "open_odd_target_text" => (HoldState::Open, Hash::ZERO, vec![t("", "", 4), ("t\u{e9}".to_owned(), "x".repeat(200), h(5))], Some(PublicKey::Ed25519([0x11; 32]))),
        other => panic!("no engine value for {other}"),
    };
    HoldLeaf { state, by, table: "_claims".to_owned(), id: claim_id(), targets, signer }
}

fn corrupt<T: std::fmt::Debug>(r: &Result<T, Error>) -> bool {
    matches!(r, Err(Error::Corrupt { .. }))
}

#[test]
fn every_reference_line_matches_the_engine() {
    let mut n = 0;
    for line in VECTORS.lines().filter(|l| !l.is_empty()) {
        let parts: Vec<&str> = line.splitn(4, ' ').collect();
        let (what, name, expect) = (parts[0], parts[1], parts[2]);
        let bytes = unhex(parts.get(3).copied().unwrap_or(""));
        match (what, expect) {
            ("leaf", "ok") => {
                let want = expected(name);
                assert_eq!(want.encode().expect(name), bytes, "{name}: Rust = Python");
                assert_eq!(HoldLeaf::decode(&bytes).expect(name), want, "{name}");
            }
            ("leaf", "corrupt") => assert!(corrupt(&HoldLeaf::decode(&bytes)), "{name}: {:?}", HoldLeaf::decode(&bytes)),
            ("key", "ok") => {
                let k = GateKey::decode(&bytes).expect(name);
                assert_eq!(k, GateKey::Hold { claim_id: h(7) }, "{name}");
                assert_eq!(k.encode().expect(name), bytes, "{name}");
                assert_eq!(k.space(), cretula::j1_state::KEY_HOLD);
            }
            ("key", "corrupt") => assert!(corrupt(&GateKey::decode(&bytes)), "{name}"),
            _ => panic!("unknown line {line}"),
        }
        n += 1;
    }
    assert!(n >= 25, "{n} cases");
    eprintln!("j1_hold_vectors: {n} cases");
}

#[test]
fn an_unknown_state_byte_is_corrupt_and_a_bad_release_does_not_encode() {
    let mut b = expected("open_unsigned").encode().expect("leaf");
    for s in [0u8, 4, 5, 0x80, 0xFF] {
        b[2] = s;
        assert!(corrupt(&HoldLeaf::decode(&b)), "state {s}");
    }
    let mut released = expected("open_unsigned");
    released.state = HoldState::Released;
    assert!(matches!(released.encode(), Err(Error::Invalid { .. })), "a release names its retraction");
    let mut open = expected("open_unsigned");
    open.by = h(3);
    assert!(matches!(open.encode(), Err(Error::Invalid { .. })), "only a release names one");
    for (s, c) in [(HoldState::Open, 1), (HoldState::Released, 2), (HoldState::Masked, 3)] {
        assert_eq!(s.code(), c);
        assert_eq!(HoldState::from_code(c), Some(s));
    }
}

/// Fuzz: any bytes decode to a hold that encodes back to them, or are
/// refused as corrupt; never a panic or another error.
#[test]
fn fuzzed_hold_bytes_decode_canonically_or_are_corrupt() {
    let seeds: Vec<Vec<u8>> = VECTORS
        .lines()
        .filter(|l| l.starts_with("leaf ") && l.contains(" ok "))
        .map(|l| unhex(l.splitn(4, ' ').nth(3).unwrap_or("")))
        .collect();
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut decoded = 0;
    for round in 0..20_000 {
        let seed = &seeds[round % seeds.len()];
        let mut b = seed.clone();
        match next() % 4 {
            0 if !b.is_empty() => {
                let i = (next() as usize) % b.len();
                b[i] ^= 1 << (next() % 8);
            }
            1 if !b.is_empty() => {
                let cut = (next() as usize) % b.len();
                b.truncate(cut);
            }
            2 => {
                let i = (next() as usize) % (b.len() + 1);
                b.insert(i, next() as u8);
            }
            _ => {
                if !b.is_empty() {
                    let i = (next() as usize) % b.len();
                    b.remove(i);
                }
            }
        }
        match HoldLeaf::decode(&b) {
            Ok(leaf) => {
                decoded += 1;
                assert_eq!(leaf.encode().expect("re-encode"), b, "round {round}");
                assert_eq!(leaf.state == HoldState::Released, leaf.by != Hash::ZERO);
            }
            Err(Error::Corrupt { .. }) => {}
            Err(e) => panic!("round {round}: {e:?}"),
        }
        let mut k = vec![cretula::j1_state::KEY_HOLD];
        k.extend((0..(next() % 40)).map(|_| next() as u8));
        match GateKey::decode(&k) {
            Ok(key) => {
                assert_eq!(k.len(), 33);
                assert_eq!(key.encode().expect("key"), k);
            }
            Err(Error::Corrupt { .. }) => {}
            Err(e) => panic!("key round {round}: {e:?}"),
        }
    }
    assert!(decoded > 0, "some mutations stay valid");
}
