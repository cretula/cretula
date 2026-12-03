// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! 1,000 RSA-4096 SSHSIG signatures made by `ssh-keygen -Y sign -n cretula`
//! (OpenSSH 10.3p1) with five throwaway keys, 200 messages each, and their
//! byte-by-byte tampered versions.
//!
//! Files under `tests/data/token_rsa/`, public material only (the private
//! keys were deleted on the machine that made them):
//!
//! - `keygen_keys.txt`: the five `.pub` lines, `k0` to `k4`.
//! - `keygen_cases.txt`: `<key index> <message hex> <signature base64>`;
//!   case `i` uses key `i mod 5`. Lengths include 0 and the SHA-512 block
//!   edges; every signature was also checked with `ssh-keygen -Y verify`
//!   and with Python's `pow(s, 65537, n)` against the one encoding.
//! - `keygen_frames.txt`: the full `ssh-keygen` blob of cases 0 to 4.
//!
//! The default run checks every case and tampers one byte of the
//! signature, message, and key per case (positions rotate so every byte
//! position is hit). Every byte of every case is the release-only test
//! (`cargo test --release --test rsa_keygen`); the speed measurement is
//! `cargo test --release --test rsa_keygen -- --ignored --nocapture`.

#![forbid(unsafe_code)]
#![cfg(feature = "build")]

use std::time::{Duration, Instant};

use cretula::base64;
use cretula::evidence::{NAMESPACE, PublicKey, Sig};
use cretula::rsa::{self, Error};

const CASES: usize = 1000;

struct Case {
    key: usize,
    message: Vec<u8>,
    sig: [u8; 512],
}

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn keys() -> Vec<PublicKey> {
    let text = include_str!("data/token_rsa/keygen_keys.txt");
    let keys: Vec<PublicKey> = text
        .lines()
        .enumerate()
        .map(|(i, line)| {
            assert!(line.ends_with(&format!(" k{i}")), "key {i} comment");
            PublicKey::from_openssh_line(line.as_bytes()).unwrap_or_else(|e| panic!("key {i}: {e}"))
        })
        .collect();
    assert_eq!(keys.len(), 5);
    for (i, k) in keys.iter().enumerate() {
        assert!(k.is_rsa());
        assert!(keys[..i].iter().all(|o| o != k), "keys differ");
    }
    keys
}

fn modulus(key: &PublicKey) -> [u8; 512] {
    match key {
        PublicKey::Rsa4096(n) => **n,
        PublicKey::Ed25519(_) => panic!("not RSA"),
    }
}

fn cases() -> Vec<Case> {
    let text = include_str!("data/token_rsa/keygen_cases.txt");
    let mut out = Vec::with_capacity(CASES);
    for (i, line) in text.lines().enumerate() {
        let mut parts = line.split(' ');
        let (Some(k), Some(m), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            panic!("case {i}");
        };
        let key: usize = k.parse().expect("key index");
        assert_eq!(key, i % 5, "case {i} key");
        let sig = base64::decode(s.as_bytes()).expect("base64");
        out.push(Case {
            key,
            message: unhex(m),
            sig: sig.as_slice().try_into().expect("512-byte signature"),
        });
    }
    assert_eq!(out.len(), CASES);
    for needed in [0, 1, 111, 112, 113, 127, 128, 129, 239, 240, 1024, 4096] {
        assert!(out.iter().any(|c| c.message.len() == needed), "message length {needed}");
    }
    out
}

#[test]
fn keygen_frames_are_rebuilt_byte_for_byte() {
    let keys = keys();
    let cases = cases();
    let text = include_str!("data/token_rsa/keygen_frames.txt");
    let mut seen = 0;
    for (i, line) in text.lines().enumerate() {
        let (k, b64) = line.split_once(' ').expect("frame line");
        let key = &keys[k.parse::<usize>().expect("index")];
        let blob = base64::decode(b64.as_bytes()).expect("base64");
        assert_eq!(blob.len(), 1110);
        assert_eq!(Sig::framed_key(&blob).expect("framed key"), *key);
        let sig = Sig::from_blob(&blob, key).expect("entry");
        assert_eq!(sig.blob(), blob, "frame {i}");
        assert_eq!(sig.sig(), cases[i].sig.as_slice());
        assert_eq!(Sig::from_armored(sig.armored().as_bytes(), key).expect("armored"), sig);
        sig.verify(&cases[i].message).expect("verify");
        let other = &keys[(i + 1) % 5];
        assert!(Sig::from_blob(&blob, other).is_err());
        seen += 1;
    }
    assert_eq!(seen, 5);
}

#[test]
fn keygen_signatures_verify_and_tampering_fails() {
    let keys = keys();
    let moduli: Vec<[u8; 512]> = keys.iter().map(modulus).collect();
    let mut plus_n = 0;
    for (i, c) in cases().iter().enumerate() {
        let n = &moduli[c.key];
        let sig = Sig::new(keys[c.key].clone(), &c.sig).expect("sig");
        sig.verify(&c.message).unwrap_or_else(|e| panic!("case {i}: {e}"));
        rsa::verify_sshsig(n, NAMESPACE, &c.message, &c.sig).unwrap_or_else(|e| panic!("case {i}: {e}"));

        let mut s = c.sig;
        s[(i * 37) % 512] ^= 0x01;
        assert!(rsa::verify_sshsig(n, NAMESPACE, &c.message, &s).is_err(), "case {i} signature");
        if !c.message.is_empty() {
            let mut m = c.message.clone();
            let at = i % m.len();
            m[at] ^= 0x80;
            assert!(sig.verify(&m).is_err(), "case {i} message");
        }
        let mut m = c.message.clone();
        m.push(0);
        assert!(sig.verify(&m).is_err(), "case {i} longer message");
        let mut key = keys[c.key].bytes();
        key[i % 535] ^= 0x01;
        if let Ok(k) = PublicKey::from_bytes(&key) {
            let tampered = Sig::new(k, &c.sig).expect("sig");
            assert!(tampered.verify(&c.message).is_err(), "case {i} key byte {}", i % 535);
        }
        let other = (c.key + 1) % 5;
        assert!(rsa::verify_sshsig(&moduli[other], NAMESPACE, &c.message, &c.sig).is_err(), "case {i} other key");
        assert!(rsa::verify_sshsig(n, b"vellun", &c.message, &c.sig).is_err(), "case {i} namespace");

        // s + n, whenever it still fits in 512 bytes.
        let mut s_plus_n = [0u8; 512];
        let mut carry = 0u16;
        for j in (0..512).rev() {
            let v = u16::from(c.sig[j]) + u16::from(n[j]) + carry;
            s_plus_n[j] = v as u8;
            carry = v >> 8;
        }
        if carry == 0 {
            plus_n += 1;
            assert_eq!(
                rsa::verify_sshsig(n, NAMESPACE, &c.message, &s_plus_n),
                Err(Error::SignatureNotBelowModulus),
                "case {i} s + n"
            );
            assert!(Sig::new(keys[c.key].clone(), &s_plus_n).expect("sig").verify(&c.message).is_err());
        }
    }
    eprintln!("s + n fits in 512 bytes and is refused: {plus_n} of {CASES} cases");
    assert!(plus_n > 0);
}

#[test]
#[cfg_attr(debug_assertions, ignore = "every byte of every case is slow without optimization; run with --release")]
fn every_byte_of_every_case_is_bound() {
    let keys = keys();
    let mut tried = 0u64;
    for (i, c) in cases().iter().enumerate() {
        let n = modulus(&keys[c.key]);
        for at in 0..512 {
            let mut s = c.sig;
            s[at] ^= 0x01;
            assert!(rsa::verify_sshsig(&n, NAMESPACE, &c.message, &s).is_err(), "case {i} signature byte {at}");
            tried += 1;
        }
        for at in 0..c.message.len() {
            let mut m = c.message.clone();
            m[at] ^= 0x01;
            assert!(rsa::verify_sshsig(&n, NAMESPACE, &m, &c.sig).is_err(), "case {i} message byte {at}");
            tried += 1;
        }
        let key = keys[c.key].bytes();
        for at in 0..key.len() {
            let mut k = key.clone();
            k[at] ^= 0x01;
            match at.checked_sub(23) {
                None => assert!(PublicKey::from_bytes(&k).is_err(), "case {i} key prefix byte {at}"),
                Some(byte) => {
                    // Straight into rsa.rs: it refuses the even modulus itself.
                    let mut raw = n;
                    raw[byte] ^= 0x01;
                    let r = rsa::verify_sshsig(&raw, NAMESPACE, &c.message, &c.sig);
                    assert!(r.is_err(), "case {i} modulus byte {byte}");
                    if byte == 511 {
                        assert_eq!(r, Err(Error::BadModulus));
                        assert!(PublicKey::from_bytes(&k).is_err());
                    }
                }
            }
            tried += 1;
        }
        for at in 0..NAMESPACE.len() {
            let mut ns = NAMESPACE.to_vec();
            ns[at] ^= 0x01;
            assert!(rsa::verify_sshsig(&n, &ns, &c.message, &c.sig).is_err(), "case {i} namespace byte {at}");
            tried += 1;
        }
    }
    eprintln!("tampered inputs refused: {tried}");
}

/// Single-thread time of one verification, release build (target budget
/// is under 1 ms on modern desktop CPUs).
#[test]
#[ignore = "measurement: cargo test --release --test rsa_keygen -- --ignored --nocapture"]
fn verify_speed() {
    let keys = keys();
    let cases = cases();
    let sigs: Vec<Sig> = cases.iter().map(|c| Sig::new(keys[c.key].clone(), &c.sig).expect("sig")).collect();
    let runs = |label: &str, f: &dyn Fn(usize) -> bool| {
        let mut times: Vec<Duration> = Vec::with_capacity(CASES * 3);
        for round in 0..3 {
            for i in 0..CASES {
                let t = Instant::now();
                let ok = f(i);
                let d = t.elapsed();
                assert!(ok, "{label} case {i}");
                if round > 0 {
                    times.push(d);
                }
            }
        }
        times.sort();
        let total: Duration = times.iter().sum();
        let pick = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
        eprintln!(
            "{label}: {} runs, min {:?}, median {:?}, p99 {:?}, max {:?}, mean {:?}",
            times.len(),
            times[0],
            pick(0.5),
            pick(0.99),
            times[times.len() - 1],
            total / times.len() as u32
        );
        pick(0.5)
    };
    let full = runs("Sig::verify (SSHSIG signed data + SHA-512 + s^65537 mod n)", &|i| {
        sigs[i].verify(&cases[i].message).is_ok()
    });
    let moduli: Vec<[u8; 512]> = keys.iter().map(modulus).collect();
    runs("rsa::public_op (s^65537 mod n only)", &|i| {
        rsa::public_op(&moduli[cases[i].key], &cases[i].sig).is_ok()
    });
    assert!(full < Duration::from_millis(1), "median {full:?} is not under 1 ms");
}
