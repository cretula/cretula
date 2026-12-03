// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SSHSIG parser checks and signatures produced by `ssh-keygen -Y sign`.
//!
//! The files under `tests/data/sshsig/` are a public key, the messages, and
//! the armored signatures. The signing secret that produced them is not stored.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use cretula::base64;
use cretula::ed25519;
use cretula::rand::SplitMix64;
use cretula::sshsig::{self, Error, Signature};

const NAMESPACE: &[u8] = b"cretula";
const CASES: usize = 1000;
const RANDOM_INPUTS: u32 = 100_000;

/// RFC 8032 TEST 1 public key. It is on the curve and not small-order.
const SAMPLE_PK: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
/// `R` from the same vector, so decoding reaches the equation.
const SAMPLE_SIG: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("data").join("sshsig")
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_string(out: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("test string fits");
    push_u32(out, len);
    out.extend_from_slice(data);
}

fn typed(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_string(&mut out, b"ssh-ed25519");
    push_string(&mut out, raw);
    out
}

fn blob_with(hash_alg: &[u8], namespace: &[u8], key: &[u8], signature: &[u8]) -> Vec<u8> {
    blob_raw(hash_alg, namespace, key, b"", &typed(signature))
}

fn blob_raw(hash_alg: &[u8], namespace: &[u8], key: &[u8], reserved: &[u8], sig_blob: &[u8]) -> Vec<u8> {
    let mut out = b"SSHSIG".to_vec();
    push_u32(&mut out, 1);
    push_string(&mut out, &typed(key));
    push_string(&mut out, namespace);
    push_string(&mut out, reserved);
    push_string(&mut out, hash_alg);
    push_string(&mut out, sig_blob);
    out
}

/// A structurally valid blob. `S` is 1, so the Ed25519 equation does not hold.
fn sample_blob() -> Vec<u8> {
    blob_with(b"sha512", NAMESPACE, &SAMPLE_PK, &SAMPLE_SIG)
}

fn armor(blob: &[u8]) -> Vec<u8> {
    let body = base64::encode(blob);
    let mut out = b"-----BEGIN SSH SIGNATURE-----\n".to_vec();
    for chunk in body.as_bytes().chunks(70) {
        out.extend_from_slice(chunk);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END SSH SIGNATURE-----\n");
    out
}

struct Case {
    message: Vec<u8>,
    armored: Vec<u8>,
    signature: Signature,
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

fn load_cases() -> (Vec<u8>, Vec<Case>) {
    let dir = data_dir();
    let public_line = std::fs::read(dir.join("key.pub")).expect("public key file");
    let public_key = sshsig::parse_public_key(&public_line).expect("public key line");
    assert_eq!(public_key.comment, b"test");
    let text = std::fs::read_to_string(dir.join("cases.txt")).expect("case file");
    let mut cases = Vec::with_capacity(CASES);
    for (index, line) in text.lines().enumerate() {
        let Some((msg_hex, sig_b64)) = line.split_once(' ') else {
            panic!("case {index} has no separator");
        };
        let message = decode_hex(msg_hex);
        let blob = base64::decode(sig_b64.as_bytes()).unwrap_or_else(|err| panic!("case {index}: {err}"));
        let signature = sshsig::parse_blob(&blob).unwrap_or_else(|err| panic!("case {index}: {err}"));
        assert_eq!(signature.public_key, public_key.key, "case {index} embedded key");
        assert_eq!(signature.namespace, NAMESPACE, "case {index} namespace");
        assert_eq!(signature.hash_algorithm, b"sha512", "case {index} hash");
        assert!(signature.reserved.is_empty(), "case {index} reserved");
        cases.push(Case { message, armored: armor(&blob), signature });
    }
    assert_eq!(cases.len(), CASES);
    let lengths: Vec<usize> = cases.iter().map(|case| case.message.len()).collect();
    for needed in [0, 1, 111, 112, 127, 128, 1024, 4096] {
        assert!(lengths.contains(&needed), "missing message length {needed}");
    }
    (public_key.key.to_vec(), cases)
}

fn with_crlf(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 8);
    for &byte in input {
        if byte == b'\n' {
            out.push(b'\r');
        }
        out.push(byte);
    }
    out
}

#[test]
fn parser_rejects_malformed_blobs() {
    let blob = sample_blob();
    let parsed = sshsig::parse_blob(&blob).expect("sample blob");
    assert_eq!(parsed.namespace, NAMESPACE);
    assert_eq!(parsed.public_key, SAMPLE_PK);
    assert_eq!(parsed.signature, SAMPLE_SIG);
    assert!(parsed.reserved.is_empty());
    assert_eq!(sshsig::parse_armored(&armor(&blob)).expect("armor"), parsed);
    assert_eq!(sshsig::parse_armored(&with_crlf(&armor(&blob))).expect("crlf"), parsed);

    assert_eq!(sshsig::parse_blob(b""), Err(Error::Truncated));
    assert_eq!(sshsig::parse_blob(b"SSHSIG"), Err(Error::Truncated));
    assert_eq!(sshsig::parse_blob(b"NOTSIG\x00\x00\x00\x01"), Err(Error::BadMagic));

    let mut version = blob.clone();
    version[6..10].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(sshsig::parse_blob(&version), Err(Error::BadVersion(0)));
    version[6..10].copy_from_slice(&2u32.to_be_bytes());
    assert_eq!(sshsig::parse_blob(&version), Err(Error::BadVersion(2)));

    let mut huge = b"SSHSIG".to_vec();
    push_u32(&mut huge, 1);
    push_u32(&mut huge, u32::MAX);
    assert_eq!(sshsig::parse_blob(&huge), Err(Error::Truncated));

    let empty_ns = blob_with(b"sha512", b"", &SAMPLE_PK, &SAMPLE_SIG);
    assert_eq!(sshsig::parse_blob(&empty_ns), Err(Error::EmptyNamespace));

    let bad_hash = blob_with(b"sha1xx", NAMESPACE, &SAMPLE_PK, &SAMPLE_SIG);
    assert_eq!(sshsig::parse_blob(&bad_hash), Err(Error::UnsupportedHash));
    assert_eq!(
        sshsig::parse_blob(&blob_with(b"sha256", NAMESPACE, &SAMPLE_PK, &SAMPLE_SIG)),
        Err(Error::UnsupportedHash)
    );

    let long_sig = blob_with(b"sha512", NAMESPACE, &SAMPLE_PK, &[0u8; 65]);
    assert_eq!(sshsig::parse_blob(&long_sig), Err(Error::BadSignature));
    let mut trailed = typed(&SAMPLE_SIG);
    trailed.push(0);
    let trailed = blob_raw(b"sha512", NAMESPACE, &SAMPLE_PK, b"", &trailed);
    assert_eq!(sshsig::parse_blob(&trailed), Err(Error::BadSignature));

    let mut trailing = blob.clone();
    trailing.push(0);
    assert_eq!(sshsig::parse_blob(&trailing), Err(Error::TrailingBytes));

    let short_sig = blob_with(b"sha512", NAMESPACE, &SAMPLE_PK, &[0x22; 63]);
    assert_eq!(sshsig::parse_blob(&short_sig), Err(Error::BadSignature));

    let mut wrong_type = Vec::new();
    push_string(&mut wrong_type, b"ssh-rsa");
    push_string(&mut wrong_type, &[0x11; 32]);
    let mut wrong_key = b"SSHSIG".to_vec();
    push_u32(&mut wrong_key, 1);
    push_string(&mut wrong_key, &wrong_type);
    push_string(&mut wrong_key, NAMESPACE);
    push_string(&mut wrong_key, b"");
    push_string(&mut wrong_key, b"sha512");
    push_string(&mut wrong_key, &typed(&SAMPLE_SIG));
    assert_eq!(sshsig::parse_blob(&wrong_key), Err(Error::BadPublicKey));

    assert_eq!(sshsig::parse_armored(b""), Err(Error::BadArmor));
    assert_eq!(sshsig::parse_armored(b"-----BEGIN SSH SIGNATURE-----"), Err(Error::BadArmor));
    let mut junk = armor(&blob);
    junk.extend_from_slice(b"nope");
    assert_eq!(sshsig::parse_armored(&junk), Err(Error::BadArmor));
    let mut spaced = armor(&blob);
    spaced.insert(30, b' ');
    assert!(matches!(sshsig::parse_armored(&spaced), Err(Error::Base64(_))));

    assert_eq!(sshsig::verify(&[0x33; 32], NAMESPACE, b"msg", &parsed), Err(Error::KeyMismatch));
    assert_eq!(
        sshsig::verify(&[0x11; 32], b"other", b"msg", &parsed),
        Err(Error::NamespaceMismatch)
    );
    assert_eq!(sshsig::verify(&SAMPLE_PK[..31], NAMESPACE, b"msg", &parsed), Err(Error::BadPublicKey));
    assert_eq!(
        sshsig::verify(&SAMPLE_PK, NAMESPACE, b"msg", &parsed),
        Err(Error::Signature(ed25519::Error::EquationFailed))
    );

    let line_blob = typed(&[0x44; 32]);
    let line = format!("ssh-ed25519 {} test\n", base64::encode(&line_blob));
    let key = sshsig::parse_public_key(line.as_bytes()).expect("public key line");
    assert_eq!(key.key, [0x44; 32]);
    assert_eq!(key.comment, b"test");
    assert_eq!(sshsig::parse_public_key(b"ssh-rsa AAAA comment"), Err(Error::UnexpectedKeyType));
    assert_eq!(sshsig::parse_public_key(b""), Err(Error::BadPublicKey));
    assert_eq!(sshsig::parse_public_key(b"ssh-ed25519"), Err(Error::BadPublicKey));
    assert_eq!(sshsig::parse_public_key(b"ssh-ed25519 AAAA\nBBBB"), Err(Error::BadPublicKey));
}

#[test]
fn generated_signatures_verify_and_tamper_fails() {
    let (public_key, cases) = load_cases();
    assert_eq!(cases.len(), CASES);
    for (index, case) in cases.iter().enumerate() {
        if index.is_multiple_of(100) {
            eprintln!("sshsig case {index}");
        }
        sshsig::verify(&public_key, NAMESPACE, &case.message, &case.signature)
            .unwrap_or_else(|err| panic!("case {index}: {err}"));
        sshsig::verify_armored(&public_key, NAMESPACE, &case.message, &case.armored)
            .unwrap_or_else(|err| panic!("armored case {index}: {err}"));

        let mut reserved = case.signature.clone();
        reserved.reserved = b"ignored".to_vec();
        sshsig::verify(&public_key, NAMESPACE, &case.message, &reserved)
            .unwrap_or_else(|err| panic!("reserved case {index}: {err}"));

        for byte in 0..case.signature.signature.len() {
            let mut bad = case.signature.clone();
            bad.signature[byte] ^= 0x01;
            assert!(
                sshsig::verify(&public_key, NAMESPACE, &case.message, &bad).is_err(),
                "case {index} signature byte {byte}"
            );
        }
        for byte in 0..case.message.len() {
            let mut bad = case.message.clone();
            bad[byte] ^= 0x01;
            assert!(
                sshsig::verify(&public_key, NAMESPACE, &bad, &case.signature).is_err(),
                "case {index} message byte {byte}"
            );
        }
        for byte in 0..NAMESPACE.len() {
            let mut ns = NAMESPACE.to_vec();
            ns[byte] ^= 0x01;
            assert_eq!(
                sshsig::verify(&public_key, &ns, &case.message, &case.signature),
                Err(Error::NamespaceMismatch),
                "case {index} namespace byte {byte}"
            );
            let mut bound = case.signature.clone();
            bound.namespace.clone_from(&ns);
            assert!(
                sshsig::verify(&public_key, &ns, &case.message, &bound).is_err(),
                "case {index} bound namespace byte {byte}"
            );
        }
    }
}

#[test]
fn other_valid_public_key_does_not_verify() {
    let (public_key, cases) = load_cases();
    let other_line = std::fs::read(data_dir().join("other.pub")).expect("second public key");
    let other = sshsig::parse_public_key(&other_line).expect("second public key line");
    assert_eq!(other.comment, b"other");
    assert_ne!(other.key.as_slice(), public_key.as_slice());
    let case = &cases[0];
    assert_eq!(
        sshsig::verify(&other.key, NAMESPACE, &case.message, &case.signature),
        Err(Error::KeyMismatch)
    );
}

#[test]
fn outer_reserved_is_not_covered_by_the_signature() {
    let (public_key, cases) = load_cases();
    let case = &cases[0];
    let wire = blob_raw(
        b"sha512",
        NAMESPACE,
        &public_key,
        b"ignored",
        &typed(&case.signature.signature),
    );
    let parsed = sshsig::parse_blob(&wire).expect("reserved blob");
    assert_eq!(parsed.reserved, b"ignored");
    sshsig::verify(&public_key, NAMESPACE, &case.message, &parsed)
        .unwrap_or_else(|err| panic!("{err}"));
}

#[test]
fn real_sha256_signature_is_unsupported() {
    let dir = data_dir();
    let armored = std::fs::read(dir.join("sha256.sig")).expect("sha256 signature");
    assert_eq!(sshsig::parse_armored(&armored), Err(Error::UnsupportedHash));
    let public_line = std::fs::read(dir.join("key.pub")).expect("public key file");
    let public_key = sshsig::parse_public_key(&public_line).expect("public key line");
    let message = std::fs::read(dir.join("sha256.msg")).expect("sha256 message");
    assert_eq!(
        sshsig::verify_armored(&public_key.key, NAMESPACE, &message, &armored),
        Err(Error::UnsupportedHash)
    );
}

#[test]
fn random_parser_inputs_do_not_panic() {
    let mut rng = SplitMix64::new(0xE4ED_2551_9A5E);
    let mut accepted = 0u32;
    for _ in 0..RANDOM_INPUTS {
        let len = rng.next_below(300) as usize;
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }
        accepted += u32::from(sshsig::parse_armored(std::hint::black_box(&buf)).is_ok());
        accepted += u32::from(sshsig::parse_public_key(std::hint::black_box(&buf)).is_ok());
        accepted += u32::from(sshsig::parse_blob(std::hint::black_box(&buf)).is_ok());
    }
    let blob = sample_blob();
    for len in 0..blob.len() {
        assert!(sshsig::parse_blob(std::hint::black_box(&blob[..len])).is_err());
    }
    std::hint::black_box(accepted);
}
