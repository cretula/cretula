// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `sshsig::verify_armored_key` against signatures made by `ssh-keygen -Y
//! sign -n cretula-file-test` with throwaway keys.
//!
//! Files under `tests/data/verify_armored_key/`, all public: the signed
//! `message.txt`, and for each of Ed25519, RSA-4096, RSA-2048, and ECDSA
//! P-256 the `.pub` line and the armored `.sig` over the message;
//! `ed25519-other.pub` is a second Ed25519 key. The secret keys were
//! deleted after signing.

#![forbid(unsafe_code)]

use cretula::base64;
use cretula::sshsig::{self, Error, KeyKind};

const NS: &[u8] = b"cretula-file-test";
const MESSAGE: &[u8] = include_bytes!("data/verify_armored_key/message.txt");
const ED_PUB: &[u8] = include_bytes!("data/verify_armored_key/ed25519.pub");
const ED_SIG: &[u8] = include_bytes!("data/verify_armored_key/ed25519.sig");
const ED_OTHER_PUB: &[u8] = include_bytes!("data/verify_armored_key/ed25519-other.pub");
const RSA_PUB: &[u8] = include_bytes!("data/verify_armored_key/rsa4096.pub");
const RSA_SIG: &[u8] = include_bytes!("data/verify_armored_key/rsa4096.sig");
const RSA2048_PUB: &[u8] = include_bytes!("data/verify_armored_key/rsa2048.pub");
const RSA2048_SIG: &[u8] = include_bytes!("data/verify_armored_key/rsa2048.sig");
const ECDSA_PUB: &[u8] = include_bytes!("data/verify_armored_key/ecdsa.pub");
const ECDSA_SIG: &[u8] = include_bytes!("data/verify_armored_key/ecdsa.sig");

fn check(line: &[u8], namespace: &[u8], message: &[u8], armored: &[u8]) -> Result<KeyKind, Error> {
    sshsig::verify_armored_key(line, namespace, message, armored)
}

/// The type and Base64 fields of a `.pub` line.
fn fields(line: &[u8]) -> (String, String) {
    let text = std::str::from_utf8(line).expect("utf-8");
    let mut it = text.split_whitespace();
    let ty = it.next().expect("type").to_owned();
    let b64 = it.next().expect("base64").to_owned();
    (ty, b64)
}

fn key_blob(line: &[u8]) -> Vec<u8> {
    base64::decode(fields(line).1.as_bytes()).expect("key base64")
}

fn line(ty: &str, blob: &[u8]) -> Vec<u8> {
    format!("{ty} {} test\n", base64::encode(blob)).into_bytes()
}

/// `prefix` before the type and Base64 fields of `pub_line`.
fn signer(prefix: &str, pub_line: &[u8]) -> Vec<u8> {
    let (ty, b64) = fields(pub_line);
    format!("{prefix} {ty} {b64} comment\n").into_bytes()
}

fn put_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).expect("len").to_be_bytes());
    out.extend_from_slice(data);
}

/// The fields of a framed signature, to rebuild with one of them changed.
struct Parts {
    key_blob: Vec<u8>,
    namespace: Vec<u8>,
    reserved: Vec<u8>,
    hash: Vec<u8>,
    sig_type: Vec<u8>,
    sig: Vec<u8>,
}

fn parts(armored: &[u8]) -> Parts {
    let f = sshsig::parse_frame(&sshsig::dearmor(armored).expect("armor")).expect("frame");
    Parts {
        key_blob: f.key_blob,
        namespace: f.namespace,
        reserved: f.reserved,
        hash: f.hash_algorithm,
        sig_type: f.sig_type,
        sig: f.sig,
    }
}

fn rebuild(p: &Parts) -> Vec<u8> {
    let mut sig = Vec::new();
    put_string(&mut sig, &p.sig_type);
    put_string(&mut sig, &p.sig);
    let mut out = b"SSHSIG".to_vec();
    out.extend_from_slice(&1u32.to_be_bytes());
    for field in [&p.key_blob, &p.namespace, &p.reserved, &p.hash, &sig] {
        put_string(&mut out, field);
    }
    sshsig::armor(&out).into_bytes()
}

fn changed(armored: &[u8], change: impl FnOnce(&mut Parts)) -> Vec<u8> {
    let mut p = parts(armored);
    change(&mut p);
    rebuild(&p)
}

fn crlf(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in text {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

#[test]
fn ed25519_good() {
    assert_eq!(check(ED_PUB, NS, MESSAGE, ED_SIG), Ok(KeyKind::Ed25519));
    assert_eq!(check(&crlf(ED_PUB), NS, MESSAGE, &crlf(ED_SIG)), Ok(KeyKind::Ed25519));
    // The signature is the engine's one fixed frame.
    let p = parts(ED_SIG);
    let blob = sshsig::frame_blob(&p.key_blob, NS, b"ssh-ed25519", &p.sig).expect("blob");
    assert_eq!(sshsig::armor(&blob).as_bytes(), ED_SIG);
    eprintln!("ed25519: good, {} B message", MESSAGE.len());
}

#[test]
fn rsa4096_good() {
    assert_eq!(check(RSA_PUB, NS, MESSAGE, RSA_SIG), Ok(KeyKind::Rsa4096));
    assert_eq!(check(&crlf(RSA_PUB), NS, MESSAGE, &crlf(RSA_SIG)), Ok(KeyKind::Rsa4096));
    let p = parts(RSA_SIG);
    assert_eq!(p.sig_type, b"rsa-sha2-512");
    assert_eq!(p.sig.len(), 512);
    assert_eq!(key_blob(RSA_PUB).len(), 535);
    let blob = sshsig::frame_blob(&p.key_blob, NS, b"rsa-sha2-512", &p.sig).expect("blob");
    assert_eq!(sshsig::armor(&blob).as_bytes(), RSA_SIG);
    eprintln!("rsa4096: good, {} B message", MESSAGE.len());
}

#[test]
fn wrong_namespace() {
    let mut nul = NS.to_vec();
    nul.push(0);
    for (pub_line, sig) in [(ED_PUB, ED_SIG), (RSA_PUB, RSA_SIG)] {
        let names: [&[u8]; 5] = [b"cretula-release", b"cretula-file", b"cretula-file-test2", b"CRETULA-FILE-TEST", &nul];
        for ns in names {
            assert_eq!(check(pub_line, ns, MESSAGE, sig), Err(Error::NamespaceMismatch), "{ns:?}");
        }
        // The frame relabeled to another namespace: refused for NS, and for
        // the new label the signature (over NS) does not hold.
        let relabeled = changed(sig, |p| p.namespace = b"cretula-release".to_vec());
        assert_eq!(check(pub_line, NS, MESSAGE, &relabeled), Err(Error::NamespaceMismatch));
        let got = check(pub_line, b"cretula-release", MESSAGE, &relabeled);
        assert!(matches!(got, Err(Error::Signature(_) | Error::RsaSignature)), "{got:?}");
    }
}

#[test]
fn tampered_file() {
    let mut appended = MESSAGE.to_vec();
    appended.push(b'\n');
    let mut flipped = MESSAGE.to_vec();
    flipped[0] ^= 0x20;
    let truncated = &MESSAGE[..MESSAGE.len() - 1];
    let messages: [&[u8]; 4] = [&appended, &flipped, truncated, b""];
    for message in messages {
        assert!(matches!(check(ED_PUB, NS, message, ED_SIG), Err(Error::Signature(_))));
        assert_eq!(check(RSA_PUB, NS, message, RSA_SIG), Err(Error::RsaSignature));
    }
    // A changed signature byte.
    for at in [0, 31, 63] {
        let ed = changed(ED_SIG, |p| p.sig[at] ^= 1);
        assert!(matches!(check(ED_PUB, NS, MESSAGE, &ed), Err(Error::Signature(_))), "ed byte {at}");
    }
    for at in [0, 200, 511] {
        let rsa = changed(RSA_SIG, |p| p.sig[at] ^= 1);
        assert_eq!(check(RSA_PUB, NS, MESSAGE, &rsa), Err(Error::RsaSignature), "rsa byte {at}");
    }
}

#[test]
fn wrong_key() {
    assert_eq!(check(ED_OTHER_PUB, NS, MESSAGE, ED_SIG), Err(Error::KeyMismatch));
    assert_eq!(check(ED_PUB, NS, MESSAGE, RSA_SIG), Err(Error::KeyMismatch));
    assert_eq!(check(RSA_PUB, NS, MESSAGE, ED_SIG), Err(Error::KeyMismatch));
    // The other key framed in, the signature still the first key's.
    let swapped = changed(ED_SIG, |p| p.key_blob = key_blob(ED_OTHER_PUB));
    assert!(matches!(check(ED_OTHER_PUB, NS, MESSAGE, &swapped), Err(Error::Signature(_))));
    // An RSA signature moved under the RSA key from another RSA key's frame.
    let rsa2048_frame = changed(RSA2048_SIG, |p| p.key_blob = key_blob(RSA_PUB));
    assert_eq!(check(RSA_PUB, NS, MESSAGE, &rsa2048_frame), Err(Error::BadSignature));
}

#[test]
fn unsupported_key_kinds() {
    // ssh-keygen made these and they are well-formed frames.
    for sig in [RSA2048_SIG, ECDSA_SIG] {
        assert_eq!(parts(sig).namespace, NS);
    }
    let mut e3 = key_blob(RSA_PUB);
    assert_eq!(&e3[11..18], &[0, 0, 0, 3, 1, 0, 1]);
    e3[17] = 3;
    let mut even = key_blob(RSA_PUB);
    let last = even.len() - 1;
    even[last] &= 0xfe;
    let mut dss = Vec::new();
    put_string(&mut dss, b"ssh-dss");
    put_string(&mut dss, &[1; 129]);
    let cases: [(&str, Vec<u8>, &[u8]); 5] = [
        ("rsa2048", RSA2048_PUB.to_vec(), RSA2048_SIG),
        ("ecdsa", ECDSA_PUB.to_vec(), ECDSA_SIG),
        ("rsa4096 e=3", line("ssh-rsa", &e3), RSA_SIG),
        ("rsa4096 even", line("ssh-rsa", &even), RSA_SIG),
        ("ssh-dss", line("ssh-dss", &dss), ED_SIG),
    ];
    for (name, pub_line, sig) in &cases {
        assert_eq!(check(pub_line, NS, MESSAGE, sig), Err(Error::UnsupportedKey), "{name}");
        // Refused from the key alone, before the signature is read.
        assert_eq!(check(pub_line, NS, MESSAGE, b""), Err(Error::UnsupportedKey), "{name} no sig");
        assert_eq!(check(&signer("release-1", pub_line), NS, MESSAGE, sig), Err(Error::UnsupportedKey), "{name} as");
    }
}

#[test]
fn empty_namespace() {
    for (pub_line, sig) in [(ED_PUB, ED_SIG), (RSA_PUB, RSA_SIG)] {
        assert_eq!(check(pub_line, b"", MESSAGE, sig), Err(Error::EmptyNamespace));
        assert_eq!(check(&signer("release-1", pub_line), b"", MESSAGE, sig), Err(Error::EmptyNamespace));
        let empty_frame = changed(sig, |p| p.namespace.clear());
        assert_eq!(check(pub_line, NS, MESSAGE, &empty_frame), Err(Error::EmptyNamespace));
    }
}

#[test]
fn allowed_signers_lines() {
    let ok: [(&str, &[u8], KeyKind); 8] = [
        ("release-1", ED_PUB, KeyKind::Ed25519),
        ("release-1", RSA_PUB, KeyKind::Rsa4096),
        ("release-1,release-2", RSA_PUB, KeyKind::Rsa4096),
        ("\"release 1\"", ED_PUB, KeyKind::Ed25519),
        ("release-1 namespaces=\"cretula-file-test\"", ED_PUB, KeyKind::Ed25519),
        ("release-1 namespaces=\"cretula-release,cretula-file-test\"", RSA_PUB, KeyKind::Rsa4096),
        ("release-1 NAMESPACES=\"cretula-file-test\"", ED_PUB, KeyKind::Ed25519),
        ("release-1\tnamespaces=\"cretula-file-test\"", RSA_PUB, KeyKind::Rsa4096),
    ];
    for (prefix, pub_line, kind) in ok {
        let sig = if kind == KeyKind::Ed25519 { ED_SIG } else { RSA_SIG };
        assert_eq!(check(&signer(prefix, pub_line), NS, MESSAGE, sig), Ok(kind), "{prefix}");
    }
    // The key of the line is the one compared.
    assert_eq!(check(&signer("release-1", ED_OTHER_PUB), NS, MESSAGE, ED_SIG), Err(Error::KeyMismatch));
    // namespaces= that does not list the asked namespace.
    for prefix in ["release-1 namespaces=\"cretula-release\"", "release-1 namespaces=\"cretula-file\""] {
        assert_eq!(check(&signer(prefix, ED_PUB), NS, MESSAGE, ED_SIG), Err(Error::NamespaceMismatch), "{prefix}");
    }
    for prefix in [
        "release-1 cert-authority",
        "release-1 valid-after=\"20260101\"",
        "release-1 valid-before=\"20990101\"",
        "release-1 namespaces=\"cretula-*\"",
        "release-1 namespaces=\"!cretula-release,cretula-file-test\"",
        "release-1 namespaces=\"cretula-file-test\",cert-authority",
        "release-1 namespaces=\"\"",
        "release-1 namespaces=cretula-file-test",
        "release-1 no-touch-required",
    ] {
        assert_eq!(
            check(&signer(prefix, ED_PUB), NS, MESSAGE, ED_SIG),
            Err(Error::UnsupportedSignerOption),
            "{prefix}"
        );
    }
    let (ed_ty, ed_b64) = fields(ED_PUB);
    let two_lines = [ED_PUB, ED_PUB].concat();
    let bad: [Vec<u8>; 9] = [
        b"".to_vec(),
        b"# release-1 ssh-ed25519 AAAA".to_vec(),
        format!("#release-1 {ed_ty} {ed_b64}").into_bytes(),
        b"release-1".to_vec(),
        format!("release-1 {ed_ty}").into_bytes(),
        format!("release-1 ssh-rsa {ed_b64}").into_bytes(),
        format!("ssh-rsa {ed_b64}").into_bytes(),
        format!("release-1 a b {ed_ty} {ed_b64}").into_bytes(),
        two_lines,
    ];
    for b in &bad {
        assert_eq!(check(b, NS, MESSAGE, ED_SIG), Err(Error::BadPublicKey), "{}", String::from_utf8_lossy(b));
    }
    // Options where the principals belong, or run into a quoted principal,
    // are refused rather than skipped (they would otherwise not apply).
    for prefix in [
        "namespaces=\"cretula-release\"",
        "cert-authority",
        "CERT-AUTHORITY",
        "valid-before=\"20000101\"",
        "no-touch-required",
        "\"release-1\"namespaces=\"cretula-release\"",
        "\"release-1\"cert-authority",
        "\"\"",
        "release-1\"x\"",
        "\"release-1\" cert-authority,namespaces=\"cretula-file-test\"",
        "namespaces=\"cretula-file-test\" cert-authority",
    ] {
        let line = signer(prefix, ED_PUB);
        let got = check(&line, NS, MESSAGE, ED_SIG);
        assert!(
            matches!(got, Err(Error::BadPublicKey | Error::UnsupportedSignerOption)),
            "{prefix}: {got:?}"
        );
        assert_eq!(check(&signer(prefix, RSA_PUB), NS, MESSAGE, RSA_SIG), got, "{prefix} rsa");
    }
    assert_eq!(
        check(&signer("namespaces=\"cretula-release\"", ED_PUB), NS, MESSAGE, ED_SIG),
        Err(Error::BadPublicKey)
    );
    assert_eq!(check(&signer("cert-authority", ED_PUB), NS, MESSAGE, ED_SIG), Err(Error::BadPublicKey));
}

#[test]
fn frame_rules() {
    let reserved = changed(ED_SIG, |p| p.reserved = b"x".to_vec());
    assert_eq!(check(ED_PUB, NS, MESSAGE, &reserved), Err(Error::ReservedNotEmpty));
    let sha256 = changed(RSA_SIG, |p| p.hash = b"sha256".to_vec());
    assert_eq!(check(RSA_PUB, NS, MESSAGE, &sha256), Err(Error::UnsupportedHash));
    let types: [&[u8]; 3] = [b"ssh-rsa", b"rsa-sha2-256", b"ssh-ed25519"];
    for ty in types {
        let typed = changed(RSA_SIG, |p| p.sig_type = ty.to_vec());
        assert_eq!(check(RSA_PUB, NS, MESSAGE, &typed), Err(Error::UnexpectedKeyType), "{ty:?}");
    }
    let ed_typed = changed(ED_SIG, |p| p.sig_type = b"rsa-sha2-512".to_vec());
    assert_eq!(check(ED_PUB, NS, MESSAGE, &ed_typed), Err(Error::UnexpectedKeyType));
    let short = changed(RSA_SIG, |p| {
        p.sig.remove(0);
    });
    assert_eq!(check(RSA_PUB, NS, MESSAGE, &short), Err(Error::BadSignature));
    let long = changed(ED_SIG, |p| p.sig.push(0));
    assert_eq!(check(ED_PUB, NS, MESSAGE, &long), Err(Error::BadSignature));
    assert_eq!(check(ED_PUB, NS, MESSAGE, b""), Err(Error::BadArmor));
    assert_eq!(check(ED_PUB, NS, MESSAGE, &ED_SIG[1..]), Err(Error::BadArmor));
}
