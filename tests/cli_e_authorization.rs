// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Maintenance authorization shared by rebuild (tag 2) and
//! compact (tag 1): the frozen version 1 preimage and carrier
//! bytes, strict parsing, the signature against the effective anchor, the
//! three-count role matrix, staleness, expiry, and domain isolation from
//! other signed messages. Every key here is made inside the test from a
//! fixed seed and is test only.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::evidence::{
    AnchorStatement, AnchorView, DOMAIN_ANCHOR, DOMAIN_CLAIM_SIG, DOMAIN_FREEZE_SIG, DOMAIN_GRANT_SIG, DOMAIN_SEAL,
    DOMAIN_SUSPEND_SIG, NAMESPACE, PublicKey, Sig, freeze_signing_message, verify_anchor_chain,
};
use cretula::hash::sha256::sha256;
use cretula::rebuild_authorization::{
    AuthRole, Authorization, Authorized, Counts, DOMAIN, Expected, MAX_AUTHORIZATION_LEN, MAX_LIFETIME_MS, MAX_PREIMAGE_LEN,
    MAX_SSHSIG_LEN, Operation, Preimage, Reject, key_fingerprint, required_role, verify,
};
#[cfg(feature = "raw")]
use cretula::rebuild_authorization::{verify_at, verify_with_clock};
use cretula::sshsig;
use std::time::{SystemTime, UNIX_EPOCH};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const MNT2: u8 = 0x45;
const AUTO: u8 = 0x77;
const STRANGER: u8 = 0x99;

const UUID: [u8; 16] = [7; 16];
/// An hour from now: inside the 7-day lifetime cap.
fn far() -> i64 {
    now() + 3_600_000
}

fn now() -> i64 {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis();
    i64::try_from(ms).expect("ms")
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement, signer: u8) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("anchor message");
    a.sigs = vec![Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg))];
    a
}

fn genesis() -> AnchorStatement {
    sign_anchor(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[OWN]),
            maintainer_keys: keys(&[MNT]),
            release_keys: keys(&[REL]),
            automation_keys: keys(&[AUTO]),
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        OWN,
    )
}

/// The effective anchor: owner `OWN`, maintainer `MNT`.
fn anchor() -> AnchorView {
    let s0 = genesis();
    verify_anchor_chain(std::slice::from_ref(&s0), &s0.id().expect("id"), None).expect("chain").latest()
}

/// The next statement replaces maintainer `MNT` with `MNT2`.
fn anchor_mnt_replaced() -> AnchorView {
    let s0 = genesis();
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = keys(&[MNT2]);
    let s1 = sign_anchor(s1, OWN);
    verify_anchor_chain(&[s0.clone(), s1], &s0.id().expect("id"), None).expect("chain").latest()
}

fn plan(b: u8) -> Hash {
    Hash([b; 32])
}

fn counts(refs: u64, commits: u64, versions: u64) -> Counts {
    Counts { refs, commits, versions }
}

fn pre(operation: Operation, role: AuthRole, signer: u8, counts: Counts, expires_ms: i64) -> Preimage {
    Preimage {
        operation,
        store_uuid: UUID,
        plan_hash: plan(1),
        counts,
        role,
        key_fingerprint: key_fingerprint(&epk(signer)),
        expires_ms,
    }
}

fn sig_blob(signer: u8, msg: &[u8]) -> Vec<u8> {
    Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, msg)).blob()
}

fn carrier(preimage: &[u8], sshsig: &[u8]) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("preimage".to_owned(), Value::Bytes(preimage.to_vec())),
        ("sshsig".to_owned(), Value::Bytes(sshsig.to_vec())),
    ]))
    .expect("carrier")
}

fn file(signer: u8, p: &Preimage) -> Vec<u8> {
    let msg = p.encode().expect("preimage");
    Authorization::new(&msg, &sig_blob(signer, &msg)).expect("authorization").encode()
}

fn expected(op: Operation, c: Counts, history_only: bool) -> Expected {
    match op {
        Operation::Compact => Expected::compact(UUID, plan(1), c),
        Operation::Rebuild => Expected::rebuild(UUID, plan(1), c, history_only),
    }
}

fn exit(r: &Result<Authorized, Reject>) -> u8 {
    match r {
        Ok(_) => 0,
        Err(e) => e.exit_code(),
    }
}

/// The ten preimage values of a valid version 1 preimage, in order.
fn good_items() -> Vec<Value> {
    vec![
        Value::Int(1),
        Value::Int(1),
        Value::Bytes(UUID.to_vec()),
        Value::Bytes(vec![1; 32]),
        Value::Int(0),
        Value::Int(0),
        Value::Int(0),
        Value::Str("maintainer".to_owned()),
        Value::Bytes(vec![2; 32]),
        Value::Int(far()),
    ]
}

fn raw_preimage(items: Vec<Value>) -> Vec<u8> {
    [DOMAIN, &ce::encode(&Value::List(items)).expect("ce")].concat()
}

#[test]
fn preimage_v1_bytes_are_frozen() {
    let p = Preimage {
        operation: Operation::Compact,
        store_uuid: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        plan_hash: Hash([0x11; 32]),
        counts: Counts::ZERO,
        role: AuthRole::Maintainer,
        key_fingerprint: Hash([0x22; 32]),
        expires_ms: 1_800_000_000_000,
    };
    let mut want = b"cretula/v1/maintenance-authorization\0".to_vec();
    want.extend(unhex("070a 0302 0302 0610 000102030405060708090a0b0c0d0e0f 0620"));
    want.extend([0x11; 32]);
    want.extend(unhex("0300 0300 0300 050a 6d61696e7461696e6572 0620"));
    want.extend([0x22; 32]);
    want.extend(unhex("03 80c0e285e368"));
    assert_eq!(want.len(), 154);
    assert_eq!(DOMAIN, b"cretula/v1/maintenance-authorization\0");
    assert_eq!(p.encode().expect("encode"), want);
    assert_eq!(Preimage::parse(&want).expect("parse"), p);

    // Tag 2, owner, counts 1/2/3: only those values move.
    let q = Preimage {
        operation: Operation::Rebuild,
        role: AuthRole::Owner,
        counts: counts(1, 2, 3),
        ..p.clone()
    };
    let mut want_q = b"cretula/v1/maintenance-authorization\0".to_vec();
    want_q.extend(unhex("070a 0302 0304 0610 000102030405060708090a0b0c0d0e0f 0620"));
    want_q.extend([0x11; 32]);
    want_q.extend(unhex("0302 0304 0306 0505 6f776e6572 0620"));
    want_q.extend([0x22; 32]);
    want_q.extend(unhex("03 80c0e285e368"));
    assert_eq!(q.encode().expect("encode"), want_q);
    assert_eq!(Preimage::parse(&want_q).expect("parse"), q);
}

#[test]
fn carrier_v1_bytes_are_frozen() {
    let p = pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, 1_800_000_000_000);
    let msg = p.encode().expect("preimage");
    let blob = sig_blob(MNT, &msg);
    assert_eq!((msg.len(), blob.len()), (154, 177));
    let mut want = vec![0x08, 0x02, 0x08];
    want.extend(b"preimage");
    want.extend([0x06, 0x9a, 0x01]);
    want.extend(&msg);
    want.extend([0x06]);
    want.extend(b"sshsig");
    want.extend([0x06, 0xb1, 0x01]);
    want.extend(&blob);
    let f = Authorization::new(&msg, &blob).expect("new").encode();
    assert_eq!(f, want);
    let back = Authorization::parse(&f).expect("parse");
    assert_eq!(back.preimage_bytes(), msg.as_slice());
    assert_eq!(back.preimage(), &p);
    assert_eq!(back.sshsig(), blob.as_slice());
}

#[test]
fn key_fingerprint_is_sha256_of_the_openssh_blob() {
    let k = public_key(&seed(MNT));
    let mut blob = vec![0, 0, 0, 11];
    blob.extend(b"ssh-ed25519");
    blob.extend([0, 0, 0, 32]);
    blob.extend(k);
    assert_eq!(key_fingerprint(&PublicKey::Ed25519(k)), Hash(sha256(&blob)));
    assert_ne!(key_fingerprint(&epk(MNT)), key_fingerprint(&epk(OWN)));
}

#[test]
fn preimage_parse_rejects_every_malformed_field() {
    let good = raw_preimage(good_items());
    assert!(Preimage::parse(&good).is_ok());
    let with = |i: usize, v: Value| {
        let mut items = good_items();
        items[i] = v;
        raw_preimage(items)
    };
    let fmt = |r: Result<Preimage, Reject>| matches!(r, Err(Reject::Format(_)));
    let mut bad_domain = good.clone();
    bad_domain[0] ^= 1;
    assert!(fmt(Preimage::parse(&bad_domain)), "domain");
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(fmt(Preimage::parse(&trailing)), "trailing byte");
    let mut eleven = good_items();
    eleven.push(Value::Int(0));
    assert!(fmt(Preimage::parse(&raw_preimage(eleven))), "extra field");
    let mut nine = good_items();
    nine.pop();
    assert!(fmt(Preimage::parse(&raw_preimage(nine))), "missing field");
    assert_eq!(Preimage::parse(&with(0, Value::Int(2))), Err(Reject::UnknownVersion(2)));
    assert_eq!(Preimage::parse(&with(0, Value::Int(0))), Err(Reject::UnknownVersion(0)));
    assert!(fmt(Preimage::parse(&with(0, Value::Str("1".into())))), "version type");
    for t in [0, 3, -1] {
        assert_eq!(Preimage::parse(&with(1, Value::Int(t))), Err(Reject::UnknownOperation(t)));
    }
    assert!(fmt(Preimage::parse(&with(1, Value::Str("compact".into())))), "tag type");
    assert!(fmt(Preimage::parse(&with(2, Value::Bytes(vec![7; 15])))), "uuid length");
    assert!(fmt(Preimage::parse(&with(3, Value::Bytes(vec![1; 31])))), "plan length");
    assert!(fmt(Preimage::parse(&with(3, Value::Str("x".into())))), "plan type");
    for i in 4..=6 {
        assert!(fmt(Preimage::parse(&with(i, Value::Int(-1)))), "negative count {i}");
        assert!(fmt(Preimage::parse(&with(i, Value::Null))), "count type {i}");
    }
    for r in ["release", "automation", "Owner", "maintainer ", ""] {
        assert!(fmt(Preimage::parse(&with(7, Value::Str(r.into())))), "role {r:?}");
    }
    assert!(fmt(Preimage::parse(&with(8, Value::Bytes(vec![2; 33])))), "fingerprint length");
    assert!(fmt(Preimage::parse(&with(9, Value::Int(0)))), "expires 0");
    assert!(fmt(Preimage::parse(&with(9, Value::Int(-5)))), "expires negative");
    // The version as a non-shortest varint.
    let mut padded = DOMAIN.to_vec();
    padded.extend(unhex("070a 038200"));
    padded.extend(&good[DOMAIN.len() + 4..]);
    assert!(fmt(Preimage::parse(&padded)), "non-canonical varint");
    let mut long = good.clone();
    long.resize(MAX_PREIMAGE_LEN + 1, 0);
    assert_eq!(Preimage::parse(&long), Err(Reject::TooLong));

    let p = pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, 0);
    assert!(matches!(p.encode(), Err(Reject::Format(_))), "encode expires 0");
    let p = pre(Operation::Compact, AuthRole::Owner, OWN, counts(u64::MAX, 0, 0), far());
    assert!(matches!(p.encode(), Err(Reject::Format(_))), "encode count past i64");
    for e in [Reject::TooLong, Reject::Format("x"), Reject::UnknownVersion(2), Reject::UnknownOperation(3)] {
        assert_eq!(e.exit_code(), 5);
    }
}

#[test]
fn carrier_parse_is_strict() {
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let p = pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far());
    let msg = p.encode().expect("preimage");
    let blob = sig_blob(MNT, &msg);
    let good = carrier(&msg, &blob);
    assert_eq!(exit(&verify(Some(&good), &e, &a)), 0);

    let mut bad: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut trailing = good.clone();
    trailing.push(0);
    bad.push(("trailing", trailing));
    bad.push((
        "extra key",
        ce::encode(&Value::Map(vec![
            ("preimage".into(), Value::Bytes(msg.clone())),
            ("sshsig".into(), Value::Bytes(blob.clone())),
            ("note".into(), Value::Str("x".into())),
        ]))
        .expect("ce"),
    ));
    bad.push((
        "swapped keys",
        ce::encode(&Value::Map(vec![
            ("sshsig".into(), Value::Bytes(blob.clone())),
            ("preimage".into(), Value::Bytes(msg.clone())),
        ]))
        .expect("ce"),
    ));
    bad.push((
        "renamed key",
        ce::encode(&Value::Map(vec![
            ("preimage".into(), Value::Bytes(msg.clone())),
            ("sig".into(), Value::Bytes(blob.clone())),
        ]))
        .expect("ce"),
    ));
    bad.push((
        "list",
        ce::encode(&Value::List(vec![Value::Bytes(msg.clone()), Value::Bytes(blob.clone())])).expect("ce"),
    ));
    bad.push((
        "preimage as text",
        ce::encode(&Value::Map(vec![
            ("preimage".into(), Value::Str("x".into())),
            ("sshsig".into(), Value::Bytes(blob.clone())),
        ]))
        .expect("ce"),
    ));
    bad.push(("empty sshsig", carrier(&msg, &[])));
    bad.push(("bad preimage", carrier(&msg[1..], &blob)));
    bad.push(("empty", Vec::new()));
    for (what, b) in &bad {
        let r = verify(Some(b), &e, &a);
        assert!(matches!(r, Err(Reject::Format(_))), "{what}: {r:?}");
        assert_eq!(exit(&r), 5, "{what}");
    }
    let r = verify(Some(&carrier(&msg, &[0; MAX_SSHSIG_LEN + 1])), &e, &a);
    assert_eq!(r, Err(Reject::TooLong));
    let mut long = good.clone();
    long.resize(MAX_AUTHORIZATION_LEN + 1, 0);
    assert_eq!(verify(Some(&long), &e, &a), Err(Reject::TooLong));
    let r = verify(None, &e, &a);
    assert_eq!(r, Err(Reject::Missing));
    assert_eq!(exit(&r), 2);
}

#[test]
fn every_signed_byte_and_signature_byte_counts() {
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let p = pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far());
    let msg = p.encode().expect("preimage");
    let blob = sig_blob(MNT, &msg);
    assert!(verify(Some(&carrier(&msg, &blob)), &e, &a).is_ok());
    for i in 0..msg.len() {
        let mut m = msg.clone();
        m[i] ^= 1;
        let r = verify(Some(&carrier(&m, &blob)), &e, &a);
        assert!(r.is_err(), "preimage byte {i} accepted");
        assert!(matches!(exit(&r), 4 | 5), "preimage byte {i}: {r:?}");
    }
    for i in 0..blob.len() {
        let mut b = blob.clone();
        b[i] ^= 1;
        let r = verify(Some(&carrier(&msg, &b)), &e, &a);
        assert!(matches!(r, Err(Reject::Signature(_))), "signature byte {i}: {r:?}");
        assert_eq!(exit(&r), 4);
    }
}

#[test]
fn signature_must_come_from_the_fingerprinted_key() {
    let a = anchor();
    let e = expected(Operation::Rebuild, Counts::ZERO, false);
    let p = pre(Operation::Rebuild, AuthRole::Maintainer, MNT, Counts::ZERO, far());
    let msg = p.encode().expect("preimage");
    let ok = verify(Some(&carrier(&msg, &sig_blob(MNT, &msg))), &e, &a).expect("maintainer");
    assert_eq!((ok.operation, ok.role, ok.key, ok.expires_ms), (Operation::Rebuild, AuthRole::Maintainer, epk(MNT), p.expires_ms));

    // Another anchor key signs a preimage that names MNT.
    let r = verify(Some(&carrier(&msg, &sig_blob(OWN, &msg))), &e, &a);
    assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");
    // MNT's frame around OWN's signature bytes.
    let forged = Sig::ed25519(public_key(&seed(MNT)), sshsig_sign(&seed(OWN), NAMESPACE, &msg)).blob();
    let r = verify(Some(&carrier(&msg, &forged)), &e, &a);
    assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");
    // The right key in another namespace.
    let git = sshsig::frame_blob(&epk(MNT).ssh_blob(), b"git", b"ssh-ed25519", &sshsig_sign(&seed(MNT), b"git", &msg))
        .expect("frame");
    let r = verify(Some(&carrier(&msg, &git)), &e, &a);
    assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");
    // A signature over another plan.
    let other = Preimage {
        plan_hash: plan(2),
        ..p.clone()
    }
    .encode()
    .expect("other");
    let r = verify(Some(&carrier(&msg, &sig_blob(MNT, &other))), &e, &a);
    assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");
    assert_eq!(exit(&r), 4);
}

#[test]
fn signed_role_must_be_current_in_the_effective_anchor() {
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let as_role = |signer: u8, role: AuthRole, view: &AnchorView| {
        verify(Some(&file(signer, &pre(Operation::Compact, role, signer, Counts::ZERO, far()))), &e, view)
    };
    assert_eq!(as_role(MNT, AuthRole::Maintainer, &a).map(|x| x.role), Ok(AuthRole::Maintainer));
    assert_eq!(as_role(OWN, AuthRole::Owner, &a).map(|x| x.role), Ok(AuthRole::Owner));
    for (signer, role) in [
        (REL, AuthRole::Maintainer),
        (AUTO, AuthRole::Maintainer),
        (STRANGER, AuthRole::Maintainer),
        (MNT, AuthRole::Owner),
        (REL, AuthRole::Owner),
        (OWN, AuthRole::Maintainer),
    ] {
        let r = as_role(signer, role, &a);
        assert_eq!(r, Err(Reject::RoleNotHeld(role)), "{signer:#x} as {}", role.as_str());
        assert_eq!(exit(&r), 4);
    }
    let replaced = anchor_mnt_replaced();
    assert_eq!(as_role(MNT, AuthRole::Maintainer, &replaced), Err(Reject::RoleNotHeld(AuthRole::Maintainer)));
    assert!(as_role(MNT2, AuthRole::Maintainer, &replaced).is_ok());
    assert_eq!(as_role(MNT2, AuthRole::Maintainer, &a), Err(Reject::RoleNotHeld(AuthRole::Maintainer)));
}

#[test]
fn three_counts_decide_the_role() {
    let a = anchor();
    let cases = [
        (Counts::ZERO, false),
        (counts(1, 0, 0), false),
        (counts(0, 1, 0), false),
        (counts(0, 0, 1), false),
        (counts(2, 3, 4), false),
        (Counts::ZERO, true),
        (counts(0, 1, 0), true),
    ];
    for op in [Operation::Compact, Operation::Rebuild] {
        for (c, history_only) in cases {
            if op == Operation::Compact && history_only {
                continue;
            }
            let e = expected(op, c, history_only);
            let zero = c == Counts::ZERO && !history_only;
            assert_eq!(e.required_role(), if zero { AuthRole::Maintainer } else { AuthRole::Owner });
            assert_eq!(required_role(c, history_only), e.required_role());
            let m = verify(Some(&file(MNT, &pre(op, AuthRole::Maintainer, MNT, c, far()))), &e, &a);
            if zero {
                assert!(m.is_ok(), "{op:?} {c:?}: {m:?}");
            } else {
                assert_eq!(
                    m,
                    Err(Reject::RoleTooLow {
                        signed: AuthRole::Maintainer,
                        required: AuthRole::Owner
                    }),
                    "{op:?} {c:?} history_only={history_only}"
                );
                assert_eq!(exit(&m), 4);
            }
            let o = verify(Some(&file(OWN, &pre(op, AuthRole::Owner, OWN, c, far()))), &e, &a);
            assert_eq!(o.map(|x| x.role), Ok(AuthRole::Owner), "{op:?} {c:?}");
        }
    }
}

#[test]
fn recomputed_plan_and_counts_must_match() {
    let a = anchor();
    let signed = counts(1, 2, 3);
    let f = file(OWN, &pre(Operation::Rebuild, AuthRole::Owner, OWN, signed, far()));
    assert!(verify(Some(&f), &Expected::rebuild(UUID, plan(1), signed, false), &a).is_ok());
    let cases = [
        ("store_uuid", Expected::rebuild([8; 16], plan(1), signed, false)),
        ("plan_hash", Expected::rebuild(UUID, plan(2), signed, false)),
        ("refs", Expected::rebuild(UUID, plan(1), counts(0, 2, 3), false)),
        ("commits", Expected::rebuild(UUID, plan(1), counts(1, 0, 3), false)),
        ("versions", Expected::rebuild(UUID, plan(1), counts(1, 2, 4), false)),
    ];
    for (field, e) in cases {
        let r = verify(Some(&f), &e, &a);
        assert_eq!(r, Err(Reject::Stale(field)));
        assert_eq!(exit(&r), 2);
        assert_eq!(r.expect_err("stale").code(), "Stale");
    }
    // A maintainer signature for zero counts is stale, not too low, once
    // the engine counts a loss.
    let m = file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far()));
    let r = verify(Some(&m), &Expected::compact(UUID, plan(1), counts(0, 0, 1)), &a);
    assert_eq!(r, Err(Reject::Stale("versions")));
}

#[test]
fn expired_authorization_is_two() {
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let r = verify(Some(&file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, 1))), &e, &a);
    assert!(matches!(r, Err(Reject::Expired { expires_ms: 1, .. })), "{r:?}");
    assert_eq!(exit(&r), 2);
    assert!(verify(Some(&file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far()))), &e, &a).is_ok());
}

#[cfg(feature = "raw")]
#[test]
fn expiry_boundary_is_exclusive() {
    let a = anchor();
    let at: i64 = 1_800_000_000_000;
    for op in [Operation::Compact, Operation::Rebuild] {
        let e = expected(op, Counts::ZERO, false);
        let f = file(MNT, &pre(op, AuthRole::Maintainer, MNT, Counts::ZERO, at));
        assert!(verify_at(Some(&f), &e, &a, at - 1).is_ok(), "{op:?} -1 ms");
        for now in [at, at + 1] {
            let r = verify_at(Some(&f), &e, &a, now);
            assert_eq!(r, Err(Reject::Expired { expires_ms: at, now_ms: now }));
            assert_eq!(exit(&r), 2);
        }
    }
    assert_eq!(verify_at(None, &expected(Operation::Rebuild, Counts::ZERO, false), &a, 0), Err(Reject::Missing));
}

#[test]
fn operations_and_other_signatures_never_stand_in() {
    let a = anchor();
    let c = Counts::ZERO;
    let compact = file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, c, far()));
    let rebuild = file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, c, far()));
    let ec = expected(Operation::Compact, c, false);
    let er = expected(Operation::Rebuild, c, false);
    assert!(verify(Some(&compact), &ec, &a).is_ok());
    assert!(verify(Some(&rebuild), &er, &a).is_ok());
    let r = verify(Some(&compact), &er, &a);
    assert_eq!(
        r,
        Err(Reject::WrongOperation {
            signed: Operation::Compact,
            expected: Operation::Rebuild
        })
    );
    assert_eq!(exit(&r), 4);
    assert_eq!(
        verify(Some(&rebuild), &ec, &a),
        Err(Reject::WrongOperation {
            signed: Operation::Rebuild,
            expected: Operation::Compact
        })
    );

    // A compact signature with the tag rewritten to rebuild.
    let pc = pre(Operation::Compact, AuthRole::Maintainer, MNT, c, far());
    let pc_msg = pc.encode().expect("compact");
    let pr_msg = Preimage {
        operation: Operation::Rebuild,
        ..pc
    }
    .encode()
    .expect("rebuild");
    let diff: Vec<usize> = (0..pc_msg.len()).filter(|i| pc_msg[*i] != pr_msg[*i]).collect();
    assert_eq!(diff, vec![DOMAIN.len() + 5], "only the tag differs");
    let r = verify(Some(&carrier(&pr_msg, &sig_blob(MNT, &pc_msg))), &er, &a);
    assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");

    // What a confirmation or a purge testimony signs (claim message), what
    // an emergency stop signs (freeze message), and a seal-domain message,
    // each by the right key, under a valid preimage.
    let claim_msg = [DOMAIN_CLAIM_SIG, &plan(1).0].concat();
    let freeze_msg = freeze_signing_message("emergency-stop", 1).expect("freeze");
    let seal_msg = [DOMAIN_SEAL, &pc_msg[DOMAIN.len()..]].concat();
    for other in [claim_msg, freeze_msg, seal_msg] {
        let r = verify(Some(&carrier(&pc_msg, &sig_blob(MNT, &other))), &ec, &a);
        assert!(matches!(r, Err(Reject::Signature(_))), "{r:?}");
        assert_eq!(exit(&r), 4);
    }
    for d in [DOMAIN_CLAIM_SIG, DOMAIN_FREEZE_SIG, DOMAIN_SEAL, DOMAIN_ANCHOR, DOMAIN_GRANT_SIG, DOMAIN_SUSPEND_SIG] {
        assert!(!DOMAIN.starts_with(d) && !d.starts_with(DOMAIN), "{d:?}");
    }
}

#[test]
fn reject_exits_and_codes() {
    let table = [
        (Reject::Missing, 2, "AuthorizationMissing"),
        (Reject::TooLong, 5, "AuthorizationTooLong"),
        (Reject::Format("x"), 5, "AuthorizationFormat"),
        (Reject::UnknownVersion(2), 5, "AuthorizationVersion"),
        (Reject::UnknownOperation(3), 5, "AuthorizationOperation"),
        (
            Reject::WrongOperation {
                signed: Operation::Compact,
                expected: Operation::Rebuild,
            },
            4,
            "AuthorizationWrongOperation",
        ),
        (Reject::Signature("x"), 4, "AuthorizationSignature"),
        (Reject::RoleNotHeld(AuthRole::Owner), 4, "AuthorizationRoleNotHeld"),
        (Reject::Stale("refs"), 2, "Stale"),
        (Reject::Expired { expires_ms: 1, now_ms: 1 }, 2, "AuthorizationExpired"),
        (Reject::Lifetime { expires_ms: 1, now_ms: 0 }, 5, "AuthorizationLifetime"),
        (
            Reject::RoleTooLow {
                signed: AuthRole::Maintainer,
                required: AuthRole::Owner,
            },
            4,
            "AuthorizationRoleTooLow",
        ),
        (Reject::Clock, 1, "Clock"),
    ];
    let mut codes = std::collections::BTreeSet::new();
    for (r, code_exit, code) in table {
        assert_eq!((r.exit_code(), r.code()), (code_exit, code), "{r:?}");
        assert!(codes.insert(code));
        assert!(!r.to_string().is_empty());
    }
    assert_eq!(Operation::from_tag(1), Some(Operation::Compact));
    assert_eq!(Operation::from_tag(2), Some(Operation::Rebuild));
    assert_eq!(Operation::from_tag(0), None);
    assert!(AuthRole::Maintainer < AuthRole::Owner);
}

#[test]
fn lifetime_is_at_most_seven_days() {
    assert_eq!(MAX_LIFETIME_MS, 7 * 24 * 60 * 60 * 1000);
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let long = now() + MAX_LIFETIME_MS + 600_000;
    let r = verify(Some(&file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, long))), &e, &a);
    assert!(matches!(r, Err(Reject::Lifetime { expires_ms, .. }) if expires_ms == long), "{r:?}");
    assert_eq!(exit(&r), 5);
    let within = now() + MAX_LIFETIME_MS - 600_000;
    assert!(verify(Some(&file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, within))), &e, &a).is_ok());
}

#[cfg(feature = "raw")]
#[test]
fn lifetime_boundary_is_inclusive() {
    let a = anchor();
    let t: i64 = 1_800_000_000_000;
    for op in [Operation::Compact, Operation::Rebuild] {
        let e = expected(op, Counts::ZERO, false);
        let ok = file(MNT, &pre(op, AuthRole::Maintainer, MNT, Counts::ZERO, t + MAX_LIFETIME_MS));
        assert!(verify_at(Some(&ok), &e, &a, t).is_ok(), "{op:?} exactly 7 days");
        let over = file(MNT, &pre(op, AuthRole::Maintainer, MNT, Counts::ZERO, t + MAX_LIFETIME_MS + 1));
        let r = verify_at(Some(&over), &e, &a, t);
        assert_eq!(
            r,
            Err(Reject::Lifetime {
                expires_ms: t + MAX_LIFETIME_MS + 1,
                now_ms: t
            })
        );
        assert!(verify_at(Some(&over), &e, &a, t + 1).is_ok(), "{op:?} one ms later it is within");
    }
}

#[cfg(feature = "raw")]
#[test]
fn clock_is_read_after_every_earlier_check_and_once() {
    let a = anchor();
    let e = expected(Operation::Compact, Counts::ZERO, false);
    let good = file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far()));
    let mut bad_byte = good.clone();
    bad_byte.push(0);
    let cases: Vec<(&str, Vec<u8>, Expected, Reject)> = vec![
        ("format", bad_byte, e, Reject::Format("authorization file is not one canonical map")),
        (
            "operation",
            file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, Counts::ZERO, far())),
            e,
            Reject::WrongOperation {
                signed: Operation::Rebuild,
                expected: Operation::Compact,
            },
        ),
        (
            "signature",
            carrier(&pre(Operation::Compact, AuthRole::Maintainer, MNT, Counts::ZERO, far()).encode().expect("p"), &sig_blob(OWN, b"x")),
            e,
            Reject::Signature("key fingerprint is not the signing key"),
        ),
        (
            "role held",
            file(REL, &pre(Operation::Compact, AuthRole::Maintainer, REL, Counts::ZERO, far())),
            e,
            Reject::RoleNotHeld(AuthRole::Maintainer),
        ),
        ("stale", good.clone(), Expected::compact(UUID, plan(9), Counts::ZERO), Reject::Stale("plan_hash")),
    ];
    for (what, f, ex, want) in cases {
        let mut calls = 0;
        let mut clock = || {
            calls += 1;
            Err::<i64, Reject>(Reject::Clock)
        };
        assert_eq!(verify_with_clock(Some(&f), &ex, &a, &mut clock), Err(want), "{what}");
        assert_eq!(calls, 0, "{what}: the clock was read before an earlier check");
    }
    let mut calls = 0;
    let mut clock = || {
        calls += 1;
        Err::<i64, Reject>(Reject::Clock)
    };
    let r = verify_with_clock(Some(&good), &e, &a, &mut clock);
    assert_eq!(r, Err(Reject::Clock));
    assert_eq!(exit(&r), 1);
    assert_eq!(calls, 1);
    let mut calls = 0;
    let t = now();
    let mut clock = || {
        calls += 1;
        Ok::<i64, Reject>(t)
    };
    assert!(verify_with_clock(Some(&good), &e, &a, &mut clock).is_ok());
    assert_eq!(calls, 1, "read once");
}

#[test]
fn two_causes_report_the_earlier_check() {
    let a = anchor();
    let zero = Counts::ZERO;
    let loss = counts(0, 1, 0);
    let ec = expected(Operation::Compact, zero, false);
    let er = expected(Operation::Rebuild, zero, false);
    let other_plan = Expected::compact(UUID, plan(9), zero);
    let long = now() + MAX_LIFETIME_MS + 600_000;
    let check = |f: Vec<u8>, e: &Expected| verify(Some(&f), e, &a);

    // Wrong operation and a signature by another key.
    let pr = pre(Operation::Rebuild, AuthRole::Maintainer, MNT, zero, far()).encode().expect("p");
    assert!(matches!(check(carrier(&pr, &sig_blob(OWN, &pr)), &ec), Err(Reject::WrongOperation { .. })));
    // A bad signature and a key that holds no such role.
    let pc = pre(Operation::Compact, AuthRole::Maintainer, REL, zero, far()).encode().expect("p");
    assert!(matches!(check(carrier(&pc, &sig_blob(OWN, &pc)), &ec), Err(Reject::Signature(_))));
    // A key without the role and another plan.
    assert_eq!(
        check(file(REL, &pre(Operation::Compact, AuthRole::Maintainer, REL, zero, far())), &other_plan),
        Err(Reject::RoleNotHeld(AuthRole::Maintainer))
    );
    // Another plan and expired.
    assert_eq!(
        check(file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, zero, 1)), &other_plan),
        Err(Reject::Stale("plan_hash"))
    );
    // Another plan and too long a lifetime.
    assert_eq!(
        check(file(MNT, &pre(Operation::Compact, AuthRole::Maintainer, MNT, zero, long)), &other_plan),
        Err(Reject::Stale("plan_hash"))
    );
    // Expired and a role too low for the counts.
    let el = expected(Operation::Rebuild, loss, false);
    assert!(matches!(
        check(file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, loss, 1)), &el),
        Err(Reject::Expired { .. })
    ));
    // Too long a lifetime and a role too low for the counts.
    assert!(matches!(
        check(file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, loss, long)), &el),
        Err(Reject::Lifetime { .. })
    ));
    // Only the role left.
    assert!(matches!(
        check(file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, loss, far())), &el),
        Err(Reject::RoleTooLow { .. })
    ));
    assert!(check(file(MNT, &pre(Operation::Rebuild, AuthRole::Maintainer, MNT, zero, far())), &er).is_ok());
}
