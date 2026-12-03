// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Closed signature algorithm registry. Codes 1 and 2 still decode.
//! A key length or an `alg` string outside the table is refused.
//!
//! Readers checked here, and where each one gets the key:
//! - `PublicKey::from_bytes` / `from_ssh_blob` / `from_openssh_line` (the shared key entry)
//! - `Sig::from_blob` / `Sig::framed_key` / `grant_sig` (`_grants.sigs`, SSHSIG type string)
//! - `seal_from_bytes` (seal decode; VTB1 seal items; VPS1 path seals in `frozen_state`; formal VPK tail in `frozen/trust`)
//! - `AnchorStatement::decode` (anchor keys and anchor sigs)
//! - `SignedClaim::from_fields` (claim `sig`)
//! - `TrustBundle::decode` (VTB1)
//!
//! `frozen/pack.rs` `seal_fault` is the VPK candidate structural check. It
//! only requires `alg` to be a string and `public_key` to be bytes per the
//! frozen pack wire format. It is `pub(crate)` and is not the seal codec.

use cretula::base64;
use cretula::ce::{self, Value};
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{self, TrustBundle};
use cretula::digest::Hash;
use cretula::evidence::{
    sig_cache_key, AnchorStatement, PublicKey, Scope, Seal, Sig, SignedClaim, Subject, DOMAIN_SIG_OK, NAMESPACE, RSA_PREFIX,
    SEAL_ALG_ED25519, SEAL_ALG_RSA,
};
use cretula::hash::sha256::sha256;
use cretula::sshsig;
use cretula::systables::{grant_sig, SystemRecord};
use cretula::varint;

const OUTSIDE_LENS: [usize; 8] = [31, 33, 534, 536, 1344, 1847, 1984, 2487];
const OUTSIDE_ALGS: [&str; 4] = ["ssh-mldsa44-ed25519", "ssh-ed448", "ssh-ed25519", "sshsig-ed448"];

fn ssh_string(data: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(data.len()).expect("ssh string len").to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

fn rsa_stored() -> Vec<u8> {
    let mut b = RSA_PREFIX.to_vec();
    b.push(0xc1);
    b.extend(std::iter::repeat_n(0x22u8, 510));
    b.push(1);
    b
}

fn ed_key() -> PublicKey {
    PublicKey::Ed25519([0x11; 32])
}

fn rsa_key() -> PublicKey {
    PublicKey::from_bytes(&rsa_stored()).expect("registered rsa key")
}

fn seal_of(key: PublicKey) -> Seal {
    let sig = if key.is_rsa() { vec![0x5a; 512] } else { vec![0x5a; 64] };
    Seal {
        scope: Scope::Batch,
        root: Hash([0xab; 32]),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "alice".to_owned(),
        time_ms: 1,
        sig: Sig::new(key, &sig).expect("sig shape"),
    }
}

fn anchor_of() -> AnchorStatement {
    AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![ed_key()],
        maintainer_keys: Vec::new(),
        release_keys: Vec::new(),
        automation_keys: Vec::new(),
        revoked: Vec::new(),
        release_floor: 0,
        withdrawn: Vec::new(),
        sigs: vec![Sig::ed25519([0x11; 32], [0x5a; 64])],
    }
}

fn set_field(bytes: &[u8], name: &str, value: Value) -> Vec<u8> {
    let Value::Map(mut fields) = ce::decode(bytes).expect("ce map") else {
        panic!("value is a map");
    };
    let Some(field) = fields.iter_mut().find(|(n, _)| n == name) else {
        panic!("missing {name}");
    };
    field.1 = value;
    ce::encode(&Value::Map(fields)).expect("re-encode")
}

fn vtb1(anchors: &[Vec<u8>], seals: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&trust_bundle::TRUST_BUNDLE_MAGIC);
    out.extend_from_slice(&trust_bundle::TRUST_BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(anchors.len()).expect("count").to_le_bytes());
    out.extend_from_slice(&u32::try_from(seals.len()).expect("count").to_le_bytes());
    for item in anchors.iter().chain(seals) {
        out.extend_from_slice(&u32::try_from(item.len()).expect("item").to_le_bytes());
        out.extend_from_slice(item);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn claim_fields(key: Vec<u8>, sig: Vec<u8>) -> Vec<(String, Value)> {
    vec![
        ("kind".to_owned(), Value::Str("note".to_owned())),
        ("subject".to_owned(), Subject::Change(Hash([0x03; 32])).to_value()),
        ("actor".to_owned(), Value::Str("owner".to_owned())),
        ("valid_ms".to_owned(), Value::Int(1)),
        ("body".to_owned(), Value::Map(Vec::new())),
        ("session".to_owned(), Value::Bytes(vec![0xab; 32])),
        ("supersedes".to_owned(), Value::Null),
        (
            "sig".to_owned(),
            Value::Map(vec![
                ("key".to_owned(), Value::Bytes(key)),
                ("sig".to_owned(), Value::Bytes(sig)),
            ]),
        ),
    ]
}

fn cache_with(sig: &Sig, message: &[u8], alg: u8) -> Hash {
    let key = sig.key().bytes();
    let leb = |n: usize| {
        let mut v = Vec::new();
        varint::encode_u64(n as u64, &mut v);
        v
    };
    let (lk, lm, ls) = (leb(key.len()), leb(message.len()), leb(sig.sig().len()));
    let mut body = Vec::new();
    body.extend_from_slice(DOMAIN_SIG_OK);
    body.push(alg);
    body.extend_from_slice(&lk);
    body.extend_from_slice(&key);
    body.extend_from_slice(&lm);
    body.extend_from_slice(message);
    body.extend_from_slice(&ls);
    body.extend_from_slice(sig.sig());
    Hash(sha256(&body))
}

fn openssh_line(ty: &str, blob: &[u8]) -> Vec<u8> {
    format!("{ty} {} n95", base64::encode(blob)).into_bytes()
}

#[test]
fn registered_codes_still_decode() {
    let ed = ed_key();
    let rsa = rsa_key();
    assert!(!ed.is_rsa() && ed.bytes().len() == 32);
    assert!(rsa.is_rsa() && rsa.bytes().len() == 535);
    assert_eq!(PublicKey::from_bytes(&ed.bytes()).expect("code 1"), ed);
    assert_eq!(PublicKey::from_bytes(&rsa.bytes()).expect("code 2"), rsa);

    let ed_blob = ed.ssh_blob();
    assert_eq!(PublicKey::from_ssh_blob(&ed_blob).expect("ssh-ed25519"), ed);
    assert_eq!(PublicKey::from_openssh_line(&openssh_line("ssh-ed25519", &ed_blob)).expect("line"), ed);
    assert_eq!(PublicKey::from_openssh_line(&openssh_line("ssh-rsa", &rsa.ssh_blob())).expect("rsa line"), rsa);
    assert!(sshsig::parse_public_key(&openssh_line("ssh-ed25519", &ed_blob)).is_ok());

    let ed_seal = seal_of(ed.clone());
    let ed_raw = trust_bundle::seal_bytes(&ed_seal).expect("seal bytes");
    assert_eq!(trust_bundle::seal_from_bytes(&ed_raw).expect("seal 1"), ed_seal);
    let rsa_seal = seal_of(rsa.clone());
    assert_eq!(trust_bundle::seal_from_bytes(&trust_bundle::seal_bytes(&rsa_seal).expect("rsa seal")).expect("seal 2"), rsa_seal);

    let anchor = anchor_of();
    let anchor_raw = anchor.encode().expect("anchor");
    assert_eq!(AnchorStatement::decode(&anchor_raw).expect("anchor 1").owner_keys, anchor.owner_keys);

    let claim = SignedClaim::from_fields(&claim_fields(ed.bytes(), vec![0x5a; 64])).expect("claim 1");
    assert!(!claim.sig.expect("sig").key().is_rsa());
    let claim_rsa = SignedClaim::from_fields(&claim_fields(rsa.bytes(), vec![0x5a; 512])).expect("claim 2");
    assert!(claim_rsa.sig.expect("sig").key().is_rsa());

    let ed_frame = sshsig::frame_blob(&ed.ssh_blob(), NAMESPACE, b"ssh-ed25519", &[0x5a; 64]).expect("ed frame");
    assert_eq!(Sig::from_blob(&ed_frame, &ed).expect("from_blob 1").key(), &ed);
    grant_sig(&ed_frame).expect("grant 1");
    let rsa_frame = sshsig::frame_blob(&rsa.ssh_blob(), NAMESPACE, b"rsa-sha2-512", &[0x5a; 512]).expect("rsa frame");
    grant_sig(&rsa_frame).expect("grant 2");

    let opened = TrustBundle::decode(&vtb1(&[anchor_raw], &[ed_raw])).expect("vtb1");
    assert_eq!(opened.anchors().len(), 1);
    assert_eq!(opened.seals().len(), 1);
    assert_eq!(opened.seals()[0].sig.key().bytes().len(), 32);

    let message = b"n95";
    let ed_sig = Sig::ed25519([0x11; 32], [0x5a; 64]);
    let rsa_sig = Sig::new(rsa, &[0x5a; 512]).expect("rsa sig");
    assert_eq!(sig_cache_key(&ed_sig, message), cache_with(&ed_sig, message, 1), "code 1");
    assert_eq!(sig_cache_key(&rsa_sig, message), cache_with(&rsa_sig, message, 2), "code 2");
    assert_ne!(sig_cache_key(&ed_sig, message), cache_with(&ed_sig, message, 3));
    assert_ne!(sig_cache_key(&rsa_sig, message), cache_with(&rsa_sig, message, 4));
    assert_eq!(SEAL_ALG_ED25519, "sshsig-ed25519");
    assert_eq!(SEAL_ALG_RSA, "sshsig-rsa-sha2-512");
}

#[test]
fn outside_key_lengths_are_refused() {
    let anchor_raw = anchor_of().encode().expect("anchor");
    let seal_raw = trust_bundle::seal_bytes(&seal_of(ed_key())).expect("seal");
    for len in OUTSIDE_LENS {
        let key = vec![0x80; len];
        assert!(PublicKey::from_bytes(&key).is_err(), "from_bytes {len}");
        assert!(trust_bundle::seal_from_bytes(&set_field(&seal_raw, "public_key", Value::Bytes(key.clone()))).is_err(), "seal {len}");
        let owners = Value::List(vec![Value::Bytes(key.clone())]);
        assert!(AnchorStatement::decode(&set_field(&anchor_raw, "owner_keys", owners)).is_err(), "anchor key {len}");
        let sigs = Value::List(vec![Value::Map(vec![
            ("key".to_owned(), Value::Bytes(key.clone())),
            ("sig".to_owned(), Value::Bytes(vec![0x5a; 64])),
        ])]);
        assert!(AnchorStatement::decode(&set_field(&anchor_raw, "sigs", sigs)).is_err(), "anchor sig {len}");
        assert!(SignedClaim::from_fields(&claim_fields(key.clone(), vec![0x5a; 64])).is_err(), "claim {len}");
        let bad_seal = set_field(&seal_raw, "public_key", Value::Bytes(key));
        assert!(
            TrustBundle::decode(&vtb1(std::slice::from_ref(&anchor_raw), std::slice::from_ref(&bad_seal))).is_err(),
            "vtb1 {len}",
        );
    }
}

#[test]
fn outside_alg_strings_are_refused() {
    let ed = ed_key();
    let seal_raw = trust_bundle::seal_bytes(&seal_of(ed.clone())).expect("seal");
    let anchor_raw = anchor_of().encode().expect("anchor");
    for alg in OUTSIDE_ALGS {
        let bad = set_field(&seal_raw, "alg", Value::Str(alg.to_owned()));
        assert!(trust_bundle::seal_from_bytes(&bad).is_err(), "seal alg {alg}");
        assert!(
            TrustBundle::decode(&vtb1(std::slice::from_ref(&anchor_raw), std::slice::from_ref(&bad))).is_err(),
            "vtb1 alg {alg}",
        );

        let mut blob = ssh_string(alg.as_bytes());
        blob.extend(ssh_string(&[0x11; 57]));
        assert!(PublicKey::from_ssh_blob(&blob).is_err(), "blob {alg}");
        assert!(PublicKey::from_openssh_line(&openssh_line(alg, &blob)).is_err(), "line {alg}");
        assert!(sshsig::parse_public_key(&openssh_line(alg, &blob)).is_err(), "sshsig line {alg}");
        let frame = sshsig::frame_blob(&blob, NAMESPACE, alg.as_bytes(), &[0x5a; 64]).expect("frame");
        assert!(Sig::framed_key(&frame).is_err(), "framed {alg}");
        assert!(grant_sig(&frame).is_err(), "grant {alg}");
    }

    for alg in ["ssh-mldsa44-ed25519", "ssh-ed448"] {
        let frame = sshsig::frame_blob(&ed.ssh_blob(), NAMESPACE, alg.as_bytes(), &[0x5a; 64]).expect("typed frame");
        assert!(Sig::framed_key(&frame).is_ok(), "key blob stays code 1");
        assert!(Sig::from_blob(&frame, &ed).is_err(), "sig type {alg}");
        assert!(grant_sig(&frame).is_err(), "grant sig type {alg}");
    }
}
