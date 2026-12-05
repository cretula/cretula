// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal-pack Snapshot and Release trust.
//!
//! Vector cases come from `tests/ref_py/vtb1_vectors.json`. Their release
//! root is not a pack hash, so they go through [`judge`] and [`admit_release`].
//! A separate pack, signed with test keys, covers the trailer.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::{
    TrustFloor, build_trust_bundle, open_trust_bundle, seal_bytes, seal_from_bytes,
};
use cretula::evidence::{
    AnchorStatement, MAINTAINER, NAMESPACE, Position, PublicKey, Revocation, Revoked, Role, Scope, Seal, Sig,
    position_status,
};
use cretula::frozen::pack::Candidate;
use cretula::frozen::trust::{
    Adopted, Device, Judgment, Standing, TrustFault, admit_release, adopt, judge,
};
use cretula::hash::sha256::sha256;
use e4_common::{public_key, seed, sshsig_sign};

const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const AUTO: u8 = 0x77;

const NONE: TrustFloor = TrustFloor {
    anchor: None,
    release: None,
};

fn vectors() -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/ref_py/vtb1_vectors.json");
    std::fs::read_to_string(path).expect("vectors")
}

fn case<'a>(all: &'a str, name: &str) -> &'a str {
    let key = format!("\"name\": \"{name}\"");
    let start = all.find(&key).unwrap_or_else(|| panic!("missing {name}"));
    let rest = &all[start + key.len()..];
    let end = rest.find("\"name\":").unwrap_or(rest.len());
    &rest[..end]
}

fn string_field(text: &str, key: &str) -> String {
    let pat = format!("\"{key}\": \"");
    let at = text.find(&pat).unwrap_or_else(|| panic!("missing {key}"));
    let rest = &text[at + pat.len()..];
    let end = rest.find('"').unwrap_or_else(|| panic!("unterminated {key}"));
    rest[..end].to_owned()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_else(|_| panic!("hex at {i}")))
        .collect()
}

fn hex_field(text: &str, key: &str) -> Vec<u8> {
    unhex(&string_field(text, key))
}

fn genesis_of(all: &str) -> Hash {
    let bytes = unhex(&string_field(all, "genesis_hex"));
    Hash(bytes.try_into().expect("genesis len"))
}

fn seals(bytes: &[u8]) -> Vec<Seal> {
    cretula::evidence::trust_bundle::TrustBundle::decode(bytes)
        .expect("decode")
        .seals()
        .to_vec()
}

fn accepted(bytes: &[u8], genesis: &Hash) -> TrustFloor {
    open_trust_bundle(bytes, genesis, &NONE).expect("previous").floor()
}

fn device<'a>(builtin: &'a Hash, path: &'a [Seal], floor: &'a TrustFloor) -> Device<'a> {
    Device {
        builtin_seal_id: builtin,
        path,
        floor,
        backup: None,
    }
}

fn code_of(err: TrustFault) -> &'static str {
    err.code()
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    out.sort_by_key(PublicKey::bytes);
    out
}

fn sign_anchor(mut anchor: AnchorStatement) -> AnchorStatement {
    anchor.sigs.clear();
    let msg = anchor.signing_message().expect("anchor message");
    anchor.sigs = vec![Sig::ed25519(
        public_key(&seed(OWN)),
        sshsig_sign(&seed(OWN), NAMESPACE, &msg),
    )];
    anchor
}

fn next_anchor(prev: &AnchorStatement, edit: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut anchor = prev.clone();
    anchor.seq = prev.seq + 1;
    anchor.prev = Some(prev.id().expect("prev"));
    edit(&mut anchor);
    sign_anchor(anchor)
}

fn sign_seal(mut seal: Seal, signer: u8) -> Seal {
    let msg = seal.signing_message().expect("seal message");
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &msg));
    seal
}

fn release_seal(signer: u8, seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".into(),
            prev,
            seq,
            actor: "release".into(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

fn snapshot_seal(signer: u8, actor: &str, state: Option<State>, chain: &str, seq: u64) -> Seal {
    let root = state.as_ref().map(|item| item.hash().expect("state")).unwrap_or(Hash([0x11; 32]));
    sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root,
            state,
            chain: chain.into(),
            prev: None,
            seq,
            actor: actor.into(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn state_ce(state: &State) -> Value {
    Value::Map(vec![
        ("db_root".into(), Value::Bytes(state.db_root.0.to_vec())),
        (
            "level_roots".into(),
            Value::List(
                state
                    .level_roots
                    .iter()
                    .map(|(level, root)| {
                        Value::List(vec![Value::Int(i64::from(*level)), Value::Bytes(root.0.to_vec())])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn srcs_map(tree: Value, state: &State) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("version".into(), Value::Int(1)),
        ("tree".into(), tree),
        ("state".into(), state_ce(state)),
        ("git".into(), Value::Bytes(vec![0x33; 20])),
        ("policy".into(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn srcs(root: [u8; 32]) -> Vec<u8> {
    srcs_map(
        Value::List(vec![Value::Str("db".into())]),
        &State {
            db_root: Hash(root),
            level_roots: vec![],
        },
    )
}

fn sections(srcs_bytes: Vec<u8>) -> Vec<(u16, Vec<u8>)> {
    vec![
        (1, b"N-e6b2".to_vec()),
        (2, b"P".to_vec()),
        (3, b"S".to_vec()),
        (4, b"R".to_vec()),
        (5, b"H".to_vec()),
        (7, b"F".to_vec()),
        (12, b"T".to_vec()),
        (13, srcs_bytes),
        (14, vec![0xff]),
        (15, vec![0xff]),
    ]
}

fn body(root: [u8; 32]) -> Vec<u8> {
    body_from(root, srcs(root))
}

fn body_from(root: [u8; 32], srcs_bytes: Vec<u8>) -> Vec<u8> {
    let parts = sections(srcs_bytes);
    let dir_len = parts.len() * 32;
    let mut out = vec![0u8; 96 + dir_len];
    let mut cursor = out.len();
    for (index, (kind, bytes)) in parts.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut out, at, *kind);
        put_u16(&mut out, at + 2, 1);
        put_u64(&mut out, at + 8, cursor as u64);
        put_u64(&mut out, at + 16, bytes.len() as u64);
        put_u32(&mut out, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &parts {
        out.extend_from_slice(bytes);
    }
    out[..4].copy_from_slice(b"VPK1");
    put_u16(&mut out, 4, 1);
    put_u16(&mut out, 6, 1);
    put_u32(&mut out, 8, 3);
    put_u64(&mut out, 12, 7);
    out[20..52].copy_from_slice(&root);
    out[52..84].copy_from_slice(&[0x51; 32]);
    put_u32(&mut out, 84, parts.len() as u32);
    let crc = crc32c(&out[..88]);
    let body_len = u32::try_from(out.len()).expect("body");
    put_u32(&mut out, 88, crc);
    put_u32(&mut out, 92, body_len);
    out
}

fn trailer(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(release.len()).expect("release").to_le_bytes());
    out.extend_from_slice(release);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(snapshot.len()).expect("snapshot").to_le_bytes());
    out.extend_from_slice(snapshot);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn pack_file(root: [u8; 32], release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let mut file = body(root);
    let digest = sha256(&file);
    file.extend_from_slice(&digest);
    file.extend_from_slice(&trailer(release, snapshot));
    file
}

struct SignedPack {
    trust: Vec<u8>,
    file: Vec<u8>,
    bad_scope: Vec<u8>,
    bad_role: Vec<u8>,
    genesis: Hash,
    builtin: Hash,
    path: Vec<Seal>,
    r2_bytes: Vec<u8>,
    r2_id: Hash,
    pack_hash: Hash,
}

fn signed_pack() -> SignedPack {
    let anchor = sign_anchor(AnchorStatement {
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
    });
    let genesis = anchor.id().expect("genesis");
    let root = [0x11; 32];
    let state = State {
        db_root: Hash(root),
        level_roots: vec![],
    };
    let r1 = release_seal(REL, 1, None, Hash([0xab; 32]));
    let pack_body = body(root);
    let pack_hash = Hash(sha256(&pack_body));
    let r2 = release_seal(REL, 2, Some(r1.id().expect("r1")), pack_hash);
    let good = snapshot_seal(MNT, MAINTAINER, Some(state.clone()), "", 0);
    let scope = snapshot_seal(MNT, MAINTAINER, None, "release", 1);
    let role = snapshot_seal(REL, MAINTAINER, Some(state), "", 0);
    let r2_bytes = seal_bytes(&r2).expect("r2 bytes");
    let trust = build_trust_bundle(&[anchor], &[r1.clone(), r2.clone()], &genesis, &NONE).expect("trust");
    SignedPack {
        file: pack_file(root, &r2_bytes, &seal_bytes(&good).expect("snap")),
        bad_scope: pack_file(root, &r2_bytes, &seal_bytes(&scope).expect("scope")),
        bad_role: pack_file(root, &r2_bytes, &seal_bytes(&role).expect("role")),
        trust,
        genesis,
        builtin: r1.id().expect("builtin"),
        path: vec![r1],
        r2_id: r2.id().expect("r2"),
        r2_bytes,
        pack_hash,
    }
}

#[test]
fn vector_first_install() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let wire = hex_field(case(&all, "normal_history"), "wire_hex");
    let endpoint = hex_field(case(&all, "same_ce_in_vtb1_vtrl_pack_state"), "endpoint_hex");
    let path = seals(&wire);
    let builtin = path[0].id().expect("r1");
    let got = judge(&wire, &genesis, &device(&builtin, &path[..1], &NONE)).expect("first");
    assert_eq!(
        got.standing(&path[..1]).expect("stand"),
        Standing::Current { seq: 1, seal_id: builtin }
    );
    assert_eq!(got.release_head().expect("head").0, 2);
    let (seq, id) = admit_release(&got, &path[..1], &endpoint, 1).expect("admit r2");
    assert_eq!(seq, 2);
    assert_eq!(id, path[1].id().expect("r2"));
    assert_eq!(endpoint, seal_bytes(&path[1]).expect("r2 bytes"));
}

#[test]
fn vector_skip_version() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "compromised_reader_acceptance");
    let wire = hex_field(text, "wire_hex");
    let endpoint = hex_field(text, "endpoint_hex");
    let path = seals(&wire);
    let builtin = path[0].id().expect("r1");
    let got = judge(&wire, &genesis, &device(&builtin, &path[..1], &NONE)).expect("skip file");
    assert_eq!(
        got.standing(&path[..1]).expect("stand"),
        Standing::Current { seq: 1, seal_id: builtin }
    );
    assert_eq!(got.release_head().expect("head").0, 3);
    let (seq, id) = admit_release(&got, &path[..1], &endpoint, 1).expect("skip to r3");
    assert_eq!(seq, 3);
    assert_eq!(id, seal_from_bytes(&endpoint).expect("endpoint").id().expect("id"));
}

#[test]
fn vector_retired() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "retired_without_new_seal");
    let wire = hex_field(text, "wire_hex");
    let previous = hex_field(text, "previous_hex");
    let floor = accepted(&previous, &genesis);
    let old = seals(&previous);
    let builtin = old[0].id().expect("r1");
    let kept = judge(&wire, &genesis, &device(&builtin, &old, &floor)).expect("keep retired");
    assert_eq!(kept.seals().len(), 2);
    assert_eq!(
        kept.standing(&old).expect("stand"),
        Standing::Current {
            seq: 2,
            seal_id: old[1].id().expect("r2"),
        }
    );
    let ahead = judge(&wire, &genesis, &device(&builtin, &old[..1], &floor)).expect("path r1");
    let err = admit_release(&ahead, &old[..1], &seal_bytes(&old[1]).expect("r2"), 1).expect_err("retired key");
    assert_eq!(code_of(err), "release-endpoint-key");
}

#[test]
fn vector_leak_and_recover() {
    let (got, path, all) = leak_setup();
    assert_eq!(got.kept(), 1);
    assert_eq!(path[0].seq, 1);
    assert_ne!(path[0].id().expect("r1"), path[1].id().expect("fork"));
    let endpoint = hex_field(case(&all, "compromised_reader_acceptance"), "endpoint_hex");
    let (seq, _) = admit_release(&got, &path, &endpoint, 1).expect("recover onto r3");
    assert_eq!(seq, 3);
}

/// Mythos final A, FA-3: the vectors the Python reference gained for the
/// withdrawal pin (A-3, with its 0.2 exemption below a cut) and for a
/// stranger's seal (ATK-2) are judged the same way here.
#[test]
fn vector_withdrawal_and_stranger_rules_match_the_reference() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let wire = |name: &str| hex_field(case(&all, name), "wire_hex");
    assert!(open_trust_bundle(&wire("release_by_unknown_key_signature_not_checked"), &genesis, &NONE).is_err());
    let err = open_trust_bundle(&wire("twin_of_withdrawn_release_forks_the_chain"), &genesis, &NONE).expect_err("a twin");
    assert_eq!(err.fault.code(), "trust-withdrawn-mismatch");
    assert!(open_trust_bundle(&wire("withdrawn_twin_past_a_lower_cut_is_left_to_the_cut_rules"), &genesis, &NONE).is_ok());
    let text = case(&all, "withdrawn_body_signed_again_later");
    let trust = hex_field(text, "wire_hex");
    let endpoint = hex_field(text, "endpoint_hex");
    let path = seals(&trust);
    let builtin = path[0].id().expect("r1");
    let got = judge(&trust, &genesis, &device(&builtin, &path[..1], &NONE)).expect("judged");
    let err = admit_release(&got, &path[..1], &endpoint, 1).expect_err("the withdrawn body again");
    assert_eq!(code_of(err), "release-withdrawn");
}

#[test]
fn device_path_checks_the_cut() {
    let (got, path, _) = leak_setup();
    assert_eq!(got.kept(), 1);
    assert_eq!(path.len(), 2);
}

fn leak_setup() -> (Judgment, Vec<Seal>, String) {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "replace_voided_fork_with_pinned_history");
    let wire = hex_field(text, "wire_hex");
    let previous = hex_field(text, "previous_hex");
    let floor = accepted(&previous, &genesis);
    let path = seals(&previous);
    let builtin = path[0].id().expect("r1");
    let got = judge(&wire, &genesis, &device(&builtin, &path, &floor)).expect("lower to last_good");
    (got, path, all)
}

#[test]
fn vector_truncated() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let good = seals(&hex_field(case(&all, "normal_history"), "wire_hex"));
    let builtin = good[0].id().expect("r1");
    let wire = hex_field(case(&all, "short_header"), "wire_hex");
    let err = judge(&wire, &genesis, &device(&builtin, &good[..1], &NONE)).expect_err("truncated");
    assert_eq!(code_of(err), "trust-truncated");
}

#[test]
fn vector_withdraw_only() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "owner_only_tightening");
    let wire = hex_field(text, "wire_hex");
    let previous = hex_field(text, "previous_hex");
    let floor = accepted(&previous, &genesis);
    let old = seals(&previous);
    let builtin = old[0].id().expect("r1");
    let head = judge(&wire, &genesis, &device(&builtin, &old[..1], &floor)).expect("tighten");
    assert_eq!(head.seals().len(), 2);
    assert_eq!(head.standing(&old[..1]).expect("stand"), Standing::BuiltinWithdrawn);
    let r2 = old[1].id().expect("r2");
    let with_backup = Device {
        builtin_seal_id: &builtin,
        path: &old[..1],
        floor: &floor,
        backup: Some((old[1].seq, r2)),
    };
    let backed = judge(&wire, &genesis, &with_backup).expect("backup");
    assert_eq!(backed.backup_withdrawn(), Some(true));
    let err = admit_release(&head, &old[..1], &seal_bytes(&old[1]).expect("bytes"), 1).expect_err("withdrawn");
    assert_eq!(code_of(err), "release-withdrawn");
    let both = judge(&wire, &genesis, &device(&builtin, &old, &floor)).expect("both kept");
    assert_eq!(both.kept(), 2);
    assert_eq!(both.standing(&old).expect("stand"), Standing::BuiltinWithdrawn);
}

#[test]
fn trust_crc_is_not_a_signature() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let good = seals(&hex_field(case(&all, "normal_history"), "wire_hex"));
    let builtin = good[0].id().expect("r1");
    let wire = hex_field(case(&all, "release_bad_sig_good_crc"), "wire_hex");
    let err = judge(&wire, &genesis, &device(&builtin, &good[..1], &NONE)).expect_err("bad sig");
    assert_eq!(code_of(err), "release-bad-signature");
}

#[test]
fn snapshot_scope_and_role() {
    let pack = signed_pack();
    let got = judge(&pack.trust, &pack.genesis, &device(&pack.builtin, &pack.path, &NONE)).expect("trust");
    let scope = adopt(&got, &pack.path, &pack.bad_scope, 1).expect_err("scope");
    assert_eq!(code_of(scope), "pack-snapshot-scope");
    let role = adopt(&got, &pack.path, &pack.bad_role, 1).expect_err("role");
    assert_eq!(code_of(role), "pack-snapshot-role");
}

#[test]
fn tail_matches_chain_endpoint() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "different_valid_ce_at_same_position");
    let wire = hex_field(text, "wire_hex");
    let endpoint = hex_field(text, "endpoint_hex");
    let path = seals(&wire);
    let builtin = path[0].id().expect("r1");
    let got = judge(&wire, &genesis, &device(&builtin, &path[..1], &NONE)).expect("file");
    let err = admit_release(&got, &path[..1], &endpoint, 1).expect_err("other ce");
    assert_eq!(code_of(err), "pack-tail-bytes");
}

#[test]
fn network_first_cell_is_not_builtin() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let wire = hex_field(case(&all, "normal_history"), "wire_hex");
    let path = seals(&wire);
    let builtin = path[0].id().expect("r1");
    let err = judge(&wire, &genesis, &device(&builtin, &path[1..], &NONE)).expect_err("r2 first");
    assert_eq!(code_of(err), "pack-not-builtin");
}

#[test]
fn rollback_is_not_recovery() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "release_rollback");
    let wire = hex_field(text, "wire_hex");
    let previous = hex_field(text, "previous_hex");
    let floor = accepted(&previous, &genesis);
    let old = seals(&previous);
    let builtin = old[0].id().expect("r1");
    let err = judge(&wire, &genesis, &device(&builtin, &old[..1], &floor)).expect_err("behind");
    assert_eq!(code_of(err), "trust-release-behind");
}

#[test]
fn mismatch_while_path_valid_does_not_lower() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let text = case(&all, "release_fork_from_accepted_history");
    let wire = hex_field(text, "wire_hex");
    let previous = hex_field(text, "previous_hex");
    let floor = accepted(&previous, &genesis);
    let path = seals(&previous);
    let builtin = path[0].id().expect("r1");
    let probed = TrustFloor {
        anchor: floor.anchor,
        release: None,
    };
    let view = open_trust_bundle(&wire, &genesis, &probed).expect("new anchor").view();
    assert_eq!(position_status(&view, &path).expect("status"), Position::Valid);
    let err = judge(&wire, &genesis, &device(&builtin, &path, &floor)).expect_err("must not lower");
    assert_eq!(code_of(err), "trust-release-mismatch");
}

#[test]
fn empty_path_is_refused() {
    let all = vectors();
    let genesis = genesis_of(&all);
    let wire = hex_field(case(&all, "normal_history"), "wire_hex");
    let builtin = seals(&wire)[0].id().expect("r1");
    let err = judge(&wire, &genesis, &device(&builtin, &[], &NONE)).expect_err("empty");
    assert_eq!(code_of(err), "pack-path-empty");
}

#[test]
fn formal_pack_trailer_matches_trust_bytes() {
    let pack = signed_pack();
    let got = judge(&pack.trust, &pack.genesis, &device(&pack.builtin, &pack.path, &NONE)).expect("trust");
    let adopted = adopt(&got, &pack.path, &pack.file, 1).expect("adopt");
    assert_eq!(
        adopted,
        Adopted {
            seq: 2,
            seal_id: pack.r2_id,
            pack_hash: pack.pack_hash,
        }
    );
    let candidate = Candidate::open(&pack.file).expect("frame");
    assert_eq!(candidate.release_seal(), pack.r2_bytes.as_slice());
    assert_eq!(candidate.pack_hash(), pack.pack_hash);
}

#[test]
fn reader_source_has_no_store() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/frozen/trust.rs");
    let src = std::fs::read_to_string(path).expect("trust.rs");
    for needle in ["crate::storage", "crate::gitsrc", "crate::replay", "crate::rebuild", "crate::dump"] {
        assert!(!src.contains(needle), "{needle}");
    }
}

fn fresh_anchor() -> AnchorStatement {
    sign_anchor(AnchorStatement {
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
    })
}

/// `SRCS` says level 3. The matching Snapshot adopts. A maintainer Snapshot
/// that lists the same header only as level 0 does not. Dropping
/// `srcs_binding` accepts that second pack.
#[test]
fn snapshot_binds_srcs_state_and_level() {
    let header = [0x31; 32];
    let db = Hash([0x11; 32]);
    let level3 = State {
        db_root: db,
        level_roots: vec![(3, Hash(header))],
    };
    let listed_as_level0 = State {
        db_root: db,
        level_roots: vec![(0, Hash(header))],
    };
    let srcs_bytes = srcs_map(Value::List(vec![Value::Str("level".into()), Value::Int(3)]), &level3);
    let anchor = fresh_anchor();
    let genesis = anchor.id().expect("genesis");
    let r1 = release_seal(REL, 1, None, Hash([0xab; 32]));
    let pack_body = body_from(header, srcs_bytes);
    let pack_hash = Hash(sha256(&pack_body));
    let r2 = release_seal(REL, 2, Some(r1.id().expect("r1")), pack_hash);
    let r2_bytes = seal_bytes(&r2).expect("r2 bytes");
    let good = snapshot_seal(MNT, MAINTAINER, Some(level3), "", 0);
    let bad = snapshot_seal(MNT, MAINTAINER, Some(listed_as_level0), "", 0);
    let trust = build_trust_bundle(&[anchor], &[r1.clone(), r2], &genesis, &NONE).expect("trust");
    let good_snap = seal_bytes(&good).expect("good snap");
    let bad_snap = seal_bytes(&bad).expect("bad snap");
    let mut good_file = pack_body.clone();
    good_file.extend_from_slice(&pack_hash.0);
    good_file.extend_from_slice(&trailer(&r2_bytes, &good_snap));
    let mut bad_file = pack_body;
    bad_file.extend_from_slice(&pack_hash.0);
    bad_file.extend_from_slice(&trailer(&r2_bytes, &bad_snap));
    let builtin = r1.id().expect("builtin");
    let path = vec![r1];
    let got = judge(&trust, &genesis, &device(&builtin, &path, &NONE)).expect("trust");
    assert!(Candidate::open(&bad_file).is_ok(), "frame accepts the level-0 snapshot");
    let adopted = adopt(&got, &path, &good_file, 1).expect("level 3");
    assert_eq!(adopted.seq, 2);
    assert_eq!(adopted.pack_hash, pack_hash);
    let err = adopt(&got, &path, &bad_file, 1).expect_err("level raised by the snapshot");
    assert_eq!(code_of(err), "pack-snapshot-state");
}

/// Real chain r1→r2, then r3 signed by the leaked key. `last_good` is r2,
/// not the built-in r1. Keeping only the first path seal leaves `kept == 1`.
/// The vector fork's `last_good` is that first cell, so it stays green.
#[test]
fn retreat_stops_at_last_good_not_the_builtin() {
    let anchor = fresh_anchor();
    let genesis = anchor.id().expect("genesis");
    let r1 = release_seal(REL, 1, None, Hash([0xab; 32]));
    let r1_id = r1.id().expect("r1");
    let r2 = release_seal(REL, 2, Some(r1_id), Hash([0xcd; 32]));
    let r2_id = r2.id().expect("r2");
    let real = release_seal(REL2, 3, Some(r2_id), Hash([0xef; 32]));
    let fork = release_seal(REL, 3, Some(r2_id), Hash([0x11; 32]));
    let fork_id = fork.id().expect("fork");
    let next = next_anchor(&anchor, |statement| {
        statement.release_keys = keys(&[REL2]);
        statement.revoked.push(Revoked {
            key: epk(REL),
            role: Role::Release,
            kind: Revocation::Compromised,
            cut: Some((2, r2_id)),
        });
    });
    let wire = build_trust_bundle(&[anchor, next], &[r1.clone(), r2.clone(), real], &genesis, &NONE).expect("trust");
    let path = vec![r1, r2, fork];
    let floor = TrustFloor {
        anchor: Some((0, genesis)),
        release: Some((3, fork_id)),
    };
    let probed = TrustFloor {
        anchor: Some((0, genesis)),
        release: None,
    };
    let view = open_trust_bundle(&wire, &genesis, &probed).expect("probe").view();
    assert_ne!(r2_id, r1_id);
    assert_eq!(
        position_status(&view, &path).expect("status"),
        Position::Voided {
            last_good: Some((2, r2_id))
        }
    );
    let got = judge(&wire, &genesis, &device(&r1_id, &path, &floor)).expect("lower to r2");
    assert_eq!(path.len(), 3);
    assert_eq!(got.kept(), 2);
    assert_eq!(
        got.standing(&path).expect("stand"),
        Standing::Current {
            seq: 2,
            seal_id: r2_id
        }
    );
}
