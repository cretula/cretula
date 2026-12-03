// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! comparison core. Two handoff lists, the body bytes, and
//! the floor taken from the previous issued `VTB1`.
//!
//! Every key is made inside the test from a fixed seed and is test only.

#![cfg(feature = "build")]

mod e4_common;
#[cfg(feature = "store")]
mod ci_common;
#[cfg(feature = "store")]
mod replay_common;
#[cfg(feature = "store")]
mod e6b_support;

use cretula::Hash;
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::error::Error;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, open_trust_bundle, seal_bytes};
use cretula::evidence::{
    AnchorStatement, NAMESPACE, PublicKey, Revocation, Revoked, Role, Scope, Seal, Sig,
};
use cretula::frozen::handoff::{
    self, Baseline, Column, HandoffList, Issued, PublishKind, body_pack_hash, transport_sha256,
};
use e4_common::{public_key, seed, sshsig_sign};

const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const AUTO: u8 = 0x77;
const TICKET: &[u8] = b"synthetic-ticket";

fn h(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn only<T>(item: &T) -> &[T] {
    std::slice::from_ref(item)
}

fn fault_text(err: &Error) -> String {
    match err {
        Error::Tampered { what } | Error::Corrupt { what, .. } => (*what).to_owned(),
        Error::Invalid { what } => what.clone(),
        other => other.code().to_owned(),
    }
}

fn sample_state() -> (State, Hash) {
    let state = State {
        db_root: h(0x11),
        level_roots: vec![(1, h(0x21)), (2, h(0x22))],
    };
    let state_hash = state.hash().expect("state");
    (state, state_hash)
}

struct Fill {
    list: HandoffList,
}

fn fill(_ticket: &[u8]) -> Fill {
    let body = b"pack-body-v1".to_vec();
    let mut transport = body.clone();
    transport.extend_from_slice(&body_pack_hash(&body).0);
    transport.extend_from_slice(b"VTRL");
    let (state, state_hash) = sample_state();
    let list = HandoffList {
        oid: h(0x31),
        genesis: h(0x32),
        policy_id: "policy-synthetic".to_owned(),
        profile_hash: h(0x33),
        replay_id: h(0x34),
        engine_commit: h(0x35),
        state,
        state_hash,
        view_id: h(0x36),
        body_len: u64::try_from(body.len()).expect("len"),
        pack_hash: body_pack_hash(&body),
    };
    let list = HandoffList::decode(&list.encode().expect("encode")).expect("decode");
    let _ = transport;
    Fill { list }
}

fn alter(list: &HandoffList, column: Column) -> HandoffList {
    let mut out = list.clone();
    match column {
        Column::Oid => out.oid = h(0x91),
        Column::Genesis => out.genesis = h(0x92),
        Column::PolicyId => out.policy_id = "other-policy".to_owned(),
        Column::ProfileHash => out.profile_hash = h(0x93),
        Column::ReplayId => out.replay_id = h(0x94),
        Column::EngineCommit => out.engine_commit = h(0x95),
        Column::State => {
            out.state.db_root = h(0x96);
            out.state_hash = out.state.hash().expect("state");
        }
        Column::ViewId => out.view_id = h(0x97),
        Column::BodyLen => out.body_len += 1,
        Column::PackHash => out.pack_hash = h(0x98),
    }
    out.check().expect("altered list");
    out
}

fn column_case(column: Column) {
    let a = fill(TICKET);
    let b = alter(&a.list, column);
    let err = handoff::compare_lists(&a.list, &b).expect_err(column.code());
    assert_eq!(fault_text(&err), column.code());
    assert!(handoff::compare_lists(&a.list, &a.list).is_ok());
}

#[test]
fn column_oid_mismatch_stops() {
    column_case(Column::Oid);
}

#[test]
fn column_genesis_mismatch_stops() {
    column_case(Column::Genesis);
}

#[test]
fn column_policy_id_mismatch_stops() {
    column_case(Column::PolicyId);
}

#[test]
fn column_profile_hash_mismatch_stops() {
    column_case(Column::ProfileHash);
}

#[test]
fn column_replay_id_mismatch_stops() {
    column_case(Column::ReplayId);
}

#[test]
fn column_engine_commit_mismatch_stops() {
    column_case(Column::EngineCommit);
}

#[test]
fn column_state_mismatch_stops() {
    column_case(Column::State);
}

#[test]
fn column_view_id_mismatch_stops() {
    column_case(Column::ViewId);
}

#[test]
fn column_body_len_mismatch_stops() {
    column_case(Column::BodyLen);
}

#[test]
fn column_pack_hash_mismatch_stops() {
    column_case(Column::PackHash);
}

#[test]
fn each_column_changes_the_encoding() {
    let a = fill(TICKET);
    let bytes = a.list.encode().expect("encode");
    for column in [
        Column::Oid,
        Column::Genesis,
        Column::PolicyId,
        Column::ProfileHash,
        Column::ReplayId,
        Column::EngineCommit,
        Column::State,
        Column::ViewId,
        Column::BodyLen,
        Column::PackHash,
    ] {
        let other = alter(&a.list, column).encode().expect("encode");
        assert_ne!(bytes, other, "{}", column.code());
    }
}

#[test]
fn list_codec_round_trip() {
    let side = fill(TICKET);
    let bytes = side.list.encode().expect("encode");
    assert_eq!(&bytes[..4], b"HDFF");
    assert_eq!(HandoffList::decode(&bytes).expect("decode"), side.list);
    assert_eq!(side.list.encode().expect("again"), bytes);
}

fn recrc(mut bytes: Vec<u8>) -> Vec<u8> {
    let n = bytes.len() - 4;
    let crc = crc32c(&bytes[..n]);
    bytes[n..].copy_from_slice(&crc.to_le_bytes());
    bytes
}

#[test]
fn codec_rejects_damage() {
    let list = fill(TICKET).list;
    let bytes = list.encode().expect("encode");
    let mut crc = bytes.clone();
    let last = crc.len() - 1;
    crc[last] ^= 0x01;
    assert_eq!(fault_text(&HandoffList::decode(&crc).expect_err("crc")), "handoff crc");
    assert!(HandoffList::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(HandoffList::decode(&extra).is_err());

    let mut version = bytes.clone();
    version[4] = 2;
    let version = recrc(version);
    assert_eq!(
        fault_text(&HandoffList::decode(&version).expect_err("version")),
        "handoff version"
    );

    let mut reserved = bytes.clone();
    reserved[6] = 1;
    let reserved = recrc(reserved);
    assert_eq!(
        fault_text(&HandoffList::decode(&reserved).expect_err("reserved")),
        "handoff reserved"
    );

    let policy = b"policy-synthetic";
    let at = bytes.windows(policy.len()).position(|w| w == policy).expect("policy");
    let mut utf8 = bytes.clone();
    utf8[at] = 0xff;
    let utf8 = recrc(utf8);
    assert_eq!(
        fault_text(&HandoffList::decode(&utf8).expect_err("utf8")),
        "handoff policy id"
    );

    let hash = list.state_hash.0;
    let pos = bytes.windows(32).position(|w| w == hash).expect("state hash");
    let mut state = bytes.clone();
    state[pos] ^= 0x01;
    let state = recrc(state);
    assert_eq!(
        fault_text(&HandoffList::decode(&state).expect_err("state")),
        "handoff state hash"
    );

    let mut zero = list.clone();
    zero.oid = Hash::ZERO;
    assert!(zero.encode().is_err());
    let mut long = list.clone();
    long.policy_id = "p".repeat(257);
    assert!(long.encode().is_err());
    let mut empty_body = list.clone();
    empty_body.body_len = 0;
    assert!(empty_body.encode().is_err());
}

fn epk(n: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(n)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = seeds.iter().copied().map(epk).collect();
    out.sort_by_key(PublicKey::bytes);
    out
}

fn sign_anchor(mut anchor: AnchorStatement) -> AnchorStatement {
    anchor.sigs.clear();
    let message = anchor.signing_message().expect("anchor message");
    anchor.sigs = vec![Sig::ed25519(
        public_key(&seed(OWN)),
        sshsig_sign(&seed(OWN), NAMESPACE, &message),
    )];
    anchor
}

fn aid(anchor: &AnchorStatement) -> Hash {
    anchor.id().expect("anchor id")
}

fn a0() -> AnchorStatement {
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

fn after(prev: &AnchorStatement, edit: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut anchor = prev.clone();
    anchor.seq = prev.seq + 1;
    anchor.prev = Some(aid(prev));
    edit(&mut anchor);
    sign_anchor(anchor)
}

fn revoke(key: u8, role: Role, kind: Revocation, cut: Option<(u64, Hash)>) -> Revoked {
    Revoked {
        key: epk(key),
        role,
        kind,
        cut,
    }
}

fn rseal(signer: u8, seq: u64, prev: Option<Hash>, pack: &[u8]) -> Seal {
    let mut seal = Seal {
        scope: Scope::Release,
        root: cretula::evidence::release_root(pack),
        state: None,
        chain: "release".to_owned(),
        prev,
        seq,
        actor: "release".to_owned(),
        time_ms: 1_700_000_000_000 + i64::try_from(seq).expect("seq"),
        sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
    };
    let message = seal.signing_message().expect("seal message");
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &message));
    seal
}

fn sid(seal: &Seal) -> Hash {
    seal.id().expect("seal id")
}

fn build(anchors: &[AnchorStatement], seals: &[Seal], published: &TrustFloor) -> Vec<u8> {
    let genesis = aid(&anchors[0]);
    build_trust_bundle(anchors, seals, &genesis, published).expect("trust bundle")
}

fn frame(anchors: &[AnchorStatement], seals: &[Seal]) -> Vec<u8> {
    let mut out = b"VTB1".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    let anchors_n = u32::try_from(anchors.len()).expect("anchors");
    let seals_n = u32::try_from(seals.len()).expect("seals");
    out.extend_from_slice(&anchors_n.to_le_bytes());
    out.extend_from_slice(&seals_n.to_le_bytes());
    for anchor in anchors {
        let item = anchor.encode().expect("anchor");
        let len = u32::try_from(item.len()).expect("len");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&item);
    }
    for seal in seals {
        let item = seal_bytes(seal).expect("seal");
        let len = u32::try_from(item.len()).expect("len");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&item);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn hand_filled() -> TrustFloor {
    TrustFloor {
        anchor: Some((9, h(0xab))),
        release: Some((9, h(0xcd))),
    }
}

fn issued_baseline(bytes: &[u8], genesis: &Hash) -> Baseline {
    handoff::notification_floor(
        Some(Issued {
            bytes,
            path: "issued/previous",
        }),
        Some(hand_filled()),
        genesis,
    )
    .expect("reopen")
}

#[test]
fn hand_filled_floor_stops() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let seal = rseal(REL, 1, None, b"pack 1");
    let bytes = build(&[anchor], &[seal], &TrustFloor::default());
    let opened = open_trust_bundle(&bytes, &genesis, &TrustFloor::default()).expect("open");
    let with_file = issued_baseline(&bytes, &genesis);
    assert_eq!(with_file.floor(), opened.floor());
    assert_ne!(with_file.floor(), hand_filled());
    assert_eq!(with_file.path(), Some("issued/previous"));
    let first = handoff::notification_floor(None, Some(hand_filled()), &genesis).expect("first");
    assert_eq!(first.floor(), TrustFloor::default());
    assert!(first.path().is_none());
    assert!(first.bytes().is_none());
}

#[test]
fn unverified_baseline_stops() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let seal = rseal(REL, 1, None, b"pack 1");
    let bytes = build(only(&anchor), only(&seal), &TrustFloor::default());
    let raw = seal_bytes(&seal).expect("seal bytes");
    let pos = bytes.windows(raw.len()).position(|window| window == raw.as_slice()).expect("seal");
    let mut tampered = bytes.clone();
    let at = pos + raw.len() - 1;
    tampered[at] ^= 0x01;
    let tampered = recrc(tampered);
    let err = handoff::notification_floor(
        Some(Issued {
            bytes: &tampered,
            path: "issued/previous",
        }),
        Some(hand_filled()),
        &genesis,
    )
    .expect_err("unverified");
    assert!(!fault_text(&err).is_empty());
    assert_ne!(fault_text(&err), "trust endpoint is withdrawn");
}

#[test]
fn issued_path_is_required() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let bytes = build(&[anchor], &[], &TrustFloor::default());
    let err = handoff::notification_floor(
        Some(Issued {
            bytes: &bytes,
            path: "",
        }),
        None,
        &genesis,
    )
    .expect_err("path");
    assert_eq!(fault_text(&err), "issued trust file has no stored path");
}

#[test]
fn first_publish_floor_is_empty() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let seal = rseal(REL, 1, None, b"pack 1");
    let bytes = build(&[anchor], &[seal], &TrustFloor::default());
    let baseline = handoff::notification_floor(None, Some(hand_filled()), &genesis).expect("first");
    let staged = handoff::stage_trust(&bytes, &genesis, &baseline, &[]).expect("stage");
    assert_eq!(staged.verify_floor(), TrustFloor::default());
    assert_eq!(staged.baseline_floor(), TrustFloor::default());
    assert_eq!(
        staged.kind(),
        PublishKind::PackSwap {
            prev_seq: 0,
            new_seq: 1,
            pack_hash: cretula::evidence::release_root(b"pack 1"),
        }
    );
}

#[test]
fn resign_same_body_is_a_normal_swap() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let pack = b"same-body";
    let first = rseal(REL, 1, None, pack);
    let second = rseal(REL, 2, Some(sid(&first)), pack);
    assert_eq!(first.root, second.root);
    let previous = build(only(&anchor), only(&first), &TrustFloor::default());
    let baseline = issued_baseline(&previous, &genesis);
    let next = build(
        &[anchor],
        &[first.clone(), second.clone()],
        &baseline.floor(),
    );
    let staged = handoff::stage_trust(&next, &genesis, &baseline, only(&first)).expect("swap");
    assert_eq!(staged.verify_floor().release, Some((1, sid(&first))));
    assert_eq!(
        staged.kind(),
        PublishKind::PackSwap {
            prev_seq: 1,
            new_seq: 2,
            pack_hash: first.root,
        }
    );
    assert_eq!(staged.committed_floor().release, Some((2, sid(&second))));
}

#[test]
fn pure_withdrawal_keeps_seq() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let second = rseal(REL, 2, Some(sid(&first)), b"pack 2");
    let previous = build(
        only(&anchor),
        &[first.clone(), second.clone()],
        &TrustFloor::default(),
    );
    let baseline = issued_baseline(&previous, &genesis);
    let held = baseline.floor();
    let tightened = after(&anchor, |next| next.withdrawn.push((1, sid(&first))));
    let bytes = build(
        &[anchor, tightened],
        &[first.clone(), second.clone()],
        &baseline.floor(),
    );
    let staged = handoff::stage_trust(&bytes, &genesis, &baseline, &[first, second.clone()]).expect("withdraw");
    assert_eq!(staged.kind(), PublishKind::TrustOnly { seq: Some(2) });
    assert_eq!(staged.baseline_floor(), held);
    assert_eq!(baseline.floor(), held);
    let committed = staged.commit("issued/next").expect("commit");
    assert_eq!(baseline.floor(), held);
    assert_eq!(committed.floor().release, Some((2, sid(&second))));
    assert_ne!(committed.floor().anchor, held.anchor);
    let again = handoff::notification_floor(
        Some(Issued {
            bytes: committed.bytes().expect("bytes"),
            path: committed.path().expect("path"),
        }),
        Some(hand_filled()),
        &genesis,
    )
    .expect("reopen commit");
    assert_eq!(again.floor(), committed.floor());
}

#[test]
fn baseline_stays_until_commit() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let seal = rseal(REL, 1, None, b"pack 1");
    let previous = build(only(&anchor), only(&seal), &TrustFloor::default());
    let baseline = issued_baseline(&previous, &genesis);
    let held = baseline.floor();
    let tightened = after(&anchor, |next| next.withdrawn.push((1, sid(&seal))));
    // Withdrawing the only seal makes the endpoint withdrawn, so this issue
    // must stop and the caller's baseline stays.
    let bytes = build(&[anchor, tightened], only(&seal), &baseline.floor());
    let err = handoff::stage_trust(&bytes, &genesis, &baseline, &[seal]).expect_err("endpoint");
    assert_eq!(fault_text(&err), "trust endpoint is withdrawn");
    assert_eq!(baseline.floor(), held);
    assert!(baseline.bytes().is_some());
}

#[test]
fn voided_fork_recovers_only_at_last_good() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let voided = rseal(REL, 2, Some(sid(&first)), b"pack 2");
    let previous = build(
        only(&anchor),
        &[first.clone(), voided.clone()],
        &TrustFloor::default(),
    );
    let baseline = issued_baseline(&previous, &genesis);
    assert_eq!(baseline.floor().release, Some((2, sid(&voided))));
    let cut = (1, sid(&first));
    let next_anchor = after(&anchor, |statement| {
        statement.release_keys = keys(&[REL2]);
        statement.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some(cut)));
    });
    let replacement = rseal(REL2, 2, Some(sid(&first)), b"pack 2b");
    let bytes = build(
        &[anchor, next_anchor],
        &[first.clone(), replacement.clone()],
        &TrustFloor {
            anchor: baseline.floor().anchor,
            release: Some((1, sid(&first))),
        },
    );
    let direct = open_trust_bundle(&bytes, &genesis, &baseline.floor());
    assert!(direct.is_err(), "the voided tip is not a floor the new file reaches");
    let staged = handoff::stage_trust(
        &bytes,
        &genesis,
        &baseline,
        &[first.clone(), voided.clone()],
    )
    .expect("retreat");
    assert_eq!(staged.verify_floor().release, Some((1, sid(&first))));
    assert_ne!(staged.verify_floor().release, staged.committed_floor().release);
    assert_eq!(staged.committed_floor().release, Some((2, sid(&replacement))));
    assert_eq!(staged.baseline_floor().release, Some((2, sid(&voided))));
}

#[test]
fn fork_mismatch_does_not_retreat() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let second = rseal(REL, 2, Some(sid(&first)), b"pack 2");
    let previous = build(
        only(&anchor),
        &[first.clone(), second.clone()],
        &TrustFloor::default(),
    );
    let baseline = issued_baseline(&previous, &genesis);
    let fork = rseal(REL, 2, Some(sid(&first)), b"pack fork");
    let bytes = build(&[anchor], &[first.clone(), fork], &TrustFloor {
        anchor: baseline.floor().anchor,
        release: Some((1, sid(&first))),
    });
    let err = handoff::stage_trust(&bytes, &genesis, &baseline, &[first, second]).expect_err("fork");
    assert_eq!(err.code(), "Invalid");
    assert_eq!(baseline.floor().release.map(|pair| pair.0), Some(2));
}

#[test]
fn release_behind_does_not_retreat() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let second = rseal(REL, 2, Some(sid(&first)), b"pack 2");
    let previous = build(
        only(&anchor),
        &[first.clone(), second.clone()],
        &TrustFloor::default(),
    );
    let baseline = issued_baseline(&previous, &genesis);
    let shorter = build(&[anchor], only(&first), &TrustFloor::default());
    let err = handoff::stage_trust(&shorter, &genesis, &baseline, &[first, second]).expect_err("behind");
    assert_eq!(err.code(), "Invalid");
}

#[test]
fn withdrawn_endpoint_stops() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let previous = build(only(&anchor), only(&first), &TrustFloor::default());
    let baseline = issued_baseline(&previous, &genesis);
    let cut = (1, sid(&first));
    let next_anchor = after(&anchor, |statement| {
        statement.release_keys = keys(&[REL2]);
        statement.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some(cut)));
        statement.release_floor = 3;
    });
    let recovery = rseal(REL2, 2, Some(sid(&first)), b"pack 2");
    // The writer refuses a withdrawn recovery seal. The bytes are still a
    // bundle a caller could hand in, and the stage has to stop on its own.
    let bytes = frame(&[anchor, next_anchor], &[first.clone(), recovery]);
    let err = handoff::stage_trust(&bytes, &genesis, &baseline, &[first]).expect_err("withdrawn");
    assert_eq!(fault_text(&err), "trust endpoint is withdrawn");
}

#[test]
fn compromised_without_next_seal_stops() {
    let anchor = a0();
    let genesis = aid(&anchor);
    let first = rseal(REL, 1, None, b"pack 1");
    let previous = build(only(&anchor), only(&first), &TrustFloor::default());
    let baseline = issued_baseline(&previous, &genesis);
    let cut = (1, sid(&first));
    let next_anchor = after(&anchor, |statement| {
        statement.release_keys = keys(&[REL2]);
        statement.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some(cut)));
    });
    let bytes = frame(&[anchor, next_anchor], only(&first));
    let err = handoff::stage_trust(&bytes, &genesis, &baseline, &[first]).expect_err("alone");
    let text = fault_text(&err);
    assert!(
        text.contains("current release key") || text.contains("live next seal"),
        "{text}"
    );
}

/// with the handoff: this process builds its own side from the
/// real ticket and body; the other build is only data to compare with.
#[cfg(feature = "store")]
mod real {
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    use super::ci_common::{Line, MNT, OWN, Repo, epk, insert_step};
    use super::e6b_support::*;
    use super::e6b_support::{REL, build, sid};
    use super::replay_common::T0;
    use super::*;
    use cretula::build::{FormalBody, Issue, attach_seals};
    use cretula::evidence::{PublicKey, Role};
    use cretula::frozen::handoff::{Peer, ready_to_sign, side_of};
    use cretula::frozen::pack::{Candidate, selftest_digests, selftest_formal};
    use cretula::frozen_profile::ReleaseProfile;
    use cretula::replay::PublishTicket;

    struct Tmp(PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(tag: &str) -> Tmp {
        let dir = std::env::temp_dir().join(format!("e6b-handoff-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        Tmp(dir)
    }

    fn tampered(err: Error) -> &'static str {
        match err {
            Error::Tampered { what } => what,
            other => panic!("expected tampered, got {other}"),
        }
    }

    /// `G` (with the approved profile `p`), `A`, `B`.
    fn repo_for(p: &ReleaseProfile) -> Repo {
        let mut line = Line::new(&root_with(p));
        line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
        line.push("B", "A", T0 + 20, &insert_step("ada", "b", 3));
        line.materialize()
    }

    fn profile(cut: &[&str]) -> ReleaseProfile {
        db_profile(&["w"], cut, &[])
    }

    /// One independent build: its own root replay into its own store.
    fn one(repo: &Repo, name: &str, store: &str, dir: &Tmp, p: &ReleaseProfile) -> (PublishTicket, FormalBody) {
        build(repo, name, None, &dir.0.join(store), &spec(p)).expect("formal build")
    }

    #[test]
    fn two_independent_real_builds_sign() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("sign"));
        let (ta, ba) = one(&repo, "B", "one.vlog", &dir, &p);
        let (tb, bb) = one(&repo, "B", "two.vlog", &dir, &p);
        let local = side_of(&ta, &ba).expect("local side");
        let peer = side_of(&tb, &bb).expect("the other build").peer();
        let sign = ready_to_sign(&local, &peer).expect("both real builds agree");
        let list = local.list();
        assert_eq!(sign.pack_hash(), ba.pack_hash());
        assert_eq!(sign.snapshot_root(), ta.state_hash());
        assert_eq!(sign.release_root(), ba.pack_hash());
        assert_ne!(sign.snapshot_root(), sign.release_root());
        assert_eq!(list.profile_hash.0.as_slice(), &ba.body()[52..84], "the profile column is the body's header profile");
        assert_eq!(list.profile_hash, p.profile_hash().expect("hash"));
        assert_eq!(ba.approved_profile(), &p, "the profile of the commit");
        assert_eq!(list.body_len, ba.body().len() as u64);
        assert_eq!(list.policy_id, ta.config().to_hex());
        assert_eq!(list.engine_commit, ta.head());
        assert_eq!(list.replay_id, ta.replay_id());
        assert_eq!(&list.oid.0[..20], ta.git());
        assert_eq!(local.ticket_bytes(), ta.encode());
        assert_eq!(local.transport(), [ba.body(), &ba.pack_hash().0].concat().as_slice());
        assert_eq!(sign.transport_sha256(), transport_sha256(local.transport()));
        assert_ne!(sign.transport_sha256(), sign.pack_hash(), "the file digest is not the release root");
        assert!(sign.snapshot_message().ends_with(&list.state_hash.0) && !sign.snapshot_message().ends_with(&list.pack_hash.0));
        assert!(sign.release_message().ends_with(&list.pack_hash.0) && !sign.release_message().ends_with(&list.state_hash.0));
        assert_ne!(sign.snapshot_message(), sign.release_message());
        assert_eq!(sign.list(), list);
        assert_eq!(sign.body(), ba.body());
    }

    #[test]
    fn a_side_exists_only_for_the_ticket_and_body_it_was_built_under() {
        let pa = profile(&["a"]);
        let (repo, dir) = (repo_for(&pa), tmp("credential"));
        let (ta, ba) = one(&repo, "B", "one.vlog", &dir, &pa);
        let (t_a, _) = one(&repo, "A", "three.vlog", &dir, &pa);
        assert_eq!(
            fault_text(&side_of(&t_a, &ba).map(|_| ()).expect_err("the body of B under the ticket of A")),
            "handoff-ticket"
        );
        // The same rows from another commit: the same State, another ticket.
        let same_rows = {
            let mut line = Line::new(&root_with(&pa));
            line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
            line.push("B", "A", T0 + 21, &insert_step("ada", "b", 3));
            line.materialize()
        };
        let (t_same, _) = one(&same_rows, "B", "four.vlog", &dir, &pa);
        assert_eq!(t_same.state(), ta.state());
        assert_eq!(t_same.state_hash(), ta.state_hash());
        assert_ne!(t_same.encode(), ta.encode());
        assert_eq!(
            fault_text(&side_of(&t_same, &ba).map(|_| ()).expect_err("a ticket of the same State is another ticket")),
            "handoff-ticket"
        );
        // Another profile is another commit (the profile file is in the tree),
        // so another ticket and another body: no profile can be put beside.
        let pb = profile(&["b"]);
        let repo_b = repo_for(&pb);
        let (t_b, b_b) = one(&repo_b, "B", "five.vlog", &dir, &pb);
        assert_eq!(b_b.approved_profile(), &pb);
        assert_eq!(fault_text(&side_of(&ta, &b_b).map(|_| ()).expect_err("the body of another profile")), "handoff-ticket");
        assert_ne!(side_of(&t_b, &b_b).expect("its own").list().profile_hash, side_of(&ta, &ba).expect("its own").list().profile_hash);
    }

    #[test]
    fn the_other_build_is_data_that_is_compared_not_trusted() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("peer"));
        let (ta, ba) = one(&repo, "B", "one.vlog", &dir, &p);
        let (tb, bb) = one(&repo, "B", "two.vlog", &dir, &p);
        let local = side_of(&ta, &ba).expect("local");
        let good = side_of(&tb, &bb).expect("peer").peer();
        ready_to_sign(&local, &good).expect("the data agrees");
        for column in [Column::Oid, Column::Genesis, Column::PolicyId, Column::ProfileHash, Column::ReplayId, Column::EngineCommit, Column::ViewId, Column::BodyLen, Column::PackHash] {
            let mut peer = good.clone();
            peer.list = alter(&good.list, column);
            let err = ready_to_sign(&local, &peer).expect_err(column.code());
            assert_eq!(fault_text(&err), column.code());
        }
        let mut peer = good.clone();
        peer.list = alter(&good.list, Column::State);
        assert_eq!(fault_text(&ready_to_sign(&local, &peer).expect_err("state")), Column::State.code());
        let mut peer = good.clone();
        let last = peer.ticket.len() - 1;
        peer.ticket[last] ^= 1;
        assert_eq!(fault_text(&ready_to_sign(&local, &peer).expect_err("ticket bytes")), "handoff-ticket");
        let mut peer = good.clone();
        peer.ticket.clear();
        assert_eq!(fault_text(&ready_to_sign(&local, &peer).expect_err("no ticket")), "handoff ticket is missing");
        let mut peer = good.clone();
        peer.transport_sha256 = good.list.pack_hash;
        assert_eq!(fault_text(&ready_to_sign(&local, &peer).expect_err("the root is not the file digest")), "handoff-transport");
        let mut peer = good;
        peer.transport_sha256 = transport_sha256(b"another file");
        assert_eq!(fault_text(&ready_to_sign(&local, &peer).expect_err("another file")), "handoff-transport");
    }

    /// Child side of the two-process handoff: replays the repository in
    /// `E6B_HANDOFF_REPO` at `E6B_HANDOFF_OID` into its own store and writes
    /// the data of its side: list, ticket bytes, file digest.
    #[test]
    fn emit_peer() {
        let (Ok(path), Ok(repo_dir), Ok(oid_hex)) = (std::env::var("E6B_HANDOFF"), std::env::var("E6B_HANDOFF_REPO"), std::env::var("E6B_HANDOFF_OID")) else {
            return;
        };
        let target = cretula::gitsrc::Oid::from_hex(&oid_hex).expect("oid");
        let p = profile(&["a"]);
        let (t, body) = cretula::build::build_from_git(
            &cretula::build::FormalRequest {
                repo: std::path::Path::new(&repo_dir),
                oid: &target,
                main: &target,
                record: &first_record(),
                floor: &PathBuf::from(format!("{path}.floor")),
                out: &PathBuf::from(format!("{path}.out")),
                now_ms: 1,
            },
            &spec(&p),
        )
        .expect("child build");
        let peer = side_of(&t, &body).expect("child side").peer();
        fs::write(format!("{path}.list"), peer.list.encode().expect("list")).expect("list");
        fs::write(format!("{path}.ticket"), &peer.ticket).expect("ticket");
        fs::write(format!("{path}.transport"), peer.transport_sha256.0).expect("transport");
        fs::write(format!("{path}.pid"), std::process::id().to_string()).expect("pid");
    }

    #[test]
    fn a_peer_from_another_process_is_compared_with_this_processs_own_build() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("proc"));
        let exe = std::env::current_exe().expect("test binary");
        let path = dir.0.join("child");
        let out = Command::new(&exe)
            .args(["real::emit_peer", "--exact"])
            .env("E6B_HANDOFF", &path)
            .env("E6B_HANDOFF_REPO", &repo.dir)
            .env("E6B_HANDOFF_OID", repo.hex("B"))
            .output()
            .expect("spawn");
        assert!(out.status.success(), "child: {}", String::from_utf8_lossy(&out.stderr));
        let read = |ext: &str| fs::read(format!("{}.{ext}", path.display())).expect("child output");
        let pid = String::from_utf8(read("pid")).expect("pid");
        assert_ne!(pid, std::process::id().to_string(), "another process");
        let peer = Peer {
            list: HandoffList::decode(&read("list")).expect("list"),
            ticket: read("ticket"),
            transport_sha256: Hash(read("transport").try_into().expect("digest")),
        };
        let (t, body) = one(&repo, "B", "parent.vlog", &dir, &p);
        let local = side_of(&t, &body).expect("local");
        let sign = ready_to_sign(&local, &peer).expect("the two processes agree byte for byte");
        assert_eq!(sign.pack_hash(), body.pack_hash());
        let mut bent = peer.clone();
        bent.ticket[40] ^= 1;
        assert_eq!(fault_text(&ready_to_sign(&local, &bent).expect_err("ticket")), "handoff-ticket");
    }

    #[test]
    fn the_engine_builds_the_seals_and_the_keys_hold_their_roles_under_the_ticket_anchor() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("roles"));
        let (dev, inputs) = (device(), inputs_of(&p));
        let signed = agreed(&repo, "B", None, &dir.0, &spec(&p)).expect("agreed");
        let key = |s: u8| -> PublicKey { epk(s) };
        assert_eq!(fault_text(&signed.unsigned_release(&dev, &key(MNT), 1).map(|_| ()).expect_err("a maintainer signs no release")), "handoff release key");
        assert_eq!(fault_text(&signed.unsigned_release(&dev, &key(OWN), 1).map(|_| ()).expect_err("an owner signs no release")), "handoff release key");
        assert_eq!(fault_text(&signed.unsigned_snapshot(&key(REL), 1).map(|_| ()).expect_err("a release key signs no snapshot")), "handoff snapshot key");
        let release = signed.unsigned_release(&dev, &key(REL), 1).expect("release key");
        assert_eq!(release.root, signed.pack_hash(), "the root is the pack hash, not the caller's");
        assert_eq!(release.state, None);
        let snapshot = signed.unsigned_snapshot(&key(OWN), 1).expect("owner");
        assert_eq!(snapshot.root, signed.snapshot_root());
        assert_eq!(snapshot.state.as_ref(), Some(&signed.list().state));
        assert!(signed.view().may_sign(Role::Maintainer, &key(MNT)));
        // The narrow signing step checks the roles and the device before it
        // asks the signer anything.
        let mut calls = 0;
        assert!(signed.sign_seals(&dev, &key(MNT), &key(MNT), 1, &mut signer(&mut calls)).is_err(), "a maintainer key as the release key");
        assert!(signed.sign_seals(&dev, &key(REL), &key(REL), 1, &mut signer(&mut calls)).is_err(), "a release key as the snapshot key");
        let mut fl = fleet(&p);
        let _ = released(&repo, "A", None, &tmp("roles-a").0, &spec(&p), &mut fl);
        assert!(signed.sign_seals(&fl.dev, &key(REL), &key(MNT), 1, &mut signer(&mut calls)).is_err(), "a device at another head");
        assert_eq!(calls, 0, "nothing was signed");
        signed.sign_seals(&dev, &key(REL), &key(MNT), 1, &mut signer(&mut calls)).expect("the roles and the device hold");
        assert_eq!(calls, 2);
        // attach_seals checks the roles again on what it is given.
        let good_release = sign_seal(release.clone(), REL);
        let good_snapshot = sign_seal(signed.unsigned_snapshot(&key(MNT), 1).expect("maintainer"), MNT);
        let (rel, snap) = (seal_bytes(&good_release).expect("rel"), seal_bytes(&good_snapshot).expect("snap"));
        let trust = trust_of(&dev, &good_release);
        let issue = Issue { device: &dev, trust: &trust, inputs: &inputs };
        attach_seals(&signed, &rel, &snap, &issue).expect("roles hold");
        let by_maintainer = release.clone();
        let wrong_release = seal_bytes(&sign_seal(by_maintainer, MNT)).expect("wrong");
        assert_eq!(tampered(attach_seals(&signed, &wrong_release, &snap, &issue).expect_err("a release seal by a maintainer")), "release seal key role");
        let by_release = good_snapshot.clone();
        let wrong_snapshot = seal_bytes(&sign_seal(by_release, REL)).expect("wrong");
        assert_eq!(tampered(attach_seals(&signed, &rel, &wrong_snapshot, &issue).expect_err("a snapshot seal by a release key")), "snapshot seal key role");
        let other_root = seal_bytes(&sign_seal(signed.unsigned_release(&dev, &key(REL), 1).map(|mut s| { s.root = Hash([0x5a; 32]); s }).expect("seal"), REL)).expect("other");
        assert_eq!(tampered(attach_seals(&signed, &other_root, &snap, &issue).expect_err("another pack hash")), "release seal root");
    }

    /// the place of the Release seal in the chain is the engine's: one
    /// after the head of the signing device's path, linked to it, and that head
    /// is the release the ticket was issued under.
    #[test]
    fn the_release_seal_follows_the_devices_head_and_the_caller_gives_no_seq_or_prev() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("chain"));
        let (dev, inputs) = (device(), inputs_of(&p));
        let signed = agreed(&repo, "B", None, &dir.0, &spec(&p)).expect("agreed");
        let release = signed.unsigned_release(&dev, &epk(REL), 1).expect("release key");
        assert_eq!((release.seq, release.prev), (builtin_seal().seq + 1, Some(sid(&builtin_seal()))), "one after the built-in seal, linked to it");
        let snap = seal_bytes(&sign_seal(signed.unsigned_snapshot(&epk(MNT), 1).expect("snapshot"), MNT)).expect("snap");
        let good = sign_seal(release.clone(), REL);
        let trust = trust_of(&dev, &good);
        let issue = Issue { device: &dev, trust: &trust, inputs: &inputs };
        for (label, bend) in [
            ("a later seq", Box::new(|s: &mut Seal| s.seq += 1) as Box<dyn Fn(&mut Seal)>),
            ("no prev", Box::new(|s: &mut Seal| s.prev = None)),
            ("another prev", Box::new(|s: &mut Seal| s.prev = Some(Hash([0x07; 32])))),
        ] {
            let mut bent = release.clone();
            bend(&mut bent);
            let bytes = seal_bytes(&sign_seal(bent, REL)).expect("bent");
            assert_eq!(tampered(attach_seals(&signed, &bytes, &snap, &issue).expect_err(label)), "release seal chain position", "{label}");
        }
        // The device at another head than the ticket's record.
        let mut fl = fleet(&p);
        let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        assert_eq!(
            fault_text(&signed.unsigned_release(&fl.dev, &epk(REL), 1).map(|_| ()).expect_err("the record has no release, the device has one")),
            "handoff-release-chain"
        );
        let dir_b = tmp("chain-b");
        let signed_b = agreed(&repo, "B", Some(&rec_a), &dir_b.0, &spec(&p)).expect("agreed after A");
        assert_eq!(
            fault_text(&signed_b.unsigned_release(&dev, &epk(REL), 1).map(|_| ()).expect_err("the record has A, the device only the built-in seal")),
            "handoff-release-chain"
        );
        let prev_a = rec_a.last().expect("A");
        let next = signed_b.unsigned_release(&fl.dev, &epk(REL), 1).expect("the device is at A");
        assert_eq!((next.seq, next.prev), (prev_a.seq() + 1, Some(prev_a.seal_id())), "derived from the last release");
        // the device's head is the pack the
        // record verified in full.
        assert_eq!(fl.dev.path().last().expect("A").root, prev_a.pack_hash(), "the device's head is the verified pack");
        let (_, file) = seal_pack(&signed_b, &fl.dev, &fl.inputs).expect("the second release seals");
        signed_b.check_written(&file).expect("as written");
    }

    /// the signer is asked only for a body read
    /// back from the disk; when the read-back fails or differs, it is called
    /// zero times (the count of the fixtures' signer).
    #[cfg(feature = "fault-injection")]
    #[test]
    fn a_body_that_does_not_read_back_is_never_signed() {
        use cretula::j1_ci::{LandFault, arm_land_fault};
        let p = profile(&["a"]);
        let repo = repo_for(&p);
        let (dev, inputs) = (device(), inputs_of(&p));
        let pipeline = |tag: &str, fault: Option<LandFault>, calls: &mut usize| -> Result<Vec<u8>, Error> {
            let dir = tmp(tag);
            if let Some(fault) = fault {
                arm_land_fault(fault);
            }
            let signed = agreed(&repo, "B", None, &dir.0, &spec(&p))?;
            seal_pack_counted(&signed, &dev, &inputs, calls).map(|(_, file)| file)
        };
        let mut calls = 0;
        pipeline("rb-good", None, &mut calls).expect("the read-back body is signed");
        assert_eq!(calls, 2, "one Release and one Snapshot signature");
        for (tag, fault) in [("rb-fail", LandFault::ReadBackFails), ("rb-diff", LandFault::ReadBackDiffers)] {
            let mut calls = 0;
            let err = pipeline(tag, Some(fault), &mut calls).expect_err("no body to sign");
            assert_eq!(calls, 0, "{fault:?}: the signer was never called ({err})");
        }
    }

    /// `attach_seals` does not hand out a file the device would
    /// refuse: the sealed pack and the trust file to be issued go through the
    /// full candidate verification.
    #[test]
    fn a_sealed_pack_is_verified_with_the_trust_file_that_will_be_issued() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("issue"));
        let (dev, inputs) = (device(), inputs_of(&p));
        let signed = agreed(&repo, "B", None, &dir.0, &spec(&p)).expect("agreed");
        let release = sign_seal(signed.unsigned_release(&dev, &epk(REL), 1).expect("release"), REL);
        let (rel, snap) = (
            seal_bytes(&release).expect("rel"),
            seal_bytes(&sign_seal(signed.unsigned_snapshot(&epk(MNT), 1).expect("snapshot"), MNT)).expect("snap"),
        );
        let good = trust_of(&dev, &release);
        attach_seals(&signed, &rel, &snap, &Issue { device: &dev, trust: &good, inputs: &inputs }).expect("the trust file carries the seal");
        // A trust file that does not carry this release seal.
        let other = sign_seal(release_seal(2, Some(sid(&builtin_seal())), Hash([0x77; 32])), REL);
        let err = attach_seals(&signed, &rel, &snap, &Issue { device: &dev, trust: &trust_of(&dev, &other), inputs: &inputs }).expect_err("another release in the trust file");
        assert!(matches!(err, Error::Tampered { .. }), "{err}");
        // Bytes that are no trust file.
        assert!(attach_seals(&signed, &rel, &snap, &Issue { device: &dev, trust: b"not a trust file", inputs: &inputs }).is_err());
        // An app that trusts another release profile.
        let wrong_profile = inputs_of(&profile(&["b"]));
        let err = attach_seals(&signed, &rel, &snap, &Issue { device: &dev, trust: &good, inputs: &wrong_profile }).expect_err("the pack does not deliver the trusted profile");
        assert!(matches!(err, Error::Tampered { .. }), "{err}");
        // A device that is somewhere else in the chain.
        let mut fl = fleet(&p);
        let _ = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
        let err = attach_seals(&signed, &rel, &snap, &Issue { device: &fl.dev, trust: &good, inputs: &inputs }).expect_err("the device holds a release the record does not");
        assert_eq!(tampered(err), "handoff-release-chain");
    }

    /// The writer reads the file back and the body hash is computed again from
    /// what it read.
    #[test]
    fn a_file_read_back_is_checked_against_the_agreed_body() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("written"));
        let signed = agreed(&repo, "B", None, &dir.0, &spec(&p)).expect("agreed");
        let (_, file) = seal_pack(&signed, &device(), &inputs_of(&p)).expect("sealed");
        signed.check_written(&file).expect("the file as written");
        let body_len = signed.body().len();
        let mut flipped = file.clone();
        flipped[body_len / 2] ^= 1;
        assert_eq!(tampered(signed.check_written(&flipped).expect_err("a body byte changed on the way to the disk")), "handoff-written");
        let mut copy = file.clone();
        copy[body_len] ^= 1;
        assert_eq!(tampered(signed.check_written(&copy).expect_err("the hash copy changed")), "handoff-written");
        assert_eq!(tampered(signed.check_written(&file[..body_len - 1]).expect_err("a short file")), "handoff-written");
    }

    #[test]
    fn the_sealed_pack_runs_its_own_selftest() {
        let p = profile(&["a"]);
        let (repo, dir) = (repo_for(&p), tmp("selftest"));
        let signed = agreed(&repo, "B", None, &dir.0, &spec(&p)).expect("agreed");
        let (_, file) = seal_pack(&signed, &device(), &inputs_of(&p)).expect("sealed");
        let candidate = Candidate::open(&file).expect("sealed file opens");
        let (claimed, recomputed) = selftest_digests(&file, &candidate).expect("digests");
        assert_eq!(claimed, recomputed, "the stored digest is the digest of the pack's own answers");
        selftest_formal(&file, &candidate).expect("a normal pack passes in full");
        let bad = flip_selftest(&file);
        let candidate = Candidate::open(&bad).expect("the frame still opens: checksum and hash copy were repaired");
        let (claimed, recomputed) = selftest_digests(&bad, &candidate).expect("digests");
        assert_ne!(claimed, recomputed);
        assert_eq!(tampered(selftest_formal(&bad, &candidate).expect_err("a self-test that does not match")), "selftest");
    }
}
