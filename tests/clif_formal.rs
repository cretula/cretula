// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal rebuild wiring, closed until the formal genesis anchor, the
//! trust floor, and the loss counts are frozen: the formal plan binds the
//! three counts, `allow_history_only`, and the seal specification hash, and
//! its tag 2 expectation comes from that one object; the entries refuse
//! `from_tag` and a frozen store and otherwise answer `not-yet-available`
//! before anything is written; the steps of a locked run map onto the
//! rebuild progress; the backup name of a swap survives a failure after
//! it. Every key here is made from a fixed test seed and is test only.

#![cfg(all(feature = "raw", feature = "admin"))]

mod ci_common;
mod e4_common;
mod replay_common;

use std::io;
use std::path::Path;

use cretula::evidence::{AnchorStatement, AnchorView, NAMESPACE, PublicKey, Sig, verify_anchor_chain};
use cretula::hash::sha256::sha256;
use cretula::rebuild::{self, FormalPlan, FormalRefusal, Progress, formal_policy, progress_of};
use cretula::rebuild_authorization::{
    AuthRole, Authorization, Counts, Operation, Preimage, Reject, key_fingerprint, verify_at,
};
use cretula::replay;
use cretula::storage::log::{LockStep, LockedStore, LogBackend};
use cretula::storage::vfs::{FaultOp, MemVfs};
use cretula::storage::{
    Backend, Hash, ReadStore, RewritePlan, RewritePurpose, StoreIdentity, reachable,
};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const MNT: u8 = 0x44;

const NOW: i64 = 1_800_000_000_000;
const EXPIRES: i64 = NOW + 3_600_000;

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn anchor() -> AnchorView {
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("anchor message");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    verify_anchor_chain(std::slice::from_ref(&a), &a.id().expect("id"), None).expect("chain").latest()
}

const BASE: StoreIdentity = StoreIdentity { store_uuid: [0xAB; 16], generation: 2, txn: 9 };
const MOVED: Counts = Counts { refs: 1, commits: 1, versions: 2 };

fn plan(counts: Counts, history_only: bool, seal: u8) -> FormalPlan {
    FormalPlan::new(BASE, Hash([1; 32]), &[0xaa; 20], Hash([2; 32]), counts, history_only, Hash([seal; 32]))
}

fn signed(p: &FormalPlan, edit: &dyn Fn(&mut Preimage), role: AuthRole, by: u8) -> Vec<u8> {
    let mut pre = Preimage {
        operation: Operation::Rebuild,
        store_uuid: p.base().store_uuid,
        plan_hash: p.hash().expect("plan hash"),
        counts: p.counts(),
        role,
        key_fingerprint: key_fingerprint(&epk(by)),
        expires_ms: EXPIRES,
    };
    edit(&mut pre);
    let msg = pre.encode().expect("preimage");
    let sig = Sig::ed25519(public_key(&seed(by)), sshsig_sign(&seed(by), NAMESPACE, &msg));
    Authorization::new(&msg, &sig.blob()).expect("authorization").encode()
}

#[test]
fn the_formal_plan_binds_counts_options_and_the_seal_specification() {
    let p = plan(MOVED, false, 3);
    let h = p.hash().expect("hash");
    let variants = [
        ("refs", plan(Counts { refs: 2, ..MOVED }, false, 3)),
        ("commits", plan(Counts { commits: 0, ..MOVED }, false, 3)),
        ("versions", plan(Counts { versions: 1, ..MOVED }, false, 3)),
        ("allow_history_only", plan(MOVED, true, 3)),
        ("seal_spec_hash", plan(MOVED, false, 4)),
        ("base generation", FormalPlan::new(StoreIdentity { generation: 3, ..BASE }, Hash([1; 32]), &[0xaa; 20], Hash([2; 32]), MOVED, false, Hash([3; 32]))),
        ("git oid", FormalPlan::new(BASE, Hash([1; 32]), &[0xab; 20], Hash([2; 32]), MOVED, false, Hash([3; 32]))),
    ];
    for (what, other) in &variants {
        assert_ne!(other.hash().expect("hash"), h, "{what} is bound");
    }
    assert!(p.preimage().expect("bytes").starts_with(rebuild::DOMAIN_FORMAL_PLAN));
    // The expectation comes from the plan: its counts and history option
    // decide the role.
    assert_eq!(p.expected().expect("expected").required_role(), AuthRole::Owner);
    assert_eq!(plan(Counts::ZERO, false, 3).expected().expect("expected").required_role(), AuthRole::Maintainer);
    assert_eq!(plan(Counts::ZERO, true, 3).expected().expect("expected").required_role(), AuthRole::Owner);
    assert_eq!(p.expected().expect("expected").operation(), Operation::Rebuild);
}

#[test]
fn tag_2_authorizations_against_the_formal_plan() {
    let view = anchor();
    let p = plan(MOVED, false, 3);
    let expected = p.expected().expect("expected");
    let check = |file: &[u8]| verify_at(Some(file), &expected, &view, NOW);
    assert!(check(&signed(&p, &|_| {}, AuthRole::Owner, OWN)).is_ok());
    // Each count signed wrong.
    for (field, edit) in [
        ("refs", &(|x: &mut Preimage| x.counts.refs = 0) as &dyn Fn(&mut Preimage)),
        ("commits", &|x: &mut Preimage| x.counts.commits = 0),
        ("versions", &|x: &mut Preimage| x.counts.versions = 0),
    ] {
        assert_eq!(check(&signed(&p, edit, AuthRole::Owner, OWN)), Err(Reject::Stale(field)), "{field}");
    }
    // Signed for the plan without history acceptance, or without the seal
    // specification: another plan hash.
    for other in [plan(MOVED, true, 3), plan(MOVED, false, 0)] {
        let other_expected = other.expected().expect("expected");
        assert_eq!(
            verify_at(Some(&signed(&p, &|_| {}, AuthRole::Owner, OWN)), &other_expected, &view, NOW),
            Err(Reject::Stale("plan_hash"))
        );
    }
    // A loss needs the owner; a maintainer key signing as maintainer is too low.
    assert_eq!(
        check(&signed(&p, &|_| {}, AuthRole::Maintainer, MNT)),
        Err(Reject::RoleTooLow { signed: AuthRole::Maintainer, required: AuthRole::Owner })
    );
    // The maintainer key does not hold the owner role.
    assert_eq!(check(&signed(&p, &|_| {}, AuthRole::Owner, MNT)), Err(Reject::RoleNotHeld(AuthRole::Owner)));
    // A compact authorization (tag 1) never passes for a rebuild.
    assert_eq!(
        check(&signed(&p, &|x| x.operation = Operation::Compact, AuthRole::Owner, OWN)),
        Err(Reject::WrongOperation { signed: Operation::Compact, expected: Operation::Rebuild })
    );
    // Expiry at the boundary.
    let at_expiry = verify_at(Some(&signed(&p, &|_| {}, AuthRole::Owner, OWN)), &expected, &view, EXPIRES);
    assert!(matches!(at_expiry, Err(Reject::Expired { .. })));
}

#[test]
fn the_formal_policy_refuses_from_tag_and_a_frozen_or_unknown_freeze() {
    assert_eq!(formal_policy(true, Some(false)), Err(FormalRefusal::FromTagUntrusted));
    assert_eq!(formal_policy(false, Some(true)), Err(FormalRefusal::Frozen));
    assert_eq!(formal_policy(false, None), Err(FormalRefusal::Frozen), "no gate: the freeze state is unknown");
    assert_eq!(formal_policy(false, Some(false)), Ok(()));
    for r in [FormalRefusal::NotYetAvailable, FormalRefusal::Frozen, FormalRefusal::FromTagUntrusted] {
        assert_eq!(r.exit_code(), 4, "{r}");
    }
    assert_eq!(FormalRefusal::NotYetAvailable.code(), "not-yet-available");
    // A store never replayed has no gate.
    let vfs = MemVfs::new();
    let b = LogBackend::create(vfs, Path::new("/f"), "s", replay::engine_config([1; 16], Hash::ZERO)).expect("create");
    assert_eq!(rebuild::frozen_in_force(&*b.snapshot().expect("snapshot")).expect("read"), None);
}

/// The `_guard` freeze row, frozen or not, as the d2_3 fixtures write it.
fn freeze_record(frozen: bool) -> cretula::record::Record {
    use cretula::guard::{FreezeRow, GuardRow};
    let row = GuardRow::Freeze(FreezeRow {
        frozen,
        epoch: 1,
        reason: frozen.then(|| "ops-halt".to_owned()),
        sig: frozen.then(|| (vec![1; 32], vec![2; 64])),
    });
    ci_common::record("_guard", row.id(), row.fields().expect("freeze fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect())
}

/// `frozen_in_force` reads the freeze the gate in force holds: a replayed
/// store without one is not frozen, a frozen row written straight into the
/// head tree (never released) changes nothing, and a gate that holds the
/// freeze is frozen.
#[test]
fn the_freeze_in_force_is_the_gate_s_not_the_head_s() {
    use std::collections::BTreeMap;

    use cretula::commit::{self, Commit};
    use cretula::hashing::{StoreNodes, write_nodes};
    use cretula::j1_state::GateKey;
    use cretula::replay::LocalGateState;
    use cretula::storage::mem::MemBackend;
    use cretula::storage::{Durability, ObjKind, SpaceBudget, WriteClass};
    use cretula::{history, prolly};

    let mut line = ci_common::Line::new(&[]);
    let mut b = MemBackend::new(replay::engine_config([74; 16], ci_common::genesis())).expect("backend");
    let oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    let frozen_now = |b: &MemBackend| rebuild::frozen_in_force(&*b.snapshot().expect("snapshot")).expect("read");
    assert_eq!(frozen_now(&b), Some(false), "a replayed store, no freeze");
    let (replay_state, st) = {
        let s = b.snapshot().expect("snapshot");
        (rebuild::local_roots(&*s).expect("roots").0.expect("replay state"), replay::state(&*s).expect("state").expect("replayed"))
    };
    // A frozen row straight in the head tree.
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let v = txn.put_object(ObjKind::RECORD, &freeze_record(true).encode().expect("bytes")).expect("record");
        let head = txn.head();
        let parent = commit::read_commit(&*txn, &head.commit).expect("commit");
        let db = commit::read_db(&*txn, &parent.db_root).expect("db");
        let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
        let root = tables.get("_guard").copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &BTreeMap::from([(b"freeze".to_vec(), Some(v))])).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        tables.insert("_guard".to_owned(), up.root);
        let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, x)| (n.as_str(), *x)).collect();
        let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
        let c = Commit {
            parents: vec![head.commit],
            db_root,
            level_roots: Vec::new(),
            time_ms: head.time_ms + 1000,
            session: parent.session,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let id = commit::write_commit(&mut *txn, &c).expect("commit");
        history::step(&mut *txn, id).expect("step");
        let published = txn.head();
        txn.commit(published, Durability::Full).expect("write");
    }
    assert_eq!(frozen_now(&b), Some(false), "an unreleased row in the head is not in force");
    // The gate in force holds the freeze.
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let v = txn.put_object(ObjKind::RECORD, &freeze_record(true).encode().expect("bytes")).expect("record");
        let key = GateKey::Control { table: "_guard".into(), id: "freeze".into() }.encode().expect("key");
        let up = prolly::apply(&StoreNodes(&*txn), &st.gate, &BTreeMap::from([(key, Some(v))])).expect("gate");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        let gate = LocalGateState { replay_state, main: st.commit, head: Hash([3; 32]), gate: up.root };
        replay::set_local_gate(&mut *txn, &gate).expect("the line switch adopts it");
        let h = txn.head();
        txn.commit(h, Durability::Full).expect("write");
    }
    assert_eq!(frozen_now(&b), Some(true), "the freeze in force");
}

#[test]
fn locked_steps_map_onto_the_rebuild_progress() {
    // Only the rename of the rewrite before the verdict counts, at once.
    let p = progress_of(&[LockStep::PendingDiscarded, LockStep::RewriteWritten, LockStep::RewriteRenamed], None);
    assert_eq!(p, Progress { rewrote_old: true, ..Progress::default() });
    assert!(!p.renamed && !p.published());
    for detail in [LockStep::RewriteWritten, LockStep::RewriteDropped, LockStep::RewriteDirSynced, LockStep::RewriteReopened, LockStep::PendingDiscarded] {
        assert_eq!(progress_of(&[detail], None), Progress::default(), "{detail:?}");
    }
    let all = [
        LockStep::RewriteWritten,
        LockStep::RewriteRenamed,
        LockStep::RewriteDirSynced,
        LockStep::RewriteReopened,
        LockStep::Backup,
        LockStep::BackupSynced,
        LockStep::IndexRemoved,
        LockStep::PendingRemoved,
        LockStep::Renamed,
        LockStep::DirSynced,
        LockStep::HashChecked,
    ];
    let p = progress_of(&all, Some("s-backup-3-2"));
    assert!(p.published() && p.rewrote_old && p.pending_removed && p.index_removed);
    assert_eq!(p.backup.as_deref(), Some("s-backup-3-2"), "the name the backup took");
    // Renamed only: published needs the directory sync and the hash check.
    let renamed = progress_of(&all[..9], Some("b"));
    assert!(renamed.renamed && !renamed.published());
    let synced = progress_of(&all[..10], Some("b"));
    assert!(synced.dir_synced && !synced.published());
}

/// A swap whose rename fails after the backup was made keeps the backup's
/// real name (`<backup>-k` when the name held another file).
#[test]
fn the_backup_name_survives_a_failure_after_the_backup() {
    let vfs = MemVfs::new();
    let dir = Path::new("/swap");
    let cfg = || replay::engine_config([3; 16], Hash::ZERO);
    drop(LogBackend::create(vfs.clone(), dir, "m", cfg()).expect("create"));
    let replacement = {
        let mut r = LogBackend::create(vfs.clone(), dir, "m-new", cfg()).expect("create");
        let plan = {
            let s = r.snapshot().expect("snapshot");
            let m = r.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local"),
                keep: reachable(&*s, &replay::WALKER).expect("reachable"),
            }
        };
        r.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("rewrite");
        drop(r);
        Hash(sha256(&vfs.contents(&dir.join("m-new.vlog")).expect("file")))
    };
    // Another file already holds the first backup name.
    drop(LogBackend::create(vfs.clone(), dir, "m-backup", replay::engine_config([4; 16], Hash::ZERO)).expect("create"));
    let mut l = LockedStore::lock(vfs.clone(), dir, "m", cfg()).expect("lock");
    vfs.fail_op(FaultOp::Rename, 1, io::ErrorKind::PermissionDenied);
    assert!(l.swap("m-new", &replacement, Some("m-backup")).is_err());
    assert_eq!(&l.steps()[..2], &[LockStep::Backup, LockStep::BackupSynced]);
    assert!(!l.steps().contains(&LockStep::Renamed));
    assert_eq!(l.backup_name(), Some("m-backup-2"));
    let p = progress_of(l.steps(), l.backup_name());
    assert_eq!((p.backup.as_deref(), p.renamed), (Some("m-backup-2"), false));
}

#[cfg(unix)]
#[test]
fn the_formal_entries_are_closed_and_write_nothing() {
    use cretula::rebuild::{FormalFault, FormalRequest, formal_apply_os, formal_authorize_os, formal_preview_os};
    use cretula::storage::StorePath;
    use cretula::storage::vfs::OsVfs;
    let d = std::env::temp_dir().join(format!("clif-formal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    drop(LogBackend::create(OsVfs, &d, "s", replay::engine_config([5; 16], Hash::ZERO)).expect("create"));
    // No lock files: an entry that opened the store would create `.open`.
    for ext in ["open", "lock"] {
        let _ = std::fs::remove_file(d.join(format!("s.{ext}")));
    }
    let at = StorePath { dir: &d, name: "s", store_uuid: [5; 16], genesis: Hash::ZERO };
    let listing = || {
        let mut v: Vec<_> = std::fs::read_dir(&d)
            .expect("dir")
            .map(|e| {
                let e = e.expect("entry");
                (e.file_name(), std::fs::read(e.path()).unwrap_or_default())
            })
            .collect();
        v.sort();
        v
    };
    let req = FormalRequest { source_ref: "main", from_tag: None, allow_history_only: false, seal_material: b"material" };
    let tagged = FormalRequest { from_tag: Some("tag/v1"), ..req };
    let oid = "a".repeat(40);
    let refused = |r: Result<(), FormalFault>| match r {
        Err(FormalFault::Refused(x)) => x,
        other => panic!("want a refusal, got {other:?}"),
    };
    let before = listing();
    let apply = |q: &FormalRequest<'_>| refused(formal_apply_os(&at, &oid, q, Hash([1; 32]), Hash([2; 32]), b"auth").map(|_| ()));
    assert_eq!(apply(&req), FormalRefusal::NotYetAvailable);
    assert_eq!(apply(&tagged), FormalRefusal::FromTagUntrusted);
    assert_eq!(listing(), before, "the apply opened and locked nothing");
    let authorize = |q: &FormalRequest<'_>| refused(formal_authorize_os(&at, &oid, q, &Hash([2; 32])).map(|_| ()));
    assert_eq!(authorize(&req), FormalRefusal::NotYetAvailable);
    assert_eq!(authorize(&tagged), FormalRefusal::FromTagUntrusted);
    // The preview is closed before it opens the store too: no `.open`, no
    // read of the gate's freeze.
    assert_eq!(refused(formal_preview_os(&at, &oid, &req).map(|_| ())), FormalRefusal::NotYetAvailable);
    assert_eq!(refused(formal_preview_os(&at, &oid, &tagged).map(|_| ())), FormalRefusal::FromTagUntrusted);
    assert_eq!(listing(), before, "the preview opened nothing");
    let missing_dir = d.join("nowhere");
    let nowhere = StorePath { dir: &missing_dir, ..at };
    assert_eq!(refused(formal_preview_os(&nowhere, &oid, &req).map(|_| ())), FormalRefusal::NotYetAvailable, "no store needed");
    assert_eq!(rebuild::formal_gate(false), Err(FormalRefusal::NotYetAvailable));
    assert_eq!(rebuild::formal_gate(true), Err(FormalRefusal::FromTagUntrusted));
    let _ = std::fs::remove_dir_all(&d);
}
