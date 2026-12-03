// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Compact on a store: the preview of a real closure (`main`,
//! `proposal/*`, `local-archive/*`, a masked version, garbage nothing
//! reaches), the authorization the engine builds with the role the key
//! holds, and the apply under `.open` then `.lock`: the plan computed
//! again, the authority anchor and the engine clock read again for the
//! second check, the rewrite dropped on a final refusal, each failing step
//! reported with what became of a pending file, and the reopened file
//! checked. Every key here is made from a fixed test seed and is test only.

#![cfg(all(feature = "raw", feature = "admin"))]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cretula::commit::{self, Commit};
use cretula::compact::{
    self, Applied, Closure, CompactAuthorize, CompactPlan, Fault, OldFile, Outside, PendingState, Step,
};
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Sig};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::j1_anchor::write_anchor_file;
use cretula::prolly;
use cretula::rebuild_authorization::{AuthRole, Authorization, Operation, Preimage, Reject, key_fingerprint};
use cretula::record::{self, Field, Record};
use cretula::replay;
use cretula::storage::log::LogBackend;
use cretula::storage::vfs::{FaultOp, MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{
    Backend, Durability, Hash, Head, LocalChange, ObjKind, ReadStore, Repr, RewritePlan, RewritePurpose, RewriteState,
    SpaceBudget, StoreIdentity, StorePath, VerifyLevel, WriteClass, reachable,
};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only seeds.
const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const STRANGER: u8 = 0x55;

const UUID: [u8; 16] = [0x5c; 16];
const NAME: &str = "c";
const NOW: i64 = 1_800_000_000_000;
const EXPIRES: i64 = NOW + 3_600_000;

fn dir() -> &'static Path {
    Path::new("/compact")
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn signed_statement(mut a: AnchorStatement) -> AnchorStatement {
    let msg = a.signing_message().expect("anchor message");
    a.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &msg))];
    a
}

/// Statement 0: owner, maintainer, release key. Statement 1 drops the
/// release key; statement 2 drops the maintainer too (both tighten, so the
/// owner alone signs them).
fn statements() -> Vec<AnchorStatement> {
    let s0 = signed_statement(AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: vec![epk(MNT)],
        release_keys: vec![epk(REL)],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    });
    let s1 = signed_statement(AnchorStatement {
        seq: 1,
        prev: Some(s0.id().expect("id")),
        release_keys: vec![],
        sigs: vec![],
        ..s0.clone()
    });
    let s2 = signed_statement(AnchorStatement {
        seq: 2,
        prev: Some(s1.id().expect("id")),
        maintainer_keys: vec![],
        sigs: vec![],
        ..s1.clone()
    });
    vec![s0, s1, s2]
}

fn genesis() -> Hash {
    statements()[0].id().expect("genesis")
}

/// The anchor file of the first `n` statements.
fn anchor_file(n: usize) -> Vec<u8> {
    write_anchor_file(&statements()[..n]).expect("anchor file")
}

fn at() -> StorePath<'static> {
    StorePath { dir: dir(), name: NAME, store_uuid: UUID, genesis: genesis() }
}

fn vlog() -> PathBuf {
    dir().join(format!("{NAME}.vlog"))
}

fn pending() -> PathBuf {
    dir().join(format!("{NAME}.rewrite-pending"))
}

fn rec(table: &str, id: &str, text: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: vec![Field { name: "text".to_owned(), nonce: [1; 16], value: cretula::ce::Value::Str(text.to_owned()) }],
    }
}

/// What the test store keeps and what it does not.
struct Built {
    masked: Hash,
    full: Hash,
    garbage: Hash,
    proposal: Hash,
    archive: Hash,
}

fn commit_of(txn: &mut dyn cretula::storage::BackendTxn, rows: &[(&[u8], Hash)], parents: Vec<Hash>, time_ms: i64) -> (Hash, Hash) {
    let edits: BTreeMap<Vec<u8>, Option<Hash>> = rows.iter().map(|(k, v)| (k.to_vec(), Some(*v))).collect();
    let tree = prolly::apply(&StoreNodes(&*txn), &prolly::empty_root(), &edits).expect("table");
    write_nodes(&mut *txn, &tree.nodes).expect("table nodes");
    let db_root = commit::write_db(&mut *txn, &[("note", tree.root)]).expect("database root");
    let c = Commit {
        parents,
        db_root,
        level_roots: vec![],
        time_ms,
        session: Hash([9; 32]),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let h = txn.put_object(ObjKind::COMMIT, &c.encode().expect("commit bytes")).expect("commit object");
    (h, db_root)
}

/// `main` (the head) holds a full and a masked version; `proposal/x` and
/// `local-archive/old` hold commits of their own; one record nothing
/// reaches.
fn build(vfs: &MemVfs) -> Built {
    build_named(vfs, NAME, true)
}

/// [`build`] as the store `name`; with `masked` false the version `b` is
/// stored in full (the same hash, the same head and local state).
fn build_named(vfs: &MemVfs, name: &str, masked_b: bool) -> Built {
    let mut b = LogBackend::create(vfs.clone(), dir(), name, replay::engine_config(UUID, genesis())).expect("create");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 22)).expect("begin");
    let a = rec("note", "a", "kept in full");
    let full = txn.put_object(ObjKind::RECORD, &a.encode().expect("bytes")).expect("full");
    let hidden = rec("note", "b", "masked away");
    let masked = record::hash_full(&hidden.encode().expect("bytes")).expect("hash");
    if masked_b {
        txn.put_masked(ObjKind::RECORD, &hidden.mask().expect("mask").encode().expect("bytes"), &masked).expect("masked");
    } else {
        assert_eq!(txn.put_object(ObjKind::RECORD, &hidden.encode().expect("bytes")).expect("full b"), masked);
    }
    let garbage = txn.put_object(ObjKind::RECORD, &rec("note", "z", "nothing reaches me").encode().expect("bytes")).expect("garbage");
    let (main, db_root) = commit_of(&mut *txn, &[(b"a", full), (b"b", masked)], vec![], 10);
    let p = rec("note", "p", "a proposal");
    let ph = txn.put_object(ObjKind::RECORD, &p.encode().expect("bytes")).expect("proposal record");
    let (proposal, _) = commit_of(&mut *txn, &[(b"p", ph)], vec![], 5);
    let o = rec("note", "o", "an archive");
    let oh = txn.put_object(ObjKind::RECORD, &o.encode().expect("bytes")).expect("archive record");
    let (archive, _) = commit_of(&mut *txn, &[(b"o", oh)], vec![], 4);
    commit::set_ref(&mut *txn, commit::MAIN, main).expect("main");
    commit::set_ref(&mut *txn, "proposal/x", proposal).expect("proposal");
    commit::set_ref(&mut *txn, "local-archive/old", archive).expect("archive");
    txn.commit(Head { txn: 0, commit: main, db_root, time_ms: 10 }, Durability::Full).expect("commit");
    Built { masked, full, garbage, proposal: ph, archive: oh }
}

/// The deployment's authority file, the caller's evidence file, and the
/// clock, as lists of what each read returns (the last one repeats). A
/// `None` authority is a missing file; no evidence list means the caller
/// gave none. `arm` makes the file layer fail removals of a suffix from
/// the clock read of that index on (0 is the first check, 1 the final one).
struct Script {
    authorities: Vec<Option<Vec<u8>>>,
    evidence: Vec<Vec<u8>>,
    clocks: Vec<i64>,
    anchor_reads: usize,
    clock_reads: usize,
    arm: Option<(usize, Flaky, &'static str, usize)>,
}

impl Script {
    fn new(authorities: Vec<Option<Vec<u8>>>, clocks: Vec<i64>) -> Script {
        Script { authorities, evidence: Vec::new(), clocks, anchor_reads: 0, clock_reads: 0, arm: None }
    }

    fn steady(n: usize) -> Script {
        Script::new(vec![Some(anchor_file(n))], vec![NOW])
    }

    fn with_evidence(mut self, n: usize) -> Script {
        self.evidence = vec![anchor_file(n)];
        self
    }

    fn arming(mut self, at_clock: usize, vfs: &Flaky, suffix: &'static str, times: usize) -> Script {
        self.arm = Some((at_clock, vfs.clone(), suffix, times));
        self
    }
}

impl Outside for Script {
    fn authority_file(&mut self) -> io::Result<Vec<u8>> {
        let i = self.anchor_reads.min(self.authorities.len() - 1);
        self.anchor_reads += 1;
        self.authorities[i].clone().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }

    fn evidence_file(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.evidence.first().cloned())
    }

    fn now_ms(&mut self) -> Result<i64, Reject> {
        let i = self.clock_reads.min(self.clocks.len() - 1);
        if let Some((at, vfs, suffix, times)) = &self.arm
            && *at == self.clock_reads
        {
            vfs.fail_removes(suffix, *times);
        }
        self.clock_reads += 1;
        Ok(self.clocks[i])
    }
}

/// The memory file system with failures by file name: removals and opens
/// of names ending in a suffix fail a number of times, and a rename of the
/// pending file can put another file in place instead.
#[derive(Clone, Default)]
struct Flaky {
    mem: MemVfs,
    removes: Arc<Mutex<(String, usize)>>,
    opens: Arc<Mutex<(String, usize)>>,
    swap_in: Arc<Mutex<Option<PathBuf>>>,
}

impl std::ops::Deref for Flaky {
    type Target = MemVfs;

    fn deref(&self) -> &MemVfs {
        &self.mem
    }
}

fn hit(slot: &Mutex<(String, usize)>, path: &Path) -> bool {
    let mut g = slot.lock().expect("lock");
    if g.1 > 0 && path.to_string_lossy().ends_with(g.0.as_str()) {
        g.1 -= 1;
        return true;
    }
    false
}

impl Flaky {
    fn fail_removes(&self, suffix: &str, times: usize) {
        *self.removes.lock().expect("lock") = (suffix.to_owned(), times);
    }

    fn fail_opens(&self, suffix: &str, times: usize) {
        *self.opens.lock().expect("lock") = (suffix.to_owned(), times);
    }

    fn swap_rename(&self, file: PathBuf) {
        *self.swap_in.lock().expect("lock") = Some(file);
    }
}

impl Vfs for Flaky {
    type File = <MemVfs as Vfs>::File;

    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File> {
        if hit(&self.opens, path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.mem.open(path, mode)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if from.to_string_lossy().ends_with(".rewrite-pending")
            && let Some(other) = self.swap_in.lock().expect("lock").take()
        {
            self.mem.remove(from)?;
            return self.mem.rename(&other, to);
        }
        self.mem.rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        if hit(&self.removes, path) {
            return Err(io::Error::other("injected removal failure"));
        }
        self.mem.remove(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.mem.sync_dir(dir)
    }
}

fn carrier(pre: &[u8], by: u8) -> Vec<u8> {
    let sig = Sig::ed25519(public_key(&seed(by)), sshsig_sign(&seed(by), NAMESPACE, pre));
    Authorization::new(pre, &sig.blob()).expect("authorization").encode()
}

fn authorize(vfs: &MemVfs, by: u8) -> (CompactAuthorize, Vec<u8>) {
    let p = compact::preview_on(vfs.clone(), &at()).expect("preview");
    let a = compact::authorize_on(vfs.clone(), &at(), &p.plan_hash(), &epk(by), EXPIRES, &mut Script::steady(1)).expect("authorize");
    let c = carrier(a.preimage_bytes(), by);
    (a, c)
}

fn apply(vfs: &Flaky, plan: &Hash, auth: Option<&[u8]>, s: &mut Script) -> Applied {
    compact::apply_on(vfs.clone(), &at(), plan, auth, s)
}

fn files(vfs: &MemVfs) -> BTreeMap<PathBuf, Vec<u8>> {
    vfs.paths()
        .into_iter()
        .filter(|p| {
            let s = p.to_string_lossy();
            !s.ends_with(".open") && !s.ends_with(".lock")
        })
        .map(|p| {
            let c = vfs.contents(&p).unwrap_or_default();
            (p, c)
        })
        .collect()
}

fn reopen(vfs: &MemVfs) -> LogBackend<MemVfs> {
    LogBackend::open(vfs.clone(), dir(), NAME, replay::engine_config(UUID, genesis())).expect("open")
}

fn repr(b: &LogBackend<MemVfs>, h: &Hash) -> Option<Repr> {
    b.snapshot().expect("snapshot").object(h).expect("read").map(|o| o.repr)
}

#[test]
fn the_preview_reads_every_named_root_and_counts_nothing_lost() {
    let vfs = Flaky::default();
    let built = build(&vfs);
    let p = compact::preview_on(vfs.clone(), &at()).expect("preview");
    let keep = p.plan().keep();
    for (what, h) in [("full", built.full), ("masked", built.masked), ("proposal", built.proposal), ("archive", built.archive)] {
        assert!(keep.contains(&h), "{what} is kept");
    }
    assert!(!keep.contains(&built.garbage), "garbage is not kept");
    assert!(p.plan().counts().is_zero());
    assert_eq!(p.required_role(), AuthRole::Maintainer);
    assert_eq!(p.plan().base().generation, 0);
    assert_eq!(p.plan_hash(), p.plan().hash().expect("hash"));
    assert_eq!(p.keep_root(), compact::keep_root(keep));
    assert!(p.estimated_bytes() > 0);
    // A pending file keeps a preview out (a writer has to judge it first).
    let f = vfs.open(&pending(), OpenMode::CreateNew).expect("pending");
    f.write_at(b"left by a crash", 0).expect("write");
    drop(f);
    assert_eq!(compact::preview_on(vfs.clone(), &at()).expect_err("pending"), Fault::NeedsRecovery);
}

#[test]
fn a_lossless_compact_lands_under_two_checks() {
    let vfs = Flaky::default();
    let built = build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    assert_eq!(a.preimage().role, AuthRole::Maintainer, "the least role the key holds that covers the plan");
    assert_eq!(a.preimage().operation, Operation::Compact);
    assert_eq!(a.preimage().key_fingerprint, key_fingerprint(&epk(MNT)));
    let plan = a.preview().plan_hash();
    let before = vfs.contents(&vlog()).expect("file");
    let mut s = Script::steady(1);
    let out = apply(&vfs, &plan, Some(&auth), &mut s);
    assert_eq!((out.outcome.exit, out.outcome.code), (0, "Compacted"), "{out:?}");
    assert_eq!((s.anchor_reads, s.clock_reads), (2, 2), "each check reads the anchor and the clock again");
    assert!(out.progress.finished(Step::Reopen));
    assert_eq!(out.after.map(|i| (i.generation, i.store_uuid)), Some((1, UUID)));
    assert_eq!(out.authorized.as_ref().map(|z| z.role), Some(AuthRole::Maintainer));
    assert!(vfs.contents(&pending()).is_none());
    assert_ne!(vfs.contents(&vlog()).expect("file"), before);
    let b = reopen(&vfs);
    assert_eq!(b.meta().generation, 1);
    b.verify(VerifyLevel::Full).expect("verify");
    assert_eq!(repr(&b, &built.masked), Some(Repr::Masked), "a masked version stays masked");
    assert_eq!(repr(&b, &built.full), Some(Repr::Full));
    assert_eq!(repr(&b, &built.proposal), Some(Repr::Full), "proposal/* is kept");
    assert_eq!(repr(&b, &built.archive), Some(Repr::Full), "local-archive/* is kept");
    assert_eq!(repr(&b, &built.garbage), None, "what nothing reaches is gone");
    drop(b);
    // The same plan again after it landed: the file moved on.
    let again = apply(&vfs, &plan, Some(&auth), &mut Script::steady(1));
    assert_eq!((again.outcome.exit, again.outcome.code), (2, "Stale"));
}

#[test]
fn refusals_before_the_rewrite_leave_every_file() {
    let vfs = Flaky::default();
    build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    let plan = a.preview().plan_hash();
    let before = files(&vfs);
    let wrong_op = {
        let mut pre = Preimage::parse(a.preimage_bytes()).expect("preimage");
        pre.operation = Operation::Rebuild;
        carrier(&pre.encode().expect("bytes"), MNT)
    };
    let cases: Vec<(&str, Applied)> = vec![
        ("no authorization", apply(&vfs, &plan, None, &mut Script::steady(1))),
        ("another plan", apply(&vfs, &Hash([1; 32]), Some(&auth), &mut Script::steady(1))),
        ("a rebuild authorization", apply(&vfs, &plan, Some(&wrong_op), &mut Script::steady(1))),
        ("a stranger's signature", apply(&vfs, &plan, Some(&carrier(a.preimage_bytes(), STRANGER)), &mut Script::steady(1))),
        ("expired at the first check", apply(&vfs, &plan, Some(&auth), &mut Script::new(vec![Some(anchor_file(1))], vec![EXPIRES]))),
        ("the maintainer left the anchor", apply(&vfs, &plan, Some(&auth), &mut Script::steady(3))),
        ("no anchor at all", apply(&vfs, &plan, Some(&auth), &mut Script::new(vec![None], vec![NOW]))),
        ("an anchor of another genesis", {
            let other = signed_statement(AnchorStatement { owner_keys: vec![epk(STRANGER)], ..statements()[0].clone() });
            let file = write_anchor_file(&[other]).expect("file");
            apply(&vfs, &plan, Some(&auth), &mut Script::new(vec![Some(file)], vec![NOW]))
        }),
    ];
    for (what, out) in cases {
        let want = match what {
            "no authorization" => (2, "AuthorizationMissing"),
            "another plan" => (2, "Stale"),
            "a rebuild authorization" => (4, "AuthorizationWrongOperation"),
            "a stranger's signature" => (4, "AuthorizationSignature"),
            "expired at the first check" => (2, "AuthorizationExpired"),
            "the maintainer left the anchor" => (4, "AuthorizationRoleNotHeld"),
            "no anchor at all" => (4, "anchor-missing"),
            _ => (4, "anchor-unverified"),
        };
        assert_eq!((out.outcome.exit, out.outcome.code), want, "{what}");
        assert_eq!((out.outcome.old_file, out.outcome.pending), (OldFile::InForce, PendingState::None), "{what}");
        assert!(!out.progress.finished(Step::Locked), "{what}");
        assert_eq!(files(&vfs), before, "{what}: nothing written");
    }
    // The engine refuses to build a preimage the key cannot sign or one
    // that runs too long.
    let p = compact::preview_on(vfs.clone(), &at()).expect("preview");
    let refuse = |key: u8, expires: i64| {
        compact::authorize_on(vfs.clone(), &at(), &p.plan_hash(), &epk(key), expires, &mut Script::steady(1)).expect_err("refused")
    };
    assert_eq!(refuse(REL, EXPIRES), Fault::Authorization(Reject::RoleNotHeld(AuthRole::Maintainer)));
    assert_eq!(refuse(MNT, NOW), Fault::Authorization(Reject::Expired { expires_ms: NOW, now_ms: NOW }));
    let week = 7 * 24 * 3_600_000;
    assert!(matches!(refuse(MNT, NOW + week + 1), Fault::Authorization(Reject::Lifetime { .. })));
    let owner = compact::authorize_on(vfs.clone(), &at(), &p.plan_hash(), &epk(OWN), NOW + week, &mut Script::steady(1)).expect("owner");
    assert_eq!(owner.preimage().role, AuthRole::Owner, "an owner key signs as owner");
    assert_eq!(
        compact::authorize_on(vfs.clone(), &at(), &Hash([1; 32]), &epk(MNT), EXPIRES, &mut Script::steady(1)).expect_err("stale"),
        Fault::Stale
    );
}

/// The second check reads the anchor and the clock again: a maintainer
/// removed, an expiry passed, an anchor that went back, or one gone between
/// the checks each refuse; the rewrite is dropped under the same locks and
/// nothing adopts it later.
#[test]
fn the_final_check_reads_the_anchor_and_the_clock_again() {
    let cases: Vec<(&str, Script, (u8, &str))> = vec![
        ("maintainer removed", Script::new(vec![Some(anchor_file(1)), Some(anchor_file(3))], vec![NOW]), (4, "AuthorizationRoleNotHeld")),
        ("expired between the checks", Script::new(vec![Some(anchor_file(1))], vec![NOW, EXPIRES]), (2, "AuthorizationExpired")),
        ("the anchor went back", Script::new(vec![Some(anchor_file(2)), Some(anchor_file(1))], vec![NOW]), (4, "anchor-behind")),
        ("the anchor file is gone", Script::new(vec![Some(anchor_file(1)), None], vec![NOW]), (4, "anchor-missing")),
    ];
    for (what, mut script, want) in cases {
        let vfs = Flaky::default();
        build(&vfs);
        let (a, auth) = authorize(&vfs, MNT);
        let before = vfs.contents(&vlog()).expect("file");
        let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut script);
        assert_eq!((out.outcome.exit, out.outcome.code), want, "{what}");
        assert_eq!(
            (out.outcome.old_file, out.outcome.pending),
            (OldFile::InForce, PendingState::Discarded),
            "{what}: the rewrite was written and dropped"
        );
        assert!(out.progress.finished(Step::SyncPending) && !out.progress.finished(Step::FinalCheck), "{what}");
        assert_eq!(script.anchor_reads, 2, "{what}: the anchor is read again for the final check");
        assert_eq!(vfs.contents(&vlog()).expect("file"), before, "{what}: the old file is in force");
        assert!(vfs.contents(&pending()).is_none(), "{what}");
        assert_eq!(reopen(&vfs).meta().generation, 0, "{what}: never adopted");
    }
}

#[test]
fn pending_files_and_a_purge_in_progress() {
    // A leftover compact or broken pending file is removed only after the
    // first check passed.
    let vfs = Flaky::default();
    build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    let plan = a.preview().plan_hash();
    let f = vfs.open(&pending(), OpenMode::CreateNew).expect("pending");
    f.write_at(b"broken", 0).expect("write");
    drop(f);
    let refused = apply(&vfs, &plan, Some(&carrier(a.preimage_bytes(), STRANGER)), &mut Script::steady(1));
    assert_eq!((refused.outcome.exit, refused.outcome.pending), (4, PendingState::KeptNotOurs));
    assert!(!refused.pending_removed);
    assert!(vfs.contents(&pending()).is_some(), "a refusal removes nothing");
    let out = apply(&vfs, &plan, Some(&auth), &mut Script::steady(1));
    assert_eq!((out.outcome.exit, out.outcome.code), (0, "Compacted"), "{out:?}");
    assert!(out.pending_removed);
    assert!(vfs.contents(&pending()).is_none());

    // A purge in progress: refused, nothing changed.
    let vfs = Flaky::default();
    build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    {
        let mut b = reopen(&vfs);
        let mut m = b.maintain().expect("maintain");
        let mut x = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)).expect("begin");
        x.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: Hash([7; 32]), plan_hash: Hash([8; 32]) }))
            .expect("state");
        let h = x.head();
        x.commit(h, Durability::Full).expect("P1");
    }
    let before = files(&vfs);
    let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut Script::steady(1));
    assert_eq!((out.outcome.exit, out.outcome.code), (4, "PurgePending"));
    assert_eq!(files(&vfs), before);
    assert_eq!(compact::preview_on(vfs.clone(), &at()).expect_err("purge"), Fault::PurgePending);
}

#[test]
fn each_failing_step_reports_the_old_file_and_the_pending_file() {
    let run = |arm: &dyn Fn(&MemVfs)| -> (Applied, Vec<u8>, Flaky) {
        let vfs = Flaky::default();
        build(&vfs);
        let (a, auth) = authorize(&vfs, MNT);
        let before = vfs.contents(&vlog()).expect("file");
        arm(&vfs);
        (apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut Script::steady(1)), before, vfs)
    };
    // A full disk while the new file is written: exit 1 with the estimate.
    let (out, before, vfs) = run(&|v| v.fail_op(FaultOp::Write, 0, io::ErrorKind::StorageFull));
    assert_eq!((out.outcome.exit, out.outcome.code), (1, "Io"), "{out:?}");
    assert!(matches!(out.outcome.fault, Some(Fault::NoSpace { needed_bytes }) if needed_bytes > 0));
    assert!(out.outcome.needed_bytes.is_some());
    assert_eq!((out.outcome.old_file, out.outcome.pending), (OldFile::InForce, PendingState::None));
    assert!(!out.progress.finished(Step::WritePending));
    assert_eq!(vfs.contents(&vlog()).expect("file"), before);
    assert!(vfs.contents(&pending()).is_none());
    // The sync of the written file fails: the write step finished.
    let (out, before, vfs) = run(&|v| v.fail_op(FaultOp::Sync, 1, io::ErrorKind::Other));
    assert_eq!((out.outcome.exit, out.outcome.old_file), (1, OldFile::InForce), "{out:?}");
    assert!(out.progress.finished(Step::WritePending) && !out.progress.finished(Step::SyncPending), "{out:?}");
    assert_eq!(out.outcome.pending, PendingState::None);
    assert_eq!(vfs.contents(&vlog()).expect("file"), before);
    // The rename fails: the table's uncertain rename; the rewrite is dropped.
    let (out, before, vfs) = run(&|v| v.fail_op(FaultOp::Rename, 0, io::ErrorKind::PermissionDenied));
    assert_eq!((out.outcome.exit, out.outcome.code, out.outcome.old_file), (1, "RewriteUncertain", OldFile::Uncertain), "{out:?}");
    assert_eq!(out.outcome.pending, PendingState::Discarded);
    assert_eq!(vfs.contents(&vlog()).expect("file"), before, "in fact the old file is in force");
    assert_eq!(reopen(&vfs).meta().generation, 0);
    // The directory sync after the rename fails: replaced, durability unknown.
    let (out, _, vfs) = run(&|v| v.fail_op(FaultOp::SyncDir, 1, io::ErrorKind::Other));
    assert_eq!((out.outcome.exit, out.outcome.code, out.outcome.old_file), (1, "DurabilityUncertain", OldFile::Replaced), "{out:?}");
    assert!(out.progress.finished(Step::Rename) && !out.progress.finished(Step::SyncDir));
    assert_eq!(out.outcome.pending, PendingState::None);
    assert_eq!(reopen(&vfs).meta().generation, 1, "the rename happened");
}

#[cfg(unix)]
#[test]
fn the_os_entries_read_the_anchor_file_and_the_engine_clock() {
    use cretula::storage::vfs::OsVfs;
    let d = std::env::temp_dir().join(format!("cretula-compact-os-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    let at = StorePath { dir: &d, name: NAME, store_uuid: UUID, genesis: genesis() };
    drop(LogBackend::create(OsVfs, &d, NAME, replay::engine_config(UUID, genesis())).expect("create"));
    let authority = compact::authority_anchor_path(&at);
    assert_eq!(authority, d.join(format!("{NAME}.authority-anchor.vtx")));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis();
    let expires = i64::try_from(now).expect("ms") + 3_600_000;
    let p = compact::preview_os(&at).expect("preview");
    // No deployment file: refused, also with a caller's file in its place.
    let older = d.join("older.vtx");
    std::fs::write(&older, anchor_file(1)).expect("caller's file");
    let no_authority = compact::authorize_os(&at, &p.plan_hash(), &epk(MNT), expires, Some(&older)).expect_err("no authority");
    assert_eq!(no_authority, Fault::Trust(compact::TrustFault::Missing));
    std::fs::write(&authority, anchor_file(1)).expect("authority");
    let a = compact::authorize_os(&at, &p.plan_hash(), &epk(MNT), expires, None).expect("authorize");
    let auth = carrier(a.preimage_bytes(), MNT);
    assert!(a.check(&auth).is_ok(), "the read-back check");
    // The deployment moves on to a chain that removes the maintainer: the
    // older caller's file and no file are both refused.
    std::fs::write(&authority, anchor_file(3)).expect("authority");
    assert_eq!(compact::apply_os(&at, &p.plan_hash(), Some(&auth), Some(&older)).outcome.code, "anchor-evidence-behind");
    assert_eq!(compact::apply_os(&at, &p.plan_hash(), Some(&auth), None).outcome.code, "AuthorizationRoleNotHeld");
    let missing = d.join("nowhere.vtx");
    assert_eq!(compact::apply_os(&at, &p.plan_hash(), Some(&auth), Some(&missing)).outcome.code, "anchor-evidence-unreadable");
    assert_eq!(cretula::storage::open_os(&at).expect("snapshot").identity().generation, 0);
    std::fs::write(&authority, anchor_file(2)).expect("authority");
    let out = compact::apply_os(&at, &p.plan_hash(), Some(&auth), None);
    assert_eq!((out.outcome.exit, out.outcome.code), (0, "Compacted"), "{out:?}");
    assert_eq!(cretula::storage::open_os(&at).expect("snapshot").identity().generation, 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// The store's chain has not caught up with a deployment that removed the
/// maintainer: an older caller's file and no caller's file are both
/// refused; a caller's file counts only as an extension of the deployment.
#[test]
fn a_caller_cannot_pick_an_older_anchor() {
    let vfs = Flaky::default();
    build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    let plan = a.preview().plan_hash();
    let before = files(&vfs);
    let older = apply(&vfs, &plan, Some(&auth), &mut Script::steady(3).with_evidence(1));
    assert_eq!((older.outcome.exit, older.outcome.code), (4, "anchor-evidence-behind"));
    let omitted = apply(&vfs, &plan, Some(&auth), &mut Script::steady(3));
    assert_eq!((omitted.outcome.exit, omitted.outcome.code), (4, "AuthorizationRoleNotHeld"));
    let newer = apply(&vfs, &plan, Some(&auth), &mut Script::steady(1).with_evidence(3));
    assert_eq!((newer.outcome.exit, newer.outcome.code), (4, "AuthorizationRoleNotHeld"), "a newer caller's file counts");
    assert_eq!(files(&vfs), before, "nothing written");
    let extends = apply(&vfs, &plan, Some(&auth), &mut Script::steady(1).with_evidence(2));
    assert_eq!((extends.outcome.exit, extends.outcome.code), (0, "Compacted"), "{extends:?}");
}

/// A final refusal whose removal of the rewrite fails once is retried
/// under the locks and reported removed; one that keeps failing is
/// reported kept, stays as reported (nothing removes it behind the
/// report), keeps the refusal's code, and the next locked open removes it.
#[test]
fn a_failed_removal_is_retried_and_reported_as_it_is() {
    for (times, want, left) in [(1, PendingState::Discarded, false), (1000, PendingState::DeleteFailed, true)] {
        let vfs = Flaky::default();
        build(&vfs);
        let (a, auth) = authorize(&vfs, MNT);
        let mut s = Script::new(vec![Some(anchor_file(1))], vec![NOW, EXPIRES]).arming(1, &vfs, ".rewrite-pending", times);
        let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut s);
        assert_eq!((out.outcome.exit, out.outcome.code), (2, "AuthorizationExpired"), "{times}");
        assert_eq!((out.outcome.old_file, out.outcome.pending), (OldFile::InForce, want), "{times}");
        assert_eq!(vfs.contents(&pending()).is_some(), left, "{times}: the report is what is on disk");
        vfs.fail_removes("", 0);
        let b = reopen(&vfs);
        assert_eq!(b.meta().generation, 0, "{times}");
        drop(b);
        assert!(vfs.contents(&pending()).is_none(), "{times}: the next locked open removes it");
    }
}

/// A failure before the rename is called (removing `.vidx` or its
/// temporary) is that fault with the old file in force, not an uncertain
/// rename; a `.vidx` already removed is reported.
#[test]
fn a_failure_before_the_rename_leaves_the_old_file_in_force() {
    for (suffix, removed) in [(".vidx", false), (".vidx.tmp", true)] {
        let vfs = Flaky::default();
        build(&vfs);
        assert!(vfs.contents(&dir().join(format!("{NAME}.vidx"))).is_some(), "the store has an index");
        let (a, auth) = authorize(&vfs, MNT);
        let before = vfs.contents(&vlog()).expect("file");
        let mut s = Script::steady(1).arming(1, &vfs, suffix, 1);
        let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut s);
        assert_eq!((out.outcome.exit, out.outcome.code, out.outcome.old_file), (1, "Io", OldFile::InForce), "{suffix}: {out:?}");
        assert_eq!(out.outcome.pending, PendingState::Discarded, "{suffix}");
        assert_eq!(out.index_removed, removed, "{suffix}");
        assert!(out.progress.finished(Step::FinalCheck) && !out.progress.finished(Step::Rename), "{suffix}");
        assert_eq!(vfs.contents(&vlog()).expect("file"), before, "{suffix}");
        assert!(vfs.contents(&pending()).is_none(), "{suffix}");
    }
}

/// A purge in the main file is answered first: an unreadable pending file
/// beside it does not turn the answer into an I/O failure.
#[test]
fn a_purge_in_the_main_file_wins_over_an_unreadable_pending_file() {
    let vfs = Flaky::default();
    build(&vfs);
    let (a, auth) = authorize(&vfs, MNT);
    {
        let mut b = reopen(&vfs);
        let mut m = b.maintain().expect("maintain");
        let mut x = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)).expect("begin");
        x.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: Hash([7; 32]), plan_hash: Hash([8; 32]) }))
            .expect("state");
        let h = x.head();
        x.commit(h, Durability::Full).expect("P1");
    }
    let f = vfs.open(&pending(), OpenMode::CreateNew).expect("pending");
    f.write_at(b"unreadable here", 0).expect("write");
    drop(f);
    let before = files(&vfs);
    vfs.fail_opens(".rewrite-pending", 1000);
    let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut Script::steady(1));
    vfs.fail_opens("", 0);
    assert_eq!((out.outcome.exit, out.outcome.code, out.outcome.pending), (4, "PurgePending", PendingState::KeptNotOurs), "{out:?}");
    assert_eq!(files(&vfs), before, "both files stay");
}

/// The file the rename put in place is checked on reopen: one with the
/// same generation, source, head, and local state but a masked version in
/// full is a mismatch (3), never success.
#[test]
fn a_reopened_file_that_is_not_the_compact_is_a_mismatch() {
    let vfs = Flaky::default();
    build(&vfs);
    build_named(&vfs, "e", false);
    {
        let mut e = LogBackend::open(vfs.mem.clone(), dir(), "e", replay::engine_config(UUID, genesis())).expect("open");
        let plan = {
            let s = e.snapshot().expect("snapshot");
            let m = e.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local"),
                keep: reachable(&*s, &replay::WALKER).expect("reachable"),
            }
        };
        e.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("rewrite");
    }
    let (a, auth) = authorize(&vfs, MNT);
    vfs.swap_rename(dir().join("e.vlog"));
    let out = apply(&vfs, &a.preview().plan_hash(), Some(&auth), &mut Script::steady(1));
    assert_eq!((out.outcome.exit, out.outcome.code, out.outcome.old_file), (3, "ReopenMismatch", OldFile::Replaced), "{out:?}");
    assert!(out.progress.finished(Step::SyncDir) && !out.progress.finished(Step::Reopen));
    assert_eq!(out.after, None);
}

/// An authorization signed for a plan with the same store, generation,
/// transaction, and `main`, but another local state, another kept set, or
/// another head root or time, is stale under the lock and changes nothing.
#[test]
fn an_authorization_for_another_local_state_or_keep_is_stale() {
    let vfs = Flaky::default();
    let built = build(&vfs);
    let p = compact::preview_on(vfs.clone(), &at()).expect("preview");
    let real = p.plan();
    let forged = |head: Head, local: Hash, keep: BTreeSet<Hash>| CompactPlan::new(real.base(), head, local, &Closure::default(), keep);
    let mut fewer = real.keep().clone();
    assert!(fewer.remove(&built.proposal));
    let cases = [
        ("local_hash", forged(real.head(), Hash([9; 32]), real.keep().clone())),
        ("keep", forged(real.head(), real.local_hash(), fewer)),
        ("head.db_root", forged(Head { db_root: Hash([9; 32]), ..real.head() }, real.local_hash(), real.keep().clone())),
        ("head.time_ms", forged(Head { time_ms: real.head().time_ms + 1, ..real.head() }, real.local_hash(), real.keep().clone())),
    ];
    let before = files(&vfs);
    for (what, plan) in cases {
        assert_eq!(plan.counts(), real.counts(), "{what}: the same counts");
        let hash = plan.hash().expect("hash");
        let pre = Preimage {
            operation: Operation::Compact,
            store_uuid: UUID,
            plan_hash: hash,
            counts: plan.counts(),
            role: AuthRole::Maintainer,
            key_fingerprint: key_fingerprint(&epk(MNT)),
            expires_ms: EXPIRES,
        };
        let auth = carrier(&pre.encode().expect("preimage"), MNT);
        let out = apply(&vfs, &hash, Some(&auth), &mut Script::steady(1));
        assert_eq!((out.outcome.exit, out.outcome.code), (2, "Stale"), "{what}");
        assert_eq!(files(&vfs), before, "{what}: nothing written");
    }
}

/// Both anchor files must be regular files: a link (here to a chain that
/// would pass), a directory, or a pipe is refused before it is opened, so
/// a pipe cannot hold the locks; nothing is written.
#[cfg(unix)]
#[test]
fn anchor_files_must_be_regular_files() {
    use cretula::storage::vfs::OsVfs;
    let d = std::env::temp_dir().join(format!("cretula-compact-links-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    let at = StorePath { dir: &d, name: NAME, store_uuid: UUID, genesis: genesis() };
    drop(LogBackend::create(OsVfs, &d, NAME, replay::engine_config(UUID, genesis())).expect("create"));
    let authority = compact::authority_anchor_path(&at);
    let real = d.join("real.vtx");
    std::fs::write(&real, anchor_file(1)).expect("real");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis();
    let expires = i64::try_from(now).expect("ms") + 3_600_000;
    let p = compact::preview_os(&at).expect("preview");
    let not_regular = Fault::Trust(compact::TrustFault::NotRegular);
    // The deployment's name is a link to a good chain: refused.
    std::os::unix::fs::symlink(&real, &authority).expect("link");
    assert_eq!(compact::authorize_os(&at, &p.plan_hash(), &epk(MNT), expires, None).expect_err("a link"), not_regular);
    std::fs::remove_file(&authority).expect("unlink");
    // A directory.
    std::fs::create_dir(&authority).expect("dir");
    assert_eq!(compact::authorize_os(&at, &p.plan_hash(), &epk(MNT), expires, None).expect_err("a directory"), not_regular);
    std::fs::remove_dir(&authority).expect("rmdir");
    // A regular file: the authorization is made; the caller's link is refused.
    std::fs::copy(&real, &authority).expect("copy");
    let a = compact::authorize_os(&at, &p.plan_hash(), &epk(MNT), expires, None).expect("authorize");
    let auth = carrier(a.preimage_bytes(), MNT);
    let evidence_link = d.join("evidence.vtx");
    std::os::unix::fs::symlink(&real, &evidence_link).expect("link");
    let before = std::fs::read(d.join(format!("{NAME}.vlog"))).expect("store");
    let out = compact::apply_os(&at, &p.plan_hash(), Some(&auth), Some(&evidence_link));
    assert_eq!((out.outcome.exit, out.outcome.code), (4, "anchor-not-regular-file"));
    // A pipe as the deployment's file: refused at once, not waited on.
    std::fs::remove_file(&authority).expect("rm");
    let made = std::process::Command::new("mkfifo").arg(&authority).status().expect("mkfifo");
    assert!(made.success());
    let out = compact::apply_os(&at, &p.plan_hash(), Some(&auth), None);
    assert_eq!((out.outcome.exit, out.outcome.code), (4, "anchor-not-regular-file"));
    assert_eq!(std::fs::read(d.join(format!("{NAME}.vlog"))).expect("store"), before, "nothing written");
    std::fs::remove_file(&authority).expect("rm");
    std::fs::copy(&real, &authority).expect("copy");
    let out = compact::apply_os(&at, &p.plan_hash(), Some(&auth), None);
    assert_eq!((out.outcome.exit, out.outcome.code), (0, "Compacted"), "{out:?}");
    let _ = std::fs::remove_dir_all(&d);
}
