// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The locked swap of the append-log backend (`LockedStore`): one view,
//! the physical identity, and the pending state handed over under `.open`
//! (exclusive) then `.lock`; a whole-file rewrite prepared, dropped, or
//! finished under the same locks, with the anchor read again between the
//! two authorization checks; a swap that keeps the locks to the rename,
//! the directory sync, and the hash check; the compact rule that drops
//! pending rewrites rather than adopting them. The crash matrices judge every event boundary of a
//! locked rewrite and swap, and of a dropped rewrite, with every
//! keep/lose subset of the unsynced writes and torn ones. Every key here
//! is made from a fixed test seed and is test only.

#![cfg(feature = "raw")]

mod e4_common;
mod storage_suite;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cretula::compact::{
    self, Closure, CompactPlan, Fault, Gate, OldFile, PendingAction, PendingKind, PendingState, Step,
};
use cretula::evidence::{AnchorStatement, AnchorView, NAMESPACE, PublicKey, Sig, verify_anchor_chain};
use cretula::hash::sha256::sha256;
use cretula::rand::SplitMix64;
use cretula::rebuild_authorization::{AuthRole, Authorization, Operation, Preimage, Reject, key_fingerprint, verify};
use cretula::storage::crash::{CrashPlan, CrashPoint, CrashVfs};
use cretula::storage::vfs::{FaultOp, MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{
    Backend, BackendConfig, BackendRead, DigestHasher, Durability, Hash, Head, KeyRange, Kv, LocalChange, LockStep,
    LockedStore, LogBackend, ObjKind, OpenSnap, PendingFile, ReadStore, Result, RewritePlan, RewritePurpose, RewriteState,
    ScanStep, SpaceBudget, SpaceLimits, StepId, StoreIdentity, VerifyLevel, WriteClass, open_snapshot, reachable,
};

use storage_suite::{TestWalker, config};

const DIR: &str = "/swap";
const OWN: u8 = 0x22;
const MNT: u8 = 0x44;
/// Unsynced writes up to this count are enumerated exhaustively.
const ENUMERATE: usize = 5;

fn dir() -> &'static Path {
    Path::new(DIR)
}

fn cfg() -> BackendConfig {
    config(SpaceLimits::default())
}

fn path(name: &str) -> PathBuf {
    dir().join(name)
}

fn ok<T>(r: Result<T>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {e}"),
    }
}

fn code<T>(r: Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Head, local state, commit log, two tables, and the objects in `objs`.
fn describe(r: &dyn BackendRead, objs: &[Hash]) -> String {
    let h = r.head();
    let mut s = format!(
        "txn={} head={} t={} local={:?} lh={} log=",
        h.txn,
        h.commit.short(),
        h.time_ms,
        r.local(),
        ok(r.local_hash(), "local hash").short()
    );
    ok(
        r.log_scan(StepId::default(), &mut |rec| {
            s.push_str(&format!("{}.{}{:?}:{},", rec.id.txn, rec.id.index, rec.kind, rec.head.commit.short()));
            ScanStep::Continue
        }),
        "log",
    );
    for space in [Kv::History, Kv::Dict] {
        let mut items = Vec::new();
        ok(
            r.kv_scan(space, KeyRange::all(), &mut |k, v| {
                items.push(format!("{}={}", hex(k), hex(v)));
                ScanStep::Continue
            }),
            "scan",
        );
        s.push_str(&format!(" {space:?}=[{}]", items.join(",")));
    }
    for o in objs {
        let d = match r.object(o) {
            Ok(Some(x)) => format!("{:?}/{:?}/{}", x.kind, x.repr, hex(&x.bytes)),
            Ok(None) => "-".to_owned(),
            Err(e) => e.code().to_owned(),
        };
        s.push_str(&format!(" {}={d}", o.short()));
    }
    s
}

fn state(b: &dyn Backend, objs: &[Hash]) -> String {
    describe(&*ok(b.snapshot(), "snapshot"), objs)
}

fn locked_state<V: Vfs>(l: &LockedStore<V>, objs: &[Hash]) -> String {
    describe(&*ok(l.snapshot(), "snapshot"), objs)
}

/// Commit `n`: a record nothing reaches (a compact drops it), a commit
/// object, a key, `main`, and one step.
fn commit(b: &mut dyn Backend, n: u64, objs: &mut Vec<Hash>) {
    let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin");
    let r = ok(x.put_object(ObjKind::RECORD, format!("record {n}").as_bytes()), "put");
    let c = ok(x.put_object(ObjKind::COMMIT, format!("commit {n}").as_bytes()), "put");
    ok(x.kv_put(Kv::History, format!("h/{n}").as_bytes(), &c.0), "kv");
    ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c }), "ref");
    let t = x.head().time_ms + 1;
    let head = Head {
        txn: 0,
        commit: c,
        db_root: Hash([t as u8; 32]),
        time_ms: t,
    };
    ok(x.commit(head, Durability::Full), "commit");
    objs.extend([r, c]);
}

fn compact_plan(b: &dyn Backend) -> RewritePlan {
    let s = ok(b.snapshot(), "snapshot");
    let m = b.meta();
    RewritePlan {
        purpose: RewritePurpose::Compact,
        base: StoreIdentity {
            store_uuid: m.store_uuid,
            generation: m.generation,
            txn: s.head().txn,
        },
        base_head: s.head(),
        base_local: ok(s.local_hash(), "local hash"),
        keep: ok(reachable(&*s, &TestWalker), "reachable"),
    }
}

/// The compact rewrite plan of the locked view, and the compact plan whose hash an
/// authorization signs.
fn locked_plans<V: Vfs>(l: &LockedStore<V>) -> (RewritePlan, CompactPlan) {
    let s = ok(l.snapshot(), "snapshot");
    let keep = ok(reachable(&*s, &TestWalker), "reachable");
    let base = l.physical().identity;
    let current = Closure {
        refs: s.local().refs.clone(),
        commits: BTreeSet::new(),
        versions: BTreeSet::new(),
    };
    let local = ok(s.local_hash(), "local hash");
    let plan = CompactPlan::new(base, s.head(), local, &current, keep.clone());
    let rewrite = RewritePlan {
        purpose: RewritePurpose::Compact,
        base,
        base_head: s.head(),
        base_local: local,
        keep,
    };
    (rewrite, plan)
}

fn create<V: Vfs + Clone>(vfs: &V, name: &str) -> LogBackend<V> {
    ok(LogBackend::create(vfs.clone(), dir(), name, cfg()), "create")
}

fn reopen<V: Vfs + Clone>(vfs: &V, name: &str) -> Result<LogBackend<V>> {
    LogBackend::open(vfs.clone(), dir(), name, cfg())
}

fn lock<V: Vfs + Clone>(vfs: &V, name: &str) -> LockedStore<V> {
    ok(LockedStore::lock(vfs.clone(), dir(), name, cfg()), "lock")
}

/// Rewrites the store whole `times` times through a maintenance session
/// (each one raises the generation).
fn compact_times(b: &mut LogBackend<impl Vfs>, times: usize) {
    for _ in 0..times {
        let plan = compact_plan(&*b);
        let mut m = ok(b.maintain(), "maintain");
        ok(m.rewrite(&plan, &TestWalker), "compact");
    }
}

/// P1 of a purge: masks the first full record of `objs` and sets `Masked`.
fn mask_first(b: &mut LogBackend<impl Vfs>, objs: &[Hash], purge_id: Hash) {
    let mut m = ok(b.maintain(), "maintain");
    let mut x = ok(m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 20)), "begin");
    let target = objs
        .iter()
        .copied()
        .find(|h| matches!(x.object(h), Ok(Some(o)) if o.kind == ObjKind::RECORD))
        .expect("a record");
    let body = ok(x.object(&target), "object").map(|o| o.bytes.into_owned()).unwrap_or_default();
    ok(x.mask_object(&target, &DigestHasher::mask(&body)), "mask");
    ok(
        x.set_local(LocalChange::SetRewrite(RewriteState::Masked {
            purge_id,
            plan_hash: Hash([7; 32]),
        })),
        "state",
    );
    let h = x.head();
    ok(x.commit(h, Durability::Full), "P1");
}

fn far() -> i64 {
    let ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_millis();
    i64::try_from(ms).expect("ms") + 3_600_000
}

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(e4_common::public_key(&e4_common::seed(s)))
}

/// An anchor with owner `OWN` and these maintainer keys.
fn anchor(maintainers: &[u8]) -> AnchorView {
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![epk(OWN)],
        maintainer_keys: maintainers.iter().map(|m| epk(*m)).collect(),
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("anchor message");
    a.sigs = vec![Sig::ed25519(
        e4_common::public_key(&e4_common::seed(OWN)),
        e4_common::sshsig_sign(&e4_common::seed(OWN), NAMESPACE, &msg),
    )];
    verify_anchor_chain(std::slice::from_ref(&a), &a.id().expect("id"), None).expect("chain").latest()
}

/// The maintainer's tag 1 authorization of `p`.
fn signed(p: &CompactPlan) -> Vec<u8> {
    let pre = Preimage {
        operation: Operation::Compact,
        store_uuid: p.base().store_uuid,
        plan_hash: p.hash().expect("plan hash"),
        counts: p.counts(),
        role: AuthRole::Maintainer,
        key_fingerprint: key_fingerprint(&epk(MNT)),
        expires_ms: far(),
    };
    let msg = pre.encode().expect("preimage");
    let sig = Sig::ed25519(
        e4_common::public_key(&e4_common::seed(MNT)),
        e4_common::sshsig_sign(&e4_common::seed(MNT), NAMESPACE, &msg),
    );
    Authorization::new(&msg, &sig.blob()).expect("authorization").encode()
}

// ---------------------------------------------------------------- Windows rename semantics

/// A memory file system that refuses to rename or remove a file while any
/// handle on it is open (Windows sharing semantics). While
/// `fail_pending_reads` is set, reading a `.rewrite-pending` file fails
/// with an I/O error.
#[derive(Clone, Default)]
struct WinVfs {
    inner: MemVfs,
    open: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
    fail_pending_reads: Arc<AtomicBool>,
}

struct WinFile {
    f: <MemVfs as Vfs>::File,
    path: PathBuf,
    open: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
    fail_reads: Arc<AtomicBool>,
}

impl Drop for WinFile {
    fn drop(&mut self) {
        let mut m = self.open.lock().expect("lock");
        if let Some(n) = m.get_mut(&self.path) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.path);
            }
        }
    }
}

impl VfsFile for WinFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        if self.fail_reads.load(Ordering::SeqCst) && self.path.to_string_lossy().ends_with(".rewrite-pending") {
            return Err(io::Error::other("injected read failure"));
        }
        self.f.read_at(buf, off)
    }
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        self.f.write_at(buf, off)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.f.set_len(len)
    }
    fn sync(&self) -> io::Result<()> {
        self.f.sync()
    }
    fn len(&self) -> io::Result<u64> {
        self.f.len()
    }
    fn try_lock(&self) -> io::Result<bool> {
        self.f.try_lock()
    }
    fn try_lock_shared(&self) -> io::Result<bool> {
        self.f.try_lock_shared()
    }
    fn unlock(&self) -> io::Result<()> {
        self.f.unlock()
    }
}

impl WinVfs {
    fn busy(&self, p: &Path) -> bool {
        self.open.lock().expect("lock").contains_key(p)
    }
}

impl Vfs for WinVfs {
    type File = WinFile;
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<WinFile> {
        let f = self.inner.open(path, mode)?;
        *self.open.lock().expect("lock").entry(path.to_path_buf()).or_insert(0) += 1;
        Ok(WinFile {
            f,
            path: path.to_path_buf(),
            open: self.open.clone(),
            fail_reads: self.fail_pending_reads.clone(),
        })
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if self.busy(from) || self.busy(to) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file is open"));
        }
        self.inner.rename(from, to)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        if self.busy(path) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file is open"));
        }
        self.inner.remove(path)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.inner.sync_dir(dir)
    }
}

// ---------------------------------------------------------------- the lock

#[test]
fn the_lock_hands_over_one_view_its_identity_and_pending_state() {
    let vfs = MemVfs::new();
    let mut objs = Vec::new();
    let mut b = create(&vfs, "a");
    commit(&mut b, 1, &mut objs);
    commit(&mut b, 2, &mut objs);
    let want = state(&b, &objs);
    assert_eq!(code(LockedStore::lock(vfs.clone(), dir(), "a", cfg())), "Busy", "another handle has it open");
    drop(b);
    let l = lock(&vfs, "a");
    let p = l.physical();
    let bytes = vfs.contents(&path("a.vlog")).expect("store file");
    assert_eq!(p.file_hash, Hash(sha256(&bytes)), "the hash of the whole file");
    assert_eq!(p.file_len, bytes.len() as u64);
    assert!(p.log_len <= p.file_len);
    let s = ok(l.snapshot(), "snapshot");
    assert_eq!(
        p.identity,
        StoreIdentity {
            store_uuid: [7; 16],
            generation: 0,
            txn: s.head().txn
        }
    );
    assert_eq!(describe(&*s, &objs), want, "the view is the store as it was");
    drop(s);
    assert_eq!(ok(l.pending(), "pending"), PendingFile::None);
    assert!(l.steps().is_empty() && l.rewrites().is_empty());
    // Under the locks nobody else opens, maintains, or reads the store.
    assert_eq!(code(reopen(&vfs, "a")), "Busy");
    assert_eq!(code(LockedStore::lock(vfs.clone(), dir(), "a", cfg())), "Busy");
    assert!(matches!(open_snapshot(vfs.clone(), dir(), "a", cfg()), Err(OpenSnap::Busy)));
    drop(l);
    let b = ok(reopen(&vfs, "a"), "open after the lock");
    assert_eq!(state(&b, &objs), want, "a lock alone changes nothing");
    drop(b);
    // A missing store is refused before anything is created.
    let before = vfs.paths();
    assert_eq!(code(LockedStore::lock(vfs.clone(), dir(), "none", cfg())), "Io");
    assert_eq!(vfs.paths(), before);
    // Another store's config is refused, and both locks are released.
    let other = BackendConfig::new([8; 16], Hash([9; 32]));
    assert_eq!(code(LockedStore::lock(vfs.clone(), dir(), "a", other)), "Invalid");
    drop(lock(&vfs, "a"));
}

#[test]
fn pending_files_are_judged_and_only_the_compact_rule_removes_them() {
    let vfs = MemVfs::new();
    let mut objs = Vec::new();
    let mut b = create(&vfs, "p");
    commit(&mut b, 1, &mut objs);
    commit(&mut b, 2, &mut objs);
    let pending = path("p.rewrite-pending");
    // A compact's complete rewrite, left by a failed rename.
    let plan = compact_plan(&b);
    {
        let mut m = ok(b.maintain(), "maintain");
        vfs.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other);
        assert!(m.rewrite(&plan, &TestWalker).is_err());
    }
    drop(b);
    let compact_bytes = vfs.contents(&pending).expect("the compact's rewrite is left");
    {
        let mut l = lock(&vfs, "p");
        assert_eq!(ok(l.pending(), "pending"), PendingFile::Compact);
        assert_eq!(PendingFile::Compact.kind(), Some(PendingKind::Compact));
        assert!(vfs.contents(&pending).is_some(), "judging changes nothing");
        assert_eq!(ok(l.discard_pending(), "discard"), PendingFile::Compact);
        assert_eq!(l.steps(), &[LockStep::PendingDiscarded]);
        assert!(vfs.contents(&pending).is_none());
        assert_eq!(l.physical().identity.generation, 0, "never renamed");
    }
    // Not a store file: unreadable, removed.
    {
        let f = vfs.open(&pending, OpenMode::CreateNew).expect("pending");
        f.write_at(b"half a new file", 0).expect("write");
    }
    {
        let mut l = lock(&vfs, "p");
        assert_eq!(ok(l.discard_pending(), "discard"), PendingFile::Unreadable);
        assert!(vfs.contents(&pending).is_none());
    }
    // The compact's rewrite of a source the store has moved past.
    let mut b = ok(reopen(&vfs, "p"), "open");
    commit(&mut b, 3, &mut objs);
    drop(b);
    {
        let f = vfs.open(&pending, OpenMode::CreateNew).expect("pending");
        f.write_at(&compact_bytes, 0).expect("write");
    }
    {
        let l = lock(&vfs, "p");
        assert_eq!(ok(l.pending(), "pending"), PendingFile::Unreadable);
    }
    // The open that resolves it removes it and stays at generation 0.
    let mut b = ok(reopen(&vfs, "p"), "open");
    assert!(vfs.contents(&pending).is_none());
    assert_eq!(b.meta().generation, 0);
    // A purge's complete rewrite: judged as the purge's, left alone by
    // the compact rule, and no swap while it waits.
    let pid = Hash([0x51; 32]);
    mask_first(&mut b, &objs, pid);
    let purge = {
        let s = ok(b.snapshot(), "snapshot");
        RewritePlan {
            purpose: RewritePurpose::Purge { purge_id: pid },
            base: StoreIdentity {
                store_uuid: [7; 16],
                generation: 0,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: ok(s.local_hash(), "local"),
            keep: ok(reachable(&*s, &TestWalker), "reachable"),
        }
    };
    {
        let mut m = ok(b.maintain(), "maintain");
        vfs.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other);
        assert!(m.rewrite(&purge, &TestWalker).is_err());
    }
    drop(b);
    let mut other = create(&vfs, "p-new");
    commit(&mut other, 9, &mut Vec::new());
    compact_times(&mut other, 1);
    drop(other);
    let expected = Hash(sha256(&vfs.contents(&path("p-new.vlog")).expect("replacement")));
    {
        let mut l = lock(&vfs, "p");
        let found = PendingFile::Purge { purge_id: pid, generation: 1 };
        assert_eq!(ok(l.pending(), "pending"), found);
        assert_eq!(found.kind(), Some(PendingKind::Purge));
        assert_eq!(ok(l.discard_pending(), "discard"), found);
        assert!(l.steps().is_empty(), "nothing removed");
        assert!(vfs.contents(&pending).is_some());
        assert_eq!(code(l.swap("p-new", &expected, None)), "PurgePending");
        assert!(vfs.contents(&pending).is_some());
    }
    // The next writable open finishes the purge: that is its resume.
    let b = ok(reopen(&vfs, "p"), "open");
    assert_eq!(b.meta().generation, 1);
    assert_eq!(ok(b.snapshot(), "s").local().rewrite, RewriteState::None);
    assert!(vfs.contents(&pending).is_none());
}

/// A read of a purge's complete rewrite that fails with an I/O error does
/// not make it unreadable: the open, the lock's judgement, and the compact
/// rule all keep the file and return the error, and once reads work the
/// next open renames it into place.
#[test]
fn an_io_error_reading_a_purge_rewrite_keeps_it() {
    let vfs = WinVfs::default();
    let mut objs = Vec::new();
    let mut b = create(&vfs, "io");
    commit(&mut b, 1, &mut objs);
    commit(&mut b, 2, &mut objs);
    let pid = Hash([0x52; 32]);
    mask_first(&mut b, &objs, pid);
    let purge = {
        let s = ok(b.snapshot(), "snapshot");
        RewritePlan {
            purpose: RewritePurpose::Purge { purge_id: pid },
            base: StoreIdentity {
                store_uuid: [7; 16],
                generation: 0,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: ok(s.local_hash(), "local"),
            keep: ok(reachable(&*s, &TestWalker), "reachable"),
        }
    };
    {
        let mut m = ok(b.maintain(), "maintain");
        vfs.inner.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other);
        assert!(m.rewrite(&purge, &TestWalker).is_err());
    }
    drop(b);
    let pending = path("io.rewrite-pending");
    let bytes = vfs.inner.contents(&pending).expect("the purge's rewrite is left");
    vfs.fail_pending_reads.store(true, Ordering::SeqCst);
    assert_eq!(code(reopen(&vfs, "io")), "Io", "the open returns the error");
    assert_eq!(vfs.inner.contents(&pending).as_ref(), Some(&bytes), "and keeps the file");
    {
        let mut l = lock(&vfs, "io");
        assert_eq!(code(l.pending()), "Io");
        assert_eq!(code(l.discard_pending()), "Io");
        assert!(l.steps().is_empty());
    }
    assert_eq!(vfs.inner.contents(&pending).as_ref(), Some(&bytes));
    vfs.fail_pending_reads.store(false, Ordering::SeqCst);
    let b = ok(reopen(&vfs, "io"), "open once reads work");
    assert_eq!(b.meta().generation, 1, "the purge's rewrite is in place");
    assert_eq!(ok(b.snapshot(), "s").local().rewrite, RewriteState::None);
    assert!(vfs.inner.contents(&pending).is_none());
}

/// Re-checking the anchor before swap: after the rewrite is written and
/// synced, the second authorization check reads an anchor without the
/// maintainer and refuses; the rewrite is dropped under the same locks,
/// the old file stays in force, and nothing adopts the rewrite later.
#[test]
fn a_final_check_refusal_drops_the_rewrite_under_the_same_locks() {
    let vfs = MemVfs::new();
    let mut objs = Vec::new();
    let mut b = create(&vfs, "f");
    for n in 1..=3 {
        commit(&mut b, n, &mut objs);
    }
    let want = state(&b, &objs);
    drop(b);
    let pending = path("f.rewrite-pending");
    let with_maintainer = anchor(&[MNT]);
    let without = anchor(&[]);
    {
        let mut l = lock(&vfs, "f");
        let (rewrite, plan) = locked_plans(&l);
        let auth = signed(&plan);
        let expected = plan.expected().expect("expected");
        assert!(verify(Some(&auth), &expected, &with_maintainer).is_ok(), "first check, under the locks");
        ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
        assert!(vfs.contents(&pending).is_some());
        assert_eq!(ok(l.pending(), "pending"), PendingFile::Compact);
        // The anchor read again before the rename.
        let reject = verify(Some(&auth), &expected, &without).expect_err("the maintainer left the anchor");
        assert_eq!(reject, Reject::RoleNotHeld(AuthRole::Maintainer));
        assert_eq!(code(l.swap("f", &Hash::ZERO, None)), "Invalid", "no swap with a prepared rewrite");
        ok(l.drop_rewrite(), "drop");
        assert_eq!(l.steps(), &[LockStep::RewriteWritten, LockStep::RewriteDropped]);
        assert!(vfs.contents(&pending).is_none());
        assert!(l.rewrites().is_empty());
        assert_eq!(l.physical().identity.generation, 0);
        assert_eq!(locked_state(&l, &objs), want);
        let left = compact::pending_state(compact::pending_action(Gate::Locked, Some(PendingKind::Compact)), true);
        let o = compact::failure(Step::FinalCheck, Fault::Authorization(reject), left);
        assert_eq!((o.exit, o.old_file, o.pending), (4, OldFile::InForce, PendingState::Discarded));
        assert_eq!(code(l.drop_rewrite()), "Invalid", "nothing left to drop");
    }
    assert_eq!(state(&ok(reopen(&vfs, "f"), "open"), &objs), want);
    // Dropping the value drops a prepared rewrite too.
    {
        let mut l = lock(&vfs, "f");
        let (rewrite, _) = locked_plans(&l);
        ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
        assert!(vfs.contents(&pending).is_some());
    }
    assert!(vfs.contents(&pending).is_none());
    // A removal that fails is reported; the value removes it when dropped.
    {
        let mut l = lock(&vfs, "f");
        let (rewrite, _) = locked_plans(&l);
        ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
        vfs.fail_op(FaultOp::Remove, 0, io::ErrorKind::Other);
        assert_eq!(code(l.drop_rewrite()), "Io");
        assert_eq!(l.steps(), &[LockStep::RewriteWritten]);
        assert!(vfs.contents(&pending).is_some());
        let left = compact::pending_state(PendingAction::Discard, false);
        assert_eq!(left, PendingState::DeleteFailed);
    }
    assert!(vfs.contents(&pending).is_none());
    let b = ok(reopen(&vfs, "f"), "open");
    assert_eq!((b.meta().generation, state(&b, &objs)), (0, want.clone()), "never adopted");
    drop(b);
    // Both checks pass: the rewrite is finished under the same locks.
    let mut l = lock(&vfs, "f");
    let before = l.physical();
    let (rewrite, plan) = locked_plans(&l);
    let auth = signed(&plan);
    let expected = plan.expected().expect("expected");
    assert!(verify(Some(&auth), &expected, &with_maintainer).is_ok());
    ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
    assert!(verify(Some(&auth), &expected, &with_maintainer).is_ok());
    let rep = ok(l.finish_rewrite(), "finish");
    assert_eq!(rep.generation, 1);
    assert_eq!(
        l.steps(),
        &[
            LockStep::RewriteWritten,
            LockStep::RewriteRenamed,
            LockStep::RewriteDirSynced,
            LockStep::RewriteReopened
        ]
    );
    let after = l.physical();
    assert_eq!(l.rewrites(), &[(before, after)]);
    assert_eq!(after.identity.generation, 1);
    assert_eq!(after.identity.txn, before.identity.txn, "a compact keeps the transaction");
    assert_ne!(after.file_hash, before.file_hash);
    assert_eq!(after.file_hash, Hash(sha256(&vfs.contents(&path("f.vlog")).expect("file"))));
    assert_ne!(locked_state(&l, &objs), want, "the records nothing reaches are gone");
    drop(l);
    let b = ok(reopen(&vfs, "f"), "open");
    assert_eq!(b.meta().generation, 1);
    ok(b.verify(VerifyLevel::Full), "verify");
}

// ---------------------------------------------------------------- the swap

#[test]
fn a_rewrite_then_a_swap_under_one_lock_with_no_data_handle_at_the_renames() {
    let vfs = WinVfs::default();
    let mut objs = Vec::new();
    {
        let mut b = create(&vfs, "m");
        commit(&mut b, 1, &mut objs);
        commit(&mut b, 2, &mut objs);
    }
    let mut new_objs = objs.clone();
    let (want_new, expected) = {
        let mut r = create(&vfs, "m-new");
        commit(&mut r, 10, &mut new_objs);
        commit(&mut r, 11, &mut new_objs);
        compact_times(&mut r, 2);
        let s = state(&r, &new_objs);
        drop(r);
        (s, Hash(sha256(&vfs.inner.contents(&path("m-new.vlog")).expect("replacement"))))
    };
    let mut l = lock(&vfs, "m");
    let (rewrite, _) = locked_plans(&l);
    ok(l.rewrite(&rewrite, &TestWalker), "rewrite under the lock");
    let (before, after) = *l.rewrites().first().expect("one rewrite");
    assert_eq!((before.identity.generation, after.identity.generation), (0, 1));
    assert_eq!(after, l.physical());
    let old_state = locked_state(&l, &objs);
    let report = ok(l.swap("m-new", &expected, Some("m-backup")), "swap");
    assert_eq!(report.backup.as_deref(), Some("m-backup"));
    assert_eq!((report.replaced, report.active_hash), (after, expected));
    assert_eq!(
        l.steps(),
        &[
            LockStep::RewriteWritten,
            LockStep::RewriteRenamed,
            LockStep::RewriteDirSynced,
            LockStep::RewriteReopened,
            LockStep::Backup,
            LockStep::BackupSynced,
            LockStep::IndexRemoved,
            LockStep::Renamed,
            LockStep::DirSynced,
            LockStep::HashChecked,
        ]
    );
    assert_eq!(code(l.snapshot()), "Invalid", "the old view is closed");
    assert_eq!(code(l.swap("m-new", &expected, None)), "Invalid", "one swap per lock");
    assert_eq!(code(reopen(&vfs, "m")), "Busy", "the locks are held to the end");
    drop(l);
    let b = ok(reopen(&vfs, "m"), "open");
    assert_eq!(state(&b, &new_objs), want_new);
    assert_eq!(b.meta().generation, 2);
    drop(b);
    assert!(vfs.inner.contents(&path("m-new.vlog")).is_none());
    let bk = ok(reopen(&vfs, "m-backup"), "the backup opens on its own");
    assert_eq!(state(&bk, &objs), old_state, "the backup is the file the swap replaced");
    assert_eq!(bk.meta().generation, 1);
    drop(bk);
    // A backup name that holds another file takes the next free one.
    let expected2 = {
        let mut r = create(&vfs, "m-new2");
        commit(&mut r, 20, &mut Vec::new());
        compact_times(&mut r, 1);
        drop(r);
        Hash(sha256(&vfs.inner.contents(&path("m-new2.vlog")).expect("replacement")))
    };
    let mut l = lock(&vfs, "m");
    let report = ok(l.swap("m-new2", &expected2, Some("m-backup")), "second swap");
    assert_eq!(report.backup.as_deref(), Some("m-backup-2"));
    drop(l);
    assert_eq!(ok(reopen(&vfs, "m"), "open").meta().generation, 1);
    assert_eq!(state(&ok(reopen(&vfs, "m-backup-2"), "backup"), &new_objs), want_new);
}

#[test]
fn swap_refusals_change_nothing() {
    let vfs = MemVfs::new();
    let mut objs = Vec::new();
    {
        let mut b = create(&vfs, "r");
        commit(&mut b, 1, &mut objs);
    }
    let replacement = |name: &str, c: BackendConfig, compacts: usize| -> Hash {
        let mut r = ok(LogBackend::create(vfs.clone(), dir(), name, c), "create");
        commit(&mut r, 5, &mut Vec::new());
        compact_times(&mut r, compacts);
        drop(r);
        Hash(sha256(&vfs.contents(&path(&format!("{name}.vlog"))).expect("file")))
    };
    let good = replacement("r-new", cfg(), 1);
    let same_generation = replacement("r-same", cfg(), 0);
    let mut foreign_cfg = cfg();
    foreign_cfg.store_uuid = [8; 16];
    let foreign = replacement("r-other", foreign_cfg, 1);
    let files = || -> BTreeMap<PathBuf, Vec<u8>> {
        vfs.paths()
            .into_iter()
            .filter(|p| !p.to_string_lossy().ends_with(".open") && !p.to_string_lossy().ends_with(".lock"))
            .map(|p| {
                let c = vfs.contents(&p).unwrap_or_default();
                (p, c)
            })
            .collect()
    };
    let mut l = lock(&vfs, "r");
    let before = files();
    for (what, got) in [
        ("another hash", code(l.swap("r-new", &Hash([1; 32]), Some("r-bk")))),
        ("its own name", code(l.swap("r", &good, None))),
        ("backup named as the replacement", code(l.swap("r-new", &good, Some("r-new")))),
        ("not a plain name", code(l.swap("../r-new", &good, None))),
        ("the generation in force", code(l.swap("r-same", &same_generation, Some("r-bk")))),
        ("another store", code(l.swap("r-other", &foreign, Some("r-bk")))),
        ("no such replacement", code(l.swap("r-none", &good, None))),
    ] {
        let want = match what {
            "another hash" => "Stale",
            "no such replacement" => "Io",
            _ => "Invalid",
        };
        assert_eq!(got, want, "{what}");
        assert_eq!(files(), before, "{what}: nothing written");
    }
    let (rewrite, _) = locked_plans(&l);
    ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
    assert_eq!(code(l.swap("r-new", &good, Some("r-bk"))), "Invalid", "a prepared rewrite first");
    ok(l.drop_rewrite(), "drop");
    assert_eq!(files(), before);
    // The file in force changed behind the locks.
    {
        let f = vfs.open(&path("r.vlog"), OpenMode::ReadWrite).expect("main");
        let len = f.len().expect("len");
        f.write_at(b"x", len).expect("write");
    }
    assert_eq!(code(l.swap("r-new", &good, Some("r-bk"))), "Stale");
    assert!(vfs.contents(&path("r-bk.vlog")).is_none() && vfs.contents(&path("r-bk.vlog.tmp")).is_none());
    assert!(vfs.contents(&path("r-new.vlog")).is_some());
    assert_eq!(l.steps(), &[LockStep::RewriteWritten, LockStep::RewriteDropped]);
    drop(l);
    // A rename that fails leaves the old file in force and the view open.
    let mut l = lock(&vfs, "r");
    vfs.fail_op(FaultOp::Rename, 1, io::ErrorKind::PermissionDenied);
    assert_eq!(code(l.swap("r-new", &good, Some("r-bk"))), "Io");
    assert_eq!(l.steps(), &[LockStep::Backup, LockStep::BackupSynced, LockStep::IndexRemoved]);
    assert!(l.snapshot().is_ok(), "the old file is the view again");
    drop(l);
    assert_eq!(ok(reopen(&vfs, "r"), "open").meta().generation, 0);
}

#[cfg(all(unix, feature = "admin"))]
#[test]
fn lock_os_takes_the_engine_settings_on_disk() {
    use cretula::replay;
    use cretula::storage::log::lock_os;
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{StorePath, open_os};

    const UUID: [u8; 16] = [0x6a; 16];
    let d = std::env::temp_dir().join(format!("storage-swap-os-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("mkdir");
    drop(ok(LogBackend::create(OsVfs, &d, "s", replay::engine_config(UUID, Hash::ZERO)), "create"));
    let at = StorePath { dir: &d, name: "s", store_uuid: UUID, genesis: Hash::ZERO };
    {
        let mut l = ok(lock_os(&at), "lock");
        let bytes = std::fs::read(d.join("s.vlog")).expect("file");
        assert_eq!(l.physical().file_hash, Hash(sha256(&bytes)));
        assert!(matches!(open_os(&at), Err(OpenSnap::Busy)));
        let plan = {
            let s = ok(l.snapshot(), "snapshot");
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: l.physical().identity,
                base_head: s.head(),
                base_local: ok(s.local_hash(), "local"),
                keep: ok(reachable(&*s, &replay::WALKER), "reachable"),
            }
        };
        ok(l.rewrite(&plan, &replay::WALKER), "rewrite");
    }
    assert_eq!(open_os(&at).expect("snapshot").identity().generation, 1);
    let wrong = StorePath { store_uuid: [0x6b; 16], ..at };
    assert_eq!(code(lock_os(&wrong)), "Invalid");
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- crash matrices

/// A workload with its acknowledged states.
struct Run {
    vfs: CrashVfs,
    states: Vec<(Vec<Hash>, String)>,
    objs: Vec<Hash>,
}

impl Run {
    fn new() -> (Run, LogBackend<CrashVfs>) {
        let vfs = CrashVfs::new(dir());
        let b = create(&vfs, "db");
        let mut run = Run {
            vfs,
            states: Vec::new(),
            objs: Vec::new(),
        };
        run.ack(state(&b, &[]));
        (run, b)
    }

    fn ack(&mut self, s: String) {
        self.states.push((self.objs.clone(), s));
        self.vfs.mark("ack");
    }

    fn commit(&mut self, b: &mut LogBackend<CrashVfs>, n: u64) {
        commit(b, n, &mut self.objs);
        let s = state(&*b, &self.objs);
        self.ack(s);
    }
}

fn plans_for(cp: &CrashPoint, rng: &mut SplitMix64) -> Vec<CrashPlan> {
    let mut out = match cp.all_plans(ENUMERATE) {
        Some(all) if all.len() <= 96 => all,
        Some(all) => all.iter().step_by(all.len() / 96 + 1).cloned().chain([cp.keep_all(), cp.lose_all()]).collect(),
        None => vec![cp.keep_all(), cp.lose_all()],
    };
    for i in 0..6 {
        out.push(cp.random_plan(rng, if i % 2 == 0 { 512 } else { 4096 }));
    }
    out
}

fn acked_before(events: &[cretula::storage::vfs::Event], at: usize) -> usize {
    use cretula::storage::vfs::Event;
    events.iter().take(at).filter(|e| matches!(e, Event::Mark(m) if m == "ack")).count()
}

/// Opens the recovered store and judges it: the last acknowledged state
/// or the next one (complete, not acknowledged yet), `verify` passes, no
/// pending file survives, and, when `retry`, a new commit lands. Whether
/// it was the next state.
fn judge(states: &[(Vec<Hash>, String)], rv: &CrashVfs, acked: usize, retry: bool, ctx: &str) -> bool {
    let mut b = match reopen(rv, "db") {
        Ok(b) => b,
        Err(e) => panic!("{ctx}: open after a crash: {e}"),
    };
    let mut next = None;
    for (k, is_next) in [(acked.checked_sub(1), false), (Some(acked), true)] {
        if let Some((objs, want)) = k.and_then(|k| states.get(k))
            && state(&b, objs) == *want
        {
            next = Some(is_next);
            break;
        }
    }
    let Some(next) = next else {
        let (objs, want) = states.get(acked.saturating_sub(1)).expect("state");
        panic!("{ctx}: neither the acknowledged state nor the next\n got: {}\nwant: {want}", state(&b, objs));
    };
    if let Err(e) = b.verify(VerifyLevel::Merkle) {
        panic!("{ctx}: verify after recovery: {e}");
    }
    assert!(
        !rv.paths().iter().any(|p| p.to_string_lossy().ends_with(".rewrite-pending")),
        "{ctx}: a rewrite pending file survived the reopen"
    );
    if retry {
        let mut x = ok(b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)), "begin after recovery");
        ok(x.kv_put(Kv::Dict, b"after-crash", b"1"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit after recovery");
    }
    next
}

/// Every event boundary of a rewrite and a swap under one lock: the store
/// is the last acknowledged state or the next, never anything else; once
/// the rewrite or the swap returned, never the state before it; a backup
/// that is there opens as the file the swap replaced.
#[test]
fn every_boundary_of_a_locked_rewrite_and_swap() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 1);
    run.commit(&mut b, 2);
    drop(b);
    let mut all = run.objs.clone();
    let (rep_state, expected) = {
        let mut r = create(&run.vfs, "db-new");
        commit(&mut r, 10, &mut all);
        compact_times(&mut r, 2);
        let s = state(&r, &all);
        drop(r);
        (s, Hash(sha256(&run.vfs.contents(&path("db-new.vlog")).expect("replacement"))))
    };
    let start = run.vfs.boundaries();
    let compacted_objs = run.objs.clone();
    let compacted = {
        let mut l = lock(&run.vfs, "db");
        let (rewrite, _) = locked_plans(&l);
        ok(l.rewrite(&rewrite, &TestWalker), "rewrite");
        let s = locked_state(&l, &run.objs);
        run.ack(s.clone());
        ok(l.swap("db-new", &expected, Some("db-bk")), "swap");
        run.objs = all;
        run.ack(rep_state);
        s
    };
    let events = run.vfs.events();
    let mut rng = SplitMix64::new(0x5A1D);
    let (mut next, mut acked_seen, mut backups) = (0usize, 0usize, 0usize);
    for at in start..=run.vfs.boundaries() {
        let cp = run.vfs.crash_at(at);
        let acked = acked_before(&events, at);
        let plans = plans_for(&cp, &mut rng);
        let n = plans.len();
        for (i, plan) in plans.iter().enumerate() {
            let rv = cp.recover(plan).expect("recover");
            let has_backup = rv.contents(&path("db-bk.vlog")).is_some();
            let ctx = format!("boundary {at} plan {i}");
            if judge(&run.states, &rv, acked, i == 0 || i + 1 == n, &ctx) {
                next += 1;
            } else {
                acked_seen += 1;
            }
            if has_backup {
                let bk = ok(reopen(&rv, "db-bk"), "backup");
                assert_eq!(state(&bk, &compacted_objs), compacted, "{ctx}: the backup is the replaced file");
                backups += 1;
            }
        }
    }
    println!("locked rewrite and swap: boundaries {}, next {next}, acked {acked_seen}, backups {backups}", run.vfs.boundaries() - start);
    assert!(next > 0 && acked_seen > 0 && backups > 0);
}

/// Dropped rewrite under power loss: a rewrite that was written and synced, then
/// dropped (a final check refused, or the value was dropped), is never
/// adopted by a later open, whatever survived of it.
#[test]
fn a_dropped_rewrite_is_never_adopted_after_a_crash() {
    let (mut run, mut b) = Run::new();
    run.commit(&mut b, 1);
    run.commit(&mut b, 2);
    run.commit(&mut b, 3);
    drop(b);
    let start = run.vfs.boundaries();
    {
        let mut l = lock(&run.vfs, "db");
        let (rewrite, _) = locked_plans(&l);
        ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
        ok(l.drop_rewrite(), "drop");
    }
    {
        let mut l = lock(&run.vfs, "db");
        let (rewrite, _) = locked_plans(&l);
        ok(l.prepare_rewrite(&rewrite, &TestWalker), "prepare");
    }
    let events = run.vfs.events();
    let mut rng = SplitMix64::new(0x0D1);
    let mut complete_pending = 0usize;
    for at in start..=run.vfs.boundaries() {
        let cp = run.vfs.crash_at(at);
        let acked = acked_before(&events, at);
        assert_eq!(acked, run.states.len(), "nothing after the last commit is acknowledged");
        let plans = plans_for(&cp, &mut rng);
        let n = plans.len();
        for (i, plan) in plans.iter().enumerate() {
            let rv = cp.recover(plan).expect("recover");
            if let Some(bytes) = rv.contents(&path("db.rewrite-pending"))
                && bytes.len() > 8192
            {
                complete_pending += 1;
            }
            let next = judge(&run.states, &rv, acked, i == 0 || i + 1 == n, &format!("boundary {at} plan {i}"));
            assert!(!next);
        }
    }
    println!("dropped rewrite: boundaries {}, recoveries with a pending file {complete_pending}", run.vfs.boundaries() - start);
    assert!(complete_pending > 0, "some crash left the written rewrite on disk");
}
