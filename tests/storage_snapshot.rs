// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `storage::open_snapshot`: a read-only view of an append-log store that
//! holds only the shared open lock, changes no file (a missing
//! `<name>.open` may be created), and stays fixed while writers go on.

#![cfg(feature = "store")]

mod storage_suite;

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use cretula::storage::vfs::{FaultOp, MemVfs, OpenMode, Vfs, VfsFile};
use cretula::Error;
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendRead, Durability, Hash, Head, LocalChange, LogBackend, ObjKind, OpenSnap,
    RewritePlan, RewritePurpose, SpaceBudget, SpaceLimits, StoreIdentity, WriteClass, open_snapshot, reachable,
};
use storage_suite::{TestWalker, config};

fn dir() -> &'static Path {
    Path::new("/snap")
}

fn cfg() -> BackendConfig {
    config(SpaceLimits::default())
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(64 << 20)
}

fn files(vfs: &MemVfs) -> BTreeMap<PathBuf, Vec<u8>> {
    vfs.paths().into_iter().map(|p| (p.clone(), vfs.contents(&p).unwrap_or_default())).collect()
}

/// Commits one transaction with a commit object `tag` at `time`.
fn commit(b: &mut LogBackend<MemVfs>, tag: &[u8], time: i64) -> Hash {
    let mut x = b.begin(WriteClass::Normal, budget()).expect("begin");
    let c = x.put_object(ObjKind::COMMIT, tag).expect("put");
    x.put_object(ObjKind::RECORD, &[tag, b"-rec"].concat()).expect("put record");
    x.set_local(LocalChange::SetRef { name: "main".into(), target: c }).expect("ref");
    x.commit(Head { txn: 0, commit: c, db_root: Hash::ZERO, time_ms: time }, Durability::Full).expect("commit");
    c
}

fn store(name: &str) -> (MemVfs, LogBackend<MemVfs>) {
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs.clone(), dir(), name, cfg()).expect("create");
    commit(&mut b, b"c1", 1);
    (vfs, b)
}

fn kind(r: Result<impl Sized, OpenSnap>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(OpenSnap::NeedsRecovery) => "NeedsRecovery",
        Err(OpenSnap::Busy) => "Busy",
        Err(OpenSnap::InvalidId) => "InvalidId",
        Err(OpenSnap::Invalid(_)) => "Invalid",
        Err(OpenSnap::Corrupt(_)) => "Corrupt",
        Err(OpenSnap::Io(_)) => "Io",
    }
}

fn compact_plan(b: &LogBackend<MemVfs>) -> RewritePlan {
    let s = b.snapshot().expect("snapshot");
    let m = b.meta();
    RewritePlan {
        purpose: RewritePurpose::Compact,
        base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
        base_head: s.head(),
        base_local: s.local_hash().expect("local"),
        keep: reachable(&*s, &TestWalker).expect("reachable"),
    }
}

#[test]
fn reading_changes_no_file_and_takes_no_writer_lock() {
    let (vfs, mut b) = store("s");
    let before = files(&vfs);
    let snap = open_snapshot(vfs.clone(), dir(), "s", cfg()).expect("snapshot");
    let head = snap.head();
    assert_eq!(head.txn, 1);
    assert_eq!(snap.identity().store_uuid, [7; 16]);
    assert_eq!(snap.genesis(), cfg().genesis_anchor);
    assert_eq!(snap.local().refs.get("main"), Some(&head.commit));
    // A writer goes on while the snapshot is held: the snapshot never took
    // `<name>.lock`.
    let c2 = commit(&mut b, b"c2", 2);
    assert_eq!(snap.head(), head, "the view does not move with later commits");
    assert!(snap.object(&c2).expect("read").is_none(), "a later object is not in the view");
    drop(snap);
    let after_commit = files(&vfs);
    let fresh = open_snapshot(vfs.clone(), dir(), "s", cfg()).expect("snapshot");
    assert_eq!(fresh.head().commit, c2);
    drop(fresh);
    assert_eq!(files(&vfs), after_commit, "opening and dropping a snapshot wrote nothing");
    assert_ne!(before, after_commit);
}

#[test]
fn a_snapshot_holds_off_rewrites_until_dropped() {
    let (vfs, mut b) = store("r");
    let snap = open_snapshot(vfs.clone(), dir(), "r", cfg()).expect("snapshot");
    match b.maintain() {
        Err(e) => assert_eq!(e.code(), "Busy", "maintenance needs the exclusive open lock"),
        Ok(_) => panic!("maintenance started while a snapshot is open"),
    }
    let gen0 = b.meta().generation;
    drop(snap);
    let plan = compact_plan(&b);
    {
        let mut m = b.maintain().expect("maintain after the snapshot is gone");
        m.rewrite(&plan, &TestWalker).expect("rewrite");
    }
    assert_eq!(b.meta().generation, gen0 + 1);
    // And the other way round: a running maintenance session makes the
    // snapshot Busy, and leaves no lock behind.
    let before = files(&vfs);
    {
        let _m = b.maintain().expect("maintain");
        assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "r", cfg())), "Busy");
    }
    assert_eq!(files(&vfs), before);
    assert_eq!(kind(open_snapshot(vfs, dir(), "r", cfg())), "ok");
}

#[test]
fn a_pending_rewrite_is_left_for_a_writer() {
    // A complete pending file: the rename of a compaction fails.
    let (vfs, mut b) = store("p");
    commit(&mut b, b"c2", 2);
    let plan = compact_plan(&b);
    vfs.fail_op(FaultOp::Rename, 0, std::io::ErrorKind::Other);
    {
        let mut m = b.maintain().expect("maintain");
        assert!(m.rewrite(&plan, &TestWalker).is_err(), "the injected rename failure");
    }
    let pending = dir().join("p.rewrite-pending");
    assert!(vfs.contents(&pending).is_some(), "a valid pending file is left");
    drop(b);
    let before = files(&vfs);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "p", cfg())), "NeedsRecovery");
    assert_eq!(files(&vfs), before, "valid pending: nothing renamed, removed, or written");
    // A writer still resolves it afterwards: the snapshot left no lock. A
    // compact's rewrite is removed, never renamed.
    let w = LogBackend::open(vfs.clone(), dir(), "p", cfg()).expect("writer open");
    assert!(vfs.contents(&pending).is_none(), "the writer resolved it");
    assert_eq!(w.meta().generation, 0);
    drop(w);
    // A damaged pending file is left alone too.
    vfs.open(&pending, OpenMode::CreateNew).expect("new").write_at(b"not a store", 0).expect("write");
    let before = files(&vfs);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "p", cfg())), "NeedsRecovery");
    assert_eq!(files(&vfs), before, "invalid pending: not removed");
}

#[test]
fn identity_damage_and_missing_files() {
    let (vfs, b) = store("d");
    drop(b);
    let mut other = cfg();
    other.store_uuid = [8; 16];
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "d", other)), "InvalidId");
    let mut other = cfg();
    other.genesis_anchor = Hash([1; 32]);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "d", other)), "InvalidId");
    // No store: nothing is created, not even the lock file.
    let before = files(&vfs);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "none", cfg())), "Io");
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "../d", cfg())), "Invalid");
    assert_eq!(files(&vfs), before);
    // A missing `<name>.open` is the one file it may create.
    let open = dir().join("d.open");
    vfs.remove(&open).expect("remove open");
    let before = files(&vfs);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "d", cfg())), "ok");
    let after = files(&vfs);
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(after.get(&open), Some(&Vec::new()));
    // A damaged main file is Corrupt with the right id, never InvalidId.
    let vlog = dir().join("d.vlog");
    let len = vfs.contents(&vlog).expect("vlog").len();
    vfs.remove(&dir().join("d.vidx")).ok();
    let f = vfs.open(&vlog, OpenMode::ReadWrite).expect("open vlog");
    f.write_at(&vec![0xa5; len / 2], 0).expect("damage");
    drop(f);
    let before = files(&vfs);
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "d", cfg())), "Corrupt");
    assert_eq!(files(&vfs), before);
}

#[test]
fn the_snapshot_backend_is_read_only() {
    let (vfs, b) = store("ro");
    let mut snap = open_snapshot(vfs, dir(), "ro", cfg()).expect("snapshot");
    let head = snap.head();
    assert_eq!(snap.begin(WriteClass::Normal, budget()).err().map(|e| e.code()), Some("Invalid"));
    assert_eq!(snap.maintain().err().map(|e| e.code()), Some("Invalid"));
    assert_eq!(snap.snapshot().expect("view").head(), head);
    assert_eq!(snap.meta().store_uuid, b.meta().store_uuid);
    let space = snap.space().expect("space");
    assert_eq!(space.file_bytes, b.space().expect("space").file_bytes);
}

/// The next file sync and the next directory sync are still armed.
fn syncs_still_armed(vfs: &MemVfs, vlog: &Path) {
    let file = vfs.open(vlog, OpenMode::ReadWrite).expect("vlog");
    assert!(file.sync().is_err(), "a snapshot synced the file");
    drop(file);
    assert!(vfs.sync_dir(dir()).is_err(), "a snapshot synced the directory");
}

/// A normal writer keeps committing while a snapshot is held. A slot whose
/// final sync failed is visible to a snapshot opened afterwards, and that
/// snapshot does not sync it or report the commit as durable. The shared
/// `.open` lock stays until the snapshot is dropped; `.lock` is not held.
#[test]
fn a_snapshot_reads_a_visible_slot_without_taking_the_writer_lock() {
    let (vfs, mut b) = store("vis");
    let vlog = dir().join("vis.vlog");
    vfs.fail_op(FaultOp::Sync, 0, ErrorKind::Other);
    vfs.fail_op(FaultOp::SyncDir, 0, ErrorKind::Other);
    let snap = open_snapshot(vfs.clone(), dir(), "vis", cfg()).expect("snapshot");
    assert_eq!(snap.head().txn, 1);
    syncs_still_armed(&vfs, &vlog);
    let open_file = vfs.open(&dir().join("vis.open"), OpenMode::ReadWrite).expect("open");
    assert!(!open_file.try_lock().expect("try"), "the shared .open lock was released early");
    let lock_file = vfs.open(&dir().join("vis.lock"), OpenMode::ReadWrite).expect("lock");
    assert!(lock_file.try_lock().expect("try"), "a snapshot holds .lock and blocks a writer");
    lock_file.unlock().expect("unlock");
    drop(lock_file);

    let c2 = commit(&mut b, b"c2", 2);
    assert_eq!(snap.head().txn, 1, "the view stays where it was opened");
    assert!(snap.object(&c2).expect("read").is_none());

    // One successful sync of the frames, then the slot sync fails. The slot
    // bytes are already written. `Ok` would mean the commit is durable.
    vfs.fail_op(FaultOp::Sync, 1, ErrorKind::Other);
    let (res, c3) = {
        let mut x = b.begin(WriteClass::Normal, budget()).expect("begin");
        let c = x.put_object(ObjKind::COMMIT, b"visible").expect("put");
        x.put_object(ObjKind::RECORD, b"visible-rec").expect("put record");
        x.set_local(LocalChange::SetRef { name: "main".into(), target: c }).expect("ref");
        (x.commit(Head { txn: 0, commit: c, db_root: Hash::ZERO, time_ms: 3 }, Durability::Full), c)
    };
    let id = match res {
        Err(Error::CommitUncertain { id }) => id,
        other => panic!("a failed final sync is not a durable receipt: {other:?}"),
    };
    assert_eq!((id.txn, id.head_commit), (3, c3));
    vfs.fail_op(FaultOp::Sync, 0, ErrorKind::Other);
    vfs.fail_op(FaultOp::SyncDir, 0, ErrorKind::Other);
    let seen = open_snapshot(vfs.clone(), dir(), "vis", cfg()).expect("snapshot of the visible slot");
    assert_eq!(seen.head().txn, 3);
    assert_eq!(seen.head().commit, c3);
    assert!(seen.object(&c3).expect("read").is_some(), "a written slot is visible before its sync returns");
    assert_eq!(snap.head().txn, 1);
    let file = vfs.open(&vlog, OpenMode::ReadWrite).expect("vlog");
    assert!(file.sync().is_err(), "reading the slot synced it");
    drop(file);
    assert!(vfs.sync_dir(dir()).is_err(), "reading the slot synced the directory");

    let c4 = commit(&mut b, b"c4", 4);
    assert_eq!(seen.head().txn, 3, "the later view does not follow the next commit");
    assert!(seen.object(&c4).expect("read").is_none());
    match b.maintain() {
        Err(e) => assert_eq!(e.code(), "Busy", "a live snapshot holds .open against a rewrite"),
        Ok(_) => panic!("a rewrite started while a snapshot is open"),
    }
    let gen0 = b.meta().generation;
    drop(seen);
    drop(snap);
    drop(open_file);
    let plan = compact_plan(&b);
    {
        let mut m = b.maintain().expect("maintain after the snapshots are gone");
        m.rewrite(&plan, &TestWalker).expect("rewrite");
    }
    assert_eq!(b.meta().generation, gen0 + 1);
}

/// A bad store name, or a store that is not there, creates neither `.open`
/// nor `.lock`. Dropping the writer and removing `.lock` still leaves that
/// name absent: a snapshot does not open the store the way a writer does.
#[test]
fn a_bad_name_or_a_missing_store_leaves_no_lock_file() {
    let (vfs, b) = store("nm");
    drop(b);
    let before = files(&vfs);
    let long = "n".repeat(201);
    let bad = ["", ".nm", "a/b", "a\\b", "a:b", "a\0b", "..", "../nm", long.as_str()];
    for name in bad {
        assert_eq!(kind(open_snapshot(vfs.clone(), dir(), name, cfg())), "Invalid", "{name:?}");
        assert_eq!(files(&vfs), before, "{name:?}");
    }
    assert_eq!(kind(open_snapshot(vfs.clone(), dir(), "missing", cfg())), "Io");
    assert!(vfs.contents(&dir().join("missing.open")).is_none());
    assert!(vfs.contents(&dir().join("missing.lock")).is_none());
    assert_eq!(files(&vfs), before);

    let lock_path = dir().join("nm.lock");
    vfs.remove(&lock_path).expect("unlink lock");
    let vlog = dir().join("nm.vlog");
    vfs.fail_op(FaultOp::Sync, 0, ErrorKind::Other);
    vfs.fail_op(FaultOp::SyncDir, 0, ErrorKind::Other);
    let snap = open_snapshot(vfs.clone(), dir(), "nm", cfg()).expect("snapshot");
    assert!(vfs.contents(&lock_path).is_none(), "a snapshot must not create .lock");
    assert_eq!(snap.head().txn, 1);
    syncs_still_armed(&vfs, &vlog);
    drop(snap);
}
