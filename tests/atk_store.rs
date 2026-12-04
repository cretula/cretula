// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The store attack round (0.2): what someone who can write a store's
//! directory, or its `.vidx`, could do with a removed lock file, a named
//! pipe at a store file's name, or a forged index, and what the engine does
//! now. The directory rule itself is `perms_8` in `tests/stage0_perms.rs`;
//! the reservation a forged object length made is in
//! `tests/decode_reserve.rs`. Unix only: the attacks are Unix file
//! operations.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use cretula::Hash;
use cretula::crc32c::{crc32c, crc32c_append};
use cretula::storage::log::{LockedStore, LogBackend, open_snapshot};
use cretula::storage::vfs::OsVfs;
use cretula::storage::{
    Backend, BackendConfig, BackendRead, Durability, Head, IndexFileState, Kv, LocalChange, ObjKind, ObjectWalker, ReadStore, Repr,
    RewritePlan, RewritePurpose, ScanStep, SpaceBudget, StepId, StepRecord, StoreIdentity, VerifyLevel, WriteClass,
    reachable,
};

/// How long a step may take before the test calls it stuck.
const STUCK: Duration = Duration::from_secs(10);

fn cfg() -> BackendConfig {
    BackendConfig::new([7; 16], Hash([9; 32]))
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("atk-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("dir");
        Dir(d)
    }

    fn file(&self, ext: &str) -> PathBuf {
        self.0.join(format!("s.{ext}"))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn head(commit: Hash, time_ms: i64) -> Head {
    Head { txn: 0, commit, db_root: Hash([time_ms as u8; 32]), time_ms }
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 20)
}

fn commit_n(b: &mut dyn Backend, i: u64) {
    let mut x = b.begin(WriteClass::Normal, budget()).expect("begin");
    x.put_object(ObjKind::RECORD, format!("record {i}").as_bytes()).expect("put");
    let c = x.put_object(ObjKind::COMMIT, format!("commit {i}").as_bytes()).expect("put");
    x.kv_put(Kv::Dict, &i.to_be_bytes(), format!("value {i}").as_bytes()).expect("kv");
    x.set_local(LocalChange::SetRef { name: "main".into(), target: c }).expect("ref");
    let t = x.head().time_ms + 1;
    x.commit(head(c, t), Durability::Full).expect("commit");
}

fn has_object(dir: &Path, h: &Hash) -> bool {
    let b = LogBackend::open(OsVfs, dir, "s", cfg()).expect("reopen");
    let s = b.snapshot().expect("snapshot");
    matches!(s.object(h), Ok(Some(_)))
}

fn mkfifo(p: &Path) {
    let st = std::process::Command::new("mkfifo").arg(p).status().expect("mkfifo");
    assert!(st.success(), "mkfifo {}", p.display());
}

/// Recomputes the CRC of a `.vidx` base and the chain of its records.
fn recrc_vidx(v: &mut [u8]) {
    let bl = u64::from_le_bytes(v[36..44].try_into().expect("base length")) as usize;
    let c = crc32c(&v[..bl - 4]);
    v[bl - 4..bl].copy_from_slice(&c.to_le_bytes());
    let mut prev = c;
    let mut pos = bl;
    while pos + 4 <= v.len() {
        let len = u32::from_le_bytes(v[pos..pos + 4].try_into().expect("record length")) as usize;
        if pos + len + 8 > v.len() {
            break;
        }
        let c = crc32c_append(prev, &v[pos..pos + 4 + len]);
        v[pos + 4 + len..pos + 8 + len].copy_from_slice(&c.to_le_bytes());
        prev = c;
        pos += len + 8;
    }
}

struct NoChildren;

impl ObjectWalker for NoChildren {
    fn children(&self, _k: ObjKind, _r: Repr, _b: &[u8]) -> cretula::Result<Vec<Hash>> {
        Ok(Vec::new())
    }
}

/// F1 (A1): `<name>.lock` removed by someone who may only write the
/// directory while a writer holds a transaction. A second handle then takes
/// a lock of its own on the new file; the first handle's commit is refused
/// before it writes, and every commit acknowledged is there after a reopen.
#[test]
fn f1_a_removed_writer_lock_loses_no_acknowledged_commit() {
    let d = Dir::new("f1");
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    commit_n(&mut a, 0);
    {
        // Control: while A holds its transaction a second writer is refused.
        let _xa = a.begin(WriteClass::Normal, budget()).expect("A begin");
        let mut b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("B open");
        assert!(b.begin(WriteClass::Normal, budget()).is_err(), "a second writer is refused");
    }
    let mut xa = a.begin(WriteClass::Normal, budget()).expect("A begin");
    let ra = xa.put_object(ObjKind::RECORD, b"A: the acknowledged payment").expect("put");
    let ca = xa.put_object(ObjKind::COMMIT, b"commit A").expect("put");
    xa.set_local(LocalChange::SetRef { name: "main".into(), target: ca }).expect("ref");

    std::fs::remove_file(d.file("lock")).expect("remove the lock file");

    let mut b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("B open");
    let mut xb = b.begin(WriteClass::Normal, budget()).expect("B begins on its own new lock file");
    let rb = xb.put_object(ObjKind::RECORD, b"B: another writer").expect("put");
    let cb = xb.put_object(ObjKind::COMMIT, b"commit B").expect("put");
    xb.set_local(LocalChange::SetRef { name: "main".into(), target: cb }).expect("ref");

    let t = xa.head().time_ms + 1;
    let a_receipt = xa.commit(head(ca, t), Durability::Full);
    let t = xb.head().time_ms + 1;
    let b_receipt = xb.commit(head(cb, t), Durability::Full);
    let a_err = a_receipt.as_ref().err().map(ToString::to_string);
    assert!(b_receipt.is_ok(), "B holds the lock file at the name: {:?}", b_receipt.err());
    // A's lock is on a file no longer at the name: nothing more from it.
    assert!(a.begin(WriteClass::Normal, budget()).is_err(), "A refuses a new transaction too");
    drop((a, b));
    let a_there = has_object(&d.0, &ra);
    assert!(has_object(&d.0, &rb), "B's acknowledged commit is there");
    assert!(a_receipt.is_err() || a_there, "an acknowledged commit was lost");
    assert!(!a_there, "A's commit was refused, not written");
    assert!(a_err.as_deref().is_some_and(|e| e.contains("lock file")), "{a_err:?}");
}

/// F1 (A1b): the same with both lock files removed and a compaction
/// taking them while a writer holds a transaction. The compaction runs on
/// its own new lock files; the writer's commit then lands in no file: it
/// is refused before it writes.
#[test]
fn f1b_a_compaction_under_removed_locks_takes_no_acknowledged_commit() {
    let d = Dir::new("f1b");
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    commit_n(&mut a, 0);
    commit_n(&mut a, 1);
    let plan = {
        let s = a.snapshot().expect("snap");
        let m = a.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &NoChildren).expect("reachable"),
        }
    };
    let mut xa = a.begin(WriteClass::Normal, budget()).expect("A begin");
    let ra = xa.put_object(ObjKind::RECORD, b"A: acknowledged while compaction runs").expect("put");
    let ca = xa.put_object(ObjKind::COMMIT, b"commit A").expect("put");
    xa.set_local(LocalChange::SetRef { name: "main".into(), target: ca }).expect("ref");

    assert!(LockedStore::lock(OsVfs, &d.0, "s", cfg()).is_err(), "control: the compaction lock is refused");
    std::fs::remove_file(d.file("lock")).expect("remove the lock file");
    std::fs::remove_file(d.file("open")).expect("remove the open lock file");
    let mut locked = LockedStore::lock(OsVfs, &d.0, "s", cfg()).expect("the compaction locks new files");
    let rewritten = locked.rewrite(&plan, &NoChildren);
    drop(locked);

    let t = xa.head().time_ms + 1;
    let a_receipt = xa.commit(head(ca, t), Durability::Full);
    drop(a);
    let there = has_object(&d.0, &ra);
    assert!(rewritten.is_ok(), "the compaction ran: {:?}", rewritten.err());
    assert!(a_receipt.is_err() || there, "an acknowledged commit was lost");
    assert!(a_receipt.is_err(), "A's commit is refused: its log was replaced");
}

/// F1, the log alone: both lock files stay, and another file is renamed
/// over `<name>.vlog` while a writer holds a transaction (someone who can
/// write the directory, or a copy put back). The commit would land in the
/// file no longer at the name; it is refused before it writes, and the file
/// at the name is the one put there.
#[test]
fn f1c_a_log_replaced_under_a_transaction_takes_no_acknowledged_commit() {
    let d = Dir::new("f1c");
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    commit_n(&mut a, 0);
    let mut xa = a.begin(WriteClass::Normal, budget()).expect("A begin");
    let ra = xa.put_object(ObjKind::RECORD, b"A: acknowledged into a replaced file").expect("put");
    let ca = xa.put_object(ObjKind::COMMIT, b"commit A").expect("put");
    xa.set_local(LocalChange::SetRef { name: "main".into(), target: ca }).expect("ref");

    let copy = d.0.join("put-back.vlog");
    std::fs::copy(d.file("vlog"), &copy).expect("copy the log");
    std::fs::rename(&copy, d.file("vlog")).expect("rename it over the log");

    let t = xa.head().time_ms + 1;
    let a_receipt = xa.commit(head(ca, t), Durability::Full);
    let a_err = a_receipt.as_ref().err().map(ToString::to_string);
    drop(a);
    let there = has_object(&d.0, &ra);
    assert!(a_receipt.is_err() || there, "an acknowledged commit was lost");
    assert!(a_err.as_deref().is_some_and(|e| e.contains("store file was replaced")), "{a_err:?}");
}

/// F4: a `.vidx` base whose head or transaction was changed (CRC
/// recomputed). The open compares only the newest commit log records with
/// the log's commit frame itself; the head and the transaction are kept
/// only at a slot that has them (`logfmt::choose`), so neither change is
/// served.
#[test]
fn f4_a_forged_head_or_transaction_in_the_index_is_not_served() {
    // `IX_HEAD`, then the transaction (8), the committed length (8), the
    // head frame (8), the commit CRC (4), then the head: commit (32),
    // database root (32), time (8).
    const TXN_AT: usize = 44;
    const DB_ROOT_AT: usize = 44 + 8 + 8 + 8 + 4 + 32;
    let d = Dir::new("f4c");
    base_only(&d);
    let honest = {
        let b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
        let s = b.snapshot().expect("snapshot");
        (s.head(), commit_log(&b))
    };
    let p = d.file("vidx");
    let clean = std::fs::read(&p).expect("index");
    for (what, at) in [("database root", DB_ROOT_AT), ("transaction", TXN_AT)] {
        let mut v = clean.clone();
        v[at] ^= 1;
        recrc_vidx(&mut v);
        std::fs::write(&p, &v).expect("write the forged index");
        let b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
        let head = b.snapshot().expect("snapshot").head();
        assert_eq!((head, commit_log(&b)), honest, "a forged {what} was served");
        let report = b.verify(VerifyLevel::Full).expect("the open index is the log's");
        assert_eq!(report.index_file, Some(IndexFileState::Damaged), "{what}");
    }
}

/// F3 (A4): a named pipe put at `<name>.rewrite-pending` after the writer
/// opened the store. `begin` looks at that name under the writer lock; it
/// returns with an error instead of waiting on the pipe, and lets the lock
/// go.
#[test]
fn f3_a_named_pipe_at_the_pending_name_holds_no_writer() {
    let d = Dir::new("f3a");
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    commit_n(&mut a, 0);
    mkfifo(&d.file("rewrite-pending"));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = a.begin(WriteClass::Normal, budget()).map(|_| ()).map_err(|e| e.to_string());
        let _ = tx.send(r);
        drop(a);
    });
    let got = rx.recv_timeout(STUCK);
    assert!(got.is_ok(), "begin did not return within {STUCK:?}");
    let err = got.ok().and_then(Result::err).unwrap_or_default();
    assert!(err.contains("not a regular file"), "begin refuses the pipe: {err}");
    std::fs::remove_file(d.file("rewrite-pending")).expect("remove the pipe");
    let mut b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("reopen");
    commit_n(&mut b, 1);
}

/// F3 (A5): `.vidx` replaced by a named pipe. A read-only open does not
/// wait on it: it replays the log and serves the same contents.
#[test]
fn f3_a_named_pipe_at_the_index_holds_no_read_only_open() {
    let d = Dir::new("f3b");
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    commit_n(&mut a, 0);
    drop(a);
    std::fs::remove_file(d.file("vidx")).expect("remove the index");
    mkfifo(&d.file("vidx"));
    let (tx, rx) = mpsc::channel();
    let dir = d.0.clone();
    std::thread::spawn(move || {
        let r = open_snapshot(OsVfs, &dir, "s", cfg()).map_err(|e| format!("{e:?}")).and_then(|s| {
            s.kv_get(Kv::Dict, &0u64.to_be_bytes()).map_err(|e| e.to_string())
        });
        let _ = tx.send(r);
    });
    let got = rx.recv_timeout(STUCK);
    assert!(got.is_ok(), "open_snapshot did not return within {STUCK:?}");
    assert_eq!(got.ok().and_then(Result::ok).flatten().as_deref(), Some(b"value 0".as_slice()), "served from the log");
    assert!(LogBackend::open(OsVfs, &d.0, "s", cfg()).is_err(), "a writable open refuses the pipe");
    std::fs::remove_file(d.file("vidx")).expect("remove the pipe");
}

/// The commit log as an open serves it.
fn commit_log(b: &LogBackend<OsVfs>) -> Vec<StepRecord> {
    let s = b.snapshot().expect("snapshot");
    let mut out = Vec::new();
    s.log_scan(StepId::default(), &mut |r| {
        out.push(*r);
        ScanStep::Continue
    })
    .expect("log");
    out
}

/// A `.vidx` that is one base at the newest commit: the index is removed,
/// so the next commit writes a new base.
fn base_only(d: &Dir) {
    let mut a = LogBackend::create(OsVfs, &d.0, "s", cfg()).expect("create");
    for i in 0..3 {
        commit_n(&mut a, i);
    }
    drop(a);
    std::fs::remove_file(d.file("vidx")).expect("remove the index");
    let mut a = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
    commit_n(&mut a, 3);
}

/// F4: a `.vidx` whose newest commit log record was changed (CRC
/// recomputed; it takes no key). An open compares that record with the
/// log's newest commit frame, does not use the index, and serves the log's
/// record.
#[test]
fn f4_a_forged_newest_commit_record_in_the_index_is_not_served() {
    let d = Dir::new("f4a");
    base_only(&d);
    let honest = commit_log(&LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open"));
    let p = d.file("vidx");
    let mut v = std::fs::read(&p).expect("index");
    let base = u64::from_le_bytes(v[36..44].try_into().expect("base length")) as usize;
    assert_eq!(base, v.len(), "one base, no records");
    // The last field of the base before its CRC: the newest record's digest.
    v[base - 5] ^= 1;
    recrc_vidx(&mut v);
    std::fs::write(&p, &v).expect("write the forged index");
    let b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
    assert_eq!(commit_log(&b), honest, "the forged record was served");
    let report = b.verify(VerifyLevel::Full).expect("the open index is the log's");
    assert_eq!(report.index_file, Some(IndexFileState::Damaged), "and the index file is reported");
}

/// F4, not closed (`docs/security/FACTS.md`): the key-value tables of a
/// `.vidx` base are taken as written; only a full verify compares them with
/// the log, and removing `.vidx` serves the log's again.
#[test]
fn f4_forged_index_tables_are_served_until_a_full_verify() {
    let d = Dir::new("f4b");
    base_only(&d);
    let p = d.file("vidx");
    let mut v = std::fs::read(&p).expect("index");
    let needle = b"value 1";
    let at = v.windows(needle.len()).position(|w| w == needle).expect("value 1 in the index");
    v[at..at + needle.len()].copy_from_slice(b"FORGED!");
    recrc_vidx(&mut v);
    std::fs::write(&p, &v).expect("write the forged index");
    let b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
    let got = b.snapshot().expect("snapshot").kv_get(Kv::Dict, &1u64.to_be_bytes()).expect("get");
    assert_eq!(got.as_deref(), Some(b"FORGED!".as_slice()), "the residual FACTS.md states");
    let verdict = b.verify(VerifyLevel::Full).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(verdict.contains("open index differs from the log"), "a full verify finds it: {verdict}");
    drop(b);
    std::fs::remove_file(&p).expect("remove the index");
    let b = LogBackend::open(OsVfs, &d.0, "s", cfg()).expect("open");
    let got = b.snapshot().expect("snapshot").kv_get(Kv::Dict, &1u64.to_be_bytes()).expect("get");
    assert_eq!(got.as_deref(), Some(b"value 1".as_slice()));
}
