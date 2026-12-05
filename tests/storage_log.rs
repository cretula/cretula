// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The shared storage suite run against the append-log backend, plus the
//! backend's own checks: `.vidx` lost, behind, damaged, or from an abandoned
//! branch; receipts and uncertain commits; stale handles stopped by the
//! generation check; space limits; verify levels; corruption layers;
//! concurrent readers; Windows rename errors; `sync_all` latency.

#![cfg(feature = "store")]

mod storage_suite;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use cretula::crc32c::crc32c;
use cretula::rand::SplitMix64;
use cretula::storage::log::open_snapshot;
use cretula::storage::mem::MemStore;
use cretula::storage::vfs::{FaultOp, MemFile, MemVfs, OpenMode, OsVfs, Vfs, VfsFile};
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendRead, ChangeSize, DerivedState, DigestHasher, Durability, Error, Hash,
    Head, IndexFileState, KeyRange, Kv, LocalChange, LogBackend, ObjKind, ObjectHasher, OpenSnap, Result,
    RewritePlan, RewritePurpose, ScanStep, SpaceBudget, SpaceLimits, StepId, StoreIdentity, VerifyLevel,
    WriteClass, commit_landed, reachable,
};

use storage_suite::{Fixture, TestWalker, config};

const DIR: &str = "/db";

fn dir() -> &'static Path {
    Path::new(DIR)
}

// ---------------------------------------------------------------- fixtures

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || hay.windows(needle.len()).any(|w| w == needle)
}

#[derive(Default)]
struct MemLog {
    vfs: MemVfs,
    stores: Vec<(String, BackendConfig)>,
}

impl Fixture for MemLog {
    fn create(&mut self, cfg: BackendConfig) -> usize {
        let name = format!("s{}", self.stores.len());
        LogBackend::create(self.vfs.clone(), dir(), &name, cfg.clone()).expect("create");
        self.stores.push((name, cfg));
        self.stores.len() - 1
    }

    fn open(&mut self, store: usize) -> Result<Box<dyn Backend>> {
        let (name, cfg) = &self.stores[store];
        Ok(Box::new(LogBackend::open(self.vfs.clone(), dir(), name, cfg.clone())?))
    }

    fn raw_contains(&mut self, store: usize, needle: &[u8]) -> bool {
        let prefix = format!("{}.", self.stores[store].0);
        self.vfs
            .paths()
            .iter()
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&prefix)))
            .filter_map(|p| self.vfs.contents(p))
            .any(|c| contains(&c, needle))
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let d = std::env::temp_dir().join(format!("cretula-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

struct OsLog {
    dir: PathBuf,
    stores: Vec<(String, BackendConfig)>,
}

impl OsLog {
    fn new(tag: &str) -> Self {
        Self {
            dir: temp_dir(tag),
            stores: Vec::new(),
        }
    }
}

impl Drop for OsLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture for OsLog {
    fn create(&mut self, cfg: BackendConfig) -> usize {
        let name = format!("s{}", self.stores.len());
        LogBackend::create(OsVfs, &self.dir, &name, cfg.clone()).expect("create");
        self.stores.push((name, cfg));
        self.stores.len() - 1
    }

    fn open(&mut self, store: usize) -> Result<Box<dyn Backend>> {
        let (name, cfg) = &self.stores[store];
        Ok(Box::new(LogBackend::open(OsVfs, &self.dir, name, cfg.clone())?))
    }

    fn raw_contains(&mut self, store: usize, needle: &[u8]) -> bool {
        let prefix = format!("{}.", self.stores[store].0);
        std::fs::read_dir(&self.dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with(&prefix)))
            .filter_map(|e| std::fs::read(e.path()).ok())
            .any(|c| contains(&c, needle))
    }
}

#[derive(Default)]
struct MemRef {
    stores: Vec<MemStore>,
}

impl Fixture for MemRef {
    fn create(&mut self, cfg: BackendConfig) -> usize {
        self.stores.push(MemStore::new(cfg).expect("create"));
        self.stores.len() - 1
    }

    fn open(&mut self, store: usize) -> Result<Box<dyn Backend>> {
        Ok(Box::new(self.stores[store].open()?))
    }

    fn raw_contains(&mut self, store: usize, needle: &[u8]) -> bool {
        self.stores[store].raw_contains(needle)
    }
}

// ---------------------------------------------------------------- the shared suite

#[test]
fn v07_normal_sequence_matches_the_memory_backend() {
    let log = storage_suite::v07_normal(&mut MemLog::default());
    let os = storage_suite::v07_normal(&mut OsLog::new("v07n"));
    let mem = storage_suite::v07_normal(&mut MemRef::default());
    assert_eq!(log, mem);
    assert_eq!(os, mem);
}

#[test]
fn v07_rejected_sequence_matches_the_memory_backend() {
    let log = storage_suite::v07_rejected(&mut MemLog::default());
    let os = storage_suite::v07_rejected(&mut OsLog::new("v07r"));
    let mem = storage_suite::v07_rejected(&mut MemRef::default());
    assert_eq!(log, mem);
    assert_eq!(os, mem);
}

#[test]
fn head_switch_and_log() {
    storage_suite::head_switch_and_log(&mut MemLog::default());
}

#[test]
fn commit_identity() {
    storage_suite::commit_identity(&mut MemLog::default());
}

#[test]
fn commit_landed_tells_twin_transactions_apart() {
    storage_suite::commit_landed_tells_twin_transactions_apart(&mut MemLog::default());
    storage_suite::commit_landed_tells_twin_transactions_apart(&mut OsLog::new("twin"));
}

/// The same operations give the same commit log, digests included, on the
/// memory backend, on a live log handle, and after reopening (digests
/// recomputed from the frames and checked), and after a purge rewrite.
#[test]
fn commit_log_with_digests_matches_the_memory_backend() {
    let mut mem = MemRef::default();
    let mut log = MemLog::default();
    let records = |b: &dyn Backend| {
        let mut out = Vec::new();
        ok(
            ok(b.snapshot(), "snapshot").log_scan(StepId::default(), &mut |r| {
                out.push(*r);
                ScanStep::Continue
            }),
            "log",
        );
        out
    };
    let mut all = Vec::new();
    for fx in [&mut mem as &mut dyn Fixture, &mut log] {
        let id = fx.create(config(SpaceLimits::default()));
        let mut b = ok(fx.open(id), "open");
        let mut objs = Vec::new();
        for i in 0..4 {
            objs.extend(commit_n(&mut *b, i));
        }
        {
            let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
            ok(x.kv_del(Kv::Dict, &1u64.to_be_bytes()), "del");
            ok(x.mask_object(&objs[0], &DigestHasher::mask(b"record 0")), "mask");
            let h = x.head();
            ok(x.commit(h, Durability::Batch), "commit");
        }
        let pid = Hash([8; 32]);
        {
            let mut m = ok(b.maintain(), "maintain");
            let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
            ok(
                x.set_local(LocalChange::SetRewrite(cretula::storage::RewriteState::Masked {
                    purge_id: pid,
                    plan_hash: Hash([9; 32]),
                })),
                "P1",
            );
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit");
        }
        let mut plan = compact_plan(&*b);
        plan.purpose = RewritePurpose::Purge { purge_id: pid };
        {
            let mut m = ok(b.maintain(), "maintain");
            ok(m.rewrite(&plan, &TestWalker), "purge");
        }
        let live = records(&*b);
        drop(b);
        let reopened = records(&*ok(fx.open(id), "reopen"));
        assert_eq!(live, reopened, "after reopen");
        assert!(live.iter().all(|r| r.digest != Hash::ZERO));
        all.push(live);
    }
    assert_eq!(all[0], all[1], "memory and log backends");
}

#[test]
fn maintenance_session() {
    storage_suite::maintenance_session(&mut MemLog::default());
    storage_suite::maintenance_session(&mut OsLog::new("maint"));
}

#[test]
fn derived_rebuild() {
    storage_suite::derived_rebuild(&mut MemLog::default());
}

#[test]
fn snapshot_isolation() {
    storage_suite::snapshot_isolation(&mut MemLog::default());
    storage_suite::snapshot_isolation(&mut OsLog::new("iso"));
}

#[test]
fn atomicity() {
    storage_suite::atomicity(&mut MemLog::default());
}

#[test]
fn mask_three_cases() {
    storage_suite::mask_three_cases(&mut MemLog::default());
    storage_suite::mask_three_cases(&mut OsLog::new("mask"));
}

#[test]
fn read_own_writes() {
    storage_suite::read_own_writes(&mut MemLog::default());
}

#[test]
fn scan_bounds() {
    storage_suite::scan_bounds(&mut MemLog::default());
}

#[test]
fn space_budget() {
    storage_suite::space_budget(&mut MemLog::default());
}

#[test]
fn random_10k_steps_against_model() {
    let mut fx = MemLog::default();
    for seed in [0x5EED_0001_u64, 0x5EED_0002] {
        let took = storage_suite::random_vs_model(&mut fx, 10_000, seed);
        println!("log backend on memory files, 10000 random steps, seed {seed:#x}: {took:?}");
    }
}

#[test]
fn random_steps_against_model_on_real_files() {
    let mut fx = OsLog::new("rand");
    let took = storage_suite::random_vs_model(&mut fx, 2_000, 0x5EED_0003);
    println!("log backend on real files, 2000 random steps: {took:?}");
}

// ---------------------------------------------------------------- helpers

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

/// The open refused because `.vidx` proves a later commit than the newest
/// readable slot.
fn slot_lost<T>(r: Result<T>) -> bool {
    matches!(r, Err(Error::Corrupt { what, .. }) if what.contains("commit-slot-lost"))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Head, local state, commit log, and the key-value tables.
fn state_line<R: BackendRead + ?Sized>(r: &R) -> String {
    let h = r.head();
    let mut s = format!(
        "txn={} head={} t={} local={:?} lh={} log=",
        h.txn,
        h.commit.short(),
        h.time_ms,
        r.local(),
        ok(r.local_hash(), "local hash").short()
    );
    let mut log = String::new();
    ok(
        r.log_scan(StepId::default(), &mut |rec| {
            log.push_str(&format!("{}.{}{:?}:{},", rec.id.txn, rec.id.index, rec.kind, rec.head.commit.short()));
            ScanStep::Continue
        }),
        "log",
    );
    s.push_str(&log);
    for space in [Kv::History, Kv::SeqCommit, Kv::Dict, Kv::Tombstones, Kv::Upper(storage_suite::DERIVED_UPPER)] {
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
    s
}

fn obj_desc<R: BackendRead + ?Sized>(r: &R, h: &Hash) -> String {
    match r.object(h) {
        Ok(Some(o)) => format!("{:?}/{:?}/{}", o.kind, o.repr, hex(&o.bytes)),
        Ok(None) => "-".to_owned(),
        Err(e) => e.code().to_owned(),
    }
}

fn dump(b: &dyn Backend, objs: &[Hash]) -> String {
    let s = ok(b.snapshot(), "snapshot");
    let mut out = state_line(&*s);
    for o in objs {
        out.push_str(&format!(" {}={}", o.short(), obj_desc(&*s, o)));
    }
    out
}

fn head(commit: Hash, time_ms: i64) -> Head {
    Head {
        txn: 0,
        commit,
        db_root: Hash([time_ms as u8; 32]),
        time_ms,
    }
}

fn big() -> SpaceBudget {
    SpaceBudget::new(1 << 20)
}

/// Commit `i`: a record, a commit object, a key, `main`, and one step.
fn commit_n(b: &mut dyn Backend, i: u64) -> Vec<Hash> {
    let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
    let r = ok(x.put_object(ObjKind::RECORD, format!("record {i}").as_bytes()), "put");
    let c = ok(x.put_object(ObjKind::COMMIT, format!("commit {i}").as_bytes()), "put");
    ok(x.kv_put(Kv::Dict, &i.to_be_bytes(), format!("value {i}").as_bytes()), "kv");
    ok(x.kv_put(Kv::History, format!("h/{i}").as_bytes(), &c.0), "kv");
    ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c }), "ref");
    let t = x.head().time_ms + 1;
    ok(x.commit(head(c, t), Durability::Full), "commit");
    vec![r, c]
}

fn mem_store(name: &str) -> (MemVfs, LogBackend<MemVfs>) {
    let vfs = MemVfs::new();
    let b = ok(LogBackend::create(vfs.clone(), dir(), name, config(SpaceLimits::default())), "create");
    (vfs, b)
}

fn reopen<V: Vfs + Clone>(vfs: &V, name: &str) -> Result<LogBackend<V>> {
    LogBackend::open(vfs.clone(), dir(), name, config(SpaceLimits::default()))
}

fn put_file(vfs: &MemVfs, path: &Path, data: &[u8]) {
    let f = vfs.open(path, OpenMode::Create).expect("open");
    f.set_len(0).expect("truncate");
    f.write_at(data, 0).expect("write");
}

fn file(name: &str) -> PathBuf {
    dir().join(name)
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

// ---------------------------------------------------------------- file magics

/// Superblock copies of a `.vlog`: slots at 0 and 4096, each stored at slot
/// offsets 0 and 2048.
const SB_COPIES: [usize; 4] = [0, 2048, 4096, 6144];

/// `vlog` with `magic` in every superblock copy and each CRC fixed, so only
/// the magic differs.
fn with_sb_magic(vlog: &[u8], magic: &[u8; 8]) -> Vec<u8> {
    let mut b = vlog.to_vec();
    for at in SB_COPIES {
        b[at..at + 8].copy_from_slice(magic);
        let crc = crc32c(&b[at..at + 252]);
        b[at + 252..at + 256].copy_from_slice(&crc.to_le_bytes());
    }
    b
}

/// The 8-byte file magics, spelled here and not taken from the
/// format code: a new store writes them, opens from those bytes, and does
/// not open the same log under another magic.
#[test]
fn file_magics_are_cretlog1_and_cretidx1() {
    let (vfs, mut a) = mem_store("mg");
    commit_n(&mut a, 0);
    commit_n(&mut a, 1);
    drop(a);
    let vlog = vfs.contents(&file("mg.vlog")).expect("vlog");
    let vidx = vfs.contents(&file("mg.vidx")).expect("vidx");
    for at in SB_COPIES {
        assert_eq!(&vlog[at..at + 8], b"CRETLOG1", "superblock copy at {at}");
    }
    assert_eq!(&vidx[..8], b"CRETIDX1");
    let b = ok(reopen(&vfs, "mg"), "open");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    drop(b);

    put_file(&vfs, &file("mg.vlog"), &with_sb_magic(&vlog, b"CRETLOG0"));
    assert!(reopen(&vfs, "mg").is_err(), "a log under another magic opened");
    put_file(&vfs, &file("mg.vlog"), &with_sb_magic(&vlog, b"CRETLOG1"));
    drop(ok(reopen(&vfs, "mg"), "open after the CRC rewrite"));

    let mut other = vidx;
    other[..8].copy_from_slice(b"CRETIDX0");
    put_file(&vfs, &file("mg.vidx"), &other);
    let b = ok(reopen(&vfs, "mg"), "open with another index magic");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Damaged));
}

// ---------------------------------------------------------------- .vidx

#[test]
fn vidx_lost_behind_or_damaged_is_caught_up_from_the_log() {
    let (vfs, mut a) = mem_store("v");
    let mut objs = Vec::new();
    for i in 0..3 {
        objs.extend(commit_n(&mut a, i));
    }
    let vidx = file("v.vidx");
    let old = vfs.contents(&vidx).expect("vidx");
    for i in 3..6 {
        objs.extend(commit_n(&mut a, i));
    }
    let want = dump(&a, &objs);
    assert_eq!(ok(a.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));

    vfs.remove(&vidx).expect("remove");
    let b = ok(reopen(&vfs, "v"), "open without vidx");
    assert_eq!(dump(&b, &objs), want, "rebuilt after .vidx loss");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Missing));

    put_file(&vfs, &vidx, &old);
    let b = ok(reopen(&vfs, "v"), "open behind");
    assert_eq!(dump(&b, &objs), want, "caught up from a .vidx that is behind");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Behind));

    let mut bad = old.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x10;
    put_file(&vfs, &vidx, &bad);
    let mut b = ok(reopen(&vfs, "v"), "open damaged");
    assert_eq!(dump(&b, &objs), want, "damaged .vidx is ignored");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Damaged));

    objs.extend(commit_n(&mut b, 6));
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    let want = dump(&b, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "v"), "open"), &objs), want);
}

#[test]
fn vidx_from_an_abandoned_branch_is_not_used() {
    let (vfs, mut a) = mem_store("ab");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let vidx = file("ab.vidx");
    let branch = vfs.contents(&vidx).expect("vidx");
    drop(a);
    // Damage the slot of txn 2: `.vidx` proves txn 2 committed, so the open
    // refuses rather than fall back; without `.vidx` it opens at txn 1.
    let vlog = file("ab.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes[16] ^= 1;
    put_file(&vfs, &vlog, &bytes);
    assert!(slot_lost(reopen(&vfs, "ab")), "a committed txn 2 is not dropped in silence");
    vfs.remove(&vidx).expect("remove");
    let mut b = ok(reopen(&vfs, "ab"), "open");
    assert_eq!(b.snapshot().expect("snapshot").head().txn, 1);
    // A different txn 2 overwrites the abandoned one.
    let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
    let c = ok(x.put_object(ObjKind::COMMIT, b"another commit 2"), "put");
    ok(x.kv_put(Kv::Dict, b"other", b"branch"), "kv");
    ok(x.commit(head(c, 50), Durability::Full), "commit");
    objs.push(c);
    let want = dump(&b, &objs);
    drop(b);
    put_file(&vfs, &vidx, &branch);
    let b = ok(reopen(&vfs, "ab"), "open");
    assert_eq!(dump(&b, &objs), want, "an index of the abandoned txn 2 must not be used");
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Damaged));
}

#[test]
fn vidx_failures_give_a_stale_receipt_not_an_error() {
    let (vfs, mut a) = mem_store("st");
    let mut objs = commit_n(&mut a, 1);
    // The append of the index record fails: writes are frames, slot, record.
    vfs.fail_op(FaultOp::Write, 2, ErrorKind::Other);
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let c = ok(x.put_object(ObjKind::COMMIT, b"c2"), "put");
        objs.push(c);
        ok(x.commit(head(c, 9), Durability::Full), "commit")
    };
    assert_eq!(r.derived, DerivedState::Stale, "append failed");
    assert_eq!(ok(a.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Behind));
    // After a failure the next commit writes a new base; its rename fails
    // four times.
    for _ in 0..4 {
        vfs.fail_op(FaultOp::Rename, 0, ErrorKind::PermissionDenied);
    }
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"r", b"1"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.derived, DerivedState::Stale, "rename failed four times");
    assert_eq!(ok(a.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Behind));
    // Sync of the temporary index fails: syncs are frames, slot, index.
    vfs.fail_op(FaultOp::Sync, 2, ErrorKind::Other);
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"k", b"v"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Batch), "commit")
    };
    assert_eq!(r.derived, DerivedState::Stale);
    let want = dump(&a, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "st"), "open"), &objs), want, "a stale receipt is still durable");
    // A rename that fails once is retried.
    vfs.fail_op(FaultOp::Rename, 0, ErrorKind::PermissionDenied);
    let r = {
        let x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.derived, DerivedState::Current);
    // The sync of an appended record fails: syncs are frames, slot, record.
    vfs.fail_op(FaultOp::Sync, 2, ErrorKind::Other);
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"s", b"1"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.derived, DerivedState::Stale, "record sync failed");
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"s", b"2"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.derived, DerivedState::Current);
    assert_eq!(ok(a.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    let want = dump(&a, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "st"), "open"), &objs), want);
}

/// Length of the base of a `.vidx` (`u64` at byte 36 of the file).
fn vidx_base_len(b: &[u8]) -> usize {
    let mut n = [0u8; 8];
    n.copy_from_slice(&b[36..44]);
    u64::from_le_bytes(n) as usize
}

/// `.vidx` grows by one record per commit after its base; once the records
/// outgrow the base, a commit writes a new base. Opening through the file
/// gives the same state at every step, and the file stays within twice
/// the base plus the small-base allowance.
#[test]
fn vidx_appends_records_and_rebases_when_they_outgrow_the_base() {
    let (vfs, mut a) = mem_store("ap");
    let vidx = file("ap.vidx");
    let mut objs = commit_n(&mut a, 0);
    let mut prev = vfs.contents(&vidx).expect("vidx");
    let (mut appends, mut rebases) = (0, 0);
    for i in 1..400 {
        objs.extend(commit_n(&mut a, i));
        let cur = vfs.contents(&vidx).expect("vidx");
        if cur.len() > prev.len() && cur.starts_with(&prev) {
            appends += 1;
        } else {
            assert_eq!(vidx_base_len(&cur), cur.len(), "commit {i}: a new base has no records yet");
            rebases += 1;
        }
        assert!(cur.len() <= 2 * vidx_base_len(&cur) + (64 << 10), "commit {i}: {} bytes", cur.len());
        if i % 37 == 0 {
            let want = dump(&a, &objs);
            let b = ok(reopen(&vfs, "ap"), "open");
            assert_eq!(dump(&b, &objs), want, "commit {i}");
            assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
        }
        prev = cur;
    }
    assert!(appends > 300 && rebases >= 2, "{appends} appends, {rebases} new bases");
}

/// Two handles on one store take turns: each checks and walks the records
/// the other appended and appends after them, so the base stays.
#[test]
fn vidx_records_of_another_handle_are_followed() {
    let (vfs, mut a) = mem_store("fo");
    let mut objs = commit_n(&mut a, 0);
    let mut b = ok(reopen(&vfs, "fo"), "second handle");
    let vidx = file("fo.vidx");
    let base = vfs.contents(&vidx).expect("vidx");
    for i in 1..20 {
        let h = if i % 2 == 0 { &mut a } else { &mut b };
        objs.extend(commit_n(h, i));
        assert!(vfs.contents(&vidx).expect("vidx").starts_with(&base), "commit {i} appended");
    }
    for h in [&a, &b] {
        assert_eq!(ok(h.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    }
    let want = dump(&a, &objs);
    assert_eq!(dump(&b, &objs), want);
    assert_eq!(dump(&ok(reopen(&vfs, "fo"), "open"), &objs), want);
}

/// A record cut short at the end of `.vidx` (an append that did not
/// finish) leaves the records before it usable; the next commit writes a
/// new base rather than appending after the cut.
#[test]
fn vidx_cut_inside_a_record_is_used_up_to_the_cut() {
    let (vfs, mut a) = mem_store("cut");
    let mut objs = Vec::new();
    for i in 0..4 {
        objs.extend(commit_n(&mut a, i));
    }
    let want = dump(&a, &objs);
    drop(a);
    let vidx = file("cut.vidx");
    let full = vfs.contents(&vidx).expect("vidx");
    let cut = &full[..full.len() - 10];
    put_file(&vfs, &vidx, cut);
    let mut b = ok(reopen(&vfs, "cut"), "open");
    assert_eq!(dump(&b, &objs), want);
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Behind));
    objs.extend(commit_n(&mut b, 4));
    let cur = vfs.contents(&vidx).expect("vidx");
    assert!(!cur.starts_with(cut), "a new base, not an append after the cut");
    assert_eq!(vidx_base_len(&cur), cur.len());
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    let want = dump(&b, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "cut"), "open"), &objs), want);
}

/// A `.vidx` whose records go past the newest valid slot proves a later
/// commit: the open refuses (`commit-slot-lost`) rather than drop it in
/// silence, also through the read-only open. Once the owner removes `.vidx`
/// the store opens at the older transaction, and a different transaction of
/// the same number is not built on the lost one.
#[test]
fn vidx_records_past_the_newest_slot_are_left_out() {
    let (vfs, mut a) = mem_store("ah");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let at_two = dump(&a, &objs);
    objs.extend(commit_n(&mut a, 3));
    drop(a);
    // Damage the slot of txn 3.
    let vlog = file("ah.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes[4096 + 16] ^= 1;
    put_file(&vfs, &vlog, &bytes);
    assert!(slot_lost(reopen(&vfs, "ah")), "txn 3 is proven committed");
    assert!(
        matches!(open_snapshot(vfs.clone(), dir(), "ah", config(SpaceLimits::default())), Err(OpenSnap::Corrupt(e)) if e.to_string().contains("commit-slot-lost")),
        "the read-only open refuses too"
    );
    vfs.remove(&file("ah.vidx")).expect("remove");
    let mut b = ok(reopen(&vfs, "ah"), "open");
    assert_eq!(b.snapshot().expect("snapshot").head().txn, 2);
    assert_eq!(dump(&b, &objs[..4]), at_two);
    let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
    ok(x.kv_put(Kv::Dict, b"other", b"3"), "kv");
    let h = x.head();
    assert_eq!(ok(x.commit(h, Durability::Full), "commit").txn, 3);
    assert_eq!(ok(b.verify(VerifyLevel::Full), "verify").index_file, Some(IndexFileState::Current));
    let want = dump(&b, &objs[..4]);
    let c = ok(reopen(&vfs, "ah"), "open");
    assert_eq!(dump(&c, &objs[..4]), want);
    assert_eq!(ok(ok(c.snapshot(), "snapshot").kv_get(Kv::Dict, b"other"), "get"), Some(b"3".to_vec()));
}

// ---------------------------------------------------------------- commit outcomes

#[test]
fn failed_final_sync_is_commit_uncertain() {
    let (vfs, mut a) = mem_store("u");
    commit_n(&mut a, 1);
    // Syncs of a commit: frames, then slot. The second one fails.
    vfs.fail_op(FaultOp::Sync, 1, ErrorKind::Other);
    let (res, c) = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let c = ok(x.put_object(ObjKind::COMMIT, b"uncertain"), "put");
        ok(x.set_local(LocalChange::SetRef { name: "main".into(), target: c }), "ref");
        (x.commit(head(c, 20), Durability::Full), c)
    };
    let id = match res {
        Err(Error::CommitUncertain { id }) => id,
        other => panic!("want CommitUncertain, got {:?}", other.map(|r| r.txn)),
    };
    assert_eq!((id.txn, id.head_commit), (2, c));
    let b = ok(reopen(&vfs, "u"), "open");
    let s = ok(b.snapshot(), "snapshot");
    assert!(ok(commit_landed(&b.meta(), &*s, &id), "landed"), "the slot reached the files");
    drop(s);
    let r = {
        let x = ok(a.begin(WriteClass::Normal, big()), "begin");
        assert_eq!(x.head().commit, c, "the handle catches up with the uncertain commit");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.txn, 3);

    // The slot write fails before writing anything: not landed.
    vfs.fail_op(FaultOp::Write, 1, ErrorKind::Other);
    let res = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"lost", b"x"), "kv");
        let h = x.head();
        x.commit(h, Durability::Full)
    };
    let id = match res {
        Err(Error::CommitUncertain { id }) => id,
        other => panic!("want CommitUncertain, got {:?}", other.map(|r| r.txn)),
    };
    let b = ok(reopen(&vfs, "u"), "open");
    let s = ok(b.snapshot(), "snapshot");
    assert!(!ok(commit_landed(&b.meta(), &*s, &id), "landed"));
    assert_eq!(ok(s.kv_get(Kv::Dict, b"lost"), "get"), None);
    drop(s);

    // The first sync fails: a plain error, nothing published.
    vfs.fail_op(FaultOp::Sync, 0, ErrorKind::Other);
    let res = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, b"never", b"x"), "kv");
        let h = x.head();
        x.commit(h, Durability::Full)
    };
    assert_eq!(code(res), "Io");
    let r = {
        let x = ok(a.begin(WriteClass::Normal, big()), "begin");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(r.txn, 4, "txn numbers continue after failed commits");
    assert_eq!(ok(ok(a.snapshot(), "snap").kv_get(Kv::Dict, b"never"), "get"), None);
    ok(a.verify(VerifyLevel::Full), "verify");
}

#[test]
fn disk_full_on_commit_leaves_the_store_usable() {
    let (vfs, mut a) = mem_store("full");
    let mut objs = commit_n(&mut a, 1);
    let want = dump(&a, &objs);
    vfs.fail_write_partial(0, 7, ErrorKind::StorageFull);
    let res = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        ok(x.put_object(ObjKind::BLOB, &[5; 3000]), "put");
        let h = x.head();
        x.commit(h, Durability::Full)
    };
    match res {
        Err(Error::Io(e)) => assert_eq!(e.kind(), ErrorKind::StorageFull),
        other => panic!("want StorageFull, got {:?}", other.map(|r| r.txn)),
    }
    assert_eq!(dump(&a, &objs), want);
    assert_eq!(dump(&ok(reopen(&vfs, "full"), "open"), &objs), want);
    objs.extend(commit_n(&mut a, 2));
    let want = dump(&a, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "full"), "open"), &objs), want);
    ok(a.verify(VerifyLevel::Full), "verify");
}

// ---------------------------------------------------------------- rewrite

#[test]
fn rewrite_disk_full_keeps_the_old_file() {
    let (vfs, mut a) = mem_store("rf");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let want = dump(&a, &objs);
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        vfs.fail_write_partial(0, 100, ErrorKind::StorageFull);
        assert_eq!(code(m.rewrite(&plan, &TestWalker)), "Io");
    }
    assert!(!vfs.paths().iter().any(|p| p.to_string_lossy().ends_with("rewrite-pending")));
    assert_eq!(a.meta().generation, 0);
    assert_eq!(dump(&a, &objs), want);
    assert_eq!(dump(&ok(reopen(&vfs, "rf"), "open"), &objs), want);
    ok(a.verify(VerifyLevel::Full), "verify");
}

/// A compact's complete rewrite left by a failed rename is
/// removed by the next writer that gets the exclusive open lock, and by a
/// recovering open, never renamed: nothing in the file shows that the
/// compact's authorization still held.
#[test]
fn a_compact_left_by_a_failed_rename_is_removed_not_adopted() {
    let (vfs, mut a) = mem_store("rr");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let want = dump(&a, &objs);
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        vfs.fail_op(FaultOp::Rename, 0, ErrorKind::PermissionDenied);
        assert_eq!(code(m.rewrite(&plan, &TestWalker)), "Io");
    }
    let pending = || vfs.paths().iter().any(|p| p.to_string_lossy().ends_with("rr.rewrite-pending"));
    assert!(pending(), "the complete new file is left by the failed rename");
    assert_eq!(a.meta().generation, 0);
    assert_eq!(dump(&a, &objs), want);
    let left = vfs.contents(&file("rr.rewrite-pending")).expect("pending");
    // The next writer that gets the exclusive open lock removes it.
    objs.extend(commit_n(&mut a, 3));
    assert_eq!(a.meta().generation, 0, "begin removed the compact's rewrite");
    assert!(!pending());
    let want = dump(&a, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "rr"), "open"), &objs), want);

    // The same at a recovering open, also for a rewrite of the source as
    // it is now.
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        vfs.fail_op(FaultOp::Rename, 0, ErrorKind::PermissionDenied);
        assert_eq!(code(m.rewrite(&plan, &TestWalker)), "Io");
    }
    assert!(pending());
    drop(a);
    let b = ok(reopen(&vfs, "rr"), "recovering open");
    assert!(!pending());
    assert_eq!(b.meta().generation, 0, "the open removed it");
    assert_eq!(dump(&b, &objs), want);
    drop(b);

    // A pending file whose source moved on is removed too, and only by a
    // handle that gets the exclusive open lock.
    let mut a = ok(reopen(&vfs, "rr"), "open");
    put_file(&vfs, &file("rr.rewrite-pending"), &left);
    {
        let mut b = ok(reopen(&vfs, "rr"), "open while a is open");
        objs.extend(commit_n(&mut b, 4));
        assert_eq!(b.meta().generation, 0);
    }
    assert!(pending(), "no exclusive lock, so b left the pending file alone");
    objs.extend(commit_n(&mut a, 5));
    assert!(!pending(), "a removed it");
    assert_eq!(a.meta().generation, 0);
    let want = dump(&a, &objs);
    assert_eq!(dump(&ok(reopen(&vfs, "rr"), "open"), &objs), want);
    ok(a.verify(VerifyLevel::Full), "verify");
}

/// A file system whose `.open` locks never conflict, so a rewrite can
/// happen while another handle is open, as on a file system without
/// working locks.
#[derive(Clone)]
struct NoOpenLock(MemVfs);

struct NolFile {
    inner: MemFile,
    ignore: bool,
}

impl Vfs for NoOpenLock {
    type File = NolFile;

    fn open(&self, path: &Path, mode: OpenMode) -> std::io::Result<NolFile> {
        Ok(NolFile {
            inner: self.0.open(path, mode)?,
            ignore: path.extension().is_some_and(|e| e == "open"),
        })
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.0.rename(from, to)
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        self.0.remove(path)
    }

    fn sync_dir(&self, d: &Path) -> std::io::Result<()> {
        self.0.sync_dir(d)
    }
}

impl VfsFile for NolFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
        self.inner.read_at(buf, off)
    }

    fn write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        self.inner.write_at(buf, off)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }

    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }

    fn len(&self) -> std::io::Result<u64> {
        self.inner.len()
    }

    fn try_lock(&self) -> std::io::Result<bool> {
        if self.ignore { Ok(true) } else { self.inner.try_lock() }
    }

    fn try_lock_shared(&self) -> std::io::Result<bool> {
        if self.ignore { Ok(true) } else { self.inner.try_lock_shared() }
    }

    fn unlock(&self) -> std::io::Result<()> {
        if self.ignore { Ok(()) } else { self.inner.unlock() }
    }
}

#[test]
fn old_handle_after_a_rewrite_is_stopped_by_the_generation_check() {
    let vfs = NoOpenLock(MemVfs::new());
    let cfg = config(SpaceLimits::default());
    let mut a = ok(LogBackend::create(vfs.clone(), dir(), "g", cfg.clone()), "create");
    let mut objs = commit_n(&mut a, 1);
    let mut b = ok(LogBackend::open(vfs.clone(), dir(), "g", cfg.clone()), "open");
    let before = ok(a.snapshot(), "old snapshot");
    let old_view = state_line(&*before);
    {
        let plan = compact_plan(&b);
        let mut m = ok(b.maintain(), "maintain while another handle is open");
        ok(m.rewrite(&plan, &TestWalker), "rewrite");
    }
    assert_eq!(b.meta().generation, 1);
    assert_eq!(state_line(&*before), old_view, "an open snapshot keeps reading the old file");
    assert_eq!(obj_desc(&*before, &objs[0]), format!("ObjKind(1)/Full/{}", hex(b"record 1")));
    drop(before);
    assert_eq!(a.meta().generation, 0, "a has not looked yet");
    objs.extend(commit_n(&mut a, 2));
    assert_eq!(a.meta().generation, 1, "begin switched a to the new file");
    let c = ok(LogBackend::open(vfs.clone(), dir(), "g", cfg), "open");
    assert_eq!(dump(&c, &objs), dump(&a, &objs), "the commit went into the new file");
    assert_eq!(c.meta().generation, 1);
    ok(c.verify(VerifyLevel::Full), "verify");
}

// ---------------------------------------------------------------- space limits

#[test]
fn limits_scaled_down_until_every_class_is_exhausted() {
    let probe = {
        let (_vfs, b) = mem_store("probe");
        ok(b.space(), "space").file_bytes
    };
    let limits = SpaceLimits {
        max_file_bytes: probe + 40_000,
        warn_file_bytes: probe + 20_000,
        reserve_percent: 30,
        emergency_bytes: 2_000,
    };
    let vfs = MemVfs::new();
    let mut a = ok(LogBackend::create(vfs.clone(), dir(), "lim", config(limits)), "create");
    let blob = |i: u32| format!("blob {i:04} {}", "x".repeat(990)).into_bytes();
    let change = ChangeSize {
        objects: 1,
        object_bytes: 1_000,
        ..ChangeSize::default()
    };
    let est = ok(a.estimate(&change), "estimate");
    assert!(est.write_bytes >= 1_000 + 30, "frame header is in the estimate");
    let mut warned_at = None;
    let mut i = 0u32;
    let commit_with = |a: &mut LogBackend<MemVfs>, class, budget: SpaceBudget, i: u32| -> String {
        let mut x = match a.begin(class, budget) {
            Ok(x) => x,
            Err(e) => return e.code().to_owned(),
        };
        if let Err(e) = x.put_object(ObjKind::BLOB, &blob(i)) {
            return e.code().to_owned();
        }
        let h = x.head();
        code(x.commit(h, Durability::Full))
    };
    let normal_end = loop {
        let r = commit_with(&mut a, WriteClass::Normal, est, i);
        i += 1;
        if r != "ok" {
            break r;
        }
        if warned_at.is_none() && ok(a.space(), "space").warn {
            warned_at = Some(i);
        }
    };
    assert_eq!(normal_end, "Full/Growth");
    assert!(i > 15 && warned_at.is_some_and(|w| w > 5), "normal writes ran up to the limit ({i}, {warned_at:?})");
    // Another process holding the writer lock blocks remedies too.
    {
        let mut b = ok(reopen_with(&vfs, "lim", limits), "open");
        let _x = ok(b.begin(WriteClass::Remedy, SpaceBudget::new(0)), "begin");
        assert_eq!(code(a.begin(WriteClass::Remedy, est)), "Locked");
    }
    let mut remedies = 0;
    let remedy_end = loop {
        let r = commit_with(&mut a, WriteClass::Remedy, est, i);
        i += 1;
        if r != "ok" {
            break r;
        }
        remedies += 1;
    };
    assert!(remedies >= 3, "remedies used the reserve ({remedies})");
    assert!(remedy_end == "Full/ReserveInsufficient" || remedy_end == "Full/ReserveExhausted", "{remedy_end}");
    let small = ok(
        a.estimate(&ChangeSize {
            objects: 1,
            object_bytes: 1_000,
            ..ChangeSize::default()
        }),
        "estimate",
    );
    let mut emergencies = 0;
    let em_end = loop {
        let mut b = small;
        b.emergency = true;
        let r = commit_with(&mut a, WriteClass::Remedy, b, i);
        i += 1;
        if r != "ok" {
            break r;
        }
        emergencies += 1;
    };
    assert!(emergencies >= 1, "the emergency allowance still took a write");
    assert!(em_end == "Full/ReserveInsufficient" || em_end == "Full/ReserveExhausted", "{em_end}");
    assert_eq!(code(a.begin(WriteClass::Normal, SpaceBudget::new(0))), "Full/Growth");
    let r = ok(a.space(), "space");
    assert!(r.warn && matches!(r.cause, Some(cretula::storage::FullCause::Growth { .. })));
    // A transaction that writes more than its budget is refused at commit.
    let reserve_left = ok(a.space(), "space").emergency_available;
    if reserve_left > 0 {
        let x = ok(a.begin(WriteClass::Remedy, SpaceBudget::emergency(reserve_left.min(40))), "begin");
        let h = x.head();
        assert_eq!(code(x.commit(h, Durability::Full)), "Limit", "commit frame alone exceeds a 40-byte budget");
    }
    ok(a.verify(VerifyLevel::Full), "verify");
}

fn reopen_with(vfs: &MemVfs, name: &str, limits: SpaceLimits) -> Result<LogBackend<MemVfs>> {
    LogBackend::open(vfs.clone(), dir(), name, config(limits))
}

#[test]
fn real_four_gib_limits() {
    let (_vfs, a) = mem_store("real");
    let r = ok(a.space(), "space");
    assert_eq!(r.limit, 4 << 30);
    assert_eq!(r.warn_bytes, 2 << 30);
    assert!(!r.warn);
    assert_eq!(r.normal_available, (4 << 30) - r.file_bytes);
    assert_eq!(r.emergency_bytes, 16 << 20);
    let l = SpaceLimits::default();
    let at = |used: u64, class, budget| code(l.admit(used, 0, 0, class, budget));
    assert_eq!(at((4 << 30) - 100, WriteClass::Normal, SpaceBudget::new(100)), "ok");
    assert_eq!(at((4 << 30) - 100, WriteClass::Normal, SpaceBudget::new(101)), "Full/Growth");
    let reserve = (4u64 << 30) / 10;
    let remedy_cap = (4u64 << 30) + reserve - (16 << 20);
    assert_eq!(at(4 << 30, WriteClass::Remedy, SpaceBudget::new(remedy_cap - (4 << 30))), "ok");
    assert_eq!(at(4 << 30, WriteClass::Remedy, SpaceBudget::new(remedy_cap - (4 << 30) + 1)), "Full/ReserveInsufficient");
    assert_eq!(at(remedy_cap, WriteClass::Remedy, SpaceBudget::new(0)), "Full/ReserveExhausted");
    assert_eq!(at(remedy_cap, WriteClass::Remedy, SpaceBudget::emergency(16 << 20)), "ok");
    assert_eq!(at(remedy_cap, WriteClass::Remedy, SpaceBudget::emergency((16 << 20) + 1)), "Full/ReserveInsufficient");
}

// ---------------------------------------------------------------- open and verify

#[test]
fn open_errors() {
    let (vfs, a) = mem_store("oe");
    drop(a);
    let mut other = config(SpaceLimits::default());
    other.store_uuid = [1; 16];
    assert_eq!(code(LogBackend::open(vfs.clone(), dir(), "oe", other)), "Invalid");
    assert_eq!(code(LogBackend::create(vfs.clone(), dir(), "oe", config(SpaceLimits::default()))), "Io");
    assert_eq!(code(reopen(&vfs, "missing")), "Io");
    assert_eq!(code(reopen(&vfs, "../x")), "Invalid");
    // A newer major format version with a valid checksum.
    let vlog = file("oe.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    for copy in [0usize, 2048] {
        bytes[copy + 8] = 9;
        let crc = cretula::crc32c::crc32c(&bytes[copy..copy + 252]);
        bytes[copy + 252..copy + 256].copy_from_slice(&crc.to_le_bytes());
    }
    put_file(&vfs, &vlog, &bytes);
    assert_eq!(code(reopen(&vfs, "oe")), "Unsupported");
}

#[test]
fn verify_levels_and_damaged_objects() {
    let (vfs, mut a) = mem_store("vf");
    let mut objs = Vec::new();
    for i in 0..4 {
        objs.extend(commit_n(&mut a, i));
    }
    for level in [VerifyLevel::Quick, VerifyLevel::Merkle, VerifyLevel::Full] {
        let r = ok(a.verify(level), "verify");
        assert_eq!((r.txn, r.valid_slots), (4, 2));
    }
    let vlog = file("vf.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    let at = bytes.windows(8).position(|w| w == b"record 1").expect("record bytes");
    bytes[at] ^= 0x20;
    put_file(&vfs, &vlog, &bytes);
    let b = ok(reopen(&vfs, "vf"), "open through .vidx");
    assert_eq!(obj_desc(&*ok(b.snapshot(), "snapshot"), &objs[2]), "Corrupt", "never returns damaged bytes");
    assert_eq!(code(b.verify(VerifyLevel::Quick)), "Corrupt");
    vfs.remove(&file("vf.vidx")).expect("remove");
    assert_eq!(code(reopen(&vfs, "vf")), "Corrupt", "committed bytes before both slots are damaged");
}

// ---------------------------------------------------------------- corruption layers

const DAMAGE_OBJS: u64 = 3;

fn golden() -> (MemVfs, Vec<String>, Vec<Hash>, Vec<Vec<u8>>) {
    let (vfs, mut a) = mem_store("gd");
    let mut states = vec![state_line(&*ok(a.snapshot(), "snapshot"))];
    let mut objs = Vec::new();
    for i in 0..DAMAGE_OBJS {
        objs.extend(commit_n(&mut a, i));
        states.push(state_line(&*ok(a.snapshot(), "snapshot")));
    }
    let bodies = (0..DAMAGE_OBJS)
        .flat_map(|i| [format!("record {i}").into_bytes(), format!("commit {i}").into_bytes()])
        .collect();
    (vfs, states, objs, bodies)
}

/// Opens the damaged store: an error that names the damage, or one of the
/// two newest complete states with every object either right or Corrupt.
fn judge(vfs: &MemVfs, states: &[String], objs: &[Hash], bodies: &[Vec<u8>], ctx: &str) -> &'static str {
    let b = match reopen(vfs, "gd") {
        Ok(b) => b,
        Err(Error::Corrupt { .. }) => return "corrupt",
        Err(Error::Unsupported { .. }) => return "unsupported",
        Err(e) => panic!("{ctx}: unexpected error {e}"),
    };
    let s = match b.snapshot() {
        Ok(s) => s,
        Err(Error::Corrupt { .. }) => return "corrupt",
        Err(e) => panic!("{ctx}: unexpected error {e}"),
    };
    let line = state_line(&*s);
    let n = states.len();
    let which = states.iter().rposition(|x| *x == line);
    assert!(which.is_some_and(|w| w + 2 >= n), "{ctx}: state is not one of the two newest\n{line}");
    let txn = s.head().txn;
    for (k, (h, body)) in objs.iter().zip(bodies).enumerate() {
        let committed = (k as u64) / 2 < txn;
        match s.object(h) {
            Ok(Some(o)) => assert_eq!(&*o.bytes, &body[..], "{ctx}: wrong bytes returned"),
            Ok(None) => assert!(!committed, "{ctx}: committed object vanished"),
            Err(Error::Corrupt { .. }) => {}
            Err(e) => panic!("{ctx}: unexpected error {e}"),
        }
    }
    if which == Some(n - 1) { "newest" } else { "previous" }
}

#[test]
fn v08_corruption_layers() {
    let (vfs, states, objs, bodies) = golden();
    let vlog = file("gd.vlog");
    let vidx = file("gd.vidx");
    let g = vfs.contents(&vlog).expect("vlog");
    let gi = vfs.contents(&vidx).expect("vidx");
    let mut tally: std::collections::BTreeMap<(&str, &str), usize> = Default::default();
    let mut rng = SplitMix64::new(0xDA_4A6E);
    let run = |layer: &'static str, data: Vec<u8>, with_index: bool, ctx: String, tally: &mut std::collections::BTreeMap<(&'static str, &'static str), usize>| {
        put_file(&vfs, &vlog, &data);
        if with_index {
            put_file(&vfs, &vidx, &gi);
        } else {
            let _ = vfs.remove(&vidx);
        }
        let r = judge(&vfs, &states, &objs, &bodies, &ctx);
        *tally.entry((layer, r)).or_default() += 1;
    };
    // Superblock headers: every bit of both copies of both slots.
    for slot in [0usize, 4096] {
        for copy in [0usize, 2048] {
            for byte in 0..256 {
                for bit in 0..8u32 {
                    let mut d = g.clone();
                    d[slot + copy + byte] ^= 1 << bit;
                    let with_index = (byte as u32 + bit).is_multiple_of(2);
                    run("superblock", d, with_index, format!("slot {slot} copy {copy} byte {byte} bit {bit}"), &mut tally);
                }
            }
        }
    }
    // Frames: every bit of the log, with and without the index.
    for at in 8192..g.len() {
        for bit in 0..8u32 {
            let mut d = g.clone();
            d[at] ^= 1 << bit;
            run("frames", d, bit.is_multiple_of(2), format!("log byte {at} bit {bit}"), &mut tally);
        }
    }
    // Truncation at every length, and zeroed 512-byte sectors.
    for len in 0..g.len() {
        run("truncate", g[..len].to_vec(), len.is_multiple_of(2), format!("length {len}"), &mut tally);
    }
    for start in (0..g.len()).step_by(64) {
        let mut d = g.clone();
        let end = (start + 512).min(d.len());
        d[start..end].fill(0);
        run("zero", d, start.is_multiple_of(128), format!("zero {start}"), &mut tally);
    }
    // The index file: random bits; the log stays good.
    for i in 0..2_000 {
        let mut d = gi.clone();
        let at = rng.next_below(d.len() as u64) as usize;
        d[at] ^= 1 << (i % 8);
        put_file(&vfs, &vlog, &g);
        put_file(&vfs, &vidx, &d);
        let r = judge(&vfs, &states, &objs, &bodies, &format!("index byte {at}"));
        assert_eq!(r, "newest", "a damaged index file never changes the state");
        *tally.entry(("index", r)).or_default() += 1;
    }
    println!("corruption outcomes: {tally:?}");
    for layer in ["superblock", "frames", "truncate", "index"] {
        let n: usize = tally.iter().filter(|((l, _), _)| *l == layer).map(|(_, n)| n).sum();
        assert!(n >= 1_000, "{layer}: {n} mutations");
    }
    assert!(tally.get(&("frames", "corrupt")).is_some_and(|n| *n > 0));
    assert!(tally.get(&("superblock", "previous")).is_some_and(|n| *n > 0));
}

// ---------------------------------------------------------------- concurrency

#[test]
fn concurrent_readers_and_a_writer_on_real_files() {
    let d = temp_dir("threads");
    let cfg = config(SpaceLimits::default());
    let mut w = ok(LogBackend::create(OsVfs, &d, "t", cfg.clone()), "create");
    let reader = Arc::new(ok(LogBackend::open(OsVfs, &d, "t", cfg), "open"));
    let stop = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    // More readers than the Windows read-handle pool holds (8).
    for t in 0..16u64 {
        let reader = reader.clone();
        let stop = stop.clone();
        threads.push(std::thread::spawn(move || {
            let mut rng = SplitMix64::new(t);
            let mut checks = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let s = ok(reader.snapshot(), "snapshot");
                let txn = s.head().txn;
                let mut keys = Vec::new();
                ok(
                    s.kv_scan(Kv::Dict, KeyRange::all(), &mut |k, v| {
                        keys.push((k.to_vec(), v.to_vec()));
                        ScanStep::Continue
                    }),
                    "scan",
                );
                assert_eq!(keys.len() as u64, txn, "snapshot sees exactly its own commits");
                for _ in 0..8 {
                    if txn == 0 {
                        break;
                    }
                    let i = rng.next_below(txn);
                    let (_, v) = &keys[i as usize];
                    let mut h = [0u8; 32];
                    h.copy_from_slice(v);
                    let o = ok(s.object(&Hash(h)), "object").expect("present");
                    assert_eq!(&*o.bytes, format!("object {i}").as_bytes());
                    checks += 1;
                }
            }
            checks
        }));
    }
    for i in 0..60u64 {
        let mut x = ok(w.begin(WriteClass::Normal, big()), "begin");
        let h = ok(x.put_object(ObjKind::BLOB, format!("object {i}").as_bytes()), "put");
        ok(x.kv_put(Kv::Dict, &i.to_be_bytes(), &h.0), "kv");
        let hd = x.head();
        ok(x.commit(hd, Durability::Full), "commit");
    }
    stop.store(true, Ordering::Relaxed);
    let total: u64 = threads.into_iter().map(|t| t.join().expect("reader thread")).sum();
    println!("concurrent readers checked {total} objects");
    assert!(total > 0);
    ok(w.verify(VerifyLevel::Full), "verify");
    drop(reader);
    drop(w);
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- Windows rename errors

/// `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` fails with
/// `ERROR_SHARING_VIOLATION` (32) when the target is open without delete
/// sharing, and with `ERROR_ACCESS_DENIED` (5) on a read-only target, where
/// the `FileRenameInfoEx` retry fails too. Either way `.vidx` stays as it
/// was and the receipt is `Stale`.
#[cfg(windows)]
#[test]
#[allow(
    clippy::permissions_set_readonly_false,
    reason = "on Windows this clears only FILE_ATTRIBUTE_READONLY; it does not make the file world-writable"
)]
fn windows_rename_error_codes() {
    use std::os::windows::fs::OpenOptionsExt;
    let d = temp_dir("winren");
    let (t, p) = (d.join("target"), d.join("pending"));
    std::fs::write(&t, b"old").expect("write");
    std::fs::write(&p, b"new").expect("write");
    {
        let _held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&t).expect("hold");
        let e = OsVfs.rename(&p, &t).expect_err("sharing violation");
        // ERROR_SHARING_VIOLATION (32), or ERROR_ACCESS_DENIED (5) where the
        // POSIX-semantics rename reports a target held without delete
        // sharing (Windows 11); either way the rename fails.
        assert!(matches!(e.raw_os_error(), Some(32 | 5)), "{e}");
    }
    let mut perm = std::fs::metadata(&t).expect("meta").permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&t, perm.clone()).expect("read only");
    let e = OsVfs.rename(&p, &t).expect_err("access denied");
    assert_eq!(e.raw_os_error(), Some(5));
    perm.set_readonly(false);
    std::fs::set_permissions(&t, perm).expect("writable");
    OsVfs.rename(&p, &t).expect("rename");

    let cfg = config(SpaceLimits::default());
    let mut a = ok(LogBackend::create(OsVfs, &d, "w", cfg.clone()), "create");
    commit_n(&mut a, 1);
    let vidx = d.join("w.vidx");
    for share in [true, false] {
        let held = share.then(|| std::fs::OpenOptions::new().read(true).share_mode(0).open(&vidx).expect("hold"));
        if !share {
            let mut perm = std::fs::metadata(&vidx).expect("meta").permissions();
            perm.set_readonly(true);
            std::fs::set_permissions(&vidx, perm).expect("read only");
        }
        let r = {
            let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
            ok(x.kv_put(Kv::Dict, b"k", if share { b"1" } else { b"2" }), "kv");
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit")
        };
        assert_eq!(r.derived, DerivedState::Stale);
        drop(held);
        if !share {
            let mut perm = std::fs::metadata(&vidx).expect("meta").permissions();
            perm.set_readonly(false);
            std::fs::set_permissions(&vidx, perm).expect("writable");
        }
    }
    let b = ok(LogBackend::open(OsVfs, &d, "w", cfg), "open");
    assert_eq!(ok(ok(b.snapshot(), "snap").kv_get(Kv::Dict, b"k"), "get"), Some(b"2".to_vec()));
    drop(a);
    drop(b);
    let _ = std::fs::remove_dir_all(&d);
}

// ---------------------------------------------------------------- sync latency

fn percentiles(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(f64::total_cmp);
    let at = |p: f64| v[((v.len() as f64 - 1.0) * p).round() as usize];
    (at(0.5), at(0.99))
}

/// Run with `--ignored --nocapture` on each platform to record `sync_all`
/// and full-commit latency.
#[test]
#[ignore]
fn sync_all_latency() {
    let d = temp_dir("sync");
    let f = OsVfs.open(&d.join("probe"), OpenMode::CreateNew).expect("create");
    let mut syncs = Vec::new();
    for i in 0..300u64 {
        f.write_at(&[i as u8; 4096], i * 4096).expect("write");
        let t = Instant::now();
        f.sync().expect("sync");
        syncs.push(t.elapsed().as_secs_f64() * 1e3);
    }
    drop(f);
    let (p50, p99) = percentiles(syncs);
    println!("sync_all after a 4 KiB append: p50 {p50:.2} ms, p99 {p99:.2} ms (300 samples)");
    let cfg = config(SpaceLimits::default());
    let mut a = ok(LogBackend::create(OsVfs, &d, "lat", cfg), "create");
    let mut commits = Vec::new();
    for i in 0..200u64 {
        let t = Instant::now();
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for j in 0..10u64 {
            ok(x.put_object(ObjKind::RECORD, format!("record {i}/{j} {}", "v".repeat(200)).as_bytes()), "put");
            ok(x.kv_put(Kv::History, format!("h/{i}/{j}").as_bytes(), b"x"), "kv");
        }
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
        commits.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let (p50, p99) = percentiles(commits);
    println!("full commit (10 records, 10 keys, .vidx rewrite): p50 {p50:.2} ms, p99 {p99:.2} ms (200 samples)");
    let hashes: Vec<Hash> = (0..200u64)
        .flat_map(|i| (0..10u64).map(move |j| (i, j)))
        .map(|(i, j)| ok(DigestHasher.full(ObjKind::RECORD, format!("record {i}/{j} {}", "v".repeat(200)).as_bytes()), "hash"))
        .collect();
    let s = ok(a.snapshot(), "snapshot");
    let mut rng = SplitMix64::new(1);
    let mut reads = Vec::new();
    for _ in 0..20_000 {
        let h = &hashes[rng.next_below(hashes.len() as u64) as usize];
        let t = Instant::now();
        let o = ok(s.object(h), "read");
        reads.push(t.elapsed().as_secs_f64() * 1e6);
        assert!(o.is_some());
    }
    drop(s);
    let (p50, p99) = percentiles(reads);
    println!("object read, OS cache warm (2000 objects, 220 B): p50 {p50:.2} us, p99 {p99:.2} us (20000 samples)");
    drop(a);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn digest_hasher_is_the_default() {
    let (_vfs, a) = mem_store("dh");
    let s = ok(a.snapshot(), "snapshot");
    let lh = ok(s.local_hash(), "local hash");
    let want = ok(DigestHasher.full(ObjKind::LOCAL_STATE, &cretula::storage::LocalState::default().encode()), "hash");
    assert_eq!(lh, want);
}

// ---------------------------------------------------------------- log fixes

use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

fn slot_range(slot: usize, copy: usize) -> std::ops::Range<usize> {
    let at = slot * 4096 + copy * 2048;
    at..at + 256
}

/// A slot with a good checksum in the position of the other parity is
/// rejected: moved alone it is no slot at all, swapped both are refused.
#[test]
fn slot_in_the_wrong_parity_position_is_rejected() {
    let (vfs, mut a) = mem_store("par");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    drop(a);
    let vlog = file("par.vlog");
    let good = vfs.contents(&vlog).expect("vlog");
    // txn 2 lives in slot 0, txn 1 in slot 1.
    let mut moved = good.clone();
    let slot0: Vec<u8> = good[0..4096].to_vec();
    moved[4096..8192].copy_from_slice(&slot0);
    moved[slot_range(0, 0).start + 20] ^= 1;
    put_file(&vfs, &vlog, &moved);
    assert_eq!(code(reopen(&vfs, "par")), "Corrupt", "txn 2 copied into the odd slot must not be used");
    let mut swapped = good.clone();
    swapped[0..4096].copy_from_slice(&good[4096..8192]);
    swapped[4096..8192].copy_from_slice(&slot0);
    put_file(&vfs, &vlog, &swapped);
    assert_eq!(code(reopen(&vfs, "par")), "Corrupt", "swapped slots are both in the wrong place");
    put_file(&vfs, &vlog, &good);
    assert_eq!(ok(reopen(&vfs, "par"), "open").snapshot().expect("snap").head().txn, 2);
}

/// Two abandoned txn-2 branches with the same offsets, lengths, head, and
/// local state; only a key's value and so the commit frame CRC differ.
#[test]
fn vidx_of_a_twin_branch_is_refused_by_the_commit_crc() {
    let (vfs, mut a) = mem_store("tw");
    commit_n(&mut a, 1);
    let put = |b: &mut LogBackend<MemVfs>, k: &[u8], v: &[u8]| {
        let mut x = ok(b.begin(WriteClass::Normal, big()), "begin");
        ok(x.kv_put(Kv::Dict, k, v), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit")
    };
    assert_eq!(put(&mut a, b"k", b"A").txn, 2);
    let len_a = ok(a.verify(VerifyLevel::Quick), "verify").log_bytes;
    let vidx = file("tw.vidx");
    let branch_a = vfs.contents(&vidx).expect("vidx");
    drop(a);
    let vlog = file("tw.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes[20] ^= 1;
    put_file(&vfs, &vlog, &bytes);
    // `.vidx` proves txn 2 committed: the owner removes it to go on at txn 1.
    assert!(slot_lost(reopen(&vfs, "tw")));
    vfs.remove(&vidx).expect("remove");
    let mut b = ok(reopen(&vfs, "tw"), "open");
    assert_eq!(b.snapshot().expect("snap").head().txn, 1);
    assert_eq!(put(&mut b, b"k", b"B").txn, 2);
    assert_eq!(ok(b.verify(VerifyLevel::Quick), "verify").log_bytes, len_a, "same offsets as branch A");
    assert_eq!(put(&mut b, b"z", b"3").txn, 3);
    drop(b);
    put_file(&vfs, &vidx, &branch_a);
    let c = ok(reopen(&vfs, "tw"), "open");
    let s = ok(c.snapshot(), "snapshot");
    assert_eq!(s.head().txn, 3);
    assert_eq!(ok(s.kv_get(Kv::Dict, b"k"), "get"), Some(b"B".to_vec()), "branch A's index leaked into branch B");
}

/// A memory file system whose `.open` shared locks and `.lock` exclusive
/// lock can be made to fail on demand.
#[derive(Clone, Default)]
struct Flaky {
    inner: MemVfs,
    fail_shared: Arc<AtomicUsize>,
    fail_writer: Arc<AtomicBool>,
}

struct FlakyFile {
    inner: MemFile,
    kind: u8,
    fail_shared: Arc<AtomicUsize>,
    fail_writer: Arc<AtomicBool>,
}

impl Vfs for Flaky {
    type File = FlakyFile;

    fn open(&self, path: &Path, mode: OpenMode) -> std::io::Result<FlakyFile> {
        let kind = match path.extension().and_then(|e| e.to_str()) {
            Some("open") => 1,
            Some("lock") => 2,
            _ => 0,
        };
        Ok(FlakyFile {
            inner: self.inner.open(path, mode)?,
            kind,
            fail_shared: self.fail_shared.clone(),
            fail_writer: self.fail_writer.clone(),
        })
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        self.inner.remove(path)
    }

    fn sync_dir(&self, d: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(d)
    }
}

impl VfsFile for FlakyFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
        self.inner.read_at(buf, off)
    }

    fn write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        self.inner.write_at(buf, off)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }

    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }

    fn len(&self) -> std::io::Result<u64> {
        self.inner.len()
    }

    fn try_lock(&self) -> std::io::Result<bool> {
        if self.kind == 2 && self.fail_writer.swap(false, Ordering::SeqCst) {
            return Err(std::io::Error::other("injected lock error"));
        }
        self.inner.try_lock()
    }

    fn try_lock_shared(&self) -> std::io::Result<bool> {
        if self.kind == 1
            && self
                .fail_shared
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            return Ok(false);
        }
        self.inner.try_lock_shared()
    }

    fn unlock(&self) -> std::io::Result<()> {
        self.inner.unlock()
    }
}

fn flaky_open(vfs: &Flaky, name: &str) -> Result<LogBackend<Flaky>> {
    LogBackend::open(vfs.clone(), dir(), name, config(SpaceLimits::default()))
}

#[test]
fn a_handle_that_cannot_take_back_its_shared_lock_closes() {
    let vfs = Flaky::default();
    let mut a = ok(LogBackend::create(vfs.clone(), dir(), "fl", config(SpaceLimits::default())), "create");
    commit_n(&mut a, 1);
    // Upgrade: another handle is open, and the shared lock is lost.
    {
        let _b = ok(flaky_open(&vfs, "fl"), "open");
        vfs.fail_shared.store(3, Ordering::SeqCst);
        assert_eq!(code(a.maintain()), "Busy");
        assert_eq!(code(a.snapshot()), "Invalid", "a handle without the shared lock must not serve reads");
        assert_eq!(code(a.begin(WriteClass::Normal, big())), "Invalid");
    }
    // Downgrade at the end of a maintenance session.
    let mut a = ok(flaky_open(&vfs, "fl"), "open");
    {
        let _m = ok(a.maintain(), "maintain");
        vfs.fail_shared.store(3, Ordering::SeqCst);
    }
    assert_eq!(code(a.snapshot()), "Invalid", "downgrade failed, the handle is closed");
    drop(a);
    // The writer lock fails with an error: the exclusive open lock is given back.
    let mut a = ok(flaky_open(&vfs, "fl"), "open");
    vfs.fail_writer.store(true, Ordering::SeqCst);
    assert_eq!(code(a.maintain()), "Io");
    let b = ok(flaky_open(&vfs, "fl"), "another handle opens after the failed maintain");
    ok(a.snapshot(), "a still has its shared lock");
    drop(b);
}

#[test]
fn open_with_the_wrong_config_leaves_a_pending_rewrite_alone() {
    let (vfs, mut a) = mem_store("wc");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    // Compaction drops what `main` does not reach; compare what it keeps.
    let objs = objs.split_off(3);
    let want = dump(&a, &objs);
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        vfs.fail_op(FaultOp::Rename, 0, ErrorKind::PermissionDenied);
        assert_eq!(code(m.rewrite(&plan, &TestWalker)), "Io");
    }
    drop(a);
    let pending = file("wc.rewrite-pending");
    assert!(vfs.contents(&pending).is_some());
    let mut other = config(SpaceLimits::default());
    other.store_uuid = [3; 16];
    assert_eq!(code(LogBackend::open(vfs.clone(), dir(), "wc", other)), "Invalid");
    assert!(vfs.contents(&pending).is_some(), "a wrong open must not touch the pending file");
    let b = ok(reopen(&vfs, "wc"), "open");
    assert_eq!(b.meta().generation, 0, "a compact's rewrite is removed, never renamed");
    assert!(vfs.contents(&pending).is_none());
    assert_eq!(dump(&b, &objs), want);
}

/// The last commit frame is damaged (content, not its CRC field): the index
/// file never decides which slot is valid. With `.vidx`, which proves the
/// last commit, the open refuses (`commit-slot-lost`) rather than drop it
/// in silence; without it the store opens at the previous state.
#[test]
fn damaged_last_commit_frame_reads_the_same_with_or_without_vidx() {
    let (vfs, mut a) = mem_store("tf");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let previous = dump(&a, &objs);
    objs.extend(commit_n(&mut a, 3));
    let end = ok(a.verify(VerifyLevel::Quick), "verify").log_bytes as usize;
    drop(a);
    let vlog = file("tf.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes[end - 100] ^= 0x04;
    put_file(&vfs, &vlog, &bytes);
    assert!(slot_lost(reopen(&vfs, "tf")), "open with .vidx");
    vfs.remove(&file("tf.vidx")).expect("remove");
    let b = ok(reopen(&vfs, "tf"), "open without .vidx");
    assert_eq!(dump(&b, &objs[..4]), previous);
}

/// Runs after each read of a `.vlog` length; returns whether to keep running.
type Hook = Arc<Mutex<Option<Box<dyn FnMut() -> bool + Send>>>>;

/// A file system that runs a hook right after the length of a `.vlog` file
/// is read: another process commits in between.
#[derive(Clone, Default)]
struct HookVfs {
    inner: MemVfs,
    hook: Hook,
}

struct HookFile {
    inner: MemFile,
    hook: Option<Hook>,
}

impl Vfs for HookVfs {
    type File = HookFile;

    fn open(&self, path: &Path, mode: OpenMode) -> std::io::Result<HookFile> {
        let vlog = path.extension().is_some_and(|e| e == "vlog");
        Ok(HookFile {
            inner: self.inner.open(path, mode)?,
            hook: vlog.then(|| self.hook.clone()),
        })
    }

    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }

    fn remove(&self, path: &Path) -> std::io::Result<()> {
        self.inner.remove(path)
    }

    fn sync_dir(&self, d: &Path) -> std::io::Result<()> {
        self.inner.sync_dir(d)
    }
}

impl VfsFile for HookFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
        self.inner.read_at(buf, off)
    }

    fn write_at(&self, buf: &[u8], off: u64) -> std::io::Result<()> {
        self.inner.write_at(buf, off)
    }

    fn set_len(&self, len: u64) -> std::io::Result<()> {
        self.inner.set_len(len)
    }

    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }

    fn len(&self) -> std::io::Result<u64> {
        let n = self.inner.len()?;
        if let Some(hook) = &self.hook {
            let mut guard = hook.lock().map_err(|_| std::io::Error::other("hook lock"))?;
            if let Some(h) = guard.as_mut()
                && !h()
            {
                *guard = None;
            }
        }
        Ok(n)
    }

    fn try_lock(&self) -> std::io::Result<bool> {
        self.inner.try_lock()
    }

    fn try_lock_shared(&self) -> std::io::Result<bool> {
        self.inner.try_lock_shared()
    }

    fn unlock(&self) -> std::io::Result<()> {
        self.inner.unlock()
    }
}

/// Another writer commits once or twice while a reader samples the file:
/// the reader must neither hide those commits later nor fail, and its own
/// next commit must not overwrite them.
#[test]
fn commits_during_a_slot_sample_are_never_overwritten() {
    for extra in [1u64, 2] {
        let vfs = HookVfs::default();
        let cfg = config(SpaceLimits::default());
        let mut a = ok(LogBackend::create(vfs.clone(), dir(), "race", cfg.clone()), "create");
        commit_n(&mut a, 1);
        let b = ok(LogBackend::open(vfs.inner.clone(), dir(), "race", cfg.clone()), "open b");
        let mut b = Some(b);
        *vfs.hook.lock().expect("hook") = Some(Box::new(move || {
            if let Some(mut b) = b.take() {
                for i in 0..extra {
                    let mut x = ok(b.begin(WriteClass::Normal, big()), "begin b");
                    ok(x.kv_put(Kv::Dict, format!("b{i}").as_bytes(), b"acknowledged"), "kv");
                    let h = x.head();
                    ok(x.commit(h, Durability::Full), "commit b");
                }
            }
            false
        }));
        let s = ok(a.snapshot(), "snapshot during the other commit");
        let first = s.head().txn;
        drop(s);
        assert!(vfs.hook.lock().expect("hook").is_none(), "the hook ran");
        let s = ok(a.snapshot(), "snapshot after");
        assert_eq!(s.head().txn, 1 + extra, "later snapshots see the other commits (first saw {first})");
        drop(s);
        let r = {
            let mut x = ok(a.begin(WriteClass::Normal, big()), "begin a");
            ok(x.kv_put(Kv::Dict, b"a", b"mine"), "kv");
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit a")
        };
        assert_eq!(r.txn, 2 + extra);
        let c = ok(LogBackend::open(vfs.inner.clone(), dir(), "race", cfg), "open c");
        let s = ok(c.snapshot(), "snapshot");
        for i in 0..extra {
            assert_eq!(ok(s.kv_get(Kv::Dict, format!("b{i}").as_bytes()), "get"), Some(b"acknowledged".to_vec()));
        }
        assert_eq!(ok(s.kv_get(Kv::Dict, b"a"), "get"), Some(b"mine".to_vec()));
        drop(s);
        ok(c.verify(VerifyLevel::Full), "verify");
    }
}

/// Another writer commits twice after every length read of one snapshot, so
/// retrying the sample cannot hide a wrong order of reads: slots must be
/// read before the length, and the first sample must settle.
#[test]
fn every_sample_of_one_snapshot_races_with_two_commits() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let vfs = HookVfs::default();
    let cfg = config(SpaceLimits::default());
    let mut a = ok(LogBackend::create(vfs.clone(), dir(), "race2", cfg.clone()), "create");
    commit_n(&mut a, 1);
    let mut b = ok(LogBackend::open(vfs.inner.clone(), dir(), "race2", cfg.clone()), "open b");
    let armed = Arc::new(AtomicBool::new(true));
    let made = Arc::new(AtomicU64::new(0));
    let (hook_armed, hook_made) = (armed.clone(), made.clone());
    *vfs.hook.lock().expect("hook") = Some(Box::new(move || {
        if !hook_armed.load(Ordering::SeqCst) {
            return false;
        }
        for _ in 0..2 {
            let n = hook_made.fetch_add(1, Ordering::SeqCst);
            let mut x = ok(b.begin(WriteClass::Normal, big()), "begin b");
            ok(x.kv_put(Kv::Dict, format!("b{n}").as_bytes(), b"acknowledged"), "kv");
            let h = x.head();
            ok(x.commit(h, Durability::Full), "commit b");
        }
        true
    }));
    let s = ok(a.snapshot(), "snapshot while every sample races");
    armed.store(false, Ordering::SeqCst);
    drop(s);
    let made = made.load(Ordering::SeqCst);
    assert!(made >= 2, "the hook ran");
    let r = {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin a");
        ok(x.kv_put(Kv::Dict, b"a", b"mine"), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit a")
    };
    assert_eq!(r.txn, 2 + made, "the writer builds on every acknowledged commit");
    let c = ok(LogBackend::open(vfs.inner.clone(), dir(), "race2", cfg), "open c");
    let s = ok(c.snapshot(), "snapshot");
    for n in 0..made {
        assert_eq!(ok(s.kv_get(Kv::Dict, format!("b{n}").as_bytes()), "get"), Some(b"acknowledged".to_vec()));
    }
    assert_eq!(ok(s.kv_get(Kv::Dict, b"a"), "get"), Some(b"mine".to_vec()));
    drop(s);
    ok(c.verify(VerifyLevel::Full), "verify");
}

#[test]
fn growth_is_checked_again_at_commit() {
    let probe = ok(mem_store("gp").1.space(), "space").file_bytes;
    let limits = SpaceLimits {
        max_file_bytes: probe + 5_000,
        warn_file_bytes: probe + 4_000,
        reserve_percent: 10,
        emergency_bytes: 100,
    };
    let vfs = MemVfs::new();
    let mut a = ok(LogBackend::create(vfs.clone(), dir(), "gr", config(limits)), "create");
    let understated = SpaceBudget {
        write_bytes: 1 << 20,
        growth_bytes: 0,
        rewrite_bytes: 0,
        emergency: false,
    };
    let mut x = ok(a.begin(WriteClass::Normal, understated), "begin with zero growth");
    ok(x.put_object(ObjKind::BLOB, &[1; 8_000]), "put");
    let h = x.head();
    assert_eq!(code(x.commit(h, Durability::Full)), "Full/Growth");
    let r = ok(a.space(), "space");
    assert_eq!(r.file_bytes, probe, "nothing was written");
    let mut x = ok(a.begin(WriteClass::Remedy, understated), "remedy with zero growth");
    ok(x.put_object(ObjKind::BLOB, &[2; 8_000]), "put");
    let h = x.head();
    assert_eq!(code(x.commit(h, Durability::Full)), "Full/ReserveInsufficient");
}

#[test]
fn the_estimate_covers_the_step_commit_adds() {
    let (_vfs, mut a) = mem_store("st1");
    // Every body length, so the padding takes every possible size.
    for len in 1..=512u64 {
        let body = format!("{len:04} {}", "c".repeat(len as usize)).into_bytes();
        let est = ok(
            a.estimate(&ChangeSize {
                objects: 1,
                object_bytes: body.len() as u64,
                ..ChangeSize::default()
            }),
            "estimate",
        );
        let mut x = ok(a.begin(WriteClass::Normal, est), "begin");
        let c = ok(x.put_object(ObjKind::COMMIT, &body), "put");
        let t = x.head().time_ms + 1;
        ok(x.commit(head(c, t), Durability::Full), "commit with a new head adds one step");
    }
}

#[test]
fn every_transaction_ends_on_a_sector() {
    let (vfs, mut a) = mem_store("sec");
    assert_eq!(ok(a.verify(VerifyLevel::Quick), "verify").log_bytes % 512, 0, "creation");
    let mut objs = Vec::new();
    for i in 0..12u64 {
        let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
        for j in 0..i {
            objs.push(ok(x.put_object(ObjKind::BLOB, &vec![j as u8; (37 * i + 11 * j) as usize]), "put"));
        }
        ok(x.kv_put(Kv::Dict, &i.to_be_bytes(), &vec![7; i as usize * 13]), "kv");
        let h = x.head();
        ok(x.commit(h, Durability::Full), "commit");
        assert_eq!(ok(a.verify(VerifyLevel::Quick), "verify").log_bytes % 512, 0, "txn {}", i + 1);
    }
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        ok(m.rewrite(&plan, &TestWalker), "rewrite");
    }
    assert_eq!(ok(a.verify(VerifyLevel::Full), "verify").log_bytes % 512, 0, "rewritten file");
    // A torn first sector of the next transaction leaves the committed state.
    let want = dump(&a, &objs);
    let end = ok(a.verify(VerifyLevel::Quick), "verify").log_bytes as usize;
    drop(a);
    let vlog = file("sec.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes.resize(end + 512, 0xA5);
    put_file(&vfs, &vlog, &bytes);
    assert_eq!(dump(&ok(reopen(&vfs, "sec"), "open"), &objs), want);
}

#[test]
fn a_newer_format_slot_refuses_the_whole_file() {
    let (vfs, mut a) = mem_store("nf");
    commit_n(&mut a, 1);
    commit_n(&mut a, 2);
    drop(a);
    // Slot 1 holds the older txn 1; make it a valid slot of format 9.0.
    let vlog = file("nf.vlog");
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    for copy in [4096usize, 4096 + 2048] {
        bytes[copy + 8] = 9;
        let crc = cretula::crc32c::crc32c(&bytes[copy..copy + 252]);
        bytes[copy + 252..copy + 256].copy_from_slice(&crc.to_le_bytes());
    }
    put_file(&vfs, &vlog, &bytes);
    assert_eq!(code(reopen(&vfs, "nf")), "Unsupported");
}

#[test]
fn directory_sync_failure_after_a_rewrite_closes_the_handle() {
    let (vfs, mut a) = mem_store("ds");
    let mut objs = commit_n(&mut a, 1);
    objs.extend(commit_n(&mut a, 2));
    let objs = objs.split_off(3);
    let want = dump(&a, &objs);
    let plan = compact_plan(&a);
    {
        let mut m = ok(a.maintain(), "maintain");
        vfs.fail_op(FaultOp::SyncDir, 0, ErrorKind::Other);
        assert_eq!(code(m.rewrite(&plan, &TestWalker)), "Io");
    }
    assert_eq!(code(a.snapshot()), "Invalid", "unknown durability of the new name: no more service");
    assert_eq!(code(a.begin(WriteClass::Normal, big())), "Invalid");
    let b = ok(reopen(&vfs, "ds"), "reopen syncs the directory");
    assert_eq!(b.meta().generation, 1);
    assert_eq!(dump(&b, &objs), want);
}

#[test]
fn a_purge_leaves_no_index_file_of_the_old_generation() {
    let (vfs, mut a) = mem_store("pv");
    let objs = commit_n(&mut a, 1);
    let secret = format!("record {}", 1).into_bytes();
    let pid = Hash([4; 32]);
    {
        let mut m = ok(a.maintain(), "maintain");
        let mut x = ok(m.begin(WriteClass::Remedy, big()), "begin");
        ok(x.mask_object(&objs[0], &DigestHasher::mask(&secret)), "mask");
        ok(
            x.set_local(LocalChange::SetRewrite(cretula::storage::RewriteState::Masked {
                purge_id: pid,
                plan_hash: Hash([5; 32]),
            })),
            "state",
        );
        let h = x.head();
        ok(x.commit(h, Durability::Full), "P1");
    }
    let old_index = vfs.contents(&file("pv.vidx")).expect("vidx");
    let mut plan = compact_plan(&a);
    plan.purpose = RewritePurpose::Purge { purge_id: pid };
    {
        let mut m = ok(a.maintain(), "maintain");
        for _ in 0..4 {
            vfs.fail_op(FaultOp::Rename, 1, ErrorKind::PermissionDenied);
        }
        ok(m.rewrite(&plan, &TestWalker), "purge");
    }
    assert_ne!(vfs.contents(&file("pv.vidx")), Some(old_index), "the old generation's index is gone");
    assert!(vfs.contents(&file("pv.vidx")).is_none(), "the new index could not be renamed into place");
}

// ---------------------------------------------------------------- real machines

/// Power-cut check for one machine and file system. Not run by default.
///
/// Who runs it: whoever owns the machine. Where: each platform the store
/// claims to support (macOS on APFS, Linux on ext4 or xfs, Windows on NTFS,
/// Android), on a disposable machine with a separate test disk. How:
///
/// 1. `CRETULA_POWER_DIR=<dir on the test disk> CRETULA_POWER_PHASE=write
///    cargo test --release --test storage_log durability_power_cut -- --ignored --nocapture | tee <log on another disk or over ssh>`
///    commits forever (a compact rewrite every 50 commits) and prints
///    `ACK <txn> <generation>` after each receipt.
/// 2. Cut the power (not a clean shutdown) at least 20 times in each of
///    these windows: while writing, between the two syncs, right after a
///    receipt, and during a rewrite. Keep the printed log off the test disk.
/// 3. After each boot: `CRETULA_POWER_PHASE=check CRETULA_POWER_LAST_ACK=<last ACK txn>`
///    with the same directory. The store must open, pass `verify(Full)`, and
///    hold at least the last acknowledged txn (one more is allowed).
///
/// Passing on one machine proves the sync, directory-sync, and rename
/// behaviour of that device and file system only.
#[test]
#[ignore]
fn durability_power_cut() {
    let Ok(d) = std::env::var("CRETULA_POWER_DIR") else {
        println!("set CRETULA_POWER_DIR and CRETULA_POWER_PHASE");
        return;
    };
    let d = PathBuf::from(d);
    let cfg = config(SpaceLimits::default());
    match std::env::var("CRETULA_POWER_PHASE").as_deref() {
        Ok("write") => {
            std::fs::create_dir_all(&d).expect("dir");
            let mut a = match LogBackend::open(OsVfs, &d, "power", cfg.clone()) {
                Ok(a) => a,
                Err(_) => ok(LogBackend::create(OsVfs, &d, "power", cfg), "create"),
            };
            let mut n = 0u64;
            loop {
                n += 1;
                let mut x = ok(a.begin(WriteClass::Normal, big()), "begin");
                ok(x.put_object(ObjKind::BLOB, format!("power {n} {}", "p".repeat(3000)).as_bytes()), "put");
                ok(x.kv_put(Kv::Dict, &n.to_be_bytes(), b"acked"), "kv");
                let h = x.head();
                let r = ok(x.commit(h, Durability::Full), "commit");
                println!("ACK {} {}", r.txn, a.meta().generation);
                if n.is_multiple_of(50) {
                    let plan = compact_plan(&a);
                    let mut m = ok(a.maintain(), "maintain");
                    ok(m.rewrite(&plan, &TestWalker), "rewrite");
                    drop(m);
                    println!("ACK-REWRITE {}", a.meta().generation);
                }
            }
        }
        Ok("check") => {
            let last: u64 = std::env::var("CRETULA_POWER_LAST_ACK").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
            let a = ok(LogBackend::open(OsVfs, &d, "power", cfg), "open after the power cut");
            ok(a.verify(VerifyLevel::Full), "verify after the power cut");
            let txn = ok(a.snapshot(), "snapshot").head().txn;
            assert!(txn >= last && txn <= last + 1, "acknowledged txn {last}, found {txn}");
            println!("OK txn {txn} (last acknowledged {last})");
        }
        _ => println!("CRETULA_POWER_PHASE must be write or check"),
    }
}

#[test]
fn snapshot_keeps_ordered_index_without_full_copy() {
    for count in [1_000u64, 10_000] {
        let (vfs, mut writer) = mem_store("shared-index");
        let budget = SpaceBudget::new(8 << 20);
        let mut txn = ok(writer.begin(WriteClass::Normal, budget), "seed transaction");
        for i in 0..count {
            let key = i.to_be_bytes();
            ok(txn.put_object(ObjKind::RECORD, &key), "seed object");
            ok(txn.kv_put(Kv::Dict, &key, b"old"), "seed key");
        }
        let h = txn.head();
        ok(txn.commit(h, Durability::Full), "seed commit");
        let watcher = ok(reopen(&vfs, "shared-index"), "watching handle");
        let old = ok(watcher.snapshot(), "old snapshot");
        let lower = (count - 3).to_be_bytes();
        let upper = (count + 1).to_be_bytes();
        let scan = |view: &dyn BackendRead| {
            let mut keys = Vec::new();
            ok(view.kv_scan(Kv::Dict, KeyRange::new(Some(&lower), Some(&upper)), &mut |k, v| {
                keys.push((k.to_vec(), v.to_vec()));
                ScanStep::Continue
            }), "scan");
            keys
        };

        let mut txn = ok(writer.begin(WriteClass::Normal, budget), "small transaction");
        let removed = (count - 2).to_be_bytes();
        let inserted = count.to_be_bytes();
        ok(txn.kv_put(Kv::Dict, &lower, b"new"), "overwrite");
        ok(txn.kv_del(Kv::Dict, &removed), "delete");
        ok(txn.kv_put(Kv::Dict, &inserted, b"tail"), "insert");
        ok(txn.put_object(ObjKind::RECORD, b"new record"), "new object");
        let expected = vec![
            (lower.to_vec(), b"new".to_vec()),
            ((count - 1).to_be_bytes().to_vec(), b"old".to_vec()),
            (inserted.to_vec(), b"tail".to_vec()),
        ];
        assert_eq!(scan(&*txn), expected, "read own writes in byte order");
        let h = txn.head();
        ok(txn.commit(h, Durability::Full), "small commit");
        #[cfg(feature = "fault-injection")]
        let new = {
            let (view, work) = cretula::storage::growth_probe::measure(|| watcher.snapshot());
            assert!((1..96).contains(&work.node_copies), "{work:?}");
            ok(view, "new snapshot")
        };
        #[cfg(not(feature = "fault-injection"))]
        let new = ok(watcher.snapshot(), "new snapshot");
        assert_eq!(scan(&*new), expected);
        assert_eq!(scan(&*old), (count - 3..count).map(|k| (k.to_be_bytes().to_vec(), b"old".to_vec())).collect::<Vec<_>>());
        let from = StepId { txn: 2, index: 0 };
        ok(old.log_scan(from, &mut |_| panic!("old snapshot sees the new publish")), "old log");
        let mut records = Vec::new();
        ok(new.log_scan(from, &mut |r| { records.push(*r); ScanStep::Stop }), "new log");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, from);
    }
}

#[test]
fn refresh_reads_only_verified_tail() {
    for count in [10, 100] {
        let (vfs, mut writer) = mem_store("refresh-tail");
        for i in 0..count {
            commit_n(&mut writer, i);
        }
        let watcher = ok(reopen(&vfs, "refresh-tail"), "watching handle");
        let old = ok(watcher.snapshot(), "before append");
        let added = commit_n(&mut writer, count);
        #[cfg(feature = "fault-injection")]
        let new = {
            let (view, work) = cretula::storage::growth_probe::measure(|| watcher.snapshot());
            assert_eq!(work.tail_checks, 0, "{work:?}");
            assert!((1..=6).contains(&work.parsed_frames), "{work:?}");
            assert_eq!(work.object_hashes, 3, "{work:?}");
            ok(view, "incremental snapshot")
        };
        #[cfg(not(feature = "fault-injection"))]
        let new = ok(watcher.snapshot(), "incremental snapshot");
        let fresh = ok(reopen(&vfs, "refresh-tail"), "full reopen");
        let fresh = ok(fresh.snapshot(), "reopened state");
        assert_eq!(fresh.head(), new.head());
        assert_eq!(fresh.local(), new.local());
        assert!(ok(old.object(&added[0]), "old object").is_none());
        assert!(ok(new.object(&added[0]), "new object").is_some());
    }
}
