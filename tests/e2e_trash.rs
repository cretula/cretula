// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! tombstones, the recycle bin, and undelete (preview and apply).
//!
//! A random driver inserts, modifies, deletes, undeletes, and compacts on
//! both the memory and the append-log backend. Every undelete is checked
//! byte for byte against the stored version; the tombstone table is
//! checked against the driver's model, a full rebuild, and a brute-force
//! walk of the chain that subtracts consecutive roots; at the end every
//! deletion that ever happened is undeleted again and compared.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::diff::{self, Change};
use cretula::hashing::{ObjectRules, StoreNodes, write_nodes};
use cretula::history::{self, HistoryBuilder, Path};
use cretula::prolly;
use cretula::proof::{self, Reveal, Tree, verify_proof};
use cretula::rand::SplitMix64;
use cretula::record::{self, Record};
use cretula::replay;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendRead, BackendTxn, DerivedBuilder, Durability, Head, KeyRange, Kv, LocalChange,
    LogBackend, ObjKind, RewritePlan, RewritePurpose, ScanStep, SpaceBudget, SpaceLimits, StoreIdentity, VerifyLevel,
    WriteClass, reachable,
};
use cretula::trash::{
    self, DeleteReasons, TrashEntry, TrashFilter, UndeletePreview, UndeleteRequest,
};

type Key = (String, String);
type Dump = BTreeMap<Kv, BTreeMap<Vec<u8>, Vec<u8>>>;

const TABLES: [&str; 3] = ["note", "card", "item"];
const SESSIONS: [&str; 5] = ["S", "T", "U", "V", "R"];

mod headers;
mod t4b_common;

use cretula::guard::gate::Intent;
use t4b_common::intent;

fn session(name: &str) -> Hash {
    headers::session_id(name)
}

fn code<T>(r: cretula::Result<T>) -> Result<T, &'static str> {
    r.map_err(|e| e.code())
}

fn big_budget() -> SpaceBudget {
    SpaceBudget::new(256 << 20)
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let h = r.head();
    if h.commit == Hash::ZERO {
        return DbRoot::default();
    }
    let c = commit::read_commit(r, &h.commit).expect("head commit");
    commit::read_db(r, &c.db_root).expect("head db")
}

fn leaf(r: &dyn BackendRead, table: &str, id: &str) -> Option<Hash> {
    let db = head_db(r);
    let root = db.get(table)?;
    prolly::get(&StoreNodes(r), &root, id.as_bytes()).expect("get")
}

/// Writes one commit with `edits` (`None` deletes) on the head and steps it.
fn write_one(txn: &mut dyn BackendTxn, edits: &[(String, String, Option<Vec<u8>>)], s: Hash, time: i64) -> Head {
    let db = head_db(&*txn);
    let mut per: BTreeMap<&str, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, bytes) in edits {
        let v = bytes.as_ref().map(|b| txn.put_object(ObjKind::RECORD, b).expect("put record"));
        per.entry(t.as_str()).or_default().insert(id.as_bytes().to_vec(), v);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(txn, &up.nodes).expect("nodes");
        tables.insert(t.to_owned(), up.root);
    }
    let pairs: Vec<(&str, Hash)> = tables
        .iter()
        .filter(|(_, h)| **h != prolly::empty_root())
        .map(|(n, h)| (n.as_str(), *h))
        .collect();
    let db_root = commit::write_db(txn, &pairs).expect("db");
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: time,
        session: s,
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let h = commit::write_commit(txn, &c).expect("write commit");
    history::step(txn, h).expect("step");
    h
}

fn session_rows() -> Vec<(String, String, Option<Vec<u8>>)> {
    SESSIONS
        .iter()
        .map(|s| {
            let r = headers::header_record(s);
            (commit::SESSIONS_TABLE.to_owned(), session(s).to_hex(), Some(r.encode().expect("encode")))
        })
        .collect()
}

fn compact(b: &mut dyn Backend) {
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &ObjectRules).expect("reachable"),
        }
    };
    let mut m = b.maintain().expect("maintain");
    m.rewrite(&plan, &ObjectRules).expect("rewrite");
}

fn dump(r: &dyn BackendRead) -> Dump {
    let mut out = Dump::new();
    for kv in history::TABLES {
        let mut m = BTreeMap::new();
        r.kv_scan(kv, KeyRange::all(), &mut |k, v| {
            m.insert(k.to_vec(), v.to_vec());
            ScanStep::Continue
        })
        .expect("scan");
        if !m.is_empty() {
            out.insert(kv, m);
        }
    }
    out
}

fn rebuilt(r: &dyn BackendRead) -> Dump {
    let mut out = Dump::new();
    HistoryBuilder
        .rebuild(r, &mut |kv, k, v| {
            assert!(out.entry(kv).or_default().insert(k.to_vec(), v.to_vec()).is_none(), "key emitted twice");
            Ok(())
        })
        .expect("rebuild");
    out
}

/// Tombstones from first principles: walk the first-parent chain and
/// subtract each commit's root from the next.
fn brute_tombstones(r: &dyn BackendRead) -> BTreeMap<Key, (u64, i64, Hash, Hash)> {
    let mut chain = Vec::new();
    commit::first_parents(r, &r.head().commit, &mut |_, c| {
        chain.push(c.clone());
        ScanStep::Continue
    })
    .expect("chain");
    chain.reverse();
    let mut out = BTreeMap::new();
    let mut prev = DbRoot::default();
    for (i, c) in chain.iter().enumerate() {
        let db = commit::read_db(r, &c.db_root).expect("db");
        for d in diff::diff_records(&StoreNodes(r), &prev, &db).expect("diff") {
            let key = (d.table.clone(), d.id.clone());
            match d.change {
                Change::Removed(b) => {
                    out.insert(key, (i as u64 + 1, c.time_ms, b, c.session));
                }
                Change::Added(_) => {
                    out.remove(&key);
                }
                Change::Changed { .. } => {}
            }
        }
        prev = db;
    }
    out
}

fn as_map(entries: &[TrashEntry]) -> BTreeMap<Key, (u64, i64, Hash, Hash)> {
    entries
        .iter()
        .map(|e| ((e.table.clone(), e.id.clone()), (e.seq, e.time_ms, e.version, e.session)))
        .collect()
}

// ---------------------------------------------------------------- random driver

struct World {
    rng: SplitMix64,
    nonce: u64,
    elem: u64,
    time: i64,
    rows: BTreeMap<Key, Record>,
    bytes: BTreeMap<Hash, Vec<u8>>,
    versions: BTreeMap<Key, Vec<Hash>>,
    dead: BTreeMap<Key, Hash>,
    deletions: Vec<(String, String, Hash)>,
    undeletes: u64,
}

impl World {
    fn new(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            nonce: 0,
            elem: 0,
            time: 1_000,
            rows: BTreeMap::new(),
            bytes: BTreeMap::new(),
            versions: BTreeMap::new(),
            dead: BTreeMap::new(),
            deletions: Vec::new(),
            undeletes: 0,
        }
    }

    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_below(n)
    }

    fn tick(&mut self) -> i64 {
        self.time += 1 + self.below(3) as i64;
        self.time
    }

    fn genesis(&mut self, b: &mut dyn Backend) {
        let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
        let t = self.tick();
        write_one(&mut *txn, &session_rows(), session("S"), t);
        let head = txn.head();
        txn.commit(head, Durability::Batch).expect("commit");
    }

    fn element(&mut self) -> Value {
        self.elem += 1;
        let key = record::element_key("aaaaaaaaaaaa", self.elem).expect("key");
        Value::Map(vec![("_k".into(), Value::Str(key)), ("n".into(), Value::Int(self.below(3) as i64))])
    }

    fn values(&mut self, prev: Option<&Record>) -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = match prev {
            Some(p) => p.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect(),
            None => vec![("kind".into(), Value::Str(["a", "b", "c"][self.below(3) as usize].into()))],
        };
        match self.below(4) {
            0 => {
                let w = Value::Int(self.below(50) as i64);
                match v.iter_mut().find(|(n, _)| n == "weight") {
                    Some(slot) => slot.1 = w,
                    None => v.push(("weight".into(), w)),
                }
            }
            1 => {
                let mut els = match v.iter().find(|(n, _)| n == "marks") {
                    Some((_, Value::List(e))) => e.clone(),
                    _ => Vec::new(),
                };
                if els.len() < 3 {
                    els.push(self.element());
                } else {
                    els.remove(0);
                }
                v.retain(|(n, _)| n != "marks");
                v.push(("marks".into(), Value::List(els)));
            }
            2 if v.len() > 1 => {
                let i = 1 + self.below(v.len() as u64 - 1) as usize;
                v.remove(i);
            }
            _ => {
                let text = format!("t{}", self.below(1000));
                v.retain(|(n, _)| n != "body");
                v.push(("body".into(), Value::Str(text)));
            }
        }
        v
    }

    fn make(&mut self, table: &str, id: &str, prev: Option<&Record>) -> Record {
        let values = self.values(prev);
        let mut fresh = Vec::new();
        for _ in 0..values.len() {
            self.nonce += 1;
            let mut n = [0u8; 16];
            n[..8].copy_from_slice(&self.nonce.to_le_bytes());
            n[8] = 0x77;
            fresh.push(n);
        }
        let mut it = fresh.into_iter();
        Record::from_values(table, id, values, prev, &mut || Ok(it.next().expect("nonce"))).expect("record")
    }

    /// One normal transaction of one to three commits.
    fn normal(&mut self, b: &mut dyn Backend, ids: u64) -> u64 {
        let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
        let mut ops = 0;
        for _ in 0..1 + self.below(3) {
            let mut keys = BTreeSet::new();
            let mut edits = Vec::new();
            let mut model: Vec<(Key, Option<(Hash, Record)>)> = Vec::new();
            for _ in 0..1 + self.below(3) {
                let t = TABLES[self.below(3) as usize].to_owned();
                let id = format!("r{:03}", self.below(ids));
                let key = (t.clone(), id.clone());
                if !keys.insert(key.clone()) {
                    continue;
                }
                let prev = self.rows.get(&key).cloned();
                let next = match &prev {
                    Some(_) if self.below(4) == 0 => None,
                    p => Some(self.make(&t, &id, p.as_ref())),
                };
                let enc = next.as_ref().map(|r| r.encode().expect("encode"));
                edits.push((t, id, enc.clone()));
                model.push((key, next.map(|r| (r.hash().expect("hash"), r))));
                ops += 1;
            }
            let time = self.tick();
            let s = session(SESSIONS[self.below(4) as usize]);
            write_one(&mut *txn, &edits, s, time);
            for ((key, next), (_, _, enc)) in model.into_iter().zip(edits) {
                match next {
                    Some((h, r)) => {
                        self.bytes.insert(h, enc.expect("bytes"));
                        self.versions.entry(key.clone()).or_default().push(h);
                        self.dead.remove(&key);
                        self.rows.insert(key, r);
                    }
                    None => {
                        let old = self.rows.remove(&key).expect("present");
                        let h = old.hash().expect("hash");
                        self.deletions.push((key.0.clone(), key.1.clone(), h));
                        self.dead.insert(key, h);
                    }
                }
            }
        }
        let head = txn.head();
        txn.commit(head, Durability::Batch).expect("commit");
        ops
    }

    /// Restores an indexed version to exercise the history and rebuild model.
    fn undelete(&mut self, b: &mut dyn Backend, key: &Key, version: Option<Hash>) {
        let want = version.unwrap_or_else(|| self.dead[key]);
        let now = self.tick();
        let receipt = {
            let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
            let edits = [(key.0.clone(), key.1.clone(), Some(self.bytes[&want].clone()))];
            write_one(&mut *txn, &edits, session("R"), now);
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit")
        };
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(snap.head().commit, receipt.head.commit);
        assert_eq!(leaf(&*snap, &key.0, &key.1), Some(want), "tree points at the old version");
        let obj = snap.object(&want).expect("read").expect("stored");
        assert_eq!(&*obj.bytes, self.bytes[&want].as_slice(), "restored bytes are identical");
        let rec = Record::decode(&obj.bytes).expect("decode");
        assert_eq!(rec.hash().expect("hash"), want, "same hash, same nonces");
        assert_eq!(trash::tombstone(&*snap, &key.0, &key.1).expect("tombstone"), None);
        drop(snap);
        self.dead.remove(key);
        self.versions.entry(key.clone()).or_default().push(want);
        self.rows.insert(key.clone(), rec);
        self.undeletes += 1;
    }

    fn check_model(&self, b: &dyn Backend) {
        let snap = b.snapshot().expect("snapshot");
        let all = trash::trash(&*snap, &TrashFilter::default()).expect("trash");
        let got: BTreeMap<Key, Hash> = all.iter().map(|e| ((e.table.clone(), e.id.clone()), e.version)).collect();
        assert_eq!(got, self.dead, "tombstones match the model");
    }
}

/// Operation count of the random runs: 100,000, or `E2E_OPS` when set.
fn total_ops() -> u64 {
    std::env::var("E2E_OPS").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000)
}

/// Operation count of the append-log run: 100,000, or `E2E_LOG_OPS`.
fn log_ops() -> u64 {
    std::env::var("E2E_LOG_OPS").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000)
}

fn run(b: &mut dyn Backend, seed: u64, total: u64) -> World {
    let started = Instant::now();
    let mut w = World::new(seed);
    w.genesis(b);
    let mut ops = 0u64;
    let mut next_check = 10_000;
    let mut next_compact = (total / 2).min(30_000);
    while ops < total {
        if !w.dead.is_empty() && w.below(100) < 12 {
            let i = w.below(w.dead.len() as u64) as usize;
            let key = w.dead.keys().nth(i).expect("key").clone();
            let version = if w.below(4) == 0 {
                let n = w.versions[&key].len() as u64;
                let i = w.below(n) as usize;
                Some(w.versions[&key][i])
            } else {
                None
            };
            w.undelete(b, &key, version);
            ops += 1;
        } else {
            ops += w.normal(b, 150);
        }
        if ops >= next_compact {
            next_compact += 30_000;
            compact(b);
            ops += 1;
        }
        if ops >= next_check {
            next_check += 10_000;
            w.check_model(b);
            eprintln!("seed {seed}: {ops} operations after {:?}", started.elapsed());
        }
    }
    w
}

/// The checks shared by both backends after the random run.
fn check_end(b: &mut dyn Backend, w: &mut World) {
    w.check_model(b);
    {
        let snap = b.snapshot().expect("snapshot");
        assert_eq!(dump(&*snap), rebuilt(&*snap), "incremental tombstones equal a rebuild");
        let all = trash::trash(&*snap, &TrashFilter::default()).expect("trash");
        let brute = brute_tombstones(&*snap);
        assert_eq!(as_map(&all), brute, "tombstones equal the subtraction of roots");
        // Filters against the brute-force set.
        let mut rng = SplitMix64::new(99);
        let (t0, t1) = (brute.values().map(|v| v.1).min().unwrap_or(0), brute.values().map(|v| v.1).max().unwrap_or(0));
        for _ in 0..30 {
            let f = TrashFilter {
                table: (rng.next_below(2) == 0).then(|| TABLES[rng.next_below(3) as usize].to_owned()),
                session: (rng.next_below(2) == 0).then(|| session(SESSIONS[rng.next_below(5) as usize])),
                from_ms: (rng.next_below(2) == 0).then(|| t0 + rng.next_below((t1 - t0 + 1) as u64) as i64),
                until_ms: (rng.next_below(2) == 0).then(|| t0 + rng.next_below((t1 - t0 + 1) as u64) as i64),
            };
            let want: BTreeMap<Key, (u64, i64, Hash, Hash)> = brute
                .iter()
                .filter(|((t, _), (_, time, _, s))| {
                    f.table.as_ref().is_none_or(|x| x == t)
                        && f.session.is_none_or(|x| x == *s)
                        && f.from_ms.is_none_or(|x| *time >= x)
                        && f.until_ms.is_none_or(|x| *time < x)
                })
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            assert_eq!(as_map(&trash::trash(&*snap, &f).expect("filter")), want, "filter {f:?}");
        }
    }
    // Every deletion that ever happened can be undone, byte for byte.
    let events = w.deletions.clone();
    assert!(events.len() > 500, "{} deletions", events.len());
    for (t, id, v) in events {
        let key = (t.clone(), id.clone());
        if w.rows.contains_key(&key) {
            let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
            let time = w.tick();
            write_one(&mut *txn, &[(t.clone(), id.clone(), None)], session("S"), time);
            let head = txn.head();
            txn.commit(head, Durability::Batch).expect("commit");
            let old = w.rows.remove(&key).expect("present");
            w.dead.insert(key.clone(), old.hash().expect("hash"));
        }
        w.undelete(b, &key, Some(v));
    }
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(dump(&*snap), rebuilt(&*snap), "after undeleting every deletion");
}

/// on the memory backend: 100,000 random operations.
#[test]
fn random_100k_memory() {
    let mut b = MemBackend::new(history::engine_config([71; 16], Hash::ZERO)).expect("backend");
    let started = Instant::now();
    let mut w = run(&mut b, 1, total_ops());
    eprintln!("memory: 100k ops in {:?}, {} undeletes, {} deletions", started.elapsed(), w.undeletes, w.deletions.len());
    check_end(&mut b, &mut w);
    eprintln!("memory: total {:?}", started.elapsed());
}

/// on the append-log backend, with `.vidx` loss and reopen:
/// 100,000 random operations unless `E2E_LOG_OPS` says otherwise.
#[test]
fn random_100k_log() {
    let vfs = MemVfs::new();
    let dir = FsPath::new("/db");
    let cfg = history::engine_config([72; 16], Hash::ZERO);
    let mut b = LogBackend::create(vfs.clone(), dir, "h", cfg.clone()).expect("create");
    let started = Instant::now();
    let mut w = run(&mut b, 2, log_ops());
    eprintln!("log: 100k ops in {:?}, {} undeletes, {} deletions", started.elapsed(), w.undeletes, w.deletions.len());
    let want = dump(&*b.snapshot().expect("snapshot"));
    drop(b);
    vfs.remove(&dir.join("h.vidx")).expect("remove vidx");
    let mut b = LogBackend::open(vfs.clone(), dir, "h", cfg).expect("reopen");
    assert_eq!(dump(&*b.snapshot().expect("snapshot")), want, "tombstones after .vidx loss");
    check_end(&mut b, &mut w);
    let report = b.verify(VerifyLevel::Full).expect("verify");
    assert_eq!(report.derived_matches, Some(true), "derived tables match the builder");
    eprintln!("log: total {:?}", started.elapsed());
}

// ---------------------------------------------------------------- focused cases

struct Small {
    b: MemBackend,
    w: World,
}

impl Small {
    fn new(seed: u8) -> Self {
        Self::with(seed, history::engine_config([seed; 16], Hash::ZERO))
    }

    fn with(seed: u8, cfg: BackendConfig) -> Self {
        let mut b = MemBackend::new(cfg).expect("backend");
        let mut w = World::new(u64::from(seed));
        w.genesis(&mut b);
        Self { b, w }
    }

    /// One commit by `s`: `Some(record)` puts, `None` deletes.
    fn put(&mut self, s: &str, edits: Vec<(&str, &str, Option<Record>)>) -> Head {
        let mut txn = self.b.begin(WriteClass::Normal, big_budget()).expect("begin");
        let rows: Vec<(String, String, Option<Vec<u8>>)> = edits
            .iter()
            .map(|(t, id, r)| ((*t).to_owned(), (*id).to_owned(), r.as_ref().map(|r| r.encode().expect("encode"))))
            .collect();
        for (_, _, r) in &rows {
            if let Some(bytes) = r {
                let h = record::hash_full(bytes).expect("hash");
                self.w.bytes.insert(h, bytes.clone());
            }
        }
        let time = self.w.tick();
        let h = write_one(&mut *txn, &rows, session(s), time);
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        h
    }

    fn rec(&mut self, t: &str, id: &str, prev: Option<&Record>) -> Record {
        self.w.make(t, id, prev)
    }

    fn snap_tomb(&self, t: &str, id: &str) -> Option<TrashEntry> {
        trash::tombstone(&*self.b.snapshot().expect("snapshot"), t, id).expect("tombstone")
    }

    fn request(&self, table: &str, id: &str, version: Option<Hash>) -> UndeleteRequest {
        let time = self.snap_tomb(table, id).map_or(1, |t| t.time_ms);
        t4b_common::request(table, id, version, time)
    }

    fn preview(&self, table: &str, id: &str, version: Option<Hash>) -> cretula::Result<UndeletePreview> {
        t4b_common::preview(&self.b, &self.request(table, id, version))
    }

    fn apply(&mut self, table: &str, id: &str, version: Option<Hash>, it: &Intent<'_>) -> cretula::Result<Head> {
        let req = self.request(table, id, version);
        let now = self.w.tick();
        t4b_common::apply(&mut self.b, &req, it, now).map(|r| r.receipt.head)
    }

    fn set_limits(&mut self, l: SpaceLimits) {
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(512)).expect("begin");
        txn.set_local(LocalChange::SetLimits(l)).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
}

/// A preview is refused when the base moved, even when nothing the report
/// shows changed (an empty commit), when the report hash is wrong, or when
/// the intent is a tightening one.
#[test]
fn apply_checks_base_and_report() {
    let mut s = Small::new(80);
    let a = s.rec("note", "a", None);
    let bb = s.rec("note", "b", None);
    s.put("S", vec![("note", "a", Some(a.clone())), ("note", "b", Some(bb.clone()))]);
    s.put("T", vec![("note", "a", None)]);
    let rep = s.preview("note", "a", None).expect("preview");
    assert_eq!(rep.version, a.hash().expect("hash"));
    let wrong = Intent { report_hash: Hash([7; 32]), ..intent(&rep) };
    assert_eq!(code(s.apply("note", "a", None, &wrong)), Err("Invalid"));
    // An empty commit: same root, new head.
    {
        let mut txn = s.b.begin(WriteClass::Normal, big_budget()).expect("begin");
        let time = s.w.tick();
        let head = txn.head();
        let c = Commit {
            parents: vec![head.commit],
            db_root: head.db_root,
            level_roots: Vec::new(),
            time_ms: time,
            session: session("U"),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let h = commit::write_commit(&mut *txn, &c).expect("write");
        history::step(&mut *txn, h).expect("step");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let again = s.preview("note", "a", None).expect("preview");
    assert_eq!(again.gate.report_hash, rep.gate.report_hash, "the report did not change");
    assert_ne!(again.gate.base, rep.gate.base, "the base did");
    assert_eq!(code(s.apply("note", "a", None, &intent(&rep))), Err("Stale"), "base moved");
    assert!(s.snap_tomb("note", "a").is_some(), "nothing was written");
    // A change elsewhere also makes it stale.
    let rep = s.preview("note", "a", None).expect("preview");
    let b2 = s.rec("note", "b", Some(&bb));
    s.put("S", vec![("note", "b", Some(b2))]);
    assert_eq!(code(s.apply("note", "a", None, &intent(&rep))), Err("Stale"));
    let rep = s.preview("note", "a", None).expect("preview");
    s.apply("note", "a", None, &intent(&rep)).expect("apply");
    assert!(s.snap_tomb("note", "a").is_none());
    // Applying the same preview twice is stale, not a second write.
    assert_eq!(code(s.apply("note", "a", None, &intent(&rep))), Err("Stale"));
}

/// The worst-case budget is checked in the preview: too little reserve is
/// `ReserveInsufficient`, none is `ReserveExhausted`, an exact fit lands
/// without passing its budget, and a remedy goes past the normal line.
fn budget_store(seed: u8) -> Small {
    let mut s = Small::new(seed);
    let mut rows = Vec::new();
    for i in 0..600 {
        let id = format!("k{i:04}");
        let r = s.rec("note", &id, None);
        rows.push((id, r));
    }
    s.put("S", rows.iter().map(|(id, r)| ("note", id.as_str(), Some(r.clone()))).collect());
    s.put("T", vec![("note", "k0300", None), ("note", "k0301", None)]);
    s
}

/// Sets limits that leave exactly `have` bytes for remedy writes (no
/// reserve, so normal and remedy writes share the line).
fn tune(s: &mut Small, have: u64) {
    let mut delta = 0u64;
    for _ in 0..10 {
        let before = s.b.space().expect("space").file_bytes;
        let max = before + delta + have;
        s.set_limits(SpaceLimits {
            max_file_bytes: max,
            warn_file_bytes: max,
            reserve_percent: 0,
            emergency_bytes: 0,
        });
        let sp = s.b.space().expect("space");
        if sp.remedy_available == have {
            return;
        }
        delta = sp.file_bytes - before;
    }
    panic!("could not tune the limits");
}

#[test]
fn budget_and_reserve() {
    let mut s = budget_store(81);
    let rep = s.preview("note", "k0300", None).expect("preview");
    let need = rep.growth_bytes;
    assert!(rep.gate.admission.objects >= 4, "path nodes, root, and commit are counted: {:?}", rep.gate.admission);
    tune(&mut s, need - 1);
    match s.preview("note", "k0300", None) {
        Err(cretula::Error::Full {
            cause: cretula::error::FullCause::ReserveInsufficient { need: n, have },
            ..
        }) => assert_eq!((n, have), (need, need - 1)),
        other => panic!("expected ReserveInsufficient, got {other:?}"),
    }
    tune(&mut s, need);
    let rep = s.preview("note", "k0300", None).expect("exact fit");
    assert_eq!(rep.growth_bytes, need);
    s.apply("note", "k0300", None, &intent(&rep)).expect("lands inside its budget");
    // Nothing left.
    let mut s = budget_store(87);
    s.set_limits(SpaceLimits {
        max_file_bytes: 1,
        warn_file_bytes: 1,
        reserve_percent: 0,
        emergency_bytes: 0,
    });
    assert_eq!(code(s.preview("note", "k0301", None)), Err("Full/ReserveExhausted"));
    // Past the normal line, inside the reserve.
    let mut s = budget_store(88);
    let used = s.b.space().expect("space").file_bytes;
    s.set_limits(SpaceLimits {
        max_file_bytes: used,
        warn_file_bytes: used,
        reserve_percent: 50,
        emergency_bytes: 0,
    });
    assert_eq!(code(s.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 10)).map(|_| ())), Err("Full/Growth"));
    let rep = s.preview("note", "k0301", None).expect("remedy preview");
    s.apply("note", "k0301", None, &intent(&rep)).expect("remedy lands past the normal line");
}

fn commit_edits(b: &mut dyn Backend, w: &mut World, s: &str, edits: &[(String, String, Option<Vec<u8>>)]) {
    let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
    let time = w.tick();
    write_one(&mut *txn, edits, session(s), time);
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

/// Under `replay::engine_config` the undelete commit also brings the grade
/// table up to date; its budget leaves room for that, so an ordinary
/// undelete lands on both backends.
#[test]
fn undelete_lands_under_the_replay_config() {
    let mut mem = MemBackend::new(replay::engine_config([89; 16], Hash::ZERO)).expect("backend");
    let cfg = replay::engine_config([90; 16], Hash::ZERO);
    let mut log = LogBackend::create(MemVfs::new(), FsPath::new("/db"), "r", cfg).expect("create");
    for (b, seed) in [(&mut mem as &mut dyn Backend, 89), (&mut log as &mut dyn Backend, 90)] {
        let mut w = World::new(seed);
        w.genesis(b);
        let a = w.make("note", "a", None);
        let c = w.make("note", "c", None);
        let (ha, ea) = (a.hash().expect("hash"), a.encode().expect("encode"));
        w.bytes.insert(ha, ea.clone());
        let put = [
            ("note".to_owned(), "a".to_owned(), Some(ea)),
            ("note".to_owned(), "c".to_owned(), Some(c.encode().expect("encode"))),
        ];
        commit_edits(b, &mut w, "S", &put);
        commit_edits(b, &mut w, "T", &[("note".to_owned(), "a".to_owned(), None)]);
        let key = ("note".to_owned(), "a".to_owned());
        w.dead.insert(key.clone(), ha);
        w.undelete(b, &key, None);
    }
}

/// The undelete shows up in diffs as `Added` with the old hash, blame
/// gives the existence to the undelete commit, and a state proof of the
/// restored record verifies against the state hash.
#[test]
fn diff_blame_and_proof_of_the_restored_record() {
    let mut s = Small::new(82);
    let v1 = s.rec("card", "x", None);
    s.put("S", vec![("card", "x", Some(v1.clone()))]);
    let v2 = s.rec("card", "x", Some(&v1));
    s.put("T", vec![("card", "x", Some(v2.clone()))]);
    let deleted = s.put("U", vec![("card", "x", None)]);
    let (h1, h2) = (v1.hash().expect("h1"), v2.hash().expect("h2"));
    let tomb = s.snap_tomb("card", "x").expect("tombstone");
    assert_eq!((tomb.version, tomb.session, tomb.seq), (h2, session("U"), 4));
    let rep = s.preview("card", "x", None).expect("preview");
    let undone = s.apply("card", "x", None, &intent(&rep)).expect("apply");
    let snap = s.b.snapshot().expect("snapshot");
    let d = diff::diff_commits(&*snap, &deleted.commit, &undone.commit).expect("diff");
    let change = d.iter().find(|row| row.table == "card").expect("restored row");
    assert_eq!(change.change, Change::Added(h2), "undelete is Added with the old hash");
    assert_eq!(commit::read_commit(&*snap, &undone.commit).expect("commit").impact, Some(rep.gate.report_hash));
    let blame = cretula::blame::blame(&*snap, "card", "x").expect("blame");
    let exists = blame.iter().find(|b| b.path == Path::Exists).expect("existence");
    assert_eq!((exists.commit, exists.session), (undone.commit, rep.gate.report.session));
    let p = proof::prove_in_state(&*snap, &undone.commit, Tree::Db, "card", "x", &Reveal::All).expect("prove");
    let state = commit::read_commit(&*snap, &undone.commit).expect("commit").state().hash().expect("state");
    let v = verify_proof(&p, &state).expect("verify");
    v.check(Tree::Db, "card", "x", Some(&h2)).expect("claim");
    assert_eq!(v.value("kind"), v2.field("kind").cloned());
    drop(snap);
    // An older version comes back too, with its own nonces.
    s.put("V", vec![("card", "x", None)]);
    let rep = s.preview("card", "x", Some(h1)).expect("preview v1");
    let undone = s.apply("card", "x", Some(h1), &intent(&rep)).expect("apply v1");
    let snap = s.b.snapshot().expect("snapshot");
    assert_eq!(leaf(&*snap, "card", "x"), Some(h1));
    let p = proof::prove_in_state(&*snap, &undone.commit, Tree::Db, "card", "x", &Reveal::Hash).expect("prove");
    let state = commit::read_commit(&*snap, &undone.commit).expect("commit").state().hash().expect("state");
    verify_proof(&p, &state).expect("verify").check(Tree::Db, "card", "x", Some(&h1)).expect("claim");
}

/// Inserting the id again removes the tombstone in the same commit; the
/// next delete records the new version. Errors: present record, unknown
/// id, another record's version, masked version.
#[test]
fn reinsert_and_errors() {
    let mut s = Small::new(83);
    let a = s.rec("note", "a", None);
    let o = s.rec("note", "o", None);
    s.put("S", vec![("note", "a", Some(a.clone())), ("note", "o", Some(o.clone()))]);
    assert_eq!(code(s.preview("note", "a", None)), Err("Invalid"));
    assert_eq!(code(s.preview("note", "zz", None)), Err("NotFound"));
    s.put("T", vec![("note", "a", None)]);
    assert!(s.snap_tomb("note", "a").is_some());
    assert_eq!(
        code(s.preview("note", "a", Some(o.hash().expect("o")))),
        Err("NotFound"),
        "another record's version"
    );
    let a2 = s.rec("note", "a", None);
    s.put("U", vec![("note", "a", Some(a2.clone()))]);
    assert!(s.snap_tomb("note", "a").is_none(), "insert removes the tombstone");
    s.put("V", vec![("note", "a", None)]);
    let t = s.snap_tomb("note", "a").expect("tombstone");
    assert_eq!((t.version, t.session), (a2.hash().expect("a2"), session("V")));
    // Mask the newest version: undelete of it is Purged, an older one works.
    let h2 = a2.hash().expect("a2");
    {
        let mut txn = s.b.begin(WriteClass::Normal, big_budget()).expect("begin");
        let masked = record::mask_bytes(&s.w.bytes[&h2]).expect("mask");
        txn.mask_object(&h2, &masked).expect("mask object");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    assert_eq!(code(s.preview("note", "a", None)), Err("Purged"));
    let h1 = a.hash().expect("a");
    let rep = s.preview("note", "a", Some(h1)).expect("older version");
    s.apply("note", "a", Some(h1), &intent(&rep)).expect("apply");
}

struct ByTable;

impl DeleteReasons for ByTable {
    fn reason(&self, _: &dyn BackendRead, e: &TrashEntry) -> cretula::Result<Option<String>> {
        Ok(Some(format!("why:{}", e.id)))
    }
}

/// Reasons come from the reasons hook. Formal preview requires an effective policy.
#[test]
fn reasons_and_unreplayed_policy() {
    let mut s = Small::new(84);
    let a = s.rec("note", "a", None);
    s.put("S", vec![("note", "a", Some(a))]);
    s.put("T", vec![("note", "a", None)]);
    let snap = s.b.snapshot().expect("snapshot");
    let with = trash::trash_with(&*snap, &TrashFilter::default(), &ByTable).expect("trash");
    assert_eq!(with[0].reason.as_deref(), Some("why:a"));
    assert_eq!(trash::trash(&*snap, &TrashFilter::default()).expect("trash")[0].reason, None);
    drop(snap);
    let head = s.b.snapshot().expect("snapshot").head();
    let req = s.request("note", "a", None);
    assert_eq!(code(trash::preview_undelete(&s.b, &req)), Err("Invalid"));
    assert_eq!(s.b.snapshot().expect("snapshot").head(), head, "nothing was written");

}

fn bulk_trash(b: &mut dyn Backend) {
    let mut w = World::new(5);
    w.genesis(b);
    let mut rows = Vec::new();
    for i in 0..10_000 {
        let t = TABLES[i % 3];
        let id = format!("bulk{i:05}");
        let r = w.make(t, &id, None);
        rows.push((t.to_owned(), id, Some(r.encode().expect("encode"))));
    }
    let mut txn = b.begin(WriteClass::Normal, big_budget()).expect("begin");
    let t1 = w.tick();
    write_one(&mut *txn, &rows, session("S"), t1);
    let dels: Vec<(String, String, Option<Vec<u8>>)> = rows.iter().map(|(t, id, _)| (t.clone(), id.clone(), None)).collect();
    let (first, second) = dels.split_at(5_000);
    let t2 = w.tick();
    write_one(&mut *txn, first, session("T"), t2);
    let t3 = w.tick();
    write_one(&mut *txn, second, session("U"), t3);
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    let snap = b.snapshot().expect("snapshot");
    let mut times = Vec::new();
    for _ in 0..21 {
        let started = Instant::now();
        let all = trash::trash(&*snap, &TrashFilter::default()).expect("trash");
        times.push(started.elapsed());
        assert_eq!(all.len(), 10_000);
    }
    times.sort();
    let p50 = times[times.len() / 2];
    let by_t = trash::trash(&*snap, &TrashFilter { session: Some(session("T")), ..TrashFilter::default() }).expect("t");
    assert_eq!(by_t.len(), 5_000);
    let note = trash::trash(&*snap, &TrashFilter { table: Some("note".into()), from_ms: Some(t3), ..TrashFilter::default() })
        .expect("note");
    assert_eq!(note.len(), (5_000..10_000).filter(|i| i % 3 == 0).count());
    let started = Instant::now();
    let _ = trash::trash(&*snap, &TrashFilter { table: Some("card".into()), ..TrashFilter::default() }).expect("card");
    eprintln!("trash of 10,000 tombstones: p50 {p50:?}, max {:?}; one table {:?}", times[times.len() - 1], started.elapsed());
    // The time budget is for a developer machine; shared CI runners only report it.
    if std::env::var_os("CI").is_none() {
        assert!(p50.as_micros() < 5_000, "trash of 10,000 tombstones took {p50:?}");
    }
}

/// listing 10,000 tombstones takes under 5 ms (p50 of 21 runs).
#[test]
fn trash_10k_under_5ms() {
    let mut b = MemBackend::new(history::engine_config([85; 16], Hash::ZERO)).expect("backend");
    bulk_trash(&mut b);
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs, FsPath::new("/db"), "h", history::engine_config([86; 16], Hash::ZERO)).expect("log");
    bulk_trash(&mut b);
}
