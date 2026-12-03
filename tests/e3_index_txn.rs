// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! index maintenance in transactions. One `Publish` per published
//! transaction (the stamp's premise); random sequences where the index
//! after every step equals the canonical tables and a from-scratch rebuild
//! (memory and append-log backends); the four coverage conditions; masked
//! and held versions; switch; `.vidx` recovery; crashes; named damage; and
//! deliberate bugs that the checks must catch.

#![cfg(feature = "store")]

mod headers;

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "fault-injection")]
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::hash::sha256::sha256;
use cretula::hashing::{ObjectRules, StoreNodes, write_nodes};
use cretula::history;
use cretula::index::maint::{self as ix, Coverage, Force, Health, IndexConfig, Manifest, Policy, Reason};
use cretula::prolly;
use cretula::query::exec::Visibility;
use cretula::query::{FieldType, FixedSpecs, IndexSpec};
use cretula::rand::SplitMix64;
use cretula::record::{self, Record};
use cretula::storage::crash::CrashVfs;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendRead, BackendTxn, Durability, Head, Kv, LocalChange, LogBackend, ObjKind,
    Repr, RewritePlan, RewritePurpose, ScanStep, SpaceBudget, StepId, StepKind, StoreIdentity, UpperKind,
    UpperTable, VerifyLevel, WriteClass, reachable,
};

const T: &str = "item";
const N: &str = "note";
const HOLD: u16 = 900;

type R<T> = std::result::Result<T, String>;

fn e<E: std::fmt::Display>(x: E) -> String {
    x.to_string()
}

// ---------------------------------------------------------------- visibility providers

/// Held versions are the keys of authoritative upper table 900.
struct UpperHolds;

impl Visibility for UpperHolds {
    fn id(&self) -> &str {
        "test-upper-held/1"
    }

    fn held(&self, r: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        Ok(r.local()
            .upper
            .keys()
            .filter(|(t, _)| *t == HOLD)
            .filter_map(|(_, k)| <[u8; 32]>::try_from(k.as_slice()).ok().map(Hash))
            .collect())
    }
}

/// A provider whose answer changes outside the store (condition 4).
struct SharedHolds(Arc<Mutex<BTreeSet<Hash>>>);

impl Visibility for SharedHolds {
    fn id(&self) -> &str {
        "test-shared/1"
    }

    fn held(&self, _: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        Ok(self.0.lock().map(|g| g.clone()).unwrap_or_default())
    }
}

fn item_spec() -> IndexSpec {
    IndexSpec::new(&[
        ("region", FieldType::Str),
        ("tags", FieldType::Str),
        ("n", FieldType::Int),
        ("d", FieldType::Date),
        ("name", FieldType::Str),
        ("from", FieldType::Date),
        ("until", FieldType::Date),
        ("code", FieldType::Ref),
        ("ok", FieldType::Bool),
    ])
    .facets(&["region", "tags", "n", "code", "ok"])
    .scans(&["n", "d"])
    .texts(&["name"])
    .valid("from", "until")
}

fn note_spec() -> IndexSpec {
    IndexSpec::new(&[("kind", FieldType::Str), ("body", FieldType::Str)]).facets(&["kind"]).texts(&["body"])
}

fn icfg(vis: Arc<dyn Visibility + Send + Sync>, policy: Policy) -> IndexConfig {
    let mut specs = BTreeMap::new();
    specs.insert(T.to_owned(), item_spec());
    specs.insert(N.to_owned(), note_spec());
    let mut c = IndexConfig::new(Arc::new(FixedSpecs(specs)), vis);
    c.policy = policy;
    c
}

fn small_policy() -> Policy {
    Policy {
        max_fragments: 3,
        rebuild_min: 6,
        rebuild_percent: 5,
    }
}

fn bcfg(ic: &IndexConfig) -> BackendConfig {
    let mut c = history::engine_config([7; 16], Hash::ZERO);
    c.upper.push(UpperTable {
        id: HOLD,
        name: "test-held",
        kind: UpperKind::Authoritative,
    });
    ix::with_index(c, ic.clone())
}

// ---------------------------------------------------------------- harness

type Edit = (String, String, Option<Record>);

/// Extra work at the end of a transaction, with the record bytes written so far.
type Extra<'a> = dyn FnMut(&mut dyn BackendTxn, &BTreeMap<Hash, Vec<u8>>) -> R<()> + 'a;

struct H {
    b: Box<dyn Backend>,
    ic: IndexConfig,
    bytes: BTreeMap<Hash, Vec<u8>>,
    nonce: u64,
    time: i64,
    chain: Vec<Hash>,
    archives: u32,
    sessions_written: bool,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_owned())
}

fn db_of(r: &dyn BackendRead, commit_hash: &Hash) -> R<DbRoot> {
    if *commit_hash == Hash::ZERO {
        return Ok(DbRoot::default());
    }
    let c = commit::read_commit(r, commit_hash).map_err(e)?;
    commit::read_db(r, &c.db_root).map_err(e)
}

impl H {
    fn new(b: Box<dyn Backend>, ic: IndexConfig) -> Self {
        Self {
            b,
            ic,
            bytes: BTreeMap::new(),
            nonce: 0,
            time: 1000,
            chain: Vec::new(),
            archives: 0,
            sessions_written: false,
        }
    }

    fn mem(ic: IndexConfig) -> Self {
        let b = MemBackend::new(bcfg(&ic)).expect("backend");
        Self::new(Box::new(b), ic)
    }

    fn rec(&mut self, table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
        let values = fields.into_iter().map(|(n, v)| (n.to_owned(), v)).collect();
        let mut n = self.nonce;
        let r = Record::from_values(table, id, values, None, &mut || {
            n += 1;
            let d = sha256(&n.to_be_bytes());
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            Ok(out)
        })
        .expect("record");
        self.nonce = n;
        r
    }

    /// Writes one commit on top of `parent` (its tables edited) and returns
    /// its head; does not step.
    fn write_commit(&mut self, txn: &mut dyn BackendTxn, parent: Hash, edits: &[Edit]) -> R<Head> {
        let db = db_of(&*txn, &parent)?;
        let mut all: Vec<Edit> = edits.to_vec();
        if !self.sessions_written {
            all.push((commit::SESSIONS_TABLE.to_owned(), headers::session_id("S").to_hex(), Some(headers::header_record("S"))));
        }
        let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
        for (t, id, r) in &all {
            let v = match r {
                Some(r) => {
                    let bytes = r.encode().map_err(e)?;
                    let h = txn.put_object(ObjKind::RECORD, &bytes).map_err(e)?;
                    self.bytes.insert(h, bytes);
                    Some(h)
                }
                None => None,
            };
            per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
        }
        let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
        for (t, ed) in per {
            let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
            let up = prolly::apply(&StoreNodes(&*txn), &root, &ed).map_err(e)?;
            write_nodes(&mut *txn, &up.nodes).map_err(e)?;
            tables.insert(t, up.root);
        }
        let pairs: Vec<(&str, Hash)> =
            tables.iter().filter(|(_, h)| **h != prolly::empty_root()).map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(&mut *txn, &pairs).map_err(e)?;
        self.time += 1;
        let c = Commit {
            parents: if parent == Hash::ZERO { Vec::new() } else { vec![parent] },
            db_root,
            level_roots: Vec::new(),
            time_ms: self.time,
            session: headers::session_id("S"),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        commit::write_commit(&mut *txn, &c).map_err(e)
    }

    fn begin(&mut self) -> R<Box<dyn BackendTxn + '_>> {
        self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).map_err(e)
    }

    /// One transaction: each element of `steps` is one commit stepped onto
    /// the head; then `extra`; then `finish` (or a raw commit).
    fn txn(&mut self, steps: &[Vec<Edit>], extra: &mut Extra<'_>, sealed: bool) -> R<()> {
        let ic = self.ic.clone();
        let mut me = std::mem::replace(&mut self.b, Box::new(MemBackend::new(BackendConfig::new([0; 16], Hash::ZERO)).map_err(e)?));
        let out = (|| {
            let mut txn = me.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).map_err(e)?;
            for st in steps {
                let parent = txn.head().commit;
                let h = self.write_commit(&mut *txn, parent, st)?;
                history::step(&mut *txn, h).map_err(e)?;
                self.sessions_written = true;
                self.chain.push(h.commit);
            }
            extra(&mut *txn, &self.bytes)?;
            let head = txn.head();
            if sealed {
                ix::finish(txn, head, Durability::Full, &ic).map_err(e)?;
            } else {
                txn.commit(head, Durability::Full).map_err(e)?;
            }
            Ok(())
        })();
        self.b = me;
        out
    }

    fn switch_to_side(&mut self, from: Hash, edits: &[Edit]) -> R<()> {
        let ic = self.ic.clone();
        self.archives += 1;
        let name = format!("local-archive/s{}", self.archives);
        let mut me = std::mem::replace(&mut self.b, Box::new(MemBackend::new(BackendConfig::new([0; 16], Hash::ZERO)).map_err(e)?));
        let out = (|| {
            let mut txn = me.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).map_err(e)?;
            let h = self.write_commit(&mut *txn, from, edits)?;
            history::switch(&mut *txn, h, Some(name.as_str())).map_err(e)?;
            self.chain.push(h.commit);
            let head = txn.head();
            ix::finish(txn, head, Durability::Full, &ic).map_err(e)?;
            Ok(())
        })();
        self.b = me;
        out
    }

    fn compact(&mut self, force: Force) -> R<ix::CompactReport> {
        let ic = self.ic.clone();
        let mut txn = self.begin()?;
        let rep = ix::compact(&mut *txn, &ic, force).map_err(e)?;
        let head = txn.head();
        ix::finish(txn, head, Durability::Full, &ic).map_err(e)?;
        Ok(rep)
    }

    fn rewrite(&mut self) -> R<()> {
        let plan = {
            let snap = self.b.snapshot().map_err(e)?;
            let m = self.b.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity {
                    store_uuid: m.store_uuid,
                    generation: m.generation,
                    txn: snap.head().txn,
                },
                base_head: snap.head(),
                base_local: snap.local_hash().map_err(e)?,
                keep: reachable(&*snap, &ObjectRules).map_err(e)?,
            }
        };
        let mut m = self.b.maintain().map_err(e)?;
        m.rewrite(&plan, &ObjectRules).map_err(e)?;
        Ok(())
    }

    fn present(&self, table: &str) -> R<Vec<(String, Hash)>> {
        let snap = self.b.snapshot().map_err(e)?;
        let db = db_of(&*snap, &snap.head().commit)?;
        let Some(root) = db.get(table) else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        prolly::scan(&StoreNodes(&*snap), &root, None, &mut |k, h| {
            out.push((String::from_utf8_lossy(k).into_owned(), *h));
            std::ops::ControlFlow::Continue(())
        })
        .map_err(e)?;
        Ok(out)
    }

    fn held(&self) -> R<BTreeSet<Hash>> {
        let snap = self.b.snapshot().map_err(e)?;
        self.ic.vis.held(&*snap).map_err(e)
    }

    /// Everything that must hold after a sealed step.
    fn check(&self) -> R<()> {
        let snap = self.b.snapshot().map_err(e)?;
        let rep = ix::verify(&*snap, &self.ic).map_err(e)?;
        if rep.health != Health::Current {
            return Err(format!("verify: {:?}", rep.health));
        }
        let got = ix::logical(&*snap).map_err(e)?;
        let want = ix::expected(&*snap, &self.ic).map_err(e)?;
        if got.encode() != want.encode() {
            return Err("index differs from the canonical tables".into());
        }
        let fresh = ix::rebuilt_logical(&*snap, &self.ic).map_err(e)?;
        if fresh.encode() != got.encode() {
            return Err("incremental index differs from a rebuild".into());
        }
        for table in [T, N] {
            if let Coverage::NotCovering(r) = ix::coverage(&*snap, &self.ic, table).map_err(e)? {
                return Err(format!("coverage of {table}: {r:?}"));
            }
        }
        // Independent of the index code: live ids and hidden counts.
        drop(snap);
        let held = self.held()?;
        for table in [T, N] {
            let snap = self.b.snapshot().map_err(e)?;
            let mut live = Vec::new();
            let mut hidden = 0u64;
            for (id, h) in self.present(table)? {
                let o = snap.object(&h).map_err(e)?.ok_or("missing record")?;
                if o.repr == Repr::Masked || held.contains(&h) {
                    hidden += 1;
                } else {
                    live.push(id.into_bytes());
                }
            }
            let t = got.tables.get(table).cloned().unwrap_or_default();
            let ids: Vec<Vec<u8>> = t.rows.iter().map(|r| r.row.id.clone()).collect();
            if ids != live || t.hidden != hidden {
                return Err(format!("{table}: live or hidden rows differ from a plain scan"));
            }
        }
        Ok(())
    }

    fn cover(&self, table: &str) -> R<Coverage> {
        let snap = self.b.snapshot().map_err(e)?;
        ix::coverage(&*snap, &self.ic, table).map_err(e)
    }

    /// After a full base rebuild of every table, the index tables equal a
    /// from-scratch build byte for byte (stamp aside).
    fn same_bytes_as_rebuild(&self) -> R<()> {
        let snap = self.b.snapshot().map_err(e)?;
        let mut a = ix::index_kv(&*snap).map_err(e)?;
        let mut b = ix::rebuilt_kv(&*snap, &self.ic).map_err(e)?;
        a.remove(&(Kv::IndexMeta, ix::stamp_key()));
        b.remove(&(Kv::IndexMeta, ix::stamp_key()));
        if a != b {
            return Err(format!("{} pairs vs {} pairs after a full rebuild", a.len(), b.len()));
        }
        Ok(())
    }
}

fn no_extra() -> impl FnMut(&mut dyn BackendTxn, &BTreeMap<Hash, Vec<u8>>) -> R<()> {
    |_, _| Ok(())
}

const REGIONS: [&str; 5] = ["gb-lon", "gb-man", "us-ny", "fr", "GB-LON"];
const TAGS: [&str; 4] = ["x", "y", "z", "w"];
const WORDS: [&str; 6] = ["Café Paris", "東京タワー", "banana", "an apple", "ｶﾞｲﾄﾞ", "first line"];

fn random_item(h: &mut H, rng: &mut SplitMix64, id: &str) -> Record {
    let mut f: Vec<(&str, Value)> = Vec::new();
    let pick = |rng: &mut SplitMix64, n: usize| rng.next_below(n as u64) as usize;
    if rng.next_below(5) != 0 {
        f.push(("region", if rng.next_below(9) == 0 { Value::Null } else { s(REGIONS[pick(rng, 5)]) }));
    }
    if rng.next_below(2) == 0 {
        let k = pick(rng, 4);
        f.push(("tags", Value::List((0..k).map(|i| s(TAGS[(i * 3 + k) % 4])).collect())));
    }
    if rng.next_below(4) != 0 {
        f.push(("n", if rng.next_below(7) == 0 { s("5") } else { Value::Int(rng.next_below(20) as i64 - 5) }));
    }
    if rng.next_below(2) == 0 {
        f.push(("d", s(["2024-01-10", "2024-02-29", "1969-12-31", "nope"][pick(rng, 4)])));
    }
    if rng.next_below(3) != 0 {
        let w = WORDS[pick(rng, WORDS.len())];
        f.push(("name", if rng.next_below(5) == 0 { Value::List(vec![s(w), s("second")]) } else { s(w) }));
    }
    if rng.next_below(3) == 0 {
        f.push(("from", s("2024-01-01")));
    }
    if rng.next_below(4) == 0 {
        f.push(("until", if rng.next_below(3) == 0 { Value::Int(3) } else { s("2024-02-01") }));
    }
    if rng.next_below(4) == 0 {
        f.push(("code", Value::Ref(format!("a{}", rng.next_below(5)))));
    }
    if rng.next_below(4) == 0 {
        f.push(("ok", Value::Bool(rng.next_below(2) == 0)));
    }
    h.rec(T, id, f)
}

fn random_note(h: &mut H, rng: &mut SplitMix64, id: &str) -> Record {
    let kind = ["memo", "todo"][rng.next_below(2) as usize];
    h.rec(N, id, vec![("kind", s(kind)), ("body", s(WORDS[rng.next_below(6) as usize]))])
}

fn random_edits(h: &mut H, rng: &mut SplitMix64, k: usize) -> Vec<Edit> {
    let mut out = Vec::new();
    for _ in 0..k {
        if rng.next_below(5) == 0 {
            let id = format!("n{}", rng.next_below(8));
            let r = random_note(h, rng, &id);
            out.push((N.to_owned(), id, Some(r)));
        } else {
            let id = format!("a{:02}", rng.next_below(30));
            let r = random_item(h, rng, &id);
            out.push((T.to_owned(), id, Some(r)));
        }
    }
    out
}

/// A random sequence of sealed transactions; the index is checked after
/// every step.
fn random_sequence(mut h: H, seed: u64, steps: usize, rewrite: bool) -> R<()> {
    let mut rng = SplitMix64::new(seed);
    let first = random_edits(&mut h, &mut rng, 12);
    h.txn(&[first], &mut no_extra(), true)?;
    h.check()?;
    for step in 0..steps {
        let op = rng.next_below(100);
        let what = match op {
            0..30 => {
                let k = 1 + rng.next_below(4) as usize;
                let ed = random_edits(&mut h, &mut rng, k);
                h.txn(&[ed], &mut no_extra(), true)?;
                "upsert"
            }
            30..40 => {
                let a = random_edits(&mut h, &mut rng, 2);
                let mut b = random_edits(&mut h, &mut rng, 1);
                if let Some((t, id, _)) = a.first().cloned() {
                    let again = if t == T { random_item(&mut h, &mut rng, &id) } else { random_note(&mut h, &mut rng, &id) };
                    b.push((t, id, Some(again)));
                }
                h.txn(&[a, b], &mut no_extra(), true)?;
                "two steps"
            }
            40..50 => {
                let table = if rng.next_below(4) == 0 { N } else { T };
                let present = h.present(table)?;
                if present.is_empty() {
                    continue;
                }
                let k = 1 + rng.next_below(2) as usize;
                let mut ed = Vec::new();
                for _ in 0..k {
                    let (id, _) = &present[rng.next_below(present.len() as u64) as usize];
                    ed.push((table.to_owned(), id.clone(), None));
                }
                h.txn(&[ed], &mut no_extra(), true)?;
                "delete"
            }
            50..56 | 56..62 | 82..85 => {
                let present = h.present(T)?;
                if present.is_empty() {
                    continue;
                }
                let (_, v) = present[rng.next_below(present.len() as u64) as usize];
                let mask = op < 56 || (op >= 82 && rng.next_below(2) == 0);
                let sealed = op < 62;
                let mut extra = move |txn: &mut dyn BackendTxn, bytes: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
                    if mask {
                        let full = bytes.get(&v).ok_or("unknown bytes")?;
                        let masked = record::mask_bytes(full).map_err(e)?;
                        txn.mask_object(&v, &masked).map_err(e)
                    } else {
                        txn.set_local(LocalChange::PutUpper {
                            table: HOLD,
                            key: v.0.to_vec(),
                            value: Vec::new(),
                        })
                        .map_err(e)
                    }
                };
                h.txn(&[], &mut extra, sealed)?;
                if !sealed {
                    match h.cover(T)? {
                        Coverage::NotCovering(Reason::Log) => {}
                        other => return Err(format!("unsealed writer not caught: {other:?}")),
                    }
                    h.txn(&[], &mut no_extra(), true)?;
                }
                if mask { "mask" } else { "hold" }
            }
            62..66 => {
                let held: Vec<Hash> = h.held()?.into_iter().collect();
                if held.is_empty() {
                    continue;
                }
                let v = held[rng.next_below(held.len() as u64) as usize];
                let mut extra = move |txn: &mut dyn BackendTxn, _: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
                    txn.set_local(LocalChange::DeleteUpper {
                        table: HOLD,
                        key: v.0.to_vec(),
                    })
                    .map_err(e)
                };
                h.txn(&[], &mut extra, true)?;
                "unhold"
            }
            66..70 => {
                h.compact(Force::Merge)?;
                "merge"
            }
            70..73 => {
                h.compact(Force::Rebuild)?;
                h.check()?;
                h.same_bytes_as_rebuild()?;
                "rebuild"
            }
            73..77 => {
                h.compact(Force::Auto)?;
                "auto"
            }
            77..80 => {
                if h.chain.len() < 3 {
                    continue;
                }
                let from = h.chain[rng.next_below(h.chain.len() as u64 - 1) as usize];
                let ed = random_edits(&mut h, &mut rng, 2);
                h.switch_to_side(from, &ed)?;
                "switch"
            }
            80..82 => {
                if !rewrite {
                    continue;
                }
                h.rewrite()?;
                "rewrite"
            }
            _ => {
                h.txn(&[], &mut no_extra(), true)?;
                "empty"
            }
        };
        h.check().map_err(|m| format!("seed {seed} step {step} ({what}): {m}"))?;
    }
    Ok(())
}

#[test]
fn random_sequences_memory() {
    for seed in 1..=4 {
        let h = H::mem(icfg(Arc::new(UpperHolds), small_policy()));
        random_sequence(h, seed, 300, true).expect("sequence");
    }
}

fn log_harness(vfs: &MemVfs, name: &str, ic: IndexConfig) -> H {
    let b = LogBackend::create(vfs.clone(), Path::new("/db"), name, bcfg(&ic)).expect("create");
    H::new(Box::new(b), ic)
}

#[test]
fn random_sequences_append_log() {
    for seed in 11..=12 {
        let vfs = MemVfs::new();
        let h = log_harness(&vfs, &format!("r{seed}"), icfg(Arc::new(UpperHolds), small_policy()));
        random_sequence(h, seed, 120, true).expect("sequence");
    }
}

// ---------------------------------------------------------------- the publish log

fn publishes(r: &dyn BackendRead) -> Vec<(u64, u32, Hash)> {
    let mut out = Vec::new();
    r.log_scan(StepId::default(), &mut |rec| {
        if rec.kind == StepKind::Publish {
            out.push((rec.id.txn, rec.id.index, rec.digest));
        }
        ScanStep::Continue
    })
    .expect("log");
    out
}

fn last_txn_records(r: &dyn BackendRead, txn: u64) -> Vec<StepKind> {
    let mut out = Vec::new();
    r.log_scan(StepId { txn, index: 0 }, &mut |rec| {
        if rec.id.txn == txn {
            out.push(rec.kind);
        }
        ScanStep::Continue
    })
    .expect("log");
    out
}

/// Every published transaction has exactly one `Publish` record, last in
/// its transaction, carrying the receipt's digest: key-value only, mask
/// only, empty, local-state only, one step, two steps, a switch.
fn publish_once(mut h: H) {
    let mut rng = SplitMix64::new(5);
    let base_count = publishes(&*h.b.snapshot().expect("snap")).len();
    let mut expected = base_count;
    type Op = Box<dyn Fn(&mut H, &mut SplitMix64) -> u64>;
    type Body<'a> = dyn Fn(&mut dyn BackendTxn, &BTreeMap<Hash, Vec<u8>>) + 'a;
    let raw = |h: &mut H, steps: Vec<Vec<Edit>>, f: &Body<'_>| -> u64 {
        let mut me = std::mem::replace(&mut h.b, Box::new(MemBackend::new(BackendConfig::new([0; 16], Hash::ZERO)).expect("mem")));
        let rec = {
            let mut txn = me.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
            for st in &steps {
                let parent = txn.head().commit;
                let hd = h.write_commit(&mut *txn, parent, st).expect("commit");
                history::step(&mut *txn, hd).expect("step");
                h.sessions_written = true;
                h.chain.push(hd.commit);
            }
            f(&mut *txn, &h.bytes);
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit")
        };
        h.b = me;
        let snap = h.b.snapshot().expect("snap");
        let pubs: Vec<_> = publishes(&*snap).into_iter().filter(|p| p.0 == rec.txn).collect();
        assert_eq!(pubs.len(), 1, "one publish record in txn {}", rec.txn);
        assert_eq!(pubs[0].2, rec.digest, "the publish record carries the receipt digest");
        assert_eq!(last_txn_records(&*snap, rec.txn).last(), Some(&StepKind::Publish));
        rec.txn
    };
    let ops: Vec<Op> = vec![
        Box::new(move |h, rng| {
            let ed = random_edits(h, rng, 3);
            raw(h, vec![ed], &|_, _| {})
        }),
        Box::new(move |h, _| raw(h, vec![], &|t, _| t.kv_put(Kv::IndexMeta, b"\x7ftest", b"v").expect("kv"))),
        Box::new(move |h, _| raw(h, vec![], &|_, _| {})),
        Box::new(move |h, rng| {
            let a = random_edits(h, rng, 2);
            let b = random_edits(h, rng, 2);
            raw(h, vec![a, b], &|_, _| {})
        }),
        Box::new(move |h, _| {
            let present = h.present(T).expect("present");
            let v = present.first().map(|p| p.1).expect("a row");
            raw(h, vec![], &move |t, bytes| {
                let m = record::mask_bytes(&bytes[&v]).expect("mask bytes");
                t.mask_object(&v, &m).expect("mask");
            })
        }),
        Box::new(move |h, _| {
            raw(h, vec![], &|t, _| {
                t.set_local(LocalChange::PutUpper {
                    table: HOLD,
                    key: vec![1; 32],
                    value: Vec::new(),
                })
                .expect("upper");
            })
        }),
    ];
    for op in &ops {
        op(&mut h, &mut rng);
        expected += 1;
        assert_eq!(publishes(&*h.b.snapshot().expect("snap")).len(), expected);
    }
    // A switch is one more transaction with one publish record.
    let from = h.chain[0];
    let ed = random_edits(&mut h, &mut rng, 1);
    h.switch_to_side(from, &ed).expect("switch");
    expected += 1;
    assert_eq!(publishes(&*h.b.snapshot().expect("snap")).len(), expected);
    // A compaction rewrite keeps the log as it was.
    let before = publishes(&*h.b.snapshot().expect("snap"));
    h.rewrite().expect("rewrite");
    assert_eq!(publishes(&*h.b.snapshot().expect("snap")), before, "rewrite keeps the publish log");
}

#[test]
fn every_published_transaction_has_one_publish_record_memory() {
    publish_once(H::mem(icfg(Arc::new(UpperHolds), Policy::default())));
}

#[test]
fn every_published_transaction_has_one_publish_record_append_log() {
    let vfs = MemVfs::new();
    let h = log_harness(&vfs, "pub", icfg(Arc::new(UpperHolds), Policy::default()));
    publish_once(h);
    let reopened = LogBackend::open(vfs.clone(), Path::new("/db"), "pub", bcfg(&icfg(Arc::new(UpperHolds), Policy::default())))
        .expect("reopen");
    let a = publishes(&*reopened.snapshot().expect("snap"));
    drop(reopened);
    vfs.remove(Path::new("/db/pub.vidx")).expect("remove vidx");
    let b = LogBackend::open(vfs.clone(), Path::new("/db"), "pub", bcfg(&icfg(Arc::new(UpperHolds), Policy::default())))
        .expect("reopen without vidx");
    assert_eq!(publishes(&*b.snapshot().expect("snap")), a, "the log survives .vidx loss");
}

// ---------------------------------------------------------------- scenarios

fn seeded(ic: IndexConfig) -> R<H> {
    let mut h = H::mem(ic);
    let mut rng = SplitMix64::new(77);
    let ed = random_edits(&mut h, &mut rng, 20);
    h.txn(&[ed], &mut no_extra(), true)?;
    for _ in 0..3 {
        let ed = random_edits(&mut h, &mut rng, 3);
        h.txn(&[ed], &mut no_extra(), true)?;
    }
    h.check()?;
    Ok(h)
}

/// A writer that commits without sealing (a mask) is caught by condition
/// 3; the next sealed transaction rebuilds.
fn unsealed_writer() -> R<()> {
    let mut h = seeded(icfg(Arc::new(UpperHolds), small_policy()))?;
    let v = h.present(T)?.first().map(|p| p.1).ok_or("row")?;
    let mut extra = move |txn: &mut dyn BackendTxn, bytes: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
        let m = record::mask_bytes(&bytes[&v]).map_err(e)?;
        txn.mask_object(&v, &m).map_err(e)
    };
    h.txn(&[], &mut extra, false)?;
    match h.cover(T)? {
        Coverage::NotCovering(Reason::Log) => {}
        other => return Err(format!("expected Log, got {other:?}")),
    }
    let snap = h.b.snapshot().map_err(e)?;
    match ix::verify(&*snap, &h.ic).map_err(e)?.health {
        Health::NotCovering(Reason::Log) => {}
        other => return Err(format!("verify: {other:?}")),
    }
    drop(snap);
    h.txn(&[], &mut no_extra(), true)?;
    h.check()
}

/// A held set that changes with no transaction is caught by condition 4.
fn held_out_of_band() -> R<()> {
    let shared = Arc::new(Mutex::new(BTreeSet::new()));
    let mut h = seeded(icfg(Arc::new(SharedHolds(shared.clone())), small_policy()))?;
    let v = h.present(T)?.first().map(|p| p.1).ok_or("row")?;
    shared.lock().map_err(e)?.insert(v);
    match h.cover(T)? {
        Coverage::NotCovering(Reason::Held) => {}
        other => return Err(format!("expected Held, got {other:?}")),
    }
    h.txn(&[], &mut no_extra(), true)?;
    h.check()?;
    let snap = h.b.snapshot().map_err(e)?;
    if !ix::logical(&*snap).map_err(e)?.tables.get(T).is_some_and(|t| t.hidden == 1) {
        return Err("the held row is not hidden".into());
    }
    Ok(())
}

/// Base rebuild threshold: equal to the line does not trigger, one more
/// does; pure deletes count.
fn thresholds() -> R<()> {
    let policy = Policy {
        max_fragments: 100,
        rebuild_min: 4,
        rebuild_percent: 5,
    };
    let mut h = H::mem(icfg(Arc::new(UpperHolds), policy));
    let mut ed = Vec::new();
    for i in 0..20 {
        let r = h.rec(T, &format!("b{i:02}"), vec![("region", s("gb"))]);
        ed.push((T.to_owned(), format!("b{i:02}"), Some(r)));
    }
    h.txn(&[ed], &mut no_extra(), true)?;
    // line = max(4, ceil(20 * 5%)) = 4. Four single-row fragments: equal.
    for i in 0..4 {
        let r = h.rec(T, &format!("c{i}"), vec![("region", s("fr"))]);
        h.txn(&[vec![(T.to_owned(), format!("c{i}"), Some(r))]], &mut no_extra(), true)?;
    }
    let rep = h.compact(Force::Auto)?;
    if rep.rebuilt_tables != 0 {
        return Err("rebuilt at exactly the line".into());
    }
    let r = h.rec(T, "c9", vec![("region", s("fr"))]);
    h.txn(&[vec![(T.to_owned(), "c9".to_owned(), Some(r))]], &mut no_extra(), true)?;
    let rep = h.compact(Force::Auto)?;
    if rep.rebuilt_tables != 1 {
        return Err("not rebuilt one past the line".into());
    }
    h.check()?;
    h.same_bytes_as_rebuild()?;
    // Pure deletes of base rows: 4 dead is the line, 5 crosses it.
    let ids: Vec<String> = (0..5).map(|i| format!("b{i:02}")).collect();
    h.txn(&[ids[..4].iter().map(|i| (T.to_owned(), i.clone(), None)).collect()], &mut no_extra(), true)?;
    if h.compact(Force::Auto)?.rebuilt_tables != 0 {
        return Err("rebuilt at exactly the line by deletes".into());
    }
    h.txn(&[vec![(T.to_owned(), ids[4].clone(), None)]], &mut no_extra(), true)?;
    if h.compact(Force::Auto)?.rebuilt_tables != 1 {
        return Err("deletes alone did not trigger".into());
    }
    h.check()
}

/// Fragment merge at more than `max_fragments`; 15, 16, 17 fragments.
fn fragment_merge() -> R<()> {
    let mut h = H::mem(icfg(Arc::new(UpperHolds), Policy::default()));
    let mut seed = Vec::new();
    for i in 0..10 {
        let r = h.rec(T, &format!("m{i}"), vec![("tags", Value::List(vec![s("x"), s("y")]))]);
        seed.push((T.to_owned(), format!("m{i}"), Some(r)));
    }
    h.txn(&[seed], &mut no_extra(), true)?;
    for k in 0..17 {
        let r = h.rec(T, &format!("f{k:02}"), vec![("tags", Value::List(vec![s("x"), s("z")]))]);
        let again = h.rec(T, &format!("f{:02}", k / 2), vec![("region", s("fr"))]);
        h.txn(&[vec![(T.to_owned(), format!("f{k:02}"), Some(r))], vec![(T.to_owned(), format!("f{:02}", k / 2), Some(again))]], &mut no_extra(), true)?;
        let frags = manifest(&h, T)?.fragments();
        let rep = h.compact(Force::Auto)?;
        let should = frags > 16;
        if (rep.merged_tables == 1) != should {
            return Err(format!("{frags} fragments: merged = {}", rep.merged_tables));
        }
        h.check()?;
    }
    Ok(())
}

fn manifest(h: &H, table: &str) -> R<Manifest> {
    match h.cover(table)? {
        Coverage::Covered(v) => v.manifest.ok_or_else(|| "no manifest".to_owned()),
        Coverage::NotCovering(r) => Err(format!("{r:?}")),
    }
}

/// Held versions vanish from every index structure, come back when
/// released, and a rewrite (the builder) keeps them out.
fn holds_and_rewrite() -> R<()> {
    let mut h = seeded(icfg(Arc::new(UpperHolds), small_policy()))?;
    let v = h.present(T)?.first().map(|p| p.1).ok_or("row")?;
    let mut hold = move |txn: &mut dyn BackendTxn, _: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
        txn.set_local(LocalChange::PutUpper {
            table: HOLD,
            key: v.0.to_vec(),
            value: Vec::new(),
        })
        .map_err(e)
    };
    h.txn(&[], &mut hold, true)?;
    h.check()?;
    h.rewrite()?;
    h.check()?;
    let mut release = move |txn: &mut dyn BackendTxn, _: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
        txn.set_local(LocalChange::DeleteUpper {
            table: HOLD,
            key: v.0.to_vec(),
        })
        .map_err(e)
    };
    h.txn(&[], &mut release, true)?;
    h.check()
}

/// A same-root mask in a sealed transaction hides the row at once.
fn same_root_mask() -> R<()> {
    let mut h = seeded(icfg(Arc::new(UpperHolds), small_policy()))?;
    let (id, v) = h.present(T)?.first().cloned().ok_or("row")?;
    let before = h.b.snapshot().map_err(e)?.head();
    let mut extra = move |txn: &mut dyn BackendTxn, bytes: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
        let m = record::mask_bytes(&bytes[&v]).map_err(e)?;
        txn.mask_object(&v, &m).map_err(e)
    };
    h.txn(&[], &mut extra, true)?;
    let snap = h.b.snapshot().map_err(e)?;
    if !snap.head().same_commit(&before) {
        return Err("a mask moved the head".into());
    }
    if let Coverage::Covered(view) = ix::coverage(&*snap, &h.ic, T).map_err(e)? {
        if view.locate(&*snap, id.as_bytes()).map_err(e)?.is_some() {
            return Err("masked row still located".into());
        }
    } else {
        return Err("not covered after a sealed mask".into());
    }
    drop(snap);
    h.check()
}

fn all_scenarios() -> R<()> {
    random_sequence(H::mem(icfg(Arc::new(UpperHolds), small_policy())), 3, 150, true)?;
    unsealed_writer()?;
    held_out_of_band()?;
    thresholds()?;
    fragment_merge()?;
    holds_and_rewrite()?;
    same_root_mask()
}

#[test]
fn scenarios_pass() {
    all_scenarios().expect("scenarios");
}

/// Each deliberate bug in the maintenance code is caught by the scenarios.
/// Run with `--features fault-injection`.
#[cfg(feature = "fault-injection")]
#[test]
fn deliberate_bugs_are_caught() {
    let names = [
        (1, "update leaves the old row live (delta dead bitmap skipped)"),
        (2, "seal ignores the transaction's masked hashes"),
        (3, "coverage skips the publish-log condition"),
        (4, "seal ignores held-set changes"),
        (5, "fragment merge copies dead rows"),
        (6, "base rebuild threshold uses >="),
        (7, "fragment keeps one facet value per field"),
        (8, "manifest root not advanced"),
        (9, "coverage skips the held-set condition"),
        (10, "builder ignores held versions"),
    ];
    let mut missed = Vec::new();
    for (n, what) in names {
        let how = catch_unwind(AssertUnwindSafe(|| {
            ix::set_fault(n);
            all_scenarios().err()
        }))
        .unwrap_or_else(|_| Some("panic".to_owned()));
        ix::set_fault(0);
        let caught = how.is_some();
        println!("fault {n} ({what}): {}", how.unwrap_or_else(|| "MISSED".to_owned()));
        if !caught {
            missed.push(n);
        }
    }
    assert!(missed.is_empty(), "missed faults: {missed:?}");
}

// ---------------------------------------------------------------- named damage

fn tkey(p: u8, table: &str) -> Vec<u8> {
    let mut k = vec![p];
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k
}

/// Seals, then damages the index tables in the same transaction, so the
/// stamp still covers the head; `verify` must report `Damaged`.
fn damaged(mutate: &dyn Fn(&mut dyn BackendTxn)) -> Health {
    let mut h = seeded(icfg(Arc::new(UpperHolds), small_policy())).expect("seed");
    let ic = h.ic.clone();
    let mut txn = h.begin().expect("begin");
    ix::seal(&mut *txn, &ic).expect("seal");
    mutate(&mut *txn);
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    let snap = h.b.snapshot().expect("snap");
    ix::verify(&*snap, &h.ic).expect("verify").health
}

fn first_key(txn: &dyn BackendTxn, space: Kv, prefix: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut out = None;
    txn.kv_scan(space, cretula::storage::KeyRange::new(Some(prefix), None), &mut |k, v| {
        if k.starts_with(prefix) {
            out = Some((k.to_vec(), v.to_vec()));
        }
        ScanStep::Stop
    })
    .expect("scan");
    out.expect("a key")
}

#[test]
fn named_damage_is_reported() {
    type Mutation = (&'static str, Box<dyn Fn(&mut dyn BackendTxn)>);
    let cases: Vec<Mutation> = vec![
        (
            "posting gains a row",
            Box::new(|t| {
                let mut p = T.as_bytes().to_vec();
                p.push(0);
                let (k, _) = first_key(t, Kv::Dict, &p);
                let rows: Vec<u32> = (0..1).collect();
                let bm = cretula::index::Bitmap::from_values(rows);
                let dk = cretula::index::decode_key(&k).expect("key");
                let canon = dk.tail[1..].to_vec();
                let old = cretula::index::decode_posting(&t.kv_get(Kv::Dict, &k).expect("get").expect("v")).expect("p");
                let mut merged = old.bitmap.or(&bm);
                if merged == old.bitmap {
                    merged = old.bitmap.andnot(&bm);
                    if merged.cardinality() == 0 {
                        merged = cretula::index::Bitmap::from_values([1u32]);
                    }
                }
                t.kv_put(Kv::Dict, &k, &cretula::index::encode_posting(&merged, &canon)).expect("put");
            }),
        ),
        (
            "locator missing",
            Box::new(|t| {
                let (k, _) = first_key(t, Kv::IndexMeta, &tkey(0x06, T));
                t.kv_del(Kv::IndexMeta, &k).expect("del");
            }),
        ),
        (
            "extra locator",
            Box::new(|t| {
                let (_, v) = first_key(t, Kv::IndexMeta, &tkey(0x06, T));
                let mut k = tkey(0x06, T);
                k.extend_from_slice(b"zz-ghost");
                t.kv_put(Kv::IndexMeta, &k, &v).expect("put");
            }),
        ),
        (
            "locator names another version",
            Box::new(|t| {
                let (k, mut v) = first_key(t, Kv::IndexMeta, &tkey(0x06, T));
                v[39] ^= 1;
                t.kv_put(Kv::IndexMeta, &k, &v).expect("put");
            }),
        ),
        (
            "manifest hidden count wrong",
            Box::new(|t| {
                let mut k = vec![0x02];
                k.extend_from_slice(T.as_bytes());
                let mut m = Manifest::decode(&t.kv_get(Kv::IndexMeta, &k).expect("get").expect("v")).expect("m");
                m.hidden += 1;
                t.kv_put(Kv::IndexMeta, &k, &m.encode()).expect("put");
            }),
        ),
        (
            "stray segment key",
            Box::new(|t| {
                let mut k = tkey(0x03, T);
                k.extend_from_slice(&999u32.to_be_bytes());
                t.kv_put(Kv::IndexMeta, &k, &cretula::index::Bitmap::new().encode()).expect("put");
            }),
        ),
        (
            "dead bitmap gains a row",
            Box::new(|t| {
                let mut k = tkey(0x03, T);
                k.extend_from_slice(&0u32.to_be_bytes());
                let old = match t.kv_get(Kv::IndexMeta, &k).expect("get") {
                    Some(v) => cretula::index::Bitmap::decode(&v).expect("bm"),
                    None => cretula::index::Bitmap::new(),
                };
                let mut add = 0u32;
                while old.contains(add) {
                    add += 1;
                }
                let new = old.or(&cretula::index::Bitmap::from_values([add]));
                t.kv_put(Kv::IndexMeta, &k, &new.encode()).expect("put");
            }),
        ),
        (
            "column blob missing",
            Box::new(|t| {
                let (k, _) = first_key(t, Kv::IndexMeta, &tkey(0x05, T));
                t.kv_del(Kv::IndexMeta, &k).expect("del");
            }),
        ),
        (
            "segment directory changed",
            Box::new(|t| {
                let (k, mut v) = first_key(t, Kv::IndexMeta, &tkey(0x04, T));
                v[4] ^= 1;
                t.kv_put(Kv::IndexMeta, &k, &v).expect("put");
            }),
        ),
    ];
    for (what, m) in &cases {
        match damaged(&**m) {
            Health::Damaged(_) => {}
            other => panic!("{what}: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------- append log: .vidx and verify(Full)

#[test]
fn vidx_loss_restores_the_same_bytes_and_full_verify_passes_with_fragments() {
    let vfs = MemVfs::new();
    let ic = icfg(Arc::new(UpperHolds), Policy::default());
    let mut h = log_harness(&vfs, "vx", ic.clone());
    let mut rng = SplitMix64::new(9);
    for _ in 0..6 {
        let ed = random_edits(&mut h, &mut rng, 4);
        h.txn(&[ed], &mut no_extra(), true).expect("txn");
    }
    let v = h.present(T).expect("present")[0].1;
    let mut extra = move |txn: &mut dyn BackendTxn, bytes: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
        let m = record::mask_bytes(&bytes[&v]).map_err(e)?;
        txn.mask_object(&v, &m).map_err(e)
    };
    h.txn(&[], &mut extra, true).expect("mask");
    h.check().expect("check");
    assert!(manifest(&h, T).expect("manifest").fragments() > 1, "the store has fragments");
    let before = ix::index_kv(&*h.b.snapshot().expect("snap")).expect("kv");
    drop(h);
    let b = LogBackend::open(vfs.clone(), Path::new("/db"), "vx", bcfg(&ic)).expect("open");
    let report = b.verify(VerifyLevel::Full).expect("verify");
    assert_eq!(report.derived_matches, Some(true), "verify(Full) passes with fragments");
    drop(b);
    vfs.remove(Path::new("/db/vx.vidx")).expect("remove");
    let b = LogBackend::open(vfs.clone(), Path::new("/db"), "vx", bcfg(&ic)).expect("open without .vidx");
    let after = ix::index_kv(&*b.snapshot().expect("snap")).expect("kv");
    assert_eq!(before, after, "the index tables come back byte for byte from .vlog");
    let h = H::new(Box::new(b), ic);
    h.check().expect("check after .vidx loss");
}

// ---------------------------------------------------------------- crashes

#[test]
fn crash_at_every_boundary_leaves_a_consistent_or_detectable_index() {
    let dir = Path::new("/crash");
    let ic = icfg(Arc::new(UpperHolds), small_policy());
    let vfs = CrashVfs::new(dir);
    let b = LogBackend::create(vfs.clone(), dir, "db", bcfg(&ic)).expect("create");
    let mut h = H::new(Box::new(b), ic.clone());
    let mut rng = SplitMix64::new(21);
    let ed = random_edits(&mut h, &mut rng, 6);
    h.txn(&[ed], &mut no_extra(), true).expect("txn");
    let start = vfs.boundaries();
    for i in 0..5 {
        let ed = random_edits(&mut h, &mut rng, 2);
        h.txn(&[ed], &mut no_extra(), true).expect("txn");
        if i == 2 {
            let v = h.present(T).expect("present")[0].1;
            let mut extra = move |txn: &mut dyn BackendTxn, bytes: &BTreeMap<Hash, Vec<u8>>| -> R<()> {
                let m = record::mask_bytes(&bytes[&v]).map_err(e)?;
                txn.mask_object(&v, &m).map_err(e)
            };
            h.txn(&[], &mut extra, true).expect("mask");
        }
    }
    h.compact(Force::Merge).expect("merge");
    let end = vfs.boundaries();
    let mut rng = SplitMix64::new(3);
    let mut seen = (0u32, 0u32);
    for at in start..=end {
        let cp = vfs.crash_at(at);
        let mut plans = vec![cp.keep_all(), cp.lose_all()];
        plans.push(cp.random_plan(&mut rng, 512));
        for plan in plans {
            let v2 = cp.recover(&plan).expect("recover");
            let b = LogBackend::open(v2, dir, "db", bcfg(&ic)).expect("open after crash");
            let snap = b.snapshot().expect("snap");
            match ix::verify(&*snap, &ic).expect("verify").health {
                Health::Current => seen.0 += 1,
                Health::NotCovering(_) => seen.1 += 1,
                Health::Damaged(d) => panic!("crash at {at}: damaged index: {d}"),
            }
            drop(snap);
            let mut h2 = H::new(Box::new(b), ic.clone());
            h2.sessions_written = true;
            h2.txn(&[], &mut no_extra(), true).expect("sealed txn after crash");
            h2.check().unwrap_or_else(|m| panic!("crash at {at}: {m}"));
        }
    }
    println!("crash points {start}..={end}: current {} not covering {}", seen.0, seen.1);
    assert!(seen.0 > 0);
}

// ---------------------------------------------------------------- measurement

fn bulk(h: &mut H, n: usize, rng: &mut SplitMix64) -> Vec<Edit> {
    (0..n)
        .map(|i| {
            let id = format!("r{i:06}");
            let r = random_item(h, rng, &id);
            (T.to_owned(), id, Some(r))
        })
        .collect()
}

fn measure(mut h: H, label: &str) {
    let mut rng = SplitMix64::new(1);
    let rows = bulk(&mut h, 100_000, &mut rng);
    let t0 = Instant::now();
    h.txn(&[rows], &mut no_extra(), true).expect("load");
    println!("{label}: load 100k rows + first seal (full build): {:?}", t0.elapsed());
    let ic = h.ic.clone();
    let mut seal_times = Vec::new();
    for round in 0..7u64 {
        let mut ed = Vec::new();
        for k in 0..200u64 {
            let i = (round * 7919 + k * 499) % 100_000;
            let id = format!("r{i:06}");
            if k % 8 == 0 {
                ed.push((T.to_owned(), id, None));
            } else {
                let r = random_item(&mut h, &mut rng, &id);
                ed.push((T.to_owned(), id, Some(r)));
            }
        }
        let mut me = std::mem::replace(&mut h.b, Box::new(MemBackend::new(BackendConfig::new([0; 16], Hash::ZERO)).expect("mem")));
        {
            let mut txn = me.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
            let parent = txn.head().commit;
            let hd = h.write_commit(&mut *txn, parent, &ed).expect("write");
            history::step(&mut *txn, hd).expect("step");
            let t = Instant::now();
            let rep = ix::seal(&mut *txn, &ic).expect("seal");
            seal_times.push(t.elapsed());
            assert!(rep.incremental);
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }
        h.b = me;
    }
    seal_times.sort();
    println!(
        "{label}: seal of 200 changed rows (175 updates, 25 deletes) on 100k: min {:?} p50 {:?} max {:?}",
        seal_times[0],
        seal_times[seal_times.len() / 2],
        seal_times[seal_times.len() - 1]
    );
    let t = Instant::now();
    h.compact(Force::Rebuild).expect("rebuild");
    println!("{label}: base rebuild of 100k rows (compaction txn): {:?}", t.elapsed());
    let t = Instant::now();
    let snap = h.b.snapshot().expect("snap");
    let rep = ix::verify(&*snap, &ic).expect("verify");
    assert_eq!(rep.health, Health::Current);
    println!("{label}: verify of 100k rows: {:?}", t.elapsed());
}

#[test]
#[ignore = "measurement; run with --ignored --nocapture"]
fn measure_incremental_update_of_200_rows_in_100k() {
    measure(H::mem(icfg(Arc::new(UpperHolds), Policy::default())), "memory");
    let vfs = MemVfs::new();
    measure(log_harness(&vfs, "bench", icfg(Arc::new(UpperHolds), Policy::default())), "append log (MemVfs)");
}
