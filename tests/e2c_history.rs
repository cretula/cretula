// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! history, as-of, the session index, and field write attribution.
//!
//! A random driver writes real commits (records with element lists,
//! attribution objects, merges, head switches with archives) and keeps its
//! own copy of every commit's tables. The derived tables are checked
//! against: a full rebuild (incremental = rebuild), a brute-force replay of
//! the first-parent chain (history, as-of, session index, field writes),
//! `.vidx` loss and compaction on the append-log backend, and compaction
//! on the memory backend.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit::{self, AttribEntry, Attribution, Commit};
use cretula::hash::sha256::sha256;
use cretula::hashing::{self, ObjectRules, StoreNodes, write_nodes};
use cretula::history::{self, HistoryBuilder, Path};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{self, Nonce, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    Backend, ReadStore, BackendRead, BackendTxn, DerivedBuilder, Durability, Head, KeyRange, Kv, LogBackend, ObjKind,
    RewritePlan, RewritePurpose, ScanStep, SpaceBudget, StoreIdentity, VerifyLevel, WriteClass, reachable,
};

type Tables = BTreeMap<String, BTreeMap<String, Record>>;
type Dump = BTreeMap<Kv, BTreeMap<Vec<u8>, Vec<u8>>>;

const TABLES: [&str; 2] = ["note", "card"];
const SESSION_NAMES: [&str; 4] = ["S", "T", "U", "V"];

mod headers;

fn session(name: &str) -> Hash {
    headers::session_id(name)
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(256 << 20)
}

struct CNode {
    hash: Hash,
    time: i64,
    parent: Option<usize>,
    tables: Tables,
    roots: BTreeMap<String, Hash>,
    session: Hash,
    /// `(table, id, field)` → session, as in the attribution object.
    attrib: BTreeMap<(String, String, String), Hash>,
}

struct World {
    rng: SplitMix64,
    nodes: Vec<CNode>,
    head: Option<usize>,
    time: i64,
    nonce: u64,
    element: u64,
    archives: u32,
}

fn head_of(n: &CNode) -> Head {
    Head {
        txn: 0,
        commit: n.hash,
        db_root: Hash::ZERO,
        time_ms: n.time,
    }
}

impl World {
    fn new(seed: u64) -> Self {
        Self {
            rng: SplitMix64::new(seed),
            nodes: Vec::new(),
            head: None,
            time: 1_000,
            nonce: 0,
            element: 0,
            archives: 0,
        }
    }

    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_below(n)
    }

    fn fresh(&mut self) -> Nonce {
        self.nonce += 1;
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        n[8] = 0x5a;
        n
    }

    fn element(&mut self, n: i64) -> Value {
        self.element += 1;
        let key = record::element_key("aaaaaaaaaaaa", self.element).expect("key");
        Value::Map(vec![("_k".into(), Value::Str(key)), ("n".into(), Value::Int(n))])
    }

    fn values_of(r: &Record) -> Vec<(String, Value)> {
        r.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect()
    }

    /// A random change of one record; returns the new version or `None`.
    fn change(&mut self, prev: Option<&Record>) -> Option<Vec<(String, Value)>> {
        let Some(p) = prev else {
            let mut v = vec![
                ("kind".to_owned(), Value::Str(["a", "b"][self.below(2) as usize].into())),
                ("weight".to_owned(), Value::Int(self.below(4) as i64)),
            ];
            if self.below(2) == 0 {
                let els = (0..self.below(3)).map(|i| self.element(i as i64)).collect();
                v.push(("marks".into(), Value::List(els)));
            }
            if self.below(3) == 0 {
                v.push(("body".into(), Value::Map(vec![("text".into(), Value::Str("hello".into()))])));
            }
            return Some(v);
        };
        let mut v = Self::values_of(p);
        match self.below(9) {
            0 => return None,
            1 | 2 => {
                let w = Value::Int(self.below(4) as i64);
                match v.iter_mut().find(|(n, _)| n == "weight") {
                    Some(slot) => slot.1 = w,
                    None => v.push(("weight".into(), w)),
                }
            }
            3 => {
                if !v.is_empty() {
                    let i = self.below(v.len() as u64) as usize;
                    v.remove(i);
                }
            }
            4 => {
                let text = ["hello", "world", "again"][self.below(3) as usize];
                match v.iter_mut().find(|(n, _)| n == "body") {
                    Some(slot) => slot.1 = Value::Map(vec![("text".into(), Value::Str(text.into()))]),
                    None => v.push(("body".into(), Value::Map(vec![("text".into(), Value::Str(text.into()))]))),
                }
            }
            5..=7 => {
                let pos = v.iter().position(|(n, _)| n == "marks");
                let mut els = match pos.map(|i| &v[i].1) {
                    Some(Value::List(e)) => e.clone(),
                    _ => Vec::new(),
                };
                match self.below(5) {
                    0 => {
                        let n = self.below(3) as i64;
                        els.push(self.element(n));
                    }
                    1 if !els.is_empty() => {
                        let i = self.below(els.len() as u64) as usize;
                        els.remove(i);
                    }
                    2 | 3 if !els.is_empty() => {
                        let i = self.below(els.len() as u64) as usize;
                        let n = self.below(3) as i64;
                        if let Value::Map(pairs) = &mut els[i] {
                            pairs[1].1 = Value::Int(n);
                        }
                    }
                    _ if els.len() > 1 => els.reverse(),
                    _ => {}
                }
                match pos {
                    Some(i) => v[i].1 = Value::List(els),
                    None => v.push(("marks".into(), Value::List(els))),
                }
            }
            _ => {} // the same value again: not a write
        }
        Some(v)
    }

    fn genesis_tables() -> Tables {
        let mut t = Tables::new();
        let sessions = t.entry(commit::SESSIONS_TABLE.to_owned()).or_default();
        for s in SESSION_NAMES {
            sessions.insert(session(s).to_hex(), headers::header_record(s));
        }
        t
    }

    /// Writes one commit on the head and steps it.
    fn commit(&mut self, txn: &mut dyn BackendTxn) {
        let (mut tables, parent_roots) = match self.head {
            Some(h) => (self.nodes[h].tables.clone(), self.nodes[h].roots.clone()),
            None => (Self::genesis_tables(), BTreeMap::new()),
        };
        let mut changed: Vec<(String, String)> = Vec::new();
        for _ in 0..self.below(4) + 1 {
            let table = TABLES[self.below(2) as usize].to_owned();
            let id = format!("r{:02}", self.below(16));
            let prev = tables.get(&table).and_then(|t| t.get(&id)).cloned();
            let next = self.change(prev.as_ref());
            let rows = tables.entry(table.clone()).or_default();
            match next {
                None => {
                    rows.remove(&id);
                }
                Some(values) => {
                    let mut fresh_n = Vec::new();
                    for _ in 0..values.len() {
                        fresh_n.push(self.fresh());
                    }
                    let mut it = fresh_n.into_iter();
                    let rec = Record::from_values(&table, &id, values, prev.as_ref(), &mut || {
                        Ok(it.next().expect("enough nonces"))
                    })
                    .expect("record");
                    rows.insert(id.clone(), rec);
                }
            }
            changed.push((table, id));
        }
        // Store records and trees.
        let mut roots = BTreeMap::new();
        for (table, rows) in &tables {
            let old_root = parent_roots.get(table).copied().unwrap_or_else(prolly::empty_root);
            let mut edits = BTreeMap::new();
            let parent_rows = self.head.and_then(|h| self.nodes[h].tables.get(table));
            let ids: BTreeSet<&String> = rows.keys().chain(parent_rows.iter().flat_map(|p| p.keys())).collect();
            for id in ids {
                let old = parent_rows.and_then(|p| p.get(id));
                let new = rows.get(id);
                if old == new {
                    continue;
                }
                let v = match new {
                    Some(r) => {
                        let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                        Some(h)
                    }
                    None => None,
                };
                edits.insert(id.clone().into_bytes(), v);
            }
            let up = prolly::apply(&StoreNodes(&*txn), &old_root, &edits).expect("apply");
            write_nodes(txn, &up.nodes).expect("nodes");
            roots.insert(table.clone(), up.root);
        }
        let pairs: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(txn, &pairs).expect("db");
        self.time += 1 + self.below(3) as i64;
        let sess = session(SESSION_NAMES[self.below(4) as usize]);
        // Attribution: some changed records or fields go to another session.
        let parent_tables = self.head.map(|h| self.nodes[h].tables.clone()).unwrap_or_default();
        let really: Vec<&(String, String)> = changed
            .iter()
            .filter(|(t, id)| parent_tables.get(t).and_then(|r| r.get(id)) != tables.get(t).and_then(|r| r.get(id)))
            .collect();
        let mut attrib: BTreeMap<(String, String, String), Hash> = BTreeMap::new();
        if !really.is_empty() && self.below(3) == 0 {
            for _ in 0..self.below(2) + 1 {
                let (t, id) = really[self.below(really.len() as u64) as usize].clone();
                let other = session(SESSION_NAMES[self.below(4) as usize]);
                let field = ["", "weight", "marks", "body"][self.below(4) as usize].to_owned();
                attrib.insert((t, id, field), other);
            }
            // Keep only entries that say something new.
            let snapshot = attrib.clone();
            attrib.retain(|(t, id, f), s| {
                let inherited = if f.is_empty() {
                    sess
                } else {
                    snapshot.get(&(t.clone(), id.clone(), String::new())).copied().unwrap_or(sess)
                };
                *s != inherited
            });
        }
        let attribution = if attrib.is_empty() {
            None
        } else {
            let a = Attribution::new(
                attrib
                    .iter()
                    .map(|((t, id, f), s)| AttribEntry {
                        table: t.clone(),
                        id: id.clone(),
                        field: f.clone(),
                        session: *s,
                    })
                    .collect(),
            )
            .expect("attribution");
            Some(commit::write_attribution(txn, &a).expect("write attribution"))
        };
        let mut parents: Vec<Hash> = self.head.map(|h| vec![self.nodes[h].hash]).unwrap_or_default();
        if self.head.is_some() && self.nodes.len() > 2 && self.below(8) == 0 {
            let pick = self.below(self.nodes.len() as u64) as usize;
            let other = self.nodes[pick].hash;
            if !parents.contains(&other) {
                parents.push(other);
            }
        }
        let c = Commit {
            parents,
            db_root,
            level_roots: Vec::new(),
            time_ms: self.time,
            session: sess,
            attribution,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(txn, &c).expect("write commit");
        history::step(txn, head).expect("step");
        self.nodes.push(CNode {
            hash: head.commit,
            time: self.time,
            parent: self.head,
            tables,
            roots,
            session: sess,
            attrib,
        });
        self.head = Some(self.nodes.len() - 1);
    }

    /// Moves the head to an older commit or another branch tip.
    fn switch(&mut self, txn: &mut dyn BackendTxn) {
        let target = if self.below(2) == 0 {
            // An ancestor a few steps back.
            let mut i = self.head.expect("head");
            for _ in 0..self.below(6) + 1 {
                if let Some(p) = self.nodes[i].parent {
                    i = p;
                }
            }
            i
        } else {
            self.below(self.nodes.len() as u64) as usize
        };
        self.archives += 1;
        let name = format!("local-archive/a{}", self.archives);
        let mut h = head_of(&self.nodes[target]);
        h.db_root = commit::read_commit(&*txn, &h.commit).expect("commit").db_root;
        history::switch(txn, h, Some(&name)).expect("switch");
        self.head = Some(target);
    }

    /// One transaction of up to three operations.
    fn txn(&mut self, b: &mut dyn Backend, ops: &mut u64) {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
        for _ in 0..self.below(3) + 1 {
            if self.head.is_some() && self.below(25) == 0 {
                self.switch(&mut *txn);
            } else {
                self.commit(&mut *txn);
            }
            *ops += 1;
        }
        let head = txn.head();
        txn.commit(head, Durability::Batch).expect("commit");
    }

    fn chain(&self) -> Vec<usize> {
        let mut out = Vec::new();
        let mut cur = self.head;
        while let Some(i) = cur {
            out.push(i);
            cur = self.nodes[i].parent;
        }
        out.reverse();
        out
    }
}

// ---------------------------------------------------------------- dumps and brute force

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

fn vcommit(f: &record::Field) -> Hash {
    hashing::vcommit_value(&f.nonce, &f.value).expect("vcommit")
}

fn keyed_elements(f: &record::Field) -> BTreeMap<String, (Vec<u8>, Hash)> {
    let mut out = BTreeMap::new();
    if let Value::List(items) = &f.value {
        for it in items {
            if let Value::Map(pairs) = it
                && let Some((_, Value::Str(k))) = pairs.iter().find(|(n, _)| n == "_k")
            {
                let bytes = ce::encode(it).expect("ce");
                let mut pre = b"cretula/v1/element\0".to_vec();
                pre.extend_from_slice(&f.nonce);
                pre.extend_from_slice(&bytes);
                out.insert(k.clone(), (bytes, Hash(sha256(&pre))));
            }
        }
    }
    out
}

type W = (u64, Path, Hash, Option<Hash>, Option<Hash>);
/// `(seq, version)` of one history entry.
type Seen = (u64, Option<Hash>);

/// Expected writes of one record, computed straight from record values.
fn expected_writes(seq: u64, old: Option<&Record>, new: Option<&Record>, sess: &dyn Fn(&str) -> Hash) -> Vec<W> {
    let mut out = Vec::new();
    if old.is_some() != new.is_some() {
        let h = |r: Option<&Record>| r.map(|r| r.hash().expect("hash"));
        out.push((seq, Path::Exists, sess(""), h(old), h(new)));
    }
    let fields = |r: Option<&Record>| -> BTreeMap<String, record::Field> {
        r.map(|r| r.fields.iter().map(|f| (f.name.clone(), f.clone())).collect()).unwrap_or_default()
    };
    let (of, nf) = (fields(old), fields(new));
    for name in of.keys().chain(nf.keys()).collect::<BTreeSet<_>>() {
        let (b, a) = (of.get(name), nf.get(name));
        if b.map(vcommit) == a.map(vcommit) {
            continue;
        }
        out.push((seq, Path::Field(name.clone()), sess(name), b.map(vcommit), a.map(vcommit)));
        let (be, ae) = (b.map(keyed_elements).unwrap_or_default(), a.map(keyed_elements).unwrap_or_default());
        for k in be.keys().chain(ae.keys()).collect::<BTreeSet<_>>() {
            let (x, y) = (be.get(k), ae.get(k));
            if x.map(|e| &e.0) != y.map(|e| &e.0) {
                out.push((
                    seq,
                    Path::Element {
                        field: name.clone(),
                        key: k.clone(),
                    },
                    sess(name),
                    x.map(|e| e.1),
                    y.map(|e| e.1),
                ));
            }
        }
    }
    out
}

/// Checks every query against a replay of the head's first-parent chain.
fn check_against_replay(w: &World, r: &dyn BackendRead) {
    let chain = w.chain();
    let tip = history::tip(r).expect("tip");
    assert_eq!(tip.map(|t| (t.seq, t.commit)), chain.last().map(|&i| (chain.len() as u64, w.nodes[i].hash)));
    let mut versions: BTreeMap<(String, String), Vec<Seen>> = BTreeMap::new();
    let mut writes: BTreeMap<(String, String), Vec<W>> = BTreeMap::new();
    let mut by_session: BTreeMap<Hash, Vec<(u64, String, String)>> = BTreeMap::new();
    let empty = Tables::new();
    for (pos, &i) in chain.iter().enumerate() {
        let seq = pos as u64 + 1;
        let n = &w.nodes[i];
        assert_eq!(history::commit_at(r, seq).expect("seq").map(|e| e.commit), Some(n.hash));
        let parent = n.parent.map_or(&empty, |p| &w.nodes[p].tables);
        let names: BTreeSet<&String> = parent.keys().chain(n.tables.keys()).collect();
        for t in names {
            let (pa, ne) = (parent.get(t), n.tables.get(t));
            let ids: BTreeSet<&String> = pa.iter().flat_map(|x| x.keys()).chain(ne.iter().flat_map(|x| x.keys())).collect();
            for id in ids {
                let (old, new) = (pa.and_then(|x| x.get(id)), ne.and_then(|x| x.get(id)));
                if old == new {
                    continue;
                }
                let rec_s = n.attrib.get(&(t.clone(), id.clone(), String::new())).copied().unwrap_or(n.session);
                let sess = |f: &str| {
                    if f.is_empty() {
                        rec_s
                    } else {
                        n.attrib.get(&(t.clone(), id.clone(), f.to_owned())).copied().unwrap_or(rec_s)
                    }
                };
                versions
                    .entry((t.clone(), id.clone()))
                    .or_default()
                    .push((seq, new.map(|x| x.hash().expect("hash"))));
                let ws = expected_writes(seq, old, new, &sess);
                let mut ss: BTreeSet<Hash> = ws.iter().map(|x| x.2).collect();
                if ss.is_empty() {
                    ss.insert(rec_s);
                }
                for s in ss {
                    by_session.entry(s).or_default().push((seq, t.clone(), id.clone()));
                }
                writes.entry((t.clone(), id.clone())).or_default().extend(ws);
            }
        }
    }
    // History lists and field writes of every record ever seen.
    let mut all: BTreeSet<(String, String)> = BTreeSet::new();
    for n in &w.nodes {
        for (t, rows) in &n.tables {
            for id in rows.keys() {
                all.insert((t.clone(), id.clone()));
            }
        }
    }
    for (t, id) in &all {
        let got: Vec<(u64, Option<Hash>)> =
            history::history(r, t, id).expect("history").into_iter().map(|v| (v.seq, v.version)).collect();
        assert_eq!(&got, versions.get(&(t.clone(), id.clone())).unwrap_or(&Vec::new()), "history of {t}/{id}");
        let mut want = writes.get(&(t.clone(), id.clone())).cloned().unwrap_or_default();
        want.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)));
        let got: Vec<W> = history::record_writes_of(r, t, id)
            .expect("writes")
            .into_iter()
            .map(|x| (x.seq, x.path, x.session, x.before, x.after))
            .collect();
        assert_eq!(got, want, "field writes of {t}/{id}");
    }
    // Session index.
    for s in SESSION_NAMES.map(session) {
        let got: Vec<(u64, String, String)> =
            history::session_changes(r, &s).expect("session").into_iter().map(|c| (c.seq, c.table, c.id)).collect();
        let mut want = by_session.get(&s).cloned().unwrap_or_default();
        want.sort();
        assert_eq!(got, want, "session index");
    }
    // As-of at random times, against the chain's tables.
    let mut rng = SplitMix64::new(chain.len() as u64);
    let max_t = chain.last().map_or(1, |&i| w.nodes[i].time) + 2;
    let keys: Vec<&(String, String)> = all.iter().collect();
    for _ in 0..500.min(keys.len() * 20) {
        let t = rng.next_below(max_t as u64 + 1) as i64;
        let (table, id) = keys[rng.next_below(keys.len() as u64) as usize];
        let at = chain.iter().rev().find(|&&i| w.nodes[i].time <= t);
        let want = at.and_then(|&i| w.nodes[i].tables.get(table).and_then(|x| x.get(id))).map(|x| x.hash().expect("hash"));
        assert_eq!(history::as_of(r, table, id, t).expect("as of"), want, "as-of {table}/{id} at {t}");
    }
}

// ---------------------------------------------------------------- tests

#[test]
fn path_bytes_round_trip() {
    let paths = [
        Path::Exists,
        Path::Field("weight".into()),
        Path::Element {
            field: "marks".into(),
            key: "aaaaaaaaaaaa-1".into(),
        },
    ];
    let mut ids = BTreeSet::new();
    for p in &paths {
        assert_eq!(&Path::decode(&p.encode()).expect("decode"), p);
        assert!(ids.insert(p.id()));
    }
    assert!(Path::decode(&[]).is_err());
    assert!(Path::decode(&[1]).is_err());
    assert!(Path::decode(&[0, 0]).is_err());
    assert!(Path::decode(&[2, 5, b'a']).is_err());
}

/// Incremental maintenance equals a full rebuild over 10,000 random
/// operations (commits, merges, attribution objects, head switches), and
/// every query matches the replay.
#[test]
fn incremental_equals_rebuild_10k() {
    let mut b = MemBackend::new(history::engine_config([7; 16], Hash::ZERO)).expect("backend");
    let mut w = World::new(1);
    let mut ops = 0;
    let mut next_check = 0;
    while ops < 10_000 {
        w.txn(&mut b, &mut ops);
        if ops >= next_check {
            next_check += 2_500;
            let snap = b.snapshot().expect("snapshot");
            assert_eq!(dump(&*snap), rebuilt(&*snap), "incremental differs from rebuild after {ops} operations");
            check_against_replay(&w, &*snap);
        }
    }
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(dump(&*snap), rebuilt(&*snap), "incremental differs from rebuild at the end");
    check_against_replay(&w, &*snap);
    let switches = w.archives;
    assert!(switches > 50, "the driver switched heads {switches} times");
    assert!(w.nodes.iter().any(|n| !n.attrib.is_empty()), "attribution objects were written");
}

/// Small stores checked after every transaction.
#[test]
fn every_transaction_matches_replay() {
    for seed in 0..30 {
        let mut b = MemBackend::new(history::engine_config([8; 16], Hash::ZERO)).expect("backend");
        let mut w = World::new(100 + seed);
        let mut ops = 0;
        while ops < 60 {
            w.txn(&mut b, &mut ops);
            let snap = b.snapshot().expect("snapshot");
            assert_eq!(dump(&*snap), rebuilt(&*snap), "seed {seed} after {ops}");
            check_against_replay(&w, &*snap);
        }
    }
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

#[test]
fn memory_backend_compaction_rebuilds_the_same_tables() {
    let mut b = MemBackend::new(history::engine_config([9; 16], Hash::ZERO)).expect("backend");
    let mut w = World::new(5);
    let mut ops = 0;
    while ops < 600 {
        w.txn(&mut b, &mut ops);
    }
    let before = dump(&*b.snapshot().expect("snapshot"));
    compact(&mut b);
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(dump(&*snap), before, "compaction changed the derived tables");
    check_against_replay(&w, &*snap);
}

#[test]
fn log_backend_vidx_loss_and_compaction() {
    let vfs = MemVfs::new();
    let dir = FsPath::new("/db");
    let cfg = history::engine_config([10; 16], Hash::ZERO);
    let mut b = LogBackend::create(vfs.clone(), dir, "h", cfg.clone()).expect("create");
    let mut w = World::new(6);
    let mut ops = 0;
    while ops < 600 {
        w.txn(&mut b, &mut ops);
    }
    let want = dump(&*b.snapshot().expect("snapshot"));
    let report = b.verify(VerifyLevel::Full).expect("verify");
    assert_eq!(report.derived_matches, Some(true), "derived tables match the builder");
    drop(b);
    vfs.remove(&dir.join("h.vidx")).expect("remove vidx");
    let mut b = LogBackend::open(vfs.clone(), dir, "h", cfg.clone()).expect("reopen");
    assert_eq!(dump(&*b.snapshot().expect("snapshot")), want, "after .vidx loss");
    compact(&mut b);
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(dump(&*snap), want, "after compaction");
    check_against_replay(&w, &*snap);
    drop(snap);
    let report = b.verify(VerifyLevel::Full).expect("verify");
    assert_eq!(report.derived_matches, Some(true), "derived tables match the builder after compaction");
    drop(b);
    let b = LogBackend::open(vfs, dir, "h", cfg).expect("reopen");
    assert_eq!(dump(&*b.snapshot().expect("snapshot")), want, "after reopening the compacted file");
}

/// S: 0→1, T: 1→2, S: 2→3 on the engine: the last write not by S is T's at
/// sequence 2, and its after-commitment is the field in that version.
#[test]
fn last_other_write_is_found_by_attribution() {
    let mut b = MemBackend::new(history::engine_config([11; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let mut tables = World::genesis_tables();
    let mut prev: Option<Record> = None;
    let mut parent: Option<(Hash, Hash)> = None; // (commit, note root)
    let mut seq_versions = Vec::new();
    let mut heads: Vec<Head> = Vec::new();
    for (i, (s, v)) in [("U", 0), ("S", 1), ("T", 2), ("S", 3)].into_iter().enumerate() {
        let mut n = [0u8; 16];
        n[0] = i as u8 + 1;
        let rec = Record::from_values("note", "n1", vec![("weight".into(), Value::Int(v))], prev.as_ref(), &mut || Ok(n))
            .expect("record");
        let h = txn.put_object(ObjKind::RECORD, &rec.encode().expect("encode")).expect("put");
        tables.entry("note".into()).or_default().insert("n1".into(), rec.clone());
        let old_root = parent.map_or_else(prolly::empty_root, |p| p.1);
        let up = prolly::apply(&StoreNodes(&*txn), &old_root, &[(b"n1".to_vec(), Some(h))].into()).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        let mut pairs: Vec<(&str, Hash)> = vec![("note", up.root)];
        let srows = tables.get(commit::SESSIONS_TABLE).expect("sessions").clone();
        let entries: Vec<(Vec<u8>, Hash)> = srows
            .iter()
            .map(|(id, r)| {
                let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                (id.clone().into_bytes(), h)
            })
            .collect();
        let sup = prolly::build(&entries).expect("build");
        write_nodes(&mut *txn, &sup.nodes).expect("nodes");
        pairs.push((commit::SESSIONS_TABLE, sup.root));
        let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
        let c = Commit {
            parents: parent.map(|p| vec![p.0]).unwrap_or_default(),
            db_root,
            level_roots: Vec::new(),
            time_ms: 10 * (i as i64 + 1),
            session: session(s),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(&mut *txn, &c).expect("commit");
        let report = history::step(&mut *txn, head).expect("step");
        assert_eq!((report.fork, report.removed.len(), report.added.len()), (i as u64, 0, 1), "a step adds one commit");
        assert_eq!(report.added[0].seq, i as u64 + 1);
        parent = Some((head.commit, up.root));
        heads.push(head);
        seq_versions.push(h);
        prev = Some(rec);
    }
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    let snap = b.snapshot().expect("snapshot");
    let path = Path::Field("weight".into());
    let w = history::last_write_not_by(&*snap, "note", "n1", &path, &session("S"), 4)
        .expect("lookup")
        .expect("found");
    assert_eq!((w.seq, w.session), (3, session("T")));
    let v = history::version_at(&*snap, "note", "n1", w.seq).expect("version").expect("present");
    assert_eq!(v.version, Some(seq_versions[2]));
    let at = history::path_commitment(&*snap, &seq_versions[2], &path).expect("commitment");
    assert_eq!(at, w.after);
    // The first write (by U, the insert) is found when S and T are skipped.
    let first = history::last_write_not_by(&*snap, "note", "n1", &path, &session("S"), 2).expect("lookup").expect("found");
    assert_eq!((first.seq, first.session), (1, session("U")));
    assert_eq!(history::path_writes(&*snap, "note", "n1", &path).expect("writes").len(), 4);
    assert_eq!(history::as_of(&*snap, "note", "n1", 25).expect("as of"), Some(seq_versions[1]));
    assert_eq!(history::as_of(&*snap, "note", "n1", 9).expect("as of"), None);
    assert_eq!(history::seq_at_time(&*snap, 40).expect("seq"), Some(4));
    let s_changes = history::session_changes(&*snap, &session("S")).expect("session");
    assert_eq!(s_changes.iter().map(|c| c.seq).collect::<Vec<_>>(), vec![2, 4]);
    let adopt = history::first_write_after_not_by(&*snap, "note", "n1", 1, &session("S")).expect("lookup").expect("found");
    assert_eq!((adopt.seq, adopt.session), (3, session("T")));
    let first = history::first_write_after_not_by(&*snap, "note", "n1", 0, &session("S")).expect("lookup").expect("found");
    assert_eq!((first.seq, first.path, first.session), (1, Path::Exists, session("U")));
    assert_eq!(history::first_write_after_not_by(&*snap, "note", "n1", 3, &session("S")).expect("lookup"), None);
    drop(snap);

    // Moving the head back to sequence 2 takes 3 and 4 off the index.
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let report = history::switch(&mut *txn, heads[1], Some("local-archive/back")).expect("switch");
    assert_eq!(report.fork, 2);
    assert_eq!(report.removed.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 3]);
    assert!(report.added.is_empty());
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    let snap = b.snapshot().expect("snapshot");
    assert_eq!(history::tip(&*snap).expect("tip").map(|t| t.seq), Some(2));
    assert_eq!(history::as_of(&*snap, "note", "n1", 40).expect("as of"), Some(seq_versions[1]));
    assert_eq!(history::session_changes(&*snap, &session("T")).expect("session"), Vec::new());
    assert_eq!(dump(&*snap), rebuilt(&*snap));
}

/// Damaged derived tables holding sequence number 0 are reported as
/// corruption, never as a panic or a silent wrap.
#[test]
fn sequence_zero_in_derived_tables_is_corrupt() {
    let mut b = MemBackend::new(history::engine_config([12; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let zero = [0xffu8; 8];
    txn.kv_put(Kv::SeqCommit, &zero, &[1u8; 40]).expect("put");
    let code = |r: cretula::Result<()>| r.map_err(|e| e.code());
    assert_eq!(code(history::tip(&*txn).map(|_| ())), Err("Corrupt"));
    assert_eq!(code(history::sync(&mut *txn, &Hash([3; 32])).map(|_| ())), Err("Corrupt"));
    let mut key = b"note\0n1\0".to_vec();
    key.extend_from_slice(&zero);
    let mut v = vec![0u8];
    v.extend_from_slice(&[2; 32]);
    txn.kv_put(Kv::History, &key, &v).expect("put");
    assert_eq!(code(history::history(&*txn, "note", "n1").map(|_| ())), Err("Corrupt"));
    let path = Path::Field("w".into());
    let mut key = b"note\0n1\0".to_vec();
    key.extend_from_slice(&path.id());
    key.extend_from_slice(&zero);
    let mut v = vec![2u8; 32];
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&path.encode());
    txn.kv_put(Kv::FieldWrites, &key, &v).expect("put");
    assert_eq!(code(history::record_writes_of(&*txn, "note", "n1").map(|_| ())), Err("Corrupt"));
    assert_eq!(code(history::path_writes(&*txn, "note", "n1", &path).map(|_| ())), Err("Corrupt"));
}
