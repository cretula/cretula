// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! blame against a replay of the commit chain.
//!
//! A random driver writes commits (value changes, removed and added fields,
//! list element edits, deletes and re-creations, attribution objects that
//! give records or fields to other sessions). For every record and several
//! points of the chain, `blame_at` is compared with a replay that walks the
//! driver's own copies of every commit and finds, for each path, the last
//! commit whose change left the current commitment and the session the
//! attribution gives it.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::blame::{self, Blame};
use cretula::ce::{self, Value};
use cretula::commit::{self, AttribEntry, Attribution, Commit};
use cretula::hashing::{self, StoreNodes, write_nodes};
use cretula::history::{self, Path};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{self, Nonce, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendTxn, Durability, ObjKind, SpaceBudget, WriteClass};

type Tables = BTreeMap<String, BTreeMap<String, Record>>;
type Attrib = BTreeMap<(String, String, String), Hash>;

const NAMES: [&str; 3] = ["S", "T", "U"];

mod headers;

fn session(name: &str) -> Hash {
    headers::session_id(name)
}

struct Snap {
    commit: Hash,
    time: i64,
    session: Hash,
    attrib: Attrib,
    tables: Tables,
}

struct World {
    rng: SplitMix64,
    nonce: u64,
    element: u64,
    time: i64,
    snaps: Vec<Snap>,
    roots: BTreeMap<String, Hash>,
}

impl World {
    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_below(n)
    }

    fn fresh(&mut self) -> Nonce {
        self.nonce += 1;
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        n[9] = 0xb1;
        n
    }

    fn element(&mut self) -> Value {
        self.element += 1;
        let key = record::element_key("bbbbbbbbbbbb", self.element).expect("key");
        let n = self.below(3) as i64;
        Value::Map(vec![("_k".into(), Value::Str(key)), ("n".into(), Value::Int(n))])
    }

    fn values(&mut self, prev: Option<&Record>) -> Option<Vec<(String, Value)>> {
        let Some(p) = prev else {
            let mut v = vec![("w".to_owned(), Value::Int(self.below(3) as i64))];
            if self.below(2) == 0 {
                let els = (0..self.below(3)).map(|_| self.element()).collect();
                v.push(("marks".into(), Value::List(els)));
            }
            if self.below(2) == 0 {
                v.push(("note".into(), Value::Str("a".into())));
            }
            return Some(v);
        };
        let mut v: Vec<(String, Value)> = p.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
        match self.below(8) {
            0 => return None,
            1 | 2 => {
                let w = Value::Int(self.below(3) as i64);
                match v.iter_mut().find(|(n, _)| n == "w") {
                    Some(s) => s.1 = w,
                    None => v.push(("w".into(), w)),
                }
            }
            3 => {
                if !v.is_empty() {
                    let i = self.below(v.len() as u64) as usize;
                    v.remove(i);
                }
            }
            4 => {
                let t = ["a", "b", "c"][self.below(3) as usize];
                match v.iter_mut().find(|(n, _)| n == "note") {
                    Some(s) => s.1 = Value::Str(t.into()),
                    None => v.push(("note".into(), Value::Str(t.into()))),
                }
            }
            _ => {
                let pos = v.iter().position(|(n, _)| n == "marks");
                let mut els = match pos.map(|i| &v[i].1) {
                    Some(Value::List(e)) => e.clone(),
                    _ => Vec::new(),
                };
                match self.below(3) {
                    0 => els.push(self.element()),
                    1 if !els.is_empty() => {
                        let i = self.below(els.len() as u64) as usize;
                        els.remove(i);
                    }
                    _ if !els.is_empty() => {
                        let i = self.below(els.len() as u64) as usize;
                        let n = self.below(3) as i64;
                        if let Value::Map(pairs) = &mut els[i] {
                            pairs[1].1 = Value::Int(n);
                        }
                    }
                    _ => {}
                }
                match pos {
                    Some(i) => v[i].1 = Value::List(els),
                    None => v.push(("marks".into(), Value::List(els))),
                }
            }
        }
        Some(v)
    }

    fn genesis() -> Tables {
        let mut t = Tables::new();
        let rows = t.entry(commit::SESSIONS_TABLE.to_owned()).or_default();
        for s in NAMES {
            rows.insert(session(s).to_hex(), headers::header_record(s));
        }
        t
    }

    fn commit(&mut self, txn: &mut dyn BackendTxn) {
        let parent = self.snaps.last().map(|s| s.tables.clone());
        let mut tables = parent.clone().unwrap_or_else(Self::genesis);
        let mut changed = Vec::new();
        for _ in 0..self.below(3) + 1 {
            let table = ["note", "card"][self.below(2) as usize].to_owned();
            let id = format!("r{:02}", self.below(10));
            let prev = tables.get(&table).and_then(|t| t.get(&id)).cloned();
            let next = self.values(prev.as_ref());
            let rows = tables.entry(table.clone()).or_default();
            match next {
                None => {
                    rows.remove(&id);
                }
                Some(values) => {
                    let mut fresh: Vec<Nonce> = (0..values.len()).map(|_| self.fresh()).collect();
                    let rec = Record::from_values(&table, &id, values, prev.as_ref(), &mut || {
                        Ok(fresh.pop().expect("nonce"))
                    })
                    .expect("record");
                    rows.insert(id.clone(), rec);
                }
            }
            changed.push((table, id));
        }
        tables.retain(|_, r| !r.is_empty());
        let empty = Tables::new();
        let old_tables = parent.as_ref().unwrap_or(&empty);
        let names: BTreeSet<String> = tables.keys().chain(old_tables.keys()).cloned().collect();
        for table in names {
            let (o, n) = (old_tables.get(&table), tables.get(&table));
            let ids: BTreeSet<&String> = o.iter().flat_map(|m| m.keys()).chain(n.iter().flat_map(|m| m.keys())).collect();
            let mut edits = BTreeMap::new();
            for id in ids {
                let (a, b) = (o.and_then(|m| m.get(id)), n.and_then(|m| m.get(id)));
                if a == b {
                    continue;
                }
                let v = b.map(|r| txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put"));
                edits.insert(id.clone().into_bytes(), v);
            }
            let old_root = self.roots.get(&table).copied().unwrap_or_else(prolly::empty_root);
            let up = prolly::apply(&StoreNodes(&*txn), &old_root, &edits).expect("apply");
            write_nodes(txn, &up.nodes).expect("nodes");
            self.roots.insert(table, up.root);
        }
        let pairs: Vec<(&str, Hash)> = self.roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(txn, &pairs).expect("db");
        self.time += 1 + self.below(5) as i64;
        let sess = session(NAMES[self.below(3) as usize]);
        let really: Vec<(String, String)> = changed
            .into_iter()
            .filter(|(t, id)| old_tables.get(t).and_then(|r| r.get(id)) != tables.get(t).and_then(|r| r.get(id)))
            .collect();
        let mut attrib = Attrib::new();
        if !really.is_empty() && self.below(2) == 0 {
            for _ in 0..self.below(3) + 1 {
                let (t, id) = really[self.below(really.len() as u64) as usize].clone();
                let other = session(NAMES[self.below(3) as usize]);
                let field = ["", "w", "marks", "note"][self.below(4) as usize].to_owned();
                attrib.insert((t, id, field), other);
            }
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
        let c = Commit {
            parents: self.snaps.last().map(|s| vec![s.commit]).unwrap_or_default(),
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
        self.snaps.push(Snap {
            commit: head.commit,
            time: self.time,
            session: sess,
            attrib,
            tables,
        });
    }
}

fn session_of(s: &Snap, t: &str, id: &str, field: &str) -> Hash {
    let rec = s.attrib.get(&(t.to_owned(), id.to_owned(), String::new())).copied().unwrap_or(s.session);
    if field.is_empty() {
        return rec;
    }
    s.attrib.get(&(t.to_owned(), id.to_owned(), field.to_owned())).copied().unwrap_or(rec)
}

/// What each path of a record version holds: `(content, commitment)`.
/// A write is a change of content: presence for existence, the value
/// commitment for a field, the encoding for an element.
fn commitments(r: &Record) -> BTreeMap<Path, (Vec<u8>, Hash)> {
    let mut out = BTreeMap::new();
    let h = r.hash().expect("hash");
    out.insert(Path::Exists, (b"present".to_vec(), h));
    for f in &r.fields {
        let c = hashing::vcommit_value(&f.nonce, &f.value).expect("vcommit");
        out.insert(Path::Field(f.name.clone()), (c.0.to_vec(), c));
        if let Value::List(items) = &f.value {
            for it in items {
                if let Value::Map(pairs) = it
                    && let Some((_, Value::Str(k))) = pairs.iter().find(|(n, _)| n == "_k")
                {
                    let bytes = ce::encode(it).expect("ce");
                    let c = history::element_commit(&f.nonce, &bytes);
                    out.insert(
                        Path::Element {
                            field: f.name.clone(),
                            key: k.clone(),
                        },
                        (bytes, c),
                    );
                }
            }
        }
    }
    out
}

/// Expected blame of `(t, id)` after the first `upto` commits.
fn replay(snaps: &[Snap], t: &str, id: &str) -> Vec<Blame> {
    let Some(cur) = snaps.last().and_then(|s| s.tables.get(t)).and_then(|r| r.get(id)) else {
        return Vec::new();
    };
    let now = commitments(cur);
    // Last change of each path: index into `snaps`, and the commitment it
    // left.
    let mut last: BTreeMap<Path, (usize, Hash)> = BTreeMap::new();
    let mut prev: BTreeMap<Path, (Vec<u8>, Hash)> = BTreeMap::new();
    for (i, s) in snaps.iter().enumerate() {
        let c = s.tables.get(t).and_then(|r| r.get(id)).map(commitments).unwrap_or_default();
        for p in prev.keys().chain(c.keys()).cloned().collect::<BTreeSet<_>>() {
            let (a, b) = (prev.get(&p), c.get(&p));
            if a.map(|x| &x.0) != b.map(|x| &x.0) {
                match b {
                    Some((_, h)) => last.insert(p, (i, *h)),
                    None => last.remove(&p),
                };
            }
        }
        prev = c;
    }
    let entry = |p: &Path| {
        let (i, c) = last[p];
        let s = &snaps[i];
        Blame {
            path: p.clone(),
            seq: i as u64 + 1,
            commit: s.commit,
            time_ms: s.time,
            session: session_of(s, t, id, p.field()),
            commitment: c,
        }
    };
    let mut out = vec![entry(&Path::Exists)];
    for f in &cur.fields {
        out.push(entry(&Path::Field(f.name.clone())));
        for p in now.keys() {
            if matches!(p, Path::Element { field, .. } if *field == f.name) {
                out.push(entry(p));
            }
        }
    }
    out
}

#[test]
fn blame_matches_replay() {
    let mut b = MemBackend::new(history::engine_config([61; 16], Hash::ZERO)).expect("backend");
    let mut w = World {
        rng: SplitMix64::new(0xb1a),
        nonce: 0,
        element: 0,
        time: 1_000,
        snaps: Vec::new(),
        roots: BTreeMap::new(),
    };
    let mut checked = 0usize;
    let mut attributed = 0usize;
    for round in 0..80 {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
        for _ in 0..8 {
            w.commit(&mut *txn);
        }
        let head = txn.head();
        txn.commit(head, Durability::Batch).expect("commit");
        let snap = b.snapshot().expect("snapshot");
        let n = w.snaps.len();
        let points: Vec<usize> = if round % 10 == 9 { vec![n, n / 2, n / 3 + 1] } else { vec![n] };
        for upto in points {
            for t in ["note", "card"] {
                for i in 0..10 {
                    let id = format!("r{i:02}");
                    let got = blame::blame_at(&*snap, t, &id, upto as u64).expect("blame");
                    let want = replay(&w.snaps[..upto], t, &id);
                    assert_eq!(got, want, "blame of {t}/{id} at {upto}");
                    if upto == n {
                        assert_eq!(blame::blame(&*snap, t, &id).expect("blame"), want);
                    }
                    checked += got.len();
                    attributed += got.iter().filter(|e| e.session != w.snaps[e.seq as usize - 1].session).count();
                }
            }
        }
    }
    assert!(checked > 5_000, "checked {checked} blame entries");
    assert!(attributed > 50, "{attributed} entries came from attribution objects");
}

/// One commit whose only data table is `note` holding `rec`, stored in full
/// or only masked; returns the head.
fn masked_step(txn: &mut dyn BackendTxn, parent: Option<Hash>, time: i64, rec: &Record, masked: bool) -> Hash {
    let sessions = World::genesis().remove(commit::SESSIONS_TABLE).expect("sessions");
    let mut s_entries = Vec::new();
    for r in sessions.values() {
        let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
        s_entries.push((r.id.clone().into_bytes(), h));
    }
    let s_up = prolly::build(&s_entries).expect("build");
    write_nodes(txn, &s_up.nodes).expect("nodes");
    let h = rec.hash().expect("hash");
    if masked {
        let m = rec.mask().expect("mask").encode().expect("enc");
        txn.put_masked(ObjKind::RECORD, &m, &h).expect("put masked");
    } else {
        assert_eq!(txn.put_object(ObjKind::RECORD, &rec.encode().expect("enc")).expect("put"), h);
    }
    let up = prolly::build(&[(rec.id.clone().into_bytes(), h)]).expect("build");
    write_nodes(txn, &up.nodes).expect("nodes");
    let db_root = commit::write_db(txn, &[(commit::SESSIONS_TABLE, s_up.root), ("note", up.root)]).expect("db");
    let c = Commit {
        parents: parent.into_iter().collect(),
        db_root,
        level_roots: Vec::new(),
        time_ms: time,
        session: session(NAMES[(time % 3) as usize]),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let head = commit::write_commit(txn, &c).expect("write commit");
    history::step(txn, head).expect("step");
    head.commit
}

/// A writes element `x = 0` in full, B's `x = 1` is stored only masked, C
/// writes `x = 0` back in full. The element's encoding at C equals A's, but
/// nothing shows it was not changed and changed back, so the element has
/// no blame entry until a visible write (D) gives it one again.
#[test]
fn masked_versions_break_element_evidence() {
    let mut b = MemBackend::new(history::engine_config([63; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(16 << 20)).expect("begin");
    let key = record::element_key("cccccccccccc", 1).expect("key");
    let mut n = 0u8;
    let mut version = |prev: Option<&Record>, x: i64, w: i64| -> Record {
        let values = vec![
            ("w".to_owned(), Value::Int(w)),
            (
                "marks".to_owned(),
                Value::List(vec![Value::Map(vec![
                    ("_k".into(), Value::Str(key.clone())),
                    ("n".into(), Value::Int(x)),
                ])]),
            ),
        ];
        Record::from_values("note", "r", values, prev, &mut || {
            n += 1;
            Ok([n; 16])
        })
        .expect("record")
    };
    let a = version(None, 0, 0);
    let bb = version(Some(&a), 1, 0);
    let c = version(Some(&bb), 0, 0);
    let d = version(Some(&c), 2, 0);
    let e = version(Some(&d), 2, 5);
    let ha = masked_step(&mut *txn, None, 10, &a, false);
    let hb = masked_step(&mut *txn, Some(ha), 20, &bb, true);
    let hc = masked_step(&mut *txn, Some(hb), 30, &c, false);
    let element = Path::Element {
        field: "marks".into(),
        key: key.clone(),
    };
    let seqs = |r: &dyn cretula::storage::BackendRead, upto: u64| -> (Vec<(Path, u64)>, bool) {
        let got = blame::blame_at(r, "note", "r", upto).expect("blame");
        let has = got.iter().any(|x| x.path == element);
        (got.into_iter().map(|x| (x.path, x.seq)).collect(), has)
    };
    // At A the element is A's; at C it has no entry, and the field is C's.
    assert!(seqs(&*txn, 1).1);
    let (at_c, has) = seqs(&*txn, 3);
    assert!(!has, "element blamed across a masked version: {at_c:?}");
    assert!(at_c.contains(&(Path::Field("marks".into()), 3)));
    let hd = masked_step(&mut *txn, Some(hc), 40, &d, false);
    let (at_d, has) = seqs(&*txn, 4);
    assert!(has && at_d.contains(&(element.clone(), 4)), "{at_d:?}");
    // A later visible change elsewhere keeps the element's blame at D.
    masked_step(&mut *txn, Some(hd), 50, &e, false);
    let (at_e, _) = seqs(&*txn, 5);
    assert!(at_e.contains(&(element.clone(), 4)) && at_e.contains(&(Path::Field("w".into()), 5)), "{at_e:?}");
}

#[test]
fn blame_of_an_absent_record_is_empty() {
    let b = MemBackend::new(history::engine_config([62; 16], Hash::ZERO)).expect("backend");
    let snap = b.snapshot().expect("snapshot");
    assert!(blame::blame(&*snap, "note", "nothing").expect("blame").is_empty());
}
