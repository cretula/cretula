// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! differences between versions, against brute force.
//!
//! A random driver makes 10,000 steps of record writes (new records, value
//! changes, removed and added fields, reordered fields, list element edits,
//! deletes, tables that empty and fill again) in a memory store. After every
//! step the table, record, and field differences against the previous
//! version are compared with a full listing of both versions; every 100
//! steps against a random older version too.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit;
use cretula::diff::{self, Change, FieldChange};
use cretula::hashing::{self, StoreNodes, write_nodes};
use cretula::history::{self, Path};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{self, Nonce, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendTxn, ObjKind, SpaceBudget, WriteClass};

type Rows = BTreeMap<String, (Record, Hash)>;
type Tables = BTreeMap<String, Rows>;

struct Driver {
    rng: SplitMix64,
    nonce: u64,
    element: u64,
}

impl Driver {
    fn below(&mut self, n: u64) -> u64 {
        self.rng.next_below(n)
    }

    fn fresh(&mut self) -> Nonce {
        self.nonce += 1;
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        n[15] = 0xd2;
        n
    }

    fn element(&mut self) -> Value {
        self.element += 1;
        let key = record::element_key("0123456789ab", self.element).expect("key");
        let n = self.below(3) as i64;
        Value::Map(vec![("_k".into(), Value::Str(key)), ("n".into(), Value::Int(n))])
    }

    fn new_values(&mut self) -> Vec<(String, Value)> {
        let mut v = vec![
            ("kind".to_owned(), Value::Str(["x", "y"][self.below(2) as usize].into())),
            ("w".to_owned(), Value::Int(self.below(5) as i64)),
        ];
        if self.below(2) == 0 {
            let els = (0..self.below(3)).map(|_| self.element()).collect();
            v.push(("marks".into(), Value::List(els)));
        }
        if self.below(3) == 0 {
            v.push(("note".into(), Value::Str("hello".into())));
        }
        v
    }

    /// A changed copy of `prev`'s values; `None` deletes.
    fn change(&mut self, prev: &Record) -> Option<Vec<(String, Value)>> {
        let mut v: Vec<(String, Value)> = prev.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
        match self.below(10) {
            0 => return None,
            1 | 2 => {
                let w = Value::Int(self.below(5) as i64);
                match v.iter_mut().find(|(n, _)| n == "w") {
                    Some(slot) => slot.1 = w,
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
                if v.len() > 1 {
                    let i = self.below(v.len() as u64) as usize;
                    let j = self.below(v.len() as u64) as usize;
                    v.swap(i, j);
                }
            }
            5 => {
                let text = ["hello", "world"][self.below(2) as usize];
                match v.iter_mut().find(|(n, _)| n == "note") {
                    Some(slot) => slot.1 = Value::Str(text.into()),
                    None => v.push(("note".into(), Value::Str(text.into()))),
                }
            }
            6..=8 => {
                let pos = v.iter().position(|(n, _)| n == "marks");
                let mut els = match pos.map(|i| &v[i].1) {
                    Some(Value::List(e)) => e.clone(),
                    _ => Vec::new(),
                };
                match self.below(4) {
                    0 => els.push(self.element()),
                    1 if !els.is_empty() => {
                        let i = self.below(els.len() as u64) as usize;
                        els.remove(i);
                    }
                    2 if !els.is_empty() => {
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
            _ => {}
        }
        Some(v)
    }
}

/// Table names and id ranges: `c` is small so it empties and fills again.
const TABLES: [(&str, u64); 3] = [("a", 400), ("b", 120), ("c", 4)];

struct World {
    d: Driver,
    tables: Tables,
    roots: BTreeMap<String, Hash>,
    db: Hash,
}

impl World {
    fn step(&mut self, txn: &mut dyn BackendTxn) {
        let mut edits: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
        if self.d.below(100) == 0
            && let Some(rows) = self.tables.remove("c")
        {
            let e = edits.entry("c".to_owned()).or_default();
            for id in rows.into_keys() {
                e.insert(id.into_bytes(), None);
            }
        }
        for _ in 0..self.d.below(3) + 1 {
            let (table, range) = TABLES[self.d.below(3) as usize];
            let id = format!("k{:03}", self.d.below(range));
            let prev = self.tables.get(table).and_then(|t| t.get(&id)).map(|(r, _)| r.clone());
            let values = match &prev {
                None => Some(self.d.new_values()),
                Some(p) => self.d.change(p),
            };
            let rows = self.tables.entry(table.to_owned()).or_default();
            let e = edits.entry(table.to_owned()).or_default();
            match values {
                None => {
                    rows.remove(&id);
                    e.insert(id.into_bytes(), None);
                }
                Some(values) => {
                    let mut fresh: Vec<Nonce> = (0..values.len()).map(|_| self.d.fresh()).collect();
                    let rec = Record::from_values(table, &id, values, prev.as_ref(), &mut || {
                        Ok(fresh.pop().expect("nonce"))
                    })
                    .expect("record");
                    let h = txn.put_object(ObjKind::RECORD, &rec.encode().expect("encode")).expect("put");
                    assert_eq!(h, rec.hash().expect("hash"));
                    rows.insert(id.clone(), (rec, h));
                    e.insert(id.into_bytes(), Some(h));
                }
            }
        }
        for (table, e) in edits {
            let old = self.roots.get(&table).copied().unwrap_or_else(prolly::empty_root);
            let up = prolly::apply(&StoreNodes(&*txn), &old, &e).expect("apply");
            write_nodes(txn, &up.nodes).expect("nodes");
            self.roots.insert(table, up.root);
        }
        self.tables.retain(|_, rows| !rows.is_empty());
        let pairs: Vec<(&str, Hash)> = self.roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        self.db = commit::write_db(txn, &pairs).expect("db");
    }
}

fn change_of(before: Option<Hash>, after: Option<Hash>) -> Option<Change> {
    match (before, after) {
        (None, Some(a)) => Some(Change::Added(a)),
        (Some(b), None) => Some(Change::Removed(b)),
        (Some(b), Some(a)) if a != b => Some(Change::Changed { before: b, after: a }),
        _ => None,
    }
}

/// `(table, id, change)` from listing both versions in full.
fn brute_records(a: &Tables, b: &Tables) -> Vec<(String, String, Change)> {
    let mut keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    for t in [a, b] {
        for (table, rows) in t {
            for id in rows.keys() {
                keys.insert((table, id));
            }
        }
    }
    let get = |t: &Tables, table: &str, id: &str| t.get(table).and_then(|r| r.get(id)).map(|(_, h)| *h);
    keys.into_iter()
        .filter_map(|(table, id)| {
            change_of(get(a, table, id), get(b, table, id)).map(|c| (table.to_owned(), id.to_owned(), c))
        })
        .collect()
}

/// Expected field changes and order flag from record values.
fn brute_fields(old: Option<&Record>, new: Option<&Record>) -> (Vec<FieldChange>, bool) {
    let fields = |r: Option<&Record>| -> BTreeMap<String, record::Field> {
        r.map(|r| r.fields.iter().map(|f| (f.name.clone(), f.clone())).collect()).unwrap_or_default()
    };
    let (of, nf) = (fields(old), fields(new));
    let mut out = Vec::new();
    for name in of.keys().chain(nf.keys()).collect::<BTreeSet<_>>() {
        let (b, a) = (of.get(name), nf.get(name));
        let vc = |f: Option<&record::Field>| f.map(|f| hashing::vcommit_value(&f.nonce, &f.value).expect("vcommit"));
        if vc(b) == vc(a) {
            continue;
        }
        out.push(FieldChange {
            path: Path::Field(name.clone()),
            before: vc(b),
            after: vc(a),
        });
        let elems = |f: Option<&record::Field>| -> BTreeMap<String, (Vec<u8>, Hash)> {
            let mut m = BTreeMap::new();
            if let Some(f) = f
                && let Value::List(items) = &f.value
            {
                for it in items {
                    if let Value::Map(pairs) = it
                        && let Some((_, Value::Str(k))) = pairs.iter().find(|(n, _)| n == "_k")
                    {
                        let bytes = ce::encode(it).expect("ce");
                        let c = history::element_commit(&f.nonce, &bytes);
                        m.insert(k.clone(), (bytes, c));
                    }
                }
            }
            m
        };
        let (oe, ne) = (elems(b), elems(a));
        for key in oe.keys().chain(ne.keys()).collect::<BTreeSet<_>>() {
            let (x, y) = (oe.get(key), ne.get(key));
            if x.map(|v| &v.0) == y.map(|v| &v.0) {
                continue;
            }
            out.push(FieldChange {
                path: Path::Element {
                    field: name.clone(),
                    key: key.clone(),
                },
                before: x.map(|v| v.1),
                after: y.map(|v| v.1),
            });
        }
    }
    let order = match (old, new) {
        (Some(o), Some(n)) => {
            let on: Vec<&str> = o.fields.iter().map(|f| f.name.as_str()).filter(|x| nf.contains_key(*x)).collect();
            let nn: Vec<&str> = n.fields.iter().map(|f| f.name.as_str()).filter(|x| of.contains_key(*x)).collect();
            on != nn
        }
        _ => false,
    };
    (out, order)
}

fn check(txn: &dyn BackendTxn, a: (&Hash, &Tables), b: (&Hash, &Tables), fields: bool) -> usize {
    let got = diff::diff_db(txn, a.0, b.0).expect("diff");
    let want = brute_records(a.1, b.1);
    let got_flat: Vec<(String, String, Change)> =
        got.iter().map(|d| (d.table.clone(), d.id.clone(), d.change)).collect();
    assert_eq!(got_flat, want, "record difference differs from brute force");
    // Tables: the set of tables whose records differ, with presence.
    let da = commit::read_db(txn, a.0).expect("db a");
    let dbb = commit::read_db(txn, b.0).expect("db b");
    let tables: Vec<(String, u8)> = diff::diff_tables(&da, &dbb)
        .into_iter()
        .map(|t| {
            let kind = match t.change {
                Change::Added(_) => 0,
                Change::Removed(_) => 1,
                Change::Changed { .. } => 2,
            };
            (t.table, kind)
        })
        .collect();
    let mut want_tables: Vec<(String, u8)> = Vec::new();
    let names: BTreeSet<&String> = a.1.keys().chain(b.1.keys()).collect();
    for name in names {
        let (x, y) = (a.1.get(name), b.1.get(name));
        let kind = match (x, y) {
            (None, Some(_)) => 0,
            (Some(_), None) => 1,
            (Some(x), Some(y)) if x.iter().map(|(k, v)| (k, v.1)).ne(y.iter().map(|(k, v)| (k, v.1))) => 2,
            _ => continue,
        };
        want_tables.push((name.clone(), kind));
    }
    assert_eq!(tables, want_tables, "table difference differs from brute force");
    if fields {
        for d in &got {
            let rec = |t: &Tables| t.get(&d.table).and_then(|r| r.get(&d.id)).map(|(r, _)| r.clone());
            let (old, new) = (rec(a.1), rec(b.1));
            let fd = diff::diff_fields(txn, d.change.before().as_ref(), d.change.after().as_ref()).expect("fields");
            let (want_changes, want_order) = brute_fields(old.as_ref(), new.as_ref());
            assert_eq!(fd.changes, want_changes, "field difference of {}/{}", d.table, d.id);
            assert_eq!(fd.order_changed, want_order, "order flag of {}/{}", d.table, d.id);
        }
    }
    got.len()
}

#[test]
fn diff_matches_brute_force_10k_steps() {
    let mut b = MemBackend::new(history::engine_config([31; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
    let empty = commit::write_db(&mut *txn, &[]).expect("empty db");
    let mut w = World {
        d: Driver {
            rng: SplitMix64::new(0xe2d),
            nonce: 0,
            element: 0,
        },
        tables: Tables::new(),
        roots: BTreeMap::new(),
        db: empty,
    };
    let mut kept: Vec<(Hash, Tables)> = vec![(empty, Tables::new())];
    let (mut changes, mut table_events, mut reorders) = (0usize, 0usize, 0usize);
    for step in 1..=10_000u32 {
        let (prev_db, prev_tables) = (w.db, w.tables.clone());
        w.step(&mut *txn);
        changes += check(&*txn, (&prev_db, &prev_tables), (&w.db, &w.tables), true);
        if prev_tables.keys().ne(w.tables.keys()) {
            table_events += 1;
        }
        let fd = diff::diff_db(&*txn, &prev_db, &w.db).expect("diff");
        for d in &fd {
            if diff::diff_fields(&*txn, d.change.before().as_ref(), d.change.after().as_ref())
                .expect("fields")
                .order_changed
            {
                reorders += 1;
            }
        }
        // Reversed direction is the mirror image.
        let back = diff::diff_db(&*txn, &w.db, &prev_db).expect("diff back");
        assert_eq!(back.len(), fd.len());
        if step % 100 == 0 {
            let i = w.d.below(kept.len() as u64) as usize;
            let (old_db, old_tables) = &kept[i];
            check(&*txn, (old_db, old_tables), (&w.db, &w.tables), step % 1000 == 0);
            kept.push((w.db, w.tables.clone()));
        }
    }
    assert_eq!(diff::diff_db(&*txn, &w.db, &w.db).expect("same").len(), 0);
    assert!(changes > 10_000, "the driver changed {changes} records");
    assert!(table_events > 20, "tables emptied or appeared {table_events} times");
    assert!(reorders > 50, "field order changed {reorders} times");
}

#[test]
fn diff_db_lists_added_and_removed_records() {
    let mut b = MemBackend::new(history::engine_config([32; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 26)).expect("begin");
    let mk = |txn: &mut dyn BackendTxn, ids: &[&str], w: i64| -> Hash {
        let mut entries = Vec::new();
        for id in ids {
            let mut n = [7u8; 16];
            n[0] = w as u8;
            let rec = Record {
                table: "t".into(),
                id: (*id).into(),
                fields: vec![record::Field {
                    name: "w".into(),
                    nonce: n,
                    value: Value::Int(w),
                }],
            };
            let h = txn.put_object(ObjKind::RECORD, &rec.encode().expect("enc")).expect("put");
            entries.push((id.as_bytes().to_vec(), h));
        }
        let up = prolly::build(&entries).expect("build");
        write_nodes(txn, &up.nodes).expect("nodes");
        commit::write_db(txn, &[("t", up.root)]).expect("db")
    };
    let a = mk(&mut *txn, &["a", "b", "c"], 1);
    let bb = mk(&mut *txn, &["b", "c", "d"], 1);
    let got = diff::diff_db(&*txn, &a, &bb).expect("diff");
    let ids: Vec<(&str, bool, bool)> = got
        .iter()
        .map(|d| (d.id.as_str(), d.change.before().is_some(), d.change.after().is_some()))
        .collect();
    assert_eq!(ids, vec![("a", true, false), ("d", false, true)]);
}
