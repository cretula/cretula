// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! An `undelete` hint of a replayed step holds only for exactly one row of
//! a user table. A hint on a system
//! table, or with several rows, is a hint that does not fit (the step is
//! judged as an ordinary write), never a proof the lowering cannot use.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

mod headers;

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::guard::revert;
use cretula::guard::{self, Committer, Entry, Materialized, Op, OpArgs, OpKind, Snapshot, Version, WriteOp};
use cretula::hashing::write_nodes;
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, Durability, ObjKind, ReadStore, SpaceBudget, WriteClass};

type Key = (String, String);

struct Store {
    b: MemBackend,
    tables: BTreeMap<String, BTreeMap<String, Record>>,
    time: i64,
    head: Option<Hash>,
}

impl Store {
    fn new(work: &[&str]) -> Self {
        let mut s = Store {
            b: MemBackend::new(history::engine_config([5; 16], Hash::ZERO)).expect("backend"),
            tables: BTreeMap::new(),
            time: 1_000,
            head: None,
        };
        for n in work {
            s.tables
                .entry(commit::SESSIONS_TABLE.to_owned())
                .or_default()
                .insert(headers::session_id(n).to_hex(), headers::header_record(n));
        }
        s
    }

    fn commit(&mut self, by: &str, changes: &[(Key, Option<Record>)]) {
        for ((t, id), rec) in changes {
            let rows = self.tables.entry(t.clone()).or_default();
            match rec {
                Some(r) => {
                    rows.insert(id.clone(), r.clone());
                }
                None => {
                    rows.remove(id);
                }
            }
        }
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
        let mut roots = Vec::new();
        for (t, rows) in &self.tables {
            if rows.is_empty() {
                continue;
            }
            let mut entries = Vec::new();
            for (id, r) in rows {
                let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                entries.push((id.clone().into_bytes(), h));
            }
            let up = prolly::build(&entries).expect("build");
            write_nodes(&mut *txn, &up.nodes).expect("nodes");
            roots.push((t.clone(), up.root));
        }
        let pairs: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
        self.time += 10;
        let c = Commit {
            parents: self.head.into_iter().collect(),
            db_root,
            level_roots: Vec::new(),
            time_ms: self.time,
            session: headers::session_id(by),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(&mut *txn, &c).expect("write commit");
        history::step(&mut *txn, head).expect("step");
        let h = txn.head();
        txn.commit(h, Durability::Batch).expect("commit");
        self.head = Some(head.commit);
    }

    fn base(&self) -> Snapshot {
        let mut out = Snapshot::new();
        for (t, rows) in &self.tables {
            for (id, r) in rows {
                out.insert((t.clone(), id.clone()), Version::Full(r.clone()));
            }
        }
        out
    }
}

fn rec(table: &str, id: &str, w: &str, nonce: u8) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: vec![Field { name: "w".to_owned(), nonce: [nonce; 16], value: Value::Str(w.to_owned()) }],
    }
}

fn key(r: &Record) -> Key {
    (r.table.clone(), r.id.clone())
}

fn header_op(by: &str) -> WriteOp {
    let r = headers::header_record(by);
    WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), r.id.clone()), Version::Full(r))
}

/// The step that brings `recs` back, under a new header `Q`.
fn land(st: &Store, recs: &[&Record]) -> Materialized {
    let mut ops = vec![header_op("Q")];
    ops.extend(recs.iter().map(|r| WriteOp::Insert(key(r), Version::Full((*r).clone()))));
    guard::materialize(&st.base(), &ops, Committer::Local(headers::session_id("Q"))).expect("materialize")
}

fn undelete(rows: &[&Record]) -> Op {
    Op {
        kind: OpKind::Work,
        params: Vec::new(),
        entry: Entry::Undelete,
        args: OpArgs::Undelete(rows.iter().map(|r| (r.table.clone(), r.id.clone(), r.hash().expect("hash"))).collect()),
    }
}

/// A user record and a system record, each written and then deleted.
fn deleted_pair() -> (Store, Record, Record, Record) {
    // `Q`'s header is new in the step that brings the records back.
    let mut st = Store::new(&["init", "S"]);
    let a = rec("note", "a", "1", 1);
    let b = rec("note", "b", "2", 2);
    let sys = rec("_custom", "k", "3", 3);
    st.commit("init", &[(key(&a), Some(a.clone())), (key(&b), Some(b.clone())), (key(&sys), Some(sys.clone()))]);
    st.commit("S", &[(key(&a), None), (key(&b), None), (key(&sys), None)]);
    (st, a, b, sys)
}

#[test]
fn one_user_row_is_proven_the_control() {
    let (st, a, _, _) = deleted_pair();
    let snap = st.b.snapshot().expect("snapshot");
    let p = revert::replay_demotion(&*snap, &land(&st, &[&a]), &[], Some(&undelete(&[&a])), &BTreeSet::new()).expect("demotion");
    assert!(p.proven(), "{:?}", p.reasons);
}

/// `select_undelete` refuses a system table, so the lowering could not use
/// a proof of one; the hint does not fit.
#[test]
fn a_system_table_hint_does_not_fit() {
    let (st, _, _, sys) = deleted_pair();
    let snap = st.b.snapshot().expect("snapshot");
    assert!(history::history(&*snap, "_custom", "k").expect("history").last().is_some_and(|v| v.version.is_none()), "deleted");
    let p = revert::replay_demotion(&*snap, &land(&st, &[&sys]), &[], Some(&undelete(&[&sys])), &BTreeSet::new()).expect("no error");
    assert_eq!(p.codes(), vec!["hint-mismatch"]);
}

/// Two rows fit the step, but the lowering derives a base for one row only:
/// the hint does not fit, never a proof with no reason and no base.
#[test]
fn a_hint_with_two_rows_does_not_fit() {
    let (st, a, b, _) = deleted_pair();
    let snap = st.b.snapshot().expect("snapshot");
    let p = revert::replay_demotion(&*snap, &land(&st, &[&a, &b]), &[], Some(&undelete(&[&a, &b])), &BTreeSet::new()).expect("no error");
    assert_eq!(p.codes(), vec!["hint-mismatch"]);
    let none = revert::replay_demotion(&*snap, &land(&st, &[]), &[], Some(&undelete(&[])), &BTreeSet::new()).expect("no error");
    assert_eq!(none.codes(), vec!["hint-mismatch"]);
}
