// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! queries take `PurgeHeld` visibility from the real replay state, and
//! callers cannot loosen it; only the owner interface can.

#![cfg(feature = "store")]

mod replay_common;

use cretula::Hash;
use cretula::ce::Value;
use cretula::hash::sha256::sha256;
use cretula::query::FixedSpecs;
use cretula::query::exec::{self, Answer, Context, NoHolds, NoProviders, ReplayHolds};
use cretula::record::{Field, Record};
use cretula::replay::{self, HoldAll, Options};
use cretula::storage::{ReadStore};
use cretula::storage::mem::MemBackend;

use replay_common::*;

fn purge_record(id: &str, target: &Hash) -> Record {
    Record {
        table: "purge".into(),
        id: id.into(),
        fields: vec![Field {
            name: "target".into(),
            nonce: [5; 16],
            value: Value::Bytes(target.0.to_vec()),
        }],
    }
}

fn recognize(r: &Record) -> Option<Vec<Hash>> {
    if r.table != "purge" {
        return None;
    }
    match r.field("target") {
        Some(Value::Bytes(b)) => Some(vec![Hash(b.as_slice().try_into().ok()?)]),
        _ => None,
    }
}

fn count(a: Answer) -> (u64, bool) {
    match a {
        Answer::Count(c) => (c.count, c.has_hidden),
        other => panic!("{other:?}"),
    }
}

#[test]
fn purge_held_versions_are_hidden_from_queries() {
    let secret = rec("note", "n1", &[("body", "secret")]);
    let open = rec("note", "n2", &[("body", "open")]);
    let v = secret.hash().expect("hash");
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(file("note", "a", &[secret.clone(), open])))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/purge.vtx", Some(file("purge", "_", &[purge_record("p1", &v)])))]);
    let mut b = MemBackend::new(replay::engine_config([9; 16], Hash::ZERO)).expect("backend");
    let opts = Options {
        purge: Some(&recognize),
        decide: &HoldAll,
        policy: Hash(sha256(b"test/hold")),
        ..Options::new(1)
    };
    replay::load_git(&mut b, &mut src, &hex(&c2), &opts).expect("load");
    {
        let s = b.snapshot().expect("snapshot");
        assert_eq!(replay::held_versions(&*s).expect("held"), [v].into_iter().collect());
    }
    let specs = FixedSpecs::default();
    let ctx = Context {
        specs: &specs,
        providers: &NoProviders,
    };
    assert_eq!(count(exec::query(&b, "note", "count", &ctx).expect("count")), (1, true));
    match exec::query(&b, "note", "body = secret or body = open", &ctx).expect("rows") {
        Answer::Rows(p) => assert_eq!(p.rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["n2"]),
        other => panic!("{other:?}"),
    }
    match exec::query(&b, "note", "not body = open", &ctx).expect("rows") {
        Answer::Rows(p) => assert!(p.rows.is_empty(), "the held row is not in the complement"),
        other => panic!("{other:?}"),
    }
    let s = b.snapshot().expect("snapshot");
    let head = exec::head_snapshot(&*s);
    let shown = exec::read_one(&*s, &head, "note", "n1").expect("read").expect("present");
    assert!(shown.held, "a direct read marks the held version");
    // Only the owner interface may look past the hold, and it says so.
    let owner = exec::owner::run(&*s, "note", "count", &ctx, &NoHolds).expect("owner");
    assert_eq!((count(owner.answer), owner.hidden_rows), ((2, false), 0));
    let owner = exec::owner::run(&*s, "note", "count", &ctx, &ReplayHolds).expect("owner");
    assert_eq!((count(owner.answer), owner.hidden_rows), ((1, true), 1));
}
