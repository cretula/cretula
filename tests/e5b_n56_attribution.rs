// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! rows the guard's exclusion predicate removes (a new `_reports`
//! row, a new readable `confirm` claim) are not undeclared changes in
//! replay. They make no synthetic header, open no `Unattributed`, and
//! belong to the commit's session (`guard::excluded`, as `materialize`).

#![cfg(feature = "store")]

mod replay_common;

use cretula::Hash;
use cretula::evidence::{SignedClaim, Subject};
use cretula::guard::{self, ConfirmBody, Entry, Op, OpKind, PolicyRoots, Severity};
use cretula::record::Nonce;
use cretula::replay::{self, Options, PendingKind};
use cretula::storage::{ReadStore};
use cretula::storage::mem::MemBackend;
use cretula::systables::{self, SystemRecord};

use replay_common::*;

type Edit = (String, Option<Vec<u8>>);

fn report_file() -> Edit {
    let r = guard::Report::new(
        Op::plain(OpKind::Work, Entry::Replay),
        Hash([0xAB; 32]),
        "owner",
        "",
        PolicyRoots::default(),
        Hash([0x32; 32]),
        Hash([0x31; 32]),
        Hash([0x33; 32]),
    );
    let body = guard::encode_report(&r).expect("body");
    let stored = systables::Report {
        hash: guard::report_hash(&body),
        body,
    };
    let mut i = 0u32;
    let rec = stored
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce_of(&format!("report/{i}")))
        })
        .expect("report record");
    let scope = systables::id_scope("_reports", &rec.id).expect("scope");
    edit((format!("db/_reports/{scope}/{}.vtx", &rec.id[..12]), file("_reports", &scope, &[rec])))
}

fn confirm_file(session: Hash) -> Edit {
    let body = ConfirmBody {
        expires_ms: None,
        bounds: vec![],
        max_severity: Severity::Low,
        reasons_acked: vec![],
        report_hash_seen: Hash([0x41; 32]),
    };
    let claim = guard::confirm_claim(Subject::Change(Hash([0x42; 32])), "owner", T0 * 1000, session, &body).expect("claim");
    let signed = SignedClaim { claim, sig: None };
    let mut i = 0u32;
    let rec = signed
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce_of(&format!("claim/{i}")))
        })
        .expect("claim record");
    let (scope, bucket) = systables::session_bucket(&session);
    edit((format!("db/_claims/{scope}/{bucket}.vtx"), file("_claims", &scope, &[rec])))
}

/// Two commits: `s0` writes `note/x`, then `s` changes it, with or without
/// a report and a confirmation in the same commit.
fn run(with: bool) -> MemBackend {
    let mut src = Fake::new(20);
    let mut b = MemBackend::new(replay::engine_config([5; 16], Hash::ZERO)).expect("backend");
    let s0 = header("s0", &[("note", "x")], &[]);
    let first = [edit(header_file(&s0)), edit(at("note", "a", &[rec("note", "x", &[("text", "1")])]))];
    let c1 = src.child(None, T0 + 10, &edits(&first));
    let s = header("s", &[("note", "x")], &[]);
    let mut second = vec![edit(header_file(&s)), edit(at("note", "a", &[rec("note", "x", &[("text", "2")])]))];
    if with {
        second.push(report_file());
        second.push(confirm_file(s.id().expect("id")));
    }
    let c2 = src.child(Some(c1.as_slice()), T0 + 20, &edits(&second));
    replay::load_git(&mut b, &mut src, &hex(&c2), &Options::new(1)).expect("load");
    b
}

fn sessions(b: &MemBackend) -> Vec<(String, String)> {
    db_of(&*b.snapshot().expect("snapshot")).into_keys().filter(|(t, _)| t == "_sessions").collect()
}

#[test]
fn a_report_and_a_confirmation_are_not_undeclared_changes() {
    let plain = run(false);
    let with = run(true);
    let s = header("s", &[("note", "x")], &[]).id().expect("id");
    let db = db_of(&*with.snapshot().expect("snapshot"));
    assert!(db.keys().any(|(t, _)| t == "_reports"), "the report is in the root");
    assert!(db.keys().any(|(t, _)| t == "_claims"), "the confirmation is in the root");
    for b in [&plain, &with] {
        let c = head_commit(b);
        assert_eq!(c.session, s);
        assert!(c.attribution.is_none(), "every change belongs to the commit's session");
        let open = replay::open_pending(&*b.snapshot().expect("snapshot")).expect("open");
        assert!(open.iter().all(|p| p.kind != PendingKind::Unattributed), "nothing is unattributed");
    }
    assert_eq!(sessions(&plain), sessions(&with), "no synthetic header");
}
