// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Level grading oracle harness. Hand-checked goldens and the fixed-seed corpus both go through
//! [`GradeEngine`]. Nothing here calls the engine's rule or evidence code.

#![forbid(unsafe_code)]

#[path = "v01/mod.rs"]
mod v01;

use std::time::Instant;

use v01::{
    Actor, Batch, Body, Bound, Claim, ClaimNeed, Cmp, Cond, Field, GradeBook, GradeEngine, Hid,
    Item, Level, OpenNeed, Oracle, PerNeed, Pin, Policy, PolicySlot, Reason, Record, ReleaseKey,
    Revert, RevokeKind, RowKind, SEED_10K, SEED_200, Scope, Seal, Seg, Session, Sig, Snapshot,
    Subject, Target, Truth, UpRow, UpState, Val, check_sample, generate, hid, row_digest,
    self_check,
};

fn grade(snap: &Snapshot) -> GradeBook {
    let mut engine: Box<dyn GradeEngine> = Box::new(Oracle);
    engine.grade_all(snap)
}

fn base() -> Snapshot {
    let mut snap = Snapshot::empty();
    snap.actors.push(Actor {
        name: "ann".into(),
        family: "fam".into(),
        role: "reviewer".into(),
        keys: vec![1],
        revoked_keys: vec![2],
    });
    snap.actors.push(Actor {
        name: "bob".into(),
        family: "other".into(),
        role: "author".into(),
        keys: vec![3],
        revoked_keys: Vec::new(),
    });
    snap.anchor.owners = vec![9];
    snap.anchor.release = vec![
        ReleaseKey {
            id: 7,
            revoked: false,
            cut: None,
            kind: RevokeKind::Retired,
        },
        ReleaseKey {
            id: 8,
            revoked: true,
            cut: Some((2, hid(801))),
            kind: RevokeKind::Retired,
        },
    ];
    snap.records.push(item());
    snap
}

fn item() -> Record {
    Record {
        table: "item".into(),
        id: "r".into(),
        hash: hid(10),
        readable: true,
        fields: vec![("flag".into(), Field::Value(Val::Bool(true)))],
        refs: Vec::new(),
        refs_unreadable: Vec::new(),
        pins: Vec::new(),
        pins_unreadable: false,
    }
}

fn ready(mut snap: Snapshot, cond: Cond) -> Snapshot {
    snap.policy = PolicySlot::Ready(one_level(cond));
    snap
}

fn one_level(cond: Cond) -> Policy {
    Policy {
        version: 1,
        levels: vec![
            Level {
                id: 0,
                name: "d0".into(),
                require: None,
            },
            Level {
                id: 1,
                name: "d1".into(),
                require: Some(cond),
            },
        ],
        flags: Vec::new(),
        consts: Vec::new(),
    }
}

fn path(name: &str, each: bool) -> Vec<Seg> {
    vec![Seg {
        name: name.into(),
        each,
    }]
}

fn eq_field(name: &str, val: Val) -> Cond {
    Cond::Field {
        path: path(name, false),
        cmp: Cmp::Eq(val),
    }
}

fn put(snap: &mut Snapshot, name: &str, field: Field) {
    snap.records[0].fields.push((name.into(), field));
}

fn claim(id: u64, kind: &str, actor: &str, sig: Sig) -> Claim {
    Claim {
        id: hid(id),
        kind: kind.into(),
        subject: Subject::Version {
            table: "item".into(),
            id: "r".into(),
            hash: hid(10),
        },
        actor: actor.into(),
        valid_ms: 10 + id as i64,
        first_seen_ms: 10 + id as i64,
        body: Body::Fields(vec![("result".into(), Val::Str("pass".into()))]),
        session: hid(900 + id),
        supersedes: None,
        sig,
        readable: true,
        kind_hidden: false,
        record_hash: hid(id),
        spec: None,
        canonical: true,
    }
}

fn audit_need(family_not: bool, count_ge: u32, families: Option<u32>, ban: Option<&str>) -> Cond {
    Cond::Claim(Box::new(ClaimNeed {
        kind: "audit".into(),
        bound: Bound::Content,
        eq: vec![("result".into(), Val::Str("pass".into()))],
        spec_eq: None,
        family_not_writer: family_not,
        not_in_batch_with: ban.map(str::to_string),
        count_ge,
        distinct_families: families,
    }))
}

fn cover(snap: &mut Snapshot, claim_id: u64, actor: &str, key: u32) {
    let root = hid(50_000 + claim_id);
    snap.batches.push(Batch {
        root,
        actor: actor.into(),
        claims: vec![hid(claim_id)],
        sessions: Vec::new(),
        items: Vec::new(),
    });
    snap.seals.push(Seal {
        id: hid(60_000 + claim_id),
        scope: Scope::Batch,
        root,
        actor: actor.into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key },
        on_chain: false,
    });
}

fn carry_of(snap: &mut Snapshot, claim_id: u64, extra: Vec<Item>) {
    let root = hid(70_000 + claim_id);
    let mut items = vec![Item {
        table: "_claims".into(),
        row: hid(claim_id),
        hash: hid(claim_id),
    }];
    items.extend(extra);
    snap.batches.push(Batch {
        root,
        actor: "owner".into(),
        claims: Vec::new(),
        sessions: Vec::new(),
        items,
    });
    snap.seals.push(Seal {
        id: hid(80_000 + claim_id),
        scope: Scope::Carry,
        root,
        actor: "owner".into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 9 },
        on_chain: false,
    });
}

fn retract(id: u64, target: u64, actor: &str, key: u32) -> Claim {
    let mut row = claim(id, "retract", actor, Sig::Ok { key });
    row.subject = Subject::Claim(hid(target));
    row.supersedes = Some(hid(target));
    row.body = Body::Fields(vec![("reason".into(), Val::Str("wrong".into()))]);
    row
}

fn confirm(id: u64, expires: Option<i64>) -> Claim {
    let mut row = claim(id, "confirm", "ann", Sig::Ok { key: 1 });
    let mut fields = Vec::new();
    if let Some(ms) = expires {
        fields.push(("expires_ms".into(), Val::Int(ms)));
    }
    fields.push(("result".into(), Val::Str("pass".into())));
    row.body = Body::Fields(fields);
    row
}

fn purge(id: u64) -> Claim {
    let mut row = claim(id, "purge", "owner", Sig::Ok { key: 9 });
    row.subject = Subject::Change(hid(id));
    row.body = Body::Purge {
        reason: "privacy".into(),
        targets: vec![Target {
            table: "item".into(),
            id: "r".into(),
            hash: hid(10),
        }],
    };
    row
}

fn expect_level(book: &GradeBook, level: u8, stop: Option<(Truth, &str)>) {
    assert_eq!(book.fault, None);
    assert!(book.graded);
    match &book.rows[0].kind {
        RowKind::Level {
            level: got,
            name,
            stop: got_stop,
        } => {
            assert_eq!(*got, level);
            assert_eq!(name, if level == 0 { "d0" } else { "d1" });
            match (got_stop, stop) {
                (None, None) => {}
                (Some(got_stop), Some((truth, code))) => {
                    assert_eq!(got_stop.at, 1);
                    assert_eq!(got_stop.truth, truth);
                    assert_eq!(got_stop.code, code);
                }
                _ => panic!("stop mismatch"),
            }
        }
        RowKind::Unreadable => panic!("unreadable"),
    }
}

fn expect_claim(book: &GradeBook, id: u64, reason: Option<Reason>) {
    let grade = book.claims.iter().find(|row| row.id == hid(id)).unwrap();
    assert_eq!(grade.reason, reason);
    assert_eq!(grade.counts, reason.is_none());
}

fn graded(cond: Cond, claims: Vec<Claim>) -> GradeBook {
    let mut snap = ready(base(), cond);
    snap.claims = claims;
    grade(&snap)
}

#[test]
fn golden_no_policy() {
    let book = grade(&base());
    assert_eq!(book.fault, None);
    assert!(!book.graded);
    assert!(book.rows.is_empty());
    assert!(book.chain_ok);
}

#[test]
fn golden_empty_connectives() {
    let pass = graded(Cond::All(Vec::new()), Vec::new());
    expect_level(&pass, 1, None);
    let fail = graded(Cond::Any(Vec::new()), Vec::new());
    expect_level(&fail, 0, Some((Truth::Fail, "fail")));
}

#[test]
fn golden_fields() {
    let pass = graded(eq_field("flag", Val::Bool(true)), Vec::new());
    expect_level(&pass, 1, None);
    let missing = graded(eq_field("missing", Val::Bool(true)), Vec::new());
    expect_level(&missing, 0, Some((Truth::Fail, "fail")));
    let none = graded(
        Cond::NoField {
            path: path("missing", false),
            eq: Val::Null,
        },
        Vec::new(),
    );
    expect_level(&none, 1, None);
    let mut snap = ready(
        base(),
        Cond::NoField {
            path: path("x", false),
            eq: Val::Null,
        },
    );
    put(&mut snap, "x", Field::Value(Val::Null));
    expect_level(&grade(&snap), 0, Some((Truth::Fail, "mismatch")));
    let mut typed = ready(base(), eq_field("n", Val::Str("1".into())));
    put(&mut typed, "n", Field::Value(Val::Int(1)));
    expect_level(&grade(&typed), 0, Some((Truth::Fail, "mismatch")));
}

#[test]
fn golden_negation_and_absorb() {
    let flipped = graded(
        Cond::Not(Box::new(eq_field("missing", Val::Bool(true)))),
        Vec::new(),
    );
    expect_level(&flipped, 1, None);
    let mut held = ready(
        base(),
        Cond::Not(Box::new(eq_field("held", Val::Bool(true)))),
    );
    put(&mut held, "held", Field::Unreadable);
    expect_level(&grade(&held), 0, Some((Truth::Unknown, "unknown")));
    let both = Cond::All(vec![
        eq_field("flag", Val::Bool(true)),
        eq_field("missing", Val::Bool(true)),
    ]);
    expect_level(&graded(both, Vec::new()), 0, Some((Truth::Fail, "fail")));
    let mut mixed = ready(
        base(),
        Cond::All(vec![
            eq_field("missing", Val::Bool(true)),
            eq_field("held", Val::Bool(true)),
        ]),
    );
    put(&mut mixed, "held", Field::Unreadable);
    expect_level(&grade(&mixed), 0, Some((Truth::Fail, "fail")));
    let mut limited = ready(
        base(),
        Cond::All(vec![eq_field("held", Val::Bool(true)), bag_cond()]),
    );
    put(&mut limited, "held", Field::Unreadable);
    put(&mut limited, "bag", Field::Value(bag_val()));
    expect_level(&grade(&limited), 0, Some((Truth::Limit, "limit")));
    let either = Cond::Any(vec![
        eq_field("missing", Val::Bool(true)),
        eq_field("flag", Val::Bool(true)),
    ]);
    expect_level(&graded(either, Vec::new()), 1, None);
    let mut absorb = ready(
        base(),
        Cond::Any(vec![eq_field("flag", Val::Bool(true)), bag_cond()]),
    );
    put(&mut absorb, "bag", Field::Value(bag_val()));
    expect_level(&grade(&absorb), 1, None);
}

#[test]
fn golden_implies_and_limit_not() {
    let pass = Cond::Implies(
        Box::new(eq_field("missing", Val::Bool(true))),
        Box::new(eq_field("also", Val::Bool(true))),
    );
    expect_level(&graded(pass, Vec::new()), 1, None);
    let fail = Cond::Implies(
        Box::new(eq_field("flag", Val::Bool(true))),
        Box::new(eq_field("missing", Val::Bool(true))),
    );
    expect_level(&graded(fail, Vec::new()), 0, Some((Truth::Fail, "fail")));
    let mut unknown = ready(
        base(),
        Cond::Implies(
            Box::new(eq_field("held", Val::Bool(true))),
            Box::new(eq_field("missing", Val::Bool(true))),
        ),
    );
    put(&mut unknown, "held", Field::Unreadable);
    expect_level(&grade(&unknown), 0, Some((Truth::Unknown, "unknown")));
    let mut snap = ready(base(), Cond::Not(Box::new(bag_cond())));
    put(&mut snap, "bag", Field::Value(bag_val()));
    expect_level(&grade(&snap), 0, Some((Truth::Limit, "limit")));
}

fn bag_cond() -> Cond {
    Cond::Field {
        path: path("bag", true),
        cmp: Cmp::Eq(Val::Int(0)),
    }
}

fn bag_val() -> Val {
    Val::List((0..4097i64).map(Val::Int).collect())
}

#[test]
fn golden_single_sig_and_batch() {
    let ok = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 })],
    );
    expect_level(&ok, 1, None);
    expect_claim(&ok, 1, None);
    let bare = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::None)],
    );
    expect_level(&bare, 0, Some((Truth::Fail, "absent")));
    expect_claim(&bare, 1, Some(Reason::Unsigned));
    let mut saved = ready(base(), audit_need(false, 1, None, None));
    saved.claims.push(claim(1, "audit", "ann", Sig::None));
    cover(&mut saved, 1, "ann", 1);
    let saved = grade(&saved);
    expect_level(&saved, 1, None);
    expect_claim(&saved, 1, None);
    let mut other = ready(base(), audit_need(false, 1, None, None));
    other.claims.push(claim(1, "audit", "ann", Sig::None));
    cover(&mut other, 1, "bob", 3);
    let other = grade(&other);
    expect_claim(&other, 1, Some(Reason::Unsigned));
    expect_level(&other, 0, Some((Truth::Fail, "absent")));
}

#[test]
fn golden_revoked_bad_and_owner() {
    let revoked = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 2 })],
    );
    expect_claim(&revoked, 1, Some(Reason::KeyRevoked));
    expect_level(&revoked, 0, Some((Truth::Fail, "absent")));
    let mut batched = ready(base(), audit_need(false, 1, None, None));
    batched
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 2 }));
    cover(&mut batched, 1, "ann", 1);
    let batched = grade(&batched);
    expect_claim(&batched, 1, None);
    expect_level(&batched, 1, None);
    let mut carried = ready(base(), audit_need(false, 1, None, None));
    carried
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 2 }));
    carry_of(&mut carried, 1, Vec::new());
    let carried = grade(&carried);
    expect_claim(&carried, 1, None);
    expect_level(&carried, 1, None);
    let mut dead = ready(base(), audit_need(false, 1, None, None));
    dead.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 2 }));
    dead.claims.push(purge(3));
    carry_of(
        &mut dead,
        1,
        vec![Item {
            table: "_claims".into(),
            row: hid(3),
            hash: hid(3),
        }],
    );
    let dead = grade(&dead);
    expect_claim(&dead, 1, Some(Reason::KeyRevoked));
    expect_level(&dead, 0, Some((Truth::Fail, "absent")));
    let mut unsigned = ready(base(), audit_need(false, 1, None, None));
    unsigned.claims.push(claim(1, "audit", "ann", Sig::None));
    carry_of(&mut unsigned, 1, Vec::new());
    expect_claim(&grade(&unsigned), 1, Some(Reason::Unsigned));
    let mut bad = ready(base(), audit_need(false, 1, None, None));
    bad.claims
        .push(claim(1, "audit", "ann", Sig::Bad { key: 1 }));
    cover(&mut bad, 1, "ann", 1);
    expect_claim(&grade(&bad), 1, Some(Reason::BadSignature));
    let mut owner = ready(base(), audit_need(false, 1, None, None));
    owner.claims.push(claim(1, "audit", "owner", Sig::None));
    cover(&mut owner, 1, "owner", 9);
    expect_claim(&grade(&owner), 1, Some(Reason::Unsigned));
}

#[test]
fn golden_shape_and_keys() {
    let mut snap = ready(base(), audit_need(false, 1, None, None));
    snap.claims.push(claim(1, "audit", "ann", Sig::None));
    cover(&mut snap, 1, "ann", 1);
    snap.seals.last_mut().unwrap().bad_scope = true;
    expect_claim(&grade(&snap), 1, Some(Reason::Unsigned));
    let auto = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "automation", Sig::Ok { key: 1 })],
    );
    expect_claim(&auto, 1, Some(Reason::Malformed));
    let unknown = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "zoe", Sig::Ok { key: 1 })],
    );
    expect_claim(&unknown, 1, Some(Reason::UnknownActor));
    let foreign = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 99 })],
    );
    expect_claim(&foreign, 1, Some(Reason::BadSignature));
    let mut dup = ready(base(), audit_need(false, 1, None, None));
    dup.actors[1].keys = vec![1];
    dup.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    expect_claim(&grade(&dup), 1, Some(Reason::BadSignature));
    let mut odd = ready(base(), audit_need(false, 1, None, None));
    let mut row = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    row.canonical = false;
    odd.claims.push(row);
    expect_claim(&grade(&odd), 1, Some(Reason::Malformed));
    let mut gone = ready(base(), audit_need(false, 1, None, None));
    let row = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    gone.reverts.push(Revert {
        session: row.session,
    });
    gone.claims.push(row);
    let gone = grade(&gone);
    expect_claim(&gone, 1, Some(Reason::SessionReverted));
    expect_level(&gone, 0, Some((Truth::Fail, "absent")));
}

#[test]
fn golden_retract_purge_confirm() {
    let pulled = graded(
        audit_need(false, 1, None, None),
        vec![
            claim(1, "audit", "ann", Sig::Ok { key: 1 }),
            retract(2, 1, "ann", 1),
        ],
    );
    expect_claim(&pulled, 1, Some(Reason::Retracted));
    expect_claim(&pulled, 2, None);
    expect_level(&pulled, 0, Some((Truth::Fail, "absent")));
    let stranger = graded(
        audit_need(false, 1, None, None),
        vec![
            claim(1, "audit", "ann", Sig::Ok { key: 1 }),
            retract(2, 1, "bob", 3),
        ],
    );
    expect_claim(&stranger, 2, Some(Reason::Malformed));
    expect_level(&stranger, 1, None);
    let mut late = ready(base(), audit_need(false, 1, None, None));
    let dead = retract(2, 1, "ann", 1);
    late.reverts.push(Revert {
        session: dead.session,
    });
    late.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    late.claims.push(dead);
    let late = grade(&late);
    expect_claim(&late, 2, Some(Reason::SessionReverted));
    expect_level(&late, 1, None);
    let owner_pull = vec![purge(3), retract(4, 3, "owner", 9)];
    let owner_pull = graded(Cond::All(Vec::new()), owner_pull);
    expect_claim(&owner_pull, 3, Some(Reason::Retracted));
    let kept = graded(
        Cond::All(Vec::new()),
        vec![purge(3), retract(4, 3, "bob", 3)],
    );
    expect_claim(&kept, 4, Some(Reason::Malformed));
    expect_claim(&kept, 3, None);
    let fresh = graded(confirm_need(), vec![confirm(1, None)]);
    expect_claim(&fresh, 1, None);
    expect_level(&fresh, 1, None);
    let live = graded(confirm_need(), vec![confirm(1, Some(1_001))]);
    expect_level(&live, 1, None);
    let stale = graded(confirm_need(), vec![confirm(1, Some(1_000))]);
    expect_claim(&stale, 1, Some(Reason::ConfirmationExpired));
    expect_level(&stale, 0, Some((Truth::Fail, "absent")));
    let beaten = graded(
        confirm_need(),
        vec![confirm(1, Some(1_000)), retract(2, 1, "ann", 1)],
    );
    expect_claim(&beaten, 1, Some(Reason::Retracted));
}

fn confirm_need() -> Cond {
    Cond::Claim(Box::new(ClaimNeed {
        kind: "confirm".into(),
        bound: Bound::Content,
        eq: vec![("result".into(), Val::Str("pass".into()))],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    }))
}

#[test]
fn golden_mask_notclaim_and_correction() {
    let mut hidden = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    hidden.readable = false;
    let hidden = graded(audit_need(false, 1, None, None), vec![hidden]);
    expect_claim(&hidden, 1, None);
    expect_level(&hidden, 0, Some((Truth::Unknown, "unknown")));
    let mut kind = claim(1, "note", "ann", Sig::Ok { key: 1 });
    kind.kind_hidden = true;
    let kind = graded(audit_need(false, 1, None, None), vec![kind]);
    expect_level(&kind, 0, Some((Truth::Unknown, "unknown")));
    let clear = graded(
        Cond::NotClaim {
            kind: "audit".into(),
        },
        Vec::new(),
    );
    expect_level(&clear, 1, None);
    let found = graded(
        Cond::NotClaim {
            kind: "audit".into(),
        },
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 })],
    );
    expect_level(&found, 0, Some((Truth::Fail, "fail")));
    let mut masked = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    masked.readable = false;
    let masked = graded(
        Cond::NotClaim {
            kind: "audit".into(),
        },
        vec![masked],
    );
    expect_level(&masked, 0, Some((Truth::Unknown, "unread")));
    let mut newer = claim(2, "audit", "ann", Sig::Ok { key: 1 });
    newer.supersedes = Some(hid(1));
    let replaced = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 }), newer],
    );
    expect_claim(&replaced, 1, Some(Reason::Superseded));
    expect_level(&replaced, 1, None);
    let mut failed = claim(2, "audit", "ann", Sig::Ok { key: 1 });
    failed.supersedes = Some(hid(1));
    failed.body = Body::Fields(vec![("result".into(), Val::Str("fail".into()))]);
    let failed = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 }), failed],
    );
    expect_claim(&failed, 1, Some(Reason::Superseded));
    expect_level(&failed, 0, Some((Truth::Fail, "absent")));
    let mut row = ready(base(), Cond::All(Vec::new()));
    row.records[0].readable = false;
    let row = grade(&row);
    assert!(matches!(row.rows[0].kind, RowKind::Unreadable));
    assert!(row.rows[0].flags.is_empty());
}

#[test]
fn golden_spec() {
    let need = ClaimNeed {
        kind: "audit".into(),
        bound: Bound::Content,
        eq: vec![("result".into(), Val::Str("pass".into()))],
        spec_eq: Some("spec1".into()),
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    };
    let mut snap = ready(base(), Cond::Claim(Box::new(need)));
    if let PolicySlot::Ready(policy) = &mut snap.policy {
        policy.consts.push(("spec1".into(), vec![1, 2]));
    }
    let mut row = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    row.spec = Some(vec![1, 2]);
    snap.claims.push(row);
    expect_level(&grade(&snap), 1, None);
    snap.claims[0].spec = Some(vec![9]);
    expect_level(&grade(&snap), 0, Some((Truth::Fail, "absent")));
}

#[test]
fn golden_perref() {
    let empty = graded(per_need(), Vec::new());
    expect_level(&empty, 1, None);
    let mut older = ready(base(), per_need());
    older.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    older.claims.push(on_key(1, 10, "pass"));
    older.claims.push(on_key(2, 20, "fail"));
    expect_level(&grade(&older), 0, Some((Truth::Fail, "mismatch")));
    let mut tied = ready(base(), per_need());
    tied.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    tied.claims.push(on_key(1, 10, "pass"));
    tied.claims.push(on_key(2, 10, "fail"));
    expect_level(&grade(&tied), 0, Some((Truth::Fail, "mismatch")));
    let mut newer = ready(base(), per_need());
    newer.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    newer.claims.push(on_key(1, 10, "fail"));
    newer.claims.push(on_key(2, 20, "pass"));
    expect_level(&grade(&newer), 1, None);
}

fn per_need() -> Cond {
    Cond::PerRef(Box::new(PerNeed {
        ns: "source".into(),
        kind: "audit".into(),
        result: Val::Str("pass".into()),
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
    }))
}

fn on_key(id: u64, ms: i64, result: &str) -> Claim {
    let mut row = claim(id, "audit", "ann", Sig::Ok { key: 1 });
    row.valid_ms = ms;
    row.subject = Subject::Key {
        ns: "source".into(),
        key: "k".into(),
    };
    row.body = Body::Fields(vec![("result".into(), Val::Str(result.into()))]);
    row
}

#[test]
fn golden_open_and_upstream() {
    let open = graded(open_need(), vec![finding(1)]);
    expect_level(&open, 0, Some((Truth::Fail, "fail")));
    let shut = graded(open_need(), vec![finding(1), close_of(2, 1, "ann", 1)]);
    expect_level(&shut, 1, None);
    let wrong = graded(open_need(), vec![finding(1), close_of(2, 1, "bob", 3)]);
    expect_level(&wrong, 0, Some((Truth::Fail, "fail")));
    let mut stale = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut stale.policy {
        policy.flags.push(("pin".into(), Cond::Upstream));
    }
    stale.records[0].pins.push(Pin {
        table: "up".into(),
        id: "u".into(),
        hash: hid(1),
    });
    stale.upstream.push(UpRow {
        table: "up".into(),
        id: "u".into(),
        state: UpState::Hash(hid(2)),
    });
    let stale = grade(&stale);
    expect_level(&stale, 1, None);
    assert_eq!(stale.rows[0].flags[0].code, "stale");
    assert_eq!(stale.rows[0].flags[0].truth, Truth::Pass);
    let mut same = ready(base(), Cond::Upstream);
    same.records[0].pins.push(Pin {
        table: "up".into(),
        id: "u".into(),
        hash: hid(1),
    });
    same.upstream.push(UpRow {
        table: "up".into(),
        id: "u".into(),
        state: UpState::Hash(hid(1)),
    });
    expect_level(&grade(&same), 0, Some((Truth::Fail, "fail")));
    expect_level(
        &graded(Cond::Upstream, Vec::new()),
        0,
        Some((Truth::Fail, "fail")),
    );
    let mut unread = ready(base(), Cond::Upstream);
    unread.records[0].pins_unreadable = true;
    expect_level(&grade(&unread), 0, Some((Truth::Unknown, "unread")));
}

fn open_need() -> Cond {
    Cond::NoOpen(Box::new(OpenNeed {
        open: "finding".into(),
        close: "close".into(),
        close_roles: vec!["reviewer".into()],
        severity_in: vec![Val::Str("high".into())],
    }))
}

fn finding(id: u64) -> Claim {
    let mut row = claim(id, "finding", "bob", Sig::Ok { key: 3 });
    row.body = Body::Fields(vec![("severity".into(), Val::Str("high".into()))]);
    row
}

fn close_of(id: u64, target: u64, actor: &str, key: u32) -> Claim {
    let mut row = claim(id, "close", actor, Sig::Ok { key });
    row.subject = Subject::Claim(hid(target));
    row.body = Body::Fields(Vec::new());
    row
}

#[test]
fn golden_writers_batches_and_flags() {
    let mut inside = ready(base(), audit_need(true, 1, None, None));
    touch(&mut inside, hid(42), "ann");
    inside
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    expect_level(&grade(&inside), 0, Some((Truth::Fail, "absent")));
    let mut outside = ready(base(), audit_need(true, 1, None, None));
    touch(&mut outside, hid(42), "ann");
    outside
        .claims
        .push(claim(1, "audit", "bob", Sig::Ok { key: 3 }));
    expect_level(&grade(&outside), 1, None);
    let mut lost = ready(base(), audit_need(true, 1, None, None));
    touch(&mut lost, hid(42), "unattributed");
    lost.claims
        .push(claim(1, "audit", "bob", Sig::Ok { key: 3 }));
    expect_level(&grade(&lost), 0, Some((Truth::Unknown, "unknown")));
    let one = graded(
        audit_need(false, 2, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 })],
    );
    expect_level(&one, 0, Some((Truth::Fail, "fail")));
    let two = graded(
        audit_need(false, 2, None, None),
        vec![
            claim(1, "audit", "ann", Sig::Ok { key: 1 }),
            claim(2, "audit", "bob", Sig::Ok { key: 3 }),
        ],
    );
    expect_level(&two, 1, None);
    let thin = graded(
        audit_need(false, 1, Some(2), None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 })],
    );
    expect_level(&thin, 0, Some((Truth::Fail, "fail")));
    let wide = graded(
        audit_need(false, 1, Some(2), None),
        vec![
            claim(1, "audit", "ann", Sig::Ok { key: 1 }),
            claim(2, "audit", "bob", Sig::Ok { key: 3 }),
        ],
    );
    expect_level(&wide, 1, None);
    let mut banned = ready(base(), audit_need(false, 1, None, Some("ban")));
    banned
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    cover(&mut banned, 1, "ann", 1);
    let mut ban = claim(2, "ban", "ann", Sig::Ok { key: 1 });
    ban.subject = Subject::Batch(hid(50_001));
    ban.body = Body::Fields(Vec::new());
    banned.claims.push(ban);
    expect_level(&grade(&banned), 0, Some((Truth::Fail, "absent")));
    let mut quiet = ready(base(), audit_need(false, 1, None, Some("ban")));
    quiet
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    cover(&mut quiet, 1, "ann", 1);
    let mut ban = claim(2, "ban", "ann", Sig::Ok { key: 1 });
    ban.subject = Subject::Batch(hid(50_001));
    ban.body = Body::Fields(Vec::new());
    ban.readable = false;
    quiet.claims.push(ban);
    expect_level(&grade(&quiet), 0, Some((Truth::Unknown, "unread")));
    let mut snap = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut snap.policy {
        policy
            .flags
            .push(("hot".into(), eq_field("missing", Val::Bool(true))));
    }
    let snap = grade(&snap);
    expect_level(&snap, 1, None);
    assert_eq!(snap.rows[0].flags[0].name, "hot");
    assert_eq!(snap.rows[0].flags[0].truth, Truth::Fail);
    let mut dark = ready(base(), audit_need(false, 1, None, None));
    dark.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    dark.claims_unreadable = true;
    let dark = grade(&dark);
    expect_claim(&dark, 1, None);
    expect_level(&dark, 0, Some((Truth::Unknown, "unread")));
}

fn touch(snap: &mut Snapshot, id: Hid, actor: &str) {
    snap.sessions.push(Session {
        id,
        actor: actor.into(),
        touched: vec![("item".into(), "r".into())],
    });
}

#[test]
fn golden_policy_and_release() {
    let mut version = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut version.policy {
        policy.version = 2;
    }
    version
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    let version = grade(&version);
    assert_eq!(version.fault, Some("policy-version"));
    assert!(version.rows.is_empty());
    assert_eq!(version.claims.len(), 1);
    let mut gap = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut gap.policy {
        policy.levels[1].id = 2;
    }
    assert_eq!(grade(&gap).fault, Some("policy-levels"));
    let mut root = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut root.policy {
        policy.levels[0].require = Some(Cond::All(Vec::new()));
    }
    assert_eq!(grade(&root).fault, Some("policy-level0"));
    assert_eq!(grade(&ready(base(), nest(16))).fault, Some("policy-depth"));
    expect_level(
        &graded(nest(15), Vec::new()),
        0,
        Some((Truth::Fail, "fail")),
    );
    let mut dup = ready(base(), Cond::All(Vec::new()));
    dup.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    dup.claims
        .push(claim(1, "audit", "bob", Sig::Ok { key: 3 }));
    let dup = grade(&dup);
    assert_eq!(dup.fault, Some("duplicate-claim"));
    assert!(dup.claims.is_empty());
    let mut chain = base();
    chain.seals.push(release(800, 1, None, 8, true));
    chain.seals.push(release(801, 2, Some(800), 8, true));
    chain.seals.push(release(802, 3, Some(801), 7, true));
    chain.seals.push(release(803, 9, None, 8, false));
    let chain_book = grade(&chain);
    assert!(chain_book.chain_ok);
    assert!(!chain_book.graded);
    let past = chain_book
        .seals
        .iter()
        .find(|row| row.id == hid(803))
        .unwrap();
    assert!(!past.cut_allows && !past.effective);
    let head = chain_book
        .seals
        .iter()
        .find(|row| row.id == hid(802))
        .unwrap();
    assert!(head.cut_allows && head.effective);
    chain.anchor.release[1].cut = None;
    assert!(!grade(&chain).chain_ok);
}

fn nest(n: usize) -> Cond {
    let mut cond = Cond::All(Vec::new());
    for _ in 0..n {
        cond = Cond::Not(Box::new(cond));
    }
    cond
}

fn release(id: u64, seq: u64, prev: Option<u64>, key: u32, on_chain: bool) -> Seal {
    Seal {
        id: hid(id),
        scope: Scope::Release,
        root: hid(id),
        actor: "release".into(),
        seq,
        prev: prev.map(hid),
        chain_release: true,
        bad_scope: false,
        sig: Sig::Ok { key },
        on_chain,
    }
}

#[test]
fn golden_shapes() {
    let mut snap = ready(base(), eq_field("raw", Val::Bytes(vec![1, 2])));
    put(&mut snap, "raw", Field::Value(Val::Bytes(vec![1, 2])));
    expect_level(&grade(&snap), 1, None);
    let mut mapped = ready(
        base(),
        Cond::Field {
            path: vec![
                Seg {
                    name: "obj".into(),
                    each: false,
                },
                Seg {
                    name: "n".into(),
                    each: false,
                },
            ],
            cmp: Cmp::Eq(Val::Int(1)),
        },
    );
    put(
        &mut mapped,
        "obj",
        Field::Value(Val::Map(vec![("n".into(), Val::Int(1))])),
    );
    expect_level(&grade(&mapped), 1, None);
    let differ = graded(
        Cond::Field {
            path: path("flag", false),
            cmp: Cmp::Ne(Val::Bool(false)),
        },
        Vec::new(),
    );
    expect_level(&differ, 1, None);
    let counted = graded(
        Cond::Count {
            path: path("flag", false),
            ge: 1,
            le: 1,
        },
        Vec::new(),
    );
    expect_level(&counted, 1, None);
    let missing = graded(
        Cond::Count {
            path: path("missing", false),
            ge: 1,
            le: 4,
        },
        Vec::new(),
    );
    expect_level(&missing, 0, Some((Truth::Fail, "fail")));
    let mut unread = ready(base(), Cond::All(Vec::new()));
    if let PolicySlot::Ready(policy) = &mut unread.policy {
        policy.flags.push(("pin".into(), Cond::Upstream));
    }
    unread.records[0].pins.push(Pin {
        table: "up".into(),
        id: "u".into(),
        hash: hid(1),
    });
    unread.upstream.push(UpRow {
        table: "up".into(),
        id: "u".into(),
        state: UpState::Unreadable,
    });
    let unread = grade(&unread);
    expect_level(&unread, 1, None);
    assert_eq!(unread.rows[0].flags[0].code, "stale");
    let mut broken = base();
    broken.policy = PolicySlot::Broken("policy-broken");
    let broken = grade(&broken);
    assert_eq!(broken.fault, Some("policy-broken"));
    assert!(!broken.graded);
    assert!(broken.rows.is_empty());
}

#[test]
fn grade_200() {
    let generated = generate(SEED_200, 200);
    let start = Instant::now();
    self_check(&generated.snap).unwrap();
    check_sample(&generated).unwrap();
    let book = grade(&generated.snap);
    let elapsed = start.elapsed();
    assert!(book.graded && book.fault.is_none() && book.chain_ok);
    assert_eq!(book.rows.len(), 200);
    assert!(elapsed.as_secs() < 5, "200 rows took {elapsed:?}");
    println!("v01-200 digest {:016x} {elapsed:?}", row_digest(&book));
}

#[test]
#[ignore = "10000 rows; run: cargo test --release --test v01_harness -- --ignored grade_10k"]
fn grade_10k() {
    let generated = generate(SEED_10K, 10_000);
    let start = Instant::now();
    self_check(&generated.snap).unwrap();
    check_sample(&generated).unwrap();
    let book = grade(&generated.snap);
    let elapsed = start.elapsed();
    assert!(book.graded && book.fault.is_none() && book.chain_ok);
    assert_eq!(book.rows.len(), 10_000);
    assert!(elapsed.as_secs() < 120, "10000 rows took {elapsed:?}");
    println!("v01-10k digest {:016x} {elapsed:?}", row_digest(&book));
}

fn release_only() -> Snapshot {
    let mut snap = base();
    snap.anchor.release = vec![ReleaseKey {
        id: 7,
        revoked: false,
        cut: None,
        kind: RevokeKind::Retired,
    }];
    snap
}

fn add_release_key(snap: &mut Snapshot, id: u32, cut: Option<(u64, Hid)>, kind: RevokeKind) {
    snap.anchor.release.push(ReleaseKey {
        id,
        revoked: true,
        cut,
        kind,
    });
}

#[test]
fn release_seq_starts_at_one() {
    let mut snap = release_only();
    snap.seals.push(release(700, 1, None, 7, true));
    snap.seals.push(release(701, 2, Some(700), 7, true));
    assert!(grade(&snap).chain_ok);
}

#[test]
fn hidden_same_kind_blocks_perref() {
    let mut snap = ready(base(), per_need());
    snap.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    snap.claims.push(on_key(1, 10, "pass"));
    let mut hidden = on_key(2, 20, "pass");
    hidden.readable = false;
    snap.claims.push(hidden);
    expect_level(&grade(&snap), 0, Some((Truth::Unknown, "unread")));
}

#[test]
fn retract_reason_digits() {
    let mut bad = retract(2, 1, "ann", 1);
    bad.body = Body::Fields(vec![("reason".into(), Val::Str("wrong1".into()))]);
    let book = graded(
        audit_need(false, 1, None, None),
        vec![claim(1, "audit", "ann", Sig::Ok { key: 1 }), bad],
    );
    expect_claim(&book, 2, Some(Reason::Malformed));
    expect_claim(&book, 1, None);
}

#[test]
fn actor_code_string() {
    let mut snap = ready(base(), audit_need(false, 1, None, None));
    snap.actors.push(Actor {
        name: "reviewer-5".into(),
        family: "fam".into(),
        role: "reviewer".into(),
        keys: vec![11],
        revoked_keys: Vec::new(),
    });
    snap.claims
        .push(claim(1, "audit", "reviewer-5", Sig::Ok { key: 11 }));
    expect_claim(&grade(&snap), 1, None);
}

#[test]
fn release_batch_does_not_cover() {
    let mut snap = ready(base(), audit_need(false, 1, None, None));
    snap.claims.push(claim(1, "audit", "release", Sig::None));
    snap.batches.push(Batch {
        root: hid(50_001),
        actor: "release".into(),
        claims: vec![hid(1)],
        sessions: Vec::new(),
        items: Vec::new(),
    });
    snap.seals.push(Seal {
        id: hid(60_001),
        scope: Scope::Batch,
        root: hid(50_001),
        actor: "release".into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 7 },
        on_chain: false,
    });
    expect_claim(&grade(&snap), 1, Some(Reason::Unsigned));
}

#[test]
fn anchor_key_keeps_its_role() {
    let mut snap = ready(base(), confirm_need());
    snap.actors
        .iter_mut()
        .find(|actor| actor.name == "bob")
        .unwrap()
        .keys
        .push(9);
    snap.claims
        .push(claim(1, "confirm", "owner", Sig::Ok { key: 9 }));
    expect_claim(&grade(&snap), 1, None);
}

#[test]
fn automation_reserved_and_expiry() {
    let mut listed = ready(base(), audit_need(false, 1, None, None));
    listed.actors.push(Actor {
        name: "automation".into(),
        family: "bot".into(),
        role: "author".into(),
        keys: vec![11],
        revoked_keys: Vec::new(),
    });
    listed
        .claims
        .push(claim(1, "audit", "automation", Sig::Ok { key: 11 }));
    expect_claim(&grade(&listed), 1, Some(Reason::Malformed));
    let mut borrowed = ready(base(), confirm_need());
    borrowed.actors.push(Actor {
        name: "automation".into(),
        family: "bot".into(),
        role: "author".into(),
        keys: vec![11],
        revoked_keys: Vec::new(),
    });
    borrowed.claims.push(automation_confirm(
        1,
        borrowed.as_of_ms,
        borrowed.as_of_ms + 86_400_000,
    ));
    expect_claim(&grade(&borrowed), 1, Some(Reason::BadSignature));

    let mut ok = ready(base(), confirm_need());
    ok.anchor.automation = vec![11];
    ok.claims
        .push(automation_confirm(1, ok.as_of_ms, ok.as_of_ms + 86_400_000));
    expect_claim(&grade(&ok), 1, None);

    let mut missing = ok.clone();
    missing.claims[0].body = Body::Fields(vec![("result".into(), Val::Str("pass".into()))]);
    expect_claim(&grade(&missing), 1, Some(Reason::Malformed));

    let mut bypass = ok.clone();
    bypass.claims[0].valid_ms = 9_000_000_000_000;
    let far = bypass.claims[0].valid_ms + 2_592_000_000;
    bypass.claims[0].body = Body::Fields(vec![
        ("expires_ms".into(), Val::Int(far)),
        ("result".into(), Val::Str("pass".into())),
    ]);
    expect_claim(&grade(&bypass), 1, Some(Reason::Malformed));

    let mut edge = ok.clone();
    edge.claims[0] = automation_confirm(1, edge.as_of_ms, edge.as_of_ms + 2_592_000_000);
    expect_claim(&grade(&edge), 1, None);
}

fn automation_confirm(id: u64, first_seen_ms: i64, expires_ms: i64) -> Claim {
    let mut row = claim(id, "confirm", "automation", Sig::Ok { key: 11 });
    row.valid_ms = first_seen_ms;
    row.first_seen_ms = first_seen_ms;
    row.body = Body::Fields(vec![
        ("expires_ms".into(), Val::Int(expires_ms)),
        ("result".into(), Val::Str("pass".into())),
    ]);
    row
}

#[test]
fn snapshot_only_owner_or_maintainer() {
    let mut snap = base();
    snap.seals.push(Seal {
        id: hid(850),
        scope: Scope::Snapshot,
        root: hid(1),
        actor: "ann".into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 1 },
        on_chain: false,
    });
    let book = grade(&snap);
    let seal = book.seals.iter().find(|row| row.id == hid(850)).unwrap();
    assert!(!seal.effective);
}

#[test]
fn carry_rejects_a_claims_list() {
    let mut snap = ready(base(), audit_need(false, 1, None, None));
    snap.claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 2 }));
    carry_of(&mut snap, 1, Vec::new());
    snap.batches.last_mut().unwrap().claims.push(hid(99));
    expect_claim(&grade(&snap), 1, Some(Reason::KeyRevoked));
}

#[test]
fn expired_correction_still_terminates() {
    let mut newer = confirm(2, Some(1_000));
    newer.supersedes = Some(hid(1));
    let book = graded(confirm_need(), vec![confirm(1, None), newer]);
    expect_claim(&book, 1, Some(Reason::Superseded));
    expect_claim(&book, 2, Some(Reason::ConfirmationExpired));
    expect_level(&book, 0, Some((Truth::Fail, "absent")));
}

#[test]
fn missing_correction_target_counts() {
    let mut correction = claim(2, "audit", "ann", Sig::Ok { key: 1 });
    correction.supersedes = Some(hid(99));
    let book = graded(
        audit_need(false, 1, None, None),
        vec![correction, retract(3, 99, "ann", 1)],
    );
    expect_claim(&book, 2, None);
    expect_claim(&book, 3, None);
}

#[test]
fn keyless_actor_is_unknown() {
    let mut snap = ready(base(), audit_need(false, 1, None, None));
    snap.actors.push(Actor {
        name: "cara".into(),
        family: "fam".into(),
        role: "reviewer".into(),
        keys: Vec::new(),
        revoked_keys: Vec::new(),
    });
    snap.claims.push(claim(1, "audit", "cara", Sig::None));
    expect_claim(&grade(&snap), 1, Some(Reason::UnknownActor));
}

#[test]
fn cut_binds_current_key() {
    let mut snap = base();
    snap.seals.push(release(800, 1, None, 8, true));
    snap.seals.push(release(900, 2, Some(800), 7, true));
    let book = grade(&snap);
    assert!(!book.chain_ok);
    let head = book.seals.iter().find(|row| row.id == hid(900)).unwrap();
    assert!(!head.cut_allows);
    assert!(!head.effective);
}

#[test]
fn withdrawn_head() {
    let mut snap = release_only();
    snap.seals.push(release(700, 1, None, 7, true));
    snap.anchor.withdrawn.push((1, hid(700)));
    assert!(!grade(&snap).chain_ok);
    snap.anchor.withdrawn.clear();
    snap.anchor.release_floor = 2;
    assert!(!grade(&snap).chain_ok);
}

#[test]
fn compromised_unpinned_tail() {
    let mut snap = release_only();
    add_release_key(&mut snap, 8, Some((4, hid(9))), RevokeKind::Compromised);
    snap.seals.push(release(700, 1, None, 7, true));
    snap.seals.push(release(701, 2, Some(700), 8, true));
    let book = grade(&snap);
    assert!(!book.chain_ok);
    let fork = book.seals.iter().find(|row| row.id == hid(701)).unwrap();
    assert!(fork.cut_allows);
    assert!(!fork.effective);
}

#[test]
fn retired_before_cut_counts() {
    let mut snap = release_only();
    add_release_key(&mut snap, 8, Some((4, hid(9))), RevokeKind::Retired);
    snap.seals.push(release(700, 1, None, 7, true));
    snap.seals.push(release(701, 2, Some(700), 8, true));
    let book = grade(&snap);
    assert!(!book.chain_ok);
    let early = book.seals.iter().find(|row| row.id == hid(701)).unwrap();
    assert!(early.cut_allows && early.effective);
}

#[test]
fn value_domain() {
    let mut mapped = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    mapped.body = Body::Fields(vec![(
        "note".into(),
        Val::Map(vec![("n".into(), Val::Int(1))]),
    )]);
    expect_claim(
        &graded(audit_need(false, 1, None, None), vec![mapped]),
        1,
        Some(Reason::Malformed),
    );
    let mut text = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    text.body = Body::Fields(vec![("note".into(), Val::Str("Hello".into()))]);
    expect_claim(
        &graded(audit_need(false, 1, None, None), vec![text]),
        1,
        Some(Reason::Malformed),
    );
    let mut zero = claim(1, "audit", "ann", Sig::Ok { key: 1 });
    zero.record_hash = hid(0);
    expect_claim(
        &graded(audit_need(false, 1, None, None), vec![zero]),
        1,
        Some(Reason::Malformed),
    );
}

#[test]
fn automation_batch_only_own_claims() {
    let mut foreign = ready(base(), audit_need(false, 1, None, None));
    foreign.anchor.automation = vec![11];
    foreign.claims.push(claim(1, "audit", "ann", Sig::None));
    foreign.batches.push(Batch {
        root: hid(50_001),
        actor: "automation".into(),
        claims: vec![hid(1)],
        sessions: Vec::new(),
        items: Vec::new(),
    });
    foreign.seals.push(Seal {
        id: hid(60_001),
        scope: Scope::Batch,
        root: hid(50_001),
        actor: "automation".into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 11 },
        on_chain: false,
    });
    expect_claim(&grade(&foreign), 1, Some(Reason::Unsigned));

    let mut own = ready(base(), confirm_need());
    own.anchor.automation = vec![11];
    let mut row = automation_confirm(1, own.as_of_ms, own.as_of_ms + 86_400_000);
    row.sig = Sig::None;
    own.claims.push(row);
    own.batches.push(Batch {
        root: hid(50_001),
        actor: "automation".into(),
        claims: vec![hid(1)],
        sessions: Vec::new(),
        items: Vec::new(),
    });
    own.seals.push(Seal {
        id: hid(60_001),
        scope: Scope::Batch,
        root: hid(50_001),
        actor: "automation".into(),
        seq: 0,
        prev: None,
        chain_release: false,
        bad_scope: false,
        sig: Sig::Ok { key: 11 },
        on_chain: false,
    });
    expect_claim(&grade(&own), 1, None);
}

#[test]
fn automation_confirm_and_retract_only() {
    let mut own = ready(base(), confirm_need());
    own.anchor.automation = vec![11];
    let seen = own.as_of_ms;
    own.claims
        .push(automation_confirm(1, seen, seen + 86_400_000));
    own.claims.push(retract(2, 1, "automation", 11));
    let book = grade(&own);
    expect_claim(&book, 1, Some(Reason::Retracted));
    expect_claim(&book, 2, None);

    let mut other = ready(base(), audit_need(false, 1, None, None));
    other.anchor.automation = vec![11];
    other
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    other.claims.push(retract(2, 1, "automation", 11));
    let book = grade(&other);
    expect_claim(&book, 1, None);
    expect_claim(&book, 2, Some(Reason::Malformed));

    let mut kinds = ready(base(), Cond::All(Vec::new()));
    kinds.anchor.automation = vec![11];
    kinds
        .claims
        .push(claim(1, "suspend", "automation", Sig::Ok { key: 11 }));
    kinds
        .claims
        .push(claim(2, "freeze", "automation", Sig::Ok { key: 11 }));
    let book = grade(&kinds);
    expect_claim(&book, 1, Some(Reason::Malformed));
    expect_claim(&book, 2, Some(Reason::Malformed));
}

#[test]
fn hidden_subject_is_unusable() {
    let mut absent = ready(base(), per_need());
    absent.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    absent.claims.push(hidden_other_key(1));
    expect_level(&grade(&absent), 0, Some((Truth::Unknown, "unread")));

    let mut negated = ready(base(), Cond::Not(Box::new(per_need())));
    negated.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    negated.claims.push(hidden_other_key(1));
    expect_level(&grade(&negated), 0, Some((Truth::Unknown, "unknown")));

    let mut other_kind = ready(base(), per_need());
    other_kind.records[0]
        .refs
        .push(("source".into(), vec!["k".into()]));
    let mut note = hidden_other_key(1);
    note.kind = "note".into();
    other_kind.claims.push(note);
    expect_level(&grade(&other_kind), 0, Some((Truth::Fail, "absent")));

    let mut banned = ready(base(), audit_need(false, 1, None, Some("ban")));
    banned
        .claims
        .push(claim(1, "audit", "ann", Sig::Ok { key: 1 }));
    cover(&mut banned, 1, "ann", 1);
    let mut ban = claim(2, "ban", "ann", Sig::Ok { key: 1 });
    ban.subject = Subject::Key {
        ns: "source".into(),
        key: "k".into(),
    };
    ban.body = Body::Fields(Vec::new());
    ban.readable = false;
    banned.claims.push(ban);
    expect_level(&grade(&banned), 0, Some((Truth::Unknown, "unread")));
}

fn hidden_other_key(id: u64) -> Claim {
    let mut row = on_key(id, 10, "pass");
    row.subject = Subject::Key {
        ns: "source".into(),
        key: "other".into(),
    };
    row.readable = false;
    row
}

#[test]
fn automation_window_uses_first_seen() {
    const DAY_MS: i64 = 86_400_000;
    let seen = 1_000_000i64;
    let mut expired = ready(base(), confirm_need());
    expired.anchor.automation = vec![11];
    expired.as_of_ms = seen + DAY_MS;
    expired
        .claims
        .push(automation_confirm(1, seen, seen + DAY_MS));
    expect_claim(&grade(&expired), 1, Some(Reason::ConfirmationExpired));

    let mut early = ready(base(), confirm_need());
    early.anchor.automation = vec![11];
    early.as_of_ms = seen;
    early
        .claims
        .push(automation_confirm(1, seen, seen + 31 * DAY_MS));
    expect_claim(&grade(&early), 1, Some(Reason::Malformed));

    let mut later = early;
    later.as_of_ms = seen + 2_000_000_000;
    expect_claim(&grade(&later), 1, Some(Reason::Malformed));
}

#[test]
fn release_pin_boundaries() {
    let mut head = release_only();
    add_release_key(&mut head, 8, Some((5, hid(9))), RevokeKind::Compromised);
    head.seals.push(release(700, 1, None, 8, true));
    head.seals.push(release(701, 2, Some(700), 8, true));
    let book = grade(&head);
    let first = book.seals.iter().find(|row| row.id == hid(700)).unwrap();
    assert!(first.cut_allows && first.effective);
    let second = book.seals.iter().find(|row| row.id == hid(701)).unwrap();
    assert!(second.cut_allows && !second.effective);

    let mut at_cut = release_only();
    add_release_key(&mut at_cut, 8, Some((2, hid(701))), RevokeKind::Compromised);
    at_cut.seals.push(release(700, 1, None, 8, true));
    at_cut.seals.push(release(701, 2, Some(700), 8, true));
    let book = grade(&at_cut);
    let pinned = book.seals.iter().find(|row| row.id == hid(701)).unwrap();
    assert!(pinned.cut_allows && pinned.effective);
}
