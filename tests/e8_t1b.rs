// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Materialization and counting against `tests/ref_py/e8_vectors.json`
//! (groups `closed_table` and `materialize`, computed by `e8_ref.py`):
//! closed table, confirmation priority, group shape, list orders, and the
//! nominal header taken off once.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::guard::{
    self, Committer, ConfirmStatus, Dims, Entry, ExportKind, ExportRow, FieldRow, GroupKey, GroupRow, Impact,
    Materialized, Metric, Op, OpKind, PolicyRoots, ReasonInstance, Report, RowKind, Severity, Shape, Snapshot,
    Version, WriteOp,
};
use cretula::record::{Field, Nonce, Record};
use cretula::session::{Deletion, Session, SessionKind};
use cretula::systables::{Adopt, AdoptKind, Revert, SystemRecord, parse_hex};
use std::collections::BTreeSet;

const VECTORS: &str = include_str!("ref_py/e8_vectors.json");
const T1B_MS: i64 = 1_700_000_000_000;
const SESS: Hash = Hash([0xAB; 32]);
const DB: Hash = Hash([0x33; 32]);
const VIEW: Hash = Hash([0x32; 32]);

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn code(e: &cretula::Error) -> &'static str {
    e.code()
}

// ---------------------------------------------------------------- fixtures (mirror test_e8_ref.py)

fn nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn rec(table: &str, id: &str, pairs: &[(&str, Value)], seed: u8) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .iter()
            .enumerate()
            .map(|(i, (n, v))| Field {
                name: (*n).to_owned(),
                nonce: nonce(seed, i),
                value: v.clone(),
            })
            .collect(),
    }
}

fn full(table: &str, id: &str, pairs: &[(&str, Value)], seed: u8) -> Version {
    Version::Full(rec(table, id, pairs, seed))
}

fn key(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

fn header(actor: &str, r: &str, seed: u8, kind: SessionKind, touched: &[(&str, &str)], deletes: &[(&str, &str, &str)]) -> Record {
    let session = Session {
        actor: actor.to_owned(),
        parent: None,
        kind,
        grant: None,
        instruction_ref: r.to_owned(),
        instruction_hash: h(0x01),
        tool: "cli".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: touched.iter().map(|(t, i)| key(t, i)).collect(),
        deletes: deletes
            .iter()
            .map(|(t, i, why)| Deletion {
                table: (*t).to_owned(),
                id: (*i).to_owned(),
                reason: (*why).to_owned(),
            })
            .collect(),
        started_ms: T1B_MS,
    };
    let mut i = 0;
    session
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce(seed, i - 1))
        })
        .expect("header")
}

fn header_a() -> Record {
    header("kim", "ticket-1", 0xA0, SessionKind::Work, &[("places", "p1"), ("places", "p6")], &[("places", "p2", "mistake")])
}

fn header_b() -> Record {
    header("lee", "ticket-2", 0xB0, SessionKind::Work, &[("places", "p3")], &[])
}

fn header_r() -> Record {
    header("kim", "undo", 0xC0, SessionKind::Revert, &[], &[])
}

fn ins(r: Record) -> WriteOp {
    WriteOp::Insert(key(&r.table, &r.id), Version::Full(r))
}

fn sid(r: &Record) -> Hash {
    parse_hex(&r.id).expect("hex id")
}

fn local_a() -> Committer {
    Committer::Local(sid(&header_a()))
}

fn replay() -> Committer {
    Committer::replay(T1B_MS)
}

/// Header A appeared on the chain before (deleted, then put back here).
fn put_back(b: &Snapshot) -> Materialized {
    let on_chain = BTreeSet::from([header_a().id]);
    mat(b, &[ins(header_a()), move_p1()], Committer::Replay { time_ms: T1B_MS, on_chain })
}

fn replay_report_body(m: &Materialized, b: &Snapshot) -> Vec<u8> {
    let g = m.groups(b, &dims()).expect("groups");
    guard::encode_report(&report_of(m, g, Entry::Replay)).expect("report")
}

fn dims() -> Dims {
    Dims::from([("places".to_owned(), vec!["region".to_owned()])])
}

fn base() -> Snapshot {
    let mut b = Snapshot::new();
    for (id, region, name, seed) in [("p1", "east", "a", 0x01), ("p2", "east", "b", 0x02), ("p3", "east", "c", 0x03), ("p4", "west", "d", 0x04)] {
        b.insert(key("places", id), full("places", id, &[("region", s(region)), ("name", s(name))], seed));
    }
    b.insert(key("places", "p5"), Version::Masked(h(0x55)));
    b
}

fn move_p1() -> WriteOp {
    WriteOp::Patch {
        key: key("places", "p1"),
        set: vec![Field {
            name: "region".to_owned(),
            nonce: [0x11; 16],
            value: s("west"),
        }],
        unset: vec![],
    }
}

fn rename_p3() -> WriteOp {
    WriteOp::Patch {
        key: key("places", "p3"),
        set: vec![Field {
            name: "name".to_owned(),
            nonce: [0x13; 16],
            value: s("cc"),
        }],
        unset: vec![],
    }
}

fn replay_ops(swap: bool) -> Vec<WriteOp> {
    let mut ops = vec![ins(header_a()), ins(header_b())];
    if swap {
        ops.reverse();
    }
    ops.extend([
        move_p1(),
        ins(rec("places", "p6", &[("region", s("east")), ("name", s("f"))], 0x16)),
        WriteOp::Delete(key("places", "p2")),
        rename_p3(),
        WriteOp::Delete(key("places", "p5")),
        ins(rec("places", "p7", &[("region", s("north")), ("name", s("g"))], 0x17)),
    ]);
    ops
}

fn confirm_ops(with_confirm: bool) -> Vec<WriteOp> {
    let mut ops = vec![ins(header_a())];
    if with_confirm {
        ops.push(ins(rec("_claims", "c-ok", &[("kind", s("confirm")), ("body", s("x"))], 0x21)));
        ops.push(ins(rec("_reports", "r1", &[("body", Value::Bytes(vec![1]))], 0x22)));
    }
    ops.push(WriteOp::Insert(key("_claims", "c-mask"), Version::Masked(h(0x44))));
    ops.push(rename_p3());
    ops
}

fn revert_ops() -> Vec<WriteOp> {
    let head = header_r();
    let revert = Revert {
        session: h(0x77),
        by_session: sid(&head),
        reason: "mistake".to_owned(),
    };
    let mut i = 0;
    let rv = revert
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce(0xD0, i - 1))
        })
        .expect("revert");
    vec![ins(head), ins(rv), WriteOp::Insert(key("_reverts", &"66".repeat(32)), Version::Masked(h(0x66)))]
}

fn budget_base() -> Snapshot {
    Snapshot::from([
        (key("t", "r2"), full("t", "r2", &[("a", s("y"))], 0x32)),
        (key("t", "r3"), full("t", "r3", &[("a", s("z"))], 0x33)),
    ])
}

fn budget_ops() -> Vec<WriteOp> {
    vec![
        ins(header_a()),
        ins(rec("t", "r1", &[("a", s("x"))], 0x31)),
        WriteOp::Replace(key("t", "r2"), full("t", "r2", &[("a", s(&"y".repeat(126)))], 0x34)),
        WriteOp::Delete(key("t", "r3")),
    ]
}

fn mat(b: &Snapshot, ops: &[WriteOp], c: Committer) -> Materialized {
    guard::materialize(b, ops, c).expect("materialize")
}

fn cells(groups: &[GroupRow], table: &str, d: Option<Vec<Value>>) -> [i64; 6] {
    let g = GroupKey::new(table, d);
    let r = groups.iter().find(|r| r.group == g).unwrap_or_else(|| panic!("no group {g:?}"));
    [r.before, r.inserted, r.changed, r.removed, r.moved_in, r.after]
}

fn region(r: &str) -> Option<Vec<Value>> {
    Some(vec![s(r)])
}

fn empty_dims() -> Option<Vec<Value>> {
    Some(vec![])
}

fn report_of(m: &Materialized, groups: Vec<GroupRow>, entry: Entry) -> Report {
    let n = &m.nominal;
    let mut r = Report::new(
        Op::plain(n.kind, entry),
        n.session,
        &n.actor,
        &n.instruction_ref,
        PolicyRoots::default(),
        VIEW,
        m.change_digest().expect("digest"),
        DB,
    );
    r.groups = groups;
    r.budget = m.budget().expect("budget");
    r
}

fn groups_ce(groups: Vec<GroupRow>) -> String {
    let mut r = Report::new(Op::plain(OpKind::Work, Entry::Commit), SESS, "owner", "", PolicyRoots::default(), VIEW, h(1), DB);
    r.groups = groups;
    let v = ce::decode(&guard::encode_report(&r).expect("report")).expect("decode");
    let Value::Map(m) = v else { panic!("map") };
    hex(&ce::encode(&m[8].1).expect("ce"))
}

// ---------------------------------------------------------------- minimal JSON reader (as in e8_t1a.rs)

enum Json {
    Str(String),
    Num(String),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"');
        self.i += 1;
        let start = self.i;
        while self.b[self.i] != b'"' {
            assert_ne!(self.b[self.i], b'\\', "escapes are not used in e8_vectors.json");
            self.i += 1;
        }
        let out = std::str::from_utf8(&self.b[start..self.i]).expect("utf8").to_owned();
        self.i += 1;
        out
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'"' => Json::Str(self.string()),
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(out);
                    }
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        self.ws();
                    }
                    let k = self.string();
                    self.ws();
                    assert_eq!(self.b[self.i], b':');
                    self.i += 1;
                    out.push((k, self.value()));
                }
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                Json::Num(std::str::from_utf8(&self.b[start..self.i]).expect("num").to_owned())
            }
        }
    }
}

fn group_leaves(group: &str) -> Vec<(String, String)> {
    let mut p = Parser { b: VECTORS.as_bytes(), i: 0 };
    let Json::Obj(top) = p.value() else { panic!("object") };
    let Json::Obj(vectors) = &top.iter().find(|(k, _)| k == "vectors").expect("vectors").1 else { panic!("vectors") };
    let Json::Obj(leaves) = &vectors.iter().find(|(k, _)| k == group).unwrap_or_else(|| panic!("no group {group}")).1 else {
        panic!("{group} is not an object")
    };
    leaves
        .iter()
        .map(|(k, v)| match v {
            Json::Str(x) | Json::Num(x) => (k.clone(), x.clone()),
            Json::Obj(_) => panic!("{group}.{k} is nested"),
        })
        .collect()
}

fn compare(group: &str, mut got: Vec<(String, String)>) {
    let mut want = group_leaves(group);
    want.sort();
    got.sort();
    assert_eq!(want.len(), got.len(), "{group}: leaf count");
    for ((wk, wv), (gk, gv)) in want.iter().zip(&got) {
        assert_eq!(wk, gk, "{group}: leaf names");
        assert_eq!(wv, gv, "{group}.{wk}");
    }
}

// ---------------------------------------------------------------- vectors

fn shape_name(sh: Shape) -> &'static str {
    match sh {
        Shape::AllNull => "all-null",
        Shape::Group => "group",
        Shape::Table => "table",
        Shape::Field => "field",
        Shape::Canary => "canary",
        Shape::Anchor => "anchor",
        Shape::Actor => "actor",
        Shape::Control => "control",
        Shape::GuardFreeze => "guard-freeze",
        Shape::GuardLimits => "guard-limits",
        Shape::Session => "session",
        Shape::Claim => "claim",
        Shape::Grant => "grant",
        Shape::InvRule => "inv-rule",
    }
}

#[test]
fn closed_table_matches_python_code_by_code() {
    let got: Vec<(String, String)> = guard::reason_codes()
        .map(|c| {
            let shapes: Vec<&str> = guard::code_shapes(c).expect("shapes").iter().map(|x| shape_name(*x)).collect();
            let raw = guard::raw_severities(c).expect("raw");
            let sevs: Vec<&str> = Severity::ALL.iter().filter(|x| raw.contains(*x)).map(|x| x.code()).collect();
            let ok = u8::from(guard::is_confirmable(c).expect("confirmable"));
            (c.to_owned(), format!("{}|{}|{ok}", shapes.join(","), sevs.join(",")))
        })
        .collect();
    assert_eq!(got.len(), 89);
    compare("closed_table", got);
}

#[test]
fn materialize_vectors_match_python() {
    let b = base();
    let d = dims();
    let rp = mat(&b, &replay_ops(false), replay());
    let rg = rp.groups(&b, &d).expect("groups");
    let rb = rp.budget().expect("budget");
    let synthetic = Session::unattributed(vec![key("places", "p7")], vec![key("places", "p5")], T1B_MS).expect("syn");
    let mv = mat(&b, &[ins(header_a()), move_p1()], local_a());
    let cf = mat(&b, &confirm_ops(true), local_a());
    let rv = mat(&Snapshot::new(), &revert_ops(), Committer::Local(sid(&header_r())));
    let sp = mat(&budget_base(), &budget_ops(), local_a());
    let data: Vec<_> = sp.rows.iter().filter(|r| r.table == "t").cloned().collect();
    let full_budget = sp.budget().expect("budget");
    let rc = mat(&b, &confirm_ops(true), replay());
    let got = vec![
        ("replay_confirm_digest", rc.change_digest().expect("d").to_hex()),
        ("replay_confirm_report", guard::report_hash(&replay_report_body(&rc, &b)).to_hex()),
        ("replay_put_back_digest", put_back(&b).change_digest().expect("d").to_hex()),
        ("replay_digest", rp.change_digest().expect("d").to_hex()),
        ("replay_nominal", rp.nominal.session.to_hex()),
        ("replay_synthetic", synthetic.id().expect("id").to_hex()),
        ("replay_groups", groups_ce(rg.clone())),
        ("replay_budget_objects", rb.objects.to_string()),
        ("replay_budget_bytes", rb.bytes.to_string()),
        (
            "replay_report",
            guard::report_hash(&guard::encode_report(&report_of(&rp, rg, Entry::Replay)).expect("report")).to_hex(),
        ),
        ("local_move_digest", mv.change_digest().expect("d").to_hex()),
        ("local_move_groups", groups_ce(mv.groups(&b, &d).expect("groups"))),
        ("local_confirm_digest", cf.change_digest().expect("d").to_hex()),
        ("local_confirm_groups", groups_ce(cf.groups(&b, &d).expect("groups"))),
        ("local_confirm_budget_bytes", cf.budget().expect("budget").bytes.to_string()),
        ("revert_digest", rv.change_digest().expect("d").to_hex()),
        ("revert_params", guard::op_params_hash(OpKind::Revert, &rv.revert_sessions).expect("p").to_hex()),
        ("budget_data_bytes", guard::budget_of(&data).expect("budget").bytes.to_string()),
        ("budget_full_objects", full_budget.objects.to_string()),
        ("budget_full_bytes", full_budget.bytes.to_string()),
    ];
    compare("materialize", got.into_iter().map(|(k, v)| (k.to_owned(), v)).collect());
}

// ---------------------------------------------------------------- confirmation priority, group shape and report rows

#[test]
fn confirm_status_priority_every_pair() {
    let spec = [
        "confirm-shape",
        "confirm-subject",
        "confirm-unconfirmable",
        "confirm-self",
        "confirm-new-key",
        "confirm-role",
        "confirm-automation-window",
        "confirmation-expired",
        "confirmation-expiring",
        "confirm-reasons",
        "confirm-severity",
        "confirm-bounds",
    ];
    let order: Vec<ConfirmStatus> = spec.iter().map(|c| ConfirmStatus::of_code(c).expect("code")).collect();
    assert_eq!(order, ConfirmStatus::FAILURES.to_vec());
    for (i, a) in order.iter().enumerate() {
        assert_eq!(ConfirmStatus::first([*a]), *a);
        assert_eq!(ConfirmStatus::first([*a, ConfirmStatus::Ok]), *a, "{}", a.code());
        for b in &order[i + 1..] {
            assert_eq!(ConfirmStatus::first([*a, *b]), *a, "{} before {}", a.code(), b.code());
            assert_eq!(ConfirmStatus::first([*b, *a]), *a, "{} before {}", a.code(), b.code());
        }
    }
    assert_eq!(ConfirmStatus::first(order.iter().rev().copied()), ConfirmStatus::Shape);
}

#[test]
fn group_shape_second_slot_null_is_invalid() {
    for c in ["a1-group-churn", "a2-sudden-drop", "a2-group-zeroed", "a6-new-combination", "a15-cumulative-drift"] {
        assert!(ReasonInstance::new(c, Some("t"), Some(vec![]), None).is_ok(), "{c}");
        let e = ReasonInstance::new(c, Some("t"), None, None).expect_err(c);
        assert_eq!(code(&e), "Invalid", "{c}");
        let v = Value::List(vec![s(c), Value::Int(1), Value::List(vec![s("t"), Value::Null, Value::Null])]);
        assert_eq!(code(&ReasonInstance::from_value(&v).expect_err(c)), "Invalid", "{c}");
    }
}

fn minimal_report() -> Report {
    Report::new(
        Op::plain(OpKind::Work, Entry::Commit),
        SESS,
        "owner",
        "",
        PolicyRoots::default(),
        VIEW,
        h(1),
        DB,
    )
}

fn field_row(table: &str, field: &str, n: [i64; 4]) -> FieldRow {
    FieldRow {
        table: table.to_owned(),
        field: field.to_owned(),
        baseline: n[0],
        cleared: n[1],
        shrunk: n[2],
        changed: n[3],
    }
}

fn export_row(name: &str) -> ExportRow {
    ExportRow {
        name: name.to_owned(),
        before: 1,
        after: 1,
        kind: ExportKind::Exact,
        version: 1,
    }
}

#[test]
fn export_and_fields_order_across_tables_and_lengths() {
    let mut r = minimal_report();
    r.fields = vec![field_row("z", "a", [1, 1, 0, 0]), field_row("b", "c", [1, 0, 1, 0]), field_row("aa", "z", [1, 0, 0, 1])];
    r.export = vec![export_row("b"), export_row("aa")];
    let body = guard::encode_report(&r).expect("report");
    let back = guard::decode_report(&body).expect("decode");
    let fields: Vec<(&str, &str)> = back.fields.iter().map(|f| (f.table.as_str(), f.field.as_str())).collect();
    assert_eq!(fields, [("aa", "z"), ("b", "c"), ("z", "a")]);
    let names: Vec<&str> = back.export.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["aa", "b"]);
    let Value::Map(m) = ce::decode(&body).expect("ce") else { panic!("map") };
    let Value::List(rows) = &m[9].1 else { panic!("fields") };
    let firsts: Vec<&Value> = rows
        .iter()
        .map(|row| match row {
            Value::List(items) => &items[0],
            _ => panic!("row"),
        })
        .collect();
    assert_eq!(firsts, [&s("aa"), &s("b"), &s("z")]);
}

#[test]
fn all_zero_group_and_field_rows_are_rejected_both_ways() {
    let mut r = minimal_report();
    r.groups = vec![GroupRow {
        group: GroupKey::new("t", Some(vec![])),
        before: 5,
        inserted: 0,
        changed: 0,
        removed: 0,
        moved_in: 0,
        after: 5,
    }];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    let mut r = minimal_report();
    r.fields = vec![field_row("t", "a", [5, 0, 0, 0])];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    let good = guard::encode_report(&minimal_report()).expect("good");
    let Value::Map(m) = ce::decode(&good).expect("ce") else { panic!("map") };
    let zero_group = Value::List(vec![Value::List(vec![
        s("t"),
        Value::List(vec![]),
        Value::Int(5),
        Value::Int(0),
        Value::Int(0),
        Value::Int(0),
        Value::Int(0),
        Value::Int(5),
    ])]);
    let zero_field = Value::List(vec![Value::List(vec![s("t"), s("a"), Value::Int(5), Value::Int(0), Value::Int(0), Value::Int(0)])]);
    for (at, v) in [(8, zero_group), (9, zero_field)] {
        let mut bad = m.clone();
        bad[at].1 = v;
        let body = ce::encode(&Value::Map(bad)).expect("ce");
        assert_eq!(code(&guard::decode_report(&body).unwrap_err()), "Invalid", "key {at}");
        assert!(matches!(guard::load_report_record(&guard::report_id(&body), &body), Err(guard::Unparseable::Decode(_))));
    }
    let mut r = minimal_report();
    r.groups = vec![GroupRow {
        group: GroupKey::new("t", Some(vec![])),
        before: 5,
        inserted: 0,
        changed: 0,
        removed: 0,
        moved_in: 1,
        after: 6,
    }];
    r.fields = vec![field_row("t", "a", [5, 0, 0, 1])];
    let body = guard::encode_report(&r).expect("one change cell is enough");
    assert_eq!(guard::decode_report(&body).expect("decode"), r);
}

fn sessions_group() -> GroupKey {
    GroupKey::new("_sessions", Some(vec![]))
}

fn inserted(group: GroupKey, value: i64) -> Impact {
    Impact {
        group: Some(group),
        metric: Metric::Inserted,
        value,
    }
}

#[test]
fn nominal_header_is_taken_off_once() {
    let own = sessions_group();
    let two = guard::without_own_session_header(&[inserted(own.clone(), 2)], &own).expect("two");
    assert_eq!(two, [inserted(own.clone(), 1)]);
    let loss = Impact {
        group: None,
        metric: Metric::LossWeight,
        value: 3,
    };
    let one = guard::without_own_session_header(&[inserted(own.clone(), 1), loss.clone()], &own).expect("one");
    assert_eq!(one, [loss]);
    let removed = Impact {
        group: Some(own.clone()),
        metric: Metric::Removed,
        value: 1,
    };
    assert_eq!(code(&guard::without_own_session_header(&[removed], &own).unwrap_err()), "Invalid");
    assert_eq!(code(&guard::without_own_session_header(&[], &own).unwrap_err()), "Invalid");
    let twice = [inserted(own.clone(), 1), inserted(own.clone(), 1)];
    assert_eq!(code(&guard::without_own_session_header(&twice, &own).unwrap_err()), "Invalid");
}

// ---------------------------------------------------------------- group moves, session headers and confirmations

#[test]
fn moving_group_is_changed_in_the_old_and_moved_in_in_the_new() {
    let b = base();
    let m = mat(&b, &[ins(header_a()), move_p1()], local_a());
    let g = m.groups(&b, &dims()).expect("groups");
    assert_eq!(cells(&g, "places", region("east")), [3, 0, 1, 0, 0, 2]);
    assert_eq!(cells(&g, "places", region("west")), [1, 0, 0, 0, 1, 2]);
    assert_eq!(cells(&g, "_sessions", empty_dims()), [0, 1, 0, 0, 0, 1]);
    assert_eq!(g.len(), 3);
    let places: Vec<RowKind> = m.rows.iter().filter(|r| r.table == "places").map(guard::Row::kind).collect();
    assert_eq!(places, [RowKind::Modify]);
    let bounds = m.bound_impacts(&g, &dims()).expect("bounds");
    assert!(bounds.iter().all(|i| i.group.as_ref() != Some(&sessions_group())));
    assert_eq!(bounds.len(), 2);
}

#[test]
fn replay_with_two_real_headers_and_a_synthetic_one() {
    let b = base();
    let d = dims();
    let m = mat(&b, &replay_ops(false), replay());
    let mut ids = [header_a().id, header_b().id];
    ids.sort();
    assert_eq!(m.nominal.session.to_hex(), ids[0]);
    assert!(!m.nominal.synthetic);
    let g = m.groups(&b, &d).expect("groups");
    assert_eq!(cells(&g, "_sessions", empty_dims()), [0, 3, 0, 0, 0, 3]);
    assert_eq!(cells(&g, "places", region("east")), [3, 1, 2, 1, 0, 2]);
    assert_eq!(cells(&g, "places", region("west")), [1, 0, 0, 0, 1, 2]);
    assert_eq!(cells(&g, "places", region("north")), [0, 1, 0, 0, 0, 1]);
    assert_eq!(cells(&g, "places", None), [0, 0, 0, 1, 0, 0]);
    let bounds = m.bound_impacts(&g, &d).expect("bounds");
    let own: Vec<&Impact> = bounds.iter().filter(|i| i.group.as_ref() == Some(&sessions_group())).collect();
    assert_eq!(own, [&inserted(sessions_group(), 2)]);
    let swapped = mat(&b, &replay_ops(true), replay());
    assert_eq!(swapped.change_digest().expect("d"), m.change_digest().expect("d"));
    assert_eq!(swapped.groups(&b, &d).expect("groups"), g);
    let syn = Session::unattributed(vec![key("places", "p7")], vec![key("places", "p5")], T1B_MS).expect("syn");
    let syn_id = syn.id().expect("id").to_hex();
    assert!(m.rows.iter().any(|r| r.table == "_sessions" && r.id == syn_id));
    let no_syn = mat(&b, &replay_ops(false)[..6], replay());
    assert!(!no_syn.rows.iter().any(|r| r.table == "_sessions" && r.id == syn_id));
}

#[test]
fn masked_confirm_is_listed_and_readable_confirm_is_not() {
    let b = base();
    let m = mat(&b, &confirm_ops(true), local_a());
    let keys: Vec<(&str, &str)> = m.rows.iter().map(|r| (r.table.as_str(), r.id.as_str())).collect();
    assert!(keys.contains(&("_claims", "c-mask")));
    assert!(!keys.contains(&("_claims", "c-ok")));
    assert!(!keys.contains(&("_reports", "r1")));
    let g = m.groups(&b, &dims()).expect("groups");
    assert_eq!(cells(&g, "_claims", None), [0, 1, 0, 0, 0, 0]);
    let held_report = Version::Held(rec("_reports", "r2", &[("body", Value::Bytes(vec![2]))], 0x23));
    assert!(guard::excluded("_reports", None, Some(&held_report)));
    assert!(guard::excluded("_reports", None, Some(&Version::Masked(h(9)))));
    assert!(!guard::excluded("_claims", None, Some(&Version::Masked(h(9)))));
    let held_confirm = Version::Held(rec("_claims", "c", &[("kind", s("confirm"))], 0x24));
    assert!(!guard::excluded("_claims", None, Some(&held_confirm)));
    let edit = full("_claims", "c", &[("kind", s("confirm"))], 0x25);
    assert!(!guard::excluded("_claims", Some(&edit), Some(&edit)));
}

#[test]
fn a_qualifying_confirmation_leaves_the_report_body_unchanged() {
    let b = base();
    let d = dims();
    let bodies: Vec<Vec<u8>> = [true, false]
        .into_iter()
        .map(|with| {
            let m = mat(&b, &confirm_ops(with), local_a());
            let g = m.groups(&b, &d).expect("groups");
            guard::encode_report(&report_of(&m, g, Entry::Commit)).expect("report")
        })
        .collect();
    assert_eq!(bodies[0], bodies[1]);
}

#[test]
fn revert_with_a_masked_reverts_row() {
    let m = mat(&Snapshot::new(), &revert_ops(), Committer::Local(sid(&header_r())));
    assert_eq!(m.nominal.kind, OpKind::Revert);
    assert_eq!(m.revert_sessions, [h(0x77)]);
    assert!(!m.revert_semantics);
    assert!(m.rows.iter().any(|r| r.table == "_reverts" && r.id == "66".repeat(32)));
    let readable_only: Vec<WriteOp> = revert_ops().into_iter().take(2).collect();
    let ok = mat(&Snapshot::new(), &readable_only, Committer::Local(sid(&header_r())));
    assert!(ok.revert_semantics);
    assert_eq!(ok.revert_sessions, m.revert_sessions);
    assert_ne!(ok.change_digest().expect("d"), m.change_digest().expect("d"));
}

#[test]
fn budget_184_and_the_full_step_with_its_header() {
    let m = mat(&budget_base(), &budget_ops(), local_a());
    let data: Vec<_> = m.rows.iter().filter(|r| r.table == "t").cloned().collect();
    let three = guard::budget_of(&data).expect("budget");
    assert_eq!((three.objects, three.bytes), (3, 184));
    let head = header_a().encode().expect("header").len();
    let all = m.budget().expect("budget");
    assert_eq!(all.objects, 4);
    assert_eq!(all.bytes, 184 + i64::try_from(head).expect("len"));
}

#[test]
fn purge_held_counts_zero_bytes_and_a_hidden_delete_counts_in_the_unknown_group() {
    let mut b = budget_base();
    b.insert(key("t", "r9"), Version::Masked(h(0x99)));
    let held = Version::Held(rec("t", "r2", &[("a", s(&"y".repeat(126)))], 0x35));
    let ops = [ins(header_a()), WriteOp::Replace(key("t", "r2"), held), WriteOp::Delete(key("t", "r9"))];
    let m = mat(&b, &ops, local_a());
    let data: Vec<_> = m.rows.iter().filter(|r| r.table == "t").cloned().collect();
    let budget = guard::budget_of(&data).expect("budget");
    assert_eq!((budget.objects, budget.bytes), (2, 0));
    let g = m.groups(&b, &Dims::new()).expect("groups");
    assert_eq!(cells(&g, "t", None), [0, 0, 0, 1, 1, 0]);
    assert_eq!(cells(&g, "t", empty_dims()), [2, 0, 1, 0, 0, 1]);
    let patch_held = WriteOp::Patch {
        key: key("t", "r2"),
        set: vec![],
        unset: vec![],
    };
    let then = [ins(header_a()), WriteOp::Replace(key("t", "r2"), Version::Masked(h(0x98))), patch_held];
    assert_eq!(code(&guard::materialize(&b, &then, local_a()).unwrap_err()), "Invalid");
}

#[test]
fn empty_operation_nonce_only_and_delete_then_insert() {
    let b = base();
    let d = dims();
    let head = ins(header_a());
    let empty = mat(&b, std::slice::from_ref(&head), local_a());
    assert!(empty.is_noop());
    assert_eq!(empty.rows.len(), 1);
    let same = WriteOp::Patch {
        key: key("places", "p1"),
        set: vec![Field {
            name: "region".to_owned(),
            nonce: [0x99; 16],
            value: s("east"),
        }],
        unset: vec![],
    };
    assert!(mat(&b, &[head.clone(), same], local_a()).is_noop());
    let renonce = WriteOp::Replace(key("places", "p1"), full("places", "p1", &[("region", s("east")), ("name", s("a"))], 0x41));
    let m = mat(&b, &[head.clone(), renonce], local_a());
    assert!(!m.is_noop());
    assert_eq!(m.rows.len(), 2);
    assert_eq!(cells(&m.groups(&b, &d).expect("groups"), "places", region("east")), [3, 0, 1, 0, 0, 3]);
    let back = ins(rec("places", "p1", &[("region", s("east")), ("name", s("a"))], 0x01));
    let again = mat(&b, &[head.clone(), WriteOp::Delete(key("places", "p1")), back], local_a());
    assert!(again.is_noop());
    let other = ins(rec("places", "p1", &[("region", s("east")), ("name", s("z"))], 0x42));
    let changed = mat(&b, &[head, WriteOp::Delete(key("places", "p1")), other], local_a());
    let places: Vec<RowKind> = changed.rows.iter().filter(|r| r.table == "places").map(guard::Row::kind).collect();
    assert_eq!(places, [RowKind::Modify]);
    let replay_empty = mat(&b, &[], replay());
    assert!(replay_empty.nominal.synthetic);
    assert!(replay_empty.is_noop());
    assert_eq!(replay_empty.rows.len(), 1);
}

#[test]
fn absence_is_not_deletion_and_the_local_session_must_be_a_new_header() {
    let b = base();
    let m = mat(&b, &[ins(header_a()), move_p1()], local_a());
    assert!(m.rows.iter().all(|r| r.after.is_some()));
    assert_eq!(code(&guard::materialize(&b, &[move_p1()], local_a()).unwrap_err()), "Invalid");
    let dup = [WriteOp::Insert(key("places", "p1"), Version::Masked(h(1)))];
    assert_eq!(code(&guard::materialize(&b, &dup, replay()).unwrap_err()), "Invalid");
    let gone = [WriteOp::Delete(key("places", "p9"))];
    assert_eq!(code(&guard::materialize(&b, &gone, replay()).unwrap_err()), "Invalid");
    let wrong = [WriteOp::Insert(key("places", "p8"), full("places", "p9", &[("a", s("x"))], 1))];
    assert_eq!(code(&guard::materialize(&b, &wrong, replay()).unwrap_err()), "Invalid");
}

// ---------------------------------------------------------------- session rows, digest and body stability

fn sessions_rows(m: &Materialized) -> Vec<String> {
    m.rows.iter().filter(|r| r.table == "_sessions").map(|r| r.id.clone()).collect()
}

#[test]
fn replay_confirmation_and_report_leave_digest_and_body_unchanged() {
    let b = base();
    let with = mat(&b, &confirm_ops(true), replay());
    let without = mat(&b, &confirm_ops(false), replay());
    assert!(with.rows.iter().any(|r| r.table == "_sessions" && r.id != header_a().id), "c-mask and p3 are undeclared");
    assert_eq!(with.change_digest().expect("d"), without.change_digest().expect("d"));
    assert_eq!(replay_report_body(&with, &b), replay_report_body(&without, &b));
    assert_eq!(sessions_rows(&with), sessions_rows(&without));
    let declared = header("kim", "ticket-3", 0xE0, SessionKind::Work, &[("_claims", "c-mask"), ("places", "p3")], &[]);
    for with_confirm in [true, false] {
        let mut ops = vec![ins(declared.clone())];
        ops.extend(confirm_ops(with_confirm).into_iter().skip(1));
        let m = mat(&b, &ops, replay());
        assert!(!m.nominal.synthetic);
        assert_eq!(sessions_rows(&m), std::slice::from_ref(&declared.id), "a confirmation or report makes no synthetic header");
    }
}

#[test]
fn a_header_put_back_or_not_new_declares_nothing() {
    let b = base();
    let fresh = mat(&b, &[ins(header_a()), move_p1()], replay());
    assert_eq!(fresh.nominal.session, sid(&header_a()));
    assert_eq!(sessions_rows(&fresh), [header_a().id]);
    let back = put_back(&b);
    assert!(back.nominal.synthetic, "a header seen on the chain before does not declare");
    assert_eq!(sessions_rows(&back).len(), 2);
    assert!(sessions_rows(&back).contains(&header_a().id));
    let mut replaced = b.clone();
    let earlier = header("kim", "ticket-1", 0xA1, SessionKind::Work, &[("places", "p1"), ("places", "p6")], &[("places", "p2", "mistake")]);
    assert_eq!(earlier.id, header_a().id);
    replaced.insert(key("_sessions", &earlier.id), Version::Full(earlier));
    let ops = [WriteOp::Replace(key("_sessions", &header_a().id), Version::Full(header_a())), move_p1()];
    let again = mat(&replaced, &ops, replay());
    assert!(again.nominal.synthetic, "a header present before the step does not declare");
    let other = BTreeSet::from(["00".repeat(32)]);
    let unrelated = mat(&b, &[ins(header_a()), move_p1()], Committer::Replay { time_ms: T1B_MS, on_chain: other });
    assert_eq!(unrelated.nominal.session, sid(&header_a()));
}

fn system<T: SystemRecord>(v: &T, seed: u8) -> Record {
    let mut i = 0;
    v.to_record(&mut || {
        i += 1;
        Ok::<Nonce, cretula::Error>(nonce(seed, i - 1))
    })
    .expect("system record")
}

#[test]
fn a_real_header_owns_its_reverts_and_adopts() {
    let b = base();
    let head = header("kim", "ticket-4", 0xF0, SessionKind::Work, &[], &[]);
    let revert = system(
        &Revert {
            session: h(0x77),
            by_session: sid(&head),
            reason: "mistake".to_owned(),
        },
        0xF1,
    );
    let adopt = system(
        &Adopt {
            from: h(0x78),
            kind: AdoptKind::Write,
            table: "places".to_owned(),
            id: "p1".to_owned(),
            field: None,
            to: sid(&head),
            by: sid(&head),
            reason: None,
            supersedes: None,
        },
        0xF2,
    );
    for r in [revert, adopt] {
        let table = r.table.clone();
        let m = mat(&b, &[ins(head.clone()), ins(r)], replay());
        assert_eq!(m.nominal.session, sid(&head), "{table}");
        assert!(!m.nominal.synthetic, "{table}");
        let tables: Vec<&str> = m.rows.iter().map(|x| x.table.as_str()).collect();
        assert_eq!(tables, [table.as_str(), "_sessions"], "no synthetic header for {table}");
    }
}

#[test]
fn a_readable_but_broken_reverts_row_breaks_the_revert_semantics() {
    let broken = rec("_reverts", &"ab".repeat(32), &[("session", s("x"))], 0xF3);
    let m = mat(&Snapshot::new(), &[ins(header_r()), ins(broken)], Committer::Local(sid(&header_r())));
    assert!(!m.revert_semantics);
    assert!(m.revert_sessions.is_empty());
}
