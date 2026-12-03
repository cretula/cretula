// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Pure rule evaluator. Stand-ins only. No store, no testimony files.
//!
//! Test hashes are fixed byte patterns, not keys. Nothing here reads `~/.ssh`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use cretula::ce::Value;
use cretula::hash::sha256::sha256;
use cretula::Hash;
use cretula::rules::{
    find_pin_cycle, grade, host_prepare, parse_path, ActorFamily, Bound, ClaimCond, ClaimFact, ClaimsView, Cmp,
    Cond, HostCandidate, HostCheck, HostInput, HostOutput, Level, NoUpstream, NodeWhy, OpenCond, Outcome,
    PerRefCond, Pin, PinCycle, PinEdge, PinRef, Policy, PolicyFault, PolicyLimit, RecordView, Slot, Subject,
    Target, Truth, UpstreamView, View, Writers, CODE_ABSENT, CODE_FAIL, CODE_LIMIT, CODE_MISMATCH, CODE_PASS,
    CODE_STALE, CODE_UNKNOWN, CODE_UNREAD, POLICY_DOMAIN,
};

fn hid(n: u8) -> Hash {
    let mut raw = [0u8; 32];
    raw[31] = n;
    Hash(raw)
}

fn filler_id(n: u16) -> Hash {
    let mut raw = [0u8; 32];
    raw[0] = u8::try_from(n >> 8).unwrap_or(0);
    raw[1] = u8::try_from(n & 0xff).unwrap_or(0);
    raw[2] = 1;
    Hash(raw)
}

fn policy1(req: Cond) -> Policy {
    Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(req) },
        ],
        Vec::new(),
        BTreeMap::new(),
    )
    .unwrap_or_else(|err| panic!("policy: {err}"))
}

fn field_eq(path: &str, value: Value) -> Cond {
    Cond::Field { path: parse_path(path).unwrap_or_else(|err| panic!("{err}")), cmp: Cmp::Eq(value) }
}

fn field_ne(path: &str, value: Value) -> Cond {
    Cond::Field { path: parse_path(path).unwrap_or_else(|err| panic!("{err}")), cmp: Cmp::Ne(value) }
}

#[derive(Clone)]
struct Rec {
    hash: Hash,
    readable: bool,
    fields: BTreeMap<String, Slot>,
    refs: BTreeMap<String, View<Vec<String>>>,
    pins: View<Vec<Pin>>,
}

impl Rec {
    fn new() -> Self {
        Self {
            hash: hid(1),
            readable: true,
            fields: BTreeMap::new(),
            refs: BTreeMap::new(),
            pins: View::Ready(Vec::new()),
        }
    }

    fn field(name: &str, slot: Slot) -> Self {
        let mut rec = Self::new();
        rec.fields.insert(name.to_owned(), slot);
        rec
    }
}

impl RecordView for Rec {
    fn table(&self) -> &str {
        "t"
    }
    fn id(&self) -> &str {
        "i"
    }
    fn content_hash(&self) -> Hash {
        self.hash
    }
    fn readable(&self) -> bool {
        self.readable
    }
    fn field(&self, name: &str) -> Slot {
        self.fields.get(name).cloned().unwrap_or(Slot::Missing)
    }
    fn refs(&self, ns: &str) -> View<Vec<String>> {
        self.refs.get(ns).cloned().unwrap_or(View::Ready(Vec::new()))
    }
    fn pins(&self) -> View<Vec<Pin>> {
        self.pins.clone()
    }
}

struct Masked;

impl RecordView for Masked {
    fn table(&self) -> &str {
        "t"
    }
    fn id(&self) -> &str {
        "i"
    }
    fn content_hash(&self) -> Hash {
        hid(1)
    }
    fn readable(&self) -> bool {
        false
    }
    fn field(&self, _: &str) -> Slot {
        panic!("field on an unreadable record");
    }
    fn refs(&self, _: &str) -> View<Vec<String>> {
        panic!("refs on an unreadable record");
    }
    fn pins(&self) -> View<Vec<Pin>> {
        panic!("pins on an unreadable record");
    }
}

struct Boom;

impl ClaimsView for Boom {
    fn load(&self) -> View<Vec<ClaimFact>> {
        panic!("load");
    }
    fn writers(&self, _: &str, _: &str) -> View<Writers> {
        panic!("writers");
    }
    fn family(&self, _: &str) -> ActorFamily {
        panic!("family");
    }
    fn role(&self, _: &str) -> Option<String> {
        panic!("role");
    }
}

struct Bag {
    claims: View<Vec<ClaimFact>>,
    writers: View<Writers>,
    families: BTreeMap<String, ActorFamily>,
    roles: BTreeMap<String, String>,
    loads: AtomicUsize,
}

impl Bag {
    fn new(claims: Vec<ClaimFact>) -> Self {
        Self {
            claims: View::Ready(claims),
            writers: View::Ready(Writers::Families(BTreeSet::new())),
            families: BTreeMap::new(),
            roles: BTreeMap::new(),
            loads: AtomicUsize::new(0),
        }
    }
}

impl ClaimsView for Bag {
    fn load(&self) -> View<Vec<ClaimFact>> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        self.claims.clone()
    }
    fn writers(&self, _: &str, _: &str) -> View<Writers> {
        self.writers.clone()
    }
    fn family(&self, actor: &str) -> ActorFamily {
        self.families.get(actor).cloned().unwrap_or(ActorFamily::Missing)
    }
    fn role(&self, actor: &str) -> Option<String> {
        self.roles.get(actor).cloned()
    }
}

struct Ups {
    targets: BTreeMap<(String, String), Target>,
    seen: Mutex<Vec<(String, String)>>,
}

impl Ups {
    fn new() -> Self {
        Self { targets: BTreeMap::new(), seen: Mutex::new(Vec::new()) }
    }
}

impl UpstreamView for Ups {
    fn content_hash(&self, table: &str, id: &str) -> Target {
        self.seen.lock().unwrap_or_else(|err| err.into_inner()).push((table.to_owned(), id.to_owned()));
        self.targets.get(&(table.to_owned(), id.to_owned())).copied().unwrap_or(Target::Absent)
    }
}

struct PanicUp;

impl UpstreamView for PanicUp {
    fn content_hash(&self, _: &str, _: &str) -> Target {
        panic!("upstream");
    }
}

fn ver(hash: Hash) -> Subject {
    Subject::Version { table: "t".into(), id: "i".into(), content_hash: hash }
}

fn fact(id: u8, kind: &str, actor: &str, valid_ms: i64, subject: Subject, body: Vec<(String, Value)>) -> ClaimFact {
    ClaimFact {
        id: hid(id),
        kind: Some(kind.to_owned()),
        actor: actor.to_owned(),
        valid_ms,
        subject,
        body,
        spec: None,
        counts: true,
        readable: true,
        batches: Vec::new(),
    }
}

fn filler(n: u16) -> ClaimFact {
    ClaimFact {
        id: filler_id(n),
        kind: Some("other".into()),
        actor: "x".into(),
        valid_ms: 0,
        subject: Subject::Change(Hash::ZERO),
        body: Vec::new(),
        spec: None,
        counts: true,
        readable: true,
        batches: Vec::new(),
    }
}

fn claim_cond(kind: &str, bound: Bound, count_ge: u32) -> Cond {
    Cond::Claim(ClaimCond {
        kind: kind.to_owned(),
        bound,
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge,
        distinct_families: None,
    })
}

fn run(rec: &Rec, bag: &Bag, up: &dyn UpstreamView, policy: &Policy) -> Outcome {
    grade(rec, bag, up, Some(policy))
}

fn node(o: &Outcome) -> &NodeWhy {
    match o {
        Outcome::Graded(why) => &why.levels[0].node,
        other => panic!("not graded: {other:?}"),
    }
}

fn assert_truth(o: &Outcome, truth: Truth) {
    let n = node(o);
    assert_eq!(n.truth, truth, "{n:?}");
}

#[test]
fn all_empty_is_pass() {
    let policy = policy1(Cond::All(Vec::new()));
    let o = run(&Rec::new(), &Bag::new(Vec::new()), &NoUpstream, &policy);
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).op, "all");
    assert_eq!(node(&o).code, CODE_PASS);
    match &o {
        Outcome::Graded(why) => assert_eq!(why.level, 1),
        other => panic!("{other:?}"),
    }
}

#[test]
fn any_empty_is_fail() {
    let policy = policy1(Cond::Any(Vec::new()));
    let o = run(&Rec::new(), &Bag::new(Vec::new()), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
    match &o {
        Outcome::Graded(why) => assert_eq!(why.level, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn not_unknown_stays_unknown() {
    let rec = Rec::field("status", Slot::Unreadable);
    let policy = policy1(Cond::Not(Box::new(field_eq("status", Value::Str("ok".into())))));
    let o = run(&rec, &Bag::new(Vec::new()), &NoUpstream, &policy);
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNKNOWN);
    assert_eq!(node(&o).children[0].code, CODE_UNREAD);
}

#[test]
fn not_limit_stays_limit() {
    let rec = big_list(4097);
    let inner = Cond::Count { path: parse_path("items[]").unwrap(), ge: 0, le: 100_000 };
    let policy = policy1(Cond::Not(Box::new(inner)));
    let o = grade(&rec, &Boom, &NoUpstream, Some(&policy));
    assert_truth(&o, Truth::Limit);
    assert_eq!(node(&o).code, CODE_LIMIT);
    assert_eq!(node(&o).children[0].truth, Truth::Limit);
}

#[test]
fn missing_is_not_null() {
    let missing = Rec::new();
    let present = Rec::field("note", Slot::Value(Value::Null));
    let eq_null = policy1(field_eq("note", Value::Null));
    let no_null = policy1(Cond::NoField { path: parse_path("note").unwrap(), eq: Value::Null });
    let miss_eq = run(&missing, &Bag::new(Vec::new()), &NoUpstream, &eq_null);
    let miss_no = run(&missing, &Bag::new(Vec::new()), &NoUpstream, &no_null);
    assert_truth(&miss_eq, Truth::Fail);
    assert_eq!(node(&miss_eq).notes, vec!["missing".to_owned()]);
    assert_eq!(node(&miss_eq).code, CODE_FAIL);
    assert_truth(&miss_no, Truth::Pass);
    let has_eq = run(&present, &Bag::new(Vec::new()), &NoUpstream, &eq_null);
    let has_no = run(&present, &Bag::new(Vec::new()), &NoUpstream, &no_null);
    assert_truth(&has_eq, Truth::Pass);
    assert_truth(&has_no, Truth::Fail);
    assert_eq!(node(&has_no).code, CODE_MISMATCH);
}

#[test]
fn numbers_are_not_equal() {
    let cases = [
        (Value::Int(1), Truth::Pass),
        (Value::Num("1.0".into()), Truth::Fail),
        (Value::Str("1".into()), Truth::Fail),
    ];
    let policy = policy1(field_eq("n", Value::Int(1)));
    for (value, truth) in cases {
        let rec = Rec::field("n", Slot::Value(value));
        let o = run(&rec, &Bag::new(Vec::new()), &NoUpstream, &policy);
        assert_truth(&o, truth);
    }
    let rec = Rec::field("n", Slot::Value(Value::Num("1.0".into())));
    let no = policy1(Cond::NoField { path: parse_path("n").unwrap(), eq: Value::Int(1) });
    assert_truth(&run(&rec, &Bag::new(Vec::new()), &NoUpstream, &no), Truth::Pass);
}

#[test]
fn no_field_unreadable_is_unknown() {
    let rec = Rec::field("n", Slot::Unreadable);
    let policy = policy1(Cond::NoField { path: parse_path("n").unwrap(), eq: Value::Int(1) });
    let o = grade(&rec, &Boom, &NoUpstream, Some(&policy));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);
    assert_eq!(node(&o).notes, vec!["unread".to_owned()]);
}

#[test]
fn field_count_and_path() {
    let list = Value::List(vec![Value::Str("ok".into()), Value::Str("ok".into())]);
    let rec = Rec::field("items", Slot::Value(list));
    let eq = policy1(field_eq("items[]", Value::Str("ok".into())));
    assert_truth(&run(&rec, &Bag::new(Vec::new()), &NoUpstream, &eq), Truth::Pass);
    let mixed = Rec::field(
        "items",
        Slot::Value(Value::List(vec![Value::Str("ok".into()), Value::Str("bad".into())])),
    );
    let bad = run(&mixed, &Bag::new(Vec::new()), &NoUpstream, &eq);
    assert_truth(&bad, Truth::Fail);
    assert_eq!(node(&bad).code, CODE_MISMATCH);
    let count = policy1(Cond::Count { path: parse_path("items[]").unwrap(), ge: 2, le: 2 });
    assert_truth(&run(&rec, &Bag::new(Vec::new()), &NoUpstream, &count), Truth::Pass);
    let high = policy1(Cond::Count { path: parse_path("items[]").unwrap(), ge: 3, le: 3 });
    let fail = run(&rec, &Bag::new(Vec::new()), &NoUpstream, &high);
    assert_truth(&fail, Truth::Fail);
    assert_eq!(node(&fail).notes, vec!["count".to_owned()]);
    let zero = policy1(Cond::Count { path: parse_path("missing[]").unwrap(), ge: 0, le: 0 });
    assert_truth(&grade(&Rec::new(), &Boom, &NoUpstream, Some(&zero)), Truth::Pass);
    let ne = policy1(field_ne("items[]", Value::Str("no".into())));
    assert_truth(&run(&rec, &Bag::new(Vec::new()), &NoUpstream, &ne), Truth::Pass);
    let nested = Rec::field(
        "meta",
        Slot::Value(Value::Map(vec![(
            "child".into(),
            Value::List(vec![Value::Str("ok".into()), Value::Str("ok".into())]),
        )])),
    );
    let deep = policy1(field_eq("meta.child[]", Value::Str("ok".into())));
    assert_truth(&run(&nested, &Bag::new(Vec::new()), &NoUpstream, &deep), Truth::Pass);
    assert!(parse_path("a.b[].c").is_ok());
    assert_eq!(parse_path("a.b.c.d.e.f.g.h.i"), Err(PolicyFault::BadPath));
    assert_eq!(parse_path(""), Err(PolicyFault::BadPath));
}

#[test]
fn kleene_and_implies() {
    let unread = Rec::field("a", Slot::Unreadable);
    let pass_rec = Rec::field("a", Slot::Value(Value::Bool(true)));
    let fail_rec = Rec::field("a", Slot::Value(Value::Bool(false)));
    let yes = field_eq("a", Value::Bool(true));
    let no = field_eq("a", Value::Bool(false));
    let both_bad = Rec::field("a", Slot::Value(Value::Bool(true)));
    let absorbed = policy1(Cond::All(vec![
        field_eq("a", Value::Bool(false)),
        Cond::Not(Box::new(field_eq("missing", Value::Null))),
    ]));
    let o = grade(&both_bad, &Boom, &NoUpstream, Some(&absorbed));
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children.len(), 2);
    let any_pass = policy1(Cond::Any(vec![yes.clone(), field_eq("missing", Value::Null)]));
    assert_truth(&grade(&pass_rec, &Boom, &NoUpstream, Some(&any_pass)), Truth::Pass);
    let only_unread = policy1(Cond::All(vec![yes.clone()]));
    assert_truth(&grade(&unread, &Boom, &NoUpstream, Some(&only_unread)), Truth::Unknown);
    let neg_pass = policy1(Cond::Not(Box::new(yes.clone())));
    assert_truth(&grade(&pass_rec, &Boom, &NoUpstream, Some(&neg_pass)), Truth::Fail);
    assert_truth(&grade(&fail_rec, &Boom, &NoUpstream, Some(&policy1(Cond::Not(Box::new(yes.clone()))))), Truth::Pass);
    let imp_ff = policy1(Cond::Implies(Box::new(no.clone()), Box::new(no.clone())));
    let ff = grade(&pass_rec, &Boom, &NoUpstream, Some(&imp_ff));
    assert_truth(&ff, Truth::Pass);
    assert_eq!(node(&ff).children[0].truth, Truth::Fail);
    let imp_tf = policy1(Cond::Implies(Box::new(yes.clone()), Box::new(no)));
    assert_truth(&grade(&pass_rec, &Boom, &NoUpstream, Some(&imp_tf)), Truth::Fail);
    let imp_uf = policy1(Cond::Implies(Box::new(yes), Box::new(field_eq("a", Value::Bool(true)))));
    assert_truth(&grade(&unread, &Boom, &NoUpstream, Some(&imp_uf)), Truth::Unknown);
}

#[test]
fn fail_absorbs_limit_and_pass_absorbs_limit() {
    let mut rec = big_list(4097);
    rec.fields.insert("ok".into(), Slot::Value(Value::Bool(false)));
    let limit = Cond::Count { path: parse_path("items[]").unwrap(), ge: 0, le: 100_000 };
    let all = policy1(Cond::All(vec![field_eq("ok", Value::Bool(true)), limit.clone()]));
    let o = grade(&rec, &Boom, &NoUpstream, Some(&all));
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[1].truth, Truth::Limit);
    rec.fields.insert("ok".into(), Slot::Value(Value::Bool(true)));
    let any = policy1(Cond::Any(vec![field_eq("ok", Value::Bool(true)), limit]));
    assert_truth(&grade(&rec, &Boom, &NoUpstream, Some(&any)), Truth::Pass);
}

#[test]
fn not_claim_unreadable_does_not_pass() {
    let policy = policy1(Cond::NotClaim { kind: "audit".into() });
    let rec = Rec::new();
    let mut bag = Bag::new(Vec::new());
    bag.claims = View::Unreadable;
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_ne!(node(&o).truth, Truth::Pass);
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);

    let mut hidden = fact(1, "audit", "a", 1, ver(hid(1)), Vec::new());
    hidden.readable = false;
    hidden.kind = None;
    let o = run(&rec, &Bag::new(vec![hidden]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Unknown);

    let other = fact(2, "note", "a", 1, ver(hid(1)), Vec::new());
    let mut other = other;
    other.readable = false;
    let o = run(&rec, &Bag::new(vec![other]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Pass);

    let hit = fact(3, "audit", "a", 1, ver(hid(9)), Vec::new());
    let o = run(&rec, &Bag::new(vec![hit.clone()]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).claims, vec![hit.id]);

    let mut ignored = hit;
    ignored.counts = false;
    ignored.id = hid(4);
    assert_truth(&run(&rec, &Bag::new(vec![ignored]), &NoUpstream, &policy), Truth::Pass);

    let mut unread_ignored = fact(5, "audit", "a", 1, ver(hid(1)), Vec::new());
    unread_ignored.readable = false;
    unread_ignored.counts = false;
    assert_truth(&run(&rec, &Bag::new(vec![unread_ignored]), &NoUpstream, &policy), Truth::Pass);

    let mut unread_same = fact(6, "audit", "a", 1, ver(hid(1)), Vec::new());
    unread_same.readable = false;
    assert_truth(&run(&rec, &Bag::new(vec![unread_same]), &NoUpstream, &policy), Truth::Unknown);
}

#[test]
fn no_open_unreadable_does_not_pass() {
    let open = OpenCond {
        open: "finding".into(),
        close: "finding_close".into(),
        close_roles: vec!["reviewer".into()],
        severity_in: vec![Value::Str("blocker".into())],
    };
    let policy = policy1(Cond::NoOpen(open));
    let rec = Rec::new();
    let mut bag = Bag::new(Vec::new());
    bag.claims = View::Unreadable;
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_ne!(node(&o).truth, Truth::Pass);
    assert_eq!(node(&o).code, CODE_UNREAD);

    let none = run(&rec, &Bag::new(Vec::new()), &NoUpstream, &policy);
    assert_truth(&none, Truth::Pass);

    let mut hidden_open = fact(1, "finding", "a", 1, ver(hid(1)), vec![("severity".into(), Value::Str("blocker".into()))]);
    hidden_open.readable = false;
    hidden_open.kind = None;
    assert_truth(&run(&rec, &Bag::new(vec![hidden_open]), &NoUpstream, &policy), Truth::Unknown);

    let mut other = fact(2, "note", "a", 1, ver(hid(1)), Vec::new());
    other.readable = false;
    assert_truth(&run(&rec, &Bag::new(vec![other]), &NoUpstream, &policy), Truth::Pass);

    let opened = fact(
        3,
        "finding",
        "a",
        1,
        ver(hid(2)),
        vec![("severity".into(), Value::Str("blocker".into()))],
    );
    let o = run(&rec, &Bag::new(vec![opened.clone()]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);

    let minor = fact(4, "finding", "a", 1, ver(hid(2)), vec![("severity".into(), Value::Str("minor".into()))]);
    assert_truth(&run(&rec, &Bag::new(vec![minor]), &NoUpstream, &policy), Truth::Pass);

    let mut close = fact(5, "finding_close", "b", 2, Subject::Claim(opened.id), Vec::new());
    let mut bag = Bag::new(vec![opened.clone(), close.clone()]);
    bag.roles.insert("b".into(), "reviewer".into());
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).claims, vec![opened.id, close.id]);

    bag.roles.insert("b".into(), "author".into());
    assert_truth(&run(&rec, &bag, &NoUpstream, &policy), Truth::Fail);

    close.readable = false;
    close.kind = Some("finding_close".into());
    let mut bag = Bag::new(vec![opened.clone(), close]);
    bag.roles.insert("b".into(), "reviewer".into());
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
    assert_eq!(node(&o).claims, vec![opened.id]);

    let mut kindless = fact(6, "finding", "c", 1, ver(hid(3)), Vec::new());
    kindless.readable = false;
    kindless.kind = None;
    let o = run(&rec, &Bag::new(vec![opened, kindless]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
}

#[test]
fn no_open_fail_absorbs_unreadable() {
    let open = OpenCond {
        open: "finding".into(),
        close: "finding_close".into(),
        close_roles: vec!["reviewer".into()],
        severity_in: vec![Value::Str("blocker".into())],
    };
    let policy = policy1(Cond::NoOpen(open.clone()));
    let rec = Rec::new();
    let opened = fact(
        3,
        "finding",
        "a",
        1,
        ver(hid(2)),
        vec![("severity".into(), Value::Str("blocker".into()))],
    );
    let mut hidden = fact(7, "finding", "c", 1, ver(hid(3)), Vec::new());
    hidden.readable = false;
    let o = run(&rec, &Bag::new(vec![opened.clone(), hidden.clone()]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
    assert_eq!(node(&o).claims, vec![opened.id]);

    // Not(Fail) is Pass. An early Unknown would stay Unknown under Not.
    let not_policy = policy1(Cond::Not(Box::new(Cond::NoOpen(open))));
    assert_truth(&run(&rec, &Bag::new(vec![opened.clone(), hidden.clone()]), &NoUpstream, &not_policy), Truth::Pass);

    let close = fact(5, "finding_close", "b", 2, Subject::Claim(opened.id), Vec::new());
    let mut bag = Bag::new(vec![opened.clone(), close, hidden.clone()]);
    bag.roles.insert("b".into(), "reviewer".into());
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);

    let still_open = fact(
        8,
        "finding",
        "d",
        1,
        ver(hid(4)),
        vec![("severity".into(), Value::Str("blocker".into()))],
    );
    let close = fact(5, "finding_close", "b", 2, Subject::Claim(opened.id), Vec::new());
    let mut bag = Bag::new(vec![opened.clone(), still_open.clone(), close.clone(), hidden]);
    bag.roles.insert("b".into(), "reviewer".into());
    let o = run(&rec, &bag, &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
    assert_eq!(node(&o).claims, vec![opened.id, close.id, still_open.id]);
}

#[test]
fn claim_matrix() {
    let rec = Rec::new();
    let ok = fact(1, "audit", "ann", 1, ver(hid(1)), vec![("result".into(), Value::Str("pass".into()))]);
    let mut cond = ClaimCond {
        kind: "audit".into(),
        bound: Bound::Content,
        eq: vec![("result".into(), Value::Str("pass".into()))],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    };
    let o = run(&rec, &Bag::new(vec![ok.clone()]), &NoUpstream, &policy1(Cond::Claim(cond.clone())));
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).claims, vec![ok.id]);

    let mut other_hash = ok.clone();
    other_hash.id = hid(2);
    other_hash.subject = ver(hid(9));
    assert_truth(
        &run(&rec, &Bag::new(vec![other_hash.clone()]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Fail,
    );
    cond.bound = Bound::Any;
    assert_truth(
        &run(&rec, &Bag::new(vec![other_hash]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Pass,
    );
    cond.bound = Bound::Content;

    let mut bad_body = ok.clone();
    bad_body.id = hid(3);
    bad_body.body = vec![("result".into(), Value::Str("fail".into()))];
    assert_truth(
        &run(&rec, &Bag::new(vec![bad_body]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Fail,
    );

    let mut consts = BTreeMap::new();
    consts.insert("checker_spec".into(), b"abc".to_vec());
    cond.spec_eq = Some("checker_spec".into());
    let policy = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(Cond::Claim(cond.clone())) },
        ],
        Vec::new(),
        consts,
    )
    .unwrap();
    assert_truth(&run(&rec, &Bag::new(vec![ok.clone()]), &NoUpstream, &policy), Truth::Fail);
    let mut with_spec = ok.clone();
    with_spec.spec = Some(b"abc".to_vec());
    assert_truth(&run(&rec, &Bag::new(vec![with_spec.clone()]), &NoUpstream, &policy), Truth::Pass);
    with_spec.spec = Some(b"ab".to_vec());
    with_spec.id = hid(4);
    assert_truth(&run(&rec, &Bag::new(vec![with_spec]), &NoUpstream, &policy), Truth::Fail);

    let a = ok.clone();
    let mut b = ok.clone();
    b.id = hid(5);
    b.actor = "bea".into();
    cond.spec_eq = None;
    cond.count_ge = 2;
    let policy = policy1(Cond::Claim(cond.clone()));
    assert_truth(&run(&rec, &Bag::new(vec![a.clone(), b.clone()]), &NoUpstream, &policy), Truth::Pass);
    b.actor = "ann".into();
    assert_truth(&run(&rec, &Bag::new(vec![a.clone(), b]), &NoUpstream, &policy), Truth::Fail);

    cond.count_ge = 1;
    cond.distinct_families = Some(2);
    let mut bag = Bag::new(vec![a.clone(), {
        let mut c = a.clone();
        c.id = hid(6);
        c.actor = "bea".into();
        c
    }]);
    bag.families.insert("ann".into(), ActorFamily::Named("team-a".into()));
    bag.families.insert("bea".into(), ActorFamily::Named("team-b".into()));
    assert_truth(&run(&rec, &bag, &NoUpstream, &policy1(Cond::Claim(cond.clone()))), Truth::Pass);
    bag.families.insert("bea".into(), ActorFamily::Named("team-a".into()));
    assert_truth(&run(&rec, &bag, &NoUpstream, &policy1(Cond::Claim(cond.clone()))), Truth::Fail);

    let root = hid(8);
    cond.distinct_families = None;
    cond.not_in_batch_with = Some("audit_batch_invalid".into());
    let mut banned = with_batch(ok.clone(), root);
    let invalid = fact(9, "audit_batch_invalid", "sam", 1, Subject::Batch(root), Vec::new());
    assert_truth(
        &run(&rec, &Bag::new(vec![banned.clone(), invalid.clone()]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Fail,
    );
    banned.batches.clear();
    assert_truth(
        &run(&rec, &Bag::new(vec![banned, invalid]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Pass,
    );
    // A counting unreadable ban, or one whose kind was not read, blocks Pass.
    let mut hidden = fact(10, "audit_batch_invalid", "sam", 1, Subject::Batch(root), Vec::new());
    hidden.readable = false;
    let o = run(&rec, &Bag::new(vec![ok.clone(), hidden.clone()]), &NoUpstream, &policy1(Cond::Claim(cond.clone())));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);
    let mut kindless = hidden.clone();
    kindless.id = hid(11);
    kindless.kind = None;
    let o = run(&rec, &Bag::new(vec![ok.clone(), kindless]), &NoUpstream, &policy1(Cond::Claim(cond.clone())));
    assert_truth(&o, Truth::Unknown);
    let mut ignored = hidden.clone();
    ignored.id = hid(12);
    ignored.counts = false;
    assert_truth(
        &run(&rec, &Bag::new(vec![ok.clone(), ignored]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Pass,
    );
    let mut other = fact(13, "note", "sam", 1, Subject::Batch(root), Vec::new());
    other.readable = false;
    assert_truth(
        &run(&rec, &Bag::new(vec![ok.clone(), other]), &NoUpstream, &policy1(Cond::Claim(cond.clone()))),
        Truth::Pass,
    );
    // Already Fail: the ban can only remove candidates, so it stays Fail.
    let o = run(&rec, &Bag::new(vec![hidden]), &NoUpstream, &policy1(Cond::Claim(cond)));
    assert_truth(&o, Truth::Fail);

    let mut dup = ok.clone();
    dup.actor = "other".into();
    let o = run(&rec, &Bag::new(vec![ok.clone(), dup]), &NoUpstream, &policy1(claim_cond("audit", Bound::Content, 1)));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).notes, vec!["duplicate-claim".to_owned()]);
    let same = ok.clone();
    assert_truth(
        &run(&rec, &Bag::new(vec![ok, same]), &NoUpstream, &policy1(claim_cond("audit", Bound::Content, 1))),
        Truth::Pass,
    );
}

fn with_batch(mut claim: ClaimFact, root: Hash) -> ClaimFact {
    claim.batches.push(root);
    claim
}

#[test]
fn writer_superset_blocks_family() {
    let rec = Rec::new();
    let claim = fact(1, "audit", "aud", 1, ver(hid(1)), Vec::new());
    let cond = ClaimCond {
        kind: "audit".into(),
        bound: Bound::Content,
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: true,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    };
    let mut bag = Bag::new(vec![claim]);
    bag.families.insert("aud".into(), ActorFamily::Named("team-b".into()));
    bag.writers = View::Ready(Writers::Families(BTreeSet::from(["team-a".into(), "team-b".into()])));
    assert_truth(&run(&rec, &bag, &NoUpstream, &policy1(Cond::Claim(cond.clone()))), Truth::Fail);
    bag.writers = View::Ready(Writers::Families(BTreeSet::from(["team-a".into()])));
    let o = run(&rec, &bag, &NoUpstream, &policy1(Cond::Claim(cond.clone())));
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).claims, vec![hid(1)]);
    let before = bag.loads.load(Ordering::SeqCst);
    bag.writers = View::Ready(Writers::Unknown);
    let o = run(&rec, &bag, &NoUpstream, &policy1(Cond::Claim(cond)));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).notes, vec!["writer-family".to_owned()]);
    assert_eq!(bag.loads.load(Ordering::SeqCst), before);
}

#[test]
fn per_ref_latest_ignores_older_match() {
    let mut rec = Rec::new();
    rec.refs.insert("source".into(), View::Ready(vec!["a".into()]));
    let older = key_claim(1, "a", 10, "ok");
    let newer = key_claim(2, "a", 20, "bad");
    let policy = policy1(per_ref("ok"));
    let o = run(&rec, &Bag::new(vec![older, newer]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children.len(), 1);
    assert_eq!(node(&o).children[0].claims, vec![hid(2)]);
    assert_eq!(node(&o).children[0].code, CODE_MISMATCH);
    assert_eq!(node(&o).children[0].notes, vec!["key:a".to_owned()]);
}

#[test]
fn per_ref_tie_picks_greater_id() {
    let mut rec = Rec::new();
    rec.refs.insert("source".into(), View::Ready(vec!["a".into()]));
    let low = key_claim(2, "a", 10, "ok");
    let high = key_claim(3, "a", 10, "bad");
    let o = run(&rec, &Bag::new(vec![high, low]), &NoUpstream, &policy1(per_ref("ok")));
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].claims, vec![hid(3)]);
}

#[test]
fn per_ref_edges() {
    let policy = policy1(per_ref("ok"));
    let empty = Rec::new();
    assert_truth(&grade(&empty, &Boom, &NoUpstream, Some(&policy)), Truth::Pass);
    let mut unread_refs = Rec::new();
    unread_refs.refs.insert("source".into(), View::Unreadable);
    let o = grade(&unread_refs, &Boom, &NoUpstream, Some(&policy));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);

    let mut rec = Rec::new();
    rec.refs.insert("source".into(), View::Ready(vec!["a".into()]));
    let o = run(&rec, &Bag::new(Vec::new()), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].code, CODE_ABSENT);

    // A matching readable claim must not Pass while a counting unreadable
    // claim of the same kind might be newer.
    let mut hidden = key_claim(1, "a", 5, "ok");
    hidden.readable = false;
    let shown = key_claim(2, "a", 1, "ok");
    let o = run(&rec, &Bag::new(vec![hidden, shown.clone()]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).children[0].code, CODE_UNREAD);

    // A definite mismatch stays Fail. Fail stops the ladder.
    let mut hidden_new = key_claim(6, "a", 40, "ok");
    hidden_new.readable = false;
    let older_bad = key_claim(7, "a", 1, "bad");
    let o = run(&rec, &Bag::new(vec![hidden_new, older_bad]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].code, CODE_MISMATCH);

    // Another kind is not this claim. An unread kind might be.
    let mut other = key_claim(8, "a", 40, "nope");
    other.kind = Some("note".into());
    other.readable = false;
    assert_truth(&run(&rec, &Bag::new(vec![other, shown.clone()]), &NoUpstream, &policy), Truth::Pass);
    let mut kindless = key_claim(9, "a", 40, "ok");
    kindless.kind = None;
    kindless.readable = false;
    let o = run(&rec, &Bag::new(vec![kindless, shown.clone()]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).children[0].code, CODE_UNREAD);

    // A hidden ban blocks Pass. A mismatch stays Fail.
    let banned_policy = policy1(Cond::PerRef(PerRefCond {
        ns: "source".into(),
        kind: "source_check".into(),
        result: Value::Str("ok".into()),
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: Some("audit_batch_invalid".into()),
    }));
    let mut ban = fact(11, "audit_batch_invalid", "sam", 1, Subject::Batch(hid(8)), Vec::new());
    ban.readable = false;
    let o = run(&rec, &Bag::new(vec![shown.clone(), ban.clone()]), &NoUpstream, &banned_policy);
    assert_truth(&o, Truth::Unknown);
    let bad = key_claim(12, "a", 1, "bad");
    let o = run(&rec, &Bag::new(vec![bad, ban]), &NoUpstream, &banned_policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].code, CODE_MISMATCH);

    let mut ignored = key_claim(5, "a", 9, "ok");
    ignored.readable = false;
    ignored.counts = false;
    let o = run(&rec, &Bag::new(vec![ignored]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].code, CODE_ABSENT);

    let mut zero = Rec::new();
    zero.refs.insert("source".into(), View::Ready(Vec::new()));
    let mut writers = Bag::new(Vec::new());
    writers.writers = View::Ready(Writers::Unknown);
    let flagged = Policy::build(
        one_level(field_eq("n", Value::Bool(true))),
        vec![(
            "mark".into(),
            Cond::PerRef(PerRefCond {
                ns: "source".into(),
                kind: "source_check".into(),
                result: Value::Str("ok".into()),
                eq: Vec::new(),
                spec_eq: None,
                family_not_writer: true,
                not_in_batch_with: None,
            }),
        )],
        BTreeMap::new(),
    )
    .unwrap();
    // Level 1 fails on the missing field. The flag is still graded, and zero refs pass.
    let o = run(&zero, &writers, &NoUpstream, &flagged);
    match &o {
        Outcome::Graded(why) => {
            assert_eq!(why.level, 0);
            assert_eq!(why.flags[0].node.truth, Truth::Pass);
        }
        other => panic!("{other:?}"),
    }

    let a = key_claim(3, "a", 1, "ok");
    let b = key_claim(4, "b", 1, "bad");
    rec.refs.insert("source".into(), View::Ready(vec!["b".into(), "a".into(), "a".into()]));
    let o = run(&rec, &Bag::new(vec![b, a]), &NoUpstream, &policy);
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).children[0].truth, Truth::Pass);
    assert_eq!(node(&o).children[0].notes, vec!["key:a".to_owned()]);
    assert_eq!(node(&o).children[1].notes, vec!["key:b".to_owned()]);
}

fn per_ref(result: &str) -> Cond {
    Cond::PerRef(PerRefCond {
        ns: "source".into(),
        kind: "source_check".into(),
        result: Value::Str(result.into()),
        eq: Vec::new(),
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
    })
}

fn key_claim(id: u8, key: &str, valid_ms: i64, result: &str) -> ClaimFact {
    fact(
        id,
        "source_check",
        "ann",
        valid_ms,
        Subject::Key { ns: "source".into(), key: key.into() },
        vec![("result".into(), Value::Str(result.into()))],
    )
}

#[test]
fn upstream_direct_only() {
    let hash = hid(7);
    let mut rec = Rec::new();
    rec.pins = View::Ready(vec![Pin { table: "en".into(), id: "src".into(), content_hash: hash }]);
    let mut up = Ups::new();
    up.targets.insert(("en".into(), "src".into()), Target::Hash(hash));
    up.targets.insert(("en".into(), "other".into()), Target::Hash(hid(9)));
    let o = run(&rec, &Bag::new(Vec::new()), &up, &policy1(Cond::UpstreamStale));
    assert_truth(&o, Truth::Fail);
    assert_eq!(node(&o).code, CODE_FAIL);
    let seen = up.seen.lock().unwrap_or_else(|err| err.into_inner()).clone();
    assert_eq!(seen, vec![("en".into(), "src".into())]);

    up.targets.insert(("en".into(), "src".into()), Target::Hash(hid(8)));
    let o = run(&rec, &Bag::new(Vec::new()), &up, &policy1(Cond::UpstreamStale));
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).code, CODE_STALE);
    assert_eq!(node(&o).notes, vec!["mismatch:en:src".to_owned()]);
}

#[test]
fn upstream_unread_target_is_stale() {
    let mut rec = Rec::new();
    rec.pins = View::Ready(vec![Pin { table: "en".into(), id: "src".into(), content_hash: hid(1) }]);
    let mut up = Ups::new();
    up.targets.insert(("en".into(), "src".into()), Target::Unreadable);
    let o = run(&rec, &Bag::new(Vec::new()), &up, &policy1(Cond::UpstreamStale));
    assert_truth(&o, Truth::Pass);
    assert_eq!(node(&o).notes, vec!["unread:en:src".to_owned()]);
    up.targets.insert(("en".into(), "src".into()), Target::Absent);
    let o = run(&rec, &Bag::new(Vec::new()), &up, &policy1(Cond::UpstreamStale));
    assert_eq!(node(&o).notes, vec!["absent:en:src".to_owned()]);
}

#[test]
fn upstream_no_pins_is_false() {
    let o = grade(&Rec::new(), &Boom, &PanicUp, Some(&policy1(Cond::UpstreamStale)));
    assert_truth(&o, Truth::Fail);
}

#[test]
fn upstream_pins_unreadable_is_unknown() {
    let mut rec = Rec::new();
    rec.pins = View::Unreadable;
    let o = grade(&rec, &Boom, &PanicUp, Some(&policy1(Cond::UpstreamStale)));
    assert_truth(&o, Truth::Unknown);
    assert_eq!(node(&o).code, CODE_UNREAD);
}

#[test]
fn scan_limit_4096() {
    let policy = policy1(claim_cond("audit", Bound::Any, 1));
    let mut at_cap: Vec<ClaimFact> = (0..4095u16).map(filler).collect();
    at_cap.push(fact(1, "audit", "ann", 1, ver(hid(1)), Vec::new()));
    assert_eq!(at_cap.len(), 4096);
    assert_truth(&run(&Rec::new(), &Bag::new(at_cap), &NoUpstream, &policy), Truth::Pass);
    let none: Vec<ClaimFact> = (0..4096u16).map(filler).collect();
    assert_truth(&run(&Rec::new(), &Bag::new(none), &NoUpstream, &policy), Truth::Fail);
    let over: Vec<ClaimFact> = (0..4097u16).map(filler).collect();
    let o = run(&Rec::new(), &Bag::new(over), &NoUpstream, &policy);
    assert_truth(&o, Truth::Limit);
    assert_eq!(node(&o).code, CODE_LIMIT);
    match &o {
        Outcome::Graded(why) => assert_eq!(why.level, 0),
        other => panic!("{other:?}"),
    }

    let cap = big_list(4096);
    let count = policy1(Cond::Count { path: parse_path("items[]").unwrap(), ge: 4096, le: 4096 });
    assert_truth(&grade(&cap, &Boom, &NoUpstream, Some(&count)), Truth::Pass);
    let over = big_list(4097);
    let wide = policy1(Cond::Count { path: parse_path("items[]").unwrap(), ge: 0, le: 100_000 });
    assert_truth(&grade(&over, &Boom, &NoUpstream, Some(&wide)), Truth::Limit);
}

fn big_list(n: usize) -> Rec {
    Rec::field("items", Slot::Value(Value::List(vec![Value::Null; n])))
}

#[test]
fn ladder_and_flags() {
    let rec = Rec::field("ok", Slot::Value(Value::Bool(true)));
    let policy = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(field_eq("ok", Value::Bool(true))) },
            Level { id: 2, name: "D2".into(), require: Some(field_eq("ok", Value::Bool(false))) },
        ],
        vec![("human".into(), field_eq("ok", Value::Bool(true)))],
        BTreeMap::new(),
    )
    .unwrap();
    let o = grade(&rec, &Boom, &NoUpstream, Some(&policy));
    match &o {
        Outcome::Graded(why) => {
            assert_eq!(why.level, 1);
            assert_eq!(why.name, "D1");
            assert_eq!(why.levels.len(), 2);
            assert_eq!(why.levels[1].node.truth, Truth::Fail);
            assert_eq!(why.flags.len(), 1);
            assert_eq!(why.flags[0].name, "human");
            assert_eq!(why.flags[0].node.truth, Truth::Pass);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn grade_off_and_unreadable() {
    let policy = policy1(field_eq("ok", Value::Bool(true)));
    assert_eq!(grade(&Masked, &Boom, &PanicUp, None), Outcome::Off);
    assert_eq!(grade(&Masked, &Boom, &PanicUp, Some(&policy)), Outcome::Unreadable);
    let o = grade(&Rec::field("ok", Slot::Value(Value::Bool(true))), &Boom, &NoUpstream, Some(&policy));
    assert_truth(&o, Truth::Pass);
}

#[test]
fn spec_hash_stable_and_sensitive() {
    let stale = Cond::UpstreamStale;
    let levels = vec![
        Level { id: 0, name: "D0".into(), require: None },
        Level { id: 1, name: "D1".into(), require: Some(stale.clone()) },
    ];
    let mut consts_a = BTreeMap::new();
    consts_a.insert("b".into(), b"zz".to_vec());
    consts_a.insert("a".into(), b"yy".to_vec());
    let mut consts_b = BTreeMap::new();
    consts_b.insert("a".into(), b"yy".to_vec());
    consts_b.insert("b".into(), b"zz".to_vec());
    let flags_a = vec![("bb".into(), stale.clone()), ("aa".into(), stale.clone())];
    let flags_b = vec![("aa".into(), stale.clone()), ("bb".into(), stale)];
    let left = Policy::build(levels.clone(), flags_a, consts_a).unwrap();
    let right = Policy::build(levels, flags_b, consts_b).unwrap();
    assert_eq!(left.encode(), right.encode());
    assert_eq!(left.spec_hash(), right.spec_hash());
    let again = Policy::decode(&left.encode()).unwrap();
    assert_eq!(again.encode(), left.encode());
    let mut data = POLICY_DOMAIN.to_vec();
    data.extend(left.encode());
    assert_eq!(left.spec_hash(), Hash(sha256(&data)));

    let mut changed = BTreeMap::new();
    changed.insert("a".into(), b"yx".to_vec());
    changed.insert("b".into(), b"zz".to_vec());
    let other = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(Cond::UpstreamStale) },
        ],
        vec![("aa".into(), Cond::UpstreamStale), ("bb".into(), Cond::UpstreamStale)],
        changed,
    )
    .unwrap();
    assert_ne!(other.spec_hash(), left.spec_hash());

    let bytes = left.encode();
    assert_eq!(bytes[12], 12, "upstream tag");
    let mut bad_kind = bytes.clone();
    bad_kind[12] = 99;
    assert_eq!(Policy::decode(&bad_kind), Err(PolicyFault::UnknownKind));
    let mut bad_ver = bytes.clone();
    bad_ver[0] = 2;
    assert_eq!(Policy::decode(&bad_ver), Err(PolicyFault::Version));
    let mut same_id = bytes.clone();
    same_id[7] = 0;
    assert_eq!(Policy::decode(&same_id), Err(PolicyFault::Encoding));
    let mut skipped = bytes.clone();
    skipped[7] = 2;
    assert_eq!(Policy::decode(&skipped), Err(PolicyFault::Levels));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(Policy::decode(&trailing), Err(PolicyFault::Encoding));
    let mut bad_flag = bytes;
    bad_flag.swap(15, 19);
    bad_flag.swap(16, 20);
    assert_eq!(Policy::decode(&bad_flag), Err(PolicyFault::Encoding));
}

#[test]
fn policy_faults() {
    let field = field_eq("a", Value::Bool(true));
    assert_eq!(
        Policy::build(Vec::new(), Vec::new(), BTreeMap::new()).unwrap_err(),
        PolicyFault::Levels
    );
    let mut too_many = Vec::new();
    for id in 0u8..17u8 {
        too_many.push(Level {
            id,
            name: format!("L{id}"),
            require: if id == 0 { None } else { Some(field.clone()) },
        });
    }
    assert_eq!(Policy::build(too_many, Vec::new(), BTreeMap::new()).unwrap_err(), PolicyFault::Levels);
    let skipped = vec![
        Level { id: 0, name: "D0".into(), require: None },
        Level { id: 2, name: "D2".into(), require: Some(field.clone()) },
    ];
    assert_eq!(Policy::build(skipped, Vec::new(), BTreeMap::new()).unwrap_err(), PolicyFault::Levels);
    let ge = Cond::Count { path: parse_path("a").unwrap(), ge: 2, le: 1 };
    assert_eq!(Policy::build(one_level(ge), Vec::new(), BTreeMap::new()).unwrap_err(), PolicyFault::Param);
    let unknown = Cond::Claim(ClaimCond {
        kind: "audit".into(),
        bound: Bound::Content,
        eq: Vec::new(),
        spec_eq: Some("missing".into()),
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    });
    assert_eq!(Policy::build(one_level(unknown), Vec::new(), BTreeMap::new()).unwrap_err(), PolicyFault::Param);
    let deep = nest_not(16, field.clone());
    assert_eq!(
        Policy::build(one_level(deep), Vec::new(), BTreeMap::new()).unwrap_err(),
        PolicyFault::Limit(PolicyLimit::Depth)
    );
    let ok_deep = nest_not(15, field.clone());
    assert!(Policy::build(one_level(ok_deep), Vec::new(), BTreeMap::new()).is_ok());
    let wide_ok = Cond::All((0..255).map(|_| field.clone()).collect());
    assert!(Policy::build(one_level(wide_ok), Vec::new(), BTreeMap::new()).is_ok());
    let wide_bad = Cond::All((0..256).map(|_| field.clone()).collect());
    assert_eq!(
        Policy::build(one_level(wide_bad), Vec::new(), BTreeMap::new()).unwrap_err(),
        PolicyFault::Limit(PolicyLimit::Nodes)
    );
    assert_eq!(parse_path("a.b.c.d.e.f.g.h.i"), Err(PolicyFault::BadPath));
}

fn u64_max_leb() -> [u8; 10] {
    let mut out = [0xff; 10];
    out[9] = 0x01;
    out
}

#[test]
fn decode_rejects_huge_flag_count() {
    let mut flags = vec![1, 1, 0, 2, b'D', b'0', 0];
    flags.extend(u64_max_leb());
    assert_eq!(Policy::decode(&flags), Err(PolicyFault::Limit(PolicyLimit::Nodes)));

    let mut levels = vec![1];
    levels.extend(u64_max_leb());
    assert_eq!(Policy::decode(&levels), Err(PolicyFault::Levels));

    let mut consts = vec![1, 1, 0, 2, b'D', b'0', 0, 0];
    consts.extend(u64_max_leb());
    assert_eq!(Policy::decode(&consts), Err(PolicyFault::Encoding));

    let mut raw_len = vec![1, 1, 0, 2, b'D', b'0', 0, 0, 1];
    raw_len.extend(u64_max_leb());
    assert_eq!(Policy::decode(&raw_len), Err(PolicyFault::Encoding));

    let mut path = vec![1, 2, 0, 2, b'D', b'0', 0, 1, 2, b'D', b'1', 1, 5];
    path.extend(u64_max_leb());
    assert_eq!(Policy::decode(&path), Err(PolicyFault::BadPath));

    let mut roles = vec![1, 2, 0, 2, b'D', b'0', 0, 1, 2, b'D', b'1', 1, 11, 1, b'o', 1, b'c'];
    roles.extend(u64_max_leb());
    assert_eq!(Policy::decode(&roles), Err(PolicyFault::Param));
}

#[test]
fn decode_rejects_deep_not_without_overflow() {
    let mut bytes = vec![1, 2, 0, 2, b'D', b'0', 0, 1, 2, b'D', b'1', 1];
    bytes.extend(std::iter::repeat_n(3u8, 200_000));
    assert_eq!(Policy::decode(&bytes), Err(PolicyFault::Limit(PolicyLimit::Depth)));

    let field = field_eq("a", Value::Bool(true));
    let ok = Policy::build(one_level(nest_not(15, field)), Vec::new(), BTreeMap::new()).unwrap();
    let again = Policy::decode(&ok.encode()).unwrap();
    assert_eq!(ok.spec_hash(), again.spec_hash());
}

#[test]
fn decode_100k_random_does_not_panic() {
    let mut rng = cretula::rand::SplitMix64::new(0xE4_7A4);
    for _ in 0..100_000 {
        let len = usize::try_from(rng.next_below(97)).unwrap_or(0);
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }
        let _ = Policy::decode(&buf);
    }
}

fn one_level(req: Cond) -> Vec<Level> {
    vec![
        Level { id: 0, name: "D0".into(), require: None },
        Level { id: 1, name: "D1".into(), require: Some(req) },
    ]
}

fn nest_not(n: usize, mut cond: Cond) -> Cond {
    for _ in 0..n {
        cond = Cond::Not(Box::new(cond));
    }
    cond
}

#[test]
fn host_prepare_writes_only_candidates() {
    let spec = b"spec-bytes";
    let input = HostInput { spec, seed: 7, table: "t", id: "i" };
    struct Hook {
        out: HostOutput,
    }
    impl HostCheck for Hook {
        fn prepare(&mut self, input: &HostInput<'_>) -> HostOutput {
            assert_eq!(input.seed, 7);
            assert_eq!(input.table, "t");
            assert_eq!(input.spec, b"spec-bytes");
            self.out.clone()
        }
    }
    let candidate = HostCandidate { kind: "audit_batch_invalid".into(), code: "low".into() };
    let mut hook = Hook { out: HostOutput::Candidates(vec![candidate.clone()]) };
    let prep = host_prepare(&mut hook, &input);
    assert_eq!(prep.writes, vec![candidate]);
    hook.out = HostOutput::Failed { code: "down".into() };
    let prep = host_prepare(&mut hook, &input);
    assert!(prep.writes.is_empty());
    match prep.output {
        HostOutput::Failed { code } => assert_eq!(code, "down"),
        other => panic!("{other:?}"),
    }
    hook.out = HostOutput::Limit;
    assert!(host_prepare(&mut hook, &input).writes.is_empty());
}

#[test]
fn pin_cycle() {
    let a = pref("a");
    let b = pref("b");
    let c = pref("c");
    let edges = vec![
        PinEdge { from: a.clone(), to: b.clone() },
        PinEdge { from: b.clone(), to: c.clone() },
        PinEdge { from: c.clone(), to: a.clone() },
    ];
    let want = PinCycle::Cycle(vec![a.clone(), b.clone(), c]);
    assert_eq!(find_pin_cycle(&edges), want);
    let mut rev = edges;
    rev.reverse();
    assert_eq!(find_pin_cycle(&rev), want);
    assert_eq!(
        find_pin_cycle(&[PinEdge { from: a.clone(), to: a.clone() }, PinEdge { from: b.clone(), to: b }]),
        PinCycle::Cycle(vec![a])
    );
    assert_eq!(find_pin_cycle(&chain(64)), PinCycle::Acyclic);
    assert_eq!(find_pin_cycle(&chain(65)), PinCycle::Limit);
    let hash = hid(1);
    let mut rec = Rec::new();
    rec.pins = View::Ready(vec![Pin { table: "t".into(), id: "a".into(), content_hash: hash }]);
    let mut up = Ups::new();
    up.targets.insert(("t".into(), "a".into()), Target::Hash(hash));
    let o = run(&rec, &Bag::new(Vec::new()), &up, &policy1(Cond::UpstreamStale));
    assert_truth(&o, Truth::Fail);
}

fn pref(id: &str) -> PinRef {
    PinRef { table: "t".into(), id: id.to_owned() }
}

fn chain(edges: u8) -> Vec<PinEdge> {
    (0..edges)
        .map(|i| PinEdge { from: nref(i), to: nref(i + 1) })
        .collect()
}

fn nref(n: u8) -> PinRef {
    PinRef { table: "t".into(), id: format!("n{n:02}") }
}

#[test]
fn order_and_threads_do_not_change_canon() {
    let mut rec_a = Rec::new();
    rec_a.refs.insert("source".into(), View::Ready(vec!["b".into(), "a".into()]));
    rec_a.pins = View::Ready(vec![
        Pin { table: "en".into(), id: "z".into(), content_hash: hid(2) },
        Pin { table: "en".into(), id: "a".into(), content_hash: hid(2) },
    ]);
    rec_a.fields.insert("ok".into(), Slot::Value(Value::Bool(true)));
    let mut rec_b = rec_a.clone();
    rec_b.refs.insert("source".into(), View::Ready(vec!["a".into(), "b".into()]));
    rec_b.pins = View::Ready(vec![
        Pin { table: "en".into(), id: "a".into(), content_hash: hid(2) },
        Pin { table: "en".into(), id: "z".into(), content_hash: hid(2) },
    ]);
    let body_a = vec![
        ("result".into(), Value::Str("ok".into())),
        ("extra".into(), Value::Int(1)),
    ];
    let body_b = vec![
        ("extra".into(), Value::Int(1)),
        ("result".into(), Value::Str("ok".into())),
    ];
    let c1 = key_claim_body(1, "a", 3, body_a);
    let c2 = key_claim_body(2, "b", 4, body_b.clone());
    let c3 = key_claim_body(2, "b", 4, body_b);
    let c4 = key_claim_body(1, "a", 3, vec![
        ("extra".into(), Value::Int(1)),
        ("result".into(), Value::Str("ok".into())),
    ]);
    let policy = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level { id: 1, name: "D1".into(), require: Some(per_ref("ok")) },
        ],
        vec![("stale".into(), Cond::UpstreamStale), ("marked".into(), field_eq("ok", Value::Bool(true)))],
        BTreeMap::new(),
    )
    .unwrap();
    let mut up = Ups::new();
    up.targets.insert(("en".into(), "a".into()), Target::Hash(hid(2)));
    up.targets.insert(("en".into(), "z".into()), Target::Hash(hid(3)));
    let bag_a = Bag::new(vec![c2, c1]);
    let bag_b = Bag::new(vec![c4, c3]);
    let left = grade(&rec_a, &bag_a, &up, Some(&policy));
    let right = grade(&rec_b, &bag_b, &up, Some(&policy));
    assert_eq!(left.canon(), right.canon());
    let canon = left.canon();
    std::thread::scope(|scope| {
        let mut joins = Vec::new();
        for _ in 0..8 {
            joins.push(scope.spawn(|| grade(&rec_a, &bag_a, &up, Some(&policy)).canon()));
        }
        for join in joins {
            assert_eq!(join.join().unwrap_or_else(|_| panic!("thread")), canon);
        }
    });
}

fn key_claim_body(id: u8, key: &str, valid_ms: i64, body: Vec<(String, Value)>) -> ClaimFact {
    fact(id, "source_check", "ann", valid_ms, Subject::Key { ns: "source".into(), key: key.into() }, body)
}

#[test]
fn grade_100k_field() {
    let policy = policy1(field_eq("ok", Value::Bool(true)));
    let rec = Rec::field("ok", Slot::Value(Value::Bool(true)));
    let started = Instant::now();
    for _ in 0..100_000 {
        let outcome = grade(&rec, &Boom, &NoUpstream, Some(&policy));
        std::hint::black_box(outcome);
    }
    let ms = started.elapsed().as_millis();
    eprintln!("grade_100k_ms={ms}");
    assert!(ms < 15_000, "grade_100k_ms={ms}");
}
