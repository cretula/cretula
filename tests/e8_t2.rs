// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Detectors A1 to A15, `dimension-value`, `control-row-invalid`, and
//! the `_guard` / `_schema` row formats, against
//! `tests/ref_py/e8_t2_vectors.json` (computed by `e8_t2_ref.py`, not by this
//! crate).

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "raw")]
use std::time::{Duration, Instant};

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::guard::{
    self, Committer, DetectInput, Detection, DetectorsRow, DriftGroup, DriftInput, Entry, FreezeRow, GroupKey,
    GuardConfig, GuardRow, Levels, LexiconRow, Materialized, Missing, Op, PolicyRoots, Profile, RateInput, Report,
    Review, Scope, ScriptBaseline, Severity, Snapshot, TrustInputs, UnverifiedCause, Version, WriteOp,
};
use cretula::record::{Field, Nonce, Record};
use cretula::rules::{
    ActorFamily, ClaimFact, ClaimsView, Cond, Level, NoUpstream, PerRefCond, Pin, Policy, RecordView, Slot, Subject,
    View, Writers,
};
use cretula::session::{Session, SessionKind};
use cretula::simhash;
use cretula::systables::SystemRecord;
use cretula::text;

const VECTORS: &str = include_str!("ref_py/e8_t2_vectors.json");
const T_MS: i64 = 1_700_000_000_000;
const DAY: i64 = 86_400_000;

/// `(table, dims, target, raw, count, samples)` of one reason row.
type Found = (Option<String>, Option<Vec<Value>>, Option<String>, Severity, i64, usize);
type ScopeTest = fn(&str, &Record) -> bool;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------- fixtures (mirror test_e8_t2_ref.py)

fn nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn fields_rec(table: &str, id: &str, pairs: Vec<(String, Value)>, seed: u8) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .enumerate()
            .map(|(i, (name, value))| Field { name, nonce: nonce(seed, i), value })
            .collect(),
    }
}

fn rec(table: &str, id: &str, pairs: &[(&str, Value)], seed: u8) -> Record {
    fields_rec(table, id, pairs.iter().map(|(n, v)| ((*n).to_owned(), v.clone())).collect(), seed)
}

fn full(r: Record) -> Version {
    Version::Full(r)
}

fn key(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

fn header_of(actor: &str, seed: u8) -> Record {
    let session = Session {
        actor: actor.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "ticket-1".to_owned(),
        instruction_hash: h(0x01),
        tool: "cli".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: T_MS,
    };
    let mut i = 0;
    session
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce(seed, i - 1))
        })
        .expect("header")
}

fn header() -> Record {
    header_of("kim", 0xA0)
}

fn ins(r: Record) -> WriteOp {
    WriteOp::Insert(key(&r.table, &r.id), Version::Full(r))
}

fn patch(t: &str, i: &str, name: &str, seed: u8, value: Value) -> WriteOp {
    WriteOp::Patch {
        key: key(t, i),
        set: vec![Field { name: name.to_owned(), nonce: [seed; 16], value }],
        unset: vec![],
    }
}

fn place(id: &str, region: &str, name: &str, body: &str, seed: u8) -> Record {
    rec("places", id, &[("region", s(region)), ("name", s(name)), ("body", s(body))], seed)
}

fn guard_rec(row: &GuardRow, seed: u8) -> Record {
    fields_rec("_guard", row.id(), row.fields().expect("row"), seed)
}

fn schema_rec(table: &str, profiles: &[(&str, Profile)], seed: u8) -> Record {
    let p: Vec<(String, Profile)> = profiles.iter().map(|(f, p)| ((*f).to_owned(), *p)).collect();
    fields_rec("_schema", table, guard::schema_fields(&p), seed)
}

fn detectors(f: impl FnOnce(&mut DetectorsRow)) -> GuardRow {
    let mut d = DetectorsRow::default();
    f(&mut d);
    GuardRow::Detectors(d)
}

fn local(base: &Snapshot, mut ops: Vec<WriteOp>) -> Materialized {
    let head = header();
    let sid = cretula::systables::parse_hex(&head.id).expect("hex");
    ops.insert(0, ins(head));
    guard::materialize(base, &ops, Committer::Local(sid)).expect("materialize")
}

fn groups_control() -> Snapshot {
    let g = GuardRow::Groups(vec![("places".to_owned(), vec!["region".to_owned()])]);
    Snapshot::from([(key("_guard", "groups"), full(guard_rec(&g, 0x70)))])
}

/// Owned inputs; [`Case::run`] borrows them into a [`DetectInput`].
struct Case {
    base: Snapshot,
    m: Materialized,
    controls: Snapshot,
    levels: Option<Levels>,
    trust: TrustInputs,
    reviews: Option<Vec<Review>>,
    anchor: bool,
    scope: Option<(bool, ScopeTest)>,
    rate: Option<RateInput>,
    drift: DriftInput,
    missing: Vec<Missing>,
    scripts: Option<ScriptBaseline>,
    groups: Option<Vec<guard::GroupRow>>,
}

impl Case {
    fn new(base: Snapshot, m: Materialized) -> Self {
        Self {
            base,
            m,
            controls: Snapshot::new(),
            levels: Some(Levels::new()),
            trust: TrustInputs::default(),
            reviews: None,
            anchor: false,
            scope: None,
            rate: Some(RateInput { t_ms: T_MS, history: vec![] }),
            drift: DriftInput::NeverReleased,
            missing: vec![],
            scripts: None,
            groups: None,
        }
    }

    fn controls(mut self, c: Snapshot) -> Self {
        self.controls = c;
        self
    }

    fn config(&self) -> GuardConfig {
        GuardConfig::from_effective(&self.controls).expect("config")
    }

    fn try_run(&self) -> cretula::Result<(Detection, Vec<guard::GroupRow>)> {
        let cfg = self.config();
        let groups = match &self.groups {
            Some(g) => g.clone(),
            None => self.m.groups(&self.base, &cfg.groups)?,
        };
        let f;
        let scope = match self.scope {
            None => Scope::Undeclared,
            Some((grant, fun)) => {
                f = fun;
                if grant { Scope::Grant(&f) } else { Scope::Session(&f) }
            }
        };
        let input = DetectInput {
            base: &self.base,
            step: &self.m,
            groups: &groups,
            config: &cfg,
            controls: &self.controls,
            levels: self.levels.as_ref(),
            trust: self.trust,
            scripts: self.scripts.as_ref(),
            reviews: self.reviews.as_deref(),
            anchor_extended: self.anchor,
            scope,
            rate: self.rate.clone(),
            drift: self.drift.clone(),
            missing: &self.missing,
            roles: &|_| None,
        };
        Ok((guard::detect(&input)?, groups))
    }

    fn run(&self) -> Detection {
        self.try_run().expect("detect").0
    }

    fn report_body(&self) -> Vec<u8> {
        let (det, groups) = self.try_run().expect("detect");
        let n = &self.m.nominal;
        let mut r = Report::new(
            Op::plain(n.kind, Entry::Commit),
            n.session,
            &n.actor,
            &n.instruction_ref,
            PolicyRoots::default(),
            h(0x32),
            self.m.change_digest().expect("digest"),
            h(0x33),
        );
        r.groups = groups;
        r.fields = det.fields.clone();
        r.trust = det.trust.clone();
        r.drift = det.drift.clone();
        r.rate = det.rate.clone();
        r.reasons = det.reasons().expect("reasons");
        r.unverified = det.unverified.clone();
        r.disabled = det.disabled.clone();
        r.budget = self.m.budget().expect("budget");
        guard::encode_report(&r).expect("report")
    }
}

fn mixed_base() -> Snapshot {
    let mut b = Snapshot::new();
    for i in 0..20u8 {
        let r = place(&format!("e{i:02}"), "east", &format!("name {i:02} long enough text"), &format!("body {i}"), i + 1);
        b.insert(key(&r.table, &r.id), full(r));
    }
    for i in 0..2u8 {
        let r = place(&format!("w{i}"), "west", &format!("west {i}"), &format!("wb {i}"), 0x40 + i);
        b.insert(key(&r.table, &r.id), full(r));
    }
    b
}

fn mixed_case() -> Case {
    let base = mixed_base();
    let ops = vec![
        WriteOp::Delete(key("places", "e00")),
        patch("places", "e01", "name", 0x91, s("")),
        patch("places", "e02", "body", 0x92, s("caf\u{c3}\u{a9}")),
        ins(place("n1", "north", "new", "fresh", 0x50)),
        WriteOp::Delete(key("places", "w0")),
        WriteOp::Delete(key("places", "w1")),
        ins(rec("_canary", "c1", &[("bait", s("x"))], 0x51)),
    ];
    let m = local(&base, ops);
    let mut c = Case::new(base, m).controls(groups_control());
    c.levels = Some(Levels::from([(key("places", "e01"), (3, 1)), (key("places", "e00"), (4, 4)), (key("places", "e05"), (2, 0))]));
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS - DAY, 5000), (T_MS - 1000, 100)] });
    c.drift = DriftInput::Baseline {
        baseline: h(0x5A),
        groups: vec![DriftGroup {
            group: GroupKey::new("places", Some(vec![s("east")])),
            base_count: 20,
            release: BTreeMap::from([("e00".to_owned(), Some(h(0x61))), ("e03".to_owned(), Some(h(0x62)))]),
            drifted: BTreeSet::from(["e03".to_owned()]),
        }],
    };
    c.trust = TrustInputs { audits_invalidated: 2, claims_gained: 1, claims_lost: 3 };
    c
}

fn controls_base() -> Snapshot {
    let h0 = guard_rec(&detectors(|_| {}), 0x71);
    let actor = rec("_actors", "kim", &[("role", s("maintainer"))], 0x72);
    Snapshot::from([(key("_guard", "detectors"), full(h0)), (key("_actors", "kim"), full(actor))])
}

fn controls_case() -> Case {
    let base = controls_base();
    let ops = vec![
        WriteOp::Replace(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a7_loss = 60), 0x73))),
        ins(schema_rec("places", &[("body", Profile::Technical)], 0x74)),
        ins(guard_rec(&GuardRow::Protected(vec![("places".to_owned(), "name".to_owned())]), 0x75)),
        ins(rec("_guard", "bogus", &[("x", Value::Int(1))], 0x76)),
        WriteOp::Replace(key("_actors", "kim"), full(rec("_actors", "kim", &[("role", s("owner"))], 0x77))),
        ins(rec("_suspends", "s1", &[("session", Value::Bytes(vec![0x78; 32]))], 0x78)),
        WriteOp::Insert(key("_guard", "lexicon"), Version::Masked(h(0x79))),
    ];
    let m = local(&base, ops);
    let mut c = Case::new(base.clone(), m).controls(base);
    c.levels = None;
    c.rate = None;
    c.drift = DriftInput::Missing;
    c.anchor = true;
    c.missing = vec![
        missing("a5", Some("places"), None, UnverifiedCause::NoIndex),
        missing("a9", Some("_canary"), Some("c9"), UnverifiedCause::MaskedInput),
        missing("a3", None, None, UnverifiedCause::MissingInput),
    ];
    c
}

fn missing(det: &str, table: Option<&str>, target: Option<&str>, cause: UnverifiedCause) -> Missing {
    Missing {
        detector: det.to_owned(),
        table: table.map(str::to_owned),
        target: target.map(str::to_owned),
        cause,
    }
}

fn east(table: &str, r: &Record) -> bool {
    table == "places" && r.field("region") == Some(&s("east"))
}

fn content_case() -> Case {
    let mut base = Snapshot::new();
    for i in 0..3u8 {
        let r = place(&format!("b{i}"), "east", &format!("base {i}"), &format!("base body {i}"), 0x60 + i);
        base.insert(key(&r.table, &r.id), full(r));
    }
    let mut ops = Vec::new();
    for i in 0..2u8 {
        ops.push(ins(place(&format!("d{i}"), "east", "same name", "same body", 0x10 + i)));
    }
    for i in 0..5u8 {
        ops.push(ins(place(&format!("t{i}"), "east", &format!("dear customer we regret {i}"), &format!("b{i}"), 0x20 + i)));
    }
    for i in 0..5u8 {
        ops.push(ins(rec("notes", &format!("n{i}"), &[("text", s(&"x".repeat(255)))], 0x30 + i)));
    }
    ops.push(ins(place("r1", "west", "Here is the updated text", "see {placeholder} and [todo]", 0x3A)));
    ops.push(ins(place("r2", "east", "uses banned-word here", "ok", 0x3B)));
    let m = guard::materialize(&base, &ops, Committer::replay(T_MS)).expect("materialize");
    let mut controls = groups_control();
    controls.insert(key("_guard", "lexicon"), full(guard_rec(&lexicon(&["banned-word"], |_| {}), 0x7A)));
    let mut c = Case::new(base, m).controls(controls);
    c.scope = Some((false, east));
    c
}

fn lexicon(terms: &[&str], f: impl FnOnce(&mut LexiconRow)) -> GuardRow {
    let mut l = LexiconRow { terms: terms.iter().map(|t| (*t).to_owned()).collect(), ..LexiconRow::default() };
    f(&mut l);
    GuardRow::Lexicon(l)
}

fn frozen() -> GuardRow {
    GuardRow::Freeze(FreezeRow {
        frozen: true,
        epoch: 3,
        reason: Some("ops-halt".to_owned()),
        sig: Some((vec![0x81; 32], [vec![0x82; 32], vec![0x83; 32]].concat())),
    })
}

fn lang_rec(id: &str, code: &str, text: &str, seed: u8) -> Record {
    rec("places", id, &[("lang", s(code)), ("text", s(text))], seed)
}

fn extra_case() -> Case {
    let mut base = Snapshot::new();
    for r in [
        place("p1", "east", "hello world", "plain", 0x01),
        rec("_actors", "kim", &[("role", s("maintainer"))], 0x02),
        rec("_policy", "p", &[("rules", s("old"))], 0x03),
    ] {
        base.insert(key(&r.table, &r.id), full(r));
    }
    let ops = vec![
        ins(lang_rec("x1", "en", "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43c}\u{438}\u{440}", 0x11)),
        ins(lang_rec("x2", "en", "plain latin", 0x12)),
        ins(lang_rec("x3", "en", "This is a BAD WORD here and badness", 0x13)),
        ins(rec("notes", "n1", &[("lang", s("zz")), ("text", s("x"))], 0x14)),
        WriteOp::Replace(key("_actors", "kim"), full(rec("_actors", "kim", &[("role", s("owner"))], 0x15))),
        WriteOp::Replace(key("_policy", "p"), full(rec("_policy", "p", &[("rules", s("new"))], 0x16))),
        ins(rec(
            "_guard",
            "freeze",
            &[("frozen", Value::Bool(true)), ("freeze_epoch", Value::Int(1)), ("reason", s("BAD!")), ("sig", Value::Null)],
            0x17,
        )),
        ins(rec("_sessions", &"cd".repeat(32), &[("x", Value::Int(1))], 0x18)),
    ];
    let m = local(&base, ops);
    let lex = lexicon(&["bad", "bad word"], |l| {
        l.case_fold = true;
        l.longest_match = true;
        l.word_boundary = true;
    });
    let controls = Snapshot::from([
        (key("_actors", "kim"), Version::Masked(h(0x21))),
        (key("_policy", "p"), Version::Masked(h(0x22))),
        (key("_guard", "lexicon"), full(guard_rec(&lex, 0x23))),
    ]);
    let mut c = Case::new(base, m).controls(controls);
    c.scripts = Some(ScriptBaseline::from([("en".to_owned(), BTreeSet::from(["latin".to_owned()]))]));
    c
}

/// Two identical rows with `a5_max_pairs` one under the pair count.
fn a5_cap_case() -> Case {
    let ops = vec![ins(rec("t", "x1", &[("s", s("same words"))], 1)), ins(rec("t", "x2", &[("s", s("same words"))], 2))];
    let mut c = empty_case(ops);
    c.controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a5_max_pairs = 1), 2)))]);
    c
}

fn row_bytes(fields: &[(String, Value)]) -> String {
    let v = Value::List(fields.iter().map(|(n, v)| Value::List(vec![s(n), v.clone()])).collect());
    hex(&ce::encode(&v).expect("ce"))
}

fn engine_vectors() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, case) in
        [
            ("mixed", mixed_case()),
            ("controls", controls_case()),
            ("content", content_case()),
            ("extra", extra_case()),
            ("a5cap", a5_cap_case()),
            ("a5denom39", a5_denominator_case(false, 1)),
            ("a5denom40", a5_denominator_case(true, 1)),
        ]
    {
        let body = case.report_body();
        out.push((format!("report_{name}"), hex(&body)));
        out.push((format!("report_hash_{name}"), guard::report_hash(&body).to_hex()));
    }
    let f = |r: GuardRow| row_bytes(&r.fields().expect("fields"));
    out.push(("row_detectors_default".to_owned(), f(detectors(|_| {}))));
    out.push((
        "row_detectors_tuned".to_owned(),
        f(detectors(|d| {
            d.a2_coverage_min = Some(3);
            d.off = vec!["a10".to_owned(), "a2".to_owned()];
        })),
    ));
    out.push((
        "row_groups".to_owned(),
        f(GuardRow::Groups(vec![
            ("places".to_owned(), vec!["region".to_owned(), "kind".to_owned()]),
            ("zz".to_owned(), vec!["a".to_owned()]),
        ])),
    ));
    out.push((
        "row_protected".to_owned(),
        f(GuardRow::Protected(vec![("places".to_owned(), "body".to_owned()), ("places".to_owned(), "name".to_owned())])),
    ));
    out.push(("row_lexicon".to_owned(), f(lexicon(&["banned-word", "lorem"], |_| {}))));
    out.push((
        "row_lexicon_rules".to_owned(),
        f(lexicon(&["bad"], |l| {
            l.case_fold = true;
            l.longest_match = true;
            l.version = 2;
            l.word_boundary = true;
        })),
    ));
    out.push(("row_freeze_frozen".to_owned(), f(frozen())));
    out.push((
        "row_freeze_open".to_owned(),
        f(GuardRow::Freeze(FreezeRow { frozen: false, epoch: 4, reason: None, sig: None })),
    ));
    let schema = vec![("body".to_owned(), Profile::Technical), ("raw_html".to_owned(), Profile::Raw)];
    out.push(("row_schema".to_owned(), row_bytes(&guard::schema_fields(&schema))));
    out
}

// ---------------------------------------------------------------- minimal JSON reader

fn file_vectors() -> Vec<(String, String)> {
    let b = VECTORS.as_bytes();
    let start = VECTORS.find("\"vectors\"").expect("vectors");
    let mut i = start + VECTORS[start..].find('{').expect("{") + 1;
    let mut out = Vec::new();
    let string = |i: &mut usize| -> String {
        assert_eq!(b[*i], b'"');
        *i += 1;
        let st = *i;
        while b[*i] != b'"' {
            assert_ne!(b[*i], b'\\', "escapes are not used");
            *i += 1;
        }
        *i += 1;
        VECTORS[st..*i - 1].to_owned()
    };
    loop {
        while b[i].is_ascii_whitespace() || b[i] == b',' {
            i += 1;
        }
        if b[i] == b'}' {
            break;
        }
        let k = string(&mut i);
        while b[i] != b'"' {
            i += 1;
        }
        let v = string(&mut i);
        out.push((k, v));
    }
    out
}

#[test]
fn every_python_vector_matches_byte_for_byte() {
    let mut want = file_vectors();
    let mut got = engine_vectors();
    want.sort();
    got.sort();
    assert_eq!(want.len(), 23, "leaf count");
    assert_eq!(want.len(), got.len());
    for ((wk, wv), (gk, gv)) in want.iter().zip(&got) {
        assert_eq!(wk, gk);
        assert_eq!(wv, gv, "{wk}");
    }
}

// ---------------------------------------------------------------- helpers

fn reason(det: &Detection, code: &str) -> Vec<Found> {
    det.reasons()
        .expect("reasons")
        .into_iter()
        .filter(|r| r.instance.code() == code)
        .map(|r| {
            (
                r.instance.table().map(str::to_owned),
                r.instance.dims().map(<[Value]>::to_vec),
                r.instance.target().map(str::to_owned),
                r.raw,
                r.count,
                r.samples.len(),
            )
        })
        .collect()
}

fn has(det: &Detection, code: &str) -> bool {
    det.hits.iter().any(|h| h.instance.code() == code)
}

fn sev(det: &Detection, code: &str) -> Vec<Severity> {
    reason(det, code).into_iter().map(|r| r.3).collect()
}

fn unverified(det: &Detection) -> BTreeSet<(String, &'static str)> {
    det.unverified.iter().map(|u| (u.name.clone(), u.cause.code())).collect()
}

fn empty_case(ops: Vec<WriteOp>) -> Case {
    let base = Snapshot::new();
    let m = local(&base, ops);
    Case::new(base, m)
}

// ---------------------------------------------------------------- the three vector cases, read back

#[test]
fn mixed_case_reasons() {
    let d = mixed_case().run();
    assert_eq!(d.trust.a1_score, 318);
    assert_eq!(d.trust.loss_weight, 4);
    assert_eq!(d.trust.records_dropped, vec![(2, 0, 1), (3, 1, 1)]);
    assert_eq!(d.rate.window_sum, 418);
    assert_eq!(d.rate.events, vec![(T_MS - 1000, 100)]);
    let east = Some(vec![s("east")]);
    assert_eq!(reason(&d, "a1-group-churn"), vec![(Some("places".into()), east.clone(), None, Severity::Low, 3, 3)]);
    assert_eq!(sev(&d, "a2-group-zeroed"), vec![Severity::High]);
    assert!(!has(&d, "a2-sudden-drop"));
    assert_eq!(reason(&d, "a3-fields-cleared"), vec![(Some("places".into()), None, Some("name".into()), Severity::Low, 1, 1)]);
    assert_eq!(sev(&d, "a4-mojibake"), vec![Severity::Reject]);
    assert_eq!(reason(&d, "a6-new-combination")[0].1, Some(vec![s("north")]));
    assert_eq!(reason(&d, "a9-canary"), vec![(Some("_canary".into()), None, Some("c1".into()), Severity::Critical, 1, 1)]);
    assert_eq!(reason(&d, "a15-cumulative-drift"), vec![(Some("places".into()), east, None, Severity::Low, 2, 0)]);
    assert!(d.unverified.is_empty());
}

#[test]
fn controls_case_reasons() {
    let d = controls_case().run();
    let loosened: Vec<_> = reason(&d, "a10-rule-loosened").into_iter().map(|r| (r.0, r.2)).collect();
    assert_eq!(
        loosened,
        vec![(Some("_guard".into()), Some("detectors".into())), (Some("_schema".into()), Some("places".into()))]
    );
    let tightened: Vec<_> = reason(&d, "a10-rule-tightened").into_iter().map(|r| (r.0, r.2)).collect();
    assert_eq!(tightened, vec![(Some("_guard".into()), Some("protected".into()))]);
    // an inserted `_suspends` row that is not a Suspension is invalid.
    assert_eq!(
        reason(&d, "control-row-invalid"),
        vec![
            (Some("_guard".into()), None, Some("bogus".into()), Severity::Reject, 1, 0),
            (Some("_suspends".into()), None, Some("s1".into()), Severity::Reject, 1, 0)
        ]
    );
    assert_eq!(sev(&d, "a10-actors-changed"), vec![Severity::Critical]);
    assert_eq!(reason(&d, "a10-trust-anchor")[0].2.as_deref(), Some("trust/anchor.vtx"));
    assert_eq!(reason(&d, "a10-unverified"), vec![(Some("_guard".into()), None, Some("lexicon".into()), Severity::Low, 1, 1)]);
    assert_eq!(reason(&d, "a14-unverified"), vec![(None, None, Some("kim".into()), Severity::Low, 0, 0)]);
    let u = unverified(&d);
    for row in [("a1", "missing-input"), ("a7", "missing-input"), ("a14", "missing-input"), ("a15", "missing-input"), ("a5", "no-index"), ("a9", "masked-input"), ("a10", "masked-input"), ("a3", "missing-input")] {
        assert!(u.contains(&(row.0.to_owned(), row.1)), "{row:?}");
    }
}

#[test]
fn content_case_reasons() {
    let d = content_case().run();
    let tables = |code: &str| reason(&d, code).into_iter().map(|r| (r.0.unwrap_or_default(), r.4)).collect::<Vec<_>>();
    assert_eq!(tables("a5-duplicate-exact"), vec![("notes".into(), 5), ("places".into(), 2)]);
    assert_eq!(tables("a5-template-prefix"), vec![("notes".into(), 5), ("places".into(), 5)]);
    assert_eq!(tables("a8-truncation-spike"), vec![("notes".into(), 5)]);
    assert_eq!(tables("a13-unattributed"), vec![("notes".into(), 5), ("places".into(), 9)]);
    assert_eq!(tables("a12-scope-violation"), vec![("notes".into(), 5), ("places".into(), 1)]);
    let residue: Vec<_> = reason(&d, "a11-model-residue").into_iter().map(|r| (r.2.unwrap_or_default(), r.4)).collect();
    assert_eq!(residue, vec![("body".into(), 1), ("name".into(), 2)]);
    assert_eq!(unverified(&d), BTreeSet::from([("a15".to_owned(), "no-baseline")]));
    assert!(!has(&d, "a15-unverified"));
}

// ---------------------------------------------------------------- A1

fn a1_case(deletes: usize, modifies: usize, inserts: usize) -> Detection {
    let mut base = Snapshot::new();
    let mut ops = Vec::new();
    let mut levels = Levels::new();
    for i in 0..deletes {
        let r = rec("t", &format!("d{i:03}"), &[("v", Value::Int(i64::try_from(i).expect("i")))], 1);
        levels.insert(key("t", &r.id), (4, 4));
        ops.push(WriteOp::Delete(key("t", &r.id)));
        base.insert(key("t", &r.id), full(r));
    }
    for i in 0..modifies {
        let r = rec("t", &format!("m{i:03}"), &[("v", Value::Int(i64::try_from(i).expect("i")))], 2);
        levels.insert(key("t", &r.id), (4, 4));
        ops.push(patch("t", &r.id, "v", 3, Value::Int(-1)));
        base.insert(key("t", &r.id), full(r));
    }
    for i in 0..inserts {
        ops.push(ins(rec("t", &format!("i{i:03}"), &[("v", Value::Int(i64::try_from(i).expect("i")))], 4)));
    }
    let m = local(&base, ops);
    let mut c = Case::new(base, m);
    c.levels = Some(levels);
    c.run()
}

#[test]
fn a1_six_points_equal_stays_in_the_lower_band() {
    // The header is a D0 insert, 1 fifth; a D4 delete is 240, a D4 modify 80.
    let cases = [
        ((8, 0, 79), 2000, None),
        ((8, 1, 0), 2001, Some(Severity::Low)),
        ((41, 1, 79), 10000, Some(Severity::Low)),
        ((41, 2, 0), 10001, Some(Severity::High)),
        ((83, 0, 79), 20000, Some(Severity::High)),
        ((83, 1, 0), 20001, Some(Severity::Reject)),
    ];
    for ((d, m, i), score, want) in cases {
        let det = a1_case(d, m, i);
        assert_eq!(det.trust.a1_score, score);
        assert_eq!(sev(&det, "a1-blast-radius"), want.into_iter().collect::<Vec<_>>(), "{score}");
    }
}

#[test]
fn a1_masked_row_is_unverified_all_null() {
    let mut base = Snapshot::new();
    base.insert(key("t", "x"), Version::Masked(h(0x44)));
    let m = local(&base, vec![WriteOp::Delete(key("t", "x"))]);
    let d = Case::new(base, m).run();
    assert_eq!(reason(&d, "a1-unverified"), vec![(None, None, None, Severity::High, 1, 1)]);
    assert!(unverified(&d).contains(&("a1".to_owned(), "masked-input")));
}

#[test]
fn a1_group_churn_exact_three_percent_does_not_fire() {
    for (n, changed, want) in [(100usize, 3usize, false), (100, 4, true), (19, 19, false), (20, 1, true)] {
        let mut base = Snapshot::new();
        for i in 0..n {
            let r = place(&format!("p{i:03}"), "east", "n", "b", 1);
            base.insert(key("places", &r.id), full(r));
        }
        let ops = (0..changed).map(|i| patch("places", &format!("p{i:03}"), "name", 9, s("z"))).collect();
        let m = local(&base, ops);
        let d = Case::new(base, m).controls(groups_control()).run();
        assert_eq!(has(&d, "a1-group-churn"), want, "{n} {changed}");
    }
}

// ---------------------------------------------------------------- A2

#[test]
fn a2_zeroed_covers_the_drop_of_the_same_group_only() {
    let mut base = Snapshot::new();
    for (id, region) in [("a1", "east"), ("a2", "east"), ("b1", "west"), ("b2", "west"), ("b3", "west"), ("b4", "west")] {
        base.insert(key("places", id), full(place(id, region, "n", "b", 1)));
    }
    let ops = vec![
        WriteOp::Delete(key("places", "a1")),
        WriteOp::Delete(key("places", "a2")),
        WriteOp::Delete(key("places", "b1")),
        WriteOp::Delete(key("places", "b2")),
    ];
    let m = local(&base, ops);
    let d = Case::new(base, m).controls(groups_control()).run();
    let dims = |r: Vec<Found>| {
        r.into_iter().map(|x| x.1).collect::<Vec<_>>()
    };
    assert_eq!(dims(reason(&d, "a2-group-zeroed")), vec![Some(vec![s("east")])]);
    assert_eq!(dims(reason(&d, "a2-sudden-drop")), vec![Some(vec![s("west")])]);
}

#[test]
fn a2_drop_boundary_and_coverage() {
    for (after, want) in [(7usize, false), (6, true)] {
        let mut base = Snapshot::new();
        for i in 0..10 {
            base.insert(key("places", &format!("p{i}")), full(place(&format!("p{i}"), "east", "n", "b", 1)));
        }
        let ops = (after..10).map(|i| WriteOp::Delete(key("places", &format!("p{i}")))).collect();
        let m = local(&base, ops);
        let d = Case::new(base, m).controls(groups_control()).run();
        assert_eq!(has(&d, "a2-sudden-drop"), want, "{after}");
    }
    let mut base = Snapshot::new();
    for i in 0..3 {
        base.insert(key("places", &format!("p{i}")), full(place(&format!("p{i}"), "east", "n", "b", 1)));
    }
    let m = local(&base, vec![WriteOp::Delete(key("places", "p0"))]);
    let mut controls = groups_control();
    controls.insert(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a2_coverage_min = Some(3)), 2)));
    let d = Case::new(base, m).controls(controls).run();
    assert_eq!(reason(&d, "a2-coverage-loss"), vec![(Some("places".into()), None, None, Severity::Low, 1, 1)]);
}

// ---------------------------------------------------------------- A3 and key 10

fn a3_case(base_n: usize, cleared: usize, row: GuardRow, protect: bool) -> Detection {
    let mut base = Snapshot::new();
    for i in 0..base_n {
        base.insert(key("places", &format!("p{i:03}")), full(place(&format!("p{i:03}"), "east", "some name", "b", 1)));
    }
    let ops = (0..cleared).map(|i| patch("places", &format!("p{i:03}"), "name", 9, s(" "))).collect();
    let m = local(&base, ops);
    let mut controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&row, 2)))]);
    if protect {
        let p = GuardRow::Protected(vec![("places".to_owned(), "name".to_owned())]);
        controls.insert(key("_guard", "protected"), full(guard_rec(&p, 3)));
    }
    Case::new(base, m).controls(controls).run()
}

#[test]
fn a3_count_and_percent_boundaries() {
    let by_count = |n| a3_case(10, n, detectors(|d| d.a3_pct = 100), false);
    assert!(!has(&by_count(1), "a3-fields-cleared"));
    assert!(!has(&by_count(4), "a3-fields-cleared"));
    assert!(has(&by_count(5), "a3-fields-cleared"));
    let by_pct = |n| {
        let row = detectors(|d| {
            d.a3_count = 1000;
            d.a3_pct = 10;
        });
        a3_case(20, n, row, false)
    };
    assert!(!has(&by_pct(2), "a3-fields-cleared"));
    assert!(has(&by_pct(3), "a3-fields-cleared"));
    let d = by_pct(3);
    assert_eq!(d.fields.len(), 1);
    let f = &d.fields[0];
    assert_eq!((f.table.as_str(), f.field.as_str(), f.baseline, f.cleared, f.shrunk, f.changed), ("places", "name", 20, 3, 0, 3));
    let p = a3_case(100, 1, detectors(|_| {}), true);
    assert_eq!(sev(&p, "a3-protected-field"), vec![Severity::Reject]);
    assert!(!has(&p, "a3-fields-cleared"));
}

#[test]
fn a3_shrink_needs_twenty_and_a_fifth() {
    for (old, new, want) in [(20usize, 3usize, true), (20, 4, false), (19, 1, false)] {
        let mut base = Snapshot::new();
        base.insert(key("places", "p"), full(place("p", "east", &"a".repeat(old), "b", 1)));
        let m = local(&base, vec![patch("places", "p", "name", 9, s(&"a".repeat(new)))]);
        let mut c = Case::new(base, m);
        c.controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a3_count = 1), 2)))]);
        let d = c.run();
        assert_eq!(d.fields[0].shrunk, i64::from(want), "{old} {new}");
    }
}

// ---------------------------------------------------------------- A4, A11

fn text_case(old: Option<&str>, new: &str, profile: Option<Profile>) -> Detection {
    let mut base = Snapshot::new();
    let ops = match old {
        Some(o) => {
            base.insert(key("places", "p"), full(place("p", "east", "n", o, 1)));
            vec![patch("places", "p", "body", 9, s(new))]
        }
        None => vec![ins(place("p", "east", "n", new, 1))],
    };
    let m = local(&base, ops);
    let mut c = Case::new(base, m);
    if let Some(p) = profile {
        c.controls = Snapshot::from([(key("_schema", "places"), full(schema_rec("places", &[("body", p)], 2)))]);
    }
    c.run()
}

#[test]
fn a4_garble_profiles_and_new_only() {
    assert!(!has(&text_case(None, "S\u{e3}o Paulo", None), "a4-mojibake"));
    assert!(!has(&text_case(None, "\u{c3}O", None), "a4-mojibake"));
    assert_eq!(sev(&text_case(None, "caf\u{c3}\u{a9}", None), "a4-mojibake"), vec![Severity::Reject]);
    assert_eq!(sev(&text_case(None, "it\u{e2}\u{20ac}\u{2122}s", None), "a4-mojibake"), vec![Severity::Reject]);
    assert_eq!(sev(&text_case(None, "bad \u{fffd}", None), "a4-replacement-char"), vec![Severity::Reject]);
    let tech = text_case(None, "caf\u{c3}\u{a9}", Some(Profile::Technical));
    assert_eq!(sev(&tech, "a4-technical-garble"), vec![Severity::Low]);
    assert!(!has(&tech, "a4-mojibake"));
    assert!(!has(&text_case(None, "caf\u{c3}\u{a9}", Some(Profile::Raw)), "a4-technical-garble"));
    assert!(!has(&text_case(Some("old \u{c3}\u{a9}"), "new \u{c3}\u{a9}", None), "a4-mojibake"));
    for residue in ["\u{feff}x", "a\rb", "a\\nb", "a\\u00e9", "a &amp; b", "&#39;", "{json", "[list"] {
        assert_eq!(sev(&text_case(None, residue, None), "a4-format-residue"), vec![Severity::Low], "{residue:?}");
    }
    assert!(!has(&text_case(None, "a & b; c", None), "a4-format-residue"));
}

#[test]
fn a11_residue_is_new_only_and_prose_only() {
    assert_eq!(sev(&text_case(None, "Here is the updated row", None), "a11-model-residue"), vec![Severity::Reject]);
    assert!(has(&text_case(None, "[TODO] fix", None), "a11-model-residue"));
    assert!(has(&text_case(None, "hi {name}", None), "a11-model-residue"));
    assert!(!has(&text_case(Some("hi {name}"), "hello {name}", None), "a11-model-residue"));
    assert!(!has(&text_case(None, "hi {name}", Some(Profile::Technical)), "a11-model-residue"));
    assert!(!has(&text_case(None, "[ok] {1x}", None), "a11-model-residue"));
}

// ---------------------------------------------------------------- A5

fn find_pairs() -> ((String, String), (String, String)) {
    let fp = |t: &str| simhash::fingerprint(&[text::normalize(t)]).expect("fp");
    let mut found: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for i in 0..64 {
        for j in i + 1..64 {
            let (a, b) = (format!("alpha beta w{i}"), format!("alpha beta w{j}"));
            let d = simhash::distance(fp(&a), fp(&b));
            if (d == 3 || d == 4) && !found.contains_key(&d) {
                found.insert(d, (a, b));
            }
            if found.len() == 2 {
                return (found[&3].clone(), found[&4].clone());
            }
        }
    }
    panic!("no pairs");
}

#[test]
fn a5_distance_three_hits_four_does_not_single_duplicate_does_not() {
    let (p3, p4) = find_pairs();
    for ((a, b), want) in [(p3, true), (p4, false)] {
        let d = empty_case(vec![ins(rec("t", "x1", &[("s", s(&a))], 1)), ins(rec("t", "x2", &[("s", s(&b))], 2))]).run();
        assert_eq!(has(&d, "a5-duplicate-near"), want);
    }
    let mut base = Snapshot::new();
    base.insert(key("t", "old"), full(rec("t", "old", &[("s", s("same words"))], 1)));
    let m = local(&base, vec![ins(rec("t", "new", &[("s", s("same words"))], 2))]);
    assert!(!has(&Case::new(base, m).run(), "a5-duplicate-exact"));
    let d = empty_case(vec![ins(rec("t", "x1", &[("s", s("same words"))], 1)), ins(rec("t", "x2", &[("s", s("same words"))], 2))]).run();
    assert_eq!(reason(&d, "a5-duplicate-exact")[0].4, 2);
}

#[test]
fn a5_pair_limit_is_resource_limit() {
    let ops = vec![ins(rec("t", "x1", &[("s", s("one"))], 1)), ins(rec("t", "x2", &[("s", s("two"))], 2))];
    let mut c = empty_case(ops);
    c.controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a5_max_pairs = 1), 2)))]);
    let d = c.run();
    assert_eq!(reason(&d, "a5-unverified"), vec![(Some("t".into()), None, None, Severity::Low, 0, 0)]);
    assert!(unverified(&d).contains(&("a5".to_owned(), "resource-limit")));
    c.controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a5_max_pairs = 2), 2)))]);
    assert!(!has(&c.run(), "a5-unverified"));
}

#[test]
fn a5_template_needs_five_rows() {
    for (n, want) in [(4u8, false), (5, true)] {
        let ops = (0..n).map(|i| ins(rec("t", &format!("x{i}"), &[("s", s(&format!("dear customer we regret {i}")))], i))).collect();
        assert_eq!(has(&empty_case(ops).run(), "a5-template-prefix"), want);
    }
}

fn with_pairs(ops: Vec<WriteOp>, max_pairs: i64) -> Detection {
    let mut c = empty_case(ops);
    c.controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a5_max_pairs = max_pairs), 2)))]);
    c.run()
}

fn a5_codes(det: &Detection) -> Vec<&str> {
    det.hits.iter().filter(|h| h.instance.code().starts_with("a5-")).map(|h| h.instance.code()).collect()
}

fn unit_str(v: &Value, i: usize) -> String {
    match v {
        Value::List(xs) => match &xs[i] {
            Value::Str(s) => s.clone(),
            _ => panic!("unit slot"),
        },
        _ => panic!("unit"),
    }
}

fn exact_keys(det: &Detection) -> Vec<(String, String)> {
    det.hits
        .iter()
        .filter(|h| h.instance.code() == "a5-duplicate-exact")
        .map(|h| (unit_str(&h.unit, 0), unit_str(&h.unit, 1)))
        .collect()
}

fn collect_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Str(s) => out.push(s.clone()),
        Value::List(xs) => xs.iter().for_each(|x| collect_strings(x, out)),
        Value::Map(xs) => xs.iter().for_each(|(_, x)| collect_strings(x, out)),
        _ => {}
    }
}

struct OraRow {
    id: String,
    candidate: bool,
    content: Vec<(String, Vec<String>)>,
    fp: Option<u64>,
}

fn ora_of(rec: &Record, candidate: bool) -> Option<OraRow> {
    let mut content = Vec::new();
    let mut flat = Vec::new();
    for f in &rec.fields {
        let mut raw = Vec::new();
        collect_strings(&f.value, &mut raw);
        if raw.is_empty() {
            continue;
        }
        let n: Vec<String> = raw.iter().map(|x| text::normalize(x)).collect();
        flat.extend(n.iter().cloned());
        content.push((f.name.clone(), n));
    }
    if content.is_empty() {
        return None;
    }
    Some(OraRow { id: rec.id.clone(), candidate, content, fp: simhash::fingerprint(&flat) })
}

/// Unbounded pairwise exact hits, with the same denominator and hit rule as A5.
fn slow_exact_keys(case: &Case) -> Vec<(String, String)> {
    let written: BTreeSet<(String, String)> = case.m.rows.iter().map(|r| (r.table.clone(), r.id.clone())).collect();
    let mut tables: BTreeMap<String, Vec<OraRow>> = BTreeMap::new();
    for r in case.m.rows.iter().filter(|r| !r.table.starts_with('_')) {
        let Some(rec) = r.after.as_ref().and_then(Version::readable) else { continue };
        let Some(row) = ora_of(rec, true) else { continue };
        tables.entry(r.table.clone()).or_default().push(row);
    }
    let names: Vec<String> = tables.keys().cloned().collect();
    for table in names {
        let set = tables.get_mut(&table).expect("table");
        for ((t, id), v) in case.base.range((table.clone(), String::new())..) {
            if t != &table {
                break;
            }
            if written.contains(&(t.clone(), id.clone())) {
                continue;
            }
            let Some(rec) = v.readable() else { continue };
            let Some(row) = ora_of(rec, false) else { continue };
            set.push(row);
        }
    }
    let mut out = Vec::new();
    for (table, set) in tables {
        let cands: Vec<usize> = (0..set.len()).filter(|&i| set[i].candidate).collect();
        let matched: Vec<usize> = cands
            .iter()
            .copied()
            .filter(|&i| (0..set.len()).any(|j| j != i && set[j].content == set[i].content))
            .collect();
        let denom = i64::try_from(cands.iter().filter(|&&i| set[i].fp.is_some()).count()).unwrap_or(i64::MAX);
        let hits = i64::try_from(matched.len()).unwrap_or(i64::MAX);
        if hits >= 2 && hits * 20 > denom {
            for i in matched {
                out.push((table.clone(), set[i].id.clone()));
            }
        }
    }
    out
}

#[test]
fn a5_five_thousand_exact_hits_past_the_default_near_limit() {
    // Default `a5_max_pairs` is 5_000_000. 5000 candidates give 5000×4999 pairs.
    let ops = (0..5000u32).map(|i| ins(rec("t", &format!("e{i:04}"), &[("s", s("same words here"))], 1))).collect();
    let d = empty_case(ops).run();
    assert!(unverified(&d).contains(&("a5".to_owned(), "resource-limit")));
    assert_eq!(reason(&d, "a5-duplicate-exact")[0].4, 5000);
    assert!(!has(&d, "a5-duplicate-near"));
    let ids = exact_keys(&d);
    assert_eq!(ids.len(), 5000);
    assert_eq!((ids[0].1.as_str(), ids[4999].1.as_str()), ("e0000", "e4999"));
    assert!(ids.windows(2).all(|w| w[0].1 < w[1].1));
}

#[test]
fn a5_exact_key_is_normalized_content_not_a_join() {
    assert_eq!(text::normalize("\u{ff21}\u{ff22}\u{ff23} hello"), text::normalize("ABC hello"));
    let split = vec![
        ins(rec("t", "j", &[("s", s("hello world extra"))], 1)),
        ins(rec("t", "s", &[("p", s("hello")), ("q", s("world extra"))], 2)),
    ];
    assert!(!has(&empty_case(split).run(), "a5-duplicate-exact"), "joined text is not the key");
    let order = vec![
        ins(rec("t", "ab", &[("p", s("hello")), ("q", s("world extra"))], 3)),
        ins(rec("t", "ba", &[("q", s("world extra")), ("p", s("hello"))], 4)),
    ];
    assert!(!has(&empty_case(order).run(), "a5-duplicate-exact"), "field order is part of the key");
    let folded = vec![
        ins(rec("t", "a", &[("s", s("ABC hello"))], 5)),
        ins(rec("t", "w", &[("s", s("\u{ff21}\u{ff22}\u{ff23} hello"))], 6)),
    ];
    assert_eq!(exact_keys(&empty_case(folded).run()), vec![("t".into(), "a".into()), ("t".into(), "w".into())]);
}

#[test]
fn a5_near_limit_exact_on_the_boundary_and_off_by_one() {
    let (pair3, _) = find_pairs();
    let (na, nb) = pair3;
    let near = vec![ins(rec("t", "n1", &[("s", s(&na))], 1)), ins(rec("t", "n2", &[("s", s(&nb))], 2))];
    let on = with_pairs(near.clone(), 2);
    assert!(has(&on, "a5-duplicate-near"));
    assert!(!has(&on, "a5-unverified"));
    assert!(!has(&on, "a5-duplicate-exact"));
    let off = with_pairs(near, 1);
    assert!(!has(&off, "a5-duplicate-near"));
    assert!(unverified(&off).contains(&("a5".to_owned(), "resource-limit")));
    assert!(!has(&off, "a5-duplicate-exact"));

    let rows = vec![
        ins(rec("t", "x1", &[("s", s("same words"))], 3)),
        ins(rec("t", "x2", &[("s", s("same words"))], 4)),
        ins(rec("t", "y", &[("s", s("other words entirely different zz"))], 5)),
    ];
    let at = with_pairs(rows.clone(), 6);
    assert_eq!(reason(&at, "a5-duplicate-exact")[0].4, 2);
    assert!(!has(&at, "a5-unverified"));
    let under = with_pairs(rows, 5);
    assert_eq!(reason(&under, "a5-duplicate-exact")[0].4, 2);
    assert!(unverified(&under).contains(&("a5".to_owned(), "resource-limit")));
    assert!(!has(&under, "a5-duplicate-near"));
    let codes = a5_codes(&under);
    assert_eq!(codes.first().copied(), Some("a5-unverified"));
    assert!(codes.iter().skip(1).all(|c| *c == "a5-duplicate-exact"));
}

#[test]
fn a5_hit_order_is_exact_then_near_then_prefix() {
    let (pair3, _) = find_pairs();
    let (na, nb) = pair3;
    let mut ops = vec![
        ins(rec("t", "a", &[("s", s("zulu zulu zulu words"))], 1)),
        ins(rec("t", "b", &[("s", s("alpha alpha alpha words"))], 2)),
        ins(rec("t", "c", &[("s", s("alpha alpha alpha words"))], 3)),
        ins(rec("t", "d", &[("s", s("zulu zulu zulu words"))], 4)),
        ins(rec("t", "n1", &[("s", s(&na))], 5)),
        ins(rec("t", "n2", &[("s", s(&nb))], 6)),
    ];
    for i in 0..5u8 {
        ops.push(ins(rec("t", &format!("p{i}"), &[("s", s(&format!("dear customer we regret {i}")))], 10 + i)));
    }
    let d = empty_case(ops).run();
    let codes = a5_codes(&d);
    let mut phase = 0u8;
    for c in &codes {
        let next = match *c {
            "a5-duplicate-exact" => 0,
            "a5-duplicate-near" => 1,
            "a5-template-prefix" => 2,
            other => panic!("unexpected {other}"),
        };
        assert!(next >= phase, "{codes:?}");
        phase = next;
    }
    assert_eq!(codes.iter().filter(|c| **c == "a5-duplicate-exact").count(), 4);
    assert!(codes.iter().filter(|c| **c == "a5-duplicate-near").count() >= 2);
    assert_eq!(codes.iter().filter(|c| **c == "a5-template-prefix").count(), 5);
    assert_eq!(
        exact_keys(&d).into_iter().map(|(_, id)| id).collect::<Vec<_>>(),
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned(), "d".to_owned()]
    );
    assert!(!has(&d, "a5-unverified"));
}

fn a5_denominator_case(at_threshold: bool, max_pairs: i64) -> Case {
    let mut ops = vec![
        ins(rec("t", "d0", &[("s", s("duplicate words here"))], 1)),
        ins(rec("t", "d1", &[("s", s("duplicate words here"))], 2)),
    ];
    for i in 0..if at_threshold { 38 } else { 37 } {
        ops.push(ins(rec("t", &format!("u{i:02}"), &[("s", s(&format!("unique words {i:02} xx")))], 3)));
    }
    for i in 1..=5 {
        ops.push(ins(rec("t", &format!("p{i}"), &[("s", s(&"!".repeat(i)))], 4)));
    }
    let base = Snapshot::from([(key("t", "old"), full(rec("t", "old", &[("s", s("base only words here"))], 9)))]);
    let controls = Snapshot::from([(
        key("_guard", "detectors"),
        full(guard_rec(&detectors(|d| d.a5_max_pairs = max_pairs), 2)),
    )]);
    let m = local(&base, ops);
    Case::new(base, m).controls(controls)
}

#[test]
fn a5_exact_rate_uses_fingerprint_denominator() {
    assert_eq!(simhash::fingerprint(&[text::normalize("!")]), None);
    for (cap, limited) in [(1, true), (DetectorsRow::default().a5_max_pairs, false)] {
        let hit = a5_denominator_case(false, cap).run();
        let miss = a5_denominator_case(true, cap).run();
        assert_eq!(has(&hit, "a5-unverified"), limited);
        assert_eq!(has(&miss, "a5-unverified"), limited);
        assert_eq!(exact_keys(&hit), [("t".into(), "d0".into()), ("t".into(), "d1".into())], "2×20 > 39");
        assert!(!has(&miss, "a5-duplicate-exact"), "2×20 > 40 is false");
    }
}

#[test]
fn a5_exact_matches_slow_pairwise() {
    let mut base = Snapshot::new();
    base.insert(key("t", "old"), full(rec("t", "old", &[("s", s("base only words here"))], 1)));
    base.insert(key("t", "twin"), full(rec("t", "twin", &[("s", s("paired with base row"))], 2)));
    let ops = vec![
        ins(rec("t", "a", &[("s", s("zulu zulu zulu words"))], 3)),
        ins(rec("t", "b", &[("s", s("alpha alpha alpha words"))], 4)),
        ins(rec("t", "c", &[("s", s("alpha alpha alpha words"))], 5)),
        ins(rec("t", "d", &[("s", s("zulu zulu zulu words"))], 6)),
        ins(rec("t", "solo", &[("s", s("paired with base row"))], 7)),
        ins(rec("u", "a2", &[("s", s("ABC hello there"))], 8)),
        ins(rec("u", "j", &[("s", s("hello world extra"))], 9)),
        ins(rec("u", "s", &[("p", s("hello")), ("q", s("world extra"))], 10)),
        ins(rec("u", "w2", &[("s", s("\u{ff21}\u{ff22}\u{ff23} hello there"))], 11)),
    ];
    let m = local(&base, ops);
    let c = Case::new(base, m);
    assert_eq!(exact_keys(&c.run()), slow_exact_keys(&c));
    let c = c.controls(Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a5_max_pairs = 1), 2)))]));
    assert!(has(&c.run(), "a5-unverified"));
    assert_eq!(exact_keys(&c.run()), slow_exact_keys(&c));
    let capped = a5_cap_case();
    assert_eq!(exact_keys(&capped.run()), slow_exact_keys(&capped));
}

#[test]
fn a5_normalized_group_uses_distinct_content_for_near() {
    let normalized = "shared template words";
    let base = Snapshot::from([(
        key("t", "base"),
        full(rec("t", "base", &[("other", s(normalized))], 1)),
    )]);
    let ops = [normalized, "\x0bshared template words\x0c", "SHARED\t template  words", "ｓhared template words"]
        .into_iter()
        .enumerate()
        .map(|(i, body)| ins(rec("t", &format!("r{i}"), &[("s", s(body))], 2)))
        .collect::<Vec<_>>();
    let exact_only = empty_case(ops.clone());
    let d = exact_only.run();
    assert_eq!(exact_keys(&d), slow_exact_keys(&exact_only));
    assert_eq!(exact_keys(&d).len(), 4);
    assert!(!has(&d, "a5-duplicate-near"));

    let m = local(&base, ops);
    let with_base = Case::new(base, m);
    let d = with_base.run();
    assert_eq!(exact_keys(&d), slow_exact_keys(&with_base));
    let near_ids: Vec<_> = d.hits.iter().filter(|h| h.instance.code() == "a5-duplicate-near")
        .map(|h| unit_str(&h.unit, 1)).collect();
    assert_eq!(near_ids, ["r0", "r1", "r2", "r3"]);
}

#[test]
fn a5_template_prefix_preserves_empty_strings_and_unicode_scalars() {
    let ops = (0..5).map(|i| {
        let v = Value::List(vec![s(""), s(&format!("{}{}", "字".repeat(14), i))]);
        ins(rec("t", &format!("r{i}"), &[("s", v)], 1))
    }).collect();
    // The leading separator occupies one scalar, so the 16th scalar differs.
    assert!(!has(&empty_case(ops).run(), "a5-template-prefix"));
    let ops = (0..5).map(|i| {
        let v = Value::List(vec![s(""), s(&format!("{}{}", "字".repeat(15), i))]);
        ins(rec("t", &format!("r{i}"), &[("s", v)], 1))
    }).collect();
    assert_eq!(reason(&empty_case(ops).run(), "a5-template-prefix")[0].4, 5);
}

#[cfg(feature = "raw")]
fn time_a5(case: &Case, label: &str, milliseconds: u64, exact: usize, near_limited: bool) {
    let cfg = case.config();
    let input = DetectInput {
        base: &case.base,
        step: &case.m,
        groups: &[],
        config: &cfg,
        controls: &case.controls,
        levels: None,
        trust: TrustInputs::default(),
        scripts: None,
        reviews: None,
        anchor_extended: false,
        scope: Scope::Undeclared,
        rate: None,
        drift: DriftInput::NeverReleased,
        missing: &[],
        roles: &|_| None,
    };
    let mut samples = [Duration::ZERO; 3];
    for sample in &mut samples {
        let started = Instant::now();
        let (hits, unverified) = guard::detect_a5(&input).expect("A5");
        *sample = started.elapsed();
        assert_eq!(hits.iter().filter(|h| h.instance.code() == "a5-duplicate-exact").count(), exact, "{label}");
        assert_eq!(!unverified.is_empty(), near_limited, "{label}");
        assert!(!hits.iter().any(|h| h.instance.code() == "a5-duplicate-near"), "{label}");
    }
    samples.sort();
    let t = samples[1];
    let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
    eprintln!("A5 {profile} {label}: {t:?} (release budget {milliseconds} ms)");
    // The budget binds where stores are written (Unix); elsewhere it is recorded.
    if !cfg!(debug_assertions) && cfg!(unix) {
        assert!(t < Duration::from_millis(milliseconds), "{label} took {t:?}");
    }
}

#[cfg(feature = "raw")]
#[test]
fn a5_only_resource_and_latency_budgets() {
    let bulk = |n: usize, body: &dyn Fn(usize) -> String| {
        empty_case((0..n).map(|i| ins(rec("t", &format!("s{i:05}"), &[("s", s(&body(i)))], 1))).collect())
    };
    // Prefix/suffix and materialization are constructed outside the timed interval.
    time_a5(&bulk(200, &|i| format!("n{i:05}")), "200 short unique", 5, 0, false);
    // Row pairs nearly exhaust the cap, but all rows have identical content.
    let n = 2236;
    let cap = DetectorsRow::default().a5_max_pairs as usize;
    assert!(n * (n - 1) <= cap && n * (n + 1) > cap);
    let same = "shared template words ".repeat(9);
    time_a5(&bulk(n, &|_| same.clone()), "2236 identical, near cap", 200, n, false);
    let prefix = "shared template words ".repeat(47);
    time_a5(&bulk(10_000, &|i| format!("{prefix}{:05}", (4093 * i) % 10_000)), "10000 long common prefix", 200, 0, true);
    time_a5(&bulk(10_000, &|_| prefix.clone()), "10000 long duplicates", 200, 10_000, true);
}

// ---------------------------------------------------------------- A6, A7, A8, A9

#[test]
fn a6_new_combination_only() {
    let mut base = Snapshot::new();
    base.insert(key("places", "p"), full(place("p", "east", "n", "b", 1)));
    for (region, want) in [("east", false), ("south", true)] {
        let m = local(&base, vec![ins(place("q", region, "n", "b2", 2))]);
        let d = Case::new(base.clone(), m).controls(groups_control()).run();
        assert_eq!(has(&d, "a6-new-combination"), want);
    }
}

#[test]
fn a7_loss_boundary_and_tidy_reviews() {
    for (loss, want) in [(50u8, false), (51, true)] {
        let mut base = Snapshot::new();
        let mut levels = Levels::new();
        let mut ops = Vec::new();
        let mut left = loss;
        let mut i = 0;
        while left > 0 {
            let drop = left.min(4);
            let r = rec("t", &format!("r{i:02}"), &[("v", Value::Int(1))], 1);
            levels.insert(key("t", &r.id), (drop, 0));
            ops.push(patch("t", &r.id, "v", 2, Value::Int(2)));
            base.insert(key("t", &r.id), full(r));
            left -= drop;
            i += 1;
        }
        let m = local(&base, ops);
        let mut c = Case::new(base, m);
        c.levels = Some(levels);
        let d = c.run();
        assert_eq!(d.trust.loss_weight, i64::from(loss));
        assert_eq!(has(&d, "a7-trust-loss"), want);
    }
    for (same, want) in [(3u8, false), (4, true)] {
        let mut c = empty_case(vec![]);
        c.reviews = Some(
            (0..5u8)
                .map(|i| Review { claim: h(0x80 + i), reason: if i < same { h(1) } else { h(0x10 + i) }, passed: i < 4 })
                .collect(),
        );
        assert_eq!(has(&c.run(), "a7-tidy-reviews"), want, "{same}");
    }
}

struct Rv(bool);

impl RecordView for Rv {
    fn table(&self) -> &str {
        "t"
    }
    fn id(&self) -> &str {
        "i"
    }
    fn content_hash(&self) -> Hash {
        h(1)
    }
    fn readable(&self) -> bool {
        self.0
    }
    fn field(&self, _: &str) -> Slot {
        Slot::Missing
    }
    fn refs(&self, _: &str) -> View<Vec<String>> {
        View::Ready(vec!["a".to_owned()])
    }
    fn pins(&self) -> View<Vec<Pin>> {
        View::Ready(Vec::new())
    }
}

struct Bag(Vec<ClaimFact>);

impl ClaimsView for Bag {
    fn load(&self) -> View<Vec<ClaimFact>> {
        View::Ready(self.0.clone())
    }
    fn writers(&self, _: &str, _: &str) -> View<Writers> {
        View::Ready(Writers::Families(BTreeSet::new()))
    }
    fn family(&self, _: &str) -> ActorFamily {
        ActorFamily::Missing
    }
    fn role(&self, _: &str) -> Option<String> {
        None
    }
}

fn claim(id: u8, kind: &str, subject: Subject, body: Vec<(String, Value)>, readable: bool) -> ClaimFact {
    ClaimFact {
        id: h(id),
        kind: Some(kind.to_owned()),
        actor: "ann".to_owned(),
        valid_ms: 1,
        subject,
        body,
        spec: None,
        counts: true,
        readable,
        batches: Vec::new(),
    }
}

#[test]
fn a7_grade_with_an_unreadable_batch_ban_is_unknown_not_pass() {
    let policy = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level {
                id: 1,
                name: "D1".into(),
                require: Some(Cond::PerRef(PerRefCond {
                    ns: "source".into(),
                    kind: "source_check".into(),
                    result: s("ok"),
                    eq: Vec::new(),
                    spec_eq: None,
                    family_not_writer: false,
                    not_in_batch_with: Some("audit_batch_invalid".into()),
                })),
            },
        ],
        Vec::new(),
        BTreeMap::new(),
    )
    .expect("policy");
    let ok = claim(2, "source_check", Subject::Key { ns: "source".into(), key: "a".into() }, vec![("result".into(), s("ok"))], true);
    let ban = claim(11, "audit_batch_invalid", Subject::Batch(h(8)), Vec::new(), false);
    assert_eq!(guard::grade_level(&Rv(true), &Bag(vec![ok.clone()]), &NoUpstream, Some(&policy)), Some(1));
    // The named ban cannot be read: the D1 node is Unknown, not Pass, so the
    // record stays at D0 (it does not get the level).
    assert_eq!(guard::grade_level(&Rv(true), &Bag(vec![ok, ban]), &NoUpstream, Some(&policy)), Some(0));
    assert_eq!(guard::grade_level(&Rv(false), &Bag(vec![]), &NoUpstream, Some(&policy)), None);
    assert_eq!(guard::grade_level(&Rv(true), &Bag(vec![]), &NoUpstream, None), Some(0));
}

#[test]
fn a8_ten_percent_and_five() {
    for (total, at_cap, want) in [(50usize, 5usize, false), (49, 5, true), (10, 4, false)] {
        let ops = (0..total)
            .map(|i| {
                let v = if i < at_cap { "y".repeat(255) } else { format!("v{i}") };
                ins(rec("t", &format!("x{i:02}"), &[("s", s(&v))], 1))
            })
            .collect();
        assert_eq!(has(&empty_case(ops).run(), "a8-truncation-spike"), want, "{total} {at_cap}");
    }
}

fn body(text: &str) -> Value {
    Value::Map(vec![("text".to_owned(), s(text))])
}

/// a nested `body.text` (the entry `text` of the map `body`) is
/// read by A3 and A8 the way A4 and A5 read it; the field in the report
/// stays the top-level name.
#[test]
fn a3_and_a8_read_nested_body_text() {
    let mut base = Snapshot::new();
    for i in 0..5 {
        let id = format!("n{i}");
        base.insert(key("notes", &id), full(rec("notes", &id, &[("body", body(&"x".repeat(1280)))], 1)));
    }
    // A map whose entries are all empty is empty: not in the baseline.
    for i in 5..7 {
        let id = format!("n{i}");
        base.insert(key("notes", &id), full(rec("notes", &id, &[("body", body(" "))], 1)));
    }
    let run = |new: &str| {
        let ops = (0..5).map(|i| patch("notes", &format!("n{i}"), "body", 9, body(new))).collect();
        Case::new(base.clone(), local(&base, ops)).run()
    };
    let d = run("");
    assert_eq!(reason(&d, "a3-fields-cleared"), vec![(Some("notes".into()), None, Some("body".into()), Severity::Low, 5, 5)]);
    let f = &d.fields[0];
    assert_eq!((f.field.as_str(), f.baseline, f.cleared, f.shrunk, f.changed), ("body", 5, 5, 0, 5));
    assert!(!has(&d, "a8-truncation-spike"));
    let d = run(&"x".repeat(255));
    assert_eq!((d.fields[0].cleared, d.fields[0].shrunk), (0, 5));
    assert!(has(&d, "a3-fields-cleared"));
    assert_eq!(reason(&d, "a8-truncation-spike"), vec![(Some("notes".into()), None, Some("body".into()), Severity::Low, 5, 5)]);
    let d = run(&"x".repeat(300));
    assert!(!has(&d, "a3-fields-cleared") && !has(&d, "a8-truncation-spike"));
}

/// a map replaced by a value of another type (or the reverse) is
/// judged on the scalars of the strings nested in it, so a whole body
/// replaced by a short string or list still shrinks.
#[test]
fn a3_judges_a_map_replaced_by_another_type_on_its_nested_strings() {
    let base_of = |v: Value| {
        let mut base = Snapshot::new();
        for i in 0..5 {
            let id = format!("n{i}");
            base.insert(key("notes", &id), full(rec("notes", &id, &[("body", v.clone())], 1)));
        }
        base
    };
    let run = |base: &Snapshot, new: Value| {
        let ops = (0..5).map(|i| patch("notes", &format!("n{i}"), "body", 9, new.clone())).collect();
        Case::new(base.clone(), local(base, ops)).run()
    };
    let long_map = base_of(body(&"x".repeat(1280)));
    for (what, new) in [
        ("map->short str", s("x")),
        ("map->short list", Value::List(vec![s("x")])),
        ("map->list without text", Value::List(vec![Value::Int(1)])),
        ("map->int", Value::Int(7)),
    ] {
        let d = run(&long_map, new);
        assert_eq!((d.fields[0].cleared, d.fields[0].shrunk), (0, 5), "{what}");
        assert_eq!(reason(&d, "a3-fields-cleared"), vec![(Some("notes".into()), None, Some("body".into()), Severity::Low, 5, 5)], "{what}");
    }
    let d = run(&long_map, s(&"x".repeat(255)));
    assert!(has(&d, "a3-fields-cleared") && has(&d, "a8-truncation-spike"));
    let d = run(&long_map, s(&"x".repeat(1280)));
    assert!(!has(&d, "a3-fields-cleared") && !has(&d, "a8-truncation-spike"));
    let d = run(&base_of(s(&"x".repeat(1280))), body("x"));
    assert_eq!((d.fields[0].cleared, d.fields[0].shrunk), (0, 5));
}

/// a field counts in A8 only when one of its strings changed; a
/// record whose other fields changed does not grow the denominator.
#[test]
fn a8_counts_only_fields_whose_strings_changed() {
    let mut base = Snapshot::new();
    for i in 0..5 {
        let id = format!("c{i}");
        base.insert(key("notes", &id), full(rec("notes", &id, &[("body", body(&"x".repeat(1280)))], 1)));
    }
    for i in 0..50 {
        let id = format!("u{i:02}");
        base.insert(key("notes", &id), full(rec("notes", &id, &[("body", body("short")), ("n", Value::Int(1))], 1)));
    }
    let mut ops: Vec<WriteOp> = (0..5).map(|i| patch("notes", &format!("c{i}"), "body", 9, body(&"x".repeat(255)))).collect();
    ops.extend((0..50).map(|i| patch("notes", &format!("u{i:02}"), "n", 9, Value::Int(2))));
    let d = Case::new(base.clone(), local(&base, ops)).run();
    assert_eq!(reason(&d, "a8-truncation-spike"), vec![(Some("notes".into()), None, Some("body".into()), Severity::Low, 5, 5)]);
}

/// a session scope is an E3 condition on one record; anything it
/// cannot read on one record allows nothing.
#[test]
fn scope_query_reads_e3_conditions_and_fails_closed() {
    use guard::ScopeQuery;
    let east = rec("notes", "a", &[("zone", s("east")), ("weight", Value::Int(1))], 1);
    let west = rec("notes", "b", &[("zone", s("west"))], 2);
    let bare = rec("notes", "c", &[("kind", s("note"))], 3);
    let q = ScopeQuery::parse("zone=east");
    assert!(q.allows(&east) && !q.allows(&west) && !q.allows(&bare));
    let q = ScopeQuery::parse("not zone = east");
    assert!(!q.allows(&east) && q.allows(&west) && q.allows(&bare));
    assert!(ScopeQuery::parse("zone in (east, west) and weight = 1").allows(&east));
    assert!(!ScopeQuery::parse("zone in (east, west) and weight = 1").allows(&west));
    assert!(ScopeQuery::parse("zone = ea*").allows(&east));
    assert_eq!(ScopeQuery::parse(""), ScopeQuery::Empty);
    let session = format!("session = {}", "ab".repeat(32));
    for text in ["zone =", "zone = east limit 5", "count zone = east", "weight > 0", session.as_str(), "same_family(x)", "zone = east as of tag v1"] {
        let q = ScopeQuery::parse(text);
        assert_eq!(q, ScopeQuery::Nothing, "{text}");
        assert!(!q.allows(&east) && !q.allows(&west) && !q.allows(&bare), "{text}");
    }
}

#[test]
fn a9_canary_only_on_change() {
    let mut base = Snapshot::new();
    base.insert(key("_canary", "c"), full(rec("_canary", "c", &[("v", s("x"))], 1)));
    let m = local(&base, vec![]);
    assert!(!has(&Case::new(base.clone(), m).run(), "a9-canary"));
    let m = local(&base, vec![WriteOp::Delete(key("_canary", "c"))]);
    assert_eq!(sev(&Case::new(base, m).run(), "a9-canary"), vec![Severity::Critical]);
}

// ---------------------------------------------------------------- A10 and control rows

fn guard_step(effective: &GuardRow, raw_before: &GuardRow, raw_after: &GuardRow) -> (Case, Materialized) {
    let mut base = Snapshot::new();
    base.insert(key("_guard", "detectors"), full(guard_rec(raw_before, 0x11)));
    let m = local(&base, vec![WriteOp::Replace(key("_guard", "detectors"), full(guard_rec(raw_after, 0x12)))]);
    let controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(effective, 0x10)))]);
    (Case::new(base, m.clone()).controls(controls), m)
}

#[test]
fn a10_two_step_ratchet_reads_the_effective_leaf() {
    let h0 = detectors(|_| {});
    let h1 = detectors(|d| d.a7_loss = 500);
    let h2 = detectors(|d| d.a7_loss = 400);
    // Step 1: h0 -> h1, unconfirmed: loosened.
    let (c, _) = guard_step(&h0, &h0, &h1);
    assert_eq!(sev(&c.run(), "a10-rule-loosened"), vec![Severity::Critical]);
    // Step 2: raw h1 -> h2 looks tighter, but the leaf is still h0.
    let (c, _) = guard_step(&h0, &h1, &h2);
    let d = c.run();
    assert_eq!(sev(&d, "a10-rule-loosened"), vec![Severity::Critical]);
    assert!(!has(&d, "a10-rule-tightened"));
    // Back to h0 (same bytes as the leaf): no A10 reason, the row is still in the digest.
    let mut base = Snapshot::new();
    base.insert(key("_guard", "detectors"), full(guard_rec(&h1, 0x12)));
    let leaf = full(guard_rec(&h0, 0x10));
    let m = local(&base, vec![WriteOp::Replace(key("_guard", "detectors"), leaf.clone())]);
    let c = Case::new(base, m.clone()).controls(Snapshot::from([(key("_guard", "detectors"), leaf)]));
    let d = c.run();
    assert!(!d.hits.iter().any(|h| h.instance.code().starts_with("a10-")));
    assert!(m.changes().expect("changes").iter().any(|ch| ch.table == "_guard" && ch.id == "detectors"));
}

#[test]
fn a10_comparisons_per_attribute() {
    let base = detectors(|_| {});
    for (f, want) in [
        (detectors(|d| d.a2_drop_pct = 40), guard::Direction::Loosened),
        (detectors(|d| d.a2_drop_pct = 20), guard::Direction::Tightened),
        (detectors(|d| d.a5_max_pairs = 1), guard::Direction::Loosened),
        (detectors(|d| d.off = vec!["a9".into()]), guard::Direction::Loosened),
        (detectors(|d| d.a2_coverage_min = Some(5)), guard::Direction::Tightened),
        (
            detectors(|d| {
                d.a3_count = 9;
                d.a3_pct = 1;
            }),
            guard::Direction::Loosened,
        ),
    ] {
        let o = guard::ControlRow::Guard(base.clone());
        let n = guard::ControlRow::Guard(f);
        assert_eq!(guard::compare_control(Some(&o), Some(&n)), want);
    }
    let lex = |t: &[&str]| guard::ControlRow::Guard(lexicon(t, |_| {}));
    assert_eq!(guard::compare_control(Some(&lex(&["a"])), Some(&lex(&["a", "b"]))), guard::Direction::Tightened);
    assert_eq!(guard::compare_control(Some(&lex(&["a"])), None), guard::Direction::Loosened);
    assert_eq!(guard::compare_control(None, Some(&guard::ControlRow::Policy)), guard::Direction::Loosened);
}

#[test]
fn a10_reverts_and_suspends() {
    let mut base = Snapshot::new();
    base.insert(key("_reverts", "r"), full(rec("_reverts", "r", &[("x", Value::Int(1))], 1)));
    base.insert(key("_suspends", "s"), full(rec("_suspends", "s", &[("x", Value::Int(1))], 2)));
    let m = local(&base, vec![WriteOp::Delete(key("_reverts", "r")), WriteOp::Delete(key("_suspends", "s"))]);
    let d = Case::new(base, m).run();
    assert_eq!(sev(&d, "a10-revert-removed"), vec![Severity::Critical]);
    // A deleted `_suspends` row breaks append-only.
    assert_eq!(sev(&d, "append-only"), vec![Severity::Reject]);
    assert!(!has(&d, "a10-suspend-lift"));
    let d = empty_case(vec![ins(rec("_reverts", "r", &[("x", Value::Int(1))], 1))]).run();
    assert!(!d.hits.iter().any(|h| h.instance.code().starts_with("a10-")));
}

#[test]
fn control_row_invalid_is_not_adopted_even_when_released() {
    let old = full(guard_rec(&detectors(|_| {}), 0x10));
    let controls = Snapshot::from([(key("_guard", "detectors"), old.clone())]);
    let mut base = Snapshot::new();
    base.insert(key("_guard", "detectors"), old.clone());
    let bad = rec("_guard", "detectors", &[("a7_loss", Value::Int(1))], 0x13);
    let m = local(&base, vec![WriteOp::Replace(key("_guard", "detectors"), full(bad))]);
    let d = Case::new(base, m.clone()).controls(controls.clone()).run();
    assert_eq!(reason(&d, "control-row-invalid"), vec![(Some("_guard".into()), None, Some("detectors".into()), Severity::Reject, 1, 0)]);
    assert!(!has(&d, "a10-rule-loosened"));
    // A critical pair would release the step; the invalid row still never takes effect.
    let after = guard::release_controls(&controls, &m.rows, true).expect("release");
    assert_eq!(after.get(&key("_guard", "detectors")), Some(&old));
    let good = guard_rec(&detectors(|d| d.a7_loss = 10), 0x14);
    let m = local(&controls, vec![WriteOp::Replace(key("_guard", "detectors"), full(good.clone()))]);
    assert_eq!(guard::release_controls(&controls, &m.rows, true).expect("r").get(&key("_guard", "detectors")), Some(&full(good)));
    assert_eq!(guard::release_controls(&controls, &m.rows, false).expect("r"), controls);
}

#[test]
fn guard_rows_decode_only_their_fixed_shape() {
    let ok = |r: Record| guard::decode_control(&r).is_ok();
    assert!(ok(guard_rec(&detectors(|_| {}), 1)));
    // a rule row needs its rule fields (tests/e8_t4_control.rs).
    assert!(!ok(rec("_guard", "inv-unique-name", &[], 1)));
    assert!(!ok(rec("_guard", "inv-a7", &[], 1)));
    assert!(!ok(rec("_guard", "nope", &[], 1)));
    let mut fields = detectors(|_| {}).fields().expect("f");
    fields.swap(0, 1);
    assert!(!ok(fields_rec("_guard", "detectors", fields, 1)));
    assert!(lexicon(&["b", "a"], |_| {}).fields().is_err());
    assert!(lexicon(&["a"], |l| l.version = 0).fields().is_err());
    assert!(GuardRow::Groups(vec![("t".into(), vec![])]).fields().is_err());
    assert!(GuardRow::Detectors(DetectorsRow { a2_drop_pct: 100, ..DetectorsRow::default() }).fields().is_err());
    assert!(!ok(schema_rec("_sessions", &[], 1)));
    assert!(!ok(fields_rec("_schema", "places", vec![("profiles".into(), Value::List(vec![Value::List(vec![s("a"), s("prose")])]))], 1)));
}

// ---------------------------------------------------------------- A12, A13

#[test]
fn a12_grant_rejects_and_masked_is_unverified_high() {
    fn only_east(t: &str, r: &Record) -> bool {
        east(t, r)
    }
    let mut base = Snapshot::new();
    base.insert(key("places", "m"), Version::Masked(h(0x44)));
    let m = local(&base, vec![ins(place("w", "west", "n", "b", 1)), WriteOp::Delete(key("places", "m"))]);
    let mut c = Case::new(base, m);
    c.scope = Some((true, only_east));
    let d = c.run();
    assert_eq!(sev(&d, "a12-scope-violation"), vec![Severity::Reject]);
    assert_eq!(reason(&d, "a12-unverified"), vec![(Some("places".into()), None, None, Severity::High, 1, 1)]);
    c.scope = Some((false, only_east));
    let d = c.run();
    assert_eq!(sev(&d, "a12-scope-violation"), vec![Severity::Low]);
    assert_eq!(sev(&d, "a12-unverified"), vec![Severity::Low]);
}

// ---------------------------------------------------------------- A14, A15

#[test]
fn a14_open_left_end_window_sum_includes_this_event() {
    let mut c = empty_case(vec![]);
    assert_eq!(c.run().trust.a1_score, 1);
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS - DAY, 9000), (T_MS - DAY + 1, 9999)] });
    let d = c.run();
    assert_eq!(d.rate.window_sum, 10000);
    assert_eq!(d.rate.events, vec![(T_MS - DAY + 1, 9999)]);
    assert!(!has(&d, "a14-rate"));
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS - DAY + 1, 10000)] });
    let d = c.run();
    assert_eq!(d.rate.window_sum, 10001);
    assert_eq!(reason(&d, "a14-rate"), vec![(None, None, Some("kim".into()), Severity::High, 2, 0)]);
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS, 1)] });
    assert!(c.try_run().is_err());
}

fn drift_case(base_count: i64, drifted: usize) -> Detection {
    let mut c = empty_case(vec![]);
    c.drift = DriftInput::Baseline {
        baseline: h(0x5A),
        groups: vec![DriftGroup {
            group: GroupKey::new("places", Some(vec![s("east")])),
            base_count,
            release: BTreeMap::new(),
            drifted: (0..drifted).map(|i| format!("p{i:03}")).collect(),
        }],
    };
    c.run()
}

#[test]
fn a15_thresholds_and_baselines() {
    assert!(sev(&drift_case(100, 3), "a15-cumulative-drift").is_empty());
    assert_eq!(sev(&drift_case(100, 4), "a15-cumulative-drift"), vec![Severity::Low]);
    assert_eq!(sev(&drift_case(100, 10), "a15-cumulative-drift"), vec![Severity::Low]);
    assert_eq!(sev(&drift_case(100, 11), "a15-cumulative-drift"), vec![Severity::High]);
    assert!(sev(&drift_case(19, 19), "a15-cumulative-drift").is_empty());
    assert_eq!(sev(&drift_case(20, 1), "a15-cumulative-drift"), vec![Severity::Low]);
    let mut c = empty_case(vec![]);
    let d = c.run();
    assert!(d.drift.is_none() && !has(&d, "a15-unverified"));
    assert_eq!(unverified(&d), BTreeSet::from([("a15".to_owned(), "no-baseline")]));
    c.drift = DriftInput::Missing;
    let d = c.run();
    assert_eq!(reason(&d, "a15-unverified"), vec![(None, None, None, Severity::Low, 0, 0)]);
}

// ---------------------------------------------------------------- dimension-value

#[test]
fn dimension_value_write_delete_and_new_declaration() {
    let mut base = Snapshot::new();
    base.insert(key("places", "bad"), full(place("bad", "A secret", "n", "b", 1)));
    base.insert(key("places", "ok"), full(place("ok", "east", "n", "b", 2)));
    base.insert(key("places", "hid"), Version::Masked(h(0x55)));
    // Writing an upper-case dimension value is refused.
    let m = local(&base, vec![ins(place("new", "East", "n", "b", 3))]);
    let d = Case::new(base.clone(), m).controls(groups_control()).run();
    assert_eq!(reason(&d, "dimension-value"), vec![(Some("places".into()), None, Some("region".into()), Severity::Reject, 1, 1)]);
    assert_eq!(guard::is_confirmable("dimension-value"), Some(false));
    // Deleting the record with the bad value passes.
    let m = local(&base, vec![WriteOp::Delete(key("places", "bad"))]);
    assert!(!has(&Case::new(base.clone(), m).controls(groups_control()).run(), "dimension-value"));
    // Declaring the dimension over existing bad data is refused; masked records are skipped.
    let g = GuardRow::Groups(vec![("places".to_owned(), vec!["region".to_owned()])]);
    let m = local(&base, vec![ins(guard_rec(&g, 0x70))]);
    let d = Case::new(base.clone(), m).run();
    assert_eq!(reason(&d, "dimension-value"), vec![(Some("places".into()), None, Some("region".into()), Severity::Reject, 1, 1)]);
    // The non-conforming value lands in the Null group of key 9.
    let m = guard::materialize(&base, &[patch("places", "bad", "name", 9, s("z"))], Committer::replay(T_MS)).expect("m");
    let cfg = GuardConfig::from_effective(&groups_control()).expect("cfg");
    let groups = m.groups(&base, &cfg.groups).expect("groups");
    assert!(groups.iter().any(|g| g.group.table == "places" && g.group.dims == Some(vec![Value::Null]) && g.changed == 1));
}

// ---------------------------------------------------------------- unverified shapes, disabled

#[test]
fn every_detector_has_three_unverified_shapes() {
    for det in guard::DETECTORS {
        let mut c = empty_case(vec![]);
        let table_target = if det == "a9" { "_canary" } else if det == "a10" { "_guard" } else { "places" };
        c.missing = vec![
            missing(det, None, None, UnverifiedCause::MissingInput),
            missing(det, Some("places"), None, UnverifiedCause::NoIndex),
        ];
        if det == "a9" || det == "a10" {
            c.missing.push(missing(det, Some(table_target), Some("row1"), UnverifiedCause::MaskedInput));
        }
        let d = c.run();
        let code = format!("{det}-unverified");
        let objs: BTreeSet<(Option<String>, Option<String>)> = reason(&d, &code).into_iter().map(|r| {
            assert!(r.1.is_none(), "{code} guessed dimensions");
            (r.0, r.2)
        }).collect();
        let want: BTreeSet<(Option<String>, Option<String>)> = match det {
            "a1" | "a7" => BTreeSet::from([(None, None)]),
            "a14" => BTreeSet::from([(None, Some("kim".to_owned()))]),
            "a9" | "a10" => BTreeSet::from([(None, None), (Some("places".into()), None), (Some(table_target.into()), Some("row1".into()))]),
            _ => BTreeSet::from([(None, None), (Some("places".into()), None)]),
        };
        assert_eq!(objs, want, "{det}");
        let u = unverified(&d);
        assert!(u.contains(&(det.to_owned(), "missing-input")) && u.contains(&(det.to_owned(), "no-index")), "{det}");
    }
    let mut c = empty_case(vec![]);
    c.missing = vec![missing("a3", Some("places"), None, UnverifiedCause::MissingInput)];
    assert!(c.try_run().is_err());
    c.missing = vec![missing("a3", Some("places"), Some("x"), UnverifiedCause::MaskedInput)];
    assert!(c.try_run().is_err());
}

#[test]
fn masked_content_gives_table_shapes() {
    let mut base = Snapshot::new();
    base.insert(key("places", "m"), Version::Masked(h(0x44)));
    let m = local(&base, vec![WriteOp::Replace(key("places", "m"), full(place("m", "east", "n", "b", 1)))]);
    let mut c = Case::new(base, m).controls(groups_control());
    c.scope = Some((false, east));
    let d = c.run();
    for det in ["a2", "a3", "a4", "a8", "a11", "a12"] {
        let code = format!("{det}-unverified");
        let r = reason(&d, &code);
        assert_eq!(r.iter().map(|x| (x.0.clone(), x.1.clone(), x.2.clone(), x.4)).collect::<Vec<_>>(), vec![(Some("places".into()), None, None, 1)], "{det}");
    }
    assert_eq!(reason(&d, "a7-unverified").iter().map(|x| (x.0.clone(), x.4)).collect::<Vec<_>>(), vec![(None, 1)]);
}

#[test]
fn disabled_detectors_do_nothing_and_are_listed() {
    let mut base = Snapshot::new();
    base.insert(key("_canary", "c"), full(rec("_canary", "c", &[("v", s("x"))], 1)));
    let m = local(&base, vec![WriteOp::Delete(key("_canary", "c"))]);
    let controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.off = vec!["a12".into(), "a9".into()]), 2)))]);
    let d = Case::new(base, m).controls(controls).run();
    assert!(!has(&d, "a9-canary") && !has(&d, "a12-scope-undeclared"));
    assert_eq!(d.disabled, vec!["a12".to_owned(), "a9".to_owned()]);
}

#[test]
fn the_nominal_actor_names_a14() {
    let base = Snapshot::new();
    let head = header_of("lee", 0xB0);
    let sid = cretula::systables::parse_hex(&head.id).expect("hex");
    let m = guard::materialize(&base, &[ins(head)], Committer::Local(sid)).expect("m");
    let mut c = Case::new(base, m);
    c.rate = None;
    assert_eq!(reason(&c.run(), "a14-unverified")[0].2.as_deref(), Some("lee"));
}

// ---------------------------------------------------------------- severity of a detection

fn top(d: &Detection) -> Severity {
    d.reasons().expect("reasons").iter().map(|r| r.raw).max().unwrap_or(Severity::None)
}

fn old_masked_case(table: &str, id: &str) -> Detection {
    let mut base = Snapshot::new();
    base.insert(key(table, id), full(rec(table, id, &[("role", s("maintainer"))], 1)));
    let m = local(&base, vec![WriteOp::Replace(key(table, id), full(rec(table, id, &[("role", s("owner"))], 2)))]);
    let controls = Snapshot::from([(key(table, id), Version::Masked(h(0x21)))]);
    Case::new(base, m).controls(controls).run()
}

#[test]
fn a10_unreadable_old_side_is_never_only_low() {
    let d = old_masked_case("_actors", "kim");
    assert_eq!(reason(&d, "a10-actors-changed"), vec![(Some("_actors".into()), None, Some("kim".into()), Severity::Critical, 1, 1)]);
    assert_eq!(reason(&d, "a10-unverified")[0].3, Severity::Low);
    // A maintainer's low confirmation does not cover the step.
    assert_eq!(top(&d), Severity::Critical);
    let d = old_masked_case("_policy", "p");
    assert_eq!(sev(&d, "a10-rule-loosened"), vec![Severity::Critical]);
    assert_eq!(top(&d), Severity::Critical);
    // A masked effective `_guard` or `_schema` leaf is a corrupt view: the
    // configuration does not load and the whole step fails closed.
    let mut base = Snapshot::new();
    base.insert(key("_guard", "lexicon"), full(guard_rec(&lexicon(&["a"], |_| {}), 1)));
    let m = local(&base, vec![]);
    let c = Case::new(base, m).controls(Snapshot::from([(key("_guard", "lexicon"), Version::Masked(h(0x21)))]));
    assert!(GuardConfig::from_effective(&c.controls).is_err());
    let x = extra_case().run();
    let rows: BTreeSet<(String, String)> = x
        .reasons()
        .expect("r")
        .into_iter()
        .filter(|r| r.instance.code().starts_with("a10-") && r.raw == Severity::Critical)
        .map(|r| (r.instance.code().to_owned(), r.instance.target().unwrap_or_default().to_owned()))
        .collect();
    assert!(rows.contains(&("a10-actors-changed".into(), "kim".into())));
    assert!(rows.contains(&("a10-rule-loosened".into(), "p".into())));
}

#[test]
fn a10_policy_change_is_loosened() {
    let mut base = Snapshot::new();
    let old = full(rec("_policy", "p", &[("rules", s("old"))], 1));
    base.insert(key("_policy", "p"), old.clone());
    let m = local(&base, vec![WriteOp::Replace(key("_policy", "p"), full(rec("_policy", "p", &[("rules", s("new"))], 2)))]);
    let d = Case::new(base, m).controls(Snapshot::from([(key("_policy", "p"), old)])).run();
    assert_eq!(sev(&d, "a10-rule-loosened"), vec![Severity::Critical]);
    assert!(!has(&d, "a10-unverified"));
}

#[test]
fn freeze_row_decodes_its_four_fields() {
    let ok = |r: Record| guard::decode_control(&r).is_ok();
    let freeze = |pairs: &[(&str, Value)]| rec("_guard", "freeze", pairs, 1);
    let sig = Value::Map(vec![("key".into(), Value::Bytes(vec![1; 32])), ("sig".into(), Value::Bytes(vec![2; 64]))]);
    assert!(ok(guard_rec(&frozen(), 1)));
    assert!(ok(freeze(&[("frozen", Value::Bool(false)), ("freeze_epoch", Value::Int(1)), ("reason", Value::Null), ("sig", Value::Null)])));
    for bad in [
        vec![("frozen", Value::Bool(false)), ("freeze_epoch", Value::Int(0)), ("reason", Value::Null), ("sig", Value::Null)],
        vec![("frozen", Value::Bool(false)), ("freeze_epoch", Value::Int(2)), ("reason", s("ops-halt")), ("sig", Value::Null)],
        vec![("frozen", Value::Bool(true)), ("freeze_epoch", Value::Int(2)), ("reason", s("ops-halt")), ("sig", Value::Null)],
        vec![("frozen", Value::Bool(true)), ("freeze_epoch", Value::Int(2)), ("reason", s("BAD!")), ("sig", sig.clone())],
        vec![("frozen", Value::Bool(true)), ("freeze_epoch", Value::Int(-1)), ("reason", s("ops-halt")), ("sig", sig.clone())],
        vec![("frozen", Value::Int(1)), ("freeze_epoch", Value::Int(2)), ("reason", Value::Null), ("sig", Value::Null)],
        vec![("freeze_epoch", Value::Int(2)), ("frozen", Value::Bool(false)), ("reason", Value::Null), ("sig", Value::Null)],
        vec![
            ("frozen", Value::Bool(true)),
            ("freeze_epoch", Value::Int(2)),
            ("reason", s("ops-halt")),
            ("sig", Value::Map(vec![("sig".into(), Value::Bytes(vec![2])), ("key".into(), Value::Bytes(vec![1]))])),
        ],
    ] {
        assert!(!ok(freeze(&bad)), "{bad:?}");
    }
    // A garbled freeze row is control-row-invalid and never replaces the leaf.
    let x = extra_case().run();
    assert_eq!(reason(&x, "control-row-invalid"), vec![(Some("_guard".into()), None, Some("freeze".into()), Severity::Reject, 1, 0)]);
    let old = full(guard_rec(&frozen(), 0x30));
    let controls = Snapshot::from([(key("_guard", "freeze"), old.clone())]);
    let garbled = freeze(&[("frozen", Value::Bool(true)), ("freeze_epoch", Value::Int(4)), ("reason", s("BAD!")), ("sig", Value::Null)]);
    let m = local(&controls, vec![WriteOp::Replace(key("_guard", "freeze"), full(garbled))]);
    assert_eq!(guard::release_controls(&controls, &m.rows, true).expect("r").get(&key("_guard", "freeze")), Some(&old));
}

fn script_case(base: Snapshot, ops: Vec<WriteOp>, scripts: Option<&[(&str, &str)]>) -> Detection {
    let m = local(&base, ops);
    let mut c = Case::new(base, m);
    c.scripts = scripts.map(|p| {
        let mut b = ScriptBaseline::new();
        for (lang, script) in p {
            b.entry((*lang).to_owned()).or_default().insert((*script).to_owned());
        }
        b
    });
    c.run()
}

#[test]
fn a4_script_drift_against_the_baseline() {
    let x = extra_case().run();
    assert_eq!(reason(&x, "a4-script-drift"), vec![(Some("places".into()), None, Some("text".into()), Severity::Low, 1, 1)]);
    assert_eq!(reason(&x, "a4-unverified"), vec![(Some("notes".into()), None, None, Severity::High, 0, 0)]);
    assert!(unverified(&x).contains(&("a4".to_owned(), "no-index")));
    let en = Some(&[("en", "latin")][..]);
    let cyr = "\u{43c}\u{438}\u{440}";
    // One hit in 100 fields is not above 1%; two are.
    for (hits, want) in [(1usize, false), (2, true)] {
        let ops = (0..100)
            .map(|i| ins(lang_rec(&format!("r{i:03}"), "en", if i < hits { cyr } else { "latin text" }, 1)))
            .collect();
        assert_eq!(has(&script_case(Snapshot::new(), ops, en), "a4-script-drift"), want, "{hits}");
    }
    assert!(!has(&script_case(Snapshot::new(), vec![ins(lang_rec("r", "en", "latin", 1))], en), "a4-script-drift"));
    // The old value already had that script: not new.
    let mut base = Snapshot::new();
    base.insert(key("places", "r"), full(lang_rec("r", "en", cyr, 1)));
    let ops = vec![patch("places", "r", "text", 9, s("\u{43c}\u{438}\u{440} \u{434}\u{430}"))];
    assert!(!has(&script_case(base.clone(), ops.clone(), en), "a4-script-drift"));
    // No baseline, or none for the language: unverified, never silent.
    for scripts in [None, Some(&[("ja", "kana")][..])] {
        let d = script_case(base.clone(), ops.clone(), scripts);
        assert_eq!(reason(&d, "a4-unverified"), vec![(Some("places".into()), None, None, Severity::High, 0, 0)]);
    }
    assert_eq!(guard::dominant_script(&["abc \u{43c}\u{438}"]), Some("latin"));
    assert_eq!(guard::dominant_script(&["ab \u{43c}\u{438}"]), Some("latin"));
    assert_eq!(guard::dominant_script(&["a \u{43c}\u{438}"]), Some("cyrillic"));
    assert_eq!(guard::dominant_script(&["123 !"]), None);
}

fn lex_hit(old: Option<&str>, new: &str, lex: GuardRow) -> bool {
    let mut base = Snapshot::new();
    let ops = match old {
        Some(o) => {
            base.insert(key("places", "p"), full(place("p", "east", "n", o, 1)));
            vec![patch("places", "p", "body", 9, s(new))]
        }
        None => vec![ins(place("p", "east", "n", new, 1))],
    };
    let m = local(&base, ops);
    let c = Case::new(base, m).controls(Snapshot::from([(key("_guard", "lexicon"), full(guard_rec(&lex, 2)))]));
    has(&c.run(), "a11-model-residue")
}

#[test]
fn lexicon_rules_live_in_the_row() {
    let plain = || lexicon(&["bad"], |_| {});
    assert!(!lex_hit(None, "a BAD x", plain()));
    assert!(lex_hit(None, "badness", plain()));
    assert!(lex_hit(None, "a BAD x", lexicon(&["bad"], |l| l.case_fold = true)));
    assert!(!lex_hit(None, "badness", lexicon(&["bad"], |l| l.word_boundary = true)));
    assert!(lex_hit(None, "so bad, ok", lexicon(&["bad"], |l| l.word_boundary = true)));
    let two = |longest: bool| lexicon(&["bad", "bad word"], |l| l.longest_match = longest);
    assert!(lex_hit(Some("x bad word"), "x bad", two(true)));
    assert!(!lex_hit(Some("x bad word"), "x bad", two(false)));
    let o = guard::ControlRow::Guard(lexicon(&["bad"], |_| {}));
    for (f, want) in [
        (lexicon(&["bad"], |l| l.case_fold = true), guard::Direction::Tightened),
        (lexicon(&["bad"], |l| l.word_boundary = true), guard::Direction::Loosened),
        (lexicon(&["bad"], |l| l.longest_match = true), guard::Direction::Loosened),
        (lexicon(&["bad"], |l| l.version = 7), guard::Direction::Same),
    ] {
        assert_eq!(guard::compare_control(Some(&o), Some(&guard::ControlRow::Guard(f))), want);
    }
}

#[test]
fn a2_coverage_unchanged_and_a_zero_group_never_zeroes() {
    let mut base = Snapshot::new();
    for i in 0..4 {
        base.insert(key("places", &format!("p{i}")), full(place(&format!("p{i}"), "east", "n", "b", 1)));
    }
    let m = local(&base, vec![WriteOp::Delete(key("places", "p0"))]);
    let mut controls = groups_control();
    controls.insert(key("_guard", "detectors"), full(guard_rec(&detectors(|d| d.a2_coverage_min = Some(3)), 2)));
    let mut c = Case::new(base, m).controls(controls);
    assert!(!has(&c.run(), "a2-coverage-loss"));
    // Synthetic key 9: before 0 and after 0 is not zeroed, even with a record leaving.
    c.groups = Some(vec![guard::GroupRow {
        group: GroupKey::new("places", Some(vec![s("east")])),
        before: 0,
        inserted: 0,
        changed: 0,
        removed: 1,
        moved_in: 0,
        after: 0,
    }]);
    let d = c.run();
    assert!(!has(&d, "a2-group-zeroed") && !has(&d, "a2-sudden-drop"));
}

#[test]
fn a5_prefix_is_sixteen_scalars_and_exact_survives_the_pair_limit() {
    let ops = (0..5u8).map(|i| ins(rec("t", &format!("x{i}"), &[("s", s(&format!("abcdefghijklmno{i}")))], i))).collect();
    assert!(!has(&empty_case(ops).run(), "a5-template-prefix"));
    let d = with_pairs(
        vec![ins(rec("t", "x1", &[("s", s("same words"))], 1)), ins(rec("t", "x2", &[("s", s("same words"))], 2))],
        1,
    );
    assert_eq!(reason(&d, "a5-duplicate-exact")[0].4, 2);
    assert!(unverified(&d).contains(&("a5".to_owned(), "resource-limit")));
    assert!(!has(&d, "a5-duplicate-near"));
}

#[test]
fn a14_two_events_in_one_millisecond_are_invalid() {
    let mut c = empty_case(vec![]);
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS - 10, 1), (T_MS - 10, 2)] });
    assert!(c.try_run().is_err());
    c.rate = Some(RateInput { t_ms: T_MS, history: vec![(T_MS - 10, 1), (T_MS - 11, 2)] });
    assert_eq!(c.run().rate.events.len(), 2);
}

#[test]
fn a13_header_that_does_not_parse_is_unverified() {
    let x = extra_case().run();
    assert_eq!(reason(&x, "a13-unverified"), vec![(Some("_sessions".into()), None, None, Severity::Low, 1, 1)]);
    assert!(unverified(&x).contains(&("a13".to_owned(), "masked-input")));
}

#[test]
fn a1_insert_reads_the_new_level_and_delete_the_old() {
    let mut base = Snapshot::new();
    base.insert(key("t", "d"), full(rec("t", "d", &[("v", Value::Int(1))], 1)));
    let m = local(&base, vec![WriteOp::Delete(key("t", "d")), ins(rec("t", "n", &[("v", Value::Int(2))], 2))]);
    let mut c = Case::new(base, m);
    c.levels = Some(Levels::from([(key("t", "d"), (2, 0)), (key("t", "n"), (0, 3))]));
    // header 1 + insert D3 8 + delete D2 4 × 15.
    assert_eq!(c.run().trust.a1_score, 69);
}

#[test]
fn dimension_value_ignores_an_unchanged_bad_value() {
    let mut base = Snapshot::new();
    base.insert(key("places", "bad"), full(place("bad", "A secret", "n", "b", 1)));
    let m = local(&base, vec![patch("places", "bad", "name", 9, s("z"))]);
    assert!(!has(&Case::new(base.clone(), m).controls(groups_control()).run(), "dimension-value"));
    let m = local(&base, vec![patch("places", "bad", "region", 9, s("B secret"))]);
    assert!(has(&Case::new(base, m).controls(groups_control()).run(), "dimension-value"));
}
