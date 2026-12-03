// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! control rows: `limits`, `recycle`,
//! `retention`, `grants`, `inv-<rule id>`, `_suspends` inserts judged by
//! content, invalid candidates that never become leaves, and the three
//! cells. Byte vectors are the `control_vectors` object of
//! `tests/ref_py/e8_t2_vectors.json` (computed by `e8_t2_ref.py`).

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use std::collections::BTreeSet;
use std::path::Path;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{
    self, Committer, ControlRow, DetectInput, Detection, DetectorsRow, Direction, DriftInput, Entry, GuardConfig,
    GuardRow, LimitsRow, Materialized, Op, PolicyRoots, RateInput, RecycleRow, Report, RetentionRow, Scope, Severity,
    Snapshot, TrustInputs, Version, WriteOp,
};
use cretula::record::{Field, Nonce, Record};
use cretula::session::{Session, SessionKind};
use cretula::storage::SpaceLimits;
use cretula::systables::{Suspension, SystemRecord};

const VECTORS: &str = include_str!("ref_py/e8_t2_vectors.json");
const T_MS: i64 = 1_700_000_000_000;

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

fn fresh(seed: u8) -> impl FnMut() -> cretula::Result<Nonce> {
    let mut i = 0;
    move || {
        i += 1;
        Ok(nonce(seed, i - 1))
    }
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

fn header() -> Record {
    let session = Session {
        actor: "kim".to_owned(),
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
    session.to_record(&mut fresh(0xA0)).expect("header")
}

fn ins(r: Record) -> WriteOp {
    WriteOp::Insert(key(&r.table, &r.id), Version::Full(r))
}

fn guard_rec(row: &GuardRow, seed: u8) -> Record {
    fields_rec("_guard", row.id(), row.fields().expect("row"), seed)
}

fn local(base: &Snapshot, mut ops: Vec<WriteOp>) -> Materialized {
    let head = header();
    let sid = cretula::systables::parse_hex(&head.id).expect("hex");
    ops.insert(0, ins(head));
    guard::materialize(base, &ops, Committer::Local(sid)).expect("materialize")
}

fn limits(f: impl FnOnce(&mut LimitsRow)) -> GuardRow {
    let mut l = LimitsRow::default();
    f(&mut l);
    GuardRow::Limits(l)
}

fn recycle(f: impl FnOnce(&mut RecycleRow)) -> GuardRow {
    let mut r = RecycleRow::default();
    f(&mut r);
    GuardRow::Recycle(r)
}

fn retention(f: impl FnOnce(&mut RetentionRow)) -> GuardRow {
    let mut r = RetentionRow::default();
    f(&mut r);
    GuardRow::Retention(r)
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn rule(id: &str, table: &str, strength: Strength, kind: RuleKind) -> Rule {
    Rule { id: id.to_owned(), table: table.to_owned(), strength, kind }
}

fn inv(id: &str, table: &str, strength: Strength, kind: RuleKind) -> GuardRow {
    GuardRow::invariant(rule(id, table, strength, kind))
}

fn min_rule(id: &str, min: i64, required: Vec<Vec<Value>>, strength: Strength) -> GuardRow {
    inv(id, "notes", strength, RuleKind::MinCount { dims: names(&["zone"]), min, required })
}

fn rules() -> Vec<(&'static str, GuardRow)> {
    vec![
        ("not_empty", inv("notes-text", "notes", Strength::Hard, RuleKind::NotEmpty { field: "text".into() })),
        ("forbid_field", inv("no-grade", "notes", Strength::Hard, RuleKind::ForbidField { field: "grade".into() })),
        (
            "ref_exists",
            inv("place-ref", "notes", Strength::Soft, RuleKind::RefExists { field: "place".into(), target: "places".into() }),
        ),
        (
            "unique",
            inv("notes-unique", "notes", Strength::Hard, RuleKind::Unique { field: "text".into(), scope: names(&["kind", "lang"]) }),
        ),
        ("min_count", inv("min-zone", "notes", Strength::Hard, RuleKind::MinCount {
            dims: names(&["zone"]),
            min: 5,
            required: vec![vec![s("east")], vec![s("west")]],
        })),
        (
            "max_count",
            inv("max-zone", "notes", Strength::Hard, RuleKind::MaxCount { dims: names(&["zone", "kind"]), max: 100 }),
        ),
    ]
}

fn suspend_rec(session: Hash, seed: u8) -> Record {
    Suspension::Suspend { session, by: "kim".into(), reason: "ops-halt".into() }.to_record(&mut fresh(seed)).expect("suspend")
}

fn lift_rec(suspend: Hash, seed: u8) -> Record {
    Suspension::Lift { suspend, by: "kim".into() }.to_record(&mut fresh(seed)).expect("lift")
}

fn t4_base() -> Snapshot {
    let mut base = Snapshot::new();
    for (row, seed) in [
        (limits(|_| {}), 0x80),
        (recycle(|_| {}), 0x81),
        (retention(|_| {}), 0x82),
        (min_rule("old-min", 2, vec![], Strength::Hard), 0x83),
    ] {
        base.insert(key("_guard", row.id()), full(guard_rec(&row, seed)));
    }
    base
}

fn not_empty_fields() -> Vec<(String, Value)> {
    inv("x", "notes", Strength::Hard, RuleKind::NotEmpty { field: "text".into() }).fields().expect("f")
}

fn t4_ops() -> Vec<WriteOp> {
    vec![
        WriteOp::Replace(key("_guard", "limits"), full(guard_rec(&limits(|l| l.max_file_bytes = 8 << 30), 0x84))),
        WriteOp::Replace(key("_guard", "recycle"), full(guard_rec(&recycle(|r| r.min_age_days = 7), 0x85))),
        WriteOp::Replace(
            key("_guard", "retention"),
            full(guard_rec(
                &retention(|r| {
                    r.keep_last = Some(10);
                    r.keep_since = Some(30);
                }),
                0x86,
            )),
        ),
        ins(rec("_guard", "grants", &[("w_small", Value::Int(10_000))], 0x87)),
        ins(guard_rec(
            &inv("notes-unique", "notes", Strength::Soft, RuleKind::Unique { field: "text".into(), scope: vec![] }),
            0x88,
        )),
        WriteOp::Delete(key("_guard", "inv-old-min")),
        ins(fields_rec("_guard", "inv-retention_ge_window", not_empty_fields(), 0x89)),
        ins(suspend_rec(h(0x8A), 0x8B)),
        ins(lift_rec(h(0x8C), 0x8D)),
        ins(rec("_suspends", "zz", &[("kind", s("suspend"))], 0x8E)),
    ]
}

fn detect_with(base: &Snapshot, m: &Materialized, controls: &Snapshot) -> cretula::Result<(Detection, Vec<guard::GroupRow>)> {
    let cfg = GuardConfig::from_effective(controls)?;
    let groups = m.groups(base, &cfg.groups)?;
    let levels = guard::Levels::new();
    let input = DetectInput {
        base,
        step: m,
        groups: &groups,
        config: &cfg,
        controls,
        levels: Some(&levels),
        trust: TrustInputs::default(),
        scripts: None,
        reviews: None,
        anchor_extended: false,
        scope: Scope::Undeclared,
        rate: Some(RateInput { t_ms: T_MS, history: vec![] }),
        drift: DriftInput::NeverReleased,
        missing: &[],
        roles: &|_| None,
    };
    Ok((guard::detect(&input)?, groups))
}

fn run(base: &Snapshot, m: &Materialized, controls: &Snapshot) -> Detection {
    detect_with(base, m, controls).expect("detect").0
}

fn report_body(base: &Snapshot, m: &Materialized, controls: &Snapshot) -> Vec<u8> {
    let (det, groups) = detect_with(base, m, controls).expect("detect");
    let n = &m.nominal;
    let mut r = Report::new(
        Op::plain(n.kind, Entry::Commit),
        n.session,
        &n.actor,
        &n.instruction_ref,
        PolicyRoots::default(),
        h(0x32),
        m.change_digest().expect("digest"),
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
    r.budget = m.budget().expect("budget");
    guard::encode_report(&r).expect("report")
}

fn row_bytes(fields: &[(String, Value)]) -> String {
    let v = Value::List(fields.iter().map(|(n, v)| Value::List(vec![s(n), v.clone()])).collect());
    hex(&ce::encode(&v).expect("ce"))
}

fn engine_vectors() -> Vec<(String, String)> {
    let base = t4_base();
    let m = local(&base, t4_ops());
    let body = report_body(&base, &m, &base);
    let mut out = vec![
        ("report_t4".to_owned(), hex(&body)),
        ("report_hash_t4".to_owned(), guard::report_hash(&body).to_hex()),
    ];
    let f = |r: GuardRow| row_bytes(&r.fields().expect("fields"));
    out.push(("row_limits_default".into(), f(limits(|_| {}))));
    out.push((
        "row_limits_tuned".into(),
        f(limits(|l| {
            *l = LimitsRow { emergency_bytes: 8 << 20, max_file_bytes: 1 << 30, reserve_percent: 20, warn_file_bytes: 512 << 20 };
        })),
    ));
    out.push(("row_recycle_default".into(), f(recycle(|_| {}))));
    out.push(("row_retention_all".into(), f(retention(|_| {}))));
    out.push((
        "row_retention_prune".into(),
        f(retention(|r| {
            r.keep_last = Some(10);
            r.keep_sealed = false;
            r.keep_since = Some(30);
        })),
    ));
    for (kind, row) in rules() {
        out.push((format!("row_inv_{kind}"), f(row)));
    }
    out
}

fn file_vectors() -> Vec<(String, String)> {
    let b = VECTORS.as_bytes();
    let start = VECTORS.find("\"control_vectors\"").expect("control_vectors");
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
fn every_control_vector_matches_python_byte_for_byte() {
    let mut want = file_vectors();
    let mut got = engine_vectors();
    want.sort();
    got.sort();
    assert_eq!(want.len(), 13, "leaf count");
    assert_eq!(want.len(), got.len());
    for ((wk, wv), (gk, gv)) in want.iter().zip(&got) {
        assert_eq!(wk, gk);
        assert_eq!(wv, gv, "{wk}");
    }
}

// ---------------------------------------------------------------- helpers

fn decodes(r: &Record) -> bool {
    guard::decode_control(r).is_ok()
}

fn guard_ok(id: &str, fields: Vec<(String, Value)>) -> bool {
    decodes(&fields_rec("_guard", id, fields, 1))
}

fn with(mut fields: Vec<(String, Value)>, name: &str, v: Value) -> Vec<(String, Value)> {
    for f in &mut fields {
        if f.0 == name {
            f.1 = v.clone();
        }
    }
    fields
}

/// `(code, table, target) -> raw` of the A10 and `control-row-invalid` rows.
fn a10_rows(d: &Detection) -> BTreeSet<(String, String, String, Severity)> {
    d.reasons()
        .expect("reasons")
        .into_iter()
        .filter(|r| r.instance.code().starts_with("a10-") || r.instance.code() == "control-row-invalid")
        .map(|r| {
            (
                r.instance.code().to_owned(),
                r.instance.table().unwrap_or_default().to_owned(),
                r.instance.target().unwrap_or_default().to_owned(),
                r.raw,
            )
        })
        .collect()
}

fn row(code: &str, table: &str, target: &str, sev: Severity) -> (String, String, String, Severity) {
    (code.to_owned(), table.to_owned(), target.to_owned(), sev)
}

/// One step replacing (or inserting) `_guard/<id>` with `new`, the effective
/// and raw old side being `old`.
fn guard_step(old: Option<&GuardRow>, new: Option<Record>, id: &str) -> (Snapshot, Materialized) {
    let mut base = Snapshot::new();
    if let Some(o) = old {
        base.insert(key("_guard", id), full(guard_rec(o, 0x40)));
    }
    let op = match (old, new) {
        (_, None) => WriteOp::Delete(key("_guard", id)),
        (None, Some(n)) => ins(n),
        (Some(_), Some(n)) => WriteOp::Replace(key("_guard", id), full(n)),
    };
    let m = local(&base, vec![op]);
    (base, m)
}

fn step_rows(old: Option<&GuardRow>, new: Option<Record>, id: &str) -> BTreeSet<(String, String, String, Severity)> {
    let (base, m) = guard_step(old, new, id);
    a10_rows(&run(&base, &m, &base))
}

// ---------------------------------------------------------------- the vector case, read back

#[test]
fn t4_case_reasons() {
    let base = t4_base();
    let m = local(&base, t4_ops());
    let sus = suspend_rec(h(0x8A), 0x8B).id;
    let lift = lift_rec(h(0x8C), 0x8D).id;
    let want: BTreeSet<_> = [
        row("a10-capacity", "_guard", "limits", Severity::Low),
        row("a10-rule-loosened", "_guard", "recycle", Severity::Critical),
        row("a10-rule-loosened", "_guard", "retention", Severity::Critical),
        row("control-row-invalid", "_guard", "grants", Severity::Reject),
        row("a10-rule-tightened", "_guard", "inv-notes-unique", Severity::High),
        row("a10-rule-loosened", "_guard", "inv-old-min", Severity::Critical),
        row("control-row-invalid", "_guard", "inv-retention_ge_window", Severity::Reject),
        row("a10-rule-tightened", "_suspends", &sus, Severity::High),
        row("a10-suspend-lift", "_suspends", &lift, Severity::High),
        row("control-row-invalid", "_suspends", "zz", Severity::Reject),
    ]
    .into_iter()
    .collect();
    assert_eq!(a10_rows(&run(&base, &m, &base)), want);
}

// ---------------------------------------------------------------- formats

#[test]
fn rows_round_trip_through_their_fields() {
    let mut all = vec![
        limits(|_| {}),
        recycle(|_| {}),
        retention(|_| {}),
        retention(|r| *r = RetentionRow { keep_last: Some(1), keep_sealed: false, keep_since: Some(0), keep_tags: false }),
    ];
    all.extend(rules().into_iter().map(|(_, r)| r));
    for r in all {
        let back = guard::decode_control(&guard_rec(&r, 3)).expect("decode");
        assert_eq!(back, ControlRow::Guard(r));
    }
    // An encoder never writes what the decoder refuses.
    assert!(limits(|l| l.warn_file_bytes = l.max_file_bytes + 1).fields().is_err());
    let mut bad_id = inv("ok", "notes", Strength::Hard, RuleKind::NotEmpty { field: "text".into() });
    if let GuardRow::Invariant { id, .. } = &mut bad_id {
        *id = "inv-other".into();
    }
    assert!(bad_id.fields().is_err());
}

#[test]
fn grants_never_decodes_and_never_becomes_a_leaf() {
    for fields in [vec![], vec![("w_small".to_owned(), Value::Int(10_000))], vec![("x".to_owned(), Value::Null)]] {
        assert!(!guard_ok("grants", fields.clone()));
        let (base, m) = guard_step(None, Some(fields_rec("_guard", "grants", fields, 2)), "grants");
        assert!(a10_rows(&run(&base, &m, &base)).contains(&row("control-row-invalid", "_guard", "grants", Severity::Reject)));
        // A critical pair releases the step; the row still never takes effect.
        let after = guard::release_controls(&base, &m.rows, true).expect("release");
        assert!(!after.contains_key(&key("_guard", "grants")));
    }
}

#[test]
fn limits_and_recycle_own_their_fields() {
    let lf = limits(|_| {}).fields().expect("f");
    let rf = recycle(|_| {}).fields().expect("f");
    let mut l_plus = lf.clone();
    l_plus.push(("min_age_days".into(), Value::Int(30)));
    assert!(!guard_ok("limits", l_plus));
    let mut r_plus = rf.clone();
    r_plus.push(("reserve_percent".into(), Value::Int(10)));
    assert!(!guard_ok("recycle", r_plus));
    let mut r_front = vec![("max_file_bytes".to_owned(), Value::Int(1))];
    r_front.extend(rf.clone());
    assert!(!guard_ok("recycle", r_front));
    assert!(!guard_ok("recycle", lf.clone()));
    assert!(!guard_ok("limits", rf));
    let reserve = (4_i64 << 30) * 10 / 100;
    for (name, v) in [
        ("reserve_percent", 101),
        ("max_file_bytes", 0),
        ("warn_file_bytes", (4 << 30) + 1),
        ("emergency_bytes", reserve + 1),
        ("emergency_bytes", -1),
        ("warn_file_bytes", -1),
    ] {
        assert!(!guard_ok("limits", with(lf.clone(), name, Value::Int(v))), "{name}={v}");
    }
    assert!(guard_ok("limits", with(lf.clone(), "emergency_bytes", Value::Int(reserve))));
    assert!(guard_ok("limits", with(lf.clone(), "warn_file_bytes", Value::Int(4 << 30))));
    assert!(!guard_ok("limits", with(lf, "reserve_percent", s("10"))));
    let rf = recycle(|_| {}).fields().expect("f");
    assert!(!guard_ok("recycle", with(rf.clone(), "min_bytes", Value::Int(-1))));
    assert!(guard_ok("recycle", with(rf, "min_age_days", Value::Int(0))));
}

#[test]
fn retention_keep_all_has_one_writing() {
    let all = retention(|_| {}).fields().expect("f");
    assert_eq!(
        all,
        vec![
            ("keep_last".to_owned(), Value::Null),
            ("keep_sealed".to_owned(), Value::Bool(true)),
            ("keep_since".to_owned(), Value::Null),
            ("keep_tags".to_owned(), Value::Bool(true)),
        ]
    );
    for (name, v) in [
        ("keep_last", Value::Int(5)),
        ("keep_since", Value::Int(5)),
        ("keep_sealed", Value::Bool(false)),
        ("keep_tags", Value::Bool(false)),
    ] {
        assert!(!guard_ok("retention", with(all.clone(), name, v.clone())), "{name}");
    }
    let prune = with(with(all.clone(), "keep_last", Value::Int(1)), "keep_since", Value::Int(0));
    assert!(guard_ok("retention", prune.clone()));
    assert!(!guard_ok("retention", with(prune.clone(), "keep_last", Value::Int(0))));
    assert!(!guard_ok("retention", with(prune, "keep_since", Value::Int(-1))));
}

#[test]
fn rule_ids_are_1_to_128_bytes_and_not_reserved() {
    let f = not_empty_fields();
    assert!(guard_ok(&format!("inv-{}", "r".repeat(128)), f.clone()));
    assert!(guard_ok("inv-\u{4e0d}\u{8b8a}", f.clone()));
    let long = format!("inv-{}", "r".repeat(129));
    for id in [long.as_str(), "inv-", "inv-a7", "inv-freeze", "inv-limits", "inv-grants"] {
        assert!(!guard_ok(id, f.clone()), "{id}");
    }
    for builtin in guard::BUILTIN_RULES {
        assert!(!guard_ok(&format!("inv-{builtin}"), f.clone()), "{builtin}");
    }
    for fixed in guard::GUARD_ROW_IDS {
        assert!(!guard_ok(&format!("inv-{fixed}"), f.clone()), "{fixed}");
    }
    // 43 three-byte scalars are 129 bytes.
    assert!(!guard_ok(&format!("inv-{}", "\u{4e0d}".repeat(43)), f));
}

#[test]
fn rule_contents_decode_only_their_fixed_shape() {
    assert!(!guard_ok("inv-x", vec![]));
    let base = not_empty_fields();
    assert!(guard_ok("inv-x", base.clone()));
    for (name, v) in [
        ("kind", s("regex")),
        ("kind", s("immutable")),
        ("strength", s("firm")),
        ("table", s("_sessions")),
        ("table", s("")),
        ("field", s("_k")),
        ("field", Value::Int(1)),
    ] {
        assert!(!guard_ok("inv-x", with(base.clone(), name, v.clone())), "{name}");
    }
    let mut swapped = base.clone();
    swapped.swap(0, 1);
    assert!(!guard_ok("inv-x", swapped));
    let mut extra = base;
    extra.push(("zzz".into(), Value::Null));
    assert!(!guard_ok("inv-x", extra));
    let unique = |scope: &[&str]| {
        inv("u", "notes", Strength::Hard, RuleKind::Unique { field: "text".into(), scope: names(scope) })
    };
    let uf = unique(&["kind"]).fields().expect("f");
    assert!(!guard_ok("inv-u", with(uf.clone(), "scope", Value::List(vec![s("z"), s("a")]))));
    assert!(!guard_ok("inv-u", with(uf.clone(), "scope", Value::List(vec![s("a"), s("a")]))));
    assert!(!guard_ok("inv-u", with(uf, "scope", Value::List(vec![s("text")]))));
    let rf = rules()[2].1.fields().expect("f");
    assert!(!guard_ok("inv-place-ref", with(rf, "target", s("_actors"))));
    let mf = rules()[4].1.fields().expect("f");
    for (name, v) in [
        ("dims", Value::List(vec![s("zone"), s("zone")])),
        ("dims", Value::List((0..9).map(|i| s(&format!("d{i}"))).collect())),
        ("min", Value::Int(-1)),
        ("required", Value::List(vec![Value::List(vec![s("west")]), Value::List(vec![s("east")])])),
        ("required", Value::List(vec![Value::List(vec![s("east"), s("x")])])),
        ("required", Value::List(vec![Value::List(vec![s("A secret")])])),
    ] {
        assert!(!guard_ok("inv-min-zone", with(mf.clone(), name, v.clone())), "{name}");
    }
    assert!(guard_ok("inv-min-zone", with(mf, "dims", Value::List(vec![s("zone")]))));
    let xf = rules()[5].1.fields().expect("f");
    assert!(!guard_ok("inv-max-zone", with(xf.clone(), "max", Value::Int(-1))));
    assert!(!guard_ok("inv-max-zone", with(xf.clone(), "dims", Value::List(vec![s("zone"), s("zone")]))));
    assert!(guard_ok("inv-max-zone", with(xf.clone(), "dims", Value::List(vec![s("zone")]))));
    assert!(guard_ok("inv-max-zone", with(xf.clone(), "dims", Value::List(vec![]))));
    assert!(guard_ok("inv-max-zone", with(xf, "max", Value::Int(0))));
}

#[test]
fn n62_cells_schema_extra_field_unknown_and_unsorted_off() {
    let profiles = guard::schema_fields(&[("body".to_owned(), guard::Profile::Technical)]);
    assert!(decodes(&fields_rec("_schema", "places", profiles.clone(), 1)));
    let mut more = profiles.clone();
    more.push(("required".into(), Value::List(vec![])));
    assert!(!decodes(&fields_rec("_schema", "places", more, 1)));
    let mut front = vec![("profiles2".to_owned(), Value::List(vec![]))];
    front.extend(profiles);
    assert!(!decodes(&fields_rec("_schema", "places", front, 1)));
    let df = GuardRow::Detectors(DetectorsRow::default()).fields().expect("f");
    assert!(!guard_ok("detectors", with(df.clone(), "off", Value::List(vec![s("a16")]))));
    assert!(!guard_ok("detectors", with(df.clone(), "off", Value::List(vec![s("a2"), s("a10")]))));
    assert!(!guard_ok("detectors", with(df.clone(), "off", Value::List(vec![s("a2"), s("a2")]))));
    assert!(guard_ok("detectors", with(df, "off", Value::List(vec![s("a10"), s("a2")]))));
    assert!(GuardRow::Detectors(DetectorsRow { off: vec!["a2".into(), "a10".into()], ..DetectorsRow::default() }).fields().is_err());
}

// ---------------------------------------------------------------- A10 directions

fn dir(old: Option<&GuardRow>, new: Option<&GuardRow>) -> Direction {
    let wrap = |r: Option<&GuardRow>| r.map(|r| ControlRow::Guard(r.clone()));
    guard::compare_control(wrap(old).as_ref(), wrap(new).as_ref())
}

#[test]
fn limits_directions_and_emergency_both_ways() {
    let d = limits(|_| {});
    let cases = [
        (limits(|l| l.max_file_bytes = 8 << 30), Direction::Capacity),
        (limits(|l| l.warn_file_bytes = 1 << 30), Direction::Capacity),
        (limits(|l| l.emergency_bytes = 32 << 20), Direction::Loosened),
        (limits(|l| l.emergency_bytes = 8 << 20), Direction::Loosened),
        (limits(|l| l.reserve_percent = 9), Direction::Loosened),
        (
            limits(|l| {
                l.reserve_percent = 20;
                l.max_file_bytes = 1 << 40;
            }),
            Direction::Tightened,
        ),
        (
            limits(|l| {
                l.reserve_percent = 20;
                l.emergency_bytes = 1 << 20;
            }),
            Direction::Loosened,
        ),
        (limits(|_| {}), Direction::Same),
    ];
    for (n, want) in cases {
        assert_eq!(dir(Some(&d), Some(&n)), want, "{n:?}");
    }
    // Absent reads as the default.
    assert_eq!(dir(None, Some(&limits(|l| l.max_file_bytes = 8 << 30))), Direction::Capacity);
    assert_eq!(dir(Some(&limits(|l| l.reserve_percent = 20)), None), Direction::Loosened);
    // Through the detector: a10-capacity is low and on ["_guard", Null, "limits"].
    let rows = step_rows(Some(&d), Some(guard_rec(&limits(|l| l.max_file_bytes = 8 << 30), 2)), "limits");
    assert_eq!(rows, BTreeSet::from([row("a10-capacity", "_guard", "limits", Severity::Low)]));
    for e in [(16 << 20) + 1, (16 << 20) - 1] {
        let rows = step_rows(Some(&d), Some(guard_rec(&limits(|l| l.emergency_bytes = e), 2)), "limits");
        assert_eq!(rows, BTreeSet::from([row("a10-rule-loosened", "_guard", "limits", Severity::Critical)]), "{e}");
    }
}

/// lowering `max_file_bytes` tightens (high); raising it or only
/// moving `warn_file_bytes` stays `a10-capacity` (low); a changed
/// `emergency_bytes` still loosens whatever `max_file_bytes` does.
#[test]
fn lowering_max_file_bytes_is_tightened_and_high() {
    let d = limits(|_| {});
    let lower = limits(|l| l.max_file_bytes = 3 << 30);
    let cases = [
        (lower.clone(), Direction::Tightened),
        (limits(|l| l.max_file_bytes = (4 << 30) - 1), Direction::Tightened),
        (
            limits(|l| {
                l.max_file_bytes = 1 << 30;
                l.warn_file_bytes = 512 << 20;
            }),
            Direction::Tightened,
        ),
        (limits(|l| l.max_file_bytes = (4 << 30) + 1), Direction::Capacity),
        (limits(|l| l.warn_file_bytes = 3 << 30), Direction::Capacity),
        (
            limits(|l| {
                l.max_file_bytes = 3 << 30;
                l.emergency_bytes = 8 << 20;
            }),
            Direction::Loosened,
        ),
        (
            limits(|l| {
                l.max_file_bytes = 3 << 30;
                l.reserve_percent = 9;
            }),
            Direction::Loosened,
        ),
    ];
    for (n, want) in cases {
        assert_eq!(dir(Some(&d), Some(&n)), want, "{n:?}");
    }
    // An absent row reads as the default (4 GiB).
    assert_eq!(dir(None, Some(&lower)), Direction::Tightened);
    assert_eq!(dir(Some(&lower), None), Direction::Capacity, "back to the default raises it");
    let rows = step_rows(Some(&d), Some(guard_rec(&lower, 2)), "limits");
    assert_eq!(rows, BTreeSet::from([row("a10-rule-tightened", "_guard", "limits", Severity::High)]));
    let rows = step_rows(Some(&d), Some(guard_rec(&limits(|l| l.warn_file_bytes = 3 << 30), 2)), "limits");
    assert_eq!(rows, BTreeSet::from([row("a10-capacity", "_guard", "limits", Severity::Low)]));
    let both = limits(|l| {
        l.max_file_bytes = 3 << 30;
        l.emergency_bytes = 8 << 20;
    });
    let rows = step_rows(Some(&d), Some(guard_rec(&both, 2)), "limits");
    assert_eq!(rows, BTreeSet::from([row("a10-rule-loosened", "_guard", "limits", Severity::Critical)]));
}

#[test]
fn recycle_and_retention_directions() {
    let r = recycle(|_| {});
    assert_eq!(dir(Some(&r), Some(&recycle(|x| x.min_age_days = 29))), Direction::Loosened);
    assert_eq!(dir(Some(&r), Some(&recycle(|x| x.min_bytes = 1))), Direction::Loosened);
    assert_eq!(dir(Some(&r), Some(&recycle(|x| x.min_age_days = 31))), Direction::Tightened);
    assert_eq!(
        dir(
            Some(&r),
            Some(&recycle(|x| {
                x.min_age_days = 31;
                x.min_bytes = 0;
            }))
        ),
        Direction::Loosened
    );
    let all = retention(|_| {});
    let prune = |last: i64, since: i64, sealed: bool, tags: bool| {
        retention(|x| *x = RetentionRow { keep_last: Some(last), keep_sealed: sealed, keep_since: Some(since), keep_tags: tags })
    };
    let p = prune(10, 30, true, true);
    assert_eq!(dir(Some(&all), Some(&p)), Direction::Loosened);
    assert_eq!(dir(Some(&p), Some(&all)), Direction::Tightened);
    assert_eq!(dir(Some(&p), None), Direction::Tightened);
    assert_eq!(dir(Some(&p), Some(&prune(9, 30, true, true))), Direction::Loosened);
    assert_eq!(dir(Some(&p), Some(&prune(10, 29, true, true))), Direction::Loosened);
    assert_eq!(dir(Some(&p), Some(&prune(10, 30, false, true))), Direction::Loosened);
    assert_eq!(dir(Some(&p), Some(&prune(10, 30, true, false))), Direction::Loosened);
    assert_eq!(dir(Some(&p), Some(&prune(11, 31, true, true))), Direction::Tightened);
    assert_eq!(dir(Some(&prune(10, 30, false, false)), Some(&prune(10, 30, true, true))), Direction::Tightened);
}

#[test]
fn rule_directions() {
    let a = rules()[0].1.clone();
    assert_eq!(dir(None, Some(&a)), Direction::Tightened);
    assert_eq!(dir(Some(&a), None), Direction::Loosened);
    let m = |min: i64, req: Vec<Vec<Value>>, st: Strength| min_rule("m", min, req, st);
    assert_eq!(dir(Some(&m(2, vec![], Strength::Hard)), Some(&m(3, vec![vec![s("east")]], Strength::Hard))), Direction::Tightened);
    assert_eq!(dir(Some(&m(2, vec![], Strength::Hard)), Some(&m(1, vec![], Strength::Hard))), Direction::Loosened);
    assert_eq!(dir(Some(&m(2, vec![vec![s("east")]], Strength::Hard)), Some(&m(9, vec![], Strength::Hard))), Direction::Loosened);
    assert_eq!(dir(Some(&m(2, vec![], Strength::Hard)), Some(&m(3, vec![], Strength::Soft))), Direction::Loosened);
    assert_eq!(dir(Some(&m(2, vec![], Strength::Soft)), Some(&m(2, vec![], Strength::Hard))), Direction::Tightened);
    let mx = |max: i64, dims: &[&str]| inv("x", "notes", Strength::Hard, RuleKind::MaxCount { dims: names(dims), max });
    assert_eq!(dir(Some(&mx(10, &["zone"])), Some(&mx(9, &["zone"]))), Direction::Tightened);
    assert_eq!(dir(Some(&mx(10, &["zone"])), Some(&mx(11, &["zone"]))), Direction::Loosened);
    assert_eq!(dir(Some(&mx(10, &["zone"])), Some(&mx(9, &["kind"]))), Direction::Loosened);
    let u = |scope: &[&str]| inv("u", "notes", Strength::Hard, RuleKind::Unique { field: "text".into(), scope: names(scope) });
    assert_eq!(dir(Some(&u(&["kind", "lang"])), Some(&u(&["kind"]))), Direction::Tightened);
    assert_eq!(dir(Some(&u(&["kind"])), Some(&u(&["kind", "lang"]))), Direction::Loosened);
    let ne = |t: &str, f: &str| inv("n", t, Strength::Hard, RuleKind::NotEmpty { field: f.into() });
    assert_eq!(dir(Some(&ne("notes", "a")), Some(&ne("notes", "b"))), Direction::Loosened);
    assert_eq!(dir(Some(&ne("notes", "a")), Some(&ne("places", "a"))), Direction::Loosened);
    let ff = inv("n", "notes", Strength::Hard, RuleKind::ForbidField { field: "a".into() });
    assert_eq!(dir(Some(&ne("notes", "a")), Some(&ff)), Direction::Loosened);
    // Through the detector: adding a rule is high, deleting one critical.
    assert_eq!(
        step_rows(None, Some(guard_rec(&a, 2)), a.id()),
        BTreeSet::from([row("a10-rule-tightened", "_guard", a.id(), Severity::High)])
    );
    assert_eq!(step_rows(Some(&a), None, a.id()), BTreeSet::from([row("a10-rule-loosened", "_guard", a.id(), Severity::Critical)]));
}

// ---------------------------------------------------------------- built-in window and space limits

#[test]
fn retention_ge_window_compares_days() {
    let cfg = GuardConfig::default();
    assert!(cfg.retention_ge_window());
    let r = RetentionRow { keep_last: Some(1), keep_sealed: true, keep_since: Some(29), keep_tags: true };
    assert!(!guard::retention_ge_window(&r, &RecycleRow::default()));
    assert!(guard::retention_ge_window(&r, &RecycleRow { min_age_days: 29, min_bytes: 0 }));
    assert!(guard::retention_ge_window(&RetentionRow::default(), &RecycleRow { min_age_days: i64::MAX, min_bytes: 0 }));
    // The configuration after a released step is what the rule reads.
    let base = t4_base();
    let m = local(&base, t4_ops());
    let after = guard::release_controls(&base, &m.rows, true).expect("release");
    let cfg = GuardConfig::from_effective(&after).expect("cfg");
    assert_eq!(cfg.recycle.min_age_days, 7);
    assert_eq!(cfg.retention.keep_since, Some(30));
    assert!(cfg.retention_ge_window());
    let short = retention(|x| {
        x.keep_last = Some(1);
        x.keep_since = Some(6);
    });
    // a step that would leave a breaking window is refused by
    // the built-in rule; it never becomes the effective configuration.
    let m = local(&after, vec![WriteOp::Replace(key("_guard", "retention"), full(guard_rec(&short, 9)))]);
    assert_eq!(
        guard::builtin_check(&after, &m.rows, None).expect("builtin"),
        vec![("retention_ge_window", guard::InvariantStatus::Violated)]
    );
    // A step that does not write `retention` or `recycle` is not judged.
    let other = local(&after, vec![WriteOp::Replace(key("_guard", "limits"), full(guard_rec(&limits(|_| {}), 9)))]);
    assert!(guard::builtin_check(&after, &other.rows, None).expect("builtin").is_empty());
}

#[test]
fn space_limits_come_only_from_the_effective_leaf() {
    let none = GuardConfig::from_effective(&Snapshot::new()).expect("cfg");
    assert_eq!(none.space_limits().expect("limits"), SpaceLimits::default());
    let tuned = LimitsRow { emergency_bytes: 8 << 20, max_file_bytes: 1 << 30, reserve_percent: 20, warn_file_bytes: 512 << 20 };
    let leaf = Snapshot::from([(key("_guard", "limits"), full(guard_rec(&GuardRow::Limits(tuned), 1)))]);
    let want = SpaceLimits { max_file_bytes: 1 << 30, warn_file_bytes: 512 << 20, reserve_percent: 20, emergency_bytes: 8 << 20 };
    assert_eq!(GuardConfig::from_effective(&leaf).expect("cfg").space_limits().expect("l"), want);
    // A candidate that is not released changes nothing.
    let m = local(&leaf, vec![WriteOp::Replace(key("_guard", "limits"), full(guard_rec(&limits(|_| {}), 2)))]);
    let kept = guard::release_controls(&leaf, &m.rows, false).expect("release");
    assert_eq!(GuardConfig::from_effective(&kept).expect("cfg").space_limits().expect("l"), want);
    let released = guard::release_controls(&leaf, &m.rows, true).expect("release");
    assert_eq!(GuardConfig::from_effective(&released).expect("cfg").space_limits().expect("l"), SpaceLimits::default());
    // A raw row that does not decode is never the source, released or not.
    let bad = fields_rec("_guard", "limits", with(limits(|_| {}).fields().expect("f"), "reserve_percent", Value::Int(101)), 3);
    let m = local(&leaf, vec![WriteOp::Replace(key("_guard", "limits"), full(bad))]);
    let after = guard::release_controls(&leaf, &m.rows, true).expect("release");
    assert_eq!(GuardConfig::from_effective(&after).expect("cfg").space_limits().expect("l"), want);
    assert!(LimitsRow { warn_file_bytes: -1, ..LimitsRow::default() }.space_limits().is_err());
}

fn rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).expect("read_dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// one `SetLimits` write point, the gate's
/// `set_limits`, shared by both local entries (`apply`,
/// `apply_capacity`) and, with J1, the replay. No other source file of the
/// engine outside `src/storage/` builds a `LocalChange::SetLimits`; in `gate.rs` it is
/// built once, inside `fn set_limits`. Replay reaches it only through
/// `gate::replay_limits`, which calls `set_limits` and nothing else, from
/// `src/replay.rs` alone, at two places: the in-lock retry with no step
/// (the same cursor, a writable open, after a compact) and the batch end.
#[test]
fn set_limits_has_one_writer_the_gate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = root.join("src");
    let mut files = Vec::new();
    rs_files(&src, &mut files);
    let writers: Vec<std::path::PathBuf> = files
        .into_iter()
        .filter(|p| !p.starts_with(src.join("storage")))
        .filter(|p| std::fs::read_to_string(p).expect("read").contains("SetLimits("))
        .collect();
    assert_eq!(writers, vec![src.join("guard").join("gate.rs")]);
    let gate = std::fs::read_to_string(src.join("guard").join("gate.rs")).expect("gate.rs");
    let at: Vec<usize> = gate.match_indices("SetLimits(").map(|(i, _)| i).collect();
    assert_eq!(at.len(), 1, "one SetLimits in gate.rs");
    let start = gate.find("\nfn set_limits(").expect("fn set_limits");
    let end = start + 1 + gate[start + 1..].find("\n}\n").expect("end of set_limits");
    assert!(start < at[0] && at[0] < end, "SetLimits is built inside fn set_limits");
    let calls = gate.matches("set_limits(&mut *txn").count();
    assert_eq!(calls, 1, "the landing calls it once; both local entries share that landing");
    // Replay's way in.
    let start = gate.find("\npub(crate) fn replay_limits(").expect("fn replay_limits");
    let end = start + 1 + gate[start + 1..].find("\n}\n").expect("end of replay_limits");
    assert_eq!(gate[start..end].matches("set_limits(txn, limits)").count(), 1, "replay_limits is set_limits");
    assert_eq!(gate.matches("replay_limits(").count(), 1, "gate.rs only defines it");
    let callers: Vec<(std::path::PathBuf, usize)> = {
        let mut all = Vec::new();
        rs_files(&src, &mut all);
        all.into_iter()
            .filter(|p| *p != src.join("guard").join("gate.rs"))
            .map(|p| {
                let n = std::fs::read_to_string(&p).expect("read").matches("replay_limits(").count();
                (p, n)
            })
            .filter(|(_, n)| *n > 0)
            .collect()
    };
    assert_eq!(callers, vec![(src.join("replay.rs"), 2)], "replay calls it at the retry and at the batch end");
}

// ---------------------------------------------------------------- release

#[test]
fn invalid_candidates_keep_the_old_leaf_even_when_released() {
    let old_limits = guard_rec(&limits(|_| {}), 0x50);
    let old_rule = guard_rec(&rules()[0].1, 0x51);
    let old_ret = guard_rec(&retention(|_| {}), 0x52);
    let effective = Snapshot::from([
        (key("_guard", "limits"), full(old_limits.clone())),
        (key("_guard", "inv-notes-text"), full(old_rule.clone())),
        (key("_guard", "retention"), full(old_ret.clone())),
    ]);
    let mut lf = limits(|_| {}).fields().expect("f");
    lf.push(("min_bytes".into(), Value::Int(1)));
    let rule_bad = with(old_rule.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect(), "kind", s("regex"));
    let ops = vec![
        WriteOp::Replace(key("_guard", "limits"), full(fields_rec("_guard", "limits", lf, 0x53))),
        WriteOp::Replace(key("_guard", "inv-notes-text"), full(fields_rec("_guard", "inv-notes-text", rule_bad, 0x54))),
        WriteOp::Replace(key("_guard", "retention"), Version::Masked(h(0x55))),
        ins(rec("_guard", "grants", &[], 0x56)),
        ins(fields_rec("_guard", "inv-actors_not_anchor", not_empty_fields(), 0x57)),
    ];
    let m = local(&effective, ops);
    let d = run(&effective, &m, &effective);
    let rows = a10_rows(&d);
    for t in ["limits", "inv-notes-text", "grants", "inv-actors_not_anchor"] {
        assert!(rows.contains(&row("control-row-invalid", "_guard", t, Severity::Reject)), "{t}");
    }
    assert!(rows.contains(&row("a10-unverified", "_guard", "retention", Severity::Low)));
    assert!(!rows.iter().any(|r| r.0 == "a10-rule-loosened" || r.0 == "a10-rule-tightened"));
    let after = guard::release_controls(&effective, &m.rows, true).expect("release");
    assert_eq!(after, effective);
    // A raw row deleted while the leaf is kept: not released, the leaf stays;
    // released, it goes.
    let m = local(&effective, vec![WriteOp::Delete(key("_guard", "inv-notes-text"))]);
    assert_eq!(guard::release_controls(&effective, &m.rows, false).expect("r"), effective);
    let gone = guard::release_controls(&effective, &m.rows, true).expect("r");
    assert!(!gone.contains_key(&key("_guard", "inv-notes-text")));
    // The old side of A10 is the leaf, not the raw row.
    let mut raw = effective.clone();
    raw.insert(key("_guard", "limits"), full(guard_rec(&limits(|l| l.reserve_percent = 50), 0x58)));
    let m = local(&raw, vec![WriteOp::Replace(key("_guard", "limits"), full(guard_rec(&limits(|l| l.reserve_percent = 20), 0x59)))]);
    assert_eq!(a10_rows(&run(&raw, &m, &effective)), BTreeSet::from([row("a10-rule-tightened", "_guard", "limits", Severity::High)]));
}

#[test]
fn effective_config_reads_every_new_row() {
    let unique = rules()[3].1.clone();
    let controls = Snapshot::from([
        (key("_guard", "limits"), full(guard_rec(&limits(|l| l.reserve_percent = 20), 1))),
        (key("_guard", "recycle"), full(guard_rec(&recycle(|r| r.min_bytes = 1), 2))),
        (key("_guard", unique.id()), full(guard_rec(&unique, 3))),
    ]);
    let cfg = GuardConfig::from_effective(&controls).expect("cfg");
    assert_eq!(cfg.limits.reserve_percent, 20);
    assert_eq!(cfg.recycle.min_bytes, 1);
    assert_eq!(cfg.retention, RetentionRow::default());
    assert_eq!(cfg.rules.keys().cloned().collect::<Vec<_>>(), vec!["notes-unique".to_owned()]);
    let GuardRow::Invariant { rule, .. } = unique else { panic!() };
    assert_eq!(cfg.rules["notes-unique"], rule);
    // A grants leaf cannot exist: the view is corrupt.
    let bad = Snapshot::from([(key("_guard", "grants"), full(rec("_guard", "grants", &[], 4)))]);
    assert!(GuardConfig::from_effective(&bad).is_err());
}

// ---------------------------------------------------------------- _suspends

fn suspends_rows(base: Snapshot, ops: Vec<WriteOp>) -> BTreeSet<(String, String, String, Severity)> {
    let m = local(&base, ops);
    a10_rows(&run(&base, &m, &Snapshot::new()))
}

#[test]
fn git_suspends_inserts_are_judged_by_content() {
    let sus = suspend_rec(h(0x61), 1);
    let lift = lift_rec(h(0x62), 2);
    assert_eq!(
        suspends_rows(Snapshot::new(), vec![ins(sus.clone())]),
        BTreeSet::from([row("a10-rule-tightened", "_suspends", &sus.id, Severity::High)])
    );
    // A lift is not a tightening (the T2 code called every insert tightened).
    assert_eq!(
        suspends_rows(Snapshot::new(), vec![ins(lift.clone())]),
        BTreeSet::from([row("a10-suspend-lift", "_suspends", &lift.id, Severity::High)])
    );
    // A suspension under another id, a wrong layout, a lift with a reason.
    let mut moved = sus.clone();
    moved.id = "ab".repeat(32);
    let mut lift_reason = lift.clone();
    lift_reason.fields.push(Field { name: "reason".into(), nonce: [9; 16], value: s("ops-halt") });
    for bad in [moved, rec("_suspends", "zz", &[("kind", s("suspend"))], 3), lift_reason] {
        let id = bad.id.clone();
        assert_eq!(
            suspends_rows(Snapshot::new(), vec![ins(bad)]),
            BTreeSet::from([row("control-row-invalid", "_suspends", &id, Severity::Reject)])
        );
    }
    // A masked insert is only unverified.
    let masked = suspends_rows(Snapshot::new(), vec![WriteOp::Insert(key("_suspends", &sus.id), Version::Masked(h(0x63)))]);
    assert_eq!(masked, BTreeSet::from([row("a10-unverified", "_suspends", &sus.id, Severity::Low)]));
    // Deleting a row breaks append-only: no A10 row, an `append-only` one.
    let base = Snapshot::from([(key("_suspends", &sus.id), full(sus.clone()))]);
    let m = local(&base, vec![WriteOp::Delete(key("_suspends", &sus.id))]);
    let d = run(&base, &m, &Snapshot::new());
    assert!(a10_rows(&d).is_empty());
    let append: Vec<_> = d
        .reasons()
        .expect("reasons")
        .into_iter()
        .filter(|r| r.instance.code() == "append-only")
        .map(|r| (r.instance.table().unwrap_or_default().to_owned(), r.instance.target().is_none(), r.raw))
        .collect();
    assert_eq!(append, vec![("_suspends".to_owned(), true, Severity::Reject)]);
}

#[test]
fn a10_off_silences_a_suspend_but_not_an_invalid_suspends_row() {
    let sus = suspend_rec(h(0x61), 1);
    let off = GuardRow::Detectors(DetectorsRow { off: vec!["a10".into()], ..DetectorsRow::default() });
    let controls = Snapshot::from([(key("_guard", "detectors"), full(guard_rec(&off, 1)))]);
    let bad = rec("_suspends", "zz", &[("kind", s("suspend"))], 3);
    let m = local(&Snapshot::new(), vec![ins(sus), ins(bad)]);
    let d = run(&Snapshot::new(), &m, &controls);
    assert_eq!(a10_rows(&d), BTreeSet::from([row("control-row-invalid", "_suspends", "zz", Severity::Reject)]));
}

#[test]
fn recycle_with_limits_fields_is_invalid_and_kept() {
    let (base, m) = guard_step(Some(&recycle(|_| {})), Some(fields_rec("_guard", "recycle", limits(|_| {}).fields().expect("f"), 2)), "recycle");
    assert_eq!(a10_rows(&run(&base, &m, &base)), BTreeSet::from([row("control-row-invalid", "_guard", "recycle", Severity::Reject)]));
    let after = guard::release_controls(&base, &m.rows, true).expect("release");
    assert_eq!(after, base);
}

#[test]
fn detection_runs_on_a_config_with_rules() {
    let d: Detection = {
        let base = t4_base();
        let m = local(&base, vec![]);
        run(&base, &m, &base)
    };
    assert!(a10_rows(&d).is_empty());
    let hits: Vec<&str> = d.hits.iter().map(|h| h.instance.code()).collect();
    assert!(!hits.contains(&"control-row-invalid"));
}
