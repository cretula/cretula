// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Invariants and hard rejects on typed fixtures. Membership
//! and revert cases, closures against full evaluation, the missing-input
//! matrix, report key
//! 16 through the one report encoder, and the nine kinds of hard reject.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use std::collections::BTreeSet;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::guard::hard_reject::{Exceptions, Failure, Gate, HardClass, Layer, code_layer, decide, hard_class};
use cretula::guard::invariant::{
    Materials, Outcome, RevertCheck, ReverseIndex, Root, Rule, RuleKind, Step, Strength, closure, evaluate_full,
    evaluate_on, evaluate_step, maintain, revert_basis, revert_check,
};
use cretula::guard::{
    Entry, InvariantStatus, Op, OpKind, Overlay, PolicyRoots, ReasonInstance, ReasonRow, Report, Sample, Severity,
    Snapshot, UnverifiedCause, Verdict, Version, WriteOp, aggregate_reason_hits, apply_ops, decode_report,
    encode_report, inv_instance_key, is_confirmable, raw_severities, reason_codes, unique_instance_key,
};
use cretula::record::{Field, Nonce, Record};

// ---------------------------------------------------------------- fixtures

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn rec(table: &str, id: &str, pairs: &[(&str, Value)]) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .iter()
            .enumerate()
            .map(|(i, (n, v))| Field {
                name: (*n).to_owned(),
                nonce: nonce(0x5A, i),
                value: v.clone(),
            })
            .collect(),
    }
}

fn full(table: &str, id: &str, pairs: &[(&str, Value)]) -> Version {
    Version::Full(rec(table, id, pairs))
}

fn key(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

fn snap(rows: Vec<(&str, &str, Version)>) -> Snapshot {
    rows.into_iter().map(|(t, i, v)| (key(t, i), v)).collect()
}

fn applied(base: &Snapshot, over: &Overlay) -> Snapshot {
    let mut out = base.clone();
    for (k, v) in over {
        match v {
            Some(v) => {
                out.insert(k.clone(), v.clone());
            }
            None => {
                out.remove(k);
            }
        }
    }
    out
}

fn rule(id: &str, table: &str, kind: RuleKind) -> Rule {
    Rule {
        id: id.to_owned(),
        table: table.to_owned(),
        strength: Strength::Hard,
        kind,
    }
}

fn unique_rule() -> Rule {
    rule(
        "u-text",
        "t",
        RuleKind::Unique {
            field: "text".to_owned(),
            scope: vec!["region".to_owned()],
        },
    )
}

fn no_new() -> BTreeSet<String> {
    BTreeSet::new()
}

fn step_outcome(r: &Rule, base: &Snapshot, ops: &[WriteOp], m: &Materials) -> (Outcome, Snapshot) {
    let over = apply_ops(base, ops).expect("ops");
    let new = no_new();
    let step = Step {
        base,
        overlay: &over,
        materials: m,
        new_rules: &new,
    };
    (evaluate_step(r, &step).expect("step"), applied(base, &over))
}

fn full_of(r: &Rule, root: &Snapshot) -> Outcome {
    evaluate_full(r, Root::of(root)).expect("full")
}

fn members(o: &Outcome) -> Vec<Vec<String>> {
    o.violations().iter().map(|v| v.members.clone()).collect()
}

fn keys_hex(o: &Outcome) -> Vec<String> {
    o.violations().iter().map(|v| v.key.to_hex()).collect()
}

fn ut(id: &str, region: Option<Value>, text: Option<Value>) -> (&'static str, String, Version) {
    let mut pairs = Vec::new();
    if let Some(r) = region {
        pairs.push(("region", r));
    }
    if let Some(t) = text {
        pairs.push(("text", t));
    }
    ("t", id.to_owned(), full("t", id, &pairs))
}

fn snap_owned(rows: Vec<(&'static str, String, Version)>) -> Snapshot {
    rows.into_iter().map(|(t, i, v)| ((t.to_owned(), i), v)).collect()
}

/// A trusted reverse index of `table.field` in `root`: every version whose
/// reference can be known (full or held). A masked version is left out,
/// as an index that never saw it would.
fn reverse_of(root: &Snapshot, table: &str, field: &str) -> ReverseIndex {
    let mut out = ReverseIndex::new();
    for ((t, id), v) in root {
        let rec = match v {
            Version::Full(r) | Version::Held(r) => r,
            Version::Masked(_) => continue,
        };
        if t == table
            && let Some(Value::Str(to)) = rec.field(field)
        {
            out.entry(to.clone()).or_default().insert(id.clone());
        }
    }
    out
}

// ---------------------------------------------------------------- unique: section 1.4

#[test]
fn unique_instance_key_vector() {
    let k = unique_instance_key("t", "r1").expect("key");
    assert_eq!(k.to_hex(), "5c0b16d47bda68cf2a1620b1bd9f8dc4208571201c0fe3cacd4c260a73164527");
    let root = snap_owned(vec![ut("r1", None, Some(s("x"))), ut("r2", None, Some(s("x")))]);
    let o = full_of(&unique_rule(), &root);
    assert_eq!(keys_hex(&o), vec![k.to_hex()]);
    assert_eq!(o.violations()[0].parts, vec![s("t"), s("r1")]);
}

/// `unique` on a nested field (`body.text` within `(kind, region,
/// lang)`): the entry `text` of the map `body`, in the full judgement and
/// in a step's closure. A top-level field of the dotted name is read first.
#[test]
fn unique_reads_a_nested_map_entry() {
    let r = rule(
        "u-body",
        "t",
        RuleKind::Unique {
            field: "body.text".to_owned(),
            scope: vec!["region".to_owned()],
        },
    );
    let body = |t: &str| Value::Map(vec![("text".to_owned(), s(t))]);
    let row = |id: &str, region: &str, text: &str| ("t", id.to_owned(), full("t", id, &[("region", s(region)), ("body", body(text))]));
    let root = snap_owned(vec![row("r1", "gb", "same"), row("r2", "gb", "same"), row("r3", "ie", "same"), row("r4", "gb", "other")]);
    let o = full_of(&r, &root);
    assert_eq!(members(&o), vec![vec!["r1".to_owned(), "r2".to_owned()]]);

    // A step inserting a third `same` in `gb` is judged on the nested value.
    let base = snap_owned(vec![row("r1", "gb", "same"), row("r4", "gb", "other")]);
    assert!(full_of(&r, &base).violations().is_empty());
    let new = full("t", "r5", &[("region", s("gb")), ("body", body("same"))]);
    let (step, after) = step_outcome(&r, &base, &[WriteOp::Insert(key("t", "r5"), new)], &Materials::scan_all());
    assert_eq!(members(&step), vec![vec!["r1".to_owned(), "r5".to_owned()]]);
    assert_eq!(step.violations(), full_of(&r, &after).violations());

    // No nested entry, or a value on the way that is not a map: no bucket.
    let flat = snap_owned(vec![
        ("t", "f1".to_owned(), full("t", "f1", &[("region", s("gb")), ("body", s("same"))])),
        ("t", "f2".to_owned(), full("t", "f2", &[("region", s("gb")), ("body", s("same"))])),
        ("t", "f3".to_owned(), full("t", "f3", &[("region", s("gb")), ("body", Value::Map(vec![]))])),
        ("t", "f4".to_owned(), full("t", "f4", &[("region", s("gb")), ("body", Value::Map(vec![]))])),
    ]);
    assert!(full_of(&r, &flat).violations().is_empty());

    // A top-level field named `body.text` is that field, not the map entry.
    let top = snap_owned(vec![
        ("t", "g1".to_owned(), full("t", "g1", &[("region", s("gb")), ("body", body("same")), ("body.text", s("a"))])),
        ("t", "g2".to_owned(), full("t", "g2", &[("region", s("gb")), ("body", body("same")), ("body.text", s("b"))])),
    ]);
    assert!(full_of(&r, &top).violations().is_empty());
}

#[test]
fn unique_membership_table() {
    let r = unique_rule();
    let gb = || Some(s("gb"));
    // Three with the same region and text.
    let three = snap_owned(vec![
        ut("r1", gb(), Some(s("x"))),
        ut("r2", gb(), Some(s("x"))),
        ut("r3", gb(), Some(s("x"))),
    ]);
    let o = full_of(&r, &three);
    assert_eq!(members(&o), vec![vec!["r1".to_owned(), "r2".to_owned(), "r3".to_owned()]]);
    assert_eq!(o.violations()[0].magnitude, 2);
    assert_eq!(keys_hex(&o), vec![unique_instance_key("t", "r1").expect("k").to_hex()]);

    // Delete r1: the old key closes and the new one opens in the same step.
    let (step, after) = step_outcome(&r, &three, &[WriteOp::Delete(key("t", "r1"))], &Materials::scan_all());
    let kept = maintain(&o, &step).expect("maintain");
    assert_eq!(kept, full_of(&r, &after));
    assert_eq!(keys_hex(&kept), vec![unique_instance_key("t", "r2").expect("k").to_hex()]);
    assert_eq!(kept.violations()[0].magnitude, 1);

    // Same text, different region.
    let split = snap_owned(vec![ut("r1", gb(), Some(s("x"))), ut("r2", Some(s("jp")), Some(s("x")))]);
    assert!(full_of(&r, &split).violations().is_empty());

    // No target, or a Null target.
    let none = snap_owned(vec![ut("r1", gb(), None), ut("r2", gb(), None)]);
    assert!(full_of(&r, &none).violations().is_empty());
    let nulls = snap_owned(vec![ut("r1", gb(), Some(Value::Null)), ut("r2", gb(), Some(Value::Null))]);
    assert!(full_of(&r, &nulls).violations().is_empty());

    // No scope field on either: missing counts as Null, so they group.
    let bare = snap_owned(vec![ut("r1", None, Some(s("x"))), ut("r2", None, Some(s("x")))]);
    assert_eq!(members(&full_of(&r, &bare)), vec![vec!["r1".to_owned(), "r2".to_owned()]]);

    // A masked or held member does not join.
    for hidden in [Version::Masked(h(9)), Version::Held(rec("t", "r1", &[("region", s("gb")), ("text", s("x"))]))] {
        let mut m = snap_owned(vec![ut("r2", gb(), Some(s("x"))), ut("r3", gb(), Some(s("x")))]);
        m.insert(key("t", "r1"), hidden);
        let o = full_of(&r, &m);
        assert_eq!(members(&o), vec![vec!["r2".to_owned(), "r3".to_owned()]]);
        assert_eq!(keys_hex(&o), vec![unique_instance_key("t", "r2").expect("k").to_hex()]);
        assert_eq!(o.status(), InvariantStatus::Violated);
        assert!(o.unverified_causes().is_empty(), "an unreadable version is decidable for unique");
    }

    // UTF-8 order: r10 before r9.
    let order = snap_owned(vec![ut("r9", gb(), Some(s("x"))), ut("r10", gb(), Some(s("x")))]);
    assert_eq!(keys_hex(&full_of(&r, &order)), vec![unique_instance_key("t", "r10").expect("k").to_hex()]);

    // Raw values, no projection: two out-of-domain regions do not group;
    // the same out-of-domain region does.
    let secrets = snap_owned(vec![ut("r1", Some(s("A secret")), Some(s("x"))), ut("r2", Some(s("B secret")), Some(s("x")))]);
    assert!(full_of(&r, &secrets).violations().is_empty());
    let same = snap_owned(vec![ut("r1", Some(s("A secret")), Some(s("x"))), ut("r2", Some(s("A secret")), Some(s("x")))]);
    assert_eq!(members(&full_of(&r, &same)), vec![vec!["r1".to_owned(), "r2".to_owned()]]);
}

#[test]
fn count_rules_project_and_unique_does_not() {
    let r = rule(
        "max-region",
        "t",
        RuleKind::MaxCount {
            dims: vec!["region".to_owned()],
            max: 1,
        },
    );
    let root = snap_owned(vec![
        ut("r1", Some(s("A secret")), Some(s("x"))),
        ut("r2", Some(s("B secret")), Some(s("y"))),
    ]);
    let o = full_of(&r, &root);
    assert_eq!(o.violations().len(), 1, "both values project to Null: one instance");
    let v = o.violations()[0];
    assert_eq!(v.parts, vec![s("t"), Value::List(vec![Value::Null])]);
    assert_eq!(v.magnitude, 1);
    // The same rows under unique are no group (see the membership table).
    let u = full_of(&unique_rule(), &root);
    assert!(u.violations().is_empty());
}

// ---------------------------------------------------------------- revert comparison (section 1.3)

#[test]
fn revert_compares_unique_members() {
    let r = unique_rule();
    let m = Materials::scan_all();
    // Baseline {b}; current {a, b, c}; reverting S (which added a) leaves {b, c}.
    let baseline = snap_owned(vec![ut("b", None, Some(s("x")))]);
    let current = snap_owned(vec![ut("a", None, Some(s("x"))), ut("b", None, Some(s("x"))), ut("c", None, Some(s("x")))]);
    let (after, _) = step_outcome(&r, &current, &[WriteOp::Delete(key("t", "a"))], &m);
    assert_eq!(members(&after), vec![vec!["b".to_owned(), "c".to_owned()]]);
    let check = revert_check(&after, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check");
    assert_eq!(check, RevertCheck::NotWorse);
    assert!(after.revert_hits(&check).expect("hits").is_empty());

    // Baseline a = X; S set a to Y; T added d = X. Reverting S gives {a, d}.
    let baseline = snap_owned(vec![ut("a", None, Some(s("X")))]);
    let current = snap_owned(vec![ut("a", None, Some(s("Y"))), ut("d", None, Some(s("X")))]);
    let back = full("t", "a", &[("text", s("X"))]);
    let (after, _) = step_outcome(&r, &current, &[WriteOp::Replace(key("t", "a"), back)], &m);
    let check = revert_check(&after, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check");
    let k = unique_instance_key("t", "a").expect("k");
    assert_eq!(check, RevertCheck::Worse(vec![k]));
    let hits = after.revert_hits(&check).expect("hits");
    assert!(!hits.is_empty() && hits.iter().all(|x| x.instance.code() == "inv-violated"));
}

#[test]
fn revert_compares_magnitudes() {
    let r = rule(
        "min-region",
        "t",
        RuleKind::MinCount {
            dims: vec!["region".to_owned()],
            min: 10,
            required: vec![vec![s("gb")]],
        },
    );
    let m = Materials::scan_all();
    let nine: Vec<_> = (0..9).map(|i| ut(&format!("r{i}"), Some(s("gb")), None)).collect();
    let current = snap_owned(nine.clone());
    let baseline = snap_owned(nine);
    // Short by 1 before; deleting eight leaves short by 9: worse.
    let ops: Vec<WriteOp> = (1..9).map(|i| WriteOp::Delete(key("t", &format!("r{i}")))).collect();
    let (after, _) = step_outcome(&r, &current, &ops, &m);
    assert_eq!(after.violations()[0].magnitude, 9);
    let check = revert_check(&after, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check");
    assert!(matches!(check, RevertCheck::Worse(ref k) if k.len() == 1));
    // Short by 1 stays short by 1: not worse.
    let (same, _) = step_outcome(&r, &current, &[WriteOp::Replace(key("t", "r1"), full("t", "r1", &[("region", s("gb")), ("text", s("z"))]))], &m);
    assert_eq!(same.violations()[0].magnitude, 1);
    let check = revert_check(&same, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check");
    assert_eq!(check, RevertCheck::NotWorse);
}

// ---------------------------------------------------------------- report key 16 through the one encoder

fn report_with(row: cretula::guard::InvariantRow, pad_rows: usize) -> Report {
    let mut rep = Report::new(Op::plain(OpKind::Work, Entry::Commit), h(0xAB), "owner", "", PolicyRoots::default(), h(0x32), h(1), h(0x33));
    rep.invariants = vec![row];
    let long = "y".repeat(495);
    rep.reasons = (0..pad_rows)
        .map(|i| {
            let field = format!("f{i:05}");
            ReasonRow {
                instance: ReasonInstance::new("a3-fields-cleared", Some("t"), None, Some(&field)).expect("instance"),
                raw: Severity::Low,
                waived: Severity::Low,
                effective: Severity::Low,
                count: 20,
                samples: (0..20).map(|j| Sample::new("t", &format!("x{j:04}-{long}"), Some(&field))).collect(),
            }
        })
        .collect();
    rep.verdict = Verdict::Reject;
    rep
}

#[test]
fn twenty_five_violations_list_twenty_and_degrade() {
    let r = rule("no-grade", "t", RuleKind::ForbidField { field: "grade".to_owned() });
    let rows: Vec<_> = (0..25)
        .map(|i| {
            let id = format!("r{i:02}");
            ("t", id.clone(), full("t", &id, &[("grade", s("secret-grade-value"))]))
        })
        .collect();
    let o = full_of(&r, &snap_owned(rows));
    assert_eq!(o.violations().len(), 25);
    let row = o.report_row();
    assert_eq!((row.count, row.violations.len()), (25, 20));
    assert!(row.violations.iter().all(|(k, m)| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) && *m == 1));
    let mut sorted = row.violations.clone();
    sorted.sort();
    assert_eq!(sorted, row.violations);

    for (pad, keep) in [(0usize, 20usize), (500, 5), (2000, 0)] {
        let body = encode_report(&report_with(row.clone(), pad)).expect("encode");
        assert!(body.len() <= 4 << 20);
        let back = decode_report(&body).expect("decode");
        let inv = &back.invariants[0];
        assert_eq!(inv.count, 25, "the count never shrinks (pad {pad})");
        assert_eq!(inv.violations.len(), keep, "pad {pad}");
        assert_eq!(inv.violations[..], row.violations[..keep]);
        assert!(!body.windows(b"secret-grade-value".len()).any(|w| w == b"secret-grade-value"));
    }
}

// ---------------------------------------------------------------- hard rejects

fn rows_of(hits: &[cretula::guard::Hit]) -> Vec<ReasonRow> {
    aggregate_reason_hits(hits)
        .expect("aggregate")
        .into_iter()
        .map(|a| ReasonRow {
            instance: a.instance,
            raw: a.raw,
            waived: a.raw,
            effective: a.raw,
            count: a.count,
            samples: a.samples,
        })
        .collect()
}

#[test]
fn a_hard_violation_is_not_released_by_any_confirmation() {
    let r = rule("ne-text", "t", RuleKind::NotEmpty { field: "text".to_owned() });
    let root = snap_owned(vec![ut("r1", None, None), ut("r2", None, Some(s("")))]);
    let o = full_of(&r, &root);
    let rows = rows_of(&o.hits().expect("hits"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].instance.code(), "inv-violated");
    assert_eq!(rows[0].instance.target(), Some("ne-text"));
    assert_eq!(rows[0].instance.table(), Some("_guard"));
    assert_eq!(rows[0].count, 2);
    for confirmed in [None, Some(Severity::Low), Some(Severity::Critical), Some(Severity::Reject)] {
        let d = decide(&Gate {
            reasons: rows.clone(),
            confirmed,
            ..Gate::default()
        })
        .expect("decide");
        assert_eq!(d.verdict, Verdict::Reject);
        assert!(!d.released);
        assert_eq!(d.classes, vec![HardClass::Invariant]);
    }
    // A soft rule reports and does not reject.
    let soft = Rule {
        strength: Strength::Soft,
        ..r
    };
    let o = full_of(&soft, &root);
    assert_eq!(o.status(), InvariantStatus::Violated);
    assert!(o.hits().expect("hits").is_empty());
}

#[test]
fn nine_kinds_cover_every_code_that_can_reject() {
    let mut seen = 0;
    for code in reason_codes() {
        let confirmable = is_confirmable(code).expect("in table");
        let can_reject = raw_severities(code).expect("in table").contains(&Severity::Reject);
        let k = hard_class(code);
        if !confirmable {
            assert!(k.is_some(), "{code} has no kind");
            seen += 1;
        } else if can_reject {
            assert!(matches!(k, Some(HardClass::Content | HardClass::BlastRadius | HardClass::Grant)), "{code}");
        } else {
            assert_eq!(k, None, "{code}");
        }
        assert_eq!(k.is_some(), code_layer(code).is_some());
    }
    assert_eq!(seen, 37);
    let numbers: Vec<u8> = HardClass::ALL.iter().map(|k| k.number()).collect();
    assert_eq!(numbers, (1..=9).collect::<Vec<u8>>());
    assert!(HardClass::Space.codes().is_empty() && HardClass::Confirmation.codes().is_empty());
    assert_eq!(HardClass::Space.layers(), vec![Layer::Storage]);
    assert_eq!(HardClass::Confirmation.layers(), vec![Layer::Authorization]);
    for k in HardClass::ALL {
        assert!(!k.layers().is_empty(), "{k:?}");
    }
    assert_eq!(code_layer("inv-violated"), Some(Layer::Invariant));
    assert_eq!(code_layer("host-unverified"), Some(Layer::Host));
    assert_eq!(code_layer("a1-blast-radius"), Some(Layer::Detect));
    assert_eq!(code_layer("grant-role"), Some(Layer::Grant));
    assert_eq!(code_layer("session-suspended"), Some(Layer::Emergency));
    assert_eq!(code_layer("purge-output-hit"), Some(Layer::Purge));
    assert_eq!(code_layer("control-row-invalid"), Some(Layer::Control));
    assert_eq!((hard_class("dimension-value"), code_layer("dimension-value")), (Some(HardClass::Entry), Some(Layer::Detect)));
    assert_eq!(code_layer("claim-future"), Some(Layer::Replay));
    assert_eq!((hard_class("purge-target-reintroduced"), code_layer("purge-target-reintroduced")), (Some(HardClass::Purge), Some(Layer::Purge)));
    assert_eq!(HardClass::BlastRadius.layers(), vec![Layer::Detect, Layer::Grant]);
    assert_eq!(HardClass::ALL.iter().filter(|k| k.has_exception()).count(), 3);
}

fn row(code: &str, table: Option<&str>, target: Option<&str>, raw: Severity) -> ReasonRow {
    ReasonRow {
        instance: ReasonInstance::new(code, table, None, target).expect("instance"),
        raw,
        waived: raw,
        effective: raw,
        count: 1,
        samples: Vec::new(),
    }
}

fn verdict_of(rows: Vec<ReasonRow>, exceptions: Exceptions, confirmed: Option<Severity>) -> (Verdict, bool) {
    let d = decide(&Gate {
        reasons: rows,
        failures: Vec::new(),
        exceptions,
        confirmed,
    })
    .expect("decide");
    (d.verdict, d.released)
}

#[test]
fn only_two_exceptions_and_only_for_kinds_one_to_three() {
    let grant = Exceptions {
        grant_covers_a1: true,
        revert_proven: false,
    };
    let revert = Exceptions {
        grant_covers_a1: false,
        revert_proven: true,
    };
    let both = Exceptions {
        grant_covers_a1: true,
        revert_proven: true,
    };
    let a1 = || row("a1-blast-radius", None, None, Severity::Reject);
    let a3 = || row("a3-protected-field", Some("t"), Some("body"), Severity::Reject);
    let crit = Some(Severity::Critical);
    assert_eq!(verdict_of(vec![a1()], Exceptions::default(), crit), (Verdict::Reject, false));
    assert_eq!(verdict_of(vec![a1()], grant, None), (Verdict::Allow, true));
    assert_eq!(verdict_of(vec![a1()], revert, None), (Verdict::Confirm(Severity::High), false));
    assert_eq!(verdict_of(vec![a1()], revert, Some(Severity::High)), (Verdict::Confirm(Severity::High), true));
    // Both flags: the grant applies first, so A1 is gone, not lowered.
    assert_eq!(verdict_of(vec![a1()], both, None), (Verdict::Allow, true));
    let d = decide(&Gate {
        reasons: vec![a1()],
        exceptions: both,
        ..Gate::default()
    })
    .expect("decide");
    assert_eq!((d.reasons[0].raw, d.reasons[0].waived, d.reasons[0].effective), (Severity::Reject, Severity::None, Severity::None));
    assert_eq!(verdict_of(vec![a3()], grant, crit), (Verdict::Reject, false));
    assert_eq!(verdict_of(vec![a3()], revert, None), (Verdict::Confirm(Severity::High), false));
    // Kinds 4 to 9 have no exception, not even with both flags.
    let g = "a".repeat(64);
    for r in [
        row("a12-scope-violation", Some("t"), None, Severity::Reject),
        row("grant-role", Some("_grants"), Some(&g), Severity::Reject),
        row("session-suspended", Some("_sessions"), Some(&g), Severity::Reject),
        row("stale", None, None, Severity::Reject),
        row("purge-pending", None, None, Severity::Reject),
        row("inv-violated", Some("_guard"), Some("ne-text"), Severity::Reject),
    ] {
        assert_eq!(verdict_of(vec![r.clone()], both, crit), (Verdict::Reject, false), "{}", r.instance.code());
    }
    // A9 stays critical under a proven revert even if a layer lowered it.
    let mut a9 = row("a9-canary", Some("_canary"), Some("c1"), Severity::Critical);
    a9.effective = Severity::High;
    assert_eq!(verdict_of(vec![a9], revert, Some(Severity::High)), (Verdict::Confirm(Severity::Critical), false));
    // Kind 7: a failure rejects whatever is confirmed.
    let d = decide(&Gate {
        failures: vec![Failure::Busy, Failure::Busy],
        confirmed: crit,
        ..Gate::default()
    })
    .expect("decide");
    assert_eq!((d.verdict, d.released, d.classes.clone(), d.failures.clone()), (Verdict::Reject, false, vec![HardClass::Space], vec![Failure::Busy]));
    // A layer may not raise a confirmable row to reject.
    let bad = ReasonRow {
        instance: ReasonInstance::new("a2-sudden-drop", Some("t"), Some(vec![]), None).expect("instance"),
        raw: Severity::Low,
        waived: Severity::Low,
        effective: Severity::Reject,
        count: 1,
        samples: Vec::new(),
    };
    assert!(decide(&Gate {
        reasons: vec![bad],
        ..Gate::default()
    })
    .is_err());
}

// ---------------------------------------------------------------- closure and missing inputs

fn ref_rule() -> Rule {
    rule(
        "ref-master",
        "tr",
        RuleKind::RefExists {
            field: "master".to_owned(),
            target: "m".to_owned(),
        },
    )
}

fn ref_base() -> Snapshot {
    snap(vec![
        ("m", "m1", full("m", "m1", &[("text", s("a"))])),
        ("m", "m2", full("m", "m2", &[("text", s("b"))])),
        ("tr", "t1", full("tr", "t1", &[("master", s("m1"))])),
        ("tr", "t2", full("tr", "t2", &[("master", s("m1"))])),
        ("tr", "t3", full("tr", "t3", &[("master", s("m2"))])),
    ])
}

#[test]
fn ref_exists_closes_over_reverse_references() {
    let r = ref_rule();
    let base = ref_base();
    let over = apply_ops(&base, &[WriteOp::Delete(key("m", "m1"))]).expect("ops");
    let new = no_new();
    let all = Materials::scan_all();
    let step = Step {
        base: &base,
        overlay: &over,
        materials: &all,
        new_rules: &new,
    };
    let c = closure(&r, &step).expect("closure");
    assert_eq!(c.len(), 2, "t1 and t2 point at m1; t3 is outside");
    let o = evaluate_on(&r, Root::with(&base, &over), &c).expect("on");
    let got: BTreeSet<Vec<String>> = members(&o).into_iter().collect();
    assert_eq!(got, [vec!["t1".to_owned()], vec!["t2".to_owned()]].into_iter().collect());
    let after = applied(&base, &over);
    assert!(o.agrees_with(&full_of(&r, &after)));
    assert_eq!(maintain(&full_of(&r, &base), &o).expect("maintain"), full_of(&r, &after));

    // No reverse material and no scan: unverified.
    let none = Materials::default();
    let step = Step {
        materials: &none,
        ..step
    };
    let o = evaluate_step(&r, &step).expect("step");
    assert_eq!(o.status(), InvariantStatus::Unverified);
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::MissingInput]);
    assert!(maintain(&full_of(&r, &base), &o).is_err());
    let hits = o.hits().expect("hits");
    assert!(hits.iter().any(|x| x.instance.code() == "inv-unverified"));
    // A trusted reverse index alone is enough.
    let rev = Materials {
        reverse: [(("tr".to_owned(), "master".to_owned()), reverse_of(&base, "tr", "master"))].into_iter().collect(),
        ..Materials::default()
    };
    let o = evaluate_step(&r, &Step { materials: &rev, ..step }).expect("step");
    assert_eq!(o.status(), InvariantStatus::Violated);
    assert_eq!(o.violations().len(), 2);
}

#[test]
fn missing_input_matrix() {
    let none = Materials::default();
    let all = Materials::scan_all();
    let masked = Version::Masked(h(7));
    let held = |t: &str, i: &str| Version::Held(rec(t, i, &[("text", s("x"))]));

    // not_empty: an unreadable written record is unverified; no index is
    // decidable.
    let ne = rule("ne-text", "t", RuleKind::NotEmpty { field: "text".to_owned() });
    let base = snap_owned(vec![ut("r1", None, Some(s("x")))]);
    for v in [masked.clone(), held("t", "r1")] {
        let (o, _) = step_outcome(&ne, &base, &[WriteOp::Replace(key("t", "r1"), v)], &none);
        assert_eq!(o.status(), InvariantStatus::Unverified);
        assert_eq!(o.unverified_causes(), vec![UnverifiedCause::MaskedInput]);
    }
    let (o, _) = step_outcome(&ne, &base, &[WriteOp::Replace(key("t", "r1"), full("t", "r1", &[]))], &none);
    assert_eq!(o.status(), InvariantStatus::Violated);
    // forbid_field: the same.
    let fb = rule("no-grade", "t", RuleKind::ForbidField { field: "grade".to_owned() });
    let (o, _) = step_outcome(&fb, &base, &[WriteOp::Replace(key("t", "r1"), masked.clone())], &none);
    assert_eq!(o.status(), InvariantStatus::Unverified);

    // ref_exists: an unreadable referencing record is unverified; a masked
    // target still exists.
    let r = ref_rule();
    let base = ref_base();
    let (o, _) = step_outcome(&r, &base, &[WriteOp::Replace(key("tr", "t3"), masked.clone())], &none);
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::MaskedInput]);
    let (o, _) = step_outcome(&r, &base, &[WriteOp::Replace(key("m", "m1"), masked.clone())], &all);
    assert_eq!(o.status(), InvariantStatus::Ok);

    // unique: unreadable is decidable; no index beyond the scan limit is
    // unverified; an index makes it decidable.
    let u = unique_rule();
    let base = snap_owned(vec![ut("r1", None, Some(s("x"))), ut("r2", None, Some(s("y")))]);
    let ops = [WriteOp::Replace(key("t", "r2"), full("t", "r2", &[("text", s("x"))]))];
    let (o, _) = step_outcome(&u, &base, &ops, &none);
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::NoIndex]);
    let small = Materials {
        scan_limit: 2,
        ..Materials::default()
    };
    let (o, _) = step_outcome(&u, &base, &ops, &small);
    assert_eq!(o.status(), InvariantStatus::Violated);
    let indexed = Materials {
        indexed: ["t".to_owned()].into_iter().collect(),
        ..Materials::default()
    };
    let (o, _) = step_outcome(&u, &base, &ops, &indexed);
    assert_eq!(o.status(), InvariantStatus::Violated);
    let (o, _) = step_outcome(&u, &base, &[WriteOp::Replace(key("t", "r2"), masked.clone())], &all);
    assert_eq!(o.status(), InvariantStatus::Ok);

    // min_count with an unknown record: c + u < min violated, c + u >= min
    // unverified, c >= min ok.
    let minr = |min| {
        rule(
            "min-region",
            "t",
            RuleKind::MinCount {
                dims: vec!["region".to_owned()],
                min,
                required: vec![vec![s("gb")]],
            },
        )
    };
    let mut base = snap_owned(vec![ut("r1", Some(s("gb")), None), ut("r2", Some(s("gb")), None)]);
    base.insert(key("t", "r3"), masked.clone());
    let o = full_of(&minr(3), &base);
    assert_eq!(o.status(), InvariantStatus::Unverified);
    let o = full_of(&minr(4), &base);
    assert_eq!((o.status(), o.violations()[0].magnitude), (InvariantStatus::Violated, 1));
    assert_eq!(full_of(&minr(2), &base).status(), InvariantStatus::Ok);
    // max_count: c > max violated, c + u > max unverified, the unknown
    // records alone over max unverified.
    let maxr = |max| rule("max-region", "t", RuleKind::MaxCount { dims: vec!["region".to_owned()], max });
    assert_eq!(full_of(&maxr(1), &base).status(), InvariantStatus::Violated);
    assert_eq!(full_of(&maxr(2), &base).status(), InvariantStatus::Unverified);
    assert_eq!(full_of(&maxr(3), &base).status(), InvariantStatus::Ok);
    let only = snap(vec![("t", "a", masked.clone()), ("t", "b", masked.clone())]);
    assert_eq!(full_of(&maxr(1), &only).status(), InvariantStatus::Unverified);
    assert_eq!(full_of(&maxr(2), &only).status(), InvariantStatus::Ok);

    // A new rule scans its whole table; past the limit it is unverified.
    let base = snap_owned(vec![ut("r1", None, None), ut("r2", None, Some(s("x")))]);
    let over = apply_ops(&base, &[]).expect("ops");
    let new: BTreeSet<String> = ["ne-text".to_owned()].into_iter().collect();
    let o = evaluate_step(&ne, &Step { base: &base, overlay: &over, materials: &small, new_rules: &new }).expect("step");
    assert_eq!(o.status(), InvariantStatus::Violated, "the old violation counts for a new rule");
    let tiny = Materials {
        scan_limit: 1,
        ..Materials::default()
    };
    let o = evaluate_step(&ne, &Step { base: &base, overlay: &over, materials: &tiny, new_rules: &new }).expect("step");
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::ResourceLimit]);
    // Not new: the untouched violation is outside the closure.
    let o = evaluate_step(&ne, &Step { base: &base, overlay: &over, materials: &tiny, new_rules: &no_new() }).expect("step");
    assert_eq!(o.status(), InvariantStatus::Ok);
}

// ---------------------------------------------------------------- incremental equals full

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn pick(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("n")).expect("fits")
    }
}

fn random_rules() -> Vec<Rule> {
    let soft = Rule {
        strength: Strength::Soft,
        ..rule("ne-text", "t", RuleKind::NotEmpty { field: "text".to_owned() })
    };
    vec![
        unique_rule(),
        soft,
        rule("no-grade", "t", RuleKind::ForbidField { field: "grade".to_owned() }),
        rule(
            "ref-master",
            "t",
            RuleKind::RefExists {
                field: "master".to_owned(),
                target: "m".to_owned(),
            },
        ),
        rule(
            "min-region",
            "t",
            RuleKind::MinCount {
                dims: vec!["region".to_owned()],
                min: 2,
                required: vec![vec![s("gb")], vec![Value::Null]],
            },
        ),
        rule(
            "max-region",
            "t",
            RuleKind::MaxCount {
                dims: vec!["region".to_owned()],
                max: 3,
            },
        ),
        rule(
            "m-some",
            "m",
            RuleKind::MinCount {
                dims: vec![],
                min: 1,
                required: vec![vec![]],
            },
        ),
    ]
}

fn random_version(g: &mut Rng, table: &str, id: &str, seed: u8) -> Version {
    let regions = [Some(s("gb")), Some(s("jp")), Some(s("A secret")), Some(s("B secret")), Some(Value::Int(7)), None];
    let texts = [Some(s("x")), Some(s("y")), Some(Value::Null), Some(s("")), None];
    let masters = [Some(s("m0")), Some(s("m1")), Some(s("m2")), Some(s("m9")), Some(Value::Null), Some(Value::Int(3)), None];
    let mut pairs: Vec<(&str, Value)> = Vec::new();
    for (name, pool) in [("region", &regions[..]), ("text", &texts[..]), ("master", &masters[..])] {
        if let Some(v) = pool[g.pick(pool.len())].clone() {
            pairs.push((name, v));
        }
    }
    if g.pick(8) == 0 {
        pairs.push(("grade", Value::Int(1)));
    }
    let mut r = rec(table, id, &pairs);
    for f in &mut r.fields {
        f.nonce[0] = seed;
    }
    match g.pick(10) {
        0 => Version::Masked(Hash([seed; 32])),
        1 => Version::Held(r),
        _ => Version::Full(r),
    }
}

#[test]
fn incremental_equals_full_on_random_steps() {
    let rules = random_rules();
    for mi in 0..2usize {
        let mut g = Rng(0xE8_7400 + u64::try_from(mi).expect("small"));
        let mut base = Snapshot::new();
        let mut state: Vec<Outcome> = rules.iter().map(|r| full_of(r, &base)).collect();
        let mut seen = [0usize; 3];
        for step_no in 0..600u32 {
            let mut work = base.clone();
            let mut ops = Vec::new();
            for _ in 0..=g.pick(3) {
                let (table, id) = if g.pick(5) == 0 {
                    ("m", format!("m{}", g.pick(4)))
                } else {
                    ("t", format!("r{}", g.pick(12)))
                };
                let k = key(table, &id);
                let seed = u8::try_from(step_no % 251).expect("small");
                let op = if work.contains_key(&k) {
                    if g.pick(3) == 0 {
                        WriteOp::Delete(k.clone())
                    } else {
                        WriteOp::Replace(k.clone(), random_version(&mut g, table, &id, seed))
                    }
                } else {
                    WriteOp::Insert(k.clone(), random_version(&mut g, table, &id, seed))
                };
                let over = apply_ops(&work, std::slice::from_ref(&op)).expect("op");
                work = applied(&work, &over);
                ops.push(op);
            }
            let over = apply_ops(&base, &ops).expect("ops");
            let after = applied(&base, &over);
            let new = no_new();
            // Set 0 scans; set 1 has indexes, a reverse index of the
            // operation root (every version whose reference can be known),
            // and no scan at all.
            let m = if mi == 0 {
                Materials::scan_all()
            } else {
                Materials {
                    indexed: ["t".to_owned(), "m".to_owned()].into_iter().collect(),
                    reverse: [(("t".to_owned(), "master".to_owned()), reverse_of(&after, "t", "master"))]
                        .into_iter()
                        .collect(),
                    scan_limit: 0,
                }
            };
            let step = Step {
                base: &base,
                overlay: &over,
                materials: &m,
                new_rules: &new,
            };
            for (r, prior) in rules.iter().zip(state.iter_mut()) {
                let o = evaluate_step(r, &step).expect("step");
                let f = full_of(r, &after);
                assert!(o.agrees_with(&f), "step {step_no} rule {} materials {mi}", r.id);
                let next = maintain(prior, &o).expect("maintain");
                assert_eq!(next, f, "step {step_no} rule {} materials {mi}", r.id);
                seen[match f.status() {
                    InvariantStatus::Ok => 0,
                    InvariantStatus::Violated => 1,
                    InvariantStatus::Unverified => 2,
                }] += 1;
                *prior = next;
            }
            base = after;
        }
        assert!(seen.iter().all(|n| *n > 50), "every status shows up: {seen:?}");
    }
}

// ---------------------------------------------------------------- revert sides, reverse refs, depth, binding

fn ids(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

#[test]
fn revert_basis_reads_groups_under_other_values() {
    let r = unique_rule();
    let m = Materials::scan_all();
    // Baseline a = y, b = y; current a = x, b = z; the revert gives a = x, b = x.
    let baseline = snap_owned(vec![ut("a", None, Some(s("y"))), ut("b", None, Some(s("y")))]);
    let current = snap_owned(vec![ut("a", None, Some(s("x"))), ut("b", None, Some(s("z")))]);
    let ops = [WriteOp::Replace(key("t", "b"), full("t", "b", &[("text", s("x"))]))];
    let (after, _) = step_outcome(&r, &current, &ops, &m);
    assert_eq!(members(&after), vec![ids(&["a", "b"])]);
    let cur = revert_basis(&r, Root::of(&current), &after, &m).expect("basis");
    let base = revert_basis(&r, Root::of(&baseline), &after, &m).expect("basis");
    assert_eq!(members(&base), vec![ids(&["a", "b"])], "the y group of the same members");
    assert_eq!(revert_check(&after, &cur, &base).expect("check"), RevertCheck::NotWorse);
    assert_eq!(
        revert_check(&after, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check"),
        RevertCheck::NotWorse
    );
    // A step closure is refused as a side: built from the after values, it
    // never reads the y group.
    let over = apply_ops(&current, &ops).expect("ops");
    let new = no_new();
    let c = closure(&r, &Step { base: &current, overlay: &over, materials: &m, new_rules: &new }).expect("closure");
    let on_closure = evaluate_on(&r, Root::of(&baseline), &c).expect("on");
    assert!(on_closure.violations().is_empty());
    assert!(revert_check(&after, &cur, &on_closure).is_err());
    // A side that cannot read its table is incomplete: unverified, and it rejects.
    let blind = revert_basis(&r, Root::of(&baseline), &after, &Materials::default()).expect("basis");
    let check = revert_check(&after, &cur, &blind).expect("check");
    assert_eq!(check, RevertCheck::Unverified);
    let hits = after.revert_hits(&check).expect("hits");
    assert!(!hits.is_empty() && hits.iter().all(|x| x.instance.code() == "inv-unverified"));
}

#[test]
fn revert_swapping_a_member_at_the_same_size_is_worse() {
    let r = unique_rule();
    let m = Materials::scan_all();
    // Current {a, b} conflict; the revert leaves {a, d}, also two; the baseline has no such group.
    let current = snap_owned(vec![ut("a", None, Some(s("x"))), ut("b", None, Some(s("x"))), ut("d", None, Some(s("y")))]);
    let baseline = snap_owned(vec![ut("a", None, Some(s("x"))), ut("b", None, Some(s("w")))]);
    let ops = [
        WriteOp::Replace(key("t", "b"), full("t", "b", &[("text", s("z"))])),
        WriteOp::Replace(key("t", "d"), full("t", "d", &[("text", s("x"))])),
    ];
    let (after, _) = step_outcome(&r, &current, &ops, &m);
    assert_eq!(members(&after), vec![ids(&["a", "d"])]);
    let want = RevertCheck::Worse(vec![unique_instance_key("t", "a").expect("k")]);
    let cur = revert_basis(&r, Root::of(&current), &after, &m).expect("basis");
    assert_eq!(members(&cur), vec![ids(&["a", "b"])]);
    let base = revert_basis(&r, Root::of(&baseline), &after, &m).expect("basis");
    assert_eq!(revert_check(&after, &cur, &base).expect("check"), want);
    assert_eq!(revert_check(&after, &full_of(&r, &current), &full_of(&r, &baseline)).expect("check"), want);
}

#[test]
fn ref_exists_target_delete_with_unreadable_sources() {
    let r = ref_rule();
    let del = [WriteOp::Delete(key("m", "m1"))];
    let trusted = |pairs: &[(&str, &str)]| {
        let mut idx = ReverseIndex::new();
        for (to, from) in pairs {
            idx.entry((*to).to_owned()).or_default().insert((*from).to_owned());
        }
        Materials {
            reverse: [(("tr".to_owned(), "master".to_owned()), idx)].into_iter().collect(),
            ..Materials::default()
        }
    };
    for hidden in [Version::Masked(h(7)), Version::Held(rec("tr", "tz", &[("master", s("m1"))]))] {
        let base = snap(vec![
            ("m", "m1", full("m", "m1", &[("text", s("a"))])),
            ("m", "m2", full("m", "m2", &[("text", s("b"))])),
            ("tr", "t3", full("tr", "t3", &[("master", s("m2"))])),
            ("tr", "tz", hidden.clone()),
        ]);
        // A scan cannot rule tz out: unverified.
        let (o, _) = step_outcome(&r, &base, &del, &Materials::scan_all());
        assert_eq!((o.status(), o.unverified_causes()), (InvariantStatus::Unverified, vec![UnverifiedCause::MaskedInput]));
        let rows = rows_of(&o.hits().expect("hits"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].instance.code(), "inv-unverified");
        assert_eq!(rows[0].samples, vec![Sample::new("tr", "tz", Some("master"))]);
        // A trusted reverse index that rules tz out: decidable.
        let (o, _) = step_outcome(&r, &base, &del, &trusted(&[("m2", "t3")]));
        assert_eq!(o.status(), InvariantStatus::Ok);
        // A trusted reverse index that names tz under m1: judged, unverified.
        let (o, _) = step_outcome(&r, &base, &del, &trusted(&[("m1", "tz"), ("m2", "t3")]));
        assert_eq!(o.unverified_causes(), vec![UnverifiedCause::MaskedInput]);
        // No index and no scan: missing-input.
        let (o, _) = step_outcome(&r, &base, &del, &Materials::default());
        assert_eq!(o.unverified_causes(), vec![UnverifiedCause::MissingInput]);
        // Only the target's content changes: the leaf stays, decidable with nothing else.
        let edit = [WriteOp::Replace(key("m", "m1"), full("m", "m1", &[("text", s("new"))]))];
        let (o, _) = step_outcome(&r, &base, &edit, &Materials::default());
        assert_eq!(o.status(), InvariantStatus::Ok);
    }
}

#[test]
fn unique_accepts_the_deepest_legal_value_and_honours_limits() {
    let mut v = s("deep");
    loop {
        let next = Value::List(vec![v.clone()]);
        if ce::encode(&next).is_err() {
            break;
        }
        v = next;
    }
    let r1 = rec("t", "r1", &[("text", v.clone())]);
    r1.hash().expect("a legal record");
    let root = snap(vec![("t", "r1", Version::Full(r1)), ("t", "r2", full("t", "r2", &[("text", v.clone())]))]);
    let r = unique_rule();
    assert_eq!(members(&full_of(&r, &root)), vec![ids(&["r1", "r2"])]);
    // A step that writes nothing in t: ok, the table is not read.
    let elsewhere = [WriteOp::Insert(key("other", "x"), full("other", "x", &[]))];
    let (o, _) = step_outcome(&r, &root, &elsewhere, &Materials::default());
    assert_eq!(o.status(), InvariantStatus::Ok);
    // Writing in t, no index, past the scan limit: no-index, not an error.
    let touch = [WriteOp::Replace(key("t", "r2"), full("t", "r2", &[("text", v.clone()), ("n", Value::Int(1))]))];
    let (o, _) = step_outcome(&r, &root, &touch, &Materials::default());
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::NoIndex]);
    let (o, _) = step_outcome(&r, &root, &touch, &Materials::scan_all());
    assert_eq!(o.status(), InvariantStatus::Violated);
    // A new rule past the scan limit: resource-limit.
    let over = apply_ops(&root, &[]).expect("ops");
    let new: BTreeSet<String> = ["u-text".to_owned()].into_iter().collect();
    let tiny = Materials {
        scan_limit: 1,
        ..Materials::default()
    };
    let o = evaluate_step(&r, &Step { base: &root, overlay: &over, materials: &tiny, new_rules: &new }).expect("step");
    assert_eq!(o.unverified_causes(), vec![UnverifiedCause::ResourceLimit]);
}

#[test]
fn a_closure_is_bound_to_the_whole_rule() {
    let r = unique_rule();
    let other = rule(
        "u-text",
        "t",
        RuleKind::Unique {
            field: "text".to_owned(),
            scope: vec![],
        },
    );
    let base = snap_owned(vec![ut("r1", Some(s("gb")), Some(s("x"))), ut("r2", Some(s("jp")), Some(s("y")))]);
    let over = apply_ops(&base, &[WriteOp::Replace(key("t", "r2"), full("t", "r2", &[("region", s("jp")), ("text", s("x"))]))]).expect("ops");
    let m = Materials::scan_all();
    let new = no_new();
    let c = closure(&r, &Step { base: &base, overlay: &over, materials: &m, new_rules: &new }).expect("closure");
    assert!(evaluate_on(&r, Root::with(&base, &over), &c).is_ok());
    assert!(evaluate_on(&other, Root::with(&base, &over), &c).is_err(), "same id, other definition");
    // Under its own closure the other definition finds the conflict.
    let o = evaluate_step(&other, &Step { base: &base, overlay: &over, materials: &m, new_rules: &new }).expect("step");
    assert_eq!(members(&o), vec![ids(&["r1", "r2"])]);
}

#[test]
fn step_results_match_hand_expectations() {
    let m = Materials::scan_all();
    let base = snap(vec![
        ("t", "r1", full("t", "r1", &[("region", s("gb")), ("text", s("x"))])),
        ("t", "r2", full("t", "r2", &[("region", s("gb")), ("text", s("y"))])),
        ("t", "r3", full("t", "r3", &[("region", s("jp")), ("text", s("x"))])),
    ]);
    let ops = [
        WriteOp::Replace(key("t", "r2"), full("t", "r2", &[("region", s("gb")), ("text", s("x"))])),
        WriteOp::Delete(key("t", "r3")),
    ];
    // unique: {r1, r2} in gb share x; r3 (jp) is gone. L = [t, r1].
    let (u, after) = step_outcome(&unique_rule(), &base, &ops, &m);
    let k_u = inv_instance_key(&[s("t"), s("r1")]).expect("key");
    assert_eq!(u.violations().len(), 1);
    let v = u.violations()[0];
    assert_eq!((v.key, v.parts.clone(), v.magnitude, v.members.clone()), (k_u, vec![s("t"), s("r1")], 1, ids(&["r1", "r2"])));
    let row = u.report_row();
    assert_eq!((row.status, row.count, row.violations.clone()), (InvariantStatus::Violated, 1, vec![(k_u.to_hex(), 1)]));
    let rows = rows_of(&u.hits().expect("hits"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].instance, ReasonInstance::new("inv-violated", Some("_guard"), None, Some("u-text")).expect("i"));
    assert_eq!(rows[0].count, 1);
    assert_eq!(rows[0].samples, vec![Sample::new("t", "r1", Some("text")), Sample::new("t", "r2", Some("text"))]);
    assert_eq!(decide(&Gate { reasons: rows, ..Gate::default() }).expect("decide").verdict, Verdict::Reject);

    // max_count 1 per region: gb holds 2, excess 1. L = [t, [gb]].
    let maxr = rule("max-region", "t", RuleKind::MaxCount { dims: vec!["region".to_owned()], max: 1 });
    let (o, _) = step_outcome(&maxr, &base, &ops, &m);
    let k_gb = inv_instance_key(&[s("t"), Value::List(vec![s("gb")])]).expect("key");
    let got: Vec<_> = o.violations().iter().map(|v| (v.key, v.magnitude, v.members.len())).collect();
    assert_eq!(got, vec![(k_gb, 1, 0)]);

    // min_count 2 per region, gb required: gb holds 2; jp emptied and not required.
    let minr = rule(
        "min-region",
        "t",
        RuleKind::MinCount {
            dims: vec!["region".to_owned()],
            min: 2,
            required: vec![vec![s("gb")]],
        },
    );
    let (o, _) = step_outcome(&minr, &base, &ops, &m);
    assert_eq!((o.status(), o.violations().len()), (InvariantStatus::Ok, 0));
    // Next step deletes r2: gb short by 1, same L as above.
    let (o, _) = step_outcome(&minr, &after, &[WriteOp::Delete(key("t", "r2"))], &m);
    let got: Vec<_> = o.violations().iter().map(|v| (v.key, v.parts.clone(), v.magnitude)).collect();
    assert_eq!(got, vec![(k_gb, vec![s("t"), Value::List(vec![s("gb")])], 1)]);
    let rows = rows_of(&o.hits().expect("hits"));
    assert_eq!((rows.len(), rows[0].count, rows[0].samples.len()), (1, 1, 0));
}
