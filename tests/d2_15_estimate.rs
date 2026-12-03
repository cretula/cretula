// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Initial `_guard` data, the grading ladder, the
//! `ExportEstimator`, and level-drop arithmetic. The estimate must be the
//! same on every machine: no file length, clock, or map order may reach a
//! report row.
//!
//! `groups`, `protected`, and `inv-kw-lang-floor` are one pending signed
//! payload, checked here against the synthetic keyword load. It is not
//! mixed into the four initial rows.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use std::collections::BTreeMap;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::guard::defaults::{self, KW_LANG_CODES, KW_LANG_FLOOR_ID, KW_NULL_LANGS, LEVEL_NAMES};
use cretula::guard::estimate::{
    Accuracy, EstimateInput, Estimator, Export, ExportEstimator, KW_LANG_FLOOR_SCAN_LIMIT, TableExport,
    judge_kw_lang_floor, judge_kw_lang_floor_step, level_drops, measure_kw_lang_floor, synth_keyword_root,
};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{
    self, Committer, ControlRow, DetectInput, Direction, DriftInput, Entry, ExportKind, ExportRow, GuardConfig,
    GuardRow, InvariantStatus, Key, Op, OpKind, Overlay, PolicyRoots, RateInput, Report, Scope, Snapshot, TrustInputs,
    TrustSummary, UnverifiedCause, Version, WriteOp, dim_code_ok, dim_project,
};
use cretula::record::{Field, Nonce, Record};
use cretula::rules::{Cond, Policy, PolicyFault};
use cretula::session::{Session, SessionKind};
use cretula::storage::SpaceLimits;
use cretula::systables::SystemRecord;

const T_MS: i64 = 1_700_000_000_000;
const GIB: u64 = 1 << 30;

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

fn fresh(seed: u8) -> impl FnMut() -> cretula::Result<Nonce> {
    let mut i = 0;
    move || {
        i += 1;
        Ok(nonce(seed, i - 1))
    }
}

fn rec(table: &str, id: &str, pairs: &[(&str, Value)], seed: u8) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .iter()
            .enumerate()
            .map(|(i, (name, value))| Field { name: (*name).to_owned(), nonce: nonce(seed, i), value: value.clone() })
            .collect(),
    }
}

fn key(t: &str, i: &str) -> Key {
    (t.to_owned(), i.to_owned())
}

fn note(id: &str, text: &str, seed: u8) -> Record {
    rec("notes", id, &[("kind", s("tip")), ("text", s(text))], seed)
}

fn snap(records: &[Record]) -> Snapshot {
    records.iter().map(|r| (key(&r.table, &r.id), Version::Full(r.clone()))).collect()
}

// ---------------------------------------------------------------- defaults

#[test]
fn constants_match_the_fixed_defaults() {
    assert_eq!(defaults::MIN_AGE_DAYS, 30);
    assert_eq!(defaults::MIN_BYTES, 268_435_456);
    assert_eq!(defaults::MAX_FILE_BYTES, 4_294_967_296);
    assert_eq!(defaults::WARN_FILE_BYTES, 2_147_483_648);
    assert_eq!(defaults::EMERGENCY_BYTES, 16_777_216);
    assert_eq!(defaults::RESERVE_PERCENT, 10);
    assert_eq!(defaults::POLICY_ROW_ID, "grade");
    assert_eq!(defaults::PACKS_RULES_EXPORT_LIMIT_BYTES, 50_000);
    assert_eq!(guard::gate::LIMITS_HEADROOM, 16 << 20, "the admission headroom is the same 16 MiB");
}

#[test]
fn initial_rows_equal_the_engine_defaults() {
    assert_eq!(defaults::limits_row(), guard::LimitsRow::default());
    assert_eq!(defaults::recycle_row(), guard::RecycleRow::default());
    assert_eq!(defaults::retention_row(), guard::RetentionRow::default());
    assert_eq!(defaults::detectors_row(), guard::DetectorsRow::default());
    assert_eq!(defaults::limits_row().space_limits().expect("limits"), SpaceLimits::default());
    let d = defaults::detectors_row();
    assert_eq!((d.a2_drop_pct, d.a3_count, d.a3_pct, d.a7_loss), (30, 5, 2, 50));
    assert!(d.off.is_empty() && d.a2_coverage_min.is_none());
    assert!(defaults::retention_row().keeps_all());
}

#[test]
fn initial_records_decode_to_the_rows_and_are_repeatable() {
    let rows = defaults::initial_guard_rows();
    let ids: Vec<&str> = rows.iter().map(GuardRow::id).collect();
    assert_eq!(ids, ["detectors", "limits", "recycle", "retention"]);
    let a = defaults::initial_guard_records(&mut fresh(0x40)).expect("records");
    let b = defaults::initial_guard_records(&mut fresh(0x40)).expect("records");
    assert_eq!(a, b, "a fixed nonce source gives the same records");
    assert_ne!(a, defaults::initial_guard_records(&mut fresh(0x41)).expect("records"));
    assert_eq!(a.len(), rows.len());
    for (r, row) in a.iter().zip(&rows) {
        assert_eq!((r.table.as_str(), r.id.as_str()), ("_guard", row.id()));
        match guard::decode_control(r).expect("decodes") {
            ControlRow::Guard(back) => assert_eq!(&back, row),
            other => panic!("not a guard row: {other:?}"),
        }
    }
    let mut calls = 0;
    defaults::initial_guard_records(&mut || {
        calls += 1;
        Ok(nonce(1, 0))
    })
    .expect("records");
    let fields: usize = rows.iter().map(|r| r.fields().expect("fields").len()).sum();
    assert_eq!(calls, fields, "one nonce per field");
}

#[test]
fn initial_view_is_the_view_of_a_store_without_the_rows() {
    let records = defaults::initial_guard_records(&mut fresh(0x40)).expect("records");
    let written = snap(&records);
    let old = Snapshot::new();
    let new_cfg = GuardConfig::from_effective(&written).expect("new view");
    let old_cfg = GuardConfig::from_effective(&old).expect("old view");
    assert_eq!(new_cfg, old_cfg);
    assert_eq!(new_cfg, GuardConfig::default());
    assert_eq!(new_cfg.space_limits().expect("limits"), SpaceLimits::default());
    assert_eq!(old_cfg.space_limits().expect("limits"), SpaceLimits::default());
    assert!(new_cfg.retention_ge_window());
}

#[test]
fn window_boundary_is_the_default_min_age() {
    let recycle = defaults::recycle_row();
    let prune = |days: i64| guard::RetentionRow { keep_last: Some(1), keep_sealed: true, keep_since: Some(days), keep_tags: true };
    assert!(guard::retention_ge_window(&prune(30), &recycle), "equal to min_age is allowed");
    assert!(guard::retention_ge_window(&prune(31), &recycle));
    assert!(!guard::retention_ge_window(&prune(29), &recycle), "shorter than min_age is refused");
    assert!(guard::retention_ge_window(&defaults::retention_row(), &recycle));
    assert!(GuardRow::Retention(prune(30)).fields().is_ok());
}

#[test]
fn default_limits_thresholds_are_at_or_past() {
    let l = defaults::limits_row().space_limits().expect("limits");
    let at = |used: u64| l.report(used, 0);
    assert!(!at(2 * GIB - 1).warn && at(2 * GIB).warn, "warns from 2 GiB, equality included");
    assert!(at(4 * GIB - 1).cause.is_none() && at(4 * GIB).cause.is_some(), "full from 4 GiB, equality included");
    let r = at(0);
    assert_eq!((r.limit, r.warn_bytes, r.emergency_bytes), (4 * GIB, 2 * GIB, 16 << 20));
    assert_eq!(r.reserve_bytes, 4 * GIB / 10);
    assert_eq!(r.emergency_available, 4 * GIB + 4 * GIB / 10);
    assert_eq!(r.remedy_available, 4 * GIB + 4 * GIB / 10 - (16 << 20));
}

const CHECKER: [u8; 32] = [0xC1; 32];
const SIM: [u8; 32] = [0x51; 32];

#[test]
fn grading_policy_is_the_d0_to_d4_ladder() {
    let p = defaults::grading_policy(&CHECKER, &SIM).expect("policy");
    let names: Vec<&str> = p.levels().iter().map(|l| l.name.as_str()).collect();
    assert_eq!(names, LEVEL_NAMES);
    assert!(p.levels()[0].require.is_none());
    assert!(p.levels()[1..].iter().all(|l| l.require.is_some()));
    let flags: Vec<&str> = p.flags().iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(flags, ["human", "retired", "stale"]);
    assert_eq!(p.flags()[2].1, Cond::UpstreamStale);
    let consts: Vec<(&str, &[u8])> = p.consts().iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    assert_eq!(consts, [("checker_spec", &CHECKER[..]), ("sim_spec", &SIM[..])]);
    assert_eq!(Policy::decode(&p.encode()).expect("decodes"), p);
    assert_eq!(
        p.spec_hash().to_hex(),
        "01e531f0f902cfa0bf74a924b04b960c52aad04cd681d77a660c190e979fa3a2",
        "the ladder is pinned; a deliberate change updates this value"
    );
}

#[test]
fn spec_consts_bind_the_policy_hash() {
    let base = defaults::grading_policy(&CHECKER, &SIM).expect("policy");
    let other_checker = defaults::grading_policy(&[0xC2; 32], &SIM).expect("policy");
    let swapped = defaults::grading_policy(&SIM, &CHECKER).expect("policy");
    assert_ne!(base.spec_hash(), other_checker.spec_hash());
    assert_ne!(base.spec_hash(), swapped.spec_hash());
    assert_eq!(base.spec_hash(), defaults::grading_policy(&CHECKER, &SIM).expect("policy").spec_hash());
    assert_eq!(defaults::grading_policy(&[], &SIM).unwrap_err(), PolicyFault::Param);
    assert_eq!(defaults::grading_policy(&CHECKER, &[0; 1025]).unwrap_err(), PolicyFault::Param);
}

// ---------------------------------------------------------------- estimator

fn table_export(name: &str, table: &str, accuracy: Accuracy, fixed: u64, limit: Option<u64>) -> TableExport {
    TableExport {
        name: name.to_owned(),
        version: 7,
        table: table.to_owned(),
        fields: vec!["text".to_owned()],
        record_bytes: 3,
        fixed,
        accuracy,
        limit,
    }
}

fn one(text: &str) -> u64 {
    3 + 4 + ce::encode(&s(text)).expect("encode").len() as u64
}

fn estimator(exports: Vec<TableExport>) -> Estimator {
    Estimator::new(exports.into_iter().map(|e| Box::new(e) as Box<dyn Export>).collect()).expect("estimator")
}

fn row(name: &str, before: i64, after: i64, kind: ExportKind) -> ExportRow {
    ExportRow { name: name.to_owned(), before, after, kind, version: 7 }
}

fn size(n: u64) -> i64 {
    i64::try_from(n).expect("small")
}

#[test]
fn exact_rows_equal_a_hand_count() {
    let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 10, None)]);
    let before = snap(&[note("a", "alpha", 1), note("b", "bee", 2)]);
    let after = snap(&[note("a", "alphabet", 3), note("b", "bee", 2), note("c", "sea", 4)]);
    let rows = est.estimate(&before, &after, &[key("notes", "a"), key("notes", "c")]).expect("rows");
    let b = 10 + one("alpha") + one("bee");
    let a = 10 + one("alphabet") + one("bee") + one("sea");
    assert_eq!(rows, vec![row("packs", size(b), size(a), ExportKind::Exact)]);
}

#[test]
fn a_delete_only_step_still_has_its_row() {
    let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 10, None)]);
    let before = snap(&[note("a", "alpha", 1), note("b", "bee", 2)]);
    let after = snap(&[note("b", "bee", 2)]);
    let rows = est.estimate(&before, &after, &[key("notes", "a")]).expect("rows");
    assert_eq!(rows, vec![row("packs", size(10 + one("alpha") + one("bee")), size(10 + one("bee")), ExportKind::Exact)]);
}

#[test]
fn an_insert_only_step_has_its_row() {
    let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 0, None)]);
    let rows = est
        .estimate(&Snapshot::new(), &snap(&[note("a", "alpha", 1)]), &[key("notes", "a")])
        .expect("rows");
    assert_eq!(rows, vec![row("packs", 0, size(one("alpha")), ExportKind::Exact)]);
}

#[test]
fn an_unaffected_export_has_no_row_and_an_unchanged_one_does() {
    let est = estimator(vec![
        table_export("notes-pack", "notes", Accuracy::Exact, 10, None),
        table_export("places-pack", "places", Accuracy::Exact, 10, None),
    ]);
    let places = rec("places", "p", &[("text", s("here"))], 9);
    let before = snap(&[note("a", "alpha", 1), places.clone()]);
    let after = snap(&[note("a", "alpha", 1), places]);
    let rows = est.estimate(&before, &after, &[key("notes", "a")]).expect("rows");
    let names: Vec<&str> = rows.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["notes-pack"], "touched but same size still reports; the other export is not touched");
    assert_eq!(rows[0].before, rows[0].after);
    assert!(est.estimate(&before, &after, &[]).expect("rows").is_empty());
    assert!(est.estimate(&before, &after, &[key("notes", "zzz")]).expect("rows").is_empty());
}

#[test]
fn masked_and_held_versions_are_not_in_an_export() {
    let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 0, None)]);
    let a = note("a", "alpha", 1);
    let before = snap(&[a.clone(), note("b", "bee", 2)]);
    let mut masked = snap(&[note("b", "bee", 2)]);
    masked.insert(key("notes", "a"), Version::Masked(h(5)));
    let rows = est.estimate(&before, &masked, &[key("notes", "a")]).expect("rows");
    assert_eq!(rows, vec![row("packs", size(one("alpha") + one("bee")), size(one("bee")), ExportKind::Exact)]);
    let mut held = snap(&[note("b", "bee", 2)]);
    held.insert(key("notes", "a"), Version::Held(a));
    let rows = est.estimate(&before, &held, &[key("notes", "a")]).expect("rows");
    assert_eq!(rows[0].after, size(one("bee")));
    assert!(est.estimate(&masked, &held, &[key("notes", "a")]).expect("rows").is_empty(), "no readable side at all");
}

#[test]
fn a_ratio_estimate_is_integer_and_rounds_up() {
    let before = snap(&[note("a", "alpha", 1)]);
    let after = snap(&[note("a", "alphabet", 3)]);
    let changed = [key("notes", "a")];
    let mut fixed = 0;
    while (fixed + one("alpha")).is_multiple_of(3) || (fixed + one("alphabet")).is_multiple_of(3) {
        fixed += 1;
    }
    let exact = estimator(vec![table_export("packs", "notes", Accuracy::Exact, fixed, None)]);
    let raw = exact.estimate(&before, &after, &changed).expect("rows");
    for (num, den) in [(1u32, 3u32), (2, 3), (3, 2), (1, 1), (5, 1)] {
        let est = estimator(vec![table_export("packs", "notes", Accuracy::Ratio { num, den }, fixed, None)]);
        let rows = est.estimate(&before, &after, &changed).expect("rows");
        let up = |n: i64| (n * i64::from(num) + i64::from(den) - 1) / i64::from(den);
        assert_eq!(rows[0].before, up(raw[0].before), "ratio {num}/{den}");
        assert_eq!(rows[0].after, up(raw[0].after), "ratio {num}/{den}");
        assert_eq!(rows[0].kind, ExportKind::Estimate);
    }
    let one_third = estimator(vec![table_export("packs", "notes", Accuracy::Ratio { num: 1, den: 3 }, fixed, None)]);
    let rows = one_third.estimate(&before, &after, &changed).expect("rows");
    assert_eq!(rows[0].before * 3 - raw[0].before, 3 - raw[0].before % 3, "rounded up, never down");
}

#[test]
fn a_size_equal_to_the_limit_is_not_over_it() {
    let before = snap(&[note("a", "alpha", 1)]);
    let after = snap(&[note("a", "alphabet", 3)]);
    let changed = [key("notes", "a")];
    let exact_after = 10 + one("alphabet");
    let at = |limit: u64| {
        let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 10, Some(limit))]);
        est.run(&EstimateInput { before: &before, after: &after, changed: &changed, levels: &[] }).expect("run").over_limit
    };
    assert!(at(exact_after).is_empty(), "equal to the limit is allowed");
    assert_eq!(at(exact_after - 1), ["packs"], "one byte over is refused");
    assert!(at(exact_after + 1).is_empty());
    let none = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 10, None)]);
    let r = none.run(&EstimateInput { before: &before, after: &after, changed: &changed, levels: &[] }).expect("run");
    assert!(r.over_limit.is_empty());
    let limit = defaults::PACKS_RULES_EXPORT_LIMIT_BYTES;
    let rec_len = one("alphabet");
    let at_size = |target: u64| {
        let est = estimator(vec![table_export("PACKS_RULES", "notes", Accuracy::Exact, target - rec_len, Some(limit))]);
        est.run(&EstimateInput { before: &before, after: &after, changed: &changed, levels: &[] })
            .expect("run")
    };
    let ok = at_size(50_000);
    assert_eq!(ok.exports[0].after, 50_000);
    assert!(ok.over_limit.is_empty(), "50_000 does not exceed PACKS_RULES_EXPORT_LIMIT_BYTES");
    let exceeded = at_size(50_001);
    assert_eq!(exceeded.exports[0].after, 50_001);
    assert_eq!(exceeded.over_limit, ["PACKS_RULES"], "50_001 exceeds PACKS_RULES_EXPORT_LIMIT_BYTES");
}

#[test]
fn rows_are_ascending_whatever_the_registration_order() {
    let names = ["zeta", "alpha", "mid", "Alpha", "alpha-2"];
    let make = |order: &[&str]| {
        estimator(order.iter().map(|n| table_export(n, "notes", Accuracy::Exact, 1, None)).collect())
    };
    let before = snap(&[note("a", "alpha", 1)]);
    let after = snap(&[note("a", "alphabet", 3)]);
    let changed = [key("notes", "a")];
    let forward = make(&names).estimate(&before, &after, &changed).expect("rows");
    let mut rev = names;
    rev.reverse();
    let backward = make(&rev).estimate(&before, &after, &changed).expect("rows");
    assert_eq!(forward, backward);
    let got: Vec<&str> = forward.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(got, ["Alpha", "alpha", "alpha-2", "mid", "zeta"], "UTF-8 byte order");
    assert_eq!(make(&names).names(), got);
}

#[test]
fn the_changed_list_order_and_repeats_do_not_matter() {
    let est = estimator(vec![table_export("packs", "notes", Accuracy::Exact, 10, None)]);
    let before = snap(&[note("a", "alpha", 1), note("b", "bee", 2)]);
    let after = snap(&[note("a", "alphabet", 3), note("b", "bee", 2), note("c", "sea", 4)]);
    let one_way = est.estimate(&before, &after, &[key("notes", "a"), key("notes", "c")]).expect("rows");
    let other = est
        .estimate(&before, &after, &[key("notes", "c"), key("notes", "a"), key("notes", "c"), key("zz", "q")])
        .expect("rows");
    assert_eq!(one_way, other);
}

#[test]
fn repeated_runs_are_identical() {
    let est = estimator(vec![
        table_export("a-pack", "notes", Accuracy::Exact, 10, Some(100)),
        table_export("b-pack", "notes", Accuracy::Ratio { num: 2, den: 3 }, 5, None),
    ]);
    let before = snap(&[note("a", "alpha", 1), note("b", "bee", 2)]);
    let after = snap(&[note("a", "alphabet", 3), note("b", "bee", 2)]);
    let changed = [key("notes", "a")];
    let levels = [(3, 1), (4, 0), (2, 2)];
    let input = EstimateInput { before: &before, after: &after, changed: &changed, levels: &levels };
    let first = est.run(&input).expect("run");
    for _ in 0..300 {
        assert_eq!(est.run(&input).expect("run"), first);
    }
}

#[test]
fn registration_is_checked() {
    let bad = |e: TableExport| Estimator::new(vec![Box::new(e) as Box<dyn Export>]).is_err();
    assert!(bad(table_export("", "notes", Accuracy::Exact, 0, None)));
    assert!(bad(table_export("a\0b", "notes", Accuracy::Exact, 0, None)));
    assert!(bad(table_export(&"x".repeat(256), "notes", Accuracy::Exact, 0, None)));
    assert!(bad(table_export("p", "notes", Accuracy::Ratio { num: 1, den: 0 }, 0, None)));
    assert!(bad(table_export("p", "notes", Accuracy::Ratio { num: 0, den: 1 }, 0, None)));
    let mut neg = table_export("p", "notes", Accuracy::Exact, 0, None);
    neg.version = -1;
    assert!(bad(neg));
    let twice = Estimator::new(vec![
        Box::new(table_export("p", "notes", Accuracy::Exact, 0, None)) as Box<dyn Export>,
        Box::new(table_export("p", "places", Accuracy::Exact, 0, None)),
    ]);
    assert!(twice.is_err());
    assert!(Estimator::new(vec![Box::new(table_export(&"x".repeat(255), "notes", Accuracy::Exact, 0, None)) as Box<dyn Export>]).is_ok());
}

#[test]
fn an_overflowing_size_is_a_limit_error() {
    let big = table_export("packs", "notes", Accuracy::Exact, u64::MAX, None);
    let est = estimator(vec![big]);
    let before = snap(&[note("a", "alpha", 1)]);
    let err = est.estimate(&before, &before, &[key("notes", "a")]).unwrap_err();
    assert_eq!(err.code(), "Limit");
    let ratio = table_export("packs", "notes", Accuracy::Ratio { num: u32::MAX, den: 1 }, i64::MAX as u64, None);
    let err = estimator(vec![ratio]).estimate(&before, &before, &[key("notes", "a")]).unwrap_err();
    assert_eq!(err.code(), "Limit");
}

// ---------------------------------------------------------------- capacity stays local

fn report_body(rows: Vec<ExportRow>, drops: &cretula::guard::estimate::LevelDrops) -> Vec<u8> {
    let mut r = Report::new(
        Op::plain(OpKind::Work, Entry::Commit),
        h(1),
        "kim",
        "ticket-1",
        PolicyRoots::default(),
        h(2),
        h(3),
        h(4),
    );
    r.export = rows;
    r.trust = TrustSummary {
        loss_weight: drops.loss_weight,
        records_dropped: drops.records_dropped.clone(),
        ..TrustSummary::default()
    };
    guard::encode_report(&r).expect("report")
}

#[test]
fn the_physical_file_length_never_reaches_the_report() {
    let est = estimator(vec![
        table_export("a-pack", "notes", Accuracy::Exact, 10, Some(1000)),
        table_export("b-pack", "notes", Accuracy::Ratio { num: 1, den: 2 }, 0, None),
    ]);
    let before = snap(&[note("a", "alpha", 1)]);
    let after = snap(&[note("a", "alphabet", 3)]);
    let changed = [key("notes", "a")];
    let levels = [(3u8, 1u8)];
    let input = EstimateInput { before: &before, after: &after, changed: &changed, levels: &levels };
    let base = est.run(&input).expect("run");
    let base_body = report_body(base.exports.clone(), &base.drops);
    let limits = defaults::limits_row();
    let (mb, gb) = (1u64 << 20, GIB);
    let sizes = [0, 7, 100 * mb, 2 * gb - 1, 2 * gb, 4 * gb - 1, 4 * gb, 4 * gb + 17 * mb];
    let mut notes = Vec::new();
    for file in sizes {
        let (e, note) = est.run_local(&input, file, &limits).expect("local");
        assert_eq!(e, base, "file length {file}");
        assert_eq!(report_body(e.exports, &e.drops), base_body, "report bytes at file length {file}");
        assert_eq!(note.file_bytes, file);
        assert_eq!(note.warn, file >= 2 * gb, "warn at {file}");
        assert_eq!(note.full, file >= 4 * gb, "full at {file}");
        let space = SpaceLimits::default().report(file, 0);
        assert_eq!((note.warn, note.full), (space.warn, space.cause.is_some()));
        notes.push(note);
    }
    assert!(notes.windows(2).any(|w| w[0] != w[1]), "the local notes do differ with the file");
    let mut changed_rows = base.exports.clone();
    changed_rows[0].after += 1;
    assert_ne!(report_body(changed_rows, &base.drops), base_body, "the report does see its rows");
}

#[test]
fn report_hash_ignores_the_order_the_rows_arrive_in() {
    let drops = level_drops(&[]).expect("drops");
    let a = row("a-pack", 1, 2, ExportKind::Exact);
    let b = row("b-pack", 3, 4, ExportKind::Estimate);
    let fwd = report_body(vec![a.clone(), b.clone()], &drops);
    let rev = report_body(vec![b, a], &drops);
    assert_eq!(guard::report_hash(&fwd), guard::report_hash(&rev));
}

// ---------------------------------------------------------------- level drops

#[test]
fn level_drops_count_only_falls() {
    let d = level_drops(&[(3, 1), (2, 2), (1, 4), (4, 0), (3, 1), (0, 0), (2, 1)]).expect("drops");
    assert_eq!(d.records_dropped, vec![(2, 1, 1), (3, 1, 2), (4, 0, 1)]);
    assert_eq!(d.loss_weight, 1 + 2 * 2 + 4);
    let none = level_drops(&[(2, 2), (0, 3), (1, 1)]).expect("drops");
    assert_eq!((none.records_dropped.len(), none.loss_weight), (0, 0), "equal or rising is not a drop");
    assert_eq!(level_drops(&[(1, 0)]).expect("drops").loss_weight, 1, "one level down is one");
}

#[test]
fn level_drops_do_not_depend_on_order() {
    let pairs: Vec<(u8, u8)> = (0u8..40).map(|i| (i % 5, (i * 3) % 5)).collect();
    let base = level_drops(&pairs).expect("drops");
    let mut rev = pairs.clone();
    rev.reverse();
    assert_eq!(level_drops(&rev).expect("drops"), base);
    let mut rot = pairs.clone();
    rot.rotate_left(13);
    assert_eq!(level_drops(&rot).expect("drops"), base);
    assert!(base.records_dropped.windows(2).all(|w| (w[0].0, w[0].1) < (w[1].0, w[1].1)));
    assert!(base.records_dropped.iter().all(|(from, to, n)| from > to && *n > 0));
    let counted: i64 = base.records_dropped.iter().map(|(f, t, n)| (f - t) * n).sum();
    assert_eq!(counted, base.loss_weight);
}

// ---------------------------------------------------------------- the same numbers as detect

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

#[test]
fn level_drops_agree_with_the_engine_detector() {
    let controls = snap(&defaults::initial_guard_records(&mut fresh(0x40)).expect("records"));
    let base = snap(&[
        note("a", "alpha", 1),
        note("b", "bee", 2),
        note("c", "sea", 3),
        note("d", "dee", 4),
    ]);
    let head = header();
    let sid = cretula::systables::parse_hex(&head.id).expect("hex");
    let ops = vec![
        WriteOp::Insert(key(&head.table, &head.id), Version::Full(head)),
        WriteOp::Replace(key("notes", "a"), Version::Full(note("a", "alpha!", 5))),
        WriteOp::Replace(key("notes", "b"), Version::Full(note("b", "bee!", 6))),
        WriteOp::Delete(key("notes", "d")),
    ];
    let step = guard::materialize(&base, &ops, Committer::Local(sid)).expect("materialize");
    let cfg = GuardConfig::from_effective(&controls).expect("config");
    let groups = step.groups(&base, &cfg.groups).expect("groups");
    let mut levels = guard::Levels::new();
    levels.insert(key("notes", "a"), (3, 1));
    levels.insert(key("notes", "b"), (2, 2));
    levels.insert(key("notes", "c"), (4, 0));
    levels.insert(key("notes", "d"), (4, 0));
    let input = DetectInput {
        base: &base,
        step: &step,
        groups: &groups,
        config: &cfg,
        controls: &controls,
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
    let det = guard::detect(&input).expect("detect");
    let mine = level_drops(&[(3, 1), (2, 2), (4, 0)]).expect("drops");
    assert_eq!(det.trust.records_dropped, mine.records_dropped);
    assert_eq!(det.trust.loss_weight, mine.loss_weight);
    assert_eq!(mine.records_dropped, vec![(3, 1, 1), (4, 0, 1)]);
    assert_eq!(mine.loss_weight, 6);
}

// ---------------------------------------------------------------- pending guard rows

fn guard_record(row: &GuardRow, nonce: &mut impl FnMut() -> cretula::Result<Nonce>) -> Record {
    let fields = row.fields().expect("fields").into_iter().map(|(name, value)| Field {
        name,
        nonce: nonce().expect("nonce"),
        value,
    });
    Record {
        table: guard::GUARD_TABLE.to_owned(),
        id: row.id().to_owned(),
        fields: fields.collect(),
    }
}

fn floor_rule() -> Rule {
    defaults::kw_lang_floor_rule().expect("floor")
}

fn with_floor(required: Vec<Vec<Value>>, strength: Strength) -> Rule {
    let rule = floor_rule();
    let RuleKind::MinCount { dims, min, .. } = rule.kind else {
        panic!("kw-lang-floor is min_count");
    };
    Rule {
        strength,
        kind: RuleKind::MinCount { dims, min, required },
        ..rule
    }
}

fn as_guard(row: GuardRow) -> ControlRow {
    ControlRow::Guard(row)
}

#[test]
fn n102_groups_protected_and_floor_match() {
    assert_eq!(
        defaults::groups_row(),
        GuardRow::Groups(vec![
            ("dial_rule".to_owned(), vec!["kind".to_owned()]),
            ("scam_kw".to_owned(), vec!["typology".to_owned()]),
        ])
    );
    let GuardRow::Groups(groups) = defaults::groups_row() else {
        panic!("groups");
    };
    assert!(groups.iter().all(|(_, fields)| !fields.iter().any(|field| field == "lang_code")));
    assert_eq!(
        defaults::protected_row(),
        GuardRow::Protected(vec![
            ("dial_rule".to_owned(), "kind".to_owned()),
            ("dial_rule".to_owned(), "sim".to_owned()),
            ("scam_kw".to_owned(), "lang".to_owned()),
            ("scam_kw".to_owned(), "mode".to_owned()),
            ("scam_kw".to_owned(), "text".to_owned()),
            ("scam_kw".to_owned(), "typology".to_owned()),
        ])
    );

    let rule = floor_rule();
    assert_eq!(rule.id, KW_LANG_FLOOR_ID);
    assert_eq!(rule.table, "scam_kw");
    assert_eq!(rule.strength, Strength::Hard);
    let RuleKind::MinCount { dims, min, required } = &rule.kind else {
        panic!("min_count");
    };
    assert_eq!(dims.as_slice(), ["lang"]);
    assert_eq!(*min, 1);
    assert_eq!(required.len(), KW_LANG_CODES.len() + 1);
    assert_eq!(required[0], vec![Value::Null]);
    let encoded: Vec<Vec<u8>> =
        required.iter().map(|group| ce::encode(&Value::List(group.clone())).expect("ce")).collect();
    assert!(encoded.windows(2).all(|pair| pair[0] < pair[1]));
    let codes: Vec<&str> = required
        .iter()
        .filter_map(|group| match group.as_slice() {
            [Value::Str(code)] => Some(code.as_str()),
            [Value::Null] => None,
            _ => panic!("group is not one code"),
        })
        .collect();
    let mut sorted = KW_LANG_CODES.to_vec();
    sorted.sort_by_key(|code| ce::encode(&Value::List(vec![s(code)])).expect("ce"));
    assert_eq!(codes, sorted);
    assert!(!codes.contains(&"zh-TW") && !codes.contains(&"zh-CN"));
    for code in KW_LANG_CODES {
        let value = s(code);
        assert!(dim_code_ok(&value), "{code}");
        assert_eq!(dim_project(Some(&value)), value);
    }
    for code in KW_NULL_LANGS {
        let value = s(code);
        assert!(!dim_code_ok(&value), "{code}");
        assert_eq!(dim_project(Some(&value)), Value::Null);
    }

    let mut nonce = fresh(0x15);
    for row in defaults::n102_pending_rows().expect("rows") {
        let rec = guard_record(&row, &mut nonce);
        assert_eq!(guard::decode_control(&rec).expect("decode"), as_guard(row));
    }
}

#[test]
fn n102_pending_payload_is_not_the_initial_guard() {
    let initial_rows = defaults::initial_guard_rows();
    let initial: Vec<&str> = initial_rows.iter().map(GuardRow::id).collect();
    assert_eq!(initial, ["detectors", "limits", "recycle", "retention"]);
    let pending = defaults::n102_pending_rows().expect("rows");
    let ids: Vec<&str> = pending.iter().map(GuardRow::id).collect();
    assert_eq!(
        ids,
        ["detectors", "groups", "inv-kw-lang-floor", "limits", "protected", "recycle", "retention"]
    );
    assert!(!ids.contains(&"lexicon"));

    let initial_cfg = GuardConfig::from_effective(&snap(&defaults::initial_guard_records(&mut fresh(0x40)).expect("records")))
        .expect("config");
    assert_eq!(initial_cfg, GuardConfig::default());
    assert!(initial_cfg.groups.is_empty() && initial_cfg.protected.is_empty() && initial_cfg.rules.is_empty());

    let pending_recs: Vec<Record> = {
        let mut nonce = fresh(0x21);
        pending.iter().map(|row| guard_record(row, &mut nonce)).collect()
    };
    let cfg = GuardConfig::from_effective(&snap(&pending_recs)).expect("config");
    assert_ne!(cfg, GuardConfig::default());
    assert_eq!(cfg.groups.get("dial_rule").map(Vec::as_slice), Some(["kind".to_owned()].as_slice()));
    assert_eq!(cfg.groups.get("scam_kw").map(Vec::as_slice), Some(["typology".to_owned()].as_slice()));
    assert_eq!(cfg.protected.len(), 6);
    assert!(cfg.rules.contains_key(KW_LANG_FLOOR_ID));
}

#[test]
fn n102_loosening_is_what_a10_rejects() {
    let old_groups = as_guard(defaults::groups_row());
    let mut swapped = defaults::groups_row();
    let GuardRow::Groups(pairs) = &mut swapped else {
        panic!("groups");
    };
    pairs[0].1 = vec!["lang_code".to_owned()];
    assert_eq!(guard::compare_control(Some(&old_groups), Some(&as_guard(swapped))), Direction::Loosened);

    let rule = floor_rule();
    let required = match &rule.kind {
        RuleKind::MinCount { required, .. } => required.clone(),
        _ => panic!("min_count"),
    };
    let old = as_guard(GuardRow::invariant(rule));
    let mut shorter = required.clone();
    let dropped = shorter.pop().expect("group");
    assert!(matches!(dropped.as_slice(), [Value::Str(code)] if code.len() == 3));
    assert_eq!(
        guard::compare_control(Some(&old), Some(&as_guard(GuardRow::invariant(with_floor(shorter, Strength::Hard))))),
        Direction::Loosened
    );
    let mut added = required.clone();
    added.push(vec![s("zz")]);
    assert_eq!(
        guard::compare_control(Some(&old), Some(&as_guard(GuardRow::invariant(with_floor(added, Strength::Hard))))),
        Direction::Tightened
    );
    assert_eq!(
        guard::compare_control(
            Some(&old),
            Some(&as_guard(GuardRow::invariant(with_floor(required.clone(), Strength::Soft))))
        ),
        Direction::Loosened
    );
}

fn lang_counts(root: &Snapshot) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for (table, id) in root.keys() {
        assert_eq!(table, "scam_kw");
        let lang = id.split('/').nth(1).expect("s/<lang>/<n>");
        *counts.entry(lang.to_owned()).or_insert(0) += 1;
    }
    counts
}

/// The gate, the local write, and the load proof read the
/// one `invariant::SCAN_LIMIT`; none of them writes the number itself.
#[test]
fn the_scan_limit_has_one_source() {
    const INVARIANT: &str = include_str!("../src/guard/invariant.rs");
    const ESTIMATE: &str = include_str!("../src/guard/estimate.rs");
    const GATE: &str = include_str!("../src/guard/gate.rs");
    const LOCAL_WRITE: &str = include_str!("../src/guard/local_write.rs");
    assert_eq!(INVARIANT.matches("pub(crate) const SCAN_LIMIT: usize = 16_384;").count(), 1);
    assert_eq!(KW_LANG_FLOOR_SCAN_LIMIT, 16_384);
    assert!(ESTIMATE.contains("pub const KW_LANG_FLOOR_SCAN_LIMIT: usize = super::invariant::SCAN_LIMIT;"));
    for (name, src) in [("gate.rs", GATE), ("local_write.rs", LOCAL_WRITE)] {
        assert_eq!(src.matches("scan_limit: super::invariant::SCAN_LIMIT").count(), 1, "{name} reads the shared limit");
    }
    for (name, src) in [("estimate.rs", ESTIMATE), ("gate.rs", GATE), ("local_write.rs", LOCAL_WRITE)] {
        assert!(!src.contains("16_384") && !src.contains("16384"), "{name} writes the scan limit itself");
        let literal = src.match_indices("scan_limit: ").any(|(at, m)| {
            src[at + m.len()..].starts_with(|c: char| c.is_ascii_digit())
        });
        assert!(!literal, "{name} sets a scan_limit literal");
    }
}

#[test]
fn kw_lang_floor_at_the_real_scan_limit_does_not_block_the_corpus() {
    let once = measure_kw_lang_floor(KW_LANG_FLOOR_SCAN_LIMIT).expect("measure");
    let twice = measure_kw_lang_floor(KW_LANG_FLOOR_SCAN_LIMIT).expect("measure");
    assert_eq!(once, twice);
    assert_eq!(once.words, 3_304);
    assert_eq!(once.languages, 80);
    assert_eq!(once.required_groups, 79);
    assert_eq!(once.scan_limit, 16_384);
    assert_eq!(once.activation, InvariantStatus::Ok);
    assert_eq!(once.daily_edit, InvariantStatus::Ok);
    assert!(!once.would_block_all);

    let edge = measure_kw_lang_floor(3_304).expect("edge");
    assert_eq!((edge.activation, edge.daily_edit, edge.would_block_all), (InvariantStatus::Ok, InvariantStatus::Ok, false));
    let short = measure_kw_lang_floor(3_303).expect("short");
    assert_eq!(
        (short.activation, short.daily_edit, short.would_block_all),
        (InvariantStatus::Unverified, InvariantStatus::Unverified, true)
    );

    let root = synth_keyword_root().expect("root");
    assert_eq!(judge_kw_lang_floor(&root).expect("full").status, InvariantStatus::Ok);
    let counts = lang_counts(&root);
    assert_eq!(counts.len(), 80);
    assert_eq!(counts[KW_LANG_CODES[23]], 42);
    assert_eq!(counts[KW_LANG_CODES[24]], 41);
    assert_eq!(counts[KW_NULL_LANGS[0]], 41);
    assert_eq!(counts[KW_NULL_LANGS[1]], 41);
    let sample = root.get(&key("scam_kw", "s/en/0000")).expect("en").readable().expect("readable");
    assert_eq!(sample.field("mode"), Some(&s("word")));
    assert_eq!(sample.field("typology"), Some(&s("toll_fraud")));
    assert_eq!(sample.field("text"), Some(&s("t0000")));
    assert!(sample.fields.iter().all(|field| field.nonce == [0x15; 16]));

    let activating = judge_kw_lang_floor_step(&root, &Overlay::new(), 3_303, true).expect("activation");
    assert_eq!(activating.causes, vec![UnverifiedCause::ResourceLimit]);
    let edited = root.iter().next().expect("row");
    let mut edited_rec = edited.1.readable().expect("readable").clone();
    for field in &mut edited_rec.fields {
        if field.name == "text" {
            field.value = s("t-edited");
        }
    }
    let mut overlay = Overlay::new();
    overlay.insert(edited.0.clone(), Some(Version::Full(edited_rec)));
    let daily = judge_kw_lang_floor_step(&root, &overlay, 3_303, false).expect("daily");
    assert_eq!(daily.status, InvariantStatus::Unverified);
    assert_eq!(daily.causes, vec![UnverifiedCause::NoIndex]);
}

fn without_langs(root: &Snapshot, langs: &[&str]) -> (Snapshot, Overlay) {
    let prefixes: Vec<String> = langs.iter().map(|lang| format!("s/{lang}/")).collect();
    let keys: Vec<Key> = root
        .keys()
        .filter(|(_, id)| prefixes.iter().any(|prefix| id.starts_with(prefix)))
        .cloned()
        .collect();
    let mut snap = root.clone();
    let mut overlay = Overlay::new();
    for key in keys {
        snap.remove(&key);
        overlay.insert(key, None);
    }
    (snap, overlay)
}

#[test]
fn kw_lang_floor_catches_a_missing_required_group() {
    let root = synth_keyword_root().expect("root");
    let (missing_fi, deleted) = without_langs(&root, &["fi"]);
    assert_eq!(judge_kw_lang_floor(&missing_fi).expect("full").status, InvariantStatus::Violated);
    let stepped = judge_kw_lang_floor_step(&root, &deleted, KW_LANG_FLOOR_SCAN_LIMIT, false).expect("step");
    assert_eq!(stepped.status, InvariantStatus::Violated);
    assert!(stepped.causes.is_empty());

    let (both_null, _) = without_langs(&root, &KW_NULL_LANGS);
    assert_eq!(judge_kw_lang_floor(&both_null).expect("full").status, InvariantStatus::Violated);
    let (one_null, _) = without_langs(&root, &["zh-TW"]);
    assert_eq!(judge_kw_lang_floor(&one_null).expect("full").status, InvariantStatus::Ok);
}

fn canonical_guard() -> String {
    let mut nonce = fresh(0x15);
    let records = defaults::n102_pending_rows()
        .expect("rows")
        .iter()
        .map(|row| {
            let rec = guard_record(row, &mut nonce);
            cretula::vtx::Record::Live { id: rec.id, fields: rec.fields }
        })
        .collect();
    cretula::vtx::write(&cretula::vtx::Dump {
        table: guard::GUARD_TABLE.to_owned(),
        scope: "_".to_owned(),
        records,
    })
    .expect("guard vtx")
}

fn canonical_policy() -> String {
    let policy = defaults::grading_policy(&CHECKER, &SIM).expect("policy");
    let rec = rec(guard::POLICY_TABLE, defaults::POLICY_ROW_ID, &[("policy", Value::Bytes(policy.encode()))], 0x15);
    cretula::vtx::write(&cretula::vtx::Dump {
        table: guard::POLICY_TABLE.to_owned(),
        scope: "_".to_owned(),
        records: vec![cretula::vtx::Record::Live { id: rec.id, fields: rec.fields }],
    })
    .expect("policy vtx")
}

#[test]
fn n102_fixtures_are_the_canonical_pending_rows() {
    let guard = canonical_guard();
    let policy = canonical_policy();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/d2_15");
    let guard_file = std::fs::read_to_string(root.join("guard.vtx")).expect("guard.vtx");
    let policy_file = std::fs::read_to_string(root.join("policy.vtx")).expect("policy.vtx");
    assert_eq!(guard_file, guard);
    assert_eq!(policy_file, policy);

    let parsed = cretula::vtx::parse(&guard).expect("parse guard");
    assert_eq!((parsed.table.as_str(), parsed.scope.as_str()), ("_guard", "_"));
    assert_eq!(cretula::vtx::write(&parsed).expect("rewrite"), guard);
    assert!(!guard.contains("lang_code"));
    assert!(parsed.records.iter().all(|record| record.id() != "lexicon"));
    let pending = defaults::n102_pending_rows().expect("rows");
    assert_eq!(parsed.records.len(), pending.len());
    for (record, row) in parsed.records.iter().zip(&pending) {
        let live = record.to_record("_guard").expect("live");
        assert_eq!(guard::decode_control(&live).expect("decode"), as_guard(row.clone()));
    }

    let parsed_policy = cretula::vtx::parse(&policy).expect("parse policy");
    assert_eq!((parsed_policy.table.as_str(), parsed_policy.scope.as_str()), ("_policy", "_"));
    assert_eq!(cretula::vtx::write(&parsed_policy).expect("rewrite"), policy);
    let live = parsed_policy.records[0].to_record("_policy").expect("live");
    assert_eq!(live.id, defaults::POLICY_ROW_ID);
    let Value::Bytes(bytes) = live.field("policy").expect("policy") else {
        panic!("policy bytes");
    };
    let decoded = cretula::rules::Policy::decode(bytes).expect("policy");
    assert_eq!(decoded.spec_hash().to_hex(), "01e531f0f902cfa0bf74a924b04b960c52aad04cd681d77a660c190e979fa3a2");
}
