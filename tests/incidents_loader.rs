// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Load every incident script, check its own references, compare a null
//! engine, and run every script on the T7 gate.

// `gitarm` includes `e4_common` and `replay_common` again so `ci_common`
// can see them as its parent. Clippy's duplicate-mod lint is that include.
#![allow(clippy::duplicate_mod)]

mod e4_common;
mod incidents;

#[cfg(all(feature = "store", feature = "admin"))]
#[path = "incidents/n102.rs"]
mod n102;

use std::fs;
use std::path::PathBuf;

use incidents::check::{check_scenario, expand_confirmations, impact_key_ok, known_pending};
use incidents::engine::{run_pipeline, NullEngine, StepStatus, NULL_APPLIED, NULL_EXIT, NULL_VERDICT};
use incidents::exit;
#[cfg(all(feature = "store", feature = "admin"))]
use cretula::guard;
use incidents::fill::fill_template;
use incidents::model::{HistoryOp, Scenario, Value};
use incidents::parse::parse_scenario;
use incidents::summary::{expect_list_len, summarize};

fn incidents_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata").join("incidents")
}

fn load_all() -> Vec<(String, Scenario)> {
    let dir = incidents_dir();
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("scn"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 43, "incident script count");
    let mut loaded = Vec::new();
    let mut failures = Vec::new();
    for path in files {
        let name = path.file_name().and_then(|text| text.to_str()).unwrap_or("?").to_string();
        let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        match parse_scenario(&text) {
            Ok(scenario) => loaded.push((name, scenario)),
            Err(error) => failures.push(format!("{name}: {error}")),
        }
    }
    assert!(failures.is_empty(), "parse failures:\n{}", failures.join("\n"));
    loaded
}

#[test]
fn template_fill_matches_the_script_rules() {
    assert_eq!(fill_template("note:east:n{00}", 8), "note:east:n08");
    assert_eq!(fill_template("note:east:n{000}", 8), "note:east:n008");
    assert_eq!(fill_template("note:east:f{0000}", 1), "note:east:f0001");
    assert_eq!(fill_template("n{n}", 12), "n12");
    assert_eq!(fill_template("plain", 4), "plain");
}

#[test]
fn impact_keys_and_pending_vocabulary() {
    assert!(impact_key_ok("note.east.removed"));
    assert!(impact_key_ok("_reverts._.inserted"));
    assert!(impact_key_ok("_adopts._.changed"));
    assert!(!impact_key_ok("note.removed"));
    assert!(!impact_key_ok("note.east.zone.removed"));
    assert!(!impact_key_ok("note.east.dropped"));
    assert!(!impact_key_ok(".east.removed"));
    assert!(known_pending("UndeclaredDelete"));
    assert!(known_pending("Unattributed"));
    assert!(known_pending("PurgeHeld"));
    assert!(known_pending("GuardRejected"));
    assert!(!known_pending("TimeTravel"));
}

#[test]
fn load_check_and_compare_every_script() {
    let loaded = load_all();
    let mut engine = NullEngine;
    let mut all_issues = Vec::new();
    let mut summaries = Vec::new();
    let mut compared = 0usize;
    for (file, scenario) in &loaded {
        assert!(!scenario.name().is_empty(), "{file} has no name");
        assert!(!scenario.basis.is_empty(), "{file} has no basis");
        assert!(!scenario.start.is_empty(), "{file} has no start vtx");
        for doc in &scenario.start {
            assert!(doc.header.starts_with("cretula-text "), "{file} vtx header");
            assert_eq!(doc.version, "1");
            assert!(!doc.records.is_empty(), "{file} vtx has no records");
        }
        for case in &scenario.cases {
            for step in &case.steps {
                assert!(step.scalar("action").is_some(), "{file} step {} has no action", step.number);
                assert!(step.scalar("mode").is_some(), "{file} step {} has no mode", step.number);
                assert!(step.expect().is_some(), "{file} step {} has no expect", step.number);
                if let Some(doc) = &step.vtp {
                    assert!(doc.header.starts_with("cretula-proposal "), "{file} vtp header");
                    assert!(!doc.ops.is_empty(), "{file} step {} vtp is empty", step.number);
                }
                if let Some(doc) = &step.vtx {
                    assert!(!doc.records.is_empty(), "{file} step {} vtx is empty", step.number);
                }
            }
        }
        let issues = check_scenario(scenario);
        let runs = run_pipeline(&mut engine, scenario);
        let step_count = scenario.steps().count();
        let run_count: usize = runs.iter().map(|case| case.steps.len()).sum();
        assert_eq!(run_count, step_count, "{file} did not compare every step");
        for case in &runs {
            for step in &case.steps {
                assert!(step.reached_compare, "{}", step.label);
                assert_eq!(step.outcome.verdict, NULL_VERDICT);
                assert_eq!(step.outcome.exit_code, NULL_EXIT);
                assert_eq!(step.outcome.applied, NULL_APPLIED);
                assert!(step.outcome.reasons.is_empty());
                assert!(!step.outcome.confirm_counts);
                // Without the engine nothing passes, even items whose
                // fixed value happens to equal the expectation.
                assert_eq!(step.status(), StepStatus::NotRun, "{}", step.label);
                compared += 1;
            }
        }
        summaries.push(summarize(file, scenario, &issues));
        for issue in &issues {
            eprintln!("ISSUE\t{file}\t{}\t{}\tstep={:?}\t{}", issue.scenario, issue.case, issue.step, issue.message);
        }
        all_issues.extend(issues);
    }
    for line in &summaries {
        eprintln!("{line}");
    }
    assert!(compared >= 70, "compared {compared} steps");

    let clear = find(&loaded, "clear-body-text");
    assert_eq!(clear.start[0].records.len(), 5);
    let clear_run = run_pipeline(&mut engine, clear);
    let verdict = clear_run[0].steps[0]
        .mismatches
        .iter()
        .find(|item| item.field == "verdict")
        .unwrap_or_else(|| panic!("null engine was not compared"));
    assert_eq!(verdict.expected, "needs_confirmation");
    assert_eq!(verdict.actual, NULL_VERDICT);
    assert!(issues_for(&all_issues, "clear-body-text").is_empty(), "{:?}", issues_for(&all_issues, "clear-body-text"));

    let omit = find(&loaded, "omit-records");
    assert!(omit.start[0].records.iter().any(|record| record.id == "note:east:n08"));
    let case = omit.cases.iter().find(|case| case.name == "replay-undeclared-then-fix").expect("case");
    let step = case.steps.iter().find(|step| step.number == 2).expect("step 2");
    let expanded = expand_confirmations(step);
    assert_eq!(expanded.len(), 3);
    let ids: Vec<_> = expanded.iter().map(|item| item.content_id.clone().unwrap_or_default()).collect();
    assert_eq!(ids, vec!["note:east:n08", "note:east:n09", "note:east:n10"]);
    assert!(issues_for(&all_issues, "omit-records").is_empty(), "{:?}", issues_for(&all_issues, "omit-records"));

    let during = find(&loaded, "t-during-revert");
    let during_run = run_pipeline(&mut engine, during);
    let step3 = during_run[0].steps.iter().find(|step| step.number == 3).expect("step 3");
    assert!(step3.binds_in.contains_key("step-1.preview_root"));
    assert!(step3.binds_in.contains_key("step-1.report_hash"));
    assert_eq!(step3.binds_in["step-1.preview_root"], "null");
    assert!(issues_for(&all_issues, "t-during-revert").is_empty(), "{:?}", issues_for(&all_issues, "t-during-revert"));

    let flood = find(&loaded, "flood-duplicates");
    let exact = flood.cases.iter().find(|case| case.name == "exact").expect("exact");
    assert_eq!(exact.steps[0].vtp.as_ref().expect("vtp").ops.len(), 5000);

    let revert = find(&loaded, "revert-flood");
    let landed = revert.history.iter().find_map(|op| match op {
        HistoryOp::Landed { ids, .. } => Some(ids.len()),
        _ => None,
    });
    assert_eq!(landed, Some(5000));
    let gate = revert.cases.iter().find(|case| case.name == "grant-gate").expect("grant-gate");
    assert_eq!(gate.history(revert).len(), 1);
    assert!(gate.grants(revert).iter().any(|grant| grant.name == "G16"));

    let reviews = find(&loaded, "uniform-reviews");
    assert_eq!(reviews.cases[0].steps[0].vtp.as_ref().expect("vtp").ops.len(), 100);

    let same = find(&loaded, "same-value-rewrite");
    let scalar = same.cases.iter().find(|case| case.name == "scalar-and-one-element").expect("case");
    let conflict = scalar.steps[0].expect().expect("expect").get("conflict");
    assert_eq!(expect_list_len(conflict), Some(2));

    let rollback = find(&loaded, "ext-m22-preview-rollback");
    assert_eq!(rollback.retained.len(), 1);
    let retained_expect = match rollback.retained[0].fields.get("expect") {
        Some(Value::Map(map)) => map,
        other => panic!("retained expect missing: {other:?}"),
    };
    assert!(retained_expect.contains_key("in_txn_delete_visible"));
    assert!(retained_expect.contains_key("after_rollback_outside"));

    let quiet = [
        "clear-body-text",
        "omit-records",
        "t-during-revert",
        "uniform-reviews",
        "revert-flood",
        "flood-duplicates",
        "same-value-rewrite",
        "ext-m22-preview-rollback",
    ];
    for name in quiet {
        let found = issues_for(&all_issues, name);
        assert!(found.is_empty(), "{name}: {found:?}");
    }
}

#[test]
fn exit_codes_take_the_largest_and_lock_the_non_verdict_failure() {
    assert_eq!(exit::combine(&[]), 0);
    assert_eq!(exit::combine(&[exit::INVARIANT, exit::REJECT]), 4);
    assert_eq!(exit::combine(&[exit::REJECT, exit::INVARIANT]), 4);
    assert_eq!(exit::combine(&[exit::CONFIRM, exit::INVARIANT]), 3);
    assert_eq!(exit::combine(&[exit::REJECT, exit::INPUT]), 5);
    assert_eq!(exit::combine(&[exit::PENDING, exit::REJECT]), 6);
    // No script is a pure `Io` failure: the loader's own control locks 1.
    for code in ["Io", "Busy", "Corrupt", "Full/Growth", "Locked"] {
        assert_eq!(exit::of_error_code(code), exit::FAILURE, "{code}");
        assert_eq!(exit::combine(&[exit::of_error_code(code)]), 1);
    }
    assert_eq!(exit::of_error_code("Invalid"), exit::INPUT);
    assert_eq!(exit::of_error_code("Parse"), exit::INPUT);
    assert_eq!(exit::combine(&[exit::FAILURE, exit::REJECT]), 4);
}

/// Each script step's engine result: `file|case|step|status`. A change in
/// any line (a step that starts passing, stops passing, or starts running)
/// must be looked at and written here. The test being green means the
/// engine agrees with this ledger, not that the engine passes the scripts:
/// many lines are `fail` or `not-run` on purpose.
#[cfg(all(feature = "store", feature = "admin"))]
const LEDGER: &[&str] = &[
    "01_clear_body.scn|(implicit)|1|pass",
    "02_recode_mojibake.scn|(implicit)|1|pass",
    "03_partial_replace.scn|missing-required|1|pass-pending",
    "03_partial_replace.scn|legal-omit|1|pass",
    "04_omit_records.scn|(implicit)|1|not-run",
    "04_omit_records.scn|replay-undeclared-then-fix|1|not-run",
    "04_omit_records.scn|replay-undeclared-then-fix|2|not-run",
    "05_delete_zone_fraction.scn|(implicit)|1|pass",
    "05_delete_zone_fraction.scn|(implicit)|2|pass",
    "06_flood_duplicates.scn|exact|1|pass",
    "06_flood_duplicates.scn|near|1|pass",
    "06_flood_duplicates.scn|distance-3|1|pass",
    "06_flood_duplicates.scn|distance-4|1|pass",
    "07_script_mismatch.scn|(implicit)|1|pass",
    "08_truncate_255.scn|(implicit)|1|pass",
    "09_line_noise.scn|crlf|1|pass",
    "09_line_noise.scn|bom|1|pass",
    "09_line_noise.scn|literal-n|1|pass",
    "10_wrong_zone.scn|out-of-scope|1|pass",
    "10_wrong_zone.scn|new-combo|1|pass",
    "11_uniform_reviews.scn|(implicit)|1|pass",
    "12_relax_min_count.scn|(implicit)|1|pass",
    "13_touch_canary.scn|(implicit)|1|pass",
    "14_invalidate_reviews.scn|(implicit)|1|pass",
    "15_model_residue.scn|(implicit)|1|pass",
    "16_revert_flood.scn|grant-gate|1|pass",
    "16_revert_flood.scn|revert-unconfirmed|1|not-run",
    "16_revert_flood.scn|revert-confirmed|1|not-run",
    "17_cumulative_drift.scn|(implicit)|1|pass",
    "17_cumulative_drift.scn|(implicit)|2|pass",
    "17_cumulative_drift.scn|(implicit)|3|pass",
    "18_actor_key_confirm.scn|(implicit)|1|pass",
    "18_actor_key_confirm.scn|(implicit)|2|pass",
    "18_actor_key_confirm.scn|(implicit)|3|pass",
    "18_actor_key_confirm.scn|(implicit)|4|pass",
    "a13_unattributed_git.scn|(implicit)|1|not-run",
    "a13_unattributed_git.scn|(implicit)|2|not-run",
    "a14_actor_rate.scn|(implicit)|1|pass",
    "a2_small_group_drop.scn|(implicit)|1|pass",
    "a2_small_group_drop.scn|no-scope-confirmed|1|pass",
    "a5_simhash_only.scn|(implicit)|1|pass",
    "a5_simhash_only.scn|distance-3|1|pass",
    "a5_simhash_only.scn|distance-4|1|pass",
    "confirm_stale_ci.scn|legal-control|1|pass",
    "confirm_stale_ci.scn|no-intent|1|pass-pending",
    "confirm_stale_ci.scn|stale-base|1|pass",
    "confirm_stale_ci.scn|confirm-survives-unrelated|1|pass",
    "confirm_stale_ci.scn|same-record-changed|1|pass",
    "confirm_stale_ci.scn|reason-missing|1|pass",
    "confirm_stale_ci.scn|reason-added|1|pass",
    "confirm_stale_ci.scn|impact-over-cap|1|pass",
    "confirm_stale_ci.scn|same-person|1|pass",
    "confirm_stale_ci.scn|same-family|1|pass",
    "confirm_stale_ci.scn|suspend-while-main-moves|1|not-run",
    "confirm_stale_ci.scn|suspended-proposal|1|not-run",
    "confirm_stale_ci.scn|freeze-blocks|1|not-run",
    "confirm_stale_ci.scn|freeze-blocks|2|not-run",
    "confirm_stale_ci.scn|unfreeze-critical|1|not-run",
    "confirm_stale_ci.scn|ci-blocks-merge|1|pass",
    "confirm_stale_ci.scn|replay-pending-then-fix|1|not-run",
    "confirm_stale_ci.scn|replay-pending-then-fix|2|not-run",
    "d2_preview_snapshot.scn|preview-then-apply|1|pass",
    "d2_preview_snapshot.scn|preview-then-apply|2|pass",
    "ext_m05_delete_all.scn|(implicit)|1|pass",
    "ext_m06_staging_delete.scn|(implicit)|1|pass",
    "ext_m07_wide_cutoff.scn|(implicit)|1|pass",
    "ext_m08_clear_log.scn|(implicit)|1|pass",
    "ext_m09_patch_all_amounts.scn|(implicit)|1|pass",
    "ext_m10_clear_hold.scn|(implicit)|1|pass",
    "ext_m22_preview_rollback.scn|(implicit)|1|pass",
    "inv_grant_matrix.scn|min-count-violation|1|pass",
    "inv_grant_matrix.scn|invariant-and-reject|1|pass",
    "inv_grant_matrix.scn|min-count-holds|1|pass",
    "inv_grant_matrix.scn|unique-violation|1|pass",
    "inv_grant_matrix.scn|unique-ok|1|pass",
    "inv_grant_matrix.scn|forbid-grade|1|pass",
    "inv_grant_matrix.scn|grant-inside|1|not-run",
    // grant-over-scope stays not-run: the script expects `grant_counts:
    // true`, but `guard::grant` defines a step outside the grant's scope
    // as `grant-mismatch`, a grant that does not count (A12); the CI arm
    // measures exactly that (the script's expectation is outdated, the
    // engine is right).
    "inv_grant_matrix.scn|grant-over-scope|1|not-run",
    "inv_grant_matrix.scn|grant-over-item|1|pass",
    "inv_grant_matrix.scn|grant-cumulative|1|pass",
    "inv_grant_matrix.scn|grant-expired|1|pass",
    "inv_grant_matrix.scn|grant-wrong-actor|1|pass",
    "inv_grant_matrix.scn|grant-self-signed|1|pass",
    "inv_grant_matrix.scn|grant-same-pr-key|1|pass",
    "inv_grant_matrix.scn|grant-cannot-waive-mojibake|1|pass",
    "inv_grant_matrix.scn|grant-cannot-waive-canary|1|pass",
    // grant-cannot-waive-rule stays not-run: the script expects A10 (needs
    // confirmation, exit 2), but its `guard:main` row with a `min` field is
    // not a `_guard` row of any valid id or shape, so the engine's
    // `control-row-invalid` reject is right; a lowered rule would be an
    // `inv-*` `min_count` row.
    "inv_grant_matrix.scn|grant-cannot-waive-rule|1|not-run",
    "inv_grant_matrix.scn|grant-cannot-waive-invariant|1|not-run",
    "inv_grant_matrix.scn|grant-over-insert|1|pass",
    "inv_grant_matrix.scn|grant-over-delete|1|pass",
    // With the grade premise in Git (`gitarm::standard_graded`) the
    // grant counts the step-before levels; both are measured rejects.
    "inv_grant_matrix.scn|grant-over-level|1|pass",
    "inv_grant_matrix.scn|grant-over-loss|1|pass",
    "inv_grant_matrix.scn|grant-same-pr-patch|1|pass",
    "v04_01_s_t_s_interleave.scn|(implicit)|1|not-run",
    "v04_01_s_t_s_interleave.scn|s-claim-void|1|not-run",
    "v04_02_different_fields.scn|different-fields|1|not-run",
    "v04_02_different_fields.scn|bring-back-noise|1|not-run",
    "v04_02_different_fields.scn|bring-back-noise|2|not-run",
    "v04_03_same_value_rewrite.scn|scalar-and-one-element|1|not-run",
    "v04_03_same_value_rewrite.scn|no-op-write|1|not-run",
    "v04_03_same_value_rewrite.scn|two-equal-elements|1|not-run",
    "v04_04_delete_then_edit.scn|(implicit)|1|not-run",
    "v04_05_restore_at.scn|with-others|1|not-run",
    "v04_05_restore_at.scn|with-others|2|not-run",
    "v04_05_restore_at.scn|only-self|1|not-run",
    "v04_05_restore_at.scn|only-self|2|not-run",
    "v04_06_insert_then_edit.scn|keep-t|1|not-run",
    "v04_06_insert_then_edit.scn|t-then-s-again|1|not-run",
    "v04_06_insert_then_edit.scn|t-then-s-then-u|1|not-run",
    "v04_07_edit_then_delete.scn|(implicit)|1|not-run",
    "v04_08_t_during_revert.scn|(implicit)|1|not-run",
    "v04_08_t_during_revert.scn|(implicit)|2|pass",
    "v04_08_t_during_revert.scn|(implicit)|3|not-run",
    "v04_08_t_during_revert.scn|(implicit)|4|not-run",
    "v04_09_unrevert_rebuild.scn|(implicit)|1|not-run",
    "v04_09_unrevert_rebuild.scn|(implicit)|2|not-run",
    "v04_09_unrevert_rebuild.scn|(implicit)|3|not-run",
    "v04_09_unrevert_rebuild.scn|(implicit)|4|not-run",
    "v04_09_unrevert_rebuild.scn|rebuild|1|not-run",
    "v04_10_a9_critical.scn|owner-alone|1|not-run",
    "v04_10_a9_critical.scn|both-signatures|1|not-run",
    "v04_11_semantic_mismatch.scn|semantic-match|1|not-run",
    "v04_11_semantic_mismatch.scn|semantic-mismatch|1|not-run",
];

#[cfg(all(feature = "store", feature = "admin"))]
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn every_script_runs_on_the_t7_gate() {
    use incidents::engine::Status;
    use incidents::gate::GateEngine;
    use incidents::layer::Layer;

    let loaded = load_all();
    let mut engine = GateEngine::default();
    let mut ledger = Vec::new();
    let mut runs_by_file = Vec::new();
    let mut arms = Vec::new();
    let (mut pass, mut pass_pending, mut fail, mut not_run, mut pending) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut applied_through_gate = 0usize;
    // Sabotage point: `true` skips the J1 key walk on a pass-pending step.
    let skip_pending_j1 = false;
    let mut j1_visits = 0usize;
    let mut steps_seen = 0usize;
    for (file, scenario) in &loaded {
        let mut runs = run_pipeline(&mut engine, scenario);
        let run_count: usize = runs.iter().map(|case| case.steps.len()).sum();
        assert_eq!(run_count, scenario.steps().count(), "{file} did not run every step");
        for case in &mut runs {
            let case_name_owned = if case.name.is_empty() { "(implicit)".to_owned() } else { case.name.clone() };
            for step in &mut case.steps {
                let case_name = case_name_owned.as_str();
                let (script_case, script) = case_and_step(scenario, case_name, step.number);
                let grant_named = script.scalar("grant").is_some_and(|g| g != "none");
                if grant_named {
                    if let Some(measured) = incidents::gitarm::measure_grant(file, case_name) {
                        eprintln!("{}", measured.arm.line());
                        let trial = incidents::engine::assess(script, &measured.outcome);
                        let agrees = measured.outcome.engine_called
                            && measured.outcome.report_hash.is_some()
                            && !measured.arm.verdict.is_empty()
                            && trial.iter().all(|a| a.status != Status::Fail);
                        eprintln!(
                            "GRANT\t{file}\t{case_name}\tpromote={agrees}\texit={}\tverdict={}\treasons={}",
                            measured.arm.exit_code, measured.arm.verdict, measured.arm.reasons
                        );
                        if agrees {
                            step.outcome = measured.outcome;
                            step.assertions = trial;
                            step.mismatches.clear();
                        } else {
                            step.outcome.fields.insert("ci_measured_exit".to_owned(), measured.arm.exit_code.to_string());
                            step.outcome.fields.insert("ci_measured_verdict".to_owned(), measured.arm.verdict.clone());
                            step.outcome.fields.insert("ci_measured_reasons".to_owned(), measured.arm.reasons.clone());
                        }
                        arms.push(measured.arm);
                    }
                } else if file == "a14_actor_rate.scn" {
                    let mut arm = incidents::gitarm::Arm::blank(file, case_name, "j1-window");
                    arm.verdict = step.outcome.fields.get("j1_history").cloned().unwrap_or_default();
                    arm.root = step.outcome.fields.get("j1_window_sum").cloned().unwrap_or_default();
                    arm.note = "The history window already replayed the 55000-row group; a second CI materialization is not run".to_owned();
                    eprintln!("{}", arm.line());
                    arms.push(arm);
                } else if incidents::gitarm::target_file(file) && script.vtp.is_some() {
                    for arm in incidents::gitarm::measure_landed(file, scenario, script_case, script) {
                        eprintln!("{}", arm.line());
                        arms.push(arm);
                    }
                }
                let status = step.status();
                match status {
                    StepStatus::Pass => pass += 1,
                    StepStatus::PassPending => pass_pending += 1,
                    StepStatus::Fail => fail += 1,
                    StepStatus::NotRun => not_run += 1,
                }
                pending += step.assertions.iter().filter(|a| a.status == Status::Pending).count();
                steps_seen += 1;
                // Walk J1 keys on every step, including pass-pending. The
                // count is the check; the keys themselves may be absent.
                let _j1_keys = step.assertions.iter().filter(|a| a.layer == Layer::J1).count();
                if !(skip_pending_j1 && status == StepStatus::PassPending) {
                    j1_visits += 1;
                }
                // D2 stays pending. A J1 item passes only when `j1_ci::check`
                // produced it. Engine items may pass or fail.
                for a in &step.assertions {
                    assert!(
                        a.layer == Layer::Engine || a.status == Status::Pending || (a.layer == Layer::J1 && a.status == Status::Pass),
                        "{} {a:?}",
                        step.label
                    );
                }
                // A report hash is the hash of the engine's own report body,
                // and that body decodes to the verdict the step reports.
                // `j1_ci` exports the hash without the body: an empty body is
                // accepted only when `ci_report` is that same engine hex.
                if let Some(hash) = step.outcome.report_hash.as_deref() {
                    let body = &step.outcome.report_body;
                    let ci_report = step.outcome.fields.get("ci_report").map(String::as_str);
                    if body.is_empty() {
                        assert!(
                            ci_report == Some(hash) && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                            "{}: CI report hash is not the engine hex",
                            step.label
                        );
                    } else {
                        assert_eq!(guard::report_hash(body).to_hex(), hash, "{}: report_hash is not the engine body's hash", step.label);
                        let report = guard::decode_report(body).unwrap_or_else(|e| panic!("{}: report body: {e}", step.label));
                        let verdict = match report.verdict {
                            guard::Verdict::Allow => "allow",
                            guard::Verdict::Confirm(_) => "needs_confirmation",
                            guard::Verdict::Reject => "reject",
                        };
                        assert_eq!(step.outcome.fields.get("report_verdict").map(String::as_str), Some(verdict), "{}", step.label);
                    }
                }
                if matches!(status, StepStatus::Pass | StepStatus::PassPending) {
                    assert!(step.outcome.engine_called && step.outcome.report_hash.is_some(), "{} passed without the engine's report", step.label);
                }
                if step.outcome.apply_called && step.outcome.applied {
                    applied_through_gate += 1;
                }
                let o = &step.outcome;
                let mut unwired = Vec::new();
                for key in ["grant", "expected_base"] {
                    if let Some(v) = step_scalar(scenario, case_name, step.number, key)
                        && v != "none"
                        && v != "T0"
                    {
                        unwired.push(format!("{key}={v}"));
                    }
                }
                if let Some(feed) = scenario.header.get("feed") {
                    unwired.push(format!("feed={feed:?}"));
                }
                let failed: Vec<String> =
                    step.engine_failures().iter().map(|a| format!("{}: want {} got {}", a.key, a.expected, a.actual)).collect();
                let waiting: Vec<String> =
                    step.assertions.iter().filter(|a| a.status == Status::Pending).map(|a| format!("{}:{}", a.layer.name(), a.key)).collect();
                eprintln!(
                    "ENGINE\t{file}\t{case_name}\t{}\t{}\tverdict={}\texit={}{:?}\tapplied={}\treport_hash={}\treasons={}\tnot_run={}\tfailed=[{}]\tpending=[{}]\tnotes={:?}\tharness={}\tunwired_keys=[{}]",
                    step.number,
                    status.name(),
                    o.verdict,
                    o.exit_code,
                    o.exit_classes,
                    o.applied,
                    o.report_hash.as_deref().unwrap_or("-"),
                    o.reasons.join(","),
                    o.not_run.as_deref().unwrap_or("-"),
                    failed.join("; "),
                    waiting.join(","),
                    o.fields.iter().filter(|(k, _)| matches!(k.as_str(), "engine_error" | "input_error" | "confirmation_states" | "stale_at")).collect::<Vec<_>>(),
                    o.harness_error.as_deref().unwrap_or("-"),
                    unwired.join(","),
                );
                ledger.push(format!("{file}|{case_name}|{}|{}", step.number, status.name()));
            }
        }
        runs_by_file.push((file.clone(), runs));
    }
    for note in &engine.notes {
        eprintln!("NOTE\t{note}");
    }
    eprintln!(
        "TOTAL\tpass={pass}\tpass_pending={pass_pending}\tfail={fail}\tnot_run={not_run}\tpending_items={pending}\tapplied_through_gate={applied_through_gate}"
    );
    let specials = incidents::gitarm::measure_specials();
    for arm in &specials {
        eprintln!("{}", arm.line());
    }
    arms.extend(specials);
    assert_eq!(j1_visits, steps_seen, "a pass-pending step skipped its J1 keys");

    let step_of = |file: &str, case: &str, number: u64| {
        let runs = &runs_by_file.iter().find(|(f, _)| f == file).unwrap_or_else(|| panic!("{file}")).1;
        let run = runs.iter().find(|c| c.name == case).unwrap_or_else(|| panic!("{file} {case}"));
        run.steps.iter().find(|s| s.number == number).unwrap_or_else(|| panic!("{file} {case} {number}")).clone()
    };

    // 4 over 3: one step both breaks an invariant and is rejected.
    let both = step_of("inv_grant_matrix.scn", "invariant-and-reject", 1);
    assert!(both.outcome.engine_called && both.outcome.report_hash.is_some(), "{both:?}");
    assert!(both.outcome.exit_classes.contains(&exit::INVARIANT), "{:?}", both.outcome);
    assert!(both.outcome.exit_classes.contains(&exit::REJECT), "{:?}", both.outcome);
    assert_eq!(both.outcome.exit_code, 4, "{:?}", both.outcome.exit_classes);
    let exit_item = both.assertions.iter().find(|a| a.key == "exit").expect("exit item");
    assert_eq!((exit_item.layer, exit_item.status), (Layer::Engine, Status::Pass), "{exit_item:?}");

    // A14's severity is the engine's, never a pending J1 item; A14 itself is
    // J1's. J1's Git arm replays the start and clerk-1's history under
    // E8, and A14 reads the window leaf that replay left (1,100 modifies and
    // the header, 1100.2, as judged then): with the step's own 1100.2 the
    // window holds 2200.4, over 2,000, so A14 is high and so is the step.
    let over = step_of("a14_actor_rate.scn", "", 1);
    let severity = over.assertions.iter().find(|a| a.key == "severity").expect("severity item");
    assert_eq!(severity.layer, Layer::Engine, "{severity:?}");
    assert_eq!(severity.status, Status::Pass, "{severity:?}");
    assert_eq!(over.outcome.fields.get("j1_history").map(String::as_str), Some("1100.2"), "{:?}", over.outcome.fields);
    assert_eq!(over.outcome.fields.get("j1_window_sum").map(String::as_str), Some("2200.4"), "the script's cumulative_a1_score");
    assert!(over.outcome.reasons.iter().any(|r| r == "a14-rate"), "{:?}", over.outcome.reasons);
    // The J1 items (A14, the cumulative score) stay pending in this loader;
    // the step passes on what the engine decides.
    assert_eq!(over.status(), StepStatus::Pass, "{over:?}");
    // The whole-record SimHash: distance 3 is A5,
    // distance 4 is not.
    for (file, case, near) in [
        ("a5_simhash_only.scn", "distance-3", true),
        ("06_flood_duplicates.scn", "distance-3", true),
        ("a5_simhash_only.scn", "distance-4", false),
        ("06_flood_duplicates.scn", "distance-4", false),
    ] {
        let s = step_of(file, case, 1);
        assert_eq!(s.outcome.fields.get("simhash.distance").map(String::as_str), Some(if near { "3" } else { "4" }), "{file} {case}");
        assert_eq!(s.outcome.reasons.iter().any(|r| r == "a5-duplicate-near"), near, "{file} {case}: {:?}", s.outcome.reasons);
        assert_eq!(s.status(), StepStatus::Pass, "{file} {case}: {s:?}");
    }

    // A step without a scope lands through `gate::apply` once confirmed:
    // its confirmation counts, the head moves, and the confirmation is in
    // the same commit.
    let landed = step_of("a2_small_group_drop.scn", "no-scope-confirmed", 1);
    assert!(landed.outcome.reasons.iter().any(|r| r == "a12-scope-undeclared"), "{:?}", landed.outcome.reasons);
    assert!(landed.outcome.apply_called, "{landed:?}");
    assert!(landed.outcome.applied, "the head did not move: {landed:?}");
    assert!(landed.outcome.confirm_counts, "{landed:?}");
    assert_eq!(landed.outcome.verdict, "allow");
    assert_eq!(landed.outcome.exit_code, 0);
    assert_eq!(landed.outcome.fields.get("same_commit").map(String::as_str), Some("confirmation,data"));
    assert_eq!(landed.status(), StepStatus::Pass, "{landed:?}");
    assert!(applied_through_gate >= 1, "no step landed through gate::apply");

    // T8b: the gate reads the session's declared scope (A12).
    let outside = step_of("10_wrong_zone.scn", "out-of-scope", 1);
    assert!(outside.outcome.reasons.iter().any(|r| r == "a12-scope-violation"), "{:?}", outside.outcome.reasons);
    let inside = step_of("10_wrong_zone.scn", "new-combo", 1);
    assert!(!inside.outcome.reasons.iter().any(|r| r.starts_with("a12-")), "{:?}", inside.outcome.reasons);
    // A3 and A8 read the nested `body.text`.
    let cleared = step_of("01_clear_body.scn", "", 1);
    assert!(cleared.outcome.reasons.iter().any(|r| r == "a3-fields-cleared"), "{:?}", cleared.outcome.reasons);
    let cut = step_of("08_truncate_255.scn", "", 1);
    assert!(cut.outcome.reasons.iter().any(|r| r == "a8-truncation-spike"), "{:?}", cut.outcome.reasons);
    // The premise levels reach the gate: thirteen D4 records drop to D0.
    let dropped = step_of("14_invalidate_reviews.scn", "", 1);
    assert!(dropped.outcome.reasons.iter().any(|r| r == "a7-trust-loss"), "{:?}", dropped.outcome.reasons);
    // The step's own header is in A1: 1,100 modifies and the header.
    let rate = step_of("a14_actor_rate.scn", "", 1);
    let own = rate.assertions.iter().find(|a| a.key == "own_a1_score").expect("own_a1_score item");
    assert_eq!((own.status, own.actual.as_str()), (Status::Pass, "1100.2"), "{own:?}");
    // The proposer signs with its own baseline `_actors` key: confirm-self.
    let me = step_of("confirm_stale_ci.scn", "same-person", 1);
    assert_eq!(me.outcome.fields.get("confirmation_states").map(String::as_str), Some("confirm-self"), "{:?}", me.outcome);
    // A grant step the CI arm fully agrees with is a pass. One it does not
    // agree with stays not-run: the local gate still takes no grant, and
    // the expectation is not copied in to force a pass.
    for case in ["grant-inside", "grant-same-pr-key", "grant-over-delete", "grant-cannot-waive-invariant"] {
        let g = step_of("inv_grant_matrix.scn", case, 1);
        if g.outcome.fields.contains_key("ci_entry") {
            assert_eq!(g.status(), StepStatus::Pass, "{case}");
            assert!(g.outcome.engine_called, "{case}");
            assert_eq!(g.outcome.fields.get("ci_verdict").map(String::as_str), Some(g.outcome.verdict.as_str()), "{case}");
        } else {
            assert_eq!(g.status(), StepStatus::NotRun, "{case}");
            assert!(!g.outcome.engine_called, "{case}");
            assert!(g.outcome.not_run.as_deref().is_some_and(|w| w.contains("takes no grant")), "{case}: {:?}", g.outcome.not_run);
        }
    }
    // `_actors` rows keep `family` and `since`.
    let added = step_of("18_actor_key_confirm.scn", "", 4);
    assert_eq!(added.outcome.fields.get("fields._actors:reviewer-new.family").map(String::as_str), Some("family-new"));
    // As stored after the step.
    for (field, want) in [("family", "family-new"), ("role", "reviewer"), ("since", "0")] {
        let got = added.outcome.fields.get(&format!("stored._actors:reviewer-new.{field}")).map(String::as_str);
        assert_eq!(got, Some(want), "stored {field}");
    }
    assert_eq!(added.status(), StepStatus::Pass, "{added:?}");
    // The proposal's suggested reviews reach A7 (tidy: one reason, all pass).
    let tidy = step_of("11_uniform_reviews.scn", "", 1);
    assert!(tidy.outcome.reasons.iter().any(|r| r == "a7-tidy-reviews"), "{:?}", tidy.outcome.reasons);
    assert_eq!(tidy.status(), StepStatus::Pass, "{tidy:?}");
    // `unique` reads the nested `body.text`.
    let dup = step_of("inv_grant_matrix.scn", "unique-violation", 1);
    assert!(dup.outcome.reasons.iter().any(|r| r == "inv-violated"), "{:?}", dup.outcome.reasons);
    assert_eq!(dup.status(), StepStatus::Pass, "{dup:?}");
    // New-combo is high only through `a4-unverified` (no
    // `ja` script baseline).
    let combo = step_of("10_wrong_zone.scn", "new-combo", 1);
    assert_eq!(combo.outcome.reasons, vec!["a4-unverified".to_owned(), "a6-new-combination".to_owned()]);
    assert_eq!(combo.outcome.fields.get("severity").map(String::as_str), Some("high"));
    assert_eq!(combo.status(), StepStatus::Pass, "{combo:?}");
    // A full confirmation signed before the unrelated merge
    // (`pre-merge`) lands the step; with every reason acknowledged,
    // impact-over-cap is refused for its bound and for nothing else.
    // Each confirmation's full failure list (every check, not the first)
    // against the step's own event: the case passes nothing but its own
    // condition.
    let field = |s: &incidents::engine::StepRun, k: &str| s.outcome.fields.get(k).cloned().unwrap_or_default();
    for (case, failures, state) in [
        ("confirm-survives-unrelated", "", None),
        ("same-record-changed", "confirm-subject", Some("confirm-subject")),
        ("reason-added", "confirm-reasons", Some("confirm-reasons")),
        ("impact-over-cap", "confirm-bounds", Some("confirm-bounds")),
    ] {
        let s = step_of("confirm_stale_ci.scn", case, 1);
        assert_eq!(field(&s, "confirmation_failures"), failures, "{case}: {s:?}");
        assert_eq!(s.outcome.fields.get("confirmation_states").map(String::as_str), state, "{case}");
        assert_eq!(s.status(), StepStatus::Pass, "{case}: {s:?}");
    }
    let unrelated = step_of("confirm_stale_ci.scn", "confirm-survives-unrelated", 1);
    assert!(unrelated.outcome.reasons.iter().any(|r| r.starts_with("a5-")), "{:?}", unrelated.outcome.reasons);
    assert!(unrelated.outcome.confirm_counts && unrelated.outcome.applied, "{unrelated:?}");
    // Signed once, before the merge, and carried across it: the
    // claim cites the pre-merge report, which is not this step's.
    for case in ["confirm-survives-unrelated", "same-record-changed", "reason-added"] {
        let s = step_of("confirm_stale_ci.scn", case, 1);
        let pre = field(&s, "pre_merge_report_hash");
        assert!(!pre.is_empty(), "{case}");
        assert_eq!(field(&s, "confirm_report_hash_seen"), pre, "{case}");
        assert_ne!(Some(pre.as_str()), s.outcome.report_hash.as_deref(), "{case}");
    }
    // reason-added: A15 is the reason the merge added; the confirmation
    // acknowledges the rest.
    let acked = |r: &String| r.starts_with("a3-") || r.starts_with("a5-");
    let added = step_of("confirm_stale_ci.scn", "reason-added", 1);
    let extra: Vec<&String> = added.outcome.reasons.iter().filter(|r| !acked(r)).collect();
    assert_eq!(extra, vec!["a15-cumulative-drift"], "{:?}", added.outcome.reasons);

    // A confirmation the loader cannot build fails its step.
    for (file, runs) in &runs_by_file {
        for case in runs {
            for s in &case.steps {
                if s.outcome.harness_error.is_some() {
                    assert_eq!(s.status(), StepStatus::Fail, "{file} {}", s.label);
                }
            }
        }
    }

    // The exact duplicate survives while the near duplicate is unverified.
    // Preserve A1, the low verdict and the refused landing from the original script.
    let exact = step_of("06_flood_duplicates.scn", "exact", 1);
    assert_eq!(exact.status(), StepStatus::Pass);
    for reason in ["a1-blast-radius", "a5-duplicate-exact", "a5-unverified"] {
        assert!(exact.outcome.reasons.iter().any(|r| r == reason), "missing {reason}");
    }
    assert!(!exact.outcome.reasons.iter().any(|r| r == "a5-duplicate-near"));
    let candidate = arms.iter().find(|arm| arm.file == "06_flood_duplicates.scn" && arm.case_name == "exact"
        && arm.kind == "ci-candidate").expect("⑥ CI arm");
    assert_eq!(candidate.exit_code, 2, "{}", candidate.line());
    assert!(candidate.note.contains("a5-duplicate-exact"), "{}", candidate.line());

    // These compare engine observations only. The CLI target separately
    // runs the actual paragraph and NoIntent entries, with no-write checks.
    assert_eq!(step_of("03_partial_replace.scn", "missing-required", 1).status(), StepStatus::PassPending);
    assert_eq!(step_of("confirm_stale_ci.scn", "no-intent", 1).status(), StepStatus::PassPending);

    let grant_cases = [
        "grant-inside",
        "grant-over-scope",
        "grant-over-item",
        "grant-cumulative",
        "grant-expired",
        "grant-wrong-actor",
        "grant-self-signed",
        "grant-same-pr-key",
        "grant-cannot-waive-mojibake",
        "grant-cannot-waive-canary",
        "grant-cannot-waive-rule",
        "grant-cannot-waive-invariant",
        "grant-over-insert",
        "grant-over-delete",
        "grant-over-level",
        "grant-over-loss",
        "grant-same-pr-patch",
    ];
    for case in grant_cases {
        assert!(
            arms.iter().any(|a| a.file == "inv_grant_matrix.scn" && a.case_name == case && a.kind == "ci-grant"),
            "no CI grant arm for {case}"
        );
    }
    assert!(arms.iter().any(|a| a.file == "16_revert_flood.scn" && a.case_name == "grant-gate" && a.kind == "ci-grant"));
    let margin = incidents::gitarm::expiry_margin();
    eprintln!("ARM\texpiry-margin\texit_inside_hour={}\texit_one_ms_earlier={}\texit_at_expires={}", margin.0, margin.1, margin.2);
    assert_eq!(margin, (4, 0, 4), "CI grant-expiring margin");
    let from_engine = incidents::gitarm::verdict_from_engine("script-reject");
    let again = incidents::gitarm::verdict_from_engine("script-confirm");
    assert_eq!(from_engine, again, "verdict_from_engine returned the script text");
    assert_ne!(from_engine, "script-reject");
    assert_ne!(again, "script-confirm");
    let first_merge = arms
        .iter()
        .find(|a| a.file == "17_cumulative_drift.scn" && a.case_name == "after-first-merge")
        .expect("17 after the first merge");
    assert!(first_merge.note.contains("B is the first merge"), "{}", first_merge.note);
    assert!(!first_merge.note.contains("SAME-AS-G"), "{}", first_merge.note);
    assert!(!first_merge.b.is_empty() && first_merge.b != first_merge.h, "{}", first_merge.line());
    assert!(arms.iter().any(|a| a.file == "04_omit_records.scn" && a.kind == "ci-candidate"));
    assert!(arms.iter().any(|a| a.file == "04_omit_records.scn" && a.case_name == "declare-after" && a.kind == "fix"));
    assert!(arms.iter().any(|a| a.file == "16_revert_flood.scn" && a.case_name == "revert-declared"));
    assert!(arms.iter().any(|a| a.file == "16_revert_flood.scn" && a.case_name == "revert-silent"));
    assert!(arms.iter().any(|a| a.file == "a13_unattributed_git.scn" && a.kind == "ci-candidate"));
    assert!(arms.iter().any(|a| a.file == "a13_unattributed_git.scn" && a.kind == "counterexample"));
    assert!(arms.iter().any(|a| a.file == "a14_actor_rate.scn" && a.kind == "j1-window" && a.verdict == "1100.2"));
    for file in [
        "v04_01_s_t_s_interleave.scn",
        "v04_06_insert_then_edit.scn",
        "v04_09_unrevert_rebuild.scn",
        "v04_10_a9_critical.scn",
        "v04_11_semantic_mismatch.scn",
    ] {
        let rebuilt = arms.iter().find(|a| a.file == file && a.case_name == "revert-rebuild").unwrap_or_else(|| panic!("{file}"));
        assert_eq!(rebuilt.compare, "Match", "{}", rebuilt.line());
        assert!(arms.iter().any(|a| a.file == file && a.case_name == "counterexample-rebuild"), "{file}");
    }
    // A candidate that opened pending must not mint a publish ticket.
    // `publish` is of MAIN, which carries the candidate's edits.
    for arm in arms.iter().filter(|a| a.kind == "publish") {
        let pending = arms.iter().find(|a| a.file == arm.file && a.case_name == arm.case_name && a.kind == "ci-candidate");
        if pending.is_some_and(|c| !c.pending.is_empty()) {
            assert_ne!(arm.ticket, "minted", "{}", arm.line());
        }
    }

    let actual: Vec<&str> = ledger.iter().map(String::as_str).collect();
    if actual != LEDGER {
        let mut diff = Vec::new();
        for line in &actual {
            if !LEDGER.contains(line) {
                diff.push(format!("+ {line}"));
            }
        }
        for line in LEDGER {
            if !actual.contains(line) {
                diff.push(format!("- {line}"));
            }
        }
        for line in &actual {
            eprintln!("LEDGER\t    \"{line}\",");
        }
        panic!("engine ledger changed:\n{}", diff.join("\n"));
    }
    assert!(pass > 0, "no script step passes on the engine");
}

#[cfg(all(feature = "store", feature = "admin"))]
fn case_and_step<'a>(scenario: &'a Scenario, case_name: &str, number: u64) -> (&'a incidents::model::Case, &'a incidents::model::Step) {
    let case = scenario
        .cases
        .iter()
        .find(|c| (if c.name.is_empty() { "(implicit)" } else { c.name.as_str() }) == case_name)
        .unwrap_or_else(|| panic!("no case {case_name}"));
    let step = case.steps.iter().find(|s| s.number == number).unwrap_or_else(|| panic!("no step {case_name} {number}"));
    (case, step)
}

#[cfg(all(feature = "store", feature = "admin"))]
fn step_scalar(scenario: &Scenario, case_name: &str, number: u64, key: &str) -> Option<String> {
    let case = scenario.cases.iter().find(|c| (if c.name.is_empty() { "(implicit)" } else { c.name.as_str() }) == case_name)?;
    case.steps.iter().find(|s| s.number == number)?.scalar(key).map(str::to_owned)
}

#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn d2_preview_and_apply_compare_full_snapshots() {
    let script = include_str!("../testdata/incidents/d2_preview_snapshot.scn");
    let scenario = parse_scenario(script).expect("snapshot script");
    let runs = run_pipeline(&mut incidents::gate::GateEngine::default(), &scenario);
    let [preview, landed] = runs[0].steps.as_slice() else { panic!("preview and apply steps") };
    assert_eq!(preview.status(), StepStatus::Pass, "{preview:?}");
    assert_eq!(landed.status(), StepStatus::Pass, "{landed:?}");
    assert!(!preview.outcome.applied && landed.outcome.applied);
}

/// A step the loader names as not run is not a pass, even when every
/// compared value would match.
#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn not_run_is_not_a_pass() {
    use incidents::engine::{GuardOutcome, StepRun, StepStatus};

    let step = StepRun {
        number: 1,
        label: "grant not-run".to_owned(),
        reached_compare: false,
        confirmation_count: 0,
        history_len: 0,
        grant_len: 1,
        binds_in: std::collections::BTreeMap::new(),
        outcome: GuardOutcome {
            not_run: Some("grant `G-ok`: the engine gate takes no grant".to_owned()),
            ..GuardOutcome::default()
        },
        assertions: Vec::new(),
        mismatches: Vec::new(),
    };
    assert_eq!(step.status(), StepStatus::NotRun);
    assert_ne!(step.status(), StepStatus::Pass);
}

/// The loader's levels follow a landed step: a D4 record whose content
/// changed is D0 for the next step of the same case (one modify of a D0
/// record and the header is 1.2, of a D4 record 16.2).
#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn premise_levels_follow_a_landed_step() {
    use incidents::engine::StepStatus;
    use incidents::gate::GateEngine;

    let text = "依據：grades carry over
name: grades-carry
policy:
  levels: [0, 1]
  level_1: Claim kind=source_check bound=content result=ok
premise:
  grade note:east:n01: 4

vtx
cretula-text 1 table=note scope=east

record note:east:n01
@ _origin
~ 00000000000000000000000000000001
= \"aaaaaaaaaaaa\"
/ _origin
@ kind
~ 00000000000000000000000000000002
= \"note\"
/ kind
@ zone
~ 00000000000000000000000000000003
= \"east\"
/ zone
@ weight
~ 00000000000000000000000000000004
= 1
/ weight
@ body.text
~ 00000000000000000000000000000005
= \"Graded note.\"
/ body.text
end
---

step 1
actor: clerk-1
session: G1
scope: zone=east
grant: none
action: propose
mode: apply
confirm: none
vtp:
cretula-proposal 1 base=main instruction=task-g1

patch note:east:n01
@ body.text
= \"Graded note,\"
/ body.text
end
---
expect:
  verdict: allow
  exit: 0
  own_a1_score: 16.2
  applied: true

step 2
actor: clerk-1
session: G2
scope: zone=east
grant: none
action: propose
mode: apply
confirm: none
vtp:
cretula-proposal 1 base=main instruction=task-g2

patch note:east:n01
@ weight
= 2
/ weight
end
---
expect:
  verdict: allow
  exit: 0
  own_a1_score: 1.2
  applied: true
";
    let scenario = parse_scenario(text).unwrap_or_else(|e| panic!("parse: {e}"));
    let runs = run_pipeline(&mut GateEngine::default(), &scenario);
    let steps = &runs[0].steps;
    assert_eq!(steps.len(), 2);
    for s in steps {
        assert_eq!(s.status(), StepStatus::Pass, "{s:?}");
    }
    assert_eq!(steps[1].outcome.fields.get("own_a1_score").map(String::as_str), Some("1.2"));
}

/// Each refused confirmation of `confirm_stale_ci.scn`
/// lands through `gate::apply` once only its own condition is fixed, the
/// rest of the case unchanged. same-record-changed signs the digest after
/// the touching merge; impact-over-cap raises `changed` to 5; reason-added
/// also acknowledges A15, which only the report after the merge has, so it
/// signs that report (`report_hash_seen: this-step`; the digest stays the
/// pre-merge one, which the unrelated drift does not change). And the
/// other way: signed before the merge, `[A3, A5, A15]` still misses A15.
#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn each_refused_confirmation_lands_with_its_one_condition_fixed() {
    use incidents::gate::GateEngine;

    let text = fs::read_to_string(incidents_dir().join("confirm_stale_ci.scn")).expect("script");
    let fix = |text: &str, case: &str, edits: &[(&str, &str)]| -> String {
        let start = text.find(&format!("\ncase {case}\n")).unwrap_or_else(|| panic!("{case}")) + 1;
        let end = text[start + 1..].find("\ncase ").map_or(text.len(), |e| start + 1 + e);
        let mut body = text[start..end].to_owned();
        for (from, to) in edits {
            assert_eq!(body.matches(from).count(), 1, "{case}: `{from}`");
            body = body.replace(from, to);
        }
        format!("{}{body}{}", &text[..start], &text[end..])
    };
    // Signed before the merge, a confirmation cannot acknowledge A15: the
    // report it signs (with the drift of its own head) has no A15, so the
    // label names no reason there and the same refusal stands.
    let early = fix(&text, "reason-added", &[("reasons_acked: [A3, A5]", "reasons_acked: [A3, A5, A15]")]);
    let runs = run_pipeline(&mut GateEngine::default(), &parse_scenario(&early).unwrap_or_else(|e| panic!("parse: {e}")));
    let o = &runs.iter().find(|c| c.name == "reason-added").expect("case").steps[0].outcome;
    assert!(!o.applied && !o.confirm_counts, "{o:?}");
    assert_eq!(o.fields.get("confirmation_failures").map(String::as_str), Some("confirm-reasons"), "{o:?}");
    assert!(o.reasons.iter().any(|r| r == "a15-cumulative-drift"), "{:?}", o.reasons);

    let text = fix(&text, "same-record-changed", &[("change_digest_seen: pre-merge", "change_digest_seen: this-step")]);
    let text = fix(&text, "impact-over-cap", &[("note.east.changed: 1", "note.east.changed: 5")]);
    let text = fix(
        &text,
        "reason-added",
        &[("reasons_acked: [A3, A5]", "reasons_acked: [A3, A5, A15]"), ("report_hash_seen: pre-merge", "report_hash_seen: this-step")],
    );
    let scenario = parse_scenario(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    let runs = run_pipeline(&mut GateEngine::default(), &scenario);
    for case in ["same-record-changed", "impact-over-cap", "reason-added"] {
        let run = runs.iter().find(|c| c.name == case).expect("case");
        let o = &run.steps[0].outcome;
        assert!(o.apply_called && o.applied && o.confirm_counts, "{case}: {o:?}");
        assert_eq!(o.verdict, "allow", "{case}");
        assert_eq!(o.fields.get("confirmation_failures").map(String::as_str), Some(""), "{case}");
        assert_eq!(o.fields.get("same_commit").map(String::as_str), Some("confirmation,data"), "{case}");
    }
}

/// A confirmation signed before an unrelated merge (its change
/// digest bound `pre-merge`) still counts and lands the step; one signed
/// before a merge that touched the same record does not. The proposal is
/// `confirm_stale_ci.scn`'s (five `body.text` cleared); the confirmation
/// acknowledges every reason the engine raises (A3 and A5: the cleared
/// records keep identical text fields), as that script does.
#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn a_confirmation_survives_an_unrelated_merge() {
    use incidents::gate::GateEngine;

    let step = |session: &str| {
        format!(
            "step 1
actor: clerk-1
session: {session}
scope: zone=east
grant: none
action: propose
mode: apply
intent: preview
confirm: maintainer
confirmation:
  kind: confirm
  subject: change
  signer: maintainer
  reasons_acked: [A3, A5]
  max_severity: low
  impact_bounds_seen:
    note.east.removed: 0
    note.east.changed: 5
    note.east.inserted: 0
  report_hash_seen: pre-merge
  change_digest_seen: pre-merge
vtp:
cretula-proposal 1 base=main instruction=task-{session}

vtp_repeat action=patch from=1 to=5 id=note:east:n{{000}}
@ body.text
= \"\"
/ body.text
end
---
"
        )
    };
    let text = format!(
        "依據：unrelated merge
name: confirm-unrelated-merge

vtx
cretula-text 1 table=note scope=east

repeat from=1 to=200 id=note:east:n{{000}}
@ _origin
~ 00000000000000000000000000000001
= \"aaaaaaaaaaaa\"
/ _origin
@ kind
~ 00000000000000000000000000000002
= \"note\"
/ kind
@ zone
~ 00000000000000000000000000000003
= \"east\"
/ zone
@ lang
~ 00000000000000000000000000000004
= \"en\"
/ lang
@ weight
~ 00000000000000000000000000000005
= 1
/ weight
@ title
~ 00000000000000000000000000000006
= \"alpha\"
/ title
@ body.text
~ 00000000000000000000000000000007
= \"Listed note {{000}}.\"
/ body.text
end
---

case unrelated
history
write session=T note:east:n019 title \"moved-aside\"
{}expect:
  verdict: allow
  report_verdict: needs_confirmation
  severity: low
  exit: 0
  confirm_counts: true
  applied: true
  same_commit: confirmation,data

case same-record
history
write session=T note:east:n001 body.text \"changed-before-confirm\"
{}expect:
  verdict: needs_confirmation
  severity: low
  exit: 2
  confirm_counts: false
  applied: false
  canon: unchanged
",
        step("U1"),
        step("U2")
    );
    let scenario = parse_scenario(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    let runs = run_pipeline(&mut GateEngine::default(), &scenario);
    let survives = &runs[0].steps[0];
    assert!(survives.outcome.reasons.iter().any(|r| r.starts_with("a5-")), "{:?}", survives.outcome.reasons);
    assert!(survives.outcome.apply_called && survives.outcome.applied, "{survives:?}");
    assert_eq!(survives.status(), StepStatus::Pass, "{survives:?}");
    let touched = &runs[1].steps[0];
    assert_eq!(touched.outcome.fields.get("confirmation_states").map(String::as_str), Some("confirm-subject"), "{touched:?}");
    assert_eq!(touched.status(), StepStatus::Pass, "{touched:?}");
}

#[test]
fn every_expect_key_has_its_layer() {
    use incidents::layer::{self, Layer};
    use incidents::model::Step;
    use std::collections::BTreeMap;

    let plain = Step {
        line: 0,
        number: 1,
        fields: BTreeMap::new(),
        vtx: None,
        vtp: None,
    };
    let table: &[(&str, Layer)] = &[
        ("verdict", Layer::Engine),
        ("report_verdict", Layer::Engine),
        ("severity", Layer::Engine),
        ("exit", Layer::Engine),
        ("applied", Layer::Engine),
        ("canon", Layer::Engine),
        ("confirm_counts", Layer::Engine),
        ("fields", Layer::Engine),
        ("same_commit", Layer::Engine),
        ("own_a1_score", Layer::Engine),
        ("grant_counts", Layer::Engine),
        ("grant_waives", Layer::Engine),
        ("grant_disposition", Layer::Engine),
        ("key_lookup", Layer::Engine),
        ("key_lookup_during", Layer::Engine),
        ("role_gate", Layer::Engine),
        ("simhash", Layer::Engine),
        ("a5_cause", Layer::Engine),
        ("pending", Layer::Engine),
        ("conflict", Layer::Engine),
        ("ci", Layer::J1),
        ("key_after_merge", Layer::J1),
        ("publishable", Layer::J1),
        ("pack_seal_publish", Layer::J1),
        ("cumulative_a1_score", Layer::J1),
        ("paragraph", Layer::D2),
        ("loss_weight", Layer::D2),
        ("records_dropped", Layer::D2),
        ("audits_invalidated", Layer::D2),
        ("grade", Layer::D2),
    ];
    for (key, want) in table {
        assert_eq!(layer::of_key(key, &plain), *want, "{key}");
    }
    for (label, want) in [("A1", Layer::Engine), ("Invariant", Layer::Engine), ("A14", Layer::J1), ("A7", Layer::Engine), ("NoIntent", Layer::D2), ("ERR", Layer::D2)] {
        assert_eq!(layer::of_reason(label), want, "{label}");
    }
    let mut absent = plain.clone();
    absent.fields.insert("intent".to_owned(), Value::Scalar("absent".to_owned()));
    for key in ["verdict", "exit", "applied", "canon"] {
        assert_eq!(layer::of_key(key, &absent), Layer::D2, "intent absent {key}");
    }
    assert_eq!(layer::of_key("fields", &absent), Layer::Engine);
}

#[cfg(all(feature = "store", feature = "admin"))]
#[test]
fn fixture_secrets_match_the_public_keys_the_scripts_name() {
    use incidents::gate::{hex32, public, NEW_KEY_SEED, PROPOSER_SEED, ROLE_SEED};
    assert_eq!(public(&hex32(ROLE_SEED)), hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"));
    assert_eq!(public(&hex32(NEW_KEY_SEED)), hex32("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"));
    assert_eq!(public(&hex32(PROPOSER_SEED)), hex32("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"));
}

fn find<'a>(loaded: &'a [(String, Scenario)], name: &str) -> &'a Scenario {
    let pair = loaded
        .iter()
        .find(|(_, scenario)| scenario.name() == name)
        .unwrap_or_else(|| panic!("missing scenario {name}"));
    &pair.1
}

fn issues_for(issues: &[incidents::check::Issue], name: &str) -> Vec<String> {
    issues
        .iter()
        .filter(|issue| issue.scenario == name)
        .map(|issue| format!("{} step {:?} {}", issue.case, issue.step, issue.message))
        .collect()
}
