// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Guard engine seam. `gate::GateEngine` runs the scripts on the T7 gate;
//! `NullEngine` returns fixed values so a script can be loaded, checked,
//! and compared without any engine, and so a run without the engine can be
//! told apart from an engine pass.

use std::collections::BTreeMap;

use super::check::{bind_names, expand_confirmations, ExpandedConfirmation};
use super::layer::{self, Layer};
use super::model::{Case, Grant, HistoryOp, Scenario, Step, Value};

pub const NULL_VERDICT: &str = "null";
pub const NULL_EXIT: i64 = -1;
pub const NULL_APPLIED: bool = false;
pub const NULL_BIND: &str = "null";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRequest<'a> {
    pub scenario: &'a Scenario,
    pub case: &'a Case,
    pub scenario_name: &'a str,
    pub case_name: &'a str,
    pub step: &'a Step,
    pub confirmations: &'a [ExpandedConfirmation],
    pub binds: &'a BTreeMap<String, String>,
    pub history: &'a [HistoryOp],
    pub grants: &'a [Grant],
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardOutcome {
    pub verdict: String,
    pub exit_code: i64,
    pub applied: bool,
    /// Reason codes the engine reported (engine spelling).
    pub reasons: Vec<String>,
    pub confirm_counts: bool,
    pub pending: Vec<String>,
    /// Other observed values, by the `expect` path they answer.
    pub fields: BTreeMap<String, String>,
    /// Whether the engine judged this step.
    pub engine_called: bool,
    /// Hex `report_hash` of the engine's report body.
    pub report_hash: Option<String>,
    /// Why the engine was not asked; `None` when it was.
    pub not_run: Option<String>,
    /// Every exit class that held; `exit_code` is their combination.
    pub exit_classes: Vec<i64>,
    /// Values this step binds for later steps.
    pub binds: BTreeMap<String, String>,
    /// The engine's report body (canonical bytes) the hash above names.
    pub report_body: Vec<u8>,
    /// The loader could not build an input the script gives (for example
    /// a confirmation): the step fails, whatever its values.
    pub harness_error: Option<String>,
    /// Whether `gate::apply` was called and returned (landed or refused).
    pub apply_called: bool,
}

pub trait GuardEngine {
    /// A case starts from the scenario's start state.
    fn begin_case(&mut self, scenario: &Scenario, case: &Case) {
        let _ = (scenario, case);
    }
    fn evaluate(&mut self, request: &GuardRequest<'_>) -> GuardOutcome;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullEngine;

impl GuardEngine for NullEngine {
    fn evaluate(&mut self, request: &GuardRequest<'_>) -> GuardOutcome {
        let _ = (
            request.scenario_name,
            request.case_name,
            request.step.number,
            request.confirmations.len(),
            request.binds.len(),
            request.history.len(),
            request.grants.len(),
        );
        GuardOutcome {
            verdict: NULL_VERDICT.to_string(),
            exit_code: NULL_EXIT,
            applied: NULL_APPLIED,
            ..GuardOutcome::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    /// A J1 or D2 item: recorded, never counted as passed.
    Pending,
    /// An engine item of a step the engine did not judge.
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub key: String,
    pub layer: Layer,
    pub status: Status,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub field: String,
    pub expected: String,
    pub actual: String,
}

/// The engine-layer result of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    /// The engine judged the step and every engine item matched.
    Pass,
    /// Every engine item matched, but the step's verdict and exit code are
    /// J1 or D2 items: not counted as an engine pass.
    PassPending,
    /// The engine was asked and an engine item did not match, the engine
    /// failed, or the loader could not build the script's input.
    Fail,
    /// The loader has no wiring for this step (`not_run` says which), or
    /// no engine was asked at all.
    NotRun,
}

impl StepStatus {
    #[cfg_attr(not(feature = "admin"), allow(dead_code))]
    pub fn name(self) -> &'static str {
        match self {
            StepStatus::Pass => "pass",
            StepStatus::PassPending => "pass-pending",
            StepStatus::Fail => "fail",
            StepStatus::NotRun => "not-run",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRun {
    pub number: u64,
    pub label: String,
    pub reached_compare: bool,
    pub confirmation_count: usize,
    pub history_len: usize,
    pub grant_len: usize,
    pub binds_in: BTreeMap<String, String>,
    pub outcome: GuardOutcome,
    pub assertions: Vec<Assertion>,
    pub mismatches: Vec<Mismatch>,
}

impl StepRun {
    /// Pass needs the engine's own report: a step the engine did not judge
    /// never passes, however its values compare. Only a step the loader
    /// names as not wired is not run; an engine error, a proposal the
    /// loader could not build, or a missing report is a failure.
    pub fn status(&self) -> StepStatus {
        if self.outcome.not_run.is_some() || !self.outcome.engine_called {
            return StepStatus::NotRun;
        }
        if self.outcome.harness_error.is_some()
            || self.outcome.report_hash.is_none()
            || self.outcome.fields.contains_key("engine_error")
        {
            return StepStatus::Fail;
        }
        // A pending engine item is one this arm did not observe. It does not
        // pass the step, and it is not a mismatch. A failed engine or J1 item
        // does. `not_run` already returned above, so it cannot be passed.
        if self.assertions.iter().any(|a| {
            matches!(a.layer, Layer::Engine | Layer::J1) && a.status == Status::Fail
        }) {
            return StepStatus::Fail;
        }
        let decided = self.assertions.iter().any(|a| a.layer == Layer::Engine && matches!(a.key.as_str(), "verdict" | "exit"));
        if decided { StepStatus::Pass } else { StepStatus::PassPending }
    }

    /// Engine items that did not match.
    #[cfg_attr(not(feature = "admin"), allow(dead_code))]
    pub fn engine_failures(&self) -> Vec<&Assertion> {
        self.assertions.iter().filter(|a| a.layer == Layer::Engine && a.status == Status::Fail).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseRun {
    pub name: String,
    pub steps: Vec<StepRun>,
}

pub fn run_pipeline(engine: &mut impl GuardEngine, scenario: &Scenario) -> Vec<CaseRun> {
    let mut cases = Vec::new();
    for case in &scenario.cases {
        cases.push(run_case(engine, scenario, case));
    }
    cases
}

fn run_case(engine: &mut impl GuardEngine, scenario: &Scenario, case: &Case) -> CaseRun {
    let mut binds = BTreeMap::new();
    let mut steps = Vec::new();
    engine.begin_case(scenario, case);
    for step in &case.steps {
        let confirmations = expand_confirmations(step);
        let case_name = if case.name.is_empty() { "(implicit)" } else { case.name.as_str() };
        let request = GuardRequest {
            scenario,
            case,
            scenario_name: scenario.name(),
            case_name,
            step,
            confirmations: &confirmations,
            binds: &binds,
            history: case.history(scenario),
            grants: case.grants(scenario),
        };
        let label = format!("{} {case_name} step {}", request.scenario_name, request.step.number);
        let confirmation_count = request.confirmations.len();
        let history_len = request.history.len();
        let grant_len = request.grants.len();
        let outcome = engine.evaluate(&request);
        for name in bind_names(step) {
            let value = outcome.binds.get(&name).cloned().unwrap_or_else(|| NULL_BIND.to_string());
            binds.insert(name, value);
        }
        let binds_in = binds.clone();
        let assertions = assess(step, &outcome);
        let mismatches = assertions
            .iter()
            .filter(|a| a.status == Status::Fail)
            .map(|a| Mismatch {
                field: a.key.clone(),
                expected: a.expected.clone(),
                actual: a.actual.clone(),
            })
            .collect();
        steps.push(StepRun {
            number: step.number,
            label,
            reached_compare: true,
            confirmation_count,
            history_len,
            grant_len,
            binds_in,
            outcome,
            assertions,
            mismatches,
        });
    }
    CaseRun {
        name: case.name.clone(),
        steps,
    }
}

/// Every `expect` item of `step` against `outcome`, with its layer.
pub fn assess(step: &Step, outcome: &GuardOutcome) -> Vec<Assertion> {
    let mut out = Vec::new();
    let Some(expect) = step.expect() else {
        out.push(Assertion {
            key: "expect".to_string(),
            layer: Layer::Engine,
            status: Status::Fail,
            expected: "map".to_string(),
            actual: "missing".to_string(),
        });
        return out;
    };
    for (key, value) in expect {
        match key.as_str() {
            // What a confirmation must sign; `check.rs` holds it against
            // `reasons_acked`. It is not an engine output.
            "confirm_acks" => {}
            "reasons_required" | "reasons_forbidden" => {
                let want = if key == "reasons_required" { "present" } else { "absent" };
                for label in list_of(value) {
                    let seen = reason_seen(&label, outcome);
                    let actual = match seen {
                        Some(true) => "present",
                        Some(false) => "absent",
                        None => "unobserved",
                    };
                    out.push(judged(
                        format!("{key}.{label}"),
                        layer::of_reason(&label),
                        want.to_string(),
                        actual.to_string(),
                        outcome,
                    ));
                }
            }
            "pending" => {
                let mut want = list_of(value);
                want.retain(|item| item != "none");
                want.sort();
                let mut got = outcome.pending.clone();
                got.sort();
                out.push(judged(key.clone(), layer::of_key(key, step), want.join(","), got.join(","), outcome));
            }
            _ => leaves(key, value, step, key, outcome, &mut out),
        }
    }
    out
}

fn leaves(top: &str, value: &Value, step: &Step, path: &str, outcome: &GuardOutcome, out: &mut Vec<Assertion>) {
    if let Value::Map(map) = value {
        for (key, child) in map {
            leaves(top, child, step, &format!("{path}.{key}"), outcome, out);
        }
        return;
    }
    out.push(judged(path.to_string(), layer::of_key(top, step), flatten(value), actual_for(path, outcome), outcome));
}

fn judged(key: String, layer: Layer, expected: String, actual: String, outcome: &GuardOutcome) -> Assertion {
    let ci = outcome.fields.contains_key("ci_entry");
    let status = if outcome.not_run.is_some() {
        if layer == Layer::Engine { Status::NotRun } else { Status::Pending }
    } else if layer == Layer::D2 || (layer == Layer::J1 && !ci) || (ci && actual == "unobserved") {
        Status::Pending
    } else if expected == actual {
        Status::Pass
    } else {
        Status::Fail
    };
    Assertion {
        key,
        layer,
        status,
        expected,
        actual,
    }
}

fn list_of(value: &Value) -> Vec<String> {
    match value {
        Value::List(items) => items.iter().map(flatten).collect(),
        Value::Scalar(text) => vec![text.clone()],
        Value::Map(_) => vec![flatten(value)],
    }
}

/// Whether the engine reported the script label `label`: an A code is any
/// reason of that detector except its `-unverified` row. `None` when the
/// engine has no code for the label.
pub fn reason_seen(label: &str, outcome: &GuardOutcome) -> Option<bool> {
    let codes = &outcome.reasons;
    let any = |f: &dyn Fn(&str) -> bool| codes.iter().any(|c| f(c));
    if let Some(n) = label.strip_prefix('A')
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
    {
        let prefix = format!("a{n}-");
        return Some(any(&|c| c.starts_with(&prefix) && !c.ends_with("-unverified")));
    }
    match label {
        "Invariant" => Some(any(&|c| c == "inv-violated")),
        "Suspended" => Some(any(&|c| c == "session-suspended")),
        "Frozen" => Some(any(&|c| c == "store-frozen")),
        "Stale" => Some(any(&|c| c == "Stale")),
        "Unattributed" => Some(any(&|c| c == "a13-unattributed")),
        "Pending" => Some(!outcome.pending.is_empty()),
        "GrantExceeded" | "InvalidGrant" => Some(any(&|c| c.starts_with("grant-"))),
        _ => None,
    }
}

fn actual_for(path: &str, outcome: &GuardOutcome) -> String {
    match path {
        "verdict" => outcome.verdict.clone(),
        "exit" => outcome.exit_code.to_string(),
        "applied" => outcome.applied.to_string(),
        "confirm_counts" => outcome.confirm_counts.to_string(),
        _ => outcome.fields.get(path).cloned().unwrap_or_else(|| "unobserved".to_string()),
    }
}

fn flatten(value: &Value) -> String {
    match value {
        Value::Scalar(text) => text.clone(),
        Value::List(items) => items.iter().map(flatten).collect::<Vec<_>>().join(","),
        Value::Map(map) => map
            .iter()
            .map(|(key, child)| format!("{key}={}", flatten(child)))
            .collect::<Vec<_>>()
            .join(";"),
    }
}
