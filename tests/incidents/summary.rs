// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! One-line parse summary for each script and each step.

use super::check::{expand_confirmations, Issue};
use super::model::{scalar_at, HistoryOp, Scenario, Value};

pub fn summarize(file: &str, scenario: &Scenario, issues: &[Issue]) -> String {
    let mut lines = Vec::new();
    let issue_count = issues.iter().filter(|issue| issue.scenario == scenario.name()).count();
    let steps = scenario.steps().count();
    let start_records: usize = scenario.start.iter().map(|doc| doc.records.len()).sum();
    lines.push(format!(
        "FILE {file} name={} cases={} steps={steps} start_vtx={} start_records={start_records} grants={} history={} claims={} retained={} issues={issue_count}",
        scenario.name(),
        scenario.cases.len(),
        scenario.start.len(),
        scenario.grants.len(),
        scenario.history.len(),
        scenario.claims.len(),
        scenario.retained.len(),
    ));
    for case in &scenario.cases {
        let case_name = if case.name.is_empty() { "(implicit)" } else { case.name.as_str() };
        let history = case.history(scenario);
        let history_ids: usize = history.iter().map(history_ids).sum();
        for step in &case.steps {
            let confirmations = expand_confirmations(step);
            let vtp_ops = step.vtp.as_ref().map(|doc| doc.ops.len()).unwrap_or(0);
            let vtx_records = step.vtx.as_ref().map(|doc| doc.records.len()).unwrap_or(0);
            lines.push(format!(
                "STEP {file} case={case_name} step={} action={} mode={} confirm={} intent={} verdict={} exit={} applied={} confs={} vtp_ops={vtp_ops} vtx_records={vtx_records} history_ops={} history_ids={history_ids}",
                step.number,
                step.scalar("action").unwrap_or("-"),
                step.scalar("mode").unwrap_or("-"),
                step.scalar("confirm").unwrap_or("-"),
                step.scalar("intent").unwrap_or("-"),
                step.expect_scalar("verdict").unwrap_or("-"),
                step.expect_scalar("exit").unwrap_or("-"),
                step.expect_scalar("applied").unwrap_or("-"),
                confirmations.len(),
                history.len(),
            ));
        }
    }
    for retained in &scenario.retained {
        let operation = scalar_at(&retained.fields, "operation").unwrap_or("-");
        lines.push(format!("RETAINED {file} operation={operation}"));
    }
    lines.join("\n")
}

fn history_ids(op: &HistoryOp) -> usize {
    match op {
        HistoryOp::Landed { ids, .. } | HistoryOp::Rewrite { ids, .. } => ids.len(),
        HistoryOp::Claim(claim) => claim.ids.len(),
        HistoryOp::Write { .. }
        | HistoryOp::Delete { .. }
        | HistoryOp::Insert { .. }
        | HistoryOp::Suspend { .. }
        | HistoryOp::Freeze { .. } => 1,
    }
}

pub fn expect_list_len(value: Option<&Value>) -> Option<usize> {
    match value {
        Some(Value::List(items)) => Some(items.len()),
        Some(Value::Scalar(_)) => Some(1),
        _ => None,
    }
}
