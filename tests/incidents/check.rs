// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Scenario self-checks: bind names, confirmation fields, impact keys, adopt ids.

use std::collections::{BTreeMap, BTreeSet};

use super::model::{list_at, map_at, scalar_at, Case, Scenario, Step, Value};

const PENDING: &[&str] = &[
    "UndeclaredDelete",
    "DuplicateId",
    "Unattributed",
    "AmbiguousAttribution",
    "Unparseable",
    "TimeClamped",
    "NonceMismatch",
    "PurgeHeld",
    "GuardRejected",
];

const ACTIONS: &[&str] = &[
    "propose",
    "preview",
    "from_dump",
    "revert_session",
    "restore_at",
    "load_git",
    "suspend",
    "freeze",
    "unfreeze",
    "attribute",
    "declare",
];

const REF_KEYS: &[&str] = &["expected_base", "report_hash_seen", "change_digest_seen"];

const SENTINELS: &[&str] = &["this-step", "pre-merge", "T0"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub scenario: String,
    pub case: String,
    pub step: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedConfirmation {
    pub content_id: Option<String>,
    pub fields: BTreeMap<String, Value>,
}

pub fn known_pending(name: &str) -> bool {
    PENDING.contains(&name)
}

pub fn impact_key_ok(key: &str) -> bool {
    let mut parts = key.split('.');
    let Some(table) = parts.next() else {
        return false;
    };
    let Some(group) = parts.next() else {
        return false;
    };
    let Some(kind) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    token_ok(table) && token_ok(group) && matches!(kind, "removed" | "changed" | "inserted")
}

pub fn expand_confirmations(step: &Step) -> Vec<ExpandedConfirmation> {
    let Some(map) = map_at(&step.fields, "confirmation") else {
        return Vec::new();
    };
    let ids = match map.get("adopt_ids") {
        Some(Value::List(items)) => items.iter().filter_map(value_string).collect::<Vec<_>>(),
        Some(Value::Scalar(text)) => vec![text.clone()],
        _ => Vec::new(),
    };
    if ids.is_empty() {
        return vec![ExpandedConfirmation {
            content_id: None,
            fields: map.clone(),
        }];
    }
    ids.into_iter()
        .map(|id| {
            let mut fields = map.clone();
            fields.remove("adopt_ids");
            fields.insert("content_id".to_string(), Value::Scalar(id.clone()));
            ExpandedConfirmation {
                content_id: Some(id),
                fields,
            }
        })
        .collect()
}

pub fn bind_names(step: &Step) -> Vec<String> {
    let mut found = Vec::new();
    collect_binds(&Value::Map(step.fields.clone()), &mut found);
    found
}

pub fn check_scenario(scenario: &Scenario) -> Vec<Issue> {
    let mut issues = Vec::new();
    for case in &scenario.cases {
        check_case(scenario, case, &mut issues);
    }
    issues
}

fn check_case(scenario: &Scenario, case: &Case, issues: &mut Vec<Issue>) {
    let mut seen_steps = BTreeSet::new();
    let mut binds: BTreeMap<String, u64> = BTreeMap::new();
    let grants = case.grants(scenario);
    for step in &case.steps {
        if !seen_steps.insert(step.number) {
            push(issues, scenario, case, Some(step.number), format!("duplicate step {}", step.number));
        }
        match step.scalar("action") {
            None => push(issues, scenario, case, Some(step.number), "step has no action"),
            Some(action) if !ACTIONS.contains(&action) => {
                push(issues, scenario, case, Some(step.number), format!("unknown action `{action}`"));
            }
            Some(_) => {}
        }
        if let Some(name) = step.scalar("grant")
            && name != "none"
            && !grants.iter().any(|grant| grant.name == name)
        {
            push(issues, scenario, case, Some(step.number), format!("grant `{name}` is not defined"));
        }
        for name in bind_names(step) {
            if let Some(declared) = step_of_bind(&name) {
                if declared != step.number {
                    push(
                        issues,
                        scenario,
                        case,
                        Some(step.number),
                        format!("bind `{name}` is declared on step {} but names step {declared}", step.number),
                    );
                }
            } else if name.starts_with("step-") {
                push(issues, scenario, case, Some(step.number), format!("bind `{name}` does not name a step"));
            }
            if binds.insert(name.clone(), step.number).is_some() {
                push(issues, scenario, case, Some(step.number), format!("bind `{name}` is declared twice"));
            }
        }
        check_refs(scenario, case, step, &binds, issues);
        check_confirmation(scenario, case, step, issues);
        check_pending(scenario, case, step, issues);
    }
}

fn check_refs(scenario: &Scenario, case: &Case, step: &Step, binds: &BTreeMap<String, u64>, issues: &mut Vec<Issue>) {
    let mut refs = Vec::new();
    collect_refs(&Value::Map(step.fields.clone()), &mut refs);
    for value in refs {
        if SENTINELS.contains(&value.as_str()) || value.starts_with("bind ") {
            continue;
        }
        if binds.contains_key(&value) {
            continue;
        }
        push(
            issues,
            scenario,
            case,
            Some(step.number),
            format!("reference `{value}` does not match a bind declared in this case"),
        );
    }
}

fn check_confirmation(scenario: &Scenario, case: &Case, step: &Step, issues: &mut Vec<Issue>) {
    let Some(value) = step.fields.get("confirmation") else {
        if must_be_complete(step) {
            push(issues, scenario, case, Some(step.number), "confirmation is required and missing");
        }
        return;
    };
    let Some(map) = value.as_map() else {
        push(issues, scenario, case, Some(step.number), "confirmation is not a map");
        return;
    };
    if let Some(bounds) = map.get("impact_bounds_seen") {
        match bounds {
            Value::Map(bounds) => {
                for (key, count) in bounds {
                    if !impact_key_ok(key) {
                        push(
                            issues,
                            scenario,
                            case,
                            Some(step.number),
                            format!("impact_bounds_seen key `{key}` is not table.group.removed|changed|inserted"),
                        );
                    }
                    if value_u64(count).is_none() {
                        push(
                            issues,
                            scenario,
                            case,
                            Some(step.number),
                            format!("impact_bounds_seen `{key}` is not an integer"),
                        );
                    }
                }
            }
            _ => push(issues, scenario, case, Some(step.number), "impact_bounds_seen is not a map"),
        }
    }
    let subject = scalar_at(map, "subject").unwrap_or("");
    if subject == "adopt" {
        check_adopts(scenario, case, step, map, issues);
    }
    if !must_be_complete(step) {
        return;
    }
    for missing in missing_fields(map) {
        push(
            issues,
            scenario,
            case,
            Some(step.number),
            format!("confirmation that counts is missing `{missing}`"),
        );
    }
    if let Some(required) = list_strings(step.expect(), "confirm_acks") {
        let acked = list_strings(Some(map), "reasons_acked").unwrap_or_default();
        for code in required {
            if !acked.iter().any(|item| item == &code) {
                push(
                    issues,
                    scenario,
                    case,
                    Some(step.number),
                    format!("reasons_acked does not cover `{code}`"),
                );
            }
        }
    }
}

fn check_adopts(
    scenario: &Scenario,
    case: &Case,
    step: &Step,
    confirmation: &BTreeMap<String, Value>,
    issues: &mut Vec<Issue>,
) {
    let Some(adopts) = list_at(&step.fields, "adopts") else {
        push(issues, scenario, case, Some(step.number), "adopt confirmation has no adopts list");
        return;
    };
    let mut labels = Vec::new();
    for item in adopts {
        let Some(map) = item.as_map() else {
            push(issues, scenario, case, Some(step.number), "adopt entry is not a map");
            continue;
        };
        labels.push(adopt_label(map));
    }
    let ids = match confirmation.get("adopt_ids") {
        Some(Value::List(items)) => items.iter().filter_map(value_string).collect::<Vec<_>>(),
        Some(Value::Scalar(text)) => vec![text.clone()],
        _ => Vec::new(),
    };
    if ids.len() != labels.len() {
        push(
            issues,
            scenario,
            case,
            Some(step.number),
            format!("adopt_ids has {} ids but adopts has {} entries", ids.len(), labels.len()),
        );
    }
    let mut left = ids.clone();
    let mut right = labels.clone();
    left.sort();
    right.sort();
    if left != right {
        push(
            issues,
            scenario,
            case,
            Some(step.number),
            format!("adopt_ids {left:?} do not match adopt labels {right:?}"),
        );
    }
    let expanded = expand_confirmations(step);
    if expanded.len() != ids.len() {
        push(
            issues,
            scenario,
            case,
            Some(step.number),
            format!("expanded {} confirmations from {} adopt ids", expanded.len(), ids.len()),
        );
    }
}

fn check_pending(scenario: &Scenario, case: &Case, step: &Step, issues: &mut Vec<Issue>) {
    let Some(expect) = step.expect() else {
        return;
    };
    let Some(value) = expect.get("pending") else {
        return;
    };
    let names = match value {
        Value::List(items) => items.iter().filter_map(value_string).collect::<Vec<_>>(),
        Value::Scalar(text) => vec![text.clone()],
        _ => {
            push(issues, scenario, case, Some(step.number), "pending is not a list");
            return;
        }
    };
    for name in names {
        if !known_pending(&name) {
            push(issues, scenario, case, Some(step.number), format!("unknown pending kind `{name}`"));
        }
    }
}

fn must_be_complete(step: &Step) -> bool {
    match step.expect_scalar("confirm_counts") {
        Some("true") => true,
        Some("false") => false,
        _ => {
            step.expect_scalar("verdict") == Some("allow")
                && step.expect_scalar("exit") == Some("0")
                && step.fields.contains_key("confirmation")
        }
    }
}

fn missing_fields(map: &BTreeMap<String, Value>) -> Vec<&'static str> {
    let mut need = vec![
        "kind",
        "reasons_acked",
        "max_severity",
        "impact_bounds_seen",
        "report_hash_seen",
        "change_digest_seen",
    ];
    match scalar_at(map, "kind").unwrap_or("") {
        "confirm" => {
            need.push("subject");
            if scalar_at(map, "signer").is_none() && !map.contains_key("signers") {
                need.push("signer");
            }
            if scalar_at(map, "subject") == Some("adopt") {
                need.push("adopt_ids");
            }
        }
        "suspend" => need.extend(["sig", "signer", "subject", "target", "by", "reason"]),
        "freeze" => need.extend(["sig", "signer", "reason", "freeze_epoch"]),
        _ => {}
    }
    need.into_iter().filter(|key| !map.contains_key(*key)).collect()
}

fn adopt_label(map: &BTreeMap<String, Value>) -> String {
    let id = scalar_at(map, "id").unwrap_or("");
    let field = scalar_at(map, "field").unwrap_or("");
    if field.is_empty() {
        id.to_string()
    } else {
        format!("{id}.{field}")
    }
}

fn step_of_bind(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("step-")?;
    let (number, tail) = rest.split_once('.')?;
    if tail.is_empty() {
        return None;
    }
    number.parse().ok()
}

fn list_strings(map: Option<&BTreeMap<String, Value>>, key: &str) -> Option<Vec<String>> {
    let map = map?;
    match map.get(key) {
        Some(Value::List(items)) => Some(items.iter().filter_map(value_string).collect()),
        Some(Value::Scalar(text)) => Some(vec![text.clone()]),
        _ => None,
    }
}

fn value_string(value: &Value) -> Option<String> {
    match value {
        Value::Scalar(text) => Some(text.clone()),
        _ => None,
    }
}

fn value_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Scalar(text) => text.parse().ok(),
        _ => None,
    }
}

fn token_ok(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn collect_binds(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Scalar(text) => {
            if let Some(name) = text.strip_prefix("bind ") {
                let name = name.trim();
                if !name.is_empty() {
                    out.push(name.to_string());
                }
            }
        }
        Value::List(items) => {
            for item in items {
                collect_binds(item, out);
            }
        }
        Value::Map(map) => {
            for item in map.values() {
                collect_binds(item, out);
            }
        }
    }
}

fn collect_refs(value: &Value, out: &mut Vec<String>) {
    let Value::Map(map) = value else {
        return;
    };
    for (key, child) in map {
        if REF_KEYS.contains(&key.as_str())
            && let Some(text) = value_string(child)
        {
            out.push(text);
        }
        collect_refs(child, out);
        if let Value::List(items) = child {
            for item in items {
                collect_refs(item, out);
            }
        }
    }
}

fn push(issues: &mut Vec<Issue>, scenario: &Scenario, case: &Case, step: Option<u64>, message: impl Into<String>) {
    let case_name = if case.name.is_empty() {
        "(implicit)".to_string()
    } else {
        case.name.clone()
    };
    issues.push(Issue {
        scenario: scenario.name().to_string(),
        case: case_name,
        step,
        message: message.into(),
    });
}

trait AsMap {
    fn as_map(&self) -> Option<&BTreeMap<String, Value>>;
}

impl AsMap for Value {
    fn as_map(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Map(map) => Some(map),
            _ => None,
        }
    }
}
