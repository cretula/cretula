// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Guard formats: the
//! bytes that go into `change_digest`, the 22-key report, reason and bound
//! keys, invariant instance keys, confirmation bodies, and `budget.bytes`.
//!
//! ```text
//! change_digest   = SHA256("cretula/v1/change\0"        || CE(Map{version, op_kind, op_params, changes}))
//! op_params       = SHA256("cretula/v1/change-params\0" || CE(P))
//! report_hash     = SHA256("cretula/v1/report\0"        || report body)
//! reason key      = SHA256("cretula/v1/confirm-reason\0" || CE(List[code, 1, List[table, dims, target]]))
//! bound key       = SHA256("cretula/v1/confirm-bound\0"  || CE(List[group or Null, Str metric]))
//! instance key    = SHA256("cretula/v1/inv-instance\0"   || CE(L))
//! ```
//!
//! Every function here is pure. Materialization and counting work on an
//! in-memory record map ([`materialize()`]); detectors and the gate that
//! writes reports are later stages and build on these types.
//!
//! # Orders
//!
//! Three comparators only: UTF-8 order (raw bytes, a shorter prefix first),
//! numeric order, and CE order (UTF-8 order of `CE(value)`). `Null` sorts
//! before any string. Every list is strictly ascending. An encoder either
//! aggregates (the lists marked "dedupe") or returns
//! [`Error::Invalid`] on a repeated key; a decoder checks the stored order.

pub mod authorization;
mod budget;
mod change;
mod codes;
mod confirm;
mod control;
mod detect;
pub mod defaults;
pub mod emergency;
pub mod erase;
pub mod estimate;
/// The in-lock gate and the local write entry.
#[cfg(feature = "store")]
pub mod gate;
pub mod grant;
/// Fixed local input and the verified preview basis.
#[cfg(feature = "store")]
pub mod local_write;
pub mod hard_reject;
pub mod invariant;
mod materialize;
mod report;
pub mod revert;

pub use budget::{BudgetRow, budget_bytes, inv_instance_key, record_len, unique_instance_key, violation_key};
pub use change::{
    CHANGE_MAP_HEAD, Change, OpKind, change_digest, change_map, collect_revert_sessions, nominal_session_id,
    normalize_changes, op_params_hash, op_params_value,
};
pub use codes::{
    CONTROL_TABLES, DETECTORS, GroupKey, MAX_DIMS, Metric, ReasonInstance, Severity, Shape, bound_key, code_shapes,
    dim_code_ok, dim_project, is_confirmable, raw_severities, reason_codes,
};
pub use confirm::{
    CONFIRM_BODY_MAX, CONFIRM_KEYS, CONFIRM_PAIR_MISSING, ConfirmBody, ConfirmStatus, Impact, MAX_BOUND_PAIRS,
    MAX_REASONS_ACKED, confirm_claim, without_own_session_header,
};
pub use control::{
    ACTORS_TABLE, BUILTIN_RULES, ControlRow, DetectorsRow, Direction, FreezeRow, GATED_TABLES, GUARD_ROW_IDS,
    GUARD_TABLE, GuardConfig, GuardRow, LexiconRow, LimitsRow, POLICY_TABLE, Profile, RULE_ID_MAX, RecycleRow,
    RetentionRow, SCHEMA_TABLE, builtin_check, compare_control, decode_control, release_controls, retention_ge_window,
    schema_fields,
};
pub use detect::{
    A1_HIGH, A1_LOW, A1_REJECT, A4_SCRIPT_PCT, A14_LIMIT, A14_WINDOW_MS, DetectInput, Detection, DriftGroup, DriftInput,
    LANG_FIELD, LEVEL_WEIGHT, Levels, Missing, RateInput, Review, Scope, ScopeFn, ScopeQuery, ScriptBaseline,
    TrustInputs, detect, dominant_script, grade_level,
};
#[cfg(feature = "raw")]
pub use detect::detect_a5;
pub use materialize::{
    Committer, Dims, Key, Materialized, Nominal, Overlay, Row, RowKind, Snapshot, Version, WriteOp, apply_ops,
    budget_of, excluded, group_impacts, group_of, materialize,
};
pub use report::{
    Aggregate, Budget, Drift, DriftRow, Entry, ExportKind, ExportRow, FieldRow, GrantStatus, GrantSummary, GroupRow, Hit,
    InvariantRow, InvariantStatus, Op, OpArgs, PolicyRoots, REPORT_KEYS, REPORT_MAX_BYTES, Rate, ReasonRow, Report,
    SAMPLE_BUDGETS, Sample, TrustSummary, Unparseable, UnverifiedCause, UnverifiedRow, Verdict, aggregate_reason_hits,
    decode_report, encode_report, load_report_record, projected_policy, projected_root, projected_trust_view,
    report_hash, report_id,
};

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;

/// Domain of `change_digest`.
pub const DOMAIN_CHANGE: &[u8] = b"cretula/v1/change\0";
/// Domain of the operation parameters inside `change_digest`.
pub const DOMAIN_CHANGE_PARAMS: &[u8] = b"cretula/v1/change-params\0";
/// Domain of `report_hash`.
pub const DOMAIN_REPORT: &[u8] = b"cretula/v1/report\0";
/// Domain of reason keys (`reasons_acked`).
pub const DOMAIN_CONFIRM_REASON: &[u8] = b"cretula/v1/confirm-reason\0";
/// Domain of bound keys (`impact_bounds_seen`).
pub const DOMAIN_CONFIRM_BOUND: &[u8] = b"cretula/v1/confirm-bound\0";
/// Domain of invariant instance keys.
pub const DOMAIN_INV_INSTANCE: &[u8] = b"cretula/v1/inv-instance\0";

pub(crate) fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

pub(crate) fn bad(what: &str) -> Error {
    Error::invalid(&format!("guard: {what}"))
}

pub(crate) fn ce_bytes(v: &Value) -> Result<Vec<u8>> {
    ce::encode(v).map_err(|e| bad(&format!("value does not encode: {e}")))
}

pub(crate) fn text_ok(s: &str) -> bool {
    !s.is_empty() && !s.contains('\0')
}

pub(crate) fn table_ok(s: &str) -> bool {
    text_ok(s) && s.len() <= 128
}

pub(crate) fn id_ok(s: &str) -> bool {
    text_ok(s) && s.len() <= 512
}

pub(crate) fn field_ok(s: &str) -> bool {
    text_ok(s) && s != "_k" && s.len() <= 255
}

pub(crate) fn hex64_ok(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn nn(n: i64, what: &str) -> Result<i64> {
    if n < 0 {
        return Err(bad(&format!("{what} is negative")));
    }
    Ok(n)
}

pub(crate) fn str_value(s: &str) -> Value {
    Value::Str(s.to_owned())
}

pub(crate) fn hash_value(h: &Hash) -> Value {
    Value::Bytes(h.0.to_vec())
}

/// Sorts `items` by `key` and rejects two equal keys.
pub(crate) fn strict_sort<T, K: Ord>(items: Vec<T>, key: impl Fn(&T) -> K) -> Result<Vec<T>> {
    let mut keyed: Vec<(K, T)> = items.into_iter().map(|t| (key(&t), t)).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(bad("list has a repeated key"));
    }
    Ok(keyed.into_iter().map(|(_, t)| t).collect())
}

/// Sorts `items` by `key` and keeps one of each equal item.
pub(crate) fn dedupe_sort<T: PartialEq, K: Ord>(items: Vec<T>, key: impl Fn(&T) -> K) -> Result<Vec<T>> {
    let mut keyed: Vec<(K, T)> = items.into_iter().map(|t| (key(&t), t)).collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    keyed.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    if keyed.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(bad("list has a repeated key"));
    }
    Ok(keyed.into_iter().map(|(_, t)| t).collect())
}
