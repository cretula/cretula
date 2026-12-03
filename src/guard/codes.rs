// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Reason codes and their object shapes, dimension codes
//! and their projection, groups, metrics, reason keys, and bound
//! keys.

use super::{DOMAIN_CONFIRM_BOUND, DOMAIN_CONFIRM_REASON, bad, ce_bytes, field_ok, hex64_ok, id_ok, sha, str_value, table_ok, text_ok};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::Result;

/// Most dimensions of one table.
pub const MAX_DIMS: usize = 8;
/// Largest `Int` dimension code.
const DIM_INT_MAX: i64 = 9999;
/// Longest `Str` dimension code, in bytes.
const DIM_STR_MAX: usize = 32;
/// Most digit characters in a `Str` dimension code.
const DIM_DIGITS_MAX: usize = 4;
/// The control tables a reason may name: the four `0x02` tables and
/// `_reverts`, `_suspends`.
pub const CONTROL_TABLES: [&str; 6] = ["_guard", "_schema", "_policy", "_actors", "_reverts", "_suspends"];
/// Detector ids, in declaration order (not UTF-8 order).
pub const DETECTORS: [&str; 15] = [
    "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14", "a15",
];
const ANCHOR_TARGET: &str = "trust/anchor.vtx";

/// Severity, in rising order: `none` < `low` < `high` < `critical` <
/// `reject`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Nothing to sign.
    None,
    /// Low.
    Low,
    /// High.
    High,
    /// Critical.
    Critical,
    /// Refused; no confirmation helps.
    Reject,
}

impl Severity {
    /// All five, in rising order.
    pub const ALL: [Severity; 5] = [Severity::None, Severity::Low, Severity::High, Severity::Critical, Severity::Reject];

    /// The code in reports.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Severity::None => "none",
            Severity::Low => "low",
            Severity::High => "high",
            Severity::Critical => "critical",
            Severity::Reject => "reject",
        }
    }

    /// The severity of `code`.
    #[must_use]
    pub fn of_code(code: &str) -> Option<Severity> {
        Severity::ALL.into_iter().find(|s| s.code() == code)
    }

    /// Whether a confirmation may claim it (`low`, `high`, `critical`).
    #[must_use]
    pub fn confirmable(self) -> bool {
        matches!(self, Severity::Low | Severity::High | Severity::Critical)
    }
}

/// The object shapes of the reason codes. Each is a fixed pattern of the
/// three slots `[table, dims, target]`; an empty slot is `Null`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// `[Null, Null, Null]`.
    AllNull,
    /// `[table, dims, Null]`; dims is a list (possibly empty), never `Null`.
    Group,
    /// `[table, Null, Null]`.
    Table,
    /// `[table, Null, top-level field name]`.
    Field,
    /// `["_canary", Null, record id]`.
    Canary,
    /// `[Null, Null, "trust/anchor.vtx"]`.
    Anchor,
    /// `[Null, Null, nominal actor]`.
    Actor,
    /// `[control table, Null, row id]`.
    Control,
    /// `["_guard", Null, "freeze"]`.
    GuardFreeze,
    /// `["_guard", Null, "limits"]`.
    GuardLimits,
    /// `["_sessions", Null, 64 hex session id]`.
    Session,
    /// `["_claims", Null, 64 hex claim id]`.
    Claim,
    /// `["_grants", Null, 64 hex grant id]`.
    Grant,
    /// `["_guard", Null, invariant rule id]`.
    InvRule,
}

struct CodeDef {
    code: &'static str,
    shapes: &'static [Shape],
    raw: &'static [Severity],
    confirmable: bool,
}

const LOW: &[Severity] = &[Severity::Low];
const HIGH: &[Severity] = &[Severity::High];
const CRIT: &[Severity] = &[Severity::Critical];
const REJ: &[Severity] = &[Severity::Reject];
const LOW_HIGH: &[Severity] = &[Severity::Low, Severity::High];
const LOW_REJ: &[Severity] = &[Severity::Low, Severity::Reject];
const LOW_HIGH_REJ: &[Severity] = &[Severity::Low, Severity::High, Severity::Reject];

const ALL_NULL: &[Shape] = &[Shape::AllNull];
const GROUP: &[Shape] = &[Shape::Group];
const TABLE: &[Shape] = &[Shape::Table];
const FIELD: &[Shape] = &[Shape::Field];
const TABLE_OR_NULL: &[Shape] = &[Shape::Table, Shape::AllNull];
const CONTROL: &[Shape] = &[Shape::Control];
const GRANT: &[Shape] = &[Shape::Grant];

const fn ok(code: &'static str, shapes: &'static [Shape], raw: &'static [Severity]) -> CodeDef {
    CodeDef { code, shapes, raw, confirmable: true }
}

const fn no(code: &'static str, shapes: &'static [Shape]) -> CodeDef {
    CodeDef { code, shapes, raw: REJ, confirmable: false }
}

const CODES: [CodeDef; 89] = [
    ok("a1-blast-radius", ALL_NULL, LOW_HIGH_REJ),
    ok("a1-group-churn", GROUP, LOW),
    ok("a1-unverified", ALL_NULL, HIGH),
    ok("a2-sudden-drop", GROUP, LOW),
    ok("a2-group-zeroed", GROUP, HIGH),
    ok("a2-coverage-loss", TABLE, LOW),
    ok("a2-unverified", TABLE_OR_NULL, LOW),
    ok("a3-fields-cleared", FIELD, LOW),
    ok("a3-protected-field", FIELD, REJ),
    ok("a3-unverified", TABLE_OR_NULL, HIGH),
    ok("a4-replacement-char", FIELD, REJ),
    ok("a4-mojibake", FIELD, REJ),
    ok("a4-technical-garble", FIELD, LOW),
    ok("a4-format-residue", FIELD, LOW),
    ok("a4-script-drift", FIELD, LOW),
    ok("a4-unverified", TABLE_OR_NULL, HIGH),
    ok("a5-duplicate-exact", TABLE, LOW),
    ok("a5-duplicate-near", TABLE, LOW),
    ok("a5-template-prefix", TABLE, LOW),
    ok("a5-unverified", TABLE_OR_NULL, LOW),
    ok("a6-new-combination", GROUP, LOW),
    ok("a6-unverified", TABLE_OR_NULL, LOW),
    ok("a7-trust-loss", ALL_NULL, HIGH),
    ok("a7-tidy-reviews", ALL_NULL, LOW),
    ok("a7-unverified", ALL_NULL, LOW),
    ok("a8-truncation-spike", FIELD, LOW),
    ok("a8-unverified", TABLE_OR_NULL, LOW),
    ok("a9-canary", &[Shape::Canary], CRIT),
    ok("a9-unverified", &[Shape::Canary, Shape::Table, Shape::AllNull], LOW),
    ok("a10-rule-loosened", CONTROL, CRIT),
    ok("a10-rule-tightened", CONTROL, HIGH),
    ok("a10-actors-changed", CONTROL, CRIT),
    ok("a10-trust-anchor", &[Shape::Anchor], CRIT),
    ok("a10-revert-removed", CONTROL, CRIT),
    ok("a10-suspend-lift", CONTROL, HIGH),
    ok("a10-unfreeze", &[Shape::GuardFreeze], CRIT),
    ok("a10-capacity", &[Shape::GuardLimits], LOW),
    ok("a10-unverified", &[Shape::Control, Shape::Table, Shape::AllNull], LOW),
    ok("a11-model-residue", FIELD, REJ),
    ok("a11-unverified", TABLE_OR_NULL, HIGH),
    ok("a12-scope-violation", TABLE, LOW_REJ),
    ok("a12-scope-undeclared", ALL_NULL, LOW),
    ok("a12-unverified", TABLE_OR_NULL, LOW_HIGH),
    ok("a13-unattributed", TABLE, LOW),
    ok("a13-unverified", TABLE_OR_NULL, LOW),
    ok("a14-rate", &[Shape::Actor], HIGH),
    ok("a14-unverified", &[Shape::Actor], LOW),
    ok("a15-cumulative-drift", GROUP, LOW_HIGH),
    ok("a15-unverified", TABLE_OR_NULL, LOW),
    ok("revert-attribution-collapsed", FIELD, LOW),
    ok("restore-own", ALL_NULL, LOW),
    ok("restore-others", ALL_NULL, HIGH),
    no("nonce-reissue", TABLE),
    no("declaration-mismatch", TABLE),
    no("undeclared-delete", TABLE),
    no("duplicate-id", TABLE),
    no("replace-missing-required", TABLE),
    no("append-only", TABLE),
    no("purge-target-reintroduced", TABLE),
    no("dimension-value", FIELD),
    no("no-intent", ALL_NULL),
    no("stale", ALL_NULL),
    no("store-frozen", ALL_NULL),
    no("purge-pending", ALL_NULL),
    no("purge-closes-pending", ALL_NULL),
    no("purge-output-hit", ALL_NULL),
    no("host-unverified", ALL_NULL),
    no("guard-freeze-direct", &[Shape::GuardFreeze]),
    no("control-row-invalid", CONTROL),
    no("purge-active-control", CONTROL),
    no("session-suspended", &[Shape::Session]),
    no("claim-future", &[Shape::Claim]),
    no("grant-missing", GRANT),
    no("grant-masked", GRANT),
    no("grant-mismatch", GRANT),
    no("grant-unsigned", GRANT),
    no("grant-bad-signature", GRANT),
    no("grant-role", GRANT),
    no("grant-same-step", GRANT),
    no("grant-expired", GRANT),
    no("grant-expiring", GRANT),
    no("grant-voided", GRANT),
    no("grant-exceeded-insert", GRANT),
    no("grant-exceeded-modify", GRANT),
    no("grant-exceeded-delete", GRANT),
    no("grant-exceeded-level", GRANT),
    no("grant-exceeded-loss", GRANT),
    no("inv-violated", &[Shape::InvRule]),
    no("inv-unverified", &[Shape::InvRule]),
];

fn def(code: &str) -> Option<&'static CodeDef> {
    CODES.iter().find(|d| d.code == code)
}

/// Every reason code of the closed table, in declaration order.
pub fn reason_codes() -> impl Iterator<Item = &'static str> {
    CODES.iter().map(|d| d.code)
}

/// Whether `code` may be confirmed. `None` when the code is not in the
/// table.
#[must_use]
pub fn is_confirmable(code: &str) -> Option<bool> {
    def(code).map(|d| d.confirmable)
}

/// The shapes `code` allows. `None` when the code is not in the table.
#[must_use]
pub fn code_shapes(code: &str) -> Option<&'static [Shape]> {
    def(code).map(|d| d.shapes)
}

/// The raw severities `code` may have. An unconfirmable code has only
/// `reject`, in all three severity columns.
#[must_use]
pub fn raw_severities(code: &str) -> Option<&'static [Severity]> {
    def(code).map(|d| d.raw)
}

pub(crate) fn code_is_confirmable(code: &str) -> bool {
    def(code).is_some_and(|d| d.confirmable)
}

/// Whether `v` is a dimension code: `Null`, `Bool`, `Int` 0 to 9999, or a
/// `Str` of 1 to 32 bytes matching `^[a-z0-9]+([-_.][a-z0-9]+)*$` with at
/// most four digits.
#[must_use]
pub fn dim_code_ok(v: &Value) -> bool {
    match v {
        Value::Null | Value::Bool(_) => true,
        Value::Int(n) => (0..=DIM_INT_MAX).contains(n),
        Value::Str(s) => dim_str_ok(s),
        _ => false,
    }
}

fn dim_str_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > DIM_STR_MAX {
        return false;
    }
    let mut after_sep = true;
    let mut digits = 0;
    for b in s.bytes() {
        match b {
            b'a'..=b'z' => after_sep = false,
            b'0'..=b'9' => {
                after_sep = false;
                digits += 1;
            }
            b'-' | b'_' | b'.' => {
                if after_sep {
                    return false;
                }
                after_sep = true;
            }
            _ => return false,
        }
    }
    !after_sep && digits <= DIM_DIGITS_MAX
}

/// Projects one dimension field: absent or `Null` gives `Null`,
/// a dimension code gives itself, anything else (a scalar outside the
/// domain, a list, a map) gives `Null`. A version whose content cannot be
/// read has no dimension list at all; the caller writes `Null` for the
/// whole list.
#[must_use]
pub fn dim_project(v: Option<&Value>) -> Value {
    match v {
        Some(v) if dim_code_ok(v) => v.clone(),
        _ => Value::Null,
    }
}

pub(crate) fn dims_ok(dims: &[Value]) -> bool {
    dims.len() <= MAX_DIMS && dims.iter().all(dim_code_ok)
}

fn rule_id_ok(s: &str) -> bool {
    let detector_like = s.len() > 1 && s.starts_with('a') && s.bytes().skip(1).all(|b| b.is_ascii_digit());
    text_ok(s) && !detector_like
}

pub(crate) fn rule_id_check(s: &str) -> Result<()> {
    if !rule_id_ok(s) {
        return Err(bad("invariant rule id is empty, has NUL, or looks like a detector id"));
    }
    Ok(())
}

fn shape_fits(shape: Shape, table: Option<&str>, dims: Option<&[Value]>, target: Option<&str>) -> bool {
    let fixed = |t: &str, want: &str| table == Some(t) && dims.is_none() && target == Some(want);
    let table_target = |t: &str, ok: fn(&str) -> bool| table == Some(t) && dims.is_none() && target.is_some_and(ok);
    match shape {
        Shape::AllNull => table.is_none() && dims.is_none() && target.is_none(),
        Shape::Group => table.is_some_and(table_ok) && dims.is_some_and(dims_ok) && target.is_none(),
        Shape::Table => table.is_some_and(table_ok) && dims.is_none() && target.is_none(),
        Shape::Field => table.is_some_and(table_ok) && dims.is_none() && target.is_some_and(field_ok),
        Shape::Canary => table_target("_canary", id_ok),
        Shape::Anchor => table.is_none() && dims.is_none() && target == Some(ANCHOR_TARGET),
        Shape::Actor => table.is_none() && dims.is_none() && target.is_some_and(text_ok),
        Shape::Control => {
            table.is_some_and(|t| CONTROL_TABLES.contains(&t)) && dims.is_none() && target.is_some_and(id_ok)
        }
        Shape::GuardFreeze => fixed("_guard", "freeze"),
        Shape::GuardLimits => fixed("_guard", "limits"),
        Shape::Session => table_target("_sessions", hex64_ok),
        Shape::Claim => table_target("_claims", hex64_ok),
        Shape::Grant => table_target("_grants", hex64_ok),
        Shape::InvRule => table_target("_guard", rule_id_ok),
    }
}

/// One reason instance: `List[Str code, Int 1, List[table or Null, dims or
/// Null, target or Null]]`. Only shapes of the closed table can be built
/// or read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReasonInstance {
    code: &'static str,
    table: Option<String>,
    dims: Option<Vec<Value>>,
    target: Option<String>,
}

impl ReasonInstance {
    /// An instance of `code` with object `[table, dims, target]`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a code outside the table or an object
    /// no shape of the code allows.
    pub fn new(code: &str, table: Option<&str>, dims: Option<Vec<Value>>, target: Option<&str>) -> Result<Self> {
        let Some(d) = def(code) else {
            return Err(bad(&format!("reason code {code:?} is not in the closed table")));
        };
        if !d.shapes.iter().any(|s| shape_fits(*s, table, dims.as_deref(), target)) {
            return Err(bad(&format!("object does not fit the shape of {code}")));
        }
        Ok(Self {
            code: d.code,
            table: table.map(str::to_owned),
            dims,
            target: target.map(str::to_owned),
        })
    }

    /// The code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// First object slot.
    #[must_use]
    pub fn table(&self) -> Option<&str> {
        self.table.as_deref()
    }

    /// Second object slot.
    #[must_use]
    pub fn dims(&self) -> Option<&[Value]> {
        self.dims.as_deref()
    }

    /// Third object slot.
    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target.as_deref()
    }

    /// The object `List[table, dims, target]`.
    #[must_use]
    pub fn object_value(&self) -> Value {
        Value::List(vec![
            self.table.as_deref().map_or(Value::Null, str_value),
            self.dims.clone().map_or(Value::Null, Value::List),
            self.target.as_deref().map_or(Value::Null, str_value),
        ])
    }

    /// The instance value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        Value::List(vec![str_value(self.code), Value::Int(1), self.object_value()])
    }

    /// Reads an instance value.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for any other shape, a version other than
    /// 1, or an object the code does not allow.
    pub fn from_value(v: &Value) -> Result<Self> {
        let shape = || bad("reason instance is not List[Str, Int, List[3]]");
        let Value::List(items) = v else { return Err(shape()) };
        let [Value::Str(code), Value::Int(version), Value::List(obj)] = items.as_slice() else {
            return Err(shape());
        };
        if *version != 1 {
            return Err(bad("reason instance version is not 1"));
        }
        let [s0, s1, s2] = obj.as_slice() else { return Err(shape()) };
        let table = match s0 {
            Value::Null => None,
            Value::Str(s) => Some(s.as_str()),
            _ => return Err(shape()),
        };
        let dims = match s1 {
            Value::Null => None,
            Value::List(d) => Some(d.clone()),
            _ => return Err(shape()),
        };
        let target = match s2 {
            Value::Null => None,
            Value::Str(s) => Some(s.as_str()),
            _ => return Err(shape()),
        };
        Self::new(code, table, dims, target)
    }

    /// `SHA256("cretula/v1/confirm-reason\0" || CE(instance))`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when the value does not encode.
    pub fn key(&self) -> Result<Hash> {
        Ok(sha(&[DOMAIN_CONFIRM_REASON, &ce_bytes(&self.to_value())?]))
    }

    pub(crate) fn sort_key(&self) -> Result<(Vec<u8>, i64, Vec<u8>)> {
        Ok((self.code.as_bytes().to_vec(), 1, ce_bytes(&self.object_value())?))
    }
}

/// A group: `List[Str table, List dims]`, or `List[Str table, Null]` when
/// the content could not be read (group unknown).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupKey {
    /// Table.
    pub table: String,
    /// Projected dimension codes; `None` is the unknown group.
    pub dims: Option<Vec<Value>>,
}

impl GroupKey {
    /// A group of `table`.
    #[must_use]
    pub fn new(table: &str, dims: Option<Vec<Value>>) -> Self {
        Self {
            table: table.to_owned(),
            dims,
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        if !table_ok(&self.table) {
            return Err(bad("group table must be 1 to 128 bytes without NUL"));
        }
        if self.dims.as_deref().is_some_and(|d| !dims_ok(d)) {
            return Err(bad("group dimensions are not up to 8 dimension codes"));
        }
        Ok(())
    }

    pub(crate) fn second(&self) -> Value {
        self.dims.clone().map_or(Value::Null, Value::List)
    }

    /// The group value.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a bad table name or dimension list.
    pub fn to_value(&self) -> Result<Value> {
        self.check()?;
        Ok(Value::List(vec![str_value(&self.table), self.second()]))
    }

    /// `(table in UTF-8 order, CE of the second slot)`.
    pub(crate) fn sort_key(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((self.table.as_bytes().to_vec(), ce_bytes(&self.second())?))
    }
}

/// The eight impact metrics: four per group, four global.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Metric {
    /// Records inserted into the group.
    Inserted,
    /// Records changed in place, or moved out.
    Changed,
    /// Records removed.
    Removed,
    /// Records moved in from another group.
    MovedIn,
    /// Trust loss weight (global).
    LossWeight,
    /// Records that dropped a trust level (global).
    RecordsDropped,
    /// Audits invalidated (global).
    AuditsInvalidated,
    /// Export bytes (global).
    ExportBytes,
}

impl Metric {
    /// All eight.
    pub const ALL: [Metric; 8] = [
        Metric::Inserted,
        Metric::Changed,
        Metric::Removed,
        Metric::MovedIn,
        Metric::LossWeight,
        Metric::RecordsDropped,
        Metric::AuditsInvalidated,
        Metric::ExportBytes,
    ];

    /// The code in bound keys.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Metric::Inserted => "inserted",
            Metric::Changed => "changed",
            Metric::Removed => "removed",
            Metric::MovedIn => "moved_in",
            Metric::LossWeight => "loss_weight",
            Metric::RecordsDropped => "records_dropped",
            Metric::AuditsInvalidated => "audits_invalidated",
            Metric::ExportBytes => "export_bytes",
        }
    }

    /// Whether the metric is per group.
    #[must_use]
    pub fn per_group(self) -> bool {
        matches!(self, Metric::Inserted | Metric::Changed | Metric::Removed | Metric::MovedIn)
    }
}

/// `SHA256("cretula/v1/confirm-bound\0" || CE(List[group or Null, Str
/// metric]))`.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when a per-group metric has no group, a
/// global metric has one, or the group is bad.
pub fn bound_key(group: Option<&GroupKey>, metric: Metric) -> Result<Hash> {
    let g = match (group, metric.per_group()) {
        (Some(g), true) => g.to_value()?,
        (None, false) => Value::Null,
        _ => return Err(bad("metric and group do not match")),
    };
    let v = Value::List(vec![g, str_value(metric.code())]);
    Ok(sha(&[DOMAIN_CONFIRM_BOUND, &ce_bytes(&v)?]))
}
