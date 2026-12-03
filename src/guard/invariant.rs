// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Declarative invariants: the affected closure of a step, the full
//! evaluation it must agree with, violation keys and magnitudes, the
//! missing-input matrix, report key 16 rows, and the revert comparison.
//!
//! Rule rows live in `_guard` as `inv-<rule id>`; their format,
//! and the rule id grammar (1 to 128 bytes, not a fixed row name, not a
//! built-in rule), belong to the `guard::control` decoder. Here rules come
//! in as typed [`Rule`] values and nothing decodes a control row;
//! [`Rule::check`] only checks what evaluation needs. The `inv-*` reason
//! object stays `["_guard", Null, rule id]`.
//!
//! # Units and keys
//!
//! A rule is judged unit by unit; a unit gives at most one violation. Keys
//! are [`inv_instance_key`] of `L`, taken from the judged root only.
//!
//! | kind | unit | `L` | magnitude |
//! |---|---|---|---|
//! | `not_empty`, `forbid_field`, `ref_exists` | one record of the rule table | `[table, id, field]` | 1 |
//! | `unique` | readable records whose scope fields and target have equal `CE` | `[table, smallest id]` | members − 1 |
//! | `min_count`, `max_count` | one projected group | `[table, projected dims]` | provable shortfall or excess |
//!
//! `unique` judges readable records only and compares raw values (no
//! projection): each scope field and the target are encoded to `CE` one by
//! one and framed by length, so any legal field value works; a missing
//! scope field is `Null`; a missing or `Null` target never joins; the
//! smallest id is in UTF-8 order. Count rules group by [`dim_project`]ed
//! values, so two out-of-domain values share one group and one instance;
//! the groups are those known in the root plus `required` (an unlisted
//! group deleted to zero is A2's), and a record with no readable content
//! counts in the unknown `u`, never as the group `[]`.
//!
//! # Closure
//!
//! The units a step can change: every written record of a record rule;
//! for `ref_exists`, the records that may reference a target key whose
//! presence changed (reverse references: a trusted reverse index, or a
//! scan that also takes every unreadable record, since its reference
//! cannot be ruled out); the buckets of the old and new readable versions
//! of a `unique` table; the old and new groups of a count table, and every
//! group when a written version is unreadable (the unknown count moved).
//! A rule in `new_rules` is judged on every unit. A closure is bound to
//! the whole rule it was built for. [`maintain`] of a full outcome and a
//! step outcome equals the full outcome of the new root.
//!
//! Indexes are typed fixtures: [`Materials`] says what exists, and the
//! in-memory lookups stand for them; nothing here measures invariant speed.
//!
//! # Missing inputs
//!
//! | rule | unreadable version (`Masked`, `Held`) | no facet index | no reverse-reference material |
//! |---|---|---|---|
//! | `not_empty`, `forbid_field` | that record: unverified (`masked-input`) | decidable (point read) | not used |
//! | `ref_exists` | referencing record: unverified (`masked-input`), also when it is unchanged but a target it may name lost or gained its leaf and no trusted reverse index rules it out; target: decidable (presence only; a content change of a target keeps its leaf) | decidable (point lookup) | scan the rule table within `scan_limit`, else unverified (`missing-input`) |
//! | `unique` | never joins a group: decidable | scan within `scan_limit`, else unverified (`no-index`) | not used |
//! | `min_count` | counted as unknown `u`: `c ≥ min` ok, `c + u < min` violated, else unverified (`masked-input`) | as `unique` | not used |
//! | `max_count` | counted as unknown `u`: `c > max` violated, `c + u > max` unverified (`masked-input`), else ok; the unknown records alone over `max` are unverified | as `unique` | not used |
//!
//! A rule in `new_rules` scans its whole table: more rows than
//! `scan_limit` is unverified (`resource-limit`). A hard rule that is
//! violated or unverified gives `inv-violated` or `inv-unverified`, both
//! reject; a soft rule only reports (key 16 and key 18).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::budget::{inv_instance_key, unique_instance_key};
use super::codes::{MAX_DIMS, ReasonInstance, Severity, dim_project, dims_ok, rule_id_check};
use super::materialize::{Key, Overlay, Snapshot, Version};
use super::report::{Hit, InvariantRow, InvariantStatus, SAMPLE_BUDGETS, Sample, UnverifiedCause, UnverifiedRow};
use super::{bad, ce_bytes, field_ok, str_value, table_ok};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::Result;
use crate::record::Record;

/// First slot of the `inv-*` reason objects.
const REASON_TABLE: &str = "_guard";

/// Hard rules reject; soft rules only report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    /// Violated or unverified rejects.
    Hard,
    /// Reported in keys 16 and 18 only.
    Soft,
}

/// The closed rule kinds of this module. Field names are top-level, except
/// that `unique` also reads a nested map entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleKind {
    /// The field exists and is not `Null`, `""`, an empty list, or an
    /// empty map.
    NotEmpty {
        /// Field.
        field: String,
    },
    /// The field does not exist.
    ForbidField {
        /// Field.
        field: String,
    },
    /// A present, non-`Null` field is a `Str` naming a present record of
    /// `target` (any version, readable or not).
    RefExists {
        /// Referencing field.
        field: String,
        /// Target table.
        target: String,
    },
    /// No two readable records share the `CE` of every scope field and of
    /// the target field. A dotted name with no top-level field of that name
    /// reads nested maps (`body.text`).
    Unique {
        /// Target field.
        field: String,
        /// Scope fields.
        scope: Vec<String>,
    },
    /// Each group has at least `min` records. Groups: those present in the
    /// root and those listed in `required`.
    MinCount {
        /// Dimension fields.
        dims: Vec<String>,
        /// Least count.
        min: i64,
        /// Groups judged even when empty (projected dimension codes).
        required: Vec<Vec<Value>>,
    },
    /// Each group has at most `max` records.
    MaxCount {
        /// Dimension fields.
        dims: Vec<String>,
        /// Largest count.
        max: i64,
    },
}

/// One invariant rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Rule id; never `^a[0-9]+$`.
    pub id: String,
    /// The table it guards.
    pub table: String,
    /// Hard or soft.
    pub strength: Strength,
    /// What it asks.
    pub kind: RuleKind,
}

impl Rule {
    /// Checks names, counts, and required groups.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] for a bad rule id, table, or field name,
    /// more than 8 dimensions, a negative bound, or a required group that
    /// is not a list of dimension codes of the declared width.
    pub fn check(&self) -> Result<()> {
        rule_id_check(&self.id)?;
        if !table_ok(&self.table) {
            return Err(bad("invariant table breaks the table rules"));
        }
        let ok = match &self.kind {
            RuleKind::NotEmpty { field } | RuleKind::ForbidField { field } => field_ok(field),
            RuleKind::RefExists { field, target } => field_ok(field) && table_ok(target),
            RuleKind::Unique { field, scope } => field_ok(field) && scope.iter().all(|s| field_ok(s)),
            RuleKind::MinCount { dims, min, required } => {
                count_dims_ok(dims)
                    && *min >= 0
                    && required.iter().all(|g| g.len() == dims.len() && dims_ok(g))
            }
            RuleKind::MaxCount { dims, max } => count_dims_ok(dims) && *max >= 0,
        };
        if !ok {
            return Err(bad("invariant rule has a bad field, bound, or group"));
        }
        Ok(())
    }

    fn class(&self) -> Class {
        match self.kind {
            RuleKind::NotEmpty { .. } | RuleKind::ForbidField { .. } | RuleKind::RefExists { .. } => Class::Record,
            RuleKind::Unique { .. } => Class::Unique,
            RuleKind::MinCount { .. } | RuleKind::MaxCount { .. } => Class::Count,
        }
    }

    fn sample_field(&self) -> Option<&str> {
        match &self.kind {
            RuleKind::NotEmpty { field }
            | RuleKind::ForbidField { field }
            | RuleKind::RefExists { field, .. }
            | RuleKind::Unique { field, .. } => Some(field),
            RuleKind::MinCount { .. } | RuleKind::MaxCount { .. } => None,
        }
    }
}

fn count_dims_ok(dims: &[String]) -> bool {
    dims.len() <= MAX_DIMS && dims.iter().all(|d| field_ok(d))
}

/// A trusted reverse-reference index of one `(table, field)`: target id →
/// the ids of every record of the table whose field names it, readable or
/// not (the index was written when the content could be read).
pub type ReverseIndex = BTreeMap<String, BTreeSet<String>>;

/// The `scan_limit` of every local judgement, with no facet index: the
/// formal gate (`guard::gate`), the local write (`guard::local_write`),
/// and the `inv-kw-lang-floor` load proof
/// (`estimate::KW_LANG_FLOOR_SCAN_LIMIT`) all read this one value.
pub(crate) const SCAN_LIMIT: usize = 16_384;

/// What a step may read besides the roots themselves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Materials {
    /// Tables whose facet index covers the judged root.
    pub indexed: BTreeSet<String>,
    /// Trusted reverse-reference indexes by `(table, field)`, for the
    /// judged root.
    pub reverse: BTreeMap<(String, String), ReverseIndex>,
    /// Most rows one brute-force table scan may read.
    pub scan_limit: usize,
}

impl Materials {
    /// No index, no reverse material, and scans of any size.
    #[must_use]
    pub fn scan_all() -> Self {
        Self {
            scan_limit: usize::MAX,
            ..Self::default()
        }
    }
}

/// A root as rules read it: a snapshot, optionally with a step overlay.
#[derive(Clone, Copy, Debug)]
pub struct Root<'a> {
    base: &'a Snapshot,
    overlay: Option<&'a Overlay>,
}

impl<'a> Root<'a> {
    /// The snapshot itself.
    #[must_use]
    pub fn of(base: &'a Snapshot) -> Self {
        Self { base, overlay: None }
    }

    /// `base` with `overlay` on top (the operation root).
    #[must_use]
    pub fn with(base: &'a Snapshot, overlay: &'a Overlay) -> Self {
        Self {
            base,
            overlay: Some(overlay),
        }
    }

    fn get(&self, key: &Key) -> Option<&'a Version> {
        if let Some(o) = self.overlay
            && let Some(v) = o.get(key)
        {
            return v.as_ref();
        }
        self.base.get(key)
    }

    /// Rows of `table`, counted by key only (no content is read).
    fn row_count(&self, table: &str) -> usize {
        let from = (table.to_owned(), String::new());
        let mut n = self.base.range(from.clone()..).take_while(|((t, _), _)| t == table).count();
        if let Some(o) = self.overlay {
            for ((t, id), v) in o.range(from..).take_while(|((t, _), _)| t == table) {
                let before = self.base.contains_key(&(t.clone(), id.clone()));
                match (before, v.is_some()) {
                    (false, true) => n += 1,
                    (true, false) => n -= 1,
                    _ => {}
                }
            }
        }
        n
    }

    fn rows(&self, table: &str) -> BTreeMap<&'a str, &'a Version> {
        let from = (table.to_owned(), String::new());
        let mut out = BTreeMap::new();
        for ((t, id), v) in self.base.range(from.clone()..) {
            if t != table {
                break;
            }
            out.insert(id.as_str(), v);
        }
        if let Some(o) = self.overlay {
            for ((t, id), v) in o.range(from..) {
                if t != table {
                    break;
                }
                match v {
                    Some(v) => {
                        out.insert(id.as_str(), v);
                    }
                    None => {
                        out.remove(id.as_str());
                    }
                }
            }
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Record,
    Unique,
    Count,
}

#[derive(Clone, Debug)]
struct GroupId {
    ce: Vec<u8>,
    dims: Vec<Value>,
}

impl PartialEq for GroupId {
    fn eq(&self, other: &Self) -> bool {
        self.ce == other.ce
    }
}

impl Eq for GroupId {}

impl PartialOrd for GroupId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GroupId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.ce.cmp(&other.ce)
    }
}

/// A unit of judgment. Bucket keys hold raw `CE` bytes and never leave
/// this module.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Unit {
    Record(String),
    Bucket(Vec<u8>),
    Group(GroupId),
    /// The records whose group cannot be read (`max_count` only).
    Unknown,
}

/// One violation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Instance key: `SHA256("cretula/v1/inv-instance\0" || CE(L))`.
    pub key: Hash,
    /// `L`: table, ids, field names, projected dimension codes; never a
    /// raw field value.
    pub parts: Vec<Value>,
    /// Magnitude.
    pub magnitude: i64,
    /// Member ids in UTF-8 order (the group of a `unique` violation, the
    /// record of a record rule, empty for a count rule).
    pub members: Vec<String>,
}

/// The units a step judges for one rule, bound to that whole rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closure {
    rule: Rule,
    units: BTreeSet<Unit>,
    incomplete: Option<UnverifiedCause>,
    whole: bool,
}

impl Closure {
    /// Whether the rule is judged on every unit (a new rule).
    #[must_use]
    pub fn whole(&self) -> bool {
        self.whole
    }

    /// Units in the closure.
    #[must_use]
    pub fn len(&self) -> usize {
        self.units.len()
    }

    /// Whether the closure has no unit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.units.is_empty()
    }

    /// Why the closure could not be built in full, if it could not.
    #[must_use]
    pub fn incomplete(&self) -> Option<UnverifiedCause> {
        self.incomplete
    }
}

/// One rule judged on one root, on every unit (full) or on a closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    rule: Rule,
    full: bool,
    /// Built by [`revert_basis`]: a comparison side, not a step.
    basis: bool,
    whole: bool,
    judged: BTreeSet<Unit>,
    violations: BTreeMap<Unit, Violation>,
    unverified: BTreeMap<Unit, UnverifiedCause>,
    incomplete: Option<UnverifiedCause>,
}

/// A step: the base snapshot, the overlay its operations wrote, what it
/// may read, and the rule ids judged on every unit (added or changed).
#[derive(Clone, Copy, Debug)]
pub struct Step<'a> {
    /// Base snapshot.
    pub base: &'a Snapshot,
    /// Written keys and their versions after the step.
    pub overlay: &'a Overlay,
    /// Indexes and scan limit.
    pub materials: &'a Materials,
    /// Rules judged on the whole table.
    pub new_rules: &'a BTreeSet<String>,
}

fn empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Str(s) => s.is_empty(),
        Value::List(l) => l.is_empty(),
        Value::Map(m) => m.is_empty(),
        _ => false,
    }
}

/// The value a `unique` field or scope name reads: the top-level field of
/// that name, or else, for a dotted name, the entry of nested maps
/// (`body.text` is the entry `text` of the map `body`, as in the
/// `.vtx` path).
fn path_value<'a>(rec: &'a Record, name: &str) -> Option<&'a Value> {
    if let Some(v) = rec.field(name) {
        return Some(v);
    }
    let mut segs = name.split('.');
    let mut cur = rec.field(segs.next()?)?;
    let mut nested = false;
    for seg in segs {
        let Value::Map(m) = cur else { return None };
        cur = &m.iter().find(|(k, _)| k == seg)?.1;
        nested = true;
    }
    nested.then_some(cur)
}

/// The bucket of a readable record: each scope value, then the target,
/// encoded to `CE` on its own and framed as `u64 big-endian length ||
/// CE`. No value is nested any deeper than in the record, so every legal
/// field value has a bucket.
fn bucket_of(field: &str, scope: &[String], rec: &Record) -> Result<Option<Vec<u8>>> {
    let target = match path_value(rec, field) {
        None | Some(Value::Null) => return Ok(None),
        Some(v) => v,
    };
    let mut out = Vec::new();
    for v in scope.iter().map(|s| path_value(rec, s).unwrap_or(&Value::Null)).chain([target]) {
        let ce = ce_bytes(v)?;
        out.extend_from_slice(&u64::try_from(ce.len()).unwrap_or(u64::MAX).to_be_bytes());
        out.extend_from_slice(&ce);
    }
    Ok(Some(out))
}

fn group_of(dims: &[String], rec: &Record) -> Result<GroupId> {
    group_id(dims.iter().map(|d| dim_project(rec.field(d))).collect())
}

fn group_id(dims: Vec<Value>) -> Result<GroupId> {
    Ok(GroupId {
        ce: ce_bytes(&Value::List(dims.clone()))?,
        dims,
    })
}

fn count_i64(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The judged table of a unique or count rule, as an index would give it.
struct TableView {
    buckets: BTreeMap<Vec<u8>, BTreeSet<String>>,
    groups: BTreeMap<GroupId, i64>,
    unknown: i64,
}

fn table_view(rule: &Rule, rows: &BTreeMap<&str, &Version>) -> Result<TableView> {
    let mut view = TableView {
        buckets: BTreeMap::new(),
        groups: BTreeMap::new(),
        unknown: 0,
    };
    for (id, v) in rows {
        let Some(rec) = v.readable() else {
            view.unknown += 1;
            continue;
        };
        match &rule.kind {
            RuleKind::Unique { field, scope } => {
                if let Some(b) = bucket_of(field, scope, rec)? {
                    view.buckets.entry(b).or_default().insert((*id).to_owned());
                }
            }
            RuleKind::MinCount { dims, .. } | RuleKind::MaxCount { dims, .. } => {
                *view.groups.entry(group_of(dims, rec)?).or_insert(0) += 1;
            }
            _ => {}
        }
    }
    Ok(view)
}

fn universe(rule: &Rule, rows: &BTreeMap<&str, &Version>) -> Result<BTreeSet<Unit>> {
    let mut units = BTreeSet::new();
    match &rule.kind {
        RuleKind::NotEmpty { .. } | RuleKind::ForbidField { .. } | RuleKind::RefExists { .. } => {
            units.extend(rows.keys().map(|id| Unit::Record((*id).to_owned())));
        }
        RuleKind::Unique { .. } => {
            let view = table_view(rule, rows)?;
            units.extend(view.buckets.into_keys().map(Unit::Bucket));
        }
        RuleKind::MinCount { required, .. } => {
            let view = table_view(rule, rows)?;
            units.extend(view.groups.into_keys().map(Unit::Group));
            for g in required {
                units.insert(Unit::Group(group_id(g.clone())?));
            }
        }
        RuleKind::MaxCount { .. } => {
            let view = table_view(rule, rows)?;
            units.extend(view.groups.into_keys().map(Unit::Group));
            units.insert(Unit::Unknown);
        }
    }
    Ok(units)
}

type Judged = (BTreeMap<Unit, Violation>, BTreeMap<Unit, UnverifiedCause>);

fn judge(rule: &Rule, root: Root, units: &BTreeSet<Unit>) -> Result<Judged> {
    let mut violations = BTreeMap::new();
    let mut unverified = BTreeMap::new();
    let table = rule.table.as_str();
    // The table view stands for the index; it is read only when a bucket
    // or group unit is judged.
    let needs_view = units.iter().any(|u| !matches!(u, Unit::Record(_)));
    let view = match rule.class() {
        Class::Unique | Class::Count if needs_view => Some(table_view(rule, &root.rows(table))?),
        _ => None,
    };
    for unit in units {
        match unit {
            Unit::Record(id) => {
                let Some(v) = root.get(&(table.to_owned(), id.clone())) else { continue };
                let Some(rec) = v.readable() else {
                    unverified.insert(unit.clone(), UnverifiedCause::MaskedInput);
                    continue;
                };
                let (field, broken) = match &rule.kind {
                    RuleKind::NotEmpty { field } => (field, rec.field(field).is_none_or(empty_value)),
                    RuleKind::ForbidField { field } => (field, rec.field(field).is_some()),
                    RuleKind::RefExists { field, target } => {
                        let broken = match rec.field(field) {
                            None | Some(Value::Null) => false,
                            Some(Value::Str(to)) => root.get(&(target.clone(), to.clone())).is_none(),
                            Some(_) => true,
                        };
                        (field, broken)
                    }
                    _ => return Err(bad("record unit of a non-record rule")),
                };
                if broken {
                    let parts = vec![str_value(table), str_value(id), str_value(field)];
                    violations.insert(
                        unit.clone(),
                        Violation {
                            key: inv_instance_key(&parts)?,
                            parts,
                            magnitude: 1,
                            members: vec![id.clone()],
                        },
                    );
                }
            }
            Unit::Bucket(b) => {
                let Some(view) = &view else { return Err(bad("bucket unit of a non-unique rule")) };
                let Some(members) = view.buckets.get(b) else { continue };
                if members.len() < 2 {
                    continue;
                }
                let min = members.first().map_or("", String::as_str);
                violations.insert(
                    unit.clone(),
                    Violation {
                        key: unique_instance_key(table, min)?,
                        parts: vec![str_value(table), str_value(min)],
                        magnitude: count_i64(members.len() - 1),
                        members: members.iter().cloned().collect(),
                    },
                );
            }
            Unit::Group(g) => {
                let Some(view) = &view else { return Err(bad("group unit of a non-count rule")) };
                let c = view.groups.get(g).copied().unwrap_or(0);
                let u = view.unknown;
                let required = match &rule.kind {
                    RuleKind::MinCount { required, .. } => required.contains(&g.dims),
                    _ => false,
                };
                if c == 0 && !required {
                    // An empty group outside `required` is not in the universe.
                    continue;
                }
                let verdict = match &rule.kind {
                    RuleKind::MinCount { min, .. } => {
                        if c >= *min {
                            None
                        } else if c.saturating_add(u) < *min {
                            Some(Ok(min - c - u))
                        } else {
                            Some(Err(UnverifiedCause::MaskedInput))
                        }
                    }
                    RuleKind::MaxCount { max, .. } => {
                        if c > *max {
                            Some(Ok(c - max))
                        } else if c.saturating_add(u) > *max {
                            Some(Err(UnverifiedCause::MaskedInput))
                        } else {
                            None
                        }
                    }
                    _ => return Err(bad("group unit of a non-count rule")),
                };
                match verdict {
                    None => {}
                    Some(Err(cause)) => {
                        unverified.insert(unit.clone(), cause);
                    }
                    Some(Ok(magnitude)) => {
                        let parts = vec![str_value(table), Value::List(g.dims.clone())];
                        violations.insert(
                            unit.clone(),
                            Violation {
                                key: inv_instance_key(&parts)?,
                                parts,
                                magnitude,
                                members: Vec::new(),
                            },
                        );
                    }
                }
            }
            Unit::Unknown => {
                let Some(view) = &view else { return Err(bad("unknown unit of a non-count rule")) };
                if let RuleKind::MaxCount { max, .. } = &rule.kind
                    && view.unknown > *max
                {
                    unverified.insert(Unit::Unknown, UnverifiedCause::MaskedInput);
                }
            }
        }
    }
    Ok((violations, unverified))
}

/// Judges `rule` on every unit of `root` by brute force, with no limit:
/// the reference every incremental result is compared with.
///
/// # Errors
///
/// As [`Rule::check`]; [`crate::Error::Invalid`] when a value does not
/// encode.
pub fn evaluate_full(rule: &Rule, root: Root) -> Result<Outcome> {
    rule.check()?;
    let units = universe(rule, &root.rows(&rule.table))?;
    let (violations, unverified) = judge(rule, root, &units)?;
    Ok(Outcome {
        rule: rule.clone(),
        full: true,
        basis: false,
        whole: true,
        judged: BTreeSet::new(),
        violations,
        unverified,
        incomplete: None,
    })
}

/// The closure of `rule` for `step` (module docs), and whether the
/// materials sufficed to build and judge it.
///
/// # Errors
///
/// As [`Rule::check`]; [`crate::Error::Invalid`] when a value does not
/// encode.
pub fn closure(rule: &Rule, step: &Step) -> Result<Closure> {
    rule.check()?;
    let base = Root::of(step.base);
    let after = Root::with(step.base, step.overlay);
    let table = rule.table.as_str();
    let m = step.materials;
    let mut out = Closure {
        rule: rule.clone(),
        units: BTreeSet::new(),
        incomplete: None,
        whole: false,
    };
    if step.new_rules.contains(&rule.id) {
        out.whole = true;
        if after.row_count(table) > m.scan_limit {
            out.incomplete = Some(UnverifiedCause::ResourceLimit);
        } else {
            out.units = universe(rule, &after.rows(table))?;
        }
        return Ok(out);
    }
    let written: Vec<&Key> = step.overlay.keys().filter(|k| k.0 == table).collect();
    let needs_index = matches!(rule.class(), Class::Unique | Class::Count) && !written.is_empty();
    if needs_index && !m.indexed.contains(table) && after.row_count(table) > m.scan_limit {
        out.incomplete = Some(UnverifiedCause::NoIndex);
        return Ok(out);
    }
    match &rule.kind {
        RuleKind::NotEmpty { .. } | RuleKind::ForbidField { .. } => {
            out.units.extend(written.iter().map(|k| Unit::Record(k.1.clone())));
        }
        RuleKind::RefExists { field, target } => {
            out.units.extend(written.iter().map(|k| Unit::Record(k.1.clone())));
            // Only a target whose leaf appeared or disappeared changes what
            // references to it mean; a content change keeps the leaf.
            let moved: BTreeSet<&str> = step
                .overlay
                .keys()
                .filter(|k| &k.0 == target && base.get(k).is_some() != after.get(k).is_some())
                .map(|k| k.1.as_str())
                .collect();
            if !moved.is_empty() {
                if let Some(index) = m.reverse.get(&(table.to_owned(), field.clone())) {
                    for t in &moved {
                        if let Some(sources) = index.get(*t) {
                            out.units.extend(sources.iter().map(|id| Unit::Record(id.clone())));
                        }
                    }
                } else if after.row_count(table) > m.scan_limit {
                    out.incomplete = Some(UnverifiedCause::MissingInput);
                } else {
                    for (id, v) in &after.rows(table) {
                        let may_refer = match v.readable() {
                            // Its reference cannot be read, so it cannot be
                            // ruled out: judged, and unverified.
                            None => true,
                            Some(r) => matches!(r.field(field), Some(Value::Str(to)) if moved.contains(to.as_str())),
                        };
                        if may_refer {
                            out.units.insert(Unit::Record((*id).to_owned()));
                        }
                    }
                }
            }
        }
        RuleKind::Unique { field, scope } => {
            for k in &written {
                for v in [base.get(k), after.get(k)].into_iter().flatten() {
                    if let Some(rec) = v.readable()
                        && let Some(b) = bucket_of(field, scope, rec)?
                    {
                        out.units.insert(Unit::Bucket(b));
                    }
                }
            }
        }
        RuleKind::MinCount { dims, .. } | RuleKind::MaxCount { dims, .. } => {
            let mut unknown_moved = false;
            for k in &written {
                for v in [base.get(k), after.get(k)].into_iter().flatten() {
                    match v.readable() {
                        Some(rec) => {
                            out.units.insert(Unit::Group(group_of(dims, rec)?));
                        }
                        None => unknown_moved = true,
                    }
                }
            }
            if unknown_moved {
                out.units.extend(universe(rule, &base.rows(table))?);
                out.units.extend(universe(rule, &after.rows(table))?);
            }
        }
    }
    Ok(out)
}

/// Judges `rule` on the units of `closure` in `root`. A step's outcome is
/// this on the operation root; a revert compares it on three roots.
///
/// # Errors
///
/// As [`Rule::check`]; [`crate::Error::Invalid`] when the closure is of
/// another rule (any field of the rule differs, not only its id) or a
/// value does not encode.
pub fn evaluate_on(rule: &Rule, root: Root, closure: &Closure) -> Result<Outcome> {
    rule.check()?;
    if closure.rule != *rule {
        return Err(bad("closure was built for another rule definition"));
    }
    let (violations, unverified) = judge(rule, root, &closure.units)?;
    Ok(Outcome {
        rule: rule.clone(),
        full: false,
        basis: false,
        whole: closure.whole,
        judged: closure.units.clone(),
        violations,
        unverified,
        incomplete: closure.incomplete,
    })
}

/// [`closure`] then [`evaluate_on`] the operation root.
///
/// # Errors
///
/// As [`closure`].
pub fn evaluate_step(rule: &Rule, step: &Step) -> Result<Outcome> {
    let c = closure(rule, step)?;
    evaluate_on(rule, Root::with(step.base, step.overlay), &c)
}

/// The full outcome after a step: `prior` (full, on the step's base)
/// without the step's judged units, plus the step's results. A new rule's
/// step outcome replaces `prior`.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when `prior` is not full, the rules differ,
/// or the step outcome is incomplete (re-run [`evaluate_full`]).
pub fn maintain(prior: &Outcome, step: &Outcome) -> Result<Outcome> {
    if !prior.full || step.full || step.basis || prior.rule != step.rule {
        return Err(bad("maintain needs a full outcome and a step outcome of the same rule"));
    }
    if step.incomplete.is_some() {
        return Err(bad("an incomplete step outcome cannot be maintained"));
    }
    if step.whole {
        let mut out = step.clone();
        out.full = true;
        out.judged.clear();
        return Ok(out);
    }
    let mut out = prior.clone();
    out.violations.retain(|u, _| !step.judged.contains(u));
    out.unverified.retain(|u, _| !step.judged.contains(u));
    out.violations.extend(step.violations.iter().map(|(u, v)| (u.clone(), v.clone())));
    out.unverified.extend(step.unverified.iter().map(|(u, c)| (u.clone(), *c)));
    Ok(out)
}

/// Revert comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevertCheck {
    /// Nothing is worse than the current or the comparison base.
    NotWorse,
    /// These violations are worse (instance keys, ascending).
    Worse(Vec<Hash>),
    /// The revert's outcome, or a comparison side it needs, could not be
    /// judged in full.
    Unverified,
}

/// One comparison side of a revert: `rule` judged in `root` (the current
/// root or the comparison base) on every unit that can hold what `after`
/// found. For `unique`, the buckets the after-members' own versions fall
/// in within `root`, whatever their values there; for every other kind,
/// the units `after` judged. Without an index on the table and with more
/// rows than `scan_limit`, the side is incomplete (`no-index`).
///
/// # Errors
///
/// As [`Rule::check`]; [`crate::Error::Invalid`] when `after` is of
/// another rule definition or a value does not encode.
pub fn revert_basis(rule: &Rule, root: Root, after: &Outcome, materials: &Materials) -> Result<Outcome> {
    rule.check()?;
    if after.rule != *rule {
        return Err(bad("revert basis for another rule definition"));
    }
    let table = rule.table.as_str();
    let mut units = BTreeSet::new();
    let mut incomplete = None;
    match &rule.kind {
        RuleKind::Unique { field, scope } => {
            let scan_ok = materials.indexed.contains(table) || root.row_count(table) <= materials.scan_limit;
            if !after.violations.is_empty() && !scan_ok {
                incomplete = Some(UnverifiedCause::NoIndex);
            } else {
                for id in after.violations.values().flat_map(|v| v.members.iter()) {
                    if let Some(rec) = root.get(&(table.to_owned(), id.clone())).and_then(Version::readable)
                        && let Some(b) = bucket_of(field, scope, rec)?
                    {
                        units.insert(Unit::Bucket(b));
                    }
                }
            }
        }
        _ => {
            units.extend(after.judged.iter().cloned());
            units.extend(after.violations.keys().cloned());
        }
    }
    let (violations, unverified) = judge(rule, root, &units)?;
    Ok(Outcome {
        rule: rule.clone(),
        full: false,
        basis: true,
        whole: false,
        judged: units,
        violations,
        unverified,
        incomplete,
    })
}

/// Whether the outcome after a revert (on the revert's closure) is no
/// worse than `current` and `baseline`. Each comparison side must be a
/// full outcome or a [`revert_basis`] of `after`; a step closure is
/// refused, since it may miss a group that holds the after-members under
/// other values. `unique` compares members: each group after must be a
/// subset of some group of the same rule in `current` or `baseline`.
/// Every other kind compares keys and magnitudes: each key after must be
/// in either, with a magnitude no larger than the larger of the two.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when the three outcomes are of different
/// rules or a comparison side is a step outcome.
pub fn revert_check(after: &Outcome, current: &Outcome, baseline: &Outcome) -> Result<RevertCheck> {
    if after.rule != current.rule || after.rule != baseline.rule {
        return Err(bad("revert comparison across different rules"));
    }
    if after.basis || [current, baseline].iter().any(|o| !o.full && !o.basis) {
        return Err(bad("a revert compares a step outcome with full or basis outcomes"));
    }
    if after.incomplete.is_some()
        || !after.unverified.is_empty()
        || current.incomplete.is_some()
        || baseline.incomplete.is_some()
    {
        return Ok(RevertCheck::Unverified);
    }
    let mut worse = Vec::new();
    for v in after.violations.values() {
        let ok = match after.rule.class() {
            Class::Unique => current.violations.values().chain(baseline.violations.values()).any(|w| {
                let set: BTreeSet<&String> = w.members.iter().collect();
                v.members.iter().all(|m| set.contains(m))
            }),
            Class::Record | Class::Count => {
                let mag = |o: &Outcome| o.violations.values().find(|w| w.key == v.key).map(|w| w.magnitude);
                match (mag(current), mag(baseline)) {
                    (None, None) => false,
                    (a, b) => v.magnitude <= a.unwrap_or(0).max(b.unwrap_or(0)),
                }
            }
        };
        if !ok {
            worse.push(v.key);
        }
    }
    worse.sort();
    Ok(if worse.is_empty() { RevertCheck::NotWorse } else { RevertCheck::Worse(worse) })
}

impl Outcome {
    /// The rule id.
    #[must_use]
    pub fn rule_id(&self) -> &str {
        &self.rule.id
    }

    /// Whether every unit was judged.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Violations in instance-key order.
    #[must_use]
    pub fn violations(&self) -> Vec<&Violation> {
        let mut v: Vec<&Violation> = self.violations.values().collect();
        v.sort_by_key(|a| a.key.0);
        v
    }

    /// Distinct causes of the unverified units, in code order.
    #[must_use]
    pub fn unverified_causes(&self) -> Vec<UnverifiedCause> {
        let mut causes: Vec<UnverifiedCause> = self.unverified.values().copied().chain(self.incomplete).collect();
        causes.sort_by_key(|c| c.code());
        causes.dedup();
        causes
    }

    /// `violated` when any unit is violated, else `unverified` when any
    /// unit (or the closure) could not be judged, else `ok`.
    #[must_use]
    pub fn status(&self) -> InvariantStatus {
        if !self.violations.is_empty() {
            InvariantStatus::Violated
        } else if !self.unverified.is_empty() || self.incomplete.is_some() {
            InvariantStatus::Unverified
        } else {
            InvariantStatus::Ok
        }
    }

    /// Whether this outcome agrees with `full` on every unit it judged
    /// (the incremental-equals-full check).
    #[must_use]
    pub fn agrees_with(&self, full: &Outcome) -> bool {
        if !full.full || self.rule != full.rule || self.incomplete.is_some() {
            return false;
        }
        let inside = |u: &Unit| self.full || self.whole || self.judged.contains(u);
        let pick_v = |o: &Outcome| -> Vec<(Unit, Violation)> {
            o.violations.iter().filter(|(u, _)| inside(u)).map(|(u, v)| (u.clone(), v.clone())).collect()
        };
        let pick_u = |o: &Outcome| -> Vec<(Unit, UnverifiedCause)> {
            o.unverified.iter().filter(|(u, _)| inside(u)).map(|(u, c)| (u.clone(), *c)).collect()
        };
        pick_v(self) == pick_v(full) && pick_u(self) == pick_u(full)
    }

    /// Report key 16 row: status, every violation counted, the first 20 in
    /// key order listed. [`super::encode_report`] cuts them to 5 or 0 with
    /// the rest of the report; the count stays.
    #[must_use]
    pub fn report_row(&self) -> InvariantRow {
        let mut pairs: Vec<(String, i64)> = self.violations.values().map(|v| (v.key.to_hex(), v.magnitude)).collect();
        pairs.sort();
        let count = count_i64(pairs.len());
        pairs.truncate(SAMPLE_BUDGETS[0]);
        InvariantRow {
            rule_id: self.rule.id.clone(),
            status: self.status(),
            count,
            violations: pairs,
        }
    }

    /// Report key 18 rows: one per distinct cause.
    #[must_use]
    pub fn unverified_rows(&self) -> Vec<UnverifiedRow> {
        self.unverified_causes()
            .into_iter()
            .map(|cause| UnverifiedRow {
                name: self.rule.id.clone(),
                cause,
            })
            .collect()
    }

    fn sample(&self, id: &str) -> Sample {
        Sample::new(&self.rule.table, id, self.rule.sample_field())
    }

    fn violated_hits(&self, keys: Option<&[Hash]>) -> Result<Vec<Hit>> {
        let instance = ReasonInstance::new("inv-violated", Some(REASON_TABLE), None, Some(&self.rule.id))?;
        let mut hits = Vec::new();
        for v in self.violations.values() {
            if keys.is_some_and(|ks| !ks.contains(&v.key)) {
                continue;
            }
            let unit = str_value(&v.key.to_hex());
            let hit = |sample| Hit {
                instance: instance.clone(),
                raw: Severity::Reject,
                unit: unit.clone(),
                sample,
            };
            if v.members.is_empty() {
                hits.push(hit(None));
            }
            hits.extend(v.members.iter().map(|m| hit(Some(self.sample(m)))));
        }
        Ok(hits)
    }

    fn unverified_hits(&self, forced: bool) -> Result<Vec<Hit>> {
        let instance = ReasonInstance::new("inv-unverified", Some(REASON_TABLE), None, Some(&self.rule.id))?;
        let mut hits = Vec::new();
        for (i, u) in self.unverified.keys().enumerate() {
            hits.push(Hit {
                instance: instance.clone(),
                raw: Severity::Reject,
                unit: Value::Int(count_i64(i)),
                sample: match u {
                    Unit::Record(id) => Some(self.sample(id)),
                    _ => None,
                },
            });
        }
        if self.incomplete.is_some() || (forced && hits.is_empty()) {
            hits.push(Hit {
                instance,
                raw: Severity::Reject,
                unit: Value::Int(-1),
                sample: None,
            });
        }
        Ok(hits)
    }

    /// Reason hits of a normal step: a hard rule gives `inv-violated` per
    /// violation and `inv-unverified` per unverified unit; a soft rule
    /// gives none. Hit units are violation keys or plain counters, samples
    /// are positions; no field value enters either.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when the rule id does not fit the reason
    /// object.
    pub fn hits(&self) -> Result<Vec<Hit>> {
        if self.rule.strength == Strength::Soft {
            return Ok(Vec::new());
        }
        let mut hits = self.violated_hits(None)?;
        hits.extend(self.unverified_hits(false)?);
        Ok(hits)
    }

    /// Reason hits of a revert whose semantics were proven: only the worse
    /// violations, or `inv-unverified` when the comparison could not be
    /// made. Soft rules give none.
    ///
    /// # Errors
    ///
    /// As [`Outcome::hits`].
    pub fn revert_hits(&self, check: &RevertCheck) -> Result<Vec<Hit>> {
        if self.rule.strength == Strength::Soft {
            return Ok(Vec::new());
        }
        match check {
            RevertCheck::NotWorse => Ok(Vec::new()),
            RevertCheck::Worse(keys) => self.violated_hits(Some(keys)),
            RevertCheck::Unverified => self.unverified_hits(true),
        }
    }
}
