// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Control rows: the `_guard` and `_schema` row formats, the
//! effective guard configuration the detectors read, the A10 comparison of
//! an old effective row with a new raw row, and which rows a step may
//! release.
//!
//! # Row formats (version 1)
//!
//! A `_guard` row id is a fixed name; any other id does not decode. Every
//! row has exactly the listed top-level fields, in this order, with these
//! types; a list is strictly ascending in UTF-8 order and a repeated item
//! does not decode.
//!
//! | id | fields |
//! |---|---|
//! | `detectors` | `a2_coverage_min` `Int ≥ 1` or `Null`; `a2_drop_pct` `Int` 1..=99; `a3_count` `Int ≥ 1`; `a3_pct` `Int` 0..=100; `a5_max_pairs` `Int ≥ 0`; `a7_loss` `Int ≥ 0`; `off` `List[Str detector id]` |
//! | `groups` | `tables` `List[List[Str table, List[Str field]]]`: 1 to 8 distinct fields per table, in declaration order; tables ascending |
//! | `protected` | `fields` `List[List[Str table, Str field]]`, ascending by `(table, field)` |
//! | `lexicon` | `case_fold` `Bool`; `longest_match` `Bool`; `terms` `List[Str]`, each 1 to 255 bytes; `version` `Int ≥ 1`; `word_boundary` `Bool` |
//! | `freeze` | `frozen` `Bool`; `freeze_epoch` `Int ≥ 0`; `reason` reason code or `Null`; `sig` `Map[("key", Bytes), ("sig", Bytes)]` with the E4 `Sig` shape ([`super::emergency::freeze_sig`]) or `Null`: frozen has a reason and a sig, unfrozen has neither and an epoch ≥ 1 |
//! | `limits` | `emergency_bytes` `Int ≥ 0`; `max_file_bytes` `Int ≥ 1`; `reserve_percent` `Int` 0..=100; `warn_file_bytes` `Int ≥ 0`; all in bytes but the percent; `warn_file_bytes ≤ max_file_bytes` and `emergency_bytes ≤ ⌊max_file_bytes × reserve_percent ÷ 100⌋` |
//! | `recycle` | `min_age_days` `Int ≥ 0` (days); `min_bytes` `Int ≥ 0` (bytes) |
//! | `retention` | `keep_last` `Int ≥ 1` (commits) or `Null`; `keep_sealed` `Bool`; `keep_since` `Int ≥ 0` (days) or `Null`; `keep_tags` `Bool` |
//! | `grants` | reserved: no content decodes, not even an empty row |
//! | `inv-<rule id>` | an invariant rule ([`Rule`]); see below |
//!
//! `limits` owns the four capacity fields of [`crate::storage::SpaceLimits`]
//! and `recycle` only the guarantee window; a row carrying a field of the
//! other does not decode. Version 1 keeps every commit: a retention row is
//! kept for X (pruning) and acts on nothing yet. A commit is kept when any
//! criterion keeps it, so `Null` in `keep_last` or `keep_since` keeps all;
//! the one way to write "keep all" is `[Null, true, Null, true]`, and a row
//! with exactly one of the two `Null`, or with a `Null` and a `false`, does
//! not decode. `keep_since` is in days so the built-in rule
//! `retention_ge_window` compares it with `recycle.min_age_days`
//! ([`retention_ge_window`]).
//!
//! # Invariant rows
//!
//! The rule id after `inv-` is 1 to 128 bytes, has no NUL, is not a
//! detector id (`a` and digits), not one of [`GUARD_ROW_IDS`], and not a
//! built-in rule ([`BUILTIN_RULES`]: those run without a row and cannot be
//! deleted). Every rule is on a user table (not starting with `_`); field
//! names are top-level. The fields, in this order, by `kind`:
//!
//! | `kind` | fields |
//! |---|---|
//! | `not_empty`, `forbid_field` | `field`, `kind`, `strength`, `table` |
//! | `ref_exists` | `field`, `kind`, `strength`, `table`, `target` (user table) |
//! | `unique` | `field`, `kind`, `scope` (`List[Str]`, strictly ascending, without `field`), `strength`, `table` |
//! | `min_count` | `dims` (`List[Str]`, 0 to 8 distinct, in declaration order), `kind`, `min` `Int ≥ 0`, `required` (`List[List[dimension code]]`, each as wide as `dims`, strictly ascending in CE order), `strength`, `table` |
//! | `max_count` | `dims`, `kind`, `max` `Int ≥ 0`, `strength`, `table` |
//!
//! `strength` is `"hard"` or `"soft"`. The decoded value is the
//! [`super::invariant::Rule`] the evaluator runs.
//!
//! A `_schema` row id is a user table name (not starting with `_`); its one
//! field `profiles` is `List[List[Str field, Str "raw" or "technical"]]`,
//! ascending by field. A field not listed has the `prose` profile. Any other
//! field does not decode; new fields come with a new rule version.
//!
//! An absent `detectors` row reads as [`DetectorsRow::default`], an absent
//! `lexicon` row as [`LexiconRow::default`], an absent `limits`, `recycle`,
//! or `retention` row as [`LimitsRow::default`] (16 MiB, 4 GiB, 10, 2 GiB),
//! [`RecycleRow::default`] (30 days, 256 MiB), [`RetentionRow::default`]
//! (keep all); an absent `groups`, `protected`, or `_schema` row reads as
//! empty, an absent rule as no rule. A `freeze` row compares as loosened
//! whatever changes; the detectors judge it with
//! [`super::emergency::step_freeze`] instead.
//!
//! # A10 directions
//!
//! | row | loosened (critical) | tightened (high) |
//! |---|---|---|
//! | `limits` | `reserve_percent` down, or `emergency_bytes` changed either way | otherwise `reserve_percent` up or `max_file_bytes` down; otherwise `max_file_bytes` up or `warn_file_bytes` changed is [`Direction::Capacity`] (`a10-capacity`, low) |
//! | `recycle` | either field down | otherwise either field up |
//! | `retention` | keeps less: keep-all to a pruning row, `keep_last` or `keep_since` down, `keep_sealed` or `keep_tags` off | the reverse |
//! | `inv-*` | rule deleted; table, kind, field, target, or `dims` changed; hard to soft; `min` down; `max` up; a required group or a `unique` scope field added | rule added; soft to hard; `min` up; `max` down; a required group added; a `unique` scope field removed |
//!
//! A row with one loosened attribute is loosened whatever else changed.

use std::collections::{BTreeMap, BTreeSet};

use super::codes::{DETECTORS, MAX_DIMS, rule_id_check};
use super::invariant::{Rule, RuleKind, Strength};
use super::materialize::{Dims, Key, Row, Snapshot, Version};
use super::report::InvariantStatus;
use super::{bad, ce_bytes, field_ok, str_value, table_ok, text_ok};
use crate::ce::Value;
use crate::error::Result;
use crate::evidence::{AnchorView, OWNER, RESERVED_ACTORS};
use crate::record::Record;
#[cfg(feature = "store")]
use crate::storage::SpaceLimits;
use crate::systables::reason_code;

/// `_guard`.
pub const GUARD_TABLE: &str = "_guard";
/// `_schema`.
pub const SCHEMA_TABLE: &str = "_schema";
/// `_policy`.
pub const POLICY_TABLE: &str = "_policy";
/// `_actors`.
pub const ACTORS_TABLE: &str = "_actors";
/// The four tables with `0x02` leaves.
pub const GATED_TABLES: [&str; 4] = [ACTORS_TABLE, GUARD_TABLE, POLICY_TABLE, SCHEMA_TABLE];
/// The fixed `_guard` row ids besides `inv-<rule id>`, in UTF-8 order.
pub const GUARD_ROW_IDS: [&str; 9] =
    ["detectors", "freeze", "grants", "groups", "lexicon", "limits", "protected", "recycle", "retention"];
/// Built-in rules: run by the engine, never stored as rows, not deletable;
/// `inv-<one of these>` does not decode.
pub const BUILTIN_RULES: [&str; 2] = ["actors_not_anchor", "retention_ge_window"];
/// Longest rule id after `inv-`, in bytes: `inv-<rule id>` stays within the
/// 512-byte id limit.
pub const RULE_ID_MAX: usize = 128;
const INV_PREFIX: &str = "inv-";
const TERM_MAX: usize = 255;

/// Text profile of a field (`_schema`), weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    /// Not scanned by A4 or A11.
    Raw,
    /// Garbled text is `low`, not a refusal.
    Technical,
    /// The default.
    Prose,
}

impl Profile {
    fn code(self) -> &'static str {
        match self {
            Profile::Raw => "raw",
            Profile::Technical => "technical",
            Profile::Prose => "prose",
        }
    }
}

/// The `detectors` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectorsRow {
    /// A2 coverage: a group counts when it has at least this many records;
    /// `None` turns the coverage branch off.
    pub a2_coverage_min: Option<i64>,
    /// A2 sudden drop: `after × 100 < before × (100 − p)`.
    pub a2_drop_pct: i64,
    /// A3: at least this many cleared or shrunk records.
    pub a3_count: i64,
    /// A3: more than this percent of the baseline.
    pub a3_pct: i64,
    /// A5: most record pairs the near-duplicate check compares per table.
    pub a5_max_pairs: i64,
    /// A7: `loss_weight` above this is `high`.
    pub a7_loss: i64,
    /// Disabled detectors (report key 19), ascending.
    pub off: Vec<String>,
}

impl Default for DetectorsRow {
    fn default() -> Self {
        Self {
            a2_coverage_min: None,
            a2_drop_pct: 30,
            a3_count: 5,
            a3_pct: 2,
            a5_max_pairs: 5_000_000,
            a7_loss: 50,
            off: Vec::new(),
        }
    }
}

const DETECTORS_FIELDS: [&str; 7] =
    ["a2_coverage_min", "a2_drop_pct", "a3_count", "a3_pct", "a5_max_pairs", "a7_loss", "off"];

/// The `lexicon` row: A11 terms and how they match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LexiconRow {
    /// Both the text and each term go through `text::normalize` first
    /// (lower case, Latin folding, width), so case is folded.
    pub case_fold: bool,
    /// Scan left to right and take the longest term at each position; the
    /// scan continues after it, so a term inside a longer match does not
    /// count there.
    pub longest_match: bool,
    /// Terms, ascending.
    pub terms: Vec<String>,
    /// Version of the list.
    pub version: i64,
    /// A match needs a scalar that is not of class `Word` (or the text end)
    /// on both sides (`text::class`).
    pub word_boundary: bool,
}

impl Default for LexiconRow {
    fn default() -> Self {
        Self {
            case_fold: false,
            longest_match: false,
            terms: Vec::new(),
            version: 1,
            word_boundary: false,
        }
    }
}

const LEXICON_FIELDS: [&str; 5] = ["case_fold", "longest_match", "terms", "version", "word_boundary"];

/// The `freeze` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeRow {
    /// Frozen.
    pub frozen: bool,
    /// Epoch.
    pub epoch: i64,
    /// Reason code while frozen.
    pub reason: Option<String>,
    /// `(key, sig)` while frozen.
    pub sig: Option<(Vec<u8>, Vec<u8>)>,
}

const FREEZE_FIELDS: [&str; 4] = ["frozen", "freeze_epoch", "reason", "sig"];

/// The `limits` row: the four fields of [`crate::storage::SpaceLimits`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitsRow {
    /// Part of the reserve only `suspend` and `freeze` may use, in bytes.
    pub emergency_bytes: i64,
    /// Normal write limit, in bytes.
    pub max_file_bytes: i64,
    /// Remedy reserve above the limit, in percent of the limit.
    pub reserve_percent: i64,
    /// Size at which reports start warning, in bytes.
    pub warn_file_bytes: i64,
}

impl Default for LimitsRow {
    fn default() -> Self {
        Self {
            emergency_bytes: 16 << 20,
            max_file_bytes: 4 << 30,
            reserve_percent: 10,
            warn_file_bytes: 2 << 30,
        }
    }
}

impl LimitsRow {
    fn check(&self) -> Result<()> {
        let in_range = self.emergency_bytes >= 0
            && self.max_file_bytes >= 1
            && (0..=100).contains(&self.reserve_percent)
            && self.warn_file_bytes >= 0;
        if !in_range {
            return Err(bad("limits value out of range"));
        }
        if self.warn_file_bytes > self.max_file_bytes {
            return Err(bad("limits warn_file_bytes is above max_file_bytes"));
        }
        let reserve = i128::from(self.max_file_bytes) * i128::from(self.reserve_percent) / 100;
        if i128::from(self.emergency_bytes) > reserve {
            return Err(bad("limits emergency_bytes is larger than the reserve"));
        }
        Ok(())
    }

    /// The storage limits this row sets.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when the row would not decode.
    #[cfg(feature = "store")]
    pub fn space_limits(&self) -> Result<SpaceLimits> {
        self.check()?;
        let unsigned = |n: i64| u64::try_from(n).map_err(|_| bad("limits value is negative"));
        let out = SpaceLimits {
            max_file_bytes: unsigned(self.max_file_bytes)?,
            warn_file_bytes: unsigned(self.warn_file_bytes)?,
            reserve_percent: u8::try_from(self.reserve_percent).map_err(|_| bad("limits reserve_percent"))?,
            emergency_bytes: unsigned(self.emergency_bytes)?,
        };
        out.validate()?;
        Ok(out)
    }
}

const LIMITS_FIELDS: [&str; 4] = ["emergency_bytes", "max_file_bytes", "reserve_percent", "warn_file_bytes"];

/// The `recycle` row: the guarantee window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecycleRow {
    /// Pruned versions younger than this many days are protected.
    pub min_age_days: i64,
    /// The most recently pruned this many bytes are protected.
    pub min_bytes: i64,
}

impl Default for RecycleRow {
    fn default() -> Self {
        Self {
            min_age_days: 30,
            min_bytes: 256 << 20,
        }
    }
}

const RECYCLE_FIELDS: [&str; 2] = ["min_age_days", "min_bytes"];

/// The `retention` row. A commit is kept when any criterion keeps
/// it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionRow {
    /// Keep the last this many commits; `None` keeps every commit.
    pub keep_last: Option<i64>,
    /// Keep sealed commits.
    pub keep_sealed: bool,
    /// Keep commits younger than this many days; `None` keeps every commit.
    pub keep_since: Option<i64>,
    /// Keep tagged commits.
    pub keep_tags: bool,
}

impl Default for RetentionRow {
    /// Keep all, the only policy of version 1.
    fn default() -> Self {
        Self {
            keep_last: None,
            keep_sealed: true,
            keep_since: None,
            keep_tags: true,
        }
    }
}

impl RetentionRow {
    /// Whether the row keeps every commit.
    #[must_use]
    pub fn keeps_all(&self) -> bool {
        self.keep_last.is_none()
    }

    fn check(&self) -> Result<()> {
        if self.keep_last.is_some_and(|n| n < 1) || self.keep_since.is_some_and(|d| d < 0) {
            return Err(bad("retention value out of range"));
        }
        if self.keep_last.is_none() != self.keep_since.is_none() {
            return Err(bad("retention keeps all by one criterion only; write [Null, true, Null, true]"));
        }
        if self.keeps_all() && !(self.keep_sealed && self.keep_tags) {
            return Err(bad("retention keep-all is written [Null, true, Null, true]"));
        }
        Ok(())
    }
}

const RETENTION_FIELDS: [&str; 4] = ["keep_last", "keep_sealed", "keep_since", "keep_tags"];

/// Built-in rule `retention_ge_window`: a retention row that
/// prunes by age keeps at least `min_age_days`. The gate refuses a step
/// that breaks it through [`builtin_check`].
#[must_use]
pub fn retention_ge_window(retention: &RetentionRow, recycle: &RecycleRow) -> bool {
    retention.keep_since.is_none_or(|d| d >= recycle.min_age_days)
}

/// Built-in rule `actors_not_anchor` on effective leaves: no
/// `_actors` row is named for a reserved actor or gives the owner role,
/// and none lists a key the anchor chain ever named. `None` when it holds;
/// `Unverified` when a row cannot be read or there is no anchor to compare
/// a listed key with.
fn actors_not_anchor(effective: &Snapshot, anchor: Option<&AnchorView>) -> Option<InvariantStatus> {
    let mut unverified = false;
    for ((table, id), v) in effective {
        if table != ACTORS_TABLE {
            continue;
        }
        if RESERVED_ACTORS.contains(&id.as_str()) {
            return Some(InvariantStatus::Violated);
        }
        let Some(rec) = v.readable() else {
            unverified = true;
            continue;
        };
        if rec.field("role") == Some(&Value::Str(OWNER.to_owned())) {
            return Some(InvariantStatus::Violated);
        }
        for name in ["keys", "revoked"] {
            let Some(Value::List(items)) = rec.field(name) else { continue };
            for item in items {
                let Value::Bytes(k) = item else { continue };
                match anchor {
                    Some(a) if a.knows(k) => return Some(InvariantStatus::Violated),
                    Some(_) => {}
                    None => unverified = true,
                }
            }
        }
    }
    unverified.then_some(InvariantStatus::Unverified)
}

/// The built-in rules on the effective leaves a
/// step leaves once released. Each is judged only when the step writes
/// what it reads: `retention_ge_window` on a `_guard` `retention` or
/// `recycle` row, `actors_not_anchor` on an `_actors` row. Returns each
/// rule that is not ok with `violated` or `unverified`; the gate turns
/// them into `inv-violated` or `inv-unverified` (no confirmation releases
/// either).
///
/// # Errors
///
/// As [`release_controls`] and [`GuardConfig::from_effective`].
pub fn builtin_check(effective: &Snapshot, rows: &[Row], anchor: Option<&AnchorView>) -> Result<Vec<(&'static str, InvariantStatus)>> {
    let after = release_controls(effective, rows, true)?;
    let touches = |t: &str, ids: &[&str]| rows.iter().any(|r| r.table == t && (ids.is_empty() || ids.contains(&r.id.as_str())));
    let mut out = Vec::new();
    if touches(ACTORS_TABLE, &[])
        && let Some(st) = actors_not_anchor(&after, anchor)
    {
        out.push(("actors_not_anchor", st));
    }
    if touches(GUARD_TABLE, &["recycle", "retention"]) && !GuardConfig::from_effective(&after)?.retention_ge_window() {
        out.push(("retention_ge_window", InvariantStatus::Violated));
    }
    Ok(out)
}

const RECORD_RULE_FIELDS: [&str; 4] = ["field", "kind", "strength", "table"];
const REF_RULE_FIELDS: [&str; 5] = ["field", "kind", "strength", "table", "target"];
const UNIQUE_RULE_FIELDS: [&str; 5] = ["field", "kind", "scope", "strength", "table"];
const MIN_RULE_FIELDS: [&str; 6] = ["dims", "kind", "min", "required", "strength", "table"];
const MAX_RULE_FIELDS: [&str; 5] = ["dims", "kind", "max", "strength", "table"];

/// One decoded `_guard` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardRow {
    /// `detectors`.
    Detectors(DetectorsRow),
    /// `groups`: `(table, dimension fields)`, ascending by table.
    Groups(Vec<(String, Vec<String>)>),
    /// `protected`: `(table, field)`, ascending.
    Protected(Vec<(String, String)>),
    /// `lexicon`.
    Lexicon(LexiconRow),
    /// `freeze`.
    Freeze(FreezeRow),
    /// `limits`.
    Limits(LimitsRow),
    /// `recycle`.
    Recycle(RecycleRow),
    /// `retention`.
    Retention(RetentionRow),
    /// `inv-<rule id>`: `id` is the row id, `inv-` and `rule.id`
    /// ([`GuardRow::invariant`]).
    Invariant {
        /// Row id.
        id: String,
        /// The rule.
        rule: Rule,
    },
}

impl GuardRow {
    /// The row of a rule.
    #[must_use]
    pub fn invariant(rule: Rule) -> Self {
        GuardRow::Invariant { id: format!("{INV_PREFIX}{}", rule.id), rule }
    }

    /// The row id.
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            GuardRow::Detectors(_) => "detectors",
            GuardRow::Groups(_) => "groups",
            GuardRow::Protected(_) => "protected",
            GuardRow::Lexicon(_) => "lexicon",
            GuardRow::Freeze(_) => "freeze",
            GuardRow::Limits(_) => "limits",
            GuardRow::Recycle(_) => "recycle",
            GuardRow::Retention(_) => "retention",
            GuardRow::Invariant { id, .. } => id,
        }
    }

    /// The top-level fields of the row, in order.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when the row would not decode again.
    pub fn fields(&self) -> Result<Vec<(String, Value)>> {
        let out = match self {
            GuardRow::Detectors(d) => {
                let int = Value::Int;
                vec![
                    d.a2_coverage_min.map_or(Value::Null, int),
                    int(d.a2_drop_pct),
                    int(d.a3_count),
                    int(d.a3_pct),
                    int(d.a5_max_pairs),
                    int(d.a7_loss),
                    Value::List(d.off.iter().map(|s| str_value(s)).collect()),
                ]
                .into_iter()
                .zip(DETECTORS_FIELDS)
                .map(|(v, n)| (n.to_owned(), v))
                .collect()
            }
            GuardRow::Groups(t) => vec![(
                "tables".to_owned(),
                Value::List(
                    t.iter()
                        .map(|(table, f)| {
                            Value::List(vec![str_value(table), Value::List(f.iter().map(|x| str_value(x)).collect())])
                        })
                        .collect(),
                ),
            )],
            GuardRow::Protected(p) => vec![(
                "fields".to_owned(),
                Value::List(p.iter().map(|(t, f)| Value::List(vec![str_value(t), str_value(f)])).collect()),
            )],
            GuardRow::Lexicon(l) => vec![
                Value::Bool(l.case_fold),
                Value::Bool(l.longest_match),
                Value::List(l.terms.iter().map(|x| str_value(x)).collect()),
                Value::Int(l.version),
                Value::Bool(l.word_boundary),
            ]
            .into_iter()
            .zip(LEXICON_FIELDS)
            .map(|(v, n)| (n.to_owned(), v))
            .collect(),
            GuardRow::Freeze(f) => vec![
                Value::Bool(f.frozen),
                Value::Int(f.epoch),
                f.reason.as_deref().map_or(Value::Null, str_value),
                f.sig.as_ref().map_or(Value::Null, |(k, s)| {
                    Value::Map(vec![("key".to_owned(), Value::Bytes(k.clone())), ("sig".to_owned(), Value::Bytes(s.clone()))])
                }),
            ]
            .into_iter()
            .zip(FREEZE_FIELDS)
            .map(|(v, n)| (n.to_owned(), v))
            .collect(),
            GuardRow::Limits(l) => named(
                LIMITS_FIELDS,
                [l.emergency_bytes, l.max_file_bytes, l.reserve_percent, l.warn_file_bytes].map(Value::Int),
            ),
            GuardRow::Recycle(r) => named(RECYCLE_FIELDS, [r.min_age_days, r.min_bytes].map(Value::Int)),
            GuardRow::Retention(r) => named(
                RETENTION_FIELDS,
                [
                    r.keep_last.map_or(Value::Null, Value::Int),
                    Value::Bool(r.keep_sealed),
                    r.keep_since.map_or(Value::Null, Value::Int),
                    Value::Bool(r.keep_tags),
                ],
            ),
            GuardRow::Invariant { rule, .. } => rule_fields(rule),
        };
        let back = decode_guard_fields(self.id(), &out)?;
        if back != *self {
            return Err(bad("guard row does not decode to itself"));
        }
        Ok(out)
    }
}

/// One decoded control row of a `0x02` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlRow {
    /// A `_guard` row.
    Guard(GuardRow),
    /// A `_schema` row: `(field, profile)` for fields that are not `prose`.
    Schema(Vec<(String, Profile)>),
    /// A `_policy` row; its rules are compared by hash only.
    Policy,
    /// An `_actors` row; any change is `a10-actors-changed`.
    Actors,
}

fn fields_named<'a, const N: usize>(fields: &'a [(String, Value)], names: [&str; N]) -> Result<[&'a Value; N]> {
    if fields.len() != N || fields.iter().zip(names).any(|((n, _), want)| n != want) {
        return Err(bad("control row fields are not the fixed fields in order"));
    }
    let refs: Vec<&Value> = fields.iter().map(|(_, v)| v).collect();
    refs.try_into().map_err(|_| bad("control row fields"))
}

fn int_in(v: &Value, lo: i64, hi: i64) -> Result<i64> {
    match v {
        Value::Int(n) if (lo..=hi).contains(n) => Ok(*n),
        _ => Err(bad("control row number is not an Int in range")),
    }
}

fn boolean(v: &Value) -> Result<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(bad("control row value is not a Bool")),
    }
}

fn list(v: &Value) -> Result<&[Value]> {
    match v {
        Value::List(items) => Ok(items),
        _ => Err(bad("control row value is not a list")),
    }
}

fn string(v: &Value) -> Result<&str> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(bad("control row value is not a string")),
    }
}

fn ascending<T: Ord>(keys: &[T]) -> Result<()> {
    if keys.windows(2).any(|w| w[0] >= w[1]) {
        return Err(bad("control row list is not strictly ascending"));
    }
    Ok(())
}

fn pair(v: &Value) -> Result<(&Value, &Value)> {
    match list(v)? {
        [a, b] => Ok((a, b)),
        _ => Err(bad("control row item is not a pair")),
    }
}

fn named<const N: usize>(names: [&str; N], values: [Value; N]) -> Vec<(String, Value)> {
    names.into_iter().zip(values).map(|(n, v)| (n.to_owned(), v)).collect()
}

fn strs(items: &[String]) -> Value {
    Value::List(items.iter().map(|s| str_value(s)).collect())
}

fn strength_code(s: Strength) -> &'static str {
    match s {
        Strength::Hard => "hard",
        Strength::Soft => "soft",
    }
}

fn rule_fields(rule: &Rule) -> Vec<(String, Value)> {
    let strength = str_value(strength_code(rule.strength));
    let table = str_value(&rule.table);
    let record = |field: &str, kind: &str| {
        named(RECORD_RULE_FIELDS, [str_value(field), str_value(kind), strength.clone(), table.clone()])
    };
    match &rule.kind {
        RuleKind::NotEmpty { field } => record(field, "not_empty"),
        RuleKind::ForbidField { field } => record(field, "forbid_field"),
        RuleKind::RefExists { field, target } => named(
            REF_RULE_FIELDS,
            [str_value(field), str_value("ref_exists"), strength.clone(), table.clone(), str_value(target)],
        ),
        RuleKind::Unique { field, scope } => named(
            UNIQUE_RULE_FIELDS,
            [str_value(field), str_value("unique"), strs(scope), strength.clone(), table.clone()],
        ),
        RuleKind::MinCount { dims, min, required } => named(
            MIN_RULE_FIELDS,
            [
                strs(dims),
                str_value("min_count"),
                Value::Int(*min),
                Value::List(required.iter().map(|g| Value::List(g.clone())).collect()),
                strength.clone(),
                table.clone(),
            ],
        ),
        RuleKind::MaxCount { dims, max } => named(
            MAX_RULE_FIELDS,
            [strs(dims), str_value("max_count"), Value::Int(*max), strength.clone(), table.clone()],
        ),
    }
}

fn user_table(v: &Value) -> Result<String> {
    let t = string(v)?;
    if !table_ok(t) || t.starts_with('_') {
        return Err(bad("rule table is not a user table"));
    }
    Ok(t.to_owned())
}

fn field_name(v: &Value) -> Result<String> {
    let f = string(v)?;
    if !field_ok(f) {
        return Err(bad("rule field breaks the field rules"));
    }
    Ok(f.to_owned())
}

fn field_names(v: &Value) -> Result<Vec<String>> {
    list(v)?.iter().map(field_name).collect()
}

fn inv_rule_id_check(rule: &str) -> Result<()> {
    rule_id_check(rule)?;
    if rule.len() > RULE_ID_MAX || GUARD_ROW_IDS.contains(&rule) || BUILTIN_RULES.contains(&rule) {
        return Err(bad("rule id is too long, a fixed row name, or a built-in rule"));
    }
    Ok(())
}

fn decode_rule(rule_id: &str, fields: &[(String, Value)]) -> Result<Rule> {
    inv_rule_id_check(rule_id)?;
    let kind = fields.iter().find(|(n, _)| n == "kind").map(|(_, v)| v).ok_or_else(|| bad("rule row has no kind"))?;
    let (table, strength, kind) = match string(kind)? {
        k @ ("not_empty" | "forbid_field") => {
            let [field, _, strength, table] = fields_named(fields, RECORD_RULE_FIELDS)?;
            let field = field_name(field)?;
            let kind = if k == "not_empty" { RuleKind::NotEmpty { field } } else { RuleKind::ForbidField { field } };
            (table, strength, kind)
        }
        "ref_exists" => {
            let [field, _, strength, table, target] = fields_named(fields, REF_RULE_FIELDS)?;
            (table, strength, RuleKind::RefExists { field: field_name(field)?, target: user_table(target)? })
        }
        "unique" => {
            let [field, _, scope, strength, table] = fields_named(fields, UNIQUE_RULE_FIELDS)?;
            let field = field_name(field)?;
            let scope = field_names(scope)?;
            ascending(&scope.iter().map(|s| s.as_bytes()).collect::<Vec<_>>())?;
            if scope.contains(&field) {
                return Err(bad("unique scope repeats the target field"));
            }
            (table, strength, RuleKind::Unique { field, scope })
        }
        "min_count" => {
            let [dims, _, min, required, strength, table] = fields_named(fields, MIN_RULE_FIELDS)?;
            let required: Vec<Vec<Value>> =
                list(required)?.iter().map(|g| list(g).map(<[Value]>::to_vec)).collect::<Result<_>>()?;
            let keys = required.iter().map(|g| ce_bytes(&Value::List(g.clone()))).collect::<Result<Vec<_>>>()?;
            ascending(&keys)?;
            let kind = RuleKind::MinCount { dims: count_dims(dims)?, min: int_in(min, 0, i64::MAX)?, required };
            (table, strength, kind)
        }
        "max_count" => {
            let [dims, _, max, strength, table] = fields_named(fields, MAX_RULE_FIELDS)?;
            (table, strength, RuleKind::MaxCount { dims: count_dims(dims)?, max: int_in(max, 0, i64::MAX)? })
        }
        _ => return Err(bad("rule kind is not in the closed set")),
    };
    let strength = match string(strength)? {
        "hard" => Strength::Hard,
        "soft" => Strength::Soft,
        _ => return Err(bad("rule strength is not hard or soft")),
    };
    let rule = Rule { id: rule_id.to_owned(), table: user_table(table)?, strength, kind };
    rule.check()?;
    Ok(rule)
}

fn count_dims(v: &Value) -> Result<Vec<String>> {
    let dims = field_names(v)?;
    let distinct: BTreeSet<&String> = dims.iter().collect();
    if dims.len() > MAX_DIMS || distinct.len() != dims.len() {
        return Err(bad("count rule dims are not 0 to 8 distinct fields"));
    }
    Ok(dims)
}

fn decode_guard_fields(id: &str, fields: &[(String, Value)]) -> Result<GuardRow> {
    Ok(match id {
        "detectors" => {
            let [cov, drop, count, pct, pairs, loss, off] = fields_named(fields, DETECTORS_FIELDS)?;
            let off: Vec<String> = list(off)?
                .iter()
                .map(|v| {
                    let s = string(v)?;
                    if !DETECTORS.contains(&s) {
                        return Err(bad("off names an unknown detector"));
                    }
                    Ok(s.to_owned())
                })
                .collect::<Result<_>>()?;
            ascending(&off.iter().map(|s| s.as_bytes()).collect::<Vec<_>>())?;
            GuardRow::Detectors(DetectorsRow {
                a2_coverage_min: match cov {
                    Value::Null => None,
                    v => Some(int_in(v, 1, i64::MAX)?),
                },
                a2_drop_pct: int_in(drop, 1, 99)?,
                a3_count: int_in(count, 1, i64::MAX)?,
                a3_pct: int_in(pct, 0, 100)?,
                a5_max_pairs: int_in(pairs, 0, i64::MAX)?,
                a7_loss: int_in(loss, 0, i64::MAX)?,
                off,
            })
        }
        "groups" => {
            let [tables] = fields_named(fields, ["tables"])?;
            let mut out = Vec::new();
            for item in list(tables)? {
                let (t, f) = pair(item)?;
                let t = string(t)?;
                if !table_ok(t) {
                    return Err(bad("groups table breaks the table rules"));
                }
                let f: Vec<String> = list(f)?.iter().map(|v| string(v).map(str::to_owned)).collect::<Result<_>>()?;
                let distinct: BTreeSet<&String> = f.iter().collect();
                if f.is_empty() || f.len() > MAX_DIMS || distinct.len() != f.len() || !f.iter().all(|x| field_ok(x)) {
                    return Err(bad("groups fields are not 1 to 8 distinct top-level field names"));
                }
                out.push((t.to_owned(), f));
            }
            ascending(&out.iter().map(|(t, _)| t.as_bytes()).collect::<Vec<_>>())?;
            GuardRow::Groups(out)
        }
        "protected" => {
            let [items] = fields_named(fields, ["fields"])?;
            let mut out = Vec::new();
            for item in list(items)? {
                let (t, f) = pair(item)?;
                let (t, f) = (string(t)?, string(f)?);
                if !table_ok(t) || !field_ok(f) {
                    return Err(bad("protected item breaks the table or field rules"));
                }
                out.push((t.to_owned(), f.to_owned()));
            }
            ascending(&out.iter().map(|(t, f)| (t.as_bytes(), f.as_bytes())).collect::<Vec<_>>())?;
            GuardRow::Protected(out)
        }
        "lexicon" => {
            let [fold, longest, terms, version, boundary] = fields_named(fields, LEXICON_FIELDS)?;
            let out: Vec<String> = list(terms)?
                .iter()
                .map(|v| {
                    let s = string(v)?;
                    if !text_ok(s) || s.len() > TERM_MAX {
                        return Err(bad("lexicon term is empty, too long, or has NUL"));
                    }
                    Ok(s.to_owned())
                })
                .collect::<Result<_>>()?;
            ascending(&out.iter().map(|s| s.as_bytes()).collect::<Vec<_>>())?;
            GuardRow::Lexicon(LexiconRow {
                case_fold: boolean(fold)?,
                longest_match: boolean(longest)?,
                terms: out,
                version: int_in(version, 1, i64::MAX)?,
                word_boundary: boolean(boundary)?,
            })
        }
        "freeze" => {
            let [frozen, epoch, reason, sig] = fields_named(fields, FREEZE_FIELDS)?;
            let frozen = boolean(frozen)?;
            let epoch = int_in(epoch, 0, i64::MAX)?;
            let row = if frozen {
                let reason = string(reason)?;
                reason_code(reason, "freeze reason")?;
                let Value::Map(m) = sig else { return Err(bad("frozen row has no sig map")) };
                let (key, sig) = match m.as_slice() {
                    [(k, Value::Bytes(key)), (s, Value::Bytes(sig))] if k == "key" && s == "sig" => (key, sig),
                    _ => return Err(bad("freeze sig is not Map[key, sig] of Bytes")),
                };
                let row = FreezeRow {
                    frozen,
                    epoch,
                    reason: Some(reason.to_owned()),
                    sig: Some((key.clone(), sig.clone())),
                };
                super::emergency::freeze_sig(&row)?;
                row
            } else {
                if *reason != Value::Null || *sig != Value::Null || epoch < 1 {
                    return Err(bad("an unfrozen row has a reason, a sig, or epoch 0"));
                }
                FreezeRow {
                    frozen,
                    epoch,
                    reason: None,
                    sig: None,
                }
            };
            GuardRow::Freeze(row)
        }
        "limits" => {
            let [emergency, max, reserve, warn] = fields_named(fields, LIMITS_FIELDS)?;
            let row = LimitsRow {
                emergency_bytes: int_in(emergency, 0, i64::MAX)?,
                max_file_bytes: int_in(max, 1, i64::MAX)?,
                reserve_percent: int_in(reserve, 0, 100)?,
                warn_file_bytes: int_in(warn, 0, i64::MAX)?,
            };
            row.check()?;
            GuardRow::Limits(row)
        }
        "recycle" => {
            let [age, bytes] = fields_named(fields, RECYCLE_FIELDS)?;
            GuardRow::Recycle(RecycleRow {
                min_age_days: int_in(age, 0, i64::MAX)?,
                min_bytes: int_in(bytes, 0, i64::MAX)?,
            })
        }
        "retention" => {
            let [last, sealed, since, tags] = fields_named(fields, RETENTION_FIELDS)?;
            let row = RetentionRow {
                keep_last: match last {
                    Value::Null => None,
                    v => Some(int_in(v, 1, i64::MAX)?),
                },
                keep_sealed: boolean(sealed)?,
                keep_since: match since {
                    Value::Null => None,
                    v => Some(int_in(v, 0, i64::MAX)?),
                },
                keep_tags: boolean(tags)?,
            };
            row.check()?;
            GuardRow::Retention(row)
        }
        "grants" => return Err(bad("the grants row is reserved and nothing decodes")),
        _ => match id.strip_prefix(INV_PREFIX) {
            Some(rule) => GuardRow::Invariant { id: id.to_owned(), rule: decode_rule(rule, fields)? },
            None => return Err(bad("_guard row id is not enumerated")),
        },
    })
}

fn decode_schema_fields(id: &str, fields: &[(String, Value)]) -> Result<Vec<(String, Profile)>> {
    if !table_ok(id) || id.starts_with('_') {
        return Err(bad("_schema row id is not a user table"));
    }
    let [items] = fields_named(fields, ["profiles"])?;
    let mut out = Vec::new();
    for item in list(items)? {
        let (f, p) = pair(item)?;
        let f = string(f)?;
        if !field_ok(f) {
            return Err(bad("_schema field breaks the field rules"));
        }
        let p = match string(p)? {
            "raw" => Profile::Raw,
            "technical" => Profile::Technical,
            _ => return Err(bad("_schema profile is not raw or technical")),
        };
        out.push((f.to_owned(), p));
    }
    ascending(&out.iter().map(|(f, _)| f.as_bytes()).collect::<Vec<_>>())?;
    Ok(out)
}

/// The fields of a `_schema` row.
#[must_use]
pub fn schema_fields(profiles: &[(String, Profile)]) -> Vec<(String, Value)> {
    vec![(
        "profiles".to_owned(),
        Value::List(profiles.iter().map(|(f, p)| Value::List(vec![str_value(f), str_value(p.code())])).collect()),
    )]
}

/// Decodes a control row of `_guard`, `_schema`, `_policy`, or `_actors`.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for another table, an id outside the
/// enumeration, or fields outside the fixed format (`control-row-invalid`).
pub fn decode_control(rec: &Record) -> Result<ControlRow> {
    let fields: Vec<(String, Value)> = rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
    match rec.table.as_str() {
        GUARD_TABLE => decode_guard_fields(&rec.id, &fields).map(ControlRow::Guard),
        SCHEMA_TABLE => decode_schema_fields(&rec.id, &fields).map(ControlRow::Schema),
        POLICY_TABLE => Ok(ControlRow::Policy),
        ACTORS_TABLE => Ok(ControlRow::Actors),
        _ => Err(bad("not a gated control table")),
    }
}

/// The guard configuration of the effective view before a step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuardConfig {
    /// `_guard.detectors`.
    pub detectors: DetectorsRow,
    /// `_guard.groups`.
    pub groups: Dims,
    /// `_guard.protected`.
    pub protected: BTreeSet<(String, String)>,
    /// `_guard.lexicon`.
    pub lexicon: LexiconRow,
    /// `_schema` profiles that are not `prose`.
    pub profiles: BTreeMap<(String, String), Profile>,
    /// `_guard.limits`.
    pub limits: LimitsRow,
    /// `_guard.recycle`.
    pub recycle: RecycleRow,
    /// `_guard.retention`.
    pub retention: RetentionRow,
    /// `_guard.inv-*` rules by rule id (built-in rules are not here).
    pub rules: BTreeMap<String, Rule>,
}

impl GuardConfig {
    /// Reads the configuration from effective `0x02` leaves.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when an effective `_guard` or `_schema`
    /// leaf cannot be read or decoded: the effective view is corrupt.
    pub fn from_effective(controls: &Snapshot) -> Result<Self> {
        let mut cfg = GuardConfig::default();
        for ((table, id), v) in controls {
            if table != GUARD_TABLE && table != SCHEMA_TABLE {
                continue;
            }
            let rec = v.readable().ok_or_else(|| bad("an effective control leaf cannot be read"))?;
            if rec.table != *table || rec.id != *id {
                return Err(bad("effective leaf table or id is not its key"));
            }
            match decode_control(rec)? {
                ControlRow::Guard(GuardRow::Detectors(d)) => cfg.detectors = d,
                ControlRow::Guard(GuardRow::Groups(g)) => cfg.groups = g.into_iter().collect(),
                ControlRow::Guard(GuardRow::Protected(p)) => cfg.protected = p.into_iter().collect(),
                ControlRow::Guard(GuardRow::Lexicon(t)) => cfg.lexicon = t,
                ControlRow::Guard(GuardRow::Limits(l)) => cfg.limits = l,
                ControlRow::Guard(GuardRow::Recycle(r)) => cfg.recycle = r,
                ControlRow::Guard(GuardRow::Retention(r)) => cfg.retention = r,
                ControlRow::Guard(GuardRow::Invariant { rule, .. }) => {
                    cfg.rules.insert(rule.id.clone(), rule);
                }
                ControlRow::Schema(p) => {
                    cfg.profiles.extend(p.into_iter().map(|(f, pr)| ((id.clone(), f), pr)));
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    /// The profile of `(table, field)`.
    #[must_use]
    pub fn profile(&self, table: &str, field: &str) -> Profile {
        self.profiles.get(&(table.to_owned(), field.to_owned())).copied().unwrap_or(Profile::Prose)
    }

    /// Built-in rule `retention_ge_window` on this configuration.
    #[must_use]
    pub fn retention_ge_window(&self) -> bool {
        retention_ge_window(&self.retention, &self.recycle)
    }

    /// The storage limits of the effective `limits` leaf, or
    /// `SpaceLimits::default()` without one. This is the only
    /// value the single `LocalChange::SetLimits` write point may carry.
    ///
    /// # Errors
    ///
    /// As [`LimitsRow::space_limits`].
    #[cfg(feature = "store")]
    pub fn space_limits(&self) -> Result<SpaceLimits> {
        self.limits.space_limits()
    }
}

/// How a new control row compares with the old one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Same meaning.
    Same,
    /// `limits` with `max_file_bytes` up or `warn_file_bytes` changed and
    /// nothing tightened or loosened (`max_file_bytes` down is
    /// [`Direction::Tightened`]): `a10-capacity` (low).
    Capacity,
    /// Stricter only.
    Tightened,
    /// Looser in at least one attribute, or not comparable.
    Loosened,
}

fn set_dir<T: Ord>(old: &BTreeSet<T>, new: &BTreeSet<T>) -> (bool, bool) {
    (old.difference(new).next().is_some(), new.difference(old).next().is_some())
}

fn detectors_dir(o: &DetectorsRow, n: &DetectorsRow) -> (bool, bool) {
    let mut loose = false;
    let mut tight = false;
    let mut up_is_loose = |old: i64, new: i64| {
        loose |= new > old;
        tight |= new < old;
    };
    up_is_loose(o.a2_drop_pct, n.a2_drop_pct);
    up_is_loose(o.a3_count, n.a3_count);
    up_is_loose(o.a3_pct, n.a3_pct);
    up_is_loose(n.a5_max_pairs, o.a5_max_pairs);
    up_is_loose(o.a7_loss, n.a7_loss);
    match (o.a2_coverage_min, n.a2_coverage_min) {
        (None, Some(_)) => tight = true,
        (a, b) if a != b => loose = true,
        _ => {}
    }
    let (off_o, off_n): (BTreeSet<&String>, BTreeSet<&String>) = (o.off.iter().collect(), n.off.iter().collect());
    let (removed, added) = set_dir(&off_o, &off_n);
    loose |= added;
    tight |= removed;
    (loose, tight)
}

fn profiles_dir(o: &[(String, Profile)], n: &[(String, Profile)]) -> (bool, bool) {
    let (om, nm): (BTreeMap<&String, Profile>, BTreeMap<&String, Profile>) =
        (o.iter().map(|(f, p)| (f, *p)).collect(), n.iter().map(|(f, p)| (f, *p)).collect());
    let mut loose = false;
    let mut tight = false;
    for f in om.keys().chain(nm.keys()) {
        let (a, b) = (om.get(f).copied().unwrap_or(Profile::Prose), nm.get(f).copied().unwrap_or(Profile::Prose));
        loose |= b < a;
        tight |= b > a;
    }
    (loose, tight)
}

/// Folding on matches more; a word boundary or longest match matches
/// fewer terms; the version is a label.
fn lexicon_dir(o: &LexiconRow, n: &LexiconRow) -> (bool, bool) {
    let (removed, added) = set_dir(&o.terms.iter().collect(), &n.terms.iter().collect());
    let mut loose = removed;
    let mut tight = added;
    let mut flag = |old: bool, new: bool, on_is_loose: bool| {
        if old != new {
            if new == on_is_loose {
                loose = true;
            } else {
                tight = true;
            }
        }
    };
    flag(o.case_fold, n.case_fold, false);
    flag(o.word_boundary, n.word_boundary, true);
    flag(o.longest_match, n.longest_match, true);
    (loose, tight)
}

fn limits_dir(o: &LimitsRow, n: &LimitsRow) -> Direction {
    if n.reserve_percent < o.reserve_percent || n.emergency_bytes != o.emergency_bytes {
        Direction::Loosened
    } else if n.reserve_percent > o.reserve_percent || n.max_file_bytes < o.max_file_bytes {
        Direction::Tightened
    } else if n.max_file_bytes > o.max_file_bytes || n.warn_file_bytes != o.warn_file_bytes {
        Direction::Capacity
    } else {
        Direction::Same
    }
}

fn recycle_dir(o: &RecycleRow, n: &RecycleRow) -> (bool, bool) {
    let loose = n.min_age_days < o.min_age_days || n.min_bytes < o.min_bytes;
    let tight = n.min_age_days > o.min_age_days || n.min_bytes > o.min_bytes;
    (loose, tight)
}

/// `None` keeps all, so it is above every count.
fn keep_dir(old: Option<i64>, new: Option<i64>) -> (bool, bool) {
    match (old, new) {
        (None, None) => (false, false),
        (None, Some(_)) => (true, false),
        (Some(_), None) => (false, true),
        (Some(a), Some(b)) => (b < a, b > a),
    }
}

fn retention_dir(o: &RetentionRow, n: &RetentionRow) -> (bool, bool) {
    let parts = [
        keep_dir(o.keep_last, n.keep_last),
        keep_dir(o.keep_since, n.keep_since),
        (o.keep_sealed && !n.keep_sealed, !o.keep_sealed && n.keep_sealed),
        (o.keep_tags && !n.keep_tags, !o.keep_tags && n.keep_tags),
    ];
    (parts.iter().any(|p| p.0), parts.iter().any(|p| p.1))
}

fn rule_dir(o: &Rule, n: &Rule) -> (bool, bool) {
    let mut loose = o.table != n.table;
    let mut tight = false;
    match (o.strength, n.strength) {
        (Strength::Hard, Strength::Soft) => loose = true,
        (Strength::Soft, Strength::Hard) => tight = true,
        _ => {}
    }
    let (l, t) = match (&o.kind, &n.kind) {
        (RuleKind::Unique { field: fo, scope: so }, RuleKind::Unique { field: fnew, scope: sn }) => {
            let (removed, added) = set_dir(&so.iter().collect(), &sn.iter().collect());
            (fo != fnew || added, removed)
        }
        (
            RuleKind::MinCount { dims: d_o, min: mo, required: ro },
            RuleKind::MinCount { dims: d_n, min: mn, required: rn },
        ) => {
            let ce_set = |groups: &[Vec<Value>]| -> Option<BTreeSet<Vec<u8>>> {
                groups.iter().map(|g| ce_bytes(&Value::List(g.clone())).ok()).collect()
            };
            let (removed, added) = match (ce_set(ro), ce_set(rn)) {
                (Some(a), Some(b)) => set_dir(&a, &b),
                _ => (true, false),
            };
            (d_o != d_n || mn < mo || removed, mn > mo || added)
        }
        (RuleKind::MaxCount { dims: d_o, max: mo }, RuleKind::MaxCount { dims: d_n, max: mn }) => {
            (d_o != d_n || mn > mo, mn < mo)
        }
        (a, b) => (a != b, false),
    };
    loose |= l;
    tight |= t;
    (loose, tight)
}

fn default_like(row: &ControlRow) -> Option<ControlRow> {
    Some(match row {
        ControlRow::Guard(GuardRow::Detectors(_)) => ControlRow::Guard(GuardRow::Detectors(DetectorsRow::default())),
        ControlRow::Guard(GuardRow::Groups(_)) => ControlRow::Guard(GuardRow::Groups(Vec::new())),
        ControlRow::Guard(GuardRow::Protected(_)) => ControlRow::Guard(GuardRow::Protected(Vec::new())),
        ControlRow::Guard(GuardRow::Lexicon(_)) => ControlRow::Guard(GuardRow::Lexicon(LexiconRow::default())),
        ControlRow::Guard(GuardRow::Limits(_)) => ControlRow::Guard(GuardRow::Limits(LimitsRow::default())),
        ControlRow::Guard(GuardRow::Recycle(_)) => ControlRow::Guard(GuardRow::Recycle(RecycleRow::default())),
        ControlRow::Guard(GuardRow::Retention(_)) => ControlRow::Guard(GuardRow::Retention(RetentionRow::default())),
        ControlRow::Schema(_) => ControlRow::Schema(Vec::new()),
        _ => return None,
    })
}

/// Compares an old effective row with a new raw row of the same key;
/// `None` is an absent row, which reads as the default of its kind; an
/// added rule is tightened and a deleted rule loosened. `freeze` rows,
/// `_policy` rows, and any pair that cannot be compared are
/// [`Direction::Loosened`]. The caller has already found the two record
/// hashes different.
#[must_use]
pub fn compare_control(old: Option<&ControlRow>, new: Option<&ControlRow>) -> Direction {
    let (old, new) = match (old, new) {
        (Some(o), Some(n)) => (o.clone(), n.clone()),
        (Some(ControlRow::Guard(GuardRow::Invariant { .. })), None) => return Direction::Loosened,
        (None, Some(ControlRow::Guard(GuardRow::Invariant { .. }))) => return Direction::Tightened,
        (Some(o), None) => match default_like(o) {
            Some(d) => (o.clone(), d),
            None => return Direction::Loosened,
        },
        (None, Some(n)) => match default_like(n) {
            Some(d) => (d, n.clone()),
            None => return Direction::Loosened,
        },
        (None, None) => return Direction::Same,
    };
    if let (ControlRow::Guard(GuardRow::Limits(o)), ControlRow::Guard(GuardRow::Limits(n))) = (&old, &new) {
        return limits_dir(o, n);
    }
    let (loose, tight) = match (&old, &new) {
        (ControlRow::Guard(GuardRow::Detectors(o)), ControlRow::Guard(GuardRow::Detectors(n))) => detectors_dir(o, n),
        (ControlRow::Guard(GuardRow::Groups(o)), ControlRow::Guard(GuardRow::Groups(n))) => (o != n, false),
        (ControlRow::Guard(GuardRow::Protected(o)), ControlRow::Guard(GuardRow::Protected(n))) => {
            set_dir(&o.iter().collect(), &n.iter().collect())
        }
        (ControlRow::Guard(GuardRow::Lexicon(o)), ControlRow::Guard(GuardRow::Lexicon(n))) => lexicon_dir(o, n),
        (ControlRow::Guard(GuardRow::Recycle(o)), ControlRow::Guard(GuardRow::Recycle(n))) => recycle_dir(o, n),
        (ControlRow::Guard(GuardRow::Retention(o)), ControlRow::Guard(GuardRow::Retention(n))) => retention_dir(o, n),
        (ControlRow::Guard(GuardRow::Invariant { rule: o, .. }), ControlRow::Guard(GuardRow::Invariant { rule: n, .. })) => {
            rule_dir(o, n)
        }
        (ControlRow::Schema(o), ControlRow::Schema(n)) => profiles_dir(o, n),
        _ => (true, false),
    };
    match (loose, tight) {
        (true, _) => Direction::Loosened,
        (false, true) => Direction::Tightened,
        (false, false) => Direction::Same,
    }
}

/// The effective `0x02` leaves after a step. When
/// `released` (the step passed its gate), each gated row of the change list
/// whose new side is absent, or readable and decodable, replaces the old
/// leaf; a new side that cannot be read or decoded never takes effect, so
/// the old leaf stays, confirmed or not (a `grants` row, a `limits` row
/// with a `recycle` field, a built-in rule row: none ever becomes a leaf).
/// When not released
/// every leaf stays.
///
/// # Errors
///
/// As [`Version::hash`].
pub fn release_controls(effective: &Snapshot, rows: &[Row], released: bool) -> Result<Snapshot> {
    let mut out = effective.clone();
    if !released {
        return Ok(out);
    }
    for r in rows.iter().filter(|r| GATED_TABLES.contains(&r.table.as_str())) {
        let key: Key = (r.table.clone(), r.id.clone());
        match &r.after {
            None => {
                out.remove(&key);
            }
            Some(v) => {
                if v.readable().is_some_and(|rec| decode_control(rec).is_ok()) {
                    v.hash()?;
                    out.insert(key, v.clone());
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn decode_effective(v: &Version) -> Result<ControlRow> {
    let rec = v.readable().ok_or_else(|| bad("an effective control leaf cannot be read"))?;
    decode_control(rec)
}

pub(crate) fn ce_eq(a: Option<&Value>, b: Option<&Value>) -> Result<bool> {
    Ok(match (a, b) {
        (Some(x), Some(y)) => ce_bytes(x)? == ce_bytes(y)?,
        (None, None) => true,
        _ => false,
    })
}
