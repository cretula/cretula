// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Detectors A1 to A15, `dimension-value`, and `control-row-invalid`
//!
//! Every detector reads only the materialized step ([`Materialized`]), the
//! base snapshot, the group counts of report key 9 ([`Materialized::groups`]),
//! the effective configuration before the step ([`GuardConfig`]), and the
//! inputs of [`DetectInput`]. Each has three results: nothing, hits, or
//! unverified. All arithmetic is integer; ratios are cross-multiplied.
//!
//! Unverified shapes depend only on what is missing: one record's content gives `[table, Null, Null]` (A9 and A10
//! `[table, Null, id]`, A1 and A7 all `Null`); a table-level input gives
//! `[table, Null, Null]`; a global input gives all `Null` (A14
//! `[Null, Null, actor]`). Each unverified hit adds a key 18 row.
//!
//! Content detectors (A3, A4, A5, A6, A8, A11, A12) look at user tables
//! only (a name not starting with `_`).
//!
//! A changed or deleted `_suspends` row is refused `append-only` here, and
//! only here; it is not an A10 reason. `a10-unfreeze` and
//! `a10-suspend-lift` are reported even when `a10` is off.

use std::collections::{BTreeMap, BTreeSet};

use super::codes::{GroupKey, ReasonInstance, Severity, dim_code_ok, raw_severities};
use super::control::{
    ACTORS_TABLE, ControlRow, Direction, GATED_TABLES, GUARD_TABLE, GuardConfig, GuardRow, LexiconRow, Profile, ce_eq,
    compare_control, decode_control, decode_effective,
};
use super::emergency::{self, FREEZE_ROW, FreezeEdit, Roles, SuspendEdit};
use super::materialize::{Key, Materialized, RowKind, Snapshot, Version, group_of};
use super::report::{
    Drift, DriftRow, FieldRow, GroupRow, Hit, Rate, ReasonRow, Sample, TrustSummary, UnverifiedCause, UnverifiedRow,
    aggregate_reason_hits,
};
use super::{bad, ce_bytes, field_ok, str_value, text_ok};
use crate::ce::Value;
use crate::commit::SESSIONS_TABLE;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::query::{self, BoundExpr, BoundPred, FieldType, field_keys, ordered_value};
use crate::record::Record;
use crate::rules::{ClaimsView, Outcome, Policy, RecordView, UpstreamView, grade};
use crate::session::{Session, UNATTRIBUTED_ACTOR};
use crate::simhash;
use crate::systables::{REVERTS_TABLE, SUSPENDS_TABLE, SystemRecord};
use crate::text;

/// A1 thresholds in fifths of a point: strictly above.
pub const A1_LOW: i64 = 2_000;
/// See [`A1_LOW`].
pub const A1_HIGH: i64 = 10_000;
/// See [`A1_LOW`].
pub const A1_REJECT: i64 = 20_000;
/// A1 weights per level D0 to D4; a level above 4 weighs as D4.
pub const LEVEL_WEIGHT: [i64; 5] = [1, 2, 4, 8, 16];
/// A1 multipliers in fifths: delete, modify, insert.
pub const A1_DELETE: i64 = 15;
/// See [`A1_DELETE`].
pub const A1_MODIFY: i64 = 5;
/// See [`A1_DELETE`].
pub const A1_INSERT: i64 = 1;
/// A1 group churn and A15: a group needs at least this many records.
pub const GROUP_MIN: i64 = 20;
/// A1 group churn: more than this percent removed or changed.
pub const CHURN_PCT: i64 = 3;
/// A14: `window_sum` above this is `high`.
pub const A14_LIMIT: i64 = 10_000;
/// A14 window, open at both ends: `(t − 24 h, t)`.
pub const A14_WINDOW_MS: i64 = 86_400_000;
/// A15: more than this percent is `low`.
pub const A15_LOW_PCT: i64 = 3;
/// A15: more than this percent is `high`.
pub const A15_HIGH_PCT: i64 = 10;
/// A3: a value shrinks when its new length × 5 is below the old one and
/// the old one is at least this.
pub const A3_SHRINK_MIN: usize = 20;
/// A5: near duplicates are at most this far apart.
pub const A5_NEAR: u32 = 3;
/// A5: template prefix length in scalars.
pub const A5_PREFIX: usize = 16;
/// A5: a prefix class this large is a template.
pub const A5_TEMPLATE_ROWS: usize = 5;
/// A7: tidy reviews need at least this many reviews.
pub const A7_MIN_REVIEWS: usize = 5;
/// A8: more than this percent at a cap, and at least [`A8_MIN`] values.
pub const A8_PCT: i64 = 10;
/// See [`A8_PCT`].
pub const A8_MIN: i64 = 5;
/// A4 script drift: more than this percent of the changed string fields.
pub const A4_SCRIPT_PCT: i64 = 1;
/// The field that names a record's language (the `lang` facet).
pub const LANG_FIELD: &str = "lang";
const CANARY_TABLE: &str = "_canary";
const LOW_ONLY: &[Severity] = &[Severity::Low];
/// Codes `_guard.detectors.off` never silences: lifting the emergency stop
/// and lifting a suspension both loosen, and turning A10 off must not make
/// them reasonless.
const ALWAYS_ON: [&str; 2] = ["a10-unfreeze", "a10-suspend-lift"];

/// Levels above D0: `(table, id)` to `(level before, level after)`. A
/// readable version not listed is D0. A listed key outside the change list
/// is an indirect level change of a record the step did not write.
pub type Levels = BTreeMap<Key, (u8, u8)>;

/// The STATS baseline A4 script drift reads: per language code, the
/// scripts (names of [`dominant_script`]) seen for it.
pub type ScriptBaseline = BTreeMap<String, BTreeSet<String>>;

/// The level [`grade`] gives a record: `Some(0)` with no policy, `None`
/// when the record is masked or held.
#[must_use]
pub fn grade_level(
    record: &dyn RecordView,
    claims: &dyn ClaimsView,
    upstream: &dyn UpstreamView,
    policy: Option<&Policy>,
) -> Option<u8> {
    match grade(record, claims, upstream, policy) {
        Outcome::Off => Some(0),
        Outcome::Graded(why) => Some(why.level),
        Outcome::Unreadable => None,
    }
}

/// One suggested review of a batch (A7 tidy reviews).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    /// The review claim.
    pub claim: Hash,
    /// Hash of its reason text.
    pub reason: Hash,
    /// Whether it passes the record.
    pub passed: bool,
}

/// A scope test: whether a record version is inside the scope. A scope
/// that does not parse allows nothing.
pub type ScopeFn<'a> = &'a dyn Fn(&str, &Record) -> bool;

/// A declared scope (a session's or a grant's `scope`) read with the
/// query semantics: the condition of
/// [`crate::query::parse`] bound without a spec ([`crate::query::Ast::bind`]
/// with `None`), tested on one record version. A field that is not there
/// does not match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeQuery {
    /// The text has no condition: it declares no range (the step is
    /// `a12-scope-undeclared`, like a session without a scope).
    Empty,
    /// The text does not parse or bind, has a clause other than the
    /// condition (`count`, `group by`, `order`, `after`, `limit`, `as of`),
    /// or names a predicate one record cannot answer (`session =`, a
    /// provider): it allows nothing.
    Nothing,
    /// The condition.
    Expr(BoundExpr),
}

fn record_only(e: &BoundExpr) -> bool {
    match e {
        BoundExpr::And(p) | BoundExpr::Or(p) => p.iter().all(record_only),
        BoundExpr::Not(x) => record_only(x),
        BoundExpr::Pred(p) => matches!(p, BoundPred::In { .. } | BoundPred::Prefix { .. } | BoundPred::Range { .. }),
    }
}

fn scope_test(e: &BoundExpr, rec: &Record) -> bool {
    match e {
        BoundExpr::And(p) => p.iter().all(|x| scope_test(x, rec)),
        BoundExpr::Or(p) => p.iter().any(|x| scope_test(x, rec)),
        BoundExpr::Not(x) => !scope_test(x, rec),
        BoundExpr::Pred(BoundPred::In { field, declared, keys }) => {
            rec.field(field).is_some_and(|v| field_keys(*declared, v).iter().any(|k| keys.binary_search(k).is_ok()))
        }
        BoundExpr::Pred(BoundPred::Prefix { field, ty, declared, prefix }) => rec.field(field).is_some_and(|v| {
            field_keys(*declared, v).iter().any(|k| match (ty, k) {
                (FieldType::Str, query::Key::Str(s)) | (FieldType::Ref, query::Key::Ref(s)) => {
                    s.as_bytes().starts_with(prefix.as_bytes())
                }
                _ => false,
            })
        }),
        BoundExpr::Pred(BoundPred::Range { field, ty, lo, hi }) => {
            ordered_value(*ty, rec.field(field)).is_some_and(|v| *lo <= v && v <= *hi)
        }
        BoundExpr::Pred(_) => false,
    }
}

impl ScopeQuery {
    /// Reads scope text.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let Ok(ast) = query::parse(text) else { return Self::Nothing };
        if ast.count || !ast.group_by.is_empty() || ast.order_id || ast.after.is_some() || ast.limit.is_some() || ast.at.is_some() {
            return Self::Nothing;
        }
        let Ok(bound) = ast.bind(None) else { return Self::Nothing };
        match bound.expr {
            None => Self::Empty,
            Some(e) if record_only(&e) => Self::Expr(e),
            Some(_) => Self::Nothing,
        }
    }

    /// Whether `rec` is inside the scope.
    #[must_use]
    pub fn allows(&self, rec: &Record) -> bool {
        match self {
            Self::Expr(e) => scope_test(e, rec),
            Self::Empty | Self::Nothing => false,
        }
    }
}

/// A12 scope.
#[derive(Clone, Copy)]
pub enum Scope<'a> {
    /// Neither a grant nor the session declares one.
    Undeclared,
    /// The session's own scope.
    Session(ScopeFn<'a>),
    /// The grant's scope.
    Grant(ScopeFn<'a>),
}

/// A14 input: decision time and earlier events of the nominal actor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateInput {
    /// Decision time.
    pub t_ms: i64,
    /// `(event_ms, a1 score)` of earlier events; outside the window they are
    /// dropped.
    pub history: Vec<(i64, i64)>,
}

/// One A15 group at the last release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftGroup {
    /// The group.
    pub group: GroupKey,
    /// Records in the group at the release.
    pub base_count: i64,
    /// Record hash at the release of each id this group tracks; `None` is
    /// absent at the release.
    pub release: BTreeMap<String, Option<Hash>>,
    /// Ids whose value before the step differs from the release.
    pub drifted: BTreeSet<String>,
}

/// A15 input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriftInput {
    /// Nothing was ever released: only key 18 `[a15, no-baseline]`.
    NeverReleased,
    /// A release exists but its material cannot be read.
    Missing,
    /// The last release.
    Baseline {
        /// The release's `db_root`.
        baseline: Hash,
        /// Its groups.
        groups: Vec<DriftGroup>,
    },
}

/// An input a detector could not get, declared by the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missing {
    /// Detector id (`a1` to `a15`).
    pub detector: String,
    /// The table of a table-level input; `None` for a global input.
    pub table: Option<String>,
    /// The record id for A9 and A10 when one record cannot be read.
    pub target: Option<String>,
    /// Why: `missing-input` or `no-baseline` (global), `no-index` or
    /// `resource-limit` (table), `masked-input` (record).
    pub cause: UnverifiedCause,
}

/// Global trust inputs report key 11 copies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrustInputs {
    /// Signed reviews the step invalidates.
    pub audits_invalidated: i64,
    /// Claims that now count.
    pub claims_gained: i64,
    /// Claims that no longer count.
    pub claims_lost: i64,
}

/// What the detectors read.
pub struct DetectInput<'a> {
    /// The base snapshot ([`Materialized::groups`] used the same).
    pub base: &'a Snapshot,
    /// The step.
    pub step: &'a Materialized,
    /// Report key 9 of the step.
    pub groups: &'a [GroupRow],
    /// The effective configuration before the step.
    pub config: &'a GuardConfig,
    /// Effective `0x02` leaves before the step (A10's old side).
    pub controls: &'a Snapshot,
    /// Levels; `None` when they could not be computed.
    pub levels: Option<&'a Levels>,
    /// Key 11 inputs.
    pub trust: TrustInputs,
    /// A4 script baseline; `None` when STATS is not available.
    pub scripts: Option<&'a ScriptBaseline>,
    /// The batch's suggested reviews, if any.
    pub reviews: Option<&'a [Review]>,
    /// Whether the step extends the anchor chain.
    pub anchor_extended: bool,
    /// A12.
    pub scope: Scope<'a>,
    /// A14; `None` when the event history cannot be read.
    pub rate: Option<RateInput>,
    /// A15.
    pub drift: DriftInput,
    /// Inputs the caller could not get.
    pub missing: &'a [Missing],
    /// The anchor role of a key in the trust view before the step
    /// ([`emergency::view_roles`]); it decides whether a `_guard/freeze`
    /// row is a legal freeze.
    pub roles: Roles<'a>,
}

/// What the detectors found, before waivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    /// Every hit.
    pub hits: Vec<Hit>,
    /// Report key 18.
    pub unverified: Vec<UnverifiedRow>,
    /// Report key 19.
    pub disabled: Vec<String>,
    /// Report key 10.
    pub fields: Vec<FieldRow>,
    /// Report key 11.
    pub trust: TrustSummary,
    /// Report key 15.
    pub rate: Rate,
    /// Report key 14.
    pub drift: Option<Drift>,
}

impl Detection {
    /// Report key 17 without waivers: one row per reason key, the three
    /// severities equal to the raw one. An unverified row counts the
    /// unreadable records it names (0 when it names none).
    ///
    /// # Errors
    ///
    /// As [`aggregate_reason_hits`].
    pub fn reasons(&self) -> Result<Vec<ReasonRow>> {
        let mut out = Vec::new();
        for a in aggregate_reason_hits(&self.hits)? {
            let count = if a.instance.code().ends_with("-unverified") {
                let mut units: Vec<&Value> = self
                    .hits
                    .iter()
                    .filter(|h| h.instance == a.instance && h.unit != Value::Null)
                    .map(|h| &h.unit)
                    .collect();
                units.sort_by_key(|u| ce_bytes(u).unwrap_or_default());
                units.dedup();
                i64::try_from(units.len()).unwrap_or(i64::MAX)
            } else {
                a.count
            };
            out.push(ReasonRow {
                instance: a.instance,
                raw: a.raw,
                waived: a.raw,
                effective: a.raw,
                count,
                samples: a.samples,
            });
        }
        Ok(out)
    }
}

fn user_table(t: &str) -> bool {
    !t.starts_with('_')
}

fn rec_unit(t: &str, id: &str) -> Value {
    Value::List(vec![str_value(t), str_value(id)])
}

fn field_unit(t: &str, id: &str, f: &str) -> Value {
    Value::List(vec![str_value(t), str_value(id), str_value(f)])
}

fn add(a: i64, b: i64, what: &'static str) -> Result<i64> {
    a.checked_add(b).ok_or(Error::Limit { what, max: i64::MAX as u64 })
}

fn count_of(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

struct Sink<'a> {
    off: &'a [String],
    hits: Vec<Hit>,
    unverified: Vec<UnverifiedRow>,
}

/// Runs only A5 for the raw integration benchmark.
#[cfg(feature = "raw")]
pub fn detect_a5(input: &DetectInput) -> Result<(Vec<Hit>, Vec<UnverifiedRow>)> {
    let mut sink = Sink { off: &input.config.detectors.off, hits: Vec::new(), unverified: Vec::new() };
    a5(input, &mut sink)?;
    Ok((sink.hits, sink.unverified))
}

impl Sink<'_> {
    fn on(&self, det: &str) -> bool {
        !self.off.iter().any(|d| d == det)
    }

    #[allow(clippy::too_many_arguments)]
    fn hit(
        &mut self,
        code: &str,
        table: Option<&str>,
        dims: Option<Vec<Value>>,
        target: Option<&str>,
        raw: Severity,
        unit: Value,
        sample: Option<Sample>,
    ) -> Result<()> {
        let det = code.split('-').next().unwrap_or(code);
        if det.starts_with('a') && !self.on(det) && !ALWAYS_ON.contains(&code) {
            return Ok(());
        }
        let instance = ReasonInstance::new(code, table, dims, target)?;
        self.hits.push(Hit { instance, raw, unit, sample });
        Ok(())
    }

    /// One unverified unit: `unit` is the unreadable record, or `Null` when
    /// the input is not a record.
    #[allow(clippy::too_many_arguments)]
    fn unverified(
        &mut self,
        det: &str,
        cause: UnverifiedCause,
        table: Option<&str>,
        target: Option<&str>,
        raw: Severity,
        unit: Value,
        sample: Option<Sample>,
    ) -> Result<()> {
        if !self.on(det) {
            return Ok(());
        }
        self.hit(&format!("{det}-unverified"), table, None, target, raw, unit, sample)?;
        self.unverified.push(UnverifiedRow { name: det.to_owned(), cause });
        Ok(())
    }

    /// A content detector cannot read one record of `table`.
    fn masked(&mut self, det: &str, table: &str, id: &str) -> Result<()> {
        let raw = unverified_raw(det, false);
        let (t, target) = match det {
            "a1" | "a7" => (None, None),
            "a9" | "a10" => (Some(table), Some(id)),
            _ => (Some(table), None),
        };
        self.unverified(
            det,
            UnverifiedCause::MaskedInput,
            t,
            target,
            raw,
            rec_unit(table, id),
            Some(Sample::new(table, id, None)),
        )
    }
}

fn unverified_raw(det: &str, grant: bool) -> Severity {
    let code = format!("{det}-unverified");
    let raws = raw_severities(&code).unwrap_or(LOW_ONLY);
    if grant && raws.len() > 1 { raws[raws.len() - 1] } else { raws[0] }
}

/// Runs every detector that is not disabled.
///
/// The `_guard/freeze` row is judged by [`emergency::step_freeze`] against
/// the effective leaf before the step. When it is a legal freeze or no
/// change, it is the only row taken out of the step
/// ([`emergency::exempt_rows`]): no detector counts it, and every other row
/// is judged as usual.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad input (a level for a key that is not
/// there, a repeated review or event, an event at or after the decision
/// time, a missing input of the wrong shape, an effective control leaf
/// that does not decode, an effective freeze leaf that cannot be read);
/// [`Error::Limit`] when a sum passes `i64`.
pub fn detect(input: &DetectInput) -> Result<Detection> {
    let freeze = emergency::step_freeze(input.controls, &input.step.rows, input.roles)?;
    let exempt = emergency::exempt_rows(input.controls, &input.step.rows, input.roles)?;
    if exempt.is_empty() {
        return run(input, freeze);
    }
    let step = Materialized {
        nominal: input.step.nominal.clone(),
        rows: input
            .step
            .rows
            .iter()
            .filter(|r| !exempt.iter().any(|(t, id)| *t == r.table && *id == r.id))
            .cloned()
            .collect(),
        revert_sessions: input.step.revert_sessions.clone(),
        revert_semantics: input.step.revert_semantics,
    };
    let rest = DetectInput {
        base: input.base,
        step: &step,
        groups: input.groups,
        config: input.config,
        controls: input.controls,
        levels: input.levels,
        trust: input.trust,
        scripts: input.scripts,
        reviews: input.reviews,
        anchor_extended: input.anchor_extended,
        scope: input.scope,
        rate: input.rate.clone(),
        drift: input.drift.clone(),
        missing: input.missing,
        roles: input.roles,
    };
    run(&rest, freeze)
}

fn run(input: &DetectInput, freeze: Option<FreezeEdit>) -> Result<Detection> {
    let cfg = input.config;
    let mut sink = Sink {
        off: &cfg.detectors.off,
        hits: Vec::new(),
        unverified: Vec::new(),
    };
    let actor = input.step.nominal.actor.clone();
    let trust = trust_and_a1(input, &mut sink)?;
    a2_and_churn(input, &mut sink)?;
    let fields = a3(input, &mut sink)?;
    a4_a11(input, &mut sink)?;
    a4_script(input, &mut sink)?;
    a5(input, &mut sink)?;
    a6(input, &mut sink)?;
    a8(input, &mut sink)?;
    a9_a10(input, freeze, &mut sink)?;
    a12(input, &mut sink)?;
    a13(input, &mut sink)?;
    let rate = a14(input, trust.a1_score, &actor, &mut sink)?;
    let drift = a15(input, &mut sink)?;
    dimension_values(input, &mut sink)?;
    for m in input.missing {
        missing(m, &actor, matches!(input.scope, Scope::Grant(_)), &mut sink)?;
    }
    Ok(Detection {
        hits: sink.hits,
        unverified: sink.unverified,
        disabled: cfg.detectors.off.clone(),
        fields,
        trust,
        rate,
        drift,
    })
}

fn missing(m: &Missing, actor: &str, grant: bool, sink: &mut Sink) -> Result<()> {
    let det = m.detector.as_str();
    if !super::codes::DETECTORS.contains(&det) {
        return Err(bad("missing input names an unknown detector"));
    }
    let raw = unverified_raw(det, grant && det == "a12");
    let all_null = matches!(det, "a1" | "a7");
    let (table, target) = match (&m.table, &m.target, m.cause) {
        (None, None, UnverifiedCause::MissingInput | UnverifiedCause::NoBaseline) => (None, None),
        (Some(t), None, UnverifiedCause::NoIndex | UnverifiedCause::ResourceLimit) => {
            if all_null { (None, None) } else { (Some(t.as_str()), None) }
        }
        (Some(t), Some(id), UnverifiedCause::MaskedInput) if matches!(det, "a9" | "a10") => {
            return sink.masked(det, t, id);
        }
        _ => return Err(bad("missing input has the wrong shape for its cause")),
    };
    let (table, target) = if det == "a14" { (None, Some(actor)) } else { (table, target) };
    sink.unverified(det, m.cause, table, target, raw, Value::Null, None)
}

// ---------------------------------------------------------------- A1, A7, key 11

fn weight(level: u8) -> i64 {
    LEVEL_WEIGHT[usize::from(level.min(4))]
}

fn trust_and_a1(input: &DetectInput, sink: &mut Sink) -> Result<TrustSummary> {
    let mut t = TrustSummary {
        audits_invalidated: input.trust.audits_invalidated,
        claims_gained: input.trust.claims_gained,
        claims_lost: input.trust.claims_lost,
        ..TrustSummary::default()
    };
    let Some(levels) = input.levels else {
        for det in ["a1", "a7"] {
            sink.unverified(det, UnverifiedCause::MissingInput, None, None, unverified_raw(det, false), Value::Null, None)?;
        }
        return Ok(t);
    };
    let lv = |k: &Key, before: bool| levels.get(k).map_or(0, |p| if before { p.0 } else { p.1 });
    let mut scored = Vec::new();
    let mut dropped: BTreeMap<(i64, i64), i64> = BTreeMap::new();
    let mut drops = Vec::new();
    let written: BTreeSet<Key> = input.step.rows.iter().map(|r| (r.table.clone(), r.id.clone())).collect();
    for r in &input.step.rows {
        let k = (r.table.clone(), r.id.clone());
        let (b, a) = (r.before.as_ref().map(Version::readable), r.after.as_ref().map(Version::readable));
        let score = match (b, a) {
            (None, Some(Some(_))) => Some(weight(lv(&k, false)) * A1_INSERT),
            (Some(Some(_)), None) => Some(weight(lv(&k, true)) * A1_DELETE),
            (Some(Some(_)), Some(Some(_))) => {
                let (lb, la) = (lv(&k, true), lv(&k, false));
                if lb > la {
                    drops.push((k.clone(), lb, la));
                }
                Some(weight(lb.max(la)) * A1_MODIFY)
            }
            _ => None,
        };
        match score {
            Some(s) => {
                t.a1_score = add(t.a1_score, s, "guard a1 score")?;
                scored.push(k);
            }
            None => {
                sink.masked("a1", &r.table, &r.id)?;
                if r.kind() == RowKind::Modify {
                    sink.masked("a7", &r.table, &r.id)?;
                }
            }
        }
    }
    for (k, (lb, la)) in levels {
        if written.contains(k) {
            continue;
        }
        let Some(v) = input.base.get(k) else {
            return Err(bad("a level names a record that is not there"));
        };
        if v.readable().is_none() {
            return Err(bad("a level names a record that cannot be read"));
        }
        if lb > la {
            drops.push((k.clone(), *lb, *la));
        }
    }
    for (_, lb, la) in &drops {
        let e = dropped.entry((i64::from(*lb), i64::from(*la))).or_insert(0);
        *e += 1;
        t.loss_weight = add(t.loss_weight, i64::from(lb - la), "guard loss weight")?;
    }
    t.records_dropped = dropped.into_iter().map(|((f, to), n)| (f, to, n)).collect();
    let sev = if t.a1_score > A1_REJECT {
        Some(Severity::Reject)
    } else if t.a1_score > A1_HIGH {
        Some(Severity::High)
    } else if t.a1_score > A1_LOW {
        Some(Severity::Low)
    } else {
        None
    };
    if let Some(sev) = sev {
        for (tb, id) in &scored {
            sink.hit("a1-blast-radius", None, None, None, sev, rec_unit(tb, id), Some(Sample::new(tb, id, None)))?;
        }
    }
    if t.loss_weight > input.config.detectors.a7_loss {
        for ((tb, id), _, _) in &drops {
            sink.hit("a7-trust-loss", None, None, None, Severity::High, rec_unit(tb, id), Some(Sample::new(tb, id, None)))?;
        }
    }
    if let Some(reviews) = input.reviews {
        let ids: BTreeSet<&Hash> = reviews.iter().map(|r| &r.claim).collect();
        if ids.len() != reviews.len() {
            return Err(bad("a review claim is listed twice"));
        }
        if reviews.len() >= A7_MIN_REVIEWS {
            let n = count_of(reviews.len());
            let mut by_reason: BTreeMap<&Hash, i64> = BTreeMap::new();
            for r in reviews {
                *by_reason.entry(&r.reason).or_insert(0) += 1;
            }
            let top = by_reason.values().copied().max().unwrap_or(0);
            let passed = count_of(reviews.iter().filter(|r| r.passed).count());
            if top * 100 >= n * 80 || passed * 100 >= n * 95 {
                for r in reviews {
                    let id = r.claim.to_hex();
                    sink.hit(
                        "a7-tidy-reviews",
                        None,
                        None,
                        None,
                        Severity::Low,
                        rec_unit("_claims", &id),
                        Some(Sample::new("_claims", &id, None)),
                    )?;
                }
            }
        }
    }
    Ok(t)
}

// ---------------------------------------------------------------- A2 and A1 group churn

fn a2_and_churn(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let dims = &input.config.groups;
    let mut leaving: BTreeMap<(Vec<u8>, Vec<u8>), Vec<Key>> = BTreeMap::new();
    let mut unknown: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for r in &input.step.rows {
        let Some(b) = &r.before else { continue };
        if b.readable().is_none() {
            unknown.entry(r.table.clone()).or_default().push(r.id.clone());
            continue;
        }
        leaving.entry(group_of(&r.table, b, dims).sort_key()?).or_default().push((r.table.clone(), r.id.clone()));
    }
    let p = input.config.detectors.a2_drop_pct;
    let mut by_table: BTreeMap<&str, Vec<&GroupRow>> = BTreeMap::new();
    for g in input.groups {
        let Some(d) = &g.group.dims else { continue };
        by_table.entry(&g.group.table).or_default().push(g);
        let units = leaving.get(&g.group.sort_key()?).cloned().unwrap_or_default();
        let emit = |sink: &mut Sink, code: &str, sev: Severity| -> Result<()> {
            for (t, id) in &units {
                sink.hit(code, Some(&g.group.table), Some(d.clone()), None, sev, rec_unit(t, id), Some(Sample::new(t, id, None)))?;
            }
            Ok(())
        };
        if g.before >= GROUP_MIN && (g.removed + g.changed) * 100 > g.before * CHURN_PCT {
            emit(sink, "a1-group-churn", Severity::Low)?;
        }
        if g.before > 0 && g.after == 0 {
            emit(sink, "a2-group-zeroed", Severity::High)?;
        } else if g.after * 100 < g.before * (100 - p) {
            emit(sink, "a2-sudden-drop", Severity::Low)?;
        }
    }
    if let Some(cmin) = input.config.detectors.a2_coverage_min {
        for (table, gs) in &by_table {
            let before = gs.iter().filter(|g| g.before >= cmin).count();
            let after = gs.iter().filter(|g| g.after >= cmin).count();
            if after < before {
                for r in input.step.rows.iter().filter(|r| r.table == *table) {
                    let Some(b) = r.before.as_ref().filter(|b| b.readable().is_some()) else { continue };
                    let gone = match &r.after {
                        None => true,
                        Some(a) => group_of(table, a, dims) != group_of(table, b, dims),
                    };
                    if gone {
                        sink.hit(
                            "a2-coverage-loss",
                            Some(table),
                            None,
                            None,
                            Severity::Low,
                            rec_unit(table, &r.id),
                            Some(Sample::new(table, &r.id, None)),
                        )?;
                    }
                }
            }
        }
    }
    for (t, ids) in &unknown {
        for id in ids {
            sink.masked("a2", t, id)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A3 and key 10

fn is_white(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{85}'
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
    )
}

/// Whether a value is empty for A3; a map is empty when every entry is
/// (nested fields such as `body.text` are read through it).
fn empty(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => true,
        Some(Value::Str(s)) => s.chars().all(is_white),
        Some(Value::List(l)) => l.is_empty(),
        Some(Value::Map(m)) => m.iter().all(|(_, x)| empty(Some(x))),
        _ => false,
    }
}

fn entry<'a>(m: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    m.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// A3 on one top-level field: whether it was cleared, and whether it
/// shrank. When both sides are maps each entry is judged on its own
/// (`body.text` is the entry `text` of the map `body`). Otherwise the value
/// is judged whole; when one side is a map (the type changed), both
/// lengths are the scalars of the strings nested in it (`text_len`), so a
/// map replaced by a short string or a short list still shrinks. A3 goes
/// into maps only: unlike A4 and A5 (`strings`), it does not read the
/// strings inside a list one by one.
fn cleared_shrunk(o: Option<&Value>, n: Option<&Value>) -> Result<(bool, bool)> {
    if let (Some(Value::Map(om)), Some(Value::Map(nm))) = (o, n) {
        let mut keys: Vec<&str> = om.iter().chain(nm).map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        let (mut cleared, mut shrunk) = (false, false);
        for k in keys {
            let (ov, nv) = (entry(om, k), entry(nm, k));
            if ce_eq(ov, nv)? {
                continue;
            }
            let (c, s) = cleared_shrunk(ov, nv)?;
            cleared |= c;
            shrunk |= s;
        }
        return Ok((cleared, shrunk));
    }
    let cleared = !empty(o) && empty(n);
    let lengths = if matches!(o, Some(Value::Map(_))) || matches!(n, Some(Value::Map(_))) {
        (o.map(text_len), n.map(text_len))
    } else {
        (length(o), length(n))
    };
    let shrunk = !empty(n) && matches!(lengths, (Some(lo), Some(ln)) if lo >= A3_SHRINK_MIN && ln * 5 < lo);
    Ok((cleared, shrunk))
}

fn length(v: Option<&Value>) -> Option<usize> {
    match v {
        Some(Value::Str(s)) => Some(s.chars().count()),
        Some(Value::List(l)) => Some(l.len()),
        Some(Value::Map(m)) => Some(m.len()),
        _ => None,
    }
}

/// Scalars of every string nested in a value (through maps and lists);
/// 0 for a value with no string.
fn text_len(v: &Value) -> usize {
    match v {
        Value::Str(s) => s.chars().count(),
        Value::List(l) => l.iter().map(text_len).sum(),
        Value::Map(m) => m.iter().map(|(_, x)| text_len(x)).sum(),
        _ => 0,
    }
}

fn field_names<'a>(b: &'a Record, a: &'a Record) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for f in b.fields.iter().chain(&a.fields) {
        if !out.contains(&f.name.as_str()) {
            out.push(&f.name);
        }
    }
    out.sort_unstable();
    out
}

fn a3(input: &DetectInput, sink: &mut Sink) -> Result<Vec<FieldRow>> {
    let cfg = &input.config.detectors;
    // (table, field) -> (cleared, shrunk, changed, ids cleared or shrunk)
    type Tally = BTreeMap<(String, String), (i64, i64, i64, Vec<String>)>;
    let mut tally = Tally::new();
    for r in input.step.rows.iter().filter(|r| user_table(&r.table) && r.kind() == RowKind::Modify) {
        let (Some(b), Some(a)) = (
            r.before.as_ref().and_then(Version::readable),
            r.after.as_ref().and_then(Version::readable),
        ) else {
            sink.masked("a3", &r.table, &r.id)?;
            continue;
        };
        for f in field_names(b, a) {
            if !field_ok(f) {
                continue;
            }
            let (o, n) = (b.field(f), a.field(f));
            if ce_eq(o, n)? {
                continue;
            }
            let (cleared, shrunk) = cleared_shrunk(o, n)?;
            let e = tally.entry((r.table.clone(), f.to_owned())).or_insert((0, 0, 0, Vec::new()));
            e.2 += 1;
            if cleared {
                e.0 += 1;
            }
            if shrunk {
                e.1 += 1;
            }
            if cleared || shrunk {
                e.3.push(r.id.clone());
            }
        }
    }
    let mut out = Vec::new();
    for ((table, field), (cleared, shrunk, changed, ids)) in tally {
        let start = (table.clone(), String::new());
        let baseline = count_of(
            input
                .base
                .range(start..)
                .take_while(|(k, _)| k.0 == table)
                .filter(|(_, v)| v.readable().is_some_and(|rec| !empty(rec.field(&field))))
                .count(),
        );
        let hits = count_of(ids.len());
        let protected = input.config.protected.contains(&(table.clone(), field.clone()));
        if hits > 0 && protected {
            for id in &ids {
                sink.hit(
                    "a3-protected-field",
                    Some(&table),
                    None,
                    Some(&field),
                    Severity::Reject,
                    field_unit(&table, id, &field),
                    Some(Sample::new(&table, id, Some(&field))),
                )?;
            }
        }
        if hits > 0 && (hits >= cfg.a3_count || hits * 100 > baseline * cfg.a3_pct) {
            for id in &ids {
                sink.hit(
                    "a3-fields-cleared",
                    Some(&table),
                    None,
                    Some(&field),
                    Severity::Low,
                    field_unit(&table, id, &field),
                    Some(Sample::new(&table, id, Some(&field))),
                )?;
            }
        }
        out.push(FieldRow {
            table,
            field,
            baseline,
            cleared,
            shrunk,
            changed,
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------- A4 and A11

fn strings<'a>(v: Option<&'a Value>, out: &mut Vec<&'a str>) {
    match v {
        Some(Value::Str(s)) => out.push(s),
        Some(Value::List(l)) => l.iter().for_each(|x| strings(Some(x), out)),
        Some(Value::Map(m)) => m.iter().for_each(|(_, x)| strings(Some(x), out)),
        _ => {}
    }
}

const CP1252_HIGH: [char; 27] = [
    '\u{20ac}', '\u{201a}', '\u{192}', '\u{201e}', '\u{2026}', '\u{2020}', '\u{2021}', '\u{2c6}', '\u{2030}', '\u{160}',
    '\u{2039}', '\u{152}', '\u{17d}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{2dc}', '\u{2122}', '\u{161}', '\u{203a}', '\u{153}', '\u{17e}', '\u{178}',
];

fn continuation(c: char) -> bool {
    ('\u{80}'..='\u{bf}').contains(&c) || CP1252_HIGH.contains(&c)
}

/// A4 feature bits of one string.
const F_REPLACEMENT: u8 = 1;
const F_MOJIBAKE: u8 = 2;
const F_BOM: u8 = 4;
const F_CR: u8 = 8;
const F_LIT_N: u8 = 16;
const F_LIT_U: u8 = 32;
const F_ENTITY: u8 = 64;
const F_LEAD: u8 = 128;
const F_RESIDUE: u8 = F_BOM | F_CR | F_LIT_N | F_LIT_U | F_ENTITY | F_LEAD;

fn entity_at(c: &[char], i: usize) -> bool {
    let mut j = i + 1;
    let ok = |j: usize, n: usize| j > n && c.get(j) == Some(&';');
    if c.get(j) == Some(&'#') {
        j += 1;
        if matches!(c.get(j), Some('x' | 'X')) {
            j += 1;
            let n = j;
            while c.get(j).is_some_and(char::is_ascii_hexdigit) {
                j += 1;
            }
            return ok(j, n);
        }
        let n = j;
        while c.get(j).is_some_and(char::is_ascii_digit) {
            j += 1;
        }
        return ok(j, n);
    }
    let n = j;
    while c.get(j).is_some_and(char::is_ascii_alphanumeric) {
        j += 1;
    }
    ok(j, n)
}

fn a4_features(s: &str) -> u8 {
    let c: Vec<char> = s.chars().collect();
    let mut f = 0;
    if matches!(c.first(), Some('{' | '[')) {
        f |= F_LEAD;
    }
    for i in 0..c.len() {
        let next = c.get(i + 1).copied();
        match c[i] {
            '\u{fffd}' => f |= F_REPLACEMENT,
            '\u{feff}' => f |= F_BOM,
            '\r' => f |= F_CR,
            '\\' if next == Some('n') => f |= F_LIT_N,
            '\\' if next == Some('u') => f |= F_LIT_U,
            '&' if entity_at(&c, i) => f |= F_ENTITY,
            '\u{c3}' | '\u{c2}' if next.is_some_and(continuation) => f |= F_MOJIBAKE,
            '\u{e2}' if next == Some('\u{20ac}') && c.get(i + 2).copied().is_some_and(continuation) => f |= F_MOJIBAKE,
            '\u{ef}' if next == Some('\u{bf}') && c.get(i + 2) == Some(&'\u{bd}') => f |= F_MOJIBAKE,
            _ => {}
        }
    }
    f
}

/// The lexicon terms found in `s`, as `term:<term>` marks, under the
/// matching rules of the `lexicon` row.
fn lexicon_marks(s: &str, lex: &LexiconRow, out: &mut BTreeSet<String>) {
    let prep = |x: &str| if lex.case_fold { text::normalize(x) } else { x.to_owned() };
    let txt: Vec<char> = prep(s).chars().collect();
    let terms: Vec<(&String, Vec<char>)> = lex
        .terms
        .iter()
        .map(|t| (t, prep(t).chars().collect::<Vec<char>>()))
        .filter(|(_, c)| !c.is_empty())
        .collect();
    let word = |i: usize| txt.get(i).is_some_and(|&c| text::class(c) == text::Class::Word);
    let at = |i: usize, term: &[char]| {
        i + term.len() <= txt.len()
            && txt[i..i + term.len()] == *term
            && (!lex.word_boundary || ((i == 0 || !word(i - 1)) && !word(i + term.len())))
    };
    if lex.longest_match {
        let mut i = 0;
        while i < txt.len() {
            let best = terms
                .iter()
                .filter(|(_, c)| at(i, c))
                .max_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| b.0.cmp(a.0)));
            match best {
                Some((t, c)) => {
                    out.insert(format!("term:{t}"));
                    i += c.len();
                }
                None => i += 1,
            }
        }
    } else {
        for (t, c) in &terms {
            if (0..txt.len()).any(|i| at(i, c)) {
                out.insert(format!("term:{t}"));
            }
        }
    }
}

fn residue_marks(s: &str, lexicon: &LexiconRow, out: &mut BTreeSet<String>) {
    if s.contains("```") {
        out.insert("fence".to_owned());
    }
    if s.contains("Here is the updated") {
        out.insert("here-is".to_owned());
    }
    lexicon_marks(s, lexicon, out);
    let c: Vec<char> = s.chars().collect();
    for i in 0..c.len() {
        let close = match c[i] {
            '[' => ']',
            '{' => '}',
            _ => continue,
        };
        let Some(len) = c[i + 1..].iter().position(|&x| x == close) else { continue };
        let inner: String = c[i + 1..i + 1 + len].iter().collect();
        if close == ']' {
            let up = inner.to_ascii_uppercase();
            if inner.chars().all(|x| x.is_ascii_alphabetic()) && (up == "TODO" || up == "FIXME") {
                out.insert(format!("todo:{up}"));
            }
        } else {
            let mut ch = inner.chars();
            if ch.next().is_some_and(|x| x.is_ascii_alphabetic() || x == '_')
                && ch.all(|x| x.is_ascii_alphanumeric() || x == '_')
            {
                out.insert(format!("var:{inner}"));
            }
        }
    }
}

fn a4_a11(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let cfg = input.config;
    for r in input.step.rows.iter().filter(|r| user_table(&r.table) && r.after.is_some()) {
        let after = r.after.as_ref().and_then(Version::readable);
        let before = match &r.before {
            None => Some(None),
            Some(b) => b.readable().map(Some),
        };
        let (Some(a), Some(b)) = (after, before) else {
            sink.masked("a4", &r.table, &r.id)?;
            sink.masked("a11", &r.table, &r.id)?;
            continue;
        };
        for field in &a.fields {
            let f = field.name.as_str();
            if !field_ok(f) {
                continue;
            }
            let profile = cfg.profile(&r.table, f);
            if profile == Profile::Raw {
                continue;
            }
            let (mut new_s, mut old_s) = (Vec::new(), Vec::new());
            strings(Some(&field.value), &mut new_s);
            strings(b.and_then(|b| b.field(f)), &mut old_s);
            let old_f = old_s.iter().fold(0, |acc, s| acc | a4_features(s));
            let fresh = new_s.iter().fold(0, |acc, s| acc | a4_features(s)) & !old_f;
            let unit = field_unit(&r.table, &r.id, f);
            let sample = Some(Sample::new(&r.table, &r.id, Some(f)));
            let emit = |sink: &mut Sink, code: &str, sev: Severity| {
                sink.hit(code, Some(&r.table), None, Some(f), sev, unit.clone(), sample.clone())
            };
            if fresh & F_REPLACEMENT != 0 {
                match profile {
                    Profile::Prose => emit(sink, "a4-replacement-char", Severity::Reject)?,
                    _ => emit(sink, "a4-technical-garble", Severity::Low)?,
                }
            }
            if fresh & F_MOJIBAKE != 0 {
                match profile {
                    Profile::Prose => emit(sink, "a4-mojibake", Severity::Reject)?,
                    _ => emit(sink, "a4-technical-garble", Severity::Low)?,
                }
            }
            if fresh & F_RESIDUE != 0 {
                emit(sink, "a4-format-residue", Severity::Low)?;
            }
            if profile == Profile::Prose {
                let (mut nm, mut om) = (BTreeSet::new(), BTreeSet::new());
                new_s.iter().for_each(|s| residue_marks(s, &cfg.lexicon, &mut nm));
                old_s.iter().for_each(|s| residue_marks(s, &cfg.lexicon, &mut om));
                if nm.difference(&om).next().is_some() {
                    emit(sink, "a11-model-residue", Severity::Reject)?;
                }
            }
        }
    }
    Ok(())
}

/// Writing systems A4 tells apart, with their scalar ranges; on a tie the
/// earlier one wins.
const SCRIPTS: [(&str, &[(u32, u32)]); 10] = [
    ("latin", &[(0x41, 0x5A), (0x61, 0x7A), (0xC0, 0xD6), (0xD8, 0xF6), (0xF8, 0x24F), (0x1E00, 0x1EFF)]),
    ("greek", &[(0x370, 0x3FF)]),
    ("cyrillic", &[(0x400, 0x4FF)]),
    ("hebrew", &[(0x590, 0x5FF)]),
    ("arabic", &[(0x600, 0x6FF)]),
    ("devanagari", &[(0x900, 0x97F)]),
    ("thai", &[(0xE00, 0xE7F)]),
    ("hangul", &[(0x1100, 0x11FF), (0xAC00, 0xD7AF)]),
    ("kana", &[(0x3040, 0x30FF)]),
    ("han", &[(0x3400, 0x4DBF), (0x4E00, 0x9FFF)]),
];

/// The script with the most scalars in `texts` ([`SCRIPTS`]); `None` when
/// no scalar belongs to one.
#[must_use]
pub fn dominant_script(texts: &[&str]) -> Option<&'static str> {
    let mut counts = [0usize; SCRIPTS.len()];
    for c in texts.iter().flat_map(|t| t.chars()) {
        let u = c as u32;
        if let Some(k) = SCRIPTS.iter().position(|(_, rs)| rs.iter().any(|&(lo, hi)| (lo..=hi).contains(&u))) {
            counts[k] += 1;
        }
    }
    let mut best: Option<usize> = None;
    for (k, &n) in counts.iter().enumerate() {
        if n > 0 && best.is_none_or(|b| n > counts[b]) {
            best = Some(k);
        }
    }
    best.map(|k| SCRIPTS[k].0)
}

/// A4 script drift: for each written string field of a record whose
/// `lang` field is a string, the dominant script of the new value must be
/// one the STATS baseline saw for that language, unless the old value
/// already had that script. Per `(table, field)`, hits × 100 > (changed
/// string fields of lang-bearing records) × [`A4_SCRIPT_PCT`] is `low`.
/// Without a baseline for the language the table is `a4-unverified`
/// `no-index`.
fn a4_script(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let cfg = input.config;
    let mut tally: BTreeMap<(String, String), (i64, Vec<String>)> = BTreeMap::new();
    let mut no_base: BTreeSet<&str> = BTreeSet::new();
    for r in input.step.rows.iter().filter(|r| user_table(&r.table)) {
        let Some(a) = r.after.as_ref().and_then(Version::readable) else { continue };
        let b = match &r.before {
            None => None,
            Some(v) => match v.readable() {
                Some(rec) => Some(rec),
                None => continue,
            },
        };
        let Some(Value::Str(lang)) = a.field(LANG_FIELD) else { continue };
        for field in &a.fields {
            let f = field.name.as_str();
            if f == LANG_FIELD || !field_ok(f) || cfg.profile(&r.table, f) == Profile::Raw {
                continue;
            }
            let mut new_s = Vec::new();
            strings(Some(&field.value), &mut new_s);
            if new_s.is_empty() {
                continue;
            }
            let old = b.and_then(|b| b.field(f));
            if b.is_some() && ce_eq(old, Some(&field.value))? {
                continue;
            }
            let e = tally.entry((r.table.clone(), f.to_owned())).or_insert((0, Vec::new()));
            e.0 += 1;
            let Some(seen) = input.scripts.and_then(|s| s.get(lang)) else {
                no_base.insert(&r.table);
                continue;
            };
            let mut old_s = Vec::new();
            strings(old, &mut old_s);
            if let Some(d) = dominant_script(&new_s)
                && !seen.contains(d)
                && dominant_script(&old_s) != Some(d)
            {
                e.1.push(r.id.clone());
            }
        }
    }
    for t in no_base {
        sink.unverified("a4", UnverifiedCause::NoIndex, Some(t), None, unverified_raw("a4", false), Value::Null, None)?;
    }
    for ((table, field), (denom, ids)) in tally {
        let hits = count_of(ids.len());
        if hits > 0 && hits * 100 > denom * A4_SCRIPT_PCT {
            for id in &ids {
                sink.hit(
                    "a4-script-drift",
                    Some(&table),
                    None,
                    Some(&field),
                    Severity::Low,
                    field_unit(&table, id, &field),
                    Some(Sample::new(&table, id, Some(&field))),
                )?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A5

use std::borrow::Cow;
use std::collections::HashMap;

type TextContent<'a> = Vec<(&'a str, Vec<Cow<'a, str>>)>;

struct Text<'a> {
    id: &'a str,
    content: TextContent<'a>,
}

/// For ASCII, normalization only lowercases and trims/collapses whitespace.
/// Borrow text if trimming alone suffices. Use the shared normalizer otherwise.
fn a5_normalize(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim_matches(|c| matches!(c, ' ' | '\t'..='\r'));
    let mut space = false;
    if trimmed.bytes().all(|b| {
        let unchanged = match b {
            b' ' => !space,
            b'\t'..=b'\r' | b'A'..=b'Z' | 0x80..=0xff => false,
            _ => true,
        };
        space = b == b' ';
        unchanged
    }) {
        Cow::Borrowed(trimmed)
    } else {
        Cow::Owned(text::normalize(raw))
    }
}

fn flat_texts<'a>(content: &'a TextContent<'_>) -> impl Iterator<Item = &'a str> {
    content.iter().flat_map(|(_, ss)| ss.iter().map(Cow::as_ref))
}

/// Same prefix as joining all normalized strings with a single space.
/// Empty strings still add their separators.
fn text_prefix(content: &TextContent<'_>) -> Option<String> {
    let mut strings = flat_texts(content);
    let first = strings.next()?;
    let mut chars = first.chars().chain(strings.flat_map(|s| std::iter::once(' ').chain(s.chars())));
    let mut prefix = String::with_capacity(A5_PREFIX);
    for _ in 0..A5_PREFIX {
        prefix.push(chars.next()?);
    }
    Some(prefix)
}

fn text_of(rec: &Record) -> Option<Text<'_>> {
    let mut content = Vec::new();
    let mut raw = Vec::new();
    for f in &rec.fields {
        strings(Some(&f.value), &mut raw);
        if !raw.is_empty() {
            content.push((f.name.as_str(), raw.drain(..).map(a5_normalize).collect()));
        }
    }
    (!content.is_empty()).then_some(Text { id: &rec.id, content })
}

struct TextGroup {
    count: usize,
    fp: Option<u64>,
}

/// Group by full normalized content, including field names and boundaries.
/// Hash collisions still require equality. Group IDs follow first row order.
fn text_groups(set: &[Text<'_>], near_ok: bool) -> (Vec<usize>, Vec<TextGroup>) {
    let mut by_content = HashMap::with_capacity(set.len());
    let mut groups = Vec::new();
    let ids = set.iter().map(|row| {
        let id = *by_content.entry(row.content.as_slice()).or_insert_with(|| {
            let id = groups.len();
            let fp = if near_ok {
                let texts: Vec<String> = flat_texts(&row.content).map(str::to_owned).collect();
                simhash::fingerprint(&texts)
            } else {
                // Only the denominator uses this, so feature presence suffices.
                flat_texts(&row.content)
                    .any(|s| s.chars().any(|c| matches!(text::class(c), text::Class::Dense | text::Class::Word)))
                    .then_some(0)
            };
            groups.push(TextGroup { count: 0, fp });
            id
        });
        groups[id].count += 1;
        id
    }).collect();
    (ids, groups)
}

fn a5(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let written: BTreeSet<(&str, &str)> = input.step.rows.iter().map(|r| (r.table.as_str(), r.id.as_str())).collect();
    let mut tables: BTreeMap<&str, Vec<Text<'_>>> = BTreeMap::new();
    for r in input.step.rows.iter().filter(|r| user_table(&r.table)) {
        let Some(a) = &r.after else { continue };
        match a.readable() {
            Some(rec) => {
                if let Some(t) = text_of(rec) {
                    tables.entry(&r.table).or_default().push(t);
                }
            }
            None => sink.masked("a5", &r.table, &r.id)?,
        }
    }
    let max_pairs = input.config.detectors.a5_max_pairs;
    for (table, mut set) in tables {
        let candidates = set.len();
        let start = (table.to_owned(), String::new());
        for (k, v) in input.base.range(start..).take_while(|(k, _)| k.0 == table) {
            if written.contains(&(k.0.as_str(), k.1.as_str())) {
                continue;
            }
            if let Some(t) = v.readable().and_then(text_of) {
                set.push(t);
            }
        }
        let pairs = candidates.saturating_mul(set.len().saturating_sub(1));
        // The cap still counts rows and applies only to near comparisons.
        let near_ok = i64::try_from(pairs).is_ok_and(|p| p <= max_pairs);
        let (ids, groups) = text_groups(&set, near_ok);
        let mut denom = 0;
        let mut exact = Vec::new();
        let mut near = Vec::new();
        let mut near_by_group = if near_ok { vec![None; groups.len()] } else { Vec::new() };
        for (i, &id) in ids[..candidates].iter().enumerate() {
            let group = &groups[id];
            if group.count > 1 {
                exact.push(i);
            }
            if let Some(fp) = group.fp {
                denom += 1;
                // Exact peers cannot be near hits. All rows in a group share
                // both their fingerprint and the result of this search.
                if near_ok && *near_by_group[id].get_or_insert_with(|| {
                    groups.iter().enumerate().any(|(other, g)| {
                        other != id && g.fp.is_some_and(|q| simhash::distance(fp, q) <= A5_NEAR)
                    })
                }) {
                    near.push(i);
                }
            }
        }
        let denom = count_of(denom);
        if !near_ok {
            sink.unverified(
                "a5",
                UnverifiedCause::ResourceLimit,
                Some(table),
                None,
                unverified_raw("a5", false),
                Value::Null,
                None,
            )?;
        }
        let emit = |sink: &mut Sink, code: &str, which: &[usize]| -> Result<()> {
            for &i in which {
                let id = set[i].id;
                sink.hit(code, Some(table), None, None, Severity::Low, rec_unit(table, id), Some(Sample::new(table, id, None)))?;
            }
            Ok(())
        };
        for (code, which) in [("a5-duplicate-exact", &exact), ("a5-duplicate-near", &near)] {
            let hits = count_of(which.len());
            if hits >= 2 && hits * 20 > denom {
                emit(sink, code, which)?;
            }
        }
        let mut classes: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, row) in set[..candidates].iter().enumerate() {
            if let Some(p) = text_prefix(&row.content) {
                classes.entry(p).or_default().push(i);
            }
        }
        let template: Vec<usize> =
            classes.values().filter(|c| c.len() >= A5_TEMPLATE_ROWS).flat_map(|c| c.iter().copied()).collect();
        emit(sink, "a5-template-prefix", &template)?;
    }
    Ok(())
}

// ---------------------------------------------------------------- A6

fn a6(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let dims = &input.config.groups;
    let mut seen: BTreeMap<&str, BTreeSet<Vec<u8>>> = BTreeMap::new();
    for r in input.step.rows.iter().filter(|r| user_table(&r.table) && dims.get(&r.table).is_some_and(|d| !d.is_empty())) {
        let Some(a) = &r.after else { continue };
        if a.readable().is_none() {
            sink.masked("a6", &r.table, &r.id)?;
            continue;
        }
        if !seen.contains_key(r.table.as_str()) {
            let start = (r.table.clone(), String::new());
            let combos = input
                .base
                .range(start..)
                .take_while(|(k, _)| k.0 == r.table)
                .filter(|(_, v)| v.readable().is_some())
                .map(|(_, v)| group_of(&r.table, v, dims).sort_key().map(|k| k.1))
                .collect::<Result<BTreeSet<_>>>()?;
            seen.insert(r.table.as_str(), combos);
        }
        let g = group_of(&r.table, a, dims);
        if !seen[r.table.as_str()].contains(&g.sort_key()?.1) {
            sink.hit(
                "a6-new-combination",
                Some(&r.table),
                g.dims.clone(),
                None,
                Severity::Low,
                rec_unit(&r.table, &r.id),
                Some(Sample::new(&r.table, &r.id, None)),
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A8

fn at_cap(n: usize) -> bool {
    matches!(n, 255 | 500 | 1000) || (n >= 64 && n.is_power_of_two())
}

/// The strings of a field value reached through nested maps, each with its
/// entry keys inside the field (empty for the value itself): `body.text` is
/// the entry `text` of the map `body`. Maps only: unlike A4 and A5
/// (`strings`), a list is not entered, so strings inside a list are not
/// read.
fn map_strings<'a>(v: Option<&'a Value>, path: &[&'a str], out: &mut Vec<(Vec<&'a str>, &'a str)>) {
    match v {
        Some(Value::Str(s)) => out.push((path.to_vec(), s)),
        Some(Value::Map(m)) => {
            for (k, x) in m {
                let mut p = path.to_vec();
                p.push(k);
                map_strings(Some(x), &p, out);
            }
        }
        _ => {}
    }
}

/// A8 per top-level field: a field counts when one of its strings (the
/// value itself, or an entry of a nested map) changed, and hits when one
/// of the changed strings has a cap length the old one at the same path
/// did not have.
fn a8(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let mut tally: BTreeMap<(String, String), (i64, Vec<String>)> = BTreeMap::new();
    for r in input.step.rows.iter().filter(|r| user_table(&r.table) && r.after.is_some()) {
        let after = r.after.as_ref().and_then(Version::readable);
        let before = match &r.before {
            None => Some(None),
            Some(b) => b.readable().map(Some),
        };
        let (Some(a), Some(b)) = (after, before) else {
            sink.masked("a8", &r.table, &r.id)?;
            continue;
        };
        for field in &a.fields {
            if !field_ok(&field.name) {
                continue;
            }
            let (mut new_s, mut old_s) = (Vec::new(), Vec::new());
            map_strings(Some(&field.value), &[], &mut new_s);
            map_strings(b.and_then(|b| b.field(&field.name)), &[], &mut old_s);
            let changed: Vec<(&str, Option<&str>)> = new_s
                .iter()
                .map(|(p, s)| (*s, old_s.iter().find(|(q, _)| q == p).map(|(_, o)| *o)))
                .filter(|(s, o)| *o != Some(*s))
                .collect();
            if changed.is_empty() {
                continue;
            }
            let e = tally.entry((r.table.clone(), field.name.clone())).or_insert((0, Vec::new()));
            e.0 += 1;
            let capped = changed.iter().any(|&(s, o)| {
                let (nc, nb) = (s.chars().count(), s.len());
                let (oc, ob) = (o.map(|o| o.chars().count()), o.map(str::len));
                (at_cap(nc) && oc != Some(nc)) || (at_cap(nb) && ob != Some(nb))
            });
            if capped {
                e.1.push(r.id.clone());
            }
        }
    }
    for ((table, field), (denom, ids)) in tally {
        let hits = count_of(ids.len());
        if hits >= A8_MIN && hits * 100 > denom * A8_PCT {
            for id in &ids {
                sink.hit(
                    "a8-truncation-spike",
                    Some(&table),
                    None,
                    Some(&field),
                    Severity::Low,
                    field_unit(&table, id, &field),
                    Some(Sample::new(&table, id, Some(&field))),
                )?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A9, A10, control-row-invalid

fn a9_a10(input: &DetectInput, freeze: Option<FreezeEdit>, sink: &mut Sink) -> Result<()> {
    if input.anchor_extended {
        sink.hit("a10-trust-anchor", None, None, Some("trust/anchor.vtx"), Severity::Critical, Value::Null, None)?;
    }
    for r in &input.step.rows {
        let (t, id) = (r.table.as_str(), r.id.as_str());
        let sample = Some(Sample::new(t, id, None));
        if t == CANARY_TABLE {
            sink.hit("a9-canary", Some(t), None, Some(id), Severity::Critical, Value::Null, sample)?;
            continue;
        }
        if t == REVERTS_TABLE {
            if r.kind() != RowKind::Insert {
                sink.hit("a10-revert-removed", Some(t), None, Some(id), Severity::Critical, Value::Null, sample)?;
            }
            continue;
        }
        if t == SUSPENDS_TABLE {
            // Judged by content; a changed or deleted row is refused
            // `append-only` by this detector, not by materialization.
            let edit = emergency::classify_suspends_row(r)?;
            match edit {
                SuspendEdit::Suspend(_) | SuspendEdit::Lift(_) => {
                    sink.hit(edit.code(), Some(t), None, Some(id), edit.severity(), Value::Null, sample)?;
                }
                SuspendEdit::Invalid => {
                    sink.hit(edit.code(), Some(t), None, Some(id), edit.severity(), Value::Null, None)?;
                }
                SuspendEdit::Unverified => sink.masked("a10", t, id)?,
                SuspendEdit::AppendOnly => sink.hit(edit.code(), Some(t), None, None, edit.severity(), Value::Null, sample)?,
            }
            continue;
        }
        if t == GUARD_TABLE && id == FREEZE_ROW {
            // Judged against the effective leaf before the step; a
            // legal freeze or no change never gets here (exempt).
            match freeze {
                None | Some(FreezeEdit::Same | FreezeEdit::Freeze) => {}
                Some(FreezeEdit::Unverified) => sink.masked("a10", t, id)?,
                Some(FreezeEdit::Invalid) => {
                    sink.hit("control-row-invalid", Some(t), None, Some(id), Severity::Reject, Value::Null, None)?;
                }
                Some(e @ (FreezeEdit::Unfreeze | FreezeEdit::Direct)) => {
                    let code = e.code().ok_or_else(|| bad("freeze edit without a code"))?;
                    sink.hit(code, Some(t), None, Some(id), e.severity(), Value::Null, sample)?;
                }
            }
            continue;
        }
        if !GATED_TABLES.contains(&t) {
            continue;
        }
        let key: Key = (t.to_owned(), id.to_owned());
        let old = input.controls.get(&key);
        if old.map(Version::hash).transpose()? == r.after.as_ref().map(Version::hash).transpose()? {
            continue;
        }
        let new = match &r.after {
            None => None,
            Some(v) => match v.readable() {
                None => {
                    sink.masked("a10", t, id)?;
                    continue;
                }
                Some(rec) => match decode_control(rec) {
                    Ok(row) => Some(row),
                    Err(_) => {
                        sink.hit("control-row-invalid", Some(t), None, Some(id), Severity::Reject, Value::Null, None)?;
                        continue;
                    }
                },
            },
        };
        let old = match old {
            None => None,
            Some(v) if v.readable().is_none() => {
                // The old side cannot be compared: the change is still judged
                // as loosened, never only as a low unverified reason.
                sink.masked("a10", t, id)?;
                let code = if t == ACTORS_TABLE { "a10-actors-changed" } else { "a10-rule-loosened" };
                sink.hit(code, Some(t), None, Some(id), Severity::Critical, Value::Null, sample)?;
                continue;
            }
            Some(v) => Some(decode_effective(v)?),
        };
        if t == ACTORS_TABLE {
            sink.hit("a10-actors-changed", Some(t), None, Some(id), Severity::Critical, Value::Null, sample)?;
            continue;
        }
        match compare_control(old.as_ref(), new.as_ref()) {
            Direction::Loosened => {
                sink.hit("a10-rule-loosened", Some(t), None, Some(id), Severity::Critical, Value::Null, sample)?;
            }
            Direction::Tightened => {
                sink.hit("a10-rule-tightened", Some(t), None, Some(id), Severity::High, Value::Null, sample)?;
            }
            Direction::Capacity => {
                sink.hit("a10-capacity", Some(t), None, Some(id), Severity::Low, Value::Null, sample)?;
            }
            Direction::Same => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A12, A13

fn a12(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let (allows, grant) = match input.scope {
        Scope::Undeclared => {
            return sink.hit("a12-scope-undeclared", None, None, None, Severity::Low, Value::Null, None);
        }
        Scope::Session(f) => (f, false),
        Scope::Grant(f) => (f, true),
    };
    for r in input.step.rows.iter().filter(|r| user_table(&r.table)) {
        let mut sides = Vec::new();
        let mut unreadable = false;
        for v in [&r.before, &r.after].into_iter().flatten() {
            match v.readable() {
                Some(rec) => sides.push(rec),
                None => unreadable = true,
            }
        }
        if unreadable {
            let unit = rec_unit(&r.table, &r.id);
            let sample = Some(Sample::new(&r.table, &r.id, None));
            sink.unverified(
                "a12",
                UnverifiedCause::MaskedInput,
                Some(&r.table),
                None,
                unverified_raw("a12", grant),
                unit,
                sample,
            )?;
            continue;
        }
        if sides.iter().any(|rec| !allows(&r.table, rec)) {
            let sev = if grant { Severity::Reject } else { Severity::Low };
            sink.hit(
                "a12-scope-violation",
                Some(&r.table),
                None,
                None,
                sev,
                rec_unit(&r.table, &r.id),
                Some(Sample::new(&r.table, &r.id, None)),
            )?;
        }
    }
    Ok(())
}

fn a13(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    for r in input.step.rows.iter().filter(|r| r.table == SESSIONS_TABLE && r.kind() == RowKind::Insert) {
        let Some(rec) = r.after.as_ref().and_then(Version::readable) else {
            sink.masked("a13", &r.table, &r.id)?;
            continue;
        };
        let Ok(s) = Session::from_record(rec) else {
            // A header that does not parse cannot declare anything: what it
            // covers is unknown, so A13 cannot verify the step.
            sink.masked("a13", &r.table, &r.id)?;
            continue;
        };
        if s.actor != UNATTRIBUTED_ACTOR {
            continue;
        }
        let keys = s.touched.iter().cloned().chain(s.deletes.iter().map(|d| (d.table.clone(), d.id.clone())));
        for (t, id) in keys {
            sink.hit("a13-unattributed", Some(&t), None, None, Severity::Low, rec_unit(&t, &id), Some(Sample::new(&t, &id, None)))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- A14, A15

fn a14(input: &DetectInput, score: i64, actor: &str, sink: &mut Sink) -> Result<Rate> {
    if !text_ok(actor) {
        return Err(bad("nominal actor is empty or has NUL"));
    }
    let Some(rate) = &input.rate else {
        sink.unverified(
            "a14",
            UnverifiedCause::MissingInput,
            None,
            Some(actor),
            unverified_raw("a14", false),
            Value::Null,
            None,
        )?;
        return Ok(Rate::default());
    };
    let t = rate.t_ms;
    let mut events: Vec<(i64, i64)> = Vec::new();
    for &(ms, s) in &rate.history {
        if ms >= t || s < 0 {
            return Err(bad("a rate event is at or after the decision time, or negative"));
        }
        if ms > t.saturating_sub(A14_WINDOW_MS) {
            events.push((ms, s));
        }
    }
    events.sort_unstable();
    if events.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(bad("two rate events share a time"));
    }
    let mut sum = score;
    for (_, s) in &events {
        sum = add(sum, *s, "guard rate window")?;
    }
    if sum > A14_LIMIT {
        for ms in events.iter().map(|e| e.0).chain([t]) {
            sink.hit("a14-rate", None, None, Some(actor), Severity::High, Value::Int(ms), None)?;
        }
    }
    Ok(Rate { window_sum: sum, events })
}

fn a15(input: &DetectInput, sink: &mut Sink) -> Result<Option<Drift>> {
    let (baseline, groups) = match &input.drift {
        DriftInput::NeverReleased => {
            if sink.on("a15") {
                sink.unverified.push(UnverifiedRow { name: "a15".to_owned(), cause: UnverifiedCause::NoBaseline });
            }
            return Ok(None);
        }
        DriftInput::Missing => {
            sink.unverified("a15", UnverifiedCause::MissingInput, None, None, unverified_raw("a15", false), Value::Null, None)?;
            return Ok(None);
        }
        DriftInput::Baseline { baseline, groups } => (baseline, groups),
    };
    let mut rows = Vec::new();
    for g in groups {
        let mut drifted = g.drifted.clone();
        for r in input.step.rows.iter().filter(|r| r.table == g.group.table) {
            let Some(released) = g.release.get(&r.id) else { continue };
            if r.after.as_ref().map(Version::hash).transpose()? == *released {
                drifted.remove(&r.id);
            } else {
                drifted.insert(r.id.clone());
            }
        }
        let cum = count_of(drifted.len());
        if g.base_count >= GROUP_MIN && g.group.dims.is_some() {
            let sev = if cum * 100 > g.base_count * A15_HIGH_PCT {
                Some(Severity::High)
            } else if cum * 100 > g.base_count * A15_LOW_PCT {
                Some(Severity::Low)
            } else {
                None
            };
            if let Some(sev) = sev {
                for id in &drifted {
                    sink.hit(
                        "a15-cumulative-drift",
                        Some(&g.group.table),
                        g.group.dims.clone(),
                        None,
                        sev,
                        rec_unit(&g.group.table, id),
                        None,
                    )?;
                }
            }
        }
        rows.push(DriftRow {
            group: g.group.clone(),
            base_count: g.base_count,
            cumulative: cum,
        });
    }
    Ok(Some(Drift { baseline: *baseline, groups: rows }))
}

// ---------------------------------------------------------------- dimension-value

fn bad_dim(v: Option<&Value>) -> bool {
    v.is_some_and(|v| *v != Value::Null && !dim_code_ok(v))
}

fn dimension_values(input: &DetectInput, sink: &mut Sink) -> Result<()> {
    let dims = &input.config.groups;
    let emit = |sink: &mut Sink, t: &str, id: &str, f: &str| {
        sink.hit("dimension-value", Some(t), None, Some(f), Severity::Reject, field_unit(t, id, f), Some(Sample::new(t, id, Some(f))))
    };
    for r in &input.step.rows {
        let (Some(fields), Some(a)) = (dims.get(&r.table), r.after.as_ref().and_then(Version::readable)) else { continue };
        let before = r.before.as_ref().and_then(Version::readable);
        for f in fields {
            let v = a.field(f);
            let unchanged = match (&r.before, before) {
                (Some(_), Some(b)) => ce_eq(b.field(f), v)?,
                _ => false,
            };
            if !unchanged && bad_dim(v) {
                emit(sink, &r.table, &r.id, f)?;
            }
        }
    }
    let declared = input.step.rows.iter().find(|r| r.table == GUARD_TABLE && r.id == "groups");
    let Some(new) = declared.and_then(|r| r.after.as_ref()).and_then(Version::readable) else { return Ok(()) };
    let Ok(ControlRow::Guard(GuardRow::Groups(new))) = decode_control(new) else { return Ok(()) };
    let written: BTreeMap<(&str, &str), Option<&Version>> =
        input.step.rows.iter().map(|r| ((r.table.as_str(), r.id.as_str()), r.after.as_ref())).collect();
    for (table, fields) in &new {
        let old = dims.get(table);
        let fresh: Vec<&String> = fields.iter().filter(|f| !old.is_some_and(|o| o.contains(f))).collect();
        if fresh.is_empty() {
            continue;
        }
        let start = (table.clone(), String::new());
        let mut visible: Vec<&Version> = input
            .base
            .range(start..)
            .take_while(|(k, _)| k.0 == *table)
            .filter(|(k, _)| !written.contains_key(&(k.0.as_str(), k.1.as_str())))
            .map(|(_, v)| v)
            .collect();
        visible.extend(written.iter().filter(|((t, _), _)| *t == table.as_str()).filter_map(|(_, v)| *v));
        for rec in visible.into_iter().filter_map(Version::readable) {
            for f in &fresh {
                if bad_dim(rec.field(f)) {
                    emit(sink, table, &rec.id, f)?;
                }
            }
        }
    }
    Ok(())
}
