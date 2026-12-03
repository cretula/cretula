// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The 22-key report,
//! its size ladder, its decoder, and the `_reports` loader.
//!
//! [`Report::to_value`] is the only encoder: it checks every row, sorts
//! every list, and aggregates the lists that aggregate. [`decode_report`]
//! reads the typed report back and re-encodes it; any difference from the
//! input bytes, including order, is [`Error::Invalid`].

use super::change::OpKind;
use super::codes::{DETECTORS, GroupKey, ReasonInstance, Severity, code_is_confirmable, raw_severities, rule_id_check};
use super::{
    DOMAIN_REPORT, bad, ce_bytes, dedupe_sort, field_ok, hash_value, hex64_ok, id_ok, nn, op_params_value, sha,
    str_value, strict_sort, table_ok, text_ok,
};
use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::view_id;
use crate::prolly;
use crate::systables::reason_code;

/// The report keys, in their fixed order (declaration order, not byte
/// order).
pub const REPORT_KEYS: [&str; 22] = [
    "version",
    "op",
    "session",
    "actor",
    "instruction_ref",
    "policy",
    "trust_view",
    "change_digest",
    "groups",
    "fields",
    "trust",
    "export",
    "grant",
    "drift",
    "rate",
    "invariants",
    "reasons",
    "unverified",
    "disabled",
    "roots",
    "verdict",
    "budget",
];
/// Largest report body, in bytes.
pub const REPORT_MAX_BYTES: usize = 4 << 20;
/// Samples and violations kept per row: first 20, then 5, then 0 when the
/// body is over [`REPORT_MAX_BYTES`].
pub const SAMPLE_BUDGETS: [usize; 3] = [20, 5, 0];

/// The write entry an operation came through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Entry {
    /// `commit`.
    Commit,
    /// `promote`.
    Promote,
    /// `merge`.
    Merge,
    /// `revert-sessions`.
    RevertSessions,
    /// `restore-at`.
    RestoreAt,
    /// `undelete`.
    Undelete,
    /// `purge`.
    Purge,
    /// `suspend`.
    Suspend,
    /// `freeze`.
    Freeze,
    /// `unfreeze`.
    Unfreeze,
    /// `lift`.
    Lift,
    /// `add-grant`.
    AddGrant,
    /// `adopt`.
    Adopt,
    /// `replay`.
    Replay,
}

impl Entry {
    /// All fourteen.
    pub const ALL: [Entry; 14] = [
        Entry::Commit,
        Entry::Promote,
        Entry::Merge,
        Entry::RevertSessions,
        Entry::RestoreAt,
        Entry::Undelete,
        Entry::Purge,
        Entry::Suspend,
        Entry::Freeze,
        Entry::Unfreeze,
        Entry::Lift,
        Entry::AddGrant,
        Entry::Adopt,
        Entry::Replay,
    ];

    /// The code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Entry::Commit => "commit",
            Entry::Promote => "promote",
            Entry::Merge => "merge",
            Entry::RevertSessions => "revert-sessions",
            Entry::RestoreAt => "restore-at",
            Entry::Undelete => "undelete",
            Entry::Purge => "purge",
            Entry::Suspend => "suspend",
            Entry::Freeze => "freeze",
            Entry::Unfreeze => "unfreeze",
            Entry::Lift => "lift",
            Entry::AddGrant => "add-grant",
            Entry::Adopt => "adopt",
            Entry::Replay => "replay",
        }
    }

    /// The entry of `code`.
    #[must_use]
    pub fn of_code(code: &str) -> Option<Entry> {
        Entry::ALL.into_iter().find(|e| e.code() == code)
    }
}

/// Arguments of the entry. Entries without arguments take
/// [`OpArgs::None`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpArgs {
    /// `Null`.
    None,
    /// `List[Int at_ms, List[List[Str table, Str id]]]`, keys deduplicated
    /// in `(table, id)` UTF-8 order.
    RestoreAt {
        /// The time restored to.
        at_ms: i64,
        /// The keys restored.
        keys: Vec<(String, String)>,
    },
    /// `List[List[Str table, Str id, Bytes32 version]]` in `(table, id)`
    /// UTF-8 order; one version per key.
    Undelete(Vec<(String, String, Hash)>),
    /// `Bytes32` plan hash.
    Purge(Hash),
    /// `List[Str reason, Bytes8 epoch big-endian]`.
    Freeze {
        /// Reason code.
        reason: String,
        /// Freeze epoch, 0 to `i64::MAX`.
        epoch: i64,
    },
    /// `Bytes32` suspend id.
    Suspend(Hash),
    /// One batch of a `revert-sessions`, version 1:
    /// `List[Int 1, List[Bytes32 session], List[List[Str table, Str id]],
    /// Bool last]`, sessions and records strictly ascending (records in
    /// `(table, id)` UTF-8 order). A whole-set step keeps
    /// [`OpArgs::None`]; P stays the markers the step adds, so it is empty
    /// for a batch that does not close.
    RevertBatch {
        /// The whole set the batches revert.
        sessions: Vec<Hash>,
        /// The complete records of this batch.
        records: Vec<(String, String)>,
        /// Whether this batch closes the set (writes the markers).
        last: bool,
    },
}

/// The version of [`OpArgs::RevertBatch`].
pub const REVERT_BATCH_ARGS_VERSION: i64 = 1;

/// Report key 2: `Map{kind, params, entry, args}`. `params` is P itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    /// Kind of the nominal session header.
    pub kind: OpKind,
    /// Sessions a `revert` reverts; empty for any other kind.
    pub params: Vec<Hash>,
    /// The entry.
    pub entry: Entry,
    /// The entry arguments.
    pub args: OpArgs,
}

impl Op {
    /// An operation without arguments.
    #[must_use]
    pub fn plain(kind: OpKind, entry: Entry) -> Self {
        Self {
            kind,
            params: Vec::new(),
            entry,
            args: OpArgs::None,
        }
    }

    fn args_value(&self) -> Result<Value> {
        let mismatch = || bad("op args do not match the entry");
        Ok(match (self.entry, &self.args) {
            (Entry::RestoreAt, OpArgs::RestoreAt { at_ms, keys }) => {
                for (t, i) in keys {
                    if !table_ok(t) || !id_ok(i) {
                        return Err(bad("restore-at key breaks the key rules"));
                    }
                }
                let keys = dedupe_sort(keys.clone(), |(t, i)| (t.as_bytes().to_vec(), i.as_bytes().to_vec()))?;
                let rows = keys.iter().map(|(t, i)| Value::List(vec![str_value(t), str_value(i)])).collect();
                Value::List(vec![Value::Int(*at_ms), Value::List(rows)])
            }
            (Entry::Undelete, OpArgs::Undelete(rows)) => {
                for (t, i, _) in rows {
                    if !table_ok(t) || !id_ok(i) {
                        return Err(bad("undelete key breaks the key rules"));
                    }
                }
                let rows = strict_sort(rows.clone(), |(t, i, _)| (t.as_bytes().to_vec(), i.as_bytes().to_vec()))?;
                Value::List(
                    rows.iter()
                        .map(|(t, i, h)| Value::List(vec![str_value(t), str_value(i), hash_value(h)]))
                        .collect(),
                )
            }
            (Entry::RevertSessions, OpArgs::RevertBatch { sessions, records, last }) => {
                if sessions.is_empty() || records.is_empty() {
                    return Err(bad("a revert batch names its set and its records"));
                }
                for (t, i) in records {
                    if !table_ok(t) || !id_ok(i) {
                        return Err(bad("revert batch key breaks the key rules"));
                    }
                }
                let sessions = strict_sort(sessions.clone(), |h| h.0.to_vec())?;
                let records = strict_sort(records.clone(), |(t, i)| (t.as_bytes().to_vec(), i.as_bytes().to_vec()))?;
                Value::List(vec![
                    Value::Int(REVERT_BATCH_ARGS_VERSION),
                    Value::List(sessions.iter().map(hash_value).collect()),
                    Value::List(records.iter().map(|(t, i)| Value::List(vec![str_value(t), str_value(i)])).collect()),
                    Value::Bool(*last),
                ])
            }
            (Entry::Purge, OpArgs::Purge(h)) | (Entry::Suspend, OpArgs::Suspend(h)) => hash_value(h),
            (Entry::Freeze, OpArgs::Freeze { reason, epoch }) => {
                reason_code(reason, "freeze reason")?;
                let epoch = nn(*epoch, "freeze epoch")?;
                Value::List(vec![str_value(reason), Value::Bytes(epoch.to_be_bytes().to_vec())])
            }
            (Entry::RestoreAt | Entry::Undelete | Entry::Purge | Entry::Suspend | Entry::Freeze, _) => {
                return Err(mismatch());
            }
            (_, OpArgs::None) => Value::Null,
            _ => return Err(mismatch()),
        })
    }

    /// The op map.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for params on a kind other than `revert`, or
    /// arguments that do not fit the entry.
    pub fn to_value(&self) -> Result<Value> {
        Ok(Value::Map(vec![
            ("kind".to_owned(), str_value(self.kind.code())),
            ("params".to_owned(), op_params_value(self.kind, &self.params)?),
            ("entry".to_owned(), str_value(self.entry.code())),
            ("args".to_owned(), self.args_value()?),
        ]))
    }

    fn from_value(v: &Value) -> Result<Self> {
        let [kind, params, entry, args] = map_of::<4>(v, ["kind", "params", "entry", "args"], "op")?;
        let kind = OpKind::of_code(as_str(kind)?).ok_or_else(|| bad("op kind is unknown"))?;
        let params = match params {
            Value::Null => Vec::new(),
            Value::List(items) => items.iter().map(as_hash).collect::<Result<_>>()?,
            _ => return Err(bad("op params is not Null or a list")),
        };
        let entry = Entry::of_code(as_str(entry)?).ok_or_else(|| bad("op entry is unknown"))?;
        let args = match entry {
            Entry::RestoreAt => {
                let [at, keys] = list_of::<2>(args, "restore-at args")?;
                let keys = as_list(keys)?
                    .iter()
                    .map(|k| {
                        let [t, i] = list_of::<2>(k, "restore-at key")?;
                        Ok((as_str(t)?.to_owned(), as_str(i)?.to_owned()))
                    })
                    .collect::<Result<_>>()?;
                OpArgs::RestoreAt { at_ms: as_int(at)?, keys }
            }
            Entry::Undelete => OpArgs::Undelete(
                as_list(args)?
                    .iter()
                    .map(|k| {
                        let [t, i, h] = list_of::<3>(k, "undelete row")?;
                        Ok((as_str(t)?.to_owned(), as_str(i)?.to_owned(), as_hash(h)?))
                    })
                    .collect::<Result<_>>()?,
            ),
            Entry::RevertSessions if *args != Value::Null => {
                let [version, sessions, records, last] = list_of::<4>(args, "revert-sessions args")?;
                if as_int(version)? != REVERT_BATCH_ARGS_VERSION {
                    return Err(bad("revert-sessions args have an unknown version"));
                }
                let Value::Bool(last) = last else { return Err(bad("revert batch last is not a bool")) };
                OpArgs::RevertBatch {
                    sessions: as_list(sessions)?.iter().map(as_hash).collect::<Result<_>>()?,
                    records: as_list(records)?
                        .iter()
                        .map(|k| {
                            let [t, i] = list_of::<2>(k, "revert batch key")?;
                            Ok((as_str(t)?.to_owned(), as_str(i)?.to_owned()))
                        })
                        .collect::<Result<_>>()?,
                    last: *last,
                }
            }
            Entry::Purge => OpArgs::Purge(as_hash(args)?),
            Entry::Suspend => OpArgs::Suspend(as_hash(args)?),
            Entry::Freeze => {
                let [reason, epoch] = list_of::<2>(args, "freeze args")?;
                let Value::Bytes(b) = epoch else { return Err(bad("freeze epoch is not 8 bytes")) };
                let b: [u8; 8] = b.as_slice().try_into().map_err(|_| bad("freeze epoch is not 8 bytes"))?;
                let epoch = i64::try_from(u64::from_be_bytes(b)).map_err(|_| bad("freeze epoch is above i64"))?;
                OpArgs::Freeze {
                    reason: as_str(reason)?.to_owned(),
                    epoch,
                }
            }
            _ => match args {
                Value::Null => OpArgs::None,
                _ => return Err(bad("op args must be Null for this entry")),
            },
        };
        Ok(Self {
            kind,
            params,
            entry,
            args,
        })
    }
}

/// Report key 6: roots of `_guard`, `_policy`, `_schema` in the effective
/// view before the step; `None` (CE `Null`) when the projection has no
/// leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyRoots {
    /// `_guard`.
    pub guard: Option<Hash>,
    /// `_policy`.
    pub policy: Option<Hash>,
    /// `_schema`.
    pub schema: Option<Hash>,
}

/// Report key 9 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupRow {
    /// The group; `dims: None` is the unknown group.
    pub group: GroupKey,
    /// Full count in the base snapshot (0 for the unknown group).
    pub before: i64,
    /// Inserted.
    pub inserted: i64,
    /// Changed in place or moved out.
    pub changed: i64,
    /// Removed.
    pub removed: i64,
    /// Moved in.
    pub moved_in: i64,
    /// Full count in the operation root (0 for the unknown group).
    pub after: i64,
}

/// Report key 10 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldRow {
    /// Table.
    pub table: String,
    /// Top-level field.
    pub field: String,
    /// Baseline count.
    pub baseline: i64,
    /// Cleared.
    pub cleared: i64,
    /// Shrunk.
    pub shrunk: i64,
    /// Changed.
    pub changed: i64,
}

/// Report key 11.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustSummary {
    /// Loss weight.
    pub loss_weight: i64,
    /// `(from level, to level, count)`; summed per pair, zero counts
    /// dropped, `from > to`.
    pub records_dropped: Vec<(i64, i64, i64)>,
    /// Audits invalidated.
    pub audits_invalidated: i64,
    /// Claims gained.
    pub claims_gained: i64,
    /// Claims lost.
    pub claims_lost: i64,
    /// A1 score in fifths of a point.
    pub a1_score: i64,
}

/// Export accuracy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// `exact`.
    Exact,
    /// `estimate`.
    Estimate,
}

impl ExportKind {
    fn code(self) -> &'static str {
        match self {
            ExportKind::Exact => "exact",
            ExportKind::Estimate => "estimate",
        }
    }
}

/// Report key 12 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportRow {
    /// Registered export name.
    pub name: String,
    /// Bytes before.
    pub before: i64,
    /// Bytes after.
    pub after: i64,
    /// Accuracy.
    pub kind: ExportKind,
    /// Export version.
    pub version: i64,
}

/// Grant status in report key 13.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    /// `ok`.
    Ok,
    /// `expired`.
    Expired,
    /// `voided`.
    Voided,
    /// `invalid`.
    Invalid,
}

impl GrantStatus {
    const ALL: [GrantStatus; 4] = [GrantStatus::Ok, GrantStatus::Expired, GrantStatus::Voided, GrantStatus::Invalid];

    fn code(self) -> &'static str {
        match self {
            GrantStatus::Ok => "ok",
            GrantStatus::Expired => "expired",
            GrantStatus::Voided => "voided",
            GrantStatus::Invalid => "invalid",
        }
    }
}

/// Report key 13 when a grant is cited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantSummary {
    /// `grant_id`.
    pub id: Hash,
    /// Status.
    pub status: GrantStatus,
    /// Use before.
    pub used_before: [i64; 5],
    /// Use after.
    pub used_after: [i64; 5],
    /// Limits.
    pub limits: [i64; 5],
}

/// Report key 14 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftRow {
    /// The group.
    pub group: GroupKey,
    /// Count at the baseline.
    pub base_count: i64,
    /// Cumulative deletes and changes.
    pub cumulative: i64,
}

/// Report key 14 when a baseline exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drift {
    /// The baseline release.
    pub baseline: Hash,
    /// Groups.
    pub groups: Vec<DriftRow>,
}

/// Report key 15.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rate {
    /// Window sum, including this event.
    pub window_sum: i64,
    /// `(event_ms, score)` of earlier events in the window; strictly
    /// ascending time.
    pub events: Vec<(i64, i64)>,
}

/// Invariant status in report key 16.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvariantStatus {
    /// `ok`.
    Ok,
    /// `violated`.
    Violated,
    /// `unverified`.
    Unverified,
}

impl InvariantStatus {
    const ALL: [InvariantStatus; 3] = [InvariantStatus::Ok, InvariantStatus::Violated, InvariantStatus::Unverified];

    fn code(self) -> &'static str {
        match self {
            InvariantStatus::Ok => "ok",
            InvariantStatus::Violated => "violated",
            InvariantStatus::Unverified => "unverified",
        }
    }
}

/// Report key 16 row: rule id, status, violation count, violations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantRow {
    /// Rule id; never `^a[0-9]+$`.
    pub rule_id: String,
    /// Status.
    pub status: InvariantStatus,
    /// Violations in total.
    pub count: i64,
    /// `(violation key in 64 lower-case hex, magnitude)`, at most 20.
    pub violations: Vec<(String, i64)>,
}

/// A sample position: `(table, id, top-level field or Null)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Top-level field name.
    pub path: Option<String>,
}

impl Sample {
    /// A sample.
    #[must_use]
    pub fn new(table: &str, id: &str, path: Option<&str>) -> Self {
        Self {
            table: table.to_owned(),
            id: id.to_owned(),
            path: path.map(str::to_owned),
        }
    }

    fn check(&self) -> Result<()> {
        if !table_ok(&self.table) || !id_ok(&self.id) || self.path.as_deref().is_some_and(|p| !field_ok(p)) {
            return Err(bad("sample breaks the table, id, or field rules"));
        }
        Ok(())
    }

    fn sort_key(&self) -> (Vec<u8>, Vec<u8>, Option<Vec<u8>>) {
        (
            self.table.as_bytes().to_vec(),
            self.id.as_bytes().to_vec(),
            self.path.as_ref().map(|p| p.as_bytes().to_vec()),
        )
    }

    fn to_value(&self) -> Value {
        Value::List(vec![
            str_value(&self.table),
            str_value(&self.id),
            self.path.as_deref().map_or(Value::Null, str_value),
        ])
    }
}

/// Report key 17 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReasonRow {
    /// The instance.
    pub instance: ReasonInstance,
    /// Raw severity.
    pub raw: Severity,
    /// After waivers.
    pub waived: Severity,
    /// Effective.
    pub effective: Severity,
    /// Hit units after deduplication.
    pub count: i64,
    /// Positions, at most 20.
    pub samples: Vec<Sample>,
}

/// Why a detector could not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnverifiedCause {
    /// `masked-input`.
    MaskedInput,
    /// `no-baseline`.
    NoBaseline,
    /// `resource-limit`.
    ResourceLimit,
    /// `no-index`.
    NoIndex,
    /// `missing-input`.
    MissingInput,
}

impl UnverifiedCause {
    const ALL: [UnverifiedCause; 5] = [
        UnverifiedCause::MaskedInput,
        UnverifiedCause::NoBaseline,
        UnverifiedCause::ResourceLimit,
        UnverifiedCause::NoIndex,
        UnverifiedCause::MissingInput,
    ];

    /// The code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            UnverifiedCause::MaskedInput => "masked-input",
            UnverifiedCause::NoBaseline => "no-baseline",
            UnverifiedCause::ResourceLimit => "resource-limit",
            UnverifiedCause::NoIndex => "no-index",
            UnverifiedCause::MissingInput => "missing-input",
        }
    }
}

/// Report key 18 row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedRow {
    /// Detector or invariant id.
    pub name: String,
    /// Cause.
    pub cause: UnverifiedCause,
}

/// Report key 21.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `allow`, severity `Null`.
    Allow,
    /// `confirm` with `low`, `high`, or `critical`.
    Confirm(Severity),
    /// `reject`, severity `Null`.
    Reject,
}

/// Report key 22.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    /// Change list rows.
    pub objects: i64,
    /// Sum of full record object lengths ([`super::budget_bytes`]).
    pub bytes: i64,
}

/// The report. Version 1; `roots.levels` is always `Null`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Key 2.
    pub op: Op,
    /// Key 3: the nominal session.
    pub session: Hash,
    /// Key 4.
    pub actor: String,
    /// Key 5.
    pub instruction_ref: String,
    /// Key 6.
    pub policy: PolicyRoots,
    /// Key 7.
    pub trust_view: Hash,
    /// Key 8.
    pub change_digest: Hash,
    /// Key 9.
    pub groups: Vec<GroupRow>,
    /// Key 10.
    pub fields: Vec<FieldRow>,
    /// Key 11.
    pub trust: TrustSummary,
    /// Key 12.
    pub export: Vec<ExportRow>,
    /// Key 13.
    pub grant: Option<GrantSummary>,
    /// Key 14.
    pub drift: Option<Drift>,
    /// Key 15.
    pub rate: Rate,
    /// Key 16.
    pub invariants: Vec<InvariantRow>,
    /// Key 17.
    pub reasons: Vec<ReasonRow>,
    /// Key 18; equal rows are merged.
    pub unverified: Vec<UnverifiedRow>,
    /// Key 19: detector ids; equal ids are merged.
    pub disabled: Vec<String>,
    /// Key 20 `roots.db`: the operation root.
    pub db_root: Hash,
    /// Key 21.
    pub verdict: Verdict,
    /// Key 22.
    pub budget: Budget,
}

impl Report {
    /// A report with every list empty, zero trust and rate, no grant or
    /// drift, verdict `allow`, and an empty budget.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        op: Op,
        session: Hash,
        actor: &str,
        instruction_ref: &str,
        policy: PolicyRoots,
        trust_view: Hash,
        change_digest: Hash,
        db_root: Hash,
    ) -> Self {
        Self {
            op,
            session,
            actor: actor.to_owned(),
            instruction_ref: instruction_ref.to_owned(),
            policy,
            trust_view,
            change_digest,
            groups: Vec::new(),
            fields: Vec::new(),
            trust: TrustSummary::default(),
            export: Vec::new(),
            grant: None,
            drift: None,
            rate: Rate::default(),
            invariants: Vec::new(),
            reasons: Vec::new(),
            unverified: Vec::new(),
            disabled: Vec::new(),
            db_root,
            verdict: Verdict::Allow,
            budget: Budget::default(),
        }
    }

    /// The canonical report map: every row checked, every list in its
    /// order, samples and violations not yet cut.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any row outside its shape, a repeated key,
    /// or more than 20 samples or violations; [`Error::Limit`] when a
    /// `records_dropped` sum passes `i64`.
    pub fn to_value(&self) -> Result<Value> {
        let opt = |h: &Option<Hash>| h.as_ref().map_or(Value::Null, hash_value);
        let policy = Value::Map(vec![
            ("guard".to_owned(), opt(&self.policy.guard)),
            ("policy".to_owned(), opt(&self.policy.policy)),
            ("schema".to_owned(), opt(&self.policy.schema)),
        ]);
        let grant = match &self.grant {
            None => Value::Null,
            Some(g) => grant_value(g)?,
        };
        let drift = match &self.drift {
            None => Value::Null,
            Some(d) => drift_value(d)?,
        };
        let verdict = match self.verdict {
            Verdict::Allow => ("allow", Value::Null),
            Verdict::Reject => ("reject", Value::Null),
            Verdict::Confirm(s) if s.confirmable() => ("confirm", str_value(s.code())),
            Verdict::Confirm(_) => return Err(bad("verdict confirm needs low, high, or critical")),
        };
        let values = [
            Value::Int(1),
            self.op.to_value()?,
            hash_value(&self.session),
            str_value(&self.actor),
            str_value(&self.instruction_ref),
            policy,
            hash_value(&self.trust_view),
            hash_value(&self.change_digest),
            groups_value(&self.groups)?,
            fields_value(&self.fields)?,
            trust_value(&self.trust)?,
            export_value(&self.export)?,
            grant,
            drift,
            rate_value(&self.rate)?,
            invariants_value(&self.invariants)?,
            reasons_value(&self.reasons)?,
            unverified_value(&self.unverified)?,
            disabled_value(&self.disabled)?,
            Value::Map(vec![
                ("db".to_owned(), hash_value(&self.db_root)),
                ("levels".to_owned(), Value::Null),
            ]),
            Value::Map(vec![
                ("kind".to_owned(), str_value(verdict.0)),
                ("severity".to_owned(), verdict.1),
            ]),
            Value::Map(vec![
                ("objects".to_owned(), Value::Int(nn(self.budget.objects, "budget objects")?)),
                ("bytes".to_owned(), Value::Int(nn(self.budget.bytes, "budget bytes")?)),
            ]),
        ];
        Ok(Value::Map(REPORT_KEYS.iter().map(|k| (*k).to_owned()).zip(values).collect()))
    }

    fn from_value(v: &Value) -> Result<Self> {
        let [
            version,
            op,
            session,
            actor,
            instruction_ref,
            policy,
            trust_view,
            change_digest,
            groups,
            fields,
            trust,
            export,
            grant,
            drift,
            rate,
            invariants,
            reasons,
            unverified,
            disabled,
            roots,
            verdict,
            budget,
        ] = map_of::<22>(v, REPORT_KEYS, "report")?;
        if *version != Value::Int(1) {
            return Err(bad("report version is not 1"));
        }
        let [guard, pol, schema] = map_of::<3>(policy, ["guard", "policy", "schema"], "policy")?;
        let [db, levels] = map_of::<2>(roots, ["db", "levels"], "roots")?;
        if *levels != Value::Null {
            return Err(bad("roots.levels is not Null in version 1"));
        }
        let [kind, severity] = map_of::<2>(verdict, ["kind", "severity"], "verdict")?;
        let verdict = match (as_str(kind)?, severity) {
            ("allow", Value::Null) => Verdict::Allow,
            ("reject", Value::Null) => Verdict::Reject,
            ("confirm", Value::Str(s)) => {
                Verdict::Confirm(Severity::of_code(s).ok_or_else(|| bad("verdict severity is unknown"))?)
            }
            _ => return Err(bad("verdict is not allow/Null, confirm/severity, or reject/Null")),
        };
        let [objects, bytes] = map_of::<2>(budget, ["objects", "bytes"], "budget")?;
        Ok(Self {
            op: Op::from_value(op)?,
            session: as_hash(session)?,
            actor: as_str(actor)?.to_owned(),
            instruction_ref: as_str(instruction_ref)?.to_owned(),
            policy: PolicyRoots {
                guard: as_opt_hash(guard)?,
                policy: as_opt_hash(pol)?,
                schema: as_opt_hash(schema)?,
            },
            trust_view: as_hash(trust_view)?,
            change_digest: as_hash(change_digest)?,
            groups: as_list(groups)?.iter().map(group_row).collect::<Result<_>>()?,
            fields: as_list(fields)?.iter().map(field_row).collect::<Result<_>>()?,
            trust: trust_summary(trust)?,
            export: as_list(export)?.iter().map(export_row).collect::<Result<_>>()?,
            grant: match grant {
                Value::Null => None,
                g => Some(grant_summary(g)?),
            },
            drift: match drift {
                Value::Null => None,
                d => Some(drift_of(d)?),
            },
            rate: rate_of(rate)?,
            invariants: as_list(invariants)?.iter().map(invariant_row).collect::<Result<_>>()?,
            reasons: as_list(reasons)?.iter().map(reason_row).collect::<Result<_>>()?,
            unverified: as_list(unverified)?.iter().map(unverified_row).collect::<Result<_>>()?,
            disabled: as_list(disabled)?.iter().map(|d| Ok(as_str(d)?.to_owned())).collect::<Result<_>>()?,
            db_root: as_hash(db)?,
            verdict,
            budget: Budget {
                objects: as_int(objects)?,
                bytes: as_int(bytes)?,
            },
        })
    }
}

fn groups_value(rows: &[GroupRow]) -> Result<Value> {
    let mut keyed = Vec::with_capacity(rows.len());
    for r in rows {
        r.group.check()?;
        let nums = [r.before, r.inserted, r.changed, r.removed, r.moved_in, r.after];
        for n in nums {
            nn(n, "group count")?;
        }
        if r.group.dims.is_none() && (r.before != 0 || r.after != 0) {
            return Err(bad("the unknown group has before and after 0"));
        }
        if [r.inserted, r.changed, r.removed, r.moved_in] == [0; 4] {
            return Err(bad("a groups row has its four change cells all 0"));
        }
        keyed.push((r.group.sort_key()?, r));
    }
    let rows = strict_sort(keyed, |(k, _)| k.clone())?;
    Ok(Value::List(
        rows.into_iter()
            .map(|(_, r)| {
                let mut v = vec![str_value(&r.group.table), r.group.second()];
                v.extend([r.before, r.inserted, r.changed, r.removed, r.moved_in, r.after].map(Value::Int));
                Value::List(v)
            })
            .collect(),
    ))
}

fn fields_value(rows: &[FieldRow]) -> Result<Value> {
    for r in rows {
        if !table_ok(&r.table) || !field_ok(&r.field) {
            return Err(bad("fields row breaks the table or field rules"));
        }
        for n in [r.baseline, r.cleared, r.shrunk, r.changed] {
            nn(n, "field count")?;
        }
        if [r.cleared, r.shrunk, r.changed] == [0; 3] {
            return Err(bad("a fields row has cleared, shrunk, and changed all 0"));
        }
    }
    let rows = strict_sort(rows.iter().collect(), |r| (r.table.as_bytes().to_vec(), r.field.as_bytes().to_vec()))?;
    Ok(Value::List(
        rows.into_iter()
            .map(|r| {
                let mut v = vec![str_value(&r.table), str_value(&r.field)];
                v.extend([r.baseline, r.cleared, r.shrunk, r.changed].map(Value::Int));
                Value::List(v)
            })
            .collect(),
    ))
}

fn trust_value(t: &TrustSummary) -> Result<Value> {
    let mut sums: std::collections::BTreeMap<(i64, i64), i64> = std::collections::BTreeMap::new();
    for (from, to, count) in &t.records_dropped {
        nn(*count, "records_dropped count")?;
        if from <= to {
            return Err(bad("records_dropped needs from > to"));
        }
        let s = sums.entry((*from, *to)).or_insert(0);
        *s = s.checked_add(*count).ok_or(Error::Limit {
            what: "records_dropped count",
            max: i64::MAX as u64,
        })?;
    }
    let drops = sums
        .into_iter()
        .filter(|(_, c)| *c != 0)
        .map(|((f, t), c)| Value::List(vec![Value::Int(f), Value::Int(t), Value::Int(c)]))
        .collect();
    Ok(Value::Map(vec![
        ("loss_weight".to_owned(), Value::Int(nn(t.loss_weight, "loss_weight")?)),
        ("records_dropped".to_owned(), Value::List(drops)),
        ("audits_invalidated".to_owned(), Value::Int(nn(t.audits_invalidated, "audits_invalidated")?)),
        ("claims_gained".to_owned(), Value::Int(nn(t.claims_gained, "claims_gained")?)),
        ("claims_lost".to_owned(), Value::Int(nn(t.claims_lost, "claims_lost")?)),
        ("a1_score".to_owned(), Value::Int(nn(t.a1_score, "a1_score")?)),
    ]))
}

fn export_value(rows: &[ExportRow]) -> Result<Value> {
    for r in rows {
        if !text_ok(&r.name) {
            return Err(bad("export name is empty or has NUL"));
        }
        for n in [r.before, r.after, r.version] {
            nn(n, "export count")?;
        }
    }
    let rows = strict_sort(rows.iter().collect(), |r| r.name.as_bytes().to_vec())?;
    Ok(Value::List(
        rows.into_iter()
            .map(|r| {
                Value::List(vec![
                    str_value(&r.name),
                    Value::Int(r.before),
                    Value::Int(r.after),
                    str_value(r.kind.code()),
                    Value::Int(r.version),
                ])
            })
            .collect(),
    ))
}

fn five(v: &[i64; 5]) -> Result<Value> {
    Ok(Value::List(v.iter().map(|n| nn(*n, "grant amount").map(Value::Int)).collect::<Result<_>>()?))
}

fn grant_value(g: &GrantSummary) -> Result<Value> {
    Ok(Value::Map(vec![
        ("id".to_owned(), hash_value(&g.id)),
        ("status".to_owned(), str_value(g.status.code())),
        ("used_before".to_owned(), five(&g.used_before)?),
        ("used_after".to_owned(), five(&g.used_after)?),
        ("limits".to_owned(), five(&g.limits)?),
    ]))
}

fn drift_value(d: &Drift) -> Result<Value> {
    let mut keyed = Vec::with_capacity(d.groups.len());
    for r in &d.groups {
        r.group.check()?;
        nn(r.base_count, "drift count")?;
        nn(r.cumulative, "drift count")?;
        keyed.push((r.group.sort_key()?, r));
    }
    let rows = strict_sort(keyed, |(k, _)| k.clone())?;
    let rows = rows
        .into_iter()
        .map(|(_, r)| {
            Value::List(vec![
                str_value(&r.group.table),
                r.group.second(),
                Value::Int(r.base_count),
                Value::Int(r.cumulative),
            ])
        })
        .collect();
    Ok(Value::Map(vec![
        ("baseline".to_owned(), hash_value(&d.baseline)),
        ("groups".to_owned(), Value::List(rows)),
    ]))
}

fn rate_value(r: &Rate) -> Result<Value> {
    for (_, score) in &r.events {
        nn(*score, "rate score")?;
    }
    let events = strict_sort(r.events.clone(), |(t, _)| *t)?;
    Ok(Value::Map(vec![
        ("window_sum".to_owned(), Value::Int(nn(r.window_sum, "window_sum")?)),
        (
            "events".to_owned(),
            Value::List(events.into_iter().map(|(t, s)| Value::List(vec![Value::Int(t), Value::Int(s)])).collect()),
        ),
    ]))
}

fn invariants_value(rows: &[InvariantRow]) -> Result<Value> {
    let mut built = Vec::with_capacity(rows.len());
    for r in rows {
        rule_id_check(&r.rule_id)?;
        let count = nn(r.count, "violation count")?;
        for (k, m) in &r.violations {
            if !hex64_ok(k) {
                return Err(bad("violation key is not 64 lower-case hex digits"));
            }
            nn(*m, "violation magnitude")?;
        }
        if r.violations.len() > SAMPLE_BUDGETS[0] {
            return Err(bad("more than 20 violations"));
        }
        if usize::try_from(count).unwrap_or(usize::MAX) < r.violations.len() {
            return Err(bad("violation count is below the listed violations"));
        }
        let pairs = strict_sort(r.violations.clone(), |(k, _)| k.as_bytes().to_vec())?;
        built.push((r, pairs));
    }
    let built = strict_sort(built, |(r, _)| r.rule_id.as_bytes().to_vec())?;
    Ok(Value::List(
        built
            .into_iter()
            .map(|(r, pairs)| {
                Value::List(vec![
                    str_value(&r.rule_id),
                    str_value(r.status.code()),
                    Value::Int(r.count),
                    Value::List(pairs.into_iter().map(|(k, m)| Value::List(vec![str_value(&k), Value::Int(m)])).collect()),
                ])
            })
            .collect(),
    ))
}

fn samples_value(samples: &[Sample]) -> Result<Value> {
    for s in samples {
        s.check()?;
    }
    let sorted = strict_sort(samples.to_vec(), Sample::sort_key)?;
    if sorted.len() > SAMPLE_BUDGETS[0] {
        return Err(bad("more than 20 samples"));
    }
    Ok(Value::List(sorted.iter().map(Sample::to_value).collect()))
}

fn reasons_value(rows: &[ReasonRow]) -> Result<Value> {
    let mut built = Vec::with_capacity(rows.len());
    for r in rows {
        let code = r.instance.code();
        if code_is_confirmable(code) {
            if !raw_severities(code).is_some_and(|s| s.contains(&r.raw)) {
                return Err(bad(&format!("raw severity {} is not allowed for {code}", r.raw.code())));
            }
        } else if (r.raw, r.waived, r.effective) != (Severity::Reject, Severity::Reject, Severity::Reject) {
            return Err(bad(&format!("{code} has reject in all three severities")));
        }
        let count = nn(r.count, "reason count")?;
        let samples = samples_value(&r.samples)?;
        let obj = r.instance.object_value();
        let row = Value::List(vec![
            str_value(code),
            Value::Int(1),
            obj,
            str_value(r.raw.code()),
            str_value(r.waived.code()),
            str_value(r.effective.code()),
            Value::Int(count),
            samples,
        ]);
        built.push((r.instance.sort_key()?, row));
    }
    let built = strict_sort(built, |(k, _)| k.clone())?;
    Ok(Value::List(built.into_iter().map(|(_, v)| v).collect()))
}

fn unverified_value(rows: &[UnverifiedRow]) -> Result<Value> {
    if rows.iter().any(|r| !text_ok(&r.name)) {
        return Err(bad("unverified name is empty or has NUL"));
    }
    let rows = dedupe_sort(rows.to_vec(), |r| (r.name.as_bytes().to_vec(), r.cause.code().as_bytes().to_vec()))?;
    Ok(Value::List(
        rows.iter()
            .map(|r| Value::List(vec![str_value(&r.name), str_value(r.cause.code())]))
            .collect(),
    ))
}

fn disabled_value(names: &[String]) -> Result<Value> {
    if names.iter().any(|n| !DETECTORS.contains(&n.as_str())) {
        return Err(bad("disabled holds a name that is not a detector id"));
    }
    let names = dedupe_sort(names.to_vec(), |n| n.as_bytes().to_vec())?;
    Ok(Value::List(names.iter().map(|n| str_value(n)).collect()))
}

fn truncate(report: &Value, keep: usize) -> Value {
    let Value::Map(entries) = report else { return report.clone() };
    let cut_row = |row: &Value, at: usize| -> Value {
        let Value::List(items) = row else { return row.clone() };
        let mut items = items.clone();
        if let Some(Value::List(inner)) = items.get_mut(at) {
            inner.truncate(keep);
        }
        Value::List(items)
    };
    let cut = |v: &Value, at: usize| -> Value {
        match v {
            Value::List(rows) => Value::List(rows.iter().map(|r| cut_row(r, at)).collect()),
            other => other.clone(),
        }
    };
    Value::Map(
        entries
            .iter()
            .map(|(k, v)| {
                let v = match k.as_str() {
                    "reasons" => cut(v, 7),
                    "invariants" => cut(v, 3),
                    _ => v.clone(),
                };
                (k.clone(), v)
            })
            .collect(),
    )
}

/// The report body: `CE(report)` with up to 20 samples and violations per
/// row; over 4 MiB, the whole report keeps 5, then 0. Counts never shrink.
///
/// # Errors
///
/// As [`Report::to_value`]; [`Error::Limit`] when even 0 does not fit.
pub fn encode_report(report: &Report) -> Result<Vec<u8>> {
    let full = report.to_value()?;
    for (i, keep) in SAMPLE_BUDGETS.into_iter().enumerate() {
        let v = if i == 0 { full.clone() } else { truncate(&full, keep) };
        let body = ce_bytes(&v)?;
        if body.len() <= REPORT_MAX_BYTES {
            return Ok(body);
        }
    }
    Err(Error::Limit {
        what: "report body",
        max: REPORT_MAX_BYTES as u64,
    })
}

/// Reads a report body and checks its whole shape: each key's type, inner
/// counts, orders, the closed code table, object shapes, at most 20 samples
/// and violations, name lengths, dimension codes, at most 4 MiB, and that
/// re-encoding gives the same bytes.
///
/// # Errors
///
/// [`Error::Invalid`] for anything else.
pub fn decode_report(body: &[u8]) -> Result<Report> {
    if body.len() > REPORT_MAX_BYTES {
        return Err(bad("report body is over 4 MiB"));
    }
    let v = ce::decode(body).map_err(|e| bad(&format!("report body: {e}")))?;
    let report = Report::from_value(&v)?;
    if ce_bytes(&report.to_value()?)? != body {
        return Err(bad("report body is not in canonical order"));
    }
    Ok(report)
}

/// `SHA256("cretula/v1/report\0" || body)`.
#[must_use]
pub fn report_hash(body: &[u8]) -> Hash {
    sha(&[DOMAIN_REPORT, body])
}

/// The `_reports` record id of a body: [`report_hash`] in hex.
#[must_use]
pub fn report_id(body: &[u8]) -> String {
    report_hash(body).to_hex()
}

/// Why a `_reports` record is `Unparseable`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unparseable {
    /// The body does not decode ([`decode_report`] is `Invalid`).
    Decode(String),
    /// The body decodes but the record id is not its hash.
    IdMismatch,
}

/// Loads a `_reports` record. A body that does not decode and an id that is
/// not the body's hash both make the record `Unparseable`.
///
/// # Errors
///
/// [`Unparseable`], with which of the two it was.
pub fn load_report_record(id: &str, body: &[u8]) -> std::result::Result<Report, Unparseable> {
    let report = decode_report(body).map_err(|e| Unparseable::Decode(e.to_string()))?;
    if id != report_id(body) {
        return Err(Unparseable::IdMismatch);
    }
    Ok(report)
}

/// One detector hit before aggregation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The instance.
    pub instance: ReasonInstance,
    /// Raw severity of this hit.
    pub raw: Severity,
    /// The hit unit; equal units count once.
    pub unit: Value,
    /// The position, if the unit has one.
    pub sample: Option<Sample>,
}

/// Hits of one reason key, aggregated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aggregate {
    /// The instance.
    pub instance: ReasonInstance,
    /// Largest raw severity of the hits.
    pub raw: Severity,
    /// Distinct units.
    pub count: i64,
    /// Distinct positions, sorted, first 20.
    pub samples: Vec<Sample>,
}

/// Merges hits by reason key: one row per key, raw severity the largest,
/// count the distinct units, samples the first 20 distinct positions in
/// sample order. The rows come in report order; the input order does not
/// matter.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad sample or an instance that does not
/// encode.
pub fn aggregate_reason_hits(hits: &[Hit]) -> Result<Vec<Aggregate>> {
    type ByKey = std::collections::BTreeMap<(Vec<u8>, i64, Vec<u8>), (Aggregate, Vec<Value>)>;
    let mut groups = ByKey::new();
    for h in hits {
        if let Some(s) = &h.sample {
            s.check()?;
        }
        let entry = groups.entry(h.instance.sort_key()?).or_insert_with(|| {
            (
                Aggregate {
                    instance: h.instance.clone(),
                    raw: h.raw,
                    count: 0,
                    samples: Vec::new(),
                },
                Vec::new(),
            )
        });
        entry.0.raw = entry.0.raw.max(h.raw);
        if !entry.1.contains(&h.unit) {
            entry.1.push(h.unit.clone());
        }
        if let Some(s) = &h.sample
            && !entry.0.samples.contains(s)
        {
            entry.0.samples.push(s.clone());
        }
    }
    Ok(groups
        .into_values()
        .map(|(mut a, units)| {
            a.count = i64::try_from(units.len()).unwrap_or(i64::MAX);
            a.samples.sort_by_key(Sample::sort_key);
            a.samples.truncate(SAMPLE_BUDGETS[0]);
            a
        })
        .collect())
}

/// Root of a table projected from effective-view leaves `(id, record
/// hash)`: the table tree the data root uses, keyed by id. `None` when
/// there is no leaf (report key 6 writes CE `Null`).
///
/// # Errors
///
/// [`Error::Invalid`] for a bad or repeated id.
pub fn projected_root(leaves: &[(String, Hash)]) -> Result<Option<Hash>> {
    if leaves.is_empty() {
        return Ok(None);
    }
    if leaves.iter().any(|(id, _)| !id_ok(id)) {
        return Err(bad("leaf id breaks the key rules"));
    }
    let entries = strict_sort(
        leaves.iter().map(|(id, h)| (id.as_bytes().to_vec(), *h)).collect(),
        |(k, _)| k.clone(),
    )?;
    Ok(Some(prolly::build(&entries)?.root))
}

/// Report key 6 from the effective leaves of `_guard`, `_policy`, and
/// `_schema`.
///
/// # Errors
///
/// As [`projected_root`].
pub fn projected_policy(
    guard: &[(String, Hash)],
    policy: &[(String, Hash)],
    schema: &[(String, Hash)],
) -> Result<PolicyRoots> {
    Ok(PolicyRoots {
        guard: projected_root(guard)?,
        policy: projected_root(policy)?,
        schema: projected_root(schema)?,
    })
}

/// Report key 7: `view_id(anchor_id, actors root)` where the actors root is
/// the projection of the effective `_actors` leaves, or
/// `prolly::empty_root()` when there is none.
///
/// # Errors
///
/// As [`projected_root`].
pub fn projected_trust_view(anchor_id: &Hash, actors: &[(String, Hash)]) -> Result<Hash> {
    let root = projected_root(actors)?.unwrap_or_else(prolly::empty_root);
    Ok(view_id(anchor_id, &root))
}

// ---------------------------------------------------------------- readers

fn map_of<'a, const N: usize>(v: &'a Value, keys: [&str; N], what: &str) -> Result<[&'a Value; N]> {
    let Value::Map(entries) = v else {
        return Err(bad(&format!("{what} is not a map")));
    };
    if entries.len() != N || entries.iter().zip(keys).any(|((k, _), want)| k != want) {
        return Err(bad(&format!("{what} keys are not the fixed keys in order")));
    }
    let refs: Vec<&Value> = entries.iter().map(|(_, v)| v).collect();
    refs.try_into().map_err(|_| bad(what))
}

fn list_of<'a, const N: usize>(v: &'a Value, what: &str) -> Result<[&'a Value; N]> {
    let items = as_list(v)?;
    let refs: Vec<&Value> = items.iter().collect();
    refs.try_into().map_err(|_| bad(&format!("{what} does not have {N} items")))
}

fn as_list(v: &Value) -> Result<&[Value]> {
    match v {
        Value::List(items) => Ok(items),
        _ => Err(bad("expected a list")),
    }
}

fn as_str(v: &Value) -> Result<&str> {
    match v {
        Value::Str(s) => Ok(s),
        _ => Err(bad("expected a str")),
    }
}

fn as_int(v: &Value) -> Result<i64> {
    match v {
        Value::Int(n) => Ok(*n),
        _ => Err(bad("expected an int")),
    }
}

fn as_hash(v: &Value) -> Result<Hash> {
    match v {
        Value::Bytes(b) => Ok(Hash(b.as_slice().try_into().map_err(|_| bad("expected 32 bytes"))?)),
        _ => Err(bad("expected 32 bytes")),
    }
}

fn as_opt_hash(v: &Value) -> Result<Option<Hash>> {
    match v {
        Value::Null => Ok(None),
        v => as_hash(v).map(Some),
    }
}

fn group_of(table: &Value, dims: &Value) -> Result<GroupKey> {
    let dims = match dims {
        Value::Null => None,
        Value::List(d) => Some(d.clone()),
        _ => return Err(bad("group dimensions are not Null or a list")),
    };
    Ok(GroupKey::new(as_str(table)?, dims))
}

fn group_row(v: &Value) -> Result<GroupRow> {
    let [t, d, before, inserted, changed, removed, moved_in, after] = list_of::<8>(v, "groups row")?;
    Ok(GroupRow {
        group: group_of(t, d)?,
        before: as_int(before)?,
        inserted: as_int(inserted)?,
        changed: as_int(changed)?,
        removed: as_int(removed)?,
        moved_in: as_int(moved_in)?,
        after: as_int(after)?,
    })
}

fn field_row(v: &Value) -> Result<FieldRow> {
    let [t, f, baseline, cleared, shrunk, changed] = list_of::<6>(v, "fields row")?;
    Ok(FieldRow {
        table: as_str(t)?.to_owned(),
        field: as_str(f)?.to_owned(),
        baseline: as_int(baseline)?,
        cleared: as_int(cleared)?,
        shrunk: as_int(shrunk)?,
        changed: as_int(changed)?,
    })
}

fn trust_summary(v: &Value) -> Result<TrustSummary> {
    let [loss, drops, audits, gained, lost, a1] = map_of::<6>(
        v,
        ["loss_weight", "records_dropped", "audits_invalidated", "claims_gained", "claims_lost", "a1_score"],
        "trust",
    )?;
    let records_dropped = as_list(drops)?
        .iter()
        .map(|r| {
            let [f, t, c] = list_of::<3>(r, "records_dropped row")?;
            Ok((as_int(f)?, as_int(t)?, as_int(c)?))
        })
        .collect::<Result<_>>()?;
    Ok(TrustSummary {
        loss_weight: as_int(loss)?,
        records_dropped,
        audits_invalidated: as_int(audits)?,
        claims_gained: as_int(gained)?,
        claims_lost: as_int(lost)?,
        a1_score: as_int(a1)?,
    })
}

fn export_row(v: &Value) -> Result<ExportRow> {
    let [name, before, after, kind, version] = list_of::<5>(v, "export row")?;
    let kind = match as_str(kind)? {
        "exact" => ExportKind::Exact,
        "estimate" => ExportKind::Estimate,
        _ => return Err(bad("export kind is not exact or estimate")),
    };
    Ok(ExportRow {
        name: as_str(name)?.to_owned(),
        before: as_int(before)?,
        after: as_int(after)?,
        kind,
        version: as_int(version)?,
    })
}

fn five_of(v: &Value) -> Result<[i64; 5]> {
    let [a, b, c, d, e] = list_of::<5>(v, "grant amounts")?;
    Ok([as_int(a)?, as_int(b)?, as_int(c)?, as_int(d)?, as_int(e)?])
}

fn grant_summary(v: &Value) -> Result<GrantSummary> {
    let [id, status, before, after, limits] =
        map_of::<5>(v, ["id", "status", "used_before", "used_after", "limits"], "grant")?;
    let status = as_str(status)?;
    let status = GrantStatus::ALL
        .into_iter()
        .find(|s| s.code() == status)
        .ok_or_else(|| bad("grant status is unknown"))?;
    Ok(GrantSummary {
        id: as_hash(id)?,
        status,
        used_before: five_of(before)?,
        used_after: five_of(after)?,
        limits: five_of(limits)?,
    })
}

fn drift_of(v: &Value) -> Result<Drift> {
    let [baseline, groups] = map_of::<2>(v, ["baseline", "groups"], "drift")?;
    let groups = as_list(groups)?
        .iter()
        .map(|r| {
            let [t, d, base, cum] = list_of::<4>(r, "drift row")?;
            Ok(DriftRow {
                group: group_of(t, d)?,
                base_count: as_int(base)?,
                cumulative: as_int(cum)?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(Drift {
        baseline: as_hash(baseline)?,
        groups,
    })
}

fn rate_of(v: &Value) -> Result<Rate> {
    let [sum, events] = map_of::<2>(v, ["window_sum", "events"], "rate")?;
    let events = as_list(events)?
        .iter()
        .map(|e| {
            let [t, s] = list_of::<2>(e, "rate event")?;
            Ok((as_int(t)?, as_int(s)?))
        })
        .collect::<Result<_>>()?;
    Ok(Rate {
        window_sum: as_int(sum)?,
        events,
    })
}

fn invariant_row(v: &Value) -> Result<InvariantRow> {
    let [rule, status, count, pairs] = list_of::<4>(v, "invariants row")?;
    let status = as_str(status)?;
    let status = InvariantStatus::ALL
        .into_iter()
        .find(|s| s.code() == status)
        .ok_or_else(|| bad("invariant status is unknown"))?;
    let violations = as_list(pairs)?
        .iter()
        .map(|p| {
            let [k, m] = list_of::<2>(p, "violation")?;
            Ok((as_str(k)?.to_owned(), as_int(m)?))
        })
        .collect::<Result<_>>()?;
    Ok(InvariantRow {
        rule_id: as_str(rule)?.to_owned(),
        status,
        count: as_int(count)?,
        violations,
    })
}

fn severity_of(v: &Value) -> Result<Severity> {
    Severity::of_code(as_str(v)?).ok_or_else(|| bad("severity is unknown"))
}

fn reason_row(v: &Value) -> Result<ReasonRow> {
    let [code, version, obj, raw, waived, effective, count, samples] = list_of::<8>(v, "reasons row")?;
    let instance = ReasonInstance::from_value(&Value::List(vec![code.clone(), version.clone(), obj.clone()]))?;
    let samples = as_list(samples)?
        .iter()
        .map(|s| {
            let [t, i, p] = list_of::<3>(s, "sample")?;
            let path = match p {
                Value::Null => None,
                p => Some(as_str(p)?.to_owned()),
            };
            Ok(Sample {
                table: as_str(t)?.to_owned(),
                id: as_str(i)?.to_owned(),
                path,
            })
        })
        .collect::<Result<_>>()?;
    Ok(ReasonRow {
        instance,
        raw: severity_of(raw)?,
        waived: severity_of(waived)?,
        effective: severity_of(effective)?,
        count: as_int(count)?,
        samples,
    })
}

fn unverified_row(v: &Value) -> Result<UnverifiedRow> {
    let [name, cause] = list_of::<2>(v, "unverified row")?;
    let cause = as_str(cause)?;
    let cause = UnverifiedCause::ALL
        .into_iter()
        .find(|c| c.code() == cause)
        .ok_or_else(|| bad("unverified cause is unknown"))?;
    Ok(UnverifiedRow {
        name: as_str(name)?.to_owned(),
        cause,
    })
}
