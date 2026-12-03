// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Materialization and counting: explicit operations on an
//! in-memory record map, the nominal session, the change list, group
//! counts, and the budget.
//!
//! Order: the step's new session headers, attribution, the
//! synthetic `unattributed` header when needed, the nominal session, the
//! overlay with every header, the change list. Absence is not deletion:
//! only [`WriteOp::Delete`] removes a record. Every nonce comes from the
//! plan (the operations); nothing here draws randomness.

use std::collections::{BTreeMap, BTreeSet};

use super::budget::{BudgetRow, budget_bytes};
use super::change::{Change, OpKind, change_digest, nominal_session_id};
use super::codes::{GroupKey, Metric, dim_project};
use super::confirm::{Impact, without_own_session_header};
use super::report::{Budget, GroupRow};
use super::{bad, ce_bytes, field_ok, id_ok, table_ok};
use crate::ce::Value;
use crate::commit::{REPORTS_TABLE, SESSIONS_TABLE};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::record::{Field, Record};
use crate::session::{Session, SessionKind, UNATTRIBUTED_ACTOR};
use crate::systables::{ADOPTS_TABLE, Adopt, CLAIMS_TABLE, REVERTS_TABLE, Revert, SystemRecord, parse_hex};

/// `(table, id)`.
pub type Key = (String, String);
/// An in-memory record map: the base snapshot a step is materialized on.
pub type Snapshot = BTreeMap<Key, Version>;
/// Declared dimension fields per table (`_guard.groups`); a table that is
/// not listed has no dimensions, so its group is `[table, []]`.
pub type Dims = BTreeMap<String, Vec<String>>;

/// A record version as materialization sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Version {
    /// A full version whose content can be read.
    Full(Record),
    /// A masked version: only its record hash is known.
    Masked(Hash),
    /// A version held by an open `PurgeHeld`. The bytes may still be here,
    /// but the content counts as unreadable everywhere.
    Held(Record),
}

impl Version {
    /// The record hash.
    ///
    /// # Errors
    ///
    /// As [`Record::hash`].
    pub fn hash(&self) -> Result<Hash> {
        match self {
            Version::Full(r) | Version::Held(r) => r.hash(),
            Version::Masked(h) => Ok(*h),
        }
    }

    /// The record when its content can be read.
    #[must_use]
    pub fn readable(&self) -> Option<&Record> {
        match self {
            Version::Full(r) => Some(r),
            Version::Masked(_) | Version::Held(_) => None,
        }
    }

    fn check(&self, key: &Key) -> Result<()> {
        match self {
            Version::Full(r) | Version::Held(r) if r.table != key.0 || r.id != key.1 => {
                Err(bad("version table or id is not its key"))
            }
            v => v.hash().map(|_| ()),
        }
    }
}

fn hash_of(v: Option<&Version>) -> Result<Option<Hash>> {
    v.map(Version::hash).transpose()
}

/// One explicit operation of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteOp {
    /// A new record; the key must be absent.
    Insert(Key, Version),
    /// Sets and then removes top-level fields of a readable record. A set
    /// whose value has the CE of the current value keeps the current field
    /// and its nonce; any other set takes the plan's field (replaced in
    /// place, or appended). Removing a missing field is `Invalid`.
    Patch {
        /// The record.
        key: Key,
        /// Fields to set, with the plan's nonces.
        set: Vec<Field>,
        /// Field names to remove.
        unset: Vec<String>,
    },
    /// The whole record replaced; the key must be present.
    Replace(Key, Version),
    /// The record deleted; the key must be present.
    Delete(Key),
}

/// The keys an operation list wrote, each with its version after the list:
/// `None` is deleted.
pub type Overlay = BTreeMap<Key, Option<Version>>;

fn key_check(k: &Key) -> Result<()> {
    if !table_ok(&k.0) || !id_ok(&k.1) {
        return Err(bad("operation key breaks the table or id rules"));
    }
    Ok(())
}

/// Applies `ops` in order on top of `base` without changing it.
///
/// # Errors
///
/// [`Error::Invalid`] for an insert on a present key, a patch, replace, or
/// delete on an absent key, a patch on an unreadable version, a bad key,
/// field name, or version.
pub fn apply_ops(base: &Snapshot, ops: &[WriteOp]) -> Result<Overlay> {
    let mut over = Overlay::new();
    for op in ops {
        let key = match op {
            WriteOp::Insert(k, _) | WriteOp::Replace(k, _) | WriteOp::Delete(k) | WriteOp::Patch { key: k, .. } => k,
        };
        key_check(key)?;
        let current = match over.get(key) {
            Some(v) => v.as_ref(),
            None => base.get(key),
        };
        let next = match op {
            WriteOp::Insert(_, v) => {
                if current.is_some() {
                    return Err(bad("insert target is present"));
                }
                v.check(key)?;
                Some(v.clone())
            }
            WriteOp::Replace(_, v) => {
                if current.is_none() {
                    return Err(bad("replace target is absent"));
                }
                v.check(key)?;
                Some(v.clone())
            }
            WriteOp::Delete(_) => {
                if current.is_none() {
                    return Err(bad("delete target is absent"));
                }
                None
            }
            WriteOp::Patch { set, unset, .. } => {
                let Some(Version::Full(rec)) = current else {
                    return Err(bad("patch target is absent or cannot be read"));
                };
                Some(Version::Full(patched(rec, set, unset)?))
            }
        };
        over.insert(key.clone(), next);
    }
    Ok(over)
}

fn patched(rec: &Record, set: &[Field], unset: &[String]) -> Result<Record> {
    let mut rec = rec.clone();
    for f in set {
        if !field_ok(&f.name) {
            return Err(bad("patch field name breaks the field rules"));
        }
        match rec.fields.iter_mut().find(|x| x.name == f.name) {
            Some(old) => {
                if ce_bytes(&old.value)? != ce_bytes(&f.value)? {
                    *old = f.clone();
                }
            }
            None => rec.fields.push(f.clone()),
        }
    }
    for name in unset {
        let n = rec.fields.len();
        rec.fields.retain(|x| &x.name != name);
        if rec.fields.len() == n {
            return Err(bad("patch removes a field that is not there"));
        }
    }
    rec.hash()?;
    Ok(rec)
}

/// Who commits the step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Committer {
    /// A local write: the actual `Commit.session`. Its header must be a new,
    /// readable header of this step. A local header is opened fresh by the
    /// write itself, so it has no history on the chain.
    Local(Hash),
    /// A replayed step at this engine time: the nominal session is chosen,
    /// and the synthetic header is made when needed.
    Replay {
        /// Engine time of the replayed commit.
        time_ms: i64,
        /// `_sessions` record ids that already appeared on the chain before
        /// this step (`history::history` not empty, as `replay.rs` asks). A
        /// header put back after a deletion declares nothing.
        on_chain: BTreeSet<String>,
    },
}

impl Committer {
    /// A replayed step whose headers have no history on the chain.
    #[must_use]
    pub fn replay(time_ms: i64) -> Self {
        Committer::Replay {
            time_ms,
            on_chain: BTreeSet::new(),
        }
    }
}

/// The nominal session: report keys 3 to 5, `op_kind`, P, the
/// A14 actor, and the one header an adoption takes off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nominal {
    /// Session id.
    pub session: Hash,
    /// Actor.
    pub actor: String,
    /// `instruction_ref`.
    pub instruction_ref: String,
    /// Header kind.
    pub kind: OpKind,
    /// Whether it is the synthetic `unattributed` header.
    pub synthetic: bool,
}

/// What a change list row did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// Absent before.
    Insert,
    /// Absent after.
    Delete,
    /// Present on both sides with different hashes; one modification even
    /// when the record moves to another group.
    Modify,
}

/// One change list row: one per key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Version before; `None` when absent.
    pub before: Option<Version>,
    /// Version after; `None` when absent.
    pub after: Option<Version>,
}

impl Row {
    /// What the row did.
    #[must_use]
    pub fn kind(&self) -> RowKind {
        match (&self.before, &self.after) {
            (None, _) => RowKind::Insert,
            (Some(_), None) => RowKind::Delete,
            (Some(_), Some(_)) => RowKind::Modify,
        }
    }
}

/// A materialized step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Materialized {
    /// The nominal session.
    pub nominal: Nominal,
    /// The change list: every key whose hash changed, every header included,
    /// the exclusion predicate applied, in `(table, id)` UTF-8 order.
    pub rows: Vec<Row>,
    /// `session` of each new readable `_reverts` row whose `by_session` is
    /// the nominal session, when the kind is `revert`; empty otherwise.
    pub revert_sessions: Vec<Hash>,
    /// False when a new `_reverts` row of the step cannot be read: the
    /// revert semantics then do not hold, whatever the kind.
    pub revert_semantics: bool,
}

/// The one exclusion predicate: absent before, and the table is
/// `_reports`, or `_claims` whose content can be read and whose `kind` is
/// `confirm`. A masked `_reports` row is still excluded; a masked `_claims`
/// row is not.
#[must_use]
pub fn excluded(table: &str, before: Option<&Version>, after: Option<&Version>) -> bool {
    before.is_none()
        && (table == REPORTS_TABLE
            || (table == CLAIMS_TABLE
                && after
                    .and_then(Version::readable)
                    .is_some_and(|r| r.field("kind") == Some(&Value::Str("confirm".to_owned())))))
}

fn op_kind(k: SessionKind) -> OpKind {
    match k {
        SessionKind::Work => OpKind::Work,
        SessionKind::Migration => OpKind::Migration,
        SessionKind::Revert => OpKind::Revert,
        SessionKind::Maintenance => OpKind::Maintenance,
    }
}

fn nominal_of(s: &Session, id: &str, synthetic: bool) -> Result<Nominal> {
    Ok(Nominal {
        session: parse_hex(id).ok_or_else(|| bad("session record id is not 64 hex digits"))?,
        actor: s.actor.clone(),
        instruction_ref: s.instruction_ref.clone(),
        kind: op_kind(s.kind),
        synthetic,
    })
}

fn author_of(table: &str, rec: &Record) -> Option<Hash> {
    if table == ADOPTS_TABLE {
        Adopt::from_record(rec).ok().map(|a| a.by)
    } else if table == REVERTS_TABLE {
        Revert::from_record(rec).ok().map(|r| r.by_session)
    } else {
        None
    }
}

type Changed = BTreeMap<Key, (Option<Version>, Option<Version>)>;

/// The synthetic header when the step needs one: some change no new header
/// declares, or no new header at all (as `replay` attributes).
/// A row the exclusion predicate removes (a new `_reports` row, a new
/// readable `confirm` claim) is not an undeclared change; it neither makes
/// the header nor enters its `touched`.
fn synthetic_header(changed: &Changed, real: &BTreeMap<String, Session>, time_ms: i64) -> Result<Option<Session>> {
    let mut touched = Vec::new();
    let mut deleted = Vec::new();
    for (k, (before, after)) in changed {
        if k.0 == SESSIONS_TABLE && real.contains_key(&k.1) {
            continue;
        }
        if excluded(&k.0, before.as_ref(), after.as_ref()) {
            continue;
        }
        if let Some(by) = after.as_ref().and_then(Version::readable).and_then(|r| author_of(&k.0, r))
            && real.contains_key(&by.to_hex())
        {
            continue;
        }
        let deleting = after.is_none();
        let declared = real.values().any(|s| {
            if deleting {
                s.reason_for(&k.0, &k.1).is_some()
            } else {
                s.touched.binary_search(k).is_ok()
            }
        });
        if !declared {
            if deleting {
                deleted.push(k.clone());
            } else {
                touched.push(k.clone());
            }
        }
    }
    if touched.is_empty() && deleted.is_empty() && !real.is_empty() {
        return Ok(None);
    }
    Session::unattributed(touched, deleted, time_ms).map(Some)
}

/// Materializes `ops` on `base` for `committer`.
///
/// `base` is the effective snapshot before the step, with every version in
/// the representation the store holds then (a version under an open
/// `PurgeHeld` as [`Version::Held`], a masked one as [`Version::Masked`]).
/// A key whose hash the operations leave as it was is not a change (one row
/// per key), so only `base` says how such a key reads; pass the same
/// `base` to [`Materialized::groups`].
///
/// A header declares only when it is new in the step (absent before), can
/// be read and parsed, its actor is not `unattributed`, and, for a replayed
/// step, it is not in `on_chain` (as `replay.rs`).
///
/// # Errors
///
/// As [`apply_ops`]; [`Error::Invalid`] when a local commit's session is
/// not a new readable header of the step, or the operation writes the key
/// of the synthetic header.
pub fn materialize(base: &Snapshot, ops: &[WriteOp], committer: Committer) -> Result<Materialized> {
    let over = apply_ops(base, ops)?;
    let mut changed = Changed::new();
    for (k, after) in &over {
        let before = base.get(k);
        if hash_of(before)? != hash_of(after.as_ref())? {
            changed.insert(k.clone(), (before.cloned(), after.clone()));
        }
    }
    // 1. The step's new session headers that can declare.
    let on_chain = match &committer {
        Committer::Replay { on_chain, .. } => Some(on_chain),
        Committer::Local(_) => None,
    };
    let mut real: BTreeMap<String, Session> = BTreeMap::new();
    for (k, (before, after)) in &changed {
        if k.0 == SESSIONS_TABLE
            && before.is_none()
            && !on_chain.is_some_and(|seen| seen.contains(&k.1))
            && let Some(rec) = after.as_ref().and_then(Version::readable)
            && let Ok(s) = Session::from_record(rec)
            && s.actor != UNATTRIBUTED_ACTOR
        {
            real.insert(k.1.clone(), s);
        }
    }
    // 2 to 4. Attribution, the synthetic header, the nominal session.
    let nominal = match &committer {
        Committer::Local(h) => {
            let id = h.to_hex();
            let s = real.get(&id).ok_or_else(|| bad("the commit session is not a new readable header of the step"))?;
            nominal_of(s, &id, false)?
        }
        Committer::Replay { time_ms, .. } => {
            let syn = synthetic_header(&changed, &real, *time_ms)?;
            if let Some(s) = &syn {
                let rec = s.unattributed_record()?;
                let k = (SESSIONS_TABLE.to_owned(), rec.id.clone());
                if over.contains_key(&k) {
                    return Err(bad("the operation writes the synthetic header's key"));
                }
                let after = Version::Full(rec);
                let before = base.get(&k);
                if hash_of(before)? != Some(after.hash()?) {
                    changed.insert(k, (before.cloned(), Some(after)));
                }
            }
            let pairs: Vec<(String, String)> = real.iter().map(|(id, s)| (id.clone(), s.actor.clone())).collect();
            match (nominal_session_id(&pairs)?, &syn) {
                (Some(id), _) => nominal_of(&real[&id], &id, false)?,
                (None, Some(s)) => nominal_of(s, &s.id()?.to_hex(), true)?,
                (None, None) => return Err(bad("a replayed step has no session")),
            }
        }
    };
    // 5 and 6. The overlay with every header, then the change list.
    let rows: Vec<Row> = changed
        .into_iter()
        .filter(|(k, (b, a))| !excluded(&k.0, b.as_ref(), a.as_ref()))
        .map(|((table, id), (before, after))| Row { table, id, before, after })
        .collect();
    let mut revert_sessions = Vec::new();
    let mut revert_semantics = true;
    for r in rows.iter().filter(|r| r.table == REVERTS_TABLE && r.before.is_none()) {
        match r.after.as_ref().and_then(Version::readable).map(Revert::from_record) {
            Some(Ok(rv)) => {
                if nominal.kind == OpKind::Revert && rv.by_session == nominal.session {
                    revert_sessions.push(rv.session);
                }
            }
            _ => revert_semantics = false,
        }
    }
    Ok(Materialized {
        nominal,
        rows,
        revert_sessions,
        revert_semantics,
    })
}

/// The group of a version: the projected declared dimensions
/// when the content can be read, the unknown group `[table, Null]` when it
/// cannot.
#[must_use]
pub fn group_of(table: &str, v: &Version, dims: &Dims) -> GroupKey {
    match v.readable() {
        Some(rec) => {
            let d = dims.get(table).map(|fields| fields.iter().map(|f| dim_project(rec.field(f))).collect());
            GroupKey::new(table, Some(d.unwrap_or_default()))
        }
        None => GroupKey::new(table, None),
    }
}

fn bump(tally: &mut BTreeMap<(Vec<u8>, Vec<u8>), GroupRow>, g: GroupKey, m: Metric) -> Result<()> {
    let row = tally.entry(g.sort_key()?).or_insert_with(|| GroupRow {
        group: g,
        before: 0,
        inserted: 0,
        changed: 0,
        removed: 0,
        moved_in: 0,
        after: 0,
    });
    let cell = match m {
        Metric::Inserted => &mut row.inserted,
        Metric::Changed => &mut row.changed,
        Metric::Removed => &mut row.removed,
        _ => &mut row.moved_in,
    };
    *cell += 1;
    Ok(())
}

/// Per-group impact values: each of the four cells above 0.
#[must_use]
pub fn group_impacts(groups: &[GroupRow]) -> Vec<Impact> {
    let mut out = Vec::new();
    for g in groups {
        for (metric, value) in [
            (Metric::Inserted, g.inserted),
            (Metric::Changed, g.changed),
            (Metric::Removed, g.removed),
            (Metric::MovedIn, g.moved_in),
        ] {
            if value > 0 {
                out.push(Impact {
                    group: Some(g.group.clone()),
                    metric,
                    value,
                });
            }
        }
    }
    out
}

/// `objects` and `bytes` of change list rows.
///
/// # Errors
///
/// As [`budget_bytes`].
pub fn budget_of(rows: &[Row]) -> Result<Budget> {
    let objects = i64::try_from(rows.len()).map_err(|_| Error::Limit {
        what: "guard budget objects",
        max: i64::MAX as u64,
    })?;
    let lens: Vec<BudgetRow> = rows
        .iter()
        .map(|r| {
            let fields = r
                .after
                .as_ref()
                .and_then(Version::readable)
                .map(|rec| rec.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect());
            (r.table.clone(), r.id.clone(), fields)
        })
        .collect();
    Ok(Budget {
        objects,
        bytes: budget_bytes(&lens)?,
    })
}

impl Materialized {
    /// The change list as `change_digest` rows.
    ///
    /// # Errors
    ///
    /// As [`Version::hash`].
    pub fn changes(&self) -> Result<Vec<Change>> {
        self.rows
            .iter()
            .map(|r| {
                Ok(Change::new(
                    &r.table,
                    &r.id,
                    hash_of(r.before.as_ref())?,
                    hash_of(r.after.as_ref())?,
                ))
            })
            .collect()
    }

    /// `change_digest` of the step: the nominal kind, the change list, P.
    ///
    /// # Errors
    ///
    /// As [`change_digest`].
    pub fn change_digest(&self) -> Result<Hash> {
        change_digest(self.nominal.kind, &self.changes()?, &self.revert_sessions)
    }

    /// Whether nothing but new session headers changed: an empty operation.
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.rows.iter().all(|r| r.table == SESSIONS_TABLE && r.before.is_none())
    }

    /// Report key 9: per group, the four cells counted
    /// from the change list (a move is `changed` in the old group and
    /// `moved_in` in the new one), and `before` and `after` counted in the
    /// base and in the operation root; the unknown group has 0 for both.
    /// Only groups with a cell above 0 are listed, in report order.
    ///
    /// # Errors
    ///
    /// As [`Version::hash`]; [`Error::Invalid`] for a bad group.
    pub fn groups(&self, base: &Snapshot, dims: &Dims) -> Result<Vec<GroupRow>> {
        let mut tally = BTreeMap::new();
        for r in &self.rows {
            match (&r.before, &r.after) {
                (None, Some(a)) => bump(&mut tally, group_of(&r.table, a, dims), Metric::Inserted)?,
                (Some(b), None) => bump(&mut tally, group_of(&r.table, b, dims), Metric::Removed)?,
                (Some(b), Some(a)) => {
                    let (gb, ga) = (group_of(&r.table, b, dims), group_of(&r.table, a, dims));
                    if gb != ga {
                        bump(&mut tally, ga, Metric::MovedIn)?;
                    }
                    bump(&mut tally, gb, Metric::Changed)?;
                }
                (None, None) => {}
            }
        }
        // One pass over each listed table of the base, one over the rows.
        let written: BTreeSet<(&str, &str)> = self.rows.iter().map(|r| (r.table.as_str(), r.id.as_str())).collect();
        let tables: BTreeSet<String> =
            tally.values().filter(|g| g.group.dims.is_some()).map(|g| g.group.table.clone()).collect();
        let one = |n: &mut i64| -> Result<()> {
            *n = n.checked_add(1).ok_or(Error::Limit {
                what: "guard group count",
                max: i64::MAX as u64,
            })?;
            Ok(())
        };
        for t in &tables {
            let start = (t.clone(), String::new());
            for (k, v) in base.range(start..).take_while(|(k, _)| k.0 == *t) {
                let Some(row) = v.readable().and(tally.get_mut(&group_of(t, v, dims).sort_key()?)) else { continue };
                one(&mut row.before)?;
                if !written.contains(&(k.0.as_str(), k.1.as_str())) {
                    one(&mut row.after)?;
                }
            }
        }
        for r in self.rows.iter().filter(|r| tables.contains(&r.table)) {
            let Some(a) = r.after.as_ref().filter(|a| a.readable().is_some()) else { continue };
            if let Some(row) = tally.get_mut(&group_of(&r.table, a, dims).sort_key()?) {
                one(&mut row.after)?;
            }
        }
        Ok(tally.into_values().collect())
    }

    /// Per-group impacts compared with confirmation bounds: the
    /// nominal header is taken off `inserted` of its group, once, when that header
    /// is a new row of the change list.
    ///
    /// # Errors
    ///
    /// As [`without_own_session_header`].
    pub fn bound_impacts(&self, groups: &[GroupRow], dims: &Dims) -> Result<Vec<Impact>> {
        let all = group_impacts(groups);
        let id = self.nominal.session.to_hex();
        let own = self.rows.iter().find(|r| r.table == SESSIONS_TABLE && r.id == id);
        match own {
            Some(Row {
                before: None,
                after: Some(a),
                ..
            }) => without_own_session_header(&all, &group_of(SESSIONS_TABLE, a, dims)),
            _ => Ok(all),
        }
    }

    /// Report key 22 of the step.
    ///
    /// # Errors
    ///
    /// As [`budget_of`].
    pub fn budget(&self) -> Result<Budget> {
        budget_of(&self.rows)
    }
}
