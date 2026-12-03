// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Selective revert of a session set and its proof.
//!
//! One step reverts one **set** of sessions ([`RevertSet`]): the result is
//! the set treated as one session under the record rule.
//! Two algorithms that share no derivation code compute it:
//!
//! - [`plan`] (the planner) works from the attribution index: per record,
//!   the base (`D`, or the version before the set's first write, or the
//!   adoption point with its existence proof), then the last write not by
//!   the set on every path after the base
//!   ([`history::last_write_not_in`], [`history::first_write_after_not_in`],
//!   [`history::record_writes_of`]). Its output is the candidate: write
//!   operations for the T1b overlay ([`Plan::ops`]), the attribution of a
//!   revert of a revert, conflicts, and the paths it could not prove.
//! - [`check`] (the checker) replays every record's own history from its
//!   first version, skipping writes by the set, with its own path
//!   difference and sessions read from each commit's attribution object;
//!   then it compares the **whole** candidate change list with that
//!   derivation: every field, element, and existence of every derived
//!   record, no change outside, the `_reverts` markers, and the attribution
//!   of restored writes. It never looks only at the paths the candidate
//!   lists.
//!
//! What both share is definition, not derivation: which fields are handled
//! element by element ([`element_fields`]), which values count as readable
//! (not masked, not in the caller's held set), and reading objects.
//!
//! # Paths and lists
//!
//! A path is existence, a top-level field, or an element of a top-level
//! keyed list ([`Path`]). A field is handled element by element only when
//! every version in the record's history can be read and holds the field as
//! absent or a list of maps with unique `_k` keys whose common keys keep
//! their relative order from one present version to the next. Anything
//! else (scalar lists, mixed lists, a reorder, a masked or held version) is
//! one path, the whole field; a pure reorder is not claimed to be reverted.
//!
//! In element mode the elements are the value: an absent field and an
//! empty list are the same value, and a change of the field alone (its
//! appearing, disappearing, or new nonce) carries no content and is no
//! write: it touches, adopts, and recreates nothing. The result
//! writes the field when its list is not empty; an empty result keeps the
//! current empty field if there is one and leaves the field out otherwise.
//! The list starts from the base and takes every write not by the set
//! after it, in commit order (within a commit: removals, then by position
//! in the version written):
//!
//! - a removal removes the element if it is there;
//! - a change of an element the list holds replaces it in place, when the
//!   element existed before that write;
//! - an element the list does not hold goes right after the element just
//!   before it in the version written, or first when it is first there.
//!
//! When the anchor cannot be rebuilt (the element before it is not in the
//! list, or an insertion meets an element the list already holds), the
//! whole field is left as it is and listed as a conflict and as unproven
//! in both algorithms.
//!
//! # What cannot be proven
//!
//! A value the result needs that no readable version holds (only masked or
//! held versions have it) is not invented: that field keeps its current
//! value and is listed; when the current version cannot be read either, the
//! whole record is left as it is and listed with [`Path::Exists`]. Values
//! are matched by field commitment, so a field whose value and nonce some
//! readable version holds is taken from it as is.
//!
//! # Batches and markers
//!
//! A step reverts every record ([`Scope::Whole`]) or a batch cut by record
//! ([`Scope::Batch`]). Only the whole step or the last batch writes the
//! `_reverts` markers, one per session with `by_session` the nominal
//! session, and the last batch requires no record outside it to differ from
//! its derivation.
//!
//! # Revert of a revert
//!
//! A member is an un-revert, whose data stays and of which only the
//! `_reverts` changes are reverted (the markers come back; item 6.7), only
//! when all of these hold: its header is of kind `revert`; it deleted
//! `_reverts` rows, each written by a session it reverted itself (it wrote
//! `_reverts{R, by it}`); and every write of its commits outside `_reverts`
//! and the append-only tables puts back exactly the value the last write
//! of that path by such an `R` replaced. Any other member, a work session
//! that deletes a marker included, is reverted in full by the record rule.
//!
//! # Append-only tables
//!
//! Rows of the append-only tables (`_sessions`, `_claims`, `_batches`,
//! `_seals`, `_grants`, `_suspends`, `_reports`, `_adopts`) are never
//! changed by a revert: testimony, grants, suspensions, and adoptions the
//! set wrote lose their force through the `_reverts` marker (E4 decides
//! which marker effects apply), not by deletion. [`Plan::append_only`]
//! lists the rows the set left there for the preview.
//!
//! When a member is a revert (it inserted a `_reverts` row naming itself),
//! a path outside `_reverts` it wrote that the result sets back to the
//! value before its last write of that path belongs to the session that
//! owned the path before; every other write, `_reverts` rows
//! included, belongs to the session running the revert. Elements of one list field with different owners collapse: the
//! whole field goes to the running session and is listed in
//! [`Plan::collapsed`] (`revert-attribution-collapsed`).
//!
//! # Replayed steps
//!
//! A replayed step that calls itself a revert is lowered only with a hint
//! (the `op` of the report its confirmation names, J1) that the
//! derivation confirms ([`replay_demotion`]); no hint, or a hint the step
//! does not match, never lowers, and the reasons say why.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use super::change::OpKind;
use super::hard_reject::Exceptions;
use super::materialize::{Key, Materialized, Row, Version, WriteOp};
use super::report::{Entry, Op, OpArgs};
use crate::ce::{self, Value};
use crate::commit::{self, AttribEntry, Attribution, DbRoot, SESSIONS_TABLE};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hashing::StoreNodes;
use crate::history::{self, FieldWrite, Path};
use crate::prolly;
use crate::record::{ELEMENT_KEY, Field, Nonce, Record};
use crate::session::{Session, SessionKind};
use crate::storage::BackendRead;
use crate::systables::{REVERTS_TABLE, Revert, SystemRecord, is_append_only};

fn invalid(what: &str) -> Error {
    Error::invalid(&format!("revert: {what}"))
}

fn ce_of(v: &Value) -> Result<Vec<u8>> {
    ce::encode(v).map_err(|e| invalid(&format!("value does not encode: {e}")))
}

// ---------------------------------------------------------------- the set and the scope

/// The sessions one step reverts: sorted, deduplicated, not empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertSet {
    sessions: Vec<Hash>,
    /// Members that deleted `_reverts` rows: only those deletions revert.
    unreverts: BTreeSet<Hash>,
    /// Members that inserted a `_reverts` row naming themselves.
    reverts: BTreeSet<Hash>,
}

impl RevertSet {
    /// The set of `sessions` on the head's chain of `r`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty set ("nothing to do"); errors of the
    /// history tables.
    pub fn new(r: &dyn BackendRead, sessions: impl IntoIterator<Item = Hash>) -> Result<Self> {
        let sessions: BTreeSet<Hash> = sessions.into_iter().collect();
        if sessions.is_empty() {
            return Err(invalid("the session set is empty: nothing to do"));
        }
        let mut unreverts = BTreeSet::new();
        let mut reverts = BTreeSet::new();
        for s in &sessions {
            let changes = history::session_changes(r, s)?;
            let mut reverted = BTreeSet::new();
            let mut deleted_by = BTreeSet::new();
            let mut readable = true;
            for c in changes.iter().filter(|c| c.table == REVERTS_TABLE) {
                match (c.old, c.new) {
                    (Some(old), None) => match readable_record(r, &old)?.map(|rec| Revert::from_record(&rec)) {
                        Some(Ok(rv)) => {
                            deleted_by.insert(rv.by_session);
                        }
                        _ => readable = false,
                    },
                    (None, Some(new)) => {
                        if let Some(rec) = readable_record(r, &new)?
                            && let Ok(rv) = Revert::from_record(&rec)
                            && rv.by_session == *s
                        {
                            reverted.insert(rv.session);
                        }
                    }
                    _ => {}
                }
            }
            if !reverted.is_empty() {
                reverts.insert(*s);
            }
            if readable
                && !deleted_by.is_empty()
                && deleted_by.is_subset(&reverted)
                && revert_kind(r, s)?
                && restores_only(r, &changes, &deleted_by)?
            {
                unreverts.insert(*s);
            }
        }
        Ok(Self {
            sessions: sessions.into_iter().collect(),
            unreverts,
            reverts,
        })
    }

    /// The sessions, ascending.
    #[must_use]
    pub fn sessions(&self) -> &[Hash] {
        &self.sessions
    }

    /// Members whose data stays (un-reverts): only their `_reverts`
    /// deletions are reverted.
    #[must_use]
    pub fn unreverts(&self) -> &BTreeSet<Hash> {
        &self.unreverts
    }

    /// Whether a write by `session` in `table` is one this step reverts.
    /// Append-only tables (headers, testimony, reports, ...) are never
    /// reverted; a revert invalidates testimony through its marker.
    #[must_use]
    pub fn mine(&self, session: &Hash, table: &str) -> bool {
        !is_append_only(table)
            && self.sessions.binary_search(session).is_ok()
            && (table == REVERTS_TABLE || !self.unreverts.contains(session))
    }

    fn effective(&self, table: &str) -> BTreeSet<Hash> {
        self.sessions.iter().filter(|s| self.mine(s, table)).copied().collect()
    }
}

/// Which records one step reverts (batches are cut by record only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every record, and the markers.
    Whole,
    /// A batch of records. Only the last batch writes the markers, and only
    /// when no record outside it still differs from its derivation.
    Batch {
        /// The records of this batch.
        records: BTreeSet<Key>,
        /// Whether this is the closing batch.
        last: bool,
    },
}

impl Scope {
    fn covers(&self, k: &Key) -> bool {
        match self {
            Scope::Whole => true,
            Scope::Batch { records, .. } => records.contains(k),
        }
    }

    fn last(&self) -> bool {
        match self {
            Scope::Whole => true,
            Scope::Batch { last, .. } => *last,
        }
    }
}

// ---------------------------------------------------------------- reading versions

/// A record version as both algorithms read it.
struct Loaded {
    hash: Hash,
    commits: BTreeMap<String, Hash>,
    order: Vec<String>,
    /// `None` when masked or held.
    full: Option<Record>,
    /// Keyed lists read once per field (element lookups by key are
    /// logarithmic, not a scan of the list).
    lists: std::cell::RefCell<BTreeMap<String, std::rc::Rc<KeyedList>>>,
}

/// One keyed list field of a readable version: its elements in order, each
/// key's position, and each element's CE.
struct KeyedList {
    items: Items,
    pos: BTreeMap<String, usize>,
    ce: BTreeMap<String, Vec<u8>>,
}

impl Loaded {
    fn new(hash: Hash, commits: BTreeMap<String, Hash>, order: Vec<String>, full: Option<Record>) -> Self {
        Loaded { hash, commits, order, full, lists: std::cell::RefCell::new(BTreeMap::new()) }
    }

    /// The keyed list of field `name` (empty when absent), read once.
    fn list(&self, name: &str) -> Result<std::rc::Rc<KeyedList>> {
        if let Some(l) = self.lists.borrow().get(name) {
            return Ok(l.clone());
        }
        let items = items_in(self, name)?;
        let mut pos = BTreeMap::new();
        let mut ce = BTreeMap::new();
        for (i, (k, v)) in items.iter().enumerate() {
            pos.insert(k.clone(), i);
            ce.insert(k.clone(), ce_of(v)?);
        }
        let l = std::rc::Rc::new(KeyedList { items, pos, ce });
        self.lists.borrow_mut().insert(name.to_owned(), l.clone());
        Ok(l)
    }
}

fn load(r: &dyn BackendRead, h: &Hash, hidden: &BTreeSet<Hash>) -> Result<Loaded> {
    let v = history::load_ver(r, h)?;
    let order: Vec<String> = v.commits.iter().map(|(n, _)| n.clone()).collect();
    let full = if hidden.contains(h) { None } else { v.full };
    Ok(Loaded::new(*h, v.commits.into_iter().collect(), order, full))
}

fn readable_record(r: &dyn BackendRead, h: &Hash) -> Result<Option<Record>> {
    Ok(history::load_ver(r, h)?.full)
}

/// Whether the current header of `s` can be read and is of kind `revert`.
fn revert_kind(r: &dyn BackendRead, s: &Hash) -> Result<bool> {
    let Some(h) = history::history(r, SESSIONS_TABLE, &s.to_hex())?.last().and_then(|v| v.version) else {
        return Ok(false);
    };
    Ok(readable_record(r, &h)?.is_some_and(|rec| Session::from_record(&rec).is_ok_and(|x| x.kind == SessionKind::Revert)))
}

/// Records the indexed commit at `seq` changed, against its main parent.
fn changed_records(r: &dyn BackendRead, seq: u64) -> Result<Vec<Key>> {
    let e = history::commit_at(r, seq)?.ok_or_else(|| invalid("a session change names no indexed commit"))?;
    let c = commit::read_commit(r, &e.commit)?;
    let new_db = commit::read_db(r, &c.db_root)?;
    let old_db = match c.parents.first() {
        Some(p) => commit::read_db(r, &commit::read_commit(r, p)?.db_root)?,
        None => DbRoot::default(),
    };
    let tables: BTreeSet<&str> = old_db.tables.iter().chain(new_db.tables.iter()).map(|(n, _)| n.as_str()).collect();
    let mut out = Vec::new();
    for t in tables {
        let a = old_db.get(t).unwrap_or_else(prolly::empty_root);
        let b = new_db.get(t).unwrap_or_else(prolly::empty_root);
        for d in crate::diff::diff_tree(&StoreNodes(r), &a, &b)? {
            let id = String::from_utf8(d.key).map_err(|_| invalid("record id is not utf-8"))?;
            out.push((t.to_owned(), id));
        }
    }
    Ok(out)
}

/// Whether every write of the commits of `changes` outside `_reverts` and
/// the append-only tables puts back the value that the last earlier write
/// of the same path by a session of `reverted` replaced, directly over
/// that write's result (nobody changed the path in between).
fn restores_only(r: &dyn BackendRead, changes: &[history::SessionChange], reverted: &BTreeSet<Hash>) -> Result<bool> {
    let seqs: BTreeSet<u64> = changes.iter().map(|c| c.seq).collect();
    for q in seqs {
        for (t, id) in changed_records(r, q)? {
            if t == REVERTS_TABLE || is_append_only(&t) {
                continue;
            }
            let ws = history::record_writes_of(r, &t, &id)?;
            let mut by_path: BTreeMap<&Path, Vec<&FieldWrite>> = BTreeMap::new();
            for w in &ws {
                by_path.entry(&w.path).or_default().push(w);
            }
            for w in ws.iter().filter(|w| w.seq == q) {
                let prior = by_path
                    .get(&w.path)
                    .map_or(&[][..], Vec::as_slice)
                    .iter()
                    .filter(|x| x.seq < q && reverted.contains(&x.session))
                    .max_by_key(|x| x.seq);
                if prior.is_none_or(|p| p.before != w.after || p.after != w.before) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// Every version of one record on the head's chain, oldest first.
type Hist = Vec<(u64, Option<Loaded>)>;

fn load_history(r: &dyn BackendRead, table: &str, id: &str, hidden: &BTreeSet<Hash>) -> Result<Hist> {
    history::history(r, table, id)?
        .into_iter()
        .map(|v| Ok((v.seq, v.version.map(|h| load(r, &h, hidden)).transpose()?)))
        .collect()
}

fn at_seq(hist: &Hist, seq: u64) -> Option<&Loaded> {
    hist.iter().find(|(s, _)| *s == seq).and_then(|(_, v)| v.as_ref())
}

fn current_of(hist: &Hist) -> Option<&Loaded> {
    hist.last().and_then(|(_, v)| v.as_ref())
}

/// Elements of a keyed list: `(key, element)` in list order.
type Items = Vec<(String, Value)>;

fn keyed(v: &Value) -> Option<Items> {
    let Value::List(items) = v else { return None };
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let Value::Map(pairs) = it else { return None };
        let k = pairs.iter().find_map(|(n, x)| match x {
            Value::Str(s) if n == ELEMENT_KEY => Some(s.clone()),
            _ => None,
        })?;
        if !seen.insert(k.clone()) {
            return None;
        }
        out.push((k, it.clone()));
    }
    Some(out)
}

/// The keyed items of field `name` in a readable version; empty when the
/// field is absent.
fn items_in(v: &Loaded, name: &str) -> Result<Items> {
    let rec = v.full.as_ref().ok_or_else(|| invalid("an element source cannot be read"))?;
    match rec.field(name) {
        None => Ok(Vec::new()),
        Some(val) => keyed(val).ok_or_else(|| invalid("an element field is not a keyed list")),
    }
}

fn list_value(items: &Items) -> Value {
    Value::List(items.iter().map(|(_, v)| v.clone()).collect())
}

fn same_relative_order(a: &[String], b: &[String]) -> bool {
    let (sa, sb): (BTreeSet<&String>, BTreeSet<&String>) = (a.iter().collect(), b.iter().collect());
    let x: Vec<&String> = a.iter().filter(|k| sb.contains(k)).collect();
    let y: Vec<&String> = b.iter().filter(|k| sa.contains(k)).collect();
    x == y
}

/// Fields handled element by element (see the module docs).
fn element_fields(hist: &Hist) -> BTreeSet<String> {
    let present: Vec<&Loaded> = hist.iter().filter_map(|(_, v)| v.as_ref()).collect();
    if present.iter().any(|v| v.full.is_none()) {
        return BTreeSet::new();
    }
    let mut names: BTreeSet<String> = present.iter().flat_map(|v| v.order.iter().cloned()).collect();
    names.retain(|name| {
        let mut prev: Option<Vec<String>> = None;
        for (_, v) in hist {
            let Some(v) = v else {
                prev = None;
                continue;
            };
            let keys: Vec<String> = match v.full.as_ref().and_then(|r| r.field(name)) {
                None => Vec::new(),
                Some(val) => match keyed(val) {
                    Some(items) => items.into_iter().map(|(k, _)| k).collect(),
                    None => return false,
                },
            };
            if prev.as_ref().is_some_and(|p| !same_relative_order(p, &keys)) {
                return false;
            }
            prev = Some(keys);
        }
        true
    });
    names
}

/// `(name, commitment)` → field, from every readable version.
fn readable_fields(hist: &Hist) -> BTreeMap<(String, Hash), Field> {
    let mut out = BTreeMap::new();
    for v in hist.iter().filter_map(|(_, v)| v.as_ref()) {
        let Some(rec) = &v.full else { continue };
        for f in &rec.fields {
            if let Some(c) = v.commits.get(&f.name) {
                out.entry((f.name.clone(), *c)).or_insert_with(|| f.clone());
            }
        }
    }
    out
}

fn commits_of(rec: &Record) -> Result<BTreeMap<String, Hash>> {
    Ok(rec.mask()?.fields.into_iter().collect())
}

/// Paths that differ between two versions of one record, existence first,
/// with whether the path is present before and after. Elements are compared
/// for `elem` fields only.
fn path_diff(
    old: Option<(&BTreeMap<String, Hash>, Option<&Record>)>,
    new: Option<(&BTreeMap<String, Hash>, Option<&Record>)>,
    elem: &BTreeSet<String>,
) -> Result<Vec<(Path, bool, bool)>> {
    let mut out = Vec::new();
    if old.is_some() != new.is_some() {
        out.push((Path::Exists, old.is_some(), new.is_some()));
    }
    let empty = BTreeMap::new();
    let (oc, nc) = (old.map_or(&empty, |o| o.0), new.map_or(&empty, |n| n.0));
    let names: BTreeSet<&String> = oc.keys().chain(nc.keys()).collect();
    for name in names {
        let (b, a) = (oc.get(name), nc.get(name));
        if b == a {
            continue;
        }
        out.push((Path::Field(name.clone()), b.is_some(), a.is_some()));
        if !elem.contains(name) {
            continue;
        }
        let items = |side: Option<(&BTreeMap<String, Hash>, Option<&Record>)>| -> Result<BTreeMap<String, Vec<u8>>> {
            let Some((_, rec)) = side else { return Ok(BTreeMap::new()) };
            let rec = rec.ok_or_else(|| invalid("an element field version cannot be read"))?;
            match rec.field(name) {
                None => Ok(BTreeMap::new()),
                Some(v) => keyed(v)
                    .ok_or_else(|| invalid("an element field is not a keyed list"))?
                    .into_iter()
                    .map(|(k, x)| Ok((k, ce_of(&x)?)))
                    .collect(),
            }
        };
        let (oi, ni) = (items(old)?, items(new)?);
        let keys: BTreeSet<&String> = oi.keys().chain(ni.keys()).collect();
        for k in keys {
            if oi.get(k) != ni.get(k) {
                out.push((
                    Path::Element {
                        field: name.clone(),
                        key: k.clone(),
                    },
                    oi.contains_key(k),
                    ni.contains_key(k),
                ));
            }
        }
    }
    Ok(out)
}

fn side(v: Option<&Loaded>) -> Option<(&BTreeMap<String, Hash>, Option<&Record>)> {
    v.map(|v| (&v.commits, v.full.as_ref()))
}

// ---------------------------------------------------------------- the plan

/// What one record becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Absent.
    Absent,
    /// This version (reused when a stored version has the same content).
    Write(Record),
    /// Left as it is: the record could not be proven.
    Keep,
}

/// One record of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordPlan {
    /// `(table, id)`.
    pub key: Key,
    /// Current version, `None` when absent.
    pub current: Option<Hash>,
    /// What it becomes.
    pub outcome: Outcome,
    /// Paths where a write not by the set followed the set's write
    /// (existence only, with `D` or an adoption).
    pub conflicts: Vec<Path>,
}

impl RecordPlan {
    /// Whether the outcome differs from the current version.
    ///
    /// # Errors
    ///
    /// As [`Record::hash`].
    pub fn changed(&self) -> Result<bool> {
        Ok(match &self.outcome {
            Outcome::Absent => self.current.is_some(),
            Outcome::Write(rec) => Some(rec.hash()?) != self.current,
            Outcome::Keep => false,
        })
    }
}

/// The planner's result for one step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The set, ascending.
    pub sessions: Vec<Hash>,
    /// The comparison base: the commit just before the set's first write.
    pub baseline_seq: u64,
    /// The head the plan read.
    pub head_seq: u64,
    /// Records of the scope the set wrote, in `(table, id)` order.
    pub records: Vec<RecordPlan>,
    /// Paths left as they are because no readable version holds the value,
    /// in `(table, id, path)` order.
    pub unprovable: Vec<(Key, Path)>,
    /// Whether this step writes the markers.
    pub markers: bool,
    /// Attribution entries of restored writes (a revert of a revert).
    pub attribution: Vec<AttribEntry>,
    /// List fields whose elements had different owners: the whole field
    /// goes to the running session (`revert-attribution-collapsed`).
    pub collapsed: Vec<(Key, String)>,
    /// Records the set wrote that are already at their derived state
    /// before this step, and all records the set wrote ("k of n").
    pub progress: (usize, usize),
    /// Rows of append-only tables the set wrote: a revert leaves them (see
    /// the module docs); the preview lists them.
    pub append_only: Vec<Key>,
}

impl Plan {
    /// The write operations of the step, without the session header: one
    /// per changed record, then one `_reverts` row per session when the step
    /// writes the markers. `fresh` gives the markers' nonces.
    ///
    /// # Errors
    ///
    /// As [`Record::hash`] and [`SystemRecord::to_record`].
    pub fn ops(&self, by: &Hash, reason: &str, fresh: &mut dyn FnMut() -> Result<Nonce>) -> Result<Vec<WriteOp>> {
        let mut out = Vec::new();
        for rp in &self.records {
            if !rp.changed()? {
                continue;
            }
            match (&rp.outcome, rp.current) {
                (Outcome::Absent, _) => out.push(WriteOp::Delete(rp.key.clone())),
                (Outcome::Write(rec), None) => out.push(WriteOp::Insert(rp.key.clone(), Version::Full(rec.clone()))),
                (Outcome::Write(rec), Some(_)) => out.push(WriteOp::Replace(rp.key.clone(), Version::Full(rec.clone()))),
                (Outcome::Keep, _) => {}
            }
        }
        if self.markers {
            for s in &self.sessions {
                let rv = Revert {
                    session: *s,
                    by_session: *by,
                    reason: reason.to_owned(),
                };
                let rec = rv.to_record(fresh)?;
                out.push(WriteOp::Insert((REVERTS_TABLE.to_owned(), rec.id.clone()), Version::Full(rec)));
            }
        }
        Ok(out)
    }

    /// Conflicts of every record, as `(key, path)`.
    #[must_use]
    pub fn conflicts(&self) -> Vec<(Key, Path)> {
        self.records.iter().flat_map(|rp| rp.conflicts.iter().map(|p| (rp.key.clone(), p.clone()))).collect()
    }
}

enum Want {
    /// A whole field by commitment.
    Commit(Hash),
    /// A keyed list by elements.
    List(Items),
    /// The current field as it is (an anchor that cannot be rebuilt).
    Current,
}

struct Planned {
    plan: RecordPlan,
    s1: u64,
    unprovable: Vec<Path>,
}

/// The revert of `set` in `scope` on the head of `r` (the planner; see the
/// module docs). `hidden` holds record versions that count as unreadable
/// (held by an open `PurgeHeld`); `by` is the session running the revert;
/// `fresh` gives the nonce of a list field whose merged value no stored
/// version holds.
///
/// # Errors
///
/// [`Error::Invalid`] when the store has no commit, or a closing batch
/// leaves records outside it that still differ; errors of the history
/// tables and objects.
pub fn plan(
    r: &dyn BackendRead,
    set: &RevertSet,
    scope: &Scope,
    hidden: &BTreeSet<Hash>,
    by: &Hash,
    fresh: &mut dyn FnMut() -> Result<Nonce>,
) -> Result<Plan> {
    let tip = history::tip(r)?.ok_or_else(|| invalid("the store has no commit"))?.seq;
    let all: BTreeSet<Hash> = set.sessions.iter().copied().collect();
    let changes = history::sessions_changes(r, &all)?;
    // The comparison base is the commit before the set's first write of
    // anything, testimony and records outside a batch included.
    let first = changes.iter().map(|c| c.seq).min().unwrap_or(tip + 1);
    let keys: BTreeSet<Key> = changes.into_iter().map(|c| (c.table, c.id)).collect();
    let mut out = Plan {
        sessions: set.sessions.clone(),
        baseline_seq: tip.min(first.saturating_sub(1)),
        head_seq: tip,
        records: Vec::new(),
        unprovable: Vec::new(),
        markers: scope.last(),
        attribution: Vec::new(),
        collapsed: Vec::new(),
        progress: (0, 0),
        append_only: Vec::new(),
    };
    let mut remaining = 0usize;
    let mut unproven_close = 0usize;
    for key in keys {
        if is_append_only(&key.0) {
            if scope.covers(&key) {
                out.append_only.push(key);
            }
            continue;
        }
        let eff = set.effective(&key.0);
        if eff.is_empty() {
            continue;
        }
        let Some(p) = plan_record(r, &key, &eff, tip, hidden, fresh)? else { continue };
        out.baseline_seq = out.baseline_seq.min(p.s1 - 1);
        out.progress.1 += 1;
        let changed = p.plan.changed()?;
        // Done: at its derived state, all of it proven (a
        // record with an unproven path is not done).
        let done = !changed && p.plan.outcome != Outcome::Keep && p.unprovable.is_empty();
        if done {
            out.progress.0 += 1;
        }
        if !scope.covers(&key) {
            if !done {
                remaining += 1;
            }
            continue;
        }
        // A closing batch writes the markers only when every record it
        // covers is proven in full.
        if matches!(scope, Scope::Batch { last: true, .. }) && (p.plan.outcome == Outcome::Keep || !p.unprovable.is_empty()) {
            unproven_close += 1;
        }
        if !set.reverts.is_empty() && key.0 != REVERTS_TABLE {
            owners_planned(r, set, &key, &p.plan, hidden, by, &mut out)?;
        }
        out.unprovable.extend(p.unprovable.into_iter().map(|path| (key.clone(), path)));
        out.records.push(p.plan);
    }
    if scope.last() && remaining > 0 {
        return Err(invalid(&format!("{remaining} records outside the closing batch still differ")));
    }
    if unproven_close > 0 {
        return Err(invalid(&format!("the closing batch leaves {unproven_close} records not proven in full")));
    }
    Ok(out)
}

fn plan_record(
    r: &dyn BackendRead,
    key: &Key,
    eff: &BTreeSet<Hash>,
    tip: u64,
    hidden: &BTreeSet<Hash>,
    fresh: &mut dyn FnMut() -> Result<Nonce>,
) -> Result<Option<Planned>> {
    let (t, id) = (key.0.as_str(), key.1.as_str());
    let hist = load_history(r, t, id, hidden)?;
    let current = current_of(&hist);
    let elem = element_fields(&hist);
    // An element field's own entry carries no content: its elements do.
    let ws: Vec<FieldWrite> = history::record_writes_of(r, t, id)?
        .into_iter()
        .filter(|w| !matches!(&w.path, Path::Field(f) if elem.contains(f)))
        .collect();
    let Some(s1) = ws.iter().filter(|w| eff.contains(&w.session)).map(|w| w.seq).min() else {
        return Ok(None);
    };
    // 1. The base.
    let d = history::last_write_not_in(r, t, id, &Path::Exists, eff, tip)?.filter(|w| w.seq >= s1);
    let (mut base_seq, mut base) = match &d {
        Some(d) => (d.seq, d.after),
        None => (s1 - 1, history::version_at(r, t, id, s1 - 1)?.and_then(|v| v.version)),
    };
    // 2. Adoption, proven to exist after its commit.
    // A commit whose only writes not by the set are element-field entries
    // wrote no content: look further.
    let mut adopted = false;
    let mut from = base_seq;
    while base.is_none()
        && let Some(a) = history::first_write_after_not_in(r, t, id, from, eff)?
    {
        if ws.iter().any(|w| w.seq == a.write.seq && !eff.contains(&w.session)) {
            base_seq = a.write.seq;
            base = Some(a.version);
            adopted = true;
        }
        from = a.write.seq;
    }
    // 4. Conflicts.
    let mut conflicts = Vec::new();
    if d.is_some() || adopted {
        conflicts.push(Path::Exists);
    } else {
        // Per path, once: the set's first write and the others' last
        // (no scan of every write per path).
        let mut per: BTreeMap<&Path, (Option<u64>, Option<u64>)> = BTreeMap::new();
        for w in &ws {
            let slot = per.entry(&w.path).or_default();
            if eff.contains(&w.session) {
                slot.0 = Some(slot.0.map_or(w.seq, |s| s.min(w.seq)));
            } else {
                slot.1 = Some(slot.1.map_or(w.seq, |s| s.max(w.seq)));
            }
        }
        for (p, (first, other_last)) in per {
            let counted = match p {
                Path::Exists => false,
                Path::Field(f) => !elem.contains(f),
                Path::Element { field, .. } => elem.contains(field),
            };
            if counted && let (Some(first), Some(last)) = (first, other_last) && last > first {
                conflicts.push(p.clone());
            }
        }
    }
    // 3. Others' writes on top of the base.
    let Some(bh) = base else {
        return Ok(Some(Planned {
            plan: RecordPlan {
                key: key.clone(),
                current: current.map(|c| c.hash),
                outcome: Outcome::Absent,
                conflicts,
            },
            s1,
            unprovable: Vec::new(),
        }));
    };
    let b = load(r, &bh, hidden)?;
    let mut order = b.order.clone();
    let mut want: BTreeMap<String, Want> = BTreeMap::new();
    for name in &b.order {
        let w = if elem.contains(name) { Want::List(items_in(&b, name)?) } else { Want::Commit(b.commits[name]) };
        want.insert(name.clone(), w);
    }
    // Element fields start from the base list, empty when absent there.
    for f in &elem {
        if !want.contains_key(f) {
            want.insert(f.clone(), Want::List(Vec::new()));
            order.push(f.clone());
        }
    }
    // Whole fields: the last write not by the set after the base.
    let mut last: BTreeMap<&str, &FieldWrite> = BTreeMap::new();
    for w in ws.iter().filter(|w| w.seq > base_seq && !eff.contains(&w.session)) {
        let Path::Field(f) = &w.path else { continue };
        if elem.contains(f) {
            continue;
        }
        let slot = last.entry(f.as_str()).or_insert(w);
        if w.seq >= slot.seq {
            *slot = w;
        }
    }
    for (f, w) in &last {
        match w.after {
            None => {
                want.remove(*f);
                order.retain(|n| n != f);
            }
            Some(c) => {
                if want.insert((*f).to_owned(), Want::Commit(c)).is_none() {
                    order.push((*f).to_owned());
                }
            }
        }
    }
    // Element fields: every write not by the set after the base, in order.
    let mut elems: Vec<(&FieldWrite, &str, usize)> = Vec::new();
    for w in ws.iter().filter(|w| w.seq > base_seq && !eff.contains(&w.session)) {
        let Path::Element { field, key: k } = &w.path else { continue };
        if !elem.contains(field) {
            continue;
        }
        let pos = match w.after {
            None => 0,
            Some(_) => {
                let v = at_seq(&hist, w.seq).ok_or_else(|| invalid("an element write has no version"))?;
                1 + *v.list(field)?.pos.get(k).ok_or_else(|| invalid("element missing"))?
            }
        };
        elems.push((w, field.as_str(), pos));
    }
    elems.sort_by(|a, b| a.0.seq.cmp(&b.0.seq).then_with(|| a.1.cmp(b.1)).then_with(|| a.2.cmp(&b.2)));
    let mut broken: BTreeSet<String> = BTreeSet::new();
    for (w, field, pos) in elems {
        let Path::Element { key: k, .. } = &w.path else { continue };
        if broken.contains(field) {
            continue;
        }
        let Some(Want::List(list)) = want.get_mut(field) else { continue };
        if w.after.is_none() {
            list.retain(|(x, _)| x != k);
            continue;
        }
        let src = at_seq(&hist, w.seq).ok_or_else(|| invalid("an element write has no version"))?.list(field)?;
        let src = &src.items;
        let at = pos - 1;
        let item = src[at].1.clone();
        if let Some(i) = list.iter().position(|(x, _)| x == k) {
            if w.before.is_some() {
                list[i].1 = item;
            } else {
                broken.insert(field.to_owned());
            }
            continue;
        }
        let slot = if at == 0 { Some(0) } else { list.iter().position(|(y, _)| *y == src[at - 1].0).map(|i| i + 1) };
        match slot {
            Some(i) => list.insert(i, (k.clone(), item)),
            None => {
                broken.insert(field.to_owned());
            }
        }
    }
    for f in &broken {
        want.insert(f.clone(), Want::Current);
        if !conflicts.contains(&Path::Field(f.clone())) {
            conflicts.push(Path::Field(f.clone()));
        }
    }
    // An element field the base holds as an empty list: a record the step
    // brings back keeps it as the base had it (a control row's empty
    // `dims` is part of its format).
    let mut base_empty = BTreeMap::new();
    if let Some(rec) = &b.full {
        for f in rec.fields.iter().filter(|f| elem.contains(&f.name)) {
            if matches!(&f.value, Value::List(items) if items.is_empty()) {
                base_empty.insert(f.name.clone(), f.clone());
            }
        }
    }
    let (outcome, mut unprovable) = build(key, &order, &want, &hist, &base_empty, fresh)?;
    if outcome != Outcome::Keep {
        unprovable.extend(broken.iter().map(|f| Path::Field(f.clone())));
        unprovable.sort();
        unprovable.dedup();
    }
    Ok(Some(Planned {
        plan: RecordPlan {
            key: key.clone(),
            current: current.map(|c| c.hash),
            outcome,
            conflicts,
        },
        s1,
        unprovable,
    }))
}

fn build(
    key: &Key,
    order: &[String],
    want: &BTreeMap<String, Want>,
    hist: &Hist,
    base_empty: &BTreeMap<String, Field>,
    fresh: &mut dyn FnMut() -> Result<Nonce>,
) -> Result<(Outcome, Vec<Path>)> {
    let index = readable_fields(hist);
    let current = current_of(hist);
    let cur_full = current.and_then(|c| c.full.as_ref());
    let mut fields = Vec::new();
    let mut unprovable = Vec::new();
    for name in order {
        match &want[name] {
            Want::Commit(c) => match index.get(&(name.clone(), *c)) {
                Some(f) => fields.push(f.clone()),
                None => {
                    unprovable.push(Path::Field(name.clone()));
                    match (current, cur_full) {
                        (_, Some(cur)) => fields.extend(cur.fields.iter().find(|f| &f.name == name).cloned()),
                        // The record is absent now: the field stays absent.
                        (None, _) => {}
                        // Present now but unreadable: the whole record stays.
                        (Some(_), None) => {
                            unprovable.insert(0, Path::Exists);
                            return Ok((Outcome::Keep, unprovable));
                        }
                    }
                }
            },
            Want::Current => {
                fields.extend(cur_full.and_then(|cur| cur.fields.iter().find(|f| &f.name == name)).cloned());
            }
            Want::List(items) if items.is_empty() => {
                // An empty list and an absent field are the same value: keep
                // the current empty field, otherwise leave the field out.
                let empty = ce_of(&Value::List(Vec::new()))?;
                if let Some(f) = cur_full.and_then(|cur| cur.fields.iter().find(|f| &f.name == name))
                    && ce_of(&f.value)? == empty
                {
                    fields.push(f.clone());
                } else if current.is_none()
                    && let Some(f) = base_empty.get(name)
                {
                    fields.push(f.clone());
                }
            }
            Want::List(items) => {
                let value = list_value(items);
                let ce = ce_of(&value)?;
                let mut reuse = None;
                let newest_first = current.into_iter().chain(hist.iter().rev().filter_map(|(_, v)| v.as_ref()));
                for v in newest_first {
                    if let Some(f) = v.full.as_ref().and_then(|rec| rec.fields.iter().find(|f| &f.name == name))
                        && ce_of(&f.value)? == ce
                    {
                        reuse = Some(f.clone());
                        break;
                    }
                }
                fields.push(match reuse {
                    Some(f) => f,
                    None => Field {
                        name: name.clone(),
                        nonce: fresh()?,
                        value,
                    },
                });
            }
        }
    }
    // a record absent now with no field that can be proven
    // stays absent, listed with `Exists`; no empty record is rebuilt.
    if current.is_none() && fields.is_empty() && !unprovable.is_empty() {
        unprovable.insert(0, Path::Exists);
        return Ok((Outcome::Keep, unprovable));
    }
    let rec = Record {
        table: key.0.clone(),
        id: key.1.clone(),
        fields,
    };
    let commits = commits_of(&rec)?;
    let stored = current.into_iter().chain(hist.iter().rev().filter_map(|(_, v)| v.as_ref()));
    for v in stored {
        if v.commits == commits
            && let Some(full) = &v.full
        {
            return Ok((Outcome::Write(full.clone()), unprovable));
        }
    }
    rec.hash()?;
    Ok((Outcome::Write(rec), unprovable))
}

/// Owners of restored writes for the planner, from the attribution index.
fn owners_planned(
    r: &dyn BackendRead,
    set: &RevertSet,
    key: &Key,
    rp: &RecordPlan,
    hidden: &BTreeSet<Hash>,
    by: &Hash,
    out: &mut Plan,
) -> Result<()> {
    let (t, id) = (key.0.as_str(), key.1.as_str());
    if !rp.changed()? {
        return Ok(());
    }
    let hist = load_history(r, t, id, hidden)?;
    let elem = element_fields(&hist);
    let current = current_of(&hist);
    let result: Option<(BTreeMap<String, Hash>, Option<&Record>)> = match &rp.outcome {
        Outcome::Absent => None,
        Outcome::Write(rec) => Some((commits_of(rec)?, Some(rec))),
        Outcome::Keep => return Ok(()),
    };
    let written = path_diff(side(current), result.as_ref().map(|(c, f)| (c, *f)), &elem)?;
    let ws = history::record_writes_of(r, t, id)?;
    let mut by_path: BTreeMap<&Path, Vec<&FieldWrite>> = BTreeMap::new();
    for w in &ws {
        by_path.entry(&w.path).or_default().push(w);
    }
    let after = result.as_ref().map(|(c, f)| Loaded::new(Hash::ZERO, c.clone(), Vec::new(), f.cloned()));
    let mut owners: BTreeMap<String, BTreeSet<Hash>> = BTreeMap::new();
    for (p, _, _) in &written {
        let writes = by_path.get(p).map_or(&[][..], Vec::as_slice);
        let reverting = writes.iter().filter(|w| set.reverts.contains(&w.session)).max_by_key(|w| w.seq);
        let owner = match reverting {
            Some(w) if restored_planned(&hist, p, w, result.as_ref().map(|(c, f)| (c, *f)), after.as_ref())? => {
                writes.iter().filter(|x| x.seq < w.seq).max_by_key(|x| x.seq).map_or(*by, |x| x.session)
            }
            _ => *by,
        };
        owners.entry(p.field().to_owned()).or_default().insert(owner);
    }
    attribution_entries(key, &owners, by, &mut out.attribution, &mut out.collapsed);
    Ok(())
}

/// Whether the result holds the value `w` found before it.
fn restored_planned(
    hist: &Hist,
    p: &Path,
    w: &FieldWrite,
    result: Option<(&BTreeMap<String, Hash>, Option<&Record>)>,
    after: Option<&Loaded>,
) -> Result<bool> {
    Ok(match p {
        Path::Exists => w.before.is_some() == result.is_some(),
        Path::Field(f) => w.before == result.and_then(|(c, _)| c.get(f).copied()),
        Path::Element { field, key } => {
            let prev = hist.iter().rev().find(|(s, _)| *s < w.seq).and_then(|(_, v)| v.as_ref());
            let before = match prev {
                Some(v) => v.list(field)?.ce.get(key).cloned(),
                None => None,
            };
            before == ident(after, p)?
        }
    })
}

/// Canonical attribution entries from per-group owners (`""` is the record).
fn attribution_entries(
    key: &Key,
    owners: &BTreeMap<String, BTreeSet<Hash>>,
    by: &Hash,
    entries: &mut Vec<AttribEntry>,
    collapsed: &mut Vec<(Key, String)>,
) {
    let one = |field: &str| -> Hash {
        match owners.get(field) {
            Some(s) if s.len() == 1 => *s.iter().next().unwrap_or(by),
            _ => *by,
        }
    };
    let record = if owners.contains_key("") { one("") } else { *by };
    if record != *by {
        entries.push(AttribEntry {
            table: key.0.clone(),
            id: key.1.clone(),
            field: String::new(),
            session: record,
        });
    }
    for (field, set) in owners {
        if field.is_empty() {
            continue;
        }
        if set.len() > 1 {
            collapsed.push((key.clone(), field.clone()));
        }
        let o = one(field);
        if o != record {
            entries.push(AttribEntry {
                table: key.0.clone(),
                id: key.1.clone(),
                field: field.clone(),
                session: o,
            });
        }
    }
}

// ---------------------------------------------------------------- the check

/// Why a step is not a proven revert. None of these is a report reason
/// code; they are the result list of the check.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotProven {
    /// A new `_reverts` row of the step cannot be read (T1b).
    RevertsRowUnreadable,
    /// The nominal session is not of kind `revert`.
    NotRevert,
    /// The new `_reverts` rows are not one per session of the set with
    /// `by_session` the nominal session (or a batch that is not the last
    /// writes any).
    Markers,
    /// A record outside the derivation changed.
    OutOfScope(Key),
    /// A path differs from the derivation.
    Mismatch(Key, Path),
    /// A candidate version cannot be read.
    Unreadable(Key),
    /// A restored or other write has another owner than derived.
    Attribution(Key, String),
    /// Records outside the closing batch still differ.
    Remaining(usize),
    /// A replayed step has no hint (J1 `op.args`).
    HintMissing,
    /// The hint does not fit the step.
    HintMismatch,
    /// Several hints that hold derive different operations (fail
    /// closed).
    HintConflict,
}

impl NotProven {
    /// A stable code for the result list.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            NotProven::RevertsRowUnreadable => "reverts-row-unreadable",
            NotProven::NotRevert => "not-revert-kind",
            NotProven::Markers => "markers-mismatch",
            NotProven::OutOfScope(_) => "out-of-scope",
            NotProven::Mismatch(..) => "path-mismatch",
            NotProven::Unreadable(_) => "candidate-unreadable",
            NotProven::Attribution(..) => "attribution-mismatch",
            NotProven::Remaining(_) => "records-remaining",
            NotProven::HintMissing => "hint-missing",
            NotProven::HintMismatch => "hint-mismatch",
            NotProven::HintConflict => "hint-conflict",
        }
    }
}

/// The result of a check: proven exactly when no reason is listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    /// Why the semantics do not hold, ascending; empty when they do.
    pub reasons: Vec<NotProven>,
    /// Paths the derivation leaves as they are, in `(table, id, path)` order.
    pub unprovable: Vec<(Key, Path)>,
}

impl Proof {
    fn refused(reasons: Vec<NotProven>) -> Self {
        let mut p = Proof {
            reasons,
            unprovable: Vec::new(),
        };
        p.reasons.sort();
        p.reasons.dedup();
        p
    }

    /// Whether the revert semantics hold.
    #[must_use]
    pub fn proven(&self) -> bool {
        self.reasons.is_empty()
    }

    /// The gate's exceptions ([`super::hard_reject::Gate::exceptions`]):
    /// `revert_proven` exactly when proven.
    #[must_use]
    pub fn exceptions(&self, grant_covers_a1: bool) -> Exceptions {
        Exceptions {
            grant_covers_a1,
            revert_proven: self.proven(),
        }
    }

    /// The codes of the reasons, in order.
    #[must_use]
    pub fn codes(&self) -> Vec<&'static str> {
        self.reasons.iter().map(NotProven::code).collect()
    }
}

/// What one record must be.
enum Expect {
    /// Unchanged.
    Keep,
    /// Absent.
    Absent,
    /// Present with exactly these fields.
    Present(BTreeMap<String, Need>),
}

enum Need {
    Commit(Hash),
    ListCe(Vec<u8>),
    /// Unprovable: the current value (or absence).
    Current,
}

enum Slot {
    Whole(Hash),
    List(Items),
}

/// (path, seq, session, value before) of one write.
type OwnedWrite = (Path, u64, Hash, Option<Vec<u8>>);

/// Restored-write facts of one record for the attribution check.
#[derive(Default)]
struct Owned {
    /// `(path, seq, session, present before, value before)` of every write.
    writes: Vec<OwnedWrite>,
}

struct Derived {
    expect: Expect,
    unprovable: Vec<Path>,
    owned: Owned,
}

type CommitCache = BTreeMap<u64, (Hash, Option<Attribution>)>;

fn commit_sessions(r: &dyn BackendRead, seq: u64, cache: &mut CommitCache) -> Result<(Hash, Option<Attribution>)> {
    if let Some(c) = cache.get(&seq) {
        return Ok(c.clone());
    }
    let e = history::commit_at(r, seq)?.ok_or_else(|| invalid("a history entry names no indexed commit"))?;
    let c = commit::read_commit(r, &e.commit)?;
    let a = c.attribution.as_ref().map(|h| commit::read_attribution(r, h)).transpose()?;
    cache.insert(seq, (c.session, a.clone()));
    Ok((c.session, a))
}

fn whole(v: &Loaded, elem: &BTreeSet<String>) -> Result<(Vec<String>, BTreeMap<String, Slot>)> {
    let mut slots = BTreeMap::new();
    for name in &v.order {
        if !elem.contains(name) {
            slots.insert(name.clone(), Slot::Whole(v.commits[name]));
        }
    }
    // Every element field has a list; absent is the empty list.
    for name in elem {
        slots.insert(name.clone(), Slot::List(items_in(v, name)?));
    }
    Ok((v.order.clone(), slots))
}

/// Value identity of a path in a version: the field commitment, the
/// element's CE, or presence.
fn ident(v: Option<&Loaded>, p: &Path) -> Result<Option<Vec<u8>>> {
    let Some(v) = v else { return Ok(None) };
    Ok(match p {
        Path::Exists => Some(Vec::new()),
        Path::Field(f) => v.commits.get(f).map(|c| c.0.to_vec()),
        Path::Element { field, key } => match v.full.as_ref().and_then(|r| r.field(field)) {
            Some(_) => v.list(field).ok().and_then(|l| l.ce.get(key).cloned()),
            None => None,
        },
    })
}

/// The skip-set replay of one record (the checker).
fn derive_record(
    r: &dyn BackendRead,
    key: &Key,
    set: &RevertSet,
    hidden: &BTreeSet<Hash>,
    cache: &mut CommitCache,
) -> Result<Option<Derived>> {
    let (t, id) = (key.0.as_str(), key.1.as_str());
    let hist = load_history(r, t, id, hidden)?;
    let elem = element_fields(&hist);
    let mut world: Option<(Vec<String>, BTreeMap<String, Slot>)> = None;
    let mut prev: Option<&Loaded> = None;
    let mut any_mine = false;
    let mut owned = Owned::default();
    // Element fields whose anchor could not be rebuilt since the world was
    // last taken whole.
    let mut broken: BTreeSet<String> = BTreeSet::new();
    for (seq, ver) in &hist {
        let ver = ver.as_ref();
        let (default, attrib) = commit_sessions(r, *seq, cache)?;
        let session = |field: &str| attrib.as_ref().map_or(default, |a| a.session_of(&default, t, id, field));
        let mut writes = path_diff(side(prev), side(ver), &elem)?;
        // Existence, fields, then elements: removals first, then by
        // position in the version written.
        let rank = |p: &Path, after: bool| -> usize {
            match (p, ver) {
                (Path::Element { field, key }, Some(v)) if after => {
                    v.list(field).ok().and_then(|l| l.pos.get(key).copied()).map_or(0, |i| i + 1)
                }
                _ => 0,
            }
        };
        writes.sort_by_cached_key(|(p, _, after)| {
            let cat = match p {
                Path::Exists => 0u8,
                Path::Field(_) => 1,
                Path::Element { .. } => 2,
            };
            (cat, p.field().to_owned(), rank(p, *after))
        });
        // Taken whole in this commit: the version already holds its writes.
        let mut fresh = false;
        for (p, before, after) in writes {
            let s = session(p.field());
            owned.writes.push((p.clone(), *seq, s, ident(prev, &p)?));
            // An element field's own entry carries no content.
            if matches!(&p, Path::Field(f) if elem.contains(f)) {
                continue;
            }
            if set.mine(&s, t) {
                any_mine = true;
                continue;
            }
            if fresh {
                continue;
            }
            match (&p, world.as_mut()) {
                (Path::Exists, _) => {
                    world = if after { ver.map(|v| whole(v, &elem)).transpose()? } else { None };
                    broken.clear();
                    fresh = after;
                }
                (_, None) => {
                    if let Some(v) = ver {
                        world = Some(whole(v, &elem)?);
                        broken.clear();
                        fresh = true;
                    }
                }
                (Path::Field(f), Some(_)) if elem.contains(f) => {}
                (Path::Field(f), Some((order, slots))) => {
                    if !after {
                        slots.remove(f);
                        order.retain(|n| n != f);
                    } else {
                        let c = ver.and_then(|v| v.commits.get(f)).ok_or_else(|| invalid("a field write has no value"))?;
                        if slots.insert(f.clone(), Slot::Whole(*c)).is_none() {
                            order.push(f.clone());
                        }
                    }
                }
                (Path::Element { field, key: k }, Some((_, slots))) => {
                    if broken.contains(field) {
                        continue;
                    }
                    let Some(Slot::List(list)) = slots.get_mut(field) else { continue };
                    if !after {
                        list.retain(|(x, _)| x != k);
                        continue;
                    }
                    let src = ver.ok_or_else(|| invalid("an element write has no version"))?.list(field)?;
                    let pos = *src.pos.get(k).ok_or_else(|| invalid("element missing"))?;
                    let src = &src.items;
                    let item = src[pos].1.clone();
                    match list.iter().position(|(x, _)| x == k) {
                        Some(i) if before => list[i].1 = item,
                        Some(_) => {
                            broken.insert(field.clone());
                        }
                        None => {
                            let at = match pos {
                                0 => Some(0),
                                _ => list.iter().position(|(y, _)| *y == src[pos - 1].0).map(|i| i + 1),
                            };
                            match at {
                                Some(i) => list.insert(i, (k.clone(), item)),
                                None => {
                                    broken.insert(field.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        prev = ver;
    }
    if !any_mine {
        return Ok(None);
    }
    let Some((_, slots)) = world else {
        return Ok(Some(Derived {
            expect: Expect::Absent,
            unprovable: Vec::new(),
            owned,
        }));
    };
    let mut readable: BTreeSet<(String, Hash)> = BTreeSet::new();
    for v in hist.iter().filter_map(|(_, v)| v.as_ref()).filter(|v| v.full.is_some()) {
        readable.extend(v.commits.iter().map(|(n, c)| (n.clone(), *c)));
    }
    let mut need = BTreeMap::new();
    let mut unprovable = Vec::new();
    let mut unreadable_value = false;
    for (name, slot) in slots {
        let n = match slot {
            Slot::Whole(c) if readable.contains(&(name.clone(), c)) => Need::Commit(c),
            Slot::Whole(_) => {
                unreadable_value = true;
                unprovable.push(Path::Field(name.clone()));
                Need::Current
            }
            Slot::List(_) if broken.contains(&name) => {
                unprovable.push(Path::Field(name.clone()));
                Need::Current
            }
            Slot::List(items) => Need::ListCe(ce_of(&list_value(&items))?),
        };
        need.insert(name, n);
    }
    unprovable.sort();
    // a record absent now with no field that can be proven
    // (a value only in an unreadable version, as the planner counts it)
    // stays absent, listed with `Exists`.
    let empty = ce_of(&Value::List(Vec::new()))?;
    let nothing_proven = need.values().all(|n| match n {
        Need::Commit(_) => false,
        Need::Current => true,
        Need::ListCe(ce) => *ce == empty,
    });
    if unreadable_value && nothing_proven && current_of(&hist).is_none() {
        unprovable.insert(0, Path::Exists);
        return Ok(Some(Derived {
            expect: Expect::Keep,
            unprovable,
            owned,
        }));
    }
    // An absent record keeps its fields absent; only a present record that
    // cannot be read is left whole.
    let current_readable = current_of(&hist).is_none_or(|c| c.full.is_some());
    if !unprovable.is_empty() && !current_readable {
        unprovable.insert(0, Path::Exists);
        return Ok(Some(Derived {
            expect: Expect::Keep,
            unprovable,
            owned,
        }));
    }
    Ok(Some(Derived {
        expect: Expect::Present(need),
        unprovable,
        owned,
    }))
}

struct Derivation {
    records: BTreeMap<Key, (Derived, Option<Loaded>, BTreeSet<String>)>,
    outside: BTreeSet<Key>,
    remaining: usize,
}

fn derive(r: &dyn BackendRead, set: &RevertSet, scope: &Scope, hidden: &BTreeSet<Hash>) -> Result<Derivation> {
    let mut keys = BTreeSet::new();
    for s in &set.sessions {
        keys.extend(history::session_changes(r, s)?.into_iter().map(|c| (c.table, c.id)));
    }
    let mut cache = CommitCache::new();
    let mut out = Derivation {
        records: BTreeMap::new(),
        outside: BTreeSet::new(),
        remaining: 0,
    };
    for key in keys {
        let Some(d) = derive_record(r, &key, set, hidden, &mut cache)? else { continue };
        let hist = load_history(r, &key.0, &key.1, hidden)?;
        let elem = element_fields(&hist);
        let current = hist.into_iter().next_back().and_then(|(_, v)| v);
        if scope.covers(&key) {
            out.records.insert(key, (d, current, elem));
        } else {
            let mut diffs = Vec::new();
            compare(&key, &d.expect, None, current.as_ref(), &mut diffs)?;
            if !diffs.is_empty() || matches!(d.expect, Expect::Keep) || !d.unprovable.is_empty() {
                out.remaining += 1;
            }
            out.outside.insert(key);
        }
    }
    Ok(out)
}

/// Compares the candidate version of one record (`row`, or the current
/// version when the step leaves it) with its expectation.
fn compare(key: &Key, exp: &Expect, row: Option<&Row>, current: Option<&Loaded>, out: &mut Vec<NotProven>) -> Result<()> {
    let mismatch = |p: Path| NotProven::Mismatch(key.clone(), p);
    match exp {
        Expect::Keep => {
            if row.is_some() {
                out.push(mismatch(Path::Exists));
            }
        }
        Expect::Absent => {
            let present = match row {
                Some(row) => row.after.is_some(),
                None => current.is_some(),
            };
            if present {
                out.push(mismatch(Path::Exists));
            }
        }
        Expect::Present(need) => {
            let (commits, full): (BTreeMap<String, Hash>, Option<&Record>) = match row {
                None => match current {
                    Some(c) => (c.commits.clone(), c.full.as_ref()),
                    None => {
                        out.push(mismatch(Path::Exists));
                        return Ok(());
                    }
                },
                Some(row) => match &row.after {
                    None => {
                        out.push(mismatch(Path::Exists));
                        return Ok(());
                    }
                    Some(Version::Full(rec)) => (commits_of(rec)?, Some(rec)),
                    Some(Version::Masked(_) | Version::Held(_)) => {
                        out.push(NotProven::Unreadable(key.clone()));
                        return Ok(());
                    }
                },
            };
            let names: BTreeSet<&String> = need.keys().chain(commits.keys()).collect();
            for name in names {
                let ok = match need.get(name) {
                    None => !commits.contains_key(name),
                    Some(Need::Commit(c)) => commits.get(name) == Some(c),
                    Some(Need::Current) => commits.get(name) == current.and_then(|c| c.commits.get(name)),
                    // An absent element field is the empty list.
                    Some(Need::ListCe(ce)) => match (commits.contains_key(name), full) {
                        (false, _) => ce_of(&Value::List(Vec::new()))? == *ce,
                        (true, Some(rec)) => rec.field(name).map(ce_of).transpose()?.as_ref() == Some(ce),
                        (true, None) => false,
                    },
                };
                if !ok {
                    out.push(mismatch(Path::Field(name.clone())));
                }
            }
        }
    }
    Ok(())
}

/// Checks the attribution of one record's candidate writes.
#[allow(clippy::too_many_arguments)]
fn check_owners(
    key: &Key,
    d: &Derived,
    current: Option<&Loaded>,
    elem: &BTreeSet<String>,
    row: &Row,
    set: &RevertSet,
    nominal: &Hash,
    attribution: &Attribution,
    out: &mut Vec<NotProven>,
) -> Result<BTreeSet<String>> {
    let after: Option<(BTreeMap<String, Hash>, Option<&Record>)> = match &row.after {
        None => None,
        Some(Version::Full(rec)) => Some((commits_of(rec)?, Some(rec))),
        Some(_) => return Ok(BTreeSet::new()),
    };
    let after_loaded = after.as_ref().map(|(c, f)| Loaded::new(Hash::ZERO, c.clone(), Vec::new(), f.cloned()));
    // The writes of each path, once (no scan of every write per path).
    let mut by_path: BTreeMap<&Path, Vec<&OwnedWrite>> = BTreeMap::new();
    for w in &d.owned.writes {
        by_path.entry(&w.0).or_default().push(w);
    }
    let mut owners: BTreeMap<String, BTreeSet<Hash>> = BTreeMap::new();
    for (p, _, _) in path_diff(side(current), side(after_loaded.as_ref()), elem)? {
        let mut owner = *nominal;
        let writes = by_path.get(&p).map_or(&[][..], Vec::as_slice);
        let last_revert = writes.iter().filter(|(_, _, s, _)| set.reverts.contains(s)).max_by_key(|(_, seq, _, _)| *seq);
        if let Some((_, seq, _, before)) = last_revert
            && ident(after_loaded.as_ref(), &p)? == *before
            && let Some((_, _, s, _)) = writes.iter().filter(|(_, x, _, _)| x < seq).max_by_key(|(_, x, _, _)| *x)
        {
            owner = *s;
        }
        owners.entry(p.field().to_owned()).or_default().insert(owner);
    }
    for (field, set_of) in &owners {
        let want = if set_of.len() == 1 { *set_of.iter().next().unwrap_or(nominal) } else { *nominal };
        if attribution.session_of(nominal, &key.0, &key.1, field) != want {
            out.push(NotProven::Attribution(key.clone(), field.clone()));
        }
    }
    Ok(owners.into_keys().collect())
}

/// Checks a candidate step against the independent derivation: `m` is the step's materialized change list (T1b), `attribution`
/// the entries of its attribution object. `r` is the view before the step
/// (inside the writer lock for a local write).
///
/// # Errors
///
/// [`Error::Invalid`] for a bad attribution list; errors of the history
/// tables and objects.
pub fn check(
    r: &dyn BackendRead,
    set: &RevertSet,
    scope: &Scope,
    hidden: &BTreeSet<Hash>,
    m: &Materialized,
    attribution: &[AttribEntry],
) -> Result<Proof> {
    let mut reasons = Vec::new();
    if !m.revert_semantics {
        reasons.push(NotProven::RevertsRowUnreadable);
    }
    if m.nominal.kind != OpKind::Revert {
        reasons.push(NotProven::NotRevert);
    }
    let attribution = if attribution.is_empty() { Attribution::default() } else { Attribution::new(attribution.to_vec())? };
    let d = derive(r, set, scope, hidden)?;
    let rows: BTreeMap<Key, &Row> = m.rows.iter().map(|row| ((row.table.clone(), row.id.clone()), row)).collect();
    let want_markers: BTreeSet<Hash> =
        if scope.last() { set.sessions.iter().copied().collect() } else { BTreeSet::new() };
    let mut markers = BTreeSet::new();
    let mut markers_ok = true;
    for (k, row) in &rows {
        if d.records.contains_key(k) {
            continue;
        }
        if d.outside.contains(k) {
            reasons.push(NotProven::OutOfScope(k.clone()));
            continue;
        }
        // Only the nominal session's own new header.
        if k.0 == SESSIONS_TABLE && row.before.is_none() && k.1 == m.nominal.session.to_hex() {
            continue;
        }
        if k.0 == REVERTS_TABLE && row.before.is_none() {
            match row.after.as_ref().and_then(Version::readable).map(Revert::from_record) {
                Some(Ok(rv)) if rv.by_session == m.nominal.session && markers.insert(rv.session) => {}
                Some(_) => markers_ok = false,
                None => {}
            }
            continue;
        }
        reasons.push(NotProven::OutOfScope(k.clone()));
    }
    // P of the change digest names exactly the marked sessions.
    let params: BTreeSet<Hash> = m.revert_sessions.iter().copied().collect();
    if !markers_ok || markers != want_markers || params != want_markers {
        reasons.push(NotProven::Markers);
    }
    if scope.last() && d.remaining > 0 {
        reasons.push(NotProven::Remaining(d.remaining));
    }
    if matches!(scope, Scope::Batch { last: true, .. }) {
        let n = d.records.values().filter(|(dr, _, _)| !dr.unprovable.is_empty() || matches!(dr.expect, Expect::Keep)).count();
        if n > 0 {
            reasons.push(NotProven::Remaining(n));
        }
    }
    let mut unprovable = Vec::new();
    // Attribution groups the candidate really writes and may name.
    let mut owned_groups: BTreeSet<(Key, String)> = BTreeSet::new();
    for (k, (dr, current, elem)) in &d.records {
        let row = rows.get(k).copied();
        compare(k, &dr.expect, row, current.as_ref(), &mut reasons)?;
        if let Some(row) = row
            && !set.reverts.is_empty()
            && k.0 != REVERTS_TABLE
        {
            let groups =
                check_owners(k, dr, current.as_ref(), elem, row, set, &m.nominal.session, &attribution, &mut reasons)?;
            owned_groups.extend(groups.into_iter().map(|g| (k.clone(), g)));
        }
        unprovable.extend(dr.unprovable.iter().map(|p| (k.clone(), p.clone())));
    }
    // Every entry must belong to a written group of a derived record.
    for e in &attribution.entries {
        let k = (e.table.clone(), e.id.clone());
        if !owned_groups.contains(&(k.clone(), e.field.clone())) {
            reasons.push(NotProven::Attribution(k, e.field.clone()));
        }
    }
    reasons.sort();
    reasons.dedup();
    Ok(Proof { reasons, unprovable })
}

/// [`check`] for the engine's own entry: the candidate is the planner's, so
/// a failed check is the engine's error: abort with the
/// diagnostic, do not fall back to the normal rules.
///
/// # Errors
///
/// [`Error::Invalid`] naming the reasons when the check fails; as
/// [`check`].
pub fn check_local(
    r: &dyn BackendRead,
    set: &RevertSet,
    scope: &Scope,
    hidden: &BTreeSet<Hash>,
    m: &Materialized,
    attribution: &[AttribEntry],
) -> Result<Proof> {
    let proof = check(r, set, scope, hidden, m, attribution)?;
    if !proof.proven() {
        return Err(invalid(&format!(
            "the plan and the independent check disagree ({})",
            proof.codes().join(", ")
        )));
    }
    Ok(proof)
}

/// [`check_local`] for the local revert entry: besides the whole
/// derivation, the step's only new `_sessions` row is exactly `header`,
/// and every new marker carries `reason`.
///
/// # Errors
///
/// [`Error::Invalid`] naming what disagrees; as [`check`].
#[allow(clippy::too_many_arguments)]
pub fn check_local_step(
    r: &dyn BackendRead,
    set: &RevertSet,
    scope: &Scope,
    hidden: &BTreeSet<Hash>,
    m: &Materialized,
    attribution: &[AttribEntry],
    header: &Record,
    reason: &str,
) -> Result<Proof> {
    let proof = check_local(r, set, scope, hidden, m, attribution)?;
    let headers: Vec<&Row> = m.rows.iter().filter(|row| row.table == SESSIONS_TABLE && row.before.is_none()).collect();
    if headers.len() != 1 || headers[0].id != header.id || headers[0].after.as_ref().and_then(Version::readable) != Some(header) {
        return Err(invalid("the step's header is not the expected revert header"));
    }
    for row in m.rows.iter().filter(|row| row.table == REVERTS_TABLE && row.before.is_none()) {
        let rv = row.after.as_ref().and_then(Version::readable).map(Revert::from_record).transpose()?;
        if rv.is_none_or(|rv| rv.reason != reason) {
            return Err(invalid("a marker does not carry the revert's reason"));
        }
    }
    Ok(proof)
}

// ---------------------------------------------------------------- restore_at, undelete, replay

/// Expected versions of an exact-version step: `Some(version)` (or `None`
/// for absent) per key; a key whose version cannot be read stays as it is.
type Exact = BTreeMap<Key, Option<Option<Hash>>>;

fn readable_version(r: &dyn BackendRead, h: &Hash, hidden: &BTreeSet<Hash>) -> Result<bool> {
    Ok(load(r, h, hidden)?.full.is_some())
}

/// `restore_at(at_ms, keys)`: every key at its version at that time.
fn restore_at_targets(r: &dyn BackendRead, at_ms: i64, keys: &[(String, String)], hidden: &BTreeSet<Hash>) -> Result<Exact> {
    let seq = history::seq_at_time(r, at_ms)?;
    let mut out = Exact::new();
    for (t, id) in keys {
        let v = match seq {
            Some(s) => history::version_at(r, t, id, s)?.and_then(|v| v.version),
            None => None,
        };
        let target = match v {
            Some(h) if !readable_version(r, &h, hidden)? => None,
            other => Some(other),
        };
        out.insert((t.clone(), id.clone()), target);
    }
    Ok(out)
}

/// `undelete` rows: exactly one row of a user table (the only undelete the
/// local entry writes, and the only one [`replay_lowering`] derives a
/// comparison base for), a version of the record's own history, the record
/// absent now, and the version readable (not masked, not held); `None` when
/// the rows do not fit. A version that cannot be read can never be brought
/// back, so such a hint does not apply rather than proving nothing.
fn undelete_targets(r: &dyn BackendRead, rows: &[(String, String, Hash)], hidden: &BTreeSet<Hash>) -> Result<Option<Exact>> {
    if rows.len() != 1 || rows.iter().any(|(t, _, _)| t.starts_with('_')) {
        return Ok(None);
    }
    let mut out = Exact::new();
    for (t, id, v) in rows {
        let hist = history::history(r, t, id)?;
        let absent_now = hist.last().is_some_and(|x| x.version.is_none());
        if !absent_now || !hist.iter().any(|x| x.version == Some(*v)) || out.contains_key(&(t.clone(), id.clone())) {
            return Ok(None);
        }
        if !readable_version(r, v, hidden)? {
            return Ok(None);
        }
        out.insert((t.clone(), id.clone()), Some(Some(*v)));
    }
    Ok(Some(out))
}

/// The proof of a restore-at, the same for the local entry and replay:
/// T0 at least 1, user keys only, ascending and not
/// empty; one new `_sessions` row, the nominal header, declaring exactly
/// the rows the step writes and deletes; no attribution entry; and every
/// key at its T0 version derived again from the history.
fn check_restore(
    r: &dyn BackendRead,
    m: &Materialized,
    at_ms: i64,
    keys: &[(String, String)],
    attribution: &[AttribEntry],
    hidden: &BTreeSet<Hash>,
) -> Result<Proof> {
    if at_ms < 1 || keys.is_empty() || keys.windows(2).any(|w| w[0] >= w[1]) || keys.iter().any(|k| k.0.starts_with('_')) {
        return Ok(Proof::refused(vec![NotProven::HintMismatch]));
    }
    let own = m.nominal.session.to_hex();
    let headers: Vec<&Row> = m.rows.iter().filter(|row| row.table == SESSIONS_TABLE && row.before.is_none()).collect();
    let header = match headers.as_slice() {
        [h] if h.id == own => h.after.as_ref().and_then(Version::readable).and_then(|rec| Session::from_record(rec).ok()),
        _ => None,
    };
    let Some(header) = header else {
        return Ok(Proof::refused(vec![NotProven::Markers]));
    };
    let data = m.rows.iter().filter(|row| row.table != SESSIONS_TABLE);
    let touched: Vec<Key> = data.clone().filter(|row| row.after.is_some()).map(|row| (row.table.clone(), row.id.clone())).collect();
    let deletes: Vec<Key> = data.filter(|row| row.after.is_none()).map(|row| (row.table.clone(), row.id.clone())).collect();
    let declared: Vec<Key> = header.deletes.iter().map(|d| (d.table.clone(), d.id.clone())).collect();
    let mut reasons = Vec::new();
    // The header rules of the local entry: kind revert, no grant, no
    // proposal.
    if check_header(&header).is_err() {
        reasons.push(NotProven::NotRevert);
    }
    if header.touched != touched || declared != deletes {
        reasons.push(NotProven::Mismatch((SESSIONS_TABLE.to_owned(), own), Path::Exists));
    }
    for e in attribution {
        reasons.push(NotProven::Attribution((e.table.clone(), e.id.clone()), e.field.clone()));
    }
    let mut proof = check_exact(r, m, &restore_at_targets(r, at_ms, keys, hidden)?)?;
    proof.reasons.extend(reasons);
    proof.reasons.sort();
    proof.reasons.dedup();
    Ok(proof)
}

fn check_exact(r: &dyn BackendRead, m: &Materialized, targets: &Exact) -> Result<Proof> {
    let mut reasons = Vec::new();
    if !m.revert_semantics {
        reasons.push(NotProven::RevertsRowUnreadable);
    }
    let rows: BTreeMap<Key, &Row> = m.rows.iter().map(|row| ((row.table.clone(), row.id.clone()), row)).collect();
    for (k, row) in &rows {
        if !targets.contains_key(k) && (k.0 != SESSIONS_TABLE || row.before.is_some()) {
            reasons.push(NotProven::OutOfScope(k.clone()));
        }
    }
    let mut unprovable = Vec::new();
    for (k, target) in targets {
        let row = rows.get(k);
        match target {
            None => {
                unprovable.push((k.clone(), Path::Exists));
                if row.is_some() {
                    reasons.push(NotProven::Mismatch(k.clone(), Path::Exists));
                }
            }
            Some(want) => {
                let got = match row {
                    Some(row) => row.after.as_ref().map(Version::hash).transpose()?,
                    None => history::history(r, &k.0, &k.1)?.last().and_then(|v| v.version),
                };
                if got != *want {
                    reasons.push(NotProven::Mismatch(k.clone(), Path::Exists));
                }
            }
        }
    }
    reasons.sort();
    reasons.dedup();
    Ok(Proof { reasons, unprovable })
}

/// Whether a replayed step that calls itself a revert, `restore_at`, or
/// `undelete` may be lowered: only with a hint
/// `op` (from the `_reports` row its confirmation names; J1) whose
/// derivation equals the step's whole change list. No hint, or a hint the
/// step does not fit, gives a refused proof with the reason. `r` is the
/// view before the step.
///
/// # Errors
///
/// As [`check`].
pub fn replay_demotion(
    r: &dyn BackendRead,
    m: &Materialized,
    attribution: &[AttribEntry],
    hint: Option<&Op>,
    hidden: &BTreeSet<Hash>,
) -> Result<Proof> {
    let Some(op) = hint else {
        return Ok(Proof::refused(vec![NotProven::HintMissing]));
    };
    // A new `_reverts` row that cannot be read: never lowered, whatever
    // the hint says (T1b).
    if !m.revert_semantics {
        return Ok(Proof::refused(vec![NotProven::RevertsRowUnreadable]));
    }
    let sorted = |v: &[Hash]| -> Vec<Hash> { v.iter().copied().collect::<BTreeSet<_>>().into_iter().collect() };
    match (op.entry, &op.args) {
        (Entry::RevertSessions, OpArgs::None) => {
            let params = sorted(&op.params);
            if op.kind != OpKind::Revert || params.is_empty() || params != sorted(&m.revert_sessions) || !chain_ok(r, &params)? {
                return Ok(Proof::refused(vec![NotProven::HintMismatch]));
            }
            let set = RevertSet::new(r, params)?;
            check(r, &set, &Scope::Whole, hidden, m, attribution)
        }
        // One batch; P is the markers this step adds, all of the set
        // when it closes and none before.
        (Entry::RevertSessions, OpArgs::RevertBatch { sessions, records, last }) => {
            let set_list = sorted(sessions);
            let want = if *last { set_list.clone() } else { Vec::new() };
            if op.kind != OpKind::Revert
                || set_list.is_empty()
                || records.is_empty()
                || sorted(&op.params) != want
                || sorted(&m.revert_sessions) != want
                || !chain_ok(r, &set_list)?
            {
                return Ok(Proof::refused(vec![NotProven::HintMismatch]));
            }
            let set = RevertSet::new(r, set_list)?;
            let scope = Scope::Batch { records: records.iter().cloned().collect(), last: *last };
            check(r, &set, &scope, hidden, m, attribution)
        }
        (Entry::RestoreAt, OpArgs::RestoreAt { at_ms, keys }) => check_restore(r, m, *at_ms, keys, attribution, hidden),
        (Entry::Undelete, OpArgs::Undelete(rows)) => match undelete_targets(r, rows, hidden)? {
            Some(t) => check_exact(r, m, &t),
            None => Ok(Proof::refused(vec![NotProven::HintMismatch])),
        },
        _ => Ok(Proof::refused(vec![NotProven::HintMismatch])),
    }
}

/// Whether every session wrote something on the pinned chain.
fn chain_ok(r: &dyn BackendRead, sessions: &[Hash]) -> Result<bool> {
    for s in sessions {
        if history::session_changes(r, s)?.is_empty() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What a replayed step proven against its hint brings to its judgement:
/// the comparison base and the reasons the local entry adds, so a
/// replay judges it as the local preview did.
pub(crate) struct ReplayProven {
    /// The data root of the comparison base; `None` before the first commit.
    pub baseline: Option<Hash>,
    /// `revert-attribution-collapsed`, `restore-own`, `restore-others`.
    pub hits: Vec<super::report::Hit>,
}

/// [`replay_demotion`] of one hint, and when it holds what the judgement
/// takes from it. `r` is the view before the step.
///
/// # Errors
///
/// As [`check`].
pub(crate) fn replay_lowering(
    r: &dyn BackendRead,
    m: &Materialized,
    attribution: &[AttribEntry],
    op: &Op,
    hidden: &BTreeSet<Hash>,
) -> Result<(Proof, Option<ReplayProven>)> {
    let proof = replay_demotion(r, m, attribution, Some(op), hidden)?;
    if !proof.proven() {
        return Ok((proof, None));
    }
    let proven = match (op.entry, &op.args) {
        (Entry::RevertSessions, args) => {
            let (sessions, scope) = match args {
                OpArgs::RevertBatch { sessions, records, last } => {
                    (sessions.clone(), Scope::Batch { records: records.iter().cloned().collect(), last: *last })
                }
                _ => (op.params.clone(), Scope::Whole),
            };
            let set = RevertSet::new(r, sessions)?;
            let p = plan(r, &set, &scope, hidden, &Hash::ZERO, &mut || Ok([0; 16]))?;
            Some(ReplayProven { baseline: root_at(r, Some(p.baseline_seq))?, hits: collapsed_hits(&p.collapsed)? })
        }
        (Entry::RestoreAt, OpArgs::RestoreAt { at_ms, keys }) => {
            let rolled = restore_rolled(r, *at_ms, keys, hidden)?;
            Some(ReplayProven {
                baseline: root_at(r, history::seq_at_time(r, *at_ms)?)?,
                hits: restore_hits(&rolled, &m.nominal.session)?,
            })
        }
        // The selection the local entry makes. A hint it refuses (a system
        // table, a held or masked version, a record present) does not hold:
        // the step is judged as an ordinary write and the replay goes on. A
        // store that cannot be read or disagrees with its indexes is an
        // error, never a hint that does not hold.
        (Entry::Undelete, OpArgs::Undelete(rows)) => match rows.as_slice() {
            [(t, id, v)] => match crate::trash::select_undelete_checked(r, t, id, Some(*v))? {
                crate::trash::UndeleteChoice::Selected(sel) => Some(ReplayProven { baseline: Some(sel.baseline), hits: Vec::new() }),
                crate::trash::UndeleteChoice::Refused(_) => None,
            },
            _ => None,
        },
        _ => None,
    };
    // A hint proven without a comparison base is not a lowering: never a
    // proof with no reason and no base.
    if proven.is_none() {
        return Ok((Proof::refused(vec![NotProven::HintMismatch]), None));
    }
    Ok((proof, proven))
}

fn collapsed_hits(collapsed: &[(Key, String)]) -> Result<Vec<super::report::Hit>> {
    collapsed
        .iter()
        .map(|((t, id), field)| {
            let unit = Value::List(vec![Value::Str(t.clone()), Value::Str(id.clone()), Value::Str(field.clone())]);
            reason_hit("revert-attribution-collapsed", Some(t), Some(field), super::Severity::Low, unit)
        })
        .collect()
}

/// The sessions whose writes after T0 a restore-at takes back: every
/// session of the history after T0 of each key whose T0 version is
/// readable and differs from the head.
fn restore_rolled(r: &dyn BackendRead, at_ms: i64, keys: &[Key], held: &BTreeSet<Hash>) -> Result<BTreeSet<Hash>> {
    let seq0 = history::seq_at_time(r, at_ms)?;
    let head = super::gate::head_db(r)?;
    let mut rolled = BTreeSet::new();
    for (k, target) in restore_at_targets(r, at_ms, keys, held)? {
        let Some(want) = target else { continue };
        if want == crate::trash::tree_version(r, &head, &k.0, &k.1)? {
            continue;
        }
        let after = |seq: u64| seq0.is_none_or(|s| seq > s);
        // Every session a write after T0 belongs to: the record's and each
        // path's (attributed field writes included).
        for v in history::history(r, &k.0, &k.1)? {
            if after(v.seq) {
                rolled.insert(v.session);
            }
        }
        for w in history::record_writes_of(r, &k.0, &k.1)? {
            if after(w.seq) {
                rolled.insert(w.session);
            }
        }
    }
    Ok(rolled)
}

/// `restore-others` (high) when a rolled-back write belongs to any session
/// but the running one, by session id (no actor name a header template
/// carries decides it); `restore-own` (low) otherwise; nothing
/// when none.
fn restore_hits(rolled: &BTreeSet<Hash>, runner: &Hash) -> Result<Vec<super::report::Hit>> {
    if rolled.is_empty() {
        return Ok(Vec::new());
    }
    let others = rolled.iter().any(|s| s != runner);
    let (code, raw) = if others { ("restore-others", super::Severity::High) } else { ("restore-own", super::Severity::Low) };
    Ok(vec![reason_hit(code, None, None, raw, Value::Str(code.to_owned()))?])
}

// ---------------------------------------------------------------- the local entry

/// Which sessions a local revert reverts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevertTarget {
    /// These sessions, one set: each must have changed something on the
    /// pinned first-parent chain.
    Sessions(Vec<Hash>),
    /// The sessions a filter picks on the pinned first-parent chain.
    Filter(RevertFilter),
    /// The revert of a revert: this session must be a revert session with a
    /// `_reverts` marker in force.
    Unrevert(Hash),
    /// Every record of the scope back to its version at engine time `at_ms`
    /// (T0) or to its absence then (explicit tables and record keys; a
    /// table stands for every key present at T0 or at the head).
    RestoreAt {
        /// T0.
        at_ms: i64,
        /// Whole tables.
        tables: Vec<String>,
        /// Single records.
        keys: Vec<Key>,
    },
}

/// A selection of sessions on the pinned first-parent chain: every set
/// criterion must hold, and the engine time of the session's first commit
/// is in `[from_ms, until_ms)`. A session whose header (or, for `family`,
/// an ancestor's header) cannot be read is not selected and is listed in
/// [`RevertDetails::unreadable`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevertFilter {
    /// The header's actor.
    pub actor: Option<String>,
    /// This session or one that delegated from it, through `parent`.
    pub family: Option<Hash>,
    /// The header's `instruction_ref` (the work order).
    pub instruction_ref: Option<String>,
    /// Start of the time range, inclusive.
    pub from_ms: i64,
    /// End of the time range, exclusive.
    pub until_ms: i64,
}

/// What a caller asks a local revert for. The header is a template: kind
/// `revert`, no grant or proposal, empty `touched` and `deletes`; the engine
/// fills both from its plan, every deletion with `reason`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertRequest {
    /// The sessions.
    pub target: RevertTarget,
    /// The whole set, or one batch of complete records (not for
    /// [`RevertTarget::RestoreAt`]). Each batch is its own step with its
    /// own base, report, admission, and confirmations; only the closing
    /// batch writes the markers.
    pub scope: Scope,
    /// The reason code of the markers and the deletions.
    pub reason: String,
    /// The header template of the session running the revert.
    pub header: Session,
}

/// One expanded operation of a local revert: the version it replaces (by
/// hash; `None` when absent) and the full version it writes (`None`: a
/// deletion). Kept for reproduction; the apply compares it with the
/// engine's own plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertOperation {
    /// `(table, id)`.
    pub key: Key,
    /// The current version.
    pub before: Option<Hash>,
    /// The version written.
    pub after: Option<Record>,
}

/// The fixed material of a previewed local revert: the apply plans
/// again with these and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertMaterial {
    /// The header the engine filled, with its nonces.
    pub header: Record,
    /// Its session id.
    pub session_id: Hash,
    /// The reason code.
    pub reason: String,
    /// The expanded set, ascending: a filter is not run again.
    pub sessions: Vec<Hash>,
    /// Whether the target was [`RevertTarget::Unrevert`] (proven again).
    pub unrevert: bool,
    /// The filter that selected the set: run again on the same head, it
    /// must select exactly `sessions` and judge every candidate.
    pub filter: Option<RevertFilter>,
    /// The whole set or this batch.
    pub scope: Scope,
    /// A restore-at: T0 and the expanded keys (`sessions` is then empty).
    pub restore: Option<(i64, Vec<Key>)>,
    /// Nonces of values no stored version holds (merged lists, then the
    /// markers), in the order the planner draws them.
    pub nonces: Vec<Nonce>,
    /// The expanded operations, in `(table, id)` order then the markers.
    pub operations: Vec<RevertOperation>,
    /// The head the plan read.
    pub source_base: Hash,
}

/// What a revert preview shows besides the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertDetails {
    /// The set, ascending.
    pub sessions: Vec<Hash>,
    /// The comparison base: the commit before the set's first write.
    pub baseline_seq: u64,
    /// Paths a write not by the set followed.
    pub conflicts: Vec<(Key, Path)>,
    /// Paths left as they are (location only).
    pub unprovable: Vec<(Key, Path)>,
    /// List fields whose elements had different owners.
    pub collapsed: Vec<(Key, String)>,
    /// Append-only rows the set wrote; they stay.
    pub append_only: Vec<Key>,
    /// Records already at their derived state, and all records the set wrote.
    pub progress: (usize, usize),
    /// [`RevertDetails::progress`] once this step lands.
    pub progress_after: (usize, usize),
    /// Sessions a filter could not judge: their header cannot be read.
    pub unreadable: Vec<Hash>,
    /// A restore-at: the sessions whose later writes it takes back.
    pub rolled_back: Vec<Hash>,
}

/// A previewed local revert ([`super::gate::preview_revert`]).
#[derive(Clone, Debug)]
pub struct RevertPreview {
    /// The formal preview: base, report, admission, confirmations.
    pub gate: super::gate::LocalPreview,
    /// The material the apply takes.
    pub material: RevertMaterial,
    /// The plan's details.
    pub details: RevertDetails,
}

/// What a revert preview found ([`super::gate::preview_revert_outcome`]).
#[derive(Clone, Debug)]
pub enum RevertOutcome {
    /// The target selects nothing, or nothing differs: nothing to do.
    Nothing,
    /// A step to sign and land.
    Preview(Box<RevertPreview>),
    /// Nothing can be written, yet records the target names cannot be
    /// brought back (their values are only in versions that cannot be
    /// read): read-only, no material; `unprovable` lists them by location.
    Unverified(RevertDetails),
}

/// The sessions a target names.
pub(crate) struct Selection {
    pub sessions: Vec<Hash>,
    pub unreadable: Vec<Hash>,
    /// A restore-at: T0 and its expanded keys.
    pub restore: Option<(i64, Vec<Key>)>,
}

impl Selection {
    /// Whether there is nothing to do.
    pub(crate) fn is_empty(&self) -> bool {
        match &self.restore {
            Some((_, keys)) => keys.is_empty(),
            None => self.sessions.is_empty(),
        }
    }
}

/// The header of session `id` as it stands at the head: `None` when it is
/// absent, masked, held, or does not parse.
fn header_of(r: &dyn BackendRead, held: &BTreeSet<Hash>, id: &Hash) -> Result<Option<Session>> {
    let Some(v) = history::history(r, SESSIONS_TABLE, &id.to_hex())?.last().and_then(|v| v.version) else {
        return Ok(None);
    };
    if held.contains(&v) {
        return Ok(None);
    }
    Ok(readable_record(r, &v)?.and_then(|rec| Session::from_record(&rec).ok()))
}

/// Every session a write on the pinned first-parent chain belongs to: the
/// commit's own (nominal) session and every session its attribution
/// object names, with the engine time of its first commit.
fn chain_sessions(r: &dyn BackendRead) -> Result<BTreeMap<Hash, i64>> {
    let mut out = BTreeMap::new();
    let Some(tip) = history::tip(r)? else { return Ok(out) };
    for seq in 1..=tip.seq {
        let e = history::commit_at(r, seq)?.ok_or_else(|| invalid("the first-parent chain has a gap"))?;
        let c = commit::read_commit(r, &e.commit)?;
        out.entry(c.session).or_insert(e.time_ms);
        if let Some(a) = &c.attribution {
            for entry in commit::read_attribution(r, a)?.entries {
                out.entry(entry.session).or_insert(e.time_ms);
            }
        }
    }
    Ok(out)
}

/// The `_reverts` rows in force at the trusted gate root `gate`
/// (effective, never a raw row of an unreleased step) whose first stamp
/// counts (the same validity J1 reads). A row that cannot be
/// read fails closed.
fn markers_in_force(r: &dyn BackendRead, held: &BTreeSet<Hash>, gate: &Hash) -> Result<Vec<Revert>> {
    let rows = super::gate::rows_in_force(r, gate, REVERTS_TABLE, held)?;
    let mut out = Vec::new();
    for v in rows.values() {
        let rec = v.readable().ok_or_else(|| invalid("a _reverts row in force cannot be read"))?;
        let rv = Revert::from_record(rec)?;
        let stamp = crate::j1_step::stored_stamp(r, gate, crate::j1_state::ObjectCode::Revert, &rv.id()?)?;
        if stamp.is_some_and(|s| s.counts()) {
            out.push(rv);
        }
    }
    Ok(out)
}

enum Family {
    Yes,
    No,
    Unknown,
}

fn in_family(
    r: &dyn BackendRead,
    held: &BTreeSet<Hash>,
    s: &Hash,
    h: &Session,
    root: &Hash,
    cache: &mut BTreeMap<Hash, Option<Session>>,
) -> Result<Family> {
    let (mut cur, mut parent) = (*s, h.parent);
    let mut seen = BTreeSet::from([cur]);
    loop {
        if cur == *root {
            return Ok(Family::Yes);
        }
        let Some(p) = parent else { return Ok(Family::No) };
        if !seen.insert(p) {
            return Ok(Family::No);
        }
        cur = p;
        if cur == *root {
            return Ok(Family::Yes);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = cache.entry(p) {
            slot.insert(header_of(r, held, &p)?);
        }
        match cache.get(&p).and_then(Option::as_ref) {
            Some(ph) => parent = ph.parent,
            None => return Ok(Family::Unknown),
        }
    }
}

fn select_filter(r: &dyn BackendRead, f: &RevertFilter, held: &BTreeSet<Hash>) -> Result<Selection> {
    if f.from_ms >= f.until_ms {
        return Err(invalid("the filter's time range is empty"));
    }
    let mut sessions = BTreeSet::new();
    let mut unreadable = Vec::new();
    let mut cache: BTreeMap<Hash, Option<Session>> = BTreeMap::new();
    for (s, first_ms) in chain_sessions(r)? {
        if first_ms < f.from_ms || first_ms >= f.until_ms {
            continue;
        }
        let Some(h) = header_of(r, held, &s)? else {
            unreadable.push(s);
            continue;
        };
        if f.actor.as_ref().is_some_and(|a| *a != h.actor)
            || f.instruction_ref.as_ref().is_some_and(|i| *i != h.instruction_ref)
        {
            continue;
        }
        if let Some(root) = &f.family {
            match in_family(r, held, &s, &h, root, &mut cache)? {
                Family::Yes => {}
                Family::No => continue,
                Family::Unknown => {
                    unreadable.push(s);
                    continue;
                }
            }
        }
        sessions.insert(s);
    }
    // A member that may match but cannot be judged makes the selection
    // incomplete: no material, the sessions named.
    if !unreadable.is_empty() {
        let names: Vec<String> = unreadable.iter().map(|s| s.to_hex()[..12].to_owned()).collect();
        return Err(invalid(&format!(
            "revert-filter-incomplete: {} sessions in range cannot be judged ({})",
            names.len(),
            names.join(", ")
        )));
    }
    Ok(Selection { sessions: sessions.into_iter().collect(), unreadable, restore: None })
}

/// `s` is a revert session with a marker in force (the unrevert
/// target is proven before it is planned).
fn prove_unrevert_target(r: &dyn BackendRead, s: &Hash, held: &BTreeSet<Hash>, gate: &Hash) -> Result<()> {
    let h = header_of(r, held, s)?.ok_or_else(|| invalid("the unrevert target's header cannot be read"))?;
    if h.kind != SessionKind::Revert {
        return Err(invalid("the unrevert target is not a revert session"));
    }
    if !markers_in_force(r, held, gate)?.iter().any(|m| m.by_session == *s) {
        return Err(invalid("the unrevert target has no marker in force"));
    }
    Ok(())
}

/// The sessions `target` names on the head of `r`, ascending. An empty
/// selection is not an error here: the caller has nothing to do.
pub(crate) fn select(r: &dyn BackendRead, target: &RevertTarget, held: &BTreeSet<Hash>, gate: &Hash) -> Result<Selection> {
    let sessions = |sessions: Vec<Hash>| Selection { sessions, unreadable: Vec::new(), restore: None };
    match target {
        RevertTarget::Sessions(list) => {
            if list.is_empty() {
                return Err(invalid("empty revert target"));
            }
            let set: BTreeSet<Hash> = list.iter().copied().collect();
            on_chain(r, &set)?;
            Ok(sessions(set.into_iter().collect()))
        }
        RevertTarget::Filter(f) => select_filter(r, f, held),
        RevertTarget::Unrevert(s) => {
            prove_unrevert_target(r, s, held, gate)?;
            Ok(sessions(vec![*s]))
        }
        RevertTarget::RestoreAt { at_ms, tables, keys } => {
            let keys = restore_keys(r, *at_ms, tables, keys, held)?;
            Ok(Selection { restore: Some((*at_ms, keys)), ..sessions(Vec::new()) })
        }
    }
}

/// Every session of `set` wrote something on the pinned first-parent chain
/// (the request, the material's preview, and the landing all
/// ask this).
pub(crate) fn on_chain(r: &dyn BackendRead, set: &BTreeSet<Hash>) -> Result<()> {
    for s in set {
        if history::session_changes(r, s)?.is_empty() {
            return Err(invalid("a target session changed nothing on this line"));
        }
    }
    Ok(())
}

/// The data root of the commit at `seq` on the pinned chain; the empty
/// root before the first commit.
fn root_at(r: &dyn BackendRead, seq: Option<u64>) -> Result<Option<Hash>> {
    match seq.map(|s| history::commit_at(r, s)).transpose()?.flatten() {
        Some(e) => Ok(Some(commit::read_commit(r, &e.commit)?.db_root)),
        None => Ok(None),
    }
}

fn db_at(r: &dyn BackendRead, root: Option<&Hash>) -> Result<DbRoot> {
    root.map_or_else(|| Ok(DbRoot::default()), |h| commit::read_db(r, h))
}

/// The keys of a restore-at scope: the records named, and every key of a
/// named table present at T0 or at the head. User tables only.
fn restore_keys(
    r: &dyn BackendRead, at_ms: i64, tables: &[String], keys: &[Key], held: &BTreeSet<Hash>,
) -> Result<Vec<Key>> {
    if at_ms < 1 {
        return Err(invalid("restore-at needs a time of at least 1"));
    }
    if tables.iter().any(|t| t.starts_with('_')) || keys.iter().any(|k| k.0.starts_with('_')) {
        return Err(invalid("restore-at restores user tables only"));
    }
    let mut out: BTreeSet<Key> = keys.iter().cloned().collect();
    if !tables.is_empty() {
        let t0 = db_at(r, root_at(r, history::seq_at_time(r, at_ms)?)?.as_ref())?;
        let head = super::gate::head_db(r)?;
        for t in tables {
            for db in [&t0, &head] {
                let mut rows = super::Snapshot::new();
                super::gate::read_table(r, db, t, held, &mut rows)?;
                out.extend(rows.into_keys());
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// Where the header of a local revert comes from.
#[cfg_attr(not(feature = "admin"), allow(dead_code))]
pub(crate) enum HeaderSource<'a> {
    /// The caller's template: the engine fills `touched` and `deletes`.
    Template(&'a Session),
    /// The material's header: its `touched` and `deletes` must be the plan's.
    Fixed(&'a Record),
}

/// The value nonces of one plan: drawn and recorded, or replayed from the
/// material.
struct Tape<'a> {
    fixed: Option<&'a [Nonce]>,
    at: usize,
    used: Vec<Nonce>,
}

impl Tape<'_> {
    fn next(&mut self, draw: &mut dyn FnMut() -> Result<Nonce>) -> Result<Nonce> {
        let n = match self.fixed {
            Some(list) => *list.get(self.at).ok_or_else(|| invalid("the material has too few value nonces"))?,
            None => draw()?,
        };
        self.at += 1;
        self.used.push(n);
        Ok(n)
    }
}

/// What a local revert reverts.
pub(crate) enum Basis<'a> {
    /// A set of sessions, whole or one batch.
    Sessions {
        /// The set, ascending.
        sessions: &'a [Hash],
        /// The whole set or this batch.
        scope: &'a Scope,
    },
    /// The scope's records at T0.
    RestoreAt {
        /// T0.
        at_ms: i64,
        /// The expanded keys, ascending.
        keys: &'a [Key],
    },
}

/// How the gate proves a planned local revert again.
pub(crate) enum Proving {
    /// The independent check of the set in its scope.
    Sessions { set: RevertSet, scope: Scope },
    /// Every key at its T0 version, derived again from the history.
    RestoreAt { at_ms: i64, keys: Vec<Key> },
}

/// A local revert planned by the engine: the header, the operations (the
/// markers last), the attribution of restored writes, the comparison base,
/// and the reasons the step carries; [`LocalRevert::prove`] proves it
/// inside the gate.
pub(crate) struct LocalRevert {
    pub header: Record,
    pub session_id: Hash,
    pub proving: Proving,
    pub ops: Vec<WriteOp>,
    pub operations: Vec<RevertOperation>,
    pub attribution: Vec<AttribEntry>,
    /// The data root of the comparison base; `None` before the first commit.
    pub baseline: Option<Hash>,
    pub nonces: Vec<Nonce>,
    pub details: RevertDetails,
    /// The reason code of the markers and the deletions.
    pub reason: String,
    /// `revert-attribution-collapsed`, `restore-own`, `restore-others`.
    pub hits: Vec<super::report::Hit>,
}

fn check_header(s: &Session) -> Result<()> {
    if s.kind != SessionKind::Revert || s.grant.is_some() || s.proposal_hash.is_some() || s.actor == crate::session::UNATTRIBUTED_ACTOR {
        return Err(invalid("a local revert needs a new revert header without grant or proposal"));
    }
    Ok(())
}

/// The header that declares exactly `touched` and `deletes`: the template
/// filled, or the fixed record checked. It must be new on the chain.
fn local_header(
    r: &dyn BackendRead,
    header: HeaderSource<'_>,
    touched: Vec<Key>,
    deletes: Vec<crate::session::Deletion>,
    draw: &mut dyn FnMut() -> Result<Nonce>,
) -> Result<(Record, Session, Hash)> {
    let (record, session) = match header {
        HeaderSource::Template(t) => {
            check_header(t)?;
            if !t.touched.is_empty() || !t.deletes.is_empty() {
                return Err(invalid("the header template declares nothing: the engine fills touched and deletes"));
            }
            let mut s = t.clone();
            s.touched = touched;
            s.deletes = deletes;
            (s.to_record(&mut *draw)?, s)
        }
        HeaderSource::Fixed(rec) => {
            let s = Session::from_record(rec)?;
            check_header(&s)?;
            if s.touched != touched || s.deletes != deletes {
                return Err(invalid("the header's touched and deletes differ from the plan"));
            }
            (rec.clone(), s)
        }
    };
    let session_id = session.id()?;
    if record.table != SESSIONS_TABLE || record.id != session_id.to_hex() {
        return Err(invalid("the header record is not stored under its session id"));
    }
    if !history::history(r, SESSIONS_TABLE, &record.id)?.is_empty() {
        return Err(invalid("the session header was already used"));
    }
    Ok((record, session, session_id))
}

fn operations_of(ops: &[WriteOp], current: &BTreeMap<Key, Option<Hash>>) -> Result<Vec<RevertOperation>> {
    ops.iter()
        .map(|op| {
            let (key, after) = match op {
                WriteOp::Insert(k, Version::Full(rec)) | WriteOp::Replace(k, Version::Full(rec)) => (k, Some(rec.clone())),
                WriteOp::Delete(k) => (k, None),
                _ => return Err(invalid("a planned operation is not a full version")),
            };
            Ok(RevertOperation { key: key.clone(), before: current.get(key).copied().flatten(), after })
        })
        .collect()
}

fn reason_hit(code: &str, table: Option<&str>, target: Option<&str>, raw: super::Severity, unit: Value) -> Result<super::report::Hit> {
    Ok(super::report::Hit { instance: super::ReasonInstance::new(code, table, None, target)?, raw, unit, sample: None })
}

/// Plans the local revert `basis` on the head of `r`. `draw` gives the
/// header's nonces for a template and, without `fixed`, the value nonces;
/// with `fixed` the value nonces are exactly those, all used.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad header, reason, set, or batch, a header
/// already on the chain, a fixed header whose declarations differ from the
/// plan, or fixed nonces that do not fit; a closing batch with records left
/// outside it; errors of the history tables and objects.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_local(
    r: &dyn BackendRead,
    header: HeaderSource<'_>,
    basis: &Basis<'_>,
    reason: &str,
    unreadable: Vec<Hash>,
    held: &BTreeSet<Hash>,
    draw: &mut dyn FnMut() -> Result<Nonce>,
    fixed: Option<&[Nonce]>,
) -> Result<LocalRevert> {
    crate::systables::reason_code(reason, "revert reason")?;
    match basis {
        Basis::Sessions { sessions, scope } => plan_sessions(r, header, sessions, scope, reason, unreadable, held, draw, fixed),
        Basis::RestoreAt { at_ms, keys } => plan_restore(r, header, *at_ms, keys, reason, held, draw, fixed),
    }
}

#[allow(clippy::too_many_arguments)]
fn plan_sessions(
    r: &dyn BackendRead,
    header: HeaderSource<'_>,
    sessions: &[Hash],
    scope: &Scope,
    reason: &str,
    unreadable: Vec<Hash>,
    held: &BTreeSet<Hash>,
    draw: &mut dyn FnMut() -> Result<Nonce>,
    fixed: Option<&[Nonce]>,
) -> Result<LocalRevert> {
    let set = RevertSet::new(r, sessions.iter().copied())?;
    if set.sessions() != sessions {
        return Err(invalid("the session list is not ascending and unique"));
    }
    if let Scope::Batch { records, .. } = scope
        && records.is_empty()
    {
        return Err(invalid("a batch names its records"));
    }
    let mut tape = Tape { fixed, at: 0, used: Vec::new() };
    // The running session is not known before its header declares the
    // plan's records; its attribution entries are named after.
    let placeholder = Hash::ZERO;
    let p = {
        let mut f = || tape.next(&mut *draw);
        plan(r, &set, scope, held, &placeholder, &mut f)?
    };
    let mut touched = Vec::new();
    let mut deletes = Vec::new();
    let mut changed = 0usize;
    for rp in &p.records {
        if !rp.changed()? {
            continue;
        }
        match rp.outcome {
            Outcome::Absent => deletes.push(crate::session::Deletion {
                table: rp.key.0.clone(),
                id: rp.key.1.clone(),
                reason: reason.to_owned(),
            }),
            Outcome::Write(_) => touched.push(rp.key.clone()),
            Outcome::Keep => continue,
        }
        // Progress counts a record done only when all of it is proven.
        if !p.unprovable.iter().any(|(k, _)| *k == rp.key) {
            changed += 1;
        }
    }
    let (record, _, session_id) = local_header(r, header, touched, deletes, draw)?;
    let mut attribution = p.attribution.clone();
    for e in &mut attribution {
        if e.session == placeholder {
            e.session = session_id;
        }
    }
    let ops = {
        let mut f = || tape.next(&mut *draw);
        p.ops(&session_id, reason, &mut f)?
    };
    if fixed.is_some_and(|list| tape.at != list.len()) {
        return Err(invalid("the material has more value nonces than the plan draws"));
    }
    let current: BTreeMap<Key, Option<Hash>> = p.records.iter().map(|rp| (rp.key.clone(), rp.current)).collect();
    let operations = operations_of(&ops, &current)?;
    let baseline = root_at(r, Some(p.baseline_seq))?;
    let hits = collapsed_hits(&p.collapsed)?;
    let details = RevertDetails {
        sessions: set.sessions().to_vec(),
        baseline_seq: p.baseline_seq,
        conflicts: p.conflicts(),
        unprovable: p.unprovable.clone(),
        collapsed: p.collapsed.clone(),
        append_only: p.append_only.clone(),
        progress: p.progress,
        progress_after: (p.progress.0 + changed, p.progress.1),
        unreadable,
        rolled_back: Vec::new(),
    };
    Ok(LocalRevert {
        header: record,
        session_id,
        proving: Proving::Sessions { set, scope: scope.clone() },
        ops,
        operations,
        attribution,
        baseline,
        nonces: tape.used,
        details,
        reason: reason.to_owned(),
        hits,
    })
}

/// A restore-at: every key to its exact version at T0, or to its
/// absence then, read from the one snapshot that fixes T0; a version that
/// cannot be read leaves the key as it is, listed. The sessions whose later
/// writes it takes back are reported: `restore-others` (high) when one of
/// them is not the running actor's, `restore-own` (low) otherwise.
#[allow(clippy::too_many_arguments)]
fn plan_restore(
    r: &dyn BackendRead,
    header: HeaderSource<'_>,
    at_ms: i64,
    keys: &[Key],
    reason: &str,
    held: &BTreeSet<Hash>,
    draw: &mut dyn FnMut() -> Result<Nonce>,
    fixed: Option<&[Nonce]>,
) -> Result<LocalRevert> {
    if keys.is_empty() || keys.windows(2).any(|w| w[0] >= w[1]) || keys.iter().any(|k| k.0.starts_with('_')) {
        return Err(invalid("restore-at keys are user records, ascending and unique"));
    }
    if fixed.is_some_and(|list| !list.is_empty()) {
        return Err(invalid("a restore-at draws no value nonce"));
    }
    let seq0 = history::seq_at_time(r, at_ms)?;
    let targets = restore_at_targets(r, at_ms, keys, held)?;
    let head = super::gate::head_db(r)?;
    let mut ops = Vec::new();
    let mut current = BTreeMap::new();
    let mut unprovable = Vec::new();
    let mut touched = Vec::new();
    let mut deletes = Vec::new();
    let rolled = restore_rolled(r, at_ms, keys, held)?;
    let mut done = 0usize;
    for (k, target) in &targets {
        let cur = crate::trash::tree_version(r, &head, &k.0, &k.1)?;
        let Some(want) = target else {
            unprovable.push((k.clone(), Path::Exists));
            continue;
        };
        if *want == cur {
            done += 1;
            continue;
        }
        current.insert(k.clone(), cur);
        match want {
            None => {
                ops.push(WriteOp::Delete(k.clone()));
                deletes.push(crate::session::Deletion { table: k.0.clone(), id: k.1.clone(), reason: reason.to_owned() });
            }
            Some(h) => {
                let rec = readable_record(r, h)?.ok_or_else(|| invalid("a T0 version cannot be read"))?;
                let v = Version::Full(rec);
                ops.push(if cur.is_some() { WriteOp::Replace(k.clone(), v) } else { WriteOp::Insert(k.clone(), v) });
                touched.push(k.clone());
            }
        }
    }
    let (record, _, session_id) = local_header(r, header, touched, deletes, draw)?;
    let operations = operations_of(&ops, &current)?;
    let hits = restore_hits(&rolled, &session_id)?;
    let n = targets.len();
    let details = RevertDetails {
        sessions: Vec::new(),
        baseline_seq: seq0.unwrap_or(0),
        conflicts: Vec::new(),
        unprovable: unprovable.clone(),
        collapsed: Vec::new(),
        append_only: Vec::new(),
        progress: (done, n),
        progress_after: (n - unprovable.len(), n),
        unreadable: Vec::new(),
        rolled_back: rolled.into_iter().collect(),
    };
    Ok(LocalRevert {
        header: record,
        session_id,
        proving: Proving::RestoreAt { at_ms, keys: keys.to_vec() },
        ops,
        operations,
        attribution: Vec::new(),
        baseline: root_at(r, seq0)?,
        nonces: Vec::new(),
        details,
        reason: reason.to_owned(),
        hits,
    })
}

impl LocalRevert {
    /// The material of this plan of `target` on head `source_base`.
    pub(crate) fn material(&self, reason: &str, target: &RevertTarget, source_base: Hash) -> RevertMaterial {
        let unrevert = matches!(target, RevertTarget::Unrevert(_));
        let filter = match target {
            RevertTarget::Filter(f) => Some(f.clone()),
            _ => None,
        };
        let (sessions, scope, restore) = match &self.proving {
            Proving::Sessions { set, scope } => (set.sessions().to_vec(), scope.clone(), None),
            Proving::RestoreAt { at_ms, keys } => (Vec::new(), Scope::Whole, Some((*at_ms, keys.clone()))),
        };
        RevertMaterial {
            header: self.header.clone(),
            session_id: self.session_id,
            reason: reason.to_owned(),
            sessions,
            unrevert,
            filter,
            scope,
            restore,
            nonces: self.nonces.clone(),
            operations: self.operations.clone(),
            source_base,
        }
    }

    /// The entry and its arguments (a batch carries version 1 args, a
    /// whole set `Null`).
    pub(crate) fn op(&self) -> (Entry, OpArgs) {
        match &self.proving {
            Proving::Sessions { scope: Scope::Whole, .. } => (Entry::RevertSessions, OpArgs::None),
            Proving::Sessions { set, scope: Scope::Batch { records, last } } => (
                Entry::RevertSessions,
                OpArgs::RevertBatch { sessions: set.sessions().to_vec(), records: records.iter().cloned().collect(), last: *last },
            ),
            Proving::RestoreAt { at_ms, keys } => (Entry::RestoreAt, OpArgs::RestoreAt { at_ms: *at_ms, keys: keys.clone() }),
        }
    }

    /// The independent proof of the materialized step `m`: a
    /// disagreement with the plan is the engine's error and aborts.
    pub(crate) fn prove(&self, r: &dyn BackendRead, held: &BTreeSet<Hash>, m: &Materialized) -> Result<()> {
        match &self.proving {
            Proving::Sessions { set, scope } => {
                check_local_step(r, set, scope, held, m, &self.attribution, &self.header, &self.reason).map(|_| ())
            }
            Proving::RestoreAt { at_ms, keys } => {
                let p = check_restore(r, m, *at_ms, keys, &self.attribution, held)?;
                if p.proven() {
                    Ok(())
                } else {
                    Err(invalid(&format!("the restore and the independent check disagree ({})", p.codes().join(", "))))
                }
            }
        }
    }
}

// Independently prove the exact write set before allowing the local exception.
pub(super) fn prove_local_undelete(
    r: &dyn BackendRead,
    m: &Materialized,
    req: &crate::trash::UndeleteRequest,
) -> Result<Hash> {
    let selected = crate::trash::select_undelete(r, &req.table, &req.id, req.version)?;
    let header = |row: &Row| {
        row.table == SESSIONS_TABLE && row.before.is_none() &&
            row.after.as_ref().and_then(Version::readable) == Some(&req.header)
    };
    let key = (req.table.clone(), req.id.clone());
    if m.nominal.kind != OpKind::Revert || m.rows.len() != 2 || !m.rows.iter().any(header)
        || !m.rows.iter().any(|row| (row.table.as_str(), row.id.as_str()) == (&*req.table, &*req.id)
            && row.before.is_none() && row.after.as_ref().and_then(Version::readable).is_some())
        || !check_exact(r, m, &[(key, Some(Some(selected.version)))].into())?.proven() {
        return Err(invalid("the undelete write set differs from the proven restoration"));
    }
    Ok(selected.baseline)
}

#[cfg(all(test, feature = "store"))]
mod undelete_lowering_tests {
    //! An `undelete` hint of a replayed step: a hint that does not apply
    //! gives no comparison base and the step is judged as an ordinary
    //! write; a store that disagrees with its own indexes is an error.

    use super::*;
    use crate::guard::{Committer, Snapshot, materialize};
    use crate::hash::sha256::sha256;
    use crate::hashing::write_nodes;
    use crate::storage::mem::MemBackend;
    use crate::storage::{Backend, Durability, Kv, ObjKind, ReadStore, SpaceBudget, WriteClass};

    type Tables = BTreeMap<String, BTreeMap<String, Record>>;

    fn header(name: &str) -> Session {
        Session {
            actor: name.to_owned(),
            parent: None,
            kind: SessionKind::Work,
            grant: None,
            instruction_ref: format!("test:{name}"),
            instruction_hash: Hash(sha256(name.as_bytes())),
            tool: "test".to_owned(),
            proposal_hash: None,
            scope: None,
            touched: Vec::new(),
            deletes: Vec::new(),
            started_ms: 1,
        }
    }

    fn header_record(name: &str) -> Record {
        let mut i = 0u32;
        header(name)
            .to_record(&mut || {
                i += 1;
                let d = sha256(format!("nonce/{name}/{i}").as_bytes());
                let mut n = [0u8; 16];
                n.copy_from_slice(&d[..16]);
                Ok(n)
            })
            .expect("header record")
    }

    fn rec(id: &str, w: &str, nonce: u8) -> Record {
        Record {
            table: "note".to_owned(),
            id: id.to_owned(),
            fields: vec![Field { name: "w".to_owned(), nonce: [nonce; 16], value: Value::Str(w.to_owned()) }],
        }
    }

    struct Store {
        b: MemBackend,
        tables: Tables,
        time: i64,
        head: Option<Hash>,
    }

    impl Store {
        fn new() -> Store {
            let mut tables = Tables::new();
            for n in ["init", "S"] {
                let h = header_record(n);
                tables.entry(SESSIONS_TABLE.to_owned()).or_default().insert(h.id.clone(), h);
            }
            Store { b: MemBackend::new(history::engine_config([5; 16], Hash::ZERO)).expect("backend"), tables, time: 1_000, head: None }
        }

        fn commit(&mut self, by: &str, changes: &[(&Record, bool)]) {
            for (r, keep) in changes {
                let rows = self.tables.entry(r.table.clone()).or_default();
                if *keep {
                    rows.insert(r.id.clone(), (*r).clone());
                } else {
                    rows.remove(&r.id);
                }
            }
            let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
            let mut roots = Vec::new();
            for (t, rows) in &self.tables {
                if rows.is_empty() {
                    continue;
                }
                let mut entries = Vec::new();
                for (id, r) in rows {
                    let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                    entries.push((id.clone().into_bytes(), h));
                }
                let up = prolly::build(&entries).expect("build");
                write_nodes(&mut *txn, &up.nodes).expect("nodes");
                roots.push((t.clone(), up.root));
            }
            let pairs: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
            let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
            self.time += 10;
            let c = commit::Commit {
                parents: self.head.into_iter().collect(),
                db_root,
                level_roots: Vec::new(),
                time_ms: self.time,
                session: header(by).id().expect("id"),
                attribution: None,
                proposal: None,
                impact: None,
                git: None,
            };
            let head = commit::write_commit(&mut *txn, &c).expect("write commit");
            history::step(&mut *txn, head).expect("step");
            let h = txn.head();
            txn.commit(h, Durability::Batch).expect("commit");
            self.head = Some(head.commit);
        }

        fn base(&self) -> Snapshot {
            let mut out = Snapshot::new();
            for (t, rows) in &self.tables {
                for (id, r) in rows {
                    out.insert((t.clone(), id.clone()), Version::Full(r.clone()));
                }
            }
            out
        }

        /// The step that writes `r` back under a new header `Q`.
        fn land(&self, r: &Record) -> Materialized {
            let q = header_record("Q");
            let ops = [
                WriteOp::Insert((SESSIONS_TABLE.to_owned(), q.id.clone()), Version::Full(q)),
                WriteOp::Insert((r.table.clone(), r.id.clone()), Version::Full(r.clone())),
            ];
            materialize(&self.base(), &ops, Committer::Local(header("Q").id().expect("id"))).expect("materialize")
        }
    }

    fn undelete(table: &str, id: &str, v: Hash) -> Op {
        Op { kind: OpKind::Revert, params: Vec::new(), entry: Entry::Undelete, args: OpArgs::Undelete(vec![(table.to_owned(), id.to_owned(), v)]) }
    }

    /// `a` written, then deleted; `b` written and still there.
    fn fixture() -> (Store, Record, Record) {
        let mut st = Store::new();
        let (a, b) = (rec("a", "1", 1), rec("b", "2", 2));
        st.commit("init", &[(&a, true), (&b, true)]);
        st.commit("S", &[(&a, false)]);
        (st, a, b)
    }

    #[test]
    fn a_hint_that_applies_gives_its_comparison_base() {
        let (st, a, _) = fixture();
        let snap = st.b.snapshot().expect("snapshot");
        let (proof, proven) = replay_lowering(&*snap, &st.land(&a), &[], &undelete("note", "a", a.hash().expect("h")), &BTreeSet::new()).expect("lowering");
        assert!(proof.proven(), "{:?}", proof.reasons);
        assert!(proven.is_some_and(|p| p.baseline.is_some()));
    }

    #[test]
    fn hints_that_do_not_apply_give_no_base() {
        let (st, a, b) = fixture();
        let snap = st.b.snapshot().expect("snapshot");
        let va = a.hash().expect("h");
        let cases = [
            // A record that was never deleted.
            (st.land(&a), undelete("note", "b", b.hash().expect("h")), BTreeSet::new()),
            // A version the history does not hold.
            (st.land(&a), undelete("note", "a", Hash([9; 32])), BTreeSet::new()),
            // A version that is held.
            (st.land(&a), undelete("note", "a", va), BTreeSet::from([va])),
        ];
        for (i, (m, op, held)) in cases.iter().enumerate() {
            let (proof, proven) = replay_lowering(&*snap, m, &[], op, held).expect("no error");
            assert!(!proof.proven() && proven.is_none(), "case {i}: {:?}", proof.reasons);
        }
    }

    /// The deleted version was later erased (masked) and the step does not
    /// write the key at all: the hint cannot apply, the step is judged as an
    /// ordinary write, and the replay goes on.
    #[test]
    fn a_hint_on_an_erased_version_does_not_apply() {
        let (mut st, a, _) = fixture();
        let va = a.hash().expect("h");
        let masked = {
            let snap = st.b.snapshot().expect("snapshot");
            let o = snap.object(&va).expect("object").expect("stored");
            crate::record::mask_bytes(&o.bytes).expect("mask bytes")
        };
        let mut txn = st.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.mask_object(&va, &masked).expect("mask");
        let h = txn.head();
        txn.commit(h, Durability::Batch).expect("commit");
        let q = header_record("Q");
        let ops = [WriteOp::Insert((SESSIONS_TABLE.to_owned(), q.id.clone()), Version::Full(q))];
        let m = materialize(&st.base(), &ops, Committer::Local(header("Q").id().expect("id"))).expect("materialize");
        let snap = st.b.snapshot().expect("snapshot");
        let op = undelete("note", "a", va);
        let (proof, proven) = replay_lowering(&*snap, &m, &[], &op, &BTreeSet::new()).expect("not an error");
        assert_eq!(proof.codes(), vec!["hint-mismatch"]);
        assert!(proven.is_none());
        assert_eq!(replay_demotion(&*snap, &m, &[], Some(&op), &BTreeSet::new()).expect("demotion").codes(), vec!["hint-mismatch"]);
    }

    #[test]
    fn a_deletion_without_its_tombstone_is_an_error() {
        let (mut st, a, _) = fixture();
        let mut txn = st.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.kv_del(Kv::Tombstones, &crate::trash::tombstone_key("note", "a")).expect("drop the tombstone");
        let h = txn.head();
        txn.commit(h, Durability::Batch).expect("commit");
        let snap = st.b.snapshot().expect("snapshot");
        let m = st.land(&a);
        let e = replay_lowering(&*snap, &m, &[], &undelete("note", "a", a.hash().expect("h")), &BTreeSet::new())
            .err()
            .expect("a store that disagrees with its history is an error");
        assert_eq!(e.code(), "Corrupt", "{e}");
    }
}
