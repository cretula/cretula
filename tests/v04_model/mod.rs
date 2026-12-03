// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Independent reference model of selective revert.
//!
//! Shares no code with the engine: records are `BTreeMap`s of path text to
//! value text, every commit is applied by hand, and every effective write
//! (before differs from after) is kept in an explicit list. Paths are
//! opaque strings, so a field, a nested key, and a keyed list element
//! (`marks[k=…].n`) are all one atomic path each.
//!
//! Revert of session `S` ([`Model::revert`]), per record `r`
//! that `S` wrote, with `s1` the first commit where `S` wrote any path of
//! `r`:
//!
//! 1. **Base.** `D` = the last existence write not by `S` at or after
//!    `s1`. With `D`: the base is `r` right after `D` (absent for a
//!    delete), base number `D`. Without: `r` before `s1`, base number
//!    `s1 - 1`.
//! 2. **Adoption.** An absent base becomes `r` right after `A`, the first
//!    write not by `S` after the base number after which `r` exists; no
//!    `A` leaves `r` absent.
//! 3. **Others' writes on top.** For each path with writes not by `S`
//!    after the base number, the last of them (removal included). `S`'s
//!    writes after the base are dropped; `S`'s values inside the base stay.
//! 4. **Conflicts.** With `D` or an adoption: existence only. Otherwise
//!    each path where a write not by `S` follows `S`'s first write of it.
//!
//! [`Model::replay_without`] is the second oracle: replay every write not
//! by `S` as a cherry-pick where the later write wins, a write to a record
//! missing in the replay taking that commit's whole record. Both agree on
//! every history (the selective-revert rule equals skip-S replay).
//!
//! A revert of a revert ([`Model::unrevert_owner`]) gives each
//! restored write back to the session that owned the path before the
//! reverted revert; every other write of a revert belongs to the session
//! running it.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Path text to value text.
pub type Fields = BTreeMap<String, String>;
/// Present records only.
pub type State = BTreeMap<String, Fields>;

/// What one operation does to one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Set a path (creates the record when missing).
    Set(String, String),
    /// Remove a path.
    Unset(String),
    /// Delete the record.
    Delete,
    /// Create or replace the whole record.
    Insert(Fields),
}

/// One operation of a commit, with the session it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    /// Session.
    pub session: String,
    /// Record id.
    pub record: String,
    /// The change.
    pub change: Change,
}

/// Where a write landed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum P {
    /// Whether the record exists.
    Exists,
    /// A path.
    Field(String),
}

/// One effective write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write {
    /// Commit number, from 1.
    pub seq: usize,
    /// Session.
    pub session: String,
    /// Record id.
    pub record: String,
    /// Path.
    pub path: P,
    /// Value before; `None` when absent.
    pub before: Option<String>,
    /// Value after; `None` when absent.
    pub after: Option<String>,
}

/// Result of a revert.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// State after the revert.
    pub state: State,
    /// Paths reported as conflicts.
    pub conflicts: BTreeSet<(String, P)>,
}

/// The model.
#[derive(Clone, Debug)]
pub struct Model {
    snaps: Vec<State>,
    writes: Vec<Write>,
}

pub const PRESENT: &str = "present";

fn value_of(state: &State, record: &str, path: &P) -> Option<String> {
    let rec = state.get(record)?;
    match path {
        P::Exists => Some(PRESENT.to_owned()),
        P::Field(p) => rec.get(p).cloned(),
    }
}

impl Model {
    /// A model whose commit 0 is `initial`.
    pub fn new(initial: State) -> Self {
        Self {
            snaps: vec![initial],
            writes: Vec::new(),
        }
    }

    /// Current state.
    pub fn state(&self) -> &State {
        self.snaps.last().expect("commit 0 exists")
    }

    /// State after commit `seq`.
    pub fn at(&self, seq: usize) -> &State {
        &self.snaps[seq]
    }

    /// Number of commits after commit 0.
    pub fn seq(&self) -> usize {
        self.snaps.len() - 1
    }

    /// Every effective write, in commit order.
    pub fn writes(&self) -> &[Write] {
        &self.writes
    }

    /// Applies one commit and returns its number. A path's session is the
    /// session of the last operation in the commit that touched it.
    pub fn commit(&mut self, ops: &[Op]) -> usize {
        let before = self.state().clone();
        let mut after = before.clone();
        let mut owner: BTreeMap<(String, P), String> = BTreeMap::new();
        for op in ops {
            let r = op.record.clone();
            match &op.change {
                Change::Set(p, v) => {
                    if !after.contains_key(&r) {
                        owner.insert((r.clone(), P::Exists), op.session.clone());
                    }
                    after.entry(r.clone()).or_default().insert(p.clone(), v.clone());
                    owner.insert((r, P::Field(p.clone())), op.session.clone());
                }
                Change::Unset(p) => {
                    if let Some(rec) = after.get_mut(&r) {
                        rec.remove(p);
                        owner.insert((r, P::Field(p.clone())), op.session.clone());
                    }
                }
                Change::Delete => {
                    if let Some(rec) = after.remove(&r) {
                        owner.insert((r.clone(), P::Exists), op.session.clone());
                        for p in rec.keys() {
                            owner.insert((r.clone(), P::Field(p.clone())), op.session.clone());
                        }
                    }
                }
                Change::Insert(fields) => {
                    let old = after.insert(r.clone(), fields.clone());
                    owner.insert((r.clone(), P::Exists), op.session.clone());
                    for p in fields.keys().chain(old.iter().flat_map(|o| o.keys())) {
                        owner.insert((r.clone(), P::Field(p.clone())), op.session.clone());
                    }
                }
            }
        }
        let seq = self.snaps.len();
        for ((record, path), session) in owner {
            let b = value_of(&before, &record, &path);
            let a = value_of(&after, &record, &path);
            if b != a {
                self.writes.push(Write {
                    seq,
                    session,
                    record,
                    path,
                    before: b,
                    after: a,
                });
            }
        }
        self.snaps.push(after);
        seq
    }

    /// Commits whatever turns the current state into `target`. Each path's
    /// write belongs to `owner(record, path)`; a created record's fields
    /// are set one by one so each can have its own owner.
    pub fn commit_state(&mut self, target: &State, owner: &dyn Fn(&str, &P) -> String) -> usize {
        let cur = self.state().clone();
        let mut ops = Vec::new();
        let records: BTreeSet<&String> = cur.keys().chain(target.keys()).collect();
        for r in records {
            let op = |path: &P, change| Op {
                session: owner(r, path),
                record: r.clone(),
                change,
            };
            match (cur.get(r), target.get(r)) {
                (Some(_), None) => ops.push(op(&P::Exists, Change::Delete)),
                (None, Some(t)) => {
                    ops.push(op(&P::Exists, Change::Insert(t.clone())));
                    for (p, v) in t {
                        ops.push(op(&P::Field(p.clone()), Change::Set(p.clone(), v.clone())));
                    }
                }
                (Some(c), Some(t)) if c != t => {
                    for p in c.keys().chain(t.keys()).collect::<BTreeSet<_>>() {
                        let path = P::Field(p.clone());
                        match (c.get(p), t.get(p)) {
                            (Some(_), None) => ops.push(op(&path, Change::Unset(p.clone()))),
                            (x, Some(v)) if x != Some(v) => ops.push(op(&path, Change::Set(p.clone(), v.clone()))),
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        self.commit(&ops)
    }

    /// The last write of `(record, path)` by a session other than `s`.
    pub fn last_non_s(&self, record: &str, path: &P, s: &str) -> Option<&Write> {
        self.writes
            .iter()
            .filter(|w| w.record == record && &w.path == path && w.session != s)
            .max_by_key(|w| w.seq)
    }

    /// The session of the last write of `(record, path)` before `seq`.
    pub fn owner_before(&self, record: &str, path: &P, seq: usize) -> Option<&str> {
        self.writes
            .iter()
            .filter(|w| w.record == record && &w.path == path && w.seq < seq)
            .max_by_key(|w| w.seq)
            .map(|w| w.session.as_str())
    }

    /// Owner of each write when `by` reverts the revert session `r` into
    /// `target`: a path `r` wrote that goes back to the value
    /// before `r`'s write belongs to the session that owned it before;
    /// everything else belongs to `by`.
    pub fn unrevert_owner(&self, r: &str, by: &str, target: &State) -> BTreeMap<(String, P), String> {
        let mut out = BTreeMap::new();
        for w in self.writes.iter().filter(|w| w.session == r) {
            let last = self
                .writes
                .iter()
                .filter(|x| x.session == r && x.record == w.record && x.path == w.path)
                .max_by_key(|x| x.seq)
                .expect("this write");
            if last.seq != w.seq || value_of(target, &w.record, &w.path) != w.before {
                continue;
            }
            let prev = self.owner_before(&w.record, &w.path, w.seq).unwrap_or(by);
            out.insert((w.record.clone(), w.path.clone()), prev.to_owned());
        }
        out
    }

    /// Revert of session `s` (see the module docs).
    pub fn revert(&self, s: &str) -> Outcome {
        self.revert_set(&[s])
    }

    /// Revert of every session in `set` at once, as one session
    /// (`revert_sessions`).
    pub fn revert_set(&self, set: &[&str]) -> Outcome {
        let mine = |w: &Write| set.contains(&w.session.as_str());
        let mut out = self.state().clone();
        let mut conflicts = BTreeSet::new();
        let touched: BTreeSet<&String> = self.writes.iter().filter(|w| mine(w)).map(|w| &w.record).collect();
        for r in touched {
            let ws: Vec<&Write> = self.writes.iter().filter(|w| &w.record == r).collect();
            let s1 = ws.iter().filter(|w| mine(w)).map(|w| w.seq).min().expect("touched");
            // 1. Base.
            let d = ws
                .iter()
                .filter(|w| !mine(w) && w.path == P::Exists && w.seq >= s1)
                .max_by_key(|w| w.seq);
            let (mut base, mut base_seq) = match d {
                Some(d) => (self.snaps[d.seq].get(r).cloned(), d.seq),
                None => (self.snaps[s1 - 1].get(r).cloned(), s1 - 1),
            };
            // 2. Adoption.
            let mut adopted = false;
            if base.is_none() {
                let a = ws
                    .iter()
                    .filter(|w| !mine(w) && w.seq > base_seq && self.snaps[w.seq].contains_key(r))
                    .min_by_key(|w| w.seq);
                if let Some(a) = a {
                    base = self.snaps[a.seq].get(r).cloned();
                    base_seq = a.seq;
                    adopted = true;
                }
            }
            // 4. Conflicts.
            if d.is_some() || adopted {
                conflicts.insert((r.clone(), P::Exists));
            } else {
                for w in ws.iter().filter(|w| mine(w)) {
                    if let P::Field(_) = &w.path {
                        let first = ws.iter().filter(|x| mine(x) && x.path == w.path).map(|x| x.seq).min();
                        if ws.iter().any(|x| !mine(x) && x.path == w.path && Some(x.seq) > first) {
                            conflicts.insert((r.clone(), w.path.clone()));
                        }
                    }
                }
            }
            // 3. Others' writes on top of the base.
            let Some(mut rec) = base else {
                out.remove(r);
                continue;
            };
            let mut last: BTreeMap<&String, &Write> = BTreeMap::new();
            for w in ws.iter().filter(|w| !mine(w) && w.seq > base_seq) {
                if let P::Field(p) = &w.path {
                    let slot = last.entry(p).or_insert(w);
                    if w.seq >= slot.seq {
                        *slot = w;
                    }
                }
            }
            for (p, w) in last {
                match &w.after {
                    Some(v) => rec.insert(p.clone(), v.clone()),
                    None => rec.remove(p),
                };
            }
            out.insert(r.clone(), rec);
        }
        Outcome { state: out, conflicts }
    }

    /// Replays every write not by `s` from commit 0 (see the module docs).
    pub fn replay_without(&self, s: &str) -> State {
        self.replay_without_set(&[s])
    }

    /// Replays every write by none of `set` from commit 0.
    pub fn replay_without_set(&self, set: &[&str]) -> State {
        let mut world = self.snaps[0].clone();
        for w in self.writes.iter().filter(|w| !set.contains(&w.session.as_str())) {
            let whole = self.snaps[w.seq].get(&w.record).cloned();
            match &w.path {
                P::Exists => match (&w.after, whole) {
                    (Some(_), Some(v)) => {
                        world.insert(w.record.clone(), v);
                    }
                    _ => {
                        world.remove(&w.record);
                    }
                },
                P::Field(p) => match world.get_mut(&w.record) {
                    Some(rec) => match &w.after {
                        Some(v) => {
                            rec.insert(p.clone(), v.clone());
                        }
                        None => {
                            rec.remove(p);
                        }
                    },
                    None => {
                        if let Some(v) = whole {
                            world.insert(w.record.clone(), v);
                        }
                    }
                },
            }
        }
        world
    }
}
