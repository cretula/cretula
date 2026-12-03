// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The Git side of the gate check and its nine-line verdict
//! file. The
//! replay step of the candidate merge is not here: its results come in as
//! [`Cause`]s and its event time as `t`.
//!
//! # Graph ([`check_graph`])
//!
//! Parents come from raw commit objects ([`Git::read_commit`]), in their
//! stored order, never from `rev-list`.
//!
//! - `B`, `H`, `M` are full object ids, all three as wide as the
//!   repository's object format; otherwise `bad-oid`. One that names an
//!   object that is not a commit is `bad-oid` too.
//! - `M`'s parents are exactly `[B, H]`, in that order; otherwise
//!   `parent-mismatch` and nothing else is checked.
//! - The commits that decide the range and the merge bases are read
//!   through all their parents, newest first, down to where both sides
//!   meet (a window that does not grow with the older history); when
//!   committer times rise from a child to a parent on that walk,
//!   or a merge has not exactly one base candidate, every commit reachable
//!   from `M` is read instead. An object a read commit names and the
//!   repository lacks (shallow boundary, partial clone, damage) is
//!   `missing-object`; nothing is treated as a root.
//! - Managed paths (`db/`, `trust/`) that `M` changes against `B`: every
//!   path that `M` keeps must be a regular blob of mode `100644` whose bytes
//!   re-dump to themselves. Under `db/` that is [`dump::classify`] plus
//!   [`vtx::write`] of the parsed file; under `trust/` only
//!   [`dump::TRUST_ANCHOR`] is allowed, and it must parse with
//!   [`vtx::parse_bytes`] and re-write to the same bytes. Anything else is
//!   `not-canonical`. When `M` changes no managed path the result carries
//!   `no-managed-change`, and every other check still runs.
//! - The range is `reachable(H) − reachable(B)` over all parents. More than
//!   [`MAX_MERGES`] commits with two or more parents in it is
//!   `too-many-merges`, and no merge is checked. A commit with more than two
//!   parents is `reject`.
//! - Every two-parent commit of the range, and `M`, must have exactly one
//!   merge base (a common ancestor that is not an ancestor of another
//!   common ancestor), and its `db/` tree must be, byte for byte, the
//!   engine merge of the base's and its parents' `db/` trees
//!   ([`merge::merge_check`], no finding and no unreadable entry);
//!   otherwise `reject`.
//!
//! A failure of the Git source itself (time-out, I/O, an error exit) is a
//! fault: exit 1, and nothing is decided from it.
//!
//! # Verdict file ([`Verdict`])
//!
//! UTF-8 without BOM, LF only, at most [`MAX_VERDICT_BYTES`] bytes, exactly
//! nine `key=value` lines in this order, no blank:
//!
//! ```text
//! v=1
//! B=<40 or 64 lower-case hex>
//! H=<as wide as B>
//! T=<M's tree, as wide as B>
//! result=pass|fail
//! exit=<0-6>
//! reasons=<- or reasons, comma-separated, byte order, no repeats, at most 16>
//! report=<64 lower-case hex or ->
//! t=<event time in ms, canonical decimal, 0 to i64::MAX>
//! ```
//!
//! `exit=0` if and only if `result=pass`; `exit=2` needs
//! `needs-owner-confirm` or `needs-maintainer-confirm`; `time-clamped` only
//! with `result=pass`; every reason is one of [`REASONS`]. `t` is the event
//! time the step judged and confirmed with (after the step's clamp), not the
//! `--now-ms` input. [`VERDICT_VECTORS`] are the shared vectors
//! of the writer and every reader.
//!
//! # Outer mapping ([`Cause`])
//!
//! | Cause | exit | reasons |
//! |---|---|---|
//! | [`Cause::Fault`] | 1 | — |
//! | [`Cause::BadOid`] | 5 | `bad-oid` |
//! | [`Cause::NoMerge`], [`Cause::ParentMismatch`], [`Cause::TooManyMerges`], [`Cause::MissingObject`], [`Cause::NotCanonical`], [`Cause::GrantExpiring`] | 4 | their own code |
//! | [`Cause::Mismerge`], [`Cause::Rejected`] | 4 | `reject` |
//! | [`Cause::NewPending`] 16 | 3 | `invariant` |
//! | [`Cause::NewPending`] 17 | 2 | `guard-unconfirmed`, `needs-owner-confirm` |
//! | [`Cause::NewPending`] 18, 19, 20, 21 | 4 | `grant-exceeded`, `bad-signature`, `guard-rejected`, `trust-broken` |
//! | [`Cause::NewPending`] 6 | 0 | `time-clamped` |
//! | [`Cause::NewPending`] any other kind | 4 | `reject` (no outer code: fails closed) |
//! | [`Cause::NeedsConfirm`] | 2 | the role codes |
//! | [`Cause::ConfirmLapsed`] (`confirmation-expired`, `confirmation-expiring`) | 2 | `guard-unconfirmed` and the role codes |
//! | [`Cause::Unconfirmed`] (a new 17 with the event's role) | 2 | `guard-unconfirmed` and the role codes |
//! | [`Cause::NoManagedChange`], [`Cause::StoreDiscarded`], [`Cause::TimeClamped`] | 0 | their own code |
//!
//! The exit is the largest of all causes. `time-clamped` is dropped unless
//! the exit is 0. With more than [`MAX_REASONS`] reasons, the codes of the
//! causes that decide the exit (with exit 2 these include the role codes)
//! are kept first, then the others in byte order fill up to the limit.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use crate::dump;
use crate::gitsrc::{BlobRead, Git, GitError, Oid};
use crate::merge::{self, Files, Options};
use crate::vtx;

/// Most commits with two or more parents in `reachable(H) − reachable(B)`.
pub const MAX_MERGES: usize = 16;
/// Most reasons in a verdict.
pub const MAX_REASONS: usize = 16;
/// Largest verdict file.
pub const MAX_VERDICT_BYTES: usize = 1024;
/// Longest reason code.
pub const MAX_REASON_LEN: usize = 32;

/// The closed list of reason codes, in byte order.
pub const REASONS: [&str; 23] = [
    "bad-base",
    "bad-oid",
    "bad-signature",
    "build-failed",
    "fetch-failed",
    "grant-exceeded",
    "grant-expiring",
    "guard-rejected",
    "guard-unconfirmed",
    "invariant",
    "missing-object",
    "needs-maintainer-confirm",
    "needs-owner-confirm",
    "no-managed-change",
    "no-merge",
    "no-verdict",
    "not-canonical",
    "parent-mismatch",
    "reject",
    "store-discarded",
    "time-clamped",
    "too-many-merges",
    "trust-broken",
];

/// Reasons only the workflow shell writes; the CLI never does.
pub const SHELL_REASONS: [&str; 4] = ["bad-base", "build-failed", "fetch-failed", "no-verdict"];

const OWNER: &str = "needs-owner-confirm";
const MAINTAINER: &str = "needs-maintainer-confirm";
const TIME_CLAMPED: &str = "time-clamped";
const MODE_REGULAR: u32 = 0o100_644;

// ---------------------------------------------------------------- causes

/// Who has to confirm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// `low`: a maintainer.
    Maintainer,
    /// `high`: the owner.
    Owner,
    /// `critical`: the owner and a maintainer.
    OwnerAndMaintainer,
    /// Not known: written as the owner, never as a maintainer.
    Unknown,
}

impl Role {
    fn codes(self) -> &'static [&'static str] {
        match self {
            Role::Maintainer => &[MAINTAINER],
            Role::Owner | Role::Unknown => &[OWNER],
            Role::OwnerAndMaintainer => &[MAINTAINER, OWNER],
        }
    }
}

/// One finding of a gate check, before the outer mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cause {
    /// The check could not run to the end: usage, I/O, a Git fault, a step
    /// that did not finish or is not wired.
    Fault,
    /// An object id of the wrong shape or width, or not a commit.
    BadOid,
    /// No candidate merge.
    NoMerge,
    /// `M`'s parents are not exactly `[B, H]`.
    ParentMismatch,
    /// More than [`MAX_MERGES`] merges in the range.
    TooManyMerges,
    /// An object the history names is missing.
    MissingObject,
    /// A managed file `M` keeps is not canonical.
    NotCanonical,
    /// A merge in the range or `M` is not the engine merge, has more than
    /// two parents, or has not exactly one merge base.
    Mismerge,
    /// `M` changes no managed path.
    NoManagedChange,
    /// The store did not pass the structure check; replayed from the root.
    StoreDiscarded,
    /// The step's time was clamped.
    TimeClamped,
    /// The step opens a new pending entry of this kind (replay codes 1 to 8,
    /// J1 codes 16 to 21).
    NewPending(u8),
    /// The step needs a confirmation.
    NeedsConfirm(Role),
    /// The step opens 17 (`GuardUnconfirmed`) and the event's own role
    /// confirms it: `guard-unconfirmed` with that role's code.
    Unconfirmed(Role),
    /// A confirmation that would count has lapsed or lapses within the CI
    /// margin (`confirmation-expired`, `confirmation-expiring`).
    ConfirmLapsed(Role),
    /// A grant expires within the CI margin.
    GrantExpiring,
    /// The step's judgement is `reject`.
    Rejected,
}

impl Cause {
    /// Exit code of this cause alone.
    #[must_use]
    pub fn exit(self) -> u8 {
        match self {
            Cause::Fault => 1,
            Cause::BadOid => 5,
            Cause::NoMerge
            | Cause::ParentMismatch
            | Cause::TooManyMerges
            | Cause::MissingObject
            | Cause::NotCanonical
            | Cause::Mismerge
            | Cause::GrantExpiring
            | Cause::Rejected => 4,
            Cause::NoManagedChange | Cause::StoreDiscarded | Cause::TimeClamped => 0,
            Cause::NewPending(6) => 0,
            Cause::NewPending(16) => 3,
            Cause::NewPending(17) | Cause::NeedsConfirm(_) | Cause::Unconfirmed(_) | Cause::ConfirmLapsed(_) => 2,
            Cause::NewPending(_) => 4,
        }
    }

    /// Outer reason codes of this cause alone.
    #[must_use]
    pub fn reasons(self) -> Vec<&'static str> {
        let one = |c: &'static str| vec![c];
        match self {
            Cause::Fault => Vec::new(),
            Cause::BadOid => one("bad-oid"),
            Cause::NoMerge => one("no-merge"),
            Cause::ParentMismatch => one("parent-mismatch"),
            Cause::TooManyMerges => one("too-many-merges"),
            Cause::MissingObject => one("missing-object"),
            Cause::NotCanonical => one("not-canonical"),
            Cause::Mismerge | Cause::Rejected => one("reject"),
            Cause::NoManagedChange => one("no-managed-change"),
            Cause::StoreDiscarded => one("store-discarded"),
            Cause::TimeClamped | Cause::NewPending(6) => one(TIME_CLAMPED),
            Cause::GrantExpiring => one("grant-expiring"),
            Cause::NewPending(16) => one("invariant"),
            Cause::NewPending(17) => vec!["guard-unconfirmed", OWNER],
            Cause::NewPending(18) => one("grant-exceeded"),
            Cause::NewPending(19) => one("bad-signature"),
            Cause::NewPending(20) => one("guard-rejected"),
            Cause::NewPending(21) => one("trust-broken"),
            Cause::NewPending(_) => one("reject"),
            Cause::NeedsConfirm(role) => role.codes().to_vec(),
            Cause::ConfirmLapsed(role) | Cause::Unconfirmed(role) => {
                let mut v = vec!["guard-unconfirmed"];
                v.extend_from_slice(role.codes());
                v
            }
        }
    }
}

/// Exit code and reasons of a set of causes (module docs).
#[must_use]
pub fn outer(causes: &BTreeSet<Cause>) -> (u8, Vec<String>) {
    let exit = causes.iter().map(|c| c.exit()).max().unwrap_or(0);
    let mut must: BTreeSet<&str> = BTreeSet::new();
    let mut rest: BTreeSet<&str> = BTreeSet::new();
    for c in causes {
        let to = if c.exit() == exit { &mut must } else { &mut rest };
        to.extend(c.reasons());
    }
    if exit != 0 {
        must.remove(TIME_CLAMPED);
        rest.remove(TIME_CLAMPED);
    }
    let mut out: BTreeSet<&str> = must.into_iter().take(MAX_REASONS).collect();
    for r in rest {
        if out.len() >= MAX_REASONS {
            break;
        }
        out.insert(r);
    }
    (exit, out.into_iter().map(str::to_owned).collect())
}

// ---------------------------------------------------------------- graph

/// What [`check_graph`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphCheck {
    /// `M`'s tree, once `M` was read.
    pub tree: Option<Oid>,
    /// The commits merge-checked: the two-parent commits of the range by
    /// id, then `M`. Empty when the checks did not get that far.
    pub merges: Vec<Oid>,
    /// Managed paths `M` changes against `B`, by path, and whether each is
    /// acceptable (deleted, or canonical).
    pub managed: Vec<(Vec<u8>, bool)>,
    /// The findings.
    pub causes: BTreeSet<Cause>,
}

struct Graph {
    index: HashMap<Oid, usize>,
    oids: Vec<Oid>,
    parents: Vec<Vec<usize>>,
}

impl Graph {
    fn intern(&mut self, oid: &Oid, queue: &mut VecDeque<usize>) -> usize {
        if let Some(i) = self.index.get(oid) {
            return *i;
        }
        let i = self.oids.len();
        self.index.insert(oid.clone(), i);
        self.oids.push(oid.clone());
        self.parents.push(Vec::new());
        queue.push_back(i);
        i
    }

    /// Every commit reachable from `tip` through all parents; `None` once
    /// more than `cap` commits are known (the walk stops there).
    fn load(git: &mut Git, tip: &Oid, cap: usize) -> Result<Option<Graph>, GitError> {
        let mut g = Graph {
            index: HashMap::new(),
            oids: Vec::new(),
            parents: Vec::new(),
        };
        let mut queue = VecDeque::new();
        g.intern(tip, &mut queue);
        while let Some(i) = queue.pop_front() {
            let raw = git.read_commit(&g.oid(i))?;
            let ps: Vec<usize> = raw.parents.iter().map(|p| g.intern(p, &mut queue)).collect();
            g.parents[i] = ps;
            if g.oids.len() > cap {
                return Ok(None);
            }
        }
        Ok(Some(g))
    }

    fn at(&self, oid: &Oid) -> Option<usize> {
        self.index.get(oid).copied()
    }

    /// The id of node `i` (always a node of this graph).
    fn oid(&self, i: usize) -> Oid {
        self.oids[i].clone()
    }

    fn parents_of(&self, i: usize) -> &[usize] {
        self.parents.get(i).map_or(&[], Vec::as_slice)
    }

    /// Reachable from `from` (inclusive), through all parents.
    fn reach(&self, from: &[usize]) -> Vec<bool> {
        let mut seen = vec![false; self.oids.len()];
        let mut stack: Vec<usize> = from.to_vec();
        while let Some(i) = stack.pop() {
            match seen.get_mut(i) {
                Some(s) if !*s => *s = true,
                _ => continue,
            }
            stack.extend_from_slice(self.parents_of(i));
        }
        seen
    }

    /// Best common ancestors of `a` and `b`: common ancestors that are not
    /// an ancestor of another common ancestor.
    fn merge_bases(&self, a: usize, b: usize) -> Vec<usize> {
        let ra = self.reach(&[a]);
        let rb = self.reach(&[b]);
        let common: Vec<usize> = (0..self.oids.len())
            .filter(|i| ra.get(*i) == Some(&true) && rb.get(*i) == Some(&true))
            .collect();
        let above: Vec<usize> = common.iter().flat_map(|c| self.parents_of(*c).iter().copied()).collect();
        let covered = self.reach(&above);
        common.into_iter().filter(|i| covered.get(*i) != Some(&true)).collect()
    }
}

/// The cause of a failed read: a missing object, an input id that is not
/// a commit, or a fault.
fn cause_of(e: &GitError, inputs: &[&Oid]) -> Cause {
    match e {
        GitError::Missing { .. } => Cause::MissingObject,
        GitError::NotCommit { oid } if inputs.iter().any(|o| o.to_hex() == *oid) => Cause::BadOid,
        GitError::NotCommit { .. } => Cause::MissingObject,
        _ => Cause::Fault,
    }
}

// ---------------------------------------------------------------- the window

/// Painted from the first side (`B`, or a merge's first parent).
const P1: u8 = 1;
/// Painted from the second side (`H`, or a merge's second parent).
const P2: u8 = 2;
/// Below a commit both sides reach.
const STALE: u8 = 4;

/// Commits read by the window walks, each read once: parents and committer
/// time.
#[derive(Default)]
struct Reads {
    commits: HashMap<Oid, (Vec<Oid>, i64)>,
}

impl Reads {
    fn get(&mut self, git: &mut Git, oid: &Oid) -> Result<(Vec<Oid>, i64), GitError> {
        if let Some(c) = self.commits.get(oid) {
            return Ok(c.clone());
        }
        let raw = git.read_commit(oid)?;
        let c = (raw.parents, raw.committer_secs);
        self.commits.insert(oid.clone(), c.clone());
        Ok(c)
    }
}

/// What a window walk painted.
struct Painted {
    /// Every commit the walk took out of the queue, with its final paint.
    flags: HashMap<Oid, u8>,
    /// Commits taken out with both paints before anything above them had
    /// both: the candidate merge bases.
    bases: Vec<Oid>,
    /// The paint is exact: every edge the walk read runs to a parent no
    /// newer than its child, and the walk stopped only below every commit
    /// it painted from one side. Otherwise the caller reads the whole graph.
    exact: bool,
}

/// Git's merge-base painting from `a` (paint [`P1`]) and `b` ([`P2`]),
/// newest committer time first (insertion order among equal times): a
/// commit that gains a paint is queued again, and a commit both sides
/// reach passes [`STALE`] down. It stops once every queued commit is stale
/// and strictly older than every commit it painted from one side only;
/// then nothing it did not read is reachable from one side only, provided
/// committer times never rise from a child to its parent. A walk that
/// reads such an edge is not exact ([`Painted::exact`]). So the window is
/// the commits newer than the fork point, plus one parent per edge: it does
/// not grow with the history below the fork.
fn paint(git: &mut Git, reads: &mut Reads, a: &Oid, b: &Oid) -> Result<Painted, GitError> {
    let mut flags: HashMap<Oid, u8> = HashMap::new();
    let mut done: HashMap<Oid, u8> = HashMap::new();
    let mut queued: HashMap<Oid, (i64, u64)> = HashMap::new();
    let mut heap: std::collections::BinaryHeap<(i64, std::cmp::Reverse<u64>, Oid)> = std::collections::BinaryHeap::new();
    let mut seq = 0u64;
    let mut exact = true;
    let mut bases = Vec::new();
    let mut push = |oid: &Oid, time: i64, heap: &mut std::collections::BinaryHeap<(i64, std::cmp::Reverse<u64>, Oid)>, queued: &mut HashMap<Oid, (i64, u64)>| {
        if queued.contains_key(oid) {
            return;
        }
        seq += 1;
        queued.insert(oid.clone(), (time, seq));
        heap.push((time, std::cmp::Reverse(seq), oid.clone()));
    };
    for (oid, f) in [(a, P1), (b, P2)] {
        let (_, t) = reads.get(git, oid)?;
        *flags.entry(oid.clone()).or_insert(0) |= f;
        push(oid, t, &mut heap, &mut queued);
    }
    loop {
        let stale_only = queued.keys().all(|o| flags.get(o).is_some_and(|f| f & STALE != 0));
        if stale_only {
            let newest = queued.values().map(|(t, _)| *t).max();
            let one_side = done.iter().filter(|(_, f)| **f & STALE == 0 && (**f & (P1 | P2)) != (P1 | P2));
            let oldest_one_side = one_side.filter_map(|(o, _)| reads.commits.get(o).map(|(_, t)| *t)).min();
            match (newest, oldest_one_side) {
                (None, _) => break,
                (Some(n), Some(o)) if n < o => break,
                (Some(_), None) => break,
                _ => {}
            }
        }
        let Some((time, _, oid)) = heap.pop() else { break };
        queued.remove(&oid);
        let mut f = flags.get(&oid).copied().unwrap_or(0);
        if done.get(&oid) == Some(&f) {
            continue;
        }
        if f & (P1 | P2) == (P1 | P2) && f & STALE == 0 {
            bases.push(oid.clone());
            f |= STALE;
            flags.insert(oid.clone(), f);
        }
        done.insert(oid.clone(), f);
        let (parents, _) = reads.get(git, &oid)?;
        for p in &parents {
            let (_, pt) = reads.get(git, p)?;
            if pt > time {
                exact = false;
            }
            let have = flags.entry(p.clone()).or_insert(0);
            if *have & f == f {
                continue;
            }
            *have |= f;
            push(p, pt, &mut heap, &mut queued);
        }
    }
    let flags = done
        .into_keys()
        .map(|o| {
            let f = flags.get(&o).copied().unwrap_or(0);
            (o, f)
        })
        .collect();
    Ok(Painted { flags, bases, exact })
}

/// The window answers of a gate check: the merges of
/// `reachable(H) − reachable(B)` (sorted by id), and the single merge base
/// of each merge to check; `None` when the window walk is not exact and
/// the whole graph must answer.
struct Window {
    range_merges: Vec<Oid>,
    /// Each merge to check: `[base, first parent, second parent]`, or
    /// `None` when it has more than two parents.
    bases: HashMap<Oid, Option<[Oid; 3]>>,
}

fn window(git: &mut Git, base: &Oid, head: &Oid, merge: &Oid) -> Result<Option<Window>, GitError> {
    let mut reads = Reads::default();
    let range = paint(git, &mut reads, base, head)?;
    if !range.exact {
        return Ok(None);
    }
    let mut range_merges = Vec::new();
    for (oid, f) in &range.flags {
        if f & (P1 | P2) == P2 && reads.get(git, oid)?.0.len() >= 2 {
            range_merges.push(oid.clone());
        }
    }
    range_merges.sort();
    let mut bases = HashMap::new();
    if range_merges.len() > MAX_MERGES {
        return Ok(Some(Window { range_merges, bases }));
    }
    for x in range_merges.iter().chain(std::iter::once(merge)) {
        let (parents, _) = reads.get(git, x)?;
        let [p1, p2] = parents.as_slice() else {
            bases.insert(x.clone(), None);
            continue;
        };
        let painted = paint(git, &mut reads, p1, p2)?;
        if !painted.exact || painted.bases.len() != 1 {
            // Not exact, or not exactly one candidate (none, or a criss-cross
            // or a redundant one): the whole graph answers.
            return Ok(None);
        }
        let Some(b) = painted.bases.into_iter().next() else { return Ok(None) };
        bases.insert(x.clone(), Some([b, p1.clone(), p2.clone()]));
    }
    Ok(Some(Window { range_merges, bases }))
}

/// Checks the Git side of a gate check (module docs). Reads only; never
/// fails: a failed read is a [`Cause`].
///
/// The range and the merge bases come from a window walk ([`paint`]) that
/// reads only the commits newer than the fork point; a
/// window that is not exact (a committer time that rises from a child to
/// its parent on a read edge, or not exactly one merge-base candidate)
/// falls back to reading every commit reachable from `M`. A commit the
/// window reads and the repository lacks is `missing-object` either way.
pub fn check_graph(git: &mut Git, base: &Oid, head: &Oid, merge: &Oid) -> GraphCheck {
    check_graph_capped(git, base, head, merge, MAX_GRAPH_COMMITS)
}

/// Most commits the whole-graph fallback of [`check_graph`] reads; past it
/// the check is [`Cause::Fault`].
pub const MAX_GRAPH_COMMITS: usize = 200_000;

/// [`check_graph`] with another bound on the whole-graph fallback (tests).
#[doc(hidden)]
#[must_use]
pub fn check_graph_capped(git: &mut Git, base: &Oid, head: &Oid, merge: &Oid, cap: usize) -> GraphCheck {
    let mut out = GraphCheck::default();
    let width = git.format().id_len();
    if [base, head, merge].iter().any(|o| o.as_bytes().len() != width) {
        out.causes.insert(Cause::BadOid);
        return out;
    }
    let inputs = [base, head, merge];
    let m = match git.read_commit(merge) {
        Ok(m) => m,
        Err(e) => {
            out.causes.insert(cause_of(&e, &inputs));
            return out;
        }
    };
    out.tree = Some(m.tree.clone());
    if m.parents.len() != 2 || m.parents.first() != Some(base) || m.parents.get(1) != Some(head) {
        out.causes.insert(Cause::ParentMismatch);
        return out;
    }
    let win = match window(git, base, head, merge) {
        Ok(w) => w,
        Err(e) => {
            out.causes.insert(cause_of(&e, &inputs));
            return out;
        }
    };
    let Some(win) = win else {
        return check_graph_whole(git, [base, head, merge], &m, cap, out);
    };
    if let Err(c) = check_managed(git, &m, &mut out) {
        out.causes.insert(c);
        return out;
    }
    if win.range_merges.len() > MAX_MERGES {
        out.causes.insert(Cause::TooManyMerges);
        return out;
    }
    let mut blobs: HashMap<Oid, Option<Vec<u8>>> = HashMap::new();
    for x in win.range_merges.iter().chain(std::iter::once(merge)) {
        out.merges.push(x.clone());
        let Some(Some([b, p1, p2])) = win.bases.get(x) else {
            out.causes.insert(Cause::Mismerge);
            continue;
        };
        match merge_is_engine_merge_of(git, [b, p1, p2, x], &mut blobs) {
            Ok(true) => {}
            Ok(false) => {
                out.causes.insert(Cause::Mismerge);
            }
            Err(e) => {
                out.causes.insert(cause_of(&e, &[]));
                return out;
            }
        }
    }
    out
}

/// [`check_graph`] on every commit reachable from `M` (the fallback of a
/// window that is not exact).
fn check_graph_whole(git: &mut Git, [base, head, merge]: [&Oid; 3], m: &crate::gitsrc::RawCommit, cap: usize, mut out: GraphCheck) -> GraphCheck {
    let inputs = [base, head, merge];
    let graph = match Graph::load(git, merge, cap) {
        Ok(Some(g)) => g,
        // The whole-graph walk is bounded; past the cap the check is a
        // fault, never an unbounded read.
        Ok(None) => {
            out.causes.insert(Cause::Fault);
            return out;
        }
        Err(e) => {
            out.causes.insert(cause_of(&e, &inputs));
            return out;
        }
    };
    if let Err(c) = check_managed(git, m, &mut out) {
        out.causes.insert(c);
        return out;
    }
    let (Some(bi), Some(hi), Some(mi)) = (graph.at(base), graph.at(head), graph.at(merge)) else {
        out.causes.insert(Cause::Fault);
        return out;
    };
    let rb = graph.reach(&[bi]);
    let rh = graph.reach(&[hi]);
    let mut range_merges: Vec<usize> = (0..graph.oids.len())
        .filter(|i| rh.get(*i) == Some(&true) && rb.get(*i) != Some(&true) && graph.parents_of(*i).len() >= 2)
        .collect();
    range_merges.sort_by_key(|i| graph.oid(*i));
    if range_merges.len() > MAX_MERGES {
        out.causes.insert(Cause::TooManyMerges);
        return out;
    }
    let mut blobs: HashMap<Oid, Option<Vec<u8>>> = HashMap::new();
    for x in range_merges.into_iter().chain(std::iter::once(mi)) {
        out.merges.push(graph.oid(x));
        let &[p1, p2] = graph.parents_of(x) else {
            out.causes.insert(Cause::Mismerge);
            continue;
        };
        let bases = graph.merge_bases(p1, p2);
        let &[b] = bases.as_slice() else {
            out.causes.insert(Cause::Mismerge);
            continue;
        };
        let [b, p1, p2, x] = [b, p1, p2, x].map(|i| graph.oid(i));
        match merge_is_engine_merge_of(git, [&b, &p1, &p2, &x], &mut blobs) {
            Ok(true) => {}
            Ok(false) => {
                out.causes.insert(Cause::Mismerge);
            }
            Err(e) => {
                out.causes.insert(cause_of(&e, &[]));
                return out;
            }
        }
    }
    out
}

/// Whether `x`'s `db/` tree is exactly the engine merge of `b`, `p1`, `p2`.
/// Only the `db/` paths where `p1`, `p2`, or `x` differs from `b` are read
/// and merged: a file the four trees share merges to
/// itself, and listing or reading every file would grow with the history
/// (a session header file per step). Each such entry must be a blob of
/// mode `100644` or `100755` at a UTF-8 path. A record a shared file and a
/// changed file of one tree both hold is not looked for here; for `M` the
/// replay of the candidate step finds it (`DuplicateId`).
fn merge_is_engine_merge_of(git: &mut Git, [b, p1, p2, x]: [&Oid; 4], blobs: &mut HashMap<Oid, Option<Vec<u8>>>) -> Result<bool, GitError> {
    type Entry = Option<(u32, Oid)>;
    // The paths where a side differs from the base, with the base's entry
    // and each side's (one `diff-tree` per side, never a whole listing).
    let mut base: BTreeMap<String, Entry> = BTreeMap::new();
    let mut sides: Vec<BTreeMap<String, Entry>> = vec![BTreeMap::new(); 3];
    for (i, c) in [p1, p2, x].into_iter().enumerate() {
        for ch in git.diff_db(b, c)? {
            let Ok(path) = String::from_utf8(ch.path.clone()) else { return Ok(false) };
            let old = (!ch.old_oid.is_zero()).then(|| (ch.old_mode, ch.old_oid.clone()));
            let new = (!ch.new_oid.is_zero()).then(|| (ch.new_mode, ch.new_oid.clone()));
            base.insert(path.clone(), old);
            sides[i].insert(path, new);
        }
    }
    let mut lists: Vec<BTreeMap<String, (u32, Oid)>> = Vec::with_capacity(4);
    for i in 0..4 {
        let mut m = BTreeMap::new();
        for (path, b_entry) in &base {
            let e = if i == 0 { b_entry.clone() } else { sides[i - 1].get(path).cloned().unwrap_or_else(|| b_entry.clone()) };
            if let Some((mode, oid)) = e {
                if mode != MODE_REGULAR && mode != 0o100_755 {
                    return Ok(false);
                }
                m.insert(path.clone(), (mode, oid));
            }
        }
        lists.push(m);
    }
    let changed: Vec<String> = base.keys().cloned().collect();
    let mut trees = Vec::with_capacity(4);
    for m in &lists {
        let mut files = Files::new();
        for p in &changed {
            let Some((mode, oid)) = m.get(p) else { continue };
            if !blobs.contains_key(oid) {
                let got = match git.read_blob(*mode, oid)? {
                    BlobRead::Bytes(bytes) => Some(bytes),
                    BlobRead::Bad(_) => None,
                };
                blobs.insert(oid.clone(), got);
            }
            match blobs.get(oid) {
                Some(Some(bytes)) => {
                    files.insert(p.clone(), bytes.clone());
                }
                _ => return Ok(false),
            }
        }
        trees.push(files);
    }
    let [tb, to, tt, ta] = trees.as_slice() else {
        return Ok(false);
    };
    Ok(matches!(merge::merge_check(tb, to, tt, ta, &Options::default()), Ok(f) if f.is_empty()))
}

/// The managed paths `m` changes against its first parent (`B`), each
/// judged; `no-managed-change` when there is none.
fn check_managed(git: &mut Git, m: &crate::gitsrc::RawCommit, out: &mut GraphCheck) -> Result<(), Cause> {
    let changes = git.changes(m).map_err(|e| cause_of(&e, &[]))?;
    if changes.is_empty() {
        out.causes.insert(Cause::NoManagedChange);
    }
    for ch in changes {
        let ok = if ch.is_delete() {
            true
        } else {
            match canonical_blob(git, &ch.path, ch.new_mode, &ch.new_oid) {
                Ok(ok) => ok,
                Err(e) => return Err(cause_of(&e, &[])),
            }
        };
        if !ok {
            out.causes.insert(Cause::NotCanonical);
        }
        out.managed.push((ch.path, ok));
    }
    Ok(())
}

/// Whether a managed blob is canonical (module docs).
fn canonical_blob(git: &mut Git, path: &[u8], mode: u32, oid: &Oid) -> Result<bool, GitError> {
    let Ok(text) = std::str::from_utf8(path) else {
        return Ok(false);
    };
    let trust = text.starts_with("trust/");
    if mode != MODE_REGULAR || (trust && text != dump::TRUST_ANCHOR) || (!trust && dump::parse_path(text).is_none()) {
        return Ok(false);
    }
    let BlobRead::Bytes(bytes) = git.read_blob(mode, oid)? else {
        return Ok(false);
    };
    Ok(is_canonical_file(text, &bytes))
}

/// Whether `bytes` at the managed path `path` re-dump to themselves:
/// [`dump::classify`] then [`vtx::write`] under `db/`;
/// [`vtx::parse_bytes`] then [`vtx::write`] for [`dump::TRUST_ANCHOR`].
/// Any other path is not canonical.
#[must_use]
pub fn is_canonical_file(path: &str, bytes: &[u8]) -> bool {
    let parsed = if path == dump::TRUST_ANCHOR {
        vtx::parse_bytes(bytes).ok()
    } else if path.starts_with("db/") {
        dump::classify(path, bytes).ok().map(|f| f.dump)
    } else {
        None
    };
    parsed.is_some_and(|d| vtx::write(&d).is_ok_and(|w| w.as_bytes() == bytes))
}

// ---------------------------------------------------------------- verdict

/// Why a verdict file was refused, or could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictError(pub &'static str);

impl std::fmt::Display for VerdictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bad verdict: {}", self.0)
    }
}

impl std::error::Error for VerdictError {}

/// One verdict file (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// `B`.
    pub base: Oid,
    /// `H`.
    pub head: Oid,
    /// `M`'s tree; all zero when `M` was not read.
    pub tree: Oid,
    /// Exit code, 0 to 6.
    pub exit: u8,
    /// Reasons in byte order.
    pub reasons: Vec<String>,
    /// `report_hash`, when there is a report.
    pub report: Option<[u8; 32]>,
    /// Event time in ms.
    pub t_ms: i64,
}

impl Verdict {
    /// The verdict of a set of causes ([`outer`]).
    #[must_use]
    pub fn from_causes(base: Oid, head: Oid, tree: Oid, causes: &BTreeSet<Cause>, report: Option<[u8; 32]>, t_ms: i64) -> Verdict {
        let (exit, reasons) = outer(causes);
        Verdict {
            base,
            head,
            tree,
            exit,
            reasons,
            report,
            t_ms,
        }
    }

    /// `pass` or `fail`.
    #[must_use]
    pub fn result(&self) -> &'static str {
        if self.exit == 0 { "pass" } else { "fail" }
    }

    /// Whether the reasons hold `code`.
    #[must_use]
    pub fn has(&self, code: &str) -> bool {
        self.reasons.iter().any(|r| r == code)
    }

    fn check(&self) -> Result<(), VerdictError> {
        let w = self.base.as_bytes().len();
        if self.head.as_bytes().len() != w || self.tree.as_bytes().len() != w {
            return Err(VerdictError("width"));
        }
        if self.exit > 6 {
            return Err(VerdictError("exit"));
        }
        if self.reasons.len() > MAX_REASONS {
            return Err(VerdictError("reasons-count"));
        }
        for r in &self.reasons {
            if !REASONS.contains(&r.as_str()) {
                return Err(VerdictError("reason-unknown"));
            }
        }
        if self.reasons.windows(2).any(|p| p.first() >= p.get(1)) {
            return Err(VerdictError("reasons-order"));
        }
        if self.exit == 2 && !self.has(OWNER) && !self.has(MAINTAINER) {
            return Err(VerdictError("exit2-role"));
        }
        if self.exit != 0 && self.has(TIME_CLAMPED) {
            return Err(VerdictError("time-clamped-fail"));
        }
        if self.t_ms < 0 {
            return Err(VerdictError("t"));
        }
        Ok(())
    }

    /// The file bytes.
    ///
    /// # Errors
    ///
    /// When the verdict breaks a rule of the module docs.
    pub fn encode(&self) -> Result<Vec<u8>, VerdictError> {
        self.check()?;
        let reasons = if self.reasons.is_empty() { "-".to_owned() } else { self.reasons.join(",") };
        let report = self.report.map_or_else(|| "-".to_owned(), |r| hex(&r));
        let text = format!(
            "v=1\nB={}\nH={}\nT={}\nresult={}\nexit={}\nreasons={reasons}\nreport={report}\nt={}\n",
            self.base.to_hex(),
            self.head.to_hex(),
            self.tree.to_hex(),
            self.result(),
            self.exit,
            self.t_ms
        );
        if text.len() > MAX_VERDICT_BYTES {
            return Err(VerdictError("size"));
        }
        Ok(text.into_bytes())
    }

    /// Parses a verdict file strictly: length, then line count, then each
    /// line against its anchored shape, then the rules between lines.
    ///
    /// # Errors
    ///
    /// The first rule the bytes break.
    pub fn parse(bytes: &[u8]) -> Result<Verdict, VerdictError> {
        if bytes.len() > MAX_VERDICT_BYTES {
            return Err(VerdictError("size"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| VerdictError("utf8"))?;
        let body = text.strip_suffix('\n').ok_or(VerdictError("final-newline"))?;
        let lines: Vec<&str> = body.split('\n').collect();
        let [l1, l2, l3, l4, l5, l6, l7, l8, l9] = lines.as_slice() else {
            return Err(VerdictError("line-count"));
        };
        if *l1 != "v=1" {
            return Err(VerdictError("v"));
        }
        let oid = |line: &str, key: &str| {
            line.strip_prefix(key)
                .and_then(Oid::from_hex)
                .ok_or(VerdictError("oid"))
        };
        let base = oid(l2, "B=")?;
        let head = oid(l3, "H=")?;
        let tree = oid(l4, "T=")?;
        let result = match *l5 {
            "result=pass" => true,
            "result=fail" => false,
            _ => return Err(VerdictError("result")),
        };
        let exit = match l6.strip_prefix("exit=").map(str::as_bytes) {
            Some(&[d @ b'0'..=b'6']) => d - b'0',
            _ => return Err(VerdictError("exit")),
        };
        let list = l7.strip_prefix("reasons=").ok_or(VerdictError("reasons"))?;
        let reasons: Vec<String> = if list == "-" {
            Vec::new()
        } else {
            let parts: Vec<&str> = list.split(',').collect();
            if parts.iter().any(|p| !is_reason_token(p)) {
                return Err(VerdictError("reasons"));
            }
            parts.into_iter().map(str::to_owned).collect()
        };
        let report = match l8.strip_prefix("report=") {
            Some("-") => None,
            Some(h) => Some(unhex32(h).ok_or(VerdictError("report"))?),
            None => return Err(VerdictError("report")),
        };
        let t_ms = l9
            .strip_prefix("t=")
            .and_then(canonical_decimal)
            .ok_or(VerdictError("t"))?;
        let v = Verdict {
            base,
            head,
            tree,
            exit,
            reasons,
            report,
            t_ms,
        };
        v.check()?;
        if result != (exit == 0) {
            return Err(VerdictError("result-exit"));
        }
        Ok(v)
    }
}

/// `[a-z0-9][a-z0-9-]{0,31}`.
fn is_reason_token(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.len() <= MAX_REASON_LEN
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// `0` or `[1-9][0-9]*`, at most `i64::MAX`.
#[must_use]
pub fn canonical_decimal(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b.first() == Some(&b'0')) {
        return None;
    }
    s.parse().ok()
}

fn hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(char::from(HEX[usize::from(x >> 4)]));
        s.push(char::from(HEX[usize::from(x & 15)]));
    }
    s
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(b.chunks(2)) {
        *o = (digit(*pair.first()?)? << 4) | digit(*pair.get(1)?)?;
    }
    Some(out)
}

/// Shared verdict vectors: name, bytes, and whether a reader must accept
/// them. The CLI writer's tests, the engine's tests, and the report job's
/// parser all run these.
#[doc(hidden)]
pub const VERDICT_VECTORS: &[(&str, &[u8], bool)] = &[
    (
        "pass-minimal",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1700000000000\n",
        true,
    ),
    (
        "pass-sha256",
        b"v=1\nB=1111111111111111111111111111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=no-managed-change\nreport=-\nt=0\n",
        true,
    ),
    (
        "pass-report-clamped",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=store-discarded,time-clamped\nreport=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\nt=9223372036854775807\n",
        true,
    ),
    (
        "fail-owner",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=2\nreasons=guard-unconfirmed,needs-owner-confirm\nreport=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\nt=1\n",
        true,
    ),
    (
        "fail-critical",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=2\nreasons=needs-maintainer-confirm,needs-owner-confirm\nreport=-\nt=1\n",
        true,
    ),
    (
        "fail-reject",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=missing-object,parent-mismatch,reject\nreport=-\nt=1\n",
        true,
    ),
    (
        "fail-fault",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=0000000000000000000000000000000000000000\nresult=fail\nexit=1\nreasons=-\nreport=-\nt=5\n",
        true,
    ),
    (
        "fail-invariant",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=3\nreasons=invariant\nreport=-\nt=5\n",
        true,
    ),
    (
        "fail-shell-bad-base",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=0000000000000000000000000000000000000000\nresult=fail\nexit=5\nreasons=bad-base\nreport=-\nt=5\n",
        true,
    ),
    (
        "fail-exit6",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=6\nreasons=-\nreport=-\nt=5\n",
        true,
    ),
    (
        "fail-sixteen",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=bad-signature,grant-exceeded,grant-expiring,guard-rejected,guard-unconfirmed,invariant,missing-object,needs-maintainer-confirm,needs-owner-confirm,no-managed-change,no-merge,not-canonical,parent-mismatch,reject,too-many-merges,trust-broken\nreport=-\nt=5\n",
        true,
    ),
    ("empty", b"", false),
    (
        "no-final-newline",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1",
        false,
    ),
    (
        "ten-lines",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n\n",
        false,
    ),
    (
        "eight-lines",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\n",
        false,
    ),
    (
        "crlf",
        b"v=1\r\nB=1111111111111111111111111111111111111111\r\nH=2222222222222222222222222222222222222222\r\nT=3333333333333333333333333333333333333333\r\nresult=pass\r\nexit=0\r\nreasons=-\r\nreport=-\r\nt=1\r\n",
        false,
    ),
    (
        "bom",
        b"\xef\xbb\xbfv=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "blank-in-line",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1 \n",
        false,
    ),
    (
        "mixed-width-head",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "mixed-width-tree",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "short-oid",
        b"v=1\nB=111111111111111111111111111111111111111\nH=222222222222222222222222222222222222222\nT=333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "upper-oid",
        b"v=1\nB=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "keys-swapped",
        b"v=1\nH=2222222222222222222222222222222222222222\nB=1111111111111111111111111111111111111111\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "v2",
        b"v=2\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "pass-with-exit4",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=4\nreasons=reject\nreport=-\nt=1\n",
        false,
    ),
    (
        "fail-with-exit0",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=0\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "exit7",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=7\nreasons=-\nreport=-\nt=1\n",
        false,
    ),
    (
        "exit2-no-role",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=2\nreasons=guard-unconfirmed\nreport=-\nt=1\n",
        false,
    ),
    (
        "clamped-on-fail",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=reject,time-clamped\nreport=-\nt=1\n",
        false,
    ),
    (
        "reasons-unsorted",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=reject,missing-object\nreport=-\nt=1\n",
        false,
    ),
    (
        "reasons-repeated",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=reject,reject\nreport=-\nt=1\n",
        false,
    ),
    (
        "reason-unknown",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=mismerge\nreport=-\nt=1\n",
        false,
    ),
    (
        "reasons-empty",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=\nreport=-\nt=1\n",
        false,
    ),
    (
        "reasons-seventeen",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=fail\nexit=4\nreasons=bad-signature,grant-exceeded,grant-expiring,guard-rejected,guard-unconfirmed,invariant,missing-object,needs-maintainer-confirm,needs-owner-confirm,no-managed-change,no-merge,not-canonical,parent-mismatch,reject,store-discarded,too-many-merges,trust-broken\nreport=-\nt=1\n",
        false,
    ),
    (
        "report-short",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=abcdef\nt=1\n",
        false,
    ),
    (
        "report-upper",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789\nt=1\n",
        false,
    ),
    (
        "t-negative",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=-1\n",
        false,
    ),
    (
        "t-empty",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=\n",
        false,
    ),
    (
        "t-leading-zero",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=01\n",
        false,
    ),
    (
        "t-overflow",
        b"v=1\nB=1111111111111111111111111111111111111111\nH=2222222222222222222222222222222222222222\nT=3333333333333333333333333333333333333333\nresult=pass\nexit=0\nreasons=-\nreport=-\nt=9223372036854775808\n",
        false,
    ),
];
