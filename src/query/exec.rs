// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The brute-force executor: walks the table's prolly tree, reads
//! every record, drops the invisible ones, and tests the rest one by one.
//! It is the reference every index path must agree with.
//!
//! # Two interfaces
//!
//! - **Queries** ([`query`], [`run`], [`execute`], [`read_one`]): what
//!   leaves the store. Visibility is always the authoritative one,
//!   [`ReplayHolds`] (versions held by open `PurgeHeld` entries; nothing
//!   without replay state); the caller cannot loosen it. Answers say only
//!   *whether* the table has hidden rows in the snapshot (`has_hidden`),
//!   never how many, so a count difference cannot point at a hidden row.
//! - **Owner** ([`owner`]): the local owner's diagnostics and tests. Takes
//!   any [`Visibility`] and also returns the exact number of hidden rows.
//!
//! # Visibility
//!
//! A version is invisible when the store now holds its masked form, or
//! when the visibility provider names it as held. An invisible row does
//! not exist for a query: no predicate hits it, `not` leaves it out, it is
//! not counted or grouped. As-of queries use the visibility of now, and
//! "now" is the storage snapshot the query runs on: open a new one for
//! every query (as [`query`] does) and carry only the commit hash from page
//! to page. A direct read by id ([`read_one`]) returns
//! [`crate::Error::Purged`] for a masked version and the record marked
//! `held` for a held one.
//!
//! # Snapshots
//!
//! `as of commit` reads that commit; `time` takes the newest commit of the
//! head's first-parent chain at or before it; `tag NAME` reads the
//! reference `tag/NAME`; `seal` and `git` ask a [`Providers`]. A missing
//! commit or reference is [`crate::Error::NotFound`]. `time` and
//! `session =` rely on the history tables being in step with the head
//! (writers go through `history::step`/`switch`).
//!
//! # Paging
//!
//! Rows come by id in byte order. `after V` keeps ids strictly greater than
//! `V` (`V` need not exist). A page holds at most `limit` rows; when more
//! match, `next_after` is the last id on the page. The cursor holds no
//! segment, row number, transaction, or store id: pass `snapshot` back as
//! `as of commit` to page through one fixed commit. The brute-force path
//! reads the whole table on every page, so a damaged record anywhere in
//! the table fails every page.
//!
//! # Session
//!
//! `session = H`: the current version of the row (in the snapshot) was
//! written by a commit whose record session is `H`. The snapshot must be a
//! commit on the head's first-parent chain (`Unsupported` otherwise, even
//! when the table is empty); a store with no commit has no rows.
//! Candidates come from the session index; each is checked with
//! [`history::version_at`] against the version on the tree.
//!
//! # Order of errors
//!
//! Parse, then snapshot, then the table (`UnknownTable` when the table has
//! no root and no spec), then the spec (its roles and versions), then bind,
//! then capabilities and the scan.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use super::ast::{Arg, At, Capability, Span, parse};
use super::bind::{Bound, BoundExpr, BoundPred, Key, Shape, field_keys, ordered_value, text_columns};
use super::lit;
use super::spec::{IndexSpec, SpecSource};
use super::{ErrorKind, Failure, MAX_GROUPS, QueryError};
use crate::ce::Value;
use crate::commit;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hashing::StoreNodes;
use crate::history;
use crate::prolly;
use crate::record::Record;
use crate::refs;
use crate::simhash::SIMHASH_VERSION;
use crate::storage::{BackendRead, ObjKind, Repr};
use crate::text::{self, NORMALIZE_VERSION};

/// Which versions are held out of queries, beyond masked ones.
pub trait Visibility {
    /// Stable name of this provider (part of the index stamp).
    fn id(&self) -> &str;
    /// Versions held now. An error fails the query; it never means "none".
    fn held(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>>;
}

/// Nothing is held. Only for [`owner`] calls and tests: queries always use
/// [`ReplayHolds`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHolds;

impl Visibility for NoHolds {
    fn id(&self) -> &str {
        "none"
    }

    fn held(&self, _: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        Ok(BTreeSet::new())
    }
}

/// The authoritative visibility: versions named by open `PurgeHeld`
/// entries of the replay state ([`crate::replay::held_versions`]); nothing
/// when the store has no replay state.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReplayHolds;

impl Visibility for ReplayHolds {
    fn id(&self) -> &str {
        "replay-held/1"
    }

    fn held(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        crate::replay::held_versions(r)
    }
}

/// Answers for capabilities that need data outside the record: claims,
/// reference status, families, seals, and Git revisions.
///
/// A provider sees the same storage view as the query and the versions
/// held from it (`held`; masked versions are those whose stored form is
/// masked). It must not use a held or masked version as evidence for any
/// answer, including relations that select other, visible rows. It checks
/// its arguments and reports mistakes as [`Failure::Query`] at the
/// argument's span.
pub trait Providers {
    /// Whether `cap` has a provider. Without one, a query using it is
    /// `Unsupported`, never an empty set.
    fn supports(&self, cap: Capability) -> bool;
    /// Ids of `table` in `snap` that `cap(args)` selects.
    fn ids(
        &self,
        r: &dyn BackendRead,
        snap: &Snapshot,
        table: &str,
        cap: Capability,
        args: &[Arg],
        held: &BTreeSet<Hash>,
    ) -> std::result::Result<BTreeSet<String>, Failure>;
    /// The commit `as of seal` or `as of git` names.
    fn resolve(&self, r: &dyn BackendRead, at: &At, span: Span) -> std::result::Result<Hash, Failure>;
}

/// No capability has a provider.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoProviders;

impl Providers for NoProviders {
    fn supports(&self, _: Capability) -> bool {
        false
    }

    fn ids(
        &self,
        _: &dyn BackendRead,
        _: &Snapshot,
        _: &str,
        cap: Capability,
        _: &[Arg],
        _: &BTreeSet<Hash>,
    ) -> std::result::Result<BTreeSet<String>, Failure> {
        Err(qerr(ErrorKind::Unsupported, (0, 0), format!("no provider for `{}`", cap.name())))
    }

    fn resolve(&self, _: &dyn BackendRead, _: &At, span: Span) -> std::result::Result<Hash, Failure> {
        Err(qerr(ErrorKind::Unsupported, span, "no provider"))
    }
}

/// What a query needs besides the store.
#[derive(Clone, Copy)]
pub struct Context<'a> {
    /// Index specs.
    pub specs: &'a dyn SpecSource,
    /// Cross-line capabilities.
    pub providers: &'a dyn Providers,
}

/// The commit a query reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The commit ([`Hash::ZERO`] for a store that never committed).
    pub commit: Hash,
    /// Its database root ([`Hash::ZERO`] when there is no commit).
    pub db_root: Hash,
    /// Whether it is the head of the view.
    pub head: bool,
}

/// One row of a page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// Id.
    pub id: String,
    /// Record hash of the version read.
    pub version: Hash,
    /// The record.
    pub record: Record,
}

/// A page of rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Rows, ids ascending.
    pub rows: Vec<Row>,
    /// Last id on the page when more rows match; `None` on the last page.
    pub next_after: Option<String>,
    /// The commit read.
    pub snapshot: Hash,
    /// The table has hidden rows in the snapshot (independent of the
    /// condition).
    pub has_hidden: bool,
}

/// A count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    /// Matching visible rows.
    pub count: u64,
    /// The commit read.
    pub snapshot: Hash,
    /// The table has hidden rows in the snapshot.
    pub has_hidden: bool,
}

/// One group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// One key per group field, in `group by` order.
    pub keys: Vec<Key>,
    /// Rows with that combination.
    pub count: u64,
}

/// Grouped counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Groups {
    /// Groups, by keys ascending ([`Key`] order).
    pub groups: Vec<Group>,
    /// Matching visible rows.
    pub total: u64,
    /// Matching rows left out because a group field had no value.
    pub ungrouped: u64,
    /// The commit read.
    pub snapshot: Hash,
    /// The table has hidden rows in the snapshot.
    pub has_hidden: bool,
}

/// The answer to a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A page of rows.
    Rows(Page),
    /// `count`.
    Count(Count),
    /// `count ... group by`.
    Groups(Groups),
}

/// A record read directly by id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// Record hash.
    pub version: Hash,
    /// The record.
    pub record: Record,
    /// The version is held: queries hide it; showing it is the caller's
    /// decision (by default show it as masked).
    pub held: bool,
}

fn qerr(kind: ErrorKind, span: Span, msg: impl Into<String>) -> Failure {
    Failure::Query(QueryError::new(kind, span, msg))
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// The snapshot of the head of `r`.
pub fn head_snapshot(r: &dyn BackendRead) -> Snapshot {
    let h = r.head();
    Snapshot {
        commit: h.commit,
        db_root: if h.commit == Hash::ZERO { Hash::ZERO } else { h.db_root },
        head: true,
    }
}

fn commit_snapshot(r: &dyn BackendRead, c: &Hash) -> Result<Snapshot> {
    let commit = commit::read_commit(r, c)?;
    Ok(Snapshot {
        commit: *c,
        db_root: commit.db_root,
        head: r.head().commit == *c,
    })
}

/// The snapshot `as of` names, or the head when `at` is `None`.
pub fn resolve(r: &dyn BackendRead, at: Option<&(At, Span)>, providers: &dyn Providers) -> std::result::Result<Snapshot, Failure> {
    let Some((at, span)) = at else {
        return Ok(head_snapshot(r));
    };
    let commit = match at {
        At::Commit(c) => *c,
        At::Time(t) => {
            let seq = history::seq_at_time(r, *t)?.ok_or(Error::NotFound)?;
            history::commit_at(r, seq)?.ok_or(corrupt("time index names a missing sequence number"))?.commit
        }
        At::Tag(name) => {
            let full = format!("{}{name}", commit::TAG_PREFIX);
            match refs::get_ref(r, &full) {
                Ok(Some(c)) => c,
                Ok(None) => return Err(Failure::Store(Error::NotFound)),
                Err(Error::Invalid { .. }) => return Err(qerr(ErrorKind::Param, *span, format!("bad tag name {name:?}"))),
                Err(e) => return Err(e.into()),
            }
        }
        At::Seal(_) | At::Git(_) => {
            let cap = if matches!(at, At::Seal(_)) { Capability::AsOfSeal } else { Capability::AsOfGit };
            if !providers.supports(cap) {
                return Err(qerr(ErrorKind::Unsupported, *span, format!("no provider for `{}`", cap.name())));
            }
            providers.resolve(r, at, *span)?
        }
    };
    Ok(commit_snapshot(r, &commit)?)
}

/// Root of `table` in `snap`, or `None` when the table is empty or absent.
pub fn table_root(r: &dyn BackendRead, snap: &Snapshot, table: &str) -> Result<Option<Hash>> {
    if snap.db_root == Hash::ZERO {
        return Ok(None);
    }
    Ok(commit::read_db(r, &snap.db_root)?.get(table))
}

/// Sequence number of `snap` on the head's first-parent chain, if it is
/// on it.
fn chain_seq(r: &dyn BackendRead, snap: &Snapshot) -> Result<Option<u64>> {
    let c = commit::read_commit(r, &snap.commit)?;
    let Some(seq) = history::seq_at_time(r, c.time_ms)? else {
        return Ok(None);
    };
    Ok(history::commit_at(r, seq)?.filter(|e| e.commit == snap.commit).map(|e| e.seq))
}

/// Ids of `table` whose version in `snap` was written by `session`, or
/// `None` when `snap` is not on the head's first-parent chain. A store with
/// no commit gives the empty set.
pub fn session_ids(r: &dyn BackendRead, snap: &Snapshot, table: &str, session: &Hash) -> Result<Option<BTreeSet<String>>> {
    let mut out = BTreeSet::new();
    if snap.commit == Hash::ZERO {
        return Ok(Some(out));
    }
    let Some(seq) = chain_seq(r, snap)? else {
        return Ok(None);
    };
    let Some(root) = table_root(r, snap, table)? else {
        return Ok(Some(out));
    };
    let candidates: BTreeSet<String> = history::session_changes(r, session)?
        .into_iter()
        .filter(|c| c.table == table && c.seq <= seq)
        .map(|c| c.id)
        .collect();
    let nodes = StoreNodes(r);
    for id in candidates {
        let Some(tree) = prolly::get(&nodes, &root, id.as_bytes())? else {
            continue;
        };
        if history::version_at(r, table, &id, seq)?.is_some_and(|v| v.version == Some(tree) && v.session == *session) {
            out.insert(id);
        }
    }
    Ok(Some(out))
}

enum Node<'a> {
    And(Vec<Node<'a>>),
    Or(Vec<Node<'a>>),
    Not(Box<Node<'a>>),
    Pred(&'a BoundPred),
    Set(BTreeSet<String>),
}

struct Prep<'a> {
    r: &'a dyn BackendRead,
    snap: &'a Snapshot,
    table: &'a str,
    providers: &'a dyn Providers,
    held: &'a BTreeSet<Hash>,
}

impl Prep<'_> {
    fn node<'b>(&self, e: &'b BoundExpr) -> std::result::Result<Node<'b>, Failure> {
        Ok(match e {
            BoundExpr::And(p) => Node::And(p.iter().map(|x| self.node(x)).collect::<std::result::Result<_, _>>()?),
            BoundExpr::Or(p) => Node::Or(p.iter().map(|x| self.node(x)).collect::<std::result::Result<_, _>>()?),
            BoundExpr::Not(x) => Node::Not(Box::new(self.node(x)?)),
            BoundExpr::Pred(BoundPred::Session { session, span }) => {
                match session_ids(self.r, self.snap, self.table, session)? {
                    Some(s) => Node::Set(s),
                    None => {
                        return Err(qerr(
                            ErrorKind::Unsupported,
                            *span,
                            "`session =` needs a commit on the head's first-parent chain",
                        ));
                    }
                }
            }
            BoundExpr::Pred(BoundPred::Provider { cap, args, span }) => {
                if !self.providers.supports(*cap) {
                    return Err(qerr(ErrorKind::Unsupported, *span, format!("no provider for `{}`", cap.name())));
                }
                Node::Set(self.providers.ids(self.r, self.snap, self.table, *cap, args, self.held)?)
            }
            BoundExpr::Pred(p) => Node::Pred(p),
        })
    }
}

/// One visible row being tested.
struct RowCx<'a> {
    id: &'a str,
    record: &'a Record,
    spec: Option<&'a IndexSpec>,
    texts: Option<Vec<String>>,
}

impl RowCx<'_> {
    fn text_columns(&mut self) -> &[String] {
        let (record, spec) = (self.record, self.spec);
        self.texts.get_or_insert_with(|| text_columns(record, spec.map_or(&[][..], |s| &s.texts[..])))
    }
}

fn bound_of(v: Option<&Value>) -> std::result::Result<Option<i64>, ()> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => lit::parse_date(s).map(Some).ok_or(()),
        Some(_) => Err(()),
    }
}

fn test(n: &Node<'_>, cx: &mut RowCx<'_>) -> bool {
    match n {
        Node::And(p) => p.iter().all(|x| test(x, cx)),
        Node::Or(p) => p.iter().any(|x| test(x, cx)),
        Node::Not(x) => !test(x, cx),
        Node::Set(s) => s.contains(cx.id),
        Node::Pred(p) => match p {
            BoundPred::In { field, declared, keys } => cx
                .record
                .field(field)
                .is_some_and(|v| field_keys(*declared, v).iter().any(|k| keys.binary_search(k).is_ok())),
            BoundPred::Prefix {
                field,
                ty,
                declared,
                prefix,
            } => cx.record.field(field).is_some_and(|v| {
                field_keys(*declared, v).iter().any(|k| match (ty, k) {
                    (super::FieldType::Str, Key::Str(s)) | (super::FieldType::Ref, Key::Ref(s)) => {
                        s.as_bytes().starts_with(prefix.as_bytes())
                    }
                    _ => false,
                })
            }),
            BoundPred::Range { field, ty, lo, hi } => {
                ordered_value(*ty, cx.record.field(field)).is_some_and(|v| *lo <= v && v <= *hi)
            }
            BoundPred::Text { terms } => text::matches_all(terms, cx.text_columns()),
            BoundPred::ValidAt { day } => {
                let Some((from, until)) = cx.spec.and_then(|s| s.valid.as_ref()) else {
                    return false;
                };
                match (bound_of(cx.record.field(from)), bound_of(cx.record.field(until))) {
                    (Ok(a), Ok(b)) => a.is_none_or(|a| a <= *day) && b.is_none_or(|b| *day < b),
                    _ => false,
                }
            }
            BoundPred::Session { .. } | BoundPred::Provider { .. } => false,
        },
    }
}

/// Reads the version at a tree leaf: `None` when it is invisible.
fn visible(r: &dyn BackendRead, table: &str, id: &[u8], h: &Hash, held: &BTreeSet<Hash>) -> Result<Option<Record>> {
    let obj = r.object(h)?.ok_or(corrupt("record of a table tree is missing"))?;
    if obj.kind != ObjKind::RECORD {
        return Err(corrupt("table tree leaf is not a record"));
    }
    if obj.repr == Repr::Masked || held.contains(h) {
        return Ok(None);
    }
    let rec = Record::decode(&obj.bytes)?;
    if rec.table != table || rec.id.as_bytes() != id {
        return Err(corrupt("record is not under its table and id"));
    }
    Ok(Some(rec))
}

/// Why a row has no group combinations.
enum Combos {
    /// A group field has no value: the row is ungrouped.
    Missing,
    /// The row alone has more than [`MAX_GROUPS`] combinations.
    TooMany,
    /// Every combination of the row, each once.
    Some(Vec<Vec<Key>>),
}

fn group_combos(fields: &[(String, Option<super::FieldType>)], record: &Record) -> Combos {
    let mut sets = Vec::with_capacity(fields.len());
    for (f, t) in fields {
        let keys = record.field(f).map(|v| field_keys(*t, v)).unwrap_or_default();
        if keys.is_empty() {
            return Combos::Missing;
        }
        sets.push(keys);
    }
    let mut n: usize = 1;
    for s in &sets {
        match n.checked_mul(s.len()) {
            Some(m) if m <= MAX_GROUPS => n = m,
            _ => return Combos::TooMany,
        }
    }
    let mut combos: Vec<Vec<Key>> = vec![Vec::new()];
    for keys in sets {
        combos = combos
            .iter()
            .flat_map(|c| {
                keys.iter().map(move |k| {
                    let mut n = c.clone();
                    n.push(k.clone());
                    n
                })
            })
            .collect();
    }
    Combos::Some(combos)
}

/// Checks the spec a query is bound to: it must be the one `specs` gives
/// for this snapshot and table, valid, and of the normalization and SimHash
/// versions this build runs.
fn check_spec(r: &dyn BackendRead, snap: &Snapshot, table: &str, bound: &Bound, specs: &dyn SpecSource) -> std::result::Result<(), Failure> {
    let current = specs.spec(r, &snap.db_root, table)?;
    if current != bound.spec {
        return Err(qerr(ErrorKind::Param, (0, 0), "the query was bound to another spec than this snapshot's; bind again"));
    }
    runnable(current.as_ref())
}

/// A spec this build can run: valid roles and this build's normalization
/// and SimHash versions (the Unicode version is not checked: brute force
/// always runs this build's tables).
fn runnable(spec: Option<&IndexSpec>) -> std::result::Result<(), Failure> {
    if let Some(spec) = spec {
        spec.validate()?;
        if spec.normalize_version != NORMALIZE_VERSION || spec.simhash_version != SIMHASH_VERSION {
            return Err(qerr(
                ErrorKind::Unsupported,
                (0, 0),
                format!(
                    "index spec wants normalization {} and SimHash {}; this build runs {NORMALIZE_VERSION} and {SIMHASH_VERSION}",
                    spec.normalize_version, spec.simhash_version
                ),
            ));
        }
    }
    Ok(())
}

fn execute_with(
    r: &dyn BackendRead,
    snap: &Snapshot,
    table: &str,
    bound: &Bound,
    ctx: &Context<'_>,
    vis: &dyn Visibility,
) -> std::result::Result<(Answer, u64), Failure> {
    let root = table_root(r, snap, table)?;
    if root.is_none() && bound.spec.is_none() {
        return Err(qerr(ErrorKind::UnknownTable, (0, 0), format!("no table {table:?}")));
    }
    check_spec(r, snap, table, bound, ctx.specs)?;
    let held = vis.held(r)?;
    if let Some(out) = crate::index::plan::indexed(r, snap, table, bound, ctx.specs, vis, &held, root.as_ref())? {
        return Ok(out);
    }
    let prep = Prep {
        r,
        snap,
        table,
        providers: ctx.providers,
        held: &held,
    };
    let node = bound.expr.as_ref().map(|e| prep.node(e)).transpose()?;
    let (after, limit) = match &bound.shape {
        Shape::Rows { after, limit } => (after.as_deref(), Some(*limit as usize)),
        _ => (None, None),
    };
    let mut hidden = 0u64;
    let mut matched = 0u64;
    let mut rows: Vec<Row> = Vec::new();
    let mut more = false;
    let mut groups: BTreeMap<Vec<Key>, u64> = BTreeMap::new();
    let mut ungrouped = 0u64;
    let mut failed: Option<Failure> = None;
    let too_many = || qerr(ErrorKind::Limit, bound.group_span, format!("more than {MAX_GROUPS} groups"));
    if let Some(root) = root {
        let nodes = StoreNodes(r);
        prolly::scan(&nodes, &root, None, &mut |key, h| {
            let rec = match visible(r, table, key, h, &held) {
                Ok(Some(rec)) => rec,
                Ok(None) => {
                    hidden += 1;
                    return ControlFlow::Continue(());
                }
                Err(e) => {
                    failed = Some(e.into());
                    return ControlFlow::Break(());
                }
            };
            if after.is_some_and(|a| key <= a.as_bytes()) || more {
                return ControlFlow::Continue(());
            }
            let mut cx = RowCx {
                id: &rec.id,
                record: &rec,
                spec: bound.spec.as_ref(),
                texts: None,
            };
            if !node.as_ref().is_none_or(|n| test(n, &mut cx)) {
                return ControlFlow::Continue(());
            }
            matched += 1;
            match &bound.shape {
                Shape::Rows { .. } => {
                    if limit.is_some_and(|l| rows.len() >= l) {
                        more = true;
                    } else {
                        rows.push(Row {
                            id: rec.id.clone(),
                            version: *h,
                            record: rec,
                        });
                    }
                }
                Shape::Count => {}
                Shape::Groups(fields) => match group_combos(fields, &rec) {
                    Combos::Missing => ungrouped += 1,
                    Combos::TooMany => {
                        failed = Some(too_many());
                        return ControlFlow::Break(());
                    }
                    Combos::Some(combos) => {
                        for c in combos {
                            *groups.entry(c).or_insert(0) += 1;
                        }
                        if groups.len() > MAX_GROUPS {
                            failed = Some(too_many());
                            return ControlFlow::Break(());
                        }
                    }
                },
            }
            ControlFlow::Continue(())
        })?;
    }
    if let Some(f) = failed {
        return Err(f);
    }
    let has_hidden = hidden > 0;
    let answer = match &bound.shape {
        Shape::Rows { .. } => Answer::Rows(Page {
            next_after: if more { rows.last().map(|r| r.id.clone()) } else { None },
            rows,
            snapshot: snap.commit,
            has_hidden,
        }),
        Shape::Count => Answer::Count(Count {
            count: matched,
            snapshot: snap.commit,
            has_hidden,
        }),
        Shape::Groups(_) => Answer::Groups(Groups {
            groups: groups.into_iter().map(|(keys, count)| Group { keys, count }).collect(),
            total: matched,
            ungrouped,
            snapshot: snap.commit,
            has_hidden,
        }),
    };
    Ok((answer, hidden))
}

fn run_with(r: &dyn BackendRead, table: &str, text: &str, ctx: &Context<'_>, vis: &dyn Visibility) -> std::result::Result<(Answer, u64), Failure> {
    let ast = parse(text)?;
    let snap = resolve(r, ast.at.as_ref(), ctx.providers)?;
    let spec = ctx.specs.spec(r, &snap.db_root, table)?;
    if spec.is_none() && table_root(r, &snap, table)?.is_none() {
        return Err(qerr(ErrorKind::UnknownTable, (0, 0), format!("no table {table:?}")));
    }
    runnable(spec.as_ref())?;
    let bound = ast.bind(spec.as_ref())?;
    execute_with(r, &snap, table, &bound, ctx, vis)
}

fn read_one_with(r: &dyn BackendRead, snap: &Snapshot, table: &str, id: &str, vis: &dyn Visibility) -> Result<Option<Shown>> {
    let Some(root) = table_root(r, snap, table)? else {
        return Ok(None);
    };
    let Some(h) = prolly::get(&StoreNodes(r), &root, id.as_bytes())? else {
        return Ok(None);
    };
    let obj = r.object(&h)?.ok_or(corrupt("record of a table tree is missing"))?;
    if obj.kind != ObjKind::RECORD {
        return Err(corrupt("table tree leaf is not a record"));
    }
    if obj.repr == Repr::Masked {
        return Err(Error::Purged);
    }
    let record = Record::decode(&obj.bytes)?;
    if record.table != table || record.id != id {
        return Err(corrupt("record is not under its table and id"));
    }
    Ok(Some(Shown {
        version: h,
        held: vis.held(r)?.contains(&h),
        record,
    }))
}

/// Runs `bound` on `table` in `snap` by reading every record, with the
/// authoritative visibility. `bound` must have been bound to the spec
/// `ctx.specs` gives for `snap` and `table` (checked: `Param` otherwise).
pub fn execute(r: &dyn BackendRead, snap: &Snapshot, table: &str, bound: &Bound, ctx: &Context<'_>) -> std::result::Result<Answer, Failure> {
    execute_with(r, snap, table, bound, ctx, &ReplayHolds).map(|(a, _)| a)
}

/// Parses `text`, resolves its snapshot, finds the table's spec there,
/// binds, and runs it by brute force on the view `r`, with the
/// authoritative visibility. `r` must be a storage snapshot opened for this
/// query; prefer [`query`].
pub fn run(r: &dyn BackendRead, table: &str, text: &str, ctx: &Context<'_>) -> std::result::Result<Answer, Failure> {
    run_with(r, table, text, ctx, &ReplayHolds).map(|(a, _)| a)
}

/// [`run`] on a new storage snapshot of `b`, so "now" for visibility is
/// the moment of the call.
pub fn query(b: &dyn crate::storage::ReadStore, table: &str, text: &str, ctx: &Context<'_>) -> std::result::Result<Answer, Failure> {
    let snap = b.snapshot()?;
    run(&*snap, table, text, ctx)
}

/// Reads `(table, id)` in `snap` directly: `None` when absent,
/// [`Error::Purged`] when the version is masked, and the record with
/// `held` set when the authoritative visibility holds it.
pub fn read_one(r: &dyn BackendRead, snap: &Snapshot, table: &str, id: &str) -> Result<Option<Shown>> {
    read_one_with(r, snap, table, id, &ReplayHolds)
}

/// The local owner's interface: any visibility provider, and the exact
/// number of hidden rows. Not for answers that leave the store.
pub mod owner {
    use super::{
        Answer, Bound, Context, Failure, Result, Shown, Snapshot, Visibility, execute_with, read_one_with, run_with,
    };
    use crate::storage::BackendRead;

    /// An answer and the exact number of rows of the table hidden in the
    /// snapshot.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Counted {
        /// The answer, as a query would give it.
        pub answer: Answer,
        /// Hidden rows of the table in the snapshot.
        pub hidden_rows: u64,
    }

    /// [`super::run`] with `vis` instead of the authoritative visibility.
    pub fn run(
        r: &dyn BackendRead,
        table: &str,
        text: &str,
        ctx: &Context<'_>,
        vis: &dyn Visibility,
    ) -> std::result::Result<Counted, Failure> {
        run_with(r, table, text, ctx, vis).map(|(answer, hidden_rows)| Counted { answer, hidden_rows })
    }

    /// [`super::execute`] with `vis`.
    pub fn execute(
        r: &dyn BackendRead,
        snap: &Snapshot,
        table: &str,
        bound: &Bound,
        ctx: &Context<'_>,
        vis: &dyn Visibility,
    ) -> std::result::Result<Counted, Failure> {
        execute_with(r, snap, table, bound, ctx, vis).map(|(answer, hidden_rows)| Counted { answer, hidden_rows })
    }

    /// [`super::read_one`] with `vis`.
    pub fn read_one(r: &dyn BackendRead, snap: &Snapshot, table: &str, id: &str, vis: &dyn Visibility) -> Result<Option<Shown>> {
        read_one_with(r, snap, table, id, vis)
    }
}
