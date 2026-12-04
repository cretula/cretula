// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The derived table `0x0E5D` of the head, its maintenance, and its queries.
//!
//! [`maintain`] runs at the end of [`crate::history::sync`] and again where a
//! transaction masks versions or changes the pending set after `sync`
//! (`replay::load_git` before its commit, `rebuild` after `set_roots`). Each
//! call recomputes the head and writes only the keys that differ; the last
//! call before `commit` is what readers see. Content problems (a bad
//! policy, anchor, or trust view) become the stamp's status; only I/O and
//! damage return an error.
//!
//! The anchor chain is the graded snapshot's own: the effective chain the
//! store's J1 state keeps for the head (`j1_anchor::grading_input`: the
//! state of the head commit, its checkpoint, or `main`'s state under local
//! commits), never a process-wide registration and never the chain of
//! another step. Without one a store with a policy is
//! [`Status::TrustUnavailable`]. [`GradeBuilder`] verifies the chain from
//! the genesis of its own config; a chain of another genesis grades as
//! [`Status::TrustUnavailable`]. The warm base below is bound to the chain
//! it was graded with, so a new effective chain is a full recompute.
//!
//! A full maintenance that writes a ready stamp leaves in memory what it
//! decoded and judged (`Warm`): the system rows with their indexes, every
//! claim's fact, every record's grade, and the cache keys. The next
//! incremental step starts from it instead of reading the system tables
//! again; it is found only by the stamp it produced, so a restart, another
//! store, or another anchor means a full recompute. A step runs only on a
//! stored stamp this open wrote or checked (`check_stamp`): a table the
//! file holds under an unchanged stamp may have other rows.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use super::{
    AnchorInput, Body, GradeState, KEY_STAMP, LevelTree, Options, Parts, Row, RowGrade, Snap, Stamp, Status,
    grade_inner, pins_of, tag_prefix, trust_view,
};
use crate::ce::Value;
use crate::commit::{self, Commit, DbRoot, State};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{AUTOMATION, SigCache, TrustView};
use crate::hashing::StoreNodes;
use crate::proof::{self, AnchorSpec, Proof, RecordSource, Reveal, Tree};
use crate::prolly::{self, MemNodes, NodeSource, Update};
use crate::record::Record;
use crate::rules::{Outcome, Policy, View};
use crate::storage::{
    BackendRead, BackendTxn, DerivedBuilder, EmitKv, KeyRange, Kv, ObjKind, Repr, ScanStep, StepId, UpperKind,
    UpperTable, ViewOrigin,
};
use crate::systables::{self, parse_hex};

/// Id of the derived grade table.
pub const GRADE_UPPER_ID: u16 = 0x0E5D;
/// The derived grade table.
pub const GRADE_UPPER: UpperTable = UpperTable {
    id: GRADE_UPPER_ID,
    name: "grade",
    kind: UpperKind::Derived,
};
const GRADE: Kv = Kv::Upper(GRADE_UPPER_ID);

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

// ---------------------------------------------------------------- the anchor

thread_local! {
    static LAST: RefCell<Option<Maintained>> = const { RefCell::new(None) };
}

/// The anchor chain of `r`'s head, as the store keeps it
/// (`j1_anchor::grading_input`); `genesis` when the caller knows the
/// store's. A chain that does not verify grades as
/// [`Status::TrustUnavailable`] ([`super::trust_view`] checks it).
fn head_anchor(r: &dyn BackendRead, genesis: Option<&Hash>, index: bool) -> Result<Option<AnchorInput>> {
    crate::j1_anchor::grading_input(r, genesis, index)
}

// ---------------------------------------------------------------- caches
//
// Content-addressed and never authoritative: a level tree's nodes by level
// root, and a reverse pin index by database root. A miss means a full
// recompute.

/// target `(table, id)` → records whose direct pins name it.
pub(super) type PinIndex = HashMap<(String, String), BTreeSet<(String, String)>>;

#[derive(Default)]
struct Caches {
    nodes: HashMap<Hash, Arc<Vec<u8>>>,
    levels: HashMap<Hash, DbRoot>,
    pins: HashMap<Hash, Arc<PinIndex>>,
    pins_order: Vec<Hash>,
}

const MAX_CACHED_NODES: usize = 400_000;
const MAX_CACHED_PINS: usize = 8;

fn caches() -> &'static Mutex<Caches> {
    static C: std::sync::OnceLock<Mutex<Caches>> = std::sync::OnceLock::new();
    C.get_or_init(|| Mutex::new(Caches::default()))
}

pub(super) fn remember_level(db: &DbRoot, root: Hash, nodes: &[(Hash, Vec<u8>)]) {
    if let Ok(mut c) = caches().lock() {
        if c.nodes.len() + nodes.len() > MAX_CACHED_NODES {
            c.nodes.clear();
            c.levels.clear();
        }
        for (h, b) in nodes {
            c.nodes.entry(*h).or_insert_with(|| Arc::new(b.clone()));
        }
        c.levels.insert(root, db.clone());
    }
}

pub(super) fn cached_level(root: &Hash) -> Option<DbRoot> {
    caches().lock().ok()?.levels.get(root).cloned()
}

pub(super) fn remember_pins(db_root: Hash, index: Arc<PinIndex>) {
    if let Ok(mut c) = caches().lock() {
        if c.pins.insert(db_root, index).is_none() {
            c.pins_order.push(db_root);
        }
        while c.pins_order.len() > MAX_CACHED_PINS {
            let old = c.pins_order.remove(0);
            c.pins.remove(&old);
        }
    }
}

pub(super) fn cached_pins(db_root: &Hash) -> Option<Arc<PinIndex>> {
    caches().lock().ok()?.pins.get(db_root).cloned()
}

/// What the last maintenance that wrote a ready stamp decoded and judged:
/// the base of the next incremental step. Taken out while a
/// step runs, so a step that fails leaves none; a miss is a full recompute.
///
/// It is bound to the store it describes by three checks,
/// each enough alone for the case it covers: the whole stamp and the anchor
/// are the store's; no row it read as readable has been seen masked in this
/// process since (every masking transaction runs [`maintain`], and every
/// full read notes the masked rows it meets); and the store's commit log,
/// whose transaction digests cover every object's form, is the one it was
/// made on: the last published record before it was made is there, and at
/// most one transaction published after it.
pub(super) struct Warm {
    pub(super) stamp: Stamp,
    pub(super) anchor: Option<AnchorInput>,
    /// The last published commit log record before the maintenance that
    /// made it.
    pub(super) base: Option<(StepId, Hash)>,
    pub(super) view: TrustView,
    pub(super) sys: super::System,
    pub(super) facts: super::Facts,
    pub(super) actors: super::Actors,
    pub(super) policy: Policy,
    /// Each business record's row and tags as the table holds them.
    pub(super) graded: HashMap<(String, String), super::Graded>,
    /// The `seen` entries the stamp's digest covers.
    pub(super) seen: BTreeMap<Hash, i64>,
    /// The verification cache keys of the table.
    pub(super) cache: BTreeSet<Hash>,
}

static WARM: Mutex<Option<Box<Warm>>> = Mutex::new(None);

/// Record versions seen masked in this process, in any store.
static MASKED_SEEN: Mutex<BTreeSet<Hash>> = Mutex::new(BTreeSet::new());

/// Verification cache keys of signatures whose arithmetic passed in this
/// process: what a full recompute takes as verified. The table's cache rows
/// are never read back as verified: anyone who can write the store file can
/// write one. The last full recompute replaces the set with its own keys,
/// so it holds one store's signatures.
static VERIFIED: Mutex<BTreeSet<Hash>> = Mutex::new(BTreeSet::new());

fn verified_here() -> BTreeSet<Hash> {
    VERIFIED.lock().map(|v| v.clone()).unwrap_or_default()
}

fn keep_verified(keys: &BTreeSet<Hash>) {
    if let Ok(mut v) = VERIFIED.lock() {
        v.clone_from(keys);
    }
}

/// Adds the keys of signatures an incremental step verified.
pub(super) fn note_verified<'a>(keys: impl IntoIterator<Item = &'a Hash>) {
    if let Ok(mut v) = VERIFIED.lock() {
        v.extend(keys);
    }
}

pub(super) fn note_masked(hashes: impl IntoIterator<Item = Hash>) {
    if let Ok(mut m) = MASKED_SEEN.lock() {
        m.extend(hashes);
    }
}

/// The last published record of the commit log of `r`.
fn last_published(r: &dyn BackendRead) -> Result<Option<(StepId, Hash)>> {
    let mut last = None;
    r.log_scan(StepId::default(), &mut |rec| {
        if rec.digest != Hash::ZERO {
            last = Some((rec.id, rec.digest));
        }
        ScanStep::Continue
    })?;
    Ok(last)
}

/// `Some(last published record)` when the log of `r` holds `base` and at
/// most one transaction published after it.
fn log_follows(r: &dyn BackendRead, base: Option<(StepId, Hash)>) -> Result<Option<Option<(StepId, Hash)>>> {
    let mut last = base;
    let mut txns: BTreeSet<u64> = BTreeSet::new();
    let mut found = base.is_none();
    let mut bad = false;
    r.log_scan(base.map_or(StepId::default(), |b| b.0), &mut |rec| {
        if !found {
            if Some((rec.id, rec.digest)) != base {
                bad = true;
                return ScanStep::Stop;
            }
            found = true;
            return ScanStep::Continue;
        }
        if rec.digest != Hash::ZERO {
            txns.insert(rec.id.txn);
            last = Some((rec.id, rec.digest));
        }
        ScanStep::Continue
    })?;
    Ok((found && !bad && txns.len() <= 1).then_some(last))
}

/// The warm base of `old` in the store of `r`, taken out, when it is the
/// one that stamp, `anchor`, and the store describe (see [`Warm`]); its
/// `base` moves to the last published record.
pub(super) fn take_warm(r: &dyn BackendRead, old: &Stamp, anchor: Option<&AnchorInput>) -> Result<Option<Box<Warm>>> {
    let Some(mut w) = WARM.lock().ok().and_then(|mut slot| {
        slot.as_ref()
            .is_some_and(|w| w.stamp == *old && w.anchor.as_ref() == anchor)
            .then(|| slot.take())
            .flatten()
    }) else {
        return Ok(None);
    };
    let masked = MASKED_SEEN.lock().map(|m| m.iter().any(|h| w.sys.readable.contains(h))).unwrap_or(true);
    let log = if masked { None } else { log_follows(r, w.base)? };
    match log {
        Some(last) => {
            w.base = last;
            Ok(Some(w))
        }
        None => {
            put_warm(w);
            Ok(None)
        }
    }
}

pub(super) fn put_warm(w: Box<Warm>) {
    if let Ok(mut slot) = WARM.lock() {
        *slot = Some(w);
    }
}

/// Level tree nodes held by the cache.
pub(super) struct PoolNodes;

impl NodeSource for PoolNodes {
    fn node(&self, h: &Hash) -> Result<std::borrow::Cow<'_, [u8]>> {
        if *h == prolly::empty_root() {
            return Ok(std::borrow::Cow::Owned(vec![0]));
        }
        let c = caches().lock().map_err(|_| corrupt("grade cache lock"))?;
        match c.nodes.get(h) {
            Some(b) => Ok(std::borrow::Cow::Owned(b.as_ref().clone())),
            None => Err(Error::NotFound),
        }
    }
}

pub(super) fn pin_index(snap: &Snap) -> PinIndex {
    let mut out: PinIndex = HashMap::new();
    for (t, rows) in &snap.tables {
        if !super::is_business(t) {
            continue;
        }
        for (id, row) in rows {
            if let Body::Full(rec) = &row.body
                && let View::Ready(pins) = pins_of(rec)
            {
                for p in pins {
                    out.entry((p.table, p.id)).or_default().insert((t.clone(), id.clone()));
                }
            }
        }
    }
    out
}

fn remember_state(g: &GradeState, snap: &Snap) {
    if g.stamp.status != Status::Ready {
        return;
    }
    for l in &g.levels {
        let LevelTree { db, root, nodes, .. } = l;
        remember_level(db, *root, nodes);
    }
    remember_pins(g.stamp.db_root, Arc::new(pin_index(snap)));
}

// ---------------------------------------------------------------- reading the head

/// The tables of `db_root`; with `only`, rows of those tables alone (the
/// roots of every table are kept).
pub(super) fn load_snap(r: &dyn BackendRead, db_root: &Hash, only: Option<&[&str]>, threads: usize) -> Result<Snap> {
    let db = commit::read_db(r, db_root)?;
    let mut raw: Vec<(String, String, Hash, Option<Vec<u8>>)> = Vec::new();
    let mut roots = BTreeMap::new();
    for (t, root) in &db.tables {
        roots.insert(t.clone(), *root);
        if only.is_some_and(|o| !o.contains(&t.as_str())) {
            continue;
        }
        let mut leaves: Vec<(String, Hash)> = Vec::new();
        let mut bad = false;
        prolly::scan(&StoreNodes(r), root, None, &mut |k, v| match std::str::from_utf8(k) {
            Ok(id) => {
                leaves.push((id.to_owned(), *v));
                ControlFlow::Continue(())
            }
            Err(_) => {
                bad = true;
                ControlFlow::Break(())
            }
        })?;
        if bad {
            return Err(corrupt("record id is not UTF-8"));
        }
        for (id, h) in leaves {
            let o = r.object(&h)?.ok_or_else(|| corrupt("tree leaf names a missing record"))?;
            if o.kind != ObjKind::RECORD {
                return Err(corrupt("tree leaf does not name a record"));
            }
            let bytes = match o.repr {
                Repr::Full => Some(o.bytes.into_owned()),
                Repr::Masked => None,
            };
            raw.push((t.clone(), id, h, bytes));
        }
    }
    note_masked(raw.iter().filter(|(_, _, _, b)| b.is_none()).map(|(_, _, h, _)| *h));
    let decode = |chunk: &[(String, String, Hash, Option<Vec<u8>>)]| -> Result<Vec<Row>> {
        chunk
            .iter()
            .map(|(_, _, h, b)| {
                Ok(Row {
                    hash: *h,
                    body: match b {
                        Some(b) => Body::Full(Arc::new(Record::decode(b)?)),
                        None => Body::Masked,
                    },
                })
            })
            .collect()
    };
    let rows: Vec<Row> = if threads <= 1 || raw.len() < 256 {
        decode(&raw)?
    } else {
        let size = raw.len().div_ceil(threads);
        let mut parts: Vec<Result<Vec<Row>>> = Vec::new();
        std::thread::scope(|sc| {
            let hs: Vec<_> = raw.chunks(size).map(|c| sc.spawn(move || decode(c))).collect();
            for h in hs {
                parts.push(h.join().unwrap_or_else(|_| Err(Error::invalid("decode worker panicked"))));
            }
        });
        let mut v = Vec::with_capacity(raw.len());
        for p in parts {
            v.extend(p?);
        }
        v
    };
    let mut tables: BTreeMap<String, BTreeMap<String, Row>> = BTreeMap::new();
    for ((t, id, _, _), row) in raw.into_iter().zip(rows) {
        tables.entry(t).or_default().insert(id, row);
    }
    Ok(Snap { tables, roots })
}

/// Readable automation `confirm` claims of `snap` (row id, claim id).
fn auto_confirms(snap: &Snap, holds: &BTreeSet<Hash>) -> Vec<(String, Hash)> {
    let mut wanted = Vec::new();
    for (id, row) in snap.tables.get(systables::CLAIMS_TABLE).into_iter().flatten() {
        let Body::Full(rec) = &row.body else { continue };
        if holds.contains(&row.hash) {
            continue;
        }
        let kind = matches!(rec.field("kind"), Some(Value::Str(k)) if k == "confirm");
        let actor = matches!(rec.field("actor"), Some(Value::Str(a)) if a == AUTOMATION);
        if kind && actor && let Some(h) = parse_hex(id) {
            wanted.push((id.clone(), h));
        }
    }
    wanted
}

/// First event time of each readable automation `confirm` of `snap`: the
/// time of the oldest commit on the head's first-parent chain whose root
/// holds any version of it (`replay::first_seen`). With `index`, the
/// history index answers (it is in line with the head when `maintain`
/// runs); otherwise, or when it has no entry, the chain is walked once (a
/// rebuild reads no derived table).
pub(super) fn seen_of(r: &dyn BackendRead, snap: &Snap, holds: &BTreeSet<Hash>, index: bool) -> Result<BTreeMap<Hash, i64>> {
    seen_for(r, auto_confirms(snap, holds), index)
}

/// [`seen_of`] for the claims `wanted` (row id, claim id).
pub(super) fn seen_for(r: &dyn BackendRead, wanted: Vec<(String, Hash)>, index: bool) -> Result<BTreeMap<Hash, i64>> {
    let mut out = BTreeMap::new();
    let mut rest = Vec::new();
    for (id, h) in wanted {
        let mut found = None;
        if index {
            let versions = crate::history::history(r, systables::CLAIMS_TABLE, &id)?;
            if let Some(v) = versions.iter().find(|v| v.version.is_some())
                && let Some(e) = crate::history::commit_at(r, v.seq)?
            {
                found = Some(e.time_ms);
            }
        }
        match found {
            Some(t) => {
                out.insert(h, t);
            }
            None => rest.push((id, h)),
        }
    }
    if rest.is_empty() {
        return Ok(out);
    }
    let head = r.head();
    let mut chain: Vec<(i64, Hash)> = Vec::new();
    commit::first_parents(r, &head.commit, &mut |_, c: &Commit| {
        chain.push((c.time_ms, c.db_root));
        ScanStep::Continue
    })?;
    // Oldest first: the first commit holding the id is its first event.
    chain.reverse();
    let mut left: BTreeMap<String, Hash> = rest.into_iter().collect();
    for (t, root) in &chain {
        if left.is_empty() {
            break;
        }
        let db = commit::read_db(r, root)?;
        let Some(tr) = db.get(systables::CLAIMS_TABLE) else { continue };
        let mut hit = Vec::new();
        for id in left.keys() {
            if prolly::get(&StoreNodes(r), &tr, id.as_bytes())?.is_some() {
                hit.push(id.clone());
            }
        }
        for id in hit {
            if let Some(h) = left.remove(&id) {
                out.insert(h, *t);
            }
        }
    }
    Ok(out)
}

/// The inputs of a full grade of the head of `r`.
struct HeadInput {
    snap: Snap,
    holds: BTreeSet<Hash>,
    seen: BTreeMap<Hash, i64>,
}

fn head_input(r: &dyn BackendRead, threads: usize, index: bool) -> Result<HeadInput> {
    let head = r.head();
    // With no policy only the stamp's inputs are read.
    let has_policy = commit::read_db(r, &head.db_root)?.get(super::POLICY_TABLE).is_some();
    let only: Option<&[&str]> = (!has_policy).then_some(&[systables::CLAIMS_TABLE, super::ACTORS_TABLE][..]);
    let snap = load_snap(r, &head.db_root, only, threads)?;
    let holds = crate::replay::held_versions(r)?;
    let seen = seen_of(r, &snap, &holds, index)?;
    Ok(HeadInput { snap, holds, seen })
}

fn grade_store(r: &dyn BackendRead, opts: &Options, anchor: Option<AnchorInput>, index: bool) -> Result<GradeState> {
    Ok(grade_store_parts(r, opts, anchor.as_ref(), index, false)?.0)
}

/// A full grade of the head, with what it decoded and judged when ready
/// (each record's grade too with `keep`).
fn grade_store_parts(
    r: &dyn BackendRead,
    opts: &Options,
    anchor: Option<&AnchorInput>,
    index: bool,
    keep: bool,
) -> Result<(GradeState, Option<(Parts, TrustView)>)> {
    let head = r.head();
    let input = head_input(r, opts.threads, index)?;
    let view = trust_view(&input.snap, anchor);
    let (g, parts) = grade_inner(&input.snap, view.as_ref(), &input.holds, &input.seen, head.time_ms, opts, keep)?;
    remember_state(&g, &input.snap);
    Ok((g, parts.zip(view)))
}

/// Grades the head of `r` from the objects alone (no stored row, tag, or
/// cache is read, and the anchor chain is followed through commits, not the
/// derived history index): the same result [`maintain`] stores.
///
/// # Errors
///
/// I/O and damage.
pub fn grade_head(r: &dyn BackendRead) -> Result<GradeState> {
    grade_store(r, &Options::default(), head_anchor(r, None, false)?, false)
}

/// [`super::why`] at the head of `r`.
///
/// # Errors
///
/// As [`super::why`].
pub fn why_at_head(r: &dyn BackendRead, table: &str, id: &str) -> Result<Option<Outcome>> {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return Ok(None);
    }
    let snap = load_snap(r, &head.db_root, None, 1)?;
    let holds = crate::replay::held_versions(r)?;
    let seen = seen_of(r, &snap, &holds, false)?;
    let anchor = head_anchor(r, None, false)?;
    let view = trust_view(&snap, anchor.as_ref());
    super::why(&snap, view.as_ref(), &holds, &seen, head.time_ms, table, id)
}

// ---------------------------------------------------------------- the table

fn registered(r: &dyn BackendRead) -> Result<bool> {
    match r.kv_get(GRADE, &[KEY_STAMP]) {
        Ok(_) => Ok(true),
        Err(Error::Invalid { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

fn scan_all(r: &dyn BackendRead) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut out = BTreeMap::new();
    r.kv_scan(GRADE, KeyRange::all(), &mut |k, v| {
        out.insert(k.to_vec(), v.to_vec());
        ScanStep::Continue
    })?;
    Ok(out)
}

/// How a [`maintain`] brought the table up to date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Path {
    /// The whole head was recomputed; why.
    Full(&'static str),
    /// Only these business records were recomputed.
    Incremental(BTreeSet<(String, String)>),
}

/// What the last [`maintain`] on this thread did (for tests and probes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Maintained {
    /// Full or incremental, with the reason or the records recomputed.
    pub path: Path,
    /// Status written.
    pub status: Status,
    /// Keys written or deleted.
    pub writes: usize,
    /// Signatures whose arithmetic ran.
    pub verifications: usize,
}

impl Maintained {
    /// Whether the head was recomputed whole.
    #[must_use]
    pub fn full(&self) -> bool {
        matches!(self.path, Path::Full(_))
    }
}

/// The last [`maintain`] on this thread.
#[must_use]
pub fn last_maintained() -> Option<Maintained> {
    LAST.with(|l| l.borrow().clone())
}

fn record(m: Maintained) {
    LAST.with(|l| *l.borrow_mut() = Some(m));
}

/// Whether `old` describes the parent of the head, or the head itself (a
/// later call in the same transaction): the base of an incremental step.
fn base_of(r: &dyn BackendRead, old: &Stamp) -> Result<Option<&'static str>> {
    let head = r.head();
    if old.status != Status::Ready {
        return Ok(Some("stamp-not-ready"));
    }
    if old.rule_version != super::RULE_VERSION {
        return Ok(Some("rule-version"));
    }
    if old.db_root == head.db_root && old.as_of_ms == head.time_ms {
        return Ok(None);
    }
    let c = commit::read_commit(r, &head.commit)?;
    let Some(p) = c.parents.first() else { return Ok(Some("no-parent")) };
    let pc = commit::read_commit(r, p)?;
    if pc.db_root == old.db_root && pc.time_ms == old.as_of_ms {
        Ok(None)
    } else {
        Ok(Some("stamp-not-parent"))
    }
}

raw_pub! {
/// Brings table `0x0E5D` in line with the head of `txn`. Does nothing when
/// the table is not registered. Calling it again gives the same table. It
/// does not commit. Public with `raw` only.
///
/// When the stored stamp describes the parent head, this open wrote it or
/// found the stored table equal to a full regrade (`check_stamp`), and
/// only additions to `_claims`, `_batches`, `_seals`, `_sessions` and
/// business rows changed, only the records those changes reach are
/// recomputed; otherwise the whole head is. The rows a step does not reach
/// stay as the file holds them.
///
/// It reads the derived history index (the first-seen time of an
/// automation `confirm`, the anchor chain under local commits), which
/// [`grade_head`] does not; the table it writes is trusted by this open.
///
/// # Errors
///
/// I/O and damage only.
pub fn maintain(txn: &mut dyn BackendTxn) -> Result<()> {
    if !registered(&*txn)? {
        return Ok(());
    }
    let head = txn.head();
    if head.commit == Hash::ZERO {
        let have = scan_all(&*txn)?;
        for k in have.keys() {
            txn.kv_del(GRADE, k)?;
        }
        record(Maintained {
            path: Path::Full("empty-head"),
            status: Status::Off,
            writes: have.len(),
            verifications: 0,
        });
        return Ok(());
    }
    // Every masking transaction passes here: its versions
    // can no longer back a warm base that read them in full.
    note_masked(txn.masked());
    let opts = Options::default();
    // The chain of this head as the transaction holds it now: replay
    // publishes each step's state before its history sync runs this.
    let anchor = head_anchor(&*txn, None, true)?;
    let reason = match read_stamp(&*txn)? {
        None => "no-stamp",
        Some(old) => {
            let why = if txn.masked().is_empty() { base_of(&*txn, &old)? } else { Some("masked-in-txn") };
            // An incremental step leaves every row it does not reach as the
            // file holds it: only a table this open wrote or checked may be
            // its base (anyone who could write the file could have changed
            // a row under an unchanged stamp).
            let why = why.or_else(|| (!is_checked(&*txn, &old)).then_some("stamp-not-checked"));
            match why {
                Some(w) => w,
                None => match super::inc::step(txn, &old, &opts, anchor.clone())? {
                    super::inc::Done::Written(m) => {
                        record(m);
                        if let Some(s) = read_stamp(&*txn)? {
                            note_written(&*txn, &s);
                        }
                        return Ok(());
                    }
                    super::inc::Done::Full(w) => w,
                },
            }
        }
    };
    let warm = Options {
        warm: Some(Arc::new(SigCache::with(verified_here()))),
        ..opts
    };
    let (g, parts) = grade_store_parts(&*txn, &warm, anchor.as_ref(), true, true)?;
    keep_verified(&g.cache);
    if let Some((p, view)) = parts {
        put_warm(Box::new(Warm {
            stamp: g.stamp.clone(),
            anchor,
            base: last_published(&*txn)?,
            view,
            sys: p.sys,
            facts: p.facts,
            actors: p.actors,
            policy: p.policy,
            graded: p.graded,
            seen: g.seen_used.clone(),
            cache: g.cache.clone(),
        }));
    }
    let want = g.entries();
    let mut have = scan_all(&*txn)?;
    let mut writes = 0;
    for (k, v) in want {
        if have.remove(&k).as_deref() != Some(v.as_slice()) {
            txn.kv_put(GRADE, &k, &v)?;
            writes += 1;
        }
    }
    for k in have.keys() {
        txn.kv_del(GRADE, k)?;
        writes += 1;
    }
    note_written(&*txn, &g.stamp);
    record(Maintained {
        path: Path::Full(reason),
        status: g.stamp.status,
        writes,
        verifications: g.verifications,
    });
    Ok(())
}
}

/// The stored stamp, or `None`.
///
/// # Errors
///
/// [`Error::Invalid`] when the table is not registered; damage.
pub fn read_stamp(r: &dyn BackendRead) -> Result<Option<Stamp>> {
    r.kv_get(GRADE, &[KEY_STAMP])?.map(|v| Stamp::decode(&v)).transpose()
}

pub(super) fn put(txn: &mut dyn BackendTxn, k: &[u8], v: &[u8]) -> Result<()> {
    txn.kv_put(GRADE, k, v)
}

pub(super) fn del(txn: &mut dyn BackendTxn, k: &[u8]) -> Result<()> {
    txn.kv_del(GRADE, k)
}

pub(super) fn get(r: &dyn BackendRead, k: &[u8]) -> Result<Option<Vec<u8>>> {
    r.kv_get(GRADE, k)
}

raw_pub! {
/// Derived rebuild: the inner builder's tables, then table `0x0E5D` of the
/// head, every signature checked (no stored cache is read). The anchor
/// chain is the head's own in the store, verified from this config's
/// genesis anchor (a chain of another genesis is `TrustUnavailable`).
/// Public with `raw` only.
pub struct GradeBuilder {
    inner: Arc<dyn DerivedBuilder>,
    genesis: Hash,
}
}

impl GradeBuilder {
    /// Wraps `inner` for a store whose genesis anchor is `genesis`.
    #[must_use]
    pub fn new(inner: Arc<dyn DerivedBuilder>, genesis: Hash) -> GradeBuilder {
        GradeBuilder { inner, genesis }
    }
}

impl DerivedBuilder for GradeBuilder {
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()> {
        self.inner.rebuild(src, out)?;
        if src.head().commit == Hash::ZERO {
            return Ok(());
        }
        let g = grade_store(src, &Options::default(), head_anchor(src, Some(&self.genesis), false)?, false)?;
        for (k, v) in g.entries() {
            out(GRADE, &k, &v)?;
        }
        Ok(())
    }

    fn layout_free(&self, space: Kv) -> bool {
        self.inner.layout_free(space)
    }
}

// ---------------------------------------------------------------- queries

fn split_table_id(rest: &[u8]) -> Result<(String, String)> {
    let cut = rest.iter().position(|b| *b == 0).ok_or_else(|| corrupt("grade key has no id"))?;
    let t = std::str::from_utf8(&rest[..cut]).map_err(|_| corrupt("grade key table"))?;
    let id = std::str::from_utf8(&rest[cut + 1..]).map_err(|_| corrupt("grade key id"))?;
    Ok((t.to_owned(), id.to_owned()))
}

fn tagged(r: &dyn BackendRead, tag: &str, keep: &mut dyn FnMut(&[u8]) -> bool) -> Result<Vec<(String, String)>> {
    let prefix = tag_prefix(tag);
    let end = crate::storage::prefix_end(&prefix);
    let mut hits: Vec<Vec<u8>> = Vec::new();
    r.kv_scan(GRADE, KeyRange::new(Some(&prefix), end.as_deref()), &mut |k, v| {
        if keep(v) {
            hits.push(k[prefix.len()..].to_vec());
        }
        ScanStep::Continue
    })?;
    let mut out = hits.iter().map(|k| split_table_id(k)).collect::<Result<Vec<_>>>()?;
    out.sort();
    Ok(out)
}

/// Every `(table, id)` with tag `tag` at the head, sorted.
///
/// It reads the table as the store file holds it: someone who can write
/// the file can change the answer. The gate does not rely on it.
///
/// # Errors
///
/// I/O, damage, or an unregistered table.
pub fn ids(r: &dyn BackendRead, tag: &str) -> Result<Vec<(String, String)>> {
    tagged(r, tag, &mut |_| true)
}

/// Every `(table, id)` whose current status of an `ns` key is `status`, with
/// the deciding claim's `valid_ms` in `[from_ms, until_ms)`, sorted.
///
/// It reads the table as the store file holds it: someone who can write
/// the file can change the answer. The gate does not rely on it.
///
/// # Errors
///
/// As [`ids`].
pub fn ref_status(r: &dyn BackendRead, ns: &str, status: &str, from_ms: i64, until_ms: i64) -> Result<Vec<(String, String)>> {
    let mut out = tagged(r, &format!("_ref_status:{ns}:{status}"), &mut |v| {
        <[u8; 8]>::try_from(v).is_ok_and(|b| {
            let t = i64::from_be_bytes(b);
            t >= from_ms && t < until_ms
        })
    })?;
    out.dedup();
    Ok(out)
}

/// The state a formal snapshot seal of `r`'s head signs, under the formal
/// `ticket`: every binding of the ticket is checked against `r`
/// ([`crate::replay::verify_ticket`]: genesis, target Git id, engine commit
/// and root, `replay_id`, state object, policy, effective anchor, grade
/// stamp, visibility, state).
///
/// # Errors
///
/// [`Error::Tampered`] for any binding that differs; the publish gate's
/// errors when the head is no longer eligible.
pub fn state_for_seal(ticket: &crate::replay::PublishTicket, r: &dyn BackendRead) -> Result<State> {
    crate::replay::verify_ticket(ticket, r)?;
    Ok(ticket.state().clone())
}

/// The state a local, informal checkpoint of `r`'s head records, under a
/// [`crate::replay::check_publish`] result: the head and the stored stamp
/// must be the ones the check saw. Not a formal seal.
///
/// # Errors
///
/// [`Error::Invalid`] for another head, another stamp, or no state.
pub fn state_for_check(ticket: &crate::replay::PublishCheck, r: &dyn BackendRead) -> Result<State> {
    let head = r.head();
    if head.commit != ticket.head() || head.db_root != ticket.db_root() {
        return Err(Error::invalid("the ticket was issued for another head"));
    }
    let stamp = read_stamp(r)?.ok_or_else(|| Error::invalid("the grade stamp is missing"))?;
    let state = ticket.state().clone();
    let state_now = stamp
        .state()
        .or_else(|| {
            (stamp.status == Status::Off).then(|| State {
                db_root: stamp.db_root,
                level_roots: Vec::new(),
            })
        })
        .ok_or_else(|| Error::invalid("the head has no gradeable state"))?;
    if state_now != state
        || stamp.as_of_ms != ticket.as_of_ms()
        || stamp.seen_digest != ticket.seen_digest()
        || stamp.holds_digest != ticket.holds_digest()
        || state.hash()? != ticket.state_hash()
    {
        return Err(Error::invalid("the ticket does not describe this head's grade state"));
    }
    Ok(state)
}

fn mem_nodes(nodes: &[(Hash, Vec<u8>)]) -> MemNodes {
    let mut m = MemNodes::new();
    m.insert(&Update {
        root: Hash::ZERO,
        nodes: nodes.to_vec(),
    });
    m
}

/// The tree object and nodes of level `level` of a graded state, for
/// [`proof::make_slice`] with [`AnchorSpec::State`] and
/// [`Tree::Level`] (records from the store: [`proof::StoreRecords`]).
///
/// # Errors
///
/// [`Error::NotFound`] when the state has no such level.
pub fn level_source(g: &GradeState, level: u8) -> Result<(DbRoot, MemNodes)> {
    let lt = g.level(level).ok_or(Error::NotFound)?;
    Ok((lt.db.clone(), mem_nodes(&lt.nodes)))
}

/// Which tree a slice is taken from. `Level(0)` is a level, not the database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceTree {
    /// The state's database root.
    Db,
    /// One listed level. An absent level is not invented.
    Level(u8),
}

/// Objects [`proof::make_slice`] reads, plus the rows a kept range must not hold.
#[derive(Clone, Debug)]
pub struct SliceSource {
    /// Database root object of the slice. For a level this is that level's object.
    pub db: DbRoot,
    /// Nodes of `db`.
    pub nodes: MemNodes,
    /// Grade state the object was taken from.
    pub state: State,
    /// `Level(0)` stays [`Tree::Level`]. It is not [`Tree::Db`].
    pub tree: Tree,
    /// `(table, id)` whose grade is unreadable, ascending. Masked or held.
    pub unreadable: Vec<(String, String)>,
}

/// The slice inputs of `tree` on a graded snapshot.
///
/// A level uses [`level_source`]. The caller passes the database object only
/// for [`SliceTree::Db`]. An empty level list does not invent `Level(0)` and
/// does not invent `hashing::db_root` of no tables. A listed root of all
/// zeros is refused. This does not change a grade.
///
/// # Errors
///
/// [`Error::Invalid`] when the snapshot has no grade state, the level is not
/// listed, or a listed root is zero.
/// [`Error::NotFound`] when a listed level has no tree on `g`.
pub fn slice_source(g: &GradeState, tree: SliceTree, db: Option<(&DbRoot, &MemNodes)>) -> Result<SliceSource> {
    let state = g.state().ok_or_else(|| Error::invalid("the snapshot has no grade state"))?;
    let unreadable = g
        .rows
        .iter()
        .filter(|(_, grade)| matches!(grade, RowGrade::Unreadable { .. }))
        .map(|((table, id), _)| (table.clone(), id.clone()))
        .collect();
    match tree {
        SliceTree::Db => {
            let (root, nodes) = db.ok_or_else(|| Error::invalid("a database slice needs its object"))?;
            if root.hash()? != state.db_root {
                return Err(Error::invalid("database root differs from the grade state"));
            }
            Ok(SliceSource {
                db: root.clone(),
                nodes: nodes.clone(),
                state,
                tree: Tree::Db,
                unreadable,
            })
        }
        SliceTree::Level(level) => {
            let listed = crate::frozen_profile::level_root(
                &crate::frozen_profile::LevelList { db_root: state.db_root, levels: state.level_roots.clone() },
                level,
            )?;
            let (root, nodes) = level_source(g, level)?;
            if root.hash()? != listed {
                return Err(Error::invalid("level root differs from the grade tree"));
            }
            Ok(SliceSource {
                db: root,
                nodes,
                state,
                tree: Tree::Level(level),
                unreadable,
            })
        }
    }
}

/// Refuses an unreadable row that sits in a kept range of `profile`.
///
/// Unreadable rows are held here. A pack has no held bit. A row under a cut
/// prefix, or in a table the profile cuts whole, is outside the range.
///
/// # Errors
///
/// [`Error::Invalid`] naming `table/id` when a kept row is unreadable.
pub fn screen_slice(profile: &crate::frozen_profile::ReleaseProfile, source: &SliceSource) -> Result<()> {
    let rows: Vec<crate::frozen_profile::KeptRow> = source
        .unreadable
        .iter()
        .map(|(table, id)| crate::frozen_profile::KeptRow {
            table: table.clone(),
            id: id.clone(),
            vis: crate::frozen_profile::RowVis::Held,
        })
        .collect();
    crate::frozen_profile::screen_kept(profile, &rows)
}

/// A `Member` proof: `(table, id)`'s current version is in the signed tree
/// of level `level` (that level or above), anchored at the state of `g`.
///
/// # Errors
///
/// [`Error::NotFound`] when it is not in that tree.
pub fn prove_member(
    g: &GradeState,
    records: &dyn RecordSource,
    level: u8,
    table: &str,
    id: &str,
    reveal: &Reveal,
) -> Result<Proof> {
    let state = g.stamp.state().ok_or_else(|| Error::invalid("the snapshot has no level roots"))?;
    let (db, nodes) = level_source(g, level)?;
    proof::prove(
        &nodes,
        records,
        &db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Level(level),
        },
        table,
        id,
        reveal,
    )
}

/// Rows of the stored table, by `(table, id)` (for tests and E3).
///
/// # Errors
///
/// As [`ids`].
pub fn stored_rows(r: &dyn BackendRead) -> Result<BTreeMap<(String, String), RowGrade>> {
    let mut out = BTreeMap::new();
    let start = [super::KEY_ROW];
    let end = [super::KEY_ROW + 1];
    let mut raw: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    r.kv_scan(GRADE, KeyRange::new(Some(&start), Some(&end)), &mut |k, v| {
        raw.push((k.to_vec(), v.to_vec()));
        ScanStep::Continue
    })?;
    for (k, v) in raw {
        out.insert(split_table_id(&k[1..])?, decode_row(&v)?);
    }
    Ok(out)
}

fn decode_row(v: &[u8]) -> Result<RowGrade> {
    let h = |i: usize| -> Result<Hash> {
        Ok(Hash(v.get(i..i + 32).ok_or_else(|| corrupt("grade row"))?.try_into().map_err(|_| corrupt("grade row"))?))
    };
    Ok(match (v.first(), v.len()) {
        (Some(1), 66) => RowGrade::Graded {
            hash: h(1)?,
            level: v[33],
            why: h(34)?,
        },
        (Some(2), 33) => RowGrade::Unreadable { hash: h(1)? },
        _ => return Err(corrupt("grade row")),
    })
}

/// The stored grade of one record (replay reads the
/// level of each record a step writes from the step-before table, without
/// grading the head again). `None` when the table has no row for it.
///
/// # Errors
///
/// [`Error::Invalid`] when the table is not registered; damage.
pub(crate) fn stored_row(r: &dyn BackendRead, table: &str, id: &str) -> Result<Option<RowGrade>> {
    r.kv_get(GRADE, &super::row_key(table, id))?.map(|v| decode_row(&v)).transpose()
}

/// Tables a reader that acts on grades (the gate) may take from the file,
/// each as `(open, stamp)`: the open store ([`ViewOrigin::open`], unique in
/// the process, so two stores never share an entry whatever their id) and
/// the digest of the stamp. An entry is made only from a committed state:
/// a commit of this open that returned success and whose stamp reads back
/// ([`check_stamp`]), or a table found equal to a full regrade. Nothing the
/// file holds is trusted across processes: anyone who can write it can
/// write a stamp and its rows. The latest few are kept.
///
/// The entries belong to the process, not to the process id: a child made by
/// `fork` inherits them with the memory, and a store handle it shares with
/// its parent keeps the parent's trust. After a `fork`, open the store again
/// in the child (a new open has a new number and trusts nothing).
static CHECKED: Mutex<Vec<(u64, Hash)>> = Mutex::new(Vec::new());

/// Stamps maintenance wrote in a transaction not known to be committed:
/// `(open, transaction, stamp)`. Trusted inside that transaction only (its
/// own writes); a later view whose committed state that transaction's
/// commit made moves the entry to [`CHECKED`]. Like [`CHECKED`] it is not tied
/// to the process id: after a `fork`, open the store again.
static WRITTEN: Mutex<Vec<(u64, u64, Hash)>> = Mutex::new(Vec::new());

/// Entries [`CHECKED`] and [`WRITTEN`] keep.
const CHECKED_KEEP: usize = 16;

fn stamp_digest(stamp: &Stamp) -> Hash {
    Hash(crate::hash::sha256::sha256(&stamp.encode()))
}

fn keep<T: PartialEq>(list: &Mutex<Vec<T>>, entry: T) {
    if let Ok(mut c) = list.lock() {
        c.retain(|x| *x != entry);
        if c.len() >= CHECKED_KEEP {
            c.remove(0);
        }
        c.push(entry);
    }
}

/// Maintenance wrote `stamp` in the transaction `txn`.
fn note_written(txn: &dyn BackendRead, stamp: &Stamp) {
    if let Some(ViewOrigin { open, txn: Some(t), .. }) = txn.origin() {
        keep(&WRITTEN, (open, t, stamp_digest(stamp)));
    }
}

/// Whether `r` may use its stored `stamp` and rows as they are: checked
/// for this open, written by `r` itself (an open transaction), or written
/// by a transaction of this open whose commit made the committed state `r`
/// reads (the read-back of that commit: then it becomes checked).
fn is_checked(r: &dyn BackendRead, stamp: &Stamp) -> bool {
    let Some(o) = r.origin() else { return false };
    let d = stamp_digest(stamp);
    if CHECKED.lock().is_ok_and(|c| c.contains(&(o.open, d))) {
        return true;
    }
    let written = WRITTEN.lock().map(|w| w.iter().copied().filter(|(open, _, s)| *open == o.open && *s == d).map(|(_, t, _)| t).collect::<Vec<u64>>()).unwrap_or_default();
    if o.txn.is_some_and(|t| written.contains(&t)) {
        return true;
    }
    if o.committed_by.is_some_and(|t| written.contains(&t)) {
        keep(&CHECKED, (o.open, d));
        return true;
    }
    false
}
/// The grade table of the head as a reader that acts on grades sees it
/// ([`check_stamp`]).
pub(crate) enum HeadGrade {
    /// The stored table: this process wrote it, or it equals a full regrade.
    Stored(Box<Stamp>),
    /// The stored table differs from a full regrade of the head; this is the
    /// regrade, every signature checked.
    Fresh(Box<GradeState>),
}

impl HeadGrade {
    /// The stamp.
    pub(crate) fn stamp(&self) -> &Stamp {
        match self {
            HeadGrade::Stored(s) => s,
            HeadGrade::Fresh(g) => &g.stamp,
        }
    }

    /// The grade of one record ([`stored_row`] for a stored table).
    ///
    /// # Errors
    ///
    /// As [`stored_row`].
    pub(crate) fn row(&self, r: &dyn BackendRead, table: &str, id: &str) -> Result<Option<RowGrade>> {
        match self {
            HeadGrade::Stored(_) => stored_row(r, table, id),
            HeadGrade::Fresh(g) => Ok(g.rows.get(&(table.to_owned(), id.to_owned())).copied()),
        }
    }
}

/// `stamp`, read from `r`'s table, as a reader that acts on grades may use
/// it. A table this open wrote and committed (or already checked) is used
/// as stored ([`is_checked`]). Any other, which a process before this one,
/// another open, or anyone who could write the file left, is checked
/// against a full regrade of the head (every signature checked, no cache,
/// the anchor chain walked through commits): equal, it is used as stored,
/// and remembered when `r` is a committed state (not a transaction);
/// different, the regrade is used instead and the file is left as it is
/// (the next maintenance of this open recomputes the whole head and
/// writes every row that differs: a stamp it has not checked is no base
/// for an incremental step).
///
/// Once a stamp is trusted, the rows are not checked again: a row changed
/// in the file under that stamp while the store stays open is what the
/// gate reads, and incremental maintenance carries it into each later
/// stamp of this open until a full recompute.
///
/// # Errors
///
/// I/O and damage.
pub(crate) fn check_stamp(r: &dyn BackendRead, stamp: Stamp) -> Result<HeadGrade> {
    if is_checked(r, &stamp) {
        return Ok(HeadGrade::Stored(Box::new(stamp)));
    }
    let g = grade_head(r)?;
    if g.entries() == stored_entries(r)? {
        if let Some(ViewOrigin { open, txn: None, .. }) = r.origin() {
            keep(&CHECKED, (open, stamp_digest(&stamp)));
        }
        return Ok(HeadGrade::Stored(Box::new(stamp)));
    }
    Ok(HeadGrade::Fresh(Box::new(g)))
}

/// Whether the grade table is registered in `r`'s configuration.
///
/// # Errors
///
/// I/O and damage.
pub(crate) fn is_registered(r: &dyn BackendRead) -> Result<bool> {
    registered(r)
}

/// Every key and value of the stored table (for tests and `verify`).
///
/// # Errors
///
/// As [`ids`].
pub fn stored_entries(r: &dyn BackendRead) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    Ok(scan_all(r)?.into_iter().collect())
}

/// Whether `(table, id)` of the head is held or masked: it is in no level.
///
/// It reads the table as the store file holds it: someone who can write
/// the file can change the answer. The gate does not rely on it.
///
/// # Errors
///
/// As [`ids`].
pub fn is_unreadable(r: &dyn BackendRead, table: &str, id: &str) -> Result<bool> {
    Ok(matches!(
        r.kv_get(GRADE, &super::row_key(table, id))?.as_deref().and_then(|v| v.first()),
        Some(2)
    ))
}

