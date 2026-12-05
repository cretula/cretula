// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Level roots and derived grade queries.
//!
//! [`grade_snapshot`] grades one visible snapshot with its own trust view:
//! one [`Judge`] per snapshot, [`rules::grade`] per business record, and
//! one level root per policy level (kind 8, domain `cretula/v1/db\0`; the
//! leaves are the record hashes of the records graded at that level or
//! above). It reads no clock and no store; `seen` (first event times of
//! automation `confirm` claims) and `as_of_ms` are inputs.
//!
//! The derived table `0x0E5D` ([`store`]) keeps the result for the head:
//!
//! ```text
//! 0x01                         stamp (Stamp::encode)
//! 0x02 ‖ table ‖ 0 ‖ id        0x01 ‖ record_hash ‖ level ‖ why_digest | 0x02 ‖ record_hash
//! 0x03 ‖ tag ‖ 0 ‖ table ‖ 0 ‖ id   empty, or valid_ms i64 BE for _ref_status
//! 0x04 ‖ cache_key             0x01
//! ```
//!
//! The `0x04` rows list the signatures that verified. The engine never reads
//! them back as verified: anyone who can write the store file can add one.
//!
//! Formats this module assumes until `_schema` defines them:
//! the one `_policy` record holds `policy` = Bytes([`Policy::encode`]); an
//! `_actors` record's id is the actor, with `keys` (list of key bytes),
//! optional `revoked` (list of key bytes), `family` and `role` (strings); a
//! business record's external keys are `_refs` = Map(ns → list of strings)
//! and its direct pins `_pins` = list of `[table, id, content_hash]`. A
//! record's content hash covers every field.
//!
//! Writers of a record (version 1, a superset of the real writers):
//! the actors of the sessions that declare they touched it and are not
//! reverted, and the `to` actor of every adoption of it.

#[cfg(feature = "store")]
mod inc;
#[cfg(feature = "store")]
pub mod store;

#[cfg(feature = "store")]
pub use store::{
    GRADE_UPPER, GRADE_UPPER_ID, Maintained, Path, grade_head, ids, is_unreadable, last_maintained, level_source,
    prove_member, read_stamp, ref_status, state_for_check, state_for_seal, stored_entries, stored_rows, why_at_head,
};
#[cfg(feature = "store")]
raw_pub! {
    pub use store::{GradeBuilder, maintain};
}

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path as FsPath;
use std::sync::Arc;

use crate::ce::Value;
use crate::commit::{DbRoot, State};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{
    self, AUTOMATION, ActorKey, Batch, Judge, PublicKey, Role, Scope, Seal, SigCache, SignedClaim, Table, TrustView,
    VerifiedSeal, decode_anchor_chain, sig_cache_key,
};
use crate::hash::sha256::Sha256;
use crate::hashing;
use crate::prolly;
use crate::record::Record;
use crate::rules::{
    self, ActorFamily, ClaimFact, ClaimsView, Outcome, Pin, Policy, RecordView, Slot, Target, UpstreamView, View, Writers,
};
use crate::session::Session;
use crate::systables::{self, Adopt, Revert, SystemRecord, parse_hex};
use crate::varint;

/// Evaluator generation in the stamp. Raised when [`Outcome::canon`] or the
/// evaluation changes; a different value is a full recompute. 2: an
/// unreadable claim keeps every other claim but a retraction from counting
/// toward a pass.
pub const RULE_VERSION: u16 = 2;
/// Domain of `why_digest`.
pub const DOMAIN_WHY: &[u8] = b"cretula/v1/why\0";
/// Domain of a hashed tag segment.
pub const DOMAIN_TAG: &[u8] = b"cretula/v1/tag\0";
/// Domain of `holds_digest`.
pub const DOMAIN_HOLDS: &[u8] = b"cretula/v1/holds\0";
/// Domain of `seen_digest`.
pub const DOMAIN_SEEN: &[u8] = b"cretula/v1/claim-seen\0";
/// Longest tag kept as is in a tag key; longer ones are hashed.
pub const MAX_TAG_SEG: usize = 380;
/// Policy table.
pub const POLICY_TABLE: &str = "_policy";
/// Actor table.
pub const ACTORS_TABLE: &str = "_actors";
/// Field of the policy record holding [`Policy::encode`].
pub const POLICY_FIELD: &str = "policy";
/// Field of a business record holding its external keys.
pub const REFS_FIELD: &str = "_refs";
/// Field of a business record holding its direct pins.
pub const PINS_FIELD: &str = "_pins";
/// Most worker threads of a full recompute.
pub const MAX_THREADS: usize = 8;

/// Stamp key.
pub const KEY_STAMP: u8 = 0x01;
/// Row key prefix.
pub const KEY_ROW: u8 = 0x02;
/// Tag key prefix.
pub const KEY_TAG: u8 = 0x03;
/// Verification cache key prefix.
pub const KEY_CACHE: u8 = 0x04;

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn leb(n: usize, out: &mut Vec<u8>) {
    varint::encode_u64(n as u64, out);
}

/// Whether `table` is graded: its name does not start with `_`.
#[must_use]
pub fn is_business(table: &str) -> bool {
    !table.starts_with('_')
}

// ---------------------------------------------------------------- snapshot

/// One record version of a snapshot.
#[derive(Clone, Debug)]
pub enum Body {
    /// The full version.
    Full(Arc<Record>),
    /// Masked in the store or in the dump.
    Masked,
}

/// A record of a snapshot: its record hash and what can be read of it.
#[derive(Clone, Debug)]
pub struct Row {
    /// Record hash (the same for both forms).
    pub hash: Hash,
    /// The version.
    pub body: Body,
}

/// A decoded visible snapshot: every table, and each table's tree root.
#[derive(Clone, Debug, Default)]
pub struct Snap {
    /// `table → id → row`.
    pub tables: BTreeMap<String, BTreeMap<String, Row>>,
    /// Table roots of the non-empty tables.
    pub roots: BTreeMap<String, Hash>,
}

impl Snap {
    /// A snapshot from rows; computes the table roots.
    ///
    /// # Errors
    ///
    /// As [`prolly::build`].
    pub fn from_rows(rows: impl IntoIterator<Item = (String, String, Row)>) -> Result<Snap> {
        let mut tables: BTreeMap<String, BTreeMap<String, Row>> = BTreeMap::new();
        for (t, id, row) in rows {
            tables.entry(t).or_default().insert(id, row);
        }
        let mut roots = BTreeMap::new();
        for (t, rows) in &tables {
            let entries: Vec<(Vec<u8>, Hash)> = rows.iter().map(|(id, r)| (id.as_bytes().to_vec(), r.hash)).collect();
            if !entries.is_empty() {
                roots.insert(t.clone(), prolly::build(&entries)?.root);
            }
        }
        Ok(Snap { tables, roots })
    }

    /// The database root.
    ///
    /// # Errors
    ///
    /// As [`hashing::db_root`].
    pub fn db_root(&self) -> Result<Hash> {
        let t: Vec<(&str, Hash)> = self.roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        hashing::db_root(&t)
    }

    fn table(&self, name: &str) -> impl Iterator<Item = (&String, &Row)> {
        self.tables.get(name).into_iter().flatten()
    }
}

/// A trust anchor chain: the pinned genesis `anchor_id` and the `CE` bytes
/// of each statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorInput {
    /// `anchor_id` of statement 0.
    pub genesis: Hash,
    /// Each statement's canonical bytes, from 0.
    pub statements: Vec<Vec<u8>>,
}

/// What the `_actors` table says.
#[derive(Clone, Debug, Default)]
struct Actors {
    keys: Vec<ActorKey>,
    family: HashMap<String, String>,
    role: HashMap<String, String>,
    /// A row could not be read or decoded.
    broken: bool,
}

fn str_list(v: Option<&Value>) -> Option<Vec<Vec<u8>>> {
    match v {
        None => Some(Vec::new()),
        Some(Value::List(items)) => items
            .iter()
            .map(|i| match i {
                Value::Bytes(b) => Some(b.clone()),
                _ => None,
            })
            .collect(),
        Some(_) => None,
    }
}

/// One `_actors` row as grading reads it.
struct ActorRow {
    keys: Vec<ActorKey>,
    family: Option<String>,
    role: Option<String>,
}

fn opt_str(v: Option<&Value>) -> std::result::Result<Option<String>, &'static str> {
    match v {
        Some(Value::Str(s)) => Ok(Some(s.clone())),
        None | Some(Value::Null) => Ok(None),
        Some(_) => Err("is not a string"),
    }
}

/// An `_actors` record in the layout grading assumes (module docs), or why
/// it is not.
fn parse_actor(name: &str, rec: &Record) -> std::result::Result<ActorRow, String> {
    let (Some(keys), Some(revoked)) = (str_list(rec.field("keys")), str_list(rec.field("revoked"))) else {
        return Err("actor keys and revoked keys must be lists of key bytes".to_owned());
    };
    let mut out = ActorRow {
        keys: Vec::new(),
        family: opt_str(rec.field("family")).map_err(|e| format!("actor family {e}"))?,
        role: opt_str(rec.field("role")).map_err(|e| format!("actor role {e}"))?,
    };
    for (list, rv) in [(keys, false), (revoked, true)] {
        for k in list {
            let key = PublicKey::from_bytes(&k).map_err(|e| format!("actor key: {e}"))?;
            out.keys.push(ActorKey {
                actor: name.to_owned(),
                key,
                revoked: rv,
            });
        }
    }
    Ok(out)
}

/// Import check of one `_actors` record: a record grading
/// cannot read would make every trust view of the store unavailable.
pub(crate) fn check_actor_record(rec: &Record) -> std::result::Result<(), String> {
    parse_actor(&rec.id, rec).map(|_| ())
}

/// Import check of one `_policy` record: a `policy` field
/// must hold bytes [`Policy::decode`] accepts. A `_policy` record without
/// that field is other control data and grades as
/// [`Status::PolicyInvalid`] until `_schema` defines the table.
pub(crate) fn check_policy_record(rec: &Record) -> std::result::Result<(), String> {
    match rec.field(POLICY_FIELD) {
        None => Ok(()),
        Some(Value::Bytes(b)) => Policy::decode(b).map(|_| ()).map_err(|e| format!("policy: {e}")),
        Some(_) => Err("the policy field must hold policy bytes".to_owned()),
    }
}

fn read_actors(snap: &Snap) -> Actors {
    let mut a = Actors::default();
    for (name, row) in snap.table(ACTORS_TABLE) {
        let Body::Full(rec) = &row.body else {
            a.broken = true;
            continue;
        };
        match parse_actor(name, rec) {
            Ok(r) => {
                a.keys.extend(r.keys);
                if let Some(f) = r.family {
                    a.family.insert(name.clone(), f);
                }
                if let Some(x) = r.role {
                    a.role.insert(name.clone(), x);
                }
            }
            Err(_) => a.broken = true,
        }
    }
    a
}

/// The snapshot's own trust view: `anchor` verified from its genesis, plus
/// the snapshot's `_actors`. `None` when the anchor is missing or broken, or
/// an `_actors` row is masked or does not read.
#[must_use]
pub fn trust_view(snap: &Snap, anchor: Option<&AnchorInput>) -> Option<TrustView> {
    let anchor = anchor?;
    let parts: Vec<&[u8]> = anchor.statements.iter().map(Vec::as_slice).collect();
    let chain = decode_anchor_chain(&parts, &anchor.genesis, None).ok()?;
    let actors = read_actors(snap);
    if actors.broken {
        return None;
    }
    let root = snap.roots.get(ACTORS_TABLE).copied().unwrap_or_else(prolly::empty_root);
    Some(TrustView::new(chain.latest(), &actors.keys, root))
}

// ---------------------------------------------------------------- results

/// Stamp status byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No policy.
    Off = 0,
    /// Graded.
    Ready = 1,
    /// More than one policy, or the one does not build.
    PolicyInvalid = 2,
    /// The anchor or the snapshot's trust view is unusable.
    TrustUnavailable = 3,
}

impl Status {
    fn of(b: u8) -> Option<Status> {
        Some(match b {
            0 => Status::Off,
            1 => Status::Ready,
            2 => Status::PolicyInvalid,
            3 => Status::TrustUnavailable,
            _ => return None,
        })
    }
}

/// The stamp (key `0x01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Database root graded.
    pub db_root: Hash,
    /// `view_id` of the trust view, or zero.
    pub view_id: Hash,
    /// Digest of the held versions.
    pub holds_digest: Hash,
    /// Digest of the first event times used.
    pub seen_digest: Hash,
    /// Judgement time.
    pub as_of_ms: i64,
    /// Earliest `confirm` expiry after `as_of_ms`, or `i64::MAX`.
    pub next_due_ms: i64,
    /// [`RULE_VERSION`].
    pub rule_version: u16,
    /// Policy spec hash when ready, else zero.
    pub policy_spec_hash: Hash,
    /// Status.
    pub status: Status,
    /// `(level, root)` of every policy level when ready.
    pub levels: Vec<(u8, Hash)>,
    /// `State::hash` when ready.
    pub state_hash: Hash,
}

impl Stamp {
    /// Value bytes of key `0x01`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * 6 + 64);
        for h in [&self.db_root, &self.view_id, &self.holds_digest, &self.seen_digest] {
            out.extend_from_slice(&h.0);
        }
        out.extend_from_slice(&self.as_of_ms.to_be_bytes());
        out.extend_from_slice(&self.next_due_ms.to_be_bytes());
        out.extend_from_slice(&self.rule_version.to_le_bytes());
        out.extend_from_slice(&self.policy_spec_hash.0);
        out.push(self.status as u8);
        if self.status == Status::Ready {
            out.push(self.levels.len() as u8);
            for (l, r) in &self.levels {
                out.push(*l);
                out.extend_from_slice(&r.0);
            }
            out.extend_from_slice(&self.state_hash.0);
        }
        out
    }

    /// Reads a stamp value.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] for other bytes.
    pub fn decode(b: &[u8]) -> Result<Stamp> {
        let bad = || Error::Corrupt {
            page: None,
            what: "grade stamp",
        };
        let h = |i: usize| -> Result<Hash> { Ok(Hash(b.get(i..i + 32).ok_or_else(bad)?.try_into().map_err(|_| bad())?)) };
        let i64_at = |i: usize| -> Result<i64> { Ok(i64::from_be_bytes(b.get(i..i + 8).ok_or_else(bad)?.try_into().map_err(|_| bad())?)) };
        let mut s = Stamp {
            db_root: h(0)?,
            view_id: h(32)?,
            holds_digest: h(64)?,
            seen_digest: h(96)?,
            as_of_ms: i64_at(128)?,
            next_due_ms: i64_at(136)?,
            rule_version: u16::from_le_bytes(b.get(144..146).ok_or_else(bad)?.try_into().map_err(|_| bad())?),
            policy_spec_hash: h(146)?,
            status: Status::of(*b.get(178).ok_or_else(bad)?).ok_or_else(bad)?,
            levels: Vec::new(),
            state_hash: Hash::ZERO,
        };
        let mut i = 179;
        if s.status == Status::Ready {
            let n = usize::from(*b.get(i).ok_or_else(bad)?);
            i += 1;
            for _ in 0..n {
                let l = *b.get(i).ok_or_else(bad)?;
                s.levels.push((l, h(i + 1)?));
                i += 33;
            }
            s.state_hash = h(i)?;
            i += 32;
        }
        if i != b.len() {
            return Err(bad());
        }
        Ok(s)
    }

    /// The signed state when ready.
    #[must_use]
    pub fn state(&self) -> Option<State> {
        (self.status == Status::Ready).then(|| State {
            db_root: self.db_root,
            level_roots: self.levels.clone(),
        })
    }
}

/// One graded record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowGrade {
    /// [`Outcome::Graded`].
    Graded {
        /// Record hash.
        hash: Hash,
        /// Level.
        level: u8,
        /// `SHA256("cretula/v1/why\0" ‖ Outcome::canon())`.
        why: Hash,
    },
    /// [`Outcome::Unreadable`]: masked or held.
    Unreadable {
        /// Record hash.
        hash: Hash,
    },
}

impl RowGrade {
    /// Value bytes of its `0x02` key.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            RowGrade::Graded { hash, level, why } => {
                let mut v = vec![0x01];
                v.extend_from_slice(&hash.0);
                v.push(*level);
                v.extend_from_slice(&why.0);
                v
            }
            RowGrade::Unreadable { hash } => {
                let mut v = vec![0x02];
                v.extend_from_slice(&hash.0);
                v
            }
        }
    }
}

/// The trees of one level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LevelTree {
    /// Level.
    pub level: u8,
    /// Its database root object (table → root of the ids at this level or above).
    pub db: DbRoot,
    /// [`DbRoot::hash`].
    pub root: Hash,
    /// Every node of its table trees.
    pub nodes: Vec<(Hash, Vec<u8>)>,
}

/// How the key of a `0x02` row reads.
#[must_use]
pub fn row_key(table: &str, id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(2 + table.len() + id.len());
    k.push(KEY_ROW);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k
}

/// The segment a tag takes in a `0x03` key: the tag itself when at most
/// [`MAX_TAG_SEG`] bytes without NUL, else `0x00 ‖ SHA256("cretula/v1/tag\0" ‖ tag)`.
#[must_use]
pub fn tag_segment(tag: &str) -> Vec<u8> {
    let b = tag.as_bytes();
    if !b.is_empty() && b.len() <= MAX_TAG_SEG && !b.contains(&0) {
        b.to_vec()
    } else {
        let mut v = vec![0];
        v.extend_from_slice(&sha(&[DOMAIN_TAG, b]).0);
        v
    }
}

/// Prefix of every `0x03` key of `tag`.
#[must_use]
pub fn tag_prefix(tag: &str) -> Vec<u8> {
    let mut k = vec![KEY_TAG];
    k.extend_from_slice(&tag_segment(tag));
    k.push(0);
    k
}

/// The `0x03` keys and values of one record's tags. Two keys of one
/// namespace in the same status keep the later time.
fn tag_entries(table: &str, id: &str, tags: &[(String, Vec<u8>)]) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (tag, v) in tags {
        let k = tag_key(tag, table, id);
        if out.get(&k).is_none_or(|old| old < v) {
            out.insert(k, v.clone());
        }
    }
    out
}

fn tag_key(tag: &str, table: &str, id: &str) -> Vec<u8> {
    let mut k = tag_prefix(tag);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k
}

/// `holds_digest` of a set of held versions.
#[must_use]
pub fn holds_digest(holds: &BTreeSet<Hash>) -> Hash {
    let mut b = Vec::with_capacity(4 + 32 * holds.len());
    leb(holds.len(), &mut b);
    for h in holds {
        b.extend_from_slice(&h.0);
    }
    sha(&[DOMAIN_HOLDS, &b])
}

/// `seen_digest` of `(claim_id, event_ms)` pairs, ids ascending.
#[must_use]
pub fn seen_digest(seen: &BTreeMap<Hash, i64>) -> Hash {
    let mut b = Vec::with_capacity(4 + 40 * seen.len());
    leb(seen.len(), &mut b);
    for (id, ms) in seen {
        b.extend_from_slice(&id.0);
        b.extend_from_slice(&ms.to_be_bytes());
    }
    sha(&[DOMAIN_SEEN, &b])
}

/// `why_digest` of an outcome.
#[must_use]
pub fn why_digest(o: &Outcome) -> Hash {
    sha(&[DOMAIN_WHY, &o.canon()])
}

/// A graded snapshot.
#[derive(Clone, Debug)]
pub struct GradeState {
    /// The stamp.
    pub stamp: Stamp,
    /// Every business record when ready: `(table, id) → row`.
    pub rows: BTreeMap<(String, String), RowGrade>,
    /// Tag keys (`0x03 …`) and values when ready.
    pub tags: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Verification cache keys when ready.
    pub cache: BTreeSet<Hash>,
    /// Level trees when ready, levels ascending.
    pub levels: Vec<LevelTree>,
    /// Readable automation `confirm` claims without a first event time.
    pub seen_missing: usize,
    /// Readable `confirm` claims with an expiry.
    pub timed: usize,
    /// Signatures whose arithmetic ran.
    pub verifications: usize,
    /// The `seen` entries the stamp's digest covers.
    pub seen_used: BTreeMap<Hash, i64>,
}

impl GradeState {
    /// The state a snapshot seal signs, when ready or off.
    #[must_use]
    pub fn state(&self) -> Option<State> {
        match self.stamp.status {
            Status::Ready => self.stamp.state(),
            Status::Off => Some(State {
                db_root: self.stamp.db_root,
                level_roots: Vec::new(),
            }),
            _ => None,
        }
    }

    /// Every key and value of table `0x0E5D`, keys ascending.
    #[must_use]
    pub fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut out = vec![(vec![KEY_STAMP], self.stamp.encode())];
        if self.stamp.status != Status::Ready {
            return out;
        }
        for ((t, id), r) in &self.rows {
            out.push((row_key(t, id), r.encode()));
        }
        for (k, v) in &self.tags {
            out.push((k.clone(), v.clone()));
        }
        for c in &self.cache {
            let mut k = vec![KEY_CACHE];
            k.extend_from_slice(&c.0);
            out.push((k, vec![0x01]));
        }
        out.sort();
        out
    }

    /// The tree of `level`.
    #[must_use]
    pub fn level(&self, level: u8) -> Option<&LevelTree> {
        self.levels.iter().find(|l| l.level == level)
    }
}

// ---------------------------------------------------------------- options

/// Run options of [`grade_snapshot_with`].
#[derive(Clone, Debug)]
pub struct Options {
    /// Worker threads (1 to [`MAX_THREADS`]).
    pub threads: usize,
    /// Successful checks already known (in the engine, those this process
    /// ran; never the table's cache rows); `None` checks
    /// every signature. A key held here is taken as verified, so it is
    /// public with `raw` only (tests and fixtures); outside `raw` only the
    /// engine fills it.
    #[cfg(feature = "raw")]
    pub warm: Option<Arc<SigCache>>,
    /// As above; crate-only without `raw`.
    #[cfg(not(feature = "raw"))]
    pub(crate) warm: Option<Arc<SigCache>>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            threads: std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, MAX_THREADS),
            warm: None,
        }
    }
}

// ---------------------------------------------------------------- the judge

#[derive(Clone)]
struct ClaimRow {
    id: Hash,
    record_hash: Hash,
    claim: SignedClaim,
}

/// Where the rows of a [`System`] point: enough to judge some claims, or
/// find the writers of one record, without reading every row.
#[derive(Clone, Default)]
struct SysIndex {
    /// Claim id → claims whose subject or `supersedes` names it.
    pointing: HashMap<Hash, BTreeSet<Hash>>,
    /// Claim id → batches (by root) that list it as a claim or a `_claims`
    /// item.
    listing: HashMap<Hash, BTreeSet<Hash>>,
    /// Claim id → batches (by root) that list it as a claim.
    claim_batches: HashMap<Hash, BTreeSet<Hash>>,
    /// Batch root → seals (by id) naming it.
    sealed: HashMap<Hash, BTreeSet<Hash>>,
    /// `(table, id)` → sessions that declare they touched it.
    touched: HashMap<(String, String), BTreeSet<Hash>>,
    /// `(table, id)` → adoptions naming it.
    adopted: HashMap<(String, String), BTreeSet<Hash>>,
    /// Session → adoptions naming it as `from`, `to`, or `by`.
    adopt_sessions: HashMap<Hash, BTreeSet<Hash>>,
}

/// Everything decoded from the system tables, by row id (a claim's id, a
/// batch's root, a seal's id, a session's id, an adoption's id).
#[derive(Clone, Default)]
struct System {
    claims: BTreeMap<Hash, ClaimRow>,
    hidden_claims: BTreeSet<Hash>,
    batches: BTreeMap<Hash, Batch>,
    seals: BTreeMap<Hash, Seal>,
    reverted: BTreeSet<Hash>,
    sessions: BTreeMap<Hash, Session>,
    adopts: BTreeMap<Hash, Adopt>,
    /// `_sessions`, `_reverts`, or `_adopts` has a row that cannot be read.
    writers_unknown: bool,
    /// A `_reverts` row cannot be read: any claim may be in a reverted
    /// session, so no claim is read as counting (fail closed).
    reverts_unknown: bool,
    /// A `_batches` or `_seals` row cannot be read: a claim that does not
    /// count by its own signature may be covered, so it is read as hidden.
    cover_unknown: bool,
    ix: SysIndex,
    /// Record hashes of the system rows read in full: a warm base made from
    /// them stands only while none of them is seen masked.
    readable: HashSet<Hash>,
}

fn claim_items(b: &Batch) -> impl Iterator<Item = Hash> + '_ {
    b.items
        .iter()
        .filter(|(t, _, _)| t == systables::CLAIMS_TABLE)
        .filter_map(|(_, i, _)| parse_hex(i))
}

impl System {
    fn add_claim(&mut self, c: ClaimRow) {
        let cl = &c.claim.claim;
        if let evidence::Subject::Claim(t) = &cl.subject {
            self.ix.pointing.entry(*t).or_default().insert(c.id);
        }
        if let Some(t) = cl.supersedes {
            self.ix.pointing.entry(t).or_default().insert(c.id);
        }
        self.claims.insert(c.id, c);
    }

    fn add_batch(&mut self, root: Hash, b: Batch) {
        for id in &b.claims {
            self.ix.listing.entry(*id).or_default().insert(root);
            self.ix.claim_batches.entry(*id).or_default().insert(root);
        }
        for id in claim_items(&b) {
            self.ix.listing.entry(id).or_default().insert(root);
        }
        self.batches.insert(root, b);
    }

    fn add_seal(&mut self, id: Hash, s: Seal) {
        self.ix.sealed.entry(s.root).or_default().insert(id);
        self.seals.insert(id, s);
    }

    fn remove_seal(&mut self, id: &Hash) {
        if let Some(s) = self.seals.remove(id)
            && let Some(set) = self.ix.sealed.get_mut(&s.root)
        {
            set.remove(id);
        }
    }

    fn add_session(&mut self, id: Hash, s: Session) {
        for (t, i) in &s.touched {
            self.ix.touched.entry((t.clone(), i.clone())).or_default().insert(id);
        }
        self.sessions.insert(id, s);
    }

    fn add_adopt(&mut self, id: Hash, a: Adopt) {
        self.ix.adopted.entry((a.table.clone(), a.id.clone())).or_default().insert(id);
        for s in [a.from, a.to, a.by] {
            self.ix.adopt_sessions.entry(s).or_default().insert(id);
        }
        self.adopts.insert(id, a);
    }

    /// The writers of `(table, id)` (version 1: a
    /// superset of the real writers). `None` when no session and no
    /// adoption names it.
    ///
    /// A session that declares it touched the record and is not reverted
    /// gives its actor. Every adoption of the record, whatever its kind,
    /// field, or `supersedes`, gives the actor of its `to`: which adoption
    /// stands is replay's question (E8 `AdoptPolicy`), so none is dropped
    /// here.
    fn writer(&self, table: &str, id: &str) -> Option<Writer> {
        let key = (table.to_owned(), id.to_owned());
        let mut w = Writer {
            actors: BTreeSet::new(),
            sessions: BTreeSet::new(),
            revoked: false,
        };
        let mut any = false;
        for sid in self.ix.touched.get(&key).into_iter().flatten() {
            let Some(s) = self.sessions.get(sid) else { continue };
            any = true;
            if self.reverted.contains(sid) {
                w.revoked = true;
            } else {
                w.actors.insert(s.actor.clone());
                w.sessions.insert(*sid);
            }
        }
        for a in self.ix.adopted.get(&key).into_iter().flatten().filter_map(|a| self.adopts.get(a)) {
            any = true;
            match self.sessions.get(&a.to) {
                Some(s) => {
                    w.actors.insert(s.actor.clone());
                    if !self.reverted.contains(&a.to) {
                        w.sessions.insert(a.to);
                    }
                }
                None => {
                    w.actors.insert(crate::session::UNATTRIBUTED_ACTOR.to_owned());
                }
            }
        }
        any.then_some(w)
    }
}

fn row_id(id: &str, row: &Row) -> Hash {
    parse_hex(id).unwrap_or(row.hash)
}

fn read_system(snap: &Snap, holds: &BTreeSet<Hash>) -> System {
    let mut s = System::default();
    let full = |row: &Row| -> Option<Arc<Record>> {
        match &row.body {
            Body::Full(r) if !holds.contains(&row.hash) => Some(Arc::clone(r)),
            _ => None,
        }
    };
    for t in [
        systables::CLAIMS_TABLE,
        systables::BATCHES_TABLE,
        systables::SEALS_TABLE,
        systables::REVERTS_TABLE,
        systables::SESSIONS_TABLE,
        systables::ADOPTS_TABLE,
        ACTORS_TABLE,
        POLICY_TABLE,
    ] {
        s.readable.extend(snap.table(t).filter(|(_, row)| full(row).is_some()).map(|(_, row)| row.hash));
    }
    for (id, row) in snap.table(systables::CLAIMS_TABLE) {
        // A row that is masked, held, or does not decode as a claim is an
        // unreadable claim: it counts and its kind is unknown. A
        // claim that decodes has an id (`from_record` checks it).
        match full(row).map(|rec| SignedClaim::from_record(&rec)) {
            Some(Ok(c)) => s.add_claim(ClaimRow {
                id: row_id(id, row),
                record_hash: row.hash,
                claim: c,
            }),
            _ => {
                s.hidden_claims.insert(row_id(id, row));
            }
        }
    }
    for (id, row) in snap.table(systables::BATCHES_TABLE) {
        match full(row).map(|rec| Batch::from_record(&rec)) {
            Some(Ok(b)) => s.add_batch(row_id(id, row), b),
            _ => s.cover_unknown = true,
        }
    }
    for (id, row) in snap.table(systables::SEALS_TABLE) {
        match full(row).map(|rec| Seal::from_record(&rec)) {
            Some(Ok(seal)) => s.add_seal(row_id(id, row), seal),
            _ => s.cover_unknown = true,
        }
    }
    for (_, row) in snap.table(systables::REVERTS_TABLE) {
        match full(row).map(|r| Revert::from_record(&r)) {
            Some(Ok(r)) => {
                s.reverted.insert(r.session);
            }
            _ => {
                s.writers_unknown = true;
                s.reverts_unknown = true;
            }
        }
    }
    for (id, row) in snap.table(systables::SESSIONS_TABLE) {
        match full(row).map(|r| Session::from_record(&r)) {
            Some(Ok(h)) => s.add_session(row_id(id, row), h),
            _ => s.writers_unknown = true,
        }
    }
    for (id, row) in snap.table(systables::ADOPTS_TABLE) {
        match full(row).map(|r| Adopt::from_record(&r)) {
            Some(Ok(a)) => s.add_adopt(row_id(id, row), a),
            _ => s.writers_unknown = true,
        }
    }
    s
}

fn to_subject(s: &evidence::Subject) -> rules::Subject {
    match s {
        evidence::Subject::Version { table, id, content_hash } => rules::Subject::Version {
            table: table.clone(),
            id: id.clone(),
            content_hash: *content_hash,
        },
        evidence::Subject::Key { ns, key } => rules::Subject::Key {
            ns: ns.clone(),
            key: key.clone(),
        },
        evidence::Subject::Claim(h) => rules::Subject::Claim(*h),
        evidence::Subject::Batch(h) => rules::Subject::Batch(*h),
        evidence::Subject::Change(h) => rules::Subject::Change(*h),
    }
}

fn hidden_fact(id: Hash) -> ClaimFact {
    ClaimFact {
        id,
        kind: None,
        actor: String::new(),
        valid_ms: 0,
        subject: rules::Subject::Change(Hash::ZERO),
        body: Vec::new(),
        spec: None,
        counts: true,
        readable: false,
        batches: Vec::new(),
    }
}

/// Order of a fact in every pool: readable rows by claim id, then the
/// unreadable rows by row id.
type FactKey = (u8, Hash);

/// Facts and where they point.
#[derive(Clone, Default)]
struct Facts {
    all: HashMap<FactKey, ClaimFact>,
    by_version: HashMap<(String, String), BTreeSet<FactKey>>,
    by_key: HashMap<(String, String), BTreeSet<FactKey>>,
    by_claim: HashMap<Hash, BTreeSet<FactKey>>,
    global: BTreeSet<FactKey>,
}

impl Facts {
    fn index(&mut self, k: FactKey, f: &ClaimFact, add: bool) {
        let set = if f.readable {
            match &f.subject {
                rules::Subject::Version { table, id, .. } => Some(self.by_version.entry((table.clone(), id.clone())).or_default()),
                rules::Subject::Key { ns, key } => Some(self.by_key.entry((ns.clone(), key.clone())).or_default()),
                rules::Subject::Claim(t) => Some(self.by_claim.entry(*t).or_default()),
                rules::Subject::Batch(_) => Some(&mut self.global),
                rules::Subject::Change(_) => None,
            }
        } else {
            Some(&mut self.global)
        };
        if let Some(s) = set {
            if add {
                s.insert(k);
            } else {
                s.remove(&k);
            }
        }
    }

    fn insert(&mut self, k: FactKey, f: ClaimFact) {
        self.remove(&k);
        self.index(k, &f, true);
        self.all.insert(k, f);
    }

    fn remove(&mut self, k: &FactKey) {
        if let Some(f) = self.all.remove(k) {
            self.index(*k, &f, false);
        }
    }

    /// Facts a grade of `(table, id)` with external keys `refs` may inspect:
    /// claims about it or its keys, claims about those claims, batch claims,
    /// and every unreadable claim, in [`FactKey`] order.
    fn pool(&self, table: &str, id: &str, refs: &BTreeMap<String, Vec<String>>) -> Vec<FactKey> {
        let mut keys: BTreeSet<FactKey> = BTreeSet::new();
        let mut frontier: Vec<FactKey> = Vec::new();
        let mut start = |set: Option<&BTreeSet<FactKey>>, keys: &mut BTreeSet<FactKey>| {
            for k in set.into_iter().flatten() {
                if keys.insert(*k) {
                    frontier.push(*k);
                }
            }
        };
        start(self.by_version.get(&(table.to_owned(), id.to_owned())), &mut keys);
        for (ns, ks) in refs {
            for k in ks {
                start(self.by_key.get(&(ns.clone(), k.clone())), &mut keys);
            }
        }
        while let Some(k) = frontier.pop() {
            let Some(f) = self.all.get(&k) else { continue };
            for j in self.by_claim.get(&f.id).into_iter().flatten() {
                if keys.insert(*j) {
                    frontier.push(*j);
                }
            }
        }
        keys.extend(&self.global);
        keys.into_iter().collect()
    }

    fn cloned(&self, keys: &[FactKey]) -> Vec<ClaimFact> {
        keys.iter().filter_map(|k| self.all.get(k).cloned()).collect()
    }
}

/// The snapshot's evidence judged once.
struct Judged {
    facts: Facts,
    cache: BTreeSet<Hash>,
    verifications: usize,
}

fn verify_all(sys: &System, opts: &Options) -> (BTreeSet<Hash>, usize) {
    let mut jobs: Vec<(&evidence::Sig, Vec<u8>)> = Vec::new();
    for c in sys.claims.values() {
        if let (Some(sig), Ok(msg)) = (&c.claim.sig, c.claim.claim.signing_message()) {
            jobs.push((sig, msg));
        }
    }
    for seal in sys.seals.values() {
        if let Ok(msg) = seal.signing_message() {
            jobs.push((&seal.sig, msg));
        }
    }
    let warm = opts.warm.clone();
    check_sigs(&jobs, &|k| warm.as_ref().is_some_and(|w| w.contains(k)), opts.threads)
}

/// The cache keys of `jobs` that verify, and how many ran the arithmetic:
/// a key `known` accepts is taken as verified without the arithmetic.
/// `known` is [`Options::warm`] (filled outside `raw` only by the engine,
/// from the checks this process ran, never from the store's cache rows) or
/// the cache of the incremental warm base; it is not a check of its own.
fn check_sigs(
    jobs: &[(&evidence::Sig, Vec<u8>)],
    known: &(dyn Fn(&Hash) -> bool + Sync),
    threads: usize,
) -> (BTreeSet<Hash>, usize) {
    let check = |chunk: &[(&evidence::Sig, Vec<u8>)]| -> (Vec<Hash>, usize) {
        let mut ok = Vec::new();
        let mut math = 0;
        for (sig, msg) in chunk {
            let k = sig_cache_key(sig, msg);
            if known(&k) {
                ok.push(k);
                continue;
            }
            math += 1;
            // A key `known` does not hold runs the arithmetic, never
            // through a cache a caller installed on this thread.
            if sig.verify_uncached(msg).is_ok() {
                ok.push(k);
            }
        }
        (ok, math)
    };
    let threads = threads.clamp(1, MAX_THREADS);
    let mut keys = BTreeSet::new();
    let mut math = 0;
    if threads == 1 || jobs.len() < 2 {
        let (k, m) = check(jobs);
        keys.extend(k);
        math += m;
    } else {
        let size = jobs.len().div_ceil(threads);
        std::thread::scope(|sc| {
            let hs: Vec<_> = jobs.chunks(size).map(|c| sc.spawn(|| check(c))).collect();
            for h in hs {
                if let Ok((k, m)) = h.join() {
                    keys.extend(k);
                    math += m;
                }
            }
        });
    }
    (keys, math)
}

/// The rows one judgement holds. [`TableSet::around`] is every row the
/// status of its targets reads, so a judgement of those targets over it is
/// the judgement over the whole snapshot (an incremental step
/// decodes and judges only what it reaches).
struct TableSet {
    claims: BTreeSet<Hash>,
    batches: BTreeSet<Hash>,
    seals: BTreeSet<Hash>,
}

impl TableSet {
    fn all(sys: &System) -> TableSet {
        TableSet {
            claims: sys.claims.keys().copied().collect(),
            batches: sys.batches.keys().copied().collect(),
            seals: sys.seals.keys().copied().collect(),
        }
    }

    /// What the status of each claim in `targets` reads: the claim; the
    /// claims superseding it (they may end it); the claim each of those
    /// supersedes (whether it may end its target); every batch listing one
    /// of them as a claim or an item, every claim those batches list (an
    /// automation batch and a carry check every entry), and every seal
    /// naming those batches.
    fn around(sys: &System, targets: &BTreeSet<Hash>) -> TableSet {
        let mut core: BTreeSet<Hash> = BTreeSet::new();
        for t in targets {
            if !sys.claims.contains_key(t) {
                continue;
            }
            core.insert(*t);
            for e in sys.ix.pointing.get(t).into_iter().flatten() {
                if sys.claims.get(e).is_some_and(|c| c.claim.claim.supersedes == Some(*t)) {
                    core.insert(*e);
                }
            }
        }
        let mut claims = core.clone();
        let mut batches = BTreeSet::new();
        for c in &core {
            if let Some(t) = sys.claims.get(c).and_then(|r| r.claim.claim.supersedes)
                && sys.claims.contains_key(&t)
            {
                claims.insert(t);
            }
            batches.extend(sys.ix.listing.get(c).into_iter().flatten().copied());
        }
        let mut seals = BTreeSet::new();
        for b in &batches {
            seals.extend(sys.ix.sealed.get(b).into_iter().flatten().copied());
            if let Some(batch) = sys.batches.get(b) {
                for id in batch.claims.iter().copied().chain(claim_items(batch)) {
                    if sys.claims.contains_key(&id) {
                        claims.insert(id);
                    }
                }
            }
        }
        TableSet { claims, batches, seals }
    }

    /// The `(signature, message)` of every signed claim and seal held.
    fn signed<'s>(&self, sys: &'s System) -> Vec<(&'s evidence::Sig, Vec<u8>)> {
        let mut out = Vec::new();
        for id in &self.claims {
            if let Some(c) = sys.claims.get(id)
                && let (Some(sig), Ok(msg)) = (&c.claim.sig, c.claim.claim.signing_message())
            {
                out.push((sig, msg));
            }
        }
        for id in &self.seals {
            if let Some(s) = sys.seals.get(id)
                && let Ok(msg) = s.signing_message()
            {
                out.push((&s.sig, msg));
            }
        }
        out
    }
}

/// The facts of `targets`, judged over the rows of `set` with `run` as the
/// signatures known to verify.
#[allow(clippy::too_many_arguments)]
fn judge_set(
    sys: &System,
    set: &TableSet,
    targets: &BTreeSet<Hash>,
    view: &TrustView,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
    run: &Arc<SigCache>,
) -> Vec<(FactKey, ClaimFact)> {
    let _guard = SigCache::install(run);
    let verified: Vec<VerifiedSeal> = set.seals.iter().filter_map(|id| sys.seals.get(id)?.verified().ok()).collect();
    let mut table = Table::new();
    for id in &set.claims {
        if let Some(c) = sys.claims.get(id) {
            // `read_system` kept only claims whose id computes.
            let _ = table.claim(&c.claim, c.record_hash);
        }
    }
    for id in &set.batches {
        if let Some(b) = sys.batches.get(id) {
            let _ = table.batch(b);
        }
    }
    for v in &verified {
        table.seal(v);
    }
    for s in &sys.reverted {
        table.revert(*s);
    }
    for id in &set.claims {
        if let Some(ms) = seen.get(id) {
            table.first_seen(*id, *ms);
        }
    }
    let j = Judge::new(view, &table);
    targets.iter().filter_map(|id| fact_of(sys, &j, id, as_of_ms)).collect()
}

fn fact_of(sys: &System, j: &Judge<'_, '_>, id: &Hash, as_of_ms: i64) -> Option<(FactKey, ClaimFact)> {
    let c = sys.claims.get(id)?;
    let key = (0, *id);
    // Fail closed when what decides counting cannot be read: a hidden
    // revert may name this claim's session; a hidden batch or seal may
    // cover a claim that does not count by its own signature, or a
    // superseding or retracting claim, or a batch a `not_in_batch_with`
    // condition must see: every claim is hidden.
    if sys.reverts_unknown || sys.cover_unknown {
        return Some((key, hidden_fact(*id)));
    }
    let claim = &c.claim.claim;
    let spec = claim.body.iter().find_map(|(n, v)| match v {
        Value::Bytes(b) if n == "spec" => Some(b.clone()),
        _ => None,
    });
    // An unreadable claim may be a retraction by the owner or a correction
    // of any claim but a retraction: while one is there, no
    // other claim counts toward a pass. Negative conditions already read
    // the unreadable claim itself as unknown.
    let maybe_ended = !sys.hidden_claims.is_empty() && claim.kind != "retract";
    Some((key, ClaimFact {
        id: *id,
        kind: Some(claim.kind.clone()),
        actor: claim.actor.clone(),
        valid_ms: claim.valid_ms,
        subject: to_subject(&claim.subject),
        body: claim.body.clone(),
        spec,
        counts: j.status(id, as_of_ms).is_none() && !maybe_ended,
        readable: true,
        batches: sys.ix.claim_batches.get(id).map(|s| s.iter().copied().collect()).unwrap_or_default(),
    }))
}

fn judge(sys: &System, view: &TrustView, seen: &BTreeMap<Hash, i64>, as_of_ms: i64, opts: &Options) -> Judged {
    let (cache, verifications) = verify_all(sys, opts);
    let run = Arc::new(SigCache::with(cache.iter().copied()));
    let all: BTreeSet<Hash> = sys.claims.keys().copied().collect();
    let mut facts = Facts::default();
    for (k, f) in judge_set(sys, &TableSet::all(sys), &all, view, seen, as_of_ms, &run) {
        facts.insert(k, f);
    }
    for id in &sys.hidden_claims {
        facts.insert((1, *id), hidden_fact(*id));
    }
    Judged {
        facts,
        cache,
        verifications,
    }
}

// ---------------------------------------------------------------- one record

struct Writer {
    actors: BTreeSet<String>,
    sessions: BTreeSet<Hash>,
    revoked: bool,
}

struct Ctx<'a> {
    snap: &'a Snap,
    holds: &'a BTreeSet<Hash>,
    policy: &'a Policy,
    facts: &'a Facts,
    actors: &'a Actors,
    sys: &'a System,
}

impl Ctx<'_> {
    fn family(&self, actor: &str) -> ActorFamily {
        if actor == crate::session::UNATTRIBUTED_ACTOR {
            return ActorFamily::Unattributed;
        }
        match self.actors.family.get(actor) {
            Some(f) if !f.is_empty() && f != crate::session::UNATTRIBUTED_ACTOR => ActorFamily::Named(f.clone()),
            Some(_) => ActorFamily::Unattributed,
            None => ActorFamily::Missing,
        }
    }

    fn role(&self, actor: &str) -> Option<String> {
        self.actors
            .role
            .get(actor)
            .cloned()
            .or_else(|| Role::of_actor(actor).map(|_| actor.to_owned()))
    }

    fn writers_of(&self, w: Option<&Writer>) -> View<Writers> {
        if self.sys.writers_unknown {
            return View::Unreadable;
        }
        let Some(w) = w else {
            return View::Ready(Writers::Families(BTreeSet::new()));
        };
        let mut set = BTreeSet::new();
        for a in &w.actors {
            match self.family(a) {
                ActorFamily::Named(f) => {
                    set.insert(f);
                }
                _ => return View::Ready(Writers::Unknown),
            }
        }
        View::Ready(Writers::Families(set))
    }

    fn visible(&self, table: &str, id: &str) -> Option<(&Row, Option<&Arc<Record>>)> {
        let row = self.snap.tables.get(table)?.get(id)?;
        match &row.body {
            Body::Full(r) if !self.holds.contains(&row.hash) => Some((row, Some(r))),
            _ => Some((row, None)),
        }
    }
}

fn content_hash(rec: &Record) -> Hash {
    rec.content_hash(&|_| true).unwrap_or(Hash::ZERO)
}

fn refs_of(rec: &Record) -> View<BTreeMap<String, Vec<String>>> {
    match rec.field(REFS_FIELD) {
        None => View::Ready(BTreeMap::new()),
        Some(Value::Map(m)) => {
            let mut out = BTreeMap::new();
            for (ns, v) in m {
                let Value::List(items) = v else { return View::Unreadable };
                let mut keys = Vec::with_capacity(items.len());
                for i in items {
                    let Value::Str(k) = i else { return View::Unreadable };
                    keys.push(k.clone());
                }
                keys.sort();
                keys.dedup();
                out.insert(ns.clone(), keys);
            }
            View::Ready(out)
        }
        Some(_) => View::Unreadable,
    }
}

fn pins_of(rec: &Record) -> View<Vec<Pin>> {
    match rec.field(PINS_FIELD) {
        None => View::Ready(Vec::new()),
        Some(Value::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for i in items {
                let Value::List(p) = i else { return View::Unreadable };
                let [Value::Str(t), Value::Str(id), Value::Bytes(h)] = p.as_slice() else {
                    return View::Unreadable;
                };
                let Ok(h) = <[u8; 32]>::try_from(h.as_slice()) else { return View::Unreadable };
                out.push(Pin {
                    table: t.clone(),
                    id: id.clone(),
                    content_hash: Hash(h),
                });
            }
            View::Ready(out)
        }
        Some(_) => View::Unreadable,
    }
}

struct Rv<'a> {
    table: &'a str,
    id: &'a str,
    rec: &'a Record,
    content: Hash,
    refs: View<BTreeMap<String, Vec<String>>>,
    pins: View<Vec<Pin>>,
}

impl RecordView for Rv<'_> {
    fn table(&self) -> &str {
        self.table
    }
    fn id(&self) -> &str {
        self.id
    }
    fn content_hash(&self) -> Hash {
        self.content
    }
    fn readable(&self) -> bool {
        true
    }
    fn field(&self, name: &str) -> Slot {
        match self.rec.field(name) {
            Some(v) => Slot::Value(v.clone()),
            None => Slot::Missing,
        }
    }
    fn refs(&self, ns: &str) -> View<Vec<String>> {
        match &self.refs {
            View::Ready(m) => View::Ready(m.get(ns).cloned().unwrap_or_default()),
            View::Unreadable => View::Unreadable,
        }
    }
    fn pins(&self) -> View<Vec<Pin>> {
        self.pins.clone()
    }
}

struct Cv<'a> {
    cx: &'a Ctx<'a>,
    keys: &'a [FactKey],
    /// The pool, handed over on the first load.
    pool: std::sync::Mutex<Option<Vec<ClaimFact>>>,
    writers: View<Writers>,
}

impl ClaimsView for Cv<'_> {
    fn load(&self) -> View<Vec<ClaimFact>> {
        let first = self.pool.lock().ok().and_then(|mut p| p.take());
        View::Ready(first.unwrap_or_else(|| self.cx.facts.cloned(self.keys)))
    }
    fn writers(&self, _table: &str, _id: &str) -> View<Writers> {
        self.writers.clone()
    }
    fn family(&self, actor: &str) -> ActorFamily {
        self.cx.family(actor)
    }
    fn role(&self, actor: &str) -> Option<String> {
        self.cx.role(actor)
    }
}

struct Up<'a> {
    cx: &'a Ctx<'a>,
}

impl UpstreamView for Up<'_> {
    fn content_hash(&self, table: &str, id: &str) -> Target {
        match self.cx.visible(table, id) {
            None => Target::Absent,
            Some((_, None)) => Target::Unreadable,
            Some((_, Some(r))) => Target::Hash(content_hash(r)),
        }
    }
}

/// One graded record: its row and tags (tag text, value).
#[derive(Clone)]
struct Graded {
    row: RowGrade,
    tags: Vec<(String, Vec<u8>)>,
}

fn grade_one(cx: &Ctx<'_>, table: &str, id: &str) -> Option<(Outcome, Graded)> {
    let (row, rec) = cx.visible(table, id)?;
    let Some(rec) = rec else {
        return Some((Outcome::Unreadable, Graded {
            row: RowGrade::Unreadable { hash: row.hash },
            tags: Vec::new(),
        }));
    };
    let refs = refs_of(rec);
    let empty = BTreeMap::new();
    let keys = cx.facts.pool(table, id, match &refs {
        View::Ready(m) => m,
        View::Unreadable => &empty,
    });
    let pool: Vec<&ClaimFact> = keys.iter().filter_map(|k| cx.facts.all.get(k)).collect();
    let writer = cx.sys.writer(table, id);
    let writers = cx.writers_of(writer.as_ref());
    let content = content_hash(rec);
    let rv = Rv {
        table,
        id,
        rec,
        content,
        refs: refs.clone(),
        pins: pins_of(rec),
    };
    let cv = Cv {
        cx,
        keys: &keys,
        pool: std::sync::Mutex::new(Some(pool.iter().map(|f| (*f).clone()).collect())),
        writers: writers.clone(),
    };
    let up = Up { cx };
    let outcome = rules::grade(&rv, &cv, &up, Some(cx.policy));
    let Outcome::Graded(why) = &outcome else {
        return Some((outcome, Graded {
            row: RowGrade::Unreadable { hash: row.hash },
            tags: Vec::new(),
        }));
    };
    let level = why.level;
    let row = RowGrade::Graded {
        hash: row.hash,
        level,
        why: why_digest(&outcome),
    };
    let mut tags: Vec<(String, Vec<u8>)> = Vec::new();
    let mut plain: Vec<String> = Vec::new();
    let mut t = |s: String| plain.push(s);
    t(format!("grade={level}"));
    for l in 0..=level {
        t(format!("grade_ge={l}"));
    }
    let families: BTreeSet<String> = match &writers {
        View::Ready(Writers::Families(f)) => f.clone(),
        _ => BTreeSet::new(),
    };
    if let Some(w) = &writer {
        for a in &w.actors {
            t(format!("_touched_by:{a}"));
            if let ActorFamily::Named(f) = cx.family(a) {
                t(format!("_touched_family:{f}"));
            }
        }
        for s in &w.sessions {
            t(format!("_session:{}", s.to_hex()));
        }
        if w.revoked {
            t("_session_revoked".to_owned());
        }
    }
    // The pool holds every testimony about the record; the tags are a set,
    // so each (kind, result, attester) is spelled out once.
    let mut attested: BTreeSet<(&str, Option<&str>, &str)> = BTreeSet::new();
    for c in pool.iter().copied() {
        if !c.counts || !c.readable {
            continue;
        }
        let Some(kind) = &c.kind else { continue };
        let rules::Subject::Version { table: ct, id: ci, content_hash } = &c.subject else {
            continue;
        };
        if ct != table || ci != id || *content_hash != content {
            continue;
        }
        let result = match c.body.iter().find(|(n, _)| n == "result") {
            Some((_, Value::Str(r))) => Some(r.as_str()),
            _ => None,
        };
        attested.insert((kind.as_str(), result, c.actor.as_str()));
    }
    for (kind, result, actor) in attested {
        t(format!("_claim:{kind}"));
        if let Some(r) = result {
            t(format!("_claim:{kind}:{r}"));
        }
        if let ActorFamily::Named(f) = cx.family(actor) {
            t(format!("_attester_family:{kind}:{f}"));
            if families.contains(&f) {
                t(format!("_same_family:{kind}"));
            }
        }
    }
    if let View::Ready(m) = &refs {
        for (ns, keys) in m {
            for k in keys {
                t(format!("_ref:{ns}:{k}"));
                let mut best: Option<&ClaimFact> = None;
                for c in pool.iter().copied() {
                    if !c.counts || !c.readable {
                        continue;
                    }
                    let rules::Subject::Key { ns: cn, key: ck } = &c.subject else { continue };
                    if cn != ns || ck != k {
                        continue;
                    }
                    if best.is_none_or(|b| (c.valid_ms, c.id) > (b.valid_ms, b.id)) {
                        best = Some(c);
                    }
                }
                if let Some(b) = best
                    && let Some((_, Value::Str(st))) = b.body.iter().find(|(n, _)| n == "result")
                {
                    tags.push((format!("_ref_status:{ns}:{st}"), b.valid_ms.to_be_bytes().to_vec()));
                }
            }
        }
    }
    if let View::Ready(pins) = rv.pins() {
        let stale = pins.iter().any(|p| match up.content_hash(&p.table, &p.id) {
            Target::Hash(h) => h != p.content_hash,
            _ => true,
        });
        if stale {
            tags.push(("_upstream_stale".to_owned(), Vec::new()));
        }
    }
    plain.sort_unstable();
    plain.dedup();
    tags.extend(plain.into_iter().map(|s| (s, Vec::new())));
    Some((outcome, Graded { row, tags }))
}

// ---------------------------------------------------------------- level trees

fn build_level(level: u8, rows: &BTreeMap<(String, String), RowGrade>) -> Result<LevelTree> {
    let mut per: BTreeMap<&str, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for ((t, id), r) in rows {
        if let RowGrade::Graded { hash, level: l, .. } = r
            && *l >= level
        {
            per.entry(t.as_str()).or_default().push((id.as_bytes().to_vec(), *hash));
        }
    }
    let mut tables: Vec<(&str, Hash)> = Vec::new();
    let mut nodes = Vec::new();
    for (t, entries) in &per {
        let up = prolly::build(entries)?;
        tables.push((t, up.root));
        nodes.extend(up.nodes);
    }
    let db = DbRoot::new(&tables)?;
    let root = db.hash()?;
    Ok(LevelTree { level, db, root, nodes })
}

fn build_levels(max: u8, rows: &BTreeMap<(String, String), RowGrade>, threads: usize) -> Result<Vec<LevelTree>> {
    let levels: Vec<u8> = (0..=max).collect();
    if threads <= 1 {
        return levels.iter().map(|l| build_level(*l, rows)).collect();
    }
    let mut out: Vec<Result<LevelTree>> = Vec::new();
    std::thread::scope(|sc| {
        let hs: Vec<_> = levels.iter().map(|l| sc.spawn(move || build_level(*l, rows))).collect();
        for h in hs {
            out.push(h.join().unwrap_or_else(|_| Err(Error::invalid("level worker panicked"))));
        }
    });
    out.into_iter().collect()
}

// ---------------------------------------------------------------- the snapshot

/// What [`policy_of`] found.
enum PolicyState {
    Off,
    Invalid,
    Ready(Box<Policy>),
}

fn policy_of(snap: &Snap, holds: &BTreeSet<Hash>) -> PolicyState {
    let rows: Vec<&Row> = snap.table(POLICY_TABLE).map(|(_, r)| r).collect();
    match rows.as_slice() {
        [] => PolicyState::Off,
        [row] => match &row.body {
            Body::Full(rec) if !holds.contains(&row.hash) => match rec.field(POLICY_FIELD) {
                Some(Value::Bytes(b)) => match Policy::decode(b) {
                    Ok(p) => PolicyState::Ready(Box::new(p)),
                    Err(_) => PolicyState::Invalid,
                },
                _ => PolicyState::Invalid,
            },
            _ => PolicyState::Invalid,
        },
        _ => PolicyState::Invalid,
    }
}

/// [`grade_snapshot_with`] with default options.
///
/// # Errors
///
/// As [`grade_snapshot_with`].
pub fn grade_snapshot(
    snap: &Snap,
    view: Option<&TrustView>,
    holds: &BTreeSet<Hash>,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
) -> Result<GradeState> {
    grade_snapshot_with(snap, view, holds, seen, as_of_ms, &Options::default())
}

/// Grades one visible snapshot. `view` is the snapshot's own trust view
/// ([`trust_view`]; `None` when it cannot be built), `holds` the versions
/// open `PurgeHeld` entries name, `seen` first event times by claim id (only
/// readable automation `confirm` claims of this snapshot use them; other
/// entries and times below 1 are ignored), `as_of_ms` the judgement time.
///
/// # Errors
///
/// Only a tree or hash rule failure ([`Error::Invalid`], [`Error::Limit`]).
pub fn grade_snapshot_with(
    snap: &Snap,
    view: Option<&TrustView>,
    holds: &BTreeSet<Hash>,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
    opts: &Options,
) -> Result<GradeState> {
    Ok(grade_inner(snap, view, holds, seen, as_of_ms, opts, false)?.0)
}

/// What a ready grade decoded and judged: the base an incremental step
/// continues from.
struct Parts {
    sys: System,
    facts: Facts,
    actors: Actors,
    policy: Policy,
    /// Each business record's row and tags (kept only when asked).
    graded: HashMap<(String, String), Graded>,
}

/// The `seen` entries of readable automation `confirm` claims of `claims`.
fn seen_used<'c>(claims: impl Iterator<Item = &'c ClaimRow>, seen: &BTreeMap<Hash, i64>) -> BTreeMap<Hash, i64> {
    let mut out = BTreeMap::new();
    for c in claims {
        let claim = &c.claim.claim;
        if claim.kind == "confirm"
            && claim.actor == AUTOMATION
            && let Some(ms) = seen.get(&c.id).copied().filter(|ms| *ms >= 1)
        {
            out.insert(c.id, ms);
        }
    }
    out
}

fn grade_inner(
    snap: &Snap,
    view: Option<&TrustView>,
    holds: &BTreeSet<Hash>,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
    opts: &Options,
    keep: bool,
) -> Result<(GradeState, Option<Parts>)> {
    let db_root = snap.db_root()?;
    let view_id = view.map_or(Hash::ZERO, TrustView::view_id);
    let mut out = GradeState {
        stamp: Stamp {
            db_root,
            view_id,
            holds_digest: holds_digest(holds),
            seen_digest: Hash::ZERO,
            as_of_ms,
            next_due_ms: i64::MAX,
            rule_version: RULE_VERSION,
            policy_spec_hash: Hash::ZERO,
            status: Status::Off,
            levels: Vec::new(),
            state_hash: Hash::ZERO,
        },
        rows: BTreeMap::new(),
        tags: BTreeMap::new(),
        cache: BTreeSet::new(),
        levels: Vec::new(),
        seen_missing: 0,
        timed: 0,
        verifications: 0,
        seen_used: BTreeMap::new(),
    };
    let sys = read_system(snap, holds);
    // The time inputs are the same in every state.
    for c in sys.claims.values() {
        let claim = &c.claim.claim;
        if claim.kind != "confirm" {
            continue;
        }
        if let Some(Some(e)) = claim.confirm_expiry() {
            out.timed += 1;
            if e > as_of_ms {
                out.stamp.next_due_ms = out.stamp.next_due_ms.min(e);
            }
        }
        if claim.actor == AUTOMATION && seen.get(&c.id).is_none_or(|ms| *ms < 1) {
            out.seen_missing += 1;
        }
    }
    out.seen_used = seen_used(sys.claims.values(), seen);
    out.stamp.seen_digest = seen_digest(&out.seen_used);
    let policy = match policy_of(snap, holds) {
        PolicyState::Off => return Ok((out, None)),
        PolicyState::Invalid => {
            out.stamp.status = Status::PolicyInvalid;
            return Ok((out, None));
        }
        PolicyState::Ready(p) => p,
    };
    let Some(view) = view else {
        out.stamp.status = Status::TrustUnavailable;
        return Ok((out, None));
    };
    let actors = read_actors(snap);
    let judged = judge(&sys, view, &out.seen_used, as_of_ms, opts);
    out.verifications = judged.verifications;
    out.cache = judged.cache;
    let mut graded = HashMap::new();
    {
        let cx = Ctx {
            snap,
            holds,
            policy: &policy,
            facts: &judged.facts,
            actors: &actors,
            sys: &sys,
        };
        let mut keys: Vec<(&str, &str)> = Vec::new();
        for (t, rows) in &snap.tables {
            if is_business(t) {
                keys.extend(rows.keys().map(|id| (t.as_str(), id.as_str())));
            }
        }
        let results = grade_many(&cx, &keys, opts.threads);
        for ((t, id), g) in keys.iter().zip(results) {
            let Some(g) = g else { continue };
            out.tags.extend(tag_entries(t, id, &g.tags));
            out.rows.insert(((*t).to_owned(), (*id).to_owned()), g.row);
            if keep {
                graded.insert(((*t).to_owned(), (*id).to_owned()), g);
            }
        }
    }
    let max = (policy.levels().len() - 1) as u8;
    out.levels = build_levels(max, &out.rows, opts.threads)?;
    out.stamp.levels = out.levels.iter().map(|l| (l.level, l.root)).collect();
    out.stamp.policy_spec_hash = policy.spec_hash();
    out.stamp.status = Status::Ready;
    out.stamp.state_hash = State {
        db_root,
        level_roots: out.stamp.levels.clone(),
    }
    .hash()?;
    let parts = Parts {
        sys,
        facts: judged.facts,
        actors,
        policy: *policy,
        graded,
    };
    Ok((out, Some(parts)))
}

fn grade_many(cx: &Ctx<'_>, keys: &[(&str, &str)], threads: usize) -> Vec<Option<Graded>> {
    let run = |chunk: &[(&str, &str)]| -> Vec<Option<Graded>> {
        chunk.iter().map(|(t, id)| grade_one(cx, t, id).map(|(_, g)| g)).collect()
    };
    let threads = threads.clamp(1, MAX_THREADS);
    if threads == 1 || keys.len() < 64 {
        return run(keys);
    }
    let size = keys.len().div_ceil(threads);
    let mut out = Vec::with_capacity(keys.len());
    std::thread::scope(|sc| {
        let hs: Vec<_> = keys.chunks(size).map(|c| sc.spawn(move || run(c))).collect();
        for h in hs {
            out.extend(h.join().unwrap_or_default());
        }
    });
    out
}

/// The outcome of one business record, by the same path as
/// [`grade_snapshot`] (not from stored digests). `None` when the record is
/// not in the snapshot; [`Outcome::Off`] when there is no policy.
///
/// # Errors
///
/// [`Error::Invalid`] when the policy is invalid or the trust view missing.
pub fn why(
    snap: &Snap,
    view: Option<&TrustView>,
    holds: &BTreeSet<Hash>,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
    table: &str,
    id: &str,
) -> Result<Option<Outcome>> {
    if !is_business(table) || snap.tables.get(table).and_then(|t| t.get(id)).is_none() {
        return Ok(None);
    }
    let policy = match policy_of(snap, holds) {
        PolicyState::Off => return Ok(Some(Outcome::Off)),
        PolicyState::Invalid => return Err(Error::invalid("the snapshot's policy is invalid")),
        PolicyState::Ready(p) => p,
    };
    let view = view.ok_or_else(|| Error::invalid("the snapshot's trust view is unavailable"))?;
    let sys = read_system(snap, holds);
    let used = seen_used(sys.claims.values(), seen);
    let actors = read_actors(snap);
    let judged = judge(&sys, view, &used, as_of_ms, &Options { threads: 1, warm: None });
    let cx = Ctx {
        snap,
        holds,
        policy: &policy,
        facts: &judged.facts,
        actors: &actors,
        sys: &sys,
    };
    Ok(grade_one(&cx, table, id).map(|(o, _)| o))
}

// ---------------------------------------------------------------- from a dump

/// What [`grade_from_dump`] gives.
#[derive(Clone, Debug)]
pub enum DumpGrade {
    /// The dump does not hold what grading needs: a file is unusable, or its
    /// database root differs from the expected one (a missing table file,
    /// a missing upstream). Never a lower level.
    Insufficient(String),
    /// The graded snapshot.
    Graded(Box<GradeState>),
}

/// Grades the dump at `dir` (its `db/`) with the anchor chain `anchor`
/// verified from `genesis`: the trust view, the database root, and every
/// level come from the files alone. `expect_db_root` is the database root
/// a signed state names; a dump whose own root differs is
/// [`DumpGrade::Insufficient`]. `holds` simulates held versions not yet in
/// the dump (normally empty: a dump writes held versions masked).
///
/// # Errors
///
/// [`Error::Io`] when the directory cannot be read.
pub fn grade_from_dump(
    dir: &FsPath,
    anchor: &AnchorInput,
    seen: &BTreeMap<Hash, i64>,
    as_of_ms: i64,
    expect_db_root: Option<&Hash>,
    holds: &BTreeSet<Hash>,
) -> Result<DumpGrade> {
    let loaded = crate::dump::load_dir(dir, None)?;
    if let Err(e) = loaded.check_strict() {
        return Ok(DumpGrade::Insufficient(e.to_string()));
    }
    let items = match loaded.items() {
        Ok(i) => i,
        Err(e) => return Ok(DumpGrade::Insufficient(e.to_string())),
    };
    let rows = items.into_iter().map(|it| {
        let t = it.table().to_owned();
        let id = it.id().to_owned();
        let body = match it.body {
            crate::dump::Body::Full(r) => Body::Full(Arc::new(r)),
            crate::dump::Body::Masked(_) => Body::Masked,
        };
        (t, id, Row { hash: it.hash, body })
    });
    let snap = Snap::from_rows(rows)?;
    if let Some(want) = expect_db_root
        && snap.db_root()? != *want
    {
        return Ok(DumpGrade::Insufficient("the dump's database root differs from the expected root".to_owned()));
    }
    let view = trust_view(&snap, Some(anchor));
    let g = grade_snapshot(&snap, view.as_ref(), holds, seen, as_of_ms)?;
    Ok(DumpGrade::Graded(Box::new(g)))
}

/// Whether the seal scope is a grading input (batch and carry seals are;
/// snapshot and release seals are not).
#[must_use]
pub fn is_grading_seal(scope: Scope) -> bool {
    matches!(scope, Scope::Batch | Scope::Carry)
}
