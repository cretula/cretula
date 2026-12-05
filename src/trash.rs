// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Tombstones, the recycle bin, and undelete with preview and apply.
//!
//! # Tombstones
//!
//! `Tombstones` is a derived key-value table kept with the history tables
//! by [`history::sync`] and rebuilt by [`history::HistoryBuilder`]:
//!
//! | Key | Value |
//! |---|---|
//! | `table ‖ 0 ‖ id` | `seq u64 ‖ time u64 ‖ version[32] ‖ session[32]` (big-endian, 80 bytes) |
//!
//! A record has a tombstone exactly when it is absent at the head and some
//! commit on the head's first-parent chain had it. `seq` and `time` belong
//! to the commit that last deleted it, `version` is the version it had just
//! before that commit, and `session` is that commit's session for the
//! record. The entry is a function of the `History` table, so the deleting
//! commit writes it, and an undelete, a new insert of the same id, or a
//! head switch removes or changes it, all in the same transaction; a
//! rebuild after `.vidx` loss or a whole-file rewrite gives the same table.
//!
//! The reason of a deletion is not in the table: commits carry no free text
//! and the reason belongs to the session header's `deletes` list in
//! `_sessions`, which can be masked. [`trash_with`] asks a
//! [`DeleteReasons`] for it; [`NoReasons`] answers `None`, and
//! [`crate::session::SessionReasons`] reads the deleting commit's header.
//! A header's reason is a code ([`crate::systables::reason_code`]) and the
//! list shows the code as is; the table from codes to wording belongs to
//! the application, not to the engine.
//!
//! # Undelete
//!
//! [`preview_undelete`] and [`undelete_apply_os`] share the gate's
//! planning and judgement. The plan restores the exact historical record
//! under a new revert session and compares invariants against the parent
//! of the deletion. The report and confirmations land with that record.
//!
//! # Immediate purge
//!
//! [`preview_purge`] reads the
//! request against one snapshot: the plan hash (it binds the preview inputs
//! only: targets, searched fields, reason, option, keep list, the P1
//! header, the head, and the local state), the head leaves P1 deletes, the
//! closure scan with a fresh salt (positions outside the targets and the
//! keep list, kept positions, places the engine cannot erase), a
//! `purge-active-control` refusal, and the P1 report with its
//! `purge-output-hit` check, its canonical body, and its `report_hash`.
//!
//! # Two authorizations
//!
//! P1 needs two things that are bound and checked apart. The owner's
//! single-signed `purge` claim authorizes the masking and signs the plan
//! (`Change(plan_hash)`). P1's deletions are ordinary deletions: the P1
//! report goes through the ordinary gate's checks, the invariants, the emergency state, and
//! the confirmations of the ordinary gate (`gate::apply`'s rules, judged by
//! the [`PurgeJudge`]), and its reject line is not lowered. A confirmation
//! signs the report's `change_digest` and `report_hash` like any other.
//!
//! The report judges the step without the rows that authorize it: the
//! deletions and the P1 header only. The `purge` claim, the confirmations,
//! and the report row itself are added to the commit after the judgement
//! (confirmations stay out of the operation root), so
//! the report does not depend on the claim's record nonce and the preview's
//! `report_hash` is the one recomputed under the lock. The claim signs the
//! plan, the confirmations sign the report: neither signs the other.
//!
//! The `purge` claim and every confirmation P1 writes are new claims of
//! the P1 step: one whose `valid_ms` is more than an hour after the P1
//! commit's time is `claim-future`, the unconfirmable reject replay gives
//! such a step, so P1 refuses it rather than land a
//! step replay would reject. `valid_ms` is otherwise not judged: it is the
//! time the event happened, and the time-bound reasons
//! read the step's engine time.
//!
//! # Space
//!
//! P1 is admitted on its worst-case size, never on a fixed budget: the
//! masked forms, the rows it writes, the tree nodes, the root and the
//! commit, the scan credential, the history tables it writes and reads
//! again from the masked versions, the `erased` root, and the local
//! pointers. The preview estimates it without confirmations
//! ([`PurgePreview::budget`], [`Error::Full`] when the remedy reserve does
//! not hold it); [`purge_apply`] estimates it before the lock with the
//! rows it will write and counts it again under the lock (more is
//! [`Error::Stale`]). The transaction that sets `Rewriting` is estimated on
//! its own (the local state only). A preview takes no OS randomness: its
//! salt and the nonces of the rows it simulates come from the plan.
//!
//! [`purge_apply`] takes the owner's `purge` claim, the preview's
//! [`Intent`], and the confirmations, and runs P1 inside one maintenance
//! session. Under the lock, in this order: the head is `expected_base`
//! ([`Error::Stale`], before anything else is judged); the space;
//! the recomputed plan hash is the caller's ([`Error::Stale`]); the claim;
//! `purge-active-control`; the closure scan; `claim-future`; the report
//! recomputed, with
//! every table an invariant rule in force guards in its base; a frozen
//! store or a suspended P1 session or parent session (`store-frozen`,
//! `session-suspended`) refuses; `purge-output-hit` of the report and of
//! every row P1 writes; the recomputed `report_hash` is the caller's
//! ([`Error::Stale`]); every confirmation is `ok`; the verdict is
//! not `reject` and a `confirm` verdict is approved; the size counted
//! again is no more than was admitted. Then in one commit it
//! masks every target version, deletes exactly the targets that are the
//! head leaf of a user table (a system table leaf keeps pointing at the
//! same hash; a history version or losing candidate leaves the tree
//! alone), writes the P1 header (its `deletes` list those keys with the
//! claim's reason), the claim, the report (`impact`), and each
//! confirmation not yet in `_claims`, adds the targets to the `erased`
//! root, stores the salted scan credential as an unreachable object, and
//! sets `Masked { purge_id = credential hash, plan_hash }`. Step 5 scans
//! the closure with the credential, sets `Rewriting`, and rewrites the
//! file; only a finished rewrite is [`PurgeOutcome::Done`], and anything
//! that stops step 5 after a durable P1 is
//! [`PurgeOutcome::MaskedPendingRewrite`] with its reason, never a plain
//! error. The new file holds neither the credential nor the original
//! bytes.
//!
//! What P1 writes itself (the header, the claim, the report, the
//! confirmations) passes the credential in the preview (the claim
//! simulated; no confirmation yet) and under the lock before anything is
//! written; a hit is `purge-output-hit`. Table names
//! and record ids equal to a target value are keys outside the purge.
//! The preview lists them, the credential records them, and a
//! string equal to one is a key position, not a hit, only at a place a
//! system record's layout fixes for a table name or record id (the list
//! is in `guard::erase`), in the preview, under the lock, and in step 5;
//! the same string anywhere else in a system record still hits. So a purge
//! P1 accepted never finds its own writes in step 5.
//!
//! While the state is `Masked` or `Rewriting`, `load_git`, compaction,
//! `rebuild_from_git`, `import_git_rev`, and another purge are
//! [`Error::PurgePending`]; local
//! writes pass [`erase_gate`]; [`purge_resume`] finishes (the same request
//! again does too). The reason codes that refuse are the closed ones of
//! `guard::erase`; refusals are [`Error::Invalid`] naming the code, and
//! nothing is written.
//!
//! # Formal entries
//!
//! [`preview_purge_local`] reads an engine-opened snapshot: the whole
//! [`LocalBase`] (every reference of the store listed), the version 2
//! plan hash over it ([`DOMAIN_PURGE_PLAN_V2`]), and the whole-store
//! copies the engine left beside the store ([`engine_copies`]), which the
//! purge does not rewrite. [`purge_apply_os`] takes
//! that base, the plan, and the report CE ([`PurgeIntent`]): it checks the
//! CE on its own first, opens the store without recovery or an open hook,
//! and under the maintenance lock compares the whole base field by field
//! before anything else; the step's time is the engine's clock read there.
//! A pending rewrite file is [`PurgeRefusal::NeedsRecovery`]: only
//! [`purge_resume_os`] adopts or removes one. Both report how far they got
//! ([`PurgeProgress`], [`PurgeStop`]): refused before P1, P1 of unknown
//! outcome, masked with the rewrite waiting (phase and typed cause), renamed
//! with the directory sync unconfirmed (with [`RenamedRewrite`] evidence a
//! later resume confirms under its locks), or done. The fixture entries
//! ([`purge_apply`], [`purge_resume`]) keep a caller's backend, judge, and
//! time, and report [`PurgeOutcome`].
//!
//! [`undelete_apply`], [`purge_apply`], [`purge_apply_os`],
//! [`purge_resume`], and [`purge_resume_os`] are write entries: an `agent`
//! build (no `admin` feature) has none of them.

#![cfg_attr(not(feature = "admin"), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};

use crate::ce::Value;
use crate::commit::{self, Commit, DbRoot, REPORTS_TABLE, SESSIONS_TABLE};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{Claim, OWNER, PublicKey, SignedClaim, Subject};
use crate::guard::authorization::Approval;
use crate::guard::erase::{self, PURGE_ACTIVE_CONTROL, Position, ScanCredential};
use crate::guard::gate::{Intent, LocalBase};
use crate::guard::{
    self, Committer, ConfirmStatus, Dims, Entry, GroupRow, Materialized, Metric, Op, OpArgs, ReasonInstance, Report,
    Snapshot, Verdict, Version, WriteOp,
};
use crate::hash::sha256::Sha256;
use crate::hashing::{StoreNodes, write_made_nodes};
use crate::history;
use crate::j1_state;
use crate::prolly;
use crate::rebuild;
use crate::record::{self, Record};
use crate::replay;
use crate::session::{Session, UNATTRIBUTED_ACTOR};
use crate::storage::{
    Backend, BackendRead, ChangeSize, Durability, Head, KeyRange, Kv, LocalChange, Maintenance, ObjKind,
    ReadStore, RenameFailure, RenamedRewrite, Repr, RewritePlan, RewritePurpose, RewriteSource, RewriteState, ScanStep, SpaceBudget,
    StoreIdentity, StoreMeta, WriteClass, prefix_end,
};
use crate::systables::{self, CLAIMS_TABLE, SystemRecord};

/// Bytes of a tombstone value.
pub const TOMBSTONE_VALUE_LEN: usize = 80;

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

// ---------------------------------------------------------------- table format

/// Key of the tombstone of `(table, id)`.
#[must_use]
pub fn tombstone_key(table: &str, id: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(table.len() + id.len() + 1);
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k
}

pub(crate) fn tombstone_value(seq: u64, time_ms: i64, version: &Hash, session: &Hash) -> Result<Vec<u8>> {
    let time = u64::try_from(time_ms).map_err(|_| corrupt("tombstone time is out of range"))?;
    let mut v = Vec::with_capacity(TOMBSTONE_VALUE_LEN);
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&time.to_be_bytes());
    v.extend_from_slice(&version.0);
    v.extend_from_slice(&session.0);
    Ok(v)
}

fn hash_at(b: &[u8], at: usize) -> Result<Hash> {
    let s = b.get(at..at + 32).ok_or(corrupt("tombstone value is short"))?;
    let mut a = [0u8; 32];
    a.copy_from_slice(s);
    Ok(Hash(a))
}

fn u64_at(b: &[u8], at: usize) -> Result<u64> {
    let s: [u8; 8] = b
        .get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or(corrupt("tombstone value is short"))?;
    Ok(u64::from_be_bytes(s))
}

fn decode_entry(key: &[u8], v: &[u8]) -> Result<TrashEntry> {
    if v.len() != TOMBSTONE_VALUE_LEN {
        return Err(corrupt("tombstone value has the wrong length"));
    }
    let cut = key.iter().position(|&b| b == 0).ok_or(corrupt("tombstone key has no id"))?;
    let (table, id) = (&key[..cut], &key[cut + 1..]);
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| corrupt("tombstone key is not utf-8"));
    let seq = u64_at(v, 0)?;
    if seq == 0 {
        return Err(corrupt("tombstone holds sequence number 0"));
    }
    let time_ms = i64::try_from(u64_at(v, 8)?).map_err(|_| corrupt("tombstone time is out of range"))?;
    Ok(TrashEntry {
        table: text(table)?,
        id: text(id)?,
        seq,
        time_ms,
        version: hash_at(v, 16)?,
        session: hash_at(v, 48)?,
        reason: None,
    })
}

// ---------------------------------------------------------------- trash

/// Which tombstones [`trash`] lists. Every condition that is set must hold.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrashFilter {
    /// Only this table.
    pub table: Option<String>,
    /// Only deletions by this session.
    pub session: Option<Hash>,
    /// Only deletions at or after this time.
    pub from_ms: Option<i64>,
    /// Only deletions before this time.
    pub until_ms: Option<i64>,
}

impl TrashFilter {
    fn keeps(&self, e: &TrashEntry) -> bool {
        self.session.is_none_or(|s| s == e.session)
            && self.from_ms.is_none_or(|t| e.time_ms >= t)
            && self.until_ms.is_none_or(|t| e.time_ms < t)
    }
}

/// One deleted record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashEntry {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Sequence number of the commit that deleted it.
    pub seq: u64,
    /// Time of that commit.
    pub time_ms: i64,
    /// The version it had just before.
    pub version: Hash,
    /// The deleting commit's session for this record.
    pub session: Hash,
    /// Why, when a [`DeleteReasons`] knows: from a session header, a reason
    /// code.
    pub reason: Option<String>,
}

/// Where the reason of a deletion comes from: the session header of the
/// deleting session (its `deletes` list), read through the deleting
/// commit. Called once per listed entry; an implementation caches headers
/// itself.
pub trait DeleteReasons {
    /// The reason recorded for `entry`, or `None`.
    fn reason(&self, r: &dyn BackendRead, entry: &TrashEntry) -> Result<Option<String>>;
}

/// Knows no reasons.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoReasons;

impl DeleteReasons for NoReasons {
    fn reason(&self, _: &dyn BackendRead, _: &TrashEntry) -> Result<Option<String>> {
        Ok(None)
    }
}

/// Deleted records that pass `f`, by table and id ascending, without
/// reasons.
pub fn trash(r: &dyn BackendRead, f: &TrashFilter) -> Result<Vec<TrashEntry>> {
    trash_with(r, f, &NoReasons)
}

/// [`trash`] with reasons from `reasons`.
pub fn trash_with(r: &dyn BackendRead, f: &TrashFilter, reasons: &dyn DeleteReasons) -> Result<Vec<TrashEntry>> {
    let prefix = f.table.as_deref().map(|t| {
        let mut p = t.as_bytes().to_vec();
        p.push(0);
        p
    });
    let end = prefix.as_deref().and_then(prefix_end);
    let mut out = Vec::new();
    let mut err = None;
    r.kv_scan(
        Kv::Tombstones,
        KeyRange::new(prefix.as_deref(), end.as_deref()),
        &mut |k, v| match decode_entry(k, v) {
            Ok(e) => {
                if f.keeps(&e) {
                    out.push(e);
                }
                ScanStep::Continue
            }
            Err(e) => {
                err = Some(e);
                ScanStep::Stop
            }
        },
    )?;
    if let Some(e) = err {
        return Err(e);
    }
    for e in &mut out {
        e.reason = reasons.reason(r, e)?;
    }
    Ok(out)
}

/// The tombstone of `(table, id)`, without its reason.
pub fn tombstone(r: &dyn BackendRead, table: &str, id: &str) -> Result<Option<TrashEntry>> {
    let key = tombstone_key(table, id);
    match r.kv_get(Kv::Tombstones, &key)? {
        Some(v) => decode_entry(&key, &v).map(Some),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------- intent, report, guard

/// A single-record restoration under a new revert session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndeleteRequest {
    /// User table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// A specific version, or the last version before deletion.
    pub version: Option<Hash>,
    /// Canonical new `_sessions` record.
    pub header: Record,
}

/// The gate preview and the deletion it compares against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndeletePreview {
    /// Canonical gate report, admission, and base.
    pub gate: guard::gate::Preview,
    /// Version to restore.
    pub version: Hash,
    /// The indexed deletion being undone.
    pub deletion: TrashEntry,
    /// Sequence of the deletion's parent.
    pub baseline_seq: u64,
    /// Worst-case bytes for the previewed landing.
    pub growth_bytes: u64,
}

pub(crate) struct UndeleteSelection {
    pub record: Record,
    pub version: Hash,
    pub deletion: TrashEntry,
    pub baseline: Hash,
}

pub(crate) fn tree_version(r: &dyn BackendRead, db: &DbRoot, table: &str, id: &str) -> Result<Option<Hash>> {
    match db.get(table) {
        Some(root) => prolly::get(&StoreNodes(r), &root, id.as_bytes()),
        None => Ok(None),
    }
}

/// What [`select_undelete_checked`] decides about a request.
pub(crate) enum UndeleteChoice {
    /// The version to restore and the deletion it undoes.
    Selected(Box<UndeleteSelection>),
    /// The request does not apply to this store (a system table, a record
    /// that exists, a version the history does not hold, a held or masked
    /// version): the refusal the local entry reports. Not a store fault.
    Refused(Error),
}

pub(crate) fn select_undelete(r: &dyn BackendRead, table: &str, id: &str, version: Option<Hash>) -> Result<UndeleteSelection> {
    match select_undelete_checked(r, table, id, version)? {
        UndeleteChoice::Selected(s) => Ok(*s),
        UndeleteChoice::Refused(e) => Err(e),
    }
}

/// [`select_undelete`] with its refusals apart from its errors: `Err` is a
/// store that cannot be read or does not agree with its own indexes (a
/// missing object, a deletion the history holds but no tombstone records),
/// never a request that does not apply.
pub(crate) fn select_undelete_checked(r: &dyn BackendRead, table: &str, id: &str, version: Option<Hash>) -> Result<UndeleteChoice> {
    use UndeleteChoice::Refused;
    if table.starts_with('_') {
        return Ok(Refused(Error::invalid("undelete restores a user record")));
    }
    let head = r.head();
    if head.commit == Hash::ZERO {
        return Ok(Refused(Error::NotFound));
    }
    let db = commit::read_db(r, &head.db_root)?;
    let held = replay::held_versions(r)?;
    if let Some(h) = tree_version(r, &db, table, id)? {
        if held.contains(&h) {
            return Ok(Refused(Error::NotFound));
        }
        let obj = r.object(&h)?.ok_or(corrupt("head record is missing"))?;
        return if obj.kind != ObjKind::RECORD {
            Err(corrupt("head version is not a record"))
        } else if obj.repr == Repr::Masked {
            Ok(Refused(Error::NotFound))
        } else {
            Ok(Refused(Error::invalid("the record already exists")))
        };
    }
    let hist = history::history(r, table, id)?;
    let Some(deletion) = tombstone(r, table, id)? else {
        // The history maintains the tombstone of every deletion it holds.
        if hist.last().is_some_and(|v| v.version.is_none()) {
            return Err(corrupt("an indexed deletion has no tombstone"));
        }
        return Ok(Refused(Error::NotFound));
    };
    let chosen = version.unwrap_or(deletion.version);
    let [.., last, removed] = hist.as_slice() else {
        return Err(corrupt("tombstone has no indexed deletion and prior version"));
    };
    if removed.seq != deletion.seq || removed.session != deletion.session || removed.version.is_some()
        || last.version != Some(deletion.version) {
        return Err(corrupt("tombstone differs from history"));
    }
    let Some(chosen_seq) = hist.iter().rev().find(|v| v.version == Some(chosen)).map(|v| v.seq) else {
        return Ok(Refused(Error::NotFound));
    };
    let tip = history::tip(r)?.filter(|tip| tip.commit == head.commit)
        .ok_or(corrupt("history tip differs from the store head"))?;
    let parent_seq = deletion.seq.checked_sub(1).filter(|s| chosen_seq <= *s && deletion.seq <= tip.seq)
        .ok_or(corrupt("tombstone sequence is outside the first-parent history"))?;
    let mut at = tip.commit;
    let mut baseline = None;
    for seq in (chosen_seq..=tip.seq).rev() {
        let c = commit::read_commit(r, &at)?;
        if seq == chosen_seq || seq == deletion.seq || seq == parent_seq {
            let indexed = history::commit_at(r, seq)?.ok_or(corrupt("historical commit is not indexed"))?;
            if indexed.commit != at || indexed.time_ms != c.time_ms {
                return Err(corrupt("indexed commit differs from the first-parent chain"));
            }
            let db = commit::read_db(r, &c.db_root)?;
            let v = tree_version(r, &db, table, id)?;
            if seq == deletion.seq && (c.time_ms != deletion.time_ms || c.session != deletion.session || v.is_some())
                || seq == parent_seq && v != Some(deletion.version)
                || seq == chosen_seq && v != Some(chosen) {
                return Err(corrupt("historical record differs from its indexed version"));
            }
            if seq == parent_seq {
                baseline = Some(c.db_root);
            }
        }
        at = c.parents.first().copied().unwrap_or(Hash::ZERO);
    }
    let obj = r.object(&chosen)?.ok_or(corrupt("indexed record version is missing"))?;
    if obj.kind != ObjKind::RECORD {
        return Err(corrupt("indexed version is not a record"));
    }
    if obj.repr == Repr::Masked {
        return Ok(Refused(Error::Purged));
    }
    if held.contains(&chosen) {
        return Ok(Refused(Error::NotFound));
    }
    let record = Record::decode(&obj.bytes)?;
    if record.table != table || record.id != id || record.hash()? != chosen {
        return Err(corrupt("indexed version does not match the record"));
    }
    Ok(UndeleteChoice::Selected(Box::new(UndeleteSelection {
        record,
        version: chosen,
        deletion,
        baseline: baseline.ok_or(corrupt("historical deletion has no parent"))?,
    })))
}

/// Previews restoring the selected historical version on one snapshot.
///
/// # Errors
///
/// Selection, storage, policy, and capacity errors.
pub fn preview_undelete(b: &dyn ReadStore, req: &UndeleteRequest) -> Result<UndeletePreview> {
    guard::gate::preview_undelete(b, req)
}

/// Opens an existing store and applies an undelete confirmed against its
/// effective policy. Rechecks the report and historical version under lock.
/// Unix only.
///
/// # Errors
///
/// A gate refusal, including failure to open the store and
/// `unsupported-platform` off Unix, before anything is read or written.
#[cfg(feature = "admin")]
pub fn undelete_apply_os(
    at: &crate::storage::StorePath<'_>,
    req: &UndeleteRequest,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
) -> std::result::Result<guard::gate::Landed, guard::gate::Refusal> {
    guard::gate::undelete_apply_os(at, req, intent, confirmations)
}

#[cfg(feature = "admin")]
raw_pub! {
/// Lands a previewed undelete on a caller's backend under the policy and
/// extras the caller supplies. A fixture entry: the formal entry is
/// [`undelete_apply_os`], which takes both from the store. Not in an `agent`
/// build; public with `admin` and `raw`.
///
/// # Errors
///
/// As [`undelete_apply_os`].
#[allow(clippy::too_many_arguments)]
pub fn undelete_apply(
    b: &mut dyn Backend,
    req: &UndeleteRequest,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    views: &dyn guard::gate::ViewSource,
    extras: &guard::gate::Extras,
    opts: &guard::gate::Options<'_>,
) -> std::result::Result<guard::gate::Landed, guard::gate::Refusal> {
    guard::gate::apply_undelete_fixture(b, req, intent, confirmations, views, extras, opts)
}
}

/// A narrow OS writer's error.
#[cfg(feature = "admin")]
#[derive(Debug)]
pub enum OsWriteError {
    /// The store could not be opened.
    Open(Error),
    /// The requested write failed.
    Write(Error),
}

// ---------------------------------------------------------------- immediate purge

/// Domain of [`PurgePreview::plan_hash`] of a fixture preview
/// ([`preview_purge`]).
pub const DOMAIN_PURGE_PLAN: &[u8] = b"cretula/v1/purge-plan\0";
/// Domain of the formal plan hash ([`preview_purge_local`]): its
/// preimage adds the fixed header byte for byte and the whole
/// [`LocalBase`] the preview read. A plan hash of the version 1 layout
/// never matches it: the formal entry finds such material Stale.
pub const DOMAIN_PURGE_PLAN_V2: &[u8] = b"cretula/v2/purge-plan\0";
/// Default `pending_file` of the `Rewriting` state.
pub const PURGE_PENDING_FILE: &str = "rewrite-pending";

/// One target: a stored version of `(table, id)`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PurgeTarget {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record version.
    pub version: Hash,
}

/// What P1 does with a target that is the head leaf of a user table. The
/// first version has `delete` only: to keep the record, write a
/// version without the value first, then purge the old versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgeOption {
    /// Delete the leaf in P1.
    Delete,
}

/// An immediate purge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeRequest {
    /// Versions to mask, strictly ascending by `(table, id, version)`, 1 to
    /// 4,096 (the `purge` claim's shape).
    pub targets: Vec<PurgeTarget>,
    /// Top-level fields whose values and nonces the scan looks for; the
    /// whole version is masked whatever they are.
    pub fields: Vec<String>,
    /// Reason code (`body.reason` of the claim and the header's `deletes`).
    pub reason: String,
    /// What P1 does with a current user leaf.
    pub option: PurgeOption,
    /// The explicit keep list: positions that may keep a target value.
    pub keep: BTreeSet<Position>,
    /// The P1 session header record: a new header whose `deletes` are
    /// exactly [`purge_deletes`] with `reason`.
    pub header: Record,
}

/// A place the purge cannot erase, listed by the preview.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unerasable {
    /// A table name or record id equal to a target value (keys stay).
    Key {
        /// Table.
        table: String,
        /// Record id.
        id: String,
    },
    /// A confirmation citing (`report_hash_seen`) a report that holds a
    /// target value as a dimension: its `reasons_acked` and
    /// `impact_bounds_seen` keep unsalted digests of the group.
    Confirmation {
        /// The confirmation's `claim_id`.
        claim: Hash,
        /// The report it cites.
        report: Hash,
    },
    /// An unsalted reason key (`bound` false) or bound key (`bound` true)
    /// of such a report: confirmations sign it and pending keys carry it
    /// (their bytes are J1's).
    UnsaltedKey {
        /// The report.
        report: Hash,
        /// The key.
        key: Hash,
        /// Bound key rather than reason key.
        bound: bool,
    },
    /// A pending entry, open or closed, in any replay state the store keeps,
    /// that holds a target field's nonce (the detail of a `NonceMismatch`)
    /// or a target value (the event record of a `GuardUnconfirmed` or
    /// `GuardRejected`: reason dimensions, impact groups, actors; or any
    /// other part). Entries stay as replay wrote them: P1 does not change
    /// them and the rewrite copies them, so the new file still holds what
    /// they hold. A nonce kept with the masked leaf hash lets whoever reads
    /// the file test guesses of the erased value offline.
    Pending {
        /// The entry's kind.
        kind: replay::PendingKind,
        /// Its `pending_id`.
        entry: Hash,
    },
    /// An A14 window event, in any `gate` tree the store keeps (a replay
    /// state's or a local line's), whose key holds a target value as the
    /// step's actor (`0x05 ‖ event_ms ‖ actor ‖ 0x00 ‖ change_digest`, the
    /// actor as written in the step's session header). P1 does not change
    /// gate trees and the rewrite copies them, so the new file still holds
    /// the actor in clear. The current tree drops the leaf at the first step
    /// whose event time is 24 hours or more after `event_ms`; a tree a
    /// checkpoint keeps never changes.
    GateWindow {
        /// Engine time of the event.
        event_ms: u64,
        /// `change_digest` of that step.
        change: Hash,
    },
}

/// What [`preview_purge`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgePreview {
    /// Binds the preview inputs; the owner's `purge` claim signs it as
    /// `Change(plan_hash)`.
    pub plan_hash: Hash,
    /// Head the preview read.
    pub base: Head,
    /// Head leaves of user tables P1 deletes ([`purge_deletes`]).
    pub deletes: Vec<(String, String)>,
    /// Positions holding a target value or nonce that are neither targets
    /// nor on the keep list: add them to the targets or keep them.
    pub hits: Vec<Position>,
    /// The hits the scan could not prove clean within its work budget:
    /// each may hold a target value. Like any hit, add them to the targets
    /// (the purge then masks the whole version) or keep them.
    pub unproven: Vec<Position>,
    /// Hits on the keep list.
    pub kept: Vec<Position>,
    /// What cannot be erased.
    pub unerasable: Vec<Unerasable>,
    /// `purge-active-control` or `purge-output-hit` with its object, or the
    /// report's `reject` verdict with its reason codes, when P1 would be
    /// refused.
    pub refusal: Option<String>,
    /// The P1 report (the deletions and the header; no claim or
    /// confirmation row), when the output gates passed. A `reject` verdict
    /// is also in `refusal`.
    pub report: Option<Report>,
    /// Its canonical body: [`Intent::report_body`].
    pub body: Option<Vec<u8>>,
    /// Its `report_hash`: [`Intent::report_hash`], and what a confirmation
    /// signs as `report_hash_seen`.
    pub report_hash: Option<Hash>,
    /// With the report: the worst-case space of P1 without confirmations
    /// (`growth_bytes` in the remedy reserve) and the disk the rewrite's
    /// new file needs (`rewrite_bytes`). A growth the reserve does not hold
    /// is [`Error::Full`] instead of a preview.
    pub budget: Option<SpaceBudget>,
}

/// Why a purge is masked but not rewritten yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingReason {
    /// The rewrite failed or was not reached.
    Rewrite(String),
    /// The scan with the credential found target values outside the keep
    /// list (written by a path that skipped the gate).
    NewHits(Vec<Position>),
}

/// How a purge ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeOutcome {
    /// The new file is in place.
    Done {
        /// Its generation.
        generation: u64,
    },
    /// Logically masked (reads are `Purged`); the old file still holds the
    /// original bytes. `purge_resume` finishes it.
    MaskedPendingRewrite {
        /// Why.
        reason: PendingReason,
    },
}

/// A formal purge preview: what [`preview_purge`] finds, and the
/// whole local base it was read on, from one view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeLocalPreview {
    /// The preview; its `plan_hash` is version 2 ([`DOMAIN_PURGE_PLAN_V2`]).
    pub preview: PurgePreview,
    /// The whole local base: identity, head, `main`, every reference
    /// (absent ones as such), replay state, gate in force, held versions,
    /// and the rewrite state.
    pub base: LocalBase,
    /// Whole-store copies the engine itself left beside the store
    /// ([`engine_copies`]): the purge rewrites the store file only, so they
    /// keep the original bytes until they are removed. Listed by the
    /// formal entries on an engine-opened snapshot ([`preview_purge_local`],
    /// `purge_git::preview_purge_git`); empty on a caller's store.
    pub engine_copies: Vec<String>,
}

impl PurgeLocalPreview {
    /// What the formal P1 checks again under its lock; `None` when the preview
    /// has no report (it was refused).
    #[must_use]
    pub fn intent(&self) -> Option<PurgeIntent<'_>> {
        Some(PurgeIntent {
            base: &self.base,
            plan_hash: self.preview.plan_hash,
            report_body: self.preview.body.as_deref()?,
            report_hash: self.preview.report_hash?,
        })
    }
}

/// What a formal P1 checks again under its lock: the whole base the
/// preview read, the plan the owner's `purge` claim signs, and the P1
/// report's canonical CE and its hash, which the confirmations sign.
#[derive(Clone, Copy, Debug)]
pub struct PurgeIntent<'a> {
    /// The preview's whole local base.
    pub base: &'a LocalBase,
    /// The version 2 plan hash.
    pub plan_hash: Hash,
    /// The P1 report's canonical CE.
    pub report_body: &'a [u8],
    /// Its hash.
    pub report_hash: Hash,
}

/// Where the rewrite of a masked purge stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingPhase {
    /// `Masked`: the transaction that sets `Rewriting` is not committed.
    Masked,
    /// `Rewriting` is committed; the new file is not in place.
    Rewriting,
    /// The commit that sets `Rewriting` was sent and its outcome is
    /// unknown (P1 itself is durable).
    RewritingUncertain,
}

/// Why a masked purge is not rewritten yet, each kind on its own.
#[derive(Debug)]
pub enum PendingCause {
    /// The rescan with the stored credential found target values outside
    /// the keep list (written by a path that skipped the gate).
    NewHits(Vec<Position>),
    /// The store's own space: a file cap or the remedy reserve
    /// ([`Error::Full`]).
    Capacity(Error),
    /// The file system is out of space (ENOSPC).
    DiskFull(Error),
    /// Another I/O failure, a rename that failed included.
    Io(Error),
    /// Anything else (a busy store, a stop asked by a test hook, a
    /// credential that cannot be read).
    Other(Error),
}

impl PendingCause {
    fn of(e: Error) -> Self {
        match &e {
            Error::Full { .. } => PendingCause::Capacity(e),
            _ if is_disk_full(&e) => PendingCause::DiskFull(e),
            Error::Io(_) => PendingCause::Io(e),
            _ => PendingCause::Other(e),
        }
    }

    /// The failure as text (no target value: errors name positions and
    /// codes only).
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            PendingCause::NewHits(hits) => format!("{} new positions hold a target value or cannot be proven free of one within the scan's work budget", hits.len()),
            PendingCause::Capacity(e) | PendingCause::DiskFull(e) | PendingCause::Io(e) | PendingCause::Other(e) => e.to_string(),
        }
    }
}

/// Whether `e` is the file system out of space (ENOSPC), as opposed to
/// the store's own caps ([`Error::Full`]).
#[must_use]
pub fn is_disk_full(e: &Error) -> bool {
    const ENOSPC: i32 = 28;
    matches!(e, Error::Io(io) if io.kind() == std::io::ErrorKind::StorageFull || io.raw_os_error() == Some(ENOSPC))
}

/// How far a formal purge or resume got. Every variant past P1
/// keeps the targets masked (reads are `Purged`).
#[derive(Debug)]
pub enum PurgeProgress {
    /// The new file is in place and the directory sync after its rename
    /// succeeded.
    Done {
        /// The purge.
        purge_id: Hash,
        /// Generation of the file in place.
        generation: u64,
        /// This call changed the store (P1, `Rewriting`, or the rename);
        /// false when it only confirmed a rename done earlier.
        wrote: bool,
        /// A failure after the durable rename (reading the new file back,
        /// its index): the purge is done all the same.
        after: Option<Error>,
    },
    /// P1 is durable; the old file still holds the original bytes.
    Masked {
        /// The purge.
        purge_id: Hash,
        /// Where its rewrite stands.
        phase: PendingPhase,
        /// Generation of the file in force (the old one).
        generation: u64,
        /// Why it stopped.
        cause: PendingCause,
        /// This call changed the store.
        wrote: bool,
    },
    /// The new file was renamed over the store file and the directory sync
    /// after the rename failed: it may not survive power loss. Not done.
    /// `purge --resume` with `evidence` confirms it under the locks.
    RenamedUnconfirmed {
        /// What was renamed.
        evidence: RenamedRewrite,
        /// The failure.
        cause: Error,
        /// `true` when this call (its rewrite, or the locked
        /// recovery of its open or maintenance session) renamed the file;
        /// `false` when it only checked a rename an earlier call made, and
        /// the directory sync under its locks failed again: this call
        /// wrote, rewrote, and renamed nothing.
        renamed_now: bool,
    },
}

/// What one formal purge call itself did to the store,
/// beside its [`PurgeProgress`] or stop: [`PurgeReceipt::call`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurgeCall {
    /// This call committed P1.
    pub p1: bool,
    /// This call committed a transaction of the purge: P1 or the change to
    /// `Rewriting`.
    pub store: bool,
    /// This call wrote the purge's new file and synced it. `renamed`
    /// says whether that file was also renamed over the store file.
    /// A Git check that refuses the rename after the sync leaves this
    /// true and `renamed` false: the pending file stays.
    pub rewritten: bool,
    /// This call, or the locked recovery of its open or maintenance
    /// session, renamed a rewrite over the store file.
    pub renamed: bool,
    /// The committed head (with its transaction) of the store file the
    /// call last knew in place: after `Done`, the purge's new file; after a
    /// P1 or a `Rewriting` commit, that commit's. `None` when the call
    /// learned none.
    pub head: Option<Head>,
    /// The owner released the purge's Git promise for this call
    /// ([`purge_release_git_os`]): what it wrote and renamed passed no Git
    /// source check, and the Git repository was neither read nor changed.
    /// Its history still holds the original values until the owner
    /// rewrites it.
    pub git_released: bool,
}

/// A formal purge call's outcome with what the call itself wrote
/// ([`purge_apply_os_receipt`], [`purge_resume_os_receipt`], and the Git
/// entries with `S` = [`GitPurgeStop`]).
#[derive(Debug)]
pub struct PurgeReceipt<S = PurgeStop> {
    /// The outcome, as the entry without a receipt returns it.
    pub result: std::result::Result<PurgeProgress, S>,
    /// What this call wrote.
    pub call: PurgeCall,
}

/// Where a formal Git purge stopped short of [`PurgeProgress`].
#[derive(Debug)]
pub enum GitPurgeStop {
    /// As the local entries: [`PurgeStop`].
    Purge(PurgeStop),
    /// The bound Git source (repository, exact ref, pin, or replay rule)
    /// no longer matches the plan, found under the maintenance lock after
    /// P1: Stale (the CLI's exit 2). The targets stay masked in `phase`;
    /// nothing was renamed, and a new file already written and synced (in
    /// `Rewriting`, on a store with files) stays as the pending file, byte
    /// for byte. Restore the source and run the Git resume; a source that
    /// cannot be restored (the repository moved, cloned again, or on
    /// another device, or an engine with another replay rule) is finished
    /// only by the owner's release of the Git promise
    /// ([`purge_release_git_os`]). (A drift found before P1 is
    /// `Purge(PurgeStop::Refused(PurgeRefusal::Stale))` at `git.source`:
    /// nothing was written.)
    SourceStale {
        /// The purge.
        purge_id: Hash,
        /// Where its rewrite stands.
        phase: PendingPhase,
        /// Generation of the file in force (the old one).
        generation: u64,
        /// The drift ([`Error::Stale`]).
        cause: Error,
    },
}

impl From<PurgeStop> for GitPurgeStop {
    fn from(s: PurgeStop) -> Self {
        GitPurgeStop::Purge(s)
    }
}

impl From<PurgeRefusal> for GitPurgeStop {
    fn from(r: PurgeRefusal) -> Self {
        GitPurgeStop::Purge(PurgeStop::Refused(r))
    }
}

impl From<Error> for GitPurgeStop {
    fn from(e: Error) -> Self {
        GitPurgeStop::Purge(e.into())
    }
}

/// Why a formal purge or resume wrote nothing of the purge. Each
/// kind is its own variant; `Error` keeps the engine's error as it is.
#[derive(Debug)]
pub enum PurgeRefusal {
    /// The store moved since the preview, or the material binds another
    /// plan or report: preview again. `at` is the first field that differs
    /// (`base.<field>`, `base.refs.<name>`, `plan_hash`, or the report's
    /// first differing key) when known.
    Stale {
        /// The first difference.
        at: Option<String>,
    },
    /// The material is not self-consistent: a report CE that does not hash
    /// to its hash or is not canonical, a request that breaks a rule.
    Malformed(Error),
    /// The owner's `purge` claim does not authorize this plan: purpose,
    /// subject, targets, reason, session, signature, or the anchor's role.
    Authorization(Error),
    /// The policy refuses P1: `purge-active-control`, `claim-future`,
    /// `store-frozen`, `session-suspended`, `purge-output-hit`.
    Policy(Error),
    /// Positions outside the targets and the keep list hold a target value:
    /// preview again.
    NewHits(Vec<Position>),
    /// A presented confirmation is not `ok` (its states by claim id).
    Confirmations {
        /// Each confirmation's state.
        states: Vec<(Option<Hash>, &'static str)>,
        /// The refusal as an error.
        error: Error,
    },
    /// The verdict asks for confirmations that are not there.
    Unconfirmed {
        /// The action with the `ok` confirmations counted.
        approval: Approval,
        /// The refusal as an error.
        error: Error,
    },
    /// The P1 report's verdict is `reject` (a hard invariant among its
    /// reasons, or another reject).
    Rejected {
        /// The report.
        report: Box<Report>,
        /// The refusal as an error.
        error: Error,
    },
    /// A pending rewrite file left by a crash: `purge --resume` first. Also
    /// ([`crate::storage::is_git_resume_required`]) a purge bound
    /// to a Git plan that only its Git resume may rename: nothing was
    /// written, renamed, or removed.
    NeedsRecovery(Error),
    /// Another purge waits for its rewrite.
    PurgePending,
    /// A resume found no purge in progress and no evidence of one.
    NoPurge,
    /// A resume with rename evidence found no purge in progress and a main
    /// file that is not provably the renamed one: `at` names the first
    /// field that does not match. The purge's completion stays unknown.
    RecoveryUnproven {
        /// The first field that does not match.
        at: &'static str,
    },
    /// Everything else as it is: a busy or locked store, I/O, space, a
    /// limit, `unsupported-platform`, a store with no verified formal line.
    Error(Error),
}

impl PurgeRefusal {
    /// A short code of the kind.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            PurgeRefusal::Stale { .. } => "stale",
            PurgeRefusal::Malformed(_) => "malformed",
            PurgeRefusal::Authorization(_) => "authorization",
            PurgeRefusal::Policy(_) => "policy",
            PurgeRefusal::NewHits(_) => "new-hits",
            PurgeRefusal::Confirmations { .. } => "confirmation-invalid",
            PurgeRefusal::Unconfirmed { .. } => "confirmation-required",
            PurgeRefusal::Rejected { .. } => "rejected",
            PurgeRefusal::NeedsRecovery(_) => "needs-recovery",
            PurgeRefusal::PurgePending => "purge-pending",
            PurgeRefusal::NoPurge => "no-purge",
            PurgeRefusal::RecoveryUnproven { .. } => "recovery-unproven",
            PurgeRefusal::Error(_) => "error",
        }
    }

    /// The refusal as an engine error (the fixture entries' errors).
    #[must_use]
    pub fn into_error(self) -> Error {
        match self {
            PurgeRefusal::Stale { .. } => Error::Stale,
            PurgeRefusal::NewHits(hits) => Error::invalid(&format!(
                "purge: {} positions hold a target value, or cannot be proven free of one within the scan's work budget, and are neither targets nor kept; preview again",
                hits.len()
            )),
            PurgeRefusal::PurgePending => Error::PurgePending,
            PurgeRefusal::NoPurge => Error::invalid("no purge is in progress"),
            PurgeRefusal::RecoveryUnproven { at } => {
                Error::invalid(&format!("no purge is in progress and the main file is not the renamed rewrite ({at})"))
            }
            PurgeRefusal::Malformed(e)
            | PurgeRefusal::Authorization(e)
            | PurgeRefusal::Policy(e)
            | PurgeRefusal::NeedsRecovery(e)
            | PurgeRefusal::Error(e)
            | PurgeRefusal::Confirmations { error: e, .. }
            | PurgeRefusal::Unconfirmed { error: e, .. }
            | PurgeRefusal::Rejected { error: e, .. } => e,
        }
    }
}

impl From<Error> for PurgeRefusal {
    fn from(e: Error) -> Self {
        match e {
            Error::Stale => PurgeRefusal::Stale { at: None },
            Error::PurgePending => PurgeRefusal::PurgePending,
            // A Git-bound purge waits for its Git resume.
            e if crate::storage::is_needs_recovery(&e) || crate::storage::is_git_resume_required(&e) => PurgeRefusal::NeedsRecovery(e),
            e => PurgeRefusal::Error(e),
        }
    }
}

/// Where a formal purge or resume stopped short of [`PurgeProgress`].
#[derive(Debug)]
pub enum PurgeStop {
    /// Nothing of the purge was written by this call.
    Refused(PurgeRefusal),
    /// The P1 commit was sent and whether it landed is unknown. The same
    /// material again finds the purge's own durable state and finishes it,
    /// or finds the unchanged base and judges P1 once.
    P1Uncertain {
        /// The plan.
        plan_hash: Hash,
        /// The failure ([`Error::CommitUncertain`]).
        cause: Error,
    },
    /// The file read back after a purge's rename is not the renamed one: an
    /// invariant fault, never a success.
    Invariant {
        /// What was renamed and how far its sync got.
        failure: Box<RenameFailure>,
        /// The failure.
        cause: Error,
    },
}

impl From<PurgeRefusal> for PurgeStop {
    fn from(r: PurgeRefusal) -> Self {
        PurgeStop::Refused(r)
    }
}

impl From<Error> for PurgeStop {
    fn from(e: Error) -> Self {
        PurgeStop::Refused(e.into())
    }
}

/// Test points of [`PurgeOptions::fail_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PurgePoint {
    /// After the space of P1 is estimated, before the maintenance lock. An
    /// error refuses the purge; nothing is written.
    BeforeLock,
    /// After the P1 commit, before step 5.
    AfterP1,
    /// Step 5, before the closure is scanned with the credential. An error
    /// is a failure of that step.
    BeforeRescan,
    /// Step 5, before the transaction that sets `Rewriting`. An error is a
    /// failure of that step.
    BeforeRewritingState,
    /// After the state became `Rewriting`, before the rewrite.
    AfterRewriting,
}

/// How a purge runs. Each transaction's space is estimated from what it
/// writes (module docs), not given here.
pub struct PurgeOptions<'a> {
    /// Local time of the P1 commit.
    pub now_ms: i64,
    /// `pending_file` of the `Rewriting` state.
    pub pending_file: String,
    /// Test hook: an error at a point stops there (as [`PurgePoint`] says).
    /// `raw` only.
    #[cfg(feature = "raw")]
    pub fail_at: Option<&'a dyn Fn(PurgePoint) -> Result<()>>,
    #[cfg(not(feature = "raw"))]
    pub(crate) fail_at: Option<&'a dyn Fn(PurgePoint) -> Result<()>>,
}

impl PurgeOptions<'static> {
    /// [`PURGE_PENDING_FILE`], no hook.
    #[must_use]
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            pending_file: PURGE_PENDING_FILE.to_owned(),
            fail_at: None,
        }
    }
}

impl PurgeOptions<'_> {
    fn hook(&self, at: PurgePoint) -> Result<()> {
        match self.fail_at {
            Some(f) => f(at),
            None => Ok(()),
        }
    }
}

/// What binds a formal purge to its Git plan inside the engine: the
/// binding, its canonical bytes, its effective plan hash, and the check of
/// its source (repository, exact ref, pin, replay rule) run under the
/// maintenance lock before P1 and before every rename.
pub(crate) struct GitGate<'a> {
    pub(crate) binding: &'a crate::purge_git::GitBinding,
    pub(crate) encoded: Vec<u8>,
    pub(crate) plan_hash: Hash,
    pub(crate) check: &'a dyn Fn() -> Result<()>,
    /// Set when `check` found the source drifted.
    pub(crate) drifted: std::cell::Cell<bool>,
}

impl GitGate<'_> {
    /// The source check; a drift ([`Error::Stale`]) is remembered.
    fn source(&self) -> Result<()> {
        let r = (self.check)();
        if matches!(r, Err(Error::Stale)) {
            self.drifted.set(true);
        }
        r
    }
}

/// The P1 record a purge id names. A purge without a Git promise
/// stores the bare scan credential; a Git-bound purge stores
/// [`crate::storage::PURGE_GIT_RECORD`], a purpose byte, the credential,
/// the canonical Git binding (its domain hash is the plan hash of the
/// state and the credential), and the record hash of the owner's `purge`
/// claim P1 accepted. An older build reads such a record as no credential
/// and finishes nothing (fail closed).
struct P1Record {
    cred: ScanCredential,
    bound: Option<BoundRecord>,
}

struct BoundRecord {
    binding: Vec<u8>,
    owner_claim: Hash,
}

/// Purpose byte of a Git-bound P1 record: version 1 of the Git purge.
const GIT_P1_PURPOSE: u8 = 1;
const MAX_P1_PART: usize = 1 << 24;

fn encode_p1_record(cred: &ScanCredential, bound: Option<(&[u8], Hash)>) -> Result<Vec<u8>> {
    let cred = cred.encode()?;
    let Some((binding, owner)) = bound else { return Ok(cred) };
    let len = |n: usize| u32::try_from(n).ok().filter(|n| (*n as usize) <= MAX_P1_PART).ok_or(Error::Limit {
        what: "purge record part",
        max: MAX_P1_PART as u64,
    });
    let mut out = crate::storage::PURGE_GIT_RECORD.to_vec();
    out.push(GIT_P1_PURPOSE);
    out.extend_from_slice(&len(cred.len())?.to_be_bytes());
    out.extend_from_slice(&cred);
    out.extend_from_slice(&len(binding.len())?.to_be_bytes());
    out.extend_from_slice(binding);
    out.extend_from_slice(&owner.0);
    Ok(out)
}

fn decode_p1_record(bytes: &[u8]) -> Result<P1Record> {
    let Some(rest) = bytes.strip_prefix(crate::storage::PURGE_GIT_RECORD) else {
        return Ok(P1Record { cred: ScanCredential::decode(bytes)?, bound: None });
    };
    let bad = || corrupt("the Git purge record is not this layout");
    let (&purpose, rest) = rest.split_first().ok_or_else(bad)?;
    if purpose != GIT_P1_PURPOSE {
        return Err(bad());
    }
    let part = |b: &[u8]| -> Result<(Vec<u8>, usize)> {
        let n = usize::try_from(u32::from_be_bytes(b.get(..4).ok_or_else(bad)?.try_into().map_err(|_| bad())?)).map_err(|_| bad())?;
        if n > MAX_P1_PART {
            return Err(bad());
        }
        let end = n.checked_add(4).ok_or_else(bad)?;
        Ok((b.get(4..end).ok_or_else(bad)?.to_vec(), end))
    };
    let (cred, used) = part(rest)?;
    let rest = &rest[used..];
    let (binding, used) = part(rest)?;
    let rest = &rest[used..];
    let owner_claim = Hash(rest.try_into().map_err(|_| bad())?);
    Ok(P1Record { cred: ScanCredential::decode(&cred)?, bound: Some(BoundRecord { binding, owner_claim }) })
}

/// The P1 step a [`PurgeJudge`] judges.
pub struct P1Step<'a> {
    /// Every version of the user tables P1 deletes from and of the tables
    /// [`PurgeJudge::guarded_tables`] names, as the store holds them.
    pub base: &'a Snapshot,
    /// The materialized step: the deletions and the header. The claim, the
    /// confirmations, and the report row are not part of it (module docs).
    pub step: &'a Materialized,
    /// Report key 9 of the step.
    pub groups: &'a [GroupRow],
    /// The plan.
    pub plan_hash: Hash,
    /// The operation root.
    pub db_root: Hash,
    /// Engine time of the P1 commit: the time confirmations are judged at
    /// (a preview judges none).
    pub event_ms: i64,
}

/// What a [`PurgeJudge`] decides of one P1 step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P1Judged {
    /// The report (verdict without confirmations). The engine fixes keys
    /// 2, 3, 4, 5, 8, 9, and 20 afterwards.
    pub report: Report,
    /// Each presented confirmation by `claim_id` ascending, with its state.
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
    /// The action with the `ok` confirmations counted.
    pub approval: Approval,
}

/// The guard of P1 (the ordinary gate's checks, the emergency state, confirmations,
/// invariants: `guard::gate::GateJudge` is the in-lock gate; tests pass a
/// fixture). P1's deletions count as ordinary deletions and its reject line
/// is not lowered.
pub trait PurgeJudge {
    /// Declared dimensions (`_guard.groups`).
    fn dims(&self, r: &dyn BackendRead) -> Result<Dims>;
    /// Record hashes of the control leaves in force (the `0x02` leaves).
    fn active_controls(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>>;
    /// Every table an invariant rule in force guards: P1's base holds all
    /// of their rows, as the ordinary gate's base does.
    fn guarded_tables(&self, r: &dyn BackendRead) -> Result<BTreeSet<String>>;
    /// The report of the step with the emergency state, and
    /// `confirmations` (with their `_claims` record hashes) judged against
    /// it at `step.event_ms`; an error refuses P1. The report does not
    /// depend on `confirmations`.
    fn judge(&self, r: &dyn BackendRead, step: &P1Step<'_>, confirmations: &[(SignedClaim, Hash)]) -> Result<P1Judged>;
    /// Whether `key` may sign for the owner in this step's gate view.
    fn owner_may_sign(&self, r: &dyn BackendRead, key: &PublicKey) -> bool;
}

fn head_db(r: &dyn BackendRead) -> Result<DbRoot> {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return Ok(DbRoot::default());
    }
    commit::read_db(r, &commit::read_commit(r, &head.commit)?.db_root)
}

fn leaf(r: &dyn BackendRead, db: &DbRoot, table: &str, id: &str) -> Result<Option<Hash>> {
    match db.get(table) {
        Some(root) => prolly::get(&StoreNodes(r), &root, id.as_bytes()),
        None => Ok(None),
    }
}

fn tree_entries(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(Vec<u8>, Hash)>> {
    let mut out = Vec::new();
    prolly::scan(&StoreNodes(r), root, None, &mut |k, v| {
        out.push((k.to_vec(), *v));
        std::ops::ControlFlow::Continue(())
    })?;
    Ok(out)
}

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static NO_OS_RANDOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only (feature `fault-injection`): while `on`, this module's OS
/// random source fails on this thread as it does off Unix, so a test on
/// Unix sees which purge paths need one.
#[cfg(feature = "fault-injection")]
pub fn emulate_no_os_random(on: bool) {
    NO_OS_RANDOM.with(|c| c.set(on));
}

/// Every OS nonce of this module: what P1 writes and the stored scan
/// credential's salt. A preview takes none ([`preview_nonces`]). The local
/// gate's landings draw theirs here too.
pub(crate) fn os_nonce() -> Result<record::Nonce> {
    #[cfg(feature = "fault-injection")]
    if NO_OS_RANDOM.with(std::cell::Cell::get) {
        return Err(Error::invalid("no operating-system random source on this platform; write stores on Unix"));
    }
    record::os_nonce()
}

fn salt() -> Result<[u8; 32]> {
    let mut s = [0u8; 32];
    s[..16].copy_from_slice(&os_nonce()?);
    s[16..].copy_from_slice(&os_nonce()?);
    Ok(s)
}

/// Domain of the material a purge preview derives for objects it never
/// stores.
const DOMAIN_PURGE_PREVIEW: &[u8] = b"cretula/v1/purge-preview\0";

fn preview_digest(plan: &Hash, what: &[u8], i: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_PURGE_PREVIEW);
    h.update(&plan.0);
    h.update(what);
    h.update(&i.to_be_bytes());
    h.finalize()
}

/// The salt of a preview's scan credential, which stays in memory: from
/// the plan, so a read-only open where the OS has no random source (off
/// Unix) previews too. Hits do not depend on the salt.
fn preview_salt(plan: &Hash) -> [u8; 32] {
    preview_digest(plan, b"salt", 0)
}

/// Nonces of the records a preview simulates and never stores (the claim
/// and the report row): from the plan, as [`preview_salt`]. The report is
/// judged without its own row, so its body and `report_hash` do not depend
/// on them; P1 writes rows with [`os_nonce`]. The undelete preview of the
/// local gate seeds them with its report hash.
pub(crate) fn preview_nonces(plan: &Hash) -> impl FnMut() -> Result<record::Nonce> + '_ {
    let mut i = 0u32;
    move || {
        i += 1;
        let d = preview_digest(plan, b"nonce", i);
        let mut n: record::Nonce = [0; 16];
        n.copy_from_slice(&d[..16]);
        Ok(n)
    }
}

/// The keys P1 deletes: targets that are the head leaf of `(table, id)` in
/// a table whose name does not start with `_`, by `(table, id)`.
///
/// # Errors
///
/// As the reads.
pub fn purge_deletes(r: &dyn BackendRead, targets: &[PurgeTarget]) -> Result<Vec<(String, String)>> {
    let db = head_db(r)?;
    let mut out = Vec::new();
    for t in targets {
        if !t.table.starts_with('_') && leaf(r, &db, &t.table, &t.id)? == Some(t.version) {
            out.push((t.table.clone(), t.id.clone()));
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

struct Planned {
    plan_hash: Hash,
    base: Head,
    deletes: Vec<(String, String)>,
    full: Vec<Record>,
    header_id: Hash,
    header_version: Hash,
    /// Bytes the P1 record holds beyond the bare credential.
    record_extra: u64,
}

fn position_value(p: &Position) -> Value {
    Value::List(vec![
        Value::Str(p.table.clone()),
        Value::Str(p.id.clone()),
        Value::Bytes(p.version.0.to_vec()),
        Value::Str(p.field.clone()),
    ])
}

/// Checks the request against `r` and computes the plan hash: version 1
/// (fixtures) without `formal`, version 2 ([`DOMAIN_PURGE_PLAN_V2`]) over
/// the whole local base `formal` read on `r`.
fn plan_purge(r: &dyn BackendRead, req: &PurgeRequest, formal: Option<&LocalBase>) -> Result<Planned> {
    if r.local().rewrite != RewriteState::None {
        return Err(Error::PurgePending);
    }
    if req.targets.is_empty() || req.targets.len() > crate::evidence::MAX_PURGE_TARGETS {
        return Err(Error::invalid("a purge names 1 to 4096 versions"));
    }
    let key = |t: &PurgeTarget| (t.table.as_bytes().to_vec(), t.id.as_bytes().to_vec(), t.version.0);
    if req.targets.windows(2).any(|w| key(&w[0]) >= key(&w[1])) {
        return Err(Error::invalid("purge targets must be strictly ascending by (table, id, version)"));
    }
    let mut fields = req.fields.clone();
    fields.sort();
    fields.dedup();
    if fields.is_empty() || fields.len() != req.fields.len() {
        return Err(Error::invalid("a purge searches one or more distinct fields"));
    }
    systables::reason_code(&req.reason, "purge reason")?;
    let mut full = Vec::with_capacity(req.targets.len());
    for t in &req.targets {
        systables::check_key(&t.table, &t.id)?;
        let o = r.object(&t.version)?.ok_or(Error::NotFound)?;
        if o.kind != ObjKind::RECORD {
            return Err(Error::invalid("a purge target is not a record version"));
        }
        if o.repr == Repr::Masked {
            return Err(Error::Purged);
        }
        let rec = Record::decode(&o.bytes)?;
        if rec.table != t.table || rec.id != t.id {
            return Err(Error::invalid("a purge target version belongs to another record"));
        }
        full.push(rec);
    }
    if req.header.table != SESSIONS_TABLE {
        return Err(Error::invalid("the P1 header is not a _sessions record"));
    }
    let s = Session::from_record(&req.header)?;
    if s.actor == UNATTRIBUTED_ACTOR {
        return Err(Error::invalid("the P1 header must be an ordinary header"));
    }
    let header_id = s.id()?;
    if req.header.id != header_id.to_hex() {
        return Err(Error::invalid("the P1 header record id is not its session id"));
    }
    let deletes = purge_deletes(r, &req.targets)?;
    let declared: Vec<(String, String, String)> = s.deletes.iter().map(|d| (d.table.clone(), d.id.clone(), d.reason.clone())).collect();
    let wanted: Vec<(String, String, String)> = deletes.iter().map(|(t, i)| (t.clone(), i.clone(), req.reason.clone())).collect();
    if declared != wanted {
        return Err(Error::invalid("the P1 header must declare exactly the deleted head leaves, with the purge reason"));
    }
    // The whole chain, as the local entry checks: an id that was ever in
    // `_sessions`, even one a later commit removed, is used.
    let db = head_db(r)?;
    if leaf(r, &db, SESSIONS_TABLE, &req.header.id)?.is_some() || !history::history(r, SESSIONS_TABLE, &req.header.id)?.is_empty() {
        return Err(Error::invalid("the P1 header is already in _sessions"));
    }
    let header_version = req.header.hash()?;
    let base = r.head();
    let mut plan = vec![
        ("base".to_owned(), Value::Bytes(base.commit.0.to_vec())),
        ("fields".to_owned(), Value::List(req.fields.iter().map(|f| Value::Str(f.clone())).collect())),
        ("header".to_owned(), Value::Bytes(header_version.0.to_vec())),
    ];
    if formal.is_some() {
        // The fixed header with its nonces, byte for byte.
        plan.push(("header_record".to_owned(), Value::Bytes(req.header.encode()?)));
    }
    plan.push(("keep".to_owned(), Value::List(req.keep.iter().map(position_value).collect())));
    plan.push(("local".to_owned(), Value::Bytes(r.local_hash()?.0.to_vec())));
    if let Some(local) = formal {
        plan.push(("local_base".to_owned(), guard::gate::base_value(local)));
    }
    plan.extend([
        ("option".to_owned(), Value::Str("delete".to_owned())),
        ("reason".to_owned(), Value::Str(req.reason.clone())),
        (
            "targets".to_owned(),
            Value::List(
                req.targets
                    .iter()
                    .map(|t| Value::List(vec![Value::Str(t.table.clone()), Value::Str(t.id.clone()), Value::Bytes(t.version.0.to_vec())]))
                    .collect(),
            ),
        ),
    ]);
    let body = crate::ce::encode(&Value::Map(plan)).map_err(|e| Error::invalid(&e.to_string()))?;
    let mut h = Sha256::new();
    h.update(if formal.is_some() { DOMAIN_PURGE_PLAN_V2 } else { DOMAIN_PURGE_PLAN });
    h.update(&body);
    Ok(Planned {
        plan_hash: Hash(h.finalize()),
        base,
        deletes,
        full,
        header_id,
        header_version,
        record_extra: 0,
    })
}

#[derive(Default)]
struct Found {
    hits: Vec<Position>,
    /// Hits the scan could not finish within its work budget (also in
    /// `hits`).
    unproven: Vec<Position>,
    kept: Vec<Position>,
    unerasable: BTreeSet<Unerasable>,
}

fn hits_dims(cred: &ScanCredential, dims: Option<&[Value]>) -> Result<bool> {
    for d in dims.into_iter().flatten() {
        if cred.hits_value(d)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a stored pending entry holds a target's nonce or value: a part
/// that is a target field's nonce, the event record of a 17 or a 20
/// decoded, any other part as bytes. A part the scan cannot prove clean
/// counts as holding one.
fn entry_hits(cred: &ScanCredential, p: &replay::Pending) -> bool {
    let hits = |v: &Value| cred.hits_value(v).unwrap_or(true);
    p.object.iter().chain(&p.detail).any(|part| {
        if <record::Nonce>::try_from(part.as_slice()).is_ok_and(|n| cred.hits_nonce(&n)) {
            return true;
        }
        match replay::event_record_value(part) {
            Some(v) => hits(&v),
            None => hits(&Value::Bytes(part.clone())),
        }
    })
}

/// `(event_ms, actor, change_digest)` of every A14 window key (`0x05`) of
/// the `gate` tree at `root`.
fn window_keys(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(u64, String, Hash)>> {
    let start = [j1_state::KEY_WINDOW];
    let mut keys = Vec::new();
    prolly::scan(&StoreNodes(r), root, Some(&start), &mut |k, _| {
        if k.first() != Some(&j1_state::KEY_WINDOW) {
            return std::ops::ControlFlow::Break(());
        }
        keys.push(k.to_vec());
        std::ops::ControlFlow::Continue(())
    })?;
    keys.iter()
        .map(|k| match j1_state::GateKey::decode(k)? {
            j1_state::GateKey::Window { event_ms, actor, change } => Ok((event_ms, actor, change)),
            _ => Err(corrupt("a window key is out of its space")),
        })
        .collect()
}

/// Scans every full record version of the closure with `cred`. Versions
/// in `skip` (the targets) give no position; a `_reports` version among
/// them is still read for what cannot be erased. Every pending entry the
/// closure keeps is read for what cannot be erased too
/// ([`Unerasable::Pending`]), and so is the actor of every A14 window key
/// of every `gate` tree it keeps ([`Unerasable::GateWindow`]).
///
/// A first pass records in `cred` every table name and record id equal to
/// a target value (listed as [`Unerasable::Key`]); the second pass counts
/// hits, where such a key at a place a system record's layout fixes for a
/// table name or record id is a key position, not a hit (the same text in
/// a data value of a system record still hits). A field the scan cannot finish within its work
/// budget cannot be proven clean: it is a hit too, also listed in
/// `unproven`.
fn scan(r: &dyn BackendRead, cred: &mut ScanCredential, skip: &BTreeSet<Hash>) -> Result<Found> {
    let mut out = Found::default();
    let mut full: Vec<Hash> = Vec::new();
    let mut blobs: Vec<Hash> = Vec::new();
    let mut gates: BTreeSet<Hash> = BTreeSet::new();
    for h in crate::storage::reachable(r, &replay::WALKER)? {
        let Some(o) = r.object(&h)? else { continue };
        if o.kind == ObjKind::BLOB && o.repr == Repr::Full {
            blobs.push(h);
            continue;
        }
        if o.kind == ObjKind::PENDING && o.repr == Repr::Full {
            match o.bytes.first() {
                Some(&j1_state::STATE_FORMAT) => {
                    gates.insert(j1_state::J1State::decode(&o.bytes)?.gate);
                }
                Some(&replay::POINTER_FORMAT) => {
                    if let (_, _, Some(local)) = replay::decode_pending_pointer(&o.bytes)? {
                        gates.insert(local.gate);
                    }
                }
                _ => {}
            }
            continue;
        }
        if o.kind != ObjKind::RECORD || o.repr != Repr::Full {
            continue;
        }
        let rec = Record::decode(&o.bytes)?;
        let (t, i) = (cred.hits_text(&rec.table)?, cred.hits_text(&rec.id)?);
        if t {
            cred.add_key(&rec.table)?;
        }
        if i {
            cred.add_key(&rec.id)?;
        }
        if t || i {
            out.unerasable.insert(Unerasable::Key {
                table: rec.table.clone(),
                id: rec.id.clone(),
            });
        }
        full.push(h);
    }
    let cred: &ScanCredential = cred;
    let mut confirms: Vec<(Hash, Hash)> = Vec::new();
    let mut hit_reports: Vec<(Hash, Report)> = Vec::new();
    for h in full {
        let Some(o) = r.object(&h)? else { continue };
        let rec = Record::decode(&o.bytes)?;
        if rec.table == CLAIMS_TABLE
            && let Ok(c) = SignedClaim::from_record(&rec)
            && c.claim.kind == "confirm"
            && let Some((_, Value::Bytes(b))) = c.claim.body.iter().find(|(n, _)| n == "report_hash_seen")
            && let Ok(a) = <[u8; 32]>::try_from(b.as_slice())
        {
            confirms.push((Hash(a), c.claim.id()?));
        }
        let (fields, unproven) = cred.residue_fields(&rec)?;
        if fields.is_empty() {
            continue;
        }
        if rec.table == REPORTS_TABLE
            && let Ok(rep) = systables::Report::from_record(&rec)
            && let Ok(body) = guard::decode_report(&rep.body)
        {
            hit_reports.push((rep.hash, body));
        }
        if skip.contains(&h) {
            continue;
        }
        for field in fields {
            let p = Position {
                table: rec.table.clone(),
                id: rec.id.clone(),
                version: h,
                field,
            };
            if cred.keep.contains(&p) {
                out.kept.push(p);
            } else {
                if unproven.contains(&p.field) {
                    out.unproven.push(p.clone());
                }
                out.hits.push(p);
            }
        }
    }
    for (rh, rep) in &hit_reports {
        for row in &rep.reasons {
            if hits_dims(cred, row.instance.dims())? {
                out.unerasable.insert(Unerasable::UnsaltedKey {
                    report: *rh,
                    key: row.instance.key()?,
                    bound: false,
                });
            }
        }
        for g in &rep.groups {
            if !hits_dims(cred, g.group.dims.as_deref())? {
                continue;
            }
            for (metric, n) in [
                (Metric::Inserted, g.inserted),
                (Metric::Changed, g.changed),
                (Metric::Removed, g.removed),
                (Metric::MovedIn, g.moved_in),
            ] {
                if n > 0 {
                    out.unerasable.insert(Unerasable::UnsaltedKey {
                        report: *rh,
                        key: guard::bound_key(Some(&g.group), metric)?,
                        bound: true,
                    });
                }
            }
        }
        for (cited, claim) in &confirms {
            if cited == rh {
                out.unerasable.insert(Unerasable::Confirmation {
                    claim: *claim,
                    report: *rh,
                });
            }
        }
    }
    for h in blobs {
        let Some(o) = r.object(&h)? else { continue };
        if let Some(p) = replay::stored_entry(&o.bytes)
            && entry_hits(cred, &p)
        {
            out.unerasable.insert(Unerasable::Pending { kind: p.kind, entry: p.id() });
        }
    }
    for g in &gates {
        for (event_ms, actor, change) in window_keys(r, g)? {
            if cred.hits_text(&actor)? {
                out.unerasable.insert(Unerasable::GateWindow { event_ms, change });
            }
        }
    }
    out.hits.sort();
    out.kept.sort();
    Ok(out)
}

type TableEdits = BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>>;

/// The edits of the judged step: the deletions and the header.
fn p1_edits(planned: &Planned) -> TableEdits {
    let mut e = TableEdits::new();
    for (t, id) in &planned.deletes {
        e.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), None);
    }
    e.entry(SESSIONS_TABLE.to_owned())
        .or_default()
        .insert(planned.header_id.to_hex().into_bytes(), Some(planned.header_version));
    e
}

/// The tables, the new tree nodes, and the root of a planned commit.
type Rooted = (Vec<(String, Hash)>, Vec<(Hash, Vec<u8>)>, Hash);

/// The root after `edits` on `db`.
fn p1_root(r: &dyn BackendRead, db: &DbRoot, edits: &TableEdits) -> Result<Rooted> {
    let src = StoreNodes(r);
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    let mut nodes = Vec::new();
    for (t, e) in edits {
        let root = tables.get(t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&src, &root, e)?;
        nodes.extend(up.nodes);
        if up.root == prolly::empty_root() {
            tables.remove(t);
        } else {
            tables.insert(t.clone(), up.root);
        }
    }
    let tables: Vec<(String, Hash)> = tables.into_iter().collect();
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    let root = DbRoot::new(&pairs)?.hash()?;
    Ok((tables, nodes, root))
}

/// The edits of the P1 commit and the records it stores: the judged step,
/// the claim, the report row, and each confirmation not yet in `_claims`.
fn p1_writes<'r>(
    r: &dyn BackendRead,
    db: &DbRoot,
    req: &'r PurgeRequest,
    planned: &Planned,
    claim: &'r Record,
    report: &'r Record,
    confirmations: &'r [Record],
) -> Result<(TableEdits, Vec<&'r Record>)> {
    let mut edits = p1_edits(planned);
    edits.entry(CLAIMS_TABLE.to_owned()).or_default().insert(claim.id.as_bytes().to_vec(), Some(claim.hash()?));
    edits.entry(REPORTS_TABLE.to_owned()).or_default().insert(report.id.as_bytes().to_vec(), Some(report.hash()?));
    let mut written: Vec<&Record> = vec![&req.header, claim, report];
    for c in confirmations {
        if leaf(r, db, CLAIMS_TABLE, &c.id)?.is_none() && !written.iter().any(|w| w.table == CLAIMS_TABLE && w.id == c.id) {
            edits.entry(CLAIMS_TABLE.to_owned()).or_default().insert(c.id.as_bytes().to_vec(), Some(c.hash()?));
            written.push(c);
        }
    }
    Ok((edits, written))
}

/// Bytes admitted for each local pointer object P1 may store (the `erased`
/// root's and a moved local gate's), as the gate admits a gate leaf.
const P1_POINTER_BYTES: u64 = 32 << 10;

/// Entries and key plus value bytes of the history tables.
fn history_kv(r: &dyn BackendRead) -> Result<(u64, u64)> {
    let (mut n, mut bytes) = (0u64, 0u64);
    for kv in history::TABLES {
        r.kv_scan(kv, KeyRange::all(), &mut |k, v| {
            n += 1;
            bytes += (k.len() + v.len()) as u64;
            ScanStep::Continue
        })?;
    }
    Ok((n, bytes))
}

/// History entries a record of the step adds at most, and their bytes, as
/// the gate counts them.
fn step_paths(rec: &Record) -> (u64, u64) {
    let paths = rec.fields.len() as u64 + 8;
    (paths, paths * (rec.table.len() as u64 + rec.id.len() as u64 + 160))
}

/// The worst-case logical size of the P1 commit: the
/// masked form of every full target, the records P1 stores, the new tree
/// nodes, the data root and the commit, the scan credential (one key per
/// digest at most, whatever the scan adds), the `erased` root's new nodes,
/// the local pointers, and the history tables: the step's entries, then
/// every entry deleted and written again from the masked versions (masking
/// only drops entries). [`ADMISSION_SLACK`](guard::gate::ADMISSION_SLACK)
/// covers the index, as in the gate.
#[allow(clippy::too_many_arguments)]
fn p1_size(
    r: &dyn BackendRead,
    req: &PurgeRequest,
    planned: &Planned,
    claim: &Record,
    report: &Record,
    confirmations: &[Record],
    cred: &ScanCredential,
) -> Result<ChangeSize> {
    let slack = guard::gate::ADMISSION_SLACK;
    let (mut objects, mut bytes) = (0u64, 0u64);
    for t in &req.targets {
        let o = r.object(&t.version)?.ok_or(corrupt("purge target is missing"))?;
        if o.repr == Repr::Full {
            objects += 1;
            bytes += record::mask_bytes(&o.bytes)?.len() as u64;
        }
    }
    let db = head_db(r)?;
    let (edits, written) = p1_writes(r, &db, req, planned, claim, report, confirmations)?;
    let (mut step_n, mut step_bytes) = (16u64, 0u64);
    for rec in &written {
        objects += 1;
        bytes += rec.encode()?.len() as u64;
        let (n, b) = step_paths(rec);
        step_n += n;
        step_bytes += b;
    }
    for rec in planned.full.iter().filter(|f| planned.deletes.iter().any(|(t, i)| *t == f.table && *i == f.id)) {
        let (n, b) = step_paths(rec);
        step_n += n;
        step_bytes += b;
    }
    let (tables, nodes, _) = p1_root(r, &db, &edits)?;
    objects += nodes.len() as u64 + 2;
    bytes += nodes.iter().map(|(_, b)| b.len() as u64).sum::<u64>() + 64 + 40 * tables.len() as u64 + 1024;
    let mut keyless = cred.clone();
    keyless.keys.clear();
    objects += 1;
    bytes += keyless.encode()?.len() as u64 + 40 * cred.digests.len() as u64 + planned.record_extra;
    let erased: BTreeMap<Vec<u8>, Option<Hash>> = req.targets.iter().map(|t| (t.version.0.to_vec(), Some(t.version))).collect();
    let (_, roots) = rebuild::local_roots(r)?;
    let up = prolly::apply(&StoreNodes(r), &roots.erased, &erased)?;
    objects += up.nodes.len() as u64 + 6;
    bytes += up.nodes.iter().map(|(_, b)| b.len() as u64).sum::<u64>() + 3 * P1_POINTER_BYTES;
    let (old_n, old_bytes) = history_kv(r)?;
    Ok(ChangeSize {
        objects,
        object_bytes: bytes + slack,
        kv_entries: 3 * (old_n + step_n),
        kv_bytes: 3 * (old_bytes + step_bytes) + slack,
        steps: 1,
        local_changes: true,
    })
}

/// A size recomputed under the lock that is over what was admitted before
/// it, in any part: P1's and the local gate's landings refuse it as Stale.
pub(crate) fn exceeds(size: &ChangeSize, admitted: &ChangeSize) -> bool {
    size.objects > admitted.objects
        || size.object_bytes > admitted.object_bytes
        || size.kv_entries > admitted.kv_entries
        || size.kv_bytes > admitted.kv_bytes
}

/// The transaction of step 5 that sets `Rewriting`: the local state only.
fn state_size() -> ChangeSize {
    ChangeSize {
        local_changes: true,
        ..ChangeSize::default()
    }
}

fn version_of(r: &dyn BackendRead, held: &BTreeSet<Hash>, h: &Hash) -> Result<Version> {
    let o = r.object(h)?.ok_or(corrupt("record version is missing"))?;
    if o.repr == Repr::Masked {
        return Ok(Version::Masked(*h));
    }
    let rec = Record::decode(&o.bytes)?;
    Ok(if held.contains(h) { Version::Held(rec) } else { Version::Full(rec) })
}

/// Materializes P1 (the deletions and the header), asks the judge with
/// `confirmations`, and fixes the keys the engine owns. Returns the
/// judgement and the report's body.
fn p1_report(
    r: &dyn BackendRead,
    req: &PurgeRequest,
    planned: &Planned,
    judge: &dyn PurgeJudge,
    confirmations: &[(SignedClaim, Hash)],
    event_ms: i64,
) -> Result<(P1Judged, Vec<u8>)> {
    let db = head_db(r)?;
    let (_, _, op_root) = p1_root(r, &db, &p1_edits(planned))?;
    let dims = judge.dims(r)?;
    let held = replay::held_versions(r)?;
    let mut base = Snapshot::new();
    // As the ordinary gate's base: every row of each user table P1 deletes
    // from and of each table an invariant rule in force guards.
    let mut tables: BTreeSet<String> = judge.guarded_tables(r)?;
    tables.extend(planned.deletes.iter().map(|(t, _)| t.clone()));
    for t in &tables {
        if let Some(root) = db.get(t) {
            for (k, v) in tree_entries(r, &root)? {
                let id = String::from_utf8(k).map_err(|_| corrupt("record key is not utf-8"))?;
                base.insert((t.clone(), id), version_of(r, &held, &v)?);
            }
        }
    }
    let mut ops: Vec<WriteOp> = planned.deletes.iter().map(|(t, i)| WriteOp::Delete((t.clone(), i.clone()))).collect();
    ops.push(WriteOp::Insert(
        (SESSIONS_TABLE.to_owned(), planned.header_id.to_hex()),
        Version::Full(req.header.clone()),
    ));
    let m = guard::materialize(&base, &ops, Committer::Local(planned.header_id))?;
    let groups = m.groups(&base, &dims)?;
    let mut judged = judge.judge(
        r,
        &P1Step {
            base: &base,
            step: &m,
            groups: &groups,
            plan_hash: planned.plan_hash,
            db_root: op_root,
            event_ms,
        },
        confirmations,
    )?;
    let rep = &mut judged.report;
    let n = &m.nominal;
    rep.op = Op {
        kind: n.kind,
        params: m.revert_sessions.clone(),
        entry: Entry::Purge,
        args: OpArgs::Purge(planned.plan_hash),
    };
    rep.session = n.session;
    rep.actor.clone_from(&n.actor);
    rep.instruction_ref.clone_from(&n.instruction_ref);
    rep.change_digest = m.change_digest()?;
    rep.groups = groups;
    rep.db_root = op_root;
    let body = guard::encode_report(rep)?;
    Ok((judged, body))
}

fn reason_codes(rep: &Report) -> String {
    let codes: BTreeSet<&str> = rep.reasons.iter().map(|r| r.instance.code()).collect();
    codes.into_iter().collect::<Vec<_>>().join(", ")
}

fn reject_refusal(rep: &Report) -> Option<Error> {
    (rep.verdict == Verdict::Reject)
        .then(|| Error::invalid(&format!("purge refused: the P1 report's verdict is reject ({})", reason_codes(rep))))
}

/// `store-frozen` and `session-suspended` (the P1 session or its parent)
/// among the report's reasons: the step may not write (`gate::apply` step
/// 2).
fn state_refusal(rep: &Report) -> Option<Error> {
    let state: BTreeSet<&str> = rep
        .reasons
        .iter()
        .map(|r| r.instance.code())
        .filter(|c| matches!(*c, "store-frozen" | "session-suspended"))
        .collect();
    (!state.is_empty())
        .then(|| Error::invalid(&format!("{}: the step may not write", state.into_iter().collect::<Vec<_>>().join(", "))))
}

/// Every presented confirmation `ok` and the verdict covered
/// (`gate::apply` steps 5 and 6). A `confirm` verdict needs an approval
/// whatever the judge says of the action.
fn confirm_refusal(rep: &Report, judged: &P1Judged, presented: usize) -> Option<PurgeRefusal> {
    let ok = ConfirmStatus::Ok.code();
    if judged.confirmations.len() != presented || judged.confirmations.iter().any(|(_, s)| *s != ok) {
        let states: Vec<String> = judged
            .confirmations
            .iter()
            .map(|(id, s)| format!("{}={s}", id.map_or_else(|| "malformed".to_owned(), |h| h.to_hex())))
            .collect();
        return Some(PurgeRefusal::Confirmations {
            states: judged.confirmations.clone(),
            error: Error::invalid(&format!(
                "purge refused: every confirmation must be ok ({} presented, judged: {})",
                presented,
                states.join(", ")
            )),
        });
    }
    if let Some(error) = reject_refusal(rep) {
        return Some(PurgeRefusal::Rejected { report: Box::new(rep.clone()), error });
    }
    let covered = match rep.verdict {
        Verdict::Confirm(_) => judged.approval == Approval::Approved,
        _ => judged.approval.passes(),
    };
    (!covered).then(|| PurgeRefusal::Unconfirmed {
        approval: judged.approval,
        error: Error::invalid(&format!(
            "purge refused: the P1 report's verdict {:?} is not confirmed ({:?}; {})",
            rep.verdict,
            judged.approval,
            reason_codes(rep)
        )),
    })
}

/// The confirmations whose `report_hash_seen` is not `report_hash` (the P1
/// report made under the lock; for a Git-bound purge the report of the
/// effective plan): each is [`guard::gate::REPORT_MISMATCH`], and P1 is
/// refused as [`PurgeRefusal::Confirmations`]. A body that is not the
/// confirmation shape is left to the judge.
fn foreign_confirmations(confirmations: &[SignedClaim], report_hash: &Hash) -> Option<PurgeRefusal> {
    let mut states = Vec::new();
    let mut foreign = false;
    for c in confirmations {
        let seen = guard::ConfirmBody::read(&c.claim.body).map(|b| b.report_hash_seen);
        let mismatch = seen.is_some_and(|h| h != *report_hash);
        foreign |= mismatch;
        states.push((c.claim.id().ok(), if mismatch { guard::gate::REPORT_MISMATCH } else { ConfirmStatus::Ok.code() }));
    }
    if !foreign {
        return None;
    }
    states.sort_by_key(|(id, _)| *id);
    Some(PurgeRefusal::Confirmations {
        states,
        error: Error::invalid("purge refused: a confirmation signs another P1 report (report-mismatch)"),
    })
}

fn active_control(req: &PurgeRequest, controls: &BTreeSet<Hash>) -> Result<Option<Error>> {
    for t in &req.targets {
        if controls.contains(&t.version) {
            let inst = ReasonInstance::new(PURGE_ACTIVE_CONTROL, Some(&t.table), None, Some(&t.id))?;
            return Ok(Some(erase::refusal(PURGE_ACTIVE_CONTROL, &inst)));
        }
    }
    Ok(None)
}

fn target_set(req: &PurgeRequest) -> BTreeSet<Hash> {
    req.targets.iter().map(|t| t.version).collect()
}

/// Previews an immediate purge on one snapshot (module docs). Nothing is
/// written.
///
/// # Errors
///
/// [`Error::PurgePending`] while another purge waits for its rewrite;
/// [`Error::Purged`] for a target already masked; [`Error::NotFound`] for
/// a target not stored; [`Error::Invalid`] for a request that breaks a
/// rule; the judge's errors.
pub fn preview_purge(b: &dyn ReadStore, req: &PurgeRequest, judge: &dyn PurgeJudge) -> Result<PurgePreview> {
    preview_purge_with(b, req, judge, 0, false, None).map(|(p, _)| p)
}

/// The formal purge preview: on the one view of an engine-opened
/// snapshot, the whole [`LocalBase`], the version 2 plan hash over it, and
/// the P1 report judged against the store's verified effective policy at
/// the engine's clock. Read only; no OS randomness (the preview's salt and
/// simulated nonces come from the plan), so it runs off Unix too.
///
/// # Errors
///
/// As [`preview_purge`]; [`Error::Invalid`] when the store has no verified
/// formal line.
pub fn preview_purge_local(snapshot: &crate::storage::OsSnapshot, req: &PurgeRequest) -> Result<PurgeLocalPreview> {
    let mut pv = preview_local_at(snapshot, req, guard::gate::local_clock()?)?;
    let (dir, name) = snapshot.location();
    pv.engine_copies = engine_copies(dir, name)?;
    Ok(pv)
}

/// The whole-store copies the engine itself leaves beside the store
/// `name` in `dir`: the backup `rebuild` publishes before it puts the new
/// store in place (`<name>-backup-<txn>[-<k>].vlog`) and one an interrupted
/// rebuild left (`.vlog.tmp`). Each is an older store file byte for byte,
/// target values included; a purge rewrites `<name>.vlog` only, so these
/// keep what it erases until the owner removes them. Names only,
/// ascending; no file is opened.
///
/// # Errors
///
/// The directory cannot be listed.
pub fn engine_copies(dir: &std::path::Path, name: &str) -> Result<Vec<String>> {
    let prefix = format!("{name}-backup-");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let file = entry?.file_name();
        let Some(file) = file.to_str() else { continue };
        if file.starts_with(&prefix) && (file.ends_with(".vlog") || file.ends_with(".vlog.tmp")) {
            out.push(file.to_owned());
        }
    }
    out.sort();
    Ok(out)
}

raw_pub! {
/// [`preview_purge_local`] on a caller's store at `now_ms` (tests: the
/// time is injected). Public with `raw` only.
///
/// # Errors
///
/// As [`preview_purge_local`].
pub fn preview_purge_local_fixture(b: &dyn ReadStore, req: &PurgeRequest, now_ms: i64) -> Result<PurgeLocalPreview> {
    preview_local_at(b, req, now_ms)
}
}

fn preview_local_at(b: &dyn ReadStore, req: &PurgeRequest, now_ms: i64) -> Result<PurgeLocalPreview> {
    preview_local_bound(b, req, now_ms, None)
}

/// What a Git plan makes of the local plan of one view: from the
/// view and the local version 2 plan hash made on it, the effective plan
/// hash and the length of the canonical binding.
pub(crate) type BindLocal<'a> = &'a mut dyn FnMut(&dyn BackendRead, Hash) -> Result<(Hash, usize)>;

/// The formal preview; with `bind` the local plan made on the one
/// view goes to the Git plan, and the report, the simulated claim, and the
/// credential are made with the effective plan hash it returns.
pub(crate) fn preview_local_bound(b: &dyn ReadStore, req: &PurgeRequest, now_ms: i64, bind: Option<BindLocal<'_>>) -> Result<PurgeLocalPreview> {
    let (preview, base) = preview_purge_with(b, req, &guard::gate::TrustedPurge, now_ms, true, bind)?;
    let base = base.ok_or(corrupt("a formal purge preview read no base"))?;
    Ok(PurgeLocalPreview { preview, base, engine_copies: Vec::new() })
}

/// The first field of the formal material's whole local base `base` that
/// the engine-opened snapshot no longer has, in the engine's own order
/// (`base.<field>`, `base.refs.<name>` over every reference, present or
/// absent), or `None` when the whole base is the same: what the formal P1
/// compares first under its lock. Read only; for a caller that must
/// tell Stale before anything else.
///
/// # Errors
///
/// The snapshot cannot be read, or the store has no verified formal line.
pub fn purge_base_difference(snapshot: &crate::storage::OsSnapshot, base: &LocalBase) -> Result<Option<String>> {
    guard::gate::purge_base_drift(snapshot, base)
}

/// The version 2 local plan hash of `req` made again on `r`, with
/// the whole local base read on `r`: what a Git binding commits to.
///
/// # Errors
///
/// As [`preview_purge_local`] before its report.
pub(crate) fn formal_local_hash(r: &dyn BackendRead, req: &PurgeRequest) -> Result<Hash> {
    let local = guard::gate::purge_base(r)?;
    Ok(plan_purge(r, req, Some(&local))?.plan_hash)
}

fn preview_purge_with(
    b: &dyn ReadStore, req: &PurgeRequest, judge: &dyn PurgeJudge, now_ms: i64, formal: bool, bind: Option<BindLocal<'_>>,
) -> Result<(PurgePreview, Option<LocalBase>)> {
    let s = b.snapshot()?;
    let r: &dyn BackendRead = &*s;
    if r.local().rewrite != RewriteState::None {
        return Err(Error::PurgePending);
    }
    let local = if formal { Some(guard::gate::purge_base(r)?) } else { None };
    let mut planned = plan_purge(r, req, local.as_ref())?;
    if let Some(bind) = bind {
        let (effective, encoded) = bind(r, planned.plan_hash)?;
        planned.plan_hash = effective;
        planned.record_extra = (crate::storage::PURGE_GIT_RECORD.len() + 1 + 8 + encoded + 32) as u64;
    }
    let planned = planned;
    let mut cred = ScanCredential::new(planned.plan_hash, preview_salt(&planned.plan_hash), &planned.full, &req.fields, req.keep.clone())?;
    target_keys(&mut cred, &planned.full)?;
    let found = scan(r, &mut cred, &target_set(req))?;
    let mut refusal = active_control(req, &judge.active_controls(r)?)?.map(|e| e.to_string());
    let (mut report, mut report_body, mut hash, mut budget) = (None, None, None, None);
    if refusal.is_none() {
        // What P1 will write, simulated: the claim with the header's start
        // as `valid_ms` and no signature (apply checks the real one).
        let mut nonces = preview_nonces(&planned.plan_hash);
        let claim_sim = preview_claim(req, &planned, &mut nonces)?;
        let event_ms = commit::local_time(&[planned.base.time_ms], now_ms)?;
        let (judged, body) = p1_report(r, req, &planned, judge, &[], event_ms)?;
        let rep = judged.report;
        let rh = guard::report_hash(&body);
        let report_sim = systables::Report { hash: rh, body: body.clone() }.to_record(&mut nonces)?;
        match erase::output_gate(&cred, &rep).and_then(|()| products_gate(&cred, &[&req.header, &claim_sim, &report_sim], req)) {
            Err(e) => refusal = Some(e.to_string()),
            Ok(()) => {
                // Admission of P1 without confirmations, as the lock counts it,
                // against the space of the view the plan was made on.
                let need = b.estimate(&p1_size(r, req, &planned, &claim_sim, &report_sim, &[], &cred)?)?;
                let space = guard::gate::view_space(b, r)?.ok_or(Error::Stale)?;
                if need.growth_bytes > space.remedy_available {
                    let cause = if space.remedy_available == 0 {
                        crate::error::FullCause::ReserveExhausted
                    } else {
                        crate::error::FullCause::ReserveInsufficient { need: need.growth_bytes, have: space.remedy_available }
                    };
                    return Err(Error::Full { cause, file_bytes: space.file_bytes, limit: space.limit });
                }
                refusal = reject_refusal(&rep).map(|e| e.to_string());
                report = Some(rep);
                report_body = Some(body);
                hash = Some(rh);
                budget = Some(need);
            }
        }
    }
    Ok((
        PurgePreview {
            plan_hash: planned.plan_hash,
            base: planned.base,
            deletes: planned.deletes,
            hits: found.hits,
            unproven: found.unproven,
            kept: found.kept,
            unerasable: found.unerasable.into_iter().collect(),
            refusal,
            report,
            body: report_body,
            report_hash: hash,
            budget,
        },
        local,
    ))
}

fn check_claim(r: &dyn BackendRead, req: &PurgeRequest, planned: &Planned, claim: &SignedClaim, judge: &dyn PurgeJudge) -> Result<()> {
    let c = &claim.claim;
    if let Some(why) = claim.malformed() {
        return Err(Error::invalid(&format!("the purge claim is malformed: {why}")));
    }
    if c.kind != "purge" || !matches!(c.subject, Subject::Change(h) if h == planned.plan_hash) {
        return Err(Error::invalid("the purge claim does not sign this plan"));
    }
    let named: Vec<(String, String, Hash)> = req.targets.iter().map(|t| (t.table.clone(), t.id.clone(), t.version)).collect();
    if c.purge_targets().as_deref() != Some(named.as_slice()) {
        return Err(Error::invalid("the purge claim names other targets"));
    }
    if !c.body.iter().any(|(n, v)| n == "reason" && *v == Value::Str(req.reason.clone())) {
        return Err(Error::invalid("the purge claim gives another reason"));
    }
    if c.session != planned.header_id {
        return Err(Error::invalid("the purge claim's session is not the P1 header"));
    }
    let Some(sig) = &claim.sig else {
        return Err(Error::invalid("the purge claim has no single signature"));
    };
    if !claim.verify_sig().unwrap_or(false) {
        return Err(Error::invalid("the purge claim's signature does not verify"));
    }
    if c.actor != OWNER || !judge.owner_may_sign(r, sig.key()) {
        return Err(Error::invalid("the purge claim is not signed by an owner key of the gate view"));
    }
    Ok(())
}

/// How far after the step's engine time a new claim's `valid_ms` may be
/// before replay rejects the step (`claim-future`).
const CLAIM_FUTURE_MS: i64 = 3_600_000;

/// `claim-future` of a claim P1 writes: its `valid_ms` more than an hour
/// after `event_ms`, the P1 commit's time. Replay judges every new claim
/// of a step so; P1 does not land a step replay would reject.
pub(crate) fn claim_future_horizon(event_ms: i64) -> Result<i64> {
    event_ms.checked_add(CLAIM_FUTURE_MS).ok_or(Error::Limit {
        what: "claim-future window",
        max: i64::MAX as u64,
    })
}

fn claim_future(claim: &SignedClaim, confirmations: &[SignedClaim], event_ms: i64) -> Result<Option<Error>> {
    let horizon = claim_future_horizon(event_ms)?;
    if claim.claim.valid_ms > horizon {
        return Ok(Some(Error::invalid("claim-future: the purge claim's valid_ms is more than an hour after the P1 commit")));
    }
    Ok(confirmations
        .iter()
        .any(|c| c.claim.valid_ms > horizon)
        .then(|| Error::invalid("claim-future: a confirmation's valid_ms is more than an hour after the P1 commit")))
}

/// The base a P1 is judged on first: a fixture's expected head, or
/// the formal entry's whole local base.
#[derive(Clone, Copy)]
enum BaseOf<'a> {
    Head(Hash),
    Local(&'a LocalBase),
}

impl<'a> BaseOf<'a> {
    fn local(self) -> Option<&'a LocalBase> {
        match self {
            BaseOf::Local(b) => Some(b),
            BaseOf::Head(_) => None,
        }
    }
}

/// What authorizes one P1: the owner's `purge` claim over the plan, the
/// preview's base and report, and the ordinary confirmations of that
/// report.
struct Authority<'a> {
    plan_hash: Hash,
    claim: &'a SignedClaim,
    base: BaseOf<'a>,
    report_body: &'a [u8],
    report_hash: Hash,
    confirmations: &'a [SignedClaim],
    /// The P1 commit's clock: `None` is the engine's clock read under the
    /// lock (the formal OS entry); a fixture gives its time.
    clock: Option<i64>,
    /// The store's verified gate moves with P1 (the formal entries).
    controlled: bool,
    /// The Git plan the purge is bound to. The local plan made again
    /// under the lock must be the one the binding commits to; the plan
    /// hash, the owner's claim, the report, and the credential are then the
    /// binding's effective plan hash, and P1 stores the binding.
    git: Option<&'a GitGate<'a>>,
}

/// The effective plan of a Git-bound purge: the local plan made on
/// the view must be the one the binding commits to (Stale at `git.local`
/// otherwise), and the binding's plan hash replaces it.
fn bind_plan(mut planned: Planned, git: Option<&GitGate<'_>>) -> std::result::Result<Planned, PurgeRefusal> {
    if let Some(g) = git {
        if g.binding.check_local(planned.plan_hash).is_err() {
            return Err(PurgeRefusal::Stale { at: Some("git.local".to_owned()) });
        }
        planned.plan_hash = g.plan_hash;
        planned.record_extra = (crate::storage::PURGE_GIT_RECORD.len() + 1 + 8 + g.encoded.len() + 32) as u64;
    }
    Ok(planned)
}

/// What P1 settles before the maintenance lock: the rows it writes with
/// their OS nonces, the size they and the rest of the commit admit, and
/// the backend's budget for that size.
struct Prepared {
    claim: Record,
    confirmations: Vec<Record>,
    admitted: ChangeSize,
    budget: SpaceBudget,
}

/// Why a P1 did not commit.
enum P1Failed {
    /// Nothing was written.
    Refused(PurgeRefusal),
    /// The commit was sent and its outcome is unknown.
    Uncertain(Error),
}

impl From<PurgeRefusal> for P1Failed {
    fn from(r: PurgeRefusal) -> Self {
        P1Failed::Refused(r)
    }
}

impl From<Error> for P1Failed {
    fn from(e: Error) -> Self {
        P1Failed::Refused(e.into())
    }
}

/// The first field of `base` the view `r` no longer has:
/// `base.head` for a fixture's head; field by field, then the whole base,
/// for the formal entry's.
fn base_moved(r: &dyn BackendRead, base: BaseOf<'_>) -> std::result::Result<Option<String>, PurgeRefusal> {
    match base {
        BaseOf::Head(h) => Ok((r.head().commit != h).then(|| "base.head".to_owned())),
        BaseOf::Local(want) => Ok(guard::gate::purge_base_drift(r, want)?),
    }
}

/// The plan of the material's request on `r`: a request that breaks a rule
/// on the material's own base is malformed material.
fn plan_in(r: &dyn BackendRead, req: &PurgeRequest, base: BaseOf<'_>) -> std::result::Result<Planned, PurgeRefusal> {
    plan_purge(r, req, base.local()).map_err(|e| match e {
        Error::PurgePending => PurgeRefusal::PurgePending,
        e @ (Error::Io(_) | Error::Corrupt { .. }) => PurgeRefusal::Error(e),
        e => PurgeRefusal::Malformed(e),
    })
}

/// The space of a new P1 on a snapshot before the lock, as the gate
/// estimates a landing: `None` while a purge is in progress (the lock then
/// decides). A base that moved is Stale before anything else is judged
/// (a diagnosis only, the lock judges again); so is another plan.
fn prepare(b: &dyn Backend, req: &PurgeRequest, auth: &Authority<'_>) -> std::result::Result<Option<Prepared>, PurgeRefusal> {
    let s = b.snapshot()?;
    let r: &dyn BackendRead = &*s;
    if r.local().rewrite != RewriteState::None {
        return Ok(None);
    }
    if let Some(at) = base_moved(r, auth.base)? {
        return Err(PurgeRefusal::Stale { at: Some(at) });
    }
    let planned = bind_plan(plan_in(r, req, auth.base)?, auth.git)?;
    if planned.plan_hash != auth.plan_hash {
        return Err(PurgeRefusal::Stale { at: Some("plan_hash".to_owned()) });
    }
    // A claim that cannot be a `_claims` row authorizes nothing (checked
    // with fixed nonces, so a missing OS random source stays its own error).
    auth.claim.to_record(&mut || Ok([0; 16])).map_err(PurgeRefusal::Authorization)?;
    let claim = auth.claim.to_record(&mut os_nonce)?;
    let confirmations = auth.confirmations.iter().map(|c| c.to_record(&mut os_nonce)).collect::<Result<Vec<Record>>>()?;
    // The report row has the preview's body (the lock refuses any other)
    // and nonces of a fixed length: its size is the written row's.
    let report = systables::Report {
        hash: auth.report_hash,
        body: auth.report_body.to_vec(),
    }
    .to_record(&mut || Ok([0; 16]))?;
    let cred = ScanCredential::new(planned.plan_hash, [0; 32], &planned.full, &req.fields, req.keep.clone())?;
    let admitted = p1_size(r, req, &planned, &claim, &report, &confirmations, &cred)?;
    let budget = b.estimate(&admitted)?;
    Ok(Some(Prepared {
        claim,
        confirmations,
        admitted,
        budget,
    }))
}

/// P1 under the maintenance lock: one commit, state `Masked`. Returns the
/// purge id (the stored P1 record's hash) and the committed head.
#[allow(clippy::too_many_lines)]
fn p1(
    m: &mut dyn Maintenance,
    req: &PurgeRequest,
    auth: &Authority<'_>,
    judge: &dyn PurgeJudge,
    prep: &Prepared,
) -> std::result::Result<(Hash, Head), P1Failed> {
    let stale = |at: Option<String>| P1Failed::Refused(PurgeRefusal::Stale { at });
    // 1. The base first (the whole base, field by field): a
    // base that moved is Stale before admission, the plan, the standing,
    // or a signature is judged.
    if let Some(at) = base_moved(&*m.snapshot()?, auth.base)? {
        return Err(stale(Some(at)));
    }
    let mut txn = m.begin(WriteClass::Remedy, prep.budget).map_err(|e| match crate::storage::identity_changed(&e) {
        Some(field) => stale(Some(format!("base.{field}"))),
        None => e.into(),
    })?;
    if let BaseOf::Head(h) = auth.base
        && txn.head().commit != h
    {
        return Err(stale(Some("base.head".to_owned())));
    }
    // The request and the plan, made again on the same view (the
    // Git binding's effective plan over the local plan it commits to).
    let planned = bind_plan(plan_in(&*txn, req, auth.base)?, auth.git)?;
    if planned.plan_hash != auth.plan_hash {
        return Err(stale(Some("plan_hash".to_owned())));
    }
    check_claim(&*txn, req, &planned, auth.claim, judge).map_err(PurgeRefusal::Authorization)?;
    if let Some(g) = auth.git {
        // The owner scope the binding commits to, in the gate view.
        g.binding.verify_owner_in(&*txn, auth.claim).map_err(PurgeRefusal::Authorization)?;
    }
    if let Some(e) = active_control(req, &judge.active_controls(&*txn)?)? {
        return Err(PurgeRefusal::Policy(e).into());
    }
    let skip = target_set(req);
    let mut cred = ScanCredential::new(auth.plan_hash, salt()?, &planned.full, &req.fields, req.keep.clone())?;
    target_keys(&mut cred, &planned.full)?;
    let found = scan(&*txn, &mut cred, &skip)?;
    if !found.hits.is_empty() {
        return Err(PurgeRefusal::NewHits(found.hits).into());
    }
    let (claim_rec, confirm_recs) = (&prep.claim, &prep.confirmations);
    let pairs: Vec<(SignedClaim, Hash)> = auth
        .confirmations
        .iter()
        .cloned()
        .zip(confirm_recs.iter().map(Record::hash).collect::<Result<Vec<Hash>>>()?)
        .collect();
    // The step's time, read here under the lock: the engine's clock, or a
    // fixture's. `claim-future` and every confirmation are judged at it.
    let now = match auth.clock {
        Some(t) => t,
        None => guard::gate::local_clock()?,
    };
    let event_ms = commit::local_time(&[txn.head().time_ms], now)?;
    if let Some(e) = claim_future(auth.claim, auth.confirmations, event_ms)? {
        return Err(PurgeRefusal::Policy(e).into());
    }
    let (judged, body) = p1_report(&*txn, req, &planned, judge, &pairs, event_ms)?;
    let rep = &judged.report;
    // 2. Suspension and freeze.
    if let Some(e) = state_refusal(rep) {
        return Err(PurgeRefusal::Policy(e).into());
    }
    // 3. What P1 writes may not hold a target value (no preview of such a
    // P1 gives a report). Decision (b): its rows pass the credential too,
    // so step 5 finds nothing it wrote itself.
    erase::output_gate(&cred, rep).map_err(PurgeRefusal::Policy)?;
    let report_hash = guard::report_hash(&body);
    let report_rec = systables::Report { hash: report_hash, body: body.clone() }.to_record(&mut os_nonce)?;
    let mut products: Vec<&Record> = vec![&req.header, claim_rec, &report_rec];
    products.extend(confirm_recs.iter());
    products_gate(&cred, &products, req).map_err(PurgeRefusal::Policy)?;
    // 4. The report, recomputed here: its bytes, then its hash.
    if body.as_slice() != auth.report_body {
        return Err(stale(guard::gate::first_difference(auth.report_body, &body)));
    }
    if report_hash != auth.report_hash {
        return Err(stale(None));
    }
    // 5 and 6. Confirmations, reject, and the verdict covered. A formal
    // purge's ordinary confirmation signs this very report:
    // its `change_digest` alone recurs across plans and stores.
    if auth.controlled
        && let Some(r) = foreign_confirmations(auth.confirmations, &report_hash)
    {
        return Err(r.into());
    }
    if let Some(r) = confirm_refusal(rep, &judged, auth.confirmations.len()) {
        return Err(r.into());
    }
    // 7. The space, recomputed here: no more than was admitted.
    if exceeds(&p1_size(&*txn, req, &planned, claim_rec, &report_rec, confirm_recs, &cred)?, &prep.admitted) {
        return Err(stale(None));
    }
    // A confirmation already in `_claims` is not written again.
    let db = head_db(&*txn)?;
    let (edits, written) = p1_writes(&*txn, &db, req, &planned, claim_rec, &report_rec, confirm_recs)?;
    let (tables, nodes, db_root) = p1_root(&*txn, &db, &edits)?;
    for t in &req.targets {
        let o = txn.object(&t.version)?.ok_or(corrupt("purge target is missing"))?;
        if o.repr == Repr::Full {
            let masked = record::mask_bytes(&o.bytes)?;
            drop(o);
            txn.mask_object(&t.version, &masked)?;
        }
    }
    for rec in &written {
        txn.put_object(ObjKind::RECORD, &rec.encode()?)?;
    }
    write_made_nodes(&mut *txn, &nodes)?;
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    if commit::write_db(&mut *txn, &pairs)? != db_root {
        return Err(corrupt("P1 root differs from its plan").into());
    }
    let parent = txn.head();
    // The verified gate of the step-before head: after the step the head
    // is new, and a local gate moves to it only below.
    let trusted = if auth.controlled { Some(guard::gate::trusted_view(&*txn)?.0) } else { None };
    let c = Commit {
        parents: vec![parent.commit],
        db_root,
        level_roots: Vec::new(),
        time_ms: event_ms,
        session: planned.header_id,
        attribution: None,
        proposal: None,
        impact: Some(report_hash),
        git: None,
    };
    history::write_step(&mut *txn, &c)?;
    // Masking keeps every hash; the history tables are read again from the
    // masked versions, as replay does after a mask.
    replay::rebuild_history(&mut *txn)?;
    rebuild::record_erased(&mut *txn, &skip)?;
    // A Git-bound P1 stores its binding and the accepted owner claim
    // with the credential, in this same commit.
    let bound = match auth.git {
        Some(g) => Some((g.encoded.as_slice(), claim_rec.hash()?)),
        None => None,
    };
    let purge_id = txn.put_object(ObjKind::BLOB, &encode_p1_record(&cred, bound)?)?;
    txn.set_local(LocalChange::SetRewrite(RewriteState::Masked {
        purge_id,
        plan_hash: auth.plan_hash,
    }))?;
    if let Some(gate) = trusted {
        // A local gate on the parent moves with the P1 commit, or starts on
        // it when the parent is a clean `main` (its tree as it was: P1
        // releases no control and opens no event). The tree takes no first
        // stamp of the purge claim or of the confirmations P1 writes to
        // `_claims`: shown again to a later formal write,
        // such a confirmation has no stamp and is `stored-claim-unverified`
        // (fail-closed), so it is not reused across steps.
        replay::advance_local_gate(&mut *txn, &parent.commit, None)?;
        let genesis = txn.genesis_anchor().ok_or(corrupt("trusted purge has no genesis anchor"))?;
        replay::retry_in_lock(&mut *txn, &gate, &genesis)?;
    }
    // The Git source sampled under this lock, the last thing before
    // the commit; a drift writes nothing.
    if let Some(g) = auth.git {
        g.source().map_err(|e| match e {
            Error::Stale => PurgeRefusal::Stale { at: Some("git.source".to_owned()) },
            e => PurgeRefusal::Error(e),
        })?;
    }
    let published = txn.head();
    match txn.commit(published, Durability::Full) {
        Ok(receipt) => Ok((purge_id, receipt.head)),
        Err(e @ Error::CommitUncertain { .. }) => Err(P1Failed::Uncertain(e)),
        Err(e) => Err(e.into()),
    }
}

/// Records the targets' own table names and ids that equal a target value
/// as key positions (they may not be reachable from the closure).
fn target_keys(cred: &mut ScanCredential, full: &[Record]) -> Result<()> {
    for rec in full {
        for text in [&rec.table, &rec.id] {
            if cred.hits_text(text)? {
                cred.add_key(text)?;
            }
        }
    }
    Ok(())
}

/// A record P1 writes whose value or
/// nonce hits, outside a key position, is `purge-output-hit`; the text
/// names the record's table and field and what to change.
fn products_gate(cred: &ScanCredential, products: &[&Record], req: &PurgeRequest) -> Result<()> {
    for rec in products {
        if let Some(field) = cred.hit_fields(rec)?.first() {
            return Err(erase::output_hit_in(&rec.table, field, &output_hit_cause(cred, req, rec, field)?));
        }
    }
    Ok(())
}

/// What a P1 product hit in `field` of `rec` comes from, as advice: a
/// confirmation's signed value, a value of the purge's own header or
/// request equal to a target value, or else a value P1 makes.
fn output_hit_cause(cred: &ScanCredential, req: &PurgeRequest, rec: &Record, field: &str) -> Result<String> {
    let confirmation = rec.table == CLAIMS_TABLE
        && rec.fields.iter().any(|f| f.name == "kind" && f.value == Value::Str("confirm".to_owned()));
    if confirmation {
        return Ok(if field == "actor" {
            "the target equals the actor of a confirmation P1 writes; have another actor confirm".to_owned()
        } else {
            format!("a confirmation P1 writes holds a target value in its {field}; sign the confirmation again with other values")
        });
    }
    let hd = Session::from_record(&req.header)?;
    if cred.hits_text(&hd.actor)? {
        return Ok("the target equals the actor id of the purge's session header; run the purge as another actor".to_owned());
    }
    let mut reason_hit = cred.hits_text(&req.reason)?;
    for d in &hd.deletes {
        reason_hit = reason_hit || cred.hits_text(&d.reason)?;
    }
    if reason_hit {
        return Ok("the target equals the purge reason; choose another reason code".to_owned());
    }
    for (name, v) in [("instruction_ref", Some(&hd.instruction_ref)), ("tool", Some(&hd.tool)), ("scope", hd.scope.as_ref())] {
        if let Some(v) = v
            && cred.hits_text(v)?
        {
            return Ok(format!("the target equals the {name} of the purge's session header; use another {name}"));
        }
    }
    Ok("a value P1 writes itself in this field (a time, a count, or a hash) equals a target value; no keep list or reason avoids it".to_owned())
}

/// The `purge` claim record a preview expects P1 to write: the request's
/// shape, the header's session, its start as `valid_ms`, no signature, and
/// the preview's nonces.
fn preview_claim(req: &PurgeRequest, planned: &Planned, nonces: &mut dyn FnMut() -> Result<record::Nonce>) -> Result<Record> {
    let started = Session::from_record(&req.header)?.started_ms;
    let targets = Value::List(
        req.targets
            .iter()
            .map(|t| Value::List(vec![Value::Str(t.table.clone()), Value::Str(t.id.clone()), Value::Bytes(t.version.0.to_vec())]))
            .collect(),
    );
    SignedClaim {
        claim: Claim {
            kind: "purge".to_owned(),
            subject: Subject::Change(planned.plan_hash),
            actor: OWNER.to_owned(),
            valid_ms: started,
            body: vec![("reason".to_owned(), Value::Str(req.reason.clone())), ("targets".to_owned(), targets)],
            session: planned.header_id,
            supersedes: None,
        },
        sig: None,
    }
    .to_record(nonces)
}

fn load_record(r: &dyn BackendRead, purge_id: &Hash) -> Result<P1Record> {
    match r.object(purge_id)? {
        Some(o) if o.kind == ObjKind::BLOB => decode_p1_record(&o.bytes),
        _ => Err(corrupt("the purge scan credential is missing")),
    }
}

fn load_credential(r: &dyn BackendRead, purge_id: &Hash) -> Result<ScanCredential> {
    load_record(r, purge_id).map(|p| p.cred)
}

/// The durable Git binding of the purge in progress in `r`, checked
/// against the plan hash of the state and the credential; `None` for a
/// purge without a Git promise or no purge.
///
/// # Errors
///
/// A missing or unreadable record; a binding that is not this layout or
/// does not hash to the purge's plan hash.
pub fn purge_git_binding(r: &dyn BackendRead) -> Result<Option<crate::purge_git::GitBinding>> {
    let Some(record) = state_record(r)? else { return Ok(None) };
    record.bound.map(|b| crate::purge_git::GitBinding::decode(&b.binding, record.cred.plan_hash)).transpose()
}

/// Step 5 and the resume: rescan the closure with the stored
/// credential, set `Rewriting` in a transaction of `state_budget`
/// ([`state_size`]), rewrite. Every stop after P1 is [`PurgeProgress`]
/// saying where the rewrite stood and why; `known` is the purge id of a P1
/// this call committed. With `resume`, a credential that cannot be read
/// refuses (there is nothing to finish from); after a P1 it is a cause of
/// `Masked`.
///
/// The P1 record says whether the purge is bound to a Git plan.
/// Bound, only `git` with that very binding finishes it (otherwise nothing
/// is written: [`PurgeRefusal::NeedsRecovery`] with
/// [`crate::storage::is_git_resume_required`], or
/// [`PurgeRefusal::PurgePending`] for another plan); its source is checked
/// after the rescan, before `Rewriting` is committed, and again immediately
/// before the rename, a drift being [`GitPurgeStop::SourceStale`].
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn finish(
    m: &mut dyn Maintenance,
    meta: &StoreMeta,
    opts: &PurgeOptions<'_>,
    state_budget: SpaceBudget,
    known: Option<Hash>,
    resume: bool,
    git: Option<&GitGate<'_>>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    let generation = meta.generation;
    let mut wrote = known.is_some();
    let state = match m.snapshot() {
        Ok(s) => s.local().rewrite.clone(),
        Err(e) => {
            return match known {
                Some(purge_id) => Ok(PurgeProgress::Masked {
                    purge_id,
                    phase: PendingPhase::Masked,
                    generation,
                    cause: PendingCause::of(e),
                    wrote,
                }),
                None => Err(e.into()),
            };
        }
    };
    let (purge_id, mut phase) = match &state {
        RewriteState::Masked { purge_id, .. } => (*purge_id, PendingPhase::Masked),
        RewriteState::Rewriting { purge_id, .. } => (*purge_id, PendingPhase::Rewriting),
        RewriteState::None => return Err(PurgeRefusal::NoPurge.into()),
    };
    let pending = |phase: PendingPhase, cause: PendingCause, wrote: bool| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        Ok(PurgeProgress::Masked { purge_id, phase, generation, cause, wrote })
    };
    // A drift of the Git source after P1: Stale, the purge left where it
    // stands; any other failure of the check is a cause of `Masked`.
    let halted = |phase: PendingPhase, e: Error, wrote: bool| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        match e {
            Error::Stale => Err(GitPurgeStop::SourceStale { purge_id, phase, generation, cause: e }),
            e => pending(phase, PendingCause::of(e), wrote),
        }
    };
    if let Err(e) = opts.hook(PurgePoint::BeforeRescan) {
        return pending(phase, PendingCause::of(e), wrote);
    }
    let record = match m.snapshot().and_then(|s| state_record(&*s)) {
        Ok(Some(c)) => c,
        Ok(None) => return Err(PurgeRefusal::NoPurge.into()),
        Err(e) if resume => return Err(PurgeRefusal::Error(e).into()),
        Err(e) => return pending(phase, PendingCause::Other(e), wrote),
    };
    match (&record.bound, git) {
        (None, None) => {}
        (Some(_), Some(g)) => {
            let ready = m.snapshot().map_err(PurgeRefusal::Error).and_then(|s| bound_ready(&*s, g));
            if let Err(r) = ready {
                return Err(r.into());
            }
        }
        (Some(_), None) => return Err(PurgeRefusal::NeedsRecovery(crate::storage::git_resume_required()).into()),
        (None, Some(_)) => return Err(PurgeRefusal::PurgePending.into()),
    }
    let mut cred = record.cred;
    match m.snapshot().and_then(|s| scan(&*s, &mut cred, &BTreeSet::new())) {
        Ok(found) if found.hits.is_empty() => {}
        Ok(found) => return pending(phase, PendingCause::NewHits(found.hits), wrote),
        Err(e) => return pending(phase, PendingCause::of(e), wrote),
    }
    // After P1, before the new file is written.
    if let Some(g) = git
        && let Err(e) = g.source()
    {
        return halted(phase, e, wrote);
    }
    if phase == PendingPhase::Masked {
        if let Err(e) = opts.hook(PurgePoint::BeforeRewritingState) {
            return pending(phase, PendingCause::of(e), wrote);
        }
        let mut txn = match m.begin(WriteClass::Remedy, state_budget) {
            Ok(t) => t,
            Err(e) => return pending(phase, PendingCause::of(e), wrote),
        };
        let source = RewriteSource {
            store_uuid: meta.store_uuid,
            generation: meta.generation,
            txn: txn.head().txn,
        };
        let set = txn.set_local(LocalChange::SetRewrite(RewriteState::Rewriting {
            purge_id,
            pending_file: opts.pending_file.clone(),
            source,
        }));
        if let Err(e) = set {
            return pending(phase, PendingCause::of(e), wrote);
        }
        let h = txn.head();
        match txn.commit(h, Durability::Full) {
            Ok(receipt) => {
                phase = PendingPhase::Rewriting;
                wrote = true;
                call.store = true;
                call.head = Some(receipt.head);
            }
            // P1 is durable whatever became of this commit.
            Err(e @ Error::CommitUncertain { .. }) => return pending(PendingPhase::RewritingUncertain, PendingCause::Other(e), true),
            Err(e) => return pending(phase, PendingCause::of(e), wrote),
        }
    }
    if let Err(e) = opts.hook(PurgePoint::AfterRewriting) {
        return pending(phase, PendingCause::Other(e), wrote);
    }
    let plan = m.snapshot().and_then(|s| {
        Ok(RewritePlan {
            purpose: RewritePurpose::Purge { purge_id },
            base: StoreIdentity {
                store_uuid: meta.store_uuid,
                generation: meta.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash()?,
            keep: crate::storage::reachable(&*s, &replay::WALKER)?,
        })
    });
    let plan = match plan {
        Ok(p) => p,
        Err(e) => return pending(phase, PendingCause::of(e), wrote),
    };
    // A bound purge's rename runs behind the source check, made
    // after its new file is written and synced and the file in force
    // checked, immediately before the rename.
    let out = match git {
        Some(g) => {
            let mut check = || g.source();
            let mut gate = crate::storage::BoundGate::new(&mut check);
            m.rewrite_bound(&plan, &replay::WALKER, &mut gate)
        }
        None => m.rewrite(&plan, &replay::WALKER),
    };
    match out {
        Ok(rep) => {
            call.rewritten = true;
            call.renamed = true;
            call.head = Some(rep.head);
            Ok(PurgeProgress::Done {
                purge_id,
                generation: rep.generation,
                wrote: true,
                after: None,
            })
        }
        Err(e) => {
            // The candidate was synced before the Git gate refused the
            // rename. The error itself is unchanged.
            if m.rewrite_kept_candidate() {
                call.rewritten = true;
            }
            if git.is_some_and(|g| g.drifted.get()) {
                return halted(phase, e, wrote);
            }
            match after_rename(e, call, true) {
                Ok(r) => r.map_err(GitPurgeStop::Purge),
                Err(e) => pending(phase, PendingCause::of(e), wrote),
            }
        }
    }
}

/// A failure after a purge's rewrite was renamed over the store file:
/// an invariant fault when the file read back contradicts the
/// rename; done when the directory sync after it succeeded (whatever
/// failed later); renamed but unconfirmed when that sync failed. `Err`
/// gives back any other error. The rename was this call's (`call`).
fn after_rename(e: Error, call: &mut PurgeCall, generated: bool) -> std::result::Result<std::result::Result<PurgeProgress, PurgeStop>, Error> {
    let Some(failure) = crate::storage::rename_failure(&e) else { return Err(e) };
    call.rewritten |= generated;
    call.renamed = true;
    call.head = Some(failure.renamed.head);
    Ok(if failure.contradiction {
        call.head = None;
        Err(PurgeStop::Invariant { failure: Box::new(failure), cause: e })
    } else if failure.dir_synced {
        Ok(PurgeProgress::Done {
            purge_id: failure.renamed.purge_id,
            generation: failure.renamed.generation,
            wrote: true,
            after: Some(e),
        })
    } else {
        Ok(PurgeProgress::RenamedUnconfirmed { evidence: failure.renamed, cause: e, renamed_now: true })
    })
}

/// The stop of a local entry: a Git source drift is not one of its stops
/// (no local entry carries a Git plan); were it to arise, it is Stale.
fn local_stop(s: GitPurgeStop) -> PurgeStop {
    match s {
        GitPurgeStop::Purge(s) => s,
        GitPurgeStop::SourceStale { .. } => PurgeRefusal::Stale { at: Some("git.source".to_owned()) }.into(),
    }
}

/// The fixture entries' outcome: what they reported before the formal entries.
fn outcome(r: std::result::Result<PurgeProgress, PurgeStop>) -> Result<PurgeOutcome> {
    match r {
        Ok(PurgeProgress::Done { generation, .. }) => Ok(PurgeOutcome::Done { generation }),
        Ok(PurgeProgress::Masked { cause: PendingCause::NewHits(hits), .. }) => Ok(PurgeOutcome::MaskedPendingRewrite {
            reason: PendingReason::NewHits(hits),
        }),
        Ok(PurgeProgress::Masked { cause, .. }) => Ok(PurgeOutcome::MaskedPendingRewrite {
            reason: PendingReason::Rewrite(cause.describe()),
        }),
        Ok(PurgeProgress::RenamedUnconfirmed { cause, .. }) | Err(PurgeStop::Invariant { cause, .. }) => {
            Ok(PurgeOutcome::MaskedPendingRewrite {
                reason: PendingReason::Rewrite(cause.to_string()),
            })
        }
        Err(PurgeStop::Refused(r)) => Err(r.into_error()),
        Err(PurgeStop::P1Uncertain { cause, .. }) => Err(cause),
    }
}

/// The refusal of opening the store at `at` for a formal purge: a store
/// the path names now that is not the material's is Stale at the identity
/// field (E2), when `at` names the material's store.
#[cfg(feature = "admin")]
fn open_refusal(e: Error, at: &crate::storage::StorePath<'_>, base: &LocalBase) -> PurgeStop {
    match crate::storage::identity_changed(&e) {
        Some(field) if at.store_uuid == base.store_uuid && at.genesis == base.genesis_anchor => {
            PurgeRefusal::Stale { at: Some(format!("base.{field}")) }.into()
        }
        _ => e.into(),
    }
}

/// Lands a formally previewed purge on the store at `at`, judged
/// against its verified effective policy at the engine's clock read under
/// the lock. Unix only.
///
/// In this order: `unsupported-platform`; the material's report CE (its
/// hash and canonical form, [`PurgeRefusal::Malformed`]); the store opened
/// without recovery or an open hook (a pending rewrite file is
/// [`PurgeRefusal::NeedsRecovery`], a store of another id or genesis anchor
/// under the material's path is Stale at that field); a quick check of the
/// base before the lock (diagnosis only). Under the maintenance lock (the
/// exclusive open lock and the writer lock; a pending file that appeared
/// since is [`PurgeRefusal::NeedsRecovery`], never adopted or removed
/// here): this purge's own durable `Masked` or `Rewriting` state is
/// finished from its stored credential, without a second P1, claim, or
/// confirmation; another purge's is [`PurgeRefusal::PurgePending`]; with
/// none, the whole base is compared field by field first and a difference
/// is Stale before admission, the plan, the claim, or any standing is
/// judged; then the space, the plan made again on the same view, the
/// owner's claim, the standing, the closure scan, `claim-future`, the
/// report made again and compared byte for byte with the material's, the
/// confirmations, the verdict, and the size counted again; then P1 in one
/// full-durability commit, and step 5.
///
/// # Errors
///
/// [`PurgeStop`]: a refusal writes nothing of the purge; a P1 commit of
/// unknown outcome is [`PurgeStop::P1Uncertain`]; a rename the file read
/// back contradicts is [`PurgeStop::Invariant`].
#[cfg(feature = "admin")]
pub fn purge_apply_os(
    at: &crate::storage::StorePath<'_>,
    req: &PurgeRequest,
    intent: &PurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
) -> std::result::Result<PurgeProgress, PurgeStop> {
    purge_apply_os_receipt(at, req, intent, claim, confirmations).result
}

/// [`purge_apply_os`] with what the call itself wrote:
/// whether it committed P1 and `Rewriting`, wrote and renamed the new
/// file, and the committed head it last knew in place.
#[cfg(feature = "admin")]
pub fn purge_apply_os_receipt(
    at: &crate::storage::StorePath<'_>,
    req: &PurgeRequest,
    intent: &PurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
) -> PurgeReceipt {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, PurgeStop> {
        guard::gate::writes_here()?;
        guard::gate::check_report_material(intent.report_body, intent.report_hash).map_err(PurgeRefusal::Malformed)?;
        let mut b = crate::storage::open_controlled_writer(at).map_err(|e| open_refusal(e, at, intent.base))?;
        apply_formal(&mut b, req, intent, claim, confirmations, None, &PurgeOptions::new(0), None, &mut call).map_err(local_stop)
    })();
    PurgeReceipt { result, call }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_apply_os`] through `vfs`, without the platform check, at
/// `opts.now_ms` and with its test hook (tests and tools). Public with
/// `raw` only.
///
/// # Errors
///
/// As [`purge_apply_os`].
pub fn purge_apply_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    req: &PurgeRequest,
    intent: &PurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
    opts: &PurgeOptions<'_>,
) -> std::result::Result<PurgeProgress, PurgeStop> {
    let mut call = PurgeCall::default();
    guard::gate::check_report_material(intent.report_body, intent.report_hash).map_err(PurgeRefusal::Malformed)?;
    let mut b = crate::storage::log::open_controlled_writer_on(vfs, at).map_err(|e| open_refusal(e, at, intent.base))?;
    apply_formal(&mut b, req, intent, claim, confirmations, Some(opts.now_ms), opts, None, &mut call).map_err(local_stop)
}
}

#[cfg(feature = "admin")]
#[allow(clippy::too_many_arguments)]
fn apply_formal(
    b: &mut dyn Backend,
    req: &PurgeRequest,
    intent: &PurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
    clock: Option<i64>,
    opts: &PurgeOptions<'_>,
    git: Option<&GitGate<'_>>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    let auth = Authority {
        plan_hash: intent.plan_hash,
        claim,
        base: BaseOf::Local(intent.base),
        report_body: intent.report_body,
        report_hash: intent.report_hash,
        confirmations,
        clock,
        controlled: true,
        git,
    };
    apply_with(b, req, &auth, &guard::gate::TrustedPurge, opts, call)
}

/// The material of a formal purge bound to a Git plan
/// ([`crate::purge_git::GitPurgePreview::intent`]): the local intent,
/// whose `plan_hash` is the binding's effective plan hash, and the binding.
#[derive(Clone, Copy)]
pub struct GitPurgeIntent<'a> {
    /// The local preview's base, report CE, and report hash; its
    /// `plan_hash` is [`crate::purge_git::GitBinding::plan_hash`].
    pub local: PurgeIntent<'a>,
    /// The Git plan as the engine verified it: a [`crate::purge_git::BoundGitPlan`]
    /// comes only from the engine's own bound preview (its comparison,
    /// replacements, list commitment, and class), never from decoded bytes.
    pub plan: &'a crate::purge_git::BoundGitPlan,
}

/// Builds the gate of `binding` over `git` and runs `f` with it.
#[cfg(feature = "admin")]
fn with_git_gate<R>(
    binding: &crate::purge_git::GitBinding,
    git: &mut crate::gitsrc::Git,
    f: impl FnOnce(&GitGate<'_>) -> R,
) -> Result<R> {
    let encoded = binding.encode()?;
    let plan_hash = binding.plan_hash()?;
    let git = std::cell::RefCell::new(git);
    let check = || binding.check(&mut git.borrow_mut());
    let gate = GitGate { binding, encoded, plan_hash, check: &check, drifted: std::cell::Cell::new(false) };
    Ok(f(&gate))
}

/// Lands a formal purge bound to a Git plan on the store at `at`:
/// [`purge_apply_os`] with the binding. Unix only.
///
/// Beside what [`purge_apply_os`] checks, in this order: the intent's plan
/// hash must be the binding's (Stale at `plan_hash`); under the maintenance
/// lock the local version 2 plan is made again on the view and must be the
/// one the binding commits to (Stale at `git.local`), the plan hash, the
/// owner's claim (and the owner scope the binding commits to), the report,
/// and the credential are the binding's effective plan hash, and the Git
/// source (repository, exact ref, pin, replay rule) is checked last before
/// the P1 commit (Stale at `git.source`; nothing written). P1 stores the
/// binding with the credential and the accepted claim in the same commit.
/// After P1 the source is checked after the rescan and immediately before
/// the rename: a drift is [`GitPurgeStop::SourceStale`] with the purge left
/// where it stands. This very material later finishes the purge (no second
/// P1); so does [`purge_resume_git_os`].
///
/// # Errors
///
/// [`GitPurgeStop`].
#[cfg(feature = "admin")]
pub fn purge_apply_git_os(
    at: &crate::storage::StorePath<'_>,
    req: &PurgeRequest,
    intent: &GitPurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
    git: &mut crate::gitsrc::Git,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        guard::gate::writes_here()?;
        let local = &intent.local;
        guard::gate::check_report_material(local.report_body, local.report_hash).map_err(PurgeRefusal::Malformed)?;
        let mut b = crate::storage::log::open_git_apply_writer_on(crate::storage::vfs::OsVfs, at).map_err(|e| open_refusal(e, at, local.base))?;
        apply_git(&mut b, req, intent, claim, confirmations, None, &PurgeOptions::new(0), git, &mut call)
    })();
    PurgeReceipt { result, call }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_apply_git_os`] through `vfs`, without the platform check, at
/// `opts.now_ms` and with its test hook. Public with `raw` only.
///
/// # Errors
///
/// As [`purge_apply_git_os`].
#[allow(clippy::too_many_arguments)]
pub fn purge_apply_git_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    req: &PurgeRequest,
    intent: &GitPurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
    git: &mut crate::gitsrc::Git,
    opts: &PurgeOptions<'_>,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        let local = &intent.local;
        guard::gate::check_report_material(local.report_body, local.report_hash).map_err(PurgeRefusal::Malformed)?;
        let mut b = crate::storage::log::open_git_apply_writer_on(vfs, at).map_err(|e| open_refusal(e, at, local.base))?;
        apply_git(&mut b, req, intent, claim, confirmations, Some(opts.now_ms), opts, git, &mut call)
    })();
    PurgeReceipt { result, call }
}
}

#[cfg(feature = "admin")]
#[allow(clippy::too_many_arguments)]
fn apply_git(
    b: &mut dyn Backend,
    req: &PurgeRequest,
    intent: &GitPurgeIntent<'_>,
    claim: &SignedClaim,
    confirmations: &[SignedClaim],
    clock: Option<i64>,
    opts: &PurgeOptions<'_>,
    git: &mut crate::gitsrc::Git,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    if intent.plan.diagnostic().class == crate::purge_plan::PlanClass::Refuse {
        return Err(PurgeRefusal::Policy(Error::invalid("the Git comparison refused replacement")).into());
    }
    if intent.plan.binding().plan_hash()? != intent.local.plan_hash {
        return Err(PurgeRefusal::Stale { at: Some("plan_hash".to_owned()) }.into());
    }
    with_git_gate(intent.plan.binding(), git, |gate| {
        apply_formal(b, req, &intent.local, claim, confirmations, clock, opts, Some(gate), call)
    })?
}

/// `purge --resume` on the store at `at`. Unix only.
///
/// The store is opened with recovery and no open hook. A locked recovery
/// may finish the purge before the resume looks: the open, or the
/// maintenance session the resume takes, renames the purge's rewrite into
/// place. When one did, the directory sync after its rename succeeded, and
/// no purge is in progress, that is [`PurgeProgress::Done`] (`wrote`),
/// also when something failed after that sync; a rename whose sync failed
/// is [`PurgeProgress::RenamedUnconfirmed`] with its evidence, and a file
/// read back that contradicts it [`PurgeStop::Invariant`]. A purge still
/// `Masked` or `Rewriting` is finished from its stored credential under
/// the maintenance lock (rescan, `Rewriting`, rewrite). With no purge in
/// progress: with `recovery`, the evidence an earlier call returned, the
/// main file read under the same locks after the open's directory sync is
/// compared with it (store, genesis, generation, the file it was rewritten
/// from, head, local state): equal is `Done` for that purge (`wrote`
/// false), anything else [`PurgeRefusal::RecoveryUnproven`] (completion
/// unknown, never inferred from a later generation); without it
/// [`PurgeRefusal::NoPurge`]. The purge is the one the file itself names
/// (the rewrite writes it into the new file's local state), never the
/// evidence's word alone. With `recovery`, the open and the maintenance
/// session adopt no other purge's rewrite: evidence of another purge than
/// the one in progress is `RecoveryUnproven` at `purge_id`, and that
/// purge's pending file is kept as it was. A busy store or an I/O
/// failure is never read as no purge.
///
/// # Errors
///
/// [`PurgeStop`].
#[cfg(feature = "admin")]
pub fn purge_resume_os(
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
) -> std::result::Result<PurgeProgress, PurgeStop> {
    purge_resume_os_receipt(at, recovery).result
}

/// [`purge_resume_os`] with what the call itself wrote. A
/// resume whose directory sync under its locks fails again on a rename an
/// earlier call made is [`PurgeProgress::RenamedUnconfirmed`] with
/// `renamed_now` false and a [`PurgeCall`] that wrote nothing.
#[cfg(feature = "admin")]
pub fn purge_resume_os_receipt(at: &crate::storage::StorePath<'_>, recovery: Option<&RenamedRewrite>) -> PurgeReceipt {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, PurgeStop> {
        guard::gate::writes_here()?;
        let opts = PurgeOptions::new(guard::gate::local_clock()?);
        resume_opened(crate::storage::open_resume_writer(at, recovery.copied()), recovery, &opts, &mut call)
    })();
    PurgeReceipt { result, call }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_resume_os`] through `vfs`, without the platform check, at
/// `now_ms` (tests and tools). Public with `raw` only.
///
/// # Errors
///
/// As [`purge_resume_os`].
pub fn purge_resume_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    now_ms: i64,
) -> std::result::Result<PurgeProgress, PurgeStop> {
    purge_resume_receipt_on(vfs, at, recovery, now_ms).result
}
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_resume_os_receipt`] through `vfs` (tests and tools). Public
/// with `raw` only.
pub fn purge_resume_receipt_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    now_ms: i64,
) -> PurgeReceipt {
    let mut call = PurgeCall::default();
    let opened = crate::storage::log::open_resume_writer_on(vfs, at, recovery.copied());
    let result = resume_opened(opened, recovery, &PurgeOptions::new(now_ms), &mut call);
    PurgeReceipt { result, call }
}
}

/// The Git resume of a purge bound to `binding` on the store at
/// `at`. Unix only.
///
/// The store is opened with recovery, but no automatic recovery of this
/// handle renames or removes a pending file. Under the maintenance lock: with
/// no purge in progress, `recovery` (rename evidence) is confirmed as
/// [`purge_resume_os`] does; a purge in progress must be bound to exactly
/// `binding` in its P1 record (another plan or a purge without a Git
/// promise is [`PurgeRefusal::PurgePending`]; rename evidence of another
/// store or purge is [`PurgeRefusal::RecoveryUnproven`]), its accepted owner
/// claim in the store. A complete new file left as the pending file is
/// then synced, judged against the file in force, and renamed only after
/// the Git source (repository, exact ref, pin, replay rule) is checked
/// again immediately before the rename; with none, the purge is finished
/// from its credential as [`purge_resume_os`] does, the source checked
/// after the rescan and immediately before the rename. A drift is
/// [`GitPurgeStop::SourceStale`]: nothing renamed, the pending file kept
/// byte for byte.
///
/// # Errors
///
/// [`GitPurgeStop`].
#[cfg(feature = "admin")]
pub fn purge_resume_git_os(
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    binding: &crate::purge_git::GitBinding,
    git: &mut crate::gitsrc::Git,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        guard::gate::writes_here()?;
        let opts = PurgeOptions::new(guard::gate::local_clock()?);
        let opened = crate::storage::open_git_resume_writer(at, recovery.copied());
        with_git_gate(binding, git, |gate| resume_git_opened(opened, recovery, &opts, gate, &mut call))?
    })();
    PurgeReceipt { result, call }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_resume_git_os`] through `vfs`, without the platform check, at
/// `opts.now_ms` and with its test hook. Public with `raw` only.
///
/// # Errors
///
/// As [`purge_resume_git_os`].
pub fn purge_resume_git_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    binding: &crate::purge_git::GitBinding,
    git: &mut crate::gitsrc::Git,
    opts: &PurgeOptions<'_>,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let opened = crate::storage::log::open_git_resume_writer_on(vfs, at, recovery.copied());
    let result = with_git_gate(binding, git, |gate| resume_git_opened(opened, recovery, opts, gate, &mut call))
        .map_err(GitPurgeStop::from)
        .and_then(|r| r);
    PurgeReceipt { result, call }
}
}

/// The owner's release of the Git promise of the purge in progress on the
/// store at `at`: the way out when the bound source can never check out
/// again (the repository moved, cloned again, or restored, a device
/// number that changed, an engine with another replay rule), so the Git
/// resume would stay [`GitPurgeStop::SourceStale`]. Unix only; reads no
/// Git.
///
/// `release` is the owner's single-signed `purge` claim over
/// [`crate::purge_git::GitBinding::release_subject`] of the binding P1
/// stored, with the session, reason, and targets of the claim P1 accepted;
/// it is checked under the maintenance lock against the binding the store
/// holds and the store's effective trust view (an
/// [`PurgeRefusal::Authorization`] refusal writes, renames, and removes
/// nothing). Then the purge is finished as [`purge_resume_git_os`] does
/// with every Git source check passing: a complete new file kept as the
/// pending file is judged against the file in force and renamed, or the
/// purge is finished from its credential. The receipt's
/// [`PurgeCall::git_released`] says the Git side was not handled: the
/// repository's history still holds the original values. A purge without
/// a Git promise is [`PurgeRefusal::PurgePending`] (the plain resume
/// finishes it); no purge is [`PurgeRefusal::NoPurge`], or with `recovery`
/// that rename confirmed as [`purge_resume_os`] does. Nothing of the purge
/// is dropped: the targets stay masked throughout.
///
/// # Errors
///
/// [`GitPurgeStop`].
#[cfg(feature = "admin")]
pub fn purge_release_git_os(
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    release: &SignedClaim,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let result = (|| -> std::result::Result<PurgeProgress, GitPurgeStop> {
        guard::gate::writes_here()?;
        let opts = PurgeOptions::new(guard::gate::local_clock()?);
        let opened = crate::storage::open_git_resume_writer(at, recovery.copied());
        release_git_opened(opened, recovery, release, &opts, &mut call)
    })();
    PurgeReceipt { result, call }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`purge_release_git_os`] through `vfs`, without the platform check, at
/// `opts.now_ms` and with its test hook. Public with `raw` only.
///
/// # Errors
///
/// As [`purge_release_git_os`].
pub fn purge_release_git_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    recovery: Option<&RenamedRewrite>,
    release: &SignedClaim,
    opts: &PurgeOptions<'_>,
) -> PurgeReceipt<GitPurgeStop> {
    let mut call = PurgeCall::default();
    let opened = crate::storage::log::open_git_resume_writer_on(vfs, at, recovery.copied());
    let result = release_git_opened(opened, recovery, release, opts, &mut call);
    PurgeReceipt { result, call }
}
}

#[cfg(feature = "admin")]
fn release_git_opened<V: crate::storage::vfs::Vfs>(
    opened: Result<crate::storage::log::LogBackend<V>>,
    recovery: Option<&RenamedRewrite>,
    release: &SignedClaim,
    opts: &PurgeOptions<'_>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    let mut b = match opened {
        Ok(b) => b,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())).map_err(GitPurgeStop::Purge),
    };
    let meta = b.meta();
    let state_budget = b.estimate(&state_size())?;
    let mut m = match b.maintain() {
        Ok(m) => m,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())).map_err(GitPurgeStop::Purge),
    };
    let (phase, binding) = {
        let s = m.snapshot()?;
        let (purge_id, phase) = match &s.local().rewrite {
            RewriteState::None => {
                drop(s);
                return match recovery {
                    Some(ev) => confirm_in_lock(&*m, ev, call).map_err(GitPurgeStop::Purge),
                    None => Err(PurgeRefusal::NoPurge.into()),
                };
            }
            RewriteState::Masked { purge_id, .. } => (*purge_id, PendingPhase::Masked),
            RewriteState::Rewriting { purge_id, .. } => (*purge_id, PendingPhase::Rewriting),
        };
        if let Some(ev) = recovery {
            evidence_of(&*s, &purge_id, ev)?;
        }
        // The binding P1 stored, and the owner's release of exactly it.
        let binding = purge_git_binding(&*s).map_err(PurgeRefusal::Error)?.ok_or(PurgeRefusal::PurgePending)?;
        binding.verify_release_in(&*s, release).map_err(PurgeRefusal::Authorization)?;
        (phase, binding)
    };
    let encoded = binding.encode()?;
    let plan_hash = binding.plan_hash()?;
    let released = || -> Result<()> { Ok(()) };
    let gate = GitGate { binding: &binding, encoded, plan_hash, check: &released, drifted: std::cell::Cell::new(false) };
    call.git_released = true;
    if let Some(stop) = git_recover(&mut *m, &gate, phase, meta.generation, call) {
        return stop;
    }
    finish(&mut *m, &meta, opts, state_budget, None, true, Some(&gate), call)
}

/// With no purge in progress, rename evidence confirmed under the locks of
/// `m` after a directory sync under the same locks; a sync that
/// fails again on a confirmed rename is `RenamedUnconfirmed` with
/// `renamed_now` false (this call renamed nothing).
#[cfg(feature = "admin")]
fn confirm_in_lock(m: &dyn Maintenance, ev: &RenamedRewrite, call: &mut PurgeCall) -> std::result::Result<PurgeProgress, PurgeStop> {
    // The directory synced under these same locks, then the file read back
    // here: an earlier sync outside the locks may have been of the
    // directory before the rename.
    let synced = m.sync_dir();
    let s = m.snapshot()?;
    let confirmed = confirm_renamed(&*s, ev);
    match (synced, confirmed) {
        (Ok(()), Ok(done)) => {
            call.head = Some(ev.head);
            Ok(done)
        }
        (Ok(()), unproven) => unproven,
        (Err(cause), Ok(_)) => {
            // The file in place is the evidence's, read under these locks;
            // this call renamed nothing.
            call.head = Some(ev.head);
            Ok(PurgeProgress::RenamedUnconfirmed { evidence: *ev, cause, renamed_now: false })
        }
        (Err(_), unproven) => unproven,
    }
}

/// Rename evidence carried into a purge still in progress must be of
/// this store and of this purge.
fn evidence_of(s: &dyn BackendRead, purge_id: &Hash, ev: &RenamedRewrite) -> std::result::Result<(), PurgeRefusal> {
    if s.store_uuid() != Some(ev.store_uuid) {
        return Err(PurgeRefusal::RecoveryUnproven { at: "store_uuid" });
    }
    if s.genesis_anchor() != Some(ev.genesis) {
        return Err(PurgeRefusal::RecoveryUnproven { at: "genesis" });
    }
    if *purge_id != ev.purge_id {
        return Err(PurgeRefusal::RecoveryUnproven { at: "purge_id" });
    }
    Ok(())
}

#[cfg(feature = "admin")]
fn resume_git_opened<V: crate::storage::vfs::Vfs>(
    opened: Result<crate::storage::log::LogBackend<V>>,
    recovery: Option<&RenamedRewrite>,
    opts: &PurgeOptions<'_>,
    gate: &GitGate<'_>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    let mut b = match opened {
        Ok(b) => b,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())).map_err(GitPurgeStop::Purge),
    };
    let meta = b.meta();
    let state_budget = b.estimate(&state_size())?;
    let mut m = match b.maintain() {
        Ok(m) => m,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())).map_err(GitPurgeStop::Purge),
    };
    let phase = {
        let s = m.snapshot()?;
        let (purge_id, phase) = match &s.local().rewrite {
            RewriteState::None => {
                drop(s);
                return match recovery {
                    Some(ev) => confirm_in_lock(&*m, ev, call).map_err(GitPurgeStop::Purge),
                    None => Err(PurgeRefusal::NoPurge.into()),
                };
            }
            RewriteState::Masked { purge_id, .. } => (*purge_id, PendingPhase::Masked),
            RewriteState::Rewriting { purge_id, .. } => (*purge_id, PendingPhase::Rewriting),
        };
        if let Some(ev) = recovery {
            evidence_of(&*s, &purge_id, ev)?;
        }
        let _ = purge_id;
        phase
    };
    if let Some(stop) = git_recover(&mut *m, gate, phase, meta.generation, call) {
        return stop;
    }
    finish(&mut *m, &meta, opts, state_budget, None, true, Some(gate), call)
}

/// The durable record of the purge in progress is bound to exactly
/// `gate`'s binding and credential, and the owner claim P1 accepted is in
/// the store. Otherwise nothing of the purge is renamed or written: a
/// purge without a Git promise or of another plan is
/// [`PurgeRefusal::PurgePending`]; a missing claim or record is an error.
fn bound_ready(s: &dyn BackendRead, gate: &GitGate<'_>) -> std::result::Result<(), PurgeRefusal> {
    let record = state_record(s).map_err(PurgeRefusal::Error)?.ok_or(PurgeRefusal::NoPurge)?;
    let Some(b) = record.bound.as_ref().filter(|b| b.binding == gate.encoded && record.cred.plan_hash == gate.plan_hash) else {
        return Err(PurgeRefusal::PurgePending);
    };
    if s.object(&b.owner_claim).map_err(PurgeRefusal::Error)?.is_none_or(|o| o.kind != ObjKind::RECORD) {
        return Err(PurgeRefusal::Error(corrupt("the accepted purge authorization is missing")));
    }
    Ok(())
}

/// The one recovery of a Git-bound purge, shared by the Git resume
/// and the same material sent again. The durable binding is checked
/// ([`bound_ready`]); a complete new file kept on disk is synced, judged,
/// and renamed once behind the source check; one the judgement keeps (a
/// recovery's evidence that is not exactly it, an undecided read) is never
/// written over: [`PurgeRefusal::RecoveryUnproven`] at `candidate`. `None`
/// when there is nothing on disk: the caller finishes from the credential.
#[cfg(feature = "admin")]
fn git_recover(
    m: &mut dyn Maintenance,
    gate: &GitGate<'_>,
    phase: PendingPhase,
    generation: u64,
    call: &mut PurgeCall,
) -> Option<std::result::Result<PurgeProgress, GitPurgeStop>> {
    let ready = match m.snapshot() {
        Ok(s) => bound_ready(&*s, gate),
        Err(e) => Err(PurgeRefusal::Error(e)),
    };
    if let Err(r) = ready {
        return Some(Err(r.into()));
    }
    let mut check = || gate.source();
    let mut bound_gate = crate::storage::BoundGate::new(&mut check);
    match m.adopt_bound_pending(&mut bound_gate) {
        Ok(Some(crate::storage::log::Recovered { purge_id: Some(purge_id), generation, head })) => {
            let Some(head) = head else {
                return Some(Err(Error::invalid("purge-receipt-head: a renamed purge rewrite has no verified head").into()));
            };
            call.renamed = true;
            call.head = Some(head);
            Some(Ok(PurgeProgress::Done { purge_id, generation, wrote: true, after: None }))
        }
        Ok(_) => match m.candidate_kept() {
            Ok(false) => None,
            Ok(true) => Some(Err(PurgeRefusal::RecoveryUnproven { at: "candidate" }.into())),
            Err(e) => Some(Err(e.into())),
        },
        Err(e) if gate.drifted.get() => {
            let purge_id = match m.snapshot().map(|s| s.local().rewrite.clone()) {
                Ok(RewriteState::Masked { purge_id, .. } | RewriteState::Rewriting { purge_id, .. }) => purge_id,
                Ok(RewriteState::None) => return Some(Err(PurgeRefusal::NoPurge.into())),
                Err(e) => return Some(Err(e.into())),
            };
            Some(Err(GitPurgeStop::SourceStale { purge_id, phase, generation, cause: e }))
        }
        Err(e) => Some(after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())).map_err(GitPurgeStop::Purge)),
    }
}

/// The purge a recovered rename names, once its head is present. A rename
/// recorded without a head is the receipt error, and `call` is left as it was.
#[cfg(feature = "admin")]
fn named_recovery(recovered: Option<crate::storage::log::Recovered>) -> std::result::Result<Option<(Hash, u64, Head)>, PurgeStop> {
    let Some(crate::storage::log::Recovered { purge_id: Some(purge_id), generation, head }) = recovered else {
        return Ok(None);
    };
    let Some(head) = head else {
        return Err(Error::invalid("purge-receipt-head: a renamed purge rewrite has no verified head").into());
    };
    Ok(Some((purge_id, generation, head)))
}

/// `Done` only when the file `s` reads now is that recovered rename, and,
/// when the caller named a purge, that purge. `call` is filled in one step
/// after the snapshot confirms it. A different file, or a snapshot that
/// fails, leaves `call` unchanged.
#[cfg(feature = "admin")]
fn judge_adopted(
    purge_id: Hash,
    generation: u64,
    head: Head,
    sought: Option<Hash>,
    s: &dyn BackendRead,
    call: &mut PurgeCall,
) -> Option<PurgeProgress> {
    if sought.is_some_and(|id| id != purge_id) {
        return None;
    }
    let same_file = s.local().rewrite == RewriteState::None
        && s.file_identity().is_some_and(|f| f.identity.generation == generation)
        && s.head() == head
        && crate::storage::log::finished_purge(s.local()).is_some_and(|(id, _)| id == purge_id);
    if same_file {
        call.renamed = true;
        call.head = Some(head);
        return Some(PurgeProgress::Done { purge_id, generation, wrote: true, after: None });
    }
    // The same purge is still in progress. Both fields are set together,
    // from the file this snapshot reads.
    if matches!(
        &s.local().rewrite,
        RewriteState::Masked { purge_id: id, .. } | RewriteState::Rewriting { purge_id: id, .. } if *id == purge_id
    ) {
        call.renamed = true;
        call.head = Some(s.head());
    }
    None
}

/// `Done` when a locked recovery of `b` renamed a purge's rewrite into
/// place and the file in force is still that rewrite. `sought` is the purge
/// the caller is resuming, when it named one.
#[cfg(feature = "admin")]
fn adopted_done<V: crate::storage::vfs::Vfs>(
    b: &crate::storage::log::LogBackend<V>,
    sought: Option<Hash>,
    call: &mut PurgeCall,
) -> std::result::Result<Option<PurgeProgress>, PurgeStop> {
    let Some((purge_id, generation, head)) = named_recovery(b.recovered())? else {
        return Ok(None);
    };
    let s = b.snapshot()?;
    Ok(judge_adopted(purge_id, generation, head, sought, &*s, call))
}

/// [`adopted_done`] while a maintenance session still borrows the backend.
/// Only a rename this session adopted is a receipt, and only when the file
/// in force is still that rename.
#[cfg(feature = "admin")]
fn adopted_done_session(
    m: &dyn Maintenance,
    sought: Option<Hash>,
    call: &mut PurgeCall,
) -> std::result::Result<Option<PurgeProgress>, PurgeStop> {
    let Some((purge_id, generation, head)) = named_recovery(m.last_recovered())? else {
        return Ok(None);
    };
    let s = m.snapshot()?;
    Ok(judge_adopted(purge_id, generation, head, sought, &*s, call))
}

/// With no purge in progress, whether the main file `s` reads under the
/// locks is exactly the rewrite `ev` names: its identity,
/// and the purge and source the file itself records
/// ([`crate::storage::log::finished_purge`]).
fn confirm_renamed(s: &dyn BackendRead, ev: &RenamedRewrite) -> std::result::Result<PurgeProgress, PurgeStop> {
    let unproven = |at: &'static str| -> std::result::Result<PurgeProgress, PurgeStop> {
        Err(PurgeRefusal::RecoveryUnproven { at }.into())
    };
    if s.store_uuid() != Some(ev.store_uuid) {
        return unproven("store_uuid");
    }
    if s.genesis_anchor() != Some(ev.genesis) {
        return unproven("genesis");
    }
    // A purge's rewrite commits one transaction after the file it copies.
    if ev.source.1.checked_add(1) != Some(ev.head.txn) {
        return unproven("source");
    }
    let Some(file) = s.file_identity() else { return unproven("generation") };
    if file.identity.generation != ev.generation {
        return unproven("generation");
    }
    if file.source != Some(ev.source) {
        return unproven("source");
    }
    if s.head() != ev.head || file.identity.txn != ev.head.txn {
        return unproven("head");
    }
    if s.local_hash()? != ev.local_hash {
        return unproven("local_hash");
    }
    // The file itself names the purge its rewrite finished and the file it
    // copied: the evidence's purge is taken from nowhere else.
    if crate::storage::log::finished_purge(s.local()) != Some((ev.purge_id, ev.source)) {
        return unproven("purge_id");
    }
    Ok(PurgeProgress::Done {
        purge_id: ev.purge_id,
        generation: ev.generation,
        wrote: false,
        after: None,
    })
}

#[cfg(feature = "admin")]
fn resume_opened<V: crate::storage::vfs::Vfs>(
    opened: Result<(crate::storage::log::LogBackend<V>, Option<crate::storage::log::Recovered>)>,
    recovery: Option<&RenamedRewrite>,
    opts: &PurgeOptions<'_>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, PurgeStop> {
    let mut b = match opened {
        Ok((b, _)) => b,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())),
    };
    let sought = recovery.map(|ev| ev.purge_id);
    if let Some(done) = adopted_done(&b, sought, call)? {
        return Ok(done);
    }
    // The maintenance session recovers again under its locks.
    if let Err(e) = b.maintain() {
        return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into()));
    }
    if let Some(done) = adopted_done(&b, sought, call)? {
        return Ok(done);
    }
    let meta = b.meta();
    let state_budget = b.estimate(&state_size())?;
    let mut m = match b.maintain() {
        Ok(m) => m,
        Err(e) => return after_rename(e, call, false).unwrap_or_else(|e| Err(e.into())),
    };
    // This session may have renamed a candidate that appeared after the
    // previous maintenance released its locks. Report that before reading
    // `RewriteState`: the rename clears it, and confirming evidence alone
    // would say this call wrote nothing.
    if let Some(done) = adopted_done_session(&*m, sought, call)? {
        return Ok(done);
    }
    {
        let s = m.snapshot()?;
        match (&s.local().rewrite, recovery) {
            (RewriteState::None, Some(ev)) => {
                drop(s);
                return confirm_in_lock(&*m, ev, call);
            }
            (RewriteState::None, None) => return Err(PurgeRefusal::NoPurge.into()),
            // Evidence of another store, genesis, or purge finishes
            // nothing; the pending file stayed as it was.
            (RewriteState::Masked { purge_id, .. } | RewriteState::Rewriting { purge_id, .. }, Some(ev)) => {
                evidence_of(&*s, purge_id, ev)?;
            }
            _ => {}
        }
    }
    // A pending file the recovery kept (it is not exactly the evidence's
    // file, or its read was undecided) is never written over.
    if m.candidate_kept()? {
        return Err(PurgeRefusal::RecoveryUnproven { at: "candidate" }.into());
    }
    finish(&mut *m, &meta, opts, state_budget, None, true, None, call).map_err(local_stop)
}

#[cfg(feature = "admin")]
raw_pub! {
/// Lands a previewed purge (module docs) on a caller's backend with a
/// caller's judge: `plan_hash` is the preview's, `claim` the owner's
/// single-signed `purge` claim over it, `intent` the preview's head, report
/// body, and `report_hash`, and `confirmations` the ordinary confirmations
/// of that report (empty when its verdict asks for none). A fixture entry:
/// the formal entry is [`purge_apply_os`], which takes the whole base, the
/// policy, and the clock from the store. The same request again after a
/// failure or [`Error::CommitUncertain`] finds its own `Masked` or
/// `Rewriting` state and finishes it without a second P1. Once P1 is
/// durable, anything that stops step 5 is
/// [`PurgeOutcome::MaskedPendingRewrite`] with its reason.
///
/// # Errors
///
/// [`Error::Busy`] when another handle has the store open;
/// [`Error::PurgePending`] while another purge waits for its rewrite;
/// [`Error::Stale`] when the head (judged first), the plan, the recomputed
/// report, or the space recomputed under the lock differs from what was
/// previewed or admitted; [`Error::Full`] when the remedy reserve does not
/// hold the estimated P1; [`Error::Invalid`] for a report body that
/// does not hash to `report_hash`, a claim that does not authorize this
/// plan, hits outside the targets and the keep list,
/// `purge-active-control`, `claim-future`, `store-frozen`,
/// `session-suspended`, a
/// confirmation that is not `ok`, a `reject` verdict, a `confirm` verdict
/// the confirmations do not approve, `purge-output-hit`, or the judge's
/// refusal; [`Error::Limit`] when the commit time plus the `claim-future`
/// hour does not fit in `i64`. Nothing is written on any of these. Not in
/// an `agent` build; public with `admin` and `raw`.
#[allow(clippy::too_many_arguments)]
pub fn purge_apply(
    b: &mut dyn Backend,
    req: &PurgeRequest,
    plan_hash: &Hash,
    claim: &SignedClaim,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    judge: &dyn PurgeJudge,
    opts: &PurgeOptions<'_>,
) -> Result<PurgeOutcome> {
    let auth = Authority {
        plan_hash: *plan_hash,
        claim,
        base: BaseOf::Head(intent.expected_base),
        report_body: intent.report_body,
        report_hash: intent.report_hash,
        confirmations,
        clock: Some(opts.now_ms),
        controlled: false,
        git: None,
    };
    outcome(apply_with(b, req, &auth, judge, opts, &mut PurgeCall::default()).map_err(local_stop))
}
}

#[cfg(feature = "admin")]
fn apply_with(
    b: &mut dyn Backend,
    req: &PurgeRequest,
    auth: &Authority<'_>,
    judge: &dyn PurgeJudge,
    opts: &PurgeOptions<'_>,
    call: &mut PurgeCall,
) -> std::result::Result<PurgeProgress, GitPurgeStop> {
    // The caller's CE first: nothing is derived from a hash alone.
    guard::gate::check_report_material(auth.report_body, auth.report_hash).map_err(PurgeRefusal::Malformed)?;
    let meta = b.meta();
    // The space of each transaction, estimated before the lock.
    let prep = prepare(&*b, req, auth)?;
    let state_budget = b.estimate(&state_size())?;
    opts.hook(PurgePoint::BeforeLock)?;
    let mut m = b.maintain()?;
    let same = {
        let s = m.snapshot()?;
        match &s.local().rewrite {
            RewriteState::None => false,
            RewriteState::Masked { plan_hash: p, .. } if *p == auth.plan_hash => true,
            RewriteState::Rewriting { purge_id, .. } if load_credential(&*s, purge_id).is_ok_and(|c| c.plan_hash == auth.plan_hash) => true,
            _ => return Err(PurgeRefusal::PurgePending.into()),
        }
    };
    // The same Git material again after P1 goes through the one
    // recovery of its purge first (a kept new file is adopted once, or the
    // refusal says why it stays).
    if same && let Some(g) = auth.git {
        let phase = match m.snapshot().map(|s| s.local().rewrite.clone()) {
            Ok(RewriteState::Rewriting { .. }) => PendingPhase::Rewriting,
            Ok(_) => PendingPhase::Masked,
            Err(e) => return Err(e.into()),
        };
        if let Some(stop) = git_recover(&mut *m, g, phase, meta.generation, call) {
            return stop;
        }
    }
    let known = if same {
        None
    } else {
        if m.candidate_kept()? {
            return Err(PurgeRefusal::NeedsRecovery(crate::storage::log::candidate_kept()).into());
        }
        // A purge that finished between the estimate and the lock leaves
        // this one without one.
        let prep = prep.ok_or(PurgeRefusal::Stale { at: None })?;
        // A refusal here writes nothing; a P1 commit of unknown outcome
        // stays undecided. The Git sample is inside this
        // maintenance lock, the last check before the commit.
        let purge_id = match p1(&mut *m, req, auth, judge, &prep) {
            Ok((id, head)) => {
                call.p1 = true;
                call.store = true;
                call.head = Some(head);
                id
            }
            Err(P1Failed::Refused(r)) => return Err(r.into()),
            Err(P1Failed::Uncertain(cause)) => {
                return Err(PurgeStop::P1Uncertain { plan_hash: auth.plan_hash, cause }.into());
            }
        };
        if let Err(e) = opts.hook(PurgePoint::AfterP1) {
            return Ok(PurgeProgress::Masked {
                purge_id,
                phase: PendingPhase::Masked,
                generation: meta.generation,
                cause: PendingCause::Other(e),
                wrote: true,
            });
        }
        Some(purge_id)
    };
    // P1 is durable (this call's or an earlier one's): whatever stops step 5
    // leaves the targets masked and the state to resume, so it is reported
    // as that, never as a refusal.
    finish(&mut *m, &meta, opts, state_budget, known, false, auth.git, call)
}

#[cfg(feature = "admin")]
raw_pub! {
/// `purge --resume` on a caller's backend: rescans the closure with the
/// stored credential and finishes the rewrite. Never
/// [`PurgeOutcome::Done`] without the credential of the plan in progress.
/// The formal entry is [`purge_resume_os`].
///
/// # Errors
///
/// [`Error::Invalid`] when no purge is in progress; [`Error::Corrupt`] when
/// the credential is missing or not the plan's; [`Error::Busy`]. Not in an
/// `agent` build; public with `admin` and `raw`.
pub fn purge_resume(b: &mut dyn Backend, opts: &PurgeOptions<'_>) -> Result<PurgeOutcome> {
    let meta = b.meta();
    let state_budget = b.estimate(&state_size())?;
    let mut m = b.maintain()?;
    outcome(finish(&mut *m, &meta, opts, state_budget, None, true, None, &mut PurgeCall::default()).map_err(local_stop))
}
}

/// The purge gate of a local write: while a purge waits for its
/// rewrite, every record version the write stores and every dimension
/// value of its report pass the stored credential; a hit is
/// `purge-target-reintroduced`. Outside a purge it lets everything pass. A
/// credential that cannot be read refuses (fail closed). Local write
/// entries call it under the writer lock before they write.
///
/// # Errors
///
/// [`Error::Invalid`] naming `purge-target-reintroduced`;
/// [`Error::Corrupt`] for a missing credential.
pub fn erase_gate(r: &dyn BackendRead, written: &[Record], report: Option<&Report>) -> Result<()> {
    match state_credential(r)? {
        None => Ok(()),
        Some(cred) => erase::write_gate(&cred, written, report),
    }
}

/// The credential of the purge in progress, checked against the state:
/// `None` when no purge is in progress.
fn state_credential(r: &dyn BackendRead) -> Result<Option<ScanCredential>> {
    Ok(state_record(r)?.map(|p| p.cred))
}

/// The P1 record of the purge in progress, its credential checked against
/// the state: `None` when no purge is in progress.
fn state_record(r: &dyn BackendRead) -> Result<Option<P1Record>> {
    let (purge_id, plan) = match &r.local().rewrite {
        RewriteState::None => return Ok(None),
        RewriteState::Masked { purge_id, plan_hash } => (*purge_id, Some(*plan_hash)),
        RewriteState::Rewriting { purge_id, .. } => (*purge_id, None),
    };
    let record = load_record(r, &purge_id)?;
    if plan.is_some_and(|p| p != record.cred.plan_hash) {
        return Err(corrupt("the purge scan credential is not the plan's"));
    }
    Ok(Some(record))
}

/// E6: P1's admitted size has every part it counts, checked against lower
/// bounds computed here on their own: the history entries three times over
/// with the step's, the masked target, the rows P1 writes, the local
/// pointers, and the slack; and any part over the admission is refused.
#[cfg(all(test, feature = "admin"))]
mod p1_size_tests {
    use super::*;
    use crate::record::Field;
    use crate::session::{Deletion, SessionKind};
    use crate::storage::mem::MemBackend;

    fn rec(table: &str, id: &str, pairs: &[(&str, &str)]) -> Record {
        Record {
            table: table.to_owned(),
            id: id.to_owned(),
            fields: pairs.iter().enumerate().map(|(i, (name, value))| Field {
                nonce: [u8::try_from(i + 1).expect("few fields"); 16],
                name: (*name).to_owned(),
                value: Value::Str((*value).to_owned()),
            }).collect(),
        }
    }

    fn header(actor: &str, kind: SessionKind, deletes: Vec<Deletion>) -> Record {
        let s = Session {
            actor: actor.to_owned(),
            parent: None,
            kind,
            grant: None,
            instruction_ref: "test:e6".to_owned(),
            instruction_hash: Hash([1; 32]),
            tool: "test".to_owned(),
            proposal_hash: None,
            scope: None,
            touched: Vec::new(),
            deletes,
            started_ms: 1_000,
        };
        let mut n = 0u8;
        s.to_record(&mut || {
            n += 1;
            Ok([n; 16])
        }).expect("header")
    }

    fn land(b: &mut MemBackend, header: &Record, rows: &[Record]) {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        let mut tables: BTreeMap<String, Hash> = head_db(&*txn).expect("db").tables.into_iter().collect();
        let mut edits: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
        for r in std::iter::once(header).chain(rows) {
            let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("row")).expect("put");
            edits.entry(r.table.clone()).or_default().insert(r.id.as_bytes().to_vec(), Some(h));
        }
        for (t, e) in edits {
            let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
            let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
            crate::hashing::write_nodes(&mut *txn, &up.nodes).expect("nodes");
            tables.insert(t, up.root);
        }
        let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
        let head = txn.head();
        let c = Commit {
            parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
            db_root,
            level_roots: Vec::new(),
            time_ms: head.time_ms.max(1_000) + 1_000,
            session: systables::parse_hex(&header.id).expect("session id"),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let hd = commit::write_commit(&mut *txn, &c).expect("commit");
        history::step(&mut *txn, hd).expect("step");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }

    #[test]
    fn p1_size_has_every_part_it_counts() {
        let mut b = MemBackend::new(replay::engine_config([0x5e; 16], Hash::ZERO)).expect("mem");
        let z = rec("t", "z", &[("name", "zq-unlisted-e6"), ("tag", "gamma")]);
        land(&mut b, &header("init", SessionKind::Work, Vec::new()), &[rec("t", "a", &[("name", "ann")]), z.clone()]);
        land(&mut b, &header("lead", SessionKind::Work, Vec::new()), &[]);
        let s = b.snapshot().expect("snapshot");
        let r: &dyn BackendRead = &*s;
        let targets = vec![PurgeTarget { table: "t".to_owned(), id: "z".to_owned(), version: z.hash().expect("hash") }];
        let deletes = purge_deletes(r, &targets).expect("deletes")
            .into_iter().map(|(table, id)| Deletion { table, id, reason: "privacy".to_owned() }).collect();
        let req = PurgeRequest {
            targets, fields: vec!["name".to_owned()], reason: "privacy".to_owned(), option: PurgeOption::Delete,
            keep: BTreeSet::new(), header: header("purger", SessionKind::Maintenance, deletes),
        };
        let planned = plan_purge(r, &req, None).expect("plan");
        let claim = rec(CLAIMS_TABLE, "c", &[("kind", "purge")]);
        let report = systables::Report { hash: Hash([2; 32]), body: vec![7; 300] }.to_record(&mut || Ok([3; 16])).expect("report");
        let cred = ScanCredential::new(planned.plan_hash, [0; 32], &planned.full, &req.fields, req.keep.clone()).expect("credential");
        let size = p1_size(r, &req, &planned, &claim, &report, &[], &cred).expect("size");

        let slack = guard::gate::ADMISSION_SLACK;
        let (mut entries, mut entry_bytes) = (0u64, 0u64);
        for kv in history::TABLES {
            r.kv_scan(kv, KeyRange::all(), &mut |k, v| {
                entries += 1;
                entry_bytes += (k.len() + v.len()) as u64;
                ScanStep::Continue
            }).expect("scan");
        }
        assert!(entries > 0, "the history has entries");
        let written = [&req.header, &claim, &report];
        let step: u64 = 16 + written.iter().map(|w| w.fields.len() as u64 + 8).sum::<u64>();
        assert!(size.kv_entries >= 3 * (entries + step), "{size:?}: {entries} history entries, {step} of the step");
        assert!(size.kv_bytes >= 3 * entry_bytes + slack, "{size:?}");
        let masked = record::mask_bytes(&z.encode().expect("z")).expect("mask").len() as u64;
        let rows: u64 = written.iter().map(|w| w.encode().expect("row").len() as u64).sum();
        assert!(size.object_bytes >= slack + masked + rows + 3 * P1_POINTER_BYTES, "{size:?}");
        assert!(size.objects >= 1 + written.len() as u64 + 2 + 1 + 6, "{size:?}");

        assert!(!exceeds(&size, &size));
        for grow in [
            |s: &mut ChangeSize| s.objects += 1,
            |s: &mut ChangeSize| s.object_bytes += 1,
            |s: &mut ChangeSize| s.kv_entries += 1,
            |s: &mut ChangeSize| s.kv_bytes += 1,
        ] {
            let mut more = size;
            grow(&mut more);
            assert!(exceeds(&more, &size), "{more:?}");
        }
    }
}
