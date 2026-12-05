// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! First-parent replay of a Git history into the store (`load_git`),
//! its persistent candidate state, and the eight pending kinds in the
//! table below.
//!
//! # One Git commit, one engine commit
//!
//! [`load_git`] walks the target's first-parent chain from the replay
//! cursor (exclusive) and turns every Git commit, an empty `db/` diff
//! included, into one engine commit: time from
//! [`commit::replay_time`], the previous replayed commit as the only
//! parent, the Git id and all Git parents in their order in `git`. The
//! whole walk is one transaction published once with
//! [`Durability::Batch`]: head, `main`, the replay cursor, and the replay
//! state move together or not at all. A Git failure (missing object,
//! time-out, I/O) aborts the batch and changes nothing.
//!
//! # Replay state (`ObjKind::PENDING`, kind 7)
//!
//! [`LocalState::pending`](crate::storage::LocalState) names one object,
//! the J1 state ([`ReplayState`] is [`crate::j1_state::J1State`], format
//! `0x04`, rule version 2):
//!
//! ```text
//! 0x04 | id_len u8 (20 or 32) | cursor[id_len] | engine commit[32]
//!      | rule version LEB128 | config digest[32]
//!      | files root[32] | paths root[32] | open root[32] | closed root[32]
//!      | purged root[32] | gate root[32]
//! ```
//!
//! The six roots are prolly trees ([`crate::prolly`]):
//!
//! | Tree | Key | Value |
//! |---|---|---|
//! | `files` | path (or `0xff ‖ SHA256(path)` past 1000 bytes) | blob `0x01 ‖ status ‖ len blob ‖ blob ‖ opt(len last ‖ last usable blob)` |
//! | `paths` | `path ‖ 0x00 ‖ id` | the record version that path held the last time it was usable |
//! | `open` | pending id | blob: the open entry |
//! | `closed` | pending id | blob: the entry and the engine time that closed it |
//! | `purged` | record version | the same version (masked) |
//! | `gate` | [`crate::j1_state`] key spaces | the effective anchor chain and the J1 gate leaves |
//!
//! Blobs are kind-6 objects; the walker ([`StateWalker`], or [`WALKER`]
//! for everything) lists the six roots, so whole-file rewrites keep every
//! candidate version and entry, every gate leaf, and every version a
//! `Mask` decision masked (current, historical, or a losing candidate)
//! stays in the store masked: its full text loaded again later is stored
//! as the masked version that is already there. `replay_id`
//! ([`ReplayState::id`]) is the hash of this object: two replays are the
//! same when every step's `replay_id` is.
//!
//! A state before J1 (`0x01`, five roots), bare or behind a pointer or a
//! checkpoint, was replayed under other rules: [`state`], [`read_state`],
//! [`open_pending`], [`check_publish`], and [`load_git`] refuse it with
//! [`crate::j1_state::REBUILD_FROM_GIT`], never reading it as an empty or a
//! current state. The walker still lists its five roots, and
//! [`held_versions`] still reads its holds, so the old store keeps its
//! objects and its masks until it is rebuilt from Git.
//!
//! # Trust (`trust/anchor.vtx`)
//!
//! Every step whose changes touch `trust/anchor.vtx` ([`Source::anchor_candidate`])
//! is judged against the effective chain after its first parent, read from
//! the state the transaction published for that parent
//! ([`crate::j1_anchor::BoundTxn::before_step`] at the start of a batch,
//! [`crate::j1_anchor::BoundTxn::after_step`] after each step), from the
//! store's own genesis. A verified extension replaces the `gate` anchor
//! leaf; anything else keeps it and opens `TrustBroken` (21, one entry
//! found again by its object `anchor`, the id of
//! [`crate::j1_pending::pending_id`]); a valid extension closes it, a later
//! failure opens a new id. The file never enters `files`, `paths`, or a
//! data root. Each step publishes its state in the batch's transaction
//! (`set_state_keeping_roots` and the cursor) before and after its history
//! sync, so the grade of the step reads that step's anchor.
//!
//! The derived table [`INDEX_UPPER`] (`table ‖ 0 ‖ id ‖ 0 ‖ path` →
//! version) finds the candidates of one record; [`ReplayBuilder`] rebuilds
//! it from `paths`, so a lost `.vidx` costs nothing. Use [`engine_config`].
//!
//! # One commit's transition
//!
//! 1. Each changed path: deleted → drop its `files` and `paths` entries;
//!    bad → `paths` untouched (the last usable records stay), `files`
//!    records the bad blob, `Unparseable` opens; usable → its records
//!    replace the path's entries. Records are stored as they are in the
//!    file (a `masked` block is stored masked only when the full version
//!    is not stored; it never masks a stored full version).
//! 2. After every path: each affected `(table, id)` takes the candidate
//!    whose path sorts first; none is absent. Synthetic headers made by
//!    replay stay when no file holds them. `DuplicateId` opens at two
//!    candidates (same hash counts) and closes at one or none.
//! 3. Sessions: a header declares only in the commit where it first
//!    appears on the chain, in full, with an actor other than
//!    `unattributed` (a header put back after a deletion, or a masked one,
//!    declares nothing). It declares writes with `touched` and deletions
//!    with `deletes`. The commit's session is the smallest such id; other
//!    changes go to the attribution object. An `_adopts` or `_reverts`
//!    record whose `by`/`by_session` header is new in the same commit
//!    belongs to that session in history (it cannot be in `touched`: its
//!    id depends on the header's). Undeclared changes, or a commit with no
//!    header at all, go to the synthetic header. Two or
//!    more declarers: the smallest, and `AmbiguousAttribution`.
//! 4. Pending entries open and close (table below), adoptions and reverts
//!    are judged again, then the five trees are updated.
//!
//! | Code | Kind | Object | Opens | Closes |
//! |---|---|---|---|---|
//! | 1 | `UndeclaredDelete` | table, id | deletion owned by the synthetic header; any deletion, or replacement by another version, in an append-only table | the key exists again (append-only: with the original version; this ends the deletion for good), or a counting `delete` adoption (not for append-only tables) |
//! | 2 | `DuplicateId` | table, id | ≥ 2 candidates | ≤ 1 candidate |
//! | 3 | `Unattributed` | none (one per commit) | changes owned by the synthetic header | every target adopted with its own operation, or a counting revert of the synthetic session |
//! | 4 | `AmbiguousAttribution` | table, id, field (empty); one per change | ≥ 2 declarers | a counting adoption of the same operation from the provisional session to a declarer, or every declarer reverted |
//! | 5 | `Unparseable` | path | bad file (reason code kept) | the path becomes usable or is deleted |
//! | 6 | `TimeClamped` | none | [`commit::replay_time`] clamped | never; does not block |
//! | 7 | `NonceMismatch` | subclass ([`REUSED`]/[`REISSUED`]), table, id, field | a changed value kept its nonce, or a value that stayed took a nonce the history has not seen | the value and the nonce move together again; removing the field closes nothing |
//! | 8 | `PurgeHeld` | claim table, id | a recognised purge the decision holds, or masks while a named version is not stored | the decision masks every named version |
//! | 16 | `Invariant` | rule id, instance key | under [`StepRule::e8`]: a hard rule in force after the step (released, never only raw) is violated at an instance, judged in full when the step writes its table or the rule changed | at a later step: the rule is no longer in force, or judged again its instance holds |
//! | 17 | `GuardUnconfirmed` | session, `change_digest` | without E8's judgement: a change of a control row the step made stays out of force; under [`StepRule::e8`]: the event needs a confirmation it does not have (detail: every key it wrote) | at a later step, nothing of the event is kept: no candidate out of force (released, or the raw row moved off it) and no key still holds the version the event wrote |
//! | 18 | `GrantExceeded` | grant, session, dimension | under [`StepRule::e8`]: the cited grant's use after the step exceeds a signed limit | at a later step, no key still holds the version the event wrote (a new signature, a new grant, or one `_reverts` row is not enough; usage never falls) |
//! | 19 | `BadSignature` | kind code, object id | a first stamp is `bad-signature` or `grant-bad-signature` | at a later step, while the root holds a standing relief: a Carry filled its stamp, or a claim whose stamp counts is an owner `void` or a retract naming it (before or after the bad object) |
//! | 20 | `GuardRejected` | session, reason key | under [`StepRule::e8`]: a `reject` reason no confirmation lifts (not 16's or 18's) | at a later step, no key still holds the version the event wrote |
//! | 21 | `TrustBroken` | `anchor` | `trust/anchor.vtx` is not a verified extension of the effective chain (short, forked, damaged, deleted, not a file) | a verified extension, or no chain and no file |
//! | 22 | `MarkerDiverged` | table, id | after the step the raw `_reverts` version of the key is not the gate's effective leaf (an unreleased addition or deletion of a marker; formal grading reads the raw rows) | the two agree again; nothing else (no confirmation, judgement again, impact gone, adoption, or revert) |
//!
//! Kinds 16 to 21 take their object shape, id, and the rule that a relief
//! closes only at a step after the opening one from [`crate::j1_pending`]
//! ([`crate::j1_pending::Ledger::relieve`]); a recurrence opens a new id and
//! the old one stays closed (a 16 violated again, and a 17, 18, or 20 whose
//! written value a later step brings back, keep the event's time). Under [`StepRule::e8`] every step is judged by
//! `guard::gate::replay_step` on the step-before view: the A14
//! window leaves (`0x05`) drop what is at or before `t − 24h`, keep the
//! score of each earlier event as judged then, and take this step's score
//! (nominal header included) only after the judgement; the cited grant's
//! usage (`0x04`) only rises; A15 binds a Snapshot seal stamped at an
//! earlier step to the latest strictly earlier first-parent step with its
//! `db_root`. A1, A7, and a grant's `level` and `loss` read the level of
//! each record the step writes from the grade of the step-before head
//! (brought up to date inside a batch first; same values keep the level,
//! other values are D0 after the step); when that level cannot be known
//! they are unverified. A claim arriving with a `valid_ms`
//! more than an hour after the step is `claim-future` (20).
//!
//! An earlier 17 also closes on a confirmation that first appears at a
//! later step and counts for the event as it was (the record in its
//! detail), and an earlier 17 or 20 when its remaining impact, judged
//! again under the effective policy after a step that released a control
//! row or changed the event's keys, is `allow`.
//!
//! `pending_id = SHA256("cretula/v1/pending\0" ‖ kind ‖ first engine time
//! i64 BE ‖ len object ‖ object)`, object = `len n ‖ n × (len part ‖
//! part)`. No Git id is in it. An issue that stays keeps its id (only the
//! diagnostics change); one that comes back after closing gets a new id.
//! An entry opened again because its cover went away also keeps the time
//! of the original event ([`Pending::origin_ms`]); its id then ends with
//! that time (i64 BE), so two events reopened by one commit stay two.
//!
//! Adoptions and reverts (`_adopts`, `_reverts`) are judged on
//! every commit against the new root (`Judge` lists the checks). An
//! adoption counts for one event only when its structure, target, time
//! (after the original event's commit), destination, and the
//! [`AdoptPolicy`] ([`StructuralOnly`] by default; E8's confirmation
//! decision is `guard::gate::GuardAdopt`) all pass; only counting
//! adoptions supersede, and two counting ones left with different `to`
//! are none. A masked adoption, revert, or header decides nothing. An
//! entry an adoption or revert closed opens again, under a new id, as
//! soon as that cover goes away; evidence that still counts closes it
//! again. A deletion whose key comes back is over for good. Only the
//! presence of a revert is checked, not that values were restored
//! (the step rule checks that), so the pending set before J1 is not a release gate on
//! its own.
//!
//! # Purges
//!
//! A [`PurgeRecognizer`] (tests pass one)
//! names the versions a new record asks to purge. The [`MaskDecision`]
//! hook answers on every replayed commit while the purge is held;
//! [`HoldAll`], the default, always holds: nothing is masked, `PurgeHeld`
//! stays open, and [`held_versions`] lists the named versions so
//! [`dump_store`] and packs show them masked. Only a `Mask` answer (J1,
//! after the owner's signature is checked) masks stored full versions, and
//! then the history tables are rebuilt in the same transaction and the
//! cached adoptions and reverts are read again; a named version the store
//! does not hold keeps the entry open until it arrives and is masked.
//! Masked versions join `purged`. [`StepDecision`] answers through
//! [`purge_step`]: `Release` closes a hold for good, `Partial` masks
//! the targets that are records of their own table and id and keeps the
//! hold open on the rest. Replay never adds or removes a tree leaf for a
//! purge: leaves follow the Git files.
//!
//! A version an open `PurgeHeld` names (rule version 2) reads as unreadable
//! wherever replay judges content — declarations, adoptions, reverts, the
//! guard's exclusion, nonces — whether
//! its bytes are still stored or not, as `guard::Version::Held`. The holds
//! open when a step starts apply to its files, nonces, and attribution;
//! adoptions and reverts are judged with the holds the step leaves open.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::ce::{self, Value};
use crate::commit::{self, AttribEntry, Attribution, Commit, DbRoot, GitSource, MAIN, State};
use crate::digest::Hash;
use crate::dump::{self, ParsedFile};
use crate::error::{Error, Result};
use crate::evidence::{AnchorStatement, OpenHold, PurgeAction, RetractFact, SignedClaim, TargetEffect, TargetState, TrustView, purge_step};
use crate::gitsrc::{FileRead, Git, Oid, RawCommit};
use crate::guard;
use crate::hash::sha256::Sha256;
use crate::hashing::{self, StoreNodes, WalkerWith, write_made_nodes};
use crate::history::{self, HistoryBuilder};
use crate::j1_anchor::{self, BoundTxn, Candidate, StepAnchor};
use crate::j1_events;
use crate::j1_limits;
use crate::j1_pending;
use crate::j1_state::{self, AnchorLeaf, J1State, ObjectCode};
use crate::j1_step::{self, GateView, StepPolicy};
use crate::prolly;
use crate::record::{self, Masked, Record};
use crate::session::{Session, SessionKind, UNATTRIBUTED_ACTOR};
use crate::storage::probe::{self, Seg};
use crate::storage::{
    Backend, BackendConfig, BackendRead, BackendTxn, ChangeSize, DerivedBuilder, Durability, EmitKv, Head, KeyRange, Kv,
    LocalChange, ObjKind, PendingRule, ReadStore, Repr, RewritePlan, RewritePurpose, RewriteReport, RewriteState, ScanStep,
    SpaceBudget, SpaceLimits, StoreIdentity, UpperKind,
    UpperTable, WriteClass, prefix_end,
};
use crate::systables::{self, Adopt, AdoptKind, Revert, SystemRecord};
use crate::varint;
use crate::vtx;

/// Domain of pending ids.
pub const DOMAIN_PENDING: &[u8] = b"cretula/v1/pending\0";
/// Domain of the replay configuration digest.
pub const DOMAIN_REPLAY_CONFIG: &[u8] = b"cretula/v1/replay-config\0";
/// Domain of built-in policy ids.
pub const DOMAIN_REPLAY_POLICY: &[u8] = b"cretula/v1/replay-policy\0";
/// Version of the replay rules this build applies. 2: a
/// version an open `PurgeHeld` names reads as unreadable everywhere replay
/// judges content, as `guard::Version::Held` does.
pub const RULE_VERSION: u64 = j1_state::RULE_VERSION;
/// First byte of a replay state object (the J1 state).
pub const STATE_FORMAT: u8 = j1_state::STATE_FORMAT;
/// First byte of a state replayed before J1 (five roots): refused by every
/// read of the replay state ([`crate::j1_state::REBUILD_FROM_GIT`]).
pub const LEGACY_STATE_FORMAT: u8 = j1_state::LEGACY_STATE_FORMAT;
/// First byte of a state pointer ([`crate::rebuild`]):
/// `0x02 | version (1) | flags (bit 0: a state follows) | [replay state
/// hash[32]] | checkpoints root[32] | erased root[32] | imports root[32]`
/// ([`LocalRoots`]). `LocalState::pending` has exactly one form for each
/// content: nothing (no state, no local roots), the `0x04` state itself
/// (no local roots), or a pointer (some local root not empty, with or
/// without a state); [`pending_object`] picks it. [`read_state`] follows a
/// pointer. The local roots are not part of `replay_id`, which is the hash
/// of the `0x04` state alone.
pub const POINTER_FORMAT: u8 = 0x02;
/// Version byte of the state pointer.
pub const POINTER_VERSION: u8 = 1;
/// First byte of a checkpoint entry (the value of a checkpoints tree leaf):
/// `0x03 | replay state hash[32] | engine commit[32]`. Its walker children
/// are the state and the commit, so a checkpoint keeps its commit.
pub const CHECKPOINT_FORMAT: u8 = 0x03;
/// Id of the derived candidate index.
pub const INDEX_UPPER_ID: u16 = 0x0E5C;
/// The derived candidate index: `table ‖ 0 ‖ id ‖ 0 ‖ path` → version.
pub const INDEX_UPPER: UpperTable = UpperTable {
    id: INDEX_UPPER_ID,
    name: "replay-candidates",
    kind: UpperKind::Derived,
};
/// `NonceMismatch` subclass: a value changed and kept its nonce.
pub const REUSED: u8 = 1;
/// `NonceMismatch` subclass: a value stayed and got a new nonce.
pub const REISSUED: u8 = 2;

const SESSIONS: &str = commit::SESSIONS_TABLE;
const FILE_TAG: u8 = 0x01;
const OPEN_TAG: u8 = 0x02;
const CLOSED_TAG: u8 = 0x03;
const MAX_FILE_KEY: usize = 1000;
const INDEX: Kv = Kv::Upper(INDEX_UPPER_ID);

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_len(out, b.len());
    out.extend_from_slice(b);
}

fn put_parts(out: &mut Vec<u8>, parts: &[Vec<u8>]) {
    put_len(out, parts.len());
    for p in parts {
        put_bytes(out, p);
    }
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(corrupt("replay object is truncated"))?;
        let s = self.b.get(self.pos..end).ok_or(corrupt("replay object is truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or(corrupt("replay object is truncated"))
    }

    fn len(&mut self) -> Result<usize> {
        let rest = self.b.get(self.pos..).unwrap_or(&[]);
        let (v, used) = varint::decode_u64(rest).map_err(|_| corrupt("replay object varint"))?;
        self.pos += used;
        usize::try_from(v).map_err(|_| corrupt("replay object length"))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.len()?;
        self.take(n)
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut h = [0u8; 32];
        h.copy_from_slice(self.take(32)?);
        Ok(Hash(h))
    }

    fn i64(&mut self) -> Result<i64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(i64::from_be_bytes(b))
    }

    fn parts(&mut self) -> Result<Vec<Vec<u8>>> {
        let n = self.len()?;
        let mut out = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            out.push(self.bytes()?.to_vec());
        }
        Ok(out)
    }

    fn done(&self) -> bool {
        self.pos == self.b.len()
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = self.b.get(self.pos..).unwrap_or(&[]);
        self.pos = self.b.len();
        s
    }
}

// ---------------------------------------------------------------- pending entries

/// The pending kinds replay decides: the earlier kinds (codes 1 to 8) and J1's (16 to
/// 21), whose objects, ids, and closing rules are
/// [`crate::j1_pending`]'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PendingKind {
    /// A record vanished and no session declared it.
    UndeclaredDelete,
    /// One `(table, id)` in two or more files.
    DuplicateId,
    /// Changes went to the synthetic header.
    Unattributed,
    /// Two or more sessions declared one record.
    AmbiguousAttribution,
    /// A file that is not usable.
    Unparseable,
    /// The Git time was clamped. Warns, never blocks.
    TimeClamped,
    /// A nonce kept for a new value, or replaced for the same value.
    NonceMismatch,
    /// An unverified purge is held.
    PurgeHeld,
    /// 16: an invariant instance is violated (object rule id, instance key).
    Invariant,
    /// 17: a step changed a control row that did not take effect (object
    /// nominal session, `change_digest`).
    GuardUnconfirmed,
    /// 18: a grant was exceeded (object grant, session, dimension).
    GrantExceeded,
    /// 19: a stamped object's signature does not verify (object kind
    /// code, object id).
    BadSignature,
    /// 20: E8 rejected the step (object session, reason key).
    GuardRejected,
    /// `trust/anchor.vtx` is not a verified extension of the effective
    /// anchor chain (21; object `anchor`).
    TrustBroken,
    /// 22: a `_reverts` key whose raw version is not the gate's
    /// effective leaf (object table, id). Only the two agreeing closes it.
    MarkerDiverged,
}

impl PendingKind {
    /// Every kind, by code.
    pub const ALL: [PendingKind; 15] = [
        Self::UndeclaredDelete,
        Self::DuplicateId,
        Self::Unattributed,
        Self::AmbiguousAttribution,
        Self::Unparseable,
        Self::TimeClamped,
        Self::NonceMismatch,
        Self::PurgeHeld,
        Self::Invariant,
        Self::GuardUnconfirmed,
        Self::GrantExceeded,
        Self::BadSignature,
        Self::GuardRejected,
        Self::TrustBroken,
        Self::MarkerDiverged,
    ];

    /// Code byte (1 to 8, 16 to 22).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::UndeclaredDelete => 1,
            Self::DuplicateId => 2,
            Self::Unattributed => 3,
            Self::AmbiguousAttribution => 4,
            Self::Unparseable => 5,
            Self::TimeClamped => 6,
            Self::NonceMismatch => 7,
            Self::PurgeHeld => 8,
            Self::Invariant => j1_pending::INVARIANT,
            Self::GuardUnconfirmed => j1_pending::GUARD_UNCONFIRMED,
            Self::GrantExceeded => j1_pending::GRANT_EXCEEDED,
            Self::BadSignature => j1_pending::BAD_SIGNATURE,
            Self::GuardRejected => j1_pending::GUARD_REJECTED,
            Self::TrustBroken => j1_pending::TRUST_BROKEN,
            Self::MarkerDiverged => j1_pending::MARKER_DIVERGED,
        }
    }

    /// The [`crate::j1_pending`] kind of 16 to 22.
    #[must_use]
    pub fn j1(self) -> Option<j1_pending::Kind> {
        j1_pending::Kind::from_code(self.code())
    }

    /// The kind of a code byte.
    #[must_use]
    pub fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == c)
    }

    /// Stable name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::UndeclaredDelete => "UndeclaredDelete",
            Self::DuplicateId => "DuplicateId",
            Self::Unattributed => "Unattributed",
            Self::AmbiguousAttribution => "AmbiguousAttribution",
            Self::Unparseable => "Unparseable",
            Self::TimeClamped => "TimeClamped",
            Self::NonceMismatch => "NonceMismatch",
            Self::PurgeHeld => "PurgeHeld",
            Self::Invariant => "Invariant",
            Self::GuardUnconfirmed => "GuardUnconfirmed",
            Self::GrantExceeded => "GrantExceeded",
            Self::BadSignature => "BadSignature",
            Self::GuardRejected => "GuardRejected",
            Self::TrustBroken => "TrustBroken",
            Self::MarkerDiverged => "MarkerDiverged",
        }
    }

    /// Whether an open entry of this kind blocks packs, seals, and
    /// publishing. Every kind but `TimeClamped`.
    #[must_use]
    pub fn blocks(self) -> bool {
        self != Self::TimeClamped
    }

    /// Kinds whose open entry is found again by its object (the others
    /// open one entry per commit, or per event for 17, 18, and 20).
    fn persistent(self) -> bool {
        match self.j1() {
            Some(k) => k.persistent(),
            None => !matches!(self, Self::Unattributed | Self::TimeClamped | Self::AmbiguousAttribution),
        }
    }
}

/// One pending entry.
///
/// `object` names what it is about (see the module table); `detail` holds
/// diagnostics that may change while the entry stays open:
///
/// | Kind | Detail |
/// |---|---|
/// | `UndeclaredDelete` | the session the deletion went to, the version before the first loss (kept while the entry stays open) |
/// | `DuplicateId` | every candidate path, ascending |
/// | `Unattributed` | the synthetic session, then one item per target: `0` write / `1` delete ‖ len table ‖ table ‖ id |
/// | `AmbiguousAttribution` | the provisional session, the operation (`0` write / `1` delete), then every declarer |
/// | `Unparseable` | Git blob id, reason code |
/// | `TimeClamped` | Git committer time, seconds, i64 BE |
/// | `NonceMismatch` | the nonce of the version that opened it |
/// | `PurgeHeld` | the named versions not masked yet |
/// | `GuardUnconfirmed` | each control candidate of the event kept out of force, or under E8 the event's record (`0x00 ‖ 0x01 ‖ CE(record)`: report hash, level, reason instances, impacts, header, versions before and levels of its keys) and then every key the event wrote: `len table ‖ table ‖ len id ‖ id ‖ version` (version empty for a deletion) |
/// | `GrantExceeded` | every key the event wrote, as `GuardUnconfirmed` |
/// | `GuardRejected` | the event's record and every key the event wrote, as `GuardUnconfirmed` |
///
/// An entry written before the record existed has no `0x00` part (no key
/// part starts with `0x00`) and reads as before: no later confirmation or
/// judgement again can close it, only its remaining impact.
/// | `BadSignature` | the stamp's reason code |
/// | `TrustBroken` | the reason code of the last failing step ([`crate::j1_anchor::Broken::code`]) |
/// | `MarkerDiverged` | how to resolve it: `raw-extra` (delete the row; to revert, open a new revert session) or `raw-missing` (put the row back as it was; to unrevert, use the formal entry) |
///
/// A closed entry also keeps the engine time that closed it and whether
/// it may open again: one an adoption or a revert closed opens again, under
/// a new id, when that cover goes away; a 17, 18, or 20 closed because its
/// impact went, when a later step brings back a value the event wrote; a
/// 16 closed because its instance held, when the instance is violated
/// again (the new id keeps the time of the event).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// Kind.
    pub kind: PendingKind,
    /// Engine time of the commit that opened this entry.
    pub first_ms: i64,
    /// Engine time of the commit where the event happened: `first_ms`,
    /// except for an entry opened again after its cover went away, which
    /// keeps the time of the original event. Adoptions and reverts are
    /// judged against this time.
    pub origin_ms: i64,
    /// What it is about.
    pub object: Vec<Vec<u8>>,
    /// Diagnostics.
    pub detail: Vec<Vec<u8>>,
}

impl Pending {
    /// `pending_id`: `SHA256(domain ‖ kind ‖ first_ms ‖ len object ‖
    /// object)`, followed by `origin_ms` (i64 BE) when the entry was opened
    /// again, so events reopened in one commit keep apart.
    #[must_use]
    pub fn id(&self) -> Hash {
        let mut obj = Vec::new();
        put_parts(&mut obj, &self.object);
        let mut len = Vec::new();
        put_len(&mut len, obj.len());
        let first = self.first_ms.to_be_bytes();
        if self.origin_ms == self.first_ms {
            sha(&[DOMAIN_PENDING, &[self.kind.code()], &first, &len, &obj])
        } else {
            sha(&[DOMAIN_PENDING, &[self.kind.code()], &first, &len, &obj, &self.origin_ms.to_be_bytes()])
        }
    }

    /// The object part `i` as text (lossy), for reports and tests.
    #[must_use]
    pub fn part(&self, i: usize) -> String {
        self.object.get(i).map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default()
    }

    fn encode(&self, closed: Option<(i64, bool)>) -> Vec<u8> {
        let mut out = vec![if closed.is_some() { CLOSED_TAG } else { OPEN_TAG }, self.kind.code()];
        out.extend_from_slice(&self.first_ms.to_be_bytes());
        out.extend_from_slice(&self.origin_ms.to_be_bytes());
        put_parts(&mut out, &self.object);
        put_parts(&mut out, &self.detail);
        if let Some((t, revivable)) = closed {
            out.extend_from_slice(&t.to_be_bytes());
            out.push(u8::from(revivable));
        }
        out
    }

    fn decode(b: &[u8]) -> Result<(Pending, Option<(i64, bool)>)> {
        let mut r = Rd::new(b);
        let tag = r.byte()?;
        let kind = PendingKind::from_code(r.byte()?).ok_or(corrupt("unknown pending kind"))?;
        let first_ms = r.i64()?;
        let origin_ms = r.i64()?;
        if origin_ms > first_ms {
            return Err(corrupt("pending entry happened after it opened"));
        }
        let object = r.parts()?;
        if let Some(k) = kind.j1() {
            j1_pending::Object::parse(k, &object).map_err(|_| corrupt("pending object is not its kind's shape"))?;
        }
        let detail = r.parts()?;
        let closed = match tag {
            OPEN_TAG => None,
            CLOSED_TAG => {
                let t = r.i64()?;
                let revivable = match r.byte()? {
                    0 => false,
                    1 => true,
                    _ => return Err(corrupt("closed entry flag")),
                };
                Some((t, revivable))
            }
            _ => return Err(corrupt("unknown pending entry tag")),
        };
        if !r.done() {
            return Err(corrupt("pending entry has trailing bytes"));
        }
        Ok((
            Pending {
                kind,
                first_ms,
                origin_ms,
                object,
                detail,
            },
            closed,
        ))
    }
}

fn hash_of(b: &[u8]) -> Result<Hash> {
    let a: [u8; 32] = b.try_into().map_err(|_| corrupt("pending detail is not a hash"))?;
    Ok(Hash(a))
}

fn text(b: &[u8]) -> Result<&str> {
    std::str::from_utf8(b).map_err(|_| corrupt("pending text is not utf-8"))
}

// ---------------------------------------------------------------- files entries and the state object

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileEntry {
    usable: bool,
    blob: Vec<u8>,
    last_usable: Option<Vec<u8>>,
}

impl FileEntry {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![FILE_TAG, u8::from(!self.usable)];
        put_bytes(&mut out, &self.blob);
        match &self.last_usable {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                put_bytes(&mut out, l);
            }
        }
        out
    }

    fn decode(b: &[u8]) -> Result<FileEntry> {
        let mut r = Rd::new(b);
        if r.byte()? != FILE_TAG {
            return Err(corrupt("files entry tag"));
        }
        let usable = match r.byte()? {
            0 => true,
            1 => false,
            _ => return Err(corrupt("files entry status")),
        };
        let blob = r.bytes()?.to_vec();
        let last_usable = match r.byte()? {
            0 => None,
            1 => Some(r.bytes()?.to_vec()),
            _ => return Err(corrupt("files entry flag")),
        };
        if !r.done() {
            return Err(corrupt("files entry has trailing bytes"));
        }
        Ok(FileEntry {
            usable,
            blob,
            last_usable,
        })
    }
}

/// The keys of the files tree at `files` whose entry holds a bad file (the
/// path, or `0xff` and a hash for a path over 1000 bytes), in key order.
pub(crate) fn bad_file_keys(r: &dyn BackendRead, files: &Hash) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    scan_tree(r, files, None, &mut |k, v| {
        if !FileEntry::decode(&blob(r, v)?)?.usable {
            out.push(k.to_vec());
        }
        Ok(true)
    })?;
    Ok(out)
}

/// A decoded replay state object (module docs): the J1 state, with its
/// codec, `replay_id` ([`J1State::id`]), and six roots.
pub type ReplayState = J1State;

/// Digest of what configures a replay: `SHA256("cretula/v1/replay-config\0"
/// ‖ rule version u64 BE ‖ policy id)`, the policy id naming what the
/// purge recognizer, the masking decision, and the adoption policy mean
/// ([`Options::policy`]). Partition and limit settings join it when they
/// exist; local time, archive options, and the space budget stay out.
#[must_use]
pub fn config_digest(policy: &Hash) -> Hash {
    sha(&[DOMAIN_REPLAY_CONFIG, &RULE_VERSION.to_be_bytes(), &policy.0])
}

/// [`config_digest`] of a replay that runs a step rule ([`Options::step`]):
/// the rule's id follows the policy id, so a store replayed without a step
/// rule, or under another one, refuses to continue under this one
/// ([`crate::j1_state::REBUILD_FROM_GIT`]). Without a step rule it is
/// [`config_digest`] itself.
#[must_use]
pub fn step_config_digest(policy: &Hash, step: Option<&StepRule<'_>>) -> Hash {
    match step {
        None => config_digest(policy),
        Some(s) => sha(&[DOMAIN_REPLAY_CONFIG, &RULE_VERSION.to_be_bytes(), &policy.0, b"step\0", s.id()]),
    }
}

/// Walker for replay objects ([`crate::j1_state::J1Walker`]): a J1 state's
/// six roots, a pointer's state and local roots, a checkpoint's state and
/// commit, and the five roots of a state before J1.
pub type StateWalker = j1_state::J1Walker;

/// The engine's walker with replay objects ([`crate::j1_state::WALKER`]):
/// use it for [`crate::storage::reachable`] and rewrites of a replayed
/// store.
pub const WALKER: WalkerWith<'static> = j1_state::WALKER;

fn file_key(path: &[u8]) -> Vec<u8> {
    if path.len() <= MAX_FILE_KEY && !path.is_empty() {
        return path.to_vec();
    }
    let mut k = vec![0xff];
    k.extend_from_slice(&sha(&[path]).0);
    k
}

fn paths_key(path: &str, id: &str) -> Vec<u8> {
    let mut k = path.as_bytes().to_vec();
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k
}

fn index_prefix(table: &str, id: &str) -> Vec<u8> {
    let mut k = table.as_bytes().to_vec();
    k.push(0);
    k.extend_from_slice(id.as_bytes());
    k.push(0);
    k
}

fn index_key(table: &str, id: &str, path: &str) -> Vec<u8> {
    let mut k = index_prefix(table, id);
    k.extend_from_slice(path.as_bytes());
    k
}

/// Rebuilds the history tables ([`HistoryBuilder`]) and the candidate
/// index from the replay state.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReplayBuilder;

impl DerivedBuilder for ReplayBuilder {
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()> {
        HistoryBuilder.rebuild(src, out)?;
        let Some(st) = any_trees(src)? else { return Ok(()) };
        let mut failed = None;
        prolly::scan(&StoreNodes(src), &st.paths, None, &mut |k, v| {
            let got = split_paths_key(k).and_then(|(path, id)| {
                let table = dump::parse_path(path).ok_or(corrupt("candidate path is not managed"))?.table;
                out(INDEX, &index_key(&table, id, path), &v.0)
            });
            match got {
                Ok(()) => ControlFlow::Continue(()),
                Err(e) => {
                    failed = Some(e);
                    ControlFlow::Break(())
                }
            }
        })?;
        failed.map_or(Ok(()), Err)
    }
}

raw_pub! {
/// Rewrites the candidate index of a transaction from the `paths` tree of
/// its replay state (after the replay state was put back to a
/// checkpoint). The history tables are not touched. Public with `raw`
/// only.
pub fn rebuild_candidate_index(txn: &mut dyn BackendTxn) -> Result<()> {
    let mut keys = Vec::new();
    txn.kv_scan(INDEX, KeyRange::all(), &mut |k, _| {
        keys.push(k.to_vec());
        ScanStep::Continue
    })?;
    for k in keys {
        txn.kv_del(INDEX, &k)?;
    }
    let Some(st) = state(&*txn)? else { return Ok(()) };
    let mut out = Vec::new();
    scan_tree(&*txn, &st.paths, None, &mut |k, v| {
        let (path, id) = split_paths_key(k)?;
        let table = dump::parse_path(path).ok_or(corrupt("candidate path is not managed"))?.table;
        out.push((index_key(&table, id, path), *v));
        Ok(true)
    })?;
    for (k, v) in out {
        txn.kv_put(INDEX, &k, &v.0)?;
    }
    Ok(())
}
}

fn split_paths_key(k: &[u8]) -> Result<(&str, &str)> {
    let cut = k.iter().position(|b| *b == 0).ok_or(corrupt("candidate key has no id"))?;
    let (p, id) = (k.get(..cut).unwrap_or_default(), k.get(cut + 1..).unwrap_or_default());
    Ok((text(p)?, text(id)?))
}

/// The storage rule of the local roots: a pending set that is a
/// pointer ([`POINTER_FORMAT`]) may only be replaced by a pointer that
/// keeps every local root that is not empty not empty. A bare state, a
/// checkpoint entry, or no pending set in its place is refused, so a direct
/// [`LocalChange::SetPending`] cannot drop the erasures, the checkpoints,
/// or the import views. Whether the trees keep their entries is the
/// engine's check (`rebuild::set_roots`); the trees may grow.
///
/// A local gate state ([`LocalGateState`]) is created, moved, or dropped
/// only through the engine's own line switch ([`LineSwitch`]), and only as
/// that switch names it: created on the replay state in force, moved to a
/// new head on the same replay state and `main`, or dropped by a replay
/// that set the draft line aside and publishes a new state. The switch is
/// consumed by the first check that reads it.
#[derive(Clone, Copy, Debug, Default)]
pub struct RootsRule;

/// What the engine's line switch allows the next pending change to do with
/// the local gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Switch {
    /// Nothing: the local gate stays as it is.
    Off,
    /// Set exactly this association.
    Local(LocalGateState),
    /// Drop it: a replay publishes a new state after setting the draft aside.
    Drop,
}

thread_local! {
    static SWITCH: std::cell::Cell<Switch> = const { std::cell::Cell::new(Switch::Off) };
}

/// Id of a replay state stored directly as the pending set.
fn sha_state(b: &[u8]) -> Hash {
    crate::hashing::object_hash(ObjKind::PENDING.0, b)
}

/// The engine's controlled line switch, open while it sets the pending set.
/// Dropping it, also on an error or a panic, puts back what was there.
struct LineSwitch {
    prev: Switch,
}

impl LineSwitch {
    fn open(s: Switch) -> Self {
        LineSwitch { prev: SWITCH.with(|c| c.replace(s)) }
    }
}

impl Drop for LineSwitch {
    fn drop(&mut self) {
        SWITCH.with(|c| c.set(self.prev));
    }
}

#[cfg(test)]
mod line_switch {
    use super::*;

    #[test]
    fn the_switch_is_consumed_put_back_and_left_closed_by_a_panic() {
        let old: &[u8] = &[STATE_FORMAT, 1, 2, 3];
        let l = LocalGateState { replay_state: sha_state(old), main: Hash([1; 32]), head: Hash([2; 32]), gate: Hash([3; 32]) };
        let new = encode_local_pointer(&l, &LocalRoots::empty()).expect("pointer");
        let rule = RootsRule;
        assert!(rule.check(Some(old), Some(&new)).is_err(), "no creation without the switch");
        {
            let _s = LineSwitch::open(Switch::Local(l));
            rule.check(Some(old), Some(&new)).expect("created by the switch");
            assert!(rule.check(Some(old), Some(&new)).is_err(), "consumed by the first check");
        }
        let other = LocalGateState { replay_state: Hash([9; 32]), ..l };
        {
            let _s = LineSwitch::open(Switch::Local(other));
            assert!(rule.check(Some(old), Some(&new)).is_err(), "only the association the switch names");
        }
        let caught = std::panic::catch_unwind(|| {
            let _s = LineSwitch::open(Switch::Local(l));
            panic!("inside the switch");
        });
        assert!(caught.is_err());
        assert_eq!(SWITCH.with(std::cell::Cell::get), Switch::Off, "a panic leaves nothing open");
        assert!(rule.check(Some(old), Some(&new)).is_err());
        {
            let _outer = LineSwitch::open(Switch::Drop);
            drop(LineSwitch::open(Switch::Local(l)));
            assert_eq!(SWITCH.with(std::cell::Cell::get), Switch::Drop, "an inner switch puts the outer one back");
        }
        assert_eq!(SWITCH.with(std::cell::Cell::get), Switch::Off);
    }
}

/// The association the open switch names, without consuming it.
fn switch_local() -> Option<LocalGateState> {
    match SWITCH.with(std::cell::Cell::get) {
        Switch::Local(l) => Some(l),
        _ => None,
    }
}

impl PendingRule for RootsRule {
    fn check(&self, old: Option<&[u8]>, new: Option<&[u8]>) -> Result<()> {
        let decode = |b: Option<&[u8]>| -> Result<(Option<Hash>, LocalRoots, Option<LocalGateState>)> {
            match b {
                Some(b) if b.first() == Some(&POINTER_FORMAT) => decode_pending_pointer(b),
                Some(b) if matches!(b.first(), Some(&STATE_FORMAT | &LEGACY_STATE_FORMAT)) => {
                    Ok((Some(sha_state(b)), LocalRoots::empty(), None))
                }
                _ => Ok((None, LocalRoots::empty(), None)),
            }
        };
        let (was_state, was, was_local) = decode(old)?;
        let (now_state, now, now_local) = decode(new)?;
        let switch = SWITCH.with(|c| c.replace(Switch::Off));
        if was_local != now_local {
            let allowed = match (was_local, now_local) {
                (_, Some(n)) if switch != Switch::Local(n) || n.head == n.main => false,
                (None, Some(n)) => was_state == Some(n.replay_state),
                (Some(w), Some(n)) => n.replay_state == w.replay_state && n.main == w.main && n.head != w.head,
                (Some(w), None) => switch == Switch::Drop && now_state.is_some_and(|s| s != w.replay_state),
                (None, None) => true,
            };
            if !allowed {
                return Err(Error::invalid("a local gate state requires a controlled head switch"));
            }
        }
        let empty = prolly::empty_root();
        let pairs = [(was.checkpoints, now.checkpoints), (was.erased, now.erased), (was.imports, now.imports)];
        if pairs.iter().any(|(a, b)| *a != empty && *b == empty) {
            return Err(Error::invalid("the pending set would drop a local root (erased, checkpoints, or imports)"));
        }
        Ok(())
    }
}

raw_pub! {
/// [`history::engine_config`] with the candidate index registered,
/// [`ReplayBuilder`] as the derived-table builder, and [`RootsRule`] as the
/// pending rule. No open hook: opening a store under it never writes. A
/// command that writes opts in to the limits retry with
/// [`writer_config`]; a read goes through `open_snapshot`. Public with
/// `raw` only: the narrow entries ([`crate::storage::open_os`] and the
/// `admin` writers) use it themselves.
#[must_use]
pub fn engine_config(store_uuid: [u8; 16], genesis_anchor: Hash) -> BackendConfig {
    let mut cfg = history::engine_config(store_uuid, genesis_anchor);
    cfg.upper.push(INDEX_UPPER);
    cfg.upper.push(crate::grade::GRADE_UPPER);
    cfg.derived = Some(Arc::new(crate::grade::GradeBuilder::new(Arc::new(ReplayBuilder), genesis_anchor)));
    cfg.pending = Some(Arc::new(RootsRule));
    cfg
}
}

raw_pub! {
/// [`engine_config`] for a command that writes the store: a writable open
/// runs [`LimitsRetry`] under the writer lock. Public with `raw`
/// only.
#[must_use]
pub fn writer_config(store_uuid: [u8; 16], genesis_anchor: Hash) -> BackendConfig {
    let mut cfg = engine_config(store_uuid, genesis_anchor);
    cfg.on_open = Some(Arc::new(LimitsRetry));
    cfg
}
}

raw_pub! {
/// On a writable open of a [`writer_config`] store
/// ([`crate::storage::BackendConfig::on_open`]): [`retry_limits`] under the
/// writer lock. A store held by another writer, full, or without a replay
/// state is left as it is; the next replay retries. Public with `raw` only.
#[derive(Clone, Copy, Debug, Default)]
pub struct LimitsRetry;
}

impl crate::storage::OpenHook for LimitsRetry {
    fn opened(&self, b: &mut dyn Backend) {
        let _ = retry_limits(b);
    }
}

// ---------------------------------------------------------------- the Git side

/// A commit of the first-parent chain, as its raw object says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCommit {
    /// Git object id.
    pub oid: Vec<u8>,
    /// Its tree.
    pub tree: Vec<u8>,
    /// Parents in their original order.
    pub parents: Vec<Vec<u8>>,
    /// Committer time in seconds; 0 when it does not parse.
    pub committer_secs: i64,
}

/// What one changed `db/` path holds after a commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathRead {
    /// Deleted.
    Absent,
    /// Present but not usable.
    Bad {
        /// Git blob id.
        blob: Vec<u8>,
        /// Reason code ([`dump::BadReason::code`]).
        reason: String,
    },
    /// A usable dump file.
    Usable {
        /// Git blob id.
        blob: Vec<u8>,
        /// Its parsed contents.
        file: ParsedFile,
    },
}

/// One changed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathChange {
    /// Path bytes, relative to the repository root.
    pub path: Vec<u8>,
    /// What it holds now.
    pub read: PathRead,
}

/// Where replay reads Git from. [`Git`] is the real one; tests may supply
/// their own.
pub trait Source {
    /// Git object id length of the repository.
    fn id_len(&self) -> usize;
    /// Resolves a revision to a full commit id, once.
    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>>;
    /// The commits after `stop` up to `target` along first parents, oldest
    /// first; `None` when the walk reaches a root without meeting `stop`.
    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>>;
    /// Changed `db/` paths of `c` against its first parent, sorted by path,
    /// each read. `trust/` is left out.
    fn commit_changes(&mut self, c: &GitCommit) -> Result<Vec<PathChange>>;
    /// What `trust/anchor.vtx` holds after `c`, read from `c`'s own tree,
    /// when a change of `c` is at that path or under it; `None` when none
    /// is (the file is what it was). Called after
    /// [`Source::commit_changes`] of the same commit. A source failure is an
    /// error and stops the batch. There is no default: a source that wraps
    /// another forwards it, and one without a trust input says so (`None`).
    fn anchor_candidate(&mut self, c: &GitCommit) -> Result<Option<Candidate>>;
}

fn oid(b: &[u8]) -> Result<Oid> {
    Oid::from_bytes(b).ok_or_else(|| Error::invalid("git id must be 20 or 32 bytes"))
}

impl Source for Git {
    fn id_len(&self) -> usize {
        self.format().id_len()
    }

    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>> {
        Ok(self.resolve(rev)?.as_bytes().to_vec())
    }

    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
        let stop = stop.map(oid).transpose()?;
        let chain = self.first_parent_chain(&oid(target)?, stop.as_ref())?;
        // One `git diff-tree` process for the whole chain.
        if let Some(v) = &chain {
            self.prefetch_changes(v)?;
        }
        Ok(chain.map(|v| {
            v.into_iter()
                .map(|c| GitCommit {
                    oid: c.oid.as_bytes().to_vec(),
                    tree: c.tree.as_bytes().to_vec(),
                    parents: c.parents.iter().map(|p| p.as_bytes().to_vec()).collect(),
                    committer_secs: c.committer_secs,
                })
                .collect()
        }))
    }

    fn commit_changes(&mut self, c: &GitCommit) -> Result<Vec<PathChange>> {
        let raw = raw_commit(c)?;
        let mut out = Vec::new();
        for (ch, read) in self.changes_read(&raw)? {
            let blob = ch.new_oid.as_bytes().to_vec();
            let read = match read {
                FileRead::Absent => PathRead::Absent,
                FileRead::Bad { reason } => PathRead::Bad {
                    blob,
                    reason: reason.code().to_owned(),
                },
                FileRead::Usable(file) => PathRead::Usable { blob, file },
            };
            out.push(PathChange { path: ch.path, read });
        }
        Ok(out)
    }

    fn anchor_candidate(&mut self, c: &GitCommit) -> Result<Option<Candidate>> {
        let raw = raw_commit(c)?;
        let all = self.step_changes(&raw)?;
        Ok(j1_anchor::candidate_of_changes(self, &raw.oid, &all)?)
    }
}

fn raw_commit(c: &GitCommit) -> Result<RawCommit> {
    Ok(RawCommit {
        oid: oid(&c.oid)?,
        tree: oid(&c.tree)?,
        parents: c.parents.iter().map(|p| oid(p)).collect::<Result<_>>()?,
        committer_secs: c.committer_secs,
    })
}

// ---------------------------------------------------------------- options and reports

/// Names the record versions a new record asks to purge, or `None` when it
/// is not a purge. The caller supplies this.
pub type PurgeRecognizer<'a> = dyn Fn(&Record) -> Option<Vec<Hash>> + 'a;

/// What to do with a recognised purge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MaskVerdict {
    /// Mask the named versions (J1, after the owner's signature is checked).
    Mask,
    /// Keep the store as it is and keep `PurgeHeld` open.
    Hold {
        /// Why.
        reason: String,
    },
    /// An owner retraction ends the hold: it closes without
    /// masking anything and a closed hold never opens again.
    Release {
        /// The retraction.
        by: Hash,
    },
    /// Mask `mask` only; the hold stays open on `waiting` (named versions
    /// not stored yet, or naming another record) with `reason`, and closes
    /// when `waiting` is empty.
    Partial {
        /// Versions to mask now.
        mask: Vec<Hash>,
        /// Versions the hold keeps waiting for.
        waiting: Vec<Hash>,
        /// Why it waits.
        reason: String,
    },
}

/// The masking decision hook. Asked again on every
/// replayed commit while the purge is held.
pub trait MaskDecision {
    /// The verdict for the purge `claim` naming `targets`.
    fn decide(&self, claim: &Record, targets: &[Hash]) -> MaskVerdict;

    /// [`MaskDecision::decide`] with the replay transaction in view (what a
    /// target hash names now). Replay calls this one.
    fn decide_in(&self, r: &dyn BackendRead, claim: &Record, targets: &[Hash]) -> MaskVerdict {
        let _ = r;
        self.decide(claim, targets)
    }
}

/// The versions a `_claims` record asks to purge: a [`SignedClaim`] of kind
/// `purge` whose targets decode (the shape is not checked here; an
/// unauthorized purge is held).
#[must_use]
pub fn recognize_purge(rec: &Record) -> Option<Vec<Hash>> {
    if rec.table != systables::CLAIMS_TABLE {
        return None;
    }
    let c = SignedClaim::from_record(rec).ok()?;
    c.claim.purge_targets().map(|t| t.into_iter().map(|(_, _, h)| h).collect())
}

/// What [`purge_step`] needs beyond a claim record. J1 keeps these with the
/// replay state (open holds carry `claim_id`, targets, and the signing
/// key); until then the caller supplies them.
pub trait PurgeFacts {
    /// The hold the purge `claim` opens, stamped once at its first
    /// appearance; `None` when it is not a purge.
    fn hold(&self, claim: &Record) -> Option<OpenHold>;
    /// Every retraction in full in the store that points at `purge`.
    fn retracts(&self, r: &dyn BackendRead, purge: &Hash) -> Vec<RetractFact>;
    /// Sessions `_reverts` names at the end of the step.
    fn reverted(&self, r: &dyn BackendRead) -> BTreeSet<Hash>;
    /// `Some` when a `_reverts` mark in force cannot be read: the sessions
    /// the readable marks revert. A `purge` that a retraction may still
    /// release then is kept open, not masked
    /// ([`crate::evidence::retract_in_doubt`]). `None` by default.
    fn reverts_unknown(&self, r: &dyn BackendRead) -> Option<BTreeSet<Hash>> {
        let _ = r;
        None
    }
    /// This step's gate view.
    fn view(&self) -> &TrustView;
}

/// What a record hash names in `r` now, for [`purge_step`].
///
/// # Errors
///
/// As [`BackendRead::object`] and [`Record::decode`].
pub fn target_state(r: &dyn BackendRead, h: &Hash) -> Result<TargetState> {
    Ok(match r.object(h)? {
        None => TargetState::Absent,
        Some(o) if o.kind != ObjKind::RECORD => TargetState::Other,
        Some(o) if o.repr == Repr::Masked => TargetState::Masked,
        Some(o) => {
            let rec = Record::decode(&o.bytes)?;
            TargetState::Record {
                table: rec.table,
                id: rec.id,
            }
        }
    })
}

/// The real decision: every question goes through
/// [`purge_step`] — `Release` (closes, never reopens), `Hold` (unauthorized
/// or signer revoked), or `Mask` of the targets that are records of their
/// own table and id; a target not stored yet or naming another record keeps
/// the hold open. Open holds and closed ids live in this value for one
/// replay (J1 moves them into the replay state).
pub struct StepDecision<'a> {
    facts: &'a dyn PurgeFacts,
    open: std::cell::RefCell<BTreeMap<Hash, OpenHold>>,
    closed: std::cell::RefCell<BTreeMap<Hash, Hash>>,
}

impl<'a> StepDecision<'a> {
    /// No hold open, none closed.
    #[must_use]
    pub fn new(facts: &'a dyn PurgeFacts) -> Self {
        Self {
            facts,
            open: std::cell::RefCell::new(BTreeMap::new()),
            closed: std::cell::RefCell::new(BTreeMap::new()),
        }
    }

    /// `claim_id`s of the holds closed so far, with the retraction that
    /// released each (`Hash::ZERO` when every target was masked).
    #[must_use]
    pub fn closed(&self) -> BTreeMap<Hash, Hash> {
        self.closed.borrow().clone()
    }
}

impl MaskDecision for StepDecision<'_> {
    fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
        MaskVerdict::Hold {
            reason: "the purge step needs the store".to_owned(),
        }
    }

    fn decide_in(&self, r: &dyn BackendRead, claim: &Record, _: &[Hash]) -> MaskVerdict {
        let Some(hold) = self.facts.hold(claim) else {
            return MaskVerdict::Hold {
                reason: "not a purge".to_owned(),
            };
        };
        if let Some(by) = self.closed.borrow().get(&hold.purge) {
            return MaskVerdict::Release { by: *by };
        }
        let before: Vec<OpenHold> = self.open.borrow().get(&hold.purge).cloned().into_iter().collect();
        let arrived: Vec<OpenHold> = if before.is_empty() { vec![hold.clone()] } else { Vec::new() };
        let closed_ids: BTreeSet<Hash> = self.closed.borrow().keys().copied().collect();
        let failed = std::cell::Cell::new(false);
        let retracts = self.facts.retracts(r, &hold.purge);
        let step = purge_step(
            &before,
            &arrived,
            &closed_ids,
            &retracts,
            &self.facts.reverted(r),
            self.facts.view(),
            |h| {
                target_state(r, h).unwrap_or_else(|_| {
                    failed.set(true);
                    TargetState::Other
                })
            },
        );
        let failed = failed.get();
        let Some(out) = step.outcomes.into_iter().find(|o| o.purge == hold.purge) else {
            return MaskVerdict::Hold {
                reason: "closed".to_owned(),
            };
        };
        let keep = before.into_iter().next().unwrap_or(hold);
        // A mark in force that cannot be read leaves a retraction's session
        // in doubt: the purge it may release stays open, never masked.
        if matches!(out.action, PurgeAction::Mask(_))
            && let Some(known) = self.facts.reverts_unknown(r)
            && crate::evidence::retract_in_doubt(&keep, &retracts, &known, self.facts.view())
        {
            self.open.borrow_mut().insert(out.purge, keep);
            return MaskVerdict::Hold {
                reason: RETRACT_IN_DOUBT.to_owned(),
            };
        }
        let verdict = match out.action {
            PurgeAction::Release { by, .. } => {
                self.closed.borrow_mut().insert(out.purge, by);
                self.open.borrow_mut().remove(&out.purge);
                return MaskVerdict::Release { by };
            }
            PurgeAction::Hold(why) => MaskVerdict::Hold {
                reason: why.code().to_owned(),
            },
            PurgeAction::Mask(effects) => {
                let mask: Vec<Hash> = effects.iter().filter(|(_, e)| *e == TargetEffect::Mask).map(|(h, _)| *h).collect();
                let waiting: Vec<Hash> = effects
                    .iter()
                    .filter(|(_, e)| matches!(e, TargetEffect::Waiting | TargetEffect::TargetMismatch))
                    .map(|(h, _)| *h)
                    .collect();
                let reason = if effects.iter().any(|(_, e)| *e == TargetEffect::TargetMismatch) {
                    TargetEffect::TargetMismatch.code()
                } else {
                    TargetEffect::Waiting.code()
                };
                MaskVerdict::Partial {
                    mask,
                    waiting,
                    reason: reason.to_owned(),
                }
            }
        };
        if out.closed && !failed {
            self.closed.borrow_mut().insert(out.purge, Hash::ZERO);
            self.open.borrow_mut().remove(&out.purge);
        } else {
            self.open.borrow_mut().insert(out.purge, keep);
        }
        if failed {
            return MaskVerdict::Hold {
                reason: "a target could not be read".to_owned(),
            };
        }
        verdict
    }
}

/// The built-in decision: always [`MaskVerdict::Hold`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HoldAll;

impl MaskDecision for HoldAll {
    fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
        MaskVerdict::Hold {
            reason: "the purge is not verified".to_owned(),
        }
    }
}

/// Who may adopt or revert (E8). Asked only about adoptions and reverts
/// that already pass the structural checks (module docs).
pub trait AdoptPolicy {
    /// Whether `adopt` may resolve `event`.
    fn allows(&self, adopt: &Adopt, event: &Pending) -> bool;
    /// Whether `revert` may resolve `event`.
    fn allows_revert(&self, revert: &Revert, event: &Pending) -> bool;
}

/// The built-in policy: the structural checks only.
#[derive(Clone, Copy, Debug, Default)]
pub struct StructuralOnly;

impl AdoptPolicy for StructuralOnly {
    fn allows(&self, _: &Adopt, _: &Pending) -> bool {
        true
    }

    fn allows_revert(&self, _: &Revert, _: &Pending) -> bool {
        true
    }
}

/// Policy id of [`Options::new`]: no purge recognizer, [`HoldAll`],
/// [`StructuralOnly`].
#[must_use]
pub fn default_policy() -> Hash {
    sha(&[DOMAIN_REPLAY_POLICY, b"default"])
}

/// How [`load_git`] runs.
///
/// A CI candidate run is not among the options (only the crate's CI entry
/// starts one), so no caller can judge a step with a time
/// of its choosing:
///
/// ```compile_fail
/// let mut o = cretula::replay::Options::new(1);
/// o.ci = true;
/// ```
///
/// ```compile_fail
/// let mut o = cretula::replay::Options::new(1);
/// o.candidate_now_ms = Some(1);
/// ```
pub struct Options<'a> {
    /// Local time, used only to name a `local-archive/` reference.
    pub now_ms: i64,
    /// Set aside local commits that were not dumped (otherwise
    /// [`Error::Dirty`]).
    pub set_aside_local: bool,
    /// Space budget of the replay transaction.
    pub budget: SpaceBudget,
    /// Recognises purge claims; `None`: no record is a purge. Not read under
    /// E8's step rule, which judges every `purge` from its own evidence and
    /// hold leaves (`e8-step-10`).
    pub purge: Option<&'a PurgeRecognizer<'a>>,
    /// Masking decision.
    pub decide: &'a dyn MaskDecision,
    /// Who may adopt or revert.
    pub adopt: &'a dyn AdoptPolicy,
    /// Stable id of what `purge`, `decide`, and `adopt` mean. It is part of
    /// the configuration digest: a store replayed under another id refuses
    /// to continue (rebuild it), so the same Git history never gives two
    /// pending sets under one digest.
    pub policy: Hash,
    /// The J1 step rule ([`StepRule`]); `None` fails closed: no control row
    /// takes effect, a step that changes one opens `GuardUnconfirmed`, and
    /// every adoption or revert is stamped `no-policy`. With a rule, the
    /// masking decision and the adoption policy of every step read that
    /// step's judged evidence ([`crate::j1_step::StepEvidence`]) instead of
    /// `decide` and `adopt`. The rule's id is part of the configuration
    /// digest ([`step_config_digest`]).
    pub step: Option<StepRule<'a>>,
}

/// A CI candidate run (only [`crate::j1_ci`] starts one, so no caller
/// outside the crate can judge a step with a time of its choosing). The
/// load replays exactly one commit, and its engine time is `now_ms`
/// clamped after the step before ([`candidate_time`]) instead of the Git
/// committer time; that time is the one E8 judges and confirms with, with
/// the one-hour margin on confirmations and grants. A chain of another
/// length is refused.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CiRun {
    /// The candidate's `--now-ms`.
    pub(crate) now_ms: i64,
}

impl Options<'static> {
    /// No set-aside, a 1 GiB budget, no purge recognizer, [`HoldAll`],
    /// [`StructuralOnly`], [`default_policy`], no step rule.
    #[must_use]
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            set_aside_local: false,
            budget: SpaceBudget::new(1 << 30),
            purge: None,
            decide: &HoldAll,
            adopt: &StructuralOnly,
            policy: default_policy(),
            step: None,
        }
    }

    /// [`Options::new`] with E8's step rule ([`StepRule::e8`]): every step
    /// is judged by E8 and its ledger entries 16 to 20 open and close.
    /// Every `purge` claim is recognized ([`recognize_purge`]); under E8's
    /// rule that holds whatever `purge` says (`e8-step-10`): the formal
    /// replay cannot be told not to recognize one.
    #[must_use]
    pub fn e8(now_ms: i64) -> Self {
        Self {
            purge: Some(&recognize_purge),
            step: Some(StepRule::e8()),
            ..Self::new(now_ms)
        }
    }
}

impl Options<'_> {
    /// The configuration digest a replay under these options stores
    /// ([`step_config_digest`]).
    #[must_use]
    pub fn config_digest(&self) -> Hash {
        step_config_digest(&self.policy, self.step.as_ref())
    }
}

/// The formal replay: [`Options::e8`], the default policy id, E8's
/// step rule. CI, refresh, compare-root, and the publish replay use it; a
/// [`PublishTicket`] is issued only for a store replayed under it.
#[must_use]
pub fn formal_options(now_ms: i64) -> Options<'static> {
    Options::e8(now_ms)
}

/// Configuration digest of [`formal_options`].
#[must_use]
pub fn formal_config_digest() -> Hash {
    step_config_digest(&default_policy(), Some(&StepRule::e8()))
}

/// Engine time of a CI candidate step: `now_ms` clamped
/// after the step before, the way [`commit::replay_time`] clamps a Git
/// time: at least 1 without a step before, otherwise strictly later than
/// it and at most [`commit::MAX_REPLAY_STEP_MS`] after it (`clamped` when
/// `now_ms` was later than that).
///
/// # Errors
///
/// [`Error::Limit`] when the step before is at `i64::MAX`.
pub fn candidate_time(prev_ms: Option<i64>, now_ms: i64) -> Result<commit::ReplayTime> {
    let Some(prev) = prev_ms else {
        return Ok(commit::ReplayTime {
            time_ms: now_ms.max(1),
            clamped: now_ms < 1,
        });
    };
    let low = prev.checked_add(1).ok_or(Error::Limit {
        what: "commit time",
        max: i64::MAX as u64,
    })?;
    let high = prev.saturating_add(commit::MAX_REPLAY_STEP_MS).max(low);
    Ok(commit::ReplayTime {
        time_ms: now_ms.clamp(low, high),
        clamped: now_ms > high,
    })
}

#[derive(Clone, Copy)]
enum StepKind<'a> {
    E8,
    #[cfg(all(feature = "admin", feature = "raw"))]
    Custom(&'a dyn StepPolicy),
    #[cfg(not(all(feature = "admin", feature = "raw")))]
    #[allow(dead_code)]
    Never(std::marker::PhantomData<&'a ()>),
}

/// The step rule a replay runs: E8's own ([`StepRule::e8`],
/// [`crate::guard::gate::E8Step`]), which judges each step and releases a
/// control change only on its own verdict; or, in a build with both
/// `admin` and `raw` only, a caller's [`StepPolicy`] (fixtures). Any other
/// build cannot name another rule, so it cannot make a source store's
/// control rows take effect (`agent_check`).
#[derive(Clone, Copy)]
pub struct StepRule<'a>(StepKind<'a>);

impl StepRule<'static> {
    /// E8's step rule.
    #[must_use]
    pub const fn e8() -> Self {
        StepRule(StepKind::E8)
    }
}

impl<'a> StepRule<'a> {
    /// A caller's policy, asked as it is: no E8 judgement runs and nothing
    /// of 16, 18, or 20 opens. Builds with both `admin` and `raw` only.
    #[cfg(all(feature = "admin", feature = "raw"))]
    #[must_use]
    pub fn custom(policy: &'a dyn StepPolicy) -> Self {
        StepRule(StepKind::Custom(policy))
    }

    /// The policy the step core asks.
    pub(crate) fn policy(&self) -> &'a dyn StepPolicy {
        match self.0 {
            StepKind::E8 => &guard::gate::E8_STEP,
            #[cfg(all(feature = "admin", feature = "raw"))]
            StepKind::Custom(p) => p,
            #[cfg(not(all(feature = "admin", feature = "raw")))]
            StepKind::Never(_) => &guard::gate::E8_STEP,
        }
    }

    /// Whether E8 judges each step.
    #[must_use]
    pub fn judges(&self) -> bool {
        matches!(self.0, StepKind::E8)
    }

    /// The id the configuration digest takes.
    ///
    /// Every change of what the rule decides comes with a new id: a store
    /// replayed under an old rule then refuses to continue and is rebuilt.
    /// `e8-step-2` (step-before levels, `claim-future`, the late
    /// confirmation and the judgement again of 17 and 20, recurrence that
    /// keeps the event's time) replaced `e8-step-1`; `e8-step-3` (exact
    /// duplicates grouped by normalized content past `a5_max_pairs`,
    /// so a report over the limit changes) replaced `e8-step-2`, and a store
    /// judged under an older id is rebuilt cold. `e8-step-4` lowers a
    /// replayed revert, restore-at, or undelete proven against the report
    /// its confirmations name, judges it against its comparison base, and
    /// lets a proven, released revert's own markers count. `e8-step-5`
    /// keeps the `_reverts` and `_suspends` rows in force
    /// in the gate (`j1_step::MARK_TABLES`): testimony, standing, and
    /// suspensions read those, never a raw row of an unreleased step; a
    /// store replayed under `e8-step-4` has no such leaves and is rebuilt.
    /// `e8-step-6` opens `MarkerDiverged` (22) while a raw
    /// `_reverts` row is not the effective one (formal grading reads the
    /// raw rows), closed only when the two agree. `e8-step-7` judges every
    /// step, not only a revert, with the step-before
    /// effective freeze and suspensions (a legal unfreeze excepted) and the
    /// parent header readable before the step, keeps `_suspends` only
    /// growing in the effective view (a lift only of a suspension in force),
    /// and keeps the emergency rows' reasons with A10 off; a store judged
    /// under `e8-step-6` is rebuilt cold. `e8-step-8` exempts from
    /// the freeze in force only a step that is a legal unfreeze and nothing
    /// else (its own header and the rows the change list leaves out): an
    /// unfreeze that rides with any other change is judged frozen, so
    /// neither takes effect; a store judged under `e8-step-7` is rebuilt
    /// cold. `e8-step-9` counts a step whose
    /// `trust/anchor.vtx` moves the effective anchor chain as such a change:
    /// an unfreeze with a verified anchor extension in the same step is
    /// judged frozen (no combined transition); a store judged under
    /// `e8-step-8` is rebuilt cold. `e8-step-10` recognizes every `purge`
    /// under this rule and judges its `PurgeHeld` hold from the gate's hold
    /// leaves (`0x06`): a released or fully masked hold never opens again, a
    /// hold is still judged after its `purge` row is deleted or held, the
    /// owner's retractions already in the store release it, and a stamped
    /// row a hold released in a step kept unreadable is judged in that same
    /// step; a store judged under `e8-step-9` is rebuilt cold.
    /// `e8-step-11` settles every release a step proves before it masks
    /// anything: retractions read in any reveal round count in the later
    /// rounds of the step, each stored version of a retraction is checked
    /// on its own signature before versions of one claim are taken as one,
    /// a revealed version counts only under the key main's chain wrote it
    /// under, and a hold that a retraction in doubt may still release
    /// (versions under keys of different standing, a mark that cannot be
    /// read, or a valid retraction another open hold still hides) stays
    /// open and keeps its targets from every other mask; a revealed claim
    /// of any kind more than an hour after the step opens `claim-future`
    /// (20) as one arriving in the open does; a store judged under
    /// `e8-step-10` is rebuilt cold.
    /// Every other adoption and revert is still `rule-undecided` (an
    /// adoption case is not wired: fail closed; wiring it needs a later id;
    /// `j1_wiring_ci` locks the pair).
    #[must_use]
    pub fn id(&self) -> &'static [u8] {
        match self.0 {
            StepKind::E8 => b"e8-step-11",
            #[cfg(all(feature = "admin", feature = "raw"))]
            StepKind::Custom(_) => b"custom",
            #[cfg(not(all(feature = "admin", feature = "raw")))]
            StepKind::Never(_) => b"custom",
        }
    }
}

impl std::fmt::Debug for StepRule<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.judges() { "StepRule::E8" } else { "StepRule::Custom" })
    }
}

/// What one replayed Git commit became.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReport {
    /// Git commit.
    pub git: Vec<u8>,
    /// Engine commit.
    pub commit: Hash,
    /// Engine time.
    pub time_ms: i64,
    /// `replay_id` after this commit.
    pub replay_id: Hash,
    /// Pending entries opened, by id (reopened ones included).
    pub opened: Vec<Hash>,
    /// Entries opened again because the adoption or revert that closed
    /// them is gone: `(old id, new id)`.
    pub reopened: Vec<(Hash, Hash)>,
    /// Pending entries closed, by id.
    pub closed: Vec<Hash>,
    /// Versions masked by a `Mask` decision.
    pub masked: Vec<Hash>,
    /// Versions a `Mask` decision named that the store does not hold yet;
    /// their `PurgeHeld` stays open.
    pub not_stored: Vec<Hash>,
    /// Held purges: `(pending id, reason)`.
    pub held: Vec<(Hash, String)>,
    /// Records whose nonces could not be judged: `(table, id, why)`.
    pub undecidable: Vec<(String, String, String)>,
    /// The storage limits of the `_guard` `limits` leaf this step released
    /// into force; whether the local row takes them is the
    /// batch's decision.
    pub limits: Option<SpaceLimits>,
    /// E8's judgement of the step, under E8's step rule only.
    pub e8: Option<E8Summary>,
    /// The step changed `trust/anchor.vtx` and the file is not a verified
    /// extension of the effective chain (whether or not a `TrustBroken`
    /// was open already: a CI check refuses such a candidate on its own).
    pub anchor_broken: bool,
    /// Root of the files tree after this commit (`ReplayState.files`).
    pub files_root: Hash,
    /// The grade of this step, in an observed cold replay only
    /// ([`observe_cold_git`]); `None` in every other load, which grades no
    /// step on its own.
    pub grade: Option<ObservedGrade>,
}

/// The grade of one step of an observed cold replay, computed from that
/// step's own objects (its head, anchor leaf, holds, first event times, and
/// raw `_reverts`), never from the commit's level roots, a stored stamp,
/// or a later step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedGrade {
    /// Status of the grade.
    pub status: crate::grade::Status,
    /// `(level, root)` ascending when `Ready`, empty when `Off`; `None`
    /// when `PolicyInvalid` or `TrustUnavailable` (unknown, never `Off`).
    pub levels: Option<Vec<(u8, Hash)>>,
    /// `State::hash` of the step's database root and `levels`, when known.
    pub state_hash: Option<Hash>,
}

/// What [`load_git`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadReport {
    /// One entry per replayed Git commit, oldest first; empty when the
    /// target was the cursor.
    pub steps: Vec<StepReport>,
    /// The `local-archive/` reference a draft head was moved to.
    pub archived: Option<String>,
    /// With a draft: whether the replayed root equals the draft's root.
    pub draft_same_root: Option<bool>,
    /// Git commit the cursor is at now.
    pub cursor: Vec<u8>,
    /// Open pending entries.
    pub open: usize,
    /// Open pending entries that block.
    pub blocking: usize,
    /// Versions this load masked (an owner's `purge` applied) whose full
    /// bytes an earlier transaction had already written to the store
    /// file, ascending. The load then rewrites the whole file
    /// ([`LoadReport::rewrite`]).
    pub masked_in_file: Vec<Hash>,
    /// The whole-file rewrite after a load with `masked_in_file`: `Ok`
    /// when it ran and no full frame of those versions is left in the
    /// file; `Err` with the reason when it could not run (for example
    /// another process had the store open), and those full bytes then stay
    /// in the file until a compaction or a rebuild. `None` when
    /// `masked_in_file` is empty.
    pub rewrite: Option<std::result::Result<RewriteReport, String>>,
}

impl LoadReport {
    /// CLI exit code: 0, or 6 when blocking entries remain open.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.blocking > 0 { 6 } else { 0 }
    }
}

// ---------------------------------------------------------------- reads

/// The local roots a state pointer carries: prolly trees, each
/// the empty root when unused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRoots {
    /// Engine commit → checkpoint entry ([`CHECKPOINT_FORMAT`]).
    pub checkpoints: Hash,
    /// Erased record version → the same version, stored masked: the
    /// store's irreversible erasures, carried across rebuilds.
    pub erased: Hash,
    /// Import commit → blob of the versions its source tree held masked.
    pub imports: Hash,
}

impl LocalRoots {
    /// Every tree empty.
    #[must_use]
    pub fn empty() -> Self {
        let e = prolly::empty_root();
        Self {
            checkpoints: e,
            erased: e,
            imports: e,
        }
    }
}

impl LocalRoots {
    /// Whether every tree is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::empty()
    }
}

/// Bytes of a state pointer ([`POINTER_FORMAT`]). Use [`pending_object`]
/// to write one: a pointer with every root empty is not canonical.
#[must_use]
pub fn encode_pointer(state: Option<&Hash>, l: &LocalRoots) -> Vec<u8> {
    let mut out = Vec::with_capacity(131);
    out.extend_from_slice(&[POINTER_FORMAT, POINTER_VERSION, u8::from(state.is_some())]);
    for h in state.into_iter().chain([&l.checkpoints, &l.erased, &l.imports]) {
        out.extend_from_slice(&h.0);
    }
    out
}

/// Effective gate state of a controlled local successor of replayed main.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalGateState {
    /// J1 state object the local line started from.
    pub replay_state: Hash,
    /// Engine commit of the replayed Git cursor.
    pub main: Hash,
    /// Current local head.
    pub head: Hash,
    /// Five-space gate tree after the local head.
    pub gate: Hash,
}

const LOCAL_POINTER_VERSION: u8 = 2;

raw_pub! {
/// Encodes a local gate association with the replay and maintenance roots.
pub fn encode_local_pointer(state: &LocalGateState, roots: &LocalRoots) -> Result<Vec<u8>> {
    check_local_gate(state)?;
    let mut out = encode_pointer(Some(&state.replay_state), roots);
    out[1] = LOCAL_POINTER_VERSION;
    for h in [&state.main, &state.head, &state.gate] {
        out.extend_from_slice(&h.0);
    }
    Ok(out)
}
}

fn check_local_gate(state: &LocalGateState) -> Result<()> {
    if [state.replay_state, state.main, state.head, state.gate].contains(&Hash::ZERO) || state.main == state.head {
        return Err(corrupt("invalid local gate association"));
    }
    Ok(())
}

/// Replay state and the three maintenance roots of either pointer version.
pub fn decode_pointer(b: &[u8]) -> Result<(Option<Hash>, LocalRoots)> {
    let (state, roots, _) = decode_pending_pointer(b)?;
    Ok((state, roots))
}

pub(crate) fn decode_pending_pointer(b: &[u8]) -> Result<(Option<Hash>, LocalRoots, Option<LocalGateState>)> {
    let mut r = Rd::new(b);
    if r.byte()? != POINTER_FORMAT {
        return Err(corrupt("not a replay state pointer"));
    }
    let version = r.byte()?;
    if ![POINTER_VERSION, LOCAL_POINTER_VERSION].contains(&version) {
        return Err(corrupt("unknown replay state pointer version"));
    }
    let state = match r.byte()? {
        0 => None,
        1 => Some(r.hash()?),
        _ => return Err(corrupt("replay state pointer flags")),
    };
    let l = LocalRoots {
        checkpoints: r.hash()?,
        erased: r.hash()?,
        imports: r.hash()?,
    };
    let local_gate = if version == LOCAL_POINTER_VERSION {
        let s = LocalGateState {
            replay_state: state.ok_or(corrupt("a local gate must name its replay state"))?,
            main: r.hash()?,
            head: r.hash()?,
            gate: r.hash()?,
        };
        check_local_gate(&s)?;
        Some(s)
    } else {
        None
    };
    if !r.done() || (local_gate.is_none() && l.is_empty()) {
        return Err(corrupt("replay state pointer is not canonical"));
    }
    Ok((state, l, local_gate))
}

raw_pub! {
/// The controlled line switch of a local step: points the pending set at
/// `state` (created on the replay state in force, or moved to a new head
/// on the same replay state and `main`), keeping the replay state and the
/// local roots, through the replay state's one writer. Public with `raw`
/// only (fixtures that adopt an association).
///
/// # Errors
///
/// [`Error::Invalid`] for another replay state or a change [`RootsRule`]
/// refuses; storage errors.
pub fn set_local_gate(txn: &mut dyn BackendTxn, state: &LocalGateState) -> Result<()> {
    let pending = txn.local().pending.ok_or_else(|| Error::invalid("a local gate needs a replay state"))?;
    if state_ref(&*txn, &pending)?.0 != Some(state.replay_state) {
        return Err(Error::invalid("a local gate keeps the replay state it started from"));
    }
    let _switch = LineSwitch::open(Switch::Local(*state));
    set_state_keeping_roots(txn, state.replay_state)
}
}

/// The verified J1 base of the formal local line: the replay state the
/// pending set leads to, that state, and `main`, when `main` is the engine
/// commit of the replayed Git cursor under this rule version and the
/// formal configuration. `None` when any of that does not hold; errors of
/// reading the state or `main` are returned.
pub(crate) fn trusted_main(r: &dyn BackendRead) -> Result<Option<(Hash, ReplayState, Hash)>> {
    let Some(pending) = r.local().pending else { return Ok(None) };
    let Some(replay_state) = state_ref(r, &pending)?.0 else { return Ok(None) };
    let state = read_state(r, &replay_state)?;
    let Some(main) = r.local().refs.get(MAIN).copied() else { return Ok(None) };
    let Some(git) = commit::read_commit(r, &main)?.git else { return Ok(None) };
    if main != state.commit || git.commit != state.cursor
        || r.local().replay_cursor.as_deref() != Some(state.cursor.as_slice())
        || state.rule_version != RULE_VERSION || state.config != formal_config_digest()
    {
        return Ok(None);
    }
    Ok(Some((replay_state, state, main)))
}

/// The local gate a narrow entry carries from `at`, the head before its
/// step: the association on `at`, or, when the store has none and `at` is
/// the trusted `main` ([`trusted_main`]), a new one on the replay state's
/// gate. `head` is `at` in both. `None` otherwise (a
/// gate on another head, or a store before J1): the head leaves the formal
/// line, which then reads as unavailable.
pub(crate) fn gate_on(r: &dyn BackendRead, at: &Hash) -> Result<Option<LocalGateState>> {
    let Some(pending) = r.local().pending else { return Ok(None) };
    if let Some(local) = local_gate_state(r, &pending)? {
        return Ok((local.head == *at).then_some(local));
    }
    let trusted = match trusted_main(r) {
        Ok(t) => t,
        Err(e) if j1_state::is_rebuild_from_git(&e) => None,
        Err(e) => return Err(e),
    };
    Ok(trusted.filter(|(_, _, main)| main == at).map(|(replay_state, state, main)| LocalGateState {
        replay_state, main, head: *at, gate: state.gate,
    }))
}

/// A narrow entry moved the head from `parent` by one commit: the local
/// gate [`gate_on`] `parent` moves to the new head in the same transaction,
/// or is created there on a clean `main` (`gate` replaces its tree when
/// given). A gate on another head is left as it is.
#[cfg_attr(not(feature = "admin"), allow(dead_code))]
pub(crate) fn advance_local_gate(txn: &mut dyn BackendTxn, parent: &Hash, gate: Option<Hash>) -> Result<()> {
    let Some(local) = gate_on(&*txn, parent)? else { return Ok(()) };
    let head = txn.head().commit;
    set_local_gate(txn, &LocalGateState { head, gate: gate.unwrap_or(local.gate), ..local })
}

/// The gate tree in force at the head for the limits retry: the local
/// gate when the pending set carries one, else the replay state's. `None`
/// without a replay state of this format.
pub(crate) fn retry_gate(r: &dyn BackendRead) -> Result<Option<Hash>> {
    let Some(pending) = r.local().pending else { return Ok(None) };
    if let Some(local) = local_gate_state(r, &pending)? {
        return Ok(Some(local.gate));
    }
    match state(r) {
        Ok(st) => Ok(st.map(|st| st.gate)),
        Err(e) if j1_state::is_rebuild_from_git(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The limits retry in a writing transaction, on [`retry_gate`].
#[cfg(feature = "admin")]
pub(crate) fn retry_for_write(txn: &mut dyn BackendTxn) -> Result<()> {
    if txn.local().rewrite != RewriteState::None {
        return Ok(());
    }
    let (Some(gate), Some(genesis)) = (retry_gate(&*txn)?, txn.genesis_anchor()) else { return Ok(()) };
    retry_in_lock(txn, &gate, &genesis)?;
    Ok(())
}

pub(crate) fn local_gate_state(r: &dyn BackendRead, pending: &Hash) -> Result<Option<LocalGateState>> {
    match r.object(pending)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full && o.bytes.first() == Some(&POINTER_FORMAT) => {
            Ok(decode_pending_pointer(&o.bytes)?.2)
        }
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => Ok(None),
        Some(_) => Err(corrupt("object is not a replay state")),
        None => Err(Error::NotFound),
    }
}

raw_pub! {
/// The one canonical `LocalState::pending` for a replay state and local
/// roots: `None`, the state itself, or a pointer (stored here, with the
/// empty tree node its empty roots name). Public with `raw` only.
pub fn pending_object(txn: &mut dyn BackendTxn, state: Option<Hash>, l: &LocalRoots) -> Result<Option<Hash>> {
    if l.is_empty() {
        return Ok(state);
    }
    txn.put_object(ObjKind::NODE, &[0])?;
    Ok(Some(txn.put_object(ObjKind::PENDING, &encode_pointer(state.as_ref(), l))?))
}
}

raw_pub! {
/// Sets the replay state of `txn` to `state`, keeping its local roots:
/// the only way the engine moves the state, so erasures, imports, and
/// checkpoints are never dropped by it. Public with `raw` only.
pub fn set_state_keeping_roots(txn: &mut dyn BackendTxn, state: Hash) -> Result<()> {
    let roots = match txn.local().pending {
        Some(p) => state_ref(&*txn, &p)?.1,
        None => None,
    };
    let roots = roots.unwrap_or_else(LocalRoots::empty);
    let p = match switch_local() {
        Some(local) if local.replay_state == state => {
            let bytes = encode_local_pointer(&local, &roots)?;
            txn.put_object(ObjKind::NODE, &[0])?;
            Some(txn.put_object(ObjKind::PENDING, &bytes)?)
        }
        Some(_) => return Err(Error::invalid("a local gate keeps the replay state it started from")),
        None => pending_object(txn, Some(state), &roots)?,
    };
    txn.set_local(LocalChange::SetPending(p))
}
}

/// Bytes of a checkpoint entry ([`CHECKPOINT_FORMAT`]).
#[must_use]
pub fn encode_checkpoint(state: &Hash, commit: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(65);
    out.push(CHECKPOINT_FORMAT);
    out.extend_from_slice(&state.0);
    out.extend_from_slice(&commit.0);
    out
}

/// `(replay state hash, engine commit)` of a checkpoint entry.
pub fn decode_checkpoint(b: &[u8]) -> Result<(Hash, Hash)> {
    let mut r = Rd::new(b);
    if r.byte()? != CHECKPOINT_FORMAT {
        return Err(corrupt("not a checkpoint entry"));
    }
    let (state, commit) = (r.hash()?, r.hash()?);
    if !r.done() {
        return Err(corrupt("checkpoint entry is not canonical"));
    }
    Ok((state, commit))
}

/// What `LocalState::pending` names: `(replay state hash, local roots)`,
/// the state `None` for a pointer of a store never replayed, the roots
/// `None` when it names a state directly (empty local trees). The state is
/// a J1 state (`0x04`) or, in an old store, a state before J1 (`0x01`):
/// this only locates it, so the local roots of an old store stay
/// maintainable; [`read_state`] decodes it and refuses the old one.
pub fn state_ref(r: &dyn BackendRead, h: &Hash) -> Result<(Option<Hash>, Option<LocalRoots>)> {
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full && o.bytes.first() == Some(&POINTER_FORMAT) => {
            let (s, l) = decode_pointer(&o.bytes)?;
            Ok((s, Some(l)))
        }
        Some(o)
            if o.kind == ObjKind::PENDING
                && o.repr == Repr::Full
                && matches!(o.bytes.first(), Some(&STATE_FORMAT | &LEGACY_STATE_FORMAT)) =>
        {
            Ok((Some(*h), None))
        }
        Some(_) => Err(corrupt("object is not a replay state")),
        None => Err(Error::NotFound),
    }
}

/// Reads a replay state object, following a state pointer
/// ([`Error::NotFound`] for a pointer without a state). A state before J1
/// is refused with [`crate::j1_state::REBUILD_FROM_GIT`].
pub fn read_state(r: &dyn BackendRead, h: &Hash) -> Result<ReplayState> {
    let s = state_ref(r, h)?.0.ok_or(Error::NotFound)?;
    match r.object(&s)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => J1State::decode(&o.bytes),
        Some(_) => Err(corrupt("object is not a replay state")),
        None => Err(Error::NotFound),
    }
}

/// The trees of the state `LocalState::pending` leads to, a J1 state or a
/// state before J1, for maintenance only: derived tables, holds, erasures,
/// and the chain a rebuild compares. Never a reason to continue a replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AnyTrees {
    /// Root of `paths`.
    pub(crate) paths: Hash,
    /// Root of `open`.
    pub(crate) open: Hash,
    /// Root of `closed`.
    pub(crate) closed: Hash,
    /// Root of `purged`.
    pub(crate) purged: Hash,
}

/// [`AnyTrees`] of the state object `h`.
pub(crate) fn trees_of(r: &dyn BackendRead, h: &Hash) -> Result<AnyTrees> {
    let bytes = match r.object(h)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => o.bytes.into_owned(),
        Some(_) => return Err(corrupt("object is not a replay state")),
        None => return Err(Error::NotFound),
    };
    match bytes.first() {
        Some(&STATE_FORMAT) => {
            let st = J1State::decode(&bytes)?;
            Ok(AnyTrees {
                paths: st.paths,
                open: st.open,
                closed: st.closed,
                purged: st.purged,
            })
        }
        Some(&LEGACY_STATE_FORMAT) => {
            let [_, paths, open, closed, purged] = j1_state::legacy_trees(&bytes)?;
            Ok(AnyTrees { paths, open, closed, purged })
        }
        _ => Err(corrupt("object is not a replay state")),
    }
}

/// [`AnyTrees`] of the state `LocalState::pending` leads to, if any.
pub(crate) fn any_trees(r: &dyn BackendRead) -> Result<Option<AnyTrees>> {
    pending_state(r)?.map(|h| trees_of(r, &h)).transpose()
}

/// The replay state hash `LocalState::pending` leads to, if any.
fn pending_state(r: &dyn BackendRead) -> Result<Option<Hash>> {
    match r.local().pending {
        Some(p) => Ok(state_ref(r, &p)?.0),
        None => Ok(None),
    }
}

/// The replay state of a view, if the store was replayed.
pub fn state(r: &dyn BackendRead) -> Result<Option<ReplayState>> {
    pending_state(r)?.map(|h| read_state(r, &h)).transpose()
}

fn blob(r: &dyn BackendRead, h: &Hash) -> Result<Vec<u8>> {
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::BLOB && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
        _ => Err(corrupt("replay tree leaf is not a stored blob")),
    }
}

fn scan_tree(r: &dyn BackendRead, root: &Hash, start: Option<&[u8]>, f: &mut dyn FnMut(&[u8], &Hash) -> Result<bool>) -> Result<()> {
    let mut failed = None;
    prolly::scan(&StoreNodes(r), root, start, &mut |k, v| match f(k, v) {
        Ok(true) => ControlFlow::Continue(()),
        Ok(false) => ControlFlow::Break(()),
        Err(e) => {
            failed = Some(e);
            ControlFlow::Break(())
        }
    })?;
    failed.map_or(Ok(()), Err)
}

type Entry = (Pending, Option<(i64, bool)>);

fn entries(r: &dyn BackendRead, root: &Hash) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    scan_tree(r, root, None, &mut |k, v| {
        let (p, closed) = Pending::decode(&blob(r, v)?)?;
        if p.id().0 != k {
            return Err(corrupt("pending entry is under another id"));
        }
        out.push((p, closed));
        Ok(true)
    })?;
    Ok(out)
}

/// Open pending entries, by id.
pub fn open_pending(r: &dyn BackendRead) -> Result<Vec<Pending>> {
    match state(r)? {
        Some(st) => Ok(entries(r, &st.open)?.into_iter().map(|(p, _)| p).collect()),
        None => Ok(Vec::new()),
    }
}

/// Closed pending entries with the engine time that closed each, by id.
pub fn closed_pending(r: &dyn BackendRead) -> Result<Vec<(Pending, i64)>> {
    match state(r)? {
        Some(st) => Ok(entries(r, &st.closed)?
            .into_iter()
            .filter_map(|(p, t)| t.map(|(t, _)| (p, t)))
            .collect()),
        None => Ok(Vec::new()),
    }
}

/// What [`check_publish`] finds of an existing store: one head, its
/// database root, and the grade state recomputed for it on the spot. It is
/// eligibility only, never a formal ticket: a store that already
/// exists cannot issue a [`PublishTicket`]. [`crate::grade::state_for_check`]
/// takes it for a local, informal checkpoint check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishCheck {
    head: Hash,
    db_root: Hash,
    state_hash: Hash,
    as_of_ms: i64,
    seen_digest: Hash,
    holds_digest: Hash,
    state: State,
}

impl PublishCheck {
    /// The head commit.
    #[must_use]
    pub fn head(&self) -> Hash {
        self.head
    }

    /// Its database root.
    #[must_use]
    pub fn db_root(&self) -> Hash {
        self.db_root
    }

    /// `State::hash` of [`PublishCheck::state`].
    #[must_use]
    pub fn state_hash(&self) -> Hash {
        self.state_hash
    }

    /// Judgement time of the grade.
    #[must_use]
    pub fn as_of_ms(&self) -> i64 {
        self.as_of_ms
    }

    /// `seen_digest` of the grade.
    #[must_use]
    pub fn seen_digest(&self) -> Hash {
        self.seen_digest
    }

    /// `holds_digest` of the grade.
    #[must_use]
    pub fn holds_digest(&self) -> Hash {
        self.holds_digest
    }

    /// The state: the database root and every level root (none when the
    /// snapshot has no policy).
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }
}

/// The publish gate for the head of `r`: [`Error::Invalid`] when the store
/// has no replay state or its head is not the replayed commit (a local
/// draft, or nothing vouches for the pending set); [`Error::Pending`]
/// while a blocking entry is open (every kind but `TimeClamped`). Then the
/// grade state is recomputed from the head's objects: an unusable anchor or
/// trust view is [`Error::Tampered`]; an invalid policy, a missing stamp,
/// or a stamp that differs from the recomputation is [`Error::Invalid`].
/// The result carries the recomputed state. The anchor chain verifies from
/// the genesis in the view's store header ([`BackendRead::genesis_anchor`]),
/// never from the chain's own first statement: a leaf of another
/// genesis is [`Error::Tampered`].
///
/// This is a check of a store that exists; it issues no formal ticket.
/// Only a fresh root replay does ([`crate::j1_ci::publish`]).
pub fn check_publish(r: &dyn BackendRead) -> Result<PublishCheck> {
    let st = state(r)?.ok_or_else(|| Error::invalid("the store has no replay state; nothing vouches for its pending set"))?;
    let head = r.head();
    if st.commit != head.commit {
        return Err(Error::invalid("the head is not the replayed main; its pending set is unknown"));
    }
    // Formal grading reads the raw `_reverts`; it stands only where
    // they are the gate's effective markers, compared here whatever the
    // ledger says.
    markers_agree(r)?;
    let count = open_pending(r)?.iter().filter(|p| p.kind.blocks()).count() as u64;
    if count > 0 {
        return Err(Error::Pending { count });
    }
    // The head's anchor leaf verifies from the store header's genesis,
    // whatever the grade's status (a store without a policy grades `Off`).
    if let Some(genesis) = r.genesis_anchor()
        && j1_anchor::grading_input(r, Some(&genesis), true)?.is_some()
    {
        verified_anchor(r, &genesis)?;
    }
    let g = crate::grade::grade_head(r)?;
    match g.stamp.status {
        crate::grade::Status::TrustUnavailable => {
            return Err(Error::Tampered {
                what: "the store holds no usable anchor chain for this head, or the snapshot's trust view is unusable",
            });
        }
        crate::grade::Status::PolicyInvalid => return Err(Error::invalid("the snapshot's policy is invalid")),
        _ => {}
    }
    let stored = crate::grade::read_stamp(r)?.ok_or_else(|| Error::invalid("the grade table has no stamp"))?;
    if stored != g.stamp {
        return Err(Error::invalid("the grade table is stale: its stamp differs from the recomputed one"));
    }
    let state = g.state().ok_or_else(|| Error::invalid("the head has no state"))?;
    Ok(PublishCheck {
        head: head.commit,
        db_root: head.db_root,
        state_hash: state.hash()?,
        as_of_ms: g.stamp.as_of_ms,
        seen_digest: g.stamp.seen_digest,
        holds_digest: g.stamp.holds_digest,
        state,
    })
}

/// The formal publish ticket. Only
/// [`crate::j1_ci::publish`] issues one, at the end of a replay from the
/// Git root into a new physical store driven by trusted inputs (the full
/// target Git id, the genesis anchor, the formal policy). It binds:
///
/// - the full target Git id, and the previous published Git id it was
///   checked to descend from on the first-parent chain;
/// - the release head of the trusted publish record that gave that
///   position (none for the first publish);
/// - the engine commit and its database root, the `replay_id`, the state
///   object (`state_object`) and the configuration digest (policy and
///   step rule, [`formal_config_digest`]);
/// - the genesis anchor of the store header and the effective anchor (id
///   of the last statement of the head's anchor leaf);
/// - the grade: the stamp's hash (`grade_key`), its trust `view_id`, its
///   `holds_digest` and `seen_digest`, its time, the [`State`] and its hash;
/// - the visibility digest: the open held versions (none, or no ticket)
///   and the `purged` tree.
///
/// [`crate::grade::state_for_seal`] checks every binding against the store
/// it reads before a seal message is built; the formal pack writer and the
/// source gates compare the target and policy. A ticket is never issued
/// for a store with an open blocking entry (only `TimeClamped` passes),
/// another policy or rule version, a draft head, a checkpoint, or a CI
/// overlay. It is not `Clone`: the one value [`crate::j1_ci::publish`]
/// returns is the ticket.
///
/// ```compile_fail
/// fn copy(t: &cretula::replay::PublishTicket) -> cretula::replay::PublishTicket {
///     t.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct PublishTicket {
    git: Vec<u8>,
    previous: Option<Vec<u8>>,
    release: Option<(u64, Hash)>,
    commit: Hash,
    db_root: Hash,
    replay_id: Hash,
    state_object: Hash,
    config: Hash,
    genesis: Hash,
    anchor: Hash,
    grade_key: Hash,
    view_id: Hash,
    holds_digest: Hash,
    seen_digest: Hash,
    as_of_ms: i64,
    visibility: Hash,
    state_hash: Hash,
    state: State,
}

impl PublishTicket {
    /// The full target Git id.
    #[must_use]
    pub fn git(&self) -> &[u8] {
        &self.git
    }

    /// The previous published Git id the target was checked against.
    #[must_use]
    pub fn previous(&self) -> Option<&[u8]> {
        self.previous.as_deref()
    }

    /// `(seq, seal_id)` of the last release seal of the trusted publish
    /// record the ticket was issued under ([`crate::j1_ci::PublishRequest`]
    /// `trust`); `None` exactly when that record has no release, so the
    /// ticket is the first publish and [`PublishTicket::previous`] is
    /// `None`. The formal body ties its last release to this pair (the same
    /// source).
    #[must_use]
    pub fn release(&self) -> Option<(u64, Hash)> {
        self.release
    }

    /// The engine commit.
    #[must_use]
    pub fn head(&self) -> Hash {
        self.commit
    }

    /// Its database root.
    #[must_use]
    pub fn db_root(&self) -> Hash {
        self.db_root
    }

    /// `replay_id` of the replayed state.
    #[must_use]
    pub fn replay_id(&self) -> Hash {
        self.replay_id
    }

    /// Hash of the replay state object.
    #[must_use]
    pub fn state_object(&self) -> Hash {
        self.state_object
    }

    /// Configuration digest: policy and step rule ([`formal_config_digest`]).
    #[must_use]
    pub fn config(&self) -> Hash {
        self.config
    }

    /// Genesis anchor of the store header.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.genesis
    }

    /// `anchor_id` of the last statement of the effective chain.
    #[must_use]
    pub fn anchor(&self) -> Hash {
        self.anchor
    }

    /// Hash of the grade stamp.
    #[must_use]
    pub fn grade_key(&self) -> Hash {
        self.grade_key
    }

    /// `view_id` of the grade's trust view.
    #[must_use]
    pub fn view_id(&self) -> Hash {
        self.view_id
    }

    /// `holds_digest` of the grade.
    #[must_use]
    pub fn holds_digest(&self) -> Hash {
        self.holds_digest
    }

    /// `seen_digest` of the grade.
    #[must_use]
    pub fn seen_digest(&self) -> Hash {
        self.seen_digest
    }

    /// Judgement time of the grade.
    #[must_use]
    pub fn as_of_ms(&self) -> i64 {
        self.as_of_ms
    }

    /// Digest of what is visible: held versions and the `purged` tree.
    #[must_use]
    pub fn visibility(&self) -> Hash {
        self.visibility
    }

    /// `State::hash` of [`PublishTicket::state`].
    #[must_use]
    pub fn state_hash(&self) -> Hash {
        self.state_hash
    }

    /// The state: the database root and every level root.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Canonical bytes of the ticket: every binding in a fixed order. Two
    /// separate publish replays of one Git id present equal bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(640);
        out.extend_from_slice(DOMAIN_TICKET);
        push_len(&mut out, &self.git);
        match &self.previous {
            None => out.push(0),
            Some(p) => {
                out.push(1);
                push_len(&mut out, p);
            }
        }
        match &self.release {
            None => out.push(0),
            Some((seq, id)) => {
                out.push(1);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&id.0);
            }
        }
        for h in [
            &self.commit,
            &self.db_root,
            &self.replay_id,
            &self.state_object,
            &self.config,
            &self.genesis,
            &self.anchor,
            &self.grade_key,
            &self.view_id,
            &self.holds_digest,
            &self.seen_digest,
            &self.visibility,
            &self.state_hash,
        ] {
            out.extend_from_slice(&h.0);
        }
        out.extend_from_slice(&self.as_of_ms.to_be_bytes());
        out.extend_from_slice(&self.state.db_root.0);
        out.extend_from_slice(&(self.state.level_roots.len() as u64).to_be_bytes());
        for (level, root) in &self.state.level_roots {
            out.push(*level);
            out.extend_from_slice(&root.0);
        }
        out
    }
}

const DOMAIN_TICKET: &[u8] = b"cretula/v1/publish-ticket\0";

fn push_len(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_be_bytes());
    out.extend_from_slice(b);
}

/// The bindings a store's head has now, as a [`PublishTicket`] would carry
/// them; `git`, `previous` and `release` are the caller's.
fn ticket_bindings(r: &dyn BackendRead, git: &[u8], previous: Option<&[u8]>, release: Option<(u64, Hash)>) -> Result<PublishTicket> {
    if previous.is_some() != release.is_some() {
        return Err(Error::invalid("the previous position and the trusted release record disagree"));
    }
    let genesis = r.genesis_anchor().ok_or_else(|| Error::invalid("the view has no store header genesis"))?;
    let state_object = pending_state(r)?.ok_or_else(|| Error::invalid("the store has no replay state"))?;
    let st = read_state(r, &state_object)?;
    let head = r.head();
    if st.commit != head.commit || r.local().refs.get(MAIN) != Some(&head.commit) {
        return Err(Error::invalid("the head is not the replayed main"));
    }
    if st.cursor.as_slice() != git || r.local().replay_cursor.as_deref() != Some(git) {
        return Err(Error::invalid("the replay cursor is not the target Git commit"));
    }
    if st.rule_version != RULE_VERSION || st.config != formal_config_digest() {
        return Err(Error::invalid("the store was not replayed under the formal policy"));
    }
    // As `check_publish`, the raw `_reverts` against the effective
    // leaves, whatever the ledger says.
    markers_agree(r)?;
    let blocking = open_pending(r)?.iter().filter(|p| p.kind.blocks()).count() as u64;
    if blocking > 0 {
        return Err(Error::Pending { count: blocking });
    }
    let held = held_versions(r)?;
    if !held.is_empty() {
        return Err(Error::Pending { count: held.len() as u64 });
    }
    let anchor = verified_anchor(r, &genesis)?;
    let g = crate::grade::grade_head(r)?;
    match g.stamp.status {
        crate::grade::Status::TrustUnavailable => {
            return Err(Error::Tampered {
                what: "the head's anchor chain does not verify from the store's genesis",
            });
        }
        crate::grade::Status::PolicyInvalid => return Err(Error::invalid("the snapshot's policy is invalid")),
        // A formal ticket carries the levels of the
        // policy, so a head without one (`Off`, a state with no level root)
        // never gets one.
        crate::grade::Status::Off => return Err(Error::invalid("the head is not graded: a formal ticket needs the policy's levels")),
        crate::grade::Status::Ready => {}
    }
    let stored = crate::grade::read_stamp(r)?.ok_or_else(|| Error::invalid("the grade table has no stamp"))?;
    if stored != g.stamp {
        return Err(Error::invalid("the grade table is stale: its stamp differs from the recomputed one"));
    }
    let state = g.state().ok_or_else(|| Error::invalid("the head has no state"))?;
    let visibility = sha(&[b"cretula/v1/publish-visibility\0", &g.stamp.holds_digest.0, &st.purged.0]);
    Ok(PublishTicket {
        git: git.to_vec(),
        previous: previous.map(<[u8]>::to_vec),
        release,
        commit: head.commit,
        db_root: head.db_root,
        replay_id: st.id()?,
        state_object,
        config: st.config,
        genesis,
        anchor,
        grade_key: sha(&[b"cretula/v1/publish-grade\0", &g.stamp.encode()]),
        view_id: g.stamp.view_id,
        holds_digest: g.stamp.holds_digest,
        seen_digest: g.stamp.seen_digest,
        as_of_ms: g.stamp.as_of_ms,
        visibility,
        state_hash: state.hash()?,
        state,
    })
}

/// `anchor_id` of the last statement of the head's anchor leaf, after the
/// whole chain verified from `genesis`.
fn verified_anchor(r: &dyn BackendRead, genesis: &Hash) -> Result<Hash> {
    let input = j1_anchor::grading_input(r, Some(genesis), true)?.ok_or(Error::Tampered {
        what: "the head has no effective anchor chain from the store's genesis",
    })?;
    let parts: Vec<&[u8]> = input.statements.iter().map(Vec::as_slice).collect();
    if crate::evidence::decode_anchor_chain(&parts, genesis, None).is_err() {
        return Err(Error::Tampered {
            what: "the head's anchor chain does not verify from the store's genesis",
        });
    }
    let last = input.statements.last().ok_or(Error::Tampered { what: "the anchor leaf is empty" })?;
    AnchorStatement::decode(last)?.id()
}

/// Issues the formal ticket for the head of a store a fresh root replay
/// just wrote and reopened. Private to this module: the one way
/// in is [`formal_ticket`], which compares the original tree first.
#[cfg_attr(not(feature = "admin"), allow(dead_code))]
fn issue_ticket(r: &dyn BackendRead, git: &[u8], genesis: &Hash, previous: Option<&[u8]>, release: Option<(u64, Hash)>) -> Result<PublishTicket> {
    if r.genesis_anchor() != Some(*genesis) {
        return Err(Error::Tampered {
            what: "the store header genesis is not the trusted genesis",
        });
    }
    ticket_bindings(r, git, previous, release)
}

/// The formal ticket of a store a fresh root replay just wrote and
/// reopened: the original tree of `oid` compared with it table by table
/// ([`check_original_tree`]), then every binding ([`issue_ticket`]).
/// Crate-private: [`crate::j1_ci::publish`] is the only caller, after it
/// held the target to the trusted main, replayed it from the root, and
/// checked the closure and the previous published position.
///
/// # Errors
///
/// [`Error::Tampered`] with the refusal of [`check_original_tree`]; as
/// [`issue_ticket`]. Used in `admin` builds only (the publish).
#[cfg_attr(not(feature = "admin"), allow(dead_code))]
pub(crate) fn formal_ticket(
    r: &dyn BackendRead,
    git: &mut Git,
    oid: &Oid,
    genesis: &Hash,
    previous: Option<&[u8]>,
    release: Option<(u64, Hash)>,
) -> Result<PublishTicket> {
    if let Some(why) = check_original_tree(r, git, oid)? {
        return Err(Error::Tampered { what: why });
    }
    issue_ticket(r, oid.as_bytes(), genesis, previous, release)
}

/// Checks every binding of `ticket` against the head of `r`: the
/// store header genesis, the target Git id at the cursor, the engine
/// commit and root, the `replay_id` and state object, the policy, the
/// effective anchor, the grade stamp, the visibility, and the state. Any
/// difference is [`Error::Tampered`]; a store that is no longer eligible
/// fails as [`check_publish`] does.
///
/// # Errors
///
/// As above.
pub fn verify_ticket(ticket: &PublishTicket, r: &dyn BackendRead) -> Result<()> {
    let now = ticket_bindings(r, &ticket.git, ticket.previous.as_deref(), ticket.release)?;
    if now != *ticket {
        return Err(Error::Tampered {
            what: "the publish ticket does not describe this store's head",
        });
    }
    Ok(())
}

/// The original-tree comparison of a formal publish: the `db/` tree of
/// `oid` read strictly ([`dump::classify`] of every file, a masked block
/// by its hash) against the head of `r`, whose replay cursor must be
/// `oid`, table by table. Every table but `_sessions` holds the same rows
/// at the same versions (a masked version and the full one of the same
/// hash are the same); `_sessions` holds every row of the tree, and each
/// row more is a synthetic `unattributed` header that rebuilds from the
/// store's history to the same version. Every version in
/// the state's `purged` index is stored masked only, so the store hands it
/// out masked. `Ok(Some(reason))` is a refusal: a file that does not load,
/// a row twice, or a difference.
///
/// # Errors
///
/// Git faults; storage errors and damage.
pub fn check_original_tree(r: &dyn BackendRead, git: &mut Git, oid: &Oid) -> Result<Option<&'static str>> {
    let Some(st) = state(r)? else { return Ok(Some("not-replayed")) };
    if st.cursor.as_slice() != oid.as_bytes() || st.commit != r.head().commit {
        return Ok(Some("cursor"));
    }
    let mut original: BTreeMap<String, BTreeMap<String, Hash>> = BTreeMap::new();
    for e in git.list_db(oid)? {
        let Ok(path) = String::from_utf8(e.path.clone()) else { return Ok(Some("path")) };
        if e.kind != "blob" {
            return Ok(Some("not-a-blob"));
        }
        let crate::gitsrc::BlobRead::Bytes(bytes) = git.read_blob(e.mode, &e.oid)? else { return Ok(Some("unloadable")) };
        let Ok(file) = dump::classify(&path, &bytes) else { return Ok(Some("unloadable")) };
        let table = file.dump.table.clone();
        for rec in &file.dump.records {
            let (id, h) = match rec {
                vtx::Record::Live { id, fields } => {
                    let full = Record {
                        table: table.clone(),
                        id: id.clone(),
                        fields: fields.clone(),
                    };
                    let Ok(h) = full.hash() else { return Ok(Some("unloadable")) };
                    (id.clone(), h)
                }
                vtx::Record::Masked { id, leaves, .. } => {
                    let mut fields = Vec::with_capacity(leaves.len());
                    for l in leaves {
                        let Some(h) = systables::parse_hex(&l.hash) else { return Ok(Some("unloadable")) };
                        fields.push((l.name.clone(), h));
                    }
                    let m = Masked {
                        table: table.clone(),
                        id: id.clone(),
                        fields,
                    };
                    (id.clone(), m.hash())
                }
            };
            if original.entry(table.clone()).or_default().insert(id, h).is_some() {
                return Ok(Some("duplicate"));
            }
        }
    }
    let db = commit::read_db(r, &commit::read_commit(r, &st.commit)?.db_root)?;
    let mut stored: BTreeMap<String, BTreeMap<String, Hash>> = BTreeMap::new();
    for (t, _) in &db.tables {
        let rows: BTreeMap<String, Hash> = table_entries(r, &db, t)?.into_iter().collect();
        if !rows.is_empty() {
            stored.insert(t.clone(), rows);
        }
    }
    original.retain(|_, rows| !rows.is_empty());
    let held = held_versions(r)?;
    let empty = BTreeMap::new();
    let names: BTreeSet<&String> = original.keys().chain(stored.keys()).collect();
    for t in names {
        let (o, s) = (original.get(t).unwrap_or(&empty), stored.get(t).unwrap_or(&empty));
        if t != SESSIONS {
            if o != s {
                return Ok(Some("table"));
            }
            continue;
        }
        if o.iter().any(|(id, h)| s.get(id) != Some(h)) {
            return Ok(Some("sessions"));
        }
        for (id, h) in s.iter().filter(|(id, _)| !o.contains_key(*id)) {
            let rebuilt = rebuild_synthetic(r, &held, id)?.map(|s| s.unattributed_record().and_then(|rec| rec.hash())).transpose()?;
            if rebuilt != Some(*h) {
                return Ok(Some("synthetic"));
            }
        }
    }
    let mut purged = Vec::new();
    prolly::scan(&StoreNodes(r), &st.purged, None, &mut |_, v| {
        purged.push(*v);
        ControlFlow::Continue(())
    })?;
    for h in purged {
        match r.object(&h)? {
            Some(o) if o.kind == ObjKind::RECORD && o.repr != Repr::Full => {}
            _ => return Ok(Some("purged-in-full")),
        }
    }
    Ok(None)
}

/// Open entries, and closed entries with the time that closed each.
pub(crate) type Ledger = (Vec<Pending>, Vec<(Pending, i64)>);

/// Open and closed entries of the state `LocalState::pending` leads to, a
/// J1 state or a state before J1 ([`AnyTrees`]; maintenance only).
pub(crate) fn pending_any(r: &dyn BackendRead) -> Result<Ledger> {
    let Some(t) = any_trees(r)? else { return Ok((Vec::new(), Vec::new())) };
    let open = entries(r, &t.open)?.into_iter().map(|(p, _)| p).collect();
    let closed = entries(r, &t.closed)?
        .into_iter()
        .filter_map(|(p, c)| c.map(|(at, _)| (p, at)))
        .collect();
    Ok((open, closed))
}

/// The pending entry, open or closed, a stored blob holds, if it is one.
pub(crate) fn stored_entry(bytes: &[u8]) -> Option<Pending> {
    Pending::decode(bytes).ok().map(|(p, _)| p)
}

/// The value of a detail part that is the event record of a 17 or a 20
/// (`0x00 ‖ 0x01 ‖ CE`): its reason dimensions, impact groups, and actors
/// as stored, for the purge scan.
pub(crate) fn event_record_value(part: &[u8]) -> Option<Value> {
    let ce_bytes = part.strip_prefix(&[EVENT_RECORD_TAG, EVENT_RECORD_V1][..])?;
    ce::decode(ce_bytes).ok()
}

/// Versions named by open `PurgeHeld` entries: dumps, packs, exports, and
/// snapshots show them masked ([`dump_store`] applies them). The holds of
/// a store replayed before J1 count too, until it is rebuilt.
pub fn held_versions(r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
    let mut out = BTreeSet::new();
    let Some(t) = any_trees(r)? else { return Ok(out) };
    for (p, _) in entries(r, &t.open)? {
        if p.kind == PendingKind::PurgeHeld {
            for d in &p.detail {
                out.insert(hash_of(d)?);
            }
        }
    }
    Ok(out)
}

/// The path a masked version is dumped to: the path its winning candidate
/// came from, or, for a header replay made that no file holds, the path
/// of its month (the time of the commit that first indexed it is its
/// `started_ms`).
fn dump_path(r: &dyn BackendRead, held: &Held, table: &str, id: &str, v: &Hash) -> Result<Option<String>> {
    if let Some(p) = path_of(r, table, id)? {
        return Ok(Some(p));
    }
    if table != SESSIONS || !replay_made(r, held, id, v)? {
        return Ok(None);
    }
    let started = first_seen(r, SESSIONS, id)?;
    let file = id.get(..12).ok_or(corrupt("session id is short"))?;
    Ok(Some(format!("db/{SESSIONS}/{}/{file}.vtx", dump::year_month(started))))
}

raw_pub! {
/// [`dump::dump_store`] with what replay knows: versions held by open
/// `PurgeHeld` entries are written as `masked` blocks, and masked versions
/// take the path their winning candidate came from ([`dump_path`]).
/// Public with `raw` only.
///
/// The held versions, the paths, the records, and the marker all come
/// from one snapshot; when the head or the replay state moved before the
/// marker is recorded, [`Error::Stale`] and no marker.
pub fn dump_store(b: &mut dyn Backend, root: &std::path::Path, layout: &dump::Layout) -> Result<dump::WriteReport> {
    let budget = b.estimate(&ChangeSize {
        local_changes: true,
        ..ChangeSize::default()
    })?;
    {
        let mut probe = b.begin(WriteClass::Normal, budget)?;
        let current = dump::dumped(&*probe)?.unwrap_or(dump::DumpMarker {
            commit: probe.head().commit,
            digest: Hash::ZERO,
        });
        dump::set_dumped(&mut *probe, &current)?;
    }
    let (report, marker, state_ptr) = {
        let s = b.snapshot()?;
        let held = held_versions(&*s)?;
        let mut paths: BTreeMap<Key, String> = BTreeMap::new();
        let head = s.head();
        if head.commit != Hash::ZERO {
            for item in dump::snapshot_items(&*s, &head.db_root)? {
                if (matches!(item.body, dump::Body::Masked(_)) || held.contains(&item.hash))
                    && let Some(p) = dump_path(&*s, &held, item.table(), item.id(), &item.hash)?
                {
                    paths.insert((item.table().to_owned(), item.id().to_owned()), p);
                }
            }
        }
        let held_fn = |h: &Hash| held.contains(h);
        let path_fn = |t: &str, id: &str| paths.get(&(t.to_owned(), id.to_owned())).cloned();
        let opts = dump::DumpOptions {
            layout,
            held: Some(&held_fn),
            masked_path: Some(&path_fn),
        };
        let (report, marker) = dump::dump_snapshot(&*s, root, &opts)?;
        (report, marker, s.local().pending)
    };
    let mut txn = b.begin(WriteClass::Normal, budget)?;
    let head = txn.head();
    if head.commit != marker.commit || txn.local().pending != state_ptr {
        return Err(Error::Stale);
    }
    if dump::dumped(&*txn)? == Some(marker) {
        return Ok(report);
    }
    dump::set_dumped(&mut *txn, &marker)?;
    txn.commit(head, Durability::Full)?;
    Ok(report)
}
}

/// The candidates of `(table, id)`: `(path, version)` by path ascending;
/// the first is the current state.
pub fn candidates(r: &dyn BackendRead, table: &str, id: &str) -> Result<Vec<(String, Hash)>> {
    let prefix = index_prefix(table, id);
    let end = prefix_end(&prefix);
    let mut out = Vec::new();
    let mut failed = None;
    r.kv_scan(INDEX, KeyRange::new(Some(&prefix), end.as_deref()), &mut |k, v| {
        let path = k.get(prefix.len()..).and_then(|p| std::str::from_utf8(p).ok());
        match (path, <[u8; 32]>::try_from(v)) {
            (Some(p), Ok(h)) => {
                out.push((p.to_owned(), Hash(h)));
                ScanStep::Continue
            }
            _ => {
                failed = Some(corrupt("candidate index entry"));
                ScanStep::Stop
            }
        }
    })?;
    failed.map_or(Ok(out), Err)
}

/// The path holding the current state of `(table, id)`: the `masked_path`
/// hook of [`dump::DumpOptions`] for masked versions.
pub fn path_of(r: &dyn BackendRead, table: &str, id: &str) -> Result<Option<String>> {
    Ok(candidates(r, table, id)?.into_iter().next().map(|(p, _)| p))
}

/// The records a path held the last time it was usable: `(id, version)`.
pub fn path_records(r: &dyn BackendRead, path: &str) -> Result<Vec<(String, Hash)>> {
    match state(r)? {
        Some(st) => ids_at(r, &st.paths, path),
        None => Ok(Vec::new()),
    }
}

fn ids_at(r: &dyn BackendRead, paths: &Hash, path: &str) -> Result<Vec<(String, Hash)>> {
    let mut prefix = path.as_bytes().to_vec();
    prefix.push(0);
    let mut out = Vec::new();
    scan_tree(r, paths, Some(&prefix), &mut |k, v| {
        let Some(id) = k.strip_prefix(prefix.as_slice()) else { return Ok(false) };
        out.push((text(id)?.to_owned(), *v));
        Ok(true)
    })?;
    Ok(out)
}

fn lookup(r: &dyn BackendRead, db: &DbRoot, table: &str, id: &str) -> Result<Option<Hash>> {
    match db.get(table) {
        Some(root) => prolly::get(&StoreNodes(r), &root, id.as_bytes()),
        None => Ok(None),
    }
}

/// Versions open `PurgeHeld` entries name, as replay sees them at one point
/// of a step.
type Held = BTreeSet<Hash>;

/// The content of record version `h`, or `None` when it cannot be read: it
/// is masked, or `held` names it (a version
/// under an open `PurgeHeld` is unreadable whether or not its bytes are
/// still here, as `guard::Version::Held`).
fn full_record(r: &dyn BackendRead, held: &Held, h: &Hash) -> Result<Option<Record>> {
    if held.contains(h) {
        return match r.object(h)? {
            Some(o) if o.kind == ObjKind::RECORD => Ok(None),
            _ => Err(corrupt("record version is missing")),
        };
    }
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::RECORD && o.repr == Repr::Full => Record::decode(&o.bytes).map(Some),
        Some(o) if o.kind == ObjKind::RECORD => Ok(None),
        _ => Err(corrupt("record version is missing")),
    }
}

/// Whether the header `(_sessions, id_hex)` at version `v` was made by
/// replay. A full version says so itself (its actor and derived nonces);
/// a masked one is rebuilt from authoritative history: the commit that
/// first indexed it and the changes indexed under that session in that
/// commit must give back the same id.
fn replay_made(r: &dyn BackendRead, held: &Held, id_hex: &str, v: &Hash) -> Result<bool> {
    if let Some(rec) = full_record(r, held, v)? {
        return Ok(Session::from_record(&rec).is_ok_and(|s| s.actor == UNATTRIBUTED_ACTOR));
    }
    Ok(rebuild_synthetic(r, held, id_hex)?.is_some())
}

/// The synthetic header `(_sessions, id_hex)` rebuilt from authoritative
/// history: the commit that first indexed it and the
/// changes indexed under that session in that commit; `None` when they do
/// not give back the same id.
fn rebuild_synthetic(r: &dyn BackendRead, held: &Held, id_hex: &str) -> Result<Option<Session>> {
    let Some(id) = systables::parse_hex(id_hex) else { return Ok(None) };
    let versions = history::history(r, SESSIONS, id_hex)?;
    let Some(first) = versions.iter().find(|x| x.version.is_some()) else { return Ok(None) };
    let Some(at) = history::commit_at(r, first.seq)? else { return Ok(None) };
    let mut touched = Vec::new();
    let mut deleted = Vec::new();
    for ch in history::session_changes(r, &id)? {
        if ch.seq != first.seq || (ch.table == SESSIONS && ch.id == id_hex) {
            continue;
        }
        if ch.old.is_none() && attribution_exempt(r, held, &ch.table, ch.new)? {
            continue;
        }
        if ch.new.is_some() {
            touched.push((ch.table, ch.id));
        } else {
            deleted.push((ch.table, ch.id));
        }
    }
    let Ok(s) = Session::unattributed(touched, deleted, at.time_ms) else { return Ok(None) };
    Ok(s.id().is_ok_and(|h| h == id).then_some(s))
}

/// The author a self-declaring system record names: `by` of an adoption,
/// `by_session` of a revert. A header cannot list such a record in its own
/// `touched` (the record's id depends on the header's id), so the record's
/// own history attribution goes to that session when its header is new in
/// the same commit. Whether it resolves anything is judged separately
/// ([`Judge`]).
fn author_of(r: &dyn BackendRead, held: &Held, table: &str, v: &Hash) -> Result<Option<Hash>> {
    if table != systables::ADOPTS_TABLE && table != systables::REVERTS_TABLE {
        return Ok(None);
    }
    let Some(rec) = full_record(r, held, v)? else { return Ok(None) };
    Ok(if table == systables::ADOPTS_TABLE {
        Adopt::from_record(&rec).ok().map(|a| a.by)
    } else {
        Revert::from_record(&rec).ok().map(|x| x.by_session)
    })
}

/// A new `_reports` row, or a new `_claims` row whose content can
/// be read and whose `kind` is `confirm`, is not an undeclared change.
/// The rule is `guard::excluded`, the one `guard::materialize` uses; a held
/// version is `guard::Version::Held` there, unreadable as here.
fn attribution_exempt(r: &dyn BackendRead, held: &Held, table: &str, new: Option<Hash>) -> Result<bool> {
    if table != systables::REPORTS_TABLE && table != systables::CLAIMS_TABLE {
        return Ok(false);
    }
    let after = match new {
        Some(v) => Some(match full_record(r, held, &v)? {
            Some(rec) => guard::Version::Full(rec),
            None => guard::Version::Masked(v),
        }),
        None => None,
    };
    Ok(guard::excluded(table, None, after.as_ref()))
}

fn ce_of(v: &Value) -> Result<Vec<u8>> {
    ce::encode(v).map_err(|e| Error::invalid(&e.to_string()))
}

// ---------------------------------------------------------------- adoptions and reverts

fn kind_code(k: AdoptKind) -> u8 {
    match k {
        AdoptKind::Write => 0,
        AdoptKind::Delete => 1,
    }
}

/// Engine time of the commit that first indexed `(table, id_hex)` on the
/// head's chain.
fn first_seen(r: &dyn BackendRead, table: &str, id_hex: &str) -> Result<i64> {
    let versions = history::history(r, table, id_hex)?;
    let seq = versions
        .iter()
        .find(|v| v.version.is_some())
        .map(|v| v.seq)
        .ok_or(corrupt("system record has no history"))?;
    Ok(history::commit_at(r, seq)?.ok_or(corrupt("history commit is not indexed"))?.time_ms)
}

struct AdoptRec {
    a: Adopt,
    id: Hash,
    first_ms: i64,
}

struct RevertRec {
    v: Revert,
    first_ms: i64,
}

/// Every decodable `_adopts` and `_reverts` record of one root, with the
/// time each first appeared. Cached while those two tables and the held
/// versions are unchanged.
struct Views {
    adopts_root: Option<Hash>,
    reverts_root: Option<Hash>,
    held: Held,
    adopts: Vec<AdoptRec>,
    reverts: Vec<RevertRec>,
}

fn table_records(r: &dyn BackendRead, held: &Held, root: Option<Hash>) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    if let Some(root) = root {
        scan_tree(r, &root, None, &mut |_, v| {
            if let Some(rec) = full_record(r, held, v)? {
                out.push(rec);
            }
            Ok(true)
        })?;
    }
    Ok(out)
}

impl Views {
    fn load(r: &dyn BackendRead, held: &Held, db: &DbRoot) -> Result<Views> {
        let adopts_root = db.get(systables::ADOPTS_TABLE);
        let reverts_root = db.get(systables::REVERTS_TABLE);
        let mut adopts = Vec::new();
        for rec in table_records(r, held, adopts_root)? {
            if let (Ok(a), Some(id)) = (Adopt::from_record(&rec), systables::parse_hex(&rec.id)) {
                let first_ms = first_seen(r, systables::ADOPTS_TABLE, &rec.id)?;
                adopts.push(AdoptRec { a, id, first_ms });
            }
        }
        let mut reverts = Vec::new();
        for rec in table_records(r, held, reverts_root)? {
            if let Ok(v) = Revert::from_record(&rec) {
                let first_ms = first_seen(r, systables::REVERTS_TABLE, &rec.id)?;
                reverts.push(RevertRec { v, first_ms });
            }
        }
        Ok(Views {
            adopts_root,
            reverts_root,
            held: held.clone(),
            adopts,
            reverts,
        })
    }
}

type Target = (Hash, u8, String, String, Option<String>);

fn target_of(a: &Adopt) -> Target {
    (a.from, kind_code(a.kind), a.table.clone(), a.id.clone(), a.field.clone())
}

/// Judges adoptions and reverts against one root.
/// An adoption counts for one event when all of these hold:
///
/// - structure: its `from` header is in the root and its `to` and `by`
///   headers are readable ordinary headers there;
/// - target: `(from, kind, table, id, field)` is the event's;
/// - time: it first appeared after the commit of the original event
///   ([`Pending::origin_ms`]; no adopting in the same step, and evidence
///   still valid when an entry is opened again still counts);
/// - destination: for `AmbiguousAttribution`, `to` is one of the
///   declarers;
/// - the [`AdoptPolicy`] allows it for the event.
///
/// Only adoptions that count drop the one their `supersedes` names; the
/// rest decides nothing. Two counting adoptions left with different `to`
/// are none. A revert counts when its `by_session` header is a readable
/// ordinary header, the reverted session is in the root, it first appeared
/// after the original event, and the policy allows it.
struct Judge<'a> {
    r: &'a dyn BackendRead,
    db: &'a DbRoot,
    policy: &'a dyn AdoptPolicy,
    adopts: Vec<&'a AdoptRec>,
    reverts: Vec<&'a RevertRec>,
}

impl<'a> Judge<'a> {
    fn real(r: &dyn BackendRead, held: &Held, db: &DbRoot, h: &Hash) -> Result<bool> {
        match lookup(r, db, SESSIONS, &h.to_hex())? {
            Some(v) => Ok(full_record(r, held, &v)?
                .and_then(|rec| Session::from_record(&rec).ok())
                .is_some_and(|s| s.actor != UNATTRIBUTED_ACTOR)),
            None => Ok(false),
        }
    }

    fn present(r: &dyn BackendRead, db: &DbRoot, h: &Hash) -> Result<bool> {
        Ok(lookup(r, db, SESSIONS, &h.to_hex())?.is_some())
    }

    fn new(r: &'a dyn BackendRead, db: &'a DbRoot, v: &'a Views, policy: &'a dyn AdoptPolicy) -> Result<Judge<'a>> {
        let held = &v.held;
        let mut adopts: Vec<&AdoptRec> = Vec::new();
        for a in &v.adopts {
            if Self::present(r, db, &a.a.from)? && Self::real(r, held, db, &a.a.to)? && Self::real(r, held, db, &a.a.by)? {
                adopts.push(a);
            }
        }
        let mut reverts = Vec::new();
        for x in &v.reverts {
            if Self::real(r, held, db, &x.v.by_session)? && Self::present(r, db, &x.v.session)? {
                reverts.push(x);
            }
        }
        Ok(Judge {
            r,
            db,
            policy,
            adopts,
            reverts,
        })
    }

    /// The one `to` the adoptions counting for `event` on `target` leave;
    /// `fits` is the destination check.
    fn adopted(&self, event: &Pending, target: &Target, fits: &dyn Fn(&Hash) -> bool) -> Option<Hash> {
        let counting: Vec<&AdoptRec> = self
            .adopts
            .iter()
            .copied()
            .filter(|a| {
                target_of(&a.a) == *target && a.first_ms > event.origin_ms && fits(&a.a.to) && self.policy.allows(&a.a, event)
            })
            .collect();
        let superseded: BTreeSet<Hash> = counting.iter().filter_map(|a| a.a.supersedes).collect();
        let tos: BTreeSet<Hash> = counting.iter().filter(|a| !superseded.contains(&a.id)).map(|a| a.a.to).collect();
        if tos.len() == 1 { tos.into_iter().next() } else { None }
    }

    fn reverted(&self, event: &Pending, session: &Hash) -> bool {
        self.reverts
            .iter()
            .any(|x| x.v.session == *session && x.first_ms > event.origin_ms && self.policy.allows_revert(&x.v, event))
    }

    /// Whether an entry of kind 1, 3, or 4 is resolved now.
    fn covered(&self, p: &Pending) -> Result<bool> {
        let from = match p.detail.first() {
            Some(d) => hash_of(d)?,
            None => return Ok(false),
        };
        let part = |i: usize| -> Result<String> { Ok(text(p.object.get(i).map_or(&[][..], Vec::as_slice))?.to_owned()) };
        match p.kind {
            PendingKind::UndeclaredDelete => {
                let (t, id) = (part(0)?, part(1)?);
                if systables::is_append_only(&t) {
                    return Ok(false);
                }
                Ok(self.adopted(p, &(from, 1, t, id, None), &|_| true).is_some())
            }
            PendingKind::Unattributed => {
                if self.reverted(p, &from) {
                    return Ok(true);
                }
                for d in p.detail.iter().skip(1) {
                    let (kind, t, id) = decode_target(d)?;
                    if kind == 1 && systables::is_append_only(&t) {
                        return Ok(false);
                    }
                    if self.adopted(p, &(from, kind, t, id, None), &|_| true).is_none() {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            PendingKind::AmbiguousAttribution => {
                let op = p.detail.get(1).and_then(|d| d.first().copied()).ok_or(corrupt("ambiguous entry has no operation"))?;
                let declarers: Vec<Hash> = p.detail.iter().skip(2).map(|d| hash_of(d)).collect::<Result<_>>()?;
                if !declarers.is_empty() && declarers.iter().all(|d| self.reverted(p, d)) {
                    return Ok(true);
                }
                let (t, id, field) = (part(0)?, part(1)?, part(2)?);
                let field = (!field.is_empty()).then_some(field);
                Ok(self.adopted(p, &(from, op, t, id, field), &|to| declarers.contains(to)).is_some())
            }
            _ => Ok(false),
        }
    }

    /// Whether a closed entry of kind 1 still describes the state (the key
    /// is still absent); kinds 3 and 4 always do.
    fn applies(&self, p: &Pending) -> Result<bool> {
        if p.kind != PendingKind::UndeclaredDelete {
            return Ok(true);
        }
        let (t, id) = (text(p.object.first().map_or(&[][..], Vec::as_slice))?, text(p.object.get(1).map_or(&[][..], Vec::as_slice))?);
        Ok(lookup(self.r, self.db, t, id)?.is_none())
    }
}

// ---------------------------------------------------------------- the transaction state

#[derive(Default)]
struct Edits {
    open: BTreeMap<Vec<u8>, Option<Hash>>,
    closed: BTreeMap<Vec<u8>, Option<Hash>>,
    purged: BTreeMap<Vec<u8>, Option<Hash>>,
    opened: Vec<Hash>,
    closed_ids: Vec<Hash>,
    reopened: Vec<(Hash, Hash)>,
}

struct Live {
    id_len: usize,
    config: Hash,
    cursor: Vec<u8>,
    commit: Hash,
    time: Option<i64>,
    files: Hash,
    paths: Hash,
    open_root: Hash,
    closed: Hash,
    purged: Hash,
    gate: Hash,
    open: BTreeMap<Hash, Pending>,
    by_object: BTreeMap<(u8, Vec<Vec<u8>>), Hash>,
    /// Closed entries an adoption or revert closed: id to (entry, close time).
    revivable: BTreeMap<Hash, (Pending, i64)>,
    views: Option<Views>,
    /// Records this load already encoded and stored: `(table, id)` → the
    /// fields and the version. A file read again with the same fields
    /// gives the same bytes and hash, already stored.
    encoded: EncodedCache,
    /// The raw rows of the four control tables at `commit`, read once per
    /// load and kept up to date with each step's changes.
    controls: Option<guard::Snapshot>,
    /// A15: the latest first-parent step with each Snapshot seal's
    /// `db_root`, found once per load.
    seal_steps: BTreeMap<Hash, Option<u64>>,
    /// The load set a draft line aside: publishing a new state drops the
    /// local gate of that line ([`Switch::Drop`]).
    drop_local: bool,
}

type EncodedCache = std::collections::HashMap<(String, String), (Vec<record::Field>, Hash)>;

fn watched(kind: PendingKind) -> bool {
    matches!(
        kind,
        PendingKind::UndeclaredDelete | PendingKind::Unattributed | PendingKind::AmbiguousAttribution
    )
}

impl Live {
    fn load(r: &dyn BackendRead, prior: Option<&ReplayState>, id_len: usize, config: Hash) -> Result<Live> {
        let empty = prolly::empty_root();
        let mut live = Live {
            id_len,
            config,
            cursor: Vec::new(),
            commit: Hash::ZERO,
            time: None,
            files: empty,
            paths: empty,
            open_root: empty,
            closed: empty,
            purged: empty,
            gate: empty,
            open: BTreeMap::new(),
            by_object: BTreeMap::new(),
            revivable: BTreeMap::new(),
            views: None,
            encoded: EncodedCache::new(),
            controls: None,
            seal_steps: BTreeMap::new(),
            drop_local: false,
        };
        let Some(st) = prior else { return Ok(live) };
        live.cursor = st.cursor.clone();
        live.commit = st.commit;
        live.time = Some(commit::read_commit(r, &st.commit)?.time_ms);
        live.files = st.files;
        live.paths = st.paths;
        live.open_root = st.open;
        live.closed = st.closed;
        live.purged = st.purged;
        live.gate = st.gate;
        for (p, closed) in entries(r, &st.open)? {
            if closed.is_some() {
                return Err(corrupt("a closed entry is in the open tree"));
            }
            let id = p.id();
            if p.kind.persistent() {
                live.by_object.insert((p.kind.code(), p.object.clone()), id);
            }
            live.open.insert(id, p);
        }
        for (p, closed) in entries(r, &st.closed)? {
            match closed {
                Some((t, true)) => {
                    live.revivable.insert(p.id(), (p, t));
                }
                Some(_) => {}
                None => return Err(corrupt("an open entry is in the closed tree")),
            }
        }
        Ok(live)
    }

    fn state(&self) -> Result<ReplayState> {
        Ok(J1State {
            id_len: u8::try_from(self.id_len).map_err(|_| Error::invalid("git id length"))?,
            cursor: self.cursor.clone(),
            commit: self.commit,
            rule_version: RULE_VERSION,
            config: self.config,
            files: self.files,
            paths: self.paths,
            open: self.open_root,
            closed: self.closed,
            purged: self.purged,
            gate: self.gate,
        })
    }

    /// Stores the state as it is now and points the pending set and the
    /// replay cursor at it, in `txn` ([`crate::j1_step::stage`] with no
    /// edit: the gate is already written).
    fn publish(&self, txn: &mut dyn BackendTxn) -> Result<Hash> {
        let mut st = self.state()?;
        let staged = crate::j1_step::stage(txn, &crate::j1_step::GateEdits::default(), &mut st)?;
        // A load that set a draft line aside drops that line's local gate.
        let switch = LineSwitch::open(if self.drop_local { Switch::Drop } else { Switch::Off });
        set_state_keeping_roots(txn, staged.state)?;
        drop(switch);
        txn.set_local(LocalChange::SetReplayCursor(Some(staged.cursor)))?;
        Ok(staged.state)
    }

    fn open_id(&self, kind: PendingKind, object: &[Vec<u8>]) -> Option<Hash> {
        self.by_object.get(&(kind.code(), object.to_vec())).copied()
    }

    /// Versions the open `PurgeHeld` entries name now ([`held_versions`]
    /// of this transaction's entries).
    fn held(&self) -> Result<Held> {
        let mut out = Held::new();
        for p in self.open.values().filter(|p| p.kind == PendingKind::PurgeHeld) {
            for d in &p.detail {
                out.insert(hash_of(d)?);
            }
        }
        Ok(out)
    }

    fn raise(
        &mut self,
        txn: &mut dyn BackendTxn,
        ed: &mut Edits,
        kind: PendingKind,
        object: Vec<Vec<u8>>,
        detail: Vec<Vec<u8>>,
        now: i64,
    ) -> Result<Hash> {
        let p = Pending {
            kind,
            first_ms: now,
            origin_ms: now,
            object,
            detail,
        };
        self.open_entry(txn, ed, p)
    }

    /// Opens `p`, or, for a kind found again by its object, updates the
    /// diagnostics of the entry already open.
    fn open_entry(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, p: Pending) -> Result<Hash> {
        if p.kind.persistent()
            && let Some(id) = self.open_id(p.kind, &p.object)
        {
            if let Some(o) = self.open.get_mut(&id)
                && o.detail != p.detail
            {
                o.detail = p.detail;
                let h = txn.put_object(ObjKind::BLOB, &o.encode(None))?;
                ed.open.insert(id.0.to_vec(), Some(h));
            }
            return Ok(id);
        }
        let id = p.id();
        let h = txn.put_object(ObjKind::BLOB, &p.encode(None))?;
        ed.open.insert(id.0.to_vec(), Some(h));
        ed.opened.push(id);
        if p.kind.persistent() {
            self.by_object.insert((p.kind.code(), p.object.clone()), id);
        }
        self.open.insert(id, p);
        Ok(id)
    }

    fn settle(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, kind: PendingKind, object: &[Vec<u8>], now: i64) -> Result<bool> {
        let Some(id) = self.open_id(kind, object) else { return Ok(false) };
        self.settle_id(txn, ed, id, now, false)?;
        Ok(true)
    }

    /// Closes an open entry; `revivable` when an adoption or revert closed
    /// it (it opens again if that cover goes away).
    fn settle_id(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, id: Hash, now: i64, revivable: bool) -> Result<()> {
        let Some(p) = self.open.remove(&id) else { return Ok(()) };
        if p.kind.persistent() {
            self.by_object.remove(&(p.kind.code(), p.object.clone()));
        }
        let h = txn.put_object(ObjKind::BLOB, &p.encode(Some((now, revivable))))?;
        ed.open.insert(id.0.to_vec(), None);
        ed.closed.insert(id.0.to_vec(), Some(h));
        ed.closed_ids.push(id);
        if revivable {
            self.revivable.insert(id, (p, now));
        }
        Ok(())
    }

    /// The cover of a closed entry is gone: the old entry stays closed (no
    /// longer revivable) and the same event opens under a new id; it keeps
    /// the time of the original event ([`Pending::origin_ms`]).
    fn revive(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, id: Hash, now: i64) -> Result<Option<Hash>> {
        let Some((p, closed_ms)) = self.revivable.remove(&id) else { return Ok(None) };
        let h = txn.put_object(ObjKind::BLOB, &p.encode(Some((closed_ms, false))))?;
        ed.closed.insert(id.0.to_vec(), Some(h));
        let again = Pending { first_ms: now, ..p };
        let new = self.open_entry(txn, ed, again)?;
        ed.reopened.push((id, new));
        Ok(Some(new))
    }

    /// A 17, 18, or 20 closed because nothing of its
    /// event remained (kept revivable) opens again when this step brings
    /// back a version the event wrote: the old id stays closed, the new one
    /// keeps the time of the event ([`Pending::origin_ms`]).
    fn j1_recur(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, changed: &BTreeMap<Key, KeyChange>, db: &DbRoot, now: i64) -> Result<()> {
        let mut back = Vec::new();
        for (id, (p, closed_ms)) in &self.revivable {
            if !matches!(p.kind, PendingKind::GuardUnconfirmed | PendingKind::GrantExceeded | PendingKind::GuardRejected) || *closed_ms >= now {
                continue;
            }
            let keys = key_parts(&p.detail);
            if !keys.is_empty() && detail_touched(changed, keys)? && impact_remains(&*txn, db, keys)? {
                back.push(*id);
            }
        }
        for id in back {
            self.revive(txn, ed, id, now)?;
        }
        Ok(())
    }

    /// Closed entries of `kind` about `object` can no longer open again (a
    /// deleted key is back: that deletion is over for good).
    fn retire(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, kind: PendingKind, object: &[Vec<u8>]) -> Result<()> {
        let ids: Vec<Hash> = self
            .revivable
            .iter()
            .filter(|(_, (p, _))| p.kind == kind && p.object == object)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some((p, closed_ms)) = self.revivable.remove(&id) {
                let h = txn.put_object(ObjKind::BLOB, &p.encode(Some((closed_ms, false))))?;
                ed.closed.insert(id.0.to_vec(), Some(h));
            }
        }
        Ok(())
    }

    /// Opens a J1 entry (16 to 21) whose object [`j1_pending`] checks, or
    /// finds the one open for a persistent object.
    fn raise_j1(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, object: j1_pending::Object, detail: Vec<Vec<u8>>, now: i64) -> Result<Hash> {
        let case = j1_pending::Case::new(object.kind(), now, now, object)?;
        let kind = PendingKind::from_code(case.kind.code()).ok_or(corrupt("a J1 kind replay does not know"))?;
        let parts = case.object.parts();
        // A 16 that closed because its instance held (kept revivable) and is
        // violated again is the same instance: it opens under a new id that
        // keeps the time of the first violation.
        if kind == PendingKind::Invariant && self.open_id(kind, &parts).is_none() {
            let earlier = self.revivable.iter().find(|(_, (p, at))| p.kind == kind && p.object == parts && *at < now).map(|(id, _)| *id);
            if let Some(id) = earlier
                && let Some(new) = self.revive(txn, ed, id, now)?
            {
                return Ok(new);
            }
        }
        self.raise(txn, ed, kind, parts, detail, now)
    }

    /// Closes the open J1 entry `id` when [`j1_pending::Ledger::relieve`]
    /// says `relief` closes it at `now` (a later step only); the entry
    /// cannot open again under that id. `revivable`: the same event may
    /// open again under a new id ([`Live::j1_recur`], a 16 violated again
    /// in [`Live::raise_j1`]); only a close because the impact went or the
    /// instance held is.
    fn relieve_j1(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, id: Hash, relief: &j1_pending::Relief, now: i64, revivable: bool) -> Result<bool> {
        let Some(p) = self.open.get(&id) else { return Ok(false) };
        let kind = p.kind.j1().ok_or(corrupt("not a J1 pending kind"))?;
        let case = j1_pending::Case::new(kind, p.first_ms, p.origin_ms, j1_pending::Object::parse(kind, &p.object)?)?;
        if case.id() != id {
            return Err(corrupt("a J1 pending id differs from j1_pending's"));
        }
        let mut book = j1_pending::Ledger::new();
        book.open(case)?;
        if !book.relieve(id, relief, now)? {
            return Ok(false);
        }
        self.settle_id(txn, ed, id, now, revivable)?;
        Ok(true)
    }

    /// Re-judges every open and revivable entry of kinds 1, 3, and 4
    /// against the new root: covered open ones close, uncovered revivable
    /// ones open again.
    fn judge(&mut self, txn: &mut dyn BackendTxn, ed: &mut Edits, db: &DbRoot, policy: &dyn AdoptPolicy, now: i64) -> Result<()> {
        let any = self.open.values().any(|p| watched(p.kind)) || self.revivable.values().any(|(p, _)| watched(p.kind));
        if !any {
            return Ok(());
        }
        let held = self.held()?;
        let stale = self.views.as_ref().is_none_or(|v| {
            v.adopts_root != db.get(systables::ADOPTS_TABLE)
                || v.reverts_root != db.get(systables::REVERTS_TABLE)
                || v.held != held
        });
        if stale {
            self.views = Some(Views::load(&*txn, &held, db)?);
        }
        let (close, reopen) = {
            let Some(views) = &self.views else { return Ok(()) };
            let j = Judge::new(&*txn, db, views, policy)?;
            let mut close = Vec::new();
            for (id, p) in &self.open {
                if watched(p.kind) && j.covered(p)? {
                    close.push(*id);
                }
            }
            let mut reopen = Vec::new();
            for (id, (p, _)) in self.revivable.iter().filter(|(_, (p, _))| watched(p.kind)) {
                if !j.covered(p)? && j.applies(p)? {
                    reopen.push(*id);
                }
            }
            (close, reopen)
        };
        for id in reopen {
            self.revive(txn, ed, id, now)?;
        }
        for id in close {
            self.settle_id(txn, ed, id, now, true)?;
        }
        Ok(())
    }
}

fn encode_target(kind: u8, table: &str, id: &str) -> Vec<u8> {
    let mut out = vec![kind];
    put_bytes(&mut out, table.as_bytes());
    out.extend_from_slice(id.as_bytes());
    out
}

fn decode_target(b: &[u8]) -> Result<(u8, String, String)> {
    let mut r = Rd::new(b);
    let kind = r.byte()?;
    let table = text(r.bytes()?)?.to_owned();
    let id = text(b.get(r.pos..).unwrap_or_default())?.to_owned();
    Ok((kind, table, id))
}

fn apply_tree(txn: &mut dyn BackendTxn, root: &Hash, edits: &BTreeMap<Vec<u8>, Option<Hash>>) -> Result<Hash> {
    let up = prolly::apply(&StoreNodes(&*txn), root, edits)?;
    write_made_nodes(txn, &up.nodes)?;
    Ok(up.root)
}

/// Encoded records: the object bytes and the record hash, `None` for a
/// record that does not encode.
type Encoded = Vec<Option<(Vec<u8>, Hash)>>;

/// Thread count for [`encode_records`] in `load_git`; 0: the machine's,
/// at most 8.
static ENCODE_THREADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

raw_pub! {
/// Sets the thread count of the parallel record encoding of `load_git`
/// (0: the machine's, at most 8), for tests that compare thread counts.
/// Public with `raw` only.
#[doc(hidden)]
pub fn set_encode_threads(n: usize) {
    ENCODE_THREADS.store(n, std::sync::atomic::Ordering::Relaxed);
}
}

fn encode_threads() -> usize {
    match ENCODE_THREADS.load(std::sync::atomic::Ordering::Relaxed) {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get()).min(8),
        n => n,
    }
}

/// [`Record::encode_with`] under the default limits of every record, in
/// order, on up to `threads` threads (it is a pure function). Contiguous
/// runs go to the threads and are joined in order; `None` when a thread
/// fails or the count differs.
#[doc(hidden)]
#[must_use]
pub fn encode_records(recs: &[Record], threads: usize) -> Option<Encoded> {
    fn one(r: &Record) -> Option<(Vec<u8>, Hash)> {
        r.encode_with(&record::Limits::default()).ok()
    }
    if threads < 2 || recs.len() < 2 {
        return Some(recs.iter().map(one).collect());
    }
    let per = recs.len().div_ceil(threads);
    let out: Option<Encoded> = std::thread::scope(|s| {
        let handles: Vec<_> = recs.chunks(per).map(|c| s.spawn(move || c.iter().map(one).collect::<Encoded>())).collect();
        let mut out = Vec::with_capacity(recs.len());
        for h in handles {
            out.extend(h.join().ok()?);
        }
        Some(out)
    });
    out.filter(|o| o.len() == recs.len())
}

/// Records a step encodes ahead on several threads when its usable files
/// hold at least this many live records outside `_sessions` (a root
/// commit; a step of a few hundred records stays on one thread).
const PARALLEL_ENCODE: usize = 1024;

/// The encodings of the live records of every usable file of `changes`
/// (by change, then by record; `None` where the file or record is left to
/// [`load_file`]), made ahead on several threads. Empty below
/// [`PARALLEL_ENCODE`] records, or with `F` or `E` in `CRETULA_OFF`.
fn encode_ahead(changes: &[PathChange], cache: &EncodedCache) -> Vec<Option<Encoded>> {
    if record::speed_off('E') || record::speed_off('F') {
        return Vec::new();
    }
    let mut recs = Vec::new();
    let mut slots: Vec<Option<Vec<Option<usize>>>> = Vec::with_capacity(changes.len());
    for ch in changes {
        let PathRead::Usable { file, .. } = &ch.read else {
            slots.push(None);
            continue;
        };
        let table = &file.dump.table;
        if table == SESSIONS {
            slots.push(None);
            continue;
        }
        let mut s = Vec::with_capacity(file.dump.records.len());
        for rec in &file.dump.records {
            match rec {
                vtx::Record::Live { id, fields } if !cache.get(&(table.clone(), id.clone())).is_some_and(|(f, _)| f == fields) => {
                    s.push(Some(recs.len()));
                    recs.push(Record {
                        table: table.clone(),
                        id: id.clone(),
                        fields: fields.clone(),
                    });
                }
                _ => s.push(None),
            }
        }
        slots.push(Some(s));
    }
    if recs.len() < PARALLEL_ENCODE {
        return Vec::new();
    }
    let Some(mut done) = encode_records(&recs, encode_threads()) else { return Vec::new() };
    slots
        .into_iter()
        .map(|s| s.map(|s| s.into_iter().map(|i| i.and_then(|i| done.get_mut(i).and_then(Option::take))).collect()))
        .collect()
}

// ---------------------------------------------------------------- one commit

struct KeyChange {
    old: Option<Hash>,
    new: Option<Hash>,
    same_winner: bool,
}

type Key = (String, String);

fn key_object(k: &Key) -> Vec<Vec<u8>> {
    vec![k.0.as_bytes().to_vec(), k.1.as_bytes().to_vec()]
}

/// Whether a `_sessions` record of a file is a forgery: a synthetic header
/// the state does not hold, or another version of a header replay made.
fn forged_header(r: &dyn BackendRead, held: &Held, old_db: &DbRoot, id: &str, h: &Hash, synthetic_actor: bool) -> Result<bool> {
    let known = lookup(r, old_db, SESSIONS, id)?;
    if synthetic_actor && known != Some(*h) {
        return Ok(true);
    }
    match known {
        Some(k) if k != *h => replay_made(r, held, id, &k),
        _ => Ok(false),
    }
}

/// The records of a usable file, stored; `Err(reason)` when the file must
/// count as bad after all (a record that does not encode, a forged
/// header).
fn load_file(
    txn: &mut dyn BackendTxn,
    held: &Held,
    file: &ParsedFile,
    old_db: &DbRoot,
    cache: &mut EncodedCache,
    mut ahead: Option<Encoded>,
) -> Result<std::result::Result<Vec<(String, Hash)>, String>> {
    let _t = probe::span(Seg::Encode);
    let one_hash = !record::speed_off('E');
    let table = &file.dump.table;
    let mut out = Vec::with_capacity(file.dump.records.len());
    for (i, rec) in file.dump.records.iter().enumerate() {
        match rec {
            vtx::Record::Live { id, fields } => {
                // Headers always go through the forgery check below.
                if table != SESSIONS
                    && let Some((f, h)) = cache.get(&(table.clone(), id.clone()))
                    && f == fields
                {
                    out.push((id.clone(), *h));
                    continue;
                }
                let r = Record {
                    table: table.clone(),
                    id: id.clone(),
                    fields: fields.clone(),
                };
                // One encoding gives the bytes and the record hash; with `E`
                // in `CRETULA_OFF` the store hashes again.
                let (bytes, known) = match ahead.as_mut().and_then(|a| a.get_mut(i)).and_then(Option::take) {
                    Some((b, h)) => (b, Some(h)),
                    None if one_hash => match r.encode_with(&record::Limits::default()) {
                        Ok((b, h)) => (b, Some(h)),
                        Err(_) => return Ok(Err("record".to_owned())),
                    },
                    None => match r.encode() {
                        Ok(b) => (b, None),
                        Err(_) => return Ok(Err("record".to_owned())),
                    },
                };
                if table == SESSIONS {
                    let h = match known {
                        Some(h) => h,
                        None => record::hash_full(&bytes)?,
                    };
                    let synthetic = matches!(r.field("actor"), Some(Value::Str(a)) if a == UNATTRIBUTED_ACTOR);
                    if forged_header(&*txn, held, old_db, id, &h, synthetic)? {
                        return Ok(Err("forged-header".to_owned()));
                    }
                }
                let h = match known {
                    Some(h) => txn.put_known(ObjKind::RECORD, &bytes, &h)?,
                    None => txn.put_object(ObjKind::RECORD, &bytes)?,
                };
                if table != SESSIONS {
                    cache.insert((table.clone(), id.clone()), (fields.clone(), h));
                }
                out.push((id.clone(), h));
            }
            vtx::Record::Masked { id, leaves, .. } => {
                let mut fields = Vec::with_capacity(leaves.len());
                for l in leaves {
                    match systables::parse_hex(&l.hash) {
                        Some(h) => fields.push((l.name.clone(), h)),
                        None => return Ok(Err("record".to_owned())),
                    }
                }
                let m = Masked {
                    table: table.clone(),
                    id: id.clone(),
                    fields,
                };
                let Ok(bytes) = m.encode() else { return Ok(Err("record".to_owned())) };
                let h = m.hash();
                if table == SESSIONS && forged_header(&*txn, held, old_db, id, &h, false)? {
                    return Ok(Err("forged-header".to_owned()));
                }
                // A masked trust, rule, or evidence row stands only for a
                // version the store already holds: a new one
                // grading can never read would pull the whole store down.
                const GUARDED: [&str; 5] = [
                    crate::grade::ACTORS_TABLE,
                    crate::grade::POLICY_TABLE,
                    systables::CLAIMS_TABLE,
                    systables::BATCHES_TABLE,
                    systables::SEALS_TABLE,
                ];
                let known = txn.object(&h)?.is_some();
                if !known && GUARDED.contains(&table.as_str()) {
                    return Ok(Err("masked-system".to_owned()));
                }
                if !known {
                    txn.put_masked(ObjKind::RECORD, &bytes, &h)?;
                }
                out.push((id.clone(), h));
            }
        }
    }
    Ok(Ok(out))
}

#[allow(clippy::too_many_arguments)]
fn mark_bad(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    files: &mut BTreeMap<Vec<u8>, Option<Hash>>,
    path: &[u8],
    blob_id: &[u8],
    reason: &str,
    now: i64,
) -> Result<()> {
    let key = file_key(path);
    let last_usable = match prolly::get(&StoreNodes(&*txn), &live.files, &key)? {
        Some(h) => FileEntry::decode(&blob(&*txn, &h)?)?.last_usable,
        None => None,
    };
    let e = FileEntry {
        usable: false,
        blob: blob_id.to_vec(),
        last_usable,
    };
    files.insert(key, Some(txn.put_object(ObjKind::BLOB, &e.encode())?));
    live.raise(
        txn,
        ed,
        PendingKind::Unparseable,
        vec![path.to_vec()],
        vec![blob_id.to_vec(), reason.as_bytes().to_vec()],
        now,
    )?;
    Ok(())
}

fn seen_commitment(r: &dyn BackendRead, t: &str, id: &str, field: &str, vc: &Hash) -> Result<bool> {
    let writes = history::path_writes(r, t, id, &history::Path::Field(field.to_owned()))?;
    Ok(writes.iter().any(|w| w.before == Some(*vc) || w.after == Some(*vc)))
}

fn nonce_object(sub: u8, t: &str, id: &str, field: &str) -> Vec<Vec<u8>> {
    vec![vec![sub], t.as_bytes().to_vec(), id.as_bytes().to_vec(), field.as_bytes().to_vec()]
}

/// Nonce check for one record kept at the same winning path. Removing a
/// field closes nothing (the nonce it exposed stays exposed); a field
/// added back is a normal write, except that taking back the nonce a
/// `Reused` names keeps that entry open.
#[allow(clippy::too_many_arguments)]
fn nonce_check(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    t: &str,
    id: &str,
    old: &Record,
    new: &Record,
    now: i64,
) -> Result<()> {
    for nf in &new.fields {
        let reused = nonce_object(REUSED, t, id, &nf.name);
        let reissued = nonce_object(REISSUED, t, id, &nf.name);
        let Some(of) = old.fields.iter().find(|f| f.name == nf.name) else {
            let keeps = live
                .open_id(PendingKind::NonceMismatch, &reused)
                .and_then(|i| live.open.get(&i))
                .is_some_and(|p| p.detail.first().map(Vec::as_slice) == Some(&nf.nonce[..]));
            if !keeps {
                live.settle(txn, ed, PendingKind::NonceMismatch, &reused, now)?;
            }
            live.settle(txn, ed, PendingKind::NonceMismatch, &reissued, now)?;
            continue;
        };
        let nce = ce_of(&nf.value)?;
        let same_ce = ce_of(&of.value)? == nce;
        match (of.nonce == nf.nonce, same_ce) {
            (true, true) => {}
            (true, false) => {
                live.raise(txn, ed, PendingKind::NonceMismatch, reused, vec![nf.nonce.to_vec()], now)?;
            }
            (false, true) => {
                if live.settle(txn, ed, PendingKind::NonceMismatch, &reused, now)? {
                    continue;
                }
                let vc = hashing::vcommit(&nf.nonce, &nce);
                if seen_commitment(&*txn, t, id, &nf.name, &vc)? {
                    live.settle(txn, ed, PendingKind::NonceMismatch, &reissued, now)?;
                } else {
                    live.raise(txn, ed, PendingKind::NonceMismatch, reissued, vec![nf.nonce.to_vec()], now)?;
                }
            }
            (false, false) => {
                live.settle(txn, ed, PendingKind::NonceMismatch, &reused, now)?;
                live.settle(txn, ed, PendingKind::NonceMismatch, &reissued, now)?;
            }
        }
    }
    Ok(())
}

fn settle_record_nonces(txn: &mut dyn BackendTxn, live: &mut Live, ed: &mut Edits, k: &Key, now: i64) -> Result<()> {
    let ids: Vec<Hash> = live
        .open
        .iter()
        .filter(|(_, p)| {
            p.kind == PendingKind::NonceMismatch
                && p.object.get(1).map(Vec::as_slice) == Some(k.0.as_bytes())
                && p.object.get(2).map(Vec::as_slice) == Some(k.1.as_bytes())
        })
        .map(|(id, _)| *id)
        .collect();
    for id in ids {
        live.settle_id(txn, ed, id, now, false)?;
    }
    Ok(())
}

pub(crate) fn rebuild_history(txn: &mut dyn BackendTxn) -> Result<()> {
    for kv in history::TABLES {
        let mut keys = Vec::new();
        txn.kv_scan(kv, KeyRange::all(), &mut |k, _| {
            keys.push(k.to_vec());
            ScanStep::Continue
        })?;
        for k in keys {
            txn.kv_del(kv, &k)?;
        }
    }
    let mut out = Vec::new();
    HistoryBuilder.rebuild(&*txn, &mut |kv, k, v| {
        out.push((kv, k.to_vec(), v.to_vec()));
        Ok(())
    })?;
    for (kv, k, v) in out {
        txn.kv_put(kv, &k, &v)?;
    }
    Ok(())
}

/// Masks one stored full version; the only place replay masks anything.
/// A stored record version, masked now or before, joins `purged` (it
/// stays reachable, so its full text loaded again later stays masked).
/// `false` when the store does not hold the version.
fn mask_version(txn: &mut dyn BackendTxn, h: &Hash, step: &mut StepReport, purged: &mut BTreeMap<Vec<u8>, Option<Hash>>) -> Result<bool> {
    match txn.object(h)? {
        Some(o) if o.kind == ObjKind::RECORD && o.repr == Repr::Full => {
            let masked = record::mask_bytes(&o.bytes)?;
            txn.mask_object(h, &masked)?;
            step.masked.push(*h);
            purged.insert(h.0.to_vec(), Some(*h));
            Ok(true)
        }
        Some(o) => {
            if o.kind == ObjKind::RECORD {
                purged.insert(h.0.to_vec(), Some(*h));
            }
            Ok(true)
        }
        None => {
            step.not_stored.push(*h);
            Ok(false)
        }
    }
}

/// Upper bound of the rounds of [judge_revealed] in one step.
const MAX_REVEAL_ROUNDS: usize = 1 << 16;

/// How one target of a hold that masks reads before it is masked.
enum Probe {
    /// A full record of the target's own table and id: mask it.
    Mask,
    /// Already masked as a version of the target's own table and id.
    Done,
    /// Another record, another table or id, or another object kind.
    Mismatch,
    /// Not in the store.
    NotStored,
    /// The read failed or the stored bytes do not decode.
    Unreadable,
}

fn probe_target(r: &dyn BackendRead, table: &str, id: &str, h: &Hash) -> Probe {
    let fault = inject::target(h);
    let o = match r.object(h) {
        _ if fault == Some(inject::TargetFault::Read) => return Probe::Unreadable,
        Ok(Some(o)) => o,
        Ok(None) => return Probe::NotStored,
        Err(_) => return Probe::Unreadable,
    };
    if o.kind != ObjKind::RECORD {
        return Probe::Mismatch;
    }
    let bytes: &[u8] = if fault == Some(inject::TargetFault::Garbage) { &[0xff, 0xff, 0xff] } else { &o.bytes };
    let (key, full) = match o.repr {
        Repr::Full => (Record::decode(bytes).map(|rec| (rec.table, rec.id)), true),
        Repr::Masked => (Masked::decode(bytes).map(|m| (m.table, m.id)), false),
    };
    match key {
        Err(_) => Probe::Unreadable,
        Ok((t, i)) if t == table && i == id => {
            if full {
                Probe::Mask
            } else {
                Probe::Done
            }
        }
        Ok(_) => Probe::Mismatch,
    }
}

/// Report code of a hold kept open because a retraction that may release
/// it cannot be settled in this step (`e8-step-11`).
const RETRACT_IN_DOUBT: &str = "retract-in-doubt";

/// One stored version of an owner retraction a step has read in full.
struct RetractVersion {
    actor: String,
    session: Hash,
    /// The key its own signature verifies under, if it does.
    signer: Option<crate::evidence::PublicKey>,
}

/// What the formal replay knows of retractions within one step
/// (`e8-step-11`): the step-before trust view, the sessions the marks in
/// force after the step revert, and every retraction version the step
/// read in full, by the `purge` it names, kept across reveal rounds
/// whether or not that `purge` is open yet or the version is still at the
/// head.
struct Reveal {
    view: Option<TrustView>,
    reverted: BTreeSet<Hash>,
    /// A `_reverts` mark in force cannot be read: any session may be
    /// reverted.
    unknown: bool,
    /// By the `purge` retracted, then `(claim_id, record hash)`.
    retracts: BTreeMap<Hash, BTreeMap<(Hash, Hash), RetractVersion>>,
    /// Revealed versions already checked against main's history this step.
    verified: BTreeSet<Hash>,
}

impl Reveal {
    fn new(outcome: &j1_step::StepOutcome) -> Reveal {
        let (reverted, unknown) = j1_step::reverted_by(&outcome.marks_after);
        Reveal {
            view: outcome.evidence.trust().cloned(),
            reverted,
            unknown,
            retracts: BTreeMap::new(),
            verified: BTreeSet::new(),
        }
    }

    /// Keeps every well-formed retraction among `recs`, each version on
    /// its own signature.
    fn add<'a>(&mut self, recs: impl IntoIterator<Item = &'a Record>) -> Result<()> {
        for rec in recs {
            if rec.table != systables::CLAIMS_TABLE {
                continue;
            }
            let Ok(c) = SignedClaim::from_record(rec) else { continue };
            let Some(target) = c.claim.retract_target() else { continue };
            let Ok(id) = c.claim.id() else { continue };
            let signer = match (&c.sig, c.verify_sig()) {
                (Some(g), Ok(true)) => Some(g.key().clone()),
                _ => None,
            };
            self.retracts.entry(target).or_default().entry((id, rec.hash()?)).or_insert(RetractVersion {
                actor: c.claim.actor.clone(),
                session: c.claim.session,
                signer,
            });
        }
        Ok(())
    }

    /// The retractions that release one of `purges`, one per `claim_id`,
    /// and the `purges` left in doubt. Each version is checked on its own
    /// (owner, a counting first stamp at `gate`, a session not reverted, a
    /// signature that verifies under a key that may sign for the owner in
    /// the step-before view) before versions of one id are taken as one:
    /// the id releases when every version that verifies does so under a
    /// key that may sign, and leaves the `purge` in doubt when only some
    /// do, or when a mark in force cannot be read. A stamp is never read
    /// as the stamp of one version rather than another.
    fn judge(&self, r: &dyn BackendRead, gate: &Hash, purges: &BTreeSet<Hash>) -> Result<(Vec<RetractFact>, BTreeSet<Hash>)> {
        let mut facts = Vec::new();
        let mut doubt = BTreeSet::new();
        let Some(view) = &self.view else { return Ok((facts, doubt)) };
        for p in purges {
            let Some(versions) = self.retracts.get(p) else { continue };
            let mut by_id: BTreeMap<Hash, Vec<&RetractVersion>> = BTreeMap::new();
            for ((id, _), v) in versions {
                by_id.entry(*id).or_default().push(v);
            }
            for (id, vs) in by_id {
                let first = vs[0];
                if first.actor != crate::evidence::OWNER || self.reverted.contains(&first.session) {
                    continue;
                }
                let Some(stamp) = j1_step::stored_stamp(r, gate, ObjectCode::Claim, &id)?.map(|s| j1_step::gate_stamp_of(&s)) else {
                    continue;
                };
                if !stamp.counts {
                    continue;
                }
                let mut keys: Vec<&crate::evidence::PublicKey> = Vec::new();
                for k in vs.iter().filter_map(|v| v.signer.as_ref()) {
                    if !keys.contains(&k) {
                        keys.push(k);
                    }
                }
                let ok: Vec<&crate::evidence::PublicKey> = keys.iter().copied().filter(|k| view.may_sign(crate::evidence::OWNER, k)).collect();
                let Some(signer) = ok.first() else { continue };
                if self.unknown || ok.len() != keys.len() {
                    doubt.insert(*p);
                    continue;
                }
                facts.push(RetractFact {
                    id,
                    target: *p,
                    actor: first.actor.clone(),
                    signer: Some((*signer).clone()),
                    session: first.session,
                    stamp: Some(stamp),
                });
            }
        }
        Ok((facts, doubt))
    }
}

/// The versions an open `PurgeHeld` hold names in the formal replay: the
/// open entries' versions and every target of an open hold leaf (an
/// arrival of this step is judged for masking only after the reveal
/// rounds, and hides its targets until then).
fn plan_held(r: &dyn BackendRead, live: &Live) -> Result<Held> {
    let mut held = live.held()?;
    for (_, leaf) in j1_state::hold_leaves(r, &live.gate)? {
        if leaf.state == j1_state::HoldState::Open {
            held.extend(leaf.targets.iter().map(|(_, _, h)| *h));
        }
    }
    Ok(held)
}

/// The histories of row keys read in one pass, by key.
type Histories = BTreeMap<Key, Vec<history::Version>>;

/// The earliest sequence number at which main's chain wrote `h` under
/// `(table, id)`.
fn earliest(r: &dyn BackendRead, histories: &mut Histories, table: &str, id: &str, h: &Hash) -> Result<Option<u64>> {
    let versions = match histories.entry((table.to_owned(), id.to_owned())) {
        std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::btree_map::Entry::Vacant(e) => e.insert(history::history(r, table, id)?),
    };
    Ok(versions.iter().filter(|v| v.version == Some(*h)).map(|v| v.seq).min())
}

/// The full record a hold names by `h`, with the earliest sequence number
/// at which main's chain wrote it under its own table and id. A hold hides
/// by hash, so the record counts under its own key whatever key the hold
/// gives (`claimed`); a version main never wrote under its own key is not
/// part of the replay. A stored version that does not decode is damage
/// when main wrote it under `claimed`, and skipped otherwise.
fn main_version(r: &dyn BackendRead, histories: &mut Histories, claimed: (&str, &str), h: &Hash) -> Result<Option<(u64, Record)>> {
    let rec = match r.object(h)? {
        Some(o) if o.kind == ObjKind::RECORD && o.repr == Repr::Full => match Record::decode(&o.bytes) {
            Ok(rec) => rec,
            Err(_) if earliest(r, histories, claimed.0, claimed.1, h)?.is_some() => {
                return Err(corrupt("a released hold names a record that does not decode"));
            }
            Err(_) => return Ok(None),
        },
        _ => return Ok(None),
    };
    Ok(earliest(r, histories, &rec.table, &rec.id, h)?.map(|seq| (seq, rec)))
}

/// The open holds that a retraction still hidden by an open hold may
/// release: a version main's chain wrote under its own key (whatever key
/// the hiding hold gives) that decodes as the owner's retraction of an
/// open hold, verifies under a key that may sign for the owner in the
/// step-before view, is in a session not known reverted, and has no
/// failed first stamp.
fn hidden_retractions(r: &dyn BackendRead, gate: &Hash, leaves: &BTreeMap<Hash, j1_state::HoldLeaf>, reveal: &Reveal) -> Result<BTreeSet<Hash>> {
    let mut out = BTreeSet::new();
    let Some(view) = &reveal.view else { return Ok(out) };
    let open = |p: &Hash| leaves.get(p).is_some_and(|l| l.state == j1_state::HoldState::Open);
    let mut histories: Histories = BTreeMap::new();
    for leaf in leaves.values().filter(|l| l.state == j1_state::HoldState::Open) {
        for (_, _, h) in &leaf.targets {
            let Some(rec) = (match r.object(h)? {
                Some(o) if o.kind == ObjKind::RECORD && o.repr == Repr::Full => Record::decode(&o.bytes).ok(),
                _ => None,
            }) else {
                continue;
            };
            if rec.table != systables::CLAIMS_TABLE || earliest(r, &mut histories, &rec.table, &rec.id, h)?.is_none() {
                continue;
            }
            let Ok(c) = SignedClaim::from_record(&rec) else { continue };
            let Some(target) = c.claim.retract_target().filter(|p| open(p)) else { continue };
            let Some(g) = c.sig.as_ref().filter(|_| matches!(c.verify_sig(), Ok(true))) else { continue };
            if c.claim.actor != crate::evidence::OWNER || !view.may_sign(crate::evidence::OWNER, g.key()) || reveal.reverted.contains(&c.claim.session) {
                continue;
            }
            let Ok(id) = c.claim.id() else { continue };
            if j1_step::stored_stamp(r, gate, ObjectCode::Claim, &id)?.is_some_and(|s| !s.verdict) {
                continue;
            }
            out.insert(target);
        }
    }
    Ok(out)
}

/// The two phases of [`formal_purges`] in one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PurgePhase {
    /// A reveal round: only releases are written; an arrival that is not
    /// released gets an open leaf.
    Plan,
    /// After the reveal rounds settled: holds, masks, and their entries.
    Apply,
}

/// `e8-step-11`: the `PurgeHeld` holds of a step under E8's step rule,
/// judged ([`purge_step`]) from the gate's hold leaves. An open hold comes
/// from its leaf (targets and signer kept there, the first stamp from
/// `0x03`), so it is still judged after its `purge` row is deleted, held,
/// or masked; a `purge` arriving without a leaf (`arrived`, with its row
/// key in `rows`) opens one; a closed hold (released, or every target
/// masked) is never judged again, whatever comes back. The retractions
/// are the step's whole [`Reveal`]. In [`PurgePhase::Plan`] only releases
/// are written, so a release that a later reveal round proves still
/// counts; nothing is masked before [`PurgePhase::Apply`], which runs
/// once after the rounds settled and never releases. A mask names each
/// target by table and id ([`j1_step::mask_target`]). No trust view, a
/// hold both open and closed, a target that cannot be read or decoded, or
/// a retraction in doubt keeps the hold open and masks nothing of it (nor
/// a target it shares with another hold); only a failed write aborts the
/// step. The leaves land in the gate with the step; the `PurgeHeld` entry
/// of a hold names the `purge` row. Returns the targets of the holds this
/// call released.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn formal_purges(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    step: &mut StepReport,
    arrived: &[OpenHold],
    rows: &BTreeMap<Hash, Key>,
    reveal: &Reveal,
    phase: PurgePhase,
    now: i64,
) -> Result<Vec<(String, String, Hash)>> {
    use j1_state::{HoldLeaf, HoldState};
    let leaves: BTreeMap<Hash, HoldLeaf> = j1_state::hold_leaves(&*txn, &live.gate)?.into_iter().collect();
    let mut open: Vec<OpenHold> = Vec::new();
    let mut closed: BTreeSet<Hash> = BTreeSet::new();
    for (id, leaf) in &leaves {
        if leaf.state != HoldState::Open {
            closed.insert(*id);
            continue;
        }
        let stamp = j1_step::stored_stamp(&*txn, &live.gate, ObjectCode::Claim, id)?.ok_or(corrupt("an open hold has no stamp"))?;
        open.push(OpenHold {
            purge: *id,
            targets: leaf.targets.clone(),
            signer: leaf.signer.clone(),
            stamp: j1_step::gate_stamp_of(&stamp),
        });
    }
    let arrived: Vec<OpenHold> = arrived.iter().filter(|h| !leaves.contains_key(&h.purge) && rows.contains_key(&h.purge)).cloned().collect();
    let mut released = Vec::new();
    if open.is_empty() && arrived.is_empty() {
        return Ok(released);
    }
    let all: BTreeMap<Hash, &OpenHold> = open.iter().chain(&arrived).map(|h| (h.purge, h)).collect();
    let unreadable = std::cell::RefCell::new(BTreeSet::new());
    let mut doubt = BTreeSet::new();
    let judged = match &reveal.view {
        Some(view) => {
            let ids: BTreeSet<Hash> = all.keys().copied().collect();
            let (retracts, unsure) = reveal.judge(&*txn, &live.gate, &ids)?;
            doubt = unsure;
            let r: &dyn BackendRead = &*txn;
            // `retracts` are the ones `reveal` judged to count, reverted
            // sessions left out there: one place decides.
            let none = BTreeSet::new();
            Some(purge_step(&open, &arrived, &closed, &retracts, &none, view, |h| {
                target_state(r, h).unwrap_or_else(|_| {
                    unreadable.borrow_mut().insert(*h);
                    TargetState::Other
                })
            }))
        }
        None => None,
    };
    let mut unreadable = unreadable.into_inner();
    let (outcomes, conflicts): (Vec<(Hash, Option<PurgeAction>)>, BTreeSet<Hash>) = match judged {
        Some(ps) => (ps.outcomes.into_iter().map(|o| (o.purge, Some(o.action))).collect(), ps.conflicts),
        None => (all.keys().map(|id| (*id, None)).collect(), BTreeSet::new()),
    };
    let mut edits = j1_step::GateEdits::default();
    if phase == PurgePhase::Plan {
        for (id, action) in outcomes {
            let h = *all.get(&id).ok_or(corrupt("a judged purge is not a hold"))?;
            let (table, row) = match leaves.get(&id) {
                Some(l) => (l.table.clone(), l.id.clone()),
                None => rows.get(&id).cloned().ok_or(corrupt("a hold has no claim row"))?,
            };
            let mut leaf = HoldLeaf {
                state: HoldState::Open,
                by: Hash::ZERO,
                table,
                id: row,
                targets: h.targets.clone(),
                signer: h.signer.clone(),
            };
            if let Some(PurgeAction::Release { by, .. }) = action
                && !conflicts.contains(&id)
            {
                leaf.state = HoldState::Released;
                leaf.by = by;
                live.settle(txn, ed, PendingKind::PurgeHeld, &key_object(&(leaf.table.clone(), leaf.id.clone())), now)?;
                released.extend(h.targets.iter().cloned());
            }
            if leaves.get(&id) != Some(&leaf) {
                edits.set_hold(&id, &leaf)?;
            }
        }
        if !edits.is_empty() {
            live.gate = edits.write(txn, &live.gate)?;
        }
        return Ok(released);
    }
    // Holds a retraction may still release keep their targets, whichever
    // other hold would mask them.
    doubt.extend(hidden_retractions(&*txn, &live.gate, &leaves, reveal)?);
    let doubt_targets: BTreeSet<Hash> = all
        .values()
        .filter(|h| doubt.contains(&h.purge))
        .flat_map(|h| h.targets.iter().map(|(_, _, x)| *x))
        .collect();
    for (id, action) in outcomes {
        let h = *all.get(&id).ok_or(corrupt("a judged purge is not a hold"))?;
        let (table, row) = match leaves.get(&id) {
            Some(l) => (l.table.clone(), l.id.clone()),
            None => rows.get(&id).cloned().ok_or(corrupt("a hold has no claim row"))?,
        };
        let obj = key_object(&(table.clone(), row.clone()));
        let every: Vec<Vec<u8>> = h.targets.iter().map(|(_, _, x)| x.0.to_vec()).collect();
        let mut leaf = HoldLeaf {
            state: HoldState::Open,
            by: Hash::ZERO,
            table,
            id: row,
            targets: h.targets.clone(),
            signer: h.signer.clone(),
        };
        // What each target to mask reads as now: a read or decode failure
        // keeps the whole hold open.
        let mut probes = Vec::new();
        if let Some(PurgeAction::Mask(effects)) = &action {
            for ((t, i, x), (_, e)) in h.targets.iter().zip(effects) {
                let probe = match e {
                    TargetEffect::Mask | TargetEffect::AlreadyMasked => probe_target(&*txn, t, i, x),
                    TargetEffect::Waiting => Probe::NotStored,
                    TargetEffect::TargetMismatch => Probe::Mismatch,
                };
                if matches!(probe, Probe::Unreadable) {
                    unreadable.insert(*x);
                }
                probes.push(probe);
            }
        }
        let unread = h.targets.iter().any(|(_, _, x)| unreadable.contains(x));
        let fail = match &action {
            None => Some(j1_step::TRUST_UNAVAILABLE),
            Some(_) if conflicts.contains(&id) => Some("hold-conflict"),
            Some(PurgeAction::Mask(_)) if unread => Some("target-unreadable"),
            Some(PurgeAction::Mask(_)) if doubt.contains(&id) => Some(RETRACT_IN_DOUBT),
            Some(_) => None,
        };
        match action {
            Some(PurgeAction::Release { .. }) if fail.is_none() => {
                return Err(corrupt("a purge hold is released after the reveal rounds settled"));
            }
            Some(PurgeAction::Hold(why)) if fail.is_none() => {
                let pid = live.raise(txn, ed, PendingKind::PurgeHeld, obj, every, now)?;
                step.held.push((pid, why.code().to_owned()));
            }
            Some(PurgeAction::Mask(_)) if fail.is_none() => {
                let mut left = Vec::new();
                let mut mismatch = false;
                let mut unsure = false;
                for ((t, i, x), probe) in h.targets.iter().zip(&probes) {
                    let done = match probe {
                        Probe::Mask if doubt_targets.contains(x) => {
                            unsure = true;
                            false
                        }
                        Probe::Mask => match j1_step::mask_target(txn, t, i, x)? {
                            j1_step::MaskTarget::Masked => {
                                step.masked.push(*x);
                                true
                            }
                            j1_step::MaskTarget::AlreadyMasked => true,
                            j1_step::MaskTarget::NotStored => {
                                step.not_stored.push(*x);
                                false
                            }
                            j1_step::MaskTarget::TargetMismatch => {
                                mismatch = true;
                                false
                            }
                        },
                        Probe::Done => true,
                        Probe::NotStored => {
                            step.not_stored.push(*x);
                            false
                        }
                        Probe::Mismatch | Probe::Unreadable => {
                            mismatch = true;
                            false
                        }
                    };
                    if done {
                        ed.purged.insert(x.0.to_vec(), Some(*x));
                    } else {
                        left.push(x.0.to_vec());
                    }
                }
                if left.is_empty() {
                    leaf.state = HoldState::Masked;
                    live.settle(txn, ed, PendingKind::PurgeHeld, &obj, now)?;
                } else {
                    let pid = live.raise(txn, ed, PendingKind::PurgeHeld, obj, left, now)?;
                    let why = if mismatch {
                        TargetEffect::TargetMismatch.code()
                    } else if unsure {
                        RETRACT_IN_DOUBT
                    } else {
                        TargetEffect::Waiting.code()
                    };
                    step.held.push((pid, why.to_owned()));
                }
            }
            _ => {
                let pid = live.raise(txn, ed, PendingKind::PurgeHeld, obj, every, now)?;
                step.held.push((pid, fail.unwrap_or("held").to_owned()));
            }
        }
        if leaves.get(&id) != Some(&leaf) {
            edits.set_hold(&id, &leaf)?;
        }
    }
    if !edits.is_empty() {
        live.gate = edits.write(txn, &live.gate)?;
    }
    Ok(Vec::new())
}

/// Rows of stamped tables that a hold released in this step kept
/// unreadable and that have no stamp yet are judged in the same step, as
/// arrivals: they take their first stamp on the step-before trust view
/// (the gate root after the step's own stamps, so nothing is stamped
/// twice), and a `purge` among them is judged with the owner's retractions
/// on the head. The version a released hold names is judged whether or
/// not the head still holds it, so a later deletion or replacement never
/// drops it, and no step ends with a released hold whose targets wait to
/// be judged. Holds hide by hash, so a named hash is judged under the key
/// of the record it stores, whatever key the hold gives, and only once
/// main's chain wrote it under that key ([`main_version`]); a hash is used
/// up only then. Every
/// retraction read here, stamped or not and whether or not the hold it
/// names is open yet, joins `reveal`. A revealed claim of any kind more
/// than an hour after the step is listed for `claim-future`. Returns
/// `None` when nothing is revealed.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn judge_revealed(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    view: &GateView,
    new_db: &DbRoot,
    released: &[(String, String, Hash)],
    policy: Option<&dyn StepPolicy>,
    session: Hash,
    now: i64,
    reveal: &mut Reveal,
) -> Result<Option<Revealed>> {
    let held = plan_held(&*txn, live)?;
    let leaves: BTreeMap<Hash, j1_state::HoldLeaf> = j1_state::hold_leaves(&*txn, &live.gate)?.into_iter().collect();
    let open: BTreeSet<Hash> = leaves
        .iter()
        .filter(|(_, l)| l.state == j1_state::HoldState::Open)
        .map(|(id, _)| *id)
        .collect();
    let mut rows = Vec::new();
    // The record hashes the rows and the context below already carry.
    let mut carried: BTreeSet<Hash> = BTreeSet::new();
    // One version per stamped object, the one main's chain wrote first: a
    // later stored version of the same object id takes no stamp of its own.
    let mut seen_object: BTreeSet<(u8, Hash)> = BTreeSet::new();
    // Released retractions that already carry a stamp (and verify): they
    // take no new stamp, but the holds they name are judged again with them.
    let mut stamped: Vec<(Hash, Hash, Hash, Record)> = Vec::new();
    let mut retracts: Vec<Record> = Vec::new();
    // Revealed claims of any kind more than an hour after the step
    // (`claim-future`), by `claim_id` and row id.
    let mut future: Vec<(Hash, String)> = Vec::new();
    let mut seals = false;
    {
        let r: &dyn BackendRead = &*txn;
        // Only versions main's chain wrote are revealed, oldest first: a
        // stored object no commit of main names is not part of the replay.
        let mut named: BTreeSet<Hash> = BTreeSet::new();
        let mut histories: Histories = BTreeMap::new();
        let mut found: Vec<(u64, Hash, String, String, ObjectCode, Record)> = Vec::new();
        for (t, i, h) in released {
            if held.contains(h) || reveal.verified.contains(h) || !named.insert(*h) {
                continue;
            }
            let Some((seq, rec)) = main_version(r, &mut histories, (t.as_str(), i.as_str()), h)? else { continue };
            let Some(object) = j1_step::object_of_table(&rec.table) else { continue };
            if j1_step::MARK_TABLES.contains(&rec.table.as_str()) || !reveal.verified.insert(*h) {
                continue;
            }
            found.push((seq, *h, rec.table.clone(), rec.id.clone(), object, rec));
        }
        found.sort_by_key(|f| (f.0, f.1));
        let horizon = claim_future_horizon(now)?;
        for (_, h, t, i, object, rec) in found {
            let claim = if t == systables::CLAIMS_TABLE { SignedClaim::from_record(&rec).ok() } else { None };
            if let Some(c) = &claim
                && c.claim.valid_ms > horizon
                && let Ok(cid) = c.claim.id()
            {
                future.push((cid, i.clone()));
            }
            let retract = claim.and_then(|c| c.claim.retract_target().map(|target| (c, target)));
            if retract.is_some() {
                retracts.push(rec.clone());
            }
            let Some(sid) = stamp_id(object, &rec) else { continue };
            if j1_step::stored_stamp(r, &live.gate, object, &sid)?.is_some() {
                if let Some((c, target)) = retract
                    && matches!(c.verify_sig(), Ok(true))
                {
                    stamped.push((sid, target, h, rec));
                }
                continue;
            }
            if !seen_object.insert((object.code(), sid)) {
                continue;
            }
            seals |= t == systables::SEALS_TABLE;
            carried.insert(h);
            rows.push(guard::Row {
                table: t,
                id: i,
                before: None,
                after: Some(guard::Version::Full(rec)),
            });
        }
    }
    let mut arriving = BTreeMap::new();
    for row in rows.iter().filter(|row| row.table == systables::CLAIMS_TABLE) {
        if let Some(guard::Version::Full(rec)) = &row.after
            && let Ok(c) = SignedClaim::from_record(rec)
            && c.claim.purge_targets().is_some()
        {
            arriving.insert(c.claim.id()?, (row.table.clone(), row.id.clone()));
        }
    }
    if rows.is_empty() && retracts.is_empty() && future.is_empty() {
        return Ok(None);
    }
    // The step core reads a stamped retraction (one per claim) when the
    // hold it names is open or arrives in this round.
    let mut stamped_retracts: Vec<Record> = Vec::new();
    let mut stamped_ids: BTreeSet<Hash> = BTreeSet::new();
    for (sid, target, h, rec) in stamped {
        if (open.contains(&target) || arriving.contains_key(&target)) && stamped_ids.insert(sid) {
            carried.insert(h);
            stamped_retracts.push(rec);
        }
    }
    let want: BTreeSet<Hash> = open.iter().copied().chain(arriving.keys().copied()).collect();
    let mut context = if want.is_empty() {
        Vec::new()
    } else {
        standing_retracts(&*txn, &held, new_db, &BTreeSet::new(), &carried, &want)?
    };
    reveal.add(retracts.iter().chain(&context))?;
    context.extend(stamped_retracts);
    // The marks in force after the step (the gate root as this step left
    // it), read as the step's own first round read them: a marker another
    // hold keeps is not taken as unreadable here either, so a hold cannot
    // turn every retraction's session into doubt.
    let mut controls = view.controls().clone();
    let no_holds = BTreeSet::new();
    for table in j1_step::MARK_TABLES {
        controls.extend(j1_step::effective_marks(&*txn, &live.gate, table, &no_holds)?);
    }
    let at = GateView::from_parts(live.gate, controls, view.anchor().cloned());
    let mut batches = Vec::new();
    if seals {
        for (_, v) in table_entries(&*txn, new_db, systables::BATCHES_TABLE)? {
            if let Some(rec) = full_record(&*txn, &held, &v)?
                && let Ok(b) = crate::evidence::Batch::from_record(&rec)
            {
                batches.push(b);
            }
        }
    }
    let none = BTreeSet::new();
    let input = j1_step::StepInput {
        event_ms: now,
        session,
        change_digest: Hash::ZERO,
        view: &at,
        rows: &rows,
        raw_controls: at.controls(),
        batches: &batches,
        context: &context,
        consult: &[],
        reverted: &none,
        policy,
    };
    let outcome = j1_step::run_step(&*txn, &input)?;
    if !outcome.edits.is_empty() {
        live.gate = outcome.edits.write(txn, &live.gate)?;
    }
    Ok(Some(Revealed { outcome, arriving, future }))
}

/// What one reveal round ([`judge_revealed`]) judged.
struct Revealed {
    /// The step core's outcome on the revealed rows.
    outcome: j1_step::StepOutcome,
    /// Row keys of the `purge` claims it read as arriving.
    arriving: BTreeMap<Hash, Key>,
    /// Revealed claims more than an hour after the step, by `claim_id` and
    /// row id.
    future: Vec<(Hash, String)>,
}

/// `claim-future` (20) for each claim in `future` that a reveal round read
/// in full, as [`e8_judge`] opens it for a claim arriving in the open, under
/// the step's `session`, unless a `claim-future` 20 of that row is open
/// already. It closes as such a 20 does ([`e8_settle`]): when the claim is
/// gone or the time has caught up.
fn raise_revealed_future(txn: &mut dyn BackendTxn, live: &mut Live, ed: &mut Edits, session: Hash, future: &[(Hash, String)], now: i64) -> Result<()> {
    for (cid, row) in future {
        let mut open = false;
        for p in live.open.values().filter(|p| p.kind == PendingKind::GuardRejected) {
            if claim_future_target(p)?.as_deref() == Some(row.as_str()) {
                open = true;
                break;
            }
        }
        if open {
            continue;
        }
        let reason = guard::ReasonInstance::new("claim-future", Some(systables::CLAIMS_TABLE), None, Some(row.as_str()))?;
        let reason_key = reason.key()?;
        let record = EventRecord {
            report: Hash::ZERO,
            event: guard::authorization::Event {
                subject: *cid,
                verdict: guard::Verdict::Reject,
                reasons: vec![(reason, guard::Severity::Reject)],
                impacts: Vec::new(),
                signers: guard::authorization::StepSigners::default(),
                anchor_extension: false,
            },
            header: None,
            before: Vec::new(),
            levels: None,
        };
        live.raise_j1(txn, ed, j1_pending::Object::GuardRejected { session, reason_key }, vec![record.encode()?], now)?;
    }
    Ok(())
}

// ---------------------------------------------------------------- the J1 step

/// Tables whose rows the J1 step reads: stamped objects, batches, the four
/// control tables, and the mark tables (`_suspends` too).
fn j1_table(table: &str) -> bool {
    j1_step::object_of_table(table).is_some()
        || table == systables::BATCHES_TABLE
        || guard::GATED_TABLES.contains(&table)
        || j1_step::MARK_TABLES.contains(&table)
}

/// A stored version as the guard reads it.
fn guard_version(r: &dyn BackendRead, held: &Held, h: &Hash) -> Result<guard::Version> {
    let o = r.object(h)?.ok_or(corrupt("a replayed record version is missing"))?;
    if o.kind != ObjKind::RECORD {
        return Err(corrupt("a replayed version is not a record"));
    }
    if o.repr == Repr::Masked {
        return Ok(guard::Version::Masked(*h));
    }
    let rec = Record::decode(&o.bytes)?;
    Ok(if held.contains(h) { guard::Version::Held(rec) } else { guard::Version::Full(rec) })
}

fn table_entries(r: &dyn BackendRead, db: &DbRoot, table: &str) -> Result<Vec<(String, Hash)>> {
    let Some(root) = db.get(table) else { return Ok(Vec::new()) };
    let mut entries = Vec::new();
    prolly::scan(&StoreNodes(r), &root, None, &mut |k, v| {
        entries.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    entries
        .into_iter()
        .map(|(k, v)| Ok((String::from_utf8(k).map_err(|_| corrupt("record key is not utf-8"))?, v)))
        .collect()
}

/// The raw rows of the four control tables at `db`.
fn raw_controls(r: &dyn BackendRead, held: &Held, db: &DbRoot) -> Result<guard::Snapshot> {
    let mut out = guard::Snapshot::new();
    for t in guard::GATED_TABLES {
        for (id, v) in table_entries(r, db, t)? {
            out.insert((t.to_owned(), id), guard_version(r, held, &v)?);
        }
    }
    Ok(out)
}

fn op_kind_of(k: SessionKind) -> guard::OpKind {
    match k {
        SessionKind::Work => guard::OpKind::Work,
        SessionKind::Migration => guard::OpKind::Migration,
        SessionKind::Revert => guard::OpKind::Revert,
        SessionKind::Maintenance => guard::OpKind::Maintenance,
    }
}

/// `change_digest` of a replayed step, as
/// [`guard::Materialized::change_digest`] computes it: every changed key
/// but the excluded ones ([`guard::excluded`]), the nominal kind, and for a
/// revert the sessions the nominal session's new `_reverts` rows name.
fn step_change_digest(r: &dyn BackendRead, held: &Held, changed: &BTreeMap<Key, KeyChange>, session: Hash, kind: SessionKind) -> Result<Hash> {
    let op = op_kind_of(kind);
    let mut rows = Vec::with_capacity(changed.len());
    let mut reverts = Vec::new();
    for (k, ch) in changed {
        if ch.old.is_none() && matches!(k.0.as_str(), systables::REPORTS_TABLE | systables::CLAIMS_TABLE | systables::REVERTS_TABLE) {
            let after = ch.new.map(|h| guard_version(r, held, &h)).transpose()?;
            if guard::excluded(&k.0, None, after.as_ref()) {
                continue;
            }
            if k.0 == systables::REVERTS_TABLE
                && op == guard::OpKind::Revert
                && let Some(rv) = after.as_ref().and_then(guard::Version::readable).and_then(|rec| Revert::from_record(rec).ok())
                && rv.by_session == session
            {
                reverts.push(rv.session);
            }
        }
        rows.push(guard::Change::new(&k.0, &k.1, ch.old, ch.new));
    }
    guard::change_digest(op, &rows, &reverts)
}

/// The version of `k` after the step: the step's change, else the old root.
fn version_after(r: &dyn BackendRead, old_db: &DbRoot, changed: &BTreeMap<Key, KeyChange>, k: &Key) -> Result<Option<Hash>> {
    match changed.get(k) {
        Some(ch) => Ok(ch.new),
        None => lookup(r, old_db, &k.0, &k.1),
    }
}

/// The full records of `table` after the step.
fn records_after(r: &dyn BackendRead, held: &Held, old_db: &DbRoot, changed: &BTreeMap<Key, KeyChange>, table: &str) -> Result<Vec<Record>> {
    let mut ids: BTreeMap<String, Option<Hash>> = table_entries(r, old_db, table)?.into_iter().map(|(id, v)| (id, Some(v))).collect();
    for (k, ch) in changed.range((table.to_owned(), String::new())..) {
        if k.0 != table {
            break;
        }
        ids.insert(k.1.clone(), ch.new);
    }
    let mut out = Vec::new();
    for v in ids.values().flatten() {
        if let Some(rec) = full_record(r, held, v)? {
            out.push(rec);
        }
    }
    Ok(out)
}

/// The adoptions and reverts stamped in the gate tree at `root`.
pub(crate) fn stamped_in_use(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(ObjectCode, Hash)>> {
    let mut out = Vec::new();
    for object in [ObjectCode::Adopt, ObjectCode::Revert] {
        let start = vec![j1_state::KEY_STAMP, object.code()];
        let mut keys = Vec::new();
        prolly::scan(&StoreNodes(r), root, Some(&start), &mut |k, _| {
            if !k.starts_with(&start) {
                return ControlFlow::Break(());
            }
            keys.push(k.to_vec());
            ControlFlow::Continue(())
        })?;
        for k in keys {
            if let j1_state::GateKey::Stamp { object, id } = j1_state::GateKey::decode(&k)? {
                out.push((object, id));
            }
        }
    }
    Ok(out)
}

/// What the J1 step judged before the engine commit.
struct J1Judged {
    outcome: j1_step::StepOutcome,
    /// Control keys the step changed.
    touched: BTreeSet<Key>,
    /// The step's `change_digest`, when it touched a control row.
    change_digest: Option<Hash>,
    /// Under E8's step rule: the `PurgeHeld` holds the step judges.
    holds: Option<FormalHolds>,
    /// Under E8's step rule: the retractions the step core read in full
    /// (the head's and the step's own).
    retracts: Vec<Record>,
}

/// The `PurgeHeld` holds of a step under E8's step rule (`e8-step-11`).
struct FormalHolds {
    /// Row keys of the `purge` claims the step reads in full as arriving.
    rows: BTreeMap<Hash, Key>,
}

/// The id a row of a stamped table is stamped under; `None` when it takes
/// no stamp (it does not decode, a claim kind or seal scope without one,
/// or a `_reverts` marker, which the mark rules release).
fn stamp_id(object: ObjectCode, rec: &Record) -> Option<Hash> {
    match object {
        ObjectCode::Claim => SignedClaim::from_record(rec)
            .ok()
            .filter(|c| j1_step::STAMPED_KINDS.contains(&c.claim.kind.as_str()))
            .and_then(|c| c.claim.id().ok()),
        ObjectCode::Grant => systables::SignedGrant::from_record(rec).ok().and_then(|g| g.id().ok()),
        ObjectCode::Adopt => Adopt::from_record(rec).ok().and_then(|a| a.id().ok()),
        ObjectCode::Revert => None,
        ObjectCode::Seal => crate::evidence::Seal::from_record(rec)
            .ok()
            .filter(|s| matches!(s.scope, crate::evidence::Scope::Snapshot | crate::evidence::Scope::Carry))
            .and_then(|s| s.id().ok()),
    }
}

/// Every retraction in full at `db` (the step's own rows arrive with it)
/// that points at one of `want`, so an owner retraction already in the
/// store releases a hold that opens or is judged again
/// (`j1_step::StepInput::context`). Rows under a key in `skip` and
/// versions in `versions` are left out.
fn standing_retracts(
    r: &dyn BackendRead,
    held: &Held,
    db: &DbRoot,
    skip: &BTreeSet<Key>,
    versions: &BTreeSet<Hash>,
    want: &BTreeSet<Hash>,
) -> Result<Vec<Record>> {
    let mut out = Vec::new();
    for (id, v) in table_entries(r, db, systables::CLAIMS_TABLE)? {
        if versions.contains(&v) || skip.contains(&(systables::CLAIMS_TABLE.to_owned(), id)) {
            continue;
        }
        let Some(rec) = full_record(r, held, &v)? else { continue };
        if let Ok(c) = SignedClaim::from_record(&rec)
            && c.claim.retract_target().is_some_and(|t| want.contains(&t))
        {
            out.push(rec);
        }
    }
    Ok(out)
}

/// The step policy E8's rule hands the step core: a candidate
/// takes effect only for a key this step itself changed and only when E8's
/// judgement of this step passes; an older candidate kept out of force is
/// never approved by a later step's verdict.
struct Released<'p> {
    inner: &'p dyn StepPolicy,
    ok: bool,
    keys: &'p BTreeSet<Key>,
    /// The nominal session of a step proven a revert.
    revert: Option<Hash>,
}

impl StepPolicy for Released<'_> {
    fn first_verdict(&self, view: Option<&TrustView>, object: ObjectCode, id: &Hash, record: &Record) -> Option<&'static str> {
        // A proven revert that E8 releases: its own markers count from this
        // step, as a local one's do. Anything else as the rule says.
        if self.ok
            && view.is_some()
            && matches!(object, ObjectCode::Revert)
            && let Some(s) = self.revert
            && systables::Revert::from_record(record).is_ok_and(|rv| rv.by_session == s)
        {
            return None;
        }
        self.inner.first_verdict(view, object, id, record)
    }

    fn need_second(&self, grant: &systables::SignedGrant) -> bool {
        self.inner.need_second(grant)
    }

    fn release(&self, change: &j1_step::ControlChange) -> bool {
        self.ok && self.keys.contains(&(change.table.clone(), change.id.clone())) && self.inner.release(change)
    }
}

/// Steps 1 to 5 of a J1 step: [`j1_step::run_step`] on the step's raw
/// rows over the step-before `view`. With E8's judgement (`e8`), the
/// policy is [`Released`]. Nothing is written.
#[allow(clippy::too_many_arguments)]
fn j1_judge(
    txn: &dyn BackendTxn,
    live: &mut Live,
    view: &GateView,
    old_db: &DbRoot,
    held: &Held,
    changed: &BTreeMap<Key, KeyChange>,
    nominal: (Hash, SessionKind),
    now: i64,
    rule: Option<&StepRule<'_>>,
    e8: Option<&E8Judged>,
) -> Result<J1Judged> {
    let r: &dyn BackendRead = txn;
    if live.controls.is_none() {
        live.controls = Some(raw_controls(r, held, old_db)?);
    }
    let mut rows = Vec::new();
    let mut touched = BTreeSet::new();
    let mut seals = false;
    for (k, ch) in changed {
        if !j1_table(&k.0) {
            continue;
        }
        let before = ch.old.map(|h| guard_version(r, held, &h)).transpose()?;
        let after = ch.new.map(|h| guard_version(r, held, &h)).transpose()?;
        if guard::GATED_TABLES.contains(&k.0.as_str()) {
            touched.insert(k.clone());
            if let Some(c) = live.controls.as_mut() {
                match &after {
                    Some(v) => c.insert(k.clone(), v.clone()),
                    None => c.remove(k),
                };
            }
        }
        seals |= k.0 == systables::SEALS_TABLE && after.is_some();
        rows.push(guard::Row {
            table: k.0.clone(),
            id: k.1.clone(),
            before,
            after,
        });
    }
    // `e8-step-10`: under E8's rule the holds come from the gate's hold
    // leaves.
    let (holds, open_holds) = if rule.is_some_and(StepRule::judges) {
        let open_holds: BTreeSet<Hash> = j1_state::hold_leaves(r, &live.gate)?
            .into_iter()
            .filter(|(_, l)| l.state == j1_state::HoldState::Open)
            .map(|(id, _)| id)
            .collect();
        let mut arriving = BTreeMap::new();
        for row in rows.iter().filter(|row| row.table == systables::CLAIMS_TABLE) {
            if let Some(guard::Version::Full(rec)) = &row.after
                && let Ok(c) = SignedClaim::from_record(rec)
                && c.claim.purge_targets().is_some()
            {
                arriving.insert(c.claim.id()?, (row.table.clone(), row.id.clone()));
            }
        }
        (Some(FormalHolds { rows: arriving }), open_holds)
    } else {
        (None, BTreeSet::new())
    };
    let change_digest = match e8 {
        Some(e) => Some(e.digest),
        None if touched.is_empty() => None,
        None => Some(step_change_digest(r, held, changed, nominal.0, nominal.1)?),
    };
    // The step's own mark rows are released with its control rows.
    let mut release_keys = touched.clone();
    release_keys.extend(rows.iter().filter(|r| j1_step::MARK_TABLES.contains(&r.table.as_str())).map(|r| (r.table.clone(), r.id.clone())));
    let released;
    let policy: Option<&dyn StepPolicy> = match (rule, e8) {
        (Some(rl), Some(e)) => {
            released = Released {
                inner: rl.policy(),
                ok: e.verdict.releases,
                keys: &release_keys,
                revert: e.verdict.revert.as_ref().is_some_and(guard::revert::Proof::proven).then_some(nominal.0),
            };
            Some(&released)
        }
        (Some(rl), None) => Some(rl.policy()),
        (None, _) => None,
    };
    let mut batches = Vec::new();
    if seals {
        for rec in records_after(r, held, old_db, changed, systables::BATCHES_TABLE)? {
            if let Ok(b) = crate::evidence::Batch::from_record(&rec) {
                batches.push(b);
            }
        }
    }
    // The sessions reverted after the step are the gate's effective markers
    // which the step reads itself: a raw `_reverts` row adds none.
    let (mut context, mut consult, reverted) = (Vec::new(), Vec::new(), BTreeSet::new());
    let mut retracts = Vec::new();
    if policy.is_some() {
        match &holds {
            Some(h) => {
                let want: BTreeSet<Hash> = open_holds.iter().copied().chain(h.rows.keys().copied()).collect();
                if !want.is_empty() {
                    let skip: BTreeSet<Key> = changed.keys().cloned().chain(rows.iter().map(|row| (row.table.clone(), row.id.clone()))).collect();
                    context = standing_retracts(r, held, old_db, &skip, &BTreeSet::new(), &want)?;
                }
                retracts.extend(context.iter().cloned());
                for row in rows.iter().filter(|row| row.table == systables::CLAIMS_TABLE) {
                    if let Some(guard::Version::Full(rec)) = &row.after {
                        retracts.push(rec.clone());
                    }
                }
            }
            None => {
                for p in live.open.values().filter(|p| p.kind == PendingKind::PurgeHeld) {
                    let k = (p.part(0), p.part(1));
                    if let Some(v) = version_after(r, old_db, changed, &k)?
                        && let Some(rec) = full_record(r, held, &v)?
                    {
                        context.push(rec);
                    }
                }
            }
        }
        consult = stamped_in_use(r, &live.gate)?;
    }

    let none = guard::Snapshot::new();
    let input = j1_step::StepInput {
        event_ms: now,
        session: nominal.0,
        change_digest: change_digest.unwrap_or(Hash::ZERO),
        view,
        rows: &rows,
        raw_controls: live.controls.as_ref().unwrap_or(&none),
        batches: &batches,
        context: &context,
        consult: &consult,
        reverted: &reverted,
        policy,
    };
    let outcome = j1_step::run_step(r, &input)?;
    Ok(J1Judged {
        outcome,
        touched,
        change_digest,
        holds,
        retracts,
    })
}

/// What E8 judged of one replayed step, and what the ledger and
/// the gate write of it.
struct E8Judged {
    verdict: guard::gate::ReplayVerdict,
    digest: Hash,
    base: guard::Snapshot,
    ops: Vec<guard::WriteOp>,
    /// The window leaves (`0x05`) before the step.
    window_before: Vec<j1_events::StoredEvent>,
    /// The grant's usage before the step, when the header cites one.
    usage_before: Option<j1_state::GrantUsage>,
    /// Every key the event wrote and its version after it (the detail of
    /// 17, 18, and 20: their remaining impact).
    event: Vec<Vec<u8>>,
    /// What a 17 or 20 of the event keeps of it.
    record: EventRecord,
    /// `confirm` claims arriving in full for the first time with the step
    /// (a late confirmation of an earlier event among them).
    claims: Vec<(crate::evidence::SignedClaim, Hash)>,
    /// A15 ran against a baseline.
    drift_measured: bool,
    /// `seal-unbound`, when a Snapshot seal binds to no earlier step.
    diagnostics: Vec<&'static str>,
}

/// What E8 judged of one replayed step, as [`StepReport::e8`] shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct E8Summary {
    /// The verdict (report key 21).
    pub verdict: guard::Verdict,
    /// Every reason: code and reason key, with its effective severity.
    pub reasons: Vec<(String, Hash, guard::Severity)>,
    /// The step's `change_digest` (a confirmation's subject).
    pub change_digest: Hash,
    /// The bounds a confirmation must cover: bound key and value.
    pub bounds: Vec<(Hash, i64)>,
    /// The step's own A1 score in fifths, the nominal header included.
    pub own_fifths: u64,
    /// The nominal actor's A14 window sum with this step, in fifths.
    pub window_sum: u64,
    /// A15 ran against a baseline bound to an earlier first-parent step.
    pub drift_measured: bool,
    /// Diagnostics (`seal-unbound`); they do not block.
    pub diagnostics: Vec<&'static str>,
    /// The step's control candidates took effect.
    pub releases: bool,
    /// `report_hash` of the step's E8 report (the `report=` line of a CI
    /// verdict; the confirm step of an application recomputes it). It is
    /// [`guard::report_hash`] of [`Self::report_ce`].
    pub report: Hash,
    /// Canonical report CE of this step (`guard::encode_report` of the
    /// judgement). Empty only when a caller builds a summary by hand; the
    /// replay stores the body it hashed.
    pub report_ce: Vec<u8>,
    /// The step's own confirmations by `claim_id`, with their states
    /// (`ok`, `confirmation-expired`, `confirmation-expiring`, ...).
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
}

/// The A14 window leaves (`0x05`) of the `gate` tree at `gate`.
pub(crate) fn window_leaves(r: &dyn BackendRead, gate: &Hash) -> Result<Vec<j1_events::StoredEvent>> {
    let start = vec![j1_state::KEY_WINDOW];
    let mut leaves = Vec::new();
    prolly::scan(&StoreNodes(r), gate, Some(&start), &mut |k, v| {
        if !k.starts_with(&start) {
            return ControlFlow::Break(());
        }
        leaves.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    let mut out = Vec::with_capacity(leaves.len());
    for (k, v) in leaves {
        let j1_state::GateKey::Window { event_ms, actor, change } = j1_state::GateKey::decode(&k)? else {
            return Err(corrupt("a window key is out of its space"));
        };
        let e = j1_state::WindowEvent::decode(&blob(r, &v)?)?;
        out.push(j1_events::StoredEvent {
            event_ms,
            actor,
            change,
            score: e.score,
            judged_then: Vec::new(),
        });
    }
    Ok(out)
}

/// The usage leaf (`0x04`) of `grant`, zero when there is none.
pub(crate) fn grant_usage(r: &dyn BackendRead, gate: &Hash, grant: &Hash) -> Result<j1_state::GrantUsage> {
    let key = j1_state::GateKey::Grant { grant_id: *grant }.encode()?;
    match prolly::get(&StoreNodes(r), gate, &key)? {
        Some(v) => j1_state::GrantUsage::decode(&blob(r, &v)?),
        None => Ok(j1_state::GrantUsage::default()),
    }
}

/// Whether a `GrantExceeded` of `grant` was ever opened on main: the grant
/// is voided for good. Read from its usage (`0x04`), not from the ledger
/// (no scan of the closed entries, which grow with the
/// history): usage is charged only by an allowed or an exceeded use and
/// never falls, and an allowed use stays within every signed limit, so the
/// stored usage is over a limit exactly when some earlier use was exceeded.
pub(crate) fn grant_voided(grant: &systables::Grant, usage: &j1_state::GrantUsage) -> bool {
    let used = [usage.insert, usage.modify, usage.delete, u64::from(usage.level), usage.loss];
    guard::grant::limits_five(grant).iter().zip(used).any(|(cap, n)| i128::from(n) > i128::from(*cap))
}

/// The levels (`(before, after)`) of the records a replayed step writes,
/// as the local gate reads them: the level of the version before the
/// step from the grade of the step-before head, and after the step the
/// same level when the step writes the same field values (every rung is a
/// content-bound claim), else D0. Only the written records are read (the
/// increment): no other record's level is computed.
///
/// `None` (A1 and A7 unverified, failing closed) when the level of a
/// written record cannot be known: no grade table, a stamp of another
/// head, or a policy or trust view that does not grade. A head without a
/// policy grades `Off`: every record is D0. Under a multi-step batch the
/// grade of the step before is brought up to date first (the batch grades
/// only at its end otherwise).
fn step_levels(
    txn: &mut dyn BackendTxn,
    live: &Live,
    held: &Held,
    changed: &BTreeMap<Key, KeyChange>,
) -> Result<Option<guard::Levels>> {
    let mut levels = guard::Levels::new();
    let graded: Vec<(&Key, &KeyChange)> = changed.iter().filter(|(k, ch)| !k.0.starts_with('_') && ch.old.is_some()).collect();
    if graded.is_empty() || live.commit == Hash::ZERO {
        return Ok(Some(levels));
    }
    if !crate::grade::store::is_registered(&*txn)? {
        return Ok(None);
    }
    let head = txn.head();
    if head.commit != live.commit {
        return Ok(None);
    }
    // The grade reads the raw `_reverts`. While one is not the
    // gate's effective marker, a level may stand lower (a marker without its
    // release voids testimony) or higher than the gate's view: not known,
    // so A1 and A7 are unverified rather than judged on it.
    if !divergence_at(&*txn, &live.gate, &head_db_of(&*txn)?)?.is_empty() {
        return Ok(None);
    }
    let fresh = |s: &Option<crate::grade::Stamp>| s.as_ref().is_some_and(|s| s.db_root == head.db_root && s.as_of_ms == head.time_ms);
    let mut stamp = crate::grade::read_stamp(&*txn)?;
    if !fresh(&stamp) {
        crate::grade::maintain(txn)?;
        stamp = crate::grade::read_stamp(&*txn)?;
    }
    if !fresh(&stamp) {
        return Ok(None);
    }
    let Some(stamp) = stamp else { return Ok(None) };
    // The file's stamp and rows only as checked in this process
    // (`check_stamp`): a regrade replaces a table that differs.
    let checked = crate::grade::store::check_stamp(&*txn, stamp)?;
    if checked.stamp().db_root != head.db_root || checked.stamp().as_of_ms != head.time_ms {
        return Ok(None);
    }
    match checked.stamp().status {
        crate::grade::Status::Off => return Ok(Some(levels)),
        crate::grade::Status::Ready => {}
        _ => return Ok(None),
    }
    for (k, ch) in graded {
        let Some(old) = ch.old else { continue };
        let before = match checked.row(&*txn, &k.0, &k.1)? {
            Some(crate::grade::RowGrade::Graded { hash, level, .. }) if hash == old => level,
            Some(crate::grade::RowGrade::Unreadable { hash }) if hash == old => 0,
            _ => return Ok(None),
        };
        if before == 0 {
            continue;
        }
        let values = |r: &Record| r.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect::<Vec<_>>();
        let kept = match (full_record(&*txn, held, &old)?, ch.new.map(|n| full_record(&*txn, held, &n)).transpose()?.flatten()) {
            (Some(b), Some(a)) => values(&b) == values(&a),
            _ => false,
        };
        levels.insert(k.clone(), (before, if kept { before } else { 0 }));
    }
    Ok(Some(levels))
}

/// A15's input for a step: the most recent Snapshot seal whose
/// stamp counted at an earlier step and whose `db_root` is the root of a
/// strictly earlier first-parent step; `NeverReleased` without one. A seal
/// arriving with this step is never a baseline (`seal-unbound` when it
/// binds to no earlier step either). A seal or record that cannot be read
/// is an error, never a missing baseline.
fn drift_input(
    r: &dyn BackendRead,
    live: &mut Live,
    old_db: &DbRoot,
    held: &Held,
    changed: &BTreeMap<Key, KeyChange>,
    controls: &guard::Snapshot,
) -> Result<(guard::DriftInput, Vec<&'static str>)> {
    drift_from_gate(r, &live.gate, &mut live.seal_steps, old_db, held, changed, controls, None)
}

/// Read-only A15 input for a local step; a missing baseline cannot prove
/// that a release never happened.
pub(crate) fn local_drift(
    r: &dyn BackendRead, gate: &Hash, old_db: &DbRoot, held: &Held, view: &guard::gate::StepView, now: i64,
) -> Result<guard::DriftInput> {
    let Some(trust) = &view.trust else { return Ok(guard::DriftInput::Missing) };
    if history::tip(r)?.is_none_or(|entry| entry.commit != r.head().commit) {
        return Ok(guard::DriftInput::Missing);
    }
    let (drift, _) = drift_from_gate(
        r, gate, &mut BTreeMap::new(), old_db, held, &BTreeMap::new(), &view.controls, Some((now, trust)),
    )?;
    Ok(match drift {
        guard::DriftInput::NeverReleased => guard::DriftInput::Missing,
        other => other,
    })
}

#[allow(clippy::too_many_arguments)]
fn drift_from_gate(
    r: &dyn BackendRead, gate: &Hash, seal_steps: &mut BTreeMap<Hash, Option<u64>>, old_db: &DbRoot,
    held: &Held, changed: &BTreeMap<Key, KeyChange>, controls: &guard::Snapshot,
    local: Option<(i64, &crate::evidence::TrustView)>,
) -> Result<(guard::DriftInput, Vec<&'static str>)> {
    use crate::evidence::{Scope, Seal};
    let start = vec![j1_state::KEY_STAMP, ObjectCode::Seal.code()];
    let mut ids = Vec::new();
    prolly::scan(&StoreNodes(r), gate, Some(&start), &mut |k, _| {
        if !k.starts_with(&start) {
            return ControlFlow::Break(());
        }
        ids.push(k.to_vec());
        ControlFlow::Continue(())
    })?;
    let snapshot_root = |rec: &Record| -> Option<(Hash, Hash)> {
        let s = Seal::from_record(rec).ok()?;
        if s.scope != Scope::Snapshot {
            return None;
        }
        Some((s.id().ok()?, s.state?.db_root))
    };
    // Earlier seals (the gate before this step), then this step's.
    let mut earlier = Vec::new();
    for k in ids {
        let j1_state::GateKey::Stamp { id, .. } = j1_state::GateKey::decode(&k)? else { continue };
        if !j1_step::stored_stamp(r, gate, ObjectCode::Seal, &id)?
            .is_some_and(|s| s.counts() && local.is_none_or(|(t, _)| s.event_ms < t)) {
            continue;
        }
        if let Some(v) = lookup(r, old_db, systables::SEALS_TABLE, &id.to_hex())?
            && let Some(rec) = full_record(r, held, &v)?
            && let Some(s) = snapshot_root(&rec)
        {
            if let Some((t, trust)) = local
                && (s.0 != id || !crate::evidence::seal_stamp(trust, &Seal::from_record(&rec)?, None, |_| None, t)?.counts)
            {
                continue;
            }
            earlier.push(s);
        }
    }
    let mut this_step = Vec::new();
    for (k, ch) in changed.range((systables::SEALS_TABLE.to_owned(), String::new())..) {
        if k.0 != systables::SEALS_TABLE {
            break;
        }
        if let Some(v) = ch.new
            && let Some(rec) = full_record(r, held, &v)?
            && let Some(s) = snapshot_root(&rec)
        {
            this_step.push(s);
        }
    }
    if earlier.is_empty() && this_step.is_empty() {
        return Ok((guard::DriftInput::NeverReleased, Vec::new()));
    }
    let tip = history::tip(r)?.map_or(0, |e| e.seq);
    let current = tip + 1;
    let mut chain = Vec::new();
    for (_, root) in earlier.iter().chain(&this_step) {
        let bound = match seal_steps.get(root) {
            Some(b) => *b,
            None => {
                let mut found = None;
                let mut seq = tip;
                while seq >= 1 {
                    let e = history::commit_at(r, seq)?.ok_or(corrupt("the sequence index has a gap"))?;
                    if commit::read_commit(r, &e.commit)?.db_root == *root {
                        found = Some(seq);
                        break;
                    }
                    seq -= 1;
                }
                seal_steps.insert(*root, found);
                found
            }
        };
        if let Some(index) = bound {
            chain.push(j1_events::ChainStep { index, db_root: *root });
        }
    }
    chain.sort_by_key(|c| c.index);
    chain.dedup_by_key(|c| c.index);
    let mut seals: Vec<j1_events::SealIn> = earlier
        .iter()
        .map(|(id, root)| j1_events::SealIn {
            id: *id,
            db_root: *root,
            place: j1_events::SealPlace::FirstParent { at: tip },
        })
        .collect();
    seals.extend(this_step.iter().map(|(id, root)| j1_events::SealIn {
        id: *id,
        db_root: *root,
        place: j1_events::SealPlace::ThisStep,
    }));
    let choice = j1_events::choose_baseline(&j1_events::RootIndex::rebuild(&chain)?, &seals, current)?;
    let diagnostics = choice.diagnostics();
    let Some(b) = choice.baseline else {
        return Ok((guard::DriftInput::NeverReleased, diagnostics));
    };
    let cfg = guard::GuardConfig::from_effective(controls)?;
    let base_db = commit::read_db(r, &commit::read_commit(r, &history::commit_at(r, b.step)?.ok_or(corrupt("baseline step"))?.commit)?.db_root)?;
    let mut groups = Vec::new();
    for (table, dims) in &cfg.groups {
        if dims.is_empty() {
            continue;
        }
        let mut by: BTreeMap<Vec<u8>, guard::DriftGroup> = BTreeMap::new();
        for (id, v) in table_entries(r, &base_db, table)? {
            let ver = guard_version(r, held, &v)?;
            let g = guard::group_of(table, &ver, &cfg.groups);
            let key = g.sort_key()?.1;
            let e = by.entry(key).or_insert_with(|| guard::DriftGroup {
                group: g,
                base_count: 0,
                release: BTreeMap::new(),
                drifted: BTreeSet::new(),
            });
            e.base_count += 1;
            if lookup(r, old_db, table, &id)? != Some(v) {
                e.drifted.insert(id.clone());
            }
            e.release.insert(id, Some(v));
        }
        groups.extend(by.into_values());
    }
    Ok((
        guard::DriftInput::Baseline {
            baseline: b.db_root,
            groups,
        },
        diagnostics,
    ))
}

/// E8's judgement of one replayed step, on the step-before
/// `view` and the raw changes, before anything of this step's history or
/// state is written.
#[allow(clippy::too_many_arguments)]
fn e8_judge(
    txn: &dyn BackendTxn,
    live: &mut Live,
    view: &GateView,
    old_db: &DbRoot,
    held: &Held,
    changed: &BTreeMap<Key, KeyChange>,
    header: Option<&Session>,
    syn_id: Option<Hash>,
    now: i64,
    ci: bool,
    levels: Option<guard::Levels>,
    attribution: &[commit::AttribEntry],
    anchor_changed: bool,
) -> Result<E8Judged> {
    let r: &dyn BackendRead = txn;
    let syn_key = syn_id.map(|h| (SESSIONS.to_owned(), h.to_hex()));
    let cfg = guard::GuardConfig::from_effective(view.controls())?;
    let mut whole: BTreeSet<String> = cfg.rules.values().map(|rule| rule.table.clone()).collect();
    let mut keys = BTreeSet::new();
    let mut ops = Vec::new();
    let mut on_chain = BTreeSet::new();
    let mut claims = Vec::new();
    let mut future = Vec::new();
    let horizon = claim_future_horizon(now)?;
    for (k, ch) in changed {
        if k.0.starts_with('_') {
            keys.insert(k.clone());
        } else {
            whole.insert(k.0.clone());
        }
        let after_rec = match ch.new {
            Some(v) => full_record(r, held, &v)?,
            None => None,
        };
        if let Some(rec) = &after_rec
            && let Ok(guard::ControlRow::Guard(guard::GuardRow::Invariant { rule, .. })) = guard::decode_control(rec)
        {
            whole.insert(rule.table.clone());
        }
        // A claim that arrives in full for the first time: for a stamped
        // kind, one without a stamp yet (a version that was
        // masked before and is full now arrives here, as in the step core;
        // a stamped one never arrives twice), for any other kind a new key.
        if k.0 == systables::CLAIMS_TABLE
            && let Some(rec) = &after_rec
            && let Ok(c) = crate::evidence::SignedClaim::from_record(rec)
            && let Ok(cid) = c.claim.id()
            && first_arrival(r, &live.gate, &c, &cid, ch)?
        {
            // `valid_ms` strictly more than an hour after the
            // step's engine time.
            if c.claim.valid_ms > horizon {
                future.push(cid);
            }
            if c.claim.kind == "confirm" {
                claims.push((c, rec.hash()?));
            }
        }
        if Some(k) == syn_key.as_ref() {
            continue;
        }
        if k.0 == SESSIONS && ch.old.is_none() && !history::history(r, SESSIONS, &k.1)?.is_empty() {
            on_chain.insert(k.1.clone());
        }
        let after = ch.new.map(|h| guard_version(r, held, &h)).transpose()?;
        ops.push(match (ch.old, after) {
            (None, Some(a)) => guard::WriteOp::Insert(k.clone(), a),
            (Some(_), Some(a)) => guard::WriteOp::Replace(k.clone(), a),
            (Some(_), None) => guard::WriteOp::Delete(k.clone()),
            (None, None) => continue,
        });
    }
    let mut base = guard::Snapshot::new();
    for t in &whole {
        for (id, v) in table_entries(r, old_db, t)? {
            base.insert((t.clone(), id), guard_version(r, held, &v)?);
        }
    }
    for k in keys.iter().filter(|k| !whole.contains(&k.0)) {
        if let Some(v) = lookup(r, old_db, &k.0, &k.1)? {
            base.insert(k.clone(), guard_version(r, held, &v)?);
        }
    }
    let window_before = window_leaves(r, &live.gate)?;
    let (drift, diagnostics) = drift_input(r, live, old_db, held, changed, view.controls())?;
    let drift_measured = matches!(drift, guard::DriftInput::Baseline { .. });
    // The grant the nominal header cites, as the step-before view holds it.
    let cited = header.and_then(|s| s.grant);
    let mut signed = None;
    let mut stamp = None;
    let mut found_same_step = false;
    let mut unreadable = false;
    let mut usage_before = None;
    let mut voided = false;
    if let Some(gid) = cited {
        let usage = grant_usage(r, &live.gate, &gid)?;
        usage_before = Some(usage);
        let key = (systables::GRANTS_TABLE.to_owned(), gid.to_hex());
        match lookup(r, old_db, &key.0, &key.1)? {
            None => found_same_step = changed.get(&key).is_some_and(|c| c.new.is_some()),
            Some(v) => match full_record(r, held, &v)?.and_then(|rec| systables::SignedGrant::from_record(&rec).ok()) {
                None => unreadable = true,
                Some(g) => {
                    let st = j1_step::stored_stamp(r, &live.gate, ObjectCode::Grant, &gid)?.map(|s| j1_step::gate_stamp_of(&s));
                    let sig = [guard::grant::GRANT_UNSIGNED, guard::grant::GRANT_BAD_SIGNATURE, guard::grant::GRANT_ROLE];
                    match st {
                        Some(s) if (s.counts && s.reason.is_none()) || s.reason.is_some_and(|c| sig.contains(&c)) => {
                            voided = grant_voided(&g.grant, &usage);
                            signed = Some(g);
                            stamp = Some(s);
                        }
                        _ => unreadable = true,
                    }
                }
            },
        }
    }
    let grant = match (cited, &signed, &stamp) {
        (Some(id), Some(g), Some(s)) => Some(guard::gate::CitedGrant {
            id,
            found: guard::grant::Found::Present {
                grant: &g.grant,
                trust: guard::grant::Trust::Stamp(s),
            },
            voided,
            before: usage_before.unwrap_or_default(),
        }),
        (Some(id), _, _) => Some(guard::gate::CitedGrant {
            id,
            found: if unreadable {
                guard::grant::Found::Unreadable
            } else if found_same_step {
                guard::grant::Found::SameStep
            } else {
                guard::grant::Found::Missing
            },
            voided,
            before: usage_before.unwrap_or_default(),
        }),
        (None, _, _) => None,
    };
    let mut step_view = view.step_view();
    // The effective freeze leaf reads as held when an open purge
    // holds its version; such a leaf fails the step closed, as one
    // that does not decode.
    let freeze_key = (guard::GUARD_TABLE.to_owned(), guard::emergency::FREEZE_ROW.to_owned());
    if let Some(guard::Version::Full(rec)) = step_view.controls.get(&freeze_key)
        && rec.hash().is_ok_and(|h| held.contains(&h))
    {
        let rec = rec.clone();
        step_view.controls.insert(freeze_key, guard::Version::Held(rec));
    }
    // The step-before effective marks, a held version unreadable.
    let marks: guard::Snapshot = view
        .marks()
        .iter()
        .map(|(k, v)| {
            let v = match v {
                guard::Version::Full(rec) if v.hash().is_ok_and(|h| held.contains(&h)) => guard::Version::Held(rec.clone()),
                other => other.clone(),
            };
            (k.clone(), v)
        })
        .collect();
    let verdict = guard::gate::replay_step(guard::gate::ReplayInput {
        view: &step_view,
        base: &base,
        ops: &ops,
        on_chain,
        op_root: Hash::ZERO,
        t_ms: now,
        ci,
        window: &window_before,
        drift,
        levels: levels.as_ref(),
        claims: &claims,
        grant,
        future_claims: &future,
        anchor_changed,
        proof: Some(guard::gate::ReplayProof { r, held, attribution, marks: &marks }),
    })?;
    let digest = verdict.judged.step.change_digest()?;
    // The event's impact: the
    // user rows and the control rows it wrote, never its evidence rows
    // (`_claims`, `_seals`, `_batches`, `_grants`, `_adopts`, `_reverts`,
    // `_sessions`), which only ever grow and would keep 17, 18, and 20 open
    // for good.
    let mut event = Vec::new();
    let mut before = Vec::new();
    for row in verdict
        .judged
        .step
        .rows
        .iter()
        .filter(|row| !row.table.starts_with('_') || guard::GATED_TABLES.contains(&row.table.as_str()))
    {
        event.push(encode_candidate(&row.table, &row.id, version_hash(row.after.as_ref())?));
        before.push((row.table.clone(), row.id.clone(), version_hash(row.before.as_ref())?));
    }
    let header_id = header.map(Session::id).transpose()?;
    let record = EventRecord {
        report: guard::report_hash(&guard::encode_report(&verdict.judged.report)?),
        event: verdict.judged.event.clone(),
        header: header_id,
        levels: levels.map(|l| l.into_iter().filter(|(k, _)| before.iter().any(|(t, i, _)| *t == k.0 && *i == k.1)).collect()),
        before,
    };
    let mut diagnostics = diagnostics;
    // A step that calls itself a revert and is not proven says why;
    // it was judged by the ordinary rules.
    if let Some(p) = &verdict.revert {
        diagnostics.extend(p.codes());
    }
    // An `allow` step whose confirmations do not all count
    // releases no control row; the reason is said, and the ledger opens 17
    // when that keeps a candidate of the step out of force.
    if verdict.judged.decision.verdict == guard::Verdict::Allow && !verdict.releases {
        diagnostics.push(BAD_CONFIRMATION);
    }
    Ok(E8Judged {
        verdict,
        digest,
        base,
        ops,
        window_before,
        usage_before,
        event,
        record,
        claims,
        drift_measured,
        diagnostics,
    })
}

/// The diagnostic of an `allow` step that brought a confirmation that does
/// not count.
const BAD_CONFIRMATION: &str = "bad-confirmation";

/// Most of a claim's `valid_ms` after the engine time of the step that
/// brings it (`claim-future`: strictly more is refused).
const CLAIM_FUTURE_MS: i64 = 3_600_000;

pub(crate) fn claim_future_horizon(t_ms: i64) -> Result<i64> {
    t_ms.checked_add(CLAIM_FUTURE_MS).ok_or(Error::Limit {
        what: "claim-future window",
        max: i64::MAX as u64,
    })
}

/// Whether a claim the step writes arrives in full for the first time: a
/// stamped kind ([`j1_step::STAMPED_KINDS`]) without a stamp in `gate`, any
/// other kind on a new key.
fn first_arrival(r: &dyn BackendRead, gate: &Hash, c: &crate::evidence::SignedClaim, id: &Hash, ch: &KeyChange) -> Result<bool> {
    if j1_step::STAMPED_KINDS.contains(&c.claim.kind.as_str()) {
        Ok(j1_step::stored_stamp(r, gate, ObjectCode::Claim, id)?.is_none())
    } else {
        Ok(ch.old.is_none())
    }
}

/// Whether any key of an event detail still holds the version the event
/// wrote, in `db` (its remaining impact).
fn impact_remains(r: &dyn BackendRead, db: &DbRoot, detail: &[Vec<u8>]) -> Result<bool> {
    for d in detail {
        let (t, i, v) = decode_candidate(d)?;
        if lookup(r, db, &t, &i)? == v {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the step changed any key an event detail names.
fn detail_touched(changed: &BTreeMap<Key, KeyChange>, detail: &[Vec<u8>]) -> Result<bool> {
    for d in detail {
        let (t, i, _) = decode_candidate(d)?;
        if changed.contains_key(&(t, i)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The gate leaves of E8's side of a step: the A14 window
/// after the step (what fell out of it removed, this step's event added
/// after the judgement), and the grant's usage, which only rises.
fn e8_edits(e8: &E8Judged, edits: &mut j1_step::GateEdits) -> Result<()> {
    let key = |e: &j1_events::StoredEvent| e.key();
    let after: BTreeSet<Vec<u8>> = e8.verdict.window.leaves.iter().map(|e| key(e)?.encode()).collect::<Result<_>>()?;
    let before: BTreeSet<Vec<u8>> = e8.window_before.iter().map(|e| key(e)?.encode()).collect::<Result<_>>()?;
    for e in &e8.window_before {
        let k = key(e)?;
        if !after.contains(&k.encode()?) {
            edits.drop_window(&k)?;
        }
    }
    for e in &e8.verdict.window.leaves {
        let k = key(e)?;
        if !before.contains(&k.encode()?) {
            edits.set_window(&k, &j1_state::WindowEvent { score: e.score })?;
        }
    }
    if let Some(g) = &e8.verdict.grant
        && let Some(after) = &g.usage
    {
        if !e8.usage_before.is_some_and(|b| j1_state::GrantUsage::may_replace(&b, after)) {
            return Err(corrupt("grant usage would fall"));
        }
        edits.set_usage(&g.id, after)?;
    }
    Ok(())
}

/// The ledger side of E8's judgement: 20 for each `reject`
/// reason no confirmation lifts, 18 for each exceeded grant dimension, 16
/// for each violated instance of a hard rule in force after the step, and
/// the closing of earlier 16 (holds under the rules in force), 18 and 20
/// (no remaining impact).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn e8_settle(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    e8: &E8Judged,
    view: &GateView,
    effective_after: &guard::Snapshot,
    session: Hash,
    new_db: &DbRoot,
    changed: &BTreeMap<Key, KeyChange>,
    policy_changed: bool,
    ci: bool,
    now: i64,
) -> Result<()> {
    let effective_before = view.controls();
    // A 17, 18, or 20 that closed because nothing of
    // its event remained opens again, under a new id that keeps the time of
    // the event, when a later step brings back a value the event wrote.
    live.j1_recur(txn, ed, changed, new_db, now)?;
    // A `claim-future` 20 stays open while its claim
    // is in the database and still more than an hour ahead of the step; it
    // closes when the claim is gone or the time has caught up. Neither the
    // impact rule nor a new judgement (which has no future claim) closes it.
    let horizon = now.checked_add(CLAIM_FUTURE_MS).ok_or(Error::Limit {
        what: "claim-future window",
        max: i64::MAX as u64,
    })?;
    let held_now = live.held()?;
    let mut future = BTreeSet::new();
    let mut caught_up = Vec::new();
    for (id, p) in live.open.iter().filter(|(_, p)| p.kind == PendingKind::GuardRejected && p.first_ms < now) {
        let Some(claim) = claim_future_target(p)? else { continue };
        future.insert(*id);
        let ahead = match lookup(&*txn, new_db, systables::CLAIMS_TABLE, &claim)? {
            Some(v) => full_record(&*txn, &held_now, &v)?
                .and_then(|rec| crate::evidence::SignedClaim::from_record(&rec).ok())
                .is_some_and(|c| c.claim.valid_ms > horizon),
            None => false,
        };
        if !ahead {
            caught_up.push(*id);
        }
    }
    for id in caught_up {
        let relief = j1_pending::Relief::Rejected {
            still_reject: false,
            needs_confirm: false,
            confirmed: false,
        };
        live.relieve_j1(txn, ed, id, &relief, now, false)?;
    }
    // Earlier 18 and 20: closed when nothing of the event remains (an event
    // that wrote no user or control row has no impact left at all).
    let mut gone = Vec::new();
    for (id, p) in live
        .open
        .iter()
        .filter(|(id, p)| matches!(p.kind, PendingKind::GrantExceeded | PendingKind::GuardRejected) && p.first_ms < now && !future.contains(*id))
    {
        let keys = key_parts(&p.detail);
        if keys.is_empty() || (detail_touched(changed, keys)? && !impact_remains(&*txn, new_db, keys)?) {
            gone.push((*id, p.kind));
        }
    }
    for (id, kind) in &gone {
        let relief = if *kind == PendingKind::GrantExceeded {
            j1_pending::Relief::Grant(j1_pending::GrantRelief::ImpactEmpty)
        } else {
            j1_pending::Relief::Rejected {
                still_reject: false,
                needs_confirm: false,
                confirmed: false,
            }
        };
        live.relieve_j1(txn, ed, *id, &relief, now, true)?;
    }
    // An earlier 17 closes on a confirmation that first appears now and
    // counts for the event as it was (its record), checked with this step's
    // gate view; an earlier 17 or 20 closes when its remaining impact,
    // judged again under the policy in force now, is `allow` (a 20: no
    // longer `reject`, and no confirmation needed). Judged again only when
    // the effective policy or the event's own keys changed.
    let held = live.held()?;
    let mut relieve = Vec::new();
    for (id, p) in live
        .open
        .iter()
        .filter(|(id, p)| matches!(p.kind, PendingKind::GuardUnconfirmed | PendingKind::GuardRejected) && p.first_ms < now && !future.contains(*id))
    {
        let Some(rec) = event_record(&p.detail)? else { continue };
        let keys = key_parts(&p.detail);
        let mut later = false;
        if p.kind == PendingKind::GuardUnconfirmed {
            let digest = Hash(p.object.get(1).and_then(|b| b.as_slice().try_into().ok()).ok_or(corrupt("guard-unconfirmed object"))?);
            later = late_confirmation(view, &rec.event, digest, &e8.claims, now, ci)?;
        }
        let rejudged = if !later && (policy_changed || detail_touched(changed, keys)?) {
            e8_rejudge(&*txn, &held, view, effective_after, new_db, &rec, keys, now)?
        } else {
            None
        };
        let relief = match p.kind {
            PendingKind::GuardUnconfirmed => j1_pending::Relief::Unconfirmed {
                later_confirmation: later,
                rejudged_allow: rejudged == Some(guard::Verdict::Allow),
            },
            _ => {
                let Some(v) = rejudged else { continue };
                j1_pending::Relief::Rejected {
                    still_reject: v == guard::Verdict::Reject || fixed_reject(&rec.event),
                    needs_confirm: matches!(v, guard::Verdict::Confirm(_)),
                    confirmed: false,
                }
            }
        };
        relieve.push((*id, relief));
    }
    for (id, relief) in relieve {
        live.relieve_j1(txn, ed, id, &relief, now, false)?;
    }
    let v = &e8.verdict;
    let mut recorded = vec![e8.record.encode()?];
    recorded.extend(e8.event.iter().cloned());
    for r in &v.rejected {
        let object = j1_pending::Object::GuardRejected { session, reason_key: r.key()? };
        live.raise_j1(txn, ed, object, recorded.clone(), now)?;
    }
    if let Some(g) = &v.grant
        && let guard::grant::Decision::Exceeded(codes) = &g.decision
    {
        for c in codes {
            let i = guard::grant::EXCEEDED.iter().position(|e| e == c).ok_or(corrupt("grant-exceeded code"))?;
            let object = j1_pending::Object::GrantExceeded {
                grant: g.id,
                session,
                dimension: j1_pending::Dimension::ALL[i],
            };
            live.raise_j1(txn, ed, object, e8.event.clone(), now)?;
        }
    }
    // 16 on the rules in force after the step (a raw rule that did not take
    // effect neither opens nor closes one).
    let (in_force, judged) = guard::gate::replay_invariants(effective_before, effective_after, &e8.base, &e8.ops)?;
    let mut holds = Vec::new();
    for (id, p) in live.open.iter().filter(|(_, p)| p.kind == PendingKind::Invariant && p.first_ms < now) {
        let j1_pending::Object::Invariant { rule_id, instance } = j1_pending::Object::parse(j1_pending::Kind::Invariant, &p.object)? else {
            return Err(corrupt("invariant object"));
        };
        if !in_force.contains(&rule_id) || judged.get(&rule_id).is_some_and(|keys| !keys.contains(&instance)) {
            holds.push(*id);
        }
    }
    for id in holds {
        live.relieve_j1(txn, ed, id, &j1_pending::Relief::Invariant { holds_under_effective: true }, now, true)?;
    }
    for (rule, keys) in &judged {
        for key in keys {
            live.raise_j1(txn, ed, j1_pending::Object::invariant(rule, *key)?, Vec::new(), now)?;
        }
    }
    Ok(())
}

/// The `_claims` id of a `claim-future` 20: the reason of its event record
/// whose key is the entry's; `None` for any other 20, or one without a
/// record.
fn claim_future_target(p: &Pending) -> Result<Option<String>> {
    let Some(rec) = event_record(&p.detail)? else { return Ok(None) };
    let Some(key) = p.object.get(1) else { return Ok(None) };
    for (r, _) in &rec.event.reasons {
        if r.code() == "claim-future" && r.key()?.0.as_slice() == key.as_slice() {
            return Ok(r.target().map(str::to_owned));
        }
    }
    Ok(None)
}

/// Whether the `confirm` claims first appearing with this step confirm
/// the event of an earlier 17 (subject its `change_digest`): judged
/// against the event as it was ([`EventRecord`]), with this step's gate
/// view, at this step's time (the late confirmations of
/// [`guard::authorization`]). A confirmation is needed: an event of
/// severity `none` is not approved this way.
fn late_confirmation(
    view: &GateView,
    event: &guard::authorization::Event,
    digest: Hash,
    claims: &[(crate::evidence::SignedClaim, Hash)],
    now: i64,
    ci: bool,
) -> Result<bool> {
    let own: Vec<&(crate::evidence::SignedClaim, Hash)> = claims
        .iter()
        .filter(|(c, _)| c.claim.kind == "confirm" && c.claim.subject == crate::evidence::Subject::Change(digest))
        .collect();
    let Some(gate) = view.trust() else { return Ok(false) };
    if own.is_empty() || event.verdict == guard::Verdict::Reject {
        return Ok(false);
    }
    let mut table = crate::evidence::Table::new();
    for (c, h) in &own {
        table.claim(c, *h)?;
    }
    let at = guard::authorization::Arrival {
        gate,
        candidate: None,
        table: &table,
        event_ms: now,
        t_ms: now,
        ci,
    };
    let refs: Vec<&crate::evidence::SignedClaim> = own.iter().map(|(c, _)| c).collect();
    let d = guard::authorization::decide(event, &at, &refs)?;
    Ok(d.approval == guard::authorization::Approval::Approved)
}

/// Whether the event has a `reject` reason no policy decides (a grant,
/// structure and entry, emergency state, space, purge): judging it again
/// under another policy never lifts it.
fn fixed_reject(event: &guard::authorization::Event) -> bool {
    use guard::hard_reject::{HardClass, hard_class};
    event.reasons.iter().any(|(r, s)| {
        *s == guard::Severity::Reject
            && !matches!(hard_class(r.code()), Some(HardClass::Invariant | HardClass::Content | HardClass::BlastRadius))
    })
}

/// E8's verdict on what is left of an earlier event, judged again
/// under the policy in force after this step ("the policy in force" is the
/// effective control rows,
/// never the raw ones): the keys that still hold the version the event
/// wrote, as one replayed step of the event's own header on the store as
/// it is now, each such key as it was before the event, with the levels
/// the event was judged with. No grant is cited, no A14 window or A15
/// baseline counts: a reason that comes from those is not decided by the
/// policy ([`fixed_reject`]). `None` when nothing is left, or the record
/// cannot place a key or the header.
#[allow(clippy::too_many_arguments)]
fn e8_rejudge(
    r: &dyn BackendRead,
    held: &Held,
    view: &GateView,
    effective_after: &guard::Snapshot,
    db: &DbRoot,
    rec: &EventRecord,
    keys: &[Vec<u8>],
    now: i64,
) -> Result<Option<guard::Verdict>> {
    let before_of: BTreeMap<Key, Option<Hash>> = rec.before.iter().map(|(t, i, v)| ((t.clone(), i.clone()), *v)).collect();
    let mut remaining = Vec::new();
    for d in keys {
        let (t, i, v) = decode_candidate(d)?;
        if lookup(r, db, &t, &i)? == v {
            let k = (t, i);
            let Some(before) = before_of.get(&k) else { return Ok(None) };
            remaining.push((k, *before, v));
        }
    }
    if remaining.is_empty() {
        return Ok(None);
    }
    let cfg = guard::GuardConfig::from_effective(effective_after)?;
    let mut whole: BTreeSet<String> = cfg.rules.values().map(|rule| rule.table.clone()).collect();
    whole.extend(remaining.iter().filter(|(k, _, _)| !k.0.starts_with('_')).map(|(k, _, _)| k.0.clone()));
    let mut base = guard::Snapshot::new();
    for t in &whole {
        for (id, v) in table_entries(r, db, t)? {
            base.insert((t.clone(), id), guard_version(r, held, &v)?);
        }
    }
    let mut ops = Vec::new();
    for (k, before, after) in &remaining {
        match before {
            Some(h) => {
                base.insert(k.clone(), guard_version(r, held, h)?);
            }
            None => {
                base.remove(k);
            }
        }
        let a = after.map(|h| guard_version(r, held, &h)).transpose()?;
        ops.push(match (before, a) {
            (None, Some(a)) => guard::WriteOp::Insert(k.clone(), a),
            (Some(_), Some(a)) => guard::WriteOp::Replace(k.clone(), a),
            (Some(_), None) => guard::WriteOp::Delete(k.clone()),
            (None, None) => continue,
        });
    }
    if let Some(h) = rec.header {
        let k = (SESSIONS.to_owned(), h.to_hex());
        let Some(v) = lookup(r, db, &k.0, &k.1)? else { return Ok(None) };
        base.remove(&k);
        ops.push(guard::WriteOp::Insert(k, guard_version(r, held, &v)?));
    }
    let levels: Option<guard::Levels> = rec
        .levels
        .as_ref()
        .map(|l| l.iter().filter(|(k, _)| remaining.iter().any(|(rk, _, _)| rk == *k)).map(|(k, v)| (k.clone(), *v)).collect());
    let step_view = guard::gate::StepView {
        controls: effective_after.clone(),
        trust: view.trust().cloned(),
    };
    let v = guard::gate::replay_step(guard::gate::ReplayInput {
        view: &step_view,
        base: &base,
        ops: &ops,
        on_chain: BTreeSet::new(),
        op_root: Hash::ZERO,
        t_ms: now,
        ci: false,
        window: &[],
        drift: guard::DriftInput::NeverReleased,
        levels: levels.as_ref(),
        claims: &[],
        grant: None,
        future_claims: &[],
        anchor_changed: false,
        proof: None,
    })?;
    Ok(Some(v.judged.decision.verdict))
}

/// Owner voids (object code, id) and retract targets that stand.
type Standing = (BTreeSet<(u8, Hash)>, BTreeSet<Hash>);

/// The standing facts that close a 19: every owner `void` (object code and
/// id) and every retract target of a claim in `db` whose stamp in the
/// `gate` tree at `gate` counts. A claim whose content cannot be read
/// stands for nothing. A retraction ends its target only as checked again
/// when it is used: the target is
/// present in `db`, is not itself a retraction, and is retracted by its
/// own actor or the owner (a purge only by the owner), and the retraction's
/// session is not named by `_reverts`.
fn standing_relief(r: &dyn BackendRead, gate: &Hash, db: &DbRoot, held: &Held) -> Result<Standing> {
    let mut voided = BTreeSet::new();
    let mut retracts: Vec<(Hash, String, Hash)> = Vec::new();
    let mut present: BTreeMap<Hash, (String, String)> = BTreeMap::new();
    for (_, v) in table_entries(r, db, systables::CLAIMS_TABLE)? {
        let Some(rec) = full_record(r, held, &v)? else { continue };
        let Ok(c) = crate::evidence::SignedClaim::from_record(&rec) else { continue };
        let Ok(cid) = c.claim.id() else { continue };
        present.insert(cid, (c.claim.kind.clone(), c.claim.actor.clone()));
        let is_void = c.claim.kind == "void" && c.claim.actor == crate::evidence::OWNER;
        if !is_void && c.claim.kind != "retract" {
            continue;
        }
        if !j1_step::stored_stamp(r, gate, ObjectCode::Claim, &cid)?.is_some_and(|s| s.counts()) {
            continue;
        }
        if is_void {
            if let Some(o) = crate::evidence::void_object(&c.claim) {
                voided.insert(o);
            }
        } else if let Some(t) = c.claim.retract_target() {
            retracts.push((t, c.claim.actor.clone(), c.claim.session));
        }
    }
    let mut retracted = BTreeSet::new();
    if retracts.is_empty() {
        return Ok((voided, retracted));
    }
    // The gate's effective markers after the step, never the raw
    // rows: a marker that cannot be read leaves every retraction's session
    // in doubt, so none ends its target.
    let (reverted, unknown) = j1_step::reverted_by(&j1_step::effective_marks(r, gate, systables::REVERTS_TABLE, held)?);
    for (target, actor, session) in retracts {
        if unknown || reverted.contains(&session) {
            continue;
        }
        let Some((kind, target_actor)) = present.get(&target) else { continue };
        let owner = actor == crate::evidence::OWNER;
        let fits = kind != "retract" && if kind == "purge" { owner } else { owner || actor == *target_actor };
        if fits {
            retracted.insert(target);
        }
    }
    Ok((voided, retracted))
}

/// First byte of the event record part of a 17 or 20 detail. A key part
/// never starts with it (its first byte is the length of a table name,
/// never 0), so a detail written before the record existed reads as it
/// did: no record, every part a key.
const EVENT_RECORD_TAG: u8 = 0x00;
/// Format of the event record part.
const EVENT_RECORD_V1: u8 = 0x01;

/// What a 17 or a 20 keeps of its event (the level, every reason instance, and
/// the impact numbers of the event's own time), so that a later step can
/// judge a first-appearing confirmation against the event as it was, and
/// judge the event's remaining impact again under the policy in force
/// then. Stored as the first detail part: `0x00 ‖ 0x01 ‖ CE(Map{before,
/// event, header, levels, report, severity})`.
#[derive(Clone, Debug)]
struct EventRecord {
    /// `report_hash` of the event's E8 report.
    report: Hash,
    /// The confirmation event ([`guard::authorization::Event::to_value`]).
    event: guard::authorization::Event,
    /// The nominal session when it is a real header new in the step.
    header: Option<Hash>,
    /// Every key of the event and its version before the event.
    before: Vec<(String, String, Option<Hash>)>,
    /// The levels the event was judged with, for its keys; `None` when
    /// they were not known.
    levels: Option<guard::Levels>,
}

impl EventRecord {
    fn encode(&self) -> Result<Vec<u8>> {
        let text = |s: &str| Value::Str(s.to_owned());
        let before = self
            .before
            .iter()
            .map(|(t, i, v)| Value::List(vec![text(t), text(i), v.map_or(Value::Null, |h| Value::Bytes(h.0.to_vec()))]))
            .collect();
        let levels = match &self.levels {
            None => Value::Null,
            Some(l) => Value::List(
                l.iter()
                    .map(|((t, i), (b, a))| Value::List(vec![text(t), text(i), Value::Int(i64::from(*b)), Value::Int(i64::from(*a))]))
                    .collect(),
            ),
        };
        let map = Value::Map(vec![
            ("before".to_owned(), Value::List(before)),
            ("event".to_owned(), self.event.to_value()?),
            ("header".to_owned(), self.header.map_or(Value::Null, |h| Value::Bytes(h.0.to_vec()))),
            ("levels".to_owned(), levels),
            ("report".to_owned(), Value::Bytes(self.report.0.to_vec())),
            ("severity".to_owned(), text(self.event.severity().code())),
        ]);
        let mut out = vec![EVENT_RECORD_TAG, EVENT_RECORD_V1];
        out.extend_from_slice(&ce_of(&map)?);
        Ok(out)
    }

    fn decode(b: &[u8]) -> Result<EventRecord> {
        let bad = || corrupt("an event record is not its shape");
        if b.get(..2) != Some(&[EVENT_RECORD_TAG, EVENT_RECORD_V1][..]) {
            return Err(bad());
        }
        let Value::Map(m) = ce::decode(&b[2..]).map_err(|_| bad())? else { return Err(bad()) };
        let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
        if names != ["before", "event", "header", "levels", "report", "severity"] {
            return Err(bad());
        }
        let hash = |v: &Value| match v {
            Value::Bytes(x) => x.as_slice().try_into().map(Hash).map_err(|_| bad()),
            _ => Err(bad()),
        };
        let text = |v: &Value| match v {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(bad()),
        };
        let Value::List(bl) = &m[0].1 else { return Err(bad()) };
        let mut before = Vec::with_capacity(bl.len());
        for x in bl {
            let Value::List(p) = x else { return Err(bad()) };
            let [t, i, v] = p.as_slice() else { return Err(bad()) };
            let v = match v {
                Value::Null => None,
                v => Some(hash(v)?),
            };
            before.push((text(t)?, text(i)?, v));
        }
        let event = guard::authorization::Event::from_value(&m[1].1).map_err(|_| bad())?;
        let header = match &m[2].1 {
            Value::Null => None,
            v => Some(hash(v)?),
        };
        let levels = match &m[3].1 {
            Value::Null => None,
            Value::List(ll) => {
                let mut out = guard::Levels::new();
                for x in ll {
                    let Value::List(p) = x else { return Err(bad()) };
                    let [t, i, Value::Int(lb), Value::Int(la)] = p.as_slice() else { return Err(bad()) };
                    let lv = |n: i64| u8::try_from(n).map_err(|_| bad());
                    out.insert((text(t)?, text(i)?), (lv(*lb)?, lv(*la)?));
                }
                Some(out)
            }
            _ => return Err(bad()),
        };
        let report = hash(&m[4].1)?;
        if text(&m[5].1)? != event.severity().code() {
            return Err(bad());
        }
        Ok(EventRecord { report, event, header, before, levels })
    }
}

/// The event record of a 17 or 20 detail, when it has one.
fn event_record(detail: &[Vec<u8>]) -> Result<Option<EventRecord>> {
    match detail.first() {
        Some(d) if d.first() == Some(&EVENT_RECORD_TAG) => EventRecord::decode(d).map(Some),
        _ => Ok(None),
    }
}

/// The key parts of a 17, 18, or 20 detail (the event record left out).
fn key_parts(detail: &[Vec<u8>]) -> &[Vec<u8>] {
    match detail.first() {
        Some(d) if d.first() == Some(&EVENT_RECORD_TAG) => &detail[1..],
        _ => detail,
    }
}

/// One kept candidate of a `GuardUnconfirmed` detail.
fn encode_candidate(table: &str, id: &str, raw: Option<Hash>) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, table.as_bytes());
    put_bytes(&mut out, id.as_bytes());
    if let Some(h) = raw {
        out.extend_from_slice(&h.0);
    }
    out
}

fn decode_candidate(b: &[u8]) -> Result<(String, String, Option<Hash>)> {
    let mut r = Rd::new(b);
    let table = text(r.bytes()?)?.to_owned();
    let id = text(r.bytes()?)?.to_owned();
    let rest = r.rest();
    let raw = match rest.len() {
        0 => None,
        32 => Some(hash_of(rest)?),
        _ => return Err(corrupt("guard-unconfirmed candidate")),
    };
    Ok((table, id, raw))
}

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static SKIP_MARKER_LEDGER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only (feature `fault-injection`): while on, replay on this thread
/// opens and closes no `MarkerDiverged` (22), so a test can show that the
/// publish gate's direct comparison stands on its own.
#[cfg(feature = "fault-injection")]
pub fn skip_marker_ledger(on: bool) {
    SKIP_MARKER_LEDGER.with(|c| c.set(on));
}

/// The fix a `MarkerDiverged` (22) names: the raw row is there without its
/// release, or the raw row is gone while the gate keeps it in force.
fn marker_fix(raw: Option<Hash>) -> &'static str {
    if raw.is_some() {
        "raw-extra: delete this _reverts row; to revert, open a new revert session (the same marker never comes back into force)"
    } else {
        "raw-missing: put this _reverts row back as it was; to unrevert, use the formal entry"
    }
}

/// 22: after the step, the open `MarkerDiverged` entries are
/// exactly the `_reverts` keys whose raw version is not the effective leaf.
/// Both sides change only on the step's own rows, so only those are looked
/// at ([`marker_divergence`] is the whole-table check). Only the two
/// agreeing closes an entry.
fn marker_ledger(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    changed: &BTreeMap<Key, KeyChange>,
    marks_after: &guard::Snapshot,
    now: i64,
) -> Result<()> {
    #[cfg(feature = "fault-injection")]
    if SKIP_MARKER_LEDGER.with(std::cell::Cell::get) {
        return Ok(());
    }
    for (k, ch) in changed.iter().filter(|(k, _)| k.0 == systables::REVERTS_TABLE) {
        let effective = version_hash(marks_after.get(k))?;
        let object = j1_pending::Object::MarkerDiverged { table: k.0.clone(), id: k.1.clone() };
        if ch.new == effective {
            if let Some(id) = live.open_id(PendingKind::MarkerDiverged, &object.parts()) {
                live.relieve_j1(txn, ed, id, &j1_pending::Relief::Marker { same: true }, now, false)?;
            }
        } else {
            live.raise_j1(txn, ed, object, vec![marker_fix(ch.new).as_bytes().to_vec()], now)?;
        }
    }
    Ok(())
}

/// The `_reverts` keys whose raw version at the head of `r` differs from
/// the effective leaf of the replay state's gate, one side absent
/// included; the whole table on each side, never the pending ledger.
/// Formal grading reads the raw rows, so the publish gate refuses while any
/// is left ([`check_publish`], the formal ticket).
///
/// # Errors
///
/// [`Error::Invalid`] without a replay state; storage errors.
pub fn marker_divergence(r: &dyn BackendRead) -> Result<Vec<Key>> {
    let st = state(r)?.ok_or_else(|| Error::invalid("the store has no replay state"))?;
    divergence_at(r, &st.gate, &head_db_of(r)?)
}

fn head_db_of(r: &dyn BackendRead) -> Result<DbRoot> {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return Ok(DbRoot::default());
    }
    commit::read_db(r, &commit::read_commit(r, &head.commit)?.db_root)
}

/// [`marker_divergence`] of the `_reverts` table in `db` against the
/// effective leaves of the gate tree `gate`.
fn divergence_at(r: &dyn BackendRead, gate: &Hash, db: &DbRoot) -> Result<Vec<Key>> {
    let mut raw: BTreeMap<String, Hash> = BTreeMap::new();
    for (id, v) in table_entries(r, db, systables::REVERTS_TABLE)? {
        raw.insert(id, v);
    }
    let effective = j1_step::effective_marks(r, gate, systables::REVERTS_TABLE, &BTreeSet::new())?;
    let mut out = Vec::new();
    for ((t, id), v) in &effective {
        if raw.get(id) != Some(&v.hash()?) {
            out.push((t.clone(), id.clone()));
        }
    }
    for id in raw.keys() {
        if !effective.contains_key(&(systables::REVERTS_TABLE.to_owned(), id.clone())) {
            out.push((systables::REVERTS_TABLE.to_owned(), id.clone()));
        }
    }
    out.sort();
    Ok(out)
}

/// The publish gate's direct check: [`Error::Pending`] with the
/// number of diverged `_reverts` keys ([`marker_divergence`]).
fn markers_agree(r: &dyn BackendRead) -> Result<()> {
    let d = marker_divergence(r)?;
    if d.is_empty() {
        return Ok(());
    }
    Err(Error::Pending { count: d.len() as u64 })
}

fn version_hash(v: Option<&guard::Version>) -> Result<Option<Hash>> {
    v.map(guard::Version::hash).transpose()
}

/// The pending side of a J1 step: 17 for an event whose
/// control candidates stay out of force or (under E8) that needs a
/// confirmation it lacks, 19 for first stamps whose signature does not
/// verify, and their closing at later steps through [`j1_pending`].
#[allow(clippy::too_many_arguments)]
fn j1_settle(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    ed: &mut Edits,
    judged: &J1Judged,
    nominal: Hash,
    e8: Option<&E8Judged>,
    new_db: &DbRoot,
    changed: &BTreeMap<Key, KeyChange>,
    now: i64,
) -> Result<()> {
    let out = &judged.outcome;
    // 17: it closes at a later step once nothing of the event is kept: no
    // control candidate stays out of force, and no data key still holds
    // the version the event wrote.
    let mut gone = Vec::new();
    {
        let none = guard::Snapshot::new();
        let raw = live.controls.as_ref().unwrap_or(&none);
        for (id, p) in live.open.iter().filter(|(_, p)| p.kind == PendingKind::GuardUnconfirmed && p.first_ms < now) {
            let mut kept = false;
            let mut data = Vec::new();
            for d in key_parts(&p.detail) {
                let (t, i, v) = decode_candidate(d)?;
                if !guard::GATED_TABLES.contains(&t.as_str()) {
                    data.push(d.clone());
                    continue;
                }
                let key = (t, i);
                let now_raw = version_hash(raw.get(&key))?;
                kept |= now_raw == v && version_hash(out.effective_after.get(&key))? != now_raw;
            }
            if !kept && !data.is_empty() {
                kept = !detail_touched(changed, &data)? || impact_remains(&*txn, new_db, &data)?;
            }
            if !kept {
                gone.push(*id);
            }
        }
    }
    for id in gone {
        // Nothing of the event is kept: the impact is empty, the judgement
        // again is trivially `allow`. It opens again when a later step
        // brings back what the event wrote.
        let relief = j1_pending::Relief::Unconfirmed {
            later_confirmation: false,
            rejudged_allow: true,
        };
        live.relieve_j1(txn, ed, id, &relief, now, true)?;
    }
    if let Some(digest) = judged.change_digest {
        let mut kept = Vec::new();
        for c in &out.retained {
            if judged.touched.contains(&(c.table.clone(), c.id.clone())) {
                kept.push(encode_candidate(&c.table, &c.id, version_hash(c.raw.as_ref())?));
            }
        }
        // Without E8's judgement: an event whose own candidates stay out of
        // force (none kept, nothing to hold: no entry). With it: the event
        // needs a confirmation it does not have; a `reject` is 20's. An
        // `allow` event that brought a confirmation that does not count
        // keeps its own candidates out of force: that opens 17 too. The
        // detail starts with the event's record.
        let detail = match e8 {
            Some(e) => {
                let held_back = e.verdict.judged.decision.verdict == guard::Verdict::Allow && !e.verdict.releases && !kept.is_empty();
                if e.verdict.unconfirmed || held_back {
                    let mut d = vec![e.record.encode()?];
                    d.extend(e.event.iter().cloned());
                    Some(d)
                } else {
                    None
                }
            }
            None => (!kept.is_empty()).then_some(kept),
        };
        if let Some(detail) = detail {
            let object = j1_pending::Object::GuardUnconfirmed {
                session: nominal,
                change_digest: digest,
            };
            live.raise_j1(txn, ed, object, detail, now)?;
        }
    }
    // 19: closed at a later step while a standing fact names the object: a
    // Carry filled its stamp, or a claim in the root whose stamp counts is
    // an owner `void` or a retract naming it (whichever came first).
    let open19: Vec<(Hash, Vec<Vec<u8>>)> = live
        .open
        .iter()
        .filter(|(_, p)| p.kind == PendingKind::BadSignature && p.first_ms < now)
        .map(|(id, p)| (*id, p.object.clone()))
        .collect();
    if !open19.is_empty() {
        let held = live.held()?;
        let (voided, retracted) = standing_relief(&*txn, &live.gate, new_db, &held)?;
        for (id, object) in open19 {
            let j1_pending::Object::BadSignature { code, id: oid } = j1_pending::Object::parse(j1_pending::Kind::BadSignature, &object)? else {
                return Err(corrupt("bad-signature object"));
            };
            let carry = j1_step::stored_stamp(&*txn, &live.gate, code, &oid)?.is_some_and(|s| s.carry.is_some());
            let relief = j1_pending::Relief::BadSignature {
                retract: code == ObjectCode::Claim && retracted.contains(&oid),
                owner_void: voided.contains(&(code.code(), oid)),
                carry,
            };
            live.relieve_j1(txn, ed, id, &relief, now, false)?;
        }
    }
    raise_bad_signatures(txn, live, ed, out, now)
}

/// 19: raised for every first stamp of `out` that is `bad-signature` or
/// `grant-bad-signature`, whether the step's own rows or the rows a
/// released hold revealed took it.
fn raise_bad_signatures(txn: &mut dyn BackendTxn, live: &mut Live, ed: &mut Edits, out: &j1_step::StepOutcome, now: i64) -> Result<()> {
    for (object, id) in &out.stamped {
        let Some(s) = out.evidence.stamp(*object, id) else { continue };
        if matches!(s.reason.as_str(), "bad-signature" | "grant-bad-signature") {
            let o = j1_pending::Object::BadSignature { code: *object, id: *id };
            live.raise_j1(txn, ed, o, vec![s.reason.as_bytes().to_vec()], now)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn replay_commit(
    txn: &mut dyn BackendTxn,
    live: &mut Live,
    c: &GitCommit,
    changes: &[PathChange],
    anchor: Option<&j1_anchor::AnchorStep>,
    trust: (&Hash, Option<&[u8]>),
    opts: &Options<'_>,
    ci: Option<CiRun>,
    switch_archive: Option<&str>,
) -> Result<StepReport> {
    if c.oid.len() != live.id_len || c.parents.iter().any(|p| p.len() != live.id_len) {
        return Err(Error::invalid("git id length differs from the replay's object format"));
    }
    let rt = match ci {
        Some(run) => candidate_time(live.time, run.now_ms)?,
        None => commit::replay_time(live.time, c.committer_secs)?,
    };
    let now = rt.time_ms;
    let mut step = StepReport {
        git: c.oid.clone(),
        commit: Hash::ZERO,
        time_ms: now,
        replay_id: Hash::ZERO,
        opened: Vec::new(),
        reopened: Vec::new(),
        closed: Vec::new(),
        masked: Vec::new(),
        not_stored: Vec::new(),
        held: Vec::new(),
        undecidable: Vec::new(),
        limits: None,
        e8: None,
        anchor_broken: false,
        files_root: Hash::ZERO,
        grade: None,
    };
    let old_db = if live.commit == Hash::ZERO {
        DbRoot::default()
    } else {
        commit::read_db(&*txn, &commit::read_commit(&*txn, &live.commit)?.db_root)?
    };
    let mut ed = Edits::default();
    let mut files_edits: BTreeMap<Vec<u8>, Option<Hash>> = BTreeMap::new();
    let mut paths_edits: BTreeMap<Vec<u8>, Option<Hash>> = BTreeMap::new();
    let mut index_edits: Vec<(Vec<u8>, Option<Hash>)> = Vec::new();
    let mut affected: BTreeSet<Key> = BTreeSet::new();
    // What the holds open before this step name reads as unreadable
    // until step 6 settles them again.
    let held = live.held()?;

    // 1. Every changed path.
    let t_paths = probe::span(Seg::Paths);
    let mut ahead = encode_ahead(changes, &live.encoded).into_iter();
    for ch in changes {
        let file_ahead = ahead.next().flatten();
        let managed = std::str::from_utf8(&ch.path)
            .ok()
            .and_then(|p| dump::parse_path(p).map(|m| (p.to_owned(), m.table)));
        let old_ids = match &managed {
            Some((p, _)) => ids_at(&*txn, &live.paths, p)?,
            None => Vec::new(),
        };
        let path_obj = vec![ch.path.clone()];
        match &ch.read {
            PathRead::Absent => {
                files_edits.insert(file_key(&ch.path), None);
                if let Some((p, table)) = &managed {
                    for (id, _) in &old_ids {
                        paths_edits.insert(paths_key(p, id), None);
                        index_edits.push((index_key(table, id, p), None));
                        affected.insert((table.clone(), id.clone()));
                    }
                }
                live.settle(txn, &mut ed, PendingKind::Unparseable, &path_obj, now)?;
            }
            PathRead::Bad { blob: b, reason } => {
                mark_bad(txn, live, &mut ed, &mut files_edits, &ch.path, b, reason, now)?;
            }
            PathRead::Usable { blob: b, file } => {
                let Some((p, table)) = &managed else {
                    mark_bad(txn, live, &mut ed, &mut files_edits, &ch.path, b, "path", now)?;
                    continue;
                };
                let records = match load_file(txn, &held, file, &old_db, &mut live.encoded, file_ahead)? {
                    Ok(r) => r,
                    Err(reason) => {
                        mark_bad(txn, live, &mut ed, &mut files_edits, &ch.path, b, &reason, now)?;
                        continue;
                    }
                };
                let new_ids: BTreeMap<&str, Hash> = records.iter().map(|(id, h)| (id.as_str(), *h)).collect();
                for (id, _) in &old_ids {
                    if !new_ids.contains_key(id.as_str()) {
                        paths_edits.insert(paths_key(p, id), None);
                        index_edits.push((index_key(table, id, p), None));
                        affected.insert((table.clone(), id.clone()));
                    }
                }
                for (id, h) in &new_ids {
                    if old_ids.iter().any(|(o, oh)| o == id && oh == h) {
                        continue;
                    }
                    paths_edits.insert(paths_key(p, id), Some(*h));
                    index_edits.push((index_key(table, id, p), Some(*h)));
                    affected.insert((table.clone(), (*id).to_owned()));
                }
                let e = FileEntry {
                    usable: true,
                    blob: b.clone(),
                    last_usable: Some(b.clone()),
                };
                files_edits.insert(file_key(&ch.path), Some(txn.put_object(ObjKind::BLOB, &e.encode())?));
                live.settle(txn, &mut ed, PendingKind::Unparseable, &path_obj, now)?;
            }
        }
    }
    drop(t_paths);

    // 2. Candidates and the new state of every affected record.
    let t_cands = probe::span(Seg::Candidates);
    let mut old_cands: BTreeMap<Key, Vec<(String, Hash)>> = BTreeMap::new();
    for k in &affected {
        old_cands.insert(k.clone(), candidates(&*txn, &k.0, &k.1)?);
    }
    for (k, v) in &index_edits {
        match v {
            Some(h) => txn.kv_put(INDEX, k, &h.0)?,
            None => txn.kv_del(INDEX, k)?,
        }
    }
    let mut changed: BTreeMap<Key, KeyChange> = BTreeMap::new();
    for k in &affected {
        let new_c = candidates(&*txn, &k.0, &k.1)?;
        let obj = key_object(k);
        if new_c.len() >= 2 {
            let paths = new_c.iter().map(|(p, _)| p.as_bytes().to_vec()).collect();
            live.raise(txn, &mut ed, PendingKind::DuplicateId, obj, paths, now)?;
        } else {
            live.settle(txn, &mut ed, PendingKind::DuplicateId, &obj, now)?;
        }
        let before = lookup(&*txn, &old_db, &k.0, &k.1)?;
        let mut after = new_c.first().map(|(_, h)| *h);
        if after.is_none()
            && k.0 == SESSIONS
            && let Some(b) = before
            && replay_made(&*txn, &held, &k.1, &b)?
        {
            after = before;
        }
        if before != after {
            let old_first = old_cands.get(k).and_then(|v| v.first()).map(|(p, _)| p.as_str());
            changed.insert(
                k.clone(),
                KeyChange {
                    old: before,
                    new: after,
                    same_winner: old_first.is_some() && old_first == new_c.first().map(|(p, _)| p.as_str()),
                },
            );
        }
    }

    drop(t_cands);

    // 3. Nonces, before this commit's writes reach the history tables.
    let t_attrib = probe::span(Seg::Attrib);
    for (k, ch) in &changed {
        match (ch.old, ch.new) {
            (Some(o), Some(n)) => {
                let (old, new) = (full_record(&*txn, &held, &o)?, full_record(&*txn, &held, &n)?);
                match (ch.same_winner, old, new) {
                    (true, Some(old), Some(new)) => nonce_check(txn, live, &mut ed, &k.0, &k.1, &old, &new, now)?,
                    (false, _, _) => step.undecidable.push((k.0.clone(), k.1.clone(), "winning path changed".to_owned())),
                    _ => step.undecidable.push((k.0.clone(), k.1.clone(), "masked version".to_owned())),
                }
            }
            (Some(_), None) => settle_record_nonces(txn, live, &mut ed, k, now)?,
            _ => {}
        }
    }

    // 4. Sessions and attribution. A header declares only the first time it
    // appears on the chain, in full, with an ordinary actor.
    let mut real: BTreeMap<Hash, Session> = BTreeMap::new();
    for (k, ch) in &changed {
        if k.0 == SESSIONS
            && ch.old.is_none()
            && let Some(v) = ch.new
            && let Some(rec) = full_record(&*txn, &held, &v)?
            && let Ok(s) = Session::from_record(&rec)
            && s.actor != UNATTRIBUTED_ACTOR
            && history::history(&*txn, SESSIONS, &k.1)?.is_empty()
        {
            real.insert(s.id()?, s);
        }
    }
    let mut owner: BTreeMap<Key, Option<Hash>> = BTreeMap::new();
    let mut syn_touched: Vec<Key> = Vec::new();
    let mut syn_deleted: Vec<Key> = Vec::new();
    let mut ambiguous: Vec<(Key, Vec<Hash>, bool)> = Vec::new();
    let mut exempt: Vec<Key> = Vec::new();
    for (k, ch) in &changed {
        if k.0 == SESSIONS
            && ch.old.is_none()
            && let Some(h) = systables::parse_hex(&k.1)
            && real.contains_key(&h)
        {
            owner.insert(k.clone(), Some(h));
            continue;
        }
        // Rows the guard's exclusion predicate removes are not
        // undeclared changes; they belong to the commit's session.
        if ch.old.is_none() && attribution_exempt(&*txn, &held, &k.0, ch.new)? {
            exempt.push(k.clone());
            continue;
        }
        if let Some(v) = ch.new
            && let Some(by) = author_of(&*txn, &held, &k.0, &v)?
            && real.contains_key(&by)
        {
            owner.insert(k.clone(), Some(by));
            continue;
        }
        let deleting = ch.new.is_none();
        let declarers: Vec<Hash> = real
            .iter()
            .filter(|(_, s)| {
                if deleting {
                    s.reason_for(&k.0, &k.1).is_some()
                } else {
                    s.touched.binary_search(k).is_ok()
                }
            })
            .map(|(h, _)| *h)
            .collect();
        match declarers.as_slice() {
            [] => {
                owner.insert(k.clone(), None);
                if deleting {
                    syn_deleted.push(k.clone());
                } else {
                    syn_touched.push(k.clone());
                }
            }
            [one] => {
                owner.insert(k.clone(), Some(*one));
            }
            [first, ..] => {
                owner.insert(k.clone(), Some(*first));
                ambiguous.push((k.clone(), declarers.clone(), deleting));
            }
        }
    }
    let unattributed = !syn_touched.is_empty() || !syn_deleted.is_empty();
    let mut syn_id = None;
    let mut syn_kind = None;
    if unattributed || real.is_empty() {
        let s = Session::unattributed(syn_touched.clone(), syn_deleted.clone(), now)?;
        syn_kind = Some(s.kind);
        let rec = s.unattributed_record()?;
        let id = s.id()?;
        let v = if record::speed_off('E') {
            txn.put_object(ObjKind::RECORD, &rec.encode()?)?
        } else {
            let (bytes, h) = rec.encode_with(&record::Limits::default())?;
            txn.put_known(ObjKind::RECORD, &bytes, &h)?
        };
        let k = (SESSIONS.to_owned(), id.to_hex());
        let before = lookup(&*txn, &old_db, SESSIONS, &k.1)?;
        if before != Some(v) {
            changed.insert(
                k.clone(),
                KeyChange {
                    old: before,
                    new: Some(v),
                    same_winner: false,
                },
            );
            owner.insert(k, Some(id));
        }
        syn_id = Some(id);
    }
    let session = match (real.keys().next().copied(), syn_id) {
        (Some(h), _) | (None, Some(h)) => h,
        (None, None) => return Err(Error::invalid("a replayed commit has no session")),
    };
    for k in exempt {
        owner.insert(k, Some(session));
    }
    let owner_of = |k: &Key| -> Hash { owner.get(k).copied().flatten().or(syn_id).unwrap_or(session) };
    let mut entries = Vec::new();
    for k in changed.keys() {
        let o = owner_of(k);
        if o != session {
            entries.push(AttribEntry {
                table: k.0.clone(),
                id: k.1.clone(),
                field: String::new(),
                session: o,
            });
        }
    }

    drop(t_attrib);

    // J1: stamps and control rows on the step-before view, before this
    // step's history and state exist.
    let nominal_kind = real.get(&session).map(|s| s.kind).or(syn_kind).unwrap_or(SessionKind::Work);
    let view = GateView::load(&*txn, &live.gate, trust.0, trust.1)?;
    // E8 judges the step on the step-before view and the raw
    // changes, before the step core asks for any release.
    // A commit that changes nothing the store holds (no `db/` change, no
    // session) has no event: its only row is the engine's own synthetic
    // header, so E8 does not judge it (a code-only commit on main does
    // not open 17).
    // The skip rests on the managed inputs the
    // step really had (no `db/` or `trust/` path changed, a root path that
    // changed its type included), not only on the rows it left.
    let syn_key = syn_id.map(|h| (SESSIONS.to_owned(), h.to_hex()));
    let no_event = real.is_empty() && changed.keys().all(|k| Some(k) == syn_key.as_ref()) && changes.is_empty() && anchor.is_none();
    let e8 = match opts.step {
        Some(rule) if rule.judges() && !no_event => {
            // The step-before levels of what the step writes (normal
            // replay and CI alike: CI is never wider than main).
            let levels = step_levels(txn, live, &held, &changed)?;
            // A step that also moves the effective anchor chain
            // is no legal unfreeze alone.
            let anchor_changed = anchor.is_some_and(j1_anchor::AnchorStep::changed);
            Some(e8_judge(
                &*txn, live, &view, &old_db, &held, &changed, real.get(&session), syn_id, now, ci.is_some(), levels, &entries, anchor_changed,
            )?)
        }
        _ => None,
    };
    let judged = j1_judge(&*txn, live, &view, &old_db, &held, &changed, (session, nominal_kind), now, opts.step.as_ref(), e8.as_ref())?;
    if judged.outcome.released.iter().any(|(t, i)| t == guard::GUARD_TABLE && i == LIMITS_ID) {
        step.limits = Some(limits_of(&judged.outcome.effective_after)?);
    }
    if let Some(e) = &e8 {
        let v = &e.verdict;
        let report_ce = guard::encode_report(&v.judged.report)?;
        step.e8 = Some(E8Summary {
            verdict: v.judged.report.verdict,
            reasons: v
                .judged
                .report
                .reasons
                .iter()
                .map(|r| Ok((r.instance.code().to_owned(), r.instance.key()?, r.effective)))
                .collect::<Result<_>>()?,
            change_digest: e.digest,
            bounds: v.bounds()?,
            own_fifths: u64::try_from(v.judged.report.trust.a1_score).map_err(|_| corrupt("a1 score"))?,
            window_sum: v.window.window_sum,
            drift_measured: e.drift_measured,
            diagnostics: e.diagnostics.clone(),
            releases: v.releases,
            report: guard::report_hash(&report_ce),
            report_ce,
            confirmations: v.confirmations.clone(),
        });
    }

    // 5. The engine commit.
    let t_tables = probe::span(Seg::Tables);
    let mut per_table: BTreeMap<&str, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (k, ch) in &changed {
        per_table.entry(k.0.as_str()).or_default().insert(k.1.as_bytes().to_vec(), ch.new);
    }
    let mut roots: BTreeMap<String, Hash> = old_db.tables.iter().cloned().collect();
    for (t, edits) in &per_table {
        let base = roots.get(*t).copied().unwrap_or_else(prolly::empty_root);
        roots.insert((*t).to_owned(), apply_tree(txn, &base, edits)?);
    }
    let tables: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    let db_root = commit::write_db(txn, &tables)?;
    let attribution = if entries.is_empty() {
        None
    } else {
        Some(commit::write_attribution(txn, &Attribution::new(entries)?)?)
    };
    let cm = Commit {
        parents: if live.commit == Hash::ZERO { Vec::new() } else { vec![live.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: now,
        session,
        attribution,
        proposal: real.get(&session).and_then(|s| s.proposal_hash),
        impact: None,
        git: Some(GitSource {
            commit: c.oid.clone(),
            parents: c.parents.clone(),
        }),
    };
    // `commit::write_commit` would run `verify_commit` here and
    // `history::step`/`switch` runs it again (`publish_step`/
    // `publish_switch`) on the same parents and roots; it reads neither the
    // commit object nor anything this step writes after it, so storing the
    // object and leaving the one check to `step`/`switch` is the same
    // check.
    let head = {
        let want = cm.hash()?;
        if record::speed_off('E') {
            if txn.put_object(ObjKind::COMMIT, &cm.encode()?)? != want {
                return Err(Error::invalid("commit hash differs from the store's hash rule"));
            }
        } else {
            txn.put_known(ObjKind::COMMIT, &cm.encode()?, &want)?;
        }
        Head {
            txn: 0,
            commit: want,
            db_root: cm.db_root,
            time_ms: cm.time_ms,
        }
    };
    drop(t_tables);
    // The step's gate leaves (anchor, stamps, control rows) in one write,
    // then its state as far as it is known (this commit, this anchor, the
    // pending trees before the step): the grade the history sync maintains
    // reads this step's chain, never the parent's.
    let mut gate_edits = judged.outcome.edits.clone();
    if let Some(a) = anchor.filter(|a| a.changed())
        && let Some(e) = a.effective()
    {
        gate_edits.set_anchor(&AnchorLeaf::new(e.statements().to_vec())?);
    }
    if let Some(e) = &e8 {
        e8_edits(e, &mut gate_edits)?;
    }
    if !gate_edits.is_empty() {
        live.gate = gate_edits.write(txn, &live.gate)?;
    }
    live.commit = head.commit;
    live.cursor = c.oid.clone();
    live.publish(txn)?;
    let t_history = probe::span(Seg::History);
    match switch_archive {
        Some(name) => {
            history::switch(txn, head, Some(name))?;
            // A switch renumbers the history, so the steps
            // A15 found for seal roots (this step's E8 already looked) are
            // stale; they are found again on the new sequence.
            live.seal_steps.clear();
        }
        None => {
            history::step(txn, head)?;
        }
    }
    drop(t_history);
    if let Some(bound) = live.seal_steps.get_mut(&db_root) {
        *bound = history::tip(&*txn)?.map(|e| e.seq);
    }
    step.commit = head.commit;
    let new_db = commit::read_db(&*txn, &db_root)?;

    // 6. Pending entries.
    let t_pending = probe::span(Seg::Pending);
    if let Some(a) = anchor {
        match a.verdict() {
            j1_anchor::Verdict::Broken(why) => {
                step.anchor_broken = true;
                live.raise_j1(txn, &mut ed, j1_pending::Object::TrustBroken, vec![why.code().as_bytes().to_vec()], now)?;
            }
            _ => {
                if let Some(id) = live.open_id(PendingKind::TrustBroken, &j1_pending::Object::TrustBroken.parts()) {
                    let relief = j1_pending::Relief::Trust { verifies: true, extends: true };
                    live.relieve_j1(txn, &mut ed, id, &relief, now, false)?;
                }
            }
        }
    }
    j1_settle(txn, live, &mut ed, &judged, session, e8.as_ref(), &new_db, &changed, now)?;
    marker_ledger(txn, live, &mut ed, &changed, &judged.outcome.marks_after, now)?;
    if let Some(e) = &e8 {
        let policy_changed = !judged.outcome.released.is_empty();
        e8_settle(txn, live, &mut ed, e, &view, &judged.outcome.effective_after, session, &new_db, &changed, policy_changed, ci.is_some(), now)?;
    }
    if rt.clamped {
        live.raise(txn, &mut ed, PendingKind::TimeClamped, Vec::new(), vec![c.committer_secs.to_be_bytes().to_vec()], now)?;
    }
    if let (true, Some(sid)) = (unattributed, syn_id) {
        let mut detail = vec![sid.0.to_vec()];
        detail.extend(syn_touched.iter().map(|k| encode_target(0, &k.0, &k.1)));
        detail.extend(syn_deleted.iter().map(|k| encode_target(1, &k.0, &k.1)));
        live.raise(txn, &mut ed, PendingKind::Unattributed, Vec::new(), detail, now)?;
    }
    for (k, ch) in &changed {
        let obj = key_object(k);
        let append_only = systables::is_append_only(&k.0);
        let open = live.open_id(PendingKind::UndeclaredDelete, &obj);
        let original = open.and_then(|i| live.open.get(&i)).and_then(|p| p.detail.get(1)).cloned();
        match ch.new {
            Some(v) => {
                if !append_only {
                    live.retire(txn, &mut ed, PendingKind::UndeclaredDelete, &obj)?;
                }
                if let Some(i) = open {
                    if !append_only || original.as_deref() == Some(&v.0[..]) {
                        live.settle_id(txn, &mut ed, i, now, false)?;
                    }
                } else if append_only && let Some(old) = ch.old {
                    let o = owner_of(k);
                    live.raise(txn, &mut ed, PendingKind::UndeclaredDelete, obj, vec![o.0.to_vec(), old.0.to_vec()], now)?;
                }
            }
            None => {
                let o = owner_of(k);
                if Some(o) == syn_id || append_only {
                    let orig = original.unwrap_or_else(|| ch.old.map(|h| h.0.to_vec()).unwrap_or_default());
                    live.raise(txn, &mut ed, PendingKind::UndeclaredDelete, obj, vec![o.0.to_vec(), orig], now)?;
                }
            }
        }
    }
    for (k, declarers, deleting) in &ambiguous {
        let mut obj = key_object(k);
        obj.push(Vec::new());
        let mut detail = vec![owner_of(k).0.to_vec(), vec![u8::from(*deleting)]];
        detail.extend(declarers.iter().map(|d| d.0.to_vec()));
        live.raise(txn, &mut ed, PendingKind::AmbiguousAttribution, obj, detail, now)?;
    }
    // With a step policy, masking and adoption read the evidence this step
    // judged.
    let facts = opts.step.and(judged.outcome.evidence.purge_facts());
    let step_decide = facts.as_ref().map(|f| StepDecision::new(f));
    let decide: &dyn MaskDecision = match (opts.step.as_ref(), &step_decide) {
        (Some(_), Some(d)) => d,
        (Some(_), None) => &HoldAll,
        (None, _) => opts.decide,
    };
    let evidence_adopt = judged.outcome.evidence.adopt_policy();
    let adopt: &dyn AdoptPolicy = if opts.step.is_some() { &evidence_adopt } else { opts.adopt };
    if let Some(holds) = &judged.holds {
        // `e8-step-11`: first every release the step's evidence proves,
        // round by round as releases reveal more, then the masks, once.
        let mut reveal = Reveal::new(&judged.outcome);
        reveal.add(&judged.retracts)?;
        let arrived: Vec<OpenHold> = judged.outcome.evidence.holds().values().cloned().collect();
        let mut released = formal_purges(txn, live, &mut ed, &mut step, &arrived, &holds.rows, &reveal, PurgePhase::Plan, now)?;
        let policy = opts.step.map(|rule| rule.policy());
        // Each round releases holds that were open before it, so the loop
        // ends; the bound only guards against a damaged store.
        let mut rounds = 0usize;
        while !released.is_empty() {
            rounds += 1;
            if rounds > MAX_REVEAL_ROUNDS {
                return Err(corrupt("released purge holds keep revealing one another"));
            }
            let Some(round) = judge_revealed(txn, live, &view, &new_db, &released, policy, session, now, &mut reveal)? else { break };
            raise_bad_signatures(txn, live, &mut ed, &round.outcome, now)?;
            raise_revealed_future(txn, live, &mut ed, session, &round.future, now)?;
            let arrived: Vec<OpenHold> = round.outcome.evidence.holds().values().cloned().collect();
            released = formal_purges(txn, live, &mut ed, &mut step, &arrived, &round.arriving, &reveal, PurgePhase::Plan, now)?;
        }
        formal_purges(txn, live, &mut ed, &mut step, &[], &BTreeMap::new(), &reveal, PurgePhase::Apply, now)?;
    } else if let Some(recognize) = opts.purge {
        let mut claims: BTreeSet<Key> = changed.iter().filter(|(_, ch)| ch.new.is_some()).map(|(k, _)| k.clone()).collect();
        for p in live.open.values() {
            if p.kind == PendingKind::PurgeHeld {
                claims.insert((p.part(0), p.part(1)));
            }
        }
        for k in claims {
            let Some(v) = lookup(&*txn, &new_db, &k.0, &k.1)? else { continue };
            let Some(rec) = full_record(&*txn, &held, &v)? else { continue };
            let Some(targets) = recognize(&rec) else { continue };
            let obj = key_object(&k);
            let (mask, waiting, reason) = match decide.decide_in(&*txn, &rec, &targets) {
                MaskVerdict::Hold { reason } => {
                    let detail = targets.iter().map(|h| h.0.to_vec()).collect();
                    let id = live.raise(txn, &mut ed, PendingKind::PurgeHeld, obj, detail, now)?;
                    step.held.push((id, reason));
                    continue;
                }
                MaskVerdict::Release { .. } => {
                    live.settle(txn, &mut ed, PendingKind::PurgeHeld, &obj, now)?;
                    continue;
                }
                MaskVerdict::Mask => (targets, Vec::new(), "named versions are not stored yet".to_owned()),
                MaskVerdict::Partial { mask, waiting, reason } => (mask, waiting, reason),
            };
            let mut left: Vec<Vec<u8>> = waiting.iter().map(|h| h.0.to_vec()).collect();
            for h in &mask {
                if !mask_version(txn, h, &mut step, &mut ed.purged)? {
                    left.push(h.0.to_vec());
                }
            }
            if left.is_empty() {
                live.settle(txn, &mut ed, PendingKind::PurgeHeld, &obj, now)?;
            } else {
                let id = live.raise(txn, &mut ed, PendingKind::PurgeHeld, obj, left, now)?;
                step.held.push((id, reason));
            }
        }
    }
    if !step.masked.is_empty() {
        rebuild_history(txn)?;
        // Masking keeps hashes and roots: the cached adoptions and reverts
        // may have been read in full. Read them again, as a replay that
        // starts here would.
        live.views = None;
    }
    // The raw control rows read as `Held` or masked by the holds and masks
    // in force: a change of either reads them again at the next step, as a
    // batch that starts there would (the same result however a history is
    // cut into batches).
    if !step.masked.is_empty() || live.held()? != held {
        live.controls = None;
    }
    live.judge(txn, &mut ed, &new_db, adopt, now)?;
    drop(t_pending);

    // 7. The state trees.
    let _t_state = probe::span(Seg::StateTrees);
    live.files = apply_tree(txn, &live.files, &files_edits)?;
    live.paths = apply_tree(txn, &live.paths, &paths_edits)?;
    live.open_root = apply_tree(txn, &live.open_root, &ed.open)?;
    live.closed = apply_tree(txn, &live.closed, &ed.closed)?;
    live.purged = apply_tree(txn, &live.purged, &ed.purged)?;
    live.time = Some(now);
    step.files_root = live.files;
    step.replay_id = live.state()?.id()?;
    // The step's whole state: the next step reads its anchor from here.
    live.publish(txn)?;
    step.opened = ed.opened;
    step.closed = ed.closed_ids;
    step.reopened = ed.reopened;
    Ok(step)
}

// ---------------------------------------------------------------- load_git

fn check_index(r: &dyn BackendRead) -> Result<()> {
    match r.kv_get(INDEX, &[0]) {
        Ok(_) => Ok(()),
        Err(Error::Invalid { .. }) => Err(Error::invalid(
            "the candidate index is not registered; open the store with replay::engine_config",
        )),
        Err(e) => Err(e),
    }
}

/// The prior replay state, checked against `main` and the cursor: all
/// three absent, or all three present and naming the same Git commit.
fn prior_state(r: &dyn BackendRead) -> Result<Option<ReplayState>> {
    let local = r.local();
    let main = local.refs.get(MAIN).copied();
    // A pointer without a state (local roots of a store never replayed)
    // counts as no state.
    match (&local.replay_cursor, pending_state(r)?, main) {
        (None, None, None) => Ok(None),
        (None, None, Some(_)) => Err(Error::invalid("main is set but the store was never replayed")),
        (Some(c), Some(p), Some(m)) => {
            let st = read_state(r, &p)?;
            let git = commit::read_commit(r, &m)?.git.map(|g| g.commit);
            if st.cursor != *c || st.commit != m || git.as_deref() != Some(c.as_slice()) {
                return Err(corrupt("replay cursor, main, and replay state disagree"));
            }
            Ok(Some(st))
        }
        _ => Err(corrupt("replay cursor, main, and replay state disagree")),
    }
}

fn head_of(r: &dyn BackendRead, h: &Hash) -> Result<Head> {
    let c = commit::read_commit(r, h)?;
    Ok(Head {
        txn: 0,
        commit: *h,
        db_root: c.db_root,
        time_ms: c.time_ms,
    })
}

/// Id of the `_guard` row that carries the storage limits.
const LIMITS_ID: &str = "limits";

fn limits_of(controls: &guard::Snapshot) -> Result<SpaceLimits> {
    guard::GuardConfig::from_effective(controls)?.space_limits()
}

/// The storage limits of the effective `_guard` `limits` leaf of the `gate`
/// tree at `gate`; `None` when no such leaf was ever released.
fn effective_limits(r: &dyn BackendRead, gate: &Hash, genesis: &Hash) -> Result<Option<SpaceLimits>> {
    if *gate == prolly::empty_root() {
        return Ok(None);
    }
    let key = j1_state::GateKey::Control {
        table: guard::GUARD_TABLE.to_owned(),
        id: LIMITS_ID.to_owned(),
    }
    .encode()?;
    if prolly::get(&StoreNodes(r), gate, &key)?.is_none() {
        return Ok(None);
    }
    limits_of(GateView::load(r, gate, genesis, None)?.controls()).map(Some)
}

fn limits_error(e: j1_limits::ApplyError) -> Error {
    match e {
        j1_limits::ApplyError::Full(e) => e,
        j1_limits::ApplyError::InvalidLeaf(l) => Error::invalid(l.what),
    }
}

/// The limits status of a store, read-only (`recycle-status`,
/// the end of a command): the effective `limits` leaf of its replay state
/// against the local row and the file size now. It never writes; a leaf
/// that fits is applied by the next replay under the writer lock
/// ([`load_git`], the same cursor included, and [`retry_limits`]). `None`
/// without a replay state of this format or without an effective `limits`
/// leaf. A store without a local row compares with the limits it is
/// configured with ([`ReadStore::configured_limits`]).
///
/// # Errors
///
/// Storage errors; [`Error::Corrupt`] for a damaged state.
pub fn limits_status(b: &dyn ReadStore) -> Result<Option<j1_limits::Decision>> {
    let genesis = b.meta().genesis_anchor;
    let file = b.space()?.file_bytes;
    let s = b.snapshot()?;
    let st = match state(&*s) {
        Ok(Some(st)) => st,
        Ok(None) => return Ok(None),
        Err(e) if j1_state::is_rebuild_from_git(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    let Some(effective) = effective_limits(&*s, &st.gate, &genesis)? else { return Ok(None) };
    let input = j1_limits::Input {
        incumbent: s.local().limits.unwrap_or_else(|| b.configured_limits()),
        effective,
        steps: Vec::new(),
        open_file_bytes: file,
        commit_file_bytes: None,
        persisted_file_bytes: file,
        mode: j1_limits::OpenMode::ReadOnly,
        cursor: 0,
    };
    j1_limits::decide(&input).map(Some).map_err(limits_error)
}

/// The limits retry under the writer lock with no step (the same cursor, a writable
/// open, after a compact): the effective `limits` leaf of the state at
/// `gate` against the local row and the store as this transaction would
/// commit it now ([`BackendTxn::commit_file_bytes`]). Only the local row
/// may change, never the cursor. Returns the decision and whether the row
/// was written.
pub(crate) fn retry_in_lock(txn: &mut dyn BackendTxn, gate: &Hash, genesis: &Hash) -> Result<Option<(j1_limits::Decision, bool)>> {
    let Some(effective) = effective_limits(&*txn, gate, genesis)? else { return Ok(None) };
    let input = j1_limits::Input {
        incumbent: txn.space_limits(),
        effective,
        steps: Vec::new(),
        open_file_bytes: txn.commit_file_bytes()?,
        commit_file_bytes: None,
        persisted_file_bytes: txn.file_bytes(),
        mode: j1_limits::OpenMode::Write,
        cursor: 0,
    };
    let d = j1_limits::decide(&input).map_err(limits_error)?;
    let Some(l) = j1_limits::set_limits_value(&d) else { return Ok(Some((d, false))) };
    guard::gate::replay_limits(txn, l)?;
    Ok(Some((d, true)))
}

raw_pub! {
/// Retries the effective `limits` leaf of the gate in force at
/// the head ([`retry_gate`]: the local gate when the pending set carries
/// one, else the replay state's, as a write does) under the writer lock,
/// as the same cursor does ([`load_git`]): a writable
/// open of a [`writer_config`] store runs it ([`LimitsRetry`]), and so may a
/// caller after a compact. It
/// writes only the local row, and only when the leaf fits the commit that
/// writes it; the cursor, the head, and the state do not move. `None`
/// without a replay state of this format, without an effective leaf, or
/// while a purge rewrite is pending. Public with `raw` only (the narrow
/// writers run it on open).
///
/// # Errors
///
/// [`Error::Locked`] while another writer holds the store; storage errors.
pub fn retry_limits(b: &mut dyn Backend) -> Result<Option<j1_limits::Decision>> {
    let genesis = b.meta().genesis_anchor;
    let mut txn = b.begin(WriteClass::Remedy, SpaceBudget::new(64 << 10))?;
    if txn.local().rewrite != RewriteState::None {
        return Ok(None);
    }
    let Some(gate) = retry_gate(&*txn)? else { return Ok(None) };
    let Some((d, write)) = retry_in_lock(&mut *txn, &gate, &genesis)? else { return Ok(None) };
    if write {
        let head = txn.head();
        txn.commit(head, Durability::Full)?;
    }
    Ok(Some(d))
}
}

fn counts(r: &dyn BackendRead) -> Result<(usize, usize)> {
    let open = open_pending(r)?;
    Ok((open.len(), open.iter().filter(|p| p.kind.blocks()).count()))
}

raw_pub! {
/// Replays the first-parent chain of `rev` from the replay cursor
/// (module docs). Public with
/// `raw` only: it writes into a caller's backend.
///
/// - A store replayed under another rule version or policy id, or before
///   J1 (a `0x01` state), refuses to continue ([`Error::Invalid`],
///   [`crate::j1_state::REBUILD_FROM_GIT`]; rebuild it). So does one whose
///   stored anchor chain does not verify from its header's genesis
///   ([`Error::Tampered`]).
/// - The cursor must be a first-parent ancestor of the target, else
///   [`Error::Diverged`] and nothing changes. A target equal to the cursor
///   does nothing.
/// - A head that is not `main`: when the dump marker names it, it moves to
///   `local-archive/<now>` in the same transaction; otherwise
///   [`Error::Dirty`], unless `opts.set_aside_local`.
/// - Any Git or store failure aborts the whole batch.
pub fn load_git(b: &mut dyn Backend, src: &mut dyn Source, rev: &str, opts: &Options<'_>) -> Result<LoadReport> {
    load_git_run(b, src, rev, opts, None)
}
}

/// [`load_git`], or with `ci` a CI candidate run of exactly one commit
/// ([`CiRun`]).
pub(crate) fn load_git_run(b: &mut dyn Backend, src: &mut dyn Source, rev: &str, opts: &Options<'_>, ci: Option<CiRun>) -> Result<LoadReport> {
    let target = src.resolve_rev(rev)?;
    load_target(b, src, target, opts, ci, None)
}

/// What [`observe_cold_git`] calls once per step: the 0-based index, the
/// Git commit, its report (with [`StepReport::grade`]), and a read-only
/// view of the replay transaction right after that step.
pub(crate) type Observer<'o> = dyn FnMut(usize, &GitCommit, &StepReport, &dyn BackendRead) -> Result<()> + 'o;

/// Store UUID of the memory store an observed cold replay runs in.
pub(crate) const OBSERVE_UUID: [u8; 16] = *b"cretula-observe\0";

/// Replays the first-parent chain of `pin` from the Git root into a new
/// memory store (UUID [`OBSERVE_UUID`], genesis `genesis`), the way
/// [`load_git`] replays it into an empty store, with no checkpoint, warm
/// store, or CI step time. After each step's last publish and its anchor
/// transition check, before the next step starts, `observe` sees that step
/// exactly once, empty commits included: its index, its commit, its
/// report with the grade of the step's own state ([`ObservedGrade`]), and
/// the transaction read-only (its replay state, cursor, and head are that
/// step's; `main` is not set until the batch ends). An error of `observe`
/// stops the replay and drops the memory store.
///
/// The chain must be non-empty, end at `pin`, start at a commit without
/// parents, and each commit's first parent must be the commit before it,
/// with no commit twice.
///
/// # Errors
///
/// [`Error::Invalid`] for an object format other than the source's or a
/// chain of another shape; any error of the source, the replay, or
/// `observe`.
pub(crate) fn observe_cold_git(src: &mut dyn Source, pin: &Oid, genesis: Hash, opts: &Options<'_>, observe: &mut Observer<'_>) -> Result<()> {
    let target = pin.as_bytes().to_vec();
    if target.len() != src.id_len() {
        return Err(Error::invalid("the repository's object format differs from the replay's"));
    }
    let mut b = crate::storage::mem::MemBackend::new(engine_config(OBSERVE_UUID, genesis))?;
    load_target(&mut b, src, target, opts, None, Some(observe)).map(|_| ())
}

/// The whole first-parent chain an observed cold replay takes.
fn check_cold_chain(chain: &[GitCommit], target: &[u8]) -> Result<()> {
    let bad = |what: &'static str| Err(Error::invalid(what));
    let Some(last) = chain.last() else { return bad("the observed chain is empty") };
    if last.oid != target {
        return bad("the observed chain does not end at the pin");
    }
    if chain.first().is_some_and(|c| !c.parents.is_empty()) {
        return bad("the observed chain does not start at a root commit");
    }
    let mut seen = BTreeSet::new();
    for (i, c) in chain.iter().enumerate() {
        if !seen.insert(c.oid.as_slice()) {
            return bad("the observed chain names a commit twice");
        }
        if i > 0 && c.parents.first() != Some(&chain[i - 1].oid) {
            return bad("the observed chain is out of first-parent order");
        }
    }
    Ok(())
}

/// The grade of the head of `r`, from its objects alone.
fn observed_grade(r: &dyn BackendRead) -> Result<ObservedGrade> {
    let g = crate::grade::grade_head(r)?;
    let levels = match g.stamp.status {
        crate::grade::Status::Ready => Some(g.stamp.levels.clone()),
        crate::grade::Status::Off => Some(Vec::new()),
        crate::grade::Status::PolicyInvalid | crate::grade::Status::TrustUnavailable => None,
    };
    let state_hash = g.state().map(|s| s.hash()).transpose()?;
    Ok(ObservedGrade {
        status: g.stamp.status,
        levels,
        state_hash,
    })
}

fn load_target(
    b: &mut dyn Backend,
    src: &mut dyn Source,
    target: Vec<u8>,
    opts: &Options<'_>,
    ci: Option<CiRun>,
    mut observe: Option<&mut Observer<'_>>,
) -> Result<LoadReport> {
    let t_begin = probe::span(Seg::Begin);
    // Bound to this store's trust root (its header's genesis anchor).
    let mut txn: BoundTxn<'_> = j1_anchor::begin(b, WriteClass::Normal, opts.budget)?;
    // A purge whose rewrite is not done: replay cannot pass every replayed
    // value through the purge gate, so it waits for `purge --resume`.
    if txn.local().rewrite != RewriteState::None {
        return Err(Error::PurgePending);
    }
    check_index(&*txn)?;
    drop(t_begin);
    let t_prior = probe::span(Seg::Prior);
    let prior = prior_state(&*txn)?;
    drop(t_prior);
    let id_len = src.id_len();
    if target.len() != id_len || prior.as_ref().is_some_and(|s| usize::from(s.id_len) != id_len) {
        return Err(Error::invalid("the repository's object format differs from the replay's"));
    }
    let config = opts.config_digest();
    if prior.as_ref().is_some_and(|s| s.rule_version != RULE_VERSION || s.config != config) {
        return Err(j1_state::legacy_error());
    }
    let cursor = prior.as_ref().map(|s| s.cursor.clone());
    let genesis = txn.root().genesis();
    if cursor.as_deref() == Some(target.as_slice()) {
        let (open, blocking) = counts(&*txn)?;
        // The same cursor still retries the effective limits
        // leaf under the writer lock (the local gate's when there is one,
        // as a local write does); only the local row may change.
        if prior.is_some()
            && let Some(gate) = retry_gate(&*txn)?
            && let Some((_, true)) = retry_in_lock(&mut *txn, &gate, &genesis)?
        {
            let head = txn.head();
            txn.into_inner().commit(head, Durability::Full)?;
        }
        return Ok(LoadReport {
            steps: Vec::new(),
            archived: None,
            draft_same_root: None,
            cursor: target,
            open,
            blocking,
            masked_in_file: Vec::new(),
            rewrite: None,
        });
    }
    let chain = src.first_parents(&target, cursor.as_deref())?.ok_or(Error::Diverged)?;
    if observe.is_some() {
        check_cold_chain(&chain, &target)?;
    }
    if ci.is_some() && chain.len() != 1 {
        return Err(Error::invalid("a CI candidate time applies to exactly one step of a CI run"));
    }
    let head = txn.head();
    let main = txn.local().refs.get(MAIN).copied();
    let mut archived = None;
    let mut switch_first = None;
    let mut draft_root = None;
    if head.commit != Hash::ZERO && Some(head.commit) != main {
        let dumped = dump::dumped(&*txn)?.is_some_and(|m| m.commit == head.commit);
        if !dumped && !opts.set_aside_local {
            return Err(Error::Dirty);
        }
        draft_root = Some(head.db_root);
        let name = {
            let refs = &txn.local().refs;
            commit::archive_name(opts.now_ms, &|n| refs.contains_key(n))?
        };
        match main {
            Some(m) => {
                let mh = head_of(&*txn, &m)?;
                history::switch(&mut *txn, mh, Some(&name))?;
            }
            None => switch_first = Some(name.clone()),
        }
        archived = Some(name);
    }
    let t_prior = probe::span(Seg::Prior);
    let mut live = Live::load(&*txn, prior.as_ref(), id_len, config)?;
    live.drop_local = archived.is_some();
    // The effective chain after the cursor, from the published state and
    // the store's own genesis (a chain of another store is refused here).
    let root = *txn.root();
    let mut before: StepAnchor = txn.before_step()?;
    // The local limits row before the batch and the effective
    // leaf the batch starts from.
    let incumbent = txn.space_limits();
    let start_limits = effective_limits(&*txn, &live.gate, &genesis)?;
    let mut any_leaf = start_limits.is_some();
    drop(t_prior);
    txn.put_object(ObjKind::NODE, &[0])?;
    let mut steps = Vec::with_capacity(chain.len());
    let mut limit_steps = Vec::with_capacity(chain.len());
    for (i, c) in chain.iter().enumerate() {
        let changes = src.commit_changes(c)?;
        let candidate: Option<Candidate> = src.anchor_candidate(c)?;
        let anchor = candidate.as_ref().map(|cd| root.step(&before, &live.commit, cd)).transpose()?;
        // While the effective chain is empty, the candidate's statement 0
        // is the step's anchor.
        let first = match (&candidate, &anchor) {
            (Some(Candidate::Statements(s)), Some(a)) if a.before().is_none() => s.first().map(Vec::as_slice),
            _ => None,
        };
        let sw = if i == 0 { switch_first.as_deref() } else { None };
        inject::at(inject::Phase::BeforeStep(i))?;
        let mut step = replay_commit(&mut *txn, &mut live, c, &changes, anchor.as_ref(), (&genesis, first), opts, ci, sw)?;
        inject::at(inject::Phase::AfterStep(i))?;
        // Each step's projection is an upper bound of the commit if it
        // committed now, never the size at `begin`.
        any_leaf |= step.limits.is_some();
        limit_steps.push(j1_limits::Step {
            released: step.limits,
            projected_file_bytes: txn.projected_file_bytes(),
        });
        // Each step publishes its state (pending set and cursor, local roots
        // kept); the next step takes the chain back from it.
        before = match &anchor {
            Some(a) => txn.after_step(a)?,
            None => txn.after_untouched(&before)?,
        };
        if let Some(f) = observe.as_deref_mut() {
            step.grade = Some(observed_grade(&*txn)?);
            f(i, c, &step, &*txn)?;
        }
        steps.push(step);
    }
    let t_finish = probe::span(Seg::Finish);
    inject::at(inject::Phase::BeforeMain)?;
    commit::set_ref(&mut *txn, MAIN, live.commit)?;
    // The head, the replay state, and the masked versions are all in this
    // transaction now; this grade is the one the commit publishes.
    inject::at(inject::Phase::BeforeGrade)?;
    crate::grade::maintain(&mut *txn)?;
    inject::at(inject::Phase::BeforeLimits)?;
    // The last step's projection again, now that `main`, the grade, and the
    // step's state are written: an upper bound of what this commit writes.
    if let Some(last) = limit_steps.last_mut() {
        last.projected_file_bytes = last.projected_file_bytes.max(txn.projected_file_bytes());
    }
    // The local limits row, checked in the lock against the size
    // the commit path lays out (with the row it would write); a widening
    // that does not hold is withdrawn and the batch still lands with the
    // batch's own four columns, a batch that does not fit is `Full`. A
    // store whose history never released a `limits` leaf keeps its row.
    if any_leaf {
        let mut input = j1_limits::Input {
            incumbent,
            effective: start_limits.unwrap_or(incumbent),
            steps: limit_steps,
            open_file_bytes: txn.file_bytes(),
            commit_file_bytes: Some(txn.commit_file_bytes()?),
            persisted_file_bytes: txn.file_bytes(),
            mode: j1_limits::OpenMode::Write,
            cursor: 0,
        };
        let d = j1_limits::decide(&input).map_err(limits_error)?;
        if let Some(l) = j1_limits::set_limits_value(&d) {
            input.commit_file_bytes = Some(txn.commit_file_bytes_with(l)?);
            // The row lands only when the commit that writes it still holds
            // it; otherwise nothing is written and the row stays as the
            // batch found it (no explicit row where there was none).
            if j1_limits::decide(&input).is_ok_and(|again| again.local == l) {
                guard::gate::replay_limits(&mut *txn, l)?;
            }
        }
    }
    let open = live.open.len();
    let blocking = live.open.values().filter(|p| p.kind.blocks()).count();
    let new_head = txn.head();
    // A purge applied to a version an earlier transaction wrote in full:
    // the mask frame does not remove those bytes from the file.
    let masked_in_file = txn.masked_in_file();
    drop(t_finish);
    inject::at(inject::Phase::BeforeCommit)?;
    let t_commit = probe::span(Seg::Commit);
    txn.into_inner().commit(new_head, Durability::Batch)?;
    drop(t_commit);
    let rewrite = (!masked_in_file.is_empty()).then(|| rewrite_masked(b).map_err(|e| e.to_string()));
    Ok(LoadReport {
        steps,
        archived,
        draft_same_root: draft_root.map(|r| r == new_head.db_root),
        cursor: live.cursor,
        open,
        blocking,
        masked_in_file,
        rewrite,
    })
}

/// The whole-file rewrite after a load that masked versions the store file
/// already held in full ([`LoadReport::masked_in_file`]): everything
/// reachable is kept and masked versions are copied masked, as a purge's
/// rewrite does, so no full frame of them is left; the generation goes up
/// by one.
fn rewrite_masked(b: &mut dyn Backend) -> Result<RewriteReport> {
    let meta = b.meta();
    let mut m = b.maintain()?;
    let plan = {
        let s = m.snapshot()?;
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: meta.store_uuid,
                generation: meta.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash()?,
            keep: crate::storage::reachable(&*s, &WALKER)?,
        }
    };
    m.rewrite(&plan, &WALKER)
}

/// Per-phase error injection into [`load_git`], compiled
/// only with the `fault-injection` feature: a test arms one phase and the
/// batch fails there with an I/O error before anything lands.
pub mod inject {
    use crate::error::Result;

    /// Where a batch can be made to fail.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Phase {
        /// Before step `i` (0-based) is replayed.
        BeforeStep(usize),
        /// After step `i` was replayed and published in the transaction.
        AfterStep(usize),
        /// Before `main` moves.
        BeforeMain,
        /// Before the grade is maintained.
        BeforeGrade,
        /// Before the limits decision.
        BeforeLimits,
        /// Before the batch commits.
        BeforeCommit,
        /// In a CI check, once the baseline store file was admitted and
        /// before the candidate step runs on it (a failure there is a
        /// fault, not a discarded store).
        Overlay,
    }

    #[cfg(feature = "fault-injection")]
    thread_local! {
        static ARMED: std::cell::Cell<Option<Phase>> = const { std::cell::Cell::new(None) };
    }

    /// Arms `phase` on this thread (`None` disarms). The next batch that
    /// reaches it fails there; the phase stays armed until changed.
    #[cfg(feature = "fault-injection")]
    pub fn arm(phase: Option<Phase>) {
        ARMED.with(|a| a.set(phase));
    }

    #[cfg(feature = "fault-injection")]
    pub(crate) fn at(phase: Phase) -> Result<()> {
        if ARMED.with(std::cell::Cell::get) == Some(phase) {
            return Err(crate::error::Error::Io(std::io::Error::other("injected replay fault")));
        }
        Ok(())
    }

    #[cfg(not(feature = "fault-injection"))]
    #[inline]
    pub(crate) fn at(_: Phase) -> Result<()> {
        Ok(())
    }

    /// A fault of the read of one purge target just before it is masked
    /// (or found masked already).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum TargetFault {
        /// The read fails.
        Read,
        /// The read returns bytes that do not decode.
        Garbage,
    }

    #[cfg(feature = "fault-injection")]
    thread_local! {
        static TARGET: std::cell::Cell<Option<(crate::digest::Hash, TargetFault)>> = const { std::cell::Cell::new(None) };
    }

    /// Arms `fault` on this thread for the purge target with that hash
    /// (`None` disarms). It stays armed until changed.
    #[cfg(feature = "fault-injection")]
    pub fn arm_target(fault: Option<(crate::digest::Hash, TargetFault)>) {
        TARGET.with(|t| t.set(fault));
    }

    #[cfg(feature = "fault-injection")]
    pub(crate) fn target(h: &crate::digest::Hash) -> Option<TargetFault> {
        TARGET.with(std::cell::Cell::get).filter(|(x, _)| x == h).map(|(_, f)| f)
    }

    #[cfg(not(feature = "fault-injection"))]
    #[inline]
    pub(crate) fn target(_: &crate::digest::Hash) -> Option<TargetFault> {
        None
    }
}

#[cfg(test)]
#[path = "replay_observe_tests.rs"]
mod observe_tests;
