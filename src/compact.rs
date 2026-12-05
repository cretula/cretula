// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Whole-file compact, first version: the
//! plan a preview fixes and its hash, the three loss counts, the refusal
//! of any pruning, the authorization it takes (tag 1 of
//! [`crate::rebuild_authorization`]), what a locked open does with a
//! `.rewrite-pending` file, and how a failure at each apply step is
//! reported. Pure functions only: nothing here opens, locks, or writes a
//! store.
//!
//! # Plan, version 1
//!
//! ```text
//! keep_root = SHA256("cretula/v1/compact-keep\0" || LEB(n) || h_1 || ... || h_n)   h ascending
//! plan      = "cretula/v1/compact-plan\0" || CE(List[
//!     Int(1)                version
//!     Str("no-prune")       mode
//!     Bytes(store_uuid)     16 bytes
//!     Int(generation)
//!     Int(txn)
//!     Int(head.txn)
//!     Bytes(head.commit)
//!     Bytes(head.db_root)
//!     Int(head.time_ms)
//!     Bytes(local_hash)     hash of the LocalState the preview read
//!     Bytes(keep_root)
//!     Int(refs) Int(commits) Int(versions)
//! ])
//! plan_hash = SHA256(plan)
//! ```
//!
//! The plan binds the whole head and the local state, not only `main`: a
//! new `proposal/*` or `local-archive/*` reference, a changed candidate,
//! or a changed `RewriteState` changes `local_hash` and makes the plan
//! stale even when `main` did not move. `keep` is the set reachable from
//! every named reference, candidate, `RewriteState`, and pending local
//! root; a masked version is copied masked.
//!
//! The three counts are never given by a caller: [`CompactPlan::new`]
//! takes the current closure and `keep` and counts what copying only
//! `keep` would lose ([`kept`], [`lost_counts`]).
//!
//! ```compile_fail,E0616
//! # use cretula::compact::CompactPlan;
//! # use cretula::rebuild_authorization::Counts;
//! fn zero(mut p: CompactPlan) -> CompactPlan {
//!     p.counts = Counts::ZERO;
//!     p
//! }
//! ```
//!
//! # Role
//!
//! The first version never prunes: [`check_first_version`] refuses any
//! count above zero before an authorization is even read. With all three
//! counts zero a maintainer or an owner may sign (tag 1); a later pruning
//! mode needs the owner ([`crate::rebuild_authorization::required_role`]).
//!
//! # Apply steps and what a failure leaves ([`failure`], [`Progress`])
//!
//! | step | the old file | exit, code |
//! |---|---|---|
//! | [`Step::Preview`] to [`Step::FinalCheck`] | in force, untouched | the fault's |
//! | [`Step::Rename`] | uncertain: reopen and compare `(store_uuid, generation)` | 1 `RewriteUncertain` |
//! | [`Step::SyncDir`] | replaced, durability unknown | 1 `DurabilityUncertain` |
//! | [`Step::Reopen`], I/O | replaced, the reopen itself failed | 1 `ReopenIo` |
//! | [`Step::Reopen`], otherwise | replaced, the reopened file does not match | 3 `ReopenMismatch` |
//!
//! Every [`Outcome`] keeps the underlying [`Fault`] and says what became
//! of a `.rewrite-pending` file ([`PendingState`]). A physical
//! out-of-space while writing the new file is exit 1 `Io` with the bytes
//! it needs; the store's own file cap is exit 1 `Full`. Only a
//! [`Progress`] that finished [`Step::Reopen`] yields the success outcome.
//!
//! # A `.rewrite-pending` file ([`pending_action`])
//!
//! A compact never adopts a pending file: whatever its checks say, a
//! compact pending file is removed and never renamed, by the apply that
//! wrote it when it fails and by the next open that holds the writer lock
//! and the exclusive open lock. The anchor is not in the database root,
//! so a source triple cannot show that the authorization still held; a
//! lossless rewrite is cheap to run again. A purge pending file is not
//! this module's: it is left to `purge --resume`. A preview or a refusal
//! before the locks touches nothing.
//!
//! The storage layer judges the kind under its locks against the main
//! file (`storage::log::PendingFile`, [`PendingKind`] through its `kind`)
//! and follows [`pending_action`]: every writable open, writer, and
//! maintenance session removes a compact or unreadable pending file, and
//! only a purge's complete rewrite of the main file as it is now is
//! renamed (that is the purge's resume). `storage::log::LockedStore` gives
//! an apply the steps of the table above under one set of locks:
//! `prepare_rewrite` ([`Step::WritePending`], [`Step::SyncPending`]),
//! `drop_rewrite` after a [`Step::FinalCheck`] refusal, `finish_rewrite`
//! ([`Step::Rename`], [`Step::SyncDir`], [`Step::Reopen`]).
//!
//! # On a store (`admin`)
//!
//! [`preview_os`] reads the store through `storage::open_os` (the shared
//! open lock only; a pending rewrite is [`Fault::NeedsRecovery`]) and
//! fixes a [`Preview`]: `keep` is `storage::reachable` with the replay
//! walker (the head, every named reference, the pending pointer with its
//! checkpoints, erasures, imports and local gate), the closure is what of
//! `keep` is a commit or a record version, and the plan hash is the one an
//! authorization signs. [`authorize_os`] runs the same preview again,
//! checks the plan hash the caller brought back, and builds the preimage
//! with the role the key actually holds in the authority anchor.
//! [`apply_os`] lands it:
//!
//! 1. no authorization at all is refused before any lock (exit 2);
//! 2. `storage::log::lock_os` takes `.open` exclusively, then `.lock`,
//!    held to the end; a purge in the main file (read first) or a purge's
//!    pending file is [`Fault::PurgePending`] and the files stay; a pending
//!    file whose read fails stays and the apply stops;
//! 3. under the locks the plan is computed again from the locked view and
//!    must have the hash brought back ([`Fault::Stale`]), then the first
//!    authorization check ([`Step::Locked`]); only after it a compact's or
//!    an unusable pending file is removed;
//! 4. `prepare_rewrite` writes and syncs `.rewrite-pending`
//!    ([`Step::WritePending`], [`Step::SyncPending`]; a failed sync is told
//!    apart by `storage::log::is_pending_sync_failure`), and what is left
//!    of a pending file after a failure is read again under the locks;
//! 5. [`Step::FinalCheck`]: the plan again from the view, the authority
//!    anchor read again (it must extend the chain the first check read) and
//!    the engine clock read again; a refusal drops the rewrite, trying the
//!    removal again under the locks, and reports what is on disk then (a
//!    file it gave up on is left for the next locked open, not removed
//!    behind the report);
//! 6. `finish_rewrite`: rename, directory sync, reopen (a failure before
//!    the rename is called, such as removing `.vidx`, is the fault itself
//!    with the old file in force, not an uncertain rename); then the reopened
//!    file must be generation + 1 of the same transaction, head, and local
//!    state, with every masked version still masked ([`Step::Reopen`]).
//!
//! # The authority anchor
//!
//! The trust start is the store's own genesis anchor, from its header,
//! which the caller only names (`StorePath::genesis`, checked against the
//! file). The authority is the deployment's anchor file of the store,
//! fixed by where the store is: `<dir>/<name>.authority-anchor.vtx`
//! ([`authority_anchor_path`]; `trust/anchor.vtx` text, at most
//! [`MAX_ANCHOR_FILE`] bytes). It is read again for each check, verified
//! from that genesis, and must extend the store's own effective chain. The
//! caller cannot choose it: a missing file is refused, never replaced by
//! the store's chain. A caller's anchor file (`--anchor`) is evidence
//! only: it counts when it verifies and extends the authority (a newer
//! chain, for a revocation the deployment has not copied yet), and an
//! older or another chain is refused ([`TrustFault::EvidenceBehind`]). Each
//! check's chain must also extend the chain the first check read. Both
//! files must be regular files: a name that is a link, a directory, a
//! device, or a pipe is refused before it is opened, and the opened handle
//! must be a regular file and the file the name was
//! ([`TrustFault::NotRegular`]). Every refusal is [`Fault::Trust`]. Nothing locks these files: they are
//! guaranteed as of the last read.
//!
//! A compact keeps the logical store, so it runs on a frozen store too
//! (`_guard.freeze`).

use std::collections::{BTreeMap, BTreeSet};

use crate::ce::{self, Value};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::{Sha256, sha256};
use crate::rebuild_authorization::{Counts, Expected, Reject};
use crate::storage::{Head, StoreIdentity};
use crate::varint;

/// Domain prefix of a plan.
pub const DOMAIN_PLAN: &[u8] = b"cretula/v1/compact-plan\0";
/// Domain prefix of `keep_root`.
pub const DOMAIN_KEEP: &[u8] = b"cretula/v1/compact-keep\0";
/// The only plan version.
pub const PLAN_VERSION: i64 = 1;
/// The only mode of the first version.
pub const MODE_NO_PRUNE: &str = "no-prune";

/// `SHA256("cretula/v1/compact-keep\0" || LEB(n) || hashes ascending)`.
#[must_use]
pub fn keep_root(keep: &BTreeSet<Hash>) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN_KEEP);
    let mut n = Vec::new();
    varint::encode_u64(keep.len() as u64, &mut n);
    h.update(&n);
    for k in keep {
        h.update(&k.0);
    }
    Hash(h.finalize())
}

/// What one side of a compact keeps: every named reference and its
/// target, the retained commits, and the record version hashes reachable
/// from all retained roots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Closure {
    /// Named references (`main`, tags, `proposal/*`, `local-archive/*`)
    /// and their targets.
    pub refs: BTreeMap<String, Hash>,
    /// Retained commits.
    pub commits: BTreeSet<Hash>,
    /// Reachable record version hashes (one hash for a full and a masked
    /// version).
    pub versions: BTreeSet<Hash>,
}

/// What of `current` survives a copy of only `keep`: the references whose
/// target is kept, and the kept commits and versions.
#[must_use]
pub fn kept(current: &Closure, keep: &BTreeSet<Hash>) -> Closure {
    Closure {
        refs: current
            .refs
            .iter()
            .filter(|(_, target)| keep.contains(*target))
            .map(|(name, target)| (name.clone(), *target))
            .collect(),
        commits: current.commits.intersection(keep).copied().collect(),
        versions: current.versions.intersection(keep).copied().collect(),
    }
}

/// The three loss counts from `old` to `new`: references gone or pointing
/// elsewhere, retained commits gone, version hashes gone. Objects in
/// neither closure count for nothing.
#[must_use]
pub fn lost_counts(old: &Closure, new: &Closure) -> Counts {
    Counts {
        refs: old.refs.iter().filter(|(name, target)| new.refs.get(*name) != Some(*target)).count() as u64,
        commits: old.commits.difference(&new.commits).count() as u64,
        versions: old.versions.difference(&new.versions).count() as u64,
    }
}

/// The first version refuses a plan that would lose anything.
///
/// # Errors
///
/// [`Fault::Pruning`] when a count is above zero.
pub fn check_first_version(counts: Counts) -> std::result::Result<(), Fault> {
    if counts.is_zero() { Ok(()) } else { Err(Fault::Pruning(counts)) }
}

/// What a compact preview fixed. The counts are computed, never given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactPlan {
    base: StoreIdentity,
    head: Head,
    local_hash: Hash,
    keep: BTreeSet<Hash>,
    counts: Counts,
}

impl CompactPlan {
    /// The plan of copying only `keep` out of a store at `base` and
    /// `head` with local state `local_hash`, whose closure is `current`.
    /// The counts are [`lost_counts`] from `current` to
    /// [`kept`]`(current, keep)`.
    #[must_use]
    pub fn new(base: StoreIdentity, head: Head, local_hash: Hash, current: &Closure, keep: BTreeSet<Hash>) -> CompactPlan {
        let counts = lost_counts(current, &kept(current, &keep));
        CompactPlan {
            base,
            head,
            local_hash,
            keep,
            counts,
        }
    }

    /// File state read.
    #[must_use]
    pub fn base(&self) -> StoreIdentity {
        self.base
    }

    /// Head read.
    #[must_use]
    pub fn head(&self) -> Head {
        self.head
    }

    /// Hash of the local state read.
    #[must_use]
    pub fn local_hash(&self) -> Hash {
        self.local_hash
    }

    /// The set to copy.
    #[must_use]
    pub fn keep(&self) -> &BTreeSet<Hash> {
        &self.keep
    }

    /// The three loss counts.
    #[must_use]
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// [`check_first_version`] of the counts.
    ///
    /// # Errors
    ///
    /// [`Fault::Pruning`] when a count is above zero.
    pub fn check_first_version(&self) -> std::result::Result<(), Fault> {
        check_first_version(self.counts)
    }

    /// The plan bytes (module docs).
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when a number does not fit in `i64`.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        let int = |n: u64| {
            i64::try_from(n).map_err(|_| Error::Limit {
                what: "compact plan number",
                max: i64::MAX as u64,
            })
        };
        let value = Value::List(vec![
            Value::Int(PLAN_VERSION),
            Value::Str(MODE_NO_PRUNE.to_owned()),
            Value::Bytes(self.base.store_uuid.to_vec()),
            Value::Int(int(self.base.generation)?),
            Value::Int(int(self.base.txn)?),
            Value::Int(int(self.head.txn)?),
            Value::Bytes(self.head.commit.0.to_vec()),
            Value::Bytes(self.head.db_root.0.to_vec()),
            Value::Int(self.head.time_ms),
            Value::Bytes(self.local_hash.0.to_vec()),
            Value::Bytes(keep_root(&self.keep).0.to_vec()),
            Value::Int(int(self.counts.refs)?),
            Value::Int(int(self.counts.commits)?),
            Value::Int(int(self.counts.versions)?),
        ]);
        let body = ce::encode(&value).map_err(|e| Error::invalid(&format!("compact plan: {e}")))?;
        Ok([DOMAIN_PLAN, &body].concat())
    }

    /// `SHA256` of [`CompactPlan::preimage`].
    ///
    /// # Errors
    ///
    /// As [`CompactPlan::preimage`].
    pub fn hash(&self) -> Result<Hash> {
        Ok(Hash(sha256(&self.preimage()?)))
    }

    /// What the authorization of this plan must say: tag 1, the store,
    /// the plan hash, and the counts.
    ///
    /// # Errors
    ///
    /// As [`CompactPlan::preimage`].
    pub fn expected(&self) -> Result<Expected> {
        Ok(Expected::compact(self.base.store_uuid, self.hash()?, self.counts))
    }
}

/// Why a compact did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The writer lock or the exclusive open lock is held elsewhere.
    Busy,
    /// A purge is masked and not rewritten yet; `purge --resume` first.
    PurgePending,
    /// The base, the head, the local state, the closure, or the counts
    /// changed since the preview.
    Stale,
    /// The plan would lose something; the first version never prunes.
    Pruning(Counts),
    /// The maintenance authorization does not count.
    Authorization(Reject),
    /// The disk is full while writing the new file; it needs about this
    /// many bytes.
    NoSpace {
        /// Approximate bytes of the new file.
        needed_bytes: u64,
    },
    /// The new file would pass the store's file cap.
    FileCap,
    /// Another I/O failure.
    Io,
    /// A store invariant does not hold.
    Invariant,
    /// A `.rewrite-pending` file keeps a read-only preview from the store;
    /// a writer has to finish or discard it first.
    NeedsRecovery,
    /// The store is not the one named (id or genesis anchor), or the name
    /// is not a store name.
    Invalid,
    /// Stores are written on Unix only.
    Unsupported,
    /// The authority anchor could not be read as one that counts (module
    /// docs).
    Trust(TrustFault),
}

/// Why the authority anchor does not count ([`Fault::Trust`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustFault {
    /// The deployment's authority anchor file of the store is missing.
    Missing,
    /// The authority file could not be read.
    Unreadable,
    /// An anchor file is over [`MAX_ANCHOR_FILE`].
    TooLong,
    /// An anchor file is not a canonical anchor dump.
    Malformed,
    /// A chain does not verify from the store's genesis anchor.
    Unverified,
    /// The authority does not extend the store's effective chain, or the
    /// chain an earlier check of the same run read.
    Behind,
    /// The caller's evidence file could not be read.
    EvidenceUnreadable,
    /// The caller's evidence file is not an extension of the authority
    /// (an older or another chain).
    EvidenceBehind,
    /// An anchor file is a link, a directory, a device, or a pipe, or the
    /// opened file is not the one its name was.
    NotRegular,
}

impl TrustFault {
    /// Short stable name.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            TrustFault::Missing => "anchor-missing",
            TrustFault::Unreadable => "anchor-unreadable",
            TrustFault::TooLong => "anchor-too-long",
            TrustFault::Malformed => "anchor-malformed",
            TrustFault::Unverified => "anchor-unverified",
            TrustFault::Behind => "anchor-behind",
            TrustFault::EvidenceUnreadable => "anchor-evidence-unreadable",
            TrustFault::EvidenceBehind => "anchor-evidence-behind",
            TrustFault::NotRegular => "anchor-not-regular-file",
        }
    }
}

impl Fault {
    /// The command exit.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Fault::Busy
            | Fault::NoSpace { .. }
            | Fault::FileCap
            | Fault::Io
            | Fault::NeedsRecovery
            | Fault::Unsupported
            | Fault::Trust(TrustFault::Unreadable | TrustFault::EvidenceUnreadable) => 1,
            Fault::Stale => 2,
            Fault::Invariant => 3,
            Fault::PurgePending | Fault::Pruning(_) | Fault::Trust(_) => 4,
            Fault::Invalid => 5,
            Fault::Authorization(r) => r.exit_code(),
        }
    }

    /// Short stable name.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Fault::Busy => "Busy",
            Fault::PurgePending => "PurgePending",
            Fault::Stale => "Stale",
            Fault::Pruning(_) => "PruningRefused",
            Fault::Authorization(r) => r.code(),
            Fault::NoSpace { .. } | Fault::Io => "Io",
            Fault::FileCap => "Full",
            Fault::Invariant => "Invariant",
            Fault::NeedsRecovery => "needs-recovery",
            Fault::Invalid => "invalid-id",
            Fault::Unsupported => "unsupported-platform",
            Fault::Trust(t) => t.code(),
        }
    }

    /// Whether it is a failure to read or write rather than a refusal or
    /// a broken invariant.
    #[must_use]
    pub fn is_io(&self) -> bool {
        matches!(
            self,
            Fault::Busy
                | Fault::NoSpace { .. }
                | Fault::FileCap
                | Fault::Io
                | Fault::NeedsRecovery
                | Fault::Trust(TrustFault::Unreadable | TrustFault::EvidenceUnreadable)
        )
    }
}

/// The steps of a compact apply, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Reading the snapshot and building the plan.
    Preview,
    /// Under both locks: recomputing the plan and checking the
    /// authorization.
    Locked,
    /// Writing `<name>.rewrite-pending`.
    WritePending,
    /// Syncing the new file.
    SyncPending,
    /// Checking the plan and the authorization again before the rename.
    FinalCheck,
    /// Renaming the new file over the old one.
    Rename,
    /// Syncing the directory.
    SyncDir,
    /// Reopening and checking the new generation.
    Reopen,
}

impl Step {
    /// Every step, in order.
    pub const ALL: [Step; 8] = [
        Step::Preview,
        Step::Locked,
        Step::WritePending,
        Step::SyncPending,
        Step::FinalCheck,
        Step::Rename,
        Step::SyncDir,
        Step::Reopen,
    ];
}

/// What became of the old file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldFile {
    /// Still the store, unchanged.
    InForce,
    /// Unknown whether the rename happened.
    Uncertain,
    /// The new file replaced it.
    Replaced,
}

/// What became of a `.rewrite-pending` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingState {
    /// There is none (never written, or it became the store).
    None,
    /// A compact pending file was removed.
    Discarded,
    /// A pending file that is not this compact's (a purge's) was left.
    KeptNotOurs,
    /// A compact pending file should have been removed and is still
    /// there; the next locked open removes it.
    DeleteFailed,
}

/// The report of a compact apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Command exit.
    pub exit: u8,
    /// Short stable name.
    pub code: &'static str,
    /// What became of the old file.
    pub old_file: OldFile,
    /// For a full disk: about how many bytes the new file needs.
    pub needed_bytes: Option<u64>,
    /// The underlying fault; `None` on success.
    pub fault: Option<Fault>,
    /// What became of a pending file.
    pub pending: PendingState,
}

/// The report of `fault` at step `at`, with what became of a pending file
/// (module docs).
#[must_use]
pub fn failure(at: Step, fault: Fault, pending: PendingState) -> Outcome {
    let (exit, code, old_file) = match at {
        Step::Rename => (1, "RewriteUncertain", OldFile::Uncertain),
        Step::SyncDir => (1, "DurabilityUncertain", OldFile::Replaced),
        Step::Reopen if fault.is_io() => (1, "ReopenIo", OldFile::Replaced),
        Step::Reopen => (3, "ReopenMismatch", OldFile::Replaced),
        Step::Preview | Step::Locked | Step::WritePending | Step::SyncPending | Step::FinalCheck => {
            (fault.exit_code(), fault.code(), OldFile::InForce)
        }
    };
    let needed_bytes = match (old_file, fault) {
        (OldFile::InForce, Fault::NoSpace { needed_bytes }) => Some(needed_bytes),
        _ => None,
    };
    Outcome {
        exit,
        code,
        old_file,
        needed_bytes,
        fault: Some(fault),
        pending,
    }
}

/// How far an apply got: the last step it finished. Only one that
/// finished [`Step::Reopen`] reports success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    done: Option<Step>,
}

impl Progress {
    /// Nothing finished yet.
    pub const START: Progress = Progress { done: None };

    /// Whether `step` finished.
    #[must_use]
    pub fn finished(&self, step: Step) -> bool {
        self.done.is_some_and(|d| d >= step)
    }

    /// The step that runs next, or `None` once every step finished.
    #[must_use]
    pub fn next_step(&self) -> Option<Step> {
        match self.done {
            None => Some(Step::Preview),
            Some(d) => Step::ALL.iter().copied().find(|s| *s > d),
        }
    }

    /// Records that `step` finished.
    ///
    /// # Errors
    ///
    /// The step that should have finished, when `step` is not the next
    /// one (`None` once every step finished).
    pub fn finish(self, step: Step) -> std::result::Result<Progress, Option<Step>> {
        match self.next_step() {
            Some(next) if next == step => Ok(Progress { done: Some(step) }),
            next => Err(next),
        }
    }

    /// The success report, only once [`Step::Reopen`] finished.
    #[must_use]
    pub fn completed(&self) -> Option<Outcome> {
        (self.done == Some(Step::Reopen)).then_some(Outcome {
            exit: 0,
            code: "Compacted",
            old_file: OldFile::Replaced,
            needed_bytes: None,
            fault: None,
            pending: PendingState::None,
        })
    }

    /// The report of `fault` in the step that was running ([`failure`]);
    /// after the last step, as a [`Step::Reopen`] failure.
    #[must_use]
    pub fn failed(&self, fault: Fault, pending: PendingState) -> Outcome {
        failure(self.next_step().unwrap_or(Step::Reopen), fault, pending)
    }
}

/// Who is looking at a `.rewrite-pending` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A preview: no side effect.
    Preview,
    /// A refusal before the locks (missing authorization, Busy): no side
    /// effect.
    Refused,
    /// A writable open or an apply holding the writer lock and the
    /// exclusive open lock.
    Locked,
}

/// Whose a `.rewrite-pending` file is, from its superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingKind {
    /// Written by a compact.
    Compact,
    /// Written by a purge rewrite (`purge --resume` owns it).
    Purge,
    /// Certainly neither: a file that reads as no complete store file, or
    /// no rewrite of the main file as it is now. A pending file whose read
    /// failed with an I/O error is never judged; it stays.
    Unreadable,
}

/// What to do with a `.rewrite-pending` file. There is no rename: a
/// compact never adopts one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingAction {
    /// There is none.
    Nothing,
    /// Leave it as it is.
    Leave,
    /// Remove it.
    Discard,
}

/// The action for a pending file of kind `pending` (module docs): under
/// the locks a compact or unreadable one is removed and a purge one left;
/// without them nothing is touched.
#[must_use]
pub fn pending_action(gate: Gate, pending: Option<PendingKind>) -> PendingAction {
    match (gate, pending) {
        (_, None) => PendingAction::Nothing,
        (Gate::Preview | Gate::Refused, Some(_)) => PendingAction::Leave,
        (Gate::Locked, Some(PendingKind::Purge)) => PendingAction::Leave,
        (Gate::Locked, Some(PendingKind::Compact | PendingKind::Unreadable)) => PendingAction::Discard,
    }
}

/// What a [`PendingAction`] left, `removed` being whether the removal of
/// a discarded file succeeded.
#[must_use]
pub fn pending_state(action: PendingAction, removed: bool) -> PendingState {
    match action {
        PendingAction::Nothing => PendingState::None,
        PendingAction::Leave => PendingState::KeptNotOurs,
        PendingAction::Discard if removed => PendingState::Discarded,
        PendingAction::Discard => PendingState::DeleteFailed,
    }
}

// ---------------------------------------------------------------- on a store

/// Longest anchor file one authorization check reads.
pub const MAX_ANCHOR_FILE: usize = 1 << 20;

/// Bytes a copied object takes in the new file beyond its own, for the
/// size estimate.
#[cfg(feature = "admin")]
const FRAME_ESTIMATE: u64 = 64;
/// Fixed part of the size estimate: slots, the commit log, and the
/// derived tables rebuilt with the file.
#[cfg(feature = "admin")]
const FILE_ESTIMATE: u64 = 64 << 10;

/// Extension of the deployment's authority anchor file of a store:
/// `<dir>/<name>.authority-anchor.vtx` (module docs, "The authority
/// anchor").
pub const AUTHORITY_ANCHOR_EXT: &str = "authority-anchor.vtx";

/// Where the deployment keeps the authority anchor of the store at `at`.
#[cfg(feature = "admin")]
#[must_use]
pub fn authority_anchor_path(at: &crate::storage::StorePath<'_>) -> std::path::PathBuf {
    at.dir.join(format!("{}.{AUTHORITY_ANCHOR_EXT}", at.name))
}

#[cfg(feature = "admin")]
raw_pub! {
/// What a compact reads from outside the store for each authorization
/// check (module docs, "The authority anchor"). Public with `raw` only:
/// the narrow entries read the deployment's file of the store, the
/// caller's evidence file, and the engine clock.
pub trait Outside {
    /// The deployment's authority anchor file as it is now (at most
    /// [`MAX_ANCHOR_FILE`] + 1 bytes).
    ///
    /// # Errors
    ///
    /// Reading the file failed (a missing file included).
    fn authority_file(&mut self) -> std::io::Result<Vec<u8>>;

    /// The caller's anchor file as it is now (evidence of a newer chain);
    /// `None` when the caller gave none.
    ///
    /// # Errors
    ///
    /// Reading the given file failed (a missing file included).
    fn evidence_file(&mut self) -> std::io::Result<Option<Vec<u8>>>;

    /// Engine time now, in Unix milliseconds.
    ///
    /// # Errors
    ///
    /// [`Reject::Clock`].
    fn now_ms(&mut self) -> std::result::Result<i64, Reject>;
}
}

/// The deployment's authority file, the caller's evidence file, and the
/// engine clock.
#[cfg(feature = "admin")]
struct OsOutside<'a> {
    authority: std::path::PathBuf,
    evidence: Option<&'a std::path::Path>,
}

/// The cause an anchor file that is not a regular file carries
/// ([`TrustFault::NotRegular`]).
#[cfg(feature = "admin")]
#[derive(Debug)]
struct NotRegularFile;

#[cfg(feature = "admin")]
impl std::fmt::Display for NotRegularFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the anchor file is not a regular file (a link, a directory, a device, or a pipe)")
    }
}

#[cfg(feature = "admin")]
impl std::error::Error for NotRegularFile {}

#[cfg(feature = "admin")]
fn not_regular(e: &std::io::Error) -> bool {
    e.get_ref().is_some_and(|c| c.is::<NotRegularFile>())
}

/// `(device, inode)` of a file on Unix; nothing to compare elsewhere.
#[cfg(all(feature = "admin", unix))]
fn file_id(m: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((m.dev(), m.ino()))
}

#[cfg(all(feature = "admin", not(unix)))]
fn file_id(_: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// Reads an anchor file, at most [`MAX_ANCHOR_FILE`] + 1 bytes. The name
/// is looked at without following a link and must be a regular file; the
/// opened handle must be a regular file too and the same file the name
/// was (device and inode). A link, a directory, a device, or a pipe is
/// refused before it is opened, and the open does not wait, so a pipe put
/// at the name after the look cannot hold the locks either.
#[cfg(feature = "admin")]
fn read_capped(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let refused = || std::io::Error::new(std::io::ErrorKind::InvalidInput, NotRegularFile);
    let named = std::fs::symlink_metadata(path)?;
    if !named.file_type().is_file() {
        return Err(refused());
    }
    let file = crate::fsperm::private_options_nowait().read(true).open(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() || file_id(&opened) != file_id(&named) {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    file.take(MAX_ANCHOR_FILE as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(feature = "admin")]
impl Outside for OsOutside<'_> {
    fn authority_file(&mut self) -> std::io::Result<Vec<u8>> {
        read_capped(&self.authority)
    }

    fn evidence_file(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.evidence.map(read_capped).transpose()
    }

    fn now_ms(&mut self) -> std::result::Result<i64, Reject> {
        crate::rebuild_authorization::engine_now_ms()
    }
}

#[cfg(feature = "admin")]
fn fault_of(e: &Error) -> Fault {
    match e {
        Error::Busy { .. } | Error::Locked => Fault::Busy,
        Error::Stale => Fault::Stale,
        Error::PurgePending => Fault::PurgePending,
        Error::Full { .. } => Fault::FileCap,
        Error::Corrupt { .. } | Error::Tampered { .. } | Error::Invalid { .. } => Fault::Invariant,
        _ => Fault::Io,
    }
}

/// A failure while the new file was written: a full disk carries the
/// estimate of the new file.
#[cfg(feature = "admin")]
fn write_fault(e: &Error, estimated_bytes: u64) -> Fault {
    match e {
        Error::Io(io) if io.kind() == std::io::ErrorKind::StorageFull => Fault::NoSpace {
            needed_bytes: estimated_bytes,
        },
        other => fault_of(other),
    }
}

#[cfg(feature = "admin")]
fn lock_fault(e: &Error) -> Fault {
    match e {
        Error::Invalid { what } if what.starts_with("unsupported-platform") => Fault::Unsupported,
        Error::Invalid { .. } => Fault::Invalid,
        other => fault_of(other),
    }
}

#[cfg(feature = "admin")]
fn open_fault(e: &crate::storage::OpenSnap) -> Fault {
    use crate::storage::OpenSnap;
    match e {
        OpenSnap::NeedsRecovery => Fault::NeedsRecovery,
        OpenSnap::Busy => Fault::Busy,
        OpenSnap::InvalidId | OpenSnap::Invalid(_) => Fault::Invalid,
        OpenSnap::Corrupt(_) => Fault::Invariant,
        OpenSnap::Io(_) => Fault::Io,
    }
}

/// The plan of the view `r` of the file `base`, the size estimate, and
/// the masked versions it keeps.
#[cfg(feature = "admin")]
struct Survey {
    plan: CompactPlan,
    estimated_bytes: u64,
    masked: BTreeSet<Hash>,
}

#[cfg(feature = "admin")]
fn survey(r: &dyn crate::storage::BackendRead, base: StoreIdentity) -> std::result::Result<Survey, Fault> {
    use crate::storage::{ObjKind, Repr, RewriteState};
    if r.local().rewrite != RewriteState::None {
        return Err(Fault::PurgePending);
    }
    let keep = crate::storage::reachable(r, &crate::replay::WALKER).map_err(|e| fault_of(&e))?;
    let mut current = Closure {
        refs: r.local().refs.clone(),
        ..Closure::default()
    };
    let mut masked = BTreeSet::new();
    let mut estimated_bytes = FILE_ESTIMATE;
    for h in &keep {
        let o = r.object(h).map_err(|e| fault_of(&e))?.ok_or(Fault::Invariant)?;
        if o.kind == ObjKind::COMMIT {
            current.commits.insert(*h);
        } else if o.kind == ObjKind::RECORD {
            current.versions.insert(*h);
        }
        if o.repr == Repr::Masked {
            masked.insert(*h);
        }
        estimated_bytes = estimated_bytes.saturating_add(o.bytes.len() as u64).saturating_add(FRAME_ESTIMATE);
    }
    let local_hash = r.local_hash().map_err(|e| fault_of(&e))?;
    Ok(Survey {
        plan: CompactPlan::new(base, r.head(), local_hash, &current, keep),
        estimated_bytes,
        masked,
    })
}

#[cfg(feature = "admin")]
fn chain_of(statements: &[Vec<u8>], genesis: &Hash) -> std::result::Result<crate::evidence::AnchorChain, Fault> {
    let parts: Vec<&[u8]> = statements.iter().map(Vec::as_slice).collect();
    crate::evidence::decode_anchor_chain(&parts, genesis, None).map_err(|_| Fault::Trust(TrustFault::Unverified))
}

/// An anchor file's chain, verified from `genesis`.
#[cfg(feature = "admin")]
fn file_chain(bytes: &[u8], genesis: &Hash) -> std::result::Result<crate::evidence::AnchorChain, Fault> {
    if bytes.len() > MAX_ANCHOR_FILE {
        return Err(Fault::Trust(TrustFault::TooLong));
    }
    let statements = crate::j1_anchor::parse_anchor_file(bytes).map_err(|_| Fault::Trust(TrustFault::Malformed))?;
    chain_of(&statements, genesis)
}

/// The authority anchor as one check reads it (module docs): the
/// deployment's file of the store, verified from `genesis` and extending
/// the store's effective chain; the caller's evidence file instead when it
/// is given and extends that; and in either case extending `floor`, the
/// chain an earlier check of the same run read. Nothing falls back to the
/// store's own chain.
#[cfg(feature = "admin")]
fn authority(
    r: &dyn crate::storage::BackendRead,
    genesis: &Hash,
    outside: &mut dyn Outside,
    floor: Option<&crate::evidence::AnchorChain>,
) -> std::result::Result<crate::evidence::AnchorChain, Fault> {
    use crate::j1_anchor::{extends, grading_input};
    let behind = |_| Fault::Trust(TrustFault::Behind);
    let store = match grading_input(r, Some(genesis), false) {
        Ok(Some(input)) => Some(chain_of(&input.statements, genesis).map_err(|_| Fault::Invariant)?),
        Ok(None) => None,
        Err(e) => return Err(fault_of(&e)),
    };
    let bytes = outside.authority_file().map_err(|e| {
        Fault::Trust(if not_regular(&e) {
            TrustFault::NotRegular
        } else if e.kind() == std::io::ErrorKind::NotFound {
            TrustFault::Missing
        } else {
            TrustFault::Unreadable
        })
    })?;
    let deployed = file_chain(&bytes, genesis)?;
    if let Some(s) = &store {
        extends(s, &deployed).map_err(behind)?;
    }
    let evidence = outside.evidence_file().map_err(|e| {
        Fault::Trust(if not_regular(&e) { TrustFault::NotRegular } else { TrustFault::EvidenceUnreadable })
    })?;
    let chain = match evidence {
        None => deployed,
        Some(bytes) => {
            let c = file_chain(&bytes, genesis)?;
            extends(&deployed, &c).map_err(|_| Fault::Trust(TrustFault::EvidenceBehind))?;
            c
        }
    };
    if let Some(f) = floor {
        extends(f, &chain).map_err(behind)?;
    }
    Ok(chain)
}

/// What a compact preview read from a store and fixed ([`preview_os`]).
#[cfg(feature = "admin")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactPreview {
    plan: CompactPlan,
    plan_hash: Hash,
    estimated_bytes: u64,
}

#[cfg(feature = "admin")]
impl CompactPreview {
    fn of(s: Survey) -> std::result::Result<CompactPreview, Fault> {
        let plan_hash = s.plan.hash().map_err(|_| Fault::Invariant)?;
        Ok(CompactPreview {
            plan: s.plan,
            plan_hash,
            estimated_bytes: s.estimated_bytes,
        })
    }

    /// The plan.
    #[must_use]
    pub fn plan(&self) -> &CompactPlan {
        &self.plan
    }

    /// Its hash: what an authorization signs and an apply brings back.
    #[must_use]
    pub fn plan_hash(&self) -> Hash {
        self.plan_hash
    }

    /// [`keep_root`] of the plan's set.
    #[must_use]
    pub fn keep_root(&self) -> Hash {
        keep_root(self.plan.keep())
    }

    /// About how many bytes the new file takes.
    #[must_use]
    pub fn estimated_bytes(&self) -> u64 {
        self.estimated_bytes
    }

    /// The least role that may sign it.
    #[must_use]
    pub fn required_role(&self) -> crate::rebuild_authorization::AuthRole {
        crate::rebuild_authorization::required_role(self.plan.counts(), false)
    }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`preview_os`] through `vfs`. Public with `raw` only.
///
/// # Errors
///
/// As [`preview_os`].
pub fn preview_on<V: crate::storage::vfs::Vfs>(vfs: V, at: &crate::storage::StorePath<'_>) -> std::result::Result<CompactPreview, Fault> {
    let cfg = crate::replay::engine_config(at.store_uuid, at.genesis);
    let snap = crate::storage::log::open_snapshot(vfs, at.dir, at.name, cfg).map_err(|e| open_fault(&e))?;
    CompactPreview::of(survey(&snap, snap.identity())?)
}
}

/// `compact preview`: the plan of the store at `at` from a read-only
/// snapshot (module docs). Nothing is written but the store's `.open`
/// lock file when it is missing.
///
/// # Errors
///
/// [`Fault::NeedsRecovery`] when a pending rewrite is there,
/// [`Fault::Busy`], [`Fault::Invalid`] for another store,
/// [`Fault::PurgePending`], [`Fault::Invariant`], [`Fault::Io`].
#[cfg(feature = "admin")]
pub fn preview_os(at: &crate::storage::StorePath<'_>) -> std::result::Result<CompactPreview, Fault> {
    preview_on(crate::storage::vfs::OsVfs, at)
}

/// What `compact authorize` signs ([`authorize_os`]).
#[cfg(feature = "admin")]
#[derive(Clone, Debug)]
pub struct CompactAuthorize {
    preview: CompactPreview,
    preimage: crate::rebuild_authorization::Preimage,
    bytes: Vec<u8>,
    expected: Expected,
    view: crate::evidence::AnchorView,
}

#[cfg(feature = "admin")]
impl CompactAuthorize {
    /// The preview it ran again.
    #[must_use]
    pub fn preview(&self) -> &CompactPreview {
        &self.preview
    }

    /// The preimage fields: operation, store, plan hash, counts, the role
    /// the key holds, its fingerprint, and the expiry.
    #[must_use]
    pub fn preimage(&self) -> &crate::rebuild_authorization::Preimage {
        &self.preimage
    }

    /// The bytes to sign.
    #[must_use]
    pub fn preimage_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `(seq, anchor_id)` of the authority anchor it was checked against.
    #[must_use]
    pub fn anchor(&self) -> (u64, Hash) {
        (self.view.seq(), self.view.anchor_id())
    }

    /// Checks an authorization file over [`Self::preimage_bytes`] against
    /// the same plan and anchor at the engine clock now (the read-back
    /// check of the signed file).
    ///
    /// # Errors
    ///
    /// The first [`Reject`].
    pub fn check(&self, carrier: &[u8]) -> std::result::Result<crate::rebuild_authorization::Authorized, Reject> {
        crate::rebuild_authorization::verify(Some(carrier), &self.expected, &self.view)
    }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`authorize_os`] through `vfs`, with the anchor file and the clock of
/// `outside`. Public with `raw` only.
///
/// # Errors
///
/// As [`authorize_os`].
pub fn authorize_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    key: &crate::evidence::PublicKey,
    expires_ms: i64,
    outside: &mut dyn Outside,
) -> std::result::Result<CompactAuthorize, Fault> {
    use crate::rebuild_authorization::{AuthRole, MAX_LIFETIME_MS, Operation, Preimage, key_fingerprint};
    let cfg = crate::replay::engine_config(at.store_uuid, at.genesis);
    let snap = crate::storage::log::open_snapshot(vfs, at.dir, at.name, cfg).map_err(|e| open_fault(&e))?;
    let preview = CompactPreview::of(survey(&snap, snap.identity())?)?;
    if preview.plan_hash != *plan_hash {
        return Err(Fault::Stale);
    }
    preview.plan.check_first_version()?;
    let chain = authority(&snap, &at.genesis, outside, None)?;
    drop(snap);
    let view = chain.latest();
    let required = preview.required_role();
    let role = [AuthRole::Maintainer, AuthRole::Owner]
        .into_iter()
        .filter(|r| *r >= required)
        .find(|r| view.may_sign(r.anchor_role(), key))
        .ok_or(Fault::Authorization(Reject::RoleNotHeld(required)))?;
    let now_ms = outside.now_ms().map_err(Fault::Authorization)?;
    if now_ms >= expires_ms {
        return Err(Fault::Authorization(Reject::Expired { expires_ms, now_ms }));
    }
    if expires_ms.saturating_sub(now_ms) > MAX_LIFETIME_MS {
        return Err(Fault::Authorization(Reject::Lifetime { expires_ms, now_ms }));
    }
    let preimage = Preimage {
        operation: Operation::Compact,
        store_uuid: preview.plan.base().store_uuid,
        plan_hash: preview.plan_hash,
        counts: preview.plan.counts(),
        role,
        key_fingerprint: key_fingerprint(key),
        expires_ms,
    };
    let bytes = preimage.encode().map_err(Fault::Authorization)?;
    let expected = preview.plan.expected().map_err(|_| Fault::Invariant)?;
    Ok(CompactAuthorize {
        preview,
        preimage,
        bytes,
        expected,
        view,
    })
}
}

/// `compact authorize`: runs the preview of the store at `at` again,
/// checks that its plan hash is `plan_hash`, reads the authority anchor
/// (the deployment's file of the store, or the caller's `evidence` when it
/// extends that; module docs) and the engine clock, and builds the preimage
/// for `key` with the least role the key holds that covers the plan, to
/// expire at `expires_ms` (at most 7 days from now). Nothing is written.
///
/// # Errors
///
/// As [`preview_os`]; [`Fault::Stale`] for another plan hash,
/// [`Fault::Pruning`], [`Fault::Trust`], and [`Fault::Authorization`] with
/// [`Reject::RoleNotHeld`], [`Reject::Expired`], [`Reject::Lifetime`], or
/// [`Reject::Clock`].
#[cfg(feature = "admin")]
pub fn authorize_os(
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    key: &crate::evidence::PublicKey,
    expires_ms: i64,
    evidence: Option<&std::path::Path>,
) -> std::result::Result<CompactAuthorize, Fault> {
    let mut outside = OsOutside { authority: authority_anchor_path(at), evidence };
    authorize_on(crate::storage::vfs::OsVfs, at, plan_hash, key, expires_ms, &mut outside)
}

/// What `compact apply` did ([`apply_os`]).
#[cfg(feature = "admin")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    /// The report: [`Progress::completed`], or the failure of the step that
    /// was running with what became of a pending file.
    pub outcome: Outcome,
    /// The last step that finished.
    pub progress: Progress,
    /// A compact's or an unusable `.rewrite-pending` was removed after the
    /// first check (not counted in [`Outcome::pending`]).
    pub pending_removed: bool,
    /// The file in force after a finished compact.
    pub after: Option<StoreIdentity>,
    /// The authorization, once the final check passed.
    pub authorized: Option<crate::rebuild_authorization::Authorized>,
    /// The old `.vidx` was removed on the way to the rename (also when the
    /// apply failed after that).
    pub index_removed: bool,
}

#[cfg(feature = "admin")]
struct Run {
    progress: Progress,
    pending_removed: bool,
    authorized: Option<crate::rebuild_authorization::Authorized>,
    index_removed: bool,
    /// The failure came before the rename was called: the old file is in
    /// force for certain.
    before_rename: bool,
}

#[cfg(feature = "admin")]
impl Run {
    fn done(&mut self, step: Step) {
        if let Ok(p) = self.progress.finish(step) {
            self.progress = p;
        }
    }
}

/// Removals of a pending file tried under the locks before giving up.
#[cfg(feature = "admin")]
const REMOVE_TRIES: usize = 3;

/// What is on disk after the removal of a pending file was tried: removed,
/// or still there (the next locked open removes it).
#[cfg(feature = "admin")]
fn pending_now<V: crate::storage::vfs::Vfs>(l: &crate::storage::log::LockedStore<V>) -> PendingState {
    match l.pending() {
        Ok(crate::storage::log::PendingFile::None) => PendingState::Discarded,
        _ => PendingState::DeleteFailed,
    }
}

/// Drops the prepared rewrite under the locks, trying again on a failed
/// removal, and reports what is on disk then. When it gives up the value
/// stops tracking the file, so nothing changes it after the report.
#[cfg(feature = "admin")]
fn drop_settled<V: crate::storage::vfs::Vfs>(l: &mut crate::storage::log::LockedStore<V>) -> PendingState {
    for _ in 0..REMOVE_TRIES {
        if l.drop_rewrite().is_ok() {
            return PendingState::Discarded;
        }
    }
    l.release_rewrite();
    pending_now(l)
}

/// What is left of a pending file after a failed `prepare_rewrite`, judged
/// again under the locks; a compact's or an unusable one is removed, with
/// the same retries as [`drop_settled`].
#[cfg(feature = "admin")]
fn leftover<V: crate::storage::vfs::Vfs>(l: &mut crate::storage::log::LockedStore<V>) -> PendingState {
    use crate::storage::log::PendingFile;
    match l.pending() {
        Ok(PendingFile::None) => PendingState::None,
        Ok(PendingFile::Purge { .. }) => PendingState::KeptNotOurs,
        Ok(PendingFile::Compact | PendingFile::Unreadable) => {
            for _ in 0..REMOVE_TRIES {
                if l.discard_pending().is_ok() {
                    return PendingState::Discarded;
                }
            }
            pending_now(l)
        }
        Err(_) => PendingState::DeleteFailed,
    }
}

/// The plan again, the authority anchor again (extending `first`), and
/// the second authorization check at the engine clock read again.
#[cfg(feature = "admin")]
fn final_check<V: crate::storage::vfs::Vfs>(
    l: &crate::storage::log::LockedStore<V>,
    at: &crate::storage::StorePath<'_>,
    base: &crate::storage::log::PhysicalIdentity,
    plan_hash: &Hash,
    file: &[u8],
    first: &crate::evidence::AnchorChain,
    outside: &mut dyn Outside,
) -> std::result::Result<crate::rebuild_authorization::Authorized, Fault> {
    if l.physical() != *base {
        return Err(Fault::Stale);
    }
    let snap = l.snapshot().map_err(|e| fault_of(&e))?;
    let again = survey(&*snap, base.identity)?;
    if again.plan.hash().map_err(|_| Fault::Invariant)? != *plan_hash {
        return Err(Fault::Stale);
    }
    let expected = again.plan.expected().map_err(|_| Fault::Invariant)?;
    let chain = authority(&*snap, &at.genesis, outside, Some(first))?;
    crate::rebuild_authorization::verify_with_clock(Some(file), &expected, &chain.latest(), &mut || outside.now_ms())
        .map_err(Fault::Authorization)
}

/// The reopened file is the compact of `base`: the next generation of the
/// same transaction, head, and local state, every kept object there, and
/// every masked version still masked.
#[cfg(feature = "admin")]
fn check_reopened<V: crate::storage::vfs::Vfs>(
    l: &crate::storage::log::LockedStore<V>,
    base: &StoreIdentity,
    s: &Survey,
) -> std::result::Result<StoreIdentity, Fault> {
    use crate::storage::Repr;
    let now = l.physical().identity;
    let snap = l.snapshot().map_err(|e| fault_of(&e))?;
    let same = Some(now.generation) == base.generation.checked_add(1)
        && now.store_uuid == base.store_uuid
        && now.txn == base.txn
        && snap.head() == s.plan.head()
        && snap.local_hash().ok() == Some(s.plan.local_hash());
    if !same {
        return Err(Fault::Invariant);
    }
    for h in s.plan.keep() {
        match snap.object(h) {
            Ok(Some(o)) if o.repr == Repr::Masked || !s.masked.contains(h) => {}
            Ok(_) => return Err(Fault::Invariant),
            Err(e) => return Err(fault_of(&e)),
        }
    }
    Ok(now)
}

#[cfg(feature = "admin")]
fn apply_steps<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    authorization: Option<&[u8]>,
    outside: &mut dyn Outside,
    run: &mut Run,
) -> std::result::Result<StoreIdentity, (Fault, PendingState)> {
    use crate::storage::log::{LockStep, LockedStore, PendingFile};
    use crate::storage::{RewritePlan, RewritePurpose};
    run.done(Step::Preview);
    let file = authorization.ok_or((Fault::Authorization(Reject::Missing), PendingState::None))?;
    let cfg = crate::replay::engine_config(at.store_uuid, at.genesis);
    let mut l = LockedStore::lock(vfs, at.dir, at.name, cfg).map_err(|e| (lock_fault(&e), PendingState::None))?;
    // A purge in the main file first: whatever a pending file is, it stays
    // and the answer is `purge --resume`.
    let purging = l.snapshot().map_err(|e| (fault_of(&e), PendingState::None))?.local().rewrite != crate::storage::RewriteState::None;
    if purging {
        let left = if matches!(l.pending(), Ok(PendingFile::None)) { PendingState::None } else { PendingState::KeptNotOurs };
        return Err((Fault::PurgePending, left));
    }
    // A pending file: a purge's stays for `purge --resume`; one whose read
    // fails stays; any other is removed only after the first check.
    let found = l.pending().map_err(|e| (fault_of(&e), PendingState::KeptNotOurs))?;
    let left = if found == PendingFile::None { PendingState::None } else { PendingState::KeptNotOurs };
    if matches!(found, PendingFile::Purge { .. }) {
        return Err((Fault::PurgePending, left));
    }
    let base = l.physical();
    let (s, first) = {
        let snap = l.snapshot().map_err(|e| (fault_of(&e), left))?;
        let s = survey(&*snap, base.identity).map_err(|f| (f, left))?;
        if s.plan.hash().map_err(|_| (Fault::Invariant, left))? != *plan_hash {
            return Err((Fault::Stale, left));
        }
        s.plan.check_first_version().map_err(|f| (f, left))?;
        let expected = s.plan.expected().map_err(|_| (Fault::Invariant, left))?;
        let chain = authority(&*snap, &at.genesis, outside, None).map_err(|f| (f, left))?;
        crate::rebuild_authorization::verify_with_clock(Some(file), &expected, &chain.latest(), &mut || outside.now_ms())
            .map_err(|r| (Fault::Authorization(r), left))?;
        (s, chain)
    };
    if matches!(found, PendingFile::Compact | PendingFile::Unreadable) {
        let removed = (0..REMOVE_TRIES).any(|_| l.discard_pending().is_ok());
        if !removed && pending_now(&l) == PendingState::DeleteFailed {
            return Err((Fault::Io, PendingState::DeleteFailed));
        }
        run.pending_removed = true;
    }
    run.done(Step::Locked);
    let rewrite = RewritePlan {
        purpose: RewritePurpose::Compact,
        base: base.identity,
        base_head: s.plan.head(),
        base_local: s.plan.local_hash(),
        keep: s.plan.keep().clone(),
    };
    if let Err(e) = l.prepare_rewrite(&rewrite, &crate::replay::WALKER) {
        if crate::storage::log::is_pending_sync_failure(&e) {
            run.done(Step::WritePending);
        }
        let fault = write_fault(&e, s.estimated_bytes);
        return Err((fault, leftover(&mut l)));
    }
    run.done(Step::WritePending);
    run.done(Step::SyncPending);
    match final_check(&l, at, &base, plan_hash, file, &first, outside) {
        Ok(a) => run.authorized = Some(a),
        Err(f) => return Err((f, drop_settled(&mut l))),
    }
    run.done(Step::FinalCheck);
    let before = l.steps().len();
    let finished = l.finish_rewrite();
    let done = l.steps().get(before..).unwrap_or_default().to_vec();
    let trace = l.rename_trace();
    run.index_removed = trace.index_removed;
    let renamed = done.contains(&LockStep::RewriteRenamed);
    if renamed {
        run.done(Step::Rename);
    }
    if done.contains(&LockStep::RewriteDirSynced) {
        run.done(Step::SyncDir);
    }
    if let Err(e) = finished {
        run.before_rename = !trace.rename_tried;
        let pending = if renamed { PendingState::None } else { drop_settled(&mut l) };
        return Err((fault_of(&e), pending));
    }
    let after = check_reopened(&l, &base.identity, &s).map_err(|f| (f, PendingState::None))?;
    run.done(Step::Reopen);
    Ok(after)
}

#[cfg(feature = "admin")]
fn apply_core<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    authorization: Option<&[u8]>,
    outside: &mut dyn Outside,
) -> Applied {
    let mut run = Run {
        progress: Progress::START,
        pending_removed: false,
        authorized: None,
        index_removed: false,
        before_rename: false,
    };
    let result = apply_steps(vfs, at, plan_hash, authorization, outside, &mut run);
    let (outcome, after) = match result {
        Ok(after) => match run.progress.completed() {
            Some(o) => (o, Some(after)),
            None => (run.progress.failed(Fault::Invariant, PendingState::None), None),
        },
        // Nothing was renamed: the fault as it is, the old file in force.
        Err((fault, pending)) if run.before_rename => (failure(Step::FinalCheck, fault, pending), None),
        Err((fault, pending)) => (run.progress.failed(fault, pending), None),
    };
    Applied {
        outcome,
        progress: run.progress,
        pending_removed: run.pending_removed,
        after,
        authorized: run.authorized,
        index_removed: run.index_removed,
    }
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`apply_os`] through `vfs`, with the anchor file and the clock of
/// `outside`, without the platform check. Public with `raw` only.
pub fn apply_on<V: crate::storage::vfs::Vfs>(
    vfs: V,
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    authorization: Option<&[u8]>,
    outside: &mut dyn Outside,
) -> Applied {
    apply_core(vfs, at, plan_hash, authorization, outside)
}
}

/// `compact apply`: lands the plan `plan_hash` of the store at `at` with
/// the authorization file's bytes (`None`: none was given), the authority
/// anchor read for each check from the deployment's file of the store and
/// the caller's `evidence` (module docs), in the steps of the module
/// docs. Unix only: elsewhere [`Fault::Unsupported`] before anything is
/// opened.
#[cfg(feature = "admin")]
#[must_use]
pub fn apply_os(
    at: &crate::storage::StorePath<'_>,
    plan_hash: &Hash,
    authorization: Option<&[u8]>,
    evidence: Option<&std::path::Path>,
) -> Applied {
    if !crate::j1_ci::WRITES_STORES {
        return Applied {
            outcome: Progress::START.failed(Fault::Unsupported, PendingState::None),
            progress: Progress::START,
            pending_removed: false,
            after: None,
            authorized: None,
            index_removed: false,
        };
    }
    let mut outside = OsOutside { authority: authority_anchor_path(at), evidence };
    apply_core(crate::storage::vfs::OsVfs, at, plan_hash, authorization, &mut outside)
}
