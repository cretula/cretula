// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Storage interface shared by every backend, the memory reference backend,
//! and the file layer the persistent backends sit on.
//!
//! Everything above this module (state trees, versions, claims, guards,
//! dumps, queries) sees storage only through [`Backend`], [`BackendSnap`],
//! [`BackendTxn`], and [`Maintenance`]. A backend decides its own physical
//! format.
//!
//! # Transaction rules (identical for every backend)
//!
//! - **Base read under the lock.** [`Backend::begin`] takes the writer lock,
//!   checks the file generation, admits the write class and space budget
//!   against the current size, and only then reads the head.
//! - **Reads see own writes.** Every read on a [`BackendTxn`] returns the
//!   base plus what this transaction already wrote, the commit log included.
//! - **Commit log.** The backend assigns physical transaction numbers. Every
//!   published transaction appends to an authoritative, ordered commit log
//!   ([`BackendRead::log_scan`]): one [`StepKind::Extend`] or
//!   [`StepKind::Switch`] record per logical commit, then one
//!   [`StepKind::Publish`] record. Records are ordered by [`StepId`]
//!   `(txn, index)`. A commit's logical sequence number is its depth on the
//!   head's first-parent chain (root = 1): `Extend` adds one, `Switch`
//!   replaces the chain past the fork; derived tables are rebuilt from it.
//! - **Head rules.** A step must name a stored commit object. With a
//!   [`CommitDecoder`] configured, the head's root and time must match
//!   the commit, and a step must extend the current head (the commit lists it
//!   as a parent); time must increase along that chain only. Without a
//!   decoder (unit-test setups), time must increase. Moving to another chain is
//!   [`BackendTxn::switch_head`], which can archive the old head under a
//!   `local-archive/` reference in the same transaction. Replaying the shared
//!   history over a local draft is: `switch_head(base, archive)`, then one
//!   `step` per replayed commit, then `set_local` for `main` and the replay
//!   cursor, then `commit` — all published at once.
//! - **Receipts.** `Ok(CommitReceipt)` means the commit is durable and a new
//!   snapshot sees it, derived tables included or reported
//!   [`DerivedState::Stale`] and caught up on the next open. A failure that
//!   may have come after the commit point is [`Error::CommitUncertain`];
//!   callers check it with [`commit_landed`] before any retry.
//! - **Local state.** [`LocalState`] is stored as an object of kind
//!   [`ObjKind::LOCAL_STATE`], published in the same commit as the head, and
//!   bounded by [`MAX_LOCAL_STATE_LEN`].
//! - **Two forms of one hash.** A full object and its masked form share a
//!   hash. [`BackendTxn::put_object`] only deduplicates and never changes the
//!   form. [`BackendTxn::mask_object`] changes an existing full object to
//!   masked; [`BackendTxn::put_masked`] stores a masked object that is not
//!   stored yet (import of masked dump blocks or migration). Only kinds with
//!   [`ObjKind::has_masked_form`] have a masked form.
//! - **Ordered scans.** Keys compare as unsigned bytes. [`KeyRange`] is
//!   `[start, end)`; either side may be open. Callbacks run in ascending
//!   order and stop at [`ScanStep::Stop`].
//! - **Rejected operations change nothing.** An operation that returns an
//!   error leaves the transaction as it was and the transaction stays
//!   usable. A `commit` rejected before the commit point publishes nothing.
//! - **Maintenance.** Purge (masking phase followed by whole-file rewrite) and compaction
//!   run inside one [`Maintenance`] session that holds the writer lock and
//!   the exclusive open lock from start to end. Only a maintenance
//!   transaction may change [`RewriteState`]; [`check_rewrite_transition`]
//!   is the rule.
//!
//! What must match across backends: visible objects (hash, form, kind,
//! bytes), logical key-value tables except [`Kv::Loc`], [`LocalState`],
//! heads, and the commit log. Not compared: `Loc`, page numbers, space
//! accounting.
//!
//! # Layer responsibilities
//!
//! | Contract | Provided by |
//! |---|---|
//! | Commit log persisted in commit frames; rebuild from it after `.vidx` loss | Persistent backends (append log, page) |
//! | [`DerivedBuilder`] for built-in tables; logical sequence numbers | History and index layers |
//! | [`CommitDecoder`], [`ObjectWalker`], real [`ObjectHasher`] | Hashing and commit layers |
//! | [`Error::CommitUncertain`] on a failed final sync | Persistent backends |
//! | Per-backend [`Backend::estimate`] with frame and page overhead, page reuse in `admit` | Persistent backends |
//! | Effective limits from `_guard` through [`LocalChange::SetLimits`] | Guard and replay layers |
//! | Pending-set object format, its walker children, and its [`PendingRule`] | Replay and guard layers |
//! | Whole-file rewrite on disk, `Rewriting` state, resume | Persistent backends |
//! | Logical migration between backends (`store migrate`) | Migration tooling |
//! | Windows read-handle pool inside `OsFile` | VFS layer |
//!
//! Migration contract: open a source snapshot, compute
//! [`reachable`] with the upper layer's walker, write every object into the
//! target in one batch (`put_object` for full, `put_masked` for masked),
//! replay the source commit log with `switch_head`/`step`, copy the local
//! state with `set_local`, commit, then rebuild derived tables in the
//! target and compare logical contents both ways.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::borrow::Cow;
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::ops::Bound;
use std::sync::Arc;

use crate::hash::sha256::Sha256;

raw_pub! { pub mod crash; }
mod local;
raw_pub! { pub mod log; }
mod logfmt;
#[cfg(test)]
mod robust_read;
mod ordered;
raw_pub! { pub mod mem; }
/// Work counters for storage regression tests.
#[cfg(feature = "fault-injection")]
pub mod growth_probe {
    use std::cell::Cell;

    /// Storage work recorded on the calling thread.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Work {
        /// Shared ordered nodes copied on update paths.
        pub node_copies: usize,
        /// Frames visited by the log parser.
        pub parsed_frames: usize,
        /// Transactions revalidated by the existing-slot tail check.
        pub tail_checks: usize,
        /// Full sidecar encodings.
        pub sidecar_bases: usize,
        /// Candidate slot bytes read.
        pub slot_bytes: usize,
        /// Candidate immutable prefix bytes read.
        pub prefix_bytes: usize,
        /// Candidate appended bytes read.
        pub append_bytes: usize,
        /// Parsed object frames that required hash verification.
        pub object_hashes: usize,
        /// Object lookups that hash bytes at a known frame location.
        pub point_hashes: usize,
        /// Objects committed.
        pub objects_written: usize,
        /// KV operations committed.
        pub keys_written: usize,
        /// Entries considered by the merged KV range scan.
        pub range_visited: usize,
        /// Entries returned by the merged KV range scan.
        pub range_returned: usize,
    }

    thread_local! {
        static WORK: Cell<Option<Work>> = const { Cell::new(None) };
    }

    pub(super) fn record(f: impl FnOnce(&mut Work)) {
        WORK.with(|cell| {
            if let Some(mut work) = cell.get() {
                f(&mut work);
                cell.set(Some(work));
            }
        });
    }

    /// Records work while executing `run`, including when it returns an error.
    pub fn measure<T>(run: impl FnOnce() -> T) -> (T, Work) {
        struct Restore(Option<Work>);
        impl Drop for Restore {
            fn drop(&mut self) {
                WORK.set(self.0);
            }
        }
        let _restore = Restore(WORK.replace(Some(Work::default())));
        let result = run();
        (result, WORK.get().unwrap_or_default())
    }
}

pub mod probe;
raw_pub! { pub mod vfs; }

pub use crate::digest::Hash;
pub use crate::error::{CommitIdentity, Error, FullCause, Result};
pub use local::{LocalState, RewriteSource, RewriteState};
raw_pub! {
    pub use local::LocalChange;
}
pub use log::{IndexFileState, OpenSnap, OsSnapshot, VerifyLevel, VerifyReport, identity_changed, is_needs_recovery, open_os};
pub use log::{RenameFailure, RenamedRewrite, is_git_resume_required, rename_failure};
pub(crate) use log::git_resume_required;
#[cfg(feature = "admin")]
pub(crate) use log::{open_controlled_writer, open_git_resume_writer, open_resume_writer};
pub(crate) use log::{OsOpenResult, open_os_checked};

/// Where a store is on disk and which store it must be: the narrow entries
/// ([`open_os`] and the `admin` write entries such as
/// `trash::undelete_apply_os`) open `<dir>/<name>.vlog` under the engine's
/// own settings and refuse a store of another id or genesis anchor.
#[derive(Clone, Copy, Debug)]
pub struct StorePath<'a> {
    /// Directory of the store files.
    pub dir: &'a std::path::Path,
    /// Store name (file stem).
    pub name: &'a str,
    /// Expected store id.
    pub store_uuid: [u8; 16],
    /// Expected genesis anchor.
    pub genesis: Hash,
}
raw_pub! {
    pub use log::{
        LockStep, LockedStore, LogBackend, PendingFile, PhysicalIdentity, Recovered, StoreSnapshot, SwapReport,
        open_snapshot,
    };
}

/// Longest key in a key-value table.
///
/// Derived from the largest legal composite key, `FieldWrites`:
/// table name (≤ 128 B) ‖ 0 ‖ record id (≤ 512 B) ‖ 0 ‖ 16-byte path id ‖
/// 8-byte sequence number = 666 B. Field and element paths are encoded as a
/// fixed 16-byte path id (first 16 bytes of SHA-256 of the canonical path)
/// so no key depends on path length. Every other table's key is shorter.
pub const MAX_KEY_LEN: usize = 1024;
/// Longest value in a key-value table.
pub const MAX_VALUE_LEN: usize = 16 << 20;
/// Longest named reference, in bytes.
pub const MAX_REF_NAME_LEN: usize = 255;
/// Largest encoded [`LocalState`]. Keeps every local-state write inside the
/// 64 KiB worst case of an emergency suspend or freeze.
pub const MAX_LOCAL_STATE_LEN: usize = 32 << 10;
/// Prefix every archive reference made by [`BackendTxn::switch_head`] has.
pub const ARCHIVE_PREFIX: &str = "local-archive/";

// ---------------------------------------------------------------- objects

/// Object kind byte. The engine's kinds are associated constants; upper
/// layers may use other non-zero values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ObjKind(pub u8);

impl ObjKind {
    /// A record version. The only kind that has a masked form.
    pub const RECORD: ObjKind = ObjKind(1);
    /// A state-tree node.
    pub const NODE: ObjKind = ObjKind(2);
    /// A commit.
    pub const COMMIT: ObjKind = ObjKind(3);
    /// The encoded [`LocalState`]. Written only by backends.
    pub const LOCAL_STATE: ObjKind = ObjKind(4);
    /// A claim.
    pub const CLAIM: ObjKind = ObjKind(5);
    /// Opaque bytes.
    pub const BLOB: ObjKind = ObjKind(6);
    /// The pending-issue set of a replay.
    pub const PENDING: ObjKind = ObjKind(7);
    /// A database root (or level root) object: the table list a commit
    /// points to (format defined by the commit module).
    pub const DB_ROOT: ObjKind = ObjKind(8);
    /// A commit's attribution object: which session wrote which record or
    /// top-level field (format defined by the commit module).
    pub const ATTRIB: ObjKind = ObjKind(9);

    /// Whether objects of this kind may be stored masked.
    #[must_use]
    pub fn has_masked_form(self) -> bool {
        self == Self::RECORD
    }

    /// Largest stored size of this kind in form `repr`.
    #[must_use]
    pub fn max_len(self, repr: Repr) -> usize {
        match (self, repr) {
            (Self::RECORD | Self::ATTRIB, Repr::Full) => 16 << 20,
            (_, Repr::Masked) => 1 << 20,
            (Self::NODE | Self::COMMIT | Self::CLAIM | Self::DB_ROOT, Repr::Full) => 1 << 20,
            (Self::LOCAL_STATE, Repr::Full) => MAX_LOCAL_STATE_LEN,
            _ => 64 << 20,
        }
    }
}

/// Which form of an object a read returned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Repr {
    /// The original bytes.
    Full,
    /// The masked form: leaf hashes only, no values.
    Masked,
}

/// An object as read from a backend.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Obj<'a> {
    /// Full or masked.
    pub repr: Repr,
    /// Kind byte.
    pub kind: ObjKind,
    /// Stored bytes of that form.
    pub bytes: Cow<'a, [u8]>,
}

/// Checks kind, form, and size of an object about to be stored, in any
/// form, by anyone. Every backend calls it.
pub fn check_object(kind: ObjKind, repr: Repr, len: usize) -> Result<()> {
    if kind.0 == 0 {
        return Err(Error::invalid("object kind 0 is reserved"));
    }
    if repr == Repr::Masked && !kind.has_masked_form() {
        return Err(Error::invalid("this object kind has no masked form"));
    }
    let max = kind.max_len(repr);
    if len > max {
        return Err(Error::Limit {
            what: "object length",
            max: max as u64,
        });
    }
    Ok(())
}

/// Checks an object written through the public interface: like
/// [`check_object`], and local state objects are refused.
pub fn check_public_object(kind: ObjKind, repr: Repr, len: usize) -> Result<()> {
    if kind == ObjKind::LOCAL_STATE {
        return Err(Error::invalid("local state objects are written by the backend"));
    }
    check_object(kind, repr, len)
}

/// Maps object bytes to their hash.
///
/// The hashing layer supplies the real rule (record, node, and commit hashes).
/// A backend calls it on every write and every read and rejects bytes whose
/// hash does not match. A full object and its masked form must hash to the
/// same value.
pub trait ObjectHasher: Send + Sync {
    /// Hash of a full object.
    fn full(&self, kind: ObjKind, bytes: &[u8]) -> Result<Hash>;
    /// Hash of a masked object.
    fn masked(&self, kind: ObjKind, masked: &[u8]) -> Result<Hash>;
}

/// Reference hasher for tests and standalone backend harnesses.
/// Not a frozen hash rule.
///
/// `full = SHA-256("cretula/ref/obj\0" ‖ kind ‖ inner)` where
/// `inner = SHA-256("cretula/ref/body\0" ‖ bytes)`. The masked form is the
/// 32-byte `inner`, so it hashes to the same value and holds none of the
/// original bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct DigestHasher;

impl DigestHasher {
    /// Masked form of `bytes` under this hasher.
    #[must_use]
    pub fn mask(bytes: &[u8]) -> Vec<u8> {
        let mut h = Sha256::new();
        h.update(b"cretula/ref/body\0");
        h.update(bytes);
        h.finalize().to_vec()
    }

    fn outer(kind: ObjKind, inner: &[u8]) -> Hash {
        let mut h = Sha256::new();
        h.update(b"cretula/ref/obj\0");
        h.update(&[kind.0]);
        h.update(inner);
        Hash(h.finalize())
    }
}

impl ObjectHasher for DigestHasher {
    fn full(&self, kind: ObjKind, bytes: &[u8]) -> Result<Hash> {
        Ok(Self::outer(kind, &Self::mask(bytes)))
    }

    fn masked(&self, kind: ObjKind, masked: &[u8]) -> Result<Hash> {
        if masked.len() != 32 {
            return Err(Error::invalid("masked form must be 32 bytes"));
        }
        Ok(Self::outer(kind, masked))
    }
}

/// Checks that `bytes` in form `repr` hash to `h`.
pub fn verify_object(hasher: &dyn ObjectHasher, h: &Hash, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<()> {
    let got = match repr {
        Repr::Full => hasher.full(kind, bytes),
        Repr::Masked => hasher.masked(kind, bytes),
    };
    match got {
        Ok(g) if g == *h => Ok(()),
        _ => Err(Error::Corrupt {
            page: None,
            what: "object hash",
        }),
    }
}

/// The kinds [`BackendTxn::put_known`] takes.
fn known_kind(kind: ObjKind) -> Result<()> {
    if matches!(kind, ObjKind::RECORD | ObjKind::NODE | ObjKind::COMMIT) {
        Ok(())
    } else {
        Err(Error::invalid("a known hash is taken for records, tree nodes, and commits only"))
    }
}

/// Checks a [`BackendTxn::put_known`] call: the kind, and in builds with
/// tests or debug assertions the hash.
pub(crate) fn check_known(hasher: &dyn ObjectHasher, kind: ObjKind, bytes: &[u8], hash: &Hash) -> Result<()> {
    known_kind(kind)?;
    if cfg!(any(test, debug_assertions)) {
        verify_object(hasher, hash, kind, Repr::Full, bytes)?;
    }
    Ok(())
}

/// What a commit object says about itself.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommitInfo {
    /// Parent commits; the first is the main parent.
    pub parents: Vec<Hash>,
    /// Database root.
    pub db_root: Hash,
    /// Commit time.
    pub time_ms: i64,
}

/// Decodes commit objects. Backends use it to check heads.
pub trait CommitDecoder: Send + Sync {
    /// Decodes a full commit object.
    fn decode(&self, bytes: &[u8]) -> Result<CommitInfo>;
}

/// Checks every [`LocalChange::SetPending`] of a transaction:
/// the upper layer's rule of what the pending set may become. Both backends
/// call it in `set_local`, before the change is applied, with the bytes of
/// the current pending object and of the new one (`None` when the set is
/// or becomes empty).
pub trait PendingRule: Send + Sync {
    /// `Ok` to allow the change; any error refuses it and leaves the
    /// transaction as it was.
    fn check(&self, old: Option<&[u8]>, new: Option<&[u8]>) -> Result<()>;
}

/// Runs `rule` on `change` when it is a [`LocalChange::SetPending`].
/// `current` is the pending set now; `object` reads an object the
/// transaction sees. A current object that is missing is
/// [`Error::Corrupt`]; a new one that is missing is left to
/// [`LocalState`]'s own check.
pub(crate) fn check_pending_rule(
    rule: Option<&dyn PendingRule>,
    change: &LocalChange,
    current: Option<&Hash>,
    object: &dyn Fn(&Hash) -> Result<Option<Obj<'static>>>,
) -> Result<()> {
    let (Some(rule), LocalChange::SetPending(new)) = (rule, change) else { return Ok(()) };
    let old = match current {
        Some(h) => Some(object(h)?.ok_or(Error::Corrupt {
            page: None,
            what: "the pending object is missing",
        })?),
        None => None,
    };
    let new = match new {
        Some(h) => match object(h)? {
            Some(o) => Some(o),
            None => return Ok(()),
        },
        None => None,
    };
    rule.check(old.as_ref().map(|o| &*o.bytes), new.as_ref().map(|o| &*o.bytes))
}

/// Lists the objects an object refers to (records, nodes, commits, and
/// pending sets). Used to compute what a rewrite keeps.
pub trait ObjectWalker {
    /// Hashes `bytes` refers to. A masked object refers to nothing it no
    /// longer holds.
    fn children(&self, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<Vec<Hash>>;
}

/// Walker for stores whose objects refer to nothing (used in standalone tests).
#[derive(Clone, Copy, Debug, Default)]
pub struct LeafWalker;

impl ObjectWalker for LeafWalker {
    fn children(&self, _: ObjKind, _: Repr, _: &[u8]) -> Result<Vec<Hash>> {
        Ok(Vec::new())
    }
}

/// Every object reachable from the head commit and the local state roots,
/// as `walker` sees them. The current local state object is not included.
pub fn reachable(r: &dyn BackendRead, walker: &dyn ObjectWalker) -> Result<BTreeSet<Hash>> {
    let mut queue: VecDeque<Hash> = r.local().roots().into();
    let head = r.head().commit;
    if head != Hash::ZERO {
        queue.push_back(head);
    }
    let mut seen = BTreeSet::new();
    while let Some(h) = queue.pop_front() {
        if !seen.insert(h) {
            continue;
        }
        let obj = r.object(&h)?.ok_or(Error::Corrupt {
            page: None,
            what: "reachable object is missing",
        })?;
        queue.extend(walker.children(obj.kind, obj.repr, &obj.bytes)?);
    }
    Ok(seen)
}

/// Rebuilds every derived key-value table.
///
/// Reads only hash-checked objects, the head, the local state, and the
/// commit log of `src`, and emits each `(table, key, value)` once, in any
/// order. Never emits [`Kv::Loc`] (the backend builds it) and never reads
/// derived tables. Commits missing after compaction are skipped. Persistent
/// backends call it when derived files are missing or stale and after a
/// whole-file rewrite; the memory backend calls it after a rewrite.
pub trait DerivedBuilder: Send + Sync {
    /// Emits the derived tables of `src`.
    fn rebuild(&self, src: &dyn BackendRead, out: &mut EmitKv<'_>) -> Result<()>;

    /// Whether table `space` has more than one valid layout for the same
    /// state (such as index segments and fragments), so a rebuild need
    /// not equal the live table key for key. `verify(Full)` leaves such
    /// tables out of its derived comparison; the upper layer checks them by
    /// logical content.
    fn layout_free(&self, _space: Kv) -> bool {
        false
    }
}

/// Receives one `(table, key, value)` from a [`DerivedBuilder`].
pub type EmitKv<'a> = dyn FnMut(Kv, &[u8], &[u8]) -> Result<()> + 'a;

// ---------------------------------------------------------------- heads and the commit log

/// A published or pending head.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Head {
    /// Physical transaction number, assigned by the backend; a value passed
    /// in is ignored.
    pub txn: u64,
    /// Hash of the commit object.
    pub commit: Hash,
    /// Database root of that commit.
    pub db_root: Hash,
    /// Commit time in milliseconds since the Unix epoch.
    pub time_ms: i64,
}

impl Head {
    /// The head of a store that has never committed.
    pub const EMPTY: Head = Head {
        txn: 0,
        commit: Hash::ZERO,
        db_root: Hash::ZERO,
        time_ms: 0,
    };

    /// Whether `self` and `other` name the same logical commit (ignores `txn`).
    #[must_use]
    pub fn same_commit(&self, other: &Head) -> bool {
        self.commit == other.commit && self.db_root == other.db_root && self.time_ms == other.time_ms
    }
}

fn commit_object<'a>(commit: Option<&'a Obj<'_>>) -> Result<&'a [u8]> {
    match commit {
        Some(o) if o.kind == ObjKind::COMMIT && o.repr == Repr::Full => Ok(&o.bytes),
        _ => Err(Error::invalid("head commit is not a stored commit object")),
    }
}

fn decoded(new: &Head, bytes: &[u8], decoder: Option<&dyn CommitDecoder>) -> Result<Option<CommitInfo>> {
    let Some(d) = decoder else { return Ok(None) };
    let info = d.decode(bytes)?;
    if info.db_root != new.db_root || info.time_ms != new.time_ms {
        return Err(Error::invalid("head root or time differs from its commit object"));
    }
    Ok(Some(info))
}

/// Checks that `new` may follow `current` as a step (see the module docs).
/// `commit` is the object `new.commit` names, as the transaction sees it.
pub fn check_step(current: &Head, new: &Head, commit: Option<&Obj<'_>>, decoder: Option<&dyn CommitDecoder>) -> Result<()> {
    let bytes = commit_object(commit)?;
    if let Some(info) = decoded(new, bytes, decoder)?
        && current.commit != Hash::ZERO
        && !info.parents.contains(&current.commit)
    {
        return Err(Error::invalid("step does not extend the current head; use switch_head"));
    }
    if new.time_ms <= current.time_ms {
        return Err(Error::invalid("head time must increase along a chain"));
    }
    Ok(())
}

/// Checks a [`BackendTxn::switch_head`] target and archive name.
pub fn check_switch(new: &Head, commit: Option<&Obj<'_>>, decoder: Option<&dyn CommitDecoder>, archive: Option<&str>) -> Result<()> {
    let bytes = commit_object(commit)?;
    decoded(new, bytes, decoder)?;
    if let Some(name) = archive
        && (!name.starts_with(ARCHIVE_PREFIX) || name.len() == ARCHIVE_PREFIX.len())
    {
        return Err(Error::invalid("archive reference must be local-archive/<name>"));
    }
    Ok(())
}

/// Position of a record in the commit log.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct StepId {
    /// Physical transaction.
    pub txn: u64,
    /// Order inside the transaction, from 0.
    pub index: u32,
}

/// What a commit log record is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepKind {
    /// A logical commit extending the previous head.
    Extend,
    /// The head moved to another chain.
    Switch,
    /// The end of a published transaction; `head` is the published head.
    Publish,
}

/// One commit log record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StepRecord {
    /// Position.
    pub id: StepId,
    /// Kind.
    pub kind: StepKind,
    /// The head after this record.
    pub head: Head,
    /// Hash of the local state the transaction published.
    pub local_hash: Hash,
    /// [`TxnDigest`] of the transaction; zero for steps a transaction has
    /// not published yet.
    pub digest: Hash,
}

/// Digest of what one transaction publishes: its number, the objects it
/// stored (hash, kind, form; ascending by hash; the local state object is
/// left out), its key-value writes and deletes (ascending by table and
/// key, values included), its steps in order, the published head, and the
/// local state hash. Every backend computes it the same way, so the commit
/// log stays equal across backends; transactions that differ in anything
/// they publish have different digests.
pub(crate) struct TxnDigest {
    h: Sha256,
}

/// Domain of the transaction digest of the commit log.
pub const DOMAIN_TXN: &[u8] = b"cretula/txn\0";

fn kv_code(space: Kv) -> [u8; 3] {
    let (t, id) = match space {
        Kv::Loc => (0u8, 0u16),
        Kv::History => (1, 0),
        Kv::SeqCommit => (2, 0),
        Kv::TimeSeq => (3, 0),
        Kv::SessionIdx => (4, 0),
        Kv::FieldWrites => (5, 0),
        Kv::SessionStatus => (6, 0),
        Kv::Tombstones => (7, 0),
        Kv::Dict => (8, 0),
        Kv::IndexMeta => (9, 0),
        Kv::Upper(id) => (10, id),
    };
    let [b0, b1] = id.to_le_bytes();
    [t, b0, b1]
}

fn digest_head(h: &mut Sha256, head: &Head) {
    h.update(&head.commit.0);
    h.update(&head.db_root.0);
    h.update(&head.time_ms.to_le_bytes());
}

impl TxnDigest {
    pub(crate) fn new(txn: u64) -> Self {
        let mut h = Sha256::new();
        h.update(DOMAIN_TXN);
        h.update(&txn.to_le_bytes());
        Self { h }
    }

    pub(crate) fn object(&mut self, hash: &Hash, kind: ObjKind, repr: Repr) {
        self.h.update(&[1, kind.0, u8::from(repr == Repr::Masked)]);
        self.h.update(&hash.0);
    }

    pub(crate) fn kv(&mut self, space: Kv, key: &[u8], val: Option<&[u8]>) {
        self.h.update(&[2]);
        self.h.update(&kv_code(space));
        self.h.update(&(key.len() as u64).to_le_bytes());
        self.h.update(key);
        match val {
            None => self.h.update(&[0]),
            Some(v) => {
                self.h.update(&[1]);
                self.h.update(&(v.len() as u64).to_le_bytes());
                self.h.update(v);
            }
        }
    }

    pub(crate) fn step(&mut self, kind: StepKind, head: &Head) {
        self.h.update(&[3, u8::from(kind == StepKind::Switch)]);
        digest_head(&mut self.h, head);
    }

    pub(crate) fn finish(mut self, head: &Head, local_hash: &Hash) -> Hash {
        self.h.update(&[4]);
        digest_head(&mut self.h, head);
        self.h.update(&local_hash.0);
        Hash(self.h.finalize())
    }
}

/// Whether a commit reported as [`Error::CommitUncertain`] took effect, read
/// from a snapshot opened after reopening the store. The transaction number,
/// head, local state, and [`TxnDigest`] must all match.
pub fn commit_landed(meta: &StoreMeta, r: &dyn BackendRead, id: &CommitIdentity) -> Result<bool> {
    if meta.store_uuid != id.store_uuid {
        return Err(Error::invalid("commit identity belongs to another store"));
    }
    let mut found = None;
    r.log_scan(
        StepId {
            txn: id.txn,
            index: 0,
        },
        &mut |rec| {
            if rec.id.txn != id.txn {
                return ScanStep::Stop;
            }
            if rec.kind == StepKind::Publish {
                found = Some((rec.head.commit, rec.local_hash, rec.digest));
                return ScanStep::Stop;
            }
            ScanStep::Continue
        },
    )?;
    Ok(found == Some((id.head_commit, id.local_hash, id.digest)))
}

/// How hard a commit pushes bytes to stable storage. Both end with full
/// syncs; a crash before the commit point leaves the old or the new
/// complete state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Durability {
    /// Two full syncs. The default.
    Full,
    /// A batch built from many steps; no syncs until the end.
    Batch,
}

/// Whether derived tables were brought up to date by a commit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DerivedState {
    /// Derived tables match the commit.
    Current,
    /// Derived tables lag; the next open catches them up. The commit itself
    /// is durable.
    Stale,
}

/// Proof that a commit is durable.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CommitReceipt {
    /// Transaction number of the commit.
    pub txn: u64,
    /// The published head.
    pub head: Head,
    /// State of derived tables.
    pub derived: DerivedState,
    /// [`TxnDigest`] of the commit, as stored in its publish record.
    pub digest: Hash,
}

// ---------------------------------------------------------------- key-value tables

/// A key-value table.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Kv {
    /// Object locations. Owned by the backend; not compared across backends.
    Loc,
    /// History by record.
    History,
    /// Commit by sequence number.
    SeqCommit,
    /// Sequence number by time.
    TimeSeq,
    /// Commits by session.
    SessionIdx,
    /// Field write attribution.
    FieldWrites,
    /// Session status.
    SessionStatus,
    /// Deleted records.
    Tombstones,
    /// Dictionary.
    Dict,
    /// Index metadata.
    IndexMeta,
    /// A table registered by an upper layer (see [`UpperTable`]).
    Upper(u16),
}

/// Whether an upper table can be rebuilt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UpperKind {
    /// Rebuilt by the [`DerivedBuilder`]; stored in [`Kv::Upper`].
    Derived,
    /// Cannot be rebuilt; stored in [`LocalState::upper`] through
    /// [`LocalChange::PutUpper`]. Holds no object references.
    Authoritative,
}

/// An upper-layer table declared when the store is created.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UpperTable {
    /// Table id.
    pub id: u16,
    /// Human-readable name.
    pub name: &'static str,
    /// Derived or authoritative.
    pub kind: UpperKind,
}

fn find_upper(upper: &[UpperTable], id: u16) -> Option<&UpperTable> {
    upper.iter().find(|t| t.id == id)
}

/// Checks that `space` may be read through the key-value interface.
pub fn check_kv_read(space: Kv, upper: &[UpperTable]) -> Result<()> {
    if let Kv::Upper(id) = space {
        match find_upper(upper, id).map(|t| t.kind) {
            None => return Err(Error::invalid("upper table is not registered")),
            Some(UpperKind::Authoritative) => {
                return Err(Error::invalid("authoritative upper table lives in local state"));
            }
            Some(UpperKind::Derived) => {}
        }
    }
    Ok(())
}

/// Checks a key-value write. `val` is `None` for a delete.
pub fn check_kv_write(space: Kv, key: &[u8], val: Option<&[u8]>, upper: &[UpperTable]) -> Result<()> {
    if space == Kv::Loc {
        return Err(Error::invalid("Loc is owned by the backend"));
    }
    check_kv_read(space, upper)?;
    if key.len() > MAX_KEY_LEN {
        return Err(Error::Limit {
            what: "key length",
            max: MAX_KEY_LEN as u64,
        });
    }
    if val.is_some_and(|v| v.len() > MAX_VALUE_LEN) {
        return Err(Error::Limit {
            what: "value length",
            max: MAX_VALUE_LEN as u64,
        });
    }
    Ok(())
}

/// Half-open key range `[start, end)`. `None` leaves a side open.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct KeyRange<'a> {
    /// Smallest key included.
    pub start: Option<&'a [u8]>,
    /// First key excluded.
    pub end: Option<&'a [u8]>,
}

impl<'a> KeyRange<'a> {
    /// Every key.
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    /// `[start, end)`.
    #[must_use]
    pub fn new(start: Option<&'a [u8]>, end: Option<&'a [u8]>) -> Self {
        Self { start, end }
    }

    /// Rejects `start > end`. `start == end` is a valid empty range.
    pub fn validate(&self) -> Result<()> {
        if let (Some(s), Some(e)) = (self.start, self.end)
            && s > e
        {
            return Err(Error::invalid("key range start is after its end"));
        }
        Ok(())
    }

    /// Whether `key` lies in the range.
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.start.is_none_or(|s| key >= s) && self.end.is_none_or(|e| key < e)
    }

    /// The range as `std` bounds. Call [`KeyRange::validate`] first; a
    /// reversed range makes `BTreeMap::range` panic.
    #[must_use]
    pub fn bounds(&self) -> (Bound<&'a [u8]>, Bound<&'a [u8]>) {
        (
            self.start.map_or(Bound::Unbounded, Bound::Included),
            self.end.map_or(Bound::Unbounded, Bound::Excluded),
        )
    }
}

/// Smallest key greater than every key that starts with `prefix`, or `None`
/// when no such key exists (empty prefix or all `0xff`).
#[must_use]
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last != 0xff {
            end.push(last + 1);
            return Some(end);
        }
    }
    None
}

/// What a scan callback wants next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanStep {
    /// Deliver the next item.
    Continue,
    /// Stop now.
    Stop,
}

// ---------------------------------------------------------------- space

/// Write class, chosen only by the API entry point.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteClass {
    /// Every ordinary write.
    Normal,
    /// Undelete, revert, restore, suspend, freeze, purge, compact.
    Remedy,
}

/// Logical size of a planned change, from the preview. A backend turns it
/// into a [`SpaceBudget`] with [`Backend::estimate`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ChangeSize {
    /// New objects.
    pub objects: u64,
    /// Their total bytes.
    pub object_bytes: u64,
    /// Key-value writes and deletes.
    pub kv_entries: u64,
    /// Their key plus value bytes.
    pub kv_bytes: u64,
    /// Logical commits (steps).
    pub steps: u64,
    /// Whether the local state changes.
    pub local_changes: bool,
}

/// Worst-case space a transaction may use, as estimated by its backend.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpaceBudget {
    /// Bytes the transaction may write. Writing more fails with
    /// [`Error::Limit`].
    pub write_bytes: u64,
    /// How much the main file may grow (writes minus reusable space).
    /// Checked against the limits in [`Backend::begin`].
    pub growth_bytes: u64,
    /// Extra disk a whole-file rewrite needs for the new file. Reported
    /// only: `std` cannot query free disk space, so a full disk shows up as
    /// [`Error::Io`] with `StorageFull` and the old file stays untouched.
    pub rewrite_bytes: u64,
    /// May use the emergency allowance. Only suspend and freeze set it.
    pub emergency: bool,
}

impl SpaceBudget {
    /// A budget whose writes all grow the file.
    #[must_use]
    pub fn new(worst_bytes: u64) -> Self {
        Self {
            write_bytes: worst_bytes,
            growth_bytes: worst_bytes,
            rewrite_bytes: 0,
            emergency: false,
        }
    }

    /// [`SpaceBudget::new`] with the emergency allowance.
    #[must_use]
    pub fn emergency(worst_bytes: u64) -> Self {
        Self {
            emergency: true,
            ..Self::new(worst_bytes)
        }
    }
}

/// Store size limits. The creation values apply until the local state
/// carries limits from `_guard` ([`LocalChange::SetLimits`]); a change takes
/// effect for transactions that begin after it is committed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpaceLimits {
    /// Normal write limit.
    pub max_file_bytes: u64,
    /// Size at which reports start warning.
    pub warn_file_bytes: u64,
    /// Reserve above the limit for remedy writes, in percent of the limit.
    pub reserve_percent: u8,
    /// Part of the reserve only emergency budgets may use.
    pub emergency_bytes: u64,
}

impl Default for SpaceLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 4 << 30,
            warn_file_bytes: 2 << 30,
            reserve_percent: 10,
            emergency_bytes: 16 << 20,
        }
    }
}

/// Space use of a store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpaceReport {
    /// Current size in bytes.
    pub file_bytes: u64,
    /// Normal write limit.
    pub limit: u64,
    /// Warning size.
    pub warn_bytes: u64,
    /// Whether the store is at or past the warning size.
    pub warn: bool,
    /// Reserve for remedy writes, including the emergency allowance.
    pub reserve_bytes: u64,
    /// Emergency allowance inside the reserve.
    pub emergency_bytes: u64,
    /// Largest growth a normal transaction may currently request.
    pub normal_available: u64,
    /// Largest non-emergency remedy growth now.
    pub remedy_available: u64,
    /// Largest emergency growth now.
    pub emergency_available: u64,
    /// What a normal write would hit, if anything.
    pub cause: Option<FullCause>,
}

impl SpaceLimits {
    /// Rejects a reserve over 100 percent and an emergency allowance larger
    /// than the reserve.
    pub fn validate(&self) -> Result<()> {
        if self.reserve_percent > 100 {
            return Err(Error::invalid("reserve percent is over 100"));
        }
        if self.emergency_bytes > self.reserve() {
            return Err(Error::invalid("emergency allowance is larger than the reserve"));
        }
        Ok(())
    }

    fn reserve(&self) -> u64 {
        let r = u128::from(self.max_file_bytes) * u128::from(self.reserve_percent) / 100;
        u64::try_from(r).unwrap_or(u64::MAX)
    }

    fn caps(&self) -> (u64, u64, u64) {
        let reserve = self.reserve();
        let emergency = self.emergency_bytes.min(reserve);
        let normal = self.max_file_bytes;
        let all = normal.saturating_add(reserve);
        (normal, all - emergency, all)
    }

    /// Space report for a store of `used` bytes.
    #[must_use]
    pub fn report(&self, used: u64, unreferenced: u64) -> SpaceReport {
        let (normal, remedy, emergency) = self.caps();
        SpaceReport {
            file_bytes: used,
            limit: self.max_file_bytes,
            warn_bytes: self.warn_file_bytes,
            warn: used >= self.warn_file_bytes,
            reserve_bytes: self.reserve(),
            emergency_bytes: self.emergency_bytes.min(self.reserve()),
            normal_available: normal.saturating_sub(used),
            remedy_available: remedy.saturating_sub(used),
            emergency_available: emergency.saturating_sub(used),
            cause: (used >= normal).then_some(FullCause::Growth {
                history_bytes: used,
                unreferenced_bytes: unreferenced,
            }),
        }
    }

    /// Decides whether a transaction may begin, under the writer lock.
    /// `used` is the current size; `reusable` is space the backend can
    /// reuse for this transaction (page reuse; 0 for append-only backends).
    pub fn admit(&self, used: u64, reusable: u64, unreferenced: u64, class: WriteClass, budget: SpaceBudget) -> Result<()> {
        let (normal, remedy, emergency) = self.caps();
        let growth = budget.growth_bytes.saturating_sub(reusable);
        let full = |cause| Error::Full {
            cause,
            file_bytes: used,
            limit: self.max_file_bytes,
        };
        let cap = match (class, budget.emergency) {
            (WriteClass::Normal, true) => {
                return Err(Error::invalid("only remedy writes may use the emergency allowance"));
            }
            (WriteClass::Normal, false) => {
                if used >= normal || used.saturating_add(growth) > normal {
                    return Err(full(FullCause::Growth {
                        history_bytes: used,
                        unreferenced_bytes: unreferenced,
                    }));
                }
                return Ok(());
            }
            (WriteClass::Remedy, false) => remedy,
            (WriteClass::Remedy, true) => emergency,
        };
        if used >= cap {
            return Err(full(FullCause::ReserveExhausted));
        }
        let have = cap - used;
        if growth > have {
            return Err(full(FullCause::ReserveInsufficient { need: growth, have }));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- store metadata and config

/// Backend family.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BackendKind {
    /// Memory reference backend.
    Mem,
    /// Append-log backend.
    Log,
    /// Page backend.
    Page,
}

/// Identity of a store.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StoreMeta {
    /// Random id fixed at creation.
    pub store_uuid: [u8; 16],
    /// Whole-file rewrite count.
    pub generation: u64,
    /// Genesis hash of the trust anchor.
    pub genesis_anchor: Hash,
    /// Backend family.
    pub kind: BackendKind,
    /// Physical format version `(major, minor)`.
    pub format: (u16, u16),
}

/// Exactly which state of which file a plan was made from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StoreIdentity {
    /// Store id.
    pub store_uuid: [u8; 16],
    /// File generation.
    pub generation: u64,
    /// Transaction number.
    pub txn: u64,
}

raw_pub! {
/// Settings fixed when a store is created. Public with `raw` only: the
/// narrow entries fix the engine's own settings.
#[derive(Clone)]
pub struct BackendConfig {
    /// Random id of the store.
    pub store_uuid: [u8; 16],
    /// Genesis hash of the trust anchor.
    pub genesis_anchor: Hash,
    /// Object hash rule.
    pub hasher: Arc<dyn ObjectHasher>,
    /// Commit decoder for head checks. `None` checks time only.
    pub commits: Option<Arc<dyn CommitDecoder>>,
    /// Derived-table builder. `None` keeps derived tables as written.
    pub derived: Option<Arc<dyn DerivedBuilder>>,
    /// Rule for [`LocalChange::SetPending`]. `None` checks only that
    /// the new object is a stored pending object.
    pub pending: Option<Arc<dyn PendingRule>>,
    /// Size limits until the local state carries `_guard` limits.
    pub limits: SpaceLimits,
    /// Declared upper tables.
    pub upper: Vec<UpperTable>,
    /// Called once by a writable open of an existing store, after the
    /// handle is ready (used for replay's limits retry under the writer
    /// lock). `None` does nothing.
    pub on_open: Option<Arc<dyn OpenHook>>,
}
}

raw_pub! {
/// What a writable open of an existing store runs once it is open
/// ([`BackendConfig::on_open`]). It may take the writer lock and commit a
/// local change; an error does not fail the open. Public with `raw` only.
pub trait OpenHook: Send + Sync {
    /// Runs on the opened handle.
    fn opened(&self, b: &mut dyn Backend);
}
}

impl fmt::Debug for BackendConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendConfig")
            .field("store_uuid", &self.store_uuid)
            .field("genesis_anchor", &self.genesis_anchor)
            .field("commits", &self.commits.is_some())
            .field("derived", &self.derived.is_some())
            .field("pending", &self.pending.is_some())
            .field("limits", &self.limits)
            .field("upper", &self.upper)
            .field("on_open", &self.on_open.is_some())
            .finish_non_exhaustive()
    }
}

impl BackendConfig {
    /// Config with [`DigestHasher`], no decoder, builder, or pending rule,
    /// default limits, and no upper tables.
    #[must_use]
    pub fn new(store_uuid: [u8; 16], genesis_anchor: Hash) -> Self {
        Self {
            store_uuid,
            genesis_anchor,
            hasher: Arc::new(DigestHasher),
            commits: None,
            derived: None,
            pending: None,
            limits: SpaceLimits::default(),
            upper: Vec::new(),
            on_open: None,
        }
    }

    /// Rejects duplicate upper ids and bad limits.
    pub fn validate(&self) -> Result<()> {
        self.limits.validate()?;
        let mut seen = BTreeSet::new();
        for t in &self.upper {
            if !seen.insert(t.id) {
                return Err(Error::invalid("upper table id declared twice"));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- rewrite

/// Why a whole-file rewrite runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RewritePurpose {
    /// Drop objects nothing reaches. Requires [`RewriteState::None`].
    Compact,
    /// Finish a purge: copy masked objects only and clear the state.
    /// Requires `Masked` or `Rewriting` with this purge id.
    Purge {
        /// The purge being finished.
        purge_id: Hash,
    },
}

/// A rewrite computed by a preview.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RewritePlan {
    /// Why.
    pub purpose: RewritePurpose,
    /// File state the preview read.
    pub base: StoreIdentity,
    /// Head the preview read.
    pub base_head: Head,
    /// Local state hash the preview read.
    pub base_local: Hash,
    /// The approved set: [`reachable`] at preview time. The backend
    /// recomputes it under the lock and refuses any difference.
    pub keep: BTreeSet<Hash>,
}

/// What a rewrite did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RewriteReport {
    /// Generation of the new file.
    pub generation: u64,
    /// Objects copied.
    pub objects_kept: u64,
    /// Objects left behind.
    pub objects_dropped: u64,
    /// Size before.
    pub bytes_before: u64,
    /// Size after.
    pub bytes_after: u64,
    /// Head of the file the rewrite published, transaction included.
    /// A log rewrite checks it against the file read back before returning
    /// this report, so a caller does not sample the head again.
    pub head: Head,
}

/// A purge's rewrite writes its completion mark into upper table
/// [`log::PURGE_DONE_UPPER_ID`]. A store whose configuration
/// declares that table for its own authoritative data keeps it: the store
/// opens and reads as before, and a purge rewrite there is refused before
/// anything is written (the purge stays masked) rather than overwrite the
/// store's own value.
///
/// # Errors
///
/// [`Error::Invalid`] naming `purge-mark-table-in-use`.
pub(crate) fn check_mark_table(cfg: &BackendConfig, local: &LocalState, proven: Option<(Hash, (u64, u64))>) -> Result<()> {
    let table = log::PURGE_DONE_UPPER_ID;
    if cfg.upper.iter().any(|t| t.id == table)
        || local.upper.keys().any(|(id, key)| {
            *id == table && (key != log::PURGE_DONE_KEY || proven.is_none() || log::finished_purge(local) != proven)
        })
    {
        return Err(Error::invalid(
            "purge-mark-table-in-use: upper table 0x0E5E is declared or contains data of unproven ownership",
        ));
    }
    Ok(())
}

/// First bytes of the masking-phase record (the object the purge id names) of a
/// purge bound to a Git plan: the record then carries, besides the scan
/// credential, the Git binding and the accepted authorization. The record
/// of a purge without a Git promise is the bare scan credential.
pub(crate) const PURGE_GIT_RECORD: &[u8] = b"cretula/v1/purge-git-p1-record\0";

/// Whether the purge in progress in `r` (`Masked` or `Rewriting`) is bound to
/// a Git plan, read from its durable masking-phase record. Only the Git
/// resume may rename such a purge's rewrite into place. A Git-bound purge
/// writes its record in the same commit as the state. Bare storage states
/// are accepted by low-level rewrites, but discarding a Git candidate
/// requires a recognizable local credential or no purge in progress.
///
/// # Errors
///
/// Read errors (nothing is renamed or removed on them).
pub(crate) fn purge_bound(r: &dyn BackendRead, require_credential: bool) -> Result<bool> {
    let purge_id = match &r.local().rewrite {
        RewriteState::None => return Ok(false),
        RewriteState::Masked { purge_id, .. } | RewriteState::Rewriting { purge_id, .. } => *purge_id,
    };
    if let Some(o) = r.object(&purge_id)?.filter(|o| o.kind == ObjKind::BLOB) {
        if o.bytes.starts_with(PURGE_GIT_RECORD) {
            return Ok(true);
        }
        if require_credential
            && let Ok(cred) = crate::guard::erase::ScanCredential::decode(&o.bytes)
            && !matches!(r.local().rewrite, RewriteState::Masked { plan_hash, .. } if plan_hash != cred.plan_hash)
        {
            return Ok(false);
        }
    }
    if require_credential {
        return Err(Error::invalid("purge-p1-unproven: the purge in progress has no recognizable P1 record"));
    }
    Ok(false)
}

/// The allowed [`RewriteState`] changes inside a maintenance transaction:
/// `None → Masked`, `Masked → Rewriting` and `Rewriting → Rewriting` with
/// the same purge id and a source equal to `current`. The change back to
/// `None` happens only inside a purge rewrite, atomically with the new file.
pub fn check_rewrite_transition(from: &RewriteState, to: &RewriteState, current: &StoreIdentity) -> Result<()> {
    let ok = match (from, to) {
        (RewriteState::None, RewriteState::Masked { .. }) => true,
        (
            RewriteState::Masked { purge_id: a, .. } | RewriteState::Rewriting { purge_id: a, .. },
            RewriteState::Rewriting {
                purge_id: b,
                source,
                ..
            },
        ) => a == b
            && source.store_uuid == current.store_uuid
            && source.generation == current.generation
            && source.txn == current.txn,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::invalid("rewrite state change is not allowed"))
    }
}

/// Checks a plan against the state under the lock and the recomputed
/// closure. Shared by every backend's rewrite.
pub fn check_rewrite_plan(plan: &RewritePlan, now: &StoreIdentity, head: &Head, local: &LocalState, local_hash: &Hash, closure: &BTreeSet<Hash>) -> Result<()> {
    if plan.base != *now || plan.base_head != *head || plan.base_local != *local_hash {
        return Err(Error::Stale);
    }
    match (&plan.purpose, &local.rewrite) {
        (RewritePurpose::Compact, RewriteState::None) => {}
        // Compaction waits for any purge in progress.
        (RewritePurpose::Compact, RewriteState::Masked { .. } | RewriteState::Rewriting { .. }) => {
            return Err(Error::PurgePending);
        }
        (
            RewritePurpose::Purge { purge_id },
            RewriteState::Masked { purge_id: p, .. } | RewriteState::Rewriting { purge_id: p, .. },
        ) if p == purge_id => {}
        _ => return Err(Error::invalid("rewrite purpose does not match the rewrite state")),
    }
    if plan.keep != *closure {
        return Err(Error::Stale);
    }
    Ok(())
}

// ---------------------------------------------------------------- traits

/// The read side of a store handle: identity, snapshots, and space. Every
/// backend is one, and so is [`OsSnapshot`], which has no writer. The
/// read entries of the engine (query, previews, capacity, limits status,
/// anchors) take this, never a writable handle.
pub trait ReadStore: Send + Sync {
    /// Identity, generation, and format of the store.
    fn meta(&self) -> StoreMeta;
    /// A consistent view of the head, local state, and commit log now.
    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>>;
    /// Size, limits, and what a write would hit.
    fn space(&self) -> Result<SpaceReport>;
    /// Worst-case budget of a change on this backend, including its framing
    /// or page overhead.
    fn estimate(&self, change: &ChangeSize) -> Result<SpaceBudget>;
    /// The limits a store without a local limits row is held to (the
    /// configured limits). This default is [`SpaceLimits::default`].
    fn configured_limits(&self) -> SpaceLimits {
        SpaceLimits::default()
    }
}

raw_pub! {
/// A storage backend handle (one per process). Public with `raw` only.
pub trait Backend: ReadStore {
    /// Takes the writer lock, checks the generation, admits `class` and
    /// `budget` against the current size and effective limits, then reads
    /// the base.
    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>>;
    /// Starts a maintenance session: writer lock plus the exclusive open
    /// lock, held until the session is dropped. [`Error::Busy`] if another
    /// process has the store open.
    fn maintain(&mut self) -> Result<Box<dyn Maintenance + '_>>;
}
}

/// Reads shared by snapshots and transactions.
pub trait BackendRead {
    /// Head of this view.
    fn head(&self) -> Head;
    /// Local state of this view.
    fn local(&self) -> &LocalState;
    /// Hash of this view's local state. In a transaction it is the hash of
    /// the state that would be published; [`BackendRead::object`] returns
    /// only local state objects that were published.
    fn local_hash(&self) -> Result<Hash>;
    /// The object named `h`, hash-checked, or `None`.
    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>>;
    /// Value of `key` in `space`.
    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>>;
    /// Calls `f` on each key in `range`, ascending, until it returns
    /// [`ScanStep::Stop`].
    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()>;
    /// Calls `f` on each commit log record at or after `from`, in order.
    /// A transaction also sees its own pending `Extend`/`Switch` records.
    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()>;
    /// The genesis `anchor_id` in the header of the store this view reads.
    /// Grading and the publish gate verify a head's anchor chain from it,
    /// never from the chain's own first statement. `None` for a view that
    /// is not a store's (its chain is then not trusted).
    fn genesis_anchor(&self) -> Option<Hash> {
        None
    }
    /// The id of the store this view reads, paired with
    /// [`BackendRead::genesis_anchor`]: the index or superblock the view
    /// adopted (append log), the store's fixed id (memory); a proxy view
    /// gives its underlying view's. `None` for a view that is not a
    /// store's; the formal local gate refuses to plan on it.
    fn store_uuid(&self) -> Option<[u8; 16]> {
        None
    }
    /// The space report of this exact snapshot, if the snapshot carries it
    /// (same adopted index/state as the view's reads, never a later refresh).
    #[doc(hidden)]
    fn snap_space(&self) -> Option<SpaceReport> {
        None
    }
    /// The store file this exact view reads ([`FileIdentity`]), when it
    /// reads one (append log); `None` elsewhere.
    #[doc(hidden)]
    fn file_identity(&self) -> Option<FileIdentity> {
        None
    }
    /// Where this view's state came from in this process ([`ViewOrigin`]);
    /// `None` for a view that cannot say (a proxy, a candidate).
    #[doc(hidden)]
    fn origin(&self) -> Option<ViewOrigin> {
        None
    }
}

/// Where the state a view reads came from, in this process only (never
/// stored, never compared across processes): [`BackendRead::origin`].
#[doc(hidden)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ViewOrigin {
    /// The open store the view belongs to: one handle and every view and
    /// transaction it gives. No other open in the process has this number.
    pub open: u64,
    /// The write transaction this view is, when it is one.
    pub txn: Option<u64>,
    /// The write transaction of this open whose commit made the committed
    /// state the view reads, when this process committed it through this
    /// open and the commit returned success.
    pub committed_by: Option<u64>,
}

static ORIGINS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// A number no other open or transaction of this process has.
pub(crate) fn next_origin() -> u64 {
    ORIGINS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// The commits an open made, by the committed state they made
/// (`(generation, txn)`); the latest few.
#[derive(Default)]
pub(crate) struct Committed(std::sync::Mutex<VecDeque<((u64, u64), u64)>>);

impl Committed {
    const KEEP: usize = 64;

    /// The commit of transaction `by` made state `at`.
    pub(crate) fn note(&self, at: (u64, u64), by: u64) {
        let mut q = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.len() >= Self::KEEP {
            q.pop_front();
        }
        q.push_back((at, by));
    }

    /// The transaction whose commit made state `at`, if this open made it.
    pub(crate) fn by(&self, at: (u64, u64)) -> Option<u64> {
        let q = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        q.iter().rev().find(|(s, _)| *s == at).map(|(_, b)| *b)
    }
}

/// Which state of which store file a view reads: the id, the
/// generation and committed transaction, and the file a whole-file rewrite
/// copied this one from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileIdentity {
    /// Store id, generation, and committed transaction.
    pub identity: StoreIdentity,
    /// Generation and transaction of the file this one was rewritten from;
    /// `None` for a file never rewritten.
    pub source: Option<(u64, u64)>,
}

/// A read-only snapshot.
pub trait BackendSnap: BackendRead {}

raw_pub! {
/// A write transaction. Dropping it without `commit` aborts it. Public
/// with `raw` only.
pub trait BackendTxn: BackendRead {
    /// Stores a full object and returns its hash. An existing hash is left
    /// as is, in whatever form it has.
    fn put_object(&mut self, kind: ObjKind, bytes: &[u8]) -> Result<Hash>;
    /// [`BackendTxn::put_object`] of a record, tree node, or commit whose
    /// hash under the engine's rules the caller has already computed (one
    /// hash per object). Other kinds are [`Error::Invalid`]. Builds
    /// with tests or debug assertions hash `bytes` again and refuse another
    /// hash ([`Error::Corrupt`]); release builds of the two backends take
    /// it as given. This default hashes again in every build.
    #[doc(hidden)]
    fn put_known(&mut self, kind: ObjKind, bytes: &[u8], hash: &Hash) -> Result<Hash> {
        known_kind(kind)?;
        let h = self.put_object(kind, bytes)?;
        if h != *hash {
            return Err(Error::Corrupt {
                page: None,
                what: "object hash",
            });
        }
        Ok(h)
    }
    /// Stores a masked object that is not stored yet. `expected` must be its
    /// hash. An existing full object is refused (use `mask_object`); an
    /// existing masked object with the same bytes is a no-op.
    fn put_masked(&mut self, kind: ObjKind, masked: &[u8], expected: &Hash) -> Result<()>;
    /// Replaces the full form of `h` with `masked`. The same masked bytes
    /// again are a no-op; other bytes are refused.
    fn mask_object(&mut self, h: &Hash, masked: &[u8]) -> Result<()>;
    /// Hashes this transaction has stored in masked form so far, through
    /// [`BackendTxn::mask_object`] or [`BackendTxn::put_masked`], ascending.
    /// The index layer reads it at publish to hide masked versions whose
    /// hash, and so whose table root, did not change.
    fn masked(&self) -> Vec<Hash>;
    /// Hashes this transaction masks through [`BackendTxn::mask_object`]
    /// whose full form the store file it started from already holds,
    /// ascending: committing leaves those full bytes in the file until a
    /// whole-file rewrite. Empty for a backend that keeps no replaced
    /// bytes.
    fn masked_in_file(&self) -> Vec<Hash> {
        Vec::new()
    }
    /// Sets a key.
    fn kv_put(&mut self, space: Kv, key: &[u8], val: &[u8]) -> Result<()>;
    /// Deletes a key. A key that is not visible is a no-op that writes and
    /// charges nothing.
    fn kv_del(&mut self, space: Kv, key: &[u8]) -> Result<()>;
    /// Changes the local state.
    fn set_local(&mut self, change: LocalChange) -> Result<()>;
    /// The store size this transaction was admitted on: the
    /// [`SpaceReport::file_bytes`] when it began. The writer lock keeps it
    /// current until the transaction ends.
    fn file_bytes(&self) -> u64;
    /// An upper bound of the store size if this transaction committed now
    /// with its current head: [`BackendTxn::file_bytes`] plus every frame,
    /// staged object, key-value write, the local state, and the commit
    /// record it would add, each at its largest. Never
    /// the size at `begin` alone.
    fn projected_file_bytes(&self) -> u64;
    /// The exact store size if this transaction committed now with its
    /// current head, measured as the commit path lays it out.
    ///
    /// # Errors
    ///
    /// Hashing the local state.
    fn commit_file_bytes(&self) -> Result<u64>;
    /// [`BackendTxn::commit_file_bytes`] as if the local limits row were
    /// `limits` (the size of the commit that would write the row, measured
    /// before writing it). This default adds nothing for the row.
    ///
    /// # Errors
    ///
    /// As [`BackendTxn::commit_file_bytes`].
    fn commit_file_bytes_with(&self, limits: SpaceLimits) -> Result<u64> {
        let _ = limits;
        self.commit_file_bytes()
    }
    /// The limits in force for this transaction: its local row as it
    /// stands, else the configured limits.
    fn space_limits(&self) -> SpaceLimits;
    /// Records one logical commit extending the current head.
    fn step(&mut self, head: Head) -> Result<()>;
    /// Moves the head to another chain. With `archive`, the old head (if
    /// any) is kept under that `local-archive/` reference.
    fn switch_head(&mut self, head: Head, archive: Option<&str>) -> Result<()>;
    /// Publishes everything atomically. `head` is either the current head
    /// (no new logical commit) or a new head checked like a step.
    fn commit(self: Box<Self>, head: Head, d: Durability) -> Result<CommitReceipt>;
}
}

raw_pub! {
/// Crate-only witness that a Git-bound rewrite gate comes from the engine's
/// formal Git purge entry points. Public with `raw` only; cannot be
/// constructed outside this crate.
#[doc(hidden)]
pub struct BoundGate<'a>(&'a mut dyn FnMut() -> Result<()>);
}

impl<'a> BoundGate<'a> {
    pub(crate) fn new(check: &'a mut dyn FnMut() -> Result<()>) -> Self {
        Self(check)
    }

    pub(crate) fn check(&mut self) -> Result<()> {
        (self.0)()
    }
}

raw_pub! {
/// A maintenance session: holds the writer lock and the exclusive open
/// lock until dropped. Public with `raw` only.
pub trait Maintenance {
    /// A snapshot inside the session.
    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>>;
    /// A transaction inside the session. Committing it keeps the locks.
    /// Only these transactions may change [`RewriteState`].
    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>>;
    /// Whole-file rewrite. Recomputes the closure with `walker` and checks
    /// it with [`check_rewrite_plan`]; a purge clears the rewrite state in
    /// the new file. The rewrite of a purge bound to a Git plan is
    /// refused here ([`is_git_resume_required`]): only
    /// [`Maintenance::rewrite_bound`] renames it.
    fn rewrite(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker) -> Result<RewriteReport>;
    /// [`Maintenance::rewrite`] for a purge bound to a Git plan. The
    /// new file is written and synced and the file in force checked to be
    /// the one it copies; `gate` (the Git source check) runs immediately
    /// before the rename. An error after that sync that leaves the new file
    /// in place (the Git check, the check of the file, or the rename)
    /// returns as it is. On a log store [`Self::rewrite_kept_candidate`]
    /// is then true.
    #[doc(hidden)]
    fn rewrite_bound(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker, gate: &mut BoundGate<'_>) -> Result<RewriteReport>;
    /// Whether the last [`Self::rewrite`] or [`Self::rewrite_bound`] of this
    /// session wrote and synced the new file and then left it in place: the
    /// Git check refused the rename, or the check of that file or the rename
    /// itself failed. False when the rewrite did not get that far, or the
    /// failure removed the file. A memory backend runs its check before it
    /// changes anything, so this stays false.
    ///
    /// A wrapper must forward this method (包裝器必須轉發). A wrapper that
    /// does not reports that no candidate was kept.
    #[doc(hidden)]
    fn rewrite_kept_candidate(&self) -> bool;
    /// The purge rewrite this maintenance session itself renamed into place
    /// and read back, head included. `None` when this session renamed
    /// nothing: an earlier recovery stored on the backend is not this
    /// session's. A caller still holding the session reads it here: the
    /// session borrows the backend, so the backend method is not reachable
    /// until the session is dropped.
    ///
    /// A wrapper must forward this method (包裝器必須轉發). A wrapper that
    /// does not reports that this session renamed nothing.
    #[doc(hidden)]
    fn last_recovered(&self) -> Option<log::Recovered>;
    /// Under the session's locks, renames into place the complete
    /// rewrite of the Git-bound purge in progress left as the pending file:
    /// synced, its identity judged against the file in force, and `gate`
    /// run immediately before the rename (an error of `gate` keeps the file
    /// and returns as it is). A pending file that is certainly no usable
    /// rewrite is removed. `None` when nothing was renamed. Backends
    /// without files have nothing to do.
    #[doc(hidden)]
    fn adopt_bound_pending(&mut self, gate: &mut BoundGate<'_>) -> Result<Option<log::Recovered>> {
        let _ = gate;
        Ok(None)
    }
    /// Whether a pending new file is on disk under the session's locks (kept
    /// by a prior recovery). Backends without files have none.
    #[doc(hidden)]
    fn candidate_kept(&self) -> Result<bool> {
        Ok(false)
    }
    /// Syncs the directory of the store's files under the session's locks,
    /// so a name the session then reads is durable. Nothing to do
    /// where there is no directory.
    fn sync_dir(&self) -> Result<()> {
        Ok(())
    }
}
}
