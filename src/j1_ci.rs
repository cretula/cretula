// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Engine side of `gate check`, `gate refresh`, and `gate compare-root`,
//! and the formal publish replay that issues the only [`PublishTicket`].
//!
//! Every replay here is the formal one ([`replay::formal_options`]: the
//! default policy id and E8's step rule) into a store whose header carries
//! the trusted genesis anchor the caller passes ([`backend_config`]).
//!
//! # `check`
//!
//! `M`'s parents must be exactly `[B, H]`, the three ids of one width. The
//! baseline is a store file whose cursor is exactly `B`: same rule version
//! and formal configuration digest, the replay state at the head and the
//! root objects of its six trees present (no closure walk: every tree grows
//! with the history), the header genesis the trusted one, and a `files`
//! tree equal to Git's `db/` tree at `B`. The file is only read: a copy in
//! a scratch directory, opened once, takes `M` as one isolated step. A
//! missing, damaged (its log does not hash), or not exact store is
//! discarded ([`Cause::StoreDiscarded`]) and the candidate is judged after a
//! cold replay from the Git root to `B`; a Git or replay failure, and any
//! failure once the copy was admitted (an object the step needs and the
//! copy lacks included), is [`Cause::Fault`] (no success). The store file
//! must hold the same bytes after the check as before.
//!
//! The history up to `B` replays in the normal mode with Git times. The
//! candidate step is a CI run (`replay::CiRun`, started only here): its time is
//! `--now-ms` clamped after `B` ([`replay::candidate_time`]), the time E8
//! judges and confirms with, and the one-hour margin on confirmations and
//! grants applies. The outcome's `event_ms` is that time (`t=` of the
//! verdict).
//!
//! When that step is `M` and E8 judged it, [`CheckOutcome::delivery`]
//! carries the canonical report CE, `B`, `H`, `M`, `M`'s tree, `t`, and
//! the formal configuration digest. [`CheckOutcome::report`] is the hash
//! of that CE. The baseline is only the base: the report is not `H`'s and
//! not a report cached on `B`. A graph failure, a prerequisite failure, a
//! replay fault, or a step with no event leaves the delivery empty, and
//! there is then no signable envelope.
//!
//! The finding is the exact set of blocking pending ids open after `M`
//! that were not open at `B` ([`CheckOutcome::new_blocking`]); entries `B`
//! already had may continue. Each new entry maps to one [`Cause`]: 16
//! `invariant`; 17 `guard-unconfirmed` with the role of the step's E8
//! verdict ([`Cause::Unconfirmed`]); 18 to 21 their codes; any other
//! blocking kind `reject` (fails closed). A new `TimeClamped` is
//! [`Cause::TimeClamped`]. The step's own confirmations that lapsed or
//! lapse within the margin add [`Cause::ConfirmLapsed`], a `grant-expiring`
//! reason adds [`Cause::GrantExpiring`]. The outer mapping
//! ([`crate::j1_git::outer`]) keeps the exit and the exit-2 role codes
//! before it sorts and cuts to 16.
//!
//! # `refresh`
//!
//! Replays the requested commit from the Git root into a new store in a
//! temporary directory beside the output, reopens it and checks the
//! cursor, the state, the closure, the `files` tree against Git, the open
//! pending entries, and the log (Merkle), syncs it, and only then renames
//! it to the output path. Any failure leaves no output file. Policy
//! entries that are pending may stay in the baseline.
//!
//! # `compare-root`
//!
//! The store file's cursor must be exactly the requested commit, under the
//! formal configuration, with a walkable closure and Git's `files` tree.
//! The commit is replayed from the Git root in a fresh memory store and
//! compared: `replay_id` (which covers the `gate` tree, so an A14 window or
//! A15 baseline difference shows even when the business root is the same),
//! the database root, and the first-parent chain; the first difference is
//! reported. The store is never compared with itself.
//!
//! # `publish`
//!
//! Checks that the target is on the first-parent chain of the trusted
//! `main` the caller fixed ([`on_main_first_parent`]), replays the commit
//! from the Git root into a new physical store at the output path
//! ([`refresh`]'s checks), checks the trusted genesis of its header, that
//! the previous published commit is on the target's first-parent chain,
//! and that the original tree of the same id, read strictly, is the
//! replayed store table by table ([`replay::check_original_tree`]), and
//! issues the [`PublishTicket`] from the reopened store (the replay
//! module's own issuer; a head without a ready grade, `Off` included, gets
//! none). A store that already exists, a CI
//! overlay, a checkpoint, or another policy never issues one. `publish`
//! itself is a fixture (public with `admin` and `raw` only); the formal
//! entry is [`build_from_git`](crate::build::build_from_git), which runs
//! the same replay with the previous position, the record, and the last
//! release's pack taken from one verified publish record.

#![cfg_attr(not(feature = "admin"), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::commit;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::trust_bundle::VerifiedBundle;
use crate::gitsrc::{Git, Oid};
use crate::j1_git::{Cause, Role};
use crate::rebuild::{self, StepDiff};
use crate::replay::{self, E8Summary, Options, PublishTicket, Source};
use crate::storage::log::PreparedCheckBase;
use crate::storage::mem::MemBackend;
use crate::storage::vfs::OsVfs;
use crate::storage::{Backend, BackendConfig, BackendRead, LogBackend, ReadStore, VerifyLevel, open_snapshot};

/// File stem of a store inside a scratch or temporary directory.
pub const STORE_NAME: &str = "mainline";

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Store id shared by every CI and publish store.
pub const STORE_UUID: [u8; 16] = [0x5a; 16];

raw_pub! {
/// Store id shared by every CI and publish store, with the trusted genesis
/// anchor in its header. No open hook runs ([`replay::engine_config`]):
/// opening one of these stores never writes. Public with
/// `raw` only; a narrow read opens such a store with
/// [`crate::storage::open_os`] and [`STORE_UUID`].
#[must_use]
pub fn backend_config(genesis: Hash) -> BackendConfig {
    replay::engine_config(STORE_UUID, genesis)
}
}

/// What one replay produced at its cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgment {
    /// Git commit the replay stopped on.
    pub cursor: Vec<u8>,
    /// `replay_id` ([`crate::j1_state::J1State::id`]) at that commit.
    pub replay_id: Hash,
    /// Database root of the engine commit.
    pub db_root: Hash,
    /// The six replay trees.
    pub roots: [Hash; 6],
    /// Open pending entries `(id, kind code)`, sorted.
    pub pending: Vec<(Hash, u8)>,
    /// Engine time of the commit.
    pub event_ms: i64,
    /// Open pending entries.
    pub open: usize,
    /// Open pending entries that block.
    pub blocking: usize,
    /// E8's judgement of the last step, when it was judged.
    pub e8: Option<E8Summary>,
}

/// Signable identity of `M`'s own E8 report.
///
/// Present only when the candidate step is `M`, E8 judged it, and the
/// canonical CE re-encodes to the bytes whose hash is
/// [`CheckOutcome::report`]. Absent for a graph failure, a prerequisite
/// failure, a replay fault, or a step with no event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// `B`.
    pub base: Oid,
    /// `H`.
    pub head: Oid,
    /// `M`.
    pub merge: Oid,
    /// `M`'s tree.
    pub tree: Oid,
    /// Canonical E8 report CE of `M`.
    pub report_ce: Vec<u8>,
    /// Judged event time (`t`).
    pub event_ms: i64,
    /// Policy and replay configuration of the formal replay
    /// ([`replay::formal_config_digest`]).
    pub config: Hash,
}

/// Result of [`check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Findings (module docs).
    pub causes: BTreeSet<Cause>,
    /// True when the baseline was an admitted store at `B` and `M` was its
    /// one overlay step.
    pub compared: bool,
    /// True when `B` was replayed from the Git root.
    pub cold: bool,
    /// Commits applied on top of the baseline. `Some(1)` when `M` was judged.
    pub overlay_steps: Option<usize>,
    /// The candidate, when the replay finished.
    pub judgment: Option<Judgment>,
    /// Blocking entries open at `B`, sorted.
    pub base_blocking: Vec<(Hash, u8)>,
    /// Blocking entries open after `M` that were not open at `B`, sorted.
    pub new_blocking: Vec<(Hash, u8)>,
    /// `report_hash` of the candidate step's E8 report. When
    /// [`Self::delivery`] is set, this is the hash of its CE.
    pub report: Option<Hash>,
    /// `M`'s report and the pins a signable envelope names. `None` when
    /// there is no real report.
    pub delivery: Option<Delivery>,
    /// The candidate's judged time (`t=`), or `now_ms` when no step ran.
    pub event_ms: i64,
    /// Reads the check asked of Git ([`Git::reads`]): with an exact
    /// baseline it does not grow with the history before `B`.
    pub git_reads: u64,
}

/// Arguments of [`check`].
pub struct CheckRequest<'a> {
    /// Git work tree.
    pub repo: &'a Path,
    /// Base `B`.
    pub base: &'a Oid,
    /// Head `H`. Not the commit that is replayed.
    pub head: &'a Oid,
    /// Merge `M`, the candidate commit.
    pub merge: &'a Oid,
    /// `--now-ms`: when the candidate would merge now.
    pub now_ms: i64,
    /// The trusted genesis anchor.
    pub genesis: Hash,
    /// A baseline store file at `B`, when the caller has one.
    pub store: Option<&'a Path>,
}

/// A refreshed baseline. `compared` is false: building is not comparing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshOutcome {
    /// Cursor of the published store.
    pub cursor: Vec<u8>,
    /// Its `replay_id`.
    pub replay_id: Hash,
    /// Always false.
    pub compared: bool,
}

/// Why [`refresh`] or [`publish`] left no output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// The repository did not open or the replay did not finish.
    Replay,
    /// The new store did not reopen, or the cursor, state, closure,
    /// `files` tree, pending entries, or log check failed.
    Verify,
    /// The output exists already, its directory is missing, or the file
    /// was not synced or renamed into place.
    Publish,
    /// [`publish`] only: the genesis, the previous published position, or
    /// the publish gate refused the ticket.
    Ticket,
    /// The output was linked into place but its directory did not sync,
    /// and taking it back failed too: the output may be left in place, and
    /// whether its name survives a crash is not known. Check it before a
    /// retry (a retry refuses an existing output).
    Undetermined,
}

/// How [`compare_root`] finished. Anything but [`CompareStatus::Match`] is a mismatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareStatus {
    /// `replay_id`, root, and chain agree.
    Match,
    /// No store file.
    MissingStore,
    /// The stored cursor is not the requested commit.
    WrongCursor,
    /// The file is not a replayed store of this genesis, its closure does
    /// not walk, or its `files` tree is not Git's.
    BadStructure,
    /// Policy id or rule version differs.
    WrongPolicy,
    /// Independent root replay produced another `replay_id`.
    ReplayId,
    /// Database root differs.
    Root,
    /// Pending history differs inside an otherwise matching chain.
    Stats,
    /// A hard chain field differs.
    Structure,
    /// Git or the replay did not finish.
    Fault,
}

/// Result of [`compare_root`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareOutcome {
    /// Why the comparison ended.
    pub status: CompareStatus,
    /// True only for [`CompareStatus::Match`].
    pub compared: bool,
    /// Cursor found in the store, when one was read.
    pub store_cursor: Option<Vec<u8>>,
    /// `replay_id` found in the store.
    pub store_replay_id: Option<Hash>,
    /// `replay_id` of the independent root replay.
    pub root_replay_id: Option<Hash>,
    /// Fields of the first chain difference, when one was computed.
    pub diff_fields: Vec<String>,
    /// Index of the first differing step, when one was computed.
    pub diff_step: Option<usize>,
}

/// Arguments of [`compare_root`].
pub struct CompareRequest<'a> {
    /// Git work tree.
    pub repo: &'a Path,
    /// Commit the store's cursor must equal.
    pub oid: &'a Oid,
    /// The store file.
    pub store: &'a Path,
    /// `--now-ms` (names an archive only).
    pub now_ms: i64,
    /// The trusted genesis anchor.
    pub genesis: Hash,
}

/// Arguments of [`publish`].
pub struct PublishRequest<'a> {
    /// Git work tree.
    pub repo: &'a Path,
    /// The full target Git id.
    pub oid: &'a Oid,
    /// The trusted `main`: the full id the caller fixed from a trusted
    /// source (`git/ref/heads/main` of the hosting side), never read
    /// from the work tree of a candidate. The target must be on its
    /// first-parent chain.
    pub main: &'a Oid,
    /// The trusted publish record: the verified trust bundle of the last
    /// trust file shipped, opened against `genesis` (never a typed
    /// number). Its release head decides whether this is the first
    /// publish: with no release seal `previous` must be `None`, with one it
    /// must be given, and the ticket binds that head
    /// ([`PublishTicket::release`]) so the formal body ties its last
    /// release to the same record.
    pub trust: &'a VerifiedBundle,
    /// The previous published Git id: the Git id of the last release's
    /// source (`SRCS`), or the owner's point for it after a rewrite; `None`
    /// exactly when `trust` has no release.
    pub previous: Option<&'a Oid>,
    /// Path of the new store. Must not exist.
    pub out: &'a Path,
    /// `--now-ms` (names an archive only).
    pub now_ms: i64,
    /// The trusted genesis anchor.
    pub genesis: Hash,
}

/// What [`publish`] produced: the ticket and the store it describes. Not
/// `Clone`, as the ticket.
#[derive(Debug, PartialEq, Eq)]
pub struct Published {
    /// The formal ticket.
    pub ticket: PublishTicket,
    /// The new store file.
    pub store: PathBuf,
}

/// Judges `M` on a baseline at `B`, or after a cold replay to `B`.
#[must_use]
pub fn check(req: &CheckRequest<'_>) -> CheckOutcome {
    let (mut git, tree) = match check_git(req) {
        Ok(pair) => pair,
        Err(cause) => return bare(req.now_ms, cause),
    };
    #[cfg(test)]
    let io_start = std::time::Instant::now();
    let stored = match req.store.map(read_store) {
        None => None,
        Some(Ok(bytes)) => Some(bytes.map(Arc::new)),
        Some(Err(_)) => return bare(req.now_ms, Cause::Fault),
    };
    #[cfg(test)]
    check_file_time(io_start);
    let mut out = None;
    if let Some(Some(bytes)) = &stored {
        match overlay(&mut git, bytes, req, &tree) {
            Ok(o) => out = o,
            Err(_) => return bare(req.now_ms, Cause::Fault),
        }
    }
    let discarded = req.store.is_some() && out.is_none();
    let mut out = match out {
        Some(o) => o,
        None => match cold(&mut git, req, &tree) {
            Ok(o) => o,
            Err(_) => return bare(req.now_ms, Cause::Fault),
        },
    };
    if discarded {
        out.causes.insert(Cause::StoreDiscarded);
    }
    #[cfg(test)]
    let io_start = std::time::Instant::now();
    if let (Some(p), Some(before)) = (req.store, &stored)
        && read_store(p).ok().as_ref().map(|bytes| bytes.as_deref()) != Some(before.as_ref().map(|bytes| bytes.as_slice()))
    {
        out.causes.insert(Cause::Fault);
        out.compared = false;
        out.report = None;
        out.delivery = None;
    }
    #[cfg(test)]
    check_file_time(io_start);
    out.git_reads = git.reads();
    out
}

#[cfg(test)]
thread_local! {
    static CHECK_FILE_TIME: std::cell::Cell<std::time::Duration> = const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

#[cfg(test)]
fn check_file_time(start: std::time::Instant) {
    CHECK_FILE_TIME.set(CHECK_FILE_TIME.get() + start.elapsed());
}

/// Replays `oid` from the Git root into a new store and renames it to
/// `out` once every check passed (module docs). Not in an `agent` build.
///
/// # Errors
///
/// [`RefreshError`]; `out` is then left absent. Off Unix
/// ([`WRITES_STORES`]) always [`RefreshError::Publish`], before anything is
/// read or written.
#[cfg(feature = "admin")]
pub fn refresh(repo: &Path, oid: &Oid, out: &Path, now_ms: i64, genesis: Hash) -> std::result::Result<RefreshOutcome, RefreshError> {
    let (tmp, judgment) = build_store(repo, oid, out, now_ms, genesis)?;
    place(&tmp, out)?;
    Ok(RefreshOutcome {
        cursor: judgment.cursor,
        replay_id: judgment.replay_id,
        compared: false,
    })
}

admin_raw_pub! {
/// The formal publish replay (module docs): a new physical store at
/// `req.out` and the [`PublishTicket`] of its head. Public with `admin` and
/// `raw` only (fixtures): the previous
/// position and the record here are the caller's, and the last release's
/// pack is not looked at. The formal entry is
/// [`build_from_git`](crate::build::build_from_git), which takes all three
/// from one [`PublishedRecord`](crate::frozen::source::PublishedRecord).
///
/// # Errors
///
/// [`RefreshError`]; `req.out` is then left absent, except after
/// [`RefreshError::Undetermined`].
#[cfg(feature = "admin")]
pub fn publish(req: &PublishRequest<'_>) -> std::result::Result<Published, RefreshError> {
    let (staged, ticket) = publish_staged(req)?;
    place(&staged.0, req.out)?;
    Ok(Published {
        ticket,
        store: req.out.to_path_buf(),
    })
}
}

/// Whether this platform writes stores and publishes (stores are written
/// on a trusted build machine or CI; other machines make no nonce). Off
/// Unix, [`refresh`], the publish replay, and
/// [`build_from_git`](crate::build::build_from_git) refuse before they touch
/// anything; `check` and `compare_root` only read and are available
/// everywhere.
pub const WRITES_STORES: bool = cfg!(unix);

/// Name of the formal body inside a formal output directory
/// ([`build_from_git`](crate::build::build_from_git)); the store beside it
/// is `STORE_NAME.vlog`, so the directory opens as a store directory.
pub const BODY_FILE: &str = "formal.body";

/// Test-only faults of the landing of a formal output (feature
/// `fault-injection`). Armed per thread; the next landing on this thread
/// takes it.
#[cfg(feature = "fault-injection")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandFault {
    /// The body file does not read back.
    ReadBackFails,
    /// The body file reads back as other bytes.
    ReadBackDiffers,
    /// The process stops after both files are complete in the staging
    /// directory and before the commit point (the directory stays).
    StopBeforeCommit,
    /// The output's parent does not sync after the commit point (also the
    /// link of [`refresh`] and [`publish`]).
    ParentSyncFails,
    /// Taking a linked output back after its parent did not sync fails
    /// ([`refresh`] and [`publish`]).
    TakeBackFails,
    /// The staging directory of a landing that failed does not go.
    StageCleanupFails,
    /// The publish floor file does not write after the output is published
    /// ([`build_from_git`](crate::build::build_from_git)).
    FloorWriteFails,
    /// The temporary floor file was written but does not rename into place.
    FloorRenameFails,
    /// A temporary floor file that did not rename does not go either.
    FloorTmpCleanupFails,
    /// The floor's lock file does not go after the build.
    FloorUnlockFails,
}

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static LAND_FAULTS: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

#[cfg(feature = "fault-injection")]
fn fault_bit(fault: LandFault) -> u16 {
    match fault {
        LandFault::ReadBackFails => 1,
        LandFault::ReadBackDiffers => 2,
        LandFault::StopBeforeCommit => 4,
        LandFault::ParentSyncFails => 8,
        LandFault::TakeBackFails => 16,
        LandFault::StageCleanupFails => 32,
        LandFault::FloorWriteFails => 64,
        LandFault::FloorRenameFails => 128,
        LandFault::FloorTmpCleanupFails => 256,
        LandFault::FloorUnlockFails => 512,
    }
}

/// Arms `fault` for the next landing on this thread; each armed fault fires
/// once.
#[cfg(feature = "fault-injection")]
pub fn arm_land_fault(fault: LandFault) {
    LAND_FAULTS.with(|cell| cell.set(cell.get() | fault_bit(fault)));
}

/// Whether `fault` was armed on this thread; it fires once.
#[cfg(feature = "fault-injection")]
pub(crate) fn injected(fault: LandFault) -> bool {
    LAND_FAULTS.with(|cell| {
        let bit = fault_bit(fault);
        let armed = cell.get() & bit != 0;
        cell.set(cell.get() & !bit);
        armed
    })
}

#[cfg(feature = "fault-injection")]
fn land_fault(fault: LandFault) -> bool {
    injected(fault)
}

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static BEFORE_FLOOR: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

/// Test-only (feature `fault-injection`): `step` runs once on this thread,
/// with the floor path, after the next formal output is published and
/// before the floor file is read again: another writer of the floor.
#[cfg(feature = "fault-injection")]
pub fn arm_before_floor_advance(step: fn(&Path)) {
    BEFORE_FLOOR.with(|cell| cell.set(Some(step)));
}

#[cfg(feature = "fault-injection")]
std::thread_local! {
    static BEFORE_LOCK: std::cell::Cell<Option<fn(&Path)>> = const { std::cell::Cell::new(None) };
}

/// Test-only (feature `fault-injection`): `step` runs once on this thread,
/// with the floor path, after the next formal build is ready to publish and
/// before it takes the floor's lock: another build that publishes first.
#[cfg(feature = "fault-injection")]
pub fn arm_before_floor_lock(step: fn(&Path)) {
    BEFORE_LOCK.with(|cell| cell.set(Some(step)));
}

#[cfg(feature = "fault-injection")]
pub(crate) fn before_floor_lock(path: &Path) {
    if let Some(step) = BEFORE_LOCK.with(std::cell::Cell::take) {
        step(path);
    }
}

#[cfg(feature = "fault-injection")]
pub(crate) fn before_floor_advance(path: &Path) {
    if let Some(step) = BEFORE_FLOOR.with(std::cell::Cell::take) {
        step(path);
    }
}

/// A publish store built and checked in its temporary directory, not yet
/// placed ([`publish_staged`]); the directory goes when this drops.
#[cfg(feature = "admin")]
pub(crate) struct StagedStore(Rm);

#[cfg(feature = "admin")]
impl StagedStore {
    /// Directory holding the store file `STORE_NAME.vlog`.
    pub(crate) fn dir(&self) -> &Path {
        &self.0.0
    }

    /// Lands the store and `body` together as the directory `out` and
    /// returns the body as read back from the disk. Both files are
    /// completed in one staging directory beside
    /// `out`: the store linked in, the body written, each synced, the
    /// staging directory synced, and the body read back and compared with
    /// `body`. Only then is the staging directory renamed to `out`, the one
    /// commit point: `out` holds both files or does not exist. A process
    /// that stops before the rename leaves a `.ddpub-*` staging directory
    /// and no `out`, and a retry builds and lands again; nothing ever takes
    /// one file without the other. When a step before the rename fails, the
    /// staging directory is removed, and a removal that fails is part of the
    /// error; it never becomes an output. On Unix `out` and the body are the
    /// owner's alone (0700 and 0600), as the store file already is.
    ///
    /// Platform promise: on Unix the parent of `out` is synced after the
    /// rename. The standard library cannot flush a directory on Windows:
    /// there the rename is still the one atomic commit point, and its
    /// survival of a power loss rests on the file system's metadata journal;
    /// a lost rename is a missing `out`, which a retry builds again. The
    /// directory that holds `out` must be one the publish workflow controls:
    /// with another writer in it, an empty directory created at `out` after
    /// the check could be replaced by the rename (nothing in it is lost).
    /// The publish floor file ([`build_from_git`](crate::build::build_from_git))
    /// is written after this commit point with the same platform promise.
    /// It is not signed on this machine: someone who can write the signing
    /// machine's disk can put older floor bytes with a valid checksum in its
    /// place. That is accepted here as defence in depth only; a device still
    /// refuses a release that is not past the one it holds
    /// (`release-behind`).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] (`AlreadyExists` when `out` exists) and nothing is
    /// left at `out`; [`Error::Tampered`] when the body reads back as other
    /// bytes; [`Error::Invalid`] naming the staging directory when it did not
    /// go after an earlier failure; [`Error::Invalid`] with `undetermined`
    /// when `out` was renamed into place but its parent did not sync: `out`
    /// is left as it is (both files, complete), and whether the name
    /// survives a crash is unknown.
    pub(crate) fn land_pair(&self, out: &Path, body: &[u8]) -> Result<Vec<u8>> {
        if fs::symlink_metadata(out).is_ok() {
            return Err(Error::Io(io::Error::from(io::ErrorKind::AlreadyExists)));
        }
        let parent = parent_of(out).ok_or_else(|| Error::invalid("the output has no parent directory"))?;
        let stage = parent.join(format!(".ddpub-{}", scratch_tag()?));
        self.land_pair_staged(out, &stage, body)
    }

    /// [`land_pair`](Self::land_pair) through the new directory `stage`:
    /// anything already at that path (a directory, a file, a symbolic link)
    /// is `AlreadyExists`, and nothing is written anywhere else.
    fn land_pair_staged(&self, out: &Path, stage: &Path, body: &[u8]) -> Result<Vec<u8>> {
        crate::fsperm::create_private_dir(stage)?;
        let read = match self.fill_stage(stage, body) {
            Ok(read) => read,
            Err(e) => return Err(discard_stage(stage, e)),
        };
        #[cfg(feature = "fault-injection")]
        if land_fault(LandFault::StopBeforeCommit) {
            return Err(Error::invalid("injected stop before the commit point"));
        }
        if fs::symlink_metadata(out).is_ok() {
            return Err(discard_stage(stage, Error::Io(io::Error::from(io::ErrorKind::AlreadyExists))));
        }
        if let Err(e) = fs::rename(stage, out) {
            return Err(discard_stage(stage, Error::Io(e)));
        }
        #[cfg(feature = "fault-injection")]
        let synced = if land_fault(LandFault::ParentSyncFails) { Err(io::Error::other("injected")) } else { sync_parent(out) };
        #[cfg(not(feature = "fault-injection"))]
        let synced = sync_parent(out);
        if synced.is_err() {
            return Err(Error::invalid("undetermined: the output is in place but its directory did not sync"));
        }
        Ok(read)
    }

    /// Both files into `stage`, synced, and the body read back and compared.
    fn fill_stage(&self, stage: &Path, body: &[u8]) -> Result<Vec<u8>> {
        use std::io::Write as _;
        fs::hard_link(self.0.0.join(format!("{STORE_NAME}.vlog")), stage.join(format!("{STORE_NAME}.vlog")))?;
        let at = stage.join(BODY_FILE);
        let mut file = crate::fsperm::create_private_file(&at)?;
        file.write_all(body)?;
        file.sync_all()?;
        drop(file);
        sync_dir(stage)?;
        let read = read_back(&at)?;
        if read != body {
            return Err(Error::Tampered { what: "the body read back is not the body built" });
        }
        Ok(read)
    }
}

/// Removes the staging directory of a landing that failed with `failed`.
/// The failure is returned as it was when the directory went; otherwise the
/// error says that the directory is still there.
fn discard_stage(stage: &Path, failed: Error) -> Error {
    #[cfg(feature = "fault-injection")]
    let removed = if land_fault(LandFault::StageCleanupFails) { Err(io::Error::other("injected")) } else { fs::remove_dir_all(stage) };
    #[cfg(not(feature = "fault-injection"))]
    let removed = fs::remove_dir_all(stage);
    match removed {
        Ok(()) => failed,
        Err(gone) => Error::invalid(&format!("{failed}; and the staging directory {} did not go: {gone}", stage.display())),
    }
}

/// The bytes of the store file at `path`, read again from the disk as a
/// store opens its files (only a regular file, no symbolic link followed,
/// no wait on a named pipe).
fn read_back(path: &Path) -> io::Result<Vec<u8>> {
    #[cfg(feature = "fault-injection")]
    if land_fault(LandFault::ReadBackFails) {
        return Err(io::Error::other("injected read-back failure"));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut crate::storage::vfs::open_store_file(path)?, &mut bytes)?;
    #[cfg(feature = "fault-injection")]
    if land_fault(LandFault::ReadBackDiffers)
        && let Some(last) = bytes.last_mut()
    {
        *last ^= 1;
    }
    Ok(bytes)
}

fn parent_of(path: &Path) -> Option<&Path> {
    match path.parent() {
        Some(p) if p.as_os_str().is_empty() => Some(Path::new(".")),
        other => other,
    }
}

/// [`publish`] up to the ticket: the store is built and checked beside
/// `req.out` but not placed, so a caller can tie another output to the
/// same success (`build_from_git`).
#[cfg(feature = "admin")]
pub(crate) fn publish_staged(req: &PublishRequest<'_>) -> std::result::Result<(StagedStore, PublishTicket), RefreshError> {
    // Off Unix nothing is read or written, Git included.
    if !WRITES_STORES {
        return Err(RefreshError::Publish);
    }
    let width = req.oid.as_bytes().len();
    if req.previous.is_some_and(|p| p.as_bytes().len() != width) || req.main.as_bytes().len() != width {
        return Err(RefreshError::Ticket);
    }
    // The previous position comes from the trusted record: its genesis is
    // the trusted one, and a release in it requires the previous position,
    // none forbids one.
    let record_genesis = req.trust.chain().statements().first().and_then(|s| s.id().ok());
    if record_genesis != Some(req.genesis) || req.trust.release_head().is_some() != req.previous.is_some() {
        return Err(RefreshError::Ticket);
    }
    // The target is on the trusted main's first-parent chain (it need not
    // be its newest commit).
    match on_main_first_parent(req.repo, req.main, req.oid) {
        Ok(true) => {}
        Ok(false) => return Err(RefreshError::Ticket),
        Err(_) => return Err(RefreshError::Replay),
    }
    let (tmp, _) = build_store(req.repo, req.oid, req.out, req.now_ms, req.genesis)?;
    let ticket = {
        let snap = open_snapshot(OsVfs, &tmp.0, STORE_NAME, backend_config(req.genesis)).map_err(|_| RefreshError::Verify)?;
        if let Some(prev) = req.previous {
            let steps = rebuild::chain_steps(&snap).map_err(|_| RefreshError::Verify)?;
            if !steps.iter().any(|s| s.git.as_slice() == prev.as_bytes()) {
                return Err(RefreshError::Ticket);
            }
        }
        // The original tree of the same id, read strictly, against the
        // replayed store, table by table: no ticket when they differ.
        let mut git = Git::open(req.repo).map_err(|_| RefreshError::Replay)?;
        replay::formal_ticket(&snap, &mut git, req.oid, &req.genesis, req.previous.map(Oid::as_bytes), req.trust.release_head()).map_err(|_| RefreshError::Ticket)?
    };
    Ok((StagedStore(tmp), ticket))
}

/// Whether `oid` is on the first-parent chain of the trusted `main` (`main`
/// itself included): the walk follows first parents from `main` down to
/// `oid`, or to the root. The frozen side asks it of the Git id of the
/// last release (`SRCS`): `false` means that history was rewritten, and
/// the owner has to name the new point. `main` comes from the caller's
/// trusted source, never
/// from a candidate's work tree.
///
/// # Errors
///
/// Git faults (a missing object on the walk included), and ids of another
/// width than the repository's.
pub fn on_main_first_parent(repo: &Path, main: &Oid, oid: &Oid) -> Result<bool> {
    let mut git = Git::open(repo)?;
    let width = git.format().id_len();
    if main.as_bytes().len() != width || oid.as_bytes().len() != width {
        return Err(Error::invalid("an id is not as wide as the repository's object format"));
    }
    Ok(git.first_parent_chain(main, Some(oid))?.is_some())
}

/// Compares the store file with an independent root replay of `oid`.
#[must_use]
pub fn compare_root(req: &CompareRequest<'_>) -> CompareOutcome {
    let opts = replay::formal_options(req.now_ms);
    let mut git = match Git::open(req.repo) {
        Ok(g) => g,
        Err(_) => return compare_done(CompareStatus::Fault, None, None, None, None),
    };
    let bytes = match read_store(req.store) {
        Ok(Some(b)) => b,
        Ok(None) => return compare_done(CompareStatus::MissingStore, None, None, None, None),
        Err(_) => return compare_done(CompareStatus::Fault, None, None, None, None),
    };
    let Ok(copy) = scratch_vlog(req.store, &bytes) else {
        return compare_done(CompareStatus::Fault, None, None, None, None);
    };
    let Ok(snap) = open_snapshot(OsVfs, &copy.0, STORE_NAME, backend_config(req.genesis)) else {
        return compare_done(CompareStatus::BadStructure, None, None, None, None);
    };
    if let Ok(Some(st)) = replay::state(&snap)
        && st.cursor.as_slice() == req.oid.as_bytes()
    {
        let id = st.id().ok();
        match files_equivalent(&snap, &mut git, req.oid.as_bytes()) {
            Ok(true) => {}
            Ok(false) => return compare_done(CompareStatus::BadStructure, Some(st.cursor.clone()), id, None, None),
            Err(_) => return compare_done(CompareStatus::Fault, Some(st.cursor.clone()), id, None, None),
        }
    }
    compare_snapshot(&snap, &mut git, req.oid.as_bytes(), &opts, req.genesis)
}

raw_pub! {
/// [`compare_root`] of an opened store against a caller-supplied Git
/// source (no `files` check: the source may not be a repository). Public
/// with `raw` only: the caller picks the source and the options.
#[must_use]
pub fn compare_root_source(src: &mut dyn Source, oid: &[u8], store: &Path, opts: &Options<'_>, genesis: Hash) -> CompareOutcome {
    let bytes = match read_store(store) {
        Ok(Some(b)) => b,
        Ok(None) => return compare_done(CompareStatus::MissingStore, None, None, None, None),
        Err(_) => return compare_done(CompareStatus::Fault, None, None, None, None),
    };
    let Ok(copy) = scratch_vlog(store, &bytes) else {
        return compare_done(CompareStatus::Fault, None, None, None, None);
    };
    let Ok(snap) = open_snapshot(OsVfs, &copy.0, STORE_NAME, backend_config(genesis)) else {
        return compare_done(CompareStatus::BadStructure, None, None, None, None);
    };
    compare_snapshot(&snap, src, oid, opts, genesis)
}
}

fn compare_snapshot(snap: &dyn BackendRead, src: &mut dyn Source, oid: &[u8], opts: &Options<'_>, genesis: Hash) -> CompareOutcome {
    let Some(st) = replay::state(snap).ok().flatten() else {
        return compare_done(CompareStatus::BadStructure, None, None, None, None);
    };
    let store_cursor = st.cursor.clone();
    let Ok(store_id) = st.id() else {
        return compare_done(CompareStatus::BadStructure, None, None, None, None);
    };
    let found = |status| compare_done(status, Some(store_cursor.clone()), Some(store_id), None, None);
    if st.cursor.as_slice() != oid {
        return found(CompareStatus::WrongCursor);
    }
    if snap.local().replay_cursor.as_deref() != Some(oid) || usize::from(st.id_len) != oid.len() {
        return found(CompareStatus::BadStructure);
    }
    if st.rule_version != replay::RULE_VERSION || st.config != opts.config_digest() {
        return found(CompareStatus::WrongPolicy);
    }
    if !admitted_view(snap, oid) {
        return found(CompareStatus::BadStructure);
    }
    let (fresh_be, fresh) = match replay_held(src, &hex(oid), opts, genesis) {
        Ok(pair) => pair,
        Err(_) => return found(CompareStatus::Fault),
    };
    let with_root = |status, fields: Vec<String>, step| compare_done(status, Some(store_cursor.clone()), Some(store_id), Some(fresh.replay_id), None).with_diff(fields, step);
    let Ok(fresh_steps) = fresh_be.snapshot().and_then(|view| rebuild::chain_steps(&*view)) else {
        return with_root(CompareStatus::Structure, Vec::new(), None);
    };
    let Ok(left) = rebuild::chain_steps(snap) else {
        return with_root(CompareStatus::Structure, Vec::new(), None);
    };
    let (diff_fields, diff_step, chain_status) = match rebuild::first_difference(&left, &fresh_steps) {
        None => (Vec::new(), None, CompareStatus::Match),
        Some(diff) => (diff.fields.iter().map(|name| (*name).to_owned()).collect(), Some(diff.step), difference_status(&diff)),
    };
    let db_matches = matches!(st_db(snap), Ok(root) if root == fresh.db_root);
    let status = if store_id != fresh.replay_id {
        CompareStatus::ReplayId
    } else if !db_matches {
        CompareStatus::Root
    } else {
        chain_status
    };
    with_root(status, diff_fields, diff_step)
}

impl CompareOutcome {
    fn with_diff(mut self, fields: Vec<String>, step: Option<usize>) -> Self {
        self.diff_fields = fields;
        self.diff_step = step;
        self
    }
}

/// Whether an overlay is the single candidate step `target`.
///
/// Zero steps and any longer first-parent chain are not a comparison.
#[must_use]
pub fn admits_overlay(step_gits: &[&[u8]], target: &[u8]) -> bool {
    match step_gits {
        [only] => *only == target,
        _ => false,
    }
}

/// Status of one [`crate::rebuild::first_difference`] result.
#[must_use]
pub fn difference_status(diff: &StepDiff) -> CompareStatus {
    let stats = |name: &str| matches!(name, "pending" | "opened" | "closed");
    if !diff.hard && !diff.fields.is_empty() && diff.fields.iter().all(|name| stats(name)) {
        CompareStatus::Stats
    } else if diff.fields.contains(&"db_root") {
        CompareStatus::Root
    } else {
        CompareStatus::Structure
    }
}

/// The candidate step: the formal options as a CI run at `now_ms`
/// ([`replay::CiRun`], which only this module starts).
fn load_candidate(be: &mut dyn Backend, git: &mut Git, merge: &Oid, now_ms: i64) -> Result<replay::LoadReport> {
    replay::load_git_run(be, git, &merge.to_hex(), &replay::formal_options(now_ms), Some(replay::CiRun { now_ms }))
}

/// The causes of a candidate step (module docs): `before` and `after` are
/// the open entries at `B` and after `M`.
#[must_use]
pub fn causes_of(before: &[(Hash, u8)], after: &[(Hash, u8)], e8: Option<&E8Summary>) -> (BTreeSet<Cause>, Vec<(Hash, u8)>) {
    let had: BTreeSet<Hash> = before.iter().map(|(id, _)| *id).collect();
    let role = e8.map_or(Role::Unknown, role_of);
    let mut causes = BTreeSet::new();
    let mut new_blocking = Vec::new();
    for (id, code) in after.iter().filter(|(id, _)| !had.contains(id)) {
        let kind = replay::PendingKind::from_code(*code);
        if kind == Some(replay::PendingKind::TimeClamped) {
            causes.insert(Cause::TimeClamped);
            continue;
        }
        new_blocking.push((*id, *code));
        causes.insert(match kind {
            Some(replay::PendingKind::GuardUnconfirmed) => Cause::Unconfirmed(role),
            _ => Cause::NewPending(*code),
        });
    }
    if let Some(e) = e8 {
        if e.confirmations.iter().any(|(_, s)| matches!(*s, "confirmation-expired" | "confirmation-expiring")) {
            causes.insert(Cause::ConfirmLapsed(role));
        }
        if e.reasons.iter().any(|(code, _, _)| code == crate::guard::grant::GRANT_EXPIRING) {
            causes.insert(Cause::GrantExpiring);
        }
    }
    new_blocking.sort_unstable();
    (causes, new_blocking)
}

fn role_of(e: &E8Summary) -> Role {
    match e.verdict {
        crate::guard::Verdict::Confirm(crate::guard::Severity::Low) => Role::Maintainer,
        crate::guard::Verdict::Confirm(crate::guard::Severity::High) => Role::Owner,
        crate::guard::Verdict::Confirm(crate::guard::Severity::Critical) => Role::OwnerAndMaintainer,
        _ => Role::Unknown,
    }
}

fn blocking_of(pending: &[(Hash, u8)]) -> Vec<(Hash, u8)> {
    pending
        .iter()
        .filter(|(_, c)| replay::PendingKind::from_code(*c).is_none_or(replay::PendingKind::blocks))
        .copied()
        .collect()
}

fn outcome(
    before: &[(Hash, u8)],
    j: Judgment,
    compared: bool,
    cold: bool,
    report: &replay::LoadReport,
    req: &CheckRequest<'_>,
    tree: &Oid,
) -> CheckOutcome {
    let (mut causes, new_blocking) = causes_of(before, &j.pending, j.e8.as_ref());
    // A candidate that changes the anchor file
    // into one that is not a verified extension is refused even when `B`
    // already had a `TrustBroken` (the open entry continues, so it is no
    // new id).
    if report.steps.last().is_some_and(|s| s.anchor_broken) {
        causes.insert(Cause::NewPending(replay::PendingKind::TrustBroken.code()));
    }
    let delivery = seal_delivery(&j, report, req, tree);
    CheckOutcome {
        causes,
        compared,
        cold,
        overlay_steps: Some(1),
        base_blocking: blocking_of(before),
        new_blocking,
        report: delivery.as_ref().map(|d| crate::guard::report_hash(&d.report_ce)),
        delivery,
        event_ms: j.event_ms,
        judgment: Some(j),
        git_reads: 0,
    }
}

/// The signable report is the CE of the step that is `M`. A step that is
/// not `M`, or a hash that is not that CE, is not offered.
fn seal_delivery(j: &Judgment, report: &replay::LoadReport, req: &CheckRequest<'_>, tree: &Oid) -> Option<Delivery> {
    let step = report.steps.last()?;
    if step.git.as_slice() != req.merge.as_bytes() {
        return None;
    }
    let e8 = j.e8.as_ref()?;
    if e8.report_ce.is_empty() || crate::guard::report_hash(&e8.report_ce) != e8.report {
        return None;
    }
    crate::guard::decode_report(&e8.report_ce).ok()?;
    Some(Delivery {
        base: req.base.clone(),
        head: req.head.clone(),
        merge: req.merge.clone(),
        tree: tree.clone(),
        report_ce: e8.report_ce.clone(),
        event_ms: j.event_ms,
        config: replay::formal_config_digest(),
    })
}

fn bare(now_ms: i64, cause: Cause) -> CheckOutcome {
    CheckOutcome {
        causes: BTreeSet::from([cause]),
        compared: false,
        cold: false,
        overlay_steps: None,
        judgment: None,
        base_blocking: Vec::new(),
        new_blocking: Vec::new(),
        report: None,
        delivery: None,
        event_ms: now_ms,
        git_reads: 0,
    }
}

fn compare_done(
    status: CompareStatus,
    store_cursor: Option<Vec<u8>>,
    store_replay_id: Option<Hash>,
    root_replay_id: Option<Hash>,
    diff_step: Option<usize>,
) -> CompareOutcome {
    CompareOutcome {
        compared: status == CompareStatus::Match,
        status,
        store_cursor,
        store_replay_id,
        root_replay_id,
        diff_fields: Vec::new(),
        diff_step,
    }
}

fn check_git(req: &CheckRequest<'_>) -> std::result::Result<(Git, Oid), Cause> {
    let width = req.base.as_bytes().len();
    if req.head.as_bytes().len() != width || req.merge.as_bytes().len() != width {
        return Err(Cause::BadOid);
    }
    let mut git = Git::open(req.repo).map_err(|_| Cause::Fault)?;
    let tree = candidate_parents(&mut git, req.base, req.head, req.merge)?;
    Ok((git, tree))
}

/// The store file's bytes; `None` when it does not exist. Read as a store
/// opens its files: only a regular file, no symbolic link followed, no
/// wait on a named pipe.
fn read_store(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut file = match crate::storage::vfs::open_store_file(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::Io(e)),
    };
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).map_err(Error::Io)?;
    Ok(Some(bytes))
}

fn candidate_parents(git: &mut Git, base: &Oid, head: &Oid, merge: &Oid) -> std::result::Result<Oid, Cause> {
    let commit = git.read_commit(merge).map_err(|_| Cause::Fault)?;
    if commit.parents.len() == 2 && commit.parents.first() == Some(base) && commit.parents.get(1) == Some(head) {
        Ok(commit.tree)
    } else {
        Err(Cause::ParentMismatch)
    }
}

/// `M` as one step on a copy of an exact baseline. `Ok(None)` only when the
/// store file does not pass admission (it does not open, it is not exact
/// at `B`, its `files` tree is not Git's): it is discarded and the cold
/// path judges. A Git failure, or any failure once the store was admitted
/// (the candidate step, its readout), is an error: the check faults, never
/// falls back to a cold success.
fn overlay(git: &mut Git, bytes: &Arc<Vec<u8>>, req: &CheckRequest<'_>, tree: &Oid) -> Result<Option<CheckOutcome>> {
    #[cfg(test)]
    let io_start = std::time::Instant::now();
    let prepared = PreparedCheckBase::prepare(bytes.clone(), STORE_NAME, backend_config(req.genesis));
    #[cfg(test)]
    check_file_time(io_start);
    let Ok(base) = prepared else { return Ok(None) };
    judge_candidate(git, &base, req, tree)
}

fn judge_candidate(git: &mut Git, base: &PreparedCheckBase, req: &CheckRequest<'_>, tree: &Oid) -> Result<Option<CheckOutcome>> {
    if base.genesis() != req.genesis {
        return Ok(None);
    }
    let mut be = base.fork()?;
    let before = {
        let Ok(snap) = be.snapshot() else { return Ok(None) };
        if !view_exact(&*snap, req.base.as_bytes()) {
            return Ok(None);
        }
        if !files_equivalent(&*snap, git, req.base.as_bytes())? {
            return Ok(None);
        }
        replay::inject::at(replay::inject::Phase::Overlay).and_then(|()| open_ids(&*snap))?
    };
    let report = load_candidate(&mut be, git, req.merge, req.now_ms)?;
    let gits: Vec<&[u8]> = report.steps.iter().map(|step| step.git.as_slice()).collect();
    if !admits_overlay(&gits, req.merge.as_bytes()) {
        return Err(Error::invalid("the candidate is not one step after B"));
    }
    let judgment = read_judgment(&*be.snapshot()?, report.steps.last().and_then(|s| s.e8.clone()))?;
    Ok(Some(outcome(&before, judgment, true, false, &report, req, tree)))
}

/// A cold replay from the Git root to `B` in memory, then `M` as one step.
fn cold(git: &mut Git, req: &CheckRequest<'_>, tree: &Oid) -> Result<CheckOutcome> {
    let mut be = MemBackend::new(backend_config(req.genesis))?;
    replay::load_git(&mut be, git, &req.base.to_hex(), &replay::formal_options(req.now_ms))?;
    let before = open_ids(&*be.snapshot()?)?;
    let report = load_candidate(&mut be, git, req.merge, req.now_ms)?;
    let gits: Vec<&[u8]> = report.steps.iter().map(|step| step.git.as_slice()).collect();
    if !admits_overlay(&gits, req.merge.as_bytes()) {
        return Err(Error::invalid("the candidate is not one step after B"));
    }
    let judgment = read_judgment(&*be.snapshot()?, report.steps.last().and_then(|s| s.e8.clone()))?;
    Ok(outcome(&before, judgment, false, true, &report, req, tree))
}

fn view_exact(r: &dyn BackendRead, base: &[u8]) -> bool {
    let Ok(Some(st)) = replay::state(r) else {
        return false;
    };
    if st.cursor.as_slice() != base || r.local().replay_cursor.as_deref() != Some(base) {
        return false;
    }
    if st.rule_version != replay::RULE_VERSION || st.config != replay::formal_config_digest() {
        return false;
    }
    usize::from(st.id_len) == base.len() && state_view(r, base)
}

/// [`admitted_view`] for the exact baseline of a check (a fixed window):
/// the state at the head and `main`, the head commit, and the root object
/// of each of the six state trees and of the database. No closure is
/// walked (every tree grows with the history):
/// an object the candidate step reads and the copy lacks is an error of the
/// step, and the check is a fault (exit 1), never a discarded store and a
/// cold success. The daily root comparison and the refresh that built the
/// file walk the whole closure.
fn state_view(r: &dyn BackendRead, oid: &[u8]) -> bool {
    let Ok(Some(st)) = replay::state(r) else {
        return false;
    };
    if st.cursor.as_slice() != oid || st.commit != r.head().commit || r.local().refs.get(commit::MAIN) != Some(&st.commit) {
        return false;
    }
    let Ok(c) = commit::read_commit(r, &st.commit) else {
        return false;
    };
    st.roots().iter().chain(std::iter::once(&c.db_root)).all(|h| matches!(r.object(h), Ok(Some(_))))
}

fn admitted_view(r: &dyn BackendRead, oid: &[u8]) -> bool {
    let Ok(Some(st)) = replay::state(r) else {
        return false;
    };
    if st.cursor.as_slice() != oid || st.commit != r.head().commit || r.local().refs.get(commit::MAIN) != Some(&st.commit) {
        return false;
    }
    let Ok(reach) = crate::storage::reachable(r, &replay::WALKER) else {
        return false;
    };
    reach.contains(&st.commit) && st.roots().iter().all(|h| reach.contains(h))
}

/// Whether the store's `files` tree is Git's `db/` tree at `cursor`; a
/// damaged or foreign store is `false`, a Git failure an error (Git I/O
/// is a fault, never a discarded store).
fn files_equivalent(r: &dyn BackendRead, git: &mut Git, cursor: &[u8]) -> Result<bool> {
    let Ok(Some(st)) = replay::state(r) else {
        return Ok(false);
    };
    let Some(oid) = Oid::from_bytes(cursor) else {
        return Ok(false);
    };
    let entries = git.list_db(&oid)?;
    let Ok(mut files) = file_leaves(r, &st.files) else {
        return Ok(false);
    };
    for entry in entries {
        let Some(leaf) = files.remove(&file_key(&entry.path)) else {
            return Ok(false);
        };
        if leaf.blob.as_slice() != entry.oid.as_bytes() {
            return Ok(false);
        }
        if leaf.usable && entry.mode != 0o100_644 && entry.mode != 0o100_755 {
            return Ok(false);
        }
    }
    Ok(files.is_empty())
}

struct FileLeaf {
    usable: bool,
    blob: Vec<u8>,
}

type FileMap = BTreeMap<Vec<u8>, FileLeaf>;

fn file_leaves(r: &dyn BackendRead, root: &Hash) -> Result<FileMap> {
    let mut hashes = Vec::new();
    if *root != crate::prolly::empty_root() {
        let nodes = crate::hashing::StoreNodes(r);
        crate::prolly::scan(&nodes, root, None, &mut |key, value| {
            hashes.push((key.to_vec(), *value));
            ControlFlow::Continue(())
        })?;
    }
    let mut out = FileMap::new();
    for (key, hash) in hashes {
        let obj = r.object(&hash)?.ok_or_else(|| Error::invalid("files leaf is missing"))?;
        out.insert(key, decode_file_leaf(&obj.bytes)?);
    }
    Ok(out)
}

/// The whole replay `files` entry (tag, status, blob, last-usable flag and
/// value, nothing after), with every length checked: a damaged base store
/// is an error, never a panic.
fn decode_file_leaf(bytes: &[u8]) -> Result<FileLeaf> {
    let invalid = || Error::invalid("files entry");
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8]> {
        let end = pos.checked_add(n).ok_or_else(invalid)?;
        let s = bytes.get(*pos..end).ok_or_else(invalid)?;
        *pos = end;
        Ok(s)
    };
    let field = |pos: &mut usize| -> Result<&[u8]> {
        let (len, used) = crate::varint::decode_u64(bytes.get(*pos..).unwrap_or(&[])).map_err(|_| invalid())?;
        *pos = pos.checked_add(used).ok_or_else(invalid)?;
        take(pos, usize::try_from(len).map_err(|_| invalid())?)
    };
    let tag = take(&mut pos, 1)?[0];
    let status = take(&mut pos, 1)?[0];
    if tag != 0x01 || status > 1 {
        return Err(invalid());
    }
    let blob = field(&mut pos)?.to_vec();
    match take(&mut pos, 1)?[0] {
        0 => {}
        1 => {
            field(&mut pos)?;
        }
        _ => return Err(invalid()),
    }
    if pos != bytes.len() {
        return Err(invalid());
    }
    Ok(FileLeaf {
        usable: status == 0,
        blob,
    })
}

fn file_key(path: &[u8]) -> Vec<u8> {
    if path.len() <= 1000 && !path.is_empty() {
        return path.to_vec();
    }
    let mut key = vec![0xff];
    key.extend_from_slice(&crate::hash::sha256::sha256(path));
    key
}

fn replay_held(src: &mut dyn Source, rev: &str, opts: &Options<'_>, genesis: Hash) -> Result<(MemBackend, Judgment)> {
    let mut be = MemBackend::new(backend_config(genesis))?;
    let report = replay::load_git(&mut be, src, rev, opts)?;
    let judgment = read_judgment(&*be.snapshot()?, report.steps.last().and_then(|s| s.e8.clone()))?;
    Ok((be, judgment))
}

fn open_ids(r: &dyn BackendRead) -> Result<Vec<(Hash, u8)>> {
    let mut out: Vec<(Hash, u8)> = replay::open_pending(r)?.iter().map(|p| (p.id(), p.kind.code())).collect();
    out.sort_unstable();
    Ok(out)
}

fn read_judgment(r: &dyn BackendRead, e8: Option<E8Summary>) -> Result<Judgment> {
    let st = replay::state(r)?.ok_or_else(|| Error::invalid("the store has no replay state"))?;
    let commit = commit::read_commit(r, &st.commit)?;
    let pending = open_ids(r)?;
    let blocking = blocking_of(&pending).len();
    Ok(Judgment {
        cursor: st.cursor.clone(),
        replay_id: st.id()?,
        db_root: commit.db_root,
        roots: st.roots(),
        open: pending.len(),
        blocking,
        pending,
        event_ms: commit.time_ms,
        e8,
    })
}

/// Replays `oid` from the root into a new store in a temporary directory
/// beside `out` and checks it (module docs). The directory goes when the
/// returned guard drops.
fn build_store(repo: &Path, oid: &Oid, out: &Path, now_ms: i64, genesis: Hash) -> std::result::Result<(Rm, Judgment), RefreshError> {
    // Stores are written on a trusted build machine or CI only: off
    // Unix nothing is replayed onto the disk, before anything is touched.
    if !WRITES_STORES {
        return Err(RefreshError::Publish);
    }
    let parent = match out.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => return Err(RefreshError::Publish),
    };
    if !parent.is_dir() || out.exists() {
        return Err(RefreshError::Publish);
    }
    let tmp = parent.join(format!(".j1ci-{}", scratch_tag().map_err(|_| RefreshError::Publish)?));
    build_store_in(repo, oid, tmp, now_ms, genesis)
}

/// [`build_store`] in the new directory `tmp`: anything already at that
/// path (a directory, a file, a symbolic link) is [`RefreshError::Publish`]
/// and nothing is written anywhere else.
fn build_store_in(repo: &Path, oid: &Oid, tmp: PathBuf, now_ms: i64, genesis: Hash) -> std::result::Result<(Rm, Judgment), RefreshError> {
    crate::fsperm::create_private_dir(&tmp).map_err(|_| RefreshError::Publish)?;
    let guard = Rm(tmp);
    let mut git = Git::open(repo).map_err(|_| RefreshError::Replay)?;
    {
        let mut be = LogBackend::create(OsVfs, &guard.0, STORE_NAME, backend_config(genesis)).map_err(|_| RefreshError::Replay)?;
        replay::load_git(&mut be, &mut git, &oid.to_hex(), &replay::formal_options(now_ms)).map_err(|_| RefreshError::Replay)?;
    }
    let judgment = verify_built(&guard.0, oid.as_bytes(), &mut git, genesis)?;
    Ok((guard, judgment))
}

fn verify_built(dir: &Path, oid: &[u8], git: &mut Git, genesis: Hash) -> std::result::Result<Judgment, RefreshError> {
    let cfg = backend_config(genesis);
    let judgment = {
        let snap = open_snapshot(OsVfs, dir, STORE_NAME, cfg.clone()).map_err(|_| RefreshError::Verify)?;
        let judgment = read_judgment(&snap, None).map_err(|_| RefreshError::Verify)?;
        let st = replay::state(&snap).ok().flatten().ok_or(RefreshError::Verify)?;
        if judgment.cursor.as_slice() != oid || st.config != replay::formal_config_digest() || !admitted_view(&snap, oid) || !files_equivalent(&snap, git, oid).unwrap_or(false) {
            return Err(RefreshError::Verify);
        }
        replay::closed_pending(&snap).map_err(|_| RefreshError::Verify)?;
        judgment
    };
    let be = LogBackend::open(OsVfs, dir, STORE_NAME, cfg).map_err(|_| RefreshError::Verify)?;
    be.verify(VerifyLevel::Merkle).map_err(|_| RefreshError::Verify)?;
    drop(be);
    // Opened for writing (nothing is written): Windows flushes a file only
    // through a handle with write access, and a read-only handle's flush is
    // refused there.
    crate::fsperm::private_options()
        .write(true)
        .open(dir.join(format!("{STORE_NAME}.vlog")))
        .and_then(|f| f.sync_all())
        .map_err(|_| RefreshError::Publish)?;
    Ok(judgment)
}

/// Renames the store file of `tmp` to `out` (which must still be absent)
/// and syncs its directory.
/// The link is the atomic no-overwrite step (it
/// fails when `out` exists, with no window between a check and a rename);
/// a directory that does not sync takes the new name back and is an error.
/// When taking it back (the removal, or the second sync) fails as well,
/// that is not ignored: the error is [`RefreshError::Undetermined`]. Off
/// Unix a directory cannot be synced (the standard library has no call for
/// it), and the link alone stands: it is atomic and never overwrites, and
/// its survival of a power loss rests on the file system's own journal.
fn place(tmp: &Rm, out: &Path) -> std::result::Result<(), RefreshError> {
    fs::hard_link(tmp.0.join(format!("{STORE_NAME}.vlog")), out).map_err(|_| RefreshError::Publish)?;
    #[cfg(feature = "fault-injection")]
    let synced = if land_fault(LandFault::ParentSyncFails) { Err(io::Error::other("injected")) } else { sync_parent(out) };
    #[cfg(not(feature = "fault-injection"))]
    let synced = sync_parent(out);
    if synced.is_err() {
        #[cfg(feature = "fault-injection")]
        let removed = if land_fault(LandFault::TakeBackFails) { Err(io::Error::other("injected")) } else { fs::remove_file(out) };
        #[cfg(not(feature = "fault-injection"))]
        let removed = fs::remove_file(out);
        let undone = removed.and_then(|()| sync_parent(out));
        return Err(if undone.is_ok() { RefreshError::Publish } else { RefreshError::Undetermined });
    }
    Ok(())
}

/// Syncs the directory holding `path` ([`sync_dir`]).
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    sync_dir(parent_of(path).unwrap_or_else(|| Path::new(".")))
}

/// Syncs the directory `dir` (Unix; elsewhere a directory cannot be synced
/// with the standard library and this does nothing).
fn sync_dir(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn st_db(r: &dyn BackendRead) -> Result<Hash> {
    let st = replay::state(r)?.ok_or_else(|| Error::invalid("the store has no replay state"))?;
    Ok(commit::read_commit(r, &st.commit)?.db_root)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// A directory removed on drop.
struct Rm(PathBuf);

impl Drop for Rm {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A name no other compare uses and no other account can guess: the
/// process, a counter (two threads of one process never share it), and on
/// Unix 16 bytes of the operating system's random source.
fn scratch_tag() -> io::Result<String> {
    let counter = format!("{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    Ok(format!("{counter}{}", random_suffix()?))
}

#[cfg(unix)]
fn random_suffix() -> io::Result<String> {
    let random = crate::record::os_nonce().map_err(|e| io::Error::other(e.to_string()))?;
    Ok(format!("-{}", hex(&random)))
}

/// Off Unix the engine reads no random source; the temporary directory
/// there is the user's own.
#[cfg(not(unix))]
fn random_suffix() -> io::Result<String> {
    Ok(String::new())
}

/// The scratch directory of a compare of the store file `store`: beside it,
/// in the store's own directory, `.<file name>.compare-<tag>`.
fn scratch_dir_of(store: &Path, tag: &str) -> Option<PathBuf> {
    let mut name = std::ffi::OsString::from(".");
    name.push(store.file_name()?);
    name.push(format!(".compare-{tag}"));
    Some(store.with_file_name(name))
}

/// A private copy of the store file `store` (its `bytes`) in a new scratch
/// directory beside it ([`scratch_dir_of`] of a fresh [`scratch_tag`]),
/// removed when the result drops.
fn scratch_vlog(store: &Path, bytes: &[u8]) -> io::Result<Rm> {
    let path = scratch_dir_of(store, &scratch_tag()?).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "the store path has no file name"))?;
    scratch_at(path, bytes)
}

/// The copy in the new directory `path`. Anything already at that path (a
/// directory, a file, a symbolic link) is `AlreadyExists`: nothing is
/// written anywhere else.
fn scratch_at(path: PathBuf, bytes: &[u8]) -> io::Result<Rm> {
    use std::io::Write as _;
    crate::fsperm::create_private_dir(&path)?;
    let dir = Rm(path);
    let mut file = crate::fsperm::create_private_file(&dir.0.join(format!("{STORE_NAME}.vlog")))?;
    file.write_all(bytes)?;
    Ok(dir)
}

#[cfg(test)]
mod file_leaf_tests {
    use super::decode_file_leaf;

    fn leaf(blob: &[u8], last: Option<&[u8]>) -> Vec<u8> {
        let mut out = vec![0x01, 0];
        crate::varint::encode_u64(blob.len() as u64, &mut out);
        out.extend_from_slice(blob);
        match last {
            None => out.push(0),
            Some(l) => {
                out.push(1);
                crate::varint::encode_u64(l.len() as u64, &mut out);
                out.extend_from_slice(l);
            }
        }
        out
    }

    #[test]
    fn whole_entries_decode() {
        let a = decode_file_leaf(&leaf(b"abc", None)).expect("plain");
        assert!(a.usable);
        assert_eq!(a.blob, b"abc");
        assert_eq!(decode_file_leaf(&leaf(b"x", Some(b"yz"))).expect("with last").blob, b"x");
    }

    /// A damaged base store is an error, not an overflow panic.
    #[test]
    fn damaged_entries_are_errors() {
        let mut huge = vec![0x01, 0];
        crate::varint::encode_u64(u64::MAX, &mut huge);
        assert!(decode_file_leaf(&huge).is_err());
        let mut trailing = leaf(b"abc", None);
        trailing.push(0);
        assert!(decode_file_leaf(&trailing).is_err());
        let full = leaf(b"abc", Some(b"d"));
        for cut in 0..full.len() {
            assert!(decode_file_leaf(&full[..cut]).is_err(), "cut at {cut}");
        }
        let mut flag = leaf(b"abc", None);
        *flag.last_mut().expect("flag") = 2;
        assert!(decode_file_leaf(&flag).is_err());
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used)]
mod scratch_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    /// While a compare runs, its copy of the store sits beside the store,
    /// the owner's alone, under a name no other compare uses, and goes when
    /// dropped; a directory or a symbolic link already at a path is refused
    /// and left as it was.
    #[test]
    fn a_scratch_copy_is_private_beside_the_store_and_removed() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("cretula-scratch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let store = dir.join("s.vlog");
        let a = scratch_vlog(&store, b"store bytes").expect("scratch");
        let b = scratch_vlog(&store, b"another compare").expect("a second compare at once");
        assert_ne!(a.0, b.0);
        assert_eq!(a.0.parent(), Some(dir.as_path()));
        let file = a.0.join(format!("{STORE_NAME}.vlog"));
        assert_eq!(fs::read(&file).expect("copy"), b"store bytes");
        assert_eq!(mode(&a.0), 0o700);
        assert_eq!(mode(&file), 0o600);
        let name = a.0.file_name().expect("name").to_string_lossy().into_owned();
        let random = name.rsplit('-').next().expect("random part");
        assert!(random.len() == 32 && random.bytes().all(|c| c.is_ascii_hexdigit()), "{name}");
        assert_eq!(scratch_at(a.0.clone(), b"again").err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
        let gone = a.0.clone();
        drop((a, b));
        assert!(!gone.exists());
        let elsewhere = dir.join("elsewhere");
        fs::create_dir(&elsewhere).expect("elsewhere");
        symlink(&elsewhere, &gone).expect("link");
        assert_eq!(scratch_at(gone.clone(), b"x").err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
        assert_eq!(fs::read_dir(&elsewhere).expect("elsewhere").count(), 0, "nothing written through the link");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, unix, feature = "admin"))]
#[allow(clippy::expect_used)]
mod land_tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut out: Vec<String> = fs::read_dir(dir).expect("dir").map(|e| e.expect("entry").file_name().to_string_lossy().into_owned()).collect();
        out.sort();
        out
    }

    /// The publish output lands private (directory 0700, body and store
    /// 0600) through a staging directory that does not stay; an output path
    /// already taken (a directory, a symbolic link) is refused and left as
    /// it was.
    #[test]
    fn a_landed_pair_is_private_and_never_takes_a_path() {
        let dir = std::env::temp_dir().join(format!("cretula-land-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::fsperm::create_private_dir(&dir).expect("dir");
        let staged = dir.join("staged");
        crate::fsperm::create_private_dir(&staged).expect("staged");
        crate::fsperm::create_private_file(&staged.join(format!("{STORE_NAME}.vlog"))).expect("store").write_all(b"store").expect("write");
        let s = StagedStore(Rm(staged));
        let out = dir.join("out");
        assert_eq!(s.land_pair(&out, b"body").expect("land"), b"body");
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join(BODY_FILE)), 0o600);
        assert_eq!(mode(&out.join(format!("{STORE_NAME}.vlog"))), 0o600);
        let taken = dir.join("taken");
        crate::fsperm::create_private_dir(&taken).expect("taken");
        assert!(s.land_pair(&taken, b"body").is_err(), "a directory already there");
        assert!(names(&taken).is_empty());
        let elsewhere = dir.join("elsewhere");
        crate::fsperm::create_private_dir(&elsewhere).expect("elsewhere");
        let link = dir.join("link");
        symlink(&elsewhere, &link).expect("link");
        assert!(s.land_pair(&link, b"body").is_err(), "a symbolic link already there");
        assert!(names(&elsewhere).is_empty(), "nothing written through the link");
        assert!(names(&dir).iter().all(|n| !n.starts_with(".ddpub-")), "no staging left: {:?}", names(&dir));
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A path someone put at the staging name before the landing (a
    /// directory, a file, a symbolic link to a directory or a file) is never
    /// written into or followed: the landing fails and leaves it as it was.
    /// While the staging directory exists it is 0700 and what is written in
    /// it 0600.
    #[test]
    fn a_staging_path_taken_beforehand_is_never_used() {
        let dir = std::env::temp_dir().join(format!("cretula-stage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        crate::fsperm::create_private_dir(&dir).expect("dir");
        let staged = dir.join("staged");
        crate::fsperm::create_private_dir(&staged).expect("staged");
        crate::fsperm::create_private_file(&staged.join(format!("{STORE_NAME}.vlog"))).expect("store").write_all(b"store").expect("write");
        let s = StagedStore(Rm(staged));
        let elsewhere = dir.join("elsewhere");
        crate::fsperm::create_private_dir(&elsewhere).expect("elsewhere");
        let file = dir.join("file");
        fs::write(&file, b"someone's file").expect("file");
        let a_dir = dir.join("a-dir");
        fs::create_dir(&a_dir).expect("a dir");
        let to_dir = dir.join("to-dir");
        symlink(&elsewhere, &to_dir).expect("link");
        let to_file = dir.join("to-file");
        symlink(&file, &to_file).expect("link");
        for (n, taken) in [&file, &a_dir, &to_dir, &to_file].into_iter().enumerate() {
            let out = dir.join(format!("out-{n}"));
            assert!(s.land_pair_staged(&out, taken, b"body").is_err(), "{}", taken.display());
            assert!(!out.exists(), "nothing landed");
        }
        assert_eq!(fs::read(&file).expect("file"), b"someone's file");
        assert!(names(&a_dir).is_empty() && names(&elsewhere).is_empty(), "nothing written into them");
        assert!(fs::symlink_metadata(&to_dir).expect("link").file_type().is_symlink());
        assert!(fs::symlink_metadata(&to_file).expect("link").file_type().is_symlink());
        // The staging directory and its files, as they stand before the rename.
        let stage = dir.join(format!(".ddpub-{}", scratch_tag().expect("tag")));
        crate::fsperm::create_private_dir(&stage).expect("stage");
        assert_eq!(mode(&stage), 0o700);
        s.fill_stage(&stage, b"body").expect("fill");
        assert_eq!(mode(&stage.join(BODY_FILE)), 0o600);
        assert_eq!(mode(&stage.join(format!("{STORE_NAME}.vlog"))), 0o600);
        drop(s);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, feature = "admin", feature = "raw"))]
mod prepared_tests {
    use super::*;
    use crate::ce::Value;
    use crate::dump::{self, DumpOptions, Item, Layout, Partition};
    use crate::record::{Field, Record};
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    const T0: i64 = 1_700_000_000;

    struct Repo {
        dir: PathBuf,
    }

    impl Repo {
        fn command(&self, args: &[&str]) -> Command {
            let mut git = Command::new("git");
            git.arg("-C").arg(&self.dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args);
            git
        }

        fn git(&self, args: &[&str]) -> String {
            let out = self.command(args).output().expect("git");
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).expect("stdout").trim().to_owned()
        }

        fn hex(&self, name: &str) -> String {
            self.git(&["rev-parse", name])
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn notes(value: i64, extra: bool) -> Vec<u8> {
        let item = |name: &str, value: i64| Item::full(Record {
            table: "note".into(), id: name.into(),
            fields: vec![Field { name: "v".into(), nonce: [value as u8; 16], value: Value::Int(value) }],
        }).expect("note");
        let mut items = vec![item("old", value)];
        if extra {
            items.push(item("new", 3));
        }
        let layout = Layout::new().with("note", Partition::Single);
        let plan = dump::plan(items, &DumpOptions::new(&layout)).expect("dump");
        plan.files().next().expect("file").1.to_vec()
    }

    struct ImportCommit<'a> {
        branch: &'a str,
        mark: usize,
        parents: &'a [usize],
        secs: i64,
        file: &'a str,
        bytes: &'a [u8],
    }

    impl ImportCommit<'_> {
        fn write(&self, out: &mut Vec<u8>) {
            let Self { branch, mark, parents, secs, file, bytes } = self;
            write!(out, "commit refs/heads/{branch}\nmark :{mark}\ncommitter Test <test@example.invalid> {secs} +0000\ndata 1\nc\n").expect("commit");
            if let Some((first, rest)) = parents.split_first() {
                writeln!(out, "from :{first}").expect("parent");
                for p in rest {
                    writeln!(out, "merge :{p}").expect("merge parent");
                }
            }
            write!(out, "M 100644 inline {file}\ndata {}\n", bytes.len()).expect("blob");
            out.extend_from_slice(bytes);
            out.extend_from_slice(b"\n\n");
        }
    }

    struct Arm {
        repo: Repo,
        file: PathBuf,
        base: Oid,
        head: Oid,
        merge: Oid,
        now: i64,
        genesis: Hash,
    }

    impl Arm {
        fn new(steps: usize, batch: Option<usize>) -> Self {
            let dir = std::env::temp_dir().join(format!("prepared-check-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
            fs::create_dir(&dir).expect("scratch");
            let repo = Repo { dir };
            repo.git(&["init", "--quiet", "--object-format=sha1"]);
            let mut input = Vec::new();
            let mut secs = T0;
            for i in 0..=steps {
                secs += 90_000;
                let branch = if i == steps { "B".to_owned() } else { format!("S{i}") };
                let mark = i + 1;
                // Only B creates managed data. Earlier commits fill the
                // history without accumulating unrelated open cases.
                let (file, bytes) = if i == steps {
                    ("db/note.vtx", notes(2, false))
                } else {
                    ("README", format!("revision {i}").into_bytes())
                };
                ImportCommit {
                    branch: &branch, mark, parents: if i == 0 { &[] } else { std::slice::from_ref(&i) },
                    secs, file, bytes: &bytes,
                }.write(&mut input);
            }
            let at = steps + 1;
            for (branch, skip, parents, file, bytes) in [
                ("H", 1, vec![at], "README", b"code".to_vec()),
                ("M", 2, vec![at, at + 1], "README", b"code".to_vec()),
                ("X", 3, vec![at], "db/note.vtx", notes(2, true)),
                ("Y", 4, vec![at, at + 3], "db/note.vtx", notes(2, true)),
            ] {
                ImportCommit { branch, mark: at + skip, parents: &parents, secs: secs + skip as i64 * 10, file, bytes: &bytes }.write(&mut input);
            }
            let mut proc = repo.command(&["fast-import", "--quiet"]).stdin(Stdio::piped()).spawn().expect("fast-import");
            proc.stdin.take().expect("stdin").write_all(&input).expect("import");
            assert!(proc.wait().expect("git status").success());
            let (base, head, merge) = (oid(&repo, "B"), oid(&repo, "X"), oid(&repo, "Y"));
            let file = repo.dir.join("store.vlog");
            let now = (secs + 10_000) * 1000;
            let genesis = Hash::ZERO;
            if let Some(batch) = batch {
                let mut git = Git::open(&repo.dir).expect("git");
                let mut store = LogBackend::create(OsVfs, file.parent().expect("parent"), "store", backend_config(genesis)).expect("store");
                let opts = replay::formal_options(now);
                for i in ((batch - 1)..steps).step_by(batch) {
                    replay::load_git(&mut store, &mut git, &repo.hex(&format!("S{i}")), &opts).expect("old batch");
                }
                replay::load_git(&mut store, &mut git, &repo.hex("B"), &opts).expect("fixed final batch");
            } else {
                refresh(&repo.dir, &base, &file, now, genesis).expect("refresh");
            }
            Self { repo, file, base, head, merge, now, genesis }
        }

        fn request(&self) -> CheckRequest<'_> {
            CheckRequest {
                repo: &self.repo.dir, base: &self.base, head: &self.head, merge: &self.merge,
                now_ms: self.now, genesis: self.genesis, store: Some(&self.file),
            }
        }
    }

    fn oid(repo: &Repo, name: &str) -> Oid {
        Oid::from_hex(&repo.hex(name)).expect("oid")
    }

    fn prepare(arm: &Arm) -> PreparedCheckBase {
        let bytes = Arc::new(fs::read(&arm.file).expect("image"));
        PreparedCheckBase::prepare(bytes, STORE_NAME, backend_config(arm.genesis)).expect("prepare")
    }

    fn warm(req: &CheckRequest<'_>, base: &PreparedCheckBase) -> CheckOutcome {
        let (mut git, tree) = match check_git(req) {
            Ok(pair) => pair,
            Err(cause) => return bare(req.now_ms, cause),
        };
        match judge_candidate(&mut git, base, req, &tree) {
            Ok(Some(mut out)) => {
                out.git_reads = git.reads();
                out
            }
            Ok(None) => bare(req.now_ms, Cause::StoreDiscarded),
            Err(_) => bare(req.now_ms, Cause::Fault),
        }
    }

    fn equivalent(a: &CheckOutcome, b: &CheckOutcome) {
        assert_eq!(a.judgment, b.judgment);
        assert_eq!(a.causes, b.causes);
        assert_eq!(a.base_blocking, b.base_blocking);
        assert_eq!(a.new_blocking, b.new_blocking);
        assert_eq!(a.event_ms, b.event_ms);
        assert_eq!(a.overlay_steps, b.overlay_steps);
        assert_eq!(a.report, b.report);
        assert_eq!(a.delivery, b.delivery);
    }

    /// The build directory of a refresh (`.j1ci-*`) is 0700 and what is built
    /// in it 0600 while it exists; a path someone put there beforehand (a
    /// directory, a file, a symbolic link) is refused, never written into
    /// or followed.
    #[cfg(unix)]
    #[test]
    fn a_build_directory_is_private_and_never_a_path_taken_beforehand() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = |p: &Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        let arm = Arm::new(2, None);
        let dir = arm.repo.dir.join("taken");
        fs::create_dir(&dir).expect("dir");
        let elsewhere = dir.join("elsewhere");
        fs::create_dir(&elsewhere).expect("elsewhere");
        let file = dir.join("file");
        fs::write(&file, b"someone's file").expect("file");
        let a_dir = dir.join("a-dir");
        fs::create_dir(&a_dir).expect("a dir");
        let to_dir = dir.join("to-dir");
        symlink(&elsewhere, &to_dir).expect("link");
        let to_file = dir.join("to-file");
        symlink(&file, &to_file).expect("link");
        for taken in [&file, &a_dir, &to_dir, &to_file] {
            let got = build_store_in(&arm.repo.dir, &arm.base, taken.clone(), arm.now, arm.genesis);
            assert!(matches!(got, Err(RefreshError::Publish)), "{}", taken.display());
        }
        assert_eq!(fs::read(&file).expect("file"), b"someone's file");
        assert_eq!(fs::read_dir(&a_dir).expect("dir").count() + fs::read_dir(&elsewhere).expect("dir").count(), 0, "nothing written into them");
        let tmp = dir.join(format!(".j1ci-{}", scratch_tag().expect("tag")));
        let (guard, _) = build_store_in(&arm.repo.dir, &arm.base, tmp.clone(), arm.now, arm.genesis).expect("build");
        assert_eq!(mode(&tmp), 0o700);
        let mut built = 0;
        for entry in fs::read_dir(&tmp).expect("dir") {
            let p = entry.expect("entry").path();
            assert_eq!(mode(&p), 0o600, "{}", p.display());
            built += 1;
        }
        assert!(built > 0);
        drop(guard);
        assert!(!tmp.exists(), "the build directory goes with its guard");
    }

    #[test]
    fn prepared_candidate_isolation() {
        let arm = Arm::new(10, Some(5));
        let original = fs::read(&arm.file).expect("original");
        let mut with_uncommitted = original.clone();
        with_uncommitted.extend_from_slice(&[0xe5; 1024]);
        let image = Arc::new(with_uncommitted.clone());
        let base = PreparedCheckBase::prepare(image.clone(), STORE_NAME, backend_config(arm.genesis)).expect("ignore uncommitted tail");
        let blocked = arm.request();
        let (head, merge) = (oid(&arm.repo, "H"), oid(&arm.repo, "M"));
        let good = CheckRequest { head: &head, merge: &merge, ..arm.request() };

        let (left, right) = std::thread::scope(|s| {
            let left = s.spawn(|| warm(&good, &base));
            let right = s.spawn(|| warm(&blocked, &base));
            (left.join().expect("left"), right.join().expect("right"))
        });
        assert!(left.compared && right.compared);
        assert_eq!(crate::j1_git::outer(&left.causes).0, 0);
        assert_ne!(crate::j1_git::outer(&right.causes).0, 0);
        for (req, out) in [(&good, left), (&blocked, right)] {
            equivalent(&out, &warm(req, &base));
            equivalent(&out, &check(req));
            let no_store = CheckRequest { store: None, ..*req };
            let cold_out = check(&no_store);
            assert!(cold_out.cold);
            equivalent(&out, &cold_out);
        }
        assert_eq!(*image, with_uncommitted);
        assert_eq!(fs::read(&arm.file).expect("on disk"), original);

        // The three writes were S4, S9 and B. Lose the slot for B and
        // check that the private fork uses the supported older boundary.
        let mut fallback = original.clone();
        fallback.get_mut(4096..8192).expect("newest slot").fill(0);
        let older = PreparedCheckBase::prepare(Arc::new(fallback), STORE_NAME, backend_config(arm.genesis)).expect("older slot");
        let view = older.fork().expect("fork");
        let snap = view.snapshot().expect("snapshot");
        let s9 = oid(&arm.repo, "S9");
        assert_eq!(snap.local().replay_cursor.as_deref(), Some(s9.as_bytes()));
        assert_eq!(warm(&good, &older).causes, BTreeSet::from([Cause::StoreDiscarded]));

        let wrong = CheckRequest { genesis: Hash([1; 32]), ..arm.request() };
        assert_eq!(warm(&wrong, &base).causes, BTreeSet::from([Cause::StoreDiscarded]));
        let mut corrupt = original.clone();
        corrupt[8192 + 30] ^= 1; // First checkpoint frame, before both slots.
        assert!(PreparedCheckBase::prepare(Arc::new(corrupt), STORE_NAME, backend_config(arm.genesis)).is_err());
        fs::write(&arm.file, &original[..8192]).expect("replace source");
        assert!(check(&good).causes.contains(&Cause::StoreDiscarded));
        assert!(warm(&good, &base).compared, "the owned image has no path dependency");

        #[cfg(feature = "fault-injection")]
        {
            replay::inject::arm(Some(replay::inject::Phase::Overlay));
            let failed = warm(&good, &base);
            replay::inject::arm(None);
            assert_eq!(failed.causes, BTreeSet::from([Cause::Fault]));
            assert!(!failed.cold);
        }
    }

    fn pairs<T: Copy + Default>(mut sample: impl FnMut(usize) -> T) -> [[T; 2]; 31] {
        let mut elapsed = [[T::default(); 2]; 31];
        for (i, pair) in elapsed.iter_mut().enumerate() {
            for arm in [i % 2, 1 - i % 2] {
                pair[arm] = sample(arm);
            }
        }
        elapsed
    }

    fn summarize(label: &str, small: usize, batch: Option<usize>, round: usize, elapsed: [[u128; 2]; 31]) -> i128 {
        let stats = |arm| {
            let mut values: Vec<_> = elapsed.iter().map(|pair| pair[arm]).collect();
            values.sort_unstable();
            [values[15], values[29], values[30]]
        };
        let mut diff: Vec<_> = elapsed.iter().map(|pair| pair[1] as i128 - pair[0] as i128).collect();
        diff.sort_unstable();
        // Rank 20 (zero-based) is the first binomial CDF above 95%.
        eprintln!("{label} steps={small} batch={batch:?} round={round} p50/p95/p99={:?}/{:?} median={} upper95={} pairs={elapsed:?}",
            stats(0), stats(1), diff[15], diff[20]);
        diff[20]
    }

    #[test]
    #[ignore = "performance: two alternating 31-pair rounds on the benchmark host"]
    fn bench_path_check_history() {
        let cli = std::env::var_os("CRETULA_CHECK_BENCH_BINARY");
        let enforce = std::env::var_os("CRETULA_CHECK_BENCH_BASELINE").is_none();
        let mut within_limit = true;
        for (small, batch) in [(10, None), (10, Some(5)), (100, None), (100, Some(10))] {
            let arms = [Arm::new(small, batch), Arm::new(small * 10, batch)];
            let sample = |arm: &Arm| {
                CHECK_FILE_TIME.set(std::time::Duration::ZERO);
                let start = Instant::now();
                let out = check(&arm.request());
                let full = start.elapsed();
                let file = CHECK_FILE_TIME.replace(std::time::Duration::ZERO);
                assert!(out.compared, "{:?}", out.causes);
                (full.as_micros(), file.as_micros(), full.saturating_sub(file).as_micros())
            };
            let images = arms.each_ref().map(|a| fs::read(&a.file).expect("store"));
            let sidecars = arms.each_ref().map(|a| fs::read(a.file.with_extension("vidx")).ok());
            for arm in &arms {
                sample(arm);
            }
            for round in 0..2 {
                let elapsed = pairs(|arm| sample(&arms[arm]));
                summarize("PATH", small, batch, round, elapsed.map(|p| p.map(|t| t.0)));
                summarize("FILE", small, batch, round, elapsed.map(|p| p.map(|t| t.1)));
                let upper = summarize("RESIDUAL", small, batch, round, elapsed.map(|p| p.map(|t| t.2)));
                within_limit &= upper <= 1_000;
                if let Some(binary) = &cli {
                    let elapsed = pairs(|arm| {
                        let a = &arms[arm];
                        let verdict = a.repo.dir.join("verdict");
                        let _ = fs::remove_file(&verdict);
                        let start = Instant::now();
                        let out = Command::new(binary).args(["gate", "check", "--repo"]).arg(&a.repo.dir)
                            .args(["--base", &a.base.to_hex(), "--head", &a.head.to_hex(), "--merge", &a.merge.to_hex(), "--now-ms", &a.now.to_string(), "--verdict"])
                            .arg(&verdict).arg("--store").arg(&a.file).output().expect("CLI");
                        let time = start.elapsed().as_micros();
                        assert!(matches!(out.status.code(), Some(0 | 2 | 3 | 4)), "{out:?}");
                        let verdict = fs::read_to_string(verdict).expect("verdict");
                        assert_eq!(verdict.lines().count(), 9, "{verdict}");
                        time
                    });
                    summarize("CLI", small, batch, round, elapsed);
                }
            }
            for ((arm, image), sidecar) in arms.iter().zip(&images).zip(&sidecars) {
                assert_eq!(&fs::read(&arm.file).expect("store"), image);
                assert_eq!(&fs::read(arm.file.with_extension("vidx")).ok(), sidecar);
                eprintln!("PATH_BYTES steps={small} batch={batch:?} vlog={} vidx={}", image.len(), sidecar.as_ref().map_or(0, Vec::len));
            }
        }
        assert!(!enforce || within_limit, "candidate residual exceeded 1 ms");
    }

    #[test]
    #[ignore = "performance: two alternating 31-pair rounds on the benchmark host"]
    fn bench_prepared_check_history() {
        let mut within_limit = true;
        let time = |f: &mut dyn FnMut()| {
            let t = Instant::now();
            f();
            t.elapsed().as_micros()
        };
        for (small, batch) in [(10, None), (10, Some(5)), (100, None), (100, Some(10))] {
            let arms = [Arm::new(small, batch), Arm::new(small * 10, batch)];
            let bases = arms.each_ref().map(|arm| {
                let start = Instant::now();
                let base = prepare(arm);
                eprintln!("PREP bytes={} us={}", fs::metadata(&arm.file).expect("size").len(), start.elapsed().as_micros());
                base
            });
            let mut shape = None;
            for (a, b) in arms.iter().zip(bases.iter()) {
                let req = a.request();
                let hot = warm(&req, b);
                let path = check(&req);
                let cold_us = time(&mut || {
                    let cold_req = CheckRequest { store: None, ..a.request() };
                    equivalent(&hot, &check(&cold_req));
                });
                assert!(hot.compared);
                equivalent(&hot, &path);
                let same_workload = (hot.base_blocking.len(), hot.new_blocking.len(), hot.git_reads);
                if let Some(shape) = shape {
                    assert_eq!(shape, same_workload, "fixed pending and Git reads");
                }
                shape = Some(same_workload);
                eprintln!("FIXTURE steps={small} batch={batch:?} git_reads={} cold_us={cold_us}", hot.git_reads);
            }
            #[cfg(feature = "fault-injection")]
            for (arm, base) in arms.iter().zip(&bases) {
                let (_, prep) = crate::storage::growth_probe::measure(|| prepare(arm));
                let (out, work) = crate::storage::growth_probe::measure(|| warm(&arm.request(), base));
                assert!(out.compared);
                assert_eq!((work.parsed_frames, work.tail_checks, work.sidecar_bases, work.slot_bytes), (0, 0, 0, 0));
                eprintln!("WORK steps={small} batch={batch:?} prepare={prep:?} warm={work:?}");
            }
            #[cfg(feature = "fault-injection")]
            if std::env::var_os("CRETULA_CHECK_BENCH_COUNTS").is_some() {
                continue;
            }
            for round in 0..2 {
                let elapsed = pairs(|arm| {
                    time(&mut || {
                        let out = warm(&arms[arm].request(), &bases[arm]);
                        assert!(out.compared, "{:?}", out.causes);
                        std::hint::black_box(out);
                    })
                });
                let upper = summarize("WARM", small, batch, round, elapsed);
                within_limit &= upper <= 1_000;
            }
        }
        assert!(within_limit, "warm check exceeded 1 ms");
    }
}
