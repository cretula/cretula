// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Append-log backend, the first persistent backend.
//!
//! # Files
//!
//! In one directory, for a store named `<name>`:
//!
//! - `<name>.vlog`: two superblock slots, then frames appended after the
//!   committed length (format in `logfmt`). Committed bytes are never
//!   written again; the next commit overwrites whatever an interrupted
//!   commit left past the committed length.
//! - `<name>.vidx`: the whole index (object locations, key-value tables,
//!   commit log) at one transaction, then one appended record per later
//!   commit (format in `logfmt`). Once the records outgrow the base, the
//!   next commit writes a new base instead. Losing it, finding it behind,
//!   or finding it damaged only costs a replay of the log.
//! - `<name>.lock`: writer lock. `<name>.open`: every open handle holds a
//!   shared lock; maintenance holds it exclusively. Neither is ever written.
//!   A lock belongs to the open file, so a writable open first checks that
//!   no other account may remove them ([`Vfs::secure_dir`]), and under the
//!   locks a handle checks that both are still the files at their names
//!   before a transaction starts, before its commit writes (the log too),
//!   and before a rewrite or a swap goes on ([`Vfs::still_names`]).
//! - `<name>.rewrite-pending`: a whole-file rewrite being written.
//!
//! Everything a transaction publishes is in the log: objects, key-value
//! operations, the new local state object, and a commit frame carrying the
//! transaction's commit log records. So `.vidx` is only a cache; deleting it
//! and reopening gives the same logical contents. An open that uses it
//! checks it against the log only where that needs no replay: it must end
//! at the newest commit frame (offset, end, CRC), and the head, the local
//! state, and that commit's log records must be the frame's; each object
//! is checked against its frame when read. The key-value tables and the
//! older commit log records are taken as `.vidx` holds them: a `.vidx`
//! changed by someone who can write it (its CRCs take no key) is served
//! until [`VerifyLevel::Full`] compares the index with the log.
//!
//! # Commit (both [`Durability`] levels)
//!
//! 1. `begin` takes the writer lock, reopens `.vlog` by path and compares
//!    `(store_uuid, generation)` with the handle (switching to the new file
//!    if a rewrite replaced it), catches up with other writers, then admits
//!    the write class and budget against the committed length. Emergency
//!    entries take the lock and the pinned base first (`begin_planned`),
//!    decide whether anything is written at all, and admit on the same base
//!    under the same lock only then.
//! 2. `commit` re-hashes every new object, appends all frames and the commit
//!    frame in one write, and syncs.
//! 3. It writes slot `txn % 2` and syncs. That sync is the commit point. A
//!    failure of the slot write or of this sync is
//!    [`Error::CommitUncertain`]: the new slot may survive.
//! 4. It updates the handle's index and brings `.vidx` forward: when the
//!    file still ends where the handle last saw it (after records other
//!    handles appended since, which it checks), it appends this
//!    transaction's record and syncs; otherwise, or once the records
//!    outgrow the base, it writes a new base (temporary file, sync, rename
//!    with three retries, directory sync). Then it releases the writer
//!    lock. A `.vidx` failure only makes the receipt
//!    [`DerivedState::Stale`]; the next commit writes a new base.
//!
//! # Power loss
//!
//! A slot is used only if both of its header copies match, its CRC is good,
//! the frames up to its committed length parse with good CRCs and an
//! unbroken commit chain, its commit frame matches its head and local state,
//! and the head commit object is stored with the right hash (and, with a
//! [`CommitDecoder`], the right root and time). The newest such slot wins.
//! Power loss during the append, between the two syncs, while the slot is
//! written, or before the second sync therefore leaves the previous or the
//! new complete state.
//!
//! # Readers
//!
//! A snapshot reopens `.vlog` by path, reads both slots, and applies only
//! the frames up to the chosen committed length. Readers need no registry:
//! writers never touch committed bytes.
//!
//! # Whole-file rewrite
//!
//! Under the writer lock and the exclusive open lock, the reachable objects
//! (masked ones in masked form), the commit log, the key-value tables (or
//! what the [`DerivedBuilder`] emits), and the local state are copied into
//! `<name>.rewrite-pending`, whose superblock has `generation + 1` and
//! records the `(generation, txn)` it was copied from. After a sync it is
//! renamed over `.vlog` and the directory is synced. A pending file left by
//! a crash is judged ([`PendingFile`]) by the next opener or writer that
//! gets the writer lock and the exclusive open lock, and only if the store
//! matches the config. A purge's complete rewrite of the main file as it
//! is now is finished: synced through a writable handle, then renamed. Any
//! other pending file, a compact's included, is deleted and never renamed
//! (`compact::pending_action`): the anchor is not in the database root, so
//! nothing in the file shows that a compact's authorization still held. A failed directory sync after the rename
//! closes the handle: nothing is written until a reopen has synced the
//! directory.
//!
//! # Locked swap ([`LockedStore`])
//!
//! Maintenance that replaces the file (compact, a formal rebuild) takes
//! `.open` exclusively, then `.lock`, and keeps both to the end. Under them
//! it gets one consistent view of the store, the file's physical identity
//! ([`PhysicalIdentity`]: id, generation, transaction, committed length,
//! file length, and SHA-256 of the whole file) and what a pending file is.
//! In the same locked section it may rewrite the store whole (each rewrite
//! is recorded with the physical identities before and after), write a
//! rewrite and drop it again, and finally swap a verified replacement in:
//! backup copy, `.vidx` and pending file removed, data handles closed,
//! rename, directory sync, and the active file's hash checked, every step
//! recorded ([`LockStep`]). A caller checks what it must (its plan, its
//! authorization against an anchor read again) between these calls, with
//! the locks still held.
//!
//! # Durability boundary
//!
//! What a successful receipt promises rests on four platform facts that this
//! crate cannot prove by itself and that the ignored test
//! `durability_power_cut` in `tests/storage_log.rs` checks on real machines:
//! a successful `sync_all` puts the file's bytes on stable storage; a
//! successful directory sync makes earlier creates and renames durable; a
//! rename that returned is atomic; and power loss leaves bytes outside the
//! written range alone. Each transaction ends on a 512-byte boundary, so a
//! torn 512-byte sector of the next transaction never touches committed
//! bytes; devices whose unit of failure is larger (4 KiB sectors written
//! through 512-byte emulation, some virtual disks) are not covered by that
//! padding. On Windows `std` cannot sync a directory, so the durability of
//! creates and whole-file rewrites rests on NTFS metadata journaling and is
//! not promised beyond it; commits into an existing file are covered.
//!
//! Each commit is published by one slot write. An open never settles in
//! silence on a transaction older than one `.vidx` proves committed (the
//! index is written only after the slot is synced): that is
//! [`Error::Corrupt`] naming `commit-slot-lost`. Without a `.vidx` that
//! reaches the later transaction (missing, damaged, or behind), a damaged
//! newest slot opens the store at the transaction before it.
//!
//! A store opened by a handle is synced (file and directory) once, and a
//! writer syncs the file before building on a transaction it did not sync
//! itself, so what a fresh handle sees is durable; `commit_landed` read
//! through it decides an uncertain commit for good.
//!
//! A purge rewrite copies key-value tables as they are unless a
//! [`DerivedBuilder`] is configured; values that hold purged data must be
//! deleted in the masking-phase transaction or come from the builder.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use super::ordered::Ordered;
use super::vfs::CandidateVfs;
use super::logfmt::{
    self, Bytes, COMMIT_FIXED, Check, CommitRec, FRAME_TARGET, HDR, Index, KV_OP_MAX, KvChunker, KvTables,
    LOG_START, Loc, META_COMMIT, META_KV, META_LOG, ParsedTxn, STEP_LEN, Superblock, VidxTail, chain_crc,
    codec_of, SECTOR, corrupt, put_commit_frame, put_frame, read_object, slot_bytes, slot_offset,
};
use crate::crc32c::crc32c;
use crate::hash::sha256::Sha256;
use super::vfs::{OpenMode, OsVfs, Vfs, VfsFile};
use super::{
    Backend, BackendConfig, BackendKind, BackendRead, BackendSnap, BackendTxn, ChangeSize, CommitDecoder,
    CommitIdentity, CommitReceipt, DerivedState, Durability, Error, Hash, Head, KeyRange, Kv, LocalChange,
    LocalState, MAX_LOCAL_STATE_LEN, Maintenance, Obj, ObjKind, ObjectHasher, ObjectWalker, ReadStore, Repr, Result,
    RewritePlan, RewritePurpose, RewriteReport, RewriteState, ScanStep, SpaceBudget, SpaceLimits, SpaceReport,
    StepId, StepKind, StepRecord, StoreIdentity, StoreMeta, TxnDigest, WriteClass, check_kv_read, check_kv_write,
    check_known, check_object, check_pending_rule, check_public_object, check_rewrite_plan, check_rewrite_transition,
    check_step, check_switch, reachable, verify_object,
};
use crate::record;

const VLOG: &str = "vlog";
const VIDX: &str = "vidx";
const VIDX_TMP: &str = "vidx.tmp";
const LOCK: &str = "lock";
const OPEN: &str = "open";
const PENDING: &str = "rewrite-pending";
/// The new file of a purge bound to a Git plan, under its own name:
/// a build that predates the Git binding never sees it, so it neither
/// renames it nor removes it; this build renames it only behind the Git
/// check (`Maintenance::adopt_bound_pending`, `rewrite_bound`).
const PENDING_GIT: &str = "rewrite-pending-git";
const CREATING: &str = "vlog-new";
const WRITE_CHUNK: usize = 4 << 20;
const RENAME_RETRIES: usize = 3;
/// `.vidx` records may add up to the base's size, or this much for a small
/// base, before a commit writes a new base: the rewrites then cost a
/// constant factor of the appends, and an open reads at most about twice
/// the base.
const VIDX_MIN_RECORDS: u64 = 64 << 10;
/// Times a reader samples the slots again when a sample does not settle.
const SAMPLE_TRIES: usize = 3;
/// An open that would settle on a transaction older than one `.vidx`
/// proves committed: a damaged slot never undoes a commit in silence.
const SLOT_LOST: &str = "commit-slot-lost: the .vidx index records a committed transaction later than the newest readable slot; \
keep a copy of every store file, then remove .vidx only to accept opening at the older transaction";

fn not_found(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

fn closed() -> Error {
    Error::invalid("store handle lost its file; reopen the store")
}

fn check_name(name: &str) -> Result<()> {
    let bad = name.is_empty()
        || name.len() > 200
        || name.starts_with('.')
        || name.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0'));
    if bad {
        return Err(Error::invalid("store name must be a plain file name"));
    }
    Ok(())
}

fn write_all<F: VfsFile + ?Sized>(f: &F, buf: &[u8], at: u64) -> io::Result<()> {
    let mut off = at;
    for c in buf.chunks(WRITE_CHUNK) {
        f.write_at(c, off)?;
        off += c.len() as u64;
    }
    Ok(())
}

// ---------------------------------------------------------------- shared parts

struct Shared<V: Vfs> {
    vfs: V,
    dir: PathBuf,
    name: String,
    cfg: BackendConfig,
    candidate: bool,
    /// This open, unique in the process ([`super::ViewOrigin::open`]).
    open: u64,
    /// The commits this open made ([`super::ViewOrigin::committed_by`]).
    committed: super::Committed,
}

struct Live<V: Vfs> {
    file: Arc<V::File>,
    index: Arc<Index>,
    /// Raw slot bytes the index was settled against, kept only when the
    /// index is at the newest slot in them; empty to force a check.
    slots: Vec<u8>,
    /// Transaction this handle last made durable with a sync.
    durable: Option<u64>,
    /// Where `.vidx` ended when this handle last read or wrote it; `None`
    /// makes the next commit write a new base.
    vidx: Option<VidxTail>,
}

impl<V: Vfs> Shared<V> {
    fn path(&self, ext: &str) -> PathBuf {
        self.dir.join(format!("{}.{ext}", self.name))
    }

    fn hasher(&self) -> &dyn ObjectHasher {
        &*self.cfg.hasher
    }

    fn decoder(&self) -> Option<&dyn CommitDecoder> {
        self.cfg.commits.as_deref()
    }

    fn limits(&self, local: &LocalState) -> SpaceLimits {
        local.limits.unwrap_or(self.cfg.limits)
    }

    /// A writable open takes the group and other permissions off the log,
    /// the index, the two lock files, and every file a rewrite or a create
    /// leaves beside them (a store made by 0.1.0 or with a wide umask),
    /// before a pending rewrite can be renamed over the log. A lock file
    /// another account may open is one it can hold locked: `flock` needs no
    /// write access. A file that is not a regular file (a symbolic link is
    /// never followed) or whose mode cannot be changed (another account's)
    /// fails the open. A read-only open ([`open_snapshot`]) never changes
    /// them. The directory is checked first ([`Vfs::secure_dir`]): another
    /// account that may remove a lock file there makes a second lock.
    fn tighten_files(&self) -> Result<()> {
        self.vfs.secure_dir(&self.dir)?;
        for ext in [VLOG, VIDX, VIDX_TMP, PENDING, PENDING_GIT, CREATING, LOCK, OPEN] {
            self.vfs.tighten(&self.path(ext))?;
        }
        Ok(())
    }

    fn exists(&self, ext: &str) -> Result<bool> {
        match self.vfs.open(&self.path(ext), OpenMode::ReadOnly) {
            Ok(_) => Ok(true),
            Err(e) if not_found(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn remove_if_exists(&self, ext: &str) -> Result<()> {
        self.remove_existing(ext).map(|_| ())
    }

    /// Removes `<name>.<ext>`; whether it was there.
    fn remove_existing(&self, ext: &str) -> Result<bool> {
        match self.vfs.remove(&self.path(ext)) {
            Ok(()) => Ok(true),
            Err(e) if not_found(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    fn clear_rewrite_index(&self, step: &mut dyn FnMut(Published), purge: bool) -> Result<()> {
        if self.remove_existing(VIDX)? {
            step(Published::IndexRemoved);
        }
        self.remove_if_exists(VIDX_TMP)?;
        if purge {
            // Make removal durable before the main-file rename can land.
            self.vfs.sync_dir(&self.dir)?;
        }
        Ok(())
    }

    fn open_main(&self) -> Result<Arc<V::File>> {
        Ok(Arc::new(self.vfs.open(&self.path(VLOG), OpenMode::ReadWrite)?))
    }

    /// Settles `base` against the slots: parses what follows it and applies
    /// the transactions up to the newest slot the log supports.
    fn settle(&self, file: &V::File, mut base: Index, cands: &[Superblock]) -> Result<Option<Index>> {
        let to = cands.iter().map(|c| c.log_len).max().unwrap_or(0);
        let out = logfmt::parse(file, self.hasher(), &base, to, Check::Hashes);
        match logfmt::choose(file, self.hasher(), self.decoder(), &base, &out.txns, cands)? {
            Some((k, sb)) => {
                for t in out.txns.iter().take(k) {
                    base.apply(t);
                }
                base.adopt(&sb);
                Ok(Some(base))
            }
            None => match out.err {
                Some(Error::Io(e)) => Err(Error::Io(e)),
                _ => Ok(None),
            },
        }
    }

    /// Loads a file from scratch, through `.vidx` when it fits. The slot
    /// and the transaction it publishes are checked from the log whether or
    /// not `.vidx` is used, so both paths give the same state.
    fn load(&self, file: Arc<V::File>) -> Result<Live<V>> {
        self.load_as(file, !self.candidate)
    }

    fn load_as(&self, file: Arc<V::File>, use_vidx: bool) -> Result<Live<V>> {
        for _ in 0..SAMPLE_TRIES {
            let slots = logfmt::read_slots(&*file)?;
            let cands = match slots.candidates() {
                Ok(c) => c,
                Err(e @ Error::Unsupported { .. }) => return Err(e),
                Err(_) => continue,
            };
            let Some(first) = cands.first().copied() else { continue };
            let (via_index, mut vidx) = match use_vidx.then(|| self.read_vidx(&file, &cands)).flatten() {
                Some((base, tail)) => (self.settle(&file, base, &cands)?, Some(tail)),
                None => (None, None),
            };
            let ix = match via_index {
                Some(ix) => Some(ix),
                None => {
                    vidx = None;
                    self.settle(&file, Index::empty(&first), &cands)?
                }
            };
            if let Some(ix) = ix {
                if use_vidx {
                    match self.later_commit_seen(&file, &slots, &cands, ix.txn)? {
                        Some(true) => return Err(corrupt(SLOT_LOST)),
                        // A writer committed while this open read: sample again.
                        Some(false) => continue,
                        None => {}
                    }
                }
                let raw = if slots.newest_seen == Some(ix.txn) { slots.raw } else { Vec::new() };
                return Ok(Live {
                    file,
                    index: Arc::new(ix),
                    slots: raw,
                    durable: None,
                    vidx,
                });
            }
        }
        Err(corrupt("superblock does not match the log"))
    }

    /// Whether a transaction later than `txn`, the one the open settled
    /// on, was committed to this file: `.vidx` is written only after a
    /// commit's slot is synced, so a `.vidx` of this file's store and
    /// generation that checks out and ends past `txn` names a commit
    /// whose slot (or log) is damaged now. `Some(true)` when the slots read
    /// again are still the bytes this open settled on; `Some(false)` when
    /// they changed (a writer committed meanwhile); `None` without such a
    /// `.vidx`. Read only when the open did not settle on the newer of two
    /// valid slots.
    fn later_commit_seen(&self, file: &V::File, slots: &logfmt::Slots, cands: &[Superblock], txn: u64) -> Result<Option<bool>> {
        let Some(first) = cands.first() else { return Ok(None) };
        if cands.len() == 2 && first.txn == txn {
            return Ok(None);
        }
        let max_len = cands.iter().map(|c| c.log_len).max().unwrap_or(0);
        let Ok(f) = self.vfs.open(&self.path(VIDX), OpenMode::ReadOnly) else { return Ok(None) };
        let Some(flen) = f.len().ok().filter(|n| *n <= max_len.saturating_mul(8).saturating_add(1 << 20)) else { return Ok(None) };
        let Some(buf) = usize::try_from(flen).ok().and_then(|n| logfmt::read_upto(&f, 0, n).ok()) else { return Ok(None) };
        drop(f);
        let Ok((_, tail)) = logfmt::decode_vidx(&buf, &first.store_uuid, first.generation, first.genesis, u64::MAX) else { return Ok(None) };
        if tail.txn <= txn {
            return Ok(None);
        }
        Ok(Some(logfmt::read_slots(file)?.raw == slots.raw))
    }

    /// The `.vidx` index if it belongs to this file and lineage, with where
    /// the file ends. Records past the newest slot are left out.
    fn read_vidx(&self, file: &V::File, cands: &[Superblock]) -> Option<(Index, VidxTail)> {
        let first = cands.first()?;
        let max_len = cands.iter().map(|c| c.log_len).max()?;
        let f = self.vfs.open(&self.path(VIDX), OpenMode::ReadOnly).ok()?;
        let flen = f.len().ok()?;
        // Every index entry stands for log bytes (a base and records at most
        // its size); a longer file is damage.
        if flen > max_len.saturating_mul(8).saturating_add(1 << 20) {
            return None;
        }
        let mut buf = vec![0u8; usize::try_from(flen).ok()?];
        f.read_exact_at(&mut buf, 0).ok()?;
        drop(f);
        let (mut ix, tail) = logfmt::decode_vidx(&buf, &first.store_uuid, first.generation, first.genesis, max_len).ok()?;
        drop(buf);
        if ix.log_len > max_len || ix.head_frame < LOG_START || ix.head_frame >= ix.log_len {
            return None;
        }
        // Bound to the exact commit frame it was taken at: same offset,
        // same end, and the same CRC, recomputed over the frame. The header
        // is checked first, so the span `.vidx` names sizes nothing.
        let fh = logfmt::frame_head(&logfmt::read_upto(file, ix.head_frame, HDR).ok()?).ok()?;
        if fh.crc != ix.commit_crc
            || fh.kind != 0
            || fh.codec != META_COMMIT
            || fh.len > logfmt::MAX_META_FRAME
            || ix.head_frame + HDR as u64 + u64::from(fh.len) != ix.log_len
        {
            return None;
        }
        let frame = logfmt::read_upto(file, ix.head_frame, HDR + fh.len as usize).ok()?;
        let bound = frame.len() == HDR + fh.len as usize && crc32c(frame.get(4..).unwrap_or_default()) == fh.crc;
        if !bound {
            return None;
        }
        // The frame is the log's own, so the newest commit log records
        // `.vidx` claims must be the ones it carries. Only those: the rest of
        // the commit log and the key-value tables are taken from `.vidx` as
        // they are (a full verify compares them with the log). Its head,
        // transaction, and local state need no comparison here: `settle`
        // keeps the base only at a slot of its transaction with the same
        // head and local state whose commit frame passes `check_tail`
        // (`logfmt::choose`); a base behind the slots is followed by the
        // transactions parsed after it, which must continue its transaction
        // number and replace its head and local state.
        let commit = logfmt::CommitRec::decode(frame.get(HDR..)?).ok()?;
        let records = commit.records();
        let newest = ix.log.len().checked_sub(records.len())?;
        if records.iter().enumerate().any(|(i, r)| ix.log.get(&(newest + i)) != Some(r)) {
            return None;
        }
        let loc = ix.objects.get(&ix.local_hash)?;
        let bytes = read_object(file, loc, &ix.local_hash, self.hasher()).ok()?;
        ix.local = Arc::new(LocalState::decode(&bytes).ok()?);
        ix.source = first.source;
        Some((ix, tail))
    }

    /// Brings `.vidx` to `ix`, which is `t` applied to the index the file
    /// was at when `known` was taken: appends `t`'s record when the file
    /// still ends there (or after records other handles appended since) and
    /// the records stay within bounds, else writes a new base. The caller
    /// holds the writer lock.
    fn advance_vidx(&self, known: Option<VidxTail>, ix: &Index, t: &ParsedTxn) -> Result<VidxTail> {
        if let Some(k) = known
            && let Some(tail) = self.append_vidx(k, t)?
        {
            return Ok(tail);
        }
        self.write_vidx(ix)
    }

    /// Appends `t`'s record; `Ok(None)` when a new base is due instead.
    fn append_vidx(&self, known: VidxTail, t: &ParsedTxn) -> Result<Option<VidxTail>> {
        let f = match self.vfs.open(&self.path(VIDX), OpenMode::ReadWrite) {
            Ok(f) => f,
            Err(e) if not_found(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let Some(tail) = logfmt::follow_vidx(&f, known)? else { return Ok(None) };
        if tail.txn.wrapping_add(1) != t.commit.txn {
            return Ok(None);
        }
        let (rec, crc) = logfmt::encode_vidx_record(t, tail.crc);
        let len = tail.len + rec.len() as u64;
        if len - tail.base_len > tail.base_len.max(VIDX_MIN_RECORDS) {
            return Ok(None);
        }
        f.write_at(&rec, tail.len)?;
        f.sync()?;
        Ok(Some(VidxTail {
            len,
            crc,
            txn: t.commit.txn,
            ..tail
        }))
    }

    /// Replaces `.vidx` with a base of `ix`. The caller holds the writer
    /// lock.
    fn write_vidx(&self, ix: &Index) -> Result<VidxTail> {
        let tmp = self.path(VIDX_TMP);
        self.remove_if_exists(VIDX_TMP)?;
        let (bytes, tail) = logfmt::encode_vidx(ix);
        {
            let f = self.vfs.open(&tmp, OpenMode::CreateNew)?;
            if let Err(e) = f.write_at(&bytes, 0).and_then(|()| f.sync()) {
                drop(f);
                let _ = self.vfs.remove(&tmp);
                return Err(e.into());
            }
        }
        let target = self.path(VIDX);
        let mut tries = 0;
        while let Err(e) = self.vfs.rename(&tmp, &target) {
            tries += 1;
            if tries > RENAME_RETRIES {
                let _ = self.vfs.remove(&tmp);
                return Err(e.into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.vfs.sync_dir(&self.dir)?;
        Ok(tail)
    }
}

// ---------------------------------------------------------------- backend

/// How deep [`LogBackend::verify`] checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VerifyLevel {
    /// Both slots, every frame CRC, and the commit chain.
    Quick,
    /// Also every object hash, every local state, and the head checks.
    Merkle,
    /// Also: the index rebuilt from the log equals the open index, and the
    /// state of `.vidx`.
    Full,
}

/// State of the `.vidx` file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IndexFileState {
    /// Matches the committed state.
    Current,
    /// Valid but at an older transaction; the next open catches up.
    Behind,
    /// Not there; the next open replays the log.
    Missing,
    /// Unreadable or not matching; the next open replays the log.
    Damaged,
}

/// What [`LogBackend::verify`] found. Damage is reported as an error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VerifyReport {
    /// File generation.
    pub generation: u64,
    /// Committed transaction.
    pub txn: u64,
    /// Committed length of `.vlog`.
    pub log_bytes: u64,
    /// Frames checked.
    pub frames: u64,
    /// Objects in the index.
    pub objects: u64,
    /// Slots that pass the checks that need no log (1 or 2).
    pub valid_slots: u8,
    /// State of `.vidx` ([`VerifyLevel::Full`] only).
    pub index_file: Option<IndexFileState>,
    /// Whether the key-value tables equal what the [`DerivedBuilder`]
    /// emits ([`VerifyLevel::Full`] with a builder only). Reported, not an
    /// error: tables written by hand may legitimately differ until the next
    /// rewrite.
    pub derived_matches: Option<bool>,
}

#[cfg(feature = "fault-injection")]
thread_local! {
    static PROJECTION_SHORT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test only (`fault-injection`): on this thread, every
/// `BackendTxn::projected_file_bytes` of a log transaction comes out
/// `bytes` short, so it is no longer an upper bound (for testing the
/// in-lock limits check). 0 turns it off. Never enable in a release build.
#[cfg(feature = "fault-injection")]
pub fn set_projection_short(bytes: u64) {
    PROJECTION_SHORT.with(|c| c.set(bytes));
}

/// Test only (`fault-injection`): a controlled writer on `vfs`, opened as
/// the narrow entries open one (no recovery, no sync at open, no hook), for
/// crash-recovery tests. Never enable in a release build.
///
/// # Errors
///
/// As the controlled open.
#[cfg(feature = "fault-injection")]
pub fn open_controlled_on<V: Vfs>(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> Result<LogBackend<V>> {
    LogBackend::open_existing(vfs, dir, name, cfg)
}

#[cfg(feature = "fault-injection")]
fn injected_short(bound: u64) -> u64 {
    bound.saturating_sub(PROJECTION_SHORT.with(std::cell::Cell::get))
}

#[cfg(not(feature = "fault-injection"))]
fn injected_short(bound: u64) -> u64 {
    bound
}

/// The append-log backend. One value is one process's handle on a store;
/// several values on the same files behave like several processes.
pub struct LogBackend<V: Vfs = OsVfs> {
    shared: Arc<Shared<V>>,
    open_lock: V::File,
    writer: V::File,
    live: Mutex<Option<Live<V>>>,
    repair: bool,
    /// What the locked recoveries of this handle (its open, a writer, a
    /// maintenance session) did with a pending file; a purge's rename is
    /// kept over a later removal.
    recovered: Mutex<Option<Recovered>>,
    /// The purge rewrite a locked recovery of this handle renamed into
    /// place, as it was renamed.
    adopted: Mutex<Option<RenamedRewrite>>,
    /// The rename evidence a resume carries. A locked recovery of this
    /// handle renames only the pending file that is exactly the file the
    /// evidence names, and removes none (it keeps any other file).
    expect: Option<RenamedRewrite>,
    /// Handle for a Git-bound purge resume. Its automatic recoveries keep
    /// every pending file; it renames one only through
    /// `Maintenance::adopt_bound_pending`, behind the Git check.
    git_resume: bool,
    /// The last rewrite wrote and synced its candidate, then left that
    /// file in place: the Git check, the check of the file, or the rename
    /// failed.
    wrote_candidate: AtomicBool,
}

/// What a recovery under the writer lock and the exclusive open lock did
/// with a `.rewrite-pending` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recovered {
    /// The purge whose rewrite it renamed into place, the directory synced;
    /// `None` when it removed a pending file that was not a purge's usable
    /// rewrite (a compact's, an incomplete one, or one of an older source).
    pub purge_id: Option<Hash>,
    /// Generation of the file in force afterwards.
    pub generation: u64,
    /// Head the renamed purge rewrite commits, transaction included.
    /// `Some` when a purge rewrite was renamed (`purge_id` is `Some`).
    /// After a durable rename the file read back is checked against it.
    /// `None` when a pending file that was not a purge rewrite was removed.
    pub head: Option<Head>,
}

/// The error a recovery gives when something failed after it renamed a
/// purge's rewrite into place: what it renamed, and whether the directory
/// sync after the rename succeeded (`durable`; until it has, the rename
/// may not survive power loss). It travels inside [`Error::Io`]
/// ([`recovered_in`]).
#[derive(Debug)]
struct RecoveryError {
    recovered: Recovered,
    renamed: Option<RenamedRewrite>,
    durable: bool,
    contradiction: bool,
    cause: String,
}

/// A purge's whole-file rewrite renamed over the store file, as the
/// process that renamed it knew it: enough to recognise that file again
/// under the locks of a later process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenamedRewrite {
    /// The purge.
    pub purge_id: Hash,
    /// Store id.
    pub store_uuid: [u8; 16],
    /// Genesis anchor.
    pub genesis: Hash,
    /// Generation and committed transaction of the file it replaced.
    pub source: (u64, u64),
    /// Generation of the renamed file.
    pub generation: u64,
    /// Its committed head (its transaction included).
    pub head: Head,
    /// Hash of its local state (no rewrite in progress).
    pub local_hash: Hash,
}

/// A failure after a purge's rewrite was renamed over the store file
/// ([`rename_failure`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenameFailure {
    /// What was renamed.
    pub renamed: RenamedRewrite,
    /// The directory sync after the rename succeeded: the rename survives
    /// power loss.
    pub dir_synced: bool,
    /// What failed contradicts the rename: the file read back after it is
    /// not a valid store file or not the one renamed. An invariant fault,
    /// never a success.
    pub contradiction: bool,
}

impl std::fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let id = self.recovered.purge_id.map_or_else(|| "-".to_owned(), |h| h.to_hex());
        let state = if self.durable { "durable" } else { "not durable yet: the directory sync failed" };
        write!(
            f,
            "the rewrite of purge {id} is in place as generation {} ({state}); then: {}",
            self.recovered.generation, self.cause
        )
    }
}

impl std::error::Error for RecoveryError {}

fn interrupted(recovered: Recovered, renamed: Option<RenamedRewrite>, durable: bool, cause: Error) -> Error {
    let kind = match &cause {
        Error::Io(e) => e.kind(),
        _ => io::ErrorKind::Other,
    };
    Error::Io(io::Error::new(
        kind,
        RecoveryError {
            recovered,
            renamed,
            durable,
            // The file renamed is a store file of this build's format: one
            // read back as damaged, or as valid but of a format this build
            // does not read, contradicts the rename.
            contradiction: matches!(cause, Error::Corrupt { .. } | Error::Unsupported { .. }),
            cause: cause.to_string(),
        },
    ))
}

/// Id of the authoritative upper entry a purge's rewrite leaves in the new
/// file's local state: which purge it finished, from which file.
/// The storage layer writes it in the rewrite only; no transaction does.
pub const PURGE_DONE_UPPER_ID: u16 = 0x0E5E;
pub(super) const PURGE_DONE_KEY: &[u8] = b"purge-done";

/// Records in `local`, the local state of a purge's new file, the purge
/// and the generation and transaction of the file it copies. Every
/// backend's purge rewrite does it, so their local states agree.
pub(crate) fn mark_purge_done(local: &mut LocalState, purge_id: &Hash, generation: u64, txn: u64) {
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&purge_id.0);
    v.extend_from_slice(&generation.to_be_bytes());
    v.extend_from_slice(&txn.to_be_bytes());
    local.upper.insert((PURGE_DONE_UPPER_ID, PURGE_DONE_KEY.to_vec()), v);
}

/// The purge the file `local` belongs to finished last, and the
/// generation and transaction of the file that rewrite copied;
/// `None` when no purge rewrite wrote this file or one of its sources, or
/// the entry is not this layout.
#[must_use]
pub fn finished_purge(local: &LocalState) -> Option<(Hash, (u64, u64))> {
    let v = local.upper.get(&(PURGE_DONE_UPPER_ID, PURGE_DONE_KEY.to_vec()))?;
    let id: [u8; 32] = v.get(..32)?.try_into().ok()?;
    let generation: [u8; 8] = v.get(32..40)?.try_into().ok()?;
    let txn: [u8; 8] = v.get(40..48)?.try_into().ok()?;
    (v.len() == 48).then(|| (Hash(id), (u64::from_be_bytes(generation), u64::from_be_bytes(txn))))
}

struct ProvenPurgeMark {
    marker: (Hash, (u64, u64)),
    publish_local: Hash,
}

/// If `ix.local` carries a `0x0E5E/purge-done` marker proven to have been
/// written by an engine purge rewrite (either this generation's own first
/// checkpoint or a prior purge generation's `LocalState` carried forward by
/// `Compact`), returns the marker and its publish `LocalState` hash.
fn proven_purge_mark<V: Vfs>(
    sh: &Shared<V>,
    f: &V::File,
    ix: &Index,
) -> Result<Option<ProvenPurgeMark>> {
    let Some(marker @ (_, source @ (generation, txn))) = finished_purge(&ix.local) else {
        return Ok(None);
    };
    let (Some(purge_gen), Some(purge_txn)) = (generation.checked_add(1), txn.checked_add(1)) else {
        return Ok(None);
    };
    if purge_gen > ix.generation || ix.source.is_none() {
        return Ok(None);
    }
    let Some(checkpoint) = logfmt::first_checkpoint(f, sh.hasher(), ix.log_len)? else {
        return Ok(None);
    };
    if checkpoint.commit.txn < purge_txn {
        return Ok(None);
    }
    let mut steps = checkpoint.log.iter().filter(|r| r.id.txn == purge_txn);
    let Some(pub_rec) = steps.next() else {
        return Ok(None);
    };
    if steps.next().is_some()
        || pub_rec.id.index != 0
        || pub_rec.kind != StepKind::Publish
        || pub_rec.digest != TxnDigest::new(purge_txn).finish(&pub_rec.head, &pub_rec.local_hash)
    {
        return Ok(None);
    }
    let pub_local = if purge_gen == ix.generation {
        if ix.source != Some(source)
            || checkpoint.commit.txn != purge_txn
            || pub_rec.local_hash != checkpoint.commit.local_hash
        {
            return Ok(None);
        }
        let Some(local) = checkpoint.local else {
            return Ok(None);
        };
        local
    } else {
        // After a later Compact, verify the marker against the exact LocalState
        // object bound by `pub_rec.local_hash`, never against Compact's own
        // checkpoint.local.
        let Some(loc) = ix.objects.get(&pub_rec.local_hash) else {
            return Ok(None);
        };
        if loc.kind != ObjKind::LOCAL_STATE || loc.repr != Repr::Full {
            return Ok(None);
        }
        let bytes = read_object(f, loc, &pub_rec.local_hash, sh.hasher())?;
        Arc::new(LocalState::decode(&bytes)?)
    };
    if pub_local.rewrite != RewriteState::None {
        return Ok(None);
    }
    Ok(finished_purge(&pub_local)
        .filter(|m| *m == marker)
        .map(|m| ProvenPurgeMark {
            marker: m,
            publish_local: pub_rec.local_hash,
        }))
}

fn check_disk_mark_table<V: Vfs>(sh: &Shared<V>, f: &V::File, ix: &Index) -> Result<()> {
    let proven = proven_purge_mark(sh, f, ix)?.map(|p| p.marker);
    super::check_mark_table(&sh.cfg, &ix.local, proven)
}

/// Whether the store file `ix` read back is the renamed purge rewrite `n`:
/// the store, the genesis anchor, the generation, the file it was copied
/// from, the head with its transaction, and the local state.
fn is_renamed(ix: &Index, n: &RenamedRewrite) -> bool {
    ix.store_uuid == n.store_uuid
        && ix.genesis == n.genesis
        && ix.generation == n.generation
        && ix.source == Some(n.source)
        && ix.txn == n.head.txn
        && ix.head == n.head
        && ix.local_hash == n.local_hash
}

/// What a failure after the rename of a purge's rewrite renamed, whether
/// the directory sync after it succeeded, and whether the failure
/// contradicts the rename; `None` for any other error, and for a recovery
/// error that does not know the renamed file. A rename done by a locked
/// recovery (an open, a maintenance session) and one done by the purge's
/// own rewrite both carry it.
#[must_use]
pub fn rename_failure(e: &Error) -> Option<RenameFailure> {
    match e {
        Error::Io(io) => io.get_ref()?.downcast_ref::<RecoveryError>().and_then(|r| {
            r.renamed.map(|renamed| RenameFailure { renamed, dir_synced: r.durable, contradiction: r.contradiction })
        }),
        _ => None,
    }
}

/// What a recovery had renamed into place when it failed with `e`, and
/// whether that rename is durable; `None` for any other error.
///
/// A caller that resumes a purge reads it as follows. With `durable` and a
/// `purge_id`, that purge is done at `generation`, whatever failed after
/// the sync. Without `durable` (the directory sync after the rename failed)
/// it is not done yet, and the error is not a refusal: the caller reports
/// the purge and the generation as in place but not confirmed durable, and
/// runs the resume again. Every later open of the store syncs its
/// directory before it serves anything, so the next resume finds no pending
/// file and no purge in progress; the caller reports that as done for this
/// purge only with the earlier error's [`RenamedRewrite`]
/// ([`rename_failure`]) and only when the main file read under the locks is
/// exactly that file (`trash::purge_resume_os`). A resume that finds no
/// purge and has no such earlier evidence stays a refusal.
#[must_use]
pub fn recovered_in(e: &Error) -> Option<(Recovered, bool)> {
    match e {
        Error::Io(io) => io.get_ref()?.downcast_ref::<RecoveryError>().map(|r| (r.recovered, r.durable)),
        _ => None,
    }
}

/// Whether a failure to load a pending file leaves undecided whether it
/// is a complete rewrite (an I/O error other than a short file, or a
/// format this build does not read): such a file is kept, never removed.
fn undecided(e: &Error) -> bool {
    match e {
        Error::Io(io) => io.kind() != io::ErrorKind::UnexpectedEof,
        Error::Unsupported { .. } => true,
        _ => false,
    }
}

/// The cause a failed sync of a fully written `.rewrite-pending` file
/// carries inside [`Error::Io`] ([`is_pending_sync_failure`]).
#[derive(Debug)]
struct PendingSyncFailed(io::Error);

impl std::fmt::Display for PendingSyncFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "syncing the written rewrite failed: {}", self.0)
    }
}

impl std::error::Error for PendingSyncFailed {}

fn pending_sync_failed(e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), PendingSyncFailed(e)))
}

/// Whether a failed rewrite ([`LockedStore::prepare_rewrite`]) wrote the
/// whole `.rewrite-pending` file and then failed to sync it, rather than
/// failing while it wrote. The error keeps the I/O kind of the sync.
#[must_use]
pub fn is_pending_sync_failure(e: &Error) -> bool {
    matches!(e, Error::Io(io) if io.get_ref().is_some_and(|c| c.is::<PendingSyncFailed>()))
}

/// A `.rewrite-pending` file, judged against the main file in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingFile {
    /// There is none.
    None,
    /// A complete purge rewrite of the main file as it is now: the main
    /// file is `Masked` or `Rewriting` for `purge_id`, and the pending file
    /// is the next generation copied from its generation and transaction,
    /// one transaction later, with no rewrite state.
    Purge {
        /// The purge.
        purge_id: Hash,
        /// Generation of the pending file.
        generation: u64,
    },
    /// A complete compact of the main file as it is now (next generation,
    /// same transaction and local state).
    Compact,
    /// Certainly no usable rewrite: a file that reads as no complete store
    /// file (damaged, or shorter than its slots say), another store, a
    /// source the main file has moved past, or a shape no rewrite writes.
    /// A read that fails with an I/O error, or a format this build does
    /// not read, is never this: the file is kept and the error returned.
    Unreadable,
}

impl PendingFile {
    /// The kind `compact::pending_action` judges.
    #[must_use]
    pub fn kind(&self) -> Option<crate::compact::PendingKind> {
        use crate::compact::PendingKind;
        match self {
            PendingFile::None => None,
            PendingFile::Purge { .. } => Some(PendingKind::Purge),
            PendingFile::Compact => Some(PendingKind::Compact),
            PendingFile::Unreadable => Some(PendingKind::Unreadable),
        }
    }
}

/// What `p`, a complete pending file, is to `cur`, the main file.
fn judge_pending(cur: &Index, p: &Index, hasher: &dyn ObjectHasher) -> PendingFile {
    let from_here = p.store_uuid == cur.store_uuid
        && p.genesis == cur.genesis
        && cur.generation.checked_add(1) == Some(p.generation)
        && p.source == Some((cur.generation, cur.txn));
    if !from_here {
        return PendingFile::Unreadable;
    }
    match &cur.local.rewrite {
        RewriteState::Masked { purge_id, .. } | RewriteState::Rewriting { purge_id, .. }
            if cur.txn.checked_add(1) == Some(p.txn)
                && p.local.rewrite == RewriteState::None
                && continues(cur, p, purge_id, hasher) =>
        {
            PendingFile::Purge {
                purge_id: *purge_id,
                generation: p.generation,
            }
        }
        RewriteState::None if p.txn == cur.txn && p.local_hash == cur.local_hash => PendingFile::Compact,
        _ => PendingFile::Unreadable,
    }
}

/// Whether `p` is the rewrite of this main file for `purge_id`, not of
/// another copy that reached the same counters: the same head one
/// transaction later, exactly the main file's local state with the rewrite
/// cleared and this purge recorded (its hash too), and the main file's
/// whole commit log followed by the one publish step.
fn continues(cur: &Index, p: &Index, purge_id: &Hash, hasher: &dyn ObjectHasher) -> bool {
    if p.head != (Head { txn: p.txn, ..cur.head }) {
        return false;
    }
    let mut local = (*cur.local).clone();
    local.rewrite = RewriteState::None;
    mark_purge_done(&mut local, purge_id, cur.generation, cur.txn);
    if *p.local != local || hasher.full(ObjKind::LOCAL_STATE, &local.encode()).ok() != Some(p.local_hash) {
        return false;
    }
    let old: Vec<StepRecord> = cur.log.iter().map(|(_, r)| *r).collect();
    let new: Vec<StepRecord> = p.log.iter().map(|(_, r)| *r).collect();
    new.len() == old.len() + 1 && new.get(..old.len()) == Some(old.as_slice())
}

/// An owned, fully checked CI image. Each fork has independent writable
/// slots and an append tail. No path or sidecar can confer this capability.
pub(crate) struct PreparedCheckBase {
    image: Arc<Vec<u8>>,
    index: Arc<Index>,
    cfg: BackendConfig,
    name: String,
}

impl PreparedCheckBase {
    pub(crate) fn prepare(image: Arc<Vec<u8>>, name: &str, cfg: BackendConfig) -> Result<Self> {
        cfg.validate()?;
        check_name(name)?;
        let sh = Self::shared(image.clone(), image.len(), name, cfg.clone())?;
        let live = sh.load(sh.open_main()?)?;
        if live.index.store_uuid != cfg.store_uuid || live.index.genesis != cfg.genesis_anchor {
            return Err(Error::invalid("store id or genesis anchor differs from the config"));
        }
        Ok(Self { image, index: live.index, cfg, name: name.to_owned() })
    }

    fn shared(image: Arc<Vec<u8>>, boundary: usize, name: &str, cfg: BackendConfig) -> Result<Shared<CandidateVfs>> {
        let dir = PathBuf::from("/ci");
        let vfs = CandidateVfs::new(dir.join(format!("{name}.{VLOG}")), image, boundary)?;
        Ok(Shared { vfs, dir, name: name.to_owned(), cfg, candidate: true, open: super::next_origin(), committed: super::Committed::default() })
    }

    pub(crate) fn genesis(&self) -> Hash {
        self.cfg.genesis_anchor
    }

    pub(crate) fn fork(&self) -> Result<impl Backend + use<>> {
        // A valid older slot can be selected even when the captured file
        // contains more bytes. The candidate appends at its committed end.
        let boundary = usize::try_from(self.index.log_len).map_err(|_| corrupt("log length"))?;
        let shared = Arc::new(Self::shared(self.image.clone(), boundary, &self.name, self.cfg.clone())?);
        let open_lock = shared.vfs.open(&shared.path(OPEN), OpenMode::CreateNew)?;
        let writer = shared.vfs.open(&shared.path(LOCK), OpenMode::CreateNew)?;
        let file = shared.open_main()?;
        let live = Live {
            file,
            index: self.index.clone(),
            slots: Vec::new(),
            durable: None,
            vidx: None,
        };
        Ok(LogBackend {
            shared,
            open_lock,
            writer,
            live: Mutex::new(Some(live)),
            repair: false,
            recovered: Mutex::new(None),
            adopted: Mutex::new(None),
            expect: None,
            git_resume: false,
            wrote_candidate: AtomicBool::new(false),
        })
    }
}

impl<V: Vfs> LogBackend<V> {
    /// Creates an empty store `<dir>/<name>.vlog` and opens it. Fails if the
    /// store exists or another handle has it open.
    pub fn create(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> Result<Self> {
        cfg.validate()?;
        check_name(name)?;
        let sh = Arc::new(Shared {
            vfs,
            dir: dir.to_path_buf(),
            name: name.to_owned(),
            cfg,
            candidate: false,
            open: super::next_origin(),
            committed: super::Committed::default(),
        });
        sh.vfs.secure_dir(&sh.dir)?;
        let open_lock = sh.vfs.open(&sh.path(OPEN), OpenMode::Create)?;
        if !open_lock.try_lock()? {
            return Err(Error::Busy {
                what: "open by another process",
            });
        }
        if sh.exists(VLOG)? {
            return Err(Error::Io(io::Error::from(io::ErrorKind::AlreadyExists)));
        }
        drop(sh.vfs.open(&sh.path(LOCK), OpenMode::Create)?);
        sh.remove_if_exists(CREATING)?;
        let local = LocalState::default().encode();
        let local_hash = sh.hasher().full(ObjKind::LOCAL_STATE, &local)?;
        let mut buf = Vec::new();
        let crc = put_frame(&mut buf, ObjKind::LOCAL_STATE.0, 0, &local_hash.0, &local);
        let rec = CommitRec {
            txn: 0,
            first_frame: LOG_START,
            frames: 1,
            chain: chain_crc(&[crc]),
            checkpoint: true,
            head: Head::EMPTY,
            local_hash,
            digest: Hash::ZERO,
            steps: Vec::new(),
        };
        let head_frame = LOG_START + buf.len() as u64;
        put_commit_frame(&mut buf, LOG_START, &rec);
        let sb = Superblock {
            txn: 0,
            log_len: LOG_START + buf.len() as u64,
            generation: 0,
            head_commit: Hash::ZERO,
            db_root: Hash::ZERO,
            store_uuid: sh.cfg.store_uuid,
            genesis: sh.cfg.genesis_anchor,
            time_ms: 0,
            head_frame,
            local_hash,
            source: None,
        };
        let new = sh.path(CREATING);
        {
            let f = sh.vfs.open(&new, OpenMode::CreateNew)?;
            let w = f
                .write_at(&buf, LOG_START)
                .and_then(|()| f.write_at(&slot_bytes(&sb), slot_offset(0)))
                .and_then(|()| f.sync());
            if let Err(e) = w {
                drop(f);
                let _ = sh.vfs.remove(&new);
                return Err(e.into());
            }
        }
        sh.vfs.rename(&new, &sh.path(VLOG))?;
        sh.vfs.sync_dir(&sh.dir)?;
        open_lock.unlock()?;
        drop(open_lock);
        Self::open_shared(sh, true, None, false)
    }

    /// Opens the store `<dir>/<name>.vlog`. `cfg` must name the store's id
    /// and genesis anchor. [`Error::Busy`] while a maintenance session holds
    /// the store.
    pub fn open(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> Result<Self> {
        let mut be = Self::open_expecting(vfs, dir, name, cfg, None)?;
        // A writable open runs the store's configured hook (replay's limits
        // retry under the writer lock); it never fails the open.
        if let Some(hook) = be.shared.cfg.on_open.clone() {
            hook.opened(&mut be);
        }
        Ok(be)
    }

    /// [`Self::open`] without the open hook, for `purge --resume`:
    /// with `expect`, the resume's rename evidence, its locked recoveries
    /// rename only the pending file that is exactly the evidence's file and
    /// remove no pending file; any other is kept for the resume to judge.
    pub(crate) fn open_expecting(vfs: V, dir: &Path, name: &str, cfg: BackendConfig, expect: Option<RenamedRewrite>) -> Result<Self> {
        Self::open_resuming(vfs, dir, name, cfg, expect, false)
    }

    /// [`Self::open_expecting`]; with `git_resume`, the handle's automatic
    /// recoveries keep every pending file.
    fn open_resuming(vfs: V, dir: &Path, name: &str, cfg: BackendConfig, expect: Option<RenamedRewrite>, git_resume: bool) -> Result<Self> {
        cfg.validate()?;
        check_name(name)?;
        let sh = Arc::new(Shared {
            vfs,
            dir: dir.to_path_buf(),
            name: name.to_owned(),
            cfg,
            candidate: false,
            open: super::next_origin(),
            committed: super::Committed::default(),
        });
        if !sh.exists(VLOG)? {
            return Err(Error::Io(io::Error::from(io::ErrorKind::NotFound)));
        }
        Self::open_shared(sh, true, expect, git_resume)
    }

    /// Opens an existing store for a controlled write: no rewrite recovery,
    /// no open hook, nothing created but a missing `<name>.open` lock file.
    /// A store that needs recovery is [`needs_recovery`]'s error.
    pub(crate) fn open_existing(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> Result<Self> {
        Self::open_existing_as(vfs, dir, name, cfg, false)
    }

    fn open_existing_as(vfs: V, dir: &Path, name: &str, cfg: BackendConfig, git_resume: bool) -> Result<Self> {
        cfg.validate()?;
        check_name(name)?;
        let sh = Arc::new(Shared {
            vfs,
            dir: dir.to_path_buf(),
            name: name.to_owned(),
            cfg,
            candidate: false,
            open: super::next_origin(),
            committed: super::Committed::default(),
        });
        if !sh.exists(VLOG)? {
            return Err(Error::Io(io::Error::from(io::ErrorKind::NotFound)));
        }
        Self::open_shared(sh, false, None, git_resume)
    }

    fn open_shared(shared: Arc<Shared<V>>, repair: bool, expect: Option<RenamedRewrite>, git_resume: bool) -> Result<Self> {
        shared.tighten_files()?;
        let mode = if repair { OpenMode::Create } else { OpenMode::ReadWrite };
        // A read or a lock may create `<name>.open`; nothing else is created
        // without repair.
        let open_lock = shared.vfs.open(&shared.path(OPEN), OpenMode::Create)?;
        let writer = shared.vfs.open(&shared.path(LOCK), mode)?;
        let be = LogBackend {
            shared,
            open_lock,
            writer,
            live: Mutex::new(None),
            repair,
            recovered: Mutex::new(None),
            adopted: Mutex::new(None),
            expect,
            git_resume,
            wrote_candidate: AtomicBool::new(false),
        };
        let mut slot = None;
        // A rewrite left by a crash is finished only under both locks.
        if repair && (be.shared.exists(PENDING)? || be.shared.exists(PENDING_GIT)?) && be.writer.try_lock()? {
            let r = match be.open_lock.try_lock() {
                Ok(true) => {
                    let r = be.check_held().and_then(|()| be.resolve_pending(&mut slot));
                    let _ = be.open_lock.unlock();
                    r
                }
                Ok(false) => Ok(None),
                Err(e) => Err(Error::Io(e)),
            };
            let _ = be.writer.unlock();
            r?;
        }
        // A purge's rewrite renamed into place above is durable: a later
        // failure of the open carries it.
        let adopted = be.recovered().filter(|r| r.purge_id.is_some());
        let renamed = be.adopted();
        Self::finish_open(be, slot, repair).map_err(|e| match adopted {
            Some(r) => interrupted(r, renamed, true, e),
            None => e,
        })
    }

    /// The rest of [`Self::open_shared`] after a recovery.
    fn finish_open(be: Self, slot: Option<Live<V>>, repair: bool) -> Result<Self> {
        if !be.relock_shared() {
            return Err(Error::Busy {
                what: "store is being rewritten",
            });
        }
        if !repair && be.has_unhandled_pending()? {
            return Err(needs_recovery());
        }
        let mut live = match slot {
            Some(mut l) => {
                be.refresh(&mut l, true)?;
                l
            }
            None => be.shared.load(be.shared.open_main()?)?,
        };
        let cfg = &be.shared.cfg;
        // A controlled writer names the field ([`identity_changed`]).
        if !repair {
            check_identity(&live.index, cfg)?;
        }
        if live.index.store_uuid != cfg.store_uuid || live.index.genesis != cfg.genesis_anchor {
            return Err(Error::invalid("store id or genesis anchor differs from the config"));
        }
        // Whatever this handle sees from now on is durable: the names in
        // the directory and the bytes of the file.
        if repair {
            be.shared.vfs.sync_dir(&be.shared.dir)?;
            live.file.sync()?;
            live.durable = Some(live.index.txn);
        }
        *be.live() = Some(live);
        Ok(be)
    }

    /// What the locked recoveries of this handle did with a pending file:
    /// its open, a writer's start, or a maintenance session. A purge's
    /// rewrite renamed into place (directory synced) is kept over a later
    /// removal of another pending file.
    #[must_use]
    pub fn recovered(&self) -> Option<Recovered> {
        *self.recovered.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The purge rewrite a locked recovery of this handle renamed into
    /// place and synced, as it was renamed; kept with [`Self::recovered`].
    #[must_use]
    pub fn adopted(&self) -> Option<RenamedRewrite> {
        *self.adopted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note_recovered(&self, r: Recovered) {
        let mut g = self.recovered.lock().unwrap_or_else(PoisonError::into_inner);
        if r.purge_id.is_some() || g.is_none_or(|old| old.purge_id.is_none()) {
            *g = Some(r);
        }
    }

    /// File name of the rewrite pending file, for [`RewriteState::Rewriting`].
    #[must_use]
    pub fn pending_file_name(&self) -> String {
        format!("{}.{PENDING}", self.shared.name)
    }

    /// Checks the store file. Damage is [`Error::Corrupt`]. Checks the
    /// transaction the handle settled on, with the slot values it settled
    /// on, so concurrent commits cannot pull the target away.
    pub fn verify(&self, level: VerifyLevel) -> Result<VerifyReport> {
        let (file, ix) = {
            let mut g = self.live();
            let live = g.as_mut().ok_or_else(closed)?;
            self.refresh(live, true)?;
            (live.file.clone(), live.index.clone())
        };
        let sh = &self.shared;
        let settled = Superblock {
            txn: ix.txn,
            log_len: ix.log_len,
            generation: ix.generation,
            head_commit: ix.head.commit,
            db_root: ix.head.db_root,
            store_uuid: ix.store_uuid,
            genesis: ix.genesis,
            time_ms: ix.head.time_ms,
            head_frame: ix.head_frame,
            local_hash: ix.local_hash,
            source: ix.source,
        };
        let valid_slots = logfmt::read_slots(&*file)?.valid.len() as u8;
        let check = if level == VerifyLevel::Quick { Check::Crc } else { Check::Hashes };
        let empty = Index::empty(&settled);
        let out = logfmt::parse(&*file, sh.hasher(), &empty, ix.log_len, check);
        if let Some(e) = out.err {
            return Err(e);
        }
        if out.txns.last().map(|t| t.end) != Some(ix.log_len) {
            return Err(corrupt("log does not end at the committed length"));
        }
        if !logfmt::check_tail(&*file, &settled)? {
            return Err(corrupt("commit frame of the settled slot"));
        }
        let (mut index_file, mut derived_matches) = (None, None);
        if level != VerifyLevel::Quick {
            let cands = [settled];
            let Some((k, _)) = logfmt::choose(&*file, sh.hasher(), sh.decoder(), &empty, &out.txns, &cands)? else {
                return Err(corrupt("superblock does not match the log"));
            };
            if level == VerifyLevel::Full {
                let mut rebuilt = empty;
                for t in out.txns.iter().take(k) {
                    rebuilt.apply(t);
                }
                if !rebuilt.same_state(&ix) {
                    return Err(corrupt("open index differs from the log"));
                }
                index_file = Some(self.index_file_state(&file, &ix, &cands));
                if let Some(builder) = sh.cfg.derived.clone() {
                    let snap = LogSnap {
                        shared: sh.clone(),
                        file: file.clone(),
                        ix: ix.clone(),
                    };
                    let mut built = KvTables::new();
                    builder.rebuild(&snap, &mut |space, k, v| {
                        built.entry(space).or_default().insert(Bytes::from(k), Bytes::from(v));
                        Ok(())
                    })?;
                    let fixed = |t: &KvTables| -> KvTables {
                        t.iter()
                            .filter(|(space, _)| !builder.layout_free(**space))
                            .map(|(space, m)| (*space, m.clone()))
                            .collect()
                    };
                    derived_matches = Some(fixed(&built) == fixed(&ix.kv));
                }
            }
        }
        Ok(VerifyReport {
            generation: ix.generation,
            txn: ix.txn,
            log_bytes: ix.log_len,
            frames: out.frames,
            objects: ix.objects.len() as u64,
            valid_slots,
            index_file,
            derived_matches,
        })
    }

    fn index_file_state(&self, file: &V::File, ix: &Index, cands: &[Superblock]) -> IndexFileState {
        match self.shared.exists(VIDX) {
            Ok(true) => {}
            Ok(false) => return IndexFileState::Missing,
            Err(_) => return IndexFileState::Damaged,
        }
        match self.shared.read_vidx(file, cands) {
            None => IndexFileState::Damaged,
            Some((v, _)) if v.txn < ix.txn => IndexFileState::Behind,
            Some((v, _)) if v.same_state(ix) => IndexFileState::Current,
            Some(_) => IndexFileState::Damaged,
        }
    }

    fn live(&self) -> MutexGuard<'_, Option<Live<V>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Generation check by path, then catch-up with other writers. A reader
    /// may skip the work when the slots are byte-for-byte the ones its index
    /// was settled on; `strict` (writers, maintenance, verify) never skips.
    /// A sample that does not settle is taken again.
    fn refresh(&self, live: &mut Live<V>, strict: bool) -> Result<()> {
        let sh = &self.shared;
        // Only the private candidate handle can publish to this image.
        // Its base was fully checked and its own commits apply to Live.
        if sh.candidate {
            return Ok(());
        }
        for _ in 0..SAMPLE_TRIES {
            let probe = sh.open_main()?;
            let slots = logfmt::read_slots(&*probe)?;
            if !strict && !live.slots.is_empty() && slots.raw == live.slots {
                return Ok(());
            }
            let cands = match slots.candidates() {
                Ok(c) => c,
                Err(e @ Error::Unsupported { .. }) => return Err(e),
                Err(_) => continue,
            };
            let Some(first) = cands.first().copied() else { continue };
            // Another file under the path (generation or identity, the
            // genesis anchor included): its own index, which a writer's
            // identity check then judges.
            // A path's file never goes back behind this handle either: a
            // newest slot older than the index is another file too.
            let held = (live.index.generation, live.index.store_uuid, live.index.genesis);
            if (first.generation, first.store_uuid, first.genesis) != held || first.txn < live.index.txn {
                *live = sh.load(probe)?;
                return Ok(());
            }
            let to = cands.iter().map(|c| c.log_len).max().unwrap_or(0);
            let out = logfmt::parse(&*live.file, sh.hasher(), &live.index, to, Check::Hashes);
            match logfmt::choose(&*live.file, sh.hasher(), sh.decoder(), &live.index, &out.txns, &cands)? {
                // The newest slot under the path is not one this handle's
                // file reaches: a fork or a copy of the same identity is
                // there now. Never fall back to an older slot on the old
                // file (its writes would miss the path): the path's file and
                // its own index.
                Some((_, sb)) if sb != first => {
                    *live = sh.load(probe)?;
                    return Ok(());
                }
                Some((k, sb)) => {
                    if k > 0 {
                        let ix = Arc::make_mut(&mut live.index);
                        for t in out.txns.iter().take(k) {
                            ix.apply(t);
                        }
                        ix.adopt(&sb);
                    }
                    live.slots = if slots.newest_seen == Some(sb.txn) { slots.raw } else { Vec::new() };
                    // This file holds the path's log up to its newest slot
                    // (same chain), so a writer takes the file the path
                    // names now: a byte copy put under the path gets the
                    // writes, never a file already unlinked from it.
                    if strict {
                        live.file = probe;
                    }
                    return Ok(());
                }
                None => {
                    if let Some(Error::Io(e)) = out.err {
                        return Err(Error::Io(e));
                    }
                }
            }
        }
        Err(corrupt("superblock does not match the log"))
    }

    /// Makes the transaction the handle is about to build on durable, if
    /// this handle has not synced it itself.
    fn ensure_durable(&self, live: &mut Live<V>) -> Result<()> {
        if live.durable != Some(live.index.txn) {
            live.file.sync()?;
            live.durable = Some(live.index.txn);
        }
        Ok(())
    }

    fn current(&self) -> Result<(Arc<V::File>, Arc<Index>)> {
        let mut g = self.live();
        let live = g.as_mut().ok_or_else(closed)?;
        self.refresh(live, false)?;
        Ok((live.file.clone(), live.index.clone()))
    }

    fn snap(&self) -> Result<LogSnap<V>> {
        let (file, ix) = self.current()?;
        Ok(LogSnap {
            shared: self.shared.clone(),
            file,
            ix,
        })
    }

    /// The two lock files this handle locks are still the files at their
    /// names. A lock belongs to an open file: once someone removes the name
    /// (a writable directory is enough) the next opener makes a new file
    /// there and locks it beside this one, so neither lock excludes the
    /// other. Checked under the locks before a transaction starts, before
    /// its commit, and before a maintenance session or a rewrite goes on.
    fn check_held(&self) -> Result<()> {
        let sh = &*self.shared;
        if sh.vfs.still_names(&sh.path(LOCK), &self.writer)? && sh.vfs.still_names(&sh.path(OPEN), &self.open_lock)? {
            Ok(())
        } else {
            Err(Error::Busy {
                what: "a lock file of the store was removed or replaced while this handle held it; reopen the store",
            })
        }
    }

    /// Takes the shared open lock again; a few tries.
    fn relock_shared(&self) -> bool {
        for _ in 0..3 {
            if matches!(self.open_lock.try_lock_shared(), Ok(true)) {
                return true;
            }
            std::thread::yield_now();
        }
        false
    }

    /// The handle lost its shared open lock: it must not serve anything,
    /// since a rewrite may now replace the file under it.
    fn lose_lock(&self) {
        *self.live() = None;
    }

    /// Trades the shared open lock for the exclusive one, if no other
    /// handle has the store open. If the shared lock cannot be taken back,
    /// the handle closes and the error is [`Error::Busy`].
    fn upgrade(&self) -> Result<bool> {
        self.open_lock.unlock()?;
        match self.open_lock.try_lock() {
            Ok(true) => Ok(true),
            other => {
                if !self.relock_shared() {
                    self.lose_lock();
                    return Err(Error::Busy {
                        what: "lost the shared open lock; reopen the store",
                    });
                }
                other.map_err(Error::Io)
            }
        }
    }

    /// Back from exclusive to shared; closes the handle if that fails.
    fn downgrade(&self) {
        let _ = self.open_lock.unlock();
        if !self.relock_shared() {
            self.lose_lock();
        }
    }

    /// Finishes or discards a rewrite left by a crash ([`PendingFile`]):
    /// a purge's usable rewrite is renamed into place; anything else is
    /// what `compact::pending_action` says under the locks (removed). The
    /// caller holds the writer lock and the exclusive open lock. What it
    /// did; `None` when there was no pending file or it stayed (its rename
    /// or removal failed; the next locked open tries again).
    ///
    /// While the purge in progress is bound to a Git plan, an automatic
    /// recovery (`gate` `None`) keeps the pending file, whatever it is, and
    /// refuses ([`git_resume_required`]); the Git resume's handle keeps it
    /// without refusing. Only `gate` (the Git resume, under its maintenance
    /// locks) renames such a purge's rewrite, after the file is synced and
    /// judged and immediately before the rename; an error of `gate` keeps
    /// the file. With rename evidence, only the file that matches the
    /// evidence is renamed, and no file is removed.
    fn resolve_pending(&self, slot: &mut Option<Live<V>>) -> Result<Option<Recovered>> {
        // A controlled handle never touches a Git candidate; a repairing
        // one keeps it for a bound purge and removes an orphan.
        if self.repair {
            self.resolve_pending_as(slot, PENDING_GIT, None)?;
        }
        self.resolve_pending_as(slot, PENDING, None)
    }

    fn has_unhandled_pending(&self) -> Result<bool> {
        Ok(self.shared.exists(PENDING)? || (!self.git_resume && self.shared.exists(PENDING_GIT)?))
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_pending_as(&self, slot: &mut Option<Live<V>>, file: &str, gate: Option<&mut dyn FnMut() -> Result<()>>) -> Result<Option<Recovered>> {
        let sh = &self.shared;
        let git_file = file == PENDING_GIT;
        let pending = sh.path(file);
        let pf = match sh.vfs.open(&pending, OpenMode::ReadWrite) {
            Ok(f) => Arc::new(f),
            Err(e) if not_found(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let cur = match slot.take() {
            Some(mut l) => {
                if let Err(e) = self.refresh(&mut l, true) {
                    *slot = Some(l);
                    return Err(e);
                }
                l
            }
            None => sh.load(sh.open_main()?)?,
        };
        let cfg = &sh.cfg;
        if cur.index.store_uuid != cfg.store_uuid || cur.index.genesis != cfg.genesis_anchor {
            *slot = Some(cur);
            return Err(Error::invalid("store id or genesis anchor differs from the config"));
        }
        // The durable masking-phase record of the purge in progress says
        // whether it is bound to a Git plan; if unreadable, the file is kept.
        // The view is dropped at once: no handle of the main file may stay
        // open across its rename (Windows refuses to replace an open file).
        let snap = LogSnap { shared: sh.clone(), file: cur.file.clone(), ix: cur.index.clone() };
        let bound = super::purge_bound(&snap, git_file);
        drop(snap);
        let bound = match bound {
            Ok(b) => b,
            Err(e) => {
                *slot = Some(cur);
                return Err(e);
            }
        };
        match (gate.is_some(), bound) {
            (false, true) if !self.git_resume => {
                *slot = Some(cur);
                return Err(git_resume_required());
            }
            (false, _) if self.git_resume => {
                *slot = Some(cur);
                return Ok(None);
            }
            (true, false) => {
                *slot = Some(cur);
                return Ok(None);
            }
            // A Git candidate with no bound purge in progress is no usable
            // rewrite of anything this build or an older one renames.
            (false, false) if git_file => {
                drop(pf);
                *slot = Some(cur);
                if self.expect.is_none() && sh.vfs.remove(&pending).is_ok() {
                    let _ = sh.vfs.sync_dir(&sh.dir);
                }
                return Ok(None);
            }
            _ => {}
        }
        // Only a file that is certainly no complete rewrite is unreadable;
        // an I/O error keeps it for the next locked recovery.
        let (kind, pending_ix) = match sh.load_as(pf.clone(), false) {
            Ok(p) => (judge_pending(&cur.index, &p.index, sh.hasher()), Some(p.index)),
            Err(e) if undecided(&e) => {
                *slot = Some(cur);
                return Err(e);
            }
            Err(_) => (PendingFile::Unreadable, None),
        };
        // A resume carrying rename evidence renames only the file that
        // matches the evidence (store, genesis, generation, source, head,
        // local state, and its purge) and removes no other: the file stays
        // for the resume to judge, and for a resume of its own purge.
        if let Some(ev) = self.expect {
            let same = matches!(kind, PendingFile::Purge { purge_id, .. } if purge_id == ev.purge_id)
                && pending_ix.as_ref().is_some_and(|p| is_renamed(p, &ev));
            if !same {
                *slot = Some(cur);
                return Ok(None);
            }
        }
        let PendingFile::Purge { purge_id, generation } = kind else {
            use crate::compact::{Gate, PendingAction, pending_action};
            let generation = cur.index.generation;
            drop(pf);
            *slot = Some(cur);
            let removed = match pending_action(Gate::Locked, kind.kind()) {
                PendingAction::Discard => {
                    let removed = sh.vfs.remove(&pending).is_ok();
                    let _ = sh.vfs.sync_dir(&sh.dir);
                    removed
                }
                PendingAction::Leave | PendingAction::Nothing => false,
            };
            let r = removed.then_some(Recovered { purge_id: None, generation, head: None });
            if let Some(r) = r {
                self.note_recovered(r);
            }
            return Ok(r);
        };
        let Some(p) = pending_ix else {
            *slot = Some(cur);
            return Err(corrupt("the pending purge has no index"));
        };
        let prepared = (|| {
            check_disk_mark_table(sh, &cur.file, &cur.index)?;
            if pf.len()? != p.log_len {
                return Err(corrupt("the pending purge has bytes outside its committed log"));
            }
            // The bytes may only be in the cache of a process that died
            // before its sync. Make them durable before publishing them.
            pf.sync()?;
            let image = hash_copy(&*pf, None)?;
            if image.0 != p.log_len {
                return Err(corrupt("the pending purge has bytes outside its committed log"));
            }
            sh.clear_rewrite_index(&mut |_| {}, true)?;
            Ok(image)
        })();
        let image = match prepared {
            Ok(i) => i,
            Err(e) => {
                *slot = Some(cur);
                return Err(e);
            }
        };
        // Re-check the Git source before the final image check and rename; a
        // drift keeps the synced file as it is.
        if let Some(gate) = gate
            && let Err(e) = gate()
        {
            *slot = Some(cur);
            return Err(e);
        }
        drop(pf);
        // Re-verify the candidate at its path immediately before rename so an
        // external replacement during index removal or `gate` cannot overwrite
        // `.vlog`.
        let final_check = (|| {
            let f = sh.vfs.open(&pending, OpenMode::ReadOnly)?;
            if f.len()? != image.0 || hash_copy(&f, None)? != image {
                return Err(corrupt("the rewrite on disk is not the one verified"));
            }
            Ok(())
        })();
        if let Err(e) = final_check {
            *slot = Some(cur);
            return Err(e);
        }
        drop(cur);
        if sh.vfs.rename(&pending, &sh.path(VLOG)).is_err() {
            *slot = Some(sh.load(sh.open_main()?)?);
            return Ok(None);
        }
        let r = Recovered {
            purge_id: Some(purge_id),
            generation,
            head: Some(p.head),
        };
        let renamed = Some(RenamedRewrite {
            purge_id,
            store_uuid: p.store_uuid,
            genesis: p.genesis,
            source: p.source.unwrap_or((p.generation.saturating_sub(1), p.txn.saturating_sub(1))),
            generation: p.generation,
            head: p.head,
            local_hash: p.local_hash,
        });
        // Until the directory sync succeeds the handle stays closed, and
        // the purge is not reported finished.
        if let Err(e) = sh.vfs.sync_dir(&sh.dir) {
            return Err(interrupted(r, renamed, false, e.into()));
        }
        let mut l = sh.open_main().and_then(|f| sh.load(f)).map_err(|e| interrupted(r, renamed, true, e))?;
        // The file read back is the one renamed, or the rename is
        // contradicted (an invariant fault, never a success). Record the
        // recovery only after that check: a contradicted rename must not
        // stay on the handle for a later session to report as finished.
        let read_back = hash_copy(&*l.file, None).map_err(|e| interrupted(r, renamed, true, e.into()))?;
        if renamed.is_none_or(|n| !is_renamed(&l.index, &n)) || read_back != image {
            return Err(interrupted(r, renamed, true, corrupt("the reopened file is not the renamed rewrite")));
        }
        self.note_recovered(r);
        if let Some(n) = renamed {
            *self.adopted.lock().unwrap_or_else(PoisonError::into_inner) = Some(n);
        }
        match sh.write_vidx(&l.index) {
            Ok(tail) => l.vidx = Some(tail),
            Err(_) => {
                let _ = sh.remove_if_exists(VIDX);
            }
        }
        *slot = Some(l);
        Ok(Some(r))
    }

    fn start(&self, class: WriteClass, budget: SpaceBudget, maintenance: bool) -> Result<LogTxn<'_, V>> {
        let (file, base) = self.locked_base(maintenance, false)?;
        self.shared.limits(&base.local).admit(base.log_len, 0, 0, class, budget)?;
        Ok(self.txn_on(file, base, class, budget, maintenance))
    }

    /// The pinned base of a transaction under the writer lock, before any
    /// admission: the pending-file rule, the refresh, and the identity check
    /// [`Self::start`] makes. `durable`: the base is first made durable when
    /// this handle has not synced it itself (a repairing handle always does
    /// this), so nothing is decided on bytes a crash may still take back.
    fn locked_base(&self, maintenance: bool, durable: bool) -> Result<(Arc<V::File>, Arc<Index>)> {
        self.check_held()?;
        // A kept Git candidate stops a controlled writer's ordinary
        // transactions too; the purge's own maintenance continues it.
        if !self.repair && (self.shared.exists(PENDING)? || (!maintenance && self.shared.exists(PENDING_GIT)?)) {
            return Err(needs_recovery());
        }
        if !maintenance && (self.shared.exists(PENDING)? || self.shared.exists(PENDING_GIT)?) && self.upgrade()? {
            let r = {
                let mut g = self.live();
                self.resolve_pending(&mut g)
            };
            self.downgrade();
            r?;
        }
        let (file, base) = {
            let mut g = self.live();
            let live = g.as_mut().ok_or_else(closed)?;
            self.refresh(live, true)?;
            if self.repair || durable {
                self.ensure_durable(live)?;
            }
            (live.file.clone(), live.index.clone())
        };
        // The refresh above may have followed the path to another file:
        // under the writer lock, before admission, the store it reads must
        // still be the one the handle was opened and verified on.
        check_identity(&base, &self.shared.cfg)?;
        Ok((file, base))
    }

    fn txn_on(&self, file: Arc<V::File>, base: Arc<Index>, class: WriteClass, budget: SpaceBudget, maintenance: bool) -> LogTxn<'_, V> {
        LogTxn {
            be: self,
            file,
            head: base.head,
            local: (*base.local).clone(),
            base,
            local_dirty: false,
            objects: BTreeMap::new(),
            order: Vec::new(),
            kv: BTreeMap::new(),
            steps: Vec::new(),
            class,
            budget,
            spent: 0,
            maintenance,
            serial: super::next_origin(),
            #[cfg(feature = "fault-injection")]
            locked_at: None,
        }
    }

    /// Acquires the writer lock and pins the base under it without admission
    /// yet ([`PlannedTxn`]). The caller reads the base, decides whether
    /// anything is to be written at all, and only then admits a class and a
    /// budget on the same base under the same lock ([`PlannedTxn::admit`]);
    /// dropping the plan releases the lock without touching any allowance.
    /// The pending-file rule, the refresh, and the identity check are those
    /// of [`Backend::begin`]; the pinned base is made durable first when
    /// this handle has not synced it: a decision that nothing is to be
    /// written (`Unchanged`) never rests on a commit whose last sync failed
    /// and that a power loss may undo.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`] when another writer holds the lock; the errors of
    /// [`Backend::begin`] before its admission; I/O when the sync fails.
    #[cfg(feature = "admin")]
    pub(crate) fn begin_planned(&mut self) -> Result<PlannedTxn<'_, V>> {
        if !self.writer.try_lock()? {
            return Err(Error::Locked);
        }
        match self.locked_base(false, true) {
            Ok((file, base)) => {
                let budget = SpaceBudget { write_bytes: 0, growth_bytes: 0, rewrite_bytes: 0, emergency: false };
                #[cfg_attr(not(feature = "fault-injection"), allow(unused_mut))]
                let mut txn = self.txn_on(file, base, WriteClass::Normal, budget, false);
                #[cfg(feature = "fault-injection")]
                {
                    txn.locked_at = Some(std::time::Instant::now());
                }
                Ok(PlannedTxn { txn })
            }
            Err(e) => {
                let _ = self.writer.unlock();
                Err(e)
            }
        }
    }

    /// Bounded follow-up check after this handle's commit returned
    /// [`Error::CommitUncertain`] with `id`: under the writer lock the store
    /// under the path is read again, its newest state synced (the sync the
    /// commit lost), and only then is the commit sought by its whole
    /// identity ([`super::commit_landed`]). Only when the commit is both
    /// durable and the one of `id` does `then` run, on that same synced base
    /// under that same lock: what the caller answers with (the rows in
    /// force, the head of its receipt) is read from the base the identity
    /// was found on, never from a later writer's commit that a power loss
    /// may still undo. `None` when the commit is not found; any step that
    /// fails is an error and the outcome stays unknown.
    ///
    /// # Errors
    ///
    /// [`Error::Locked`]; the errors of [`Self::begin_planned`], the sync's
    /// included; those of `then`.
    #[cfg(feature = "admin")]
    pub(crate) fn confirm_commit<T>(
        &mut self, id: &crate::error::CommitIdentity, then: impl FnOnce(&dyn BackendRead) -> Result<T>,
    ) -> Result<Option<T>> {
        let meta = self.meta();
        let planned = self.begin_planned()?;
        if !super::commit_landed(&meta, planned.read(), id)? {
            return Ok(None);
        }
        then(planned.read()).map(Some)
    }

    fn rewrite_now(&self, plan: &RewritePlan, walker: &dyn ObjectWalker, gate: Option<&mut dyn FnMut() -> Result<()>>) -> Result<RewriteReport> {
        self.wrote_candidate.store(false, Ordering::Relaxed);
        let p = self.prepare_rewrite(plan, walker, gate.is_some())?;
        let RewritePurpose::Purge { purge_id } = plan.purpose else {
            return self.publish_rewrite(&p, &mut |_| {}, gate);
        };
        // A failure after the rename of a purge's rewrite reports what was
        // renamed and whether the directory sync after it succeeded.
        let (mut renamed, mut synced) = (false, false);
        let out = self.publish_rewrite(
            &p,
            &mut |step| match step {
                Published::Step(LockStep::RewriteRenamed) => renamed = true,
                Published::Step(LockStep::RewriteDirSynced) => synced = true,
                _ => {}
            },
            gate,
        );
        match out {
            Err(e) if renamed => {
                let generation = p.source.generation.saturating_add(1);
                let evidence = RenamedRewrite {
                    purge_id,
                    store_uuid: p.source.store_uuid,
                    genesis: self.shared.cfg.genesis_anchor,
                    source: (p.source.generation, p.source.txn),
                    generation,
                    head: p.head,
                    local_hash: p.local_hash,
                };
                Err(interrupted(
                    Recovered { purge_id: Some(purge_id), generation, head: Some(p.head) },
                    Some(evidence),
                    synced,
                    e,
                ))
            }
            other => other,
        }
    }

    /// Checks `plan` under the locks and writes and syncs
    /// `<name>.rewrite-pending`; a failure removes what it was writing. The
    /// caller holds the writer lock and the exclusive open lock. The
    /// rewrite of a Git-bound purge is refused unless `gated` (its publish
    /// then runs the Git check before the rename).
    fn prepare_rewrite(&self, plan: &RewritePlan, walker: &dyn ObjectWalker, gated: bool) -> Result<PreparedRewrite> {
        let sh = &self.shared;
        let mut g = self.live();
        let live = g.as_mut().ok_or_else(closed)?;
        self.refresh(live, true)?;
        let (file, ix) = (live.file.clone(), live.index.clone());
        check_identity(&ix, &sh.cfg)?;
        let snap = LogSnap {
            shared: sh.clone(),
            file: file.clone(),
            ix: ix.clone(),
        };
        let closure = reachable(&snap, walker)?;
        let identity = StoreIdentity {
            store_uuid: ix.store_uuid,
            generation: ix.generation,
            txn: ix.txn,
        };
        check_rewrite_plan(plan, &identity, &ix.head, &ix.local, &ix.local_hash, &closure)?;
        let purge = matches!(plan.purpose, RewritePurpose::Purge { .. });
        if purge {
            check_disk_mark_table(sh, &file, &ix)?;
            if !gated && super::purge_bound(&snap, false)? {
                return Err(git_resume_required());
            }
        }
        if sh.exists(PENDING_GIT)? {
            return Err(candidate_kept());
        }
        let mut keep = closure;
        let (new_txn, new_local, new_local_hash, new_local_bytes) = if purge {
            let mut l = (*ix.local).clone();
            l.rewrite = RewriteState::None;
            // Record in the new file which purge it finished and which file
            // it was copied from, so a later process can identify this
            // renamed file under its locks.
            if let RewritePurpose::Purge { purge_id } = plan.purpose {
                mark_purge_done(&mut l, &purge_id, ix.generation, ix.txn);
            }
            let b = l.encode();
            let h = sh.hasher().full(ObjKind::LOCAL_STATE, &b)?;
            (ix.txn + 1, l, h, Some(b))
        } else {
            keep.insert(ix.local_hash);
            if let Some(proven) = proven_purge_mark(sh, &file, &ix)? {
                keep.insert(proven.publish_local);
            }
            (ix.txn, (*ix.local).clone(), ix.local_hash, None)
        };
        let new_head = Head { txn: new_txn, ..ix.head };
        let mut log: Vec<_> = ix.log.iter().map(|(_, rec)| *rec).collect();
        if purge {
            log.push(StepRecord {
                id: StepId { txn: new_txn, index: 0 },
                kind: StepKind::Publish,
                head: new_head,
                local_hash: new_local_hash,
                digest: TxnDigest::new(new_txn).finish(&new_head, &new_local_hash),
            });
        }
        let kv = match sh.cfg.derived.clone() {
            Some(builder) => {
                let view = NewView {
                    snap: &snap,
                    keep: &keep,
                    head: new_head,
                    local: &new_local,
                    local_hash: new_local_hash,
                    local_bytes: new_local_bytes.as_deref(),
                    log: &log,
                };
                let mut fresh = KvTables::new();
                builder.rebuild(&view, &mut |space, k, v| {
                    check_kv_write(space, k, Some(v), &sh.cfg.upper)?;
                    fresh.entry(space).or_default().insert(Bytes::from(k), Bytes::from(v));
                    Ok(())
                })?;
                fresh
            }
            None => ix.kv.clone(),
        };
        drop(snap);
        // A Git-bound purge's new file has its own name; one kept there (a
        // drift, or evidence that did not match) is never written over: only
        // the Git resume's judgement adopts or removes it.
        let name = if gated { PENDING_GIT } else { PENDING };
        if !gated {
            sh.remove_if_exists(PENDING)?;
        }
        let pending = sh.path(name);
        let target = NewFile {
            txn: new_txn,
            head: new_head,
            local_hash: new_local_hash,
            local_bytes: new_local_bytes.as_deref(),
        };
        let written = self.write_pending(&pending, &file, &ix, &keep, &target, &kv, &log);
        let WrittenPending { end, kept, image } = match written {
            Ok(v) => v,
            Err(e) => {
                if !gated || !matches!(&e, Error::Io(io) if io.kind() == io::ErrorKind::AlreadyExists) {
                    let _ = sh.vfs.remove(&pending);
                    let _ = sh.vfs.sync_dir(&sh.dir);
                }
                return Err(e);
            }
        };
        Ok(PreparedRewrite {
            source: identity,
            end,
            kept,
            dropped: (ix.objects.len() as u64).saturating_sub(kept),
            bytes_before: ix.log_len,
            head: new_head,
            local_hash: new_local_hash,
            image,
            git: gated,
        })
    }

    /// Publishes a prepared rewrite: removes the old `.vidx`, closes the
    /// data handle, renames the pending file over `.vlog`, syncs the
    /// directory, and reopens and checks the new file; `step` hears the
    /// removal of `.vidx`, that the rename is called, and each of the last
    /// three done. The caller holds both locks. A purge's synced new file is
    /// first checked to match, byte for byte, the image written (an error
    /// keeps it); `gate` runs after the index files are removed, immediately
    /// before the rename; its error keeps the written rewrite as the pending
    /// file.
    fn publish_rewrite(&self, p: &PreparedRewrite, step: &mut dyn FnMut(Published), gate: Option<&mut dyn FnMut() -> Result<()>>) -> Result<RewriteReport> {
        let sh = &self.shared;
        let pending = sh.path(p.file());
        let mut g = self.live();
        if g.as_ref().map(|l| identity_of(&l.index)) != Some(p.source) {
            let _ = sh.vfs.remove(&pending);
            return Err(Error::Stale);
        }
        // Another opener may hold a lock of its own beside this session's
        // ([`Self::check_held`]): nothing is published then.
        if let Err(e) = self.check_held() {
            if !p.git {
                let _ = sh.vfs.remove(&pending);
            } else {
                self.wrote_candidate.store(true, Ordering::Relaxed);
            }
            return Err(e);
        }
        // The old generation's index must not outlive a purge: remove it
        // (and any temporary) before the new file is published.
        if let Err(e) = sh.clear_rewrite_index(step, p.image.is_some()) {
            if !p.git {
                let _ = sh.vfs.remove(&pending);
            } else {
                // The Git candidate was synced and is left in place.
                self.wrote_candidate.store(true, Ordering::Relaxed);
            }
            return Err(e);
        }
        // Check the Git source before the final image check and rename.
        // The candidate is already written and synced; a refusal keeps it.
        if let Some(gate) = gate
            && let Err(e) = gate()
        {
            self.wrote_candidate.store(true, Ordering::Relaxed);
            return Err(e);
        }
        // Final check immediately before rename so an external replacement
        // during index removal or `gate` cannot overwrite `.vlog`.
        if let Some(image) = p.image {
            let checked = (|| {
                let f = sh.vfs.open(&pending, OpenMode::ReadOnly)?;
                if f.len()? != image.0 || hash_copy(&f, None)? != image {
                    return Err(corrupt("the rewrite on disk is not the one written"));
                }
                Ok(())
            })();
            if let Err(e) = checked {
                self.wrote_candidate.store(true, Ordering::Relaxed);
                return Err(e);
            }
        }
        *g = None;
        step(Published::RenameTried);
        if let Err(e) = sh.vfs.rename(&pending, &sh.path(VLOG)) {
            self.wrote_candidate.store(true, Ordering::Relaxed);
            *g = Some(sh.load(sh.open_main()?)?);
            return Err(e.into());
        }
        step(Published::Step(LockStep::RewriteRenamed));
        // Whether the rename survives power loss is unknown until the
        // directory sync succeeds; until then the handle stays closed and a
        // reopen syncs the directory before serving anything.
        sh.vfs.sync_dir(&sh.dir)?;
        step(Published::Step(LockStep::RewriteDirSynced));
        let mut l = sh.load(sh.open_main()?)?;
        let next = p.source.generation.checked_add(1);
        // Verify the full identity of the file written (and a purge's exact
        // image), not only its counters: another valid rewrite with the same
        // generation and source is a contradiction too.
        let ix = &l.index;
        if Some(ix.generation) != next
            || ix.source != Some((p.source.generation, p.source.txn))
            || ix.store_uuid != p.source.store_uuid
            || ix.genesis != sh.cfg.genesis_anchor
            || ix.txn != p.head.txn
            || ix.head != p.head
            || ix.local_hash != p.local_hash
        {
            return Err(corrupt("the reopened file is not the rewrite"));
        }
        if let Some(image) = p.image
            && hash_copy(&*l.file, None)? != image
        {
            return Err(corrupt("the reopened file is not the rewrite"));
        }
        l.durable = Some(l.index.txn);
        let new_ix = l.index.clone();
        *g = Some(l);
        drop(g);
        step(Published::Step(LockStep::RewriteReopened));
        match sh.write_vidx(&new_ix) {
            Ok(tail) => {
                let mut g = self.live();
                if let Some(l) = g.as_mut()
                    && Arc::ptr_eq(&l.index, &new_ix)
                {
                    l.vidx = Some(tail);
                }
            }
            Err(_) => {
                let _ = sh.remove_if_exists(VIDX);
            }
        }
        Ok(RewriteReport {
            generation: new_ix.generation,
            objects_kept: p.kept,
            objects_dropped: p.dropped,
            bytes_before: p.bytes_before,
            bytes_after: p.end,
            head: new_ix.head,
        })
    }

    /// Writes the pending file and syncs it. Returns its committed length,
    /// the number of objects copied, and for a purge the written image hash.
    #[allow(clippy::too_many_arguments)]
    fn write_pending(
        &self,
        path: &Path,
        old: &V::File,
        ix: &Index,
        keep: &BTreeSet<Hash>,
        target: &NewFile<'_>,
        kv: &KvTables,
        log: &[StepRecord],
    ) -> Result<WrittenPending> {
        let sh = &self.shared;
        let f = sh.vfs.open(path, OpenMode::CreateNew)?;
        let mut w = FrameWriter {
            f: &f,
            pos: LOG_START,
            buf: Vec::new(),
            crcs: Vec::new(),
        };
        let mut kept = 0u64;
        for h in keep {
            let Some(loc) = ix.objects.get(h) else { continue };
            let bytes = read_object(old, loc, h, sh.hasher())?;
            w.frame(loc.kind.0, codec_of(loc.repr), &h.0, &bytes)?;
            kept += 1;
        }
        if let Some(b) = target.local_bytes {
            w.frame(ObjKind::LOCAL_STATE.0, 0, &target.local_hash.0, b)?;
            kept += 1;
        }
        for c in logfmt::log_chunks(log) {
            w.frame(0, META_LOG, &[], &c)?;
        }
        let mut ch = KvChunker::new();
        for (space, m) in kv {
            for (k, v) in m.iter() {
                ch.push(*space, k, Some(v));
            }
        }
        for c in ch.finish() {
            w.frame(0, META_KV, &[], &c)?;
        }
        let rec = CommitRec {
            txn: target.txn,
            first_frame: LOG_START,
            frames: w.crcs.len() as u32,
            chain: chain_crc(&w.crcs),
            checkpoint: true,
            head: target.head,
            local_hash: target.local_hash,
            digest: Hash::ZERO,
            steps: Vec::new(),
        };
        let head_frame = w.pos + w.buf.len() as u64;
        put_commit_frame(&mut w.buf, w.pos, &rec);
        w.flush()?;
        let end = w.pos;
        let sb = Superblock {
            txn: target.txn,
            log_len: end,
            generation: ix.generation + 1,
            head_commit: target.head.commit,
            db_root: target.head.db_root,
            store_uuid: ix.store_uuid,
            genesis: ix.genesis,
            time_ms: target.head.time_ms,
            head_frame,
            local_hash: target.local_hash,
            source: Some((ix.generation, ix.txn)),
        };
        f.write_at(&slot_bytes(&sb), slot_offset(target.txn))?;
        f.sync().map_err(pending_sync_failed)?;
        // Keep the expected image on the handle that wrote it. A later
        // path open is only a comparison, never the source of that proof.
        let image = if target.local_bytes.is_some() {
            let image = hash_copy(&f, None)?;
            if image.0 != end {
                return Err(corrupt("the newly written purge has bytes outside its committed log"));
            }
            Some(image)
        } else {
            None
        };
        Ok(WrittenPending { end, kept, image })
    }
}

struct WrittenPending {
    end: u64,
    kept: u64,
    image: Option<(u64, Hash)>,
}

/// What publishing a prepared rewrite got done, as it happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Published {
    /// The old `.vidx` was removed.
    IndexRemoved,
    /// The rename is called next (it may still fail).
    RenameTried,
    /// A step of [`LockedStore::steps`].
    Step(LockStep),
}

/// What the last [`LockedStore::finish_rewrite`] did before its rename.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenameTrace {
    /// The old `.vidx` was removed.
    pub index_removed: bool,
    /// The rename was called: before it, a failure leaves the old file in
    /// force for certain.
    pub rename_tried: bool,
}

/// A rewrite written and synced as `<name>.rewrite-pending`, not renamed.
#[derive(Clone, Copy, Debug)]
struct PreparedRewrite {
    /// The main file it was copied from.
    source: StoreIdentity,
    /// Its committed length.
    end: u64,
    /// Objects copied.
    kept: u64,
    /// Objects left behind.
    dropped: u64,
    /// Committed length of the source.
    bytes_before: u64,
    /// Head the new file commits.
    head: Head,
    /// Hash of its local state.
    local_hash: Hash,
    /// A purge's rewrite: the length and SHA-256 of the file written, to
    /// verify the file read back after the rename against.
    image: Option<(u64, Hash)>,
    /// Written as `<name>.rewrite-pending-git` for a Git-bound purge.
    git: bool,
}

impl PreparedRewrite {
    fn file(&self) -> &'static str {
        if self.git { PENDING_GIT } else { PENDING }
    }
}

fn identity_of(ix: &Index) -> StoreIdentity {
    StoreIdentity {
        store_uuid: ix.store_uuid,
        generation: ix.generation,
        txn: ix.txn,
    }
}

struct NewFile<'a> {
    txn: u64,
    head: Head,
    local_hash: Hash,
    local_bytes: Option<&'a [u8]>,
}

struct FrameWriter<'f, F: ?Sized> {
    f: &'f F,
    pos: u64,
    buf: Vec<u8>,
    crcs: Vec<u32>,
}

impl<F: VfsFile + ?Sized> FrameWriter<'_, F> {
    /// Appends a frame of the transaction's chain.
    fn frame(&mut self, kind: u8, codec: u8, prefix: &[u8], content: &[u8]) -> io::Result<()> {
        let crc = put_frame(&mut self.buf, kind, codec, prefix, content);
        self.crcs.push(crc);
        if self.buf.len() >= WRITE_CHUNK {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.f.write_at(&self.buf, self.pos)?;
            self.pos += self.buf.len() as u64;
            self.buf.clear();
        }
        Ok(())
    }
}

impl<V: Vfs> ReadStore for LogBackend<V> {
    fn meta(&self) -> StoreMeta {
        let g = self.live();
        let cfg = &self.shared.cfg;
        let (generation, store_uuid, genesis_anchor) = g.as_ref().map_or((0, cfg.store_uuid, cfg.genesis_anchor), |l| {
            (l.index.generation, l.index.store_uuid, l.index.genesis)
        });
        StoreMeta {
            store_uuid,
            generation,
            genesis_anchor,
            kind: BackendKind::Log,
            format: logfmt::FORMAT,
        }
    }

    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        Ok(Box::new(self.snap()?))
    }

    fn space(&self) -> Result<SpaceReport> {
        let (_, ix) = self.current()?;
        Ok(self.shared.limits(&ix.local).report(ix.log_len, 0))
    }

    fn estimate(&self, c: &ChangeSize) -> Result<SpaceBudget> {
        let used = self.live().as_ref().map_or(0, |l| l.index.log_len);
        Ok(estimate_change(c, used))
    }

    fn configured_limits(&self) -> SpaceLimits {
        self.shared.cfg.limits
    }
}

impl<V: Vfs> Backend for LogBackend<V> {
    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>> {
        if !self.writer.try_lock()? {
            return Err(Error::Locked);
        }
        match self.start(class, budget, false) {
            Ok(t) => Ok(Box::new(t)),
            Err(e) => {
                let _ = self.writer.unlock();
                Err(e)
            }
        }
    }

    fn maintain(&mut self) -> Result<Box<dyn Maintenance + '_>> {
        if self.shared.candidate {
            return Err(Error::invalid("a CI candidate cannot rewrite its base"));
        }
        if self.live().is_none() {
            return Err(closed());
        }
        if !self.upgrade()? {
            return Err(Error::Busy {
                what: "open by another process",
            });
        }
        match self.writer.try_lock() {
            Ok(true) => {}
            other => {
                self.downgrade();
                return Err(match other {
                    Err(e) => Error::Io(e),
                    Ok(_) => Error::Locked,
                });
            }
        }
        let m = LogMaint { be: &*self, session_recovered: std::cell::Cell::new(None) };
        m.be.check_held()?;
        // A controlled handle never finishes or removes a pending file;
        // explicit resume owns that recovery.
        if !m.be.repair && m.be.has_unhandled_pending()? {
            return Err(needs_recovery());
        }
        {
            let mut g = m.be.live();
            let adopted = m.be.resolve_pending(&mut g)?.filter(|r| r.purge_id.is_some());
            let ready = g.as_mut().ok_or_else(closed).and_then(|live| {
                m.be.refresh(live, true)?;
                m.be.ensure_durable(live)
            });
            // A purge's rewrite renamed into place above is durable: a later
            // failure carries it.
            if let Err(e) = ready {
                return Err(match adopted {
                    Some(r) => interrupted(r, m.be.adopted(), true, e),
                    None => e,
                });
            }
            if let Some(r) = adopted {
                m.session_recovered.set(Some(r));
            }
        }
        Ok(Box::new(m))
    }
}

/// The worst-case budget of `c` on a log of `used` committed bytes.
fn estimate_change(c: &ChangeSize, used: u64) -> SpaceBudget {
    let hdr = HDR as u64;
    let objects = c.objects.saturating_mul(hdr).saturating_add(c.object_bytes);
    let kv_body = c.kv_entries.saturating_mul(KV_OP_MAX as u64).saturating_add(c.kv_bytes);
    let kv_frames = if c.kv_entries == 0 {
        0
    } else {
        (kv_body / FRAME_TARGET as u64 + 1).saturating_mul(hdr)
    };
    let local = if c.local_changes { hdr + MAX_LOCAL_STATE_LEN as u64 } else { 0 };
    // `commit` with a new head adds a step of its own; the commit frame is
    // padded to the next sector.
    let commit = (hdr + COMMIT_FIXED as u64 + SECTOR - 1)
        .saturating_add(c.steps.saturating_add(1).saturating_mul(STEP_LEN as u64));
    let total = objects
        .saturating_add(kv_body)
        .saturating_add(kv_frames)
        .saturating_add(local)
        .saturating_add(commit);
    SpaceBudget {
        write_bytes: total,
        growth_bytes: total,
        rewrite_bytes: used,
        emergency: false,
    }
}

impl<V: Vfs> Drop for LogBackend<V> {
    fn drop(&mut self) {
        *self.live() = None;
    }
}

// ---------------------------------------------------------------- maintenance

struct LogMaint<'a, V: Vfs> {
    be: &'a LogBackend<V>,
    /// A purge rewrite this session renamed and read back. Not an earlier
    /// recovery stored on the handle.
    session_recovered: std::cell::Cell<Option<Recovered>>,
}

impl<V: Vfs> Drop for LogMaint<'_, V> {
    fn drop(&mut self) {
        let _ = self.be.writer.unlock();
        self.be.downgrade();
    }
}

impl<V: Vfs> Maintenance for LogMaint<'_, V> {
    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        Ok(Box::new(self.be.snap()?))
    }

    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>> {
        Ok(Box::new(self.be.start(class, budget, true)?))
    }

    fn rewrite(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker) -> Result<RewriteReport> {
        self.be.rewrite_now(plan, walker, None)
    }

    fn rewrite_bound(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker, gate: &mut super::BoundGate<'_>) -> Result<RewriteReport> {
        self.be.rewrite_now(plan, walker, Some(&mut || gate.check()))
    }

    fn rewrite_kept_candidate(&self) -> bool {
        self.be.wrote_candidate.load(Ordering::Relaxed)
    }

    fn last_recovered(&self) -> Option<Recovered> {
        self.session_recovered.get()
    }

    fn adopt_bound_pending(&mut self, gate: &mut super::BoundGate<'_>) -> Result<Option<Recovered>> {
        let mut g = self.be.live();
        let out = self.be.resolve_pending_as(&mut g, PENDING_GIT, Some(&mut || gate.check()))?;
        if let Some(r) = out.filter(|r| r.purge_id.is_some()) {
            self.session_recovered.set(Some(r));
        }
        Ok(out)
    }

    fn candidate_kept(&self) -> Result<bool> {
        Ok(self.be.shared.exists(PENDING)? || self.be.shared.exists(PENDING_GIT)?)
    }

    fn sync_dir(&self) -> Result<()> {
        Ok(self.be.shared.vfs.sync_dir(&self.be.shared.dir)?)
    }
}

// ---------------------------------------------------------------- locked swap

/// What a store file is physically ([`LockedStore`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalIdentity {
    /// Store id, generation, and committed transaction.
    pub identity: StoreIdentity,
    /// Committed length of the log.
    pub log_len: u64,
    /// Length of the whole file.
    pub file_len: u64,
    /// SHA-256 of the whole file.
    pub file_hash: Hash,
}

/// One step a [`LockedStore`] got done, in the order it ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockStep {
    /// A pending file that was not a purge's usable rewrite was removed.
    PendingDiscarded,
    /// A whole-file rewrite was written and synced as `.rewrite-pending`.
    RewriteWritten,
    /// That rewrite was removed again without being renamed.
    RewriteDropped,
    /// It was renamed over `.vlog`: the old file is replaced from here on.
    RewriteRenamed,
    /// The directory sync after that rename succeeded.
    RewriteDirSynced,
    /// The new file was reopened and checked, and is the view now.
    RewriteReopened,
    /// The backup copy of the file in force is in place under its name.
    Backup,
    /// The directory sync after the backup succeeded.
    BackupSynced,
    /// The store's `.vidx` was removed.
    IndexRemoved,
    /// A `.rewrite-pending` was removed before the swap.
    PendingRemoved,
    /// The replacement was renamed over `.vlog` (the swap's commit point).
    Renamed,
    /// The directory sync after that rename succeeded.
    DirSynced,
    /// The active file read back has the replacement's hash.
    HashChecked,
}

/// What [`LockedStore::swap`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapReport {
    /// Store name of the backup copy of the replaced file, when one was
    /// asked for.
    pub backup: Option<String>,
    /// The file that was replaced.
    pub replaced: PhysicalIdentity,
    /// SHA-256 of the active file now.
    pub active_hash: Hash,
}

/// A store held under `<name>.open` (exclusive) and `<name>.lock`, taken in
/// that order and kept until the value is dropped (module docs, "Locked
/// swap"). It never finishes a pending file by itself: [`Self::pending`]
/// says what one is, [`Self::discard_pending`] applies the compact rule.
/// Dropping it removes a rewrite it prepared and did not finish, closes
/// its data handle, then releases `.lock` and `.open`.
pub struct LockedStore<V: Vfs = OsVfs> {
    be: LogBackend<V>,
    physical: PhysicalIdentity,
    prepared: Option<PreparedRewrite>,
    rewrites: Vec<(PhysicalIdentity, PhysicalIdentity)>,
    steps: Vec<LockStep>,
    backup_name: Option<String>,
    rename_trace: RenameTrace,
    swapped: bool,
}

impl<V: Vfs> std::fmt::Debug for LockedStore<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedStore")
            .field("name", &self.be.shared.name)
            .field("physical", &self.physical)
            .field("steps", &self.steps)
            .finish_non_exhaustive()
    }
}

/// Length and SHA-256 of a whole file, and with `to`, a synced copy.
fn hash_copy<F: VfsFile + ?Sized>(from: &F, to: Option<&F>) -> io::Result<(u64, Hash)> {
    let len = from.len()?;
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    let mut h = Sha256::new();
    while off < len {
        let n = usize::try_from((len - off).min(buf.len() as u64)).unwrap_or(buf.len());
        let chunk = buf.get_mut(..n).unwrap_or_default();
        from.read_exact_at(chunk, off)?;
        h.update(chunk);
        if let Some(d) = to {
            d.write_at(chunk, off)?;
        }
        off += n as u64;
    }
    if let Some(d) = to {
        d.sync()?;
    }
    Ok((len, Hash(h.finalize())))
}

fn physical_of<F: VfsFile + ?Sized>(f: &F, ix: &Index) -> Result<PhysicalIdentity> {
    let (file_len, file_hash) = hash_copy(f, None)?;
    Ok(PhysicalIdentity {
        identity: identity_of(ix),
        log_len: ix.log_len,
        file_len,
        file_hash,
    })
}

impl<V: Vfs> LockedStore<V> {
    /// Locks the store `<dir>/<name>.vlog` (`cfg` must name its id and
    /// genesis anchor) and takes the view: the file is loaded, synced with
    /// its directory, and hashed under the locks. A missing `.vlog` is
    /// [`Error::Io`] before anything is created; only `<name>.open` and
    /// `<name>.lock` may be created.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] when another handle has the store open,
    /// [`Error::Locked`] when another writer holds `.lock`,
    /// [`Error::Invalid`] for a bad name or config or another store's
    /// file, [`Error::Corrupt`], [`Error::Io`]. The locks are released on
    /// every error.
    pub fn lock(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> Result<Self> {
        cfg.validate()?;
        check_name(name)?;
        let shared = Arc::new(Shared {
            vfs,
            dir: dir.to_path_buf(),
            name: name.to_owned(),
            cfg,
            candidate: false,
            open: super::next_origin(),
            committed: super::Committed::default(),
        });
        if !shared.exists(VLOG)? {
            return Err(Error::Io(io::Error::from(io::ErrorKind::NotFound)));
        }
        shared.tighten_files()?;
        let open_lock = shared.vfs.open(&shared.path(OPEN), OpenMode::Create)?;
        if !open_lock.try_lock()? {
            return Err(Error::Busy {
                what: "open by another process",
            });
        }
        let writer = shared.vfs.open(&shared.path(LOCK), OpenMode::Create)?;
        if !writer.try_lock()? {
            let _ = open_lock.unlock();
            return Err(Error::Locked);
        }
        let be = LogBackend {
            shared,
            open_lock,
            writer,
            live: Mutex::new(None),
            repair: false,
            recovered: Mutex::new(None),
            adopted: Mutex::new(None),
            expect: None,
            git_resume: false,
            wrote_candidate: AtomicBool::new(false),
        };
        match be.check_held().and_then(|()| Self::settle(&be)) {
            Ok(physical) => Ok(LockedStore {
                be,
                physical,
                prepared: None,
                rewrites: Vec::new(),
                steps: Vec::new(),
                backup_name: None,
                rename_trace: RenameTrace::default(),
                swapped: false,
            }),
            Err(e) => {
                *be.live() = None;
                let _ = be.writer.unlock();
                let _ = be.open_lock.unlock();
                Err(e)
            }
        }
    }

    fn settle(be: &LogBackend<V>) -> Result<PhysicalIdentity> {
        let sh = &be.shared;
        let mut live = sh.load(sh.open_main()?)?;
        if live.index.store_uuid != sh.cfg.store_uuid || live.index.genesis != sh.cfg.genesis_anchor {
            return Err(Error::invalid("store id or genesis anchor differs from the config"));
        }
        // The view is durable: the names in the directory and the bytes.
        sh.vfs.sync_dir(&sh.dir)?;
        live.file.sync()?;
        live.durable = Some(live.index.txn);
        let physical = physical_of(&*live.file, &live.index)?;
        *be.live() = Some(live);
        Ok(physical)
    }

    fn usable(&self) -> Result<()> {
        if self.swapped {
            return Err(Error::invalid("the store was swapped; lock it again"));
        }
        if self.prepared.is_some() {
            return Err(Error::invalid("a prepared rewrite is neither finished nor dropped"));
        }
        Ok(())
    }

    /// The file in force as last checked under the locks: after a
    /// finished rewrite, the new file.
    #[must_use]
    pub fn physical(&self) -> PhysicalIdentity {
        self.physical
    }

    /// The view of the store [`Self::physical`] names. A view borrows the
    /// value, so it is gone before anything is renamed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] once the view is closed (a swap, or a rewrite
    /// renamed whose reopen failed).
    pub fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        let g = self.be.live();
        let l = g.as_ref().ok_or_else(closed)?;
        Ok(Box::new(LogSnap {
            shared: self.be.shared.clone(),
            file: l.file.clone(),
            ix: l.index.clone(),
        }))
    }

    /// What `<name>.rewrite-pending` is to the file in force now; nothing
    /// is changed.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] other than a missing file or a short one, and
    /// [`Error::Unsupported`], when reading the file leaves undecided what
    /// it is (it is kept); [`Error::Invalid`] once the view is closed.
    pub fn pending(&self) -> Result<PendingFile> {
        let sh = &self.be.shared;
        if sh.exists(PENDING_GIT)? {
            return Err(candidate_kept());
        }
        let pf = match sh.vfs.open(&sh.path(PENDING), OpenMode::ReadOnly) {
            Ok(f) => Arc::new(f),
            Err(e) if not_found(&e) => return Ok(PendingFile::None),
            Err(e) => return Err(e.into()),
        };
        let g = self.be.live();
        let cur = g.as_ref().ok_or_else(closed)?;
        match sh.load_as(pf.clone(), false) {
            Ok(p) => {
                let kind = judge_pending(&cur.index, &p.index, sh.hasher());
                if pf.len()? != p.index.log_len {
                    return match kind {
                        PendingFile::Purge { .. } => Err(corrupt("the pending purge has bytes outside its committed log")),
                        _ => Ok(PendingFile::Unreadable),
                    };
                }
                Ok(kind)
            }
            Err(e) if undecided(&e) => Err(e),
            Err(_) => Ok(PendingFile::Unreadable),
        }
    }

    /// The compact rule under the locks (`compact::pending_action`): a
    /// compact's or an unreadable pending file is removed
    /// ([`LockStep::PendingDiscarded`]); a purge's is left to
    /// `purge --resume`. What it found.
    ///
    /// # Errors
    ///
    /// As [`Self::pending`]; [`Error::Io`] when the removal fails;
    /// [`Error::Invalid`] after a swap or with a prepared rewrite.
    pub fn discard_pending(&mut self) -> Result<PendingFile> {
        use crate::compact::{Gate, PendingAction, pending_action};
        self.usable()?;
        let found = self.pending()?;
        if pending_action(Gate::Locked, found.kind()) == PendingAction::Discard {
            let sh = &self.be.shared;
            sh.remove_if_exists(PENDING)?;
            self.steps.push(LockStep::PendingDiscarded);
            let _ = sh.vfs.sync_dir(&sh.dir);
        }
        Ok(found)
    }

    /// Writes and syncs a whole-file rewrite as `<name>.rewrite-pending`,
    /// `plan` checked as by `Maintenance::rewrite`
    /// ([`LockStep::RewriteWritten`]). The file in force is unchanged
    /// until [`Self::finish_rewrite`]; [`Self::drop_rewrite`] or dropping
    /// the value removes the rewrite.
    ///
    /// # Errors
    ///
    /// As `Maintenance::rewrite` before its rename (the file it was
    /// writing is removed); [`Error::Invalid`] after a swap or with a
    /// prepared rewrite.
    pub fn prepare_rewrite(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker) -> Result<()> {
        self.usable()?;
        let p = self.be.prepare_rewrite(plan, walker, false)?;
        self.prepared = Some(p);
        self.steps.push(LockStep::RewriteWritten);
        Ok(())
    }

    /// Removes the prepared rewrite without renaming it (for a final check
    /// that refused): the file in force stays ([`LockStep::RewriteDropped`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when none is prepared; [`Error::Io`] when the
    /// removal fails (dropping the value tries again; the next locked open
    /// removes it otherwise).
    pub fn drop_rewrite(&mut self) -> Result<()> {
        if self.prepared.is_none() {
            return Err(Error::invalid("no prepared rewrite"));
        }
        let sh = &self.be.shared;
        sh.remove_if_exists(PENDING)?;
        self.prepared = None;
        self.steps.push(LockStep::RewriteDropped);
        let _ = sh.vfs.sync_dir(&sh.dir);
        Ok(())
    }

    /// Stops tracking the prepared rewrite without removing it, so that
    /// dropping the value no longer tries: for a caller that tried
    /// [`Self::drop_rewrite`], gave up, and reports what is on disk now.
    /// The file stays `.rewrite-pending`; the next locked open judges it and
    /// removes a compact's (`compact::pending_action`). Nothing happens when
    /// none is prepared.
    pub fn release_rewrite(&mut self) {
        self.prepared = None;
    }

    /// What the last [`Self::finish_rewrite`] did before its rename: whether
    /// it removed `.vidx` and whether it called the rename at all.
    #[must_use]
    pub fn rename_trace(&self) -> RenameTrace {
        self.rename_trace
    }

    /// Publishes the prepared rewrite: `.vidx` removed, data handle closed,
    /// rename ([`LockStep::RewriteRenamed`]), directory sync
    /// ([`LockStep::RewriteDirSynced`]), reopen and check
    /// ([`LockStep::RewriteReopened`]). The new file is then the view and
    /// [`Self::physical`], and the change is recorded in
    /// [`Self::rewrites`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when none is prepared. A failure before
    /// [`LockStep::RewriteRenamed`] leaves the old file in force and the
    /// rewrite prepared; after it the old file is replaced and the view is
    /// closed ([`Self::steps`] tell which).
    pub fn finish_rewrite(&mut self) -> Result<RewriteReport> {
        let Some(p) = self.prepared.take() else {
            return Err(Error::invalid("no prepared rewrite"));
        };
        let before = self.physical;
        let mut done = Vec::new();
        let mut trace = RenameTrace::default();
        let r = self.be.publish_rewrite(
            &p,
            &mut |s| match s {
                Published::IndexRemoved => trace.index_removed = true,
                Published::RenameTried => trace.rename_tried = true,
                Published::Step(s) => done.push(s),
            },
            None,
        );
        self.rename_trace = trace;
        let renamed = done.contains(&LockStep::RewriteRenamed);
        self.steps.extend(done);
        let rep = match r {
            Ok(rep) => rep,
            Err(e) => {
                if !renamed {
                    self.prepared = Some(p);
                }
                return Err(e);
            }
        };
        let after = {
            let g = self.be.live();
            let l = g.as_ref().ok_or_else(closed)?;
            physical_of(&*l.file, &l.index)?
        };
        self.physical = after;
        self.rewrites.push((before, after));
        Ok(rep)
    }

    /// [`Self::prepare_rewrite`] then [`Self::finish_rewrite`].
    ///
    /// # Errors
    ///
    /// As those two.
    pub fn rewrite(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker) -> Result<RewriteReport> {
        self.prepare_rewrite(plan, walker)?;
        self.finish_rewrite()
    }

    /// Every rewrite finished under these locks: the file before and after.
    #[must_use]
    pub fn rewrites(&self) -> &[(PhysicalIdentity, PhysicalIdentity)] {
        &self.rewrites
    }

    /// Every step done under these locks, in order, also after a failure.
    #[must_use]
    pub fn steps(&self) -> &[LockStep] {
        &self.steps
    }

    /// The store name the backup copy of a swap took
    /// ([`LockStep::Backup`]: `<backup>`, `<backup>-k`, or an existing copy
    /// with the same bytes), kept also when the swap failed after it.
    #[must_use]
    pub fn backup_name(&self) -> Option<&str> {
        self.backup_name.as_deref()
    }

    /// Swaps the store `<replacement>` of the same directory in for this
    /// one, still under the locks, held until the active file's hash is
    /// checked. `expected` is the SHA-256 the caller verified the
    /// replacement at. With `backup`, a synced copy of the file in force
    /// is kept as the store `<backup>` (`<backup>-2`, ... when that name
    /// holds another file). Then the store's `.vidx` and pending file are
    /// removed, the data handle is closed, the replacement is renamed over
    /// `.vlog`, the directory is synced, and the active file is hashed
    /// again; each step done is recorded ([`LockStep`]).
    ///
    /// # Errors
    ///
    /// Before anything is written: [`Error::Invalid`] after a swap, with a
    /// prepared rewrite, for a bad name, or for a replacement that is not
    /// a store of this id and genesis or has the generation in force;
    /// [`Error::PurgePending`] while a purge is in progress (the view's
    /// state, or a purge's pending file); [`Error::Stale`] when the file
    /// in force is no longer [`Self::physical`] (also while copying the
    /// backup) or the replacement does not hash to `expected`. After that,
    /// what failed with [`Self::steps`] telling what was done: before
    /// [`LockStep::Renamed`] the old file is in force (and is the view
    /// again); after it, [`Error::Corrupt`] when the active file does not
    /// hash to `expected`.
    pub fn swap(&mut self, replacement: &str, expected: &Hash, backup: Option<&str>) -> Result<SwapReport> {
        self.usable()?;
        let sh = self.be.shared.clone();
        check_name(replacement)?;
        if let Some(b) = backup {
            check_name(b)?;
        }
        if replacement == sh.name || backup.is_some_and(|b| b == sh.name || b == replacement) {
            return Err(Error::invalid("the replacement and the backup need names of their own"));
        }
        {
            let g = self.be.live();
            let l = g.as_ref().ok_or_else(closed)?;
            if l.index.local.rewrite != RewriteState::None {
                return Err(Error::PurgePending);
            }
        }
        if matches!(self.pending()?, PendingFile::Purge { .. }) {
            return Err(Error::PurgePending);
        }
        self.be.check_held()?;
        let main = sh.path(VLOG);
        let (_, now) = hash_copy(&sh.vfs.open(&main, OpenMode::ReadOnly)?, None)?;
        if now != self.physical.file_hash {
            return Err(Error::Stale);
        }
        let incoming = sh.dir.join(format!("{replacement}.{VLOG}"));
        {
            let f = sh.vfs.open(&incoming, OpenMode::ReadOnly)?;
            if hash_copy(&f, None)?.1 != *expected {
                return Err(Error::Stale);
            }
            let slots = logfmt::read_slots(&f)?;
            let ours = slots.candidates().ok().and_then(|c| c.first().copied()).is_some_and(|sb| {
                sb.store_uuid == sh.cfg.store_uuid
                    && sb.genesis == sh.cfg.genesis_anchor
                    && sb.generation != self.physical.identity.generation
            });
            if !ours {
                return Err(Error::invalid("the replacement is not a store of this id, or has the generation in force"));
            }
        }
        let backup_name = match backup {
            Some(base) => Some(self.backup(base)?),
            None => None,
        };
        if sh.remove_existing(VIDX)? {
            self.steps.push(LockStep::IndexRemoved);
        }
        sh.remove_if_exists(VIDX_TMP)?;
        if sh.remove_existing(PENDING)? {
            self.steps.push(LockStep::PendingRemoved);
        }
        // No data handle may be open at the rename (Windows).
        *self.be.live() = None;
        if let Err(e) = sh.vfs.rename(&incoming, &main) {
            *self.be.live() = Some(sh.load(sh.open_main()?)?);
            return Err(e.into());
        }
        self.swapped = true;
        self.steps.push(LockStep::Renamed);
        sh.vfs.sync_dir(&sh.dir)?;
        self.steps.push(LockStep::DirSynced);
        let (_, active) = hash_copy(&sh.vfs.open(&main, OpenMode::ReadOnly)?, None)?;
        if active != *expected {
            return Err(corrupt("the active store is not the replacement"));
        }
        self.steps.push(LockStep::HashChecked);
        Ok(SwapReport {
            backup: backup_name,
            replaced: self.physical,
            active_hash: active,
        })
    }

    /// Copies the file in force to the store `<base>` (or `<base>-k`),
    /// synced, then syncs the directory; the name used.
    fn backup(&mut self, base: &str) -> Result<String> {
        let sh = self.be.shared.clone();
        let tmp = sh.dir.join(format!("{base}.{VLOG}.tmp"));
        if let Err(e) = sh.vfs.remove(&tmp)
            && !not_found(&e)
        {
            return Err(e.into());
        }
        let copied = {
            let src = sh.vfs.open(&sh.path(VLOG), OpenMode::ReadOnly)?;
            let dst = sh.vfs.open(&tmp, OpenMode::CreateNew)?;
            hash_copy(&src, Some(&dst))
        };
        let copied = match copied {
            Ok((_, h)) if h == self.physical.file_hash => h,
            other => {
                let _ = sh.vfs.remove(&tmp);
                return match other {
                    Err(e) => Err(e.into()),
                    Ok(_) => Err(Error::Stale),
                };
            }
        };
        let mut name = base.to_owned();
        let mut k = 1u32;
        loop {
            let p = sh.dir.join(format!("{name}.{VLOG}"));
            let there = match sh.vfs.open(&p, OpenMode::ReadOnly) {
                Ok(f) => Some(hash_copy(&f, None)?.1),
                Err(e) if not_found(&e) => None,
                Err(e) => return Err(e.into()),
            };
            match there {
                None => {
                    sh.vfs.rename(&tmp, &p)?;
                    break;
                }
                Some(h) if h == copied => {
                    let _ = sh.vfs.remove(&tmp);
                    break;
                }
                Some(_) => {}
            }
            k += 1;
            if k > 1000 {
                let _ = sh.vfs.remove(&tmp);
                return Err(Error::Limit {
                    what: "backup names",
                    max: 1000,
                });
            }
            name = format!("{base}-{k}");
        }
        self.backup_name = Some(name.clone());
        self.steps.push(LockStep::Backup);
        sh.vfs.sync_dir(&sh.dir)?;
        self.steps.push(LockStep::BackupSynced);
        Ok(name)
    }
}

impl<V: Vfs> Drop for LockedStore<V> {
    fn drop(&mut self) {
        if self.prepared.take().is_some() {
            let sh = &self.be.shared;
            let _ = sh.vfs.remove(&sh.path(PENDING));
            let _ = sh.vfs.sync_dir(&sh.dir);
        }
        *self.be.live() = None;
        let _ = self.be.writer.unlock();
        let _ = self.be.open_lock.unlock();
    }
}

// ---------------------------------------------------------------- reads

fn loc_value(l: &Loc) -> Vec<u8> {
    let mut v = Vec::with_capacity(14);
    v.extend_from_slice(&l.off.to_le_bytes());
    v.extend_from_slice(&l.len.to_le_bytes());
    v.push(l.kind.0);
    v.push(codec_of(l.repr));
    v
}

fn base_get(ix: &Index, space: Kv, key: &[u8]) -> Option<Vec<u8>> {
    if space == Kv::Loc {
        let h = Hash(<[u8; 32]>::try_from(key).ok()?);
        return ix.objects.get(&h).map(loc_value);
    }
    ix.kv.get(&space)?.get(key).map(|v| v.to_vec())
}

fn scan_loc(ix: &Index, range: &KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) {
    let objects = ix.objects.seek(|h, _| range.start.is_some_and(|s| h.0.as_slice() < s));
    for (h, l) in objects.take_while(|(h, _)| range.end.is_none_or(|e| h.0.as_slice() < e)) {
        if f(&h.0, &loc_value(l)) == ScanStep::Stop {
            break;
        }
    }
}

type Overlay = BTreeMap<Vec<u8>, Option<Bytes>>;

/// Calls `f` on the base table merged with `over`, ascending.
fn scan_merged(ix: &Index, space: Kv, range: &KeyRange<'_>, over: Option<&Overlay>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) {
    if space == Kv::Loc {
        scan_loc(ix, range, f);
        return;
    }
    let empty_base = Ordered::default();
    let empty_over = Overlay::new();
    let base = ix.kv.get(&space).unwrap_or(&empty_base);
    let over = over.unwrap_or(&empty_over);
    let b = base.range::<[u8]>(range.bounds());
    let o = over.range::<[u8], _>(range.bounds());
    #[cfg(feature = "fault-injection")]
    let b = b.inspect(|_| super::growth_probe::record(|w| w.range_visited += 1));
    #[cfg(feature = "fault-injection")]
    let o = o.inspect(|_| super::growth_probe::record(|w| w.range_visited += 1));
    let mut b = b.peekable();
    let mut o = o.peekable();
    loop {
        let item: (&[u8], &[u8]) = match (b.peek().copied(), o.peek().copied()) {
            (None, None) => return,
            (Some((bk, bv)), None) => {
                b.next();
                (bk, bv)
            }
            (Some((bk, bv)), Some((ok, _))) if bk.as_ref() < ok.as_slice() => {
                b.next();
                (bk, bv)
            }
            (bp, Some((ok, ov))) => {
                o.next();
                if bp.is_some_and(|(bk, _)| bk.as_ref() == ok.as_slice()) {
                    b.next();
                }
                match ov {
                    Some(v) => (ok.as_slice(), &**v),
                    None => continue,
                }
            }
        };
        #[cfg(feature = "fault-injection")]
        super::growth_probe::record(|w| w.range_returned += 1);
        if f(item.0, item.1) == ScanStep::Stop {
            return;
        }
    }
}

fn log_from(ix: &Index, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> bool {
    for (_, r) in ix.log.seek(|_, r| r.id < from) {
        if f(r) == ScanStep::Stop {
            return false;
        }
    }
    true
}

struct LogSnap<V: Vfs> {
    shared: Arc<Shared<V>>,
    file: Arc<V::File>,
    ix: Arc<Index>,
}

impl<V: Vfs> BackendRead for LogSnap<V> {
    fn head(&self) -> Head {
        self.ix.head
    }

    fn local(&self) -> &LocalState {
        &self.ix.local
    }

    fn local_hash(&self) -> Result<Hash> {
        Ok(self.ix.local_hash)
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        let Some(loc) = self.ix.objects.get(h) else { return Ok(None) };
        let bytes = read_object(&*self.file, loc, h, self.shared.hasher())?;
        Ok(Some(Obj {
            repr: loc.repr,
            kind: loc.kind,
            bytes: Cow::Owned(bytes),
        }))
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        Ok(base_get(&self.ix, space, key))
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        range.validate()?;
        scan_merged(&self.ix, space, &range, None, f);
        Ok(())
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        log_from(&self.ix, from, f);
        Ok(())
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.ix.genesis)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        Some(self.ix.store_uuid)
    }

    fn snap_space(&self) -> Option<SpaceReport> {
        Some(self.shared.limits(&self.ix.local).report(self.ix.log_len, 0))
    }

    fn file_identity(&self) -> Option<super::FileIdentity> {
        Some(super::FileIdentity { identity: identity_of(&self.ix), source: self.ix.source })
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        Some(super::ViewOrigin {
            open: self.shared.open,
            txn: None,
            committed_by: self.shared.committed.by((self.ix.generation, self.ix.txn)),
        })
    }
}

impl<V: Vfs> BackendSnap for LogSnap<V> {}

// ---------------------------------------------------------------- read-only snapshot

/// Why [`open_snapshot`] gave no snapshot. Each variant holds no lock and
/// leaves every file of the store as it was.
#[derive(Debug)]
pub enum OpenSnap {
    /// `<name>.rewrite-pending` exists: a rewrite left by a crash, which
    /// only a writer may finish or discard ([`LogBackend::open`]).
    NeedsRecovery,
    /// A maintenance session or a rewrite holds `<name>.open` exclusively.
    Busy,
    /// The store's id or genesis anchor is not the configuration's.
    InvalidId,
    /// The store name or the configuration is not valid.
    Invalid(Error),
    /// The file does not hold a consistent store.
    Corrupt(Error),
    /// The file layer failed, `<name>.vlog` does not exist, or its format
    /// is one this build does not read.
    Io(Error),
}

impl std::fmt::Display for OpenSnap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NeedsRecovery => f.write_str("a rewrite left by a crash must be finished by a writer first"),
            Self::Busy => f.write_str("the store is being rewritten or maintained"),
            Self::InvalidId => f.write_str("store id or genesis anchor differs from the config"),
            Self::Invalid(e) | Self::Corrupt(e) | Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenSnap {}

/// A read-only view of a store, fixed when it was opened ([`open_snapshot`]).
///
/// It holds the shared lock on `<name>.open` for its whole life, so no
/// whole-file rewrite (maintenance, compaction, a rebuild's publish) can
/// replace the file under it; it never takes the writer lock, so ordinary
/// transactions of other handles go on, and the view does not move with
/// them. Dropping it closes the data file first, then the lock file.
///
/// The view is the newest transaction **visible** in the file when it was
/// opened: a transaction whose slot was written but whose final sync had
/// not returned yet (its writer may still report
/// [`Error::CommitUncertain`]) can be in it. It is not a promise that the
/// state is durable; nothing that must publish or confirm on a durable base
/// may rest on it alone.
///
/// It implements [`Backend`] only to serve read paths that take one:
/// [`Backend::begin`] and [`Backend::maintain`] fail with
/// [`Error::Invalid`], and [`Backend::snapshot`] gives the same fixed view.
pub struct StoreSnapshot<V: Vfs = OsVfs> {
    // Field order is drop order: the data file closes before the lock.
    snap: LogSnap<V>,
    _open_lock: V::File,
}

impl<V: Vfs> std::fmt::Debug for StoreSnapshot<V> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreSnapshot")
            .field("name", &self.snap.shared.name)
            .field("generation", &self.snap.ix.generation)
            .field("txn", &self.snap.ix.txn)
            .finish_non_exhaustive()
    }
}

/// Opens a read-only snapshot of `<dir>/<name>.vlog`.
///
/// In order: the name and `cfg` are checked; a missing `.vlog` is
/// [`OpenSnap::Io`] before anything is created; `<name>.open` is opened
/// (created when missing, never truncated: the only change this function
/// may make) and locked shared, [`OpenSnap::Busy`] when that fails; with
/// the lock held, an existing `<name>.rewrite-pending` is
/// [`OpenSnap::NeedsRecovery`]; `.vlog` is opened read-only and its state
/// loaded (through `.vidx`, read-only, when it fits). It never takes
/// `<name>.lock`, finishes or deletes a pending rewrite, syncs, or writes
/// `.vidx`. An id or genesis that differs from `cfg` is
/// [`OpenSnap::InvalidId`]. The lock goes before any error returns.
pub fn open_snapshot<V: Vfs>(vfs: V, dir: &Path, name: &str, cfg: BackendConfig) -> std::result::Result<StoreSnapshot<V>, OpenSnap> {
    open_snapshot_as(vfs, dir, name, cfg, true)
}

/// [`open_snapshot`]; without `check_id` the store's id and genesis anchor
/// are not compared with `cfg` (a diagnosis of which one differs).
fn open_snapshot_as<V: Vfs>(
    vfs: V, dir: &Path, name: &str, cfg: BackendConfig, check_id: bool,
) -> std::result::Result<StoreSnapshot<V>, OpenSnap> {
    cfg.validate().map_err(OpenSnap::Invalid)?;
    check_name(name).map_err(OpenSnap::Invalid)?;
    let shared = Arc::new(Shared {
        vfs,
        dir: dir.to_path_buf(),
        name: name.to_owned(),
        cfg,
        candidate: false,
        open: super::next_origin(),
        committed: super::Committed::default(),
    });
    let io_err = |e: io::Error| OpenSnap::Io(Error::Io(e));
    if !shared.exists(VLOG).map_err(OpenSnap::Io)? {
        return Err(OpenSnap::Io(Error::Io(io::Error::from(io::ErrorKind::NotFound))));
    }
    let open_lock = shared.vfs.open(&shared.path(OPEN), OpenMode::Create).map_err(io_err)?;
    if !open_lock.try_lock_shared().map_err(io_err)? {
        return Err(OpenSnap::Busy);
    }
    // Every return below drops `open_lock`, which releases the lock.
    if shared.exists(PENDING).map_err(OpenSnap::Io)? || shared.exists(PENDING_GIT).map_err(OpenSnap::Io)? {
        return Err(OpenSnap::NeedsRecovery);
    }
    let file = Arc::new(shared.vfs.open(&shared.path(VLOG), OpenMode::ReadOnly).map_err(io_err)?);
    let live = match shared.load(file) {
        Ok(l) => l,
        Err(e @ Error::Corrupt { .. }) => return Err(OpenSnap::Corrupt(e)),
        Err(e) => return Err(OpenSnap::Io(e)),
    };
    let ix = live.index;
    if check_id && (ix.store_uuid != shared.cfg.store_uuid || ix.genesis != shared.cfg.genesis_anchor) {
        return Err(OpenSnap::InvalidId);
    }
    Ok(StoreSnapshot {
        snap: LogSnap {
            shared,
            file: live.file,
            ix,
        },
        _open_lock: open_lock,
    })
}

impl<V: Vfs> StoreSnapshot<V> {
    /// Id, generation, and transaction of the view.
    #[must_use]
    pub fn identity(&self) -> StoreIdentity {
        StoreIdentity {
            store_uuid: self.snap.ix.store_uuid,
            generation: self.snap.ix.generation,
            txn: self.snap.ix.txn,
        }
    }

    /// Genesis anchor of the store.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.snap.ix.genesis
    }

    /// The directory and the name of the store this view reads.
    pub(crate) fn location(&self) -> (&Path, &str) {
        (&self.snap.shared.dir, &self.snap.shared.name)
    }

    fn view(&self) -> LogSnap<V> {
        LogSnap {
            shared: self.snap.shared.clone(),
            file: self.snap.file.clone(),
            ix: self.snap.ix.clone(),
        }
    }
}

impl<V: Vfs> BackendRead for StoreSnapshot<V> {
    fn head(&self) -> Head {
        self.snap.head()
    }

    fn local(&self) -> &LocalState {
        self.snap.local()
    }

    fn local_hash(&self) -> Result<Hash> {
        self.snap.local_hash()
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        self.snap.object(h)
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snap.kv_get(space, key)
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        self.snap.kv_scan(space, range, f)
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        self.snap.log_scan(from, f)
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.snap.ix.genesis)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        self.snap.store_uuid()
    }

    fn snap_space(&self) -> Option<SpaceReport> {
        self.snap.snap_space()
    }

    fn file_identity(&self) -> Option<super::FileIdentity> {
        self.snap.file_identity()
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        self.snap.origin()
    }
}

impl<V: Vfs> BackendSnap for StoreSnapshot<V> {}

fn read_only() -> Error {
    Error::invalid("a store snapshot is read-only")
}

impl<V: Vfs> ReadStore for StoreSnapshot<V> {
    fn meta(&self) -> StoreMeta {
        StoreMeta {
            store_uuid: self.snap.ix.store_uuid,
            generation: self.snap.ix.generation,
            genesis_anchor: self.snap.ix.genesis,
            kind: BackendKind::Log,
            format: logfmt::FORMAT,
        }
    }

    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        Ok(Box::new(self.view()))
    }

    fn space(&self) -> Result<SpaceReport> {
        let ix = &self.snap.ix;
        Ok(self.snap.shared.limits(&ix.local).report(ix.log_len, 0))
    }

    fn estimate(&self, c: &ChangeSize) -> Result<SpaceBudget> {
        Ok(estimate_change(c, self.snap.ix.log_len))
    }

    fn configured_limits(&self) -> SpaceLimits {
        self.snap.shared.cfg.limits
    }
}

impl<V: Vfs> Backend for StoreSnapshot<V> {
    fn begin(&mut self, _class: WriteClass, _budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>> {
        Err(read_only())
    }

    fn maintain(&mut self) -> Result<Box<dyn Maintenance + '_>> {
        Err(read_only())
    }
}

/// A read-only view of a store on disk under the engine's own settings
/// ([`open_os`]). It is [`StoreSnapshot`] over the OS file layer with the
/// handle kept inside: it reads ([`BackendRead`], [`ReadStore`]) and has no
/// writer, transaction, or maintenance session to give out.
pub struct OsSnapshot(StoreSnapshot<OsVfs>);

impl std::fmt::Debug for OsSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OsSnapshot").field(&self.0).finish()
    }
}

/// Opens the store at `at` read-only under the engine's settings
/// (`replay::engine_config`; no open hook, so opening never writes). The
/// rules are [`open_snapshot`]'s: the shared open lock only (the file
/// `<name>.open` may be created), never the writer lock, a pending rewrite,
/// a sync, or `.vidx`; the same [`OpenSnap`] errors.
pub fn open_os(at: &super::StorePath<'_>) -> std::result::Result<OsSnapshot, OpenSnap> {
    open_snapshot(OsVfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis)).map(OsSnapshot)
}

/// Result of a single read-only OS open that diagnoses an identity mismatch
/// from the exact index adopted during that open (no second open on the path).
pub(crate) enum OsOpenResult {
    /// Opened and identity matches `at`.
    Ok(OsSnapshot),
    /// Opened, but the store at `at` had another `store_uuid` or `genesis`;
    /// the handle and open lock have been released.
    WrongIdentity {
        /// The `store_uuid` adopted by that single open.
        store_uuid: [u8; 16],
        /// The `genesis` anchor adopted by that single open.
        genesis: Hash,
    },
    /// Every other refusal of [`open_os`].
    Err(OpenSnap),
}

/// Opens `at` once read-only under `replay::engine_config` and reports any
/// identity mismatch from that same adopted index (never re-opening the path).
pub(crate) fn open_os_checked(at: &super::StorePath<'_>) -> OsOpenResult {
    match open_snapshot_as(OsVfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis), false) {
        Ok(s) => {
            let store_uuid = s.identity().store_uuid;
            let genesis = s.genesis();
            if store_uuid != at.store_uuid || genesis != at.genesis {
                drop(s);
                OsOpenResult::WrongIdentity { store_uuid, genesis }
            } else {
                OsOpenResult::Ok(OsSnapshot(s))
            }
        }
        Err(e) => OsOpenResult::Err(e),
    }
}

/// The writer of `purge --resume`: the store at `at` under
/// `replay::engine_config`. Opening recovers a pending rewrite as any
/// writable open does (resume finishes an interrupted purge), but runs no
/// open hook, so a refused resume leaves no limits transaction behind.
/// With the handle comes what the open did with a pending file under its
/// locks: which purge's rewrite it renamed into place, or that it removed
/// one that was not usable ([`Recovered`]). A failure after a purge's
/// rename carries what was renamed and whether it is durable
/// ([`recovered_in`]).
#[cfg(feature = "admin")]
pub(crate) fn open_resume_writer(at: &super::StorePath<'_>, expect: Option<RenamedRewrite>) -> Result<(LogBackend<OsVfs>, Option<Recovered>)> {
    open_resume_writer_on(OsVfs, at, expect)
}

/// [`open_resume_writer`] through `vfs`. With `expect` (the resume's rename
/// evidence) its recoveries rename only the file the evidence names and
/// remove none.
#[cfg(feature = "admin")]
pub(crate) fn open_resume_writer_on<V: Vfs>(
    vfs: V, at: &super::StorePath<'_>, expect: Option<RenamedRewrite>,
) -> Result<(LogBackend<V>, Option<Recovered>)> {
    let b = LogBackend::open_expecting(vfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis), expect)?;
    let recovered = b.recovered();
    Ok((b, recovered))
}

/// Opens the writer for a Git-bound purge resume, as [`open_resume_writer`]
/// but its automatic recoveries keep every pending file: it renames one only
/// through `Maintenance::adopt_bound_pending`, behind the Git check.
#[cfg(feature = "admin")]
pub(crate) fn open_git_resume_writer(at: &super::StorePath<'_>, expect: Option<RenamedRewrite>) -> Result<LogBackend<OsVfs>> {
    open_git_resume_writer_on(OsVfs, at, expect)
}

/// [`open_git_resume_writer`] through `vfs`.
#[cfg(feature = "admin")]
pub(crate) fn open_git_resume_writer_on<V: Vfs>(vfs: V, at: &super::StorePath<'_>, expect: Option<RenamedRewrite>) -> Result<LogBackend<V>> {
    LogBackend::open_resuming(vfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis), expect, true)
}

/// [`LockedStore::lock`] on the store at `at` under
/// `replay::engine_config`. Unix only: elsewhere it is refused before
/// anything is opened or created.
///
/// # Errors
///
/// [`Error::Invalid`] naming `unsupported-platform` off Unix; as
/// [`LockedStore::lock`].
#[cfg(feature = "admin")]
pub fn lock_os(at: &super::StorePath<'_>) -> Result<LockedStore<OsVfs>> {
    if !crate::j1_ci::WRITES_STORES {
        return Err(Error::invalid("unsupported-platform: stores are written on Unix only"));
    }
    LockedStore::lock(OsVfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis))
}

const UUID_CHANGED: &str = "store-identity: the path now holds a store with another store_uuid";
const GENESIS_CHANGED: &str = "store-identity: the path now holds a store with another genesis_anchor";

/// A writer's start refuses an index that is not the verified store's, the
/// id before the genesis anchor ([`identity_changed`]).
fn check_identity(ix: &Index, cfg: &BackendConfig) -> Result<()> {
    if ix.store_uuid != cfg.store_uuid {
        return Err(Error::invalid(UUID_CHANGED));
    }
    if ix.genesis != cfg.genesis_anchor {
        return Err(Error::invalid(GENESIS_CHANGED));
    }
    Ok(())
}

/// Which identity field a writer's start found changed: `"store_uuid"` or
/// `"genesis_anchor"` when `e` is that refusal (nothing was written), else
/// `None`.
#[must_use]
pub fn identity_changed(e: &Error) -> Option<&'static str> {
    match e {
        Error::Invalid { what } if what == UUID_CHANGED => Some("store_uuid"),
        Error::Invalid { what } if what == GENESIS_CHANGED => Some("genesis_anchor"),
        _ => None,
    }
}

const NEEDS_RECOVERY: &str = "store needs rewrite recovery before a controlled write";

fn needs_recovery() -> Error {
    Error::Busy { what: NEEDS_RECOVERY }
}

/// Whether `e` is the refusal of a controlled writer whose store has a
/// rewrite left by a crash (`needs-recovery`): run a recovering open first.
#[must_use]
pub fn is_needs_recovery(e: &Error) -> bool {
    matches!(e, Error::Busy { what } if *what == NEEDS_RECOVERY)
}

const GIT_RESUME_REQUIRED: &str =
    "git-resume-required: the purge in progress is bound to a Git plan; only its Git resume renames its rewrite";

/// Refusal of every path except the Git resume to rename (or remove the
/// pending file of) a purge bound to a Git plan. Nothing was written or
/// removed.
pub(crate) fn git_resume_required() -> Error {
    Error::invalid(GIT_RESUME_REQUIRED)
}

const CANDIDATE_KEPT: &str =
    "candidate-kept: a Git purge's new file is kept on disk and only the Git resume's judgement adopts or removes it";

/// Refusal of a Git-bound rewrite because a kept candidate is on disk (it is
/// never written over). Nothing was written or removed.
pub(crate) fn candidate_kept() -> Error {
    Error::invalid(CANDIDATE_KEPT)
}

/// Whether `e` is [`git_resume_required`]: the purge in progress is bound
/// to a Git plan and an open, a writer's start, a maintenance session, a
/// rewrite, or a resume without its Git plan reached its rename or its
/// pending file. Nothing was written or removed; run the Git resume
/// (`trash::purge_resume_git_os`), or, when its source can never check
/// out again, the owner's release of the Git promise
/// (`trash::purge_release_git_os`).
#[must_use]
pub fn is_git_resume_required(e: &Error) -> bool {
    matches!(e, Error::Invalid { what } if what == GIT_RESUME_REQUIRED)
}

/// Opens an existing store without recoveries or a limits transaction.
#[cfg(feature = "admin")]
pub(crate) fn open_controlled_writer(at: &super::StorePath<'_>) -> Result<LogBackend<OsVfs>> {
    open_controlled_writer_on(OsVfs, at)
}

/// [`open_controlled_writer`] through `vfs`.
#[cfg(feature = "admin")]
pub(crate) fn open_controlled_writer_on<V: Vfs>(vfs: V, at: &super::StorePath<'_>) -> Result<LogBackend<V>> {
    LogBackend::open_existing(vfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis))
}

/// A controlled Git apply may see a kept candidate. After locking it
/// either resumes the bound purge or refuses before starting another P1.
#[cfg(feature = "admin")]
pub(crate) fn open_git_apply_writer_on<V: Vfs>(vfs: V, at: &super::StorePath<'_>) -> Result<LogBackend<V>> {
    LogBackend::open_existing_as(vfs, at.dir, at.name, crate::replay::engine_config(at.store_uuid, at.genesis), true)
}

impl OsSnapshot {
    /// Id, generation, and transaction of the view.
    #[must_use]
    pub fn identity(&self) -> StoreIdentity {
        self.0.identity()
    }

    /// Genesis anchor of the store.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.0.genesis()
    }

    /// The directory and the name of the store this view reads.
    pub(crate) fn location(&self) -> (&Path, &str) {
        self.0.location()
    }
}

impl BackendRead for OsSnapshot {
    fn head(&self) -> Head {
        self.0.head()
    }

    fn local(&self) -> &LocalState {
        self.0.local()
    }

    fn local_hash(&self) -> Result<Hash> {
        self.0.local_hash()
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        self.0.object(h)
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.0.kv_get(space, key)
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        self.0.kv_scan(space, range, f)
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        self.0.log_scan(from, f)
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        self.0.genesis_anchor()
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        self.0.store_uuid()
    }

    fn snap_space(&self) -> Option<SpaceReport> {
        self.0.snap_space()
    }

    fn file_identity(&self) -> Option<super::FileIdentity> {
        self.0.file_identity()
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        self.0.origin()
    }
}

impl BackendSnap for OsSnapshot {}

impl ReadStore for OsSnapshot {
    fn meta(&self) -> StoreMeta {
        self.0.meta()
    }

    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        self.0.snapshot()
    }

    fn space(&self) -> Result<SpaceReport> {
        self.0.space()
    }

    fn estimate(&self, c: &ChangeSize) -> Result<SpaceBudget> {
        self.0.estimate(c)
    }

    fn configured_limits(&self) -> SpaceLimits {
        self.0.configured_limits()
    }
}

/// The state a rewrite is about to write, for the derived-table builder.
struct NewView<'a, V: Vfs> {
    snap: &'a LogSnap<V>,
    keep: &'a BTreeSet<Hash>,
    head: Head,
    local: &'a LocalState,
    local_hash: Hash,
    local_bytes: Option<&'a [u8]>,
    log: &'a [StepRecord],
}

impl<V: Vfs> BackendRead for NewView<'_, V> {
    fn head(&self) -> Head {
        self.head
    }

    fn local(&self) -> &LocalState {
        self.local
    }

    fn local_hash(&self) -> Result<Hash> {
        Ok(self.local_hash)
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        if let Some(b) = self.local_bytes
            && *h == self.local_hash
        {
            return Ok(Some(Obj {
                repr: Repr::Full,
                kind: ObjKind::LOCAL_STATE,
                bytes: Cow::Borrowed(b),
            }));
        }
        if !self.keep.contains(h) {
            return Ok(None);
        }
        self.snap.object(h)
    }

    fn kv_get(&self, space: Kv, _key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_kv_read(space, &self.snap.shared.cfg.upper)?;
        Ok(None)
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, _f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        check_kv_read(space, &self.snap.shared.cfg.upper)?;
        range.validate()
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        let start = self.log.partition_point(|r| r.id < from);
        for r in self.log.get(start..).unwrap_or_default() {
            if f(r) == ScanStep::Stop {
                break;
            }
        }
        Ok(())
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.snap.ix.genesis)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        Some(self.snap.ix.store_uuid)
    }
}

// ---------------------------------------------------------------- transactions

struct NewObj {
    kind: ObjKind,
    repr: Repr,
    bytes: Bytes,
}

struct LogTxn<'a, V: Vfs> {
    be: &'a LogBackend<V>,
    file: Arc<V::File>,
    base: Arc<Index>,
    head: Head,
    local: LocalState,
    local_dirty: bool,
    objects: BTreeMap<Hash, NewObj>,
    order: Vec<Hash>,
    kv: BTreeMap<Kv, Overlay>,
    steps: Vec<(StepKind, Head)>,
    class: WriteClass,
    budget: SpaceBudget,
    spent: u64,
    maintenance: bool,
    /// This transaction ([`super::ViewOrigin::txn`]).
    serial: u64,
    /// When [`LogBackend::begin_planned`] took the writer lock (the commit
    /// probe's in-lock phase).
    #[cfg(feature = "fault-injection")]
    locked_at: Option<std::time::Instant>,
}

/// A transaction under the writer lock that is not admitted yet
/// ([`LogBackend::begin_planned`]): its base is pinned and readable, nothing
/// can be written through it, and dropping it releases the lock.
#[cfg(feature = "admin")]
pub(crate) struct PlannedTxn<'a, V: Vfs> {
    txn: LogTxn<'a, V>,
}

#[cfg(feature = "admin")]
impl<'a, V: Vfs> PlannedTxn<'a, V> {
    /// The pinned base, as the transaction will read it.
    pub(crate) fn read(&self) -> &dyn BackendRead {
        &self.txn
    }

    /// The space report of the pinned base.
    pub(crate) fn space(&self) -> SpaceReport {
        self.txn.be.shared.limits(&self.txn.base.local).report(self.txn.base.log_len, 0)
    }

    /// Admits `class` and `budget` on the pinned base, under the same lock,
    /// and turns the plan into the writing transaction. The commit admits
    /// again with the bytes it really appends. On a refusal the lock is
    /// released and nothing is written.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] as [`SpaceLimits::admit`] decides; [`Error::Invalid`]
    /// for an emergency budget of the normal class.
    pub(crate) fn admit(mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + 'a>> {
        self.txn.be.shared.limits(&self.txn.base.local).admit(self.txn.base.log_len, 0, 0, class, budget)?;
        self.txn.class = class;
        self.txn.budget = budget;
        Ok(Box::new(self.txn))
    }
}

/// Test only (`fault-injection`): what the last commit on this thread
/// appended and how long its phases took.
#[cfg(feature = "fault-injection")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitProbe {
    /// Bytes the commit appended to the main file (frames, padding, and the
    /// commit frame).
    pub appended: u64,
    /// From the writer lock of [`LogBackend::begin_planned`] to the first
    /// byte written: the in-lock computation. `None` for a transaction
    /// begun another way.
    pub in_lock: Option<Duration>,
    /// The append, its sync, the slot write, and its sync.
    pub write_sync: Duration,
}

#[cfg(feature = "fault-injection")]
thread_local! {
    static LAST_COMMIT: std::cell::Cell<Option<CommitProbe>> = const { std::cell::Cell::new(None) };
}

/// Test only (`fault-injection`): takes the [`CommitProbe`] of the last
/// commit on this thread.
#[cfg(feature = "fault-injection")]
pub fn take_commit_probe() -> Option<CommitProbe> {
    LAST_COMMIT.with(std::cell::Cell::take)
}

impl<V: Vfs> Drop for LogTxn<'_, V> {
    fn drop(&mut self) {
        if !self.maintenance {
            let _ = self.be.writer.unlock();
        }
    }
}

impl<V: Vfs> LogTxn<'_, V> {
    fn hasher(&self) -> &dyn ObjectHasher {
        self.be.shared.hasher()
    }

    /// The exact store size if this transaction committed now with
    /// `local` as its local state (`dirty`: the state is written), laid
    /// out as the commit path writes it.
    fn commit_bytes(&self, local: &LocalState, dirty: bool) -> Result<u64> {
        let hdr = HDR as u64;
        let mut len = 0u64;
        for h in &self.order {
            if let Some(o) = self.objects.get(h) {
                len += hdr + o.bytes.len() as u64;
            }
        }
        let mut chunker = KvChunker::new();
        for (space, m) in &self.kv {
            for (k, v) in m {
                chunker.push(*space, k, v.as_deref());
            }
        }
        for c in chunker.finish() {
            len += hdr + c.len() as u64;
        }
        if dirty {
            let b = local.encode();
            let h = self.be.shared.hasher().full(ObjKind::LOCAL_STATE, &b)?;
            if !(self.objects.contains_key(&h) || self.base.objects.get(&h).is_some()) {
                len += hdr + b.len() as u64;
            }
        }
        // The commit frame as `put_commit_frame` pads it.
        let content = (COMMIT_FIXED + self.steps.len() * STEP_LEN) as u64;
        let end = self.base.log_len + len + hdr + content;
        let pad = (SECTOR - end % SECTOR) % SECTOR;
        Ok(end + pad)
    }

    fn view(&self, h: &Hash) -> Option<(ObjKind, Repr)> {
        self.objects
            .get(h)
            .map(|o| (o.kind, o.repr))
            .or_else(|| self.base.objects.get(h).map(|l| (l.kind, l.repr)))
    }

    fn view_obj(&self, h: &Hash) -> Result<Option<Obj<'static>>> {
        if let Some(o) = self.objects.get(h) {
            return Ok(Some(Obj {
                repr: o.repr,
                kind: o.kind,
                bytes: Cow::Owned(o.bytes.to_vec()),
            }));
        }
        let Some(loc) = self.base.objects.get(h) else { return Ok(None) };
        let bytes = read_object(&*self.file, loc, h, self.hasher())?;
        Ok(Some(Obj {
            repr: loc.repr,
            kind: loc.kind,
            bytes: Cow::Owned(bytes),
        }))
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        let total = self.spent.saturating_add(n as u64);
        if total > self.budget.write_bytes {
            return Err(Error::Limit {
                what: "space budget",
                max: self.budget.write_bytes,
            });
        }
        self.spent = total;
        Ok(())
    }

    fn stage(&mut self, h: Hash, o: NewObj) {
        if self.objects.insert(h, o).is_none() {
            self.order.push(h);
        }
    }

    /// Stages a full object under its hash `h`; an existing hash is left as
    /// is.
    fn stage_full(&mut self, kind: ObjKind, bytes: &[u8], h: Hash) -> Result<Hash> {
        if let Some((k, _)) = self.view(&h) {
            if k != kind {
                return Err(Error::invalid("hash already names an object of another kind"));
            }
            return Ok(h);
        }
        self.charge(HDR + bytes.len())?;
        self.stage(
            h,
            NewObj {
                kind,
                repr: Repr::Full,
                bytes: bytes.into(),
            },
        );
        Ok(h)
    }

    fn apply_local(&mut self, change: LocalChange) -> Result<()> {
        let (objects, base) = (&self.objects, &self.base);
        let lookup = |h: &Hash| {
            objects
                .get(h)
                .map(|o| o.kind)
                .or_else(|| base.objects.get(h).map(|l| l.kind))
        };
        self.local.apply(change, &lookup, &self.be.shared.cfg.upper)?;
        self.local_dirty = true;
        Ok(())
    }

    fn identity(&self) -> StoreIdentity {
        StoreIdentity {
            store_uuid: self.base.store_uuid,
            generation: self.base.generation,
            txn: self.base.txn,
        }
    }

    fn next_txn(&self) -> u64 {
        self.base.txn + 1
    }
}

impl<V: Vfs> BackendRead for LogTxn<'_, V> {
    fn head(&self) -> Head {
        self.head
    }

    fn local(&self) -> &LocalState {
        &self.local
    }

    fn local_hash(&self) -> Result<Hash> {
        if self.local_dirty {
            self.hasher().full(ObjKind::LOCAL_STATE, &self.local.encode())
        } else {
            Ok(self.base.local_hash)
        }
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        self.view_obj(h)
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_kv_read(space, &self.be.shared.cfg.upper)?;
        if let Some(v) = self.kv.get(&space).and_then(|m| m.get(key)) {
            return Ok(v.as_ref().map(|b| b.to_vec()));
        }
        Ok(base_get(&self.base, space, key))
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        check_kv_read(space, &self.be.shared.cfg.upper)?;
        range.validate()?;
        scan_merged(&self.base, space, &range, self.kv.get(&space), f);
        Ok(())
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        if !log_from(&self.base, from, f) {
            return Ok(());
        }
        let local_hash = self.local_hash()?;
        let txn = self.next_txn();
        for (i, (kind, head)) in self.steps.iter().enumerate() {
            let rec = StepRecord {
                id: StepId {
                    txn,
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                },
                kind: *kind,
                head: *head,
                local_hash,
                digest: Hash::ZERO,
            };
            if rec.id >= from && f(&rec) == ScanStep::Stop {
                break;
            }
        }
        Ok(())
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.base.genesis)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        Some(self.base.store_uuid)
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        let sh = &self.be.shared;
        Some(super::ViewOrigin {
            open: sh.open,
            txn: Some(self.serial),
            committed_by: sh.committed.by((self.base.generation, self.base.txn)),
        })
    }
}

impl<V: Vfs> BackendTxn for LogTxn<'_, V> {
    fn put_object(&mut self, kind: ObjKind, bytes: &[u8]) -> Result<Hash> {
        check_public_object(kind, Repr::Full, bytes.len())?;
        let h = self.hasher().full(kind, bytes)?;
        self.stage_full(kind, bytes, h)
    }

    fn put_known(&mut self, kind: ObjKind, bytes: &[u8], hash: &Hash) -> Result<Hash> {
        check_public_object(kind, Repr::Full, bytes.len())?;
        check_known(self.hasher(), kind, bytes, hash)?;
        self.stage_full(kind, bytes, *hash)
    }

    fn put_masked(&mut self, kind: ObjKind, masked: &[u8], expected: &Hash) -> Result<()> {
        check_public_object(kind, Repr::Masked, masked.len())?;
        if self.hasher().masked(kind, masked)? != *expected {
            return Err(Error::invalid("masked form does not hash to the expected hash"));
        }
        if let Some((k, repr)) = self.view(expected) {
            if k != kind {
                return Err(Error::invalid("hash already names an object of another kind"));
            }
            return match repr {
                Repr::Masked => {
                    let same = self.view_obj(expected)?.is_some_and(|o| *o.bytes == *masked);
                    if same { Ok(()) } else { Err(Error::invalid("object is already masked")) }
                }
                Repr::Full => Err(Error::invalid("object is stored in full; use mask_object")),
            };
        }
        self.charge(HDR + masked.len())?;
        self.stage(
            *expected,
            NewObj {
                kind,
                repr: Repr::Masked,
                bytes: masked.into(),
            },
        );
        Ok(())
    }

    fn mask_object(&mut self, h: &Hash, masked: &[u8]) -> Result<()> {
        let v = self.view_obj(h)?.ok_or(Error::NotFound)?;
        if v.repr == Repr::Masked {
            if *v.bytes == *masked {
                return Ok(());
            }
            return Err(Error::invalid("object is already masked"));
        }
        check_object(v.kind, Repr::Masked, masked.len())?;
        if self.hasher().masked(v.kind, masked)? != *h {
            return Err(Error::invalid("masked form does not hash to the object"));
        }
        self.charge(HDR + masked.len())?;
        self.stage(
            *h,
            NewObj {
                kind: v.kind,
                repr: Repr::Masked,
                bytes: masked.into(),
            },
        );
        Ok(())
    }

    fn masked(&self) -> Vec<Hash> {
        self.objects
            .iter()
            .filter(|(_, o)| o.repr == Repr::Masked)
            .map(|(h, _)| *h)
            .collect()
    }

    fn masked_in_file(&self) -> Vec<Hash> {
        self.objects
            .iter()
            .filter(|(h, o)| o.repr == Repr::Masked && self.base.objects.get(*h).is_some_and(|l| l.repr == Repr::Full))
            .map(|(h, _)| *h)
            .collect()
    }

    fn kv_put(&mut self, space: Kv, key: &[u8], val: &[u8]) -> Result<()> {
        check_kv_write(space, key, Some(val), &self.be.shared.cfg.upper)?;
        self.charge(key.len() + val.len() + KV_OP_MAX)?;
        self.kv.entry(space).or_default().insert(key.to_vec(), Some(val.into()));
        Ok(())
    }

    fn kv_del(&mut self, space: Kv, key: &[u8]) -> Result<()> {
        check_kv_write(space, key, None, &self.be.shared.cfg.upper)?;
        if self.kv_get(space, key)?.is_none() {
            return Ok(());
        }
        self.charge(key.len() + KV_OP_MAX)?;
        self.kv.entry(space).or_default().insert(key.to_vec(), None);
        Ok(())
    }

    fn set_local(&mut self, change: LocalChange) -> Result<()> {
        if let LocalChange::SetRewrite(to) = &change {
            if !self.maintenance {
                return Err(Error::invalid("only a maintenance session changes the rewrite state"));
            }
            check_rewrite_transition(&self.local.rewrite, to, &self.identity())?;
        }
        check_pending_rule(self.be.shared.cfg.pending.as_deref(), &change, self.local.pending.as_ref(), &|h| self.view_obj(h))?;
        self.apply_local(change)
    }

    fn file_bytes(&self) -> u64 {
        self.base.log_len
    }

    fn projected_file_bytes(&self) -> u64 {
        // `spent` already counts every object frame (header and bytes) and
        // every key-value op at its largest; the rest is the meta frames,
        // the local state at its largest, and a padded commit frame.
        let hdr = HDR as u64;
        let kv_frames = (self.spent / FRAME_TARGET as u64 + 1).saturating_mul(hdr);
        let local = hdr + MAX_LOCAL_STATE_LEN as u64;
        let commit = (hdr + COMMIT_FIXED as u64 + SECTOR - 1).saturating_add((self.steps.len() as u64 + 1).saturating_mul(STEP_LEN as u64));
        injected_short(
            self.base
                .log_len
                .saturating_add(self.spent)
                .saturating_add(kv_frames)
                .saturating_add(local)
                .saturating_add(commit),
        )
    }

    fn commit_file_bytes(&self) -> Result<u64> {
        self.commit_bytes(&self.local, self.local_dirty)
    }

    fn commit_file_bytes_with(&self, limits: SpaceLimits) -> Result<u64> {
        let mut local = self.local.clone();
        let dirty = self.local_dirty || local.limits != Some(limits);
        local.limits = Some(limits);
        self.commit_bytes(&local, dirty)
    }

    fn space_limits(&self) -> SpaceLimits {
        self.be.shared.limits(&self.local)
    }

    fn step(&mut self, head: Head) -> Result<()> {
        let obj = self.view_obj(&head.commit)?;
        check_step(&self.head, &head, obj.as_ref(), self.be.shared.decoder())?;
        self.head = Head {
            txn: self.next_txn(),
            ..head
        };
        self.steps.push((StepKind::Extend, self.head));
        Ok(())
    }

    fn switch_head(&mut self, head: Head, archive: Option<&str>) -> Result<()> {
        let obj = self.view_obj(&head.commit)?;
        check_switch(&head, obj.as_ref(), self.be.shared.decoder(), archive)?;
        if let Some(name) = archive
            && self.head.commit != Hash::ZERO
        {
            self.apply_local(LocalChange::SetRef {
                name: name.to_owned(),
                target: self.head.commit,
            })?;
        }
        self.head = Head {
            txn: self.next_txn(),
            ..head
        };
        self.steps.push((StepKind::Switch, self.head));
        Ok(())
    }

    fn commit(mut self: Box<Self>, head: Head, _d: Durability) -> Result<CommitReceipt> {
        if !head.same_commit(&self.head) {
            self.step(head)?;
        }
        let be = self.be;
        let sh = &*be.shared;
        let hasher = sh.hasher();
        let txn = self.next_txn();
        let start = self.base.log_len;
        let (local_hash, local_bytes) = if self.local_dirty {
            let b = self.local.encode();
            let h = hasher.full(ObjKind::LOCAL_STATE, &b)?;
            let stored = self.objects.contains_key(&h) || self.base.objects.get(&h).is_some();
            (h, (!stored).then_some(b))
        } else {
            (self.base.local_hash, None)
        };
        // Self-check before anything reaches the disk. Every object staged
        // here was hashed or checked when it was put (or, through
        // `put_known`, hashed by its caller), so the precomputed-hash fast
        // path skips this second pass; objects read from the file are still
        // checked on every read.
        if record::speed_off('E') {
            for h in &self.order {
                if let Some(o) = self.objects.get(h) {
                    verify_object(hasher, h, o.kind, o.repr, &o.bytes)?;
                }
            }
        }
        let mut buf = Vec::new();
        let mut crcs = Vec::new();
        let mut locs = Vec::with_capacity(self.order.len() + 1);
        for h in &self.order {
            let Some(o) = self.objects.get(h) else { continue };
            let off = start + buf.len() as u64;
            crcs.push(put_frame(&mut buf, o.kind.0, codec_of(o.repr), &h.0, &o.bytes));
            locs.push((
                *h,
                Loc {
                    off,
                    len: o.bytes.len() as u32,
                    kind: o.kind,
                    repr: o.repr,
                },
            ));
        }
        let mut chunker = KvChunker::new();
        let mut ops = Vec::new();
        for (space, m) in &self.kv {
            for (k, v) in m {
                chunker.push(*space, k, v.as_deref());
                ops.push((*space, k.clone(), v.clone()));
            }
        }
        for c in chunker.finish() {
            crcs.push(put_frame(&mut buf, 0, META_KV, &[], &c));
        }
        if let Some(b) = &local_bytes {
            let off = start + buf.len() as u64;
            crcs.push(put_frame(&mut buf, ObjKind::LOCAL_STATE.0, 0, &local_hash.0, b));
            locs.push((
                local_hash,
                Loc {
                    off,
                    len: b.len() as u32,
                    kind: ObjKind::LOCAL_STATE,
                    repr: Repr::Full,
                },
            ));
        }
        let published = Head { txn, ..self.head };
        let mut d = TxnDigest::new(txn);
        for (h, o) in &self.objects {
            d.object(h, o.kind, o.repr);
        }
        for (space, m) in &self.kv {
            for (k, v) in m {
                d.kv(*space, k, v.as_deref());
            }
        }
        let steps: Vec<(StepKind, Head)> = self.steps.iter().map(|(k, h)| (*k, Head { txn, ..*h })).collect();
        for (k, h) in &steps {
            d.step(*k, h);
        }
        let digest = d.finish(&published, &local_hash);
        let rec = CommitRec {
            txn,
            first_frame: start,
            frames: crcs.len() as u32,
            chain: chain_crc(&crcs),
            checkpoint: false,
            head: published,
            local_hash,
            digest,
            steps,
        };
        let commit_off = start + buf.len() as u64;
        let commit_crc = put_commit_frame(&mut buf, start, &rec);
        let end = start + buf.len() as u64;
        if buf.len() as u64 > self.budget.write_bytes {
            return Err(Error::Limit {
                what: "space budget",
                max: self.budget.write_bytes,
            });
        }
        // Admission again, with the bytes this commit really adds: a budget
        // whose growth was understated cannot cross a class limit.
        let actual = SpaceBudget {
            growth_bytes: buf.len() as u64,
            ..self.budget
        };
        sh.limits(&self.base.local).admit(start, 0, 0, self.class, actual)?;
        let ix = &self.base;
        let sb = Superblock {
            txn,
            log_len: end,
            generation: ix.generation,
            head_commit: published.commit,
            db_root: published.db_root,
            store_uuid: ix.store_uuid,
            genesis: ix.genesis,
            time_ms: published.time_ms,
            head_frame: commit_off,
            local_hash,
            source: ix.source,
        };
        let id = CommitIdentity {
            store_uuid: ix.store_uuid,
            generation: ix.generation,
            txn,
            head_commit: published.commit,
            local_hash,
            digest,
        };
        // Under the writer lock, nothing written yet: the lock files and the
        // log are still the files at their names. Another opener's lock
        // beside this one, or a rewrite renamed over the log meanwhile,
        // would take this commit's bytes away once acknowledged.
        be.check_held()?;
        if !sh.vfs.still_names(&sh.path(VLOG), &*self.file)? {
            return Err(Error::Busy {
                what: "the store file was replaced under this transaction; reopen the store",
            });
        }
        #[cfg(feature = "fault-injection")]
        let write_started = std::time::Instant::now();
        write_all(&*self.file, &buf, start)?;
        self.file.sync()?;
        let uncertain = |_| Error::CommitUncertain { id: Box::new(id) };
        self.file.write_at(&slot_bytes(&sb), slot_offset(txn)).map_err(uncertain)?;
        self.file.sync().map_err(uncertain)?;
        sh.committed.note((ix.generation, txn), self.serial);
        #[cfg(feature = "fault-injection")]
        LAST_COMMIT.with(|c| {
            c.set(Some(CommitProbe {
                appended: buf.len() as u64,
                in_lock: self.locked_at.map(|t| write_started.duration_since(t)),
                write_sync: write_started.elapsed(),
            }));
        });
        // Committed. Bring the handle's index forward and refresh `.vidx`.
        let local = if self.local_dirty {
            Some(Arc::new(std::mem::take(&mut self.local)))
        } else {
            None
        };
        let parsed = ParsedTxn {
            commit: rec,
            commit_off,
            commit_crc,
            end,
            objects: locs,
            kv: ops,
            log: Vec::new(),
            local,
        };
        #[cfg(feature = "fault-injection")]
        super::growth_probe::record(|w| {
            w.objects_written += parsed.objects.len();
            w.keys_written += parsed.kv.len();
        });
        drop(std::mem::take(&mut self.base));
        let new_ix = {
            let mut g = be.live();
            match g.as_mut() {
                Some(l) if Arc::ptr_eq(&l.file, &self.file) && l.index.txn + 1 == txn => {
                    Arc::make_mut(&mut l.index).apply(&parsed);
                    l.slots.clear();
                    l.durable = Some(txn);
                    Some((l.index.clone(), l.vidx.take()))
                }
                _ => None,
            }
        };
        let derived = match new_ix.filter(|_| !sh.candidate).map(|(ix, known)| (sh.advance_vidx(known, &ix, &parsed), ix)) {
            Some((Ok(tail), ix)) => {
                let mut g = be.live();
                if let Some(l) = g.as_mut()
                    && Arc::ptr_eq(&l.index, &ix)
                {
                    l.vidx = Some(tail);
                }
                DerivedState::Current
            }
            _ => DerivedState::Stale,
        };
        Ok(CommitReceipt {
            txn,
            head: published,
            derived,
            digest,
        })
    }
}
