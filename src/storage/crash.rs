// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A memory file system that records every write and sync and can replay
//! a power loss at any event boundary.
//!
//! Scope: one directory, the one a store lives in. Every path must be
//! directly inside it and [`Vfs::sync_dir`] accepts only it.
//!
//! Model of what survives a power loss (used by the backend fault matrices):
//!
//! - A file's bytes as of its last successful [`VfsFile::sync`] survive. A
//!   failed sync makes nothing durable.
//! - Each write or length change after that is independently kept, lost, or
//!   torn ([`WriteFate`]); a torn write keeps any chosen set of its sectors.
//! - Kept writes apply in event order, except that a plan may apply
//!   overlapping writes to the same file in another order
//!   ([`CrashPlan::order`]); [`CrashPoint::all_plans`] enumerates swapping
//!   each overlapping pair.
//! - A write that failed part-way (`fail_write_partial`) recorded its
//!   written prefix as an unsynced write.
//! - Creates, renames, and removes form one ordered journal. `sync_dir`
//!   makes every earlier entry durable; after a crash an arbitrary prefix of
//!   the later entries survives. A file whose create is lost is gone,
//!   synced or not.
//! - Locks do not survive.
//!
//! Known limits of this crash model:
//!
//! - One `sync_dir` makes every earlier directory entry durable at once, and
//!   a failed `sync_dir` changes nothing. A directory barrier that reports
//!   success without effect, or name changes that land after an error, are
//!   only covered by injected faults, not by the model.
//! - A rename is one atomic step that survives whole or not at all; a
//!   platform that cannot replace atomically (half-done names) is not
//!   modelled.
//! - [`CrashPoint::recover`] makes everything it keeps durable. "The process
//!   died but the kernel cache still holds its writes" is modelled only by
//!   going on with the same `CrashVfs` without a crash.
//! - A torn write changes bytes inside its own range only, in sectors of
//!   the chosen unit. Damage to bytes outside the write range (a 4 KiB
//!   physical sector rewritten through 512-byte emulation), and file length
//!   or allocation metadata reaching the disk apart from the data, are not
//!   modelled.
//! - One directory only.
//!
//! [`VfsFile::sync`]: super::vfs::VfsFile::sync

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::vfs::{Core, Event, FaultOp, MemFile, Node, OpenMode, SharedCore, Vfs};
use crate::rand::SplitMix64;

/// Most unsynced writes [`CrashPoint::all_plans`] will enumerate.
pub const MAX_ENUMERATED_WRITES: usize = 16;

/// A write or length change not yet synced at the crash point.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PendingOp {
    /// Bytes written.
    Write {
        /// Node id.
        node: usize,
        /// Offset.
        off: u64,
        /// Bytes.
        data: Vec<u8>,
    },
    /// Length set.
    SetLen {
        /// Node id.
        node: usize,
        /// New length.
        len: u64,
    },
}

impl PendingOp {
    fn node(&self) -> usize {
        match self {
            Self::Write { node, .. } | Self::SetLen { node, .. } => *node,
        }
    }

    /// Byte range touched; a length change touches everything from the new
    /// end on.
    fn range(&self) -> (u64, u64) {
        match self {
            Self::Write { off, data, .. } => (*off, off.saturating_add(data.len() as u64)),
            Self::SetLen { len, .. } => (*len, u64::MAX),
        }
    }

    fn overlaps(&self, other: &PendingOp) -> bool {
        let (a0, a1) = self.range();
        let (b0, b1) = other.range();
        self.node() == other.node() && a0 < b1 && b0 < a1
    }
}

/// A create, rename, or remove not yet made durable by a directory sync.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DirOp {
    /// A new file.
    Link {
        /// Path.
        path: PathBuf,
        /// Node id.
        node: usize,
    },
    /// A rename.
    Rename {
        /// Old path.
        from: PathBuf,
        /// New path.
        to: PathBuf,
    },
    /// A remove.
    Unlink {
        /// Path.
        path: PathBuf,
    },
}

/// What happens to one unsynced write in a crash.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum WriteFate {
    /// Fully on disk.
    Kept,
    /// Not on disk.
    Lost,
    /// Split into `unit`-byte sectors on absolute file offsets; sector `j`
    /// of the write survives when `keep[j]` is true (missing entries are
    /// lost). A torn length change counts as kept.
    Torn {
        /// Sector size, such as 512 or 4096.
        unit: u32,
        /// Which sectors survive.
        keep: Vec<bool>,
    },
}

/// One way the disk may look after a crash.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CrashPlan {
    /// Fate of each [`CrashPoint::unsynced`] entry, in order.
    pub fates: Vec<WriteFate>,
    /// Order in which the surviving entries reach the disk: a permutation
    /// of `0..fates.len()`. Empty means event order.
    pub order: Vec<usize>,
    /// How many [`CrashPoint::pending_dir_ops`] entries survive (a prefix).
    pub dir_ops_kept: usize,
}

struct Base {
    dir: PathBuf,
    names: BTreeMap<PathBuf, usize>,
    nodes: Vec<Vec<u8>>,
}

/// A recording memory file system for one directory. Clones share files
/// and the event log.
#[derive(Clone)]
pub struct CrashVfs {
    core: SharedCore,
    base: Arc<Base>,
}

impl CrashVfs {
    /// An empty directory `dir` with an empty event log.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self::from_state(Base {
            dir: dir.to_path_buf(),
            names: BTreeMap::new(),
            nodes: Vec::new(),
        })
    }

    fn from_state(base: Base) -> Self {
        let mut core = Core::default();
        for data in &base.nodes {
            core.nodes.push(Node::with_data(data.clone()));
        }
        core.names = base.names.clone();
        core.log = Some(Vec::new());
        core.dir = Some(base.dir.clone());
        Self {
            core: SharedCore::new(core),
            base: Arc::new(base),
        }
    }

    /// The directory this file system holds.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.base.dir
    }

    /// Every event so far, in order.
    #[must_use]
    pub fn events(&self) -> Vec<Event> {
        self.core.lock().log.clone().unwrap_or_default()
    }

    /// Number of events. Crash points are `0..=boundaries()`.
    #[must_use]
    pub fn boundaries(&self) -> usize {
        self.core.lock().log.as_ref().map_or(0, Vec::len)
    }

    /// Appends a marker event, for example when a commit is acknowledged.
    pub fn mark(&self, label: &str) {
        if let Some(log) = &mut self.core.lock().log {
            log.push(Event::Mark(label.to_owned()));
        }
    }

    /// Contents of the file at `path` as running code sees it now.
    #[must_use]
    pub fn contents(&self, path: &Path) -> Option<Vec<u8>> {
        self.core.contents(path)
    }

    /// Every path, ascending.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        self.core.paths()
    }

    /// Makes the operation `op` fail with `kind` after `skip` more
    /// successful calls of it. One-shot. A failed sync leaves the data
    /// unsynced.
    pub fn fail_op(&self, op: FaultOp, skip: u64, kind: io::ErrorKind) {
        self.core.inject(op, skip, kind, 0);
    }

    /// Makes a write, after `skip` more successful writes, store only its
    /// first `written` bytes (unsynced) and then fail with `kind`. One-shot.
    pub fn fail_write_partial(&self, skip: u64, written: usize, kind: io::ErrorKind) {
        self.core.inject(FaultOp::Write, skip, kind, written);
    }

    /// The disk state if power is lost after the first `at` events
    /// (clamped to [`CrashVfs::boundaries`]).
    #[must_use]
    pub fn crash_at(&self, at: usize) -> CrashPoint {
        let events = self.events();
        let mut nodes: Vec<Vec<u8>> = self.base.nodes.clone();
        let mut node_pending: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
        let mut names = self.base.names.clone();
        let mut ops: Vec<(PendingOp, bool)> = Vec::new();
        let mut dir_ops: Vec<DirOp> = Vec::new();
        for e in events.into_iter().take(at) {
            match e {
                Event::Create { path, node } => {
                    ensure(&mut nodes, &mut node_pending, node);
                    dir_ops.push(DirOp::Link { path, node });
                }
                Event::Write { node, off, data } => {
                    ensure(&mut nodes, &mut node_pending, node);
                    if let Some(p) = node_pending.get_mut(node) {
                        p.push(ops.len());
                    }
                    ops.push((PendingOp::Write { node, off, data }, false));
                }
                Event::SetLen { node, len } => {
                    ensure(&mut nodes, &mut node_pending, node);
                    if let Some(p) = node_pending.get_mut(node) {
                        p.push(ops.len());
                    }
                    ops.push((PendingOp::SetLen { node, len }, false));
                }
                Event::Sync { node } => {
                    let pending = node_pending.get_mut(node).map(std::mem::take).unwrap_or_default();
                    for i in pending {
                        if let Some((op, synced)) = ops.get_mut(i) {
                            *synced = true;
                            if let Some(data) = nodes.get_mut(node) {
                                apply(data, op, &WriteFate::Kept);
                            }
                        }
                    }
                }
                Event::Rename { from, to } => dir_ops.push(DirOp::Rename { from, to }),
                Event::Remove { path } => dir_ops.push(DirOp::Unlink { path }),
                Event::SyncDir { .. } => {
                    for op in dir_ops.drain(..) {
                        apply_dir(&mut names, op);
                    }
                }
                Event::Failed { .. } | Event::Mark(_) => {}
            }
        }
        CrashPoint {
            dir: self.base.dir.clone(),
            names,
            nodes,
            unsynced: ops.into_iter().filter(|(_, s)| !s).map(|(op, _)| op).collect(),
            dir_ops,
        }
    }
}

impl Vfs for CrashVfs {
    type File = MemFile;

    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<MemFile> {
        self.core.open(path, mode)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.core.rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        self.core.remove(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.core.sync_dir(dir)
    }

    fn still_names(&self, path: &Path, file: &MemFile) -> io::Result<bool> {
        Ok(self.core.still_names(path, file))
    }
}

fn ensure(nodes: &mut Vec<Vec<u8>>, pending: &mut Vec<Vec<usize>>, n: usize) {
    while nodes.len() <= n {
        nodes.push(Vec::new());
        pending.push(Vec::new());
    }
}

fn write_into(data: &mut Vec<u8>, off: u64, bytes: &[u8]) {
    let Ok(start) = usize::try_from(off) else {
        return;
    };
    let end = start.saturating_add(bytes.len());
    if data.len() < end {
        data.resize(end, 0);
    }
    if let Some(dst) = data.get_mut(start..end) {
        dst.copy_from_slice(bytes);
    }
}

fn apply(data: &mut Vec<u8>, op: &PendingOp, fate: &WriteFate) {
    match (op, fate) {
        (_, WriteFate::Lost) => {}
        (PendingOp::SetLen { len, .. }, _) => {
            data.resize(usize::try_from(*len).unwrap_or(usize::MAX), 0);
        }
        (PendingOp::Write { off, data: bytes, .. }, WriteFate::Kept) => write_into(data, *off, bytes),
        (PendingOp::Write { off, data: bytes, .. }, WriteFate::Torn { unit, keep }) => {
            let unit = u64::from((*unit).max(1));
            let first = off / unit;
            let mut i = 0usize;
            while i < bytes.len() {
                let pos = off + i as u64;
                let sector = pos / unit;
                let room = (sector + 1) * unit - pos;
                let chunk = usize::try_from(room).unwrap_or(usize::MAX).min(bytes.len() - i);
                let j = usize::try_from(sector - first).unwrap_or(usize::MAX);
                if keep.get(j).copied().unwrap_or(false)
                    && let Some(part) = bytes.get(i..i + chunk)
                {
                    write_into(data, pos, part);
                }
                i += chunk;
            }
        }
    }
}

fn apply_dir(names: &mut BTreeMap<PathBuf, usize>, op: DirOp) {
    match op {
        DirOp::Link { path, node } => {
            names.insert(path, node);
        }
        DirOp::Rename { from, to } => {
            if let Some(n) = names.remove(&from) {
                names.insert(to, n);
            }
        }
        DirOp::Unlink { path } => {
            names.remove(&path);
        }
    }
}

fn sectors(op: &PendingOp, unit: u32) -> usize {
    match op {
        PendingOp::Write { off, data, .. } if !data.is_empty() => {
            let unit = u64::from(unit.max(1));
            let last = (off + data.len() as u64 - 1) / unit;
            usize::try_from(last - off / unit + 1).unwrap_or(0)
        }
        _ => 0,
    }
}

/// The disk at one crash point, before choosing what survived.
#[derive(Clone, Debug)]
pub struct CrashPoint {
    dir: PathBuf,
    names: BTreeMap<PathBuf, usize>,
    nodes: Vec<Vec<u8>>,
    unsynced: Vec<PendingOp>,
    dir_ops: Vec<DirOp>,
}

impl CrashPoint {
    /// Writes and length changes not synced, in event order.
    #[must_use]
    pub fn unsynced(&self) -> &[PendingOp] {
        &self.unsynced
    }

    /// Directory entries after the last directory sync, in event order.
    #[must_use]
    pub fn pending_dir_ops(&self) -> &[DirOp] {
        &self.dir_ops
    }

    /// The plan where everything survived in event order.
    #[must_use]
    pub fn keep_all(&self) -> CrashPlan {
        CrashPlan {
            fates: vec![WriteFate::Kept; self.unsynced.len()],
            order: Vec::new(),
            dir_ops_kept: self.dir_ops.len(),
        }
    }

    /// The plan where nothing unsynced survived.
    #[must_use]
    pub fn lose_all(&self) -> CrashPlan {
        CrashPlan {
            fates: vec![WriteFate::Lost; self.unsynced.len()],
            order: Vec::new(),
            dir_ops_kept: 0,
        }
    }

    /// Pairs `(i, j)`, `i < j`, of unsynced entries on the same file whose
    /// byte ranges overlap, so their arrival order matters.
    #[must_use]
    pub fn overlapping_pairs(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for (i, a) in self.unsynced.iter().enumerate() {
            for (j, b) in self.unsynced.iter().enumerate().skip(i + 1) {
                if a.overlaps(b) {
                    out.push((i, j));
                }
            }
        }
        out
    }

    /// Every keep/lose subset of the unsynced entries, times every
    /// surviving directory prefix, times event order and each order that
    /// swaps one overlapping pair where both survive. `None` when there are
    /// more than `max_writes` (capped at [`MAX_ENUMERATED_WRITES`]) entries.
    #[must_use]
    pub fn all_plans(&self, max_writes: usize) -> Option<Vec<CrashPlan>> {
        let n = self.unsynced.len();
        if n > max_writes.min(MAX_ENUMERATED_WRITES) {
            return None;
        }
        let pairs = self.overlapping_pairs();
        let mut out = Vec::new();
        for mask in 0u32..(1u32 << n) {
            let kept = |i: usize| (mask >> i) & 1 == 1;
            let fates: Vec<WriteFate> = (0..n)
                .map(|i| if kept(i) { WriteFate::Kept } else { WriteFate::Lost })
                .collect();
            let mut orders = vec![Vec::new()];
            for &(i, j) in &pairs {
                if kept(i) && kept(j) {
                    let mut o: Vec<usize> = (0..n).collect();
                    o.swap(i, j);
                    orders.push(o);
                }
            }
            for order in orders {
                for k in 0..=self.dir_ops.len() {
                    out.push(CrashPlan {
                        fates: fates.clone(),
                        order: order.clone(),
                        dir_ops_kept: k,
                    });
                }
            }
        }
        Some(out)
    }

    /// A random plan: each entry kept, lost, or torn into independently
    /// chosen `tear_unit` sectors; a random order swap of one overlapping
    /// pair half the time; a random directory prefix.
    pub fn random_plan(&self, rng: &mut SplitMix64, tear_unit: u32) -> CrashPlan {
        let fates = self
            .unsynced
            .iter()
            .map(|op| match rng.next_below(3) {
                0 => WriteFate::Lost,
                1 => WriteFate::Kept,
                _ => WriteFate::Torn {
                    unit: tear_unit,
                    keep: (0..sectors(op, tear_unit)).map(|_| rng.next_below(2) == 1).collect(),
                },
            })
            .collect();
        let pairs = self.overlapping_pairs();
        let mut order = Vec::new();
        if !pairs.is_empty() && rng.next_below(2) == 1 {
            let k = usize::try_from(rng.next_below(pairs.len() as u64)).unwrap_or(0);
            if let Some(&(i, j)) = pairs.get(k) {
                order = (0..self.unsynced.len()).collect();
                order.swap(i, j);
            }
        }
        let dir_ops_kept = usize::try_from(rng.next_below(self.dir_ops.len() as u64 + 1)).unwrap_or(0);
        CrashPlan {
            fates,
            order,
            dir_ops_kept,
        }
    }

    /// The file system after reboot under `plan`. Everything in it is
    /// durable and its event log starts empty.
    pub fn recover(&self, plan: &CrashPlan) -> io::Result<CrashVfs> {
        let n = self.unsynced.len();
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "crash plan does not match the crash point");
        if plan.fates.len() != n || plan.dir_ops_kept > self.dir_ops.len() {
            return Err(bad());
        }
        let order: Vec<usize> = if plan.order.is_empty() {
            (0..n).collect()
        } else {
            let mut sorted = plan.order.clone();
            sorted.sort_unstable();
            if sorted != (0..n).collect::<Vec<_>>() {
                return Err(bad());
            }
            plan.order.clone()
        };
        let mut nodes = self.nodes.clone();
        for i in order {
            if let (Some(op), Some(fate)) = (self.unsynced.get(i), plan.fates.get(i))
                && let Some(data) = nodes.get_mut(op.node())
            {
                apply(data, op, fate);
            }
        }
        let mut names = self.names.clone();
        for op in self.dir_ops.iter().take(plan.dir_ops_kept) {
            apply_dir(&mut names, op.clone());
        }
        let mut base = Base {
            dir: self.dir.clone(),
            names: BTreeMap::new(),
            nodes: Vec::new(),
        };
        let mut remap = BTreeMap::new();
        for (path, old) in names {
            let new = match remap.get(&old) {
                Some(n) => *n,
                None => {
                    let n = base.nodes.len();
                    base.nodes.push(nodes.get(old).cloned().unwrap_or_default());
                    remap.insert(old, n);
                    n
                }
            };
            base.names.insert(path, new);
        }
        Ok(CrashVfs::from_state(base))
    }
}
