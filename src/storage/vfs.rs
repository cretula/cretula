// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! File layer under the persistent backends.
//!
//! Every file access of a backend goes through [`Vfs`] and [`VfsFile`] so
//! tests can swap the real file system ([`OsVfs`]) for memory ([`MemVfs`])
//! or for a memory file system that can simulate power loss
//! ([`CrashVfs`](super::crash::CrashVfs)).
//!
//! All reads and writes are positional; nothing uses a file cursor.
//!
//! Locks follow `std::fs::File::try_lock`: they belong to one open handle,
//! a second handle on the same file conflicts even inside one process, and
//! closing the handle releases them. On Windows a locked range cannot be
//! written even by a shared-lock holder, so a backend never writes a file
//! it uses as a lock.
//!
//! File lifecycle every backend follows:
//!
//! - **Lock files** (`<name>.lock`, `<name>.open`, `<name>.readers`):
//!   [`OpenMode::Create`], locked, never written, never removed while the
//!   store exists.
//! - **Data files** (`.vlog`, `.vlm`): [`OpenMode::ReadWrite`] for writers,
//!   [`OpenMode::ReadOnly`] for readers; created once by the store creator.
//! - **Replacement files** (`.vidx.tmp`, `.rewrite-pending`):
//!   [`OpenMode::CreateNew`] (a leftover is removed first), written, synced,
//!   closed, renamed over the target, then the directory is synced. Every
//!   handle on the target is closed before the rename: Windows refuses to
//!   replace an open file (`ERROR_SHARING_VIOLATION` or access denied).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// How to open a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpenMode {
    /// Existing file, reads only. Writes fail with `PermissionDenied`.
    ReadOnly,
    /// Existing file, reads and writes.
    ReadWrite,
    /// Reads and writes; a missing file is created empty. Never truncates.
    Create,
    /// A new empty file, created atomically; `AlreadyExists` if the path
    /// exists.
    CreateNew,
}

/// A file system.
pub trait Vfs: Send + Sync + 'static {
    /// Open file type.
    type File: VfsFile;
    /// Opens `path` in `mode`.
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File>;
    /// Renames `from` to `to`, replacing `to`.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Removes a file.
    fn remove(&self, path: &Path) -> io::Result<()>;
    /// Makes creates, renames, and removes in `dir` durable.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    /// Takes the group and other permissions off the existing file `path`
    /// (a writable open of a store made with wider permissions). A missing
    /// file is no error; one that is not a regular file (a symbolic link is
    /// never followed) or whose mode cannot be changed is. The default does
    /// nothing: a file system without permissions.
    fn tighten(&self, path: &Path) -> io::Result<()> {
        let _ = path;
        Ok(())
    }
    /// Checks the directory `dir` a store is opened for writing in: no
    /// other account may remove or rename its files there (a writable open
    /// of an existing store, or a create). The default does nothing: a file
    /// system without accounts.
    fn secure_dir(&self, dir: &Path) -> io::Result<()> {
        let _ = dir;
        Ok(())
    }
    /// Whether `path` still names the open file `file`: not removed, not
    /// renamed over. A lock is held on an open file, so a lock file that is
    /// no longer at its name excludes no one who opens the name. The
    /// default answers yes: a file system that cannot tell.
    fn still_names(&self, path: &Path, file: &Self::File) -> io::Result<bool> {
        let _ = (path, file);
        Ok(true)
    }
}

/// An open file.
pub trait VfsFile: Send + Sync {
    /// Reads at `off`. Returns 0 at or past the end.
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize>;
    /// Writes all of `buf` at `off`, extending the file with zeros if needed.
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()>;
    /// Truncates or extends the file.
    fn set_len(&self, len: u64) -> io::Result<()>;
    /// Makes the contents durable.
    fn sync(&self) -> io::Result<()>;
    /// File length.
    fn len(&self) -> io::Result<u64>;
    /// Whether the file is empty.
    fn is_empty(&self) -> io::Result<bool> {
        Ok(self.len()? == 0)
    }
    /// Tries the exclusive lock. `Ok(false)` if another handle holds a lock.
    fn try_lock(&self) -> io::Result<bool>;
    /// Tries a shared lock. `Ok(false)` if another handle holds the
    /// exclusive lock.
    fn try_lock_shared(&self) -> io::Result<bool>;
    /// Releases this handle's lock.
    fn unlock(&self) -> io::Result<()>;
    /// Fills `buf` from `off` or fails with `UnexpectedEof`.
    fn read_exact_at(&self, buf: &mut [u8], off: u64) -> io::Result<()> {
        let mut done = 0usize;
        while let Some(rest) = buf.get_mut(done..) {
            if rest.is_empty() {
                return Ok(());
            }
            let n = self.read_at(rest, off + done as u64)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            done += n;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- OS

/// The real file system through `std::fs`.
///
/// Unix uses `read_at`/`write_at`. Windows uses `seek_read`/`seek_write`
/// on one handle per open file; those calls move the handle's cursor, but
/// nothing here reads the cursor, so concurrent calls stay correct. Reads
/// on one Windows handle are serialized by the OS, so a data file
/// ([`OpenMode::ReadOnly`] or [`OpenMode::ReadWrite`]) keeps a small pool
/// of extra read-only handles, opened by path the first time two reads
/// overlap. The path names the same file for as long as the handle is open:
/// a store is only replaced under the exclusive open lock, after every
/// handle on it is closed.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsVfs;

/// An open OS file.
#[derive(Debug)]
pub struct OsFile {
    file: File,
    #[cfg(windows)]
    pool: Option<ReadPool>,
}

/// Most extra read handles one Windows file keeps.
#[cfg(windows)]
const POOL_MAX: usize = 8;

#[cfg(windows)]
#[derive(Debug)]
struct ReadPool {
    path: PathBuf,
    busy: std::sync::atomic::AtomicBool,
    opened: std::sync::atomic::AtomicUsize,
    idle: Mutex<Vec<File>>,
}

#[cfg(windows)]
impl ReadPool {
    fn read(&self, primary: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        use std::sync::atomic::Ordering;
        if self.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            let r = primary.seek_read(buf, off);
            self.busy.store(false, Ordering::Release);
            return r;
        }
        let spare = self.idle.lock().unwrap_or_else(PoisonError::into_inner).pop();
        let spare = match spare {
            Some(f) => f,
            None if self.opened.fetch_add(1, Ordering::Relaxed) < POOL_MAX => match File::open(&self.path) {
                Ok(f) => f,
                Err(_) => {
                    self.opened.fetch_sub(1, Ordering::Relaxed);
                    return primary.seek_read(buf, off);
                }
            },
            None => {
                self.opened.fetch_sub(1, Ordering::Relaxed);
                return primary.seek_read(buf, off);
            }
        };
        let r = spare.seek_read(buf, off);
        self.idle.lock().unwrap_or_else(PoisonError::into_inner).push(spare);
        r
    }
}

impl Vfs for OsVfs {
    type File = OsFile;

    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<OsFile> {
        Ok(OsFile {
            file: open_os(path, mode)?,
            #[cfg(windows)]
            pool: matches!(mode, OpenMode::ReadOnly | OpenMode::ReadWrite).then(|| ReadPool {
                path: path.to_path_buf(),
                busy: std::sync::atomic::AtomicBool::new(false),
                opened: std::sync::atomic::AtomicUsize::new(0),
                idle: Mutex::new(Vec::new()),
            }),
        })
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    #[cfg(unix)]
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }

    /// Windows cannot sync a directory through `std`; NTFS journals renames.
    #[cfg(not(unix))]
    fn sync_dir(&self, _dir: &Path) -> io::Result<()> {
        Ok(())
    }

    fn tighten(&self, path: &Path) -> io::Result<()> {
        crate::fsperm::tighten_private(path)
    }

    fn secure_dir(&self, dir: &Path) -> io::Result<()> {
        crate::fsperm::store_dir(dir)
    }

    /// Unix: same device and inode, and the file still has a link. Elsewhere
    /// the standard library cannot name a file's identity, and the answer
    /// is yes.
    fn still_names(&self, path: &Path, file: &OsFile) -> io::Result<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let held = file.file.metadata()?;
            match fs::symlink_metadata(path) {
                Ok(m) => Ok(held.nlink() > 0 && (m.dev(), m.ino()) == (held.dev(), held.ino())),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (path, file);
            Ok(true)
        }
    }
}

/// Opens `path` in `mode` (reads always) without waiting. A file this
/// creates is the owner's alone; an existing file keeps its mode.
fn open_mode(path: &Path, mode: OpenMode) -> io::Result<File> {
    let mut o = crate::fsperm::private_options_nowait();
    o.read(true);
    match mode {
        OpenMode::ReadOnly => {}
        OpenMode::ReadWrite => {
            o.write(true);
        }
        OpenMode::Create => {
            o.write(true).create(true).truncate(false);
        }
        OpenMode::CreateNew => {
            o.write(true).create_new(true);
        }
    }
    o.open(path)
}

#[cfg(unix)]
fn not_regular(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file (a symbolic link, a named pipe?): a store file must be one", path.display()))
}

/// Opens a store file. On Unix only a regular file opens: someone who can
/// write the directory may put a symbolic link, a named pipe, or a device
/// at a store's name. The path is looked at without following a link,
/// then opened without waiting ([`crate::fsperm::private_options_nowait`]),
/// and the handle must be a regular file and the very file looked at (same
/// device and inode); a link or a pipe swapped in between is not used. A
/// missing file that [`OpenMode::Create`] makes is created exclusively,
/// which never follows a link.
#[cfg(unix)]
fn open_os(path: &Path, mode: OpenMode) -> io::Result<File> {
    use std::os::unix::fs::MetadataExt;
    let checked = |f: File, seen: Option<&fs::Metadata>| -> io::Result<File> {
        let m = f.metadata()?;
        if !m.file_type().is_file() {
            return Err(not_regular(path));
        }
        if seen.is_some_and(|s| (s.dev(), s.ino()) != (m.dev(), m.ino())) {
            return Err(io::Error::other(format!("{} changed while it was opened", path.display())));
        }
        Ok(f)
    };
    if mode == OpenMode::CreateNew {
        return checked(open_mode(path, mode)?, None);
    }
    for _ in 0..3 {
        let seen = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound && mode == OpenMode::Create => {
                match open_mode(path, OpenMode::CreateNew) {
                    Ok(f) => return checked(f, None),
                    // Made by someone else meanwhile: look again.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        if !seen.file_type().is_file() {
            return Err(not_regular(path));
        }
        let existing = if mode == OpenMode::Create { OpenMode::ReadWrite } else { mode };
        match open_mode(path, existing) {
            Ok(f) => return checked(f, Some(&seen)),
            // Removed after the look: look again.
            Err(e) if e.kind() == io::ErrorKind::NotFound && mode == OpenMode::Create => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(format!("{} kept changing while it was opened", path.display())))
}

#[cfg(not(unix))]
fn open_os(path: &Path, mode: OpenMode) -> io::Result<File> {
    open_mode(path, mode)
}

/// Opens the store file `path` for reading the way [`OsVfs`] does: only a
/// regular file, no symbolic link followed, no wait on a named pipe. For
/// the places that read a store file whole by its path (a preview's copy,
/// a CI compare) instead of through a backend.
pub(crate) fn open_store_file(path: &Path) -> io::Result<File> {
    open_os(path, OpenMode::ReadOnly)
}

fn lock_result(r: Result<(), fs::TryLockError>) -> io::Result<bool> {
    match r {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}

impl VfsFile for OsFile {
    #[cfg(unix)]
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(&self.file, buf, off)
    }

    #[cfg(windows)]
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        match &self.pool {
            Some(pool) => pool.read(&self.file, buf, off),
            None => std::os::windows::fs::FileExt::seek_read(&self.file, buf, off),
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn read_at(&self, _buf: &mut [u8], _off: u64) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    #[cfg(unix)]
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        std::os::unix::fs::FileExt::write_all_at(&self.file, buf, off)
    }

    #[cfg(windows)]
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        let mut done = 0usize;
        while let Some(rest) = buf.get(done..) {
            if rest.is_empty() {
                break;
            }
            let n = std::os::windows::fs::FileExt::seek_write(&self.file, rest, off + done as u64)?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            done += n;
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    fn write_at(&self, _buf: &[u8], _off: u64) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn sync(&self) -> io::Result<()> {
        let _t = super::probe::span(super::probe::Seg::Sync);
        self.file.sync_all()
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn try_lock(&self) -> io::Result<bool> {
        lock_result(self.file.try_lock())
    }

    fn try_lock_shared(&self) -> io::Result<bool> {
        lock_result(self.file.try_lock_shared())
    }

    fn unlock(&self) -> io::Result<()> {
        self.file.unlock()
    }
}

/// Releases the handle's lock before it closes. Closing alone releases a
/// Unix lock only when no copy of the descriptor is left, and a child
/// process spawned by another thread holds a copy until its `exec` closes
/// it: a store dropped and opened again right then reads as busy.
impl Drop for OsFile {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

// ---------------------------------------------------------------- memory core

/// Which operation an injected fault hits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultOp {
    /// [`VfsFile::write_at`].
    Write,
    /// [`VfsFile::set_len`].
    SetLen,
    /// [`VfsFile::sync`].
    Sync,
    /// [`Vfs::rename`].
    Rename,
    /// [`Vfs::remove`].
    Remove,
    /// [`Vfs::sync_dir`].
    SyncDir,
}

/// One recorded file-system event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// A file was created at `path` as node `node`.
    Create {
        /// Path.
        path: PathBuf,
        /// Node id.
        node: usize,
    },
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
    /// A file was synced.
    Sync {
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
    Remove {
        /// Path.
        path: PathBuf,
    },
    /// A directory sync.
    SyncDir {
        /// Directory.
        dir: PathBuf,
    },
    /// An operation that failed by injection. A partial write records its
    /// written prefix as a `Write` event first; any other failed operation
    /// changed nothing.
    Failed {
        /// Which operation.
        op: FaultOp,
    },
    /// A test marker, for example "commit 3 acknowledged".
    Mark(String),
}

#[derive(Default)]
pub(crate) struct Node {
    data: Vec<u8>,
    exclusive: Option<u64>,
    shared: BTreeSet<u64>,
    /// Open handles; a node with none and no name is unreachable.
    handles: usize,
}

impl Node {
    pub(crate) fn with_data(data: Vec<u8>) -> Node {
        Node {
            data,
            ..Node::default()
        }
    }
}

struct Fault {
    op: FaultOp,
    skip: u64,
    kind: io::ErrorKind,
    /// For writes: bytes written before the error.
    partial: usize,
}

#[derive(Default)]
pub(crate) struct Core {
    pub(crate) nodes: Vec<Node>,
    pub(crate) names: BTreeMap<PathBuf, usize>,
    next_handle: u64,
    pub(crate) log: Option<Vec<Event>>,
    faults: Vec<Fault>,
    /// When set, every path must be directly inside this directory.
    pub(crate) dir: Option<PathBuf>,
}

fn not_found() -> io::Error {
    io::Error::from(io::ErrorKind::NotFound)
}

fn outside_dir() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "path is outside the file system's directory")
}

fn stale_node() -> io::Error {
    io::Error::other("memory file node is missing")
}

impl Core {
    fn record(&mut self, e: Event) {
        if let Some(log) = &mut self.log {
            log.push(e);
        }
    }

    fn check_path(&self, path: &Path) -> io::Result<()> {
        match &self.dir {
            Some(d) if path.parent() != Some(d.as_path()) => Err(outside_dir()),
            _ => Ok(()),
        }
    }

    /// Takes the pending fault for `op`, if one is due: `(kind, partial)`.
    fn due(&mut self, op: FaultOp) -> Option<(io::ErrorKind, usize)> {
        let mut hit = None;
        for (i, f) in self.faults.iter_mut().enumerate() {
            if f.op == op {
                if f.skip == 0 {
                    hit = Some((i, f.kind, f.partial));
                    break;
                }
                f.skip -= 1;
            }
        }
        let (i, kind, partial) = hit?;
        self.faults.remove(i);
        Some((kind, partial))
    }

    /// Fails the operation if a fault for `op` is due.
    fn fault(&mut self, op: FaultOp) -> io::Result<()> {
        if let Some((kind, _)) = self.due(op) {
            self.record(Event::Failed { op });
            return Err(io::Error::from(kind));
        }
        Ok(())
    }

    fn node_mut(&mut self, node: usize) -> io::Result<&mut Node> {
        self.nodes.get_mut(node).ok_or_else(stale_node)
    }

    fn node(&self, node: usize) -> io::Result<&Node> {
        self.nodes.get(node).ok_or_else(stale_node)
    }

    fn open(&mut self, path: &Path, mode: OpenMode) -> io::Result<(usize, u64)> {
        self.check_path(path)?;
        let node = match (self.names.get(path), mode) {
            (Some(_), OpenMode::CreateNew) => {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            (Some(n), _) => *n,
            (None, OpenMode::Create | OpenMode::CreateNew) => {
                let n = self.nodes.len();
                self.nodes.push(Node::default());
                self.names.insert(path.to_path_buf(), n);
                self.record(Event::Create {
                    path: path.to_path_buf(),
                    node: n,
                });
                n
            }
            (None, _) => return Err(not_found()),
        };
        self.node_mut(node)?.handles += 1;
        self.next_handle += 1;
        Ok((node, self.next_handle))
    }

    /// Frees the bytes of a node that no name and no handle reaches any
    /// more, so replaced files do not pile up in memory.
    fn release_if_unreachable(&mut self, node: usize) {
        if self.names.values().any(|n| *n == node) {
            return;
        }
        if let Some(n) = self.nodes.get_mut(node)
            && n.handles == 0
        {
            n.data = Vec::new();
        }
    }

    fn close(&mut self, node: usize, handle: u64) {
        self.unlock(node, handle);
        if let Some(n) = self.nodes.get_mut(node) {
            n.handles = n.handles.saturating_sub(1);
        }
        self.release_if_unreachable(node);
    }

    fn write(&mut self, node: usize, buf: &[u8], off: u64) -> io::Result<()> {
        let start = usize::try_from(off).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        start
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        self.node(node)?;
        let fault = self.due(FaultOp::Write);
        let len = fault.map_or(buf.len(), |(_, partial)| partial.min(buf.len()));
        if let Some(part) = buf.get(..len)
            && !part.is_empty()
        {
            let n = self.node_mut(node)?;
            let end = start + len;
            if n.data.len() < end {
                n.data.resize(end, 0);
            }
            if let Some(dst) = n.data.get_mut(start..end) {
                dst.copy_from_slice(part);
            }
            self.record(Event::Write {
                node,
                off,
                data: part.to_vec(),
            });
        }
        if let Some((kind, _)) = fault {
            self.record(Event::Failed { op: FaultOp::Write });
            return Err(io::Error::from(kind));
        }
        Ok(())
    }

    fn set_len(&mut self, node: usize, len: u64) -> io::Result<()> {
        let l = usize::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        self.fault(FaultOp::SetLen)?;
        self.node_mut(node)?.data.resize(l, 0);
        self.record(Event::SetLen { node, len });
        Ok(())
    }

    fn sync(&mut self, node: usize) -> io::Result<()> {
        self.node(node)?;
        self.fault(FaultOp::Sync)?;
        self.record(Event::Sync { node });
        Ok(())
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        self.check_path(from)?;
        self.check_path(to)?;
        if !self.names.contains_key(from) {
            return Err(not_found());
        }
        self.fault(FaultOp::Rename)?;
        if let Some(n) = self.names.remove(from)
            && let Some(old) = self.names.insert(to.to_path_buf(), n)
            && old != n
        {
            self.release_if_unreachable(old);
        }
        self.record(Event::Rename {
            from: from.to_path_buf(),
            to: to.to_path_buf(),
        });
        Ok(())
    }

    fn remove(&mut self, path: &Path) -> io::Result<()> {
        self.check_path(path)?;
        if !self.names.contains_key(path) {
            return Err(not_found());
        }
        self.fault(FaultOp::Remove)?;
        if let Some(n) = self.names.remove(path) {
            self.release_if_unreachable(n);
        }
        self.record(Event::Remove {
            path: path.to_path_buf(),
        });
        Ok(())
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        if self.dir.as_deref().is_some_and(|d| d != dir) {
            return Err(outside_dir());
        }
        self.fault(FaultOp::SyncDir)?;
        self.record(Event::SyncDir {
            dir: dir.to_path_buf(),
        });
        Ok(())
    }

    fn try_lock(&mut self, node: usize, handle: u64, exclusive: bool) -> io::Result<bool> {
        let n = self.node_mut(node)?;
        if n.exclusive.is_some_and(|h| h != handle) {
            return Ok(false);
        }
        if exclusive {
            if n.shared.iter().any(|h| *h != handle) {
                return Ok(false);
            }
            n.shared.remove(&handle);
            n.exclusive = Some(handle);
        } else {
            n.exclusive = None;
            n.shared.insert(handle);
        }
        Ok(true)
    }

    fn unlock(&mut self, node: usize, handle: u64) {
        if let Some(n) = self.nodes.get_mut(node) {
            if n.exclusive == Some(handle) {
                n.exclusive = None;
            }
            n.shared.remove(&handle);
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct SharedCore(Arc<Mutex<Core>>);

impl SharedCore {
    pub(crate) fn new(core: Core) -> Self {
        Self(Arc::new(Mutex::new(core)))
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Core> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn open(&self, path: &Path, mode: OpenMode) -> io::Result<MemFile> {
        let (node, handle) = self.lock().open(path, mode)?;
        Ok(MemFile {
            core: self.clone(),
            node,
            handle,
            writable: mode != OpenMode::ReadOnly,
        })
    }

    pub(crate) fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.lock().rename(from, to)
    }

    pub(crate) fn remove(&self, path: &Path) -> io::Result<()> {
        self.lock().remove(path)
    }

    pub(crate) fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.lock().sync_dir(dir)
    }

    pub(crate) fn still_names(&self, path: &Path, file: &MemFile) -> bool {
        self.lock().names.get(path) == Some(&file.node)
    }

    pub(crate) fn contents(&self, path: &Path) -> Option<Vec<u8>> {
        let core = self.lock();
        let n = *core.names.get(path)?;
        core.nodes.get(n).map(|node| node.data.clone())
    }

    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.lock().names.keys().cloned().collect()
    }

    pub(crate) fn inject(&self, op: FaultOp, skip: u64, kind: io::ErrorKind, partial: usize) {
        self.lock().faults.push(Fault {
            op,
            skip,
            kind,
            partial,
        });
    }
}

/// An open file of [`MemVfs`] or [`CrashVfs`](super::crash::CrashVfs).
/// Renames and removes do not affect it: it keeps the file it opened.
pub struct MemFile {
    core: SharedCore,
    node: usize,
    handle: u64,
    writable: bool,
}

impl MemFile {
    fn writable(&self) -> io::Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }
}

impl Drop for MemFile {
    fn drop(&mut self) {
        self.core.lock().close(self.node, self.handle);
    }
}

impl VfsFile for MemFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let core = self.core.lock();
        let data = &core.node(self.node)?.data;
        let start = usize::try_from(off).unwrap_or(usize::MAX);
        let Some(src) = data.get(start..) else {
            return Ok(0);
        };
        let n = src.len().min(buf.len());
        if let (Some(d), Some(s)) = (buf.get_mut(..n), src.get(..n)) {
            d.copy_from_slice(s);
        }
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        self.writable()?;
        self.core.lock().write(self.node, buf, off)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.writable()?;
        self.core.lock().set_len(self.node, len)
    }

    fn sync(&self) -> io::Result<()> {
        self.core.lock().sync(self.node)
    }

    fn len(&self) -> io::Result<u64> {
        Ok(self.core.lock().node(self.node)?.data.len() as u64)
    }

    fn try_lock(&self) -> io::Result<bool> {
        self.core.lock().try_lock(self.node, self.handle, true)
    }

    fn try_lock_shared(&self) -> io::Result<bool> {
        self.core.lock().try_lock(self.node, self.handle, false)
    }

    fn unlock(&self) -> io::Result<()> {
        self.core.lock().unlock(self.node, self.handle);
        Ok(())
    }
}

/// A file system in memory. Clones share the same files.
#[derive(Clone, Default)]
pub struct MemVfs {
    core: SharedCore,
}

impl MemVfs {
    /// An empty file system.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Contents of the file at `path`.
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
    /// successful calls of it. One-shot.
    pub fn fail_op(&self, op: FaultOp, skip: u64, kind: io::ErrorKind) {
        self.core.inject(op, skip, kind, 0);
    }

    /// Makes a write, after `skip` more successful writes, store only its
    /// first `written` bytes and then fail with `kind`. One-shot.
    pub fn fail_write_partial(&self, skip: u64, written: usize, kind: io::ErrorKind) {
        self.core.inject(FaultOp::Write, skip, kind, written);
    }
}

impl Vfs for MemVfs {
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

// ---------------------------------------------------------------- private CI store

/// One candidate's private slots and append tail over an immutable image.
/// The image has its own allocation, so a fork never copies the log prefix.
pub(super) struct CandidateVfs {
    path: PathBuf,
    auxiliary: MemVfs,
    image: Arc<Vec<u8>>,
    boundary: usize,
    delta: Arc<Mutex<CandidateDelta>>,
}

struct CandidateDelta {
    slots: Vec<u8>,
    tail: Vec<u8>,
}

impl CandidateVfs {
    pub(super) fn new(path: PathBuf, image: Arc<Vec<u8>>, boundary: usize) -> io::Result<Self> {
        let start = super::logfmt::LOG_START as usize;
        if boundary > image.len() {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        let slots = image.get(..start.min(boundary)).unwrap_or_default().to_vec();
        Ok(Self {
            path,
            auxiliary: MemVfs::new(),
            image,
            boundary,
            delta: Arc::new(Mutex::new(CandidateDelta { slots, tail: Vec::new() })),
        })
    }
}

pub(super) enum CandidateFile {
    Log(CandidateLog),
    Auxiliary(MemFile),
}

pub(super) struct CandidateLog {
    image: Arc<Vec<u8>>,
    boundary: usize,
    delta: Arc<Mutex<CandidateDelta>>,
    writable: bool,
}

impl CandidateLog {
    fn delta(&self) -> MutexGuard<'_, CandidateDelta> {
        self.delta.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn writable(&self) -> io::Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        }
    }
}

impl Vfs for CandidateVfs {
    type File = CandidateFile;

    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File> {
        if path != self.path {
            return self.auxiliary.open(path, mode).map(CandidateFile::Auxiliary);
        }
        if mode == OpenMode::CreateNew {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        Ok(CandidateFile::Log(CandidateLog {
            image: self.image.clone(),
            boundary: self.boundary,
            delta: self.delta.clone(),
            writable: mode != OpenMode::ReadOnly,
        }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if from == self.path || to == self.path {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        self.auxiliary.rename(from, to)
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        if path == self.path {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        self.auxiliary.remove(path)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.auxiliary.sync_dir(dir)
    }
}

impl VfsFile for CandidateFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        let Self::Log(log) = self else {
            let Self::Auxiliary(f) = self else { unreachable!() };
            return f.read_at(buf, off);
        };
        let Ok(mut offset) = usize::try_from(off) else { return Ok(0) };
        let d = log.delta();
        let mut read = 0;
        for (region, (start, bytes)) in [
            (0, d.slots.as_slice()),
            (d.slots.len(), log.image.get(d.slots.len()..log.boundary).unwrap_or_default()),
            (log.boundary, d.tail.as_slice()),
        ].into_iter().enumerate() {
            let Some(src) = bytes.get(offset.saturating_sub(start)..) else { continue };
            let n = src.len().min(buf.len() - read);
            if let (Some(dst), Some(src)) = (buf.get_mut(read..read + n), src.get(..n)) {
                dst.copy_from_slice(src);
            }
            #[cfg(feature = "fault-injection")]
            super::growth_probe::record(|w| match region {
                0 => w.slot_bytes += n,
                1 => w.prefix_bytes += n,
                _ => w.append_bytes += n,
            });
            #[cfg(not(feature = "fault-injection"))]
            let _ = region;
            read += n;
            offset += n;
        }
        Ok(read)
    }

    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        let Self::Log(log) = self else {
            let Self::Auxiliary(f) = self else { unreachable!() };
            return f.write_at(buf, off);
        };
        log.writable()?;
        let start = usize::try_from(off).map_err(io::Error::other)?;
        let end = start.checked_add(buf.len()).ok_or(io::ErrorKind::InvalidInput)?;
        let mut d = log.delta();
        if let Some(slot) = d.slots.get_mut(start..end) {
            slot.copy_from_slice(buf);
        } else if start >= log.boundary {
            let tail_end = end - log.boundary;
            if tail_end > d.tail.len() {
                d.tail.resize(tail_end, 0);
            }
            d.tail.get_mut(start - log.boundary..tail_end).ok_or(io::ErrorKind::InvalidInput)?.copy_from_slice(buf);
        } else {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(())
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        match self {
            Self::Auxiliary(f) => f.set_len(len),
            Self::Log(log) => {
                log.writable()?;
                let tail = usize::try_from(len).ok().and_then(|n| n.checked_sub(log.boundary)).ok_or(io::ErrorKind::InvalidInput)?;
                log.delta().tail.resize(tail, 0);
                Ok(())
            }
        }
    }

    fn sync(&self) -> io::Result<()> {
        match self {
            Self::Auxiliary(f) => f.sync(),
            Self::Log(_) => Ok(()),
        }
    }

    fn len(&self) -> io::Result<u64> {
        match self {
            Self::Auxiliary(f) => f.len(),
            Self::Log(log) => Ok(log.boundary as u64 + log.delta().tail.len() as u64),
        }
    }

    fn try_lock(&self) -> io::Result<bool> {
        match self {
            Self::Auxiliary(f) => f.try_lock(),
            Self::Log(_) => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }

    fn try_lock_shared(&self) -> io::Result<bool> {
        match self {
            Self::Auxiliary(f) => f.try_lock_shared(),
            Self::Log(_) => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }

    fn unlock(&self) -> io::Result<()> {
        match self {
            Self::Auxiliary(f) => f.unlock(),
            Self::Log(_) => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
#[test]
fn candidate_file_reads_across_private_and_shared_regions() {
    use super::logfmt::LOG_START;
    let image = Arc::new(vec![3; LOG_START as usize + 4]);
    let path = PathBuf::from("/candidate.vlog");
    let open = || CandidateVfs::new(path.clone(), image.clone(), LOG_START as usize + 2).expect("image")
        .open(&path, OpenMode::ReadWrite).expect("file");
    let a = open();
    let b = open();
    a.write_at(&[1], LOG_START - 1).expect("slot");
    a.write_at(&[5, 7], LOG_START + 2).expect("append");
    let mut across = [0; 5];
    a.read_exact_at(&mut across, LOG_START - 1).expect("cross-region read");
    assert_eq!(across, [1, 3, 3, 5, 7]);
    assert_eq!(a.write_at(&[0], LOG_START).expect_err("immutable prefix").kind(), io::ErrorKind::PermissionDenied);
    a.set_len(LOG_START + 3).expect("trim append");
    assert_eq!(a.len().expect("len"), LOG_START + 3);
    assert_eq!(b.read_at(&mut across, LOG_START - 1).expect("independent read"), 3);
    assert_eq!(across.get(..3), Some([3, 3, 3].as_slice()));
    assert_eq!(image.get(LOG_START as usize - 1..), Some([3; 5].as_slice()));
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    /// A copy of the descriptor (what a child spawned at that moment holds)
    /// does not keep the lock once the handle is dropped.
    #[test]
    fn a_dropped_handle_releases_its_lock_while_a_copy_is_open() {
        let dir = std::env::temp_dir().join(format!("cretula-vfs-unlock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("s.open");
        let first = OsVfs.open(&path, OpenMode::Create).expect("open");
        assert!(first.try_lock().expect("lock"));
        let copy = first.file.try_clone().expect("copy");
        drop(first);
        let second = OsVfs.open(&path, OpenMode::Create).expect("open");
        assert!(second.try_lock().expect("lock"), "the copy kept the dropped handle's lock");
        drop((second, copy));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file the store creates is the owner's alone; opening an existing
    /// file leaves its mode as it is.
    #[test]
    fn created_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cretula-vfs-mode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("dir");
        let mode = |name: &str| fs::metadata(dir.join(name)).expect("metadata").permissions().mode() & 0o777;
        drop(OsVfs.open(&dir.join("s.vlog"), OpenMode::Create).expect("create"));
        drop(OsVfs.open(&dir.join("s.vidx.tmp"), OpenMode::CreateNew).expect("create new"));
        assert_eq!(mode("s.vlog"), 0o600);
        assert_eq!(mode("s.vidx.tmp"), 0o600);
        fs::set_permissions(dir.join("s.vlog"), fs::Permissions::from_mode(0o640)).expect("chmod");
        drop(OsVfs.open(&dir.join("s.vlog"), OpenMode::Create).expect("reopen"));
        assert_eq!(mode("s.vlog"), 0o640);
        let _ = fs::remove_dir_all(&dir);
    }
}
