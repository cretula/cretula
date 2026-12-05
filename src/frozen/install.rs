// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A real directory for the device pack state.
//!
//! [`FsDir`] is the file-backed [`Durable`]: files are synced, a pack file
//! reaches its final name by rename so a torn write never wears it, and the
//! update lock is an OS file lock that dies with its holder. Every step can
//! be told to fail with [`FsDir::arm`], as [`MemDir`](crate::frozen_state::MemDir)
//! does, so the two doubles run the same fault matrix.
//!
//! Only names the device itself writes are served: `pack-state`,
//! `pack-state.tmp`, and `<pack_hash hex>-<seal_id hex>`. Anything else,
//! including a path part, is refused. A served name that is not a regular
//! file (a symbolic link, a named pipe, a device) does not read and is not
//! waited on: such a `pack-state` boots the built-in pack with
//! `resume_blocked` set, and such a pack file is not served. Directory sync
//! is a call on Unix. The
//! standard library has no directory sync elsewhere, so there it does nothing
//! and the rename alone is the order. On Unix the files and directories it
//! creates are the owner's alone (mode 0600 and 0700), and a directory it
//! finds already there must be the account's own and not a symbolic link
//! (`FsDir::open`).

use std::fs::{self, File, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::frozen_state::{Cut, Durable, StateFault, STATE_NAME, STATE_TEMP};

/// Lock file inside the directory. Boot never reads it.
pub const LOCK_NAME: &str = "pack-state.lock";
/// Suffix of a pack file while it is written, before the rename onto its name.
pub const PART_SUFFIX: &str = ".part";
/// Longest file handed back: a formal body, its 32-byte hash copy, and a trailer.
pub const MAX_FILE_LEN: u64 = (1 << 30) + 32 + 8192;

raw_pub! {
/// The directory the device commits through, on disk. Public with `raw`
/// only: a production device goes through [`DeviceDir`] (feature
/// `install`), which keeps its directory inside.
#[derive(Debug)]
pub struct FsDir {
    root: PathBuf,
    held: Option<File>,
    cut: Option<Cut>,
}
}

/// A device and its pack-state directory on disk, held together inside the
/// engine: the caller gives pack and trust bytes, never a
/// directory handle, an [`Activation`](crate::frozen_state::Activation), or
/// a plan. What the app trusts (the release profile and the required list)
/// is bound when the app opens the directory, so an update takes the two
/// files' bytes and nothing else. Every
/// install verifies the pack in full and admits it again under the update
/// lock ([`Device::install_bytes`](crate::frozen_state::Device)).
#[cfg(feature = "install")]
#[derive(Debug)]
pub struct DeviceDir {
    dir: FsDir,
    dev: crate::frozen_state::Device,
    inputs: crate::frozen::verified::TrustedInputs,
}

#[cfg(feature = "install")]
impl DeviceDir {
    /// Opens the device directory `root` (created when missing, and then
    /// made durable in its parent on Unix only; other platforms do not
    /// confirm durability) and boots the device from its
    /// `pack-state` under `cfg`; `inputs` are what the app compiled in, used
    /// for every install through this value.
    ///
    /// The file a boot reads may be a rename no sync confirmed yet, so the
    /// open then tries [`DeviceDir::confirm_durable`] once. When that cannot
    /// run (another holder has the lock, the sync fails, or the platform
    /// cannot sync a directory) `device().durable_anchor()` stays `None`
    /// and the app keeps the protected anchor it already has.
    ///
    /// # Errors
    ///
    /// [`StateFault::Io`] when the directory cannot be made or made durable.
    pub fn open(
        root: impl Into<PathBuf>,
        cfg: crate::frozen_state::DeviceConfig,
        inputs: crate::frozen::verified::TrustedInputs,
    ) -> Result<DeviceDir, StateFault> {
        let mut dir = FsDir::open(root)?;
        let mut dev = crate::frozen_state::Device::boot(&dir, cfg);
        let _ = dev.confirm_durable(&mut dir);
        Ok(DeviceDir { dir, dev, inputs })
    }

    /// The device as booted and updated: what it serves, its path, floors.
    #[must_use]
    pub fn device(&self) -> &crate::frozen_state::Device {
        &self.dev
    }

    /// Whether this platform can sync a directory, and so ever confirm an
    /// anchor durable. Where it cannot, `device().durable_anchor()` is
    /// always `None`: no update gives an anchor the app may keep.
    #[must_use]
    pub fn syncs_dir(&self) -> bool {
        self.dir.syncs_dir()
    }

    /// Syncs the directory under the update lock, reads `pack-state` again,
    /// and records its anchor as `device().durable_anchor()`.
    ///
    /// # Errors
    ///
    /// As `Device::confirm_durable`.
    pub fn confirm_durable(&mut self) -> Result<Option<(u64, crate::digest::Hash)>, StateFault> {
        self.dev.confirm_durable(&mut self.dir)
    }

    /// Installs a pack from its bytes and the trust file issued with it,
    /// against what the app bound at [`DeviceDir::open`]. What the app may
    /// keep as its protected highest anchor is `device().durable_anchor()`,
    /// with `device().durable_release()` beside it (both go back in as the
    /// `DeviceConfig` floors at the next open), read after the call: an
    /// update whose directory sync failed leaves them at the last durable
    /// value, whatever `high_anchor()` now serves. A commit that holds
    /// deletes the pack files the state no longer names and any `.part`.
    ///
    /// # Errors
    ///
    /// As `Device::install_bytes`.
    pub fn install_bytes(&mut self, pack: Vec<u8>, trust: Vec<u8>) -> Result<crate::frozen_state::Service, StateFault> {
        self.dev.install_bytes(&mut self.dir, pack, trust, &self.inputs)
    }

    /// Applies a trust file only (a notice: revocations, retreat). The
    /// durable anchor follows the same rule as [`DeviceDir::install_bytes`].
    ///
    /// # Errors
    ///
    /// As `Device::apply_notice`.
    pub fn apply_notice(&mut self, trust: Vec<u8>) -> Result<crate::frozen_state::Service, StateFault> {
        self.dev.apply_notice(&mut self.dir, trust)
    }
}

#[cfg_attr(not(feature = "raw"), allow(dead_code))]
impl FsDir {
    /// Opens `root`, creating it when it is missing. On Unix, each directory
    /// made here is made durable by syncing its parent, so a later commit
    /// inside it does not rest on an entry a power loss may drop. On other
    /// platforms the directory sync is a no-op that reports success: a
    /// successful open does not confirm that the directory entry is durable.
    ///
    /// On Unix `root` itself must be a directory of this account, not a
    /// symbolic link; group and other write permissions are taken off it.
    /// The directories above it are not checked: put `root` where only the
    /// app's account can write (an Android app's private directory is such
    /// a place).
    ///
    /// # Errors
    ///
    /// [`StateFault::Io`] when the directory cannot be made, is a symbolic
    /// link or another account's, or its parent cannot be synced.
    pub fn open(root: impl Into<PathBuf>) -> Result<FsDir, StateFault> {
        let root = root.into();
        let mut made = Vec::new();
        let mut at = root.as_path();
        while !at.exists() {
            made.push(at.to_path_buf());
            match at.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => at = parent,
                _ => break,
            }
        }
        // Outermost first: each new directory's entry is synced before the
        // next one is made inside it.
        for dir in made.iter().rev() {
            match crate::fsperm::create_private_dir(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(StateFault::Io("io-open")),
            }
            sync_directory(parent_of(dir))?;
        }
        // One that was there already, or that someone made first, must be
        // this account's own directory, not a link to one, and is closed to
        // writes by others.
        if crate::fsperm::own_dir(&root).is_err() {
            return Err(StateFault::Io("io-open"));
        }
        // A lock file another account may open is one it can hold locked
        // (an older version made it with the umask's mode).
        if crate::fsperm::tighten_private(&root.join(LOCK_NAME)).is_err() {
            return Err(StateFault::Io("io-open"));
        }
        // Every directory on the path is synced on every open, so an earlier
        // open that made part of it and stopped before its syncs, or another
        // opener racing this one, leaves no entry undurable.
        sync_path(&root)?;
        Ok(FsDir { root, held: None, cut: None })
    }

    /// The next call that performs `cut` fails and does not touch the file.
    pub fn arm(&mut self, cut: Cut) {
        self.cut = Some(cut);
    }

    /// Directory path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

fn device_name(name: &str) -> bool {
    if name == STATE_NAME || name == STATE_TEMP {
        return true;
    }
    let raw = name.as_bytes();
    raw.len() == 129
        && raw.iter().enumerate().all(|(at, byte)| if at == 64 { *byte == b'-' } else { matches!(byte, b'0'..=b'9' | b'a'..=b'f') })
}

/// A pack file or a partial write of one: the only names a sweep deletes.
fn sweepable(name: &str) -> bool {
    let pack = name.strip_suffix(PART_SUFFIX).unwrap_or(name);
    pack != STATE_NAME && pack != STATE_TEMP && device_name(pack)
}

/// Writes `bytes` as a new file at `path`. Whatever was at the name before is
/// removed first, and the create refuses any entry that is still there, so a
/// symbolic link is not followed and a named pipe does not hold the write.
fn write_file(path: &Path, bytes: &[u8]) -> Result<(), StateFault> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(StateFault::Io("io-write")),
    }
    let mut file = crate::fsperm::private_options()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| StateFault::Io("io-write"))?;
    file.write_all(bytes).map_err(|_| StateFault::Io("io-write"))?;
    file.sync_all().map_err(|_| StateFault::Io("io-file-sync"))
}

/// Opens the update lock file at `path` as [`write_file`] and `read_state`
/// treat the other names: a symbolic link is not followed and a named pipe
/// or a device is not waited on. A missing file is made with `create_new`;
/// one already there is opened only when it is a regular file (non-blocking
/// where the flag's value is confirmed), and the handle must be a regular
/// file and, on Unix, the very file looked at. Anything else is `io-lock`.
fn open_lock(path: &Path) -> Result<File, StateFault> {
    let fault = || StateFault::Io("io-lock");
    let seen = match fs::symlink_metadata(path) {
        Ok(seen) => seen,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => match crate::fsperm::create_private_file(path) {
            Ok(file) => return Ok(file),
            // Another opener made it first: open that one as below.
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => fs::symlink_metadata(path).map_err(|_| fault())?,
            Err(_) => return Err(fault()),
        },
        Err(_) => return Err(fault()),
    };
    if !seen.file_type().is_file() {
        return Err(fault());
    }
    let file = crate::fsperm::private_options_nowait().write(true).open(path).map_err(|_| fault())?;
    let opened = file.metadata().map_err(|_| fault())?;
    if !opened.file_type().is_file() {
        return Err(fault());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(fault());
        }
    }
    Ok(file)
}

#[cfg(unix)]
fn sync_directory(root: &Path) -> Result<(), StateFault> {
    File::open(root).and_then(|dir| dir.sync_all()).map_err(|_| StateFault::Io("io-dir-sync"))
}

#[cfg(not(unix))]
fn sync_directory(_root: &Path) -> Result<(), StateFault> {
    Ok(())
}

/// Syncs `root` and every directory above it, innermost first, so each
/// entry on the path is durable. `root` and its parent must sync; a higher
/// directory this process may not open (a sandboxed app's system
/// directories) is one it could not have made either, and is passed over.
#[cfg(unix)]
fn sync_path(root: &Path) -> Result<(), StateFault> {
    for (n, dir) in root.ancestors().enumerate() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        match File::open(dir).and_then(|d| d.sync_all()) {
            Ok(()) => {}
            Err(e) if n >= 2 && e.kind() == std::io::ErrorKind::PermissionDenied => {}
            Err(_) => return Err(StateFault::Io("io-dir-sync")),
        }
        if dir == Path::new(".") {
            break;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_path(_root: &Path) -> Result<(), StateFault> {
    Ok(())
}

/// The directory that holds `dir`'s entry: `.` for a bare name, the path
/// itself for a root that has no parent.
fn parent_of(dir: &Path) -> &Path {
    match dir.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => dir,
    }
}

impl Durable for FsDir {
    fn lock(&mut self) -> Result<(), StateFault> {
        if self.consume_cut(Cut::Lock) {
            return Err(StateFault::Injected(Cut::Lock));
        }
        if self.held.is_some() {
            return Err(StateFault::Locked);
        }
        let file = open_lock(&self.root.join(LOCK_NAME))?;
        match file.try_lock() {
            Ok(()) => {
                self.held = Some(file);
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(StateFault::Locked),
            Err(TryLockError::Error(_)) => Err(StateFault::Io("io-lock")),
        }
    }

    fn unlock(&mut self) {
        if let Some(file) = self.held.take() {
            let _ = file.unlock();
        }
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.read_state(name).ok().flatten()
    }

    fn read_state(&self, name: &str) -> Result<Option<Vec<u8>>, StateFault> {
        if !device_name(name) {
            return Ok(None);
        }
        // Someone who can write the directory may put a link, a named pipe,
        // or a device at the name: it does not read, and the open does not
        // wait on it.
        let file = match crate::fsperm::open_regular(&self.root.join(name)) {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StateFault::Io("io-read")),
        };
        let len = file.metadata().map_err(|_| StateFault::Io("io-read"))?.len();
        if len > MAX_FILE_LEN {
            return Err(StateFault::Io("io-read"));
        }
        let mut out = Vec::with_capacity(usize::try_from(len).map_err(|_| StateFault::Io("io-read"))?);
        file.take(MAX_FILE_LEN).read_to_end(&mut out).map_err(|_| StateFault::Io("io-read"))?;
        Ok(Some(out))
    }

    fn list(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(&self.root) else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| sweepable(name))
            .collect()
    }

    fn delete(&mut self, name: &str) -> Result<(), StateFault> {
        if !sweepable(name) {
            return Err(StateFault::Io("io-name"));
        }
        match fs::remove_file(self.root.join(name)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StateFault::Io("io-delete")),
        }
    }

    fn write_sync(&mut self, name: &str, bytes: &[u8], point: Cut) -> Result<(), StateFault> {
        if self.consume_cut(point) {
            return Err(StateFault::Injected(point));
        }
        if !device_name(name) {
            return Err(StateFault::Io("io-name"));
        }
        if name == STATE_NAME || name == STATE_TEMP {
            return write_file(&self.root.join(name), bytes);
        }
        let part = self.root.join(format!("{name}{PART_SUFFIX}"));
        write_file(&part, bytes)?;
        fs::rename(&part, self.root.join(name)).map_err(|_| StateFault::Io("io-pack-rename"))?;
        sync_directory(&self.root)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), StateFault> {
        if self.consume_cut(Cut::Rename) {
            return Err(StateFault::Injected(Cut::Rename));
        }
        if !device_name(from) || !device_name(to) {
            return Err(StateFault::Io("io-name"));
        }
        match fs::rename(self.root.join(from), self.root.join(to)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(StateFault::Missing),
            Err(_) => Err(StateFault::Io("io-rename")),
        }
    }

    fn sync_dir(&mut self) -> Result<(), StateFault> {
        if self.consume_cut(Cut::DirSync) {
            return Err(StateFault::Injected(Cut::DirSync));
        }
        // An anchor counts as durable only when every directory entry on the
        // way to the store is durable as well.
        sync_path(&self.root)
    }

    /// Directory sync is a call on Unix only (module docs).
    fn syncs_dir(&self) -> bool {
        cfg!(unix)
    }

    fn consume_cut(&mut self, point: Cut) -> bool {
        if self.cut == Some(point) {
            self.cut = None;
            true
        } else {
            false
        }
    }
}

