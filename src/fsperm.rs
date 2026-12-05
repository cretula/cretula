// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Files and directories only their owner may use.
//!
//! Every place in `src` that creates a file or a directory goes through
//! these functions, or is listed with its reason in
//! `tests/write_sites_allow.txt` (`tests/stage0_write_sites.rs` checks it).
//! On Unix a file made here is 0600 and a directory 0700; the umask can
//! only take bits away. Elsewhere they create the file or directory and
//! promise nothing about its permissions. [`open_regular`] opens a file
//! someone else may have replaced for reading without following a link or
//! waiting on a pipe.

#![cfg_attr(not(feature = "build"), allow(dead_code))]

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

/// Creates the file `path` for writing. Anything already at the path, a
/// symbolic link included, is `AlreadyExists`. Unix: 0600.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut o = private_options();
    o.write(true).create_new(true);
    o.open(path)
}

/// Makes the directory `path`. Anything already at the path, a symbolic
/// link included, is `AlreadyExists`. Unix: 0700.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    let b = &mut fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(b, 0o700);
    b.create(path)
}

/// Open options whose `create` makes a file only the owner may use (Unix:
/// 0600), for files opened or created in place: locks and a store's data
/// files. An existing file keeps its mode.
pub(crate) fn private_options() -> OpenOptions {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// [`private_options`] whose open does not wait: a named pipe with no
/// writer opens at once instead of holding the open. A regular file reads
/// and writes the same either way. Set only where the flag's value is
/// confirmed: Linux and Android on x86, x86-64, ARM, AArch64, and RISC-V
/// (`0o4000`), macOS and the BSDs (`0x0004`); elsewhere these are
/// [`private_options`].
#[cfg_attr(not(feature = "store"), allow(dead_code))]
pub(crate) fn private_options_nowait() -> OpenOptions {
    let mut o = private_options();
    nowait(&mut o);
    o
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
))]
const NOWAIT_FLAG: i32 = 0o4000;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
const NOWAIT_FLAG: i32 = 0x0004;

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn nowait(o: &mut OpenOptions) {
    std::os::unix::fs::OpenOptionsExt::custom_flags(o, NOWAIT_FLAG);
}

#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn nowait(_o: &mut OpenOptions) {}

/// Takes the group and other permissions off the existing file `path`
/// (Unix: 0644 becomes 0600). A missing file, or one only its owner may
/// use already, is left as it is. A symbolic link is never followed: it,
/// like anything else that is not a regular file, is an error. A file whose mode cannot be changed (another account's: only
/// its owner may; a file system or a policy that refuses) is an error that
/// names the file. The mode is changed through the file opened here, and
/// only when it is the very file looked at (same device and inode), so a
/// link swapped in meanwhile is not followed either; the open does not wait
/// on a named pipe swapped in after the look, where [`open_regular`]'s does
/// not. Elsewhere it does nothing.
#[cfg_attr(not(feature = "store"), allow(dead_code))]
pub(crate) fn tighten_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let seen = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if !seen.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a regular file (a symbolic link?): a store file opened for writing must be one", path.display()),
            ));
        }
        let mode = seen.permissions().mode();
        if mode & 0o077 == 0 {
            return Ok(());
        }
        let refuse = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!(
                    "{} could not be made private to its owner (mode {:o} to {:o}, owner uid {}): {e}",
                    path.display(),
                    mode & 0o777,
                    mode & 0o700,
                    seen.uid()
                ),
            )
        };
        let file = open_nonblocking(path).map_err(refuse)?;
        let opened = file.metadata().map_err(refuse)?;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(refuse(io::Error::other("the file changed while it was opened")));
        }
        file.set_permissions(fs::Permissions::from_mode(mode & 0o700)).map_err(refuse)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Checks the directory `path` a store is opened for writing in, so that
/// no other account may remove or rename the store's files there: a lock
/// file removed and made again is a second lock beside the first. The rule
/// of the device's directory ([`own_dir`]): a symbolic link, or anything
/// else that is not a directory, is an error and is never followed; a
/// directory of this account loses its group and other write permissions,
/// through the directory opened here and only when it is the very one
/// looked at. One with the sticky bit keeps its mode (only a file's owner,
/// the directory's owner, and `root` may remove or rename an entry), and
/// may also be `root`'s (`/tmp`). Any other directory of another account is
/// an error. Only its owner may change a directory's mode, which is what
/// tells this account's own; the account `root` may change any, so it
/// passes every directory. An empty path is the current directory.
/// Elsewhere it only checks that `path` is a directory.
#[cfg_attr(not(feature = "store"), allow(dead_code))]
pub(crate) fn store_dir(path: &Path) -> io::Result<()> {
    let path = if path.as_os_str().is_empty() { Path::new(".") } else { path };
    let seen = fs::symlink_metadata(path)?;
    if !seen.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory (a symbolic link?): a store's directory must be one", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = seen.permissions().mode();
        let sticky = mode & 0o1000 != 0;
        let refuse = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!(
                    "{} is neither this account's own directory nor a sticky one of root (mode {:o}, owner uid {}): \
                     another account could remove the store's lock files: {e}",
                    path.display(),
                    mode & 0o7777,
                    seen.uid()
                ),
            )
        };
        let dir = File::open(path).map_err(refuse)?;
        let opened = dir.metadata().map_err(refuse)?;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(refuse(io::Error::other("the directory changed while it was opened")));
        }
        let keep = if sticky { mode & 0o7777 } else { mode & 0o7755 };
        match dir.set_permissions(fs::Permissions::from_mode(keep)) {
            Ok(()) => {}
            Err(e) if sticky && seen.uid() == 0 && e.kind() == io::ErrorKind::PermissionDenied => {}
            Err(e) => return Err(refuse(e)),
        }
    }
    Ok(())
}

/// Checks that the existing directory `path` is this account's own and
/// takes the group and other write permissions off it (Unix: 0777 becomes
/// 0755; read and search stay). A symbolic link, or anything else that is
/// not a directory, is an error and is never followed. Only its owner may
/// change a directory's mode, so a directory of another account is an
/// error too, also when its mode needs no change (the account `root` may
/// change any). As in [`tighten_private`], the mode is changed through the
/// directory opened here, and only when it is the very one looked at.
/// Elsewhere it only checks that `path` is a directory.
pub(crate) fn own_dir(path: &Path) -> io::Result<()> {
    let seen = fs::symlink_metadata(path)?;
    if !seen.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory (a symbolic link?): the directory must be one", path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = seen.permissions().mode();
        let refuse = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("{} is not this account's own directory (mode {:o}, owner uid {}): {e}", path.display(), mode & 0o7777, seen.uid()),
            )
        };
        let dir = File::open(path).map_err(refuse)?;
        let opened = dir.metadata().map_err(refuse)?;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(refuse(io::Error::other("the directory changed while it was opened")));
        }
        dir.set_permissions(fs::Permissions::from_mode(mode & 0o7755)).map_err(refuse)?;
    }
    Ok(())
}

/// Opens the existing file `path` for reading only when it is a regular
/// file, never following a symbolic link and never waiting on a named pipe
/// or a device. `Ok(None)` when nothing is at the path; anything else that
/// is not a regular file is `InvalidInput`. The path is looked at without
/// following a link, then opened once (non-blocking where the flag's value
/// is confirmed, as in `cretula-verify`, so a pipe swapped in after that
/// look does not hold the open). The handle must be a regular file and, on
/// Unix, the very file looked at (same device and inode), so a link
/// swapped in meanwhile is not followed either.
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<File>> {
    let seen = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let not_regular = || io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a regular file", path.display()));
    if !seen.file_type().is_file() {
        return Err(not_regular());
    }
    let file = open_nonblocking(path)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
            return Err(io::Error::other("the file changed while it was opened"));
        }
    }
    Ok(Some(file))
}

/// `O_NONBLOCK`: opening a FIFO with no writer returns at once instead of
/// waiting; a regular file reads the same either way. Set only where its
/// value is confirmed, as in `cretula-verify`: Linux and Android on x86,
/// x86-64, ARM, AArch64, and RISC-V (`0o4000`), macOS and the BSDs
/// (`0x0004`). Elsewhere the open is the plain one, after the look of
/// [`open_regular`].
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
const O_NONBLOCK: i32 = 0x0004;

#[cfg(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new().read(true).custom_flags(O_NONBLOCK).open(path)
}

#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
    ),
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn open_nonblocking(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).expect("metadata").permissions().mode() & 0o777
    }

    /// A private directory or file never takes over what is already at its
    /// path: not a directory, not a symbolic link to a file or a directory.
    #[test]
    fn a_private_path_never_reuses_what_is_there() {
        let base = std::env::temp_dir().join(format!("cretula-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        create_private_dir(&base).expect("dir");
        assert_eq!(mode(&base), 0o700);
        assert_eq!(create_private_dir(&base).expect_err("again").kind(), io::ErrorKind::AlreadyExists);
        let target = base.join("target");
        drop(create_private_file(&target).expect("target"));
        symlink(&target, base.join("to-file")).expect("link");
        symlink(&base, base.join("to-dir")).expect("link");
        assert_eq!(create_private_file(&base.join("to-file")).expect_err("file link").kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(create_private_file(&target).expect_err("file").kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(create_private_dir(&base.join("to-dir")).expect_err("dir link").kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(mode(&target), 0o600);
        // An existing file: narrowed to its owner, a missing one is no error.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
        tighten_private(&target).expect("tighten");
        assert_eq!(mode(&target), 0o600);
        tighten_private(&base.join("missing")).expect("missing");
        // A symbolic link is refused, never followed: its target keeps its mode.
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(tighten_private(&base.join("to-file")).expect_err("link").kind(), io::ErrorKind::InvalidInput);
        assert_eq!(mode(&target), 0o644);
        let _ = fs::remove_dir_all(&base);
    }

    /// Item 1 of the final review (area D): a regular file that needs
    /// tightening, swapped for a named pipe between the look and the open,
    /// used to hold that open until someone opened the pipe's other end. The
    /// pipe replaces the file at the path for a moment, again and again,
    /// while the path is tightened again and again; every call returns
    /// (tightened, or refused), none waits.
    #[cfg(any(
        all(
            any(target_os = "linux", target_os = "android"),
            any(target_arch = "x86", target_arch = "x86_64", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64")
        ),
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    #[test]
    fn a_pipe_swapped_in_while_tightening_does_not_hold_the_open() {
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let base = std::env::temp_dir().join(format!("cretula-private-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        create_private_dir(&base).expect("dir");
        let (target, regular, pipe) = (base.join("s.vidx.tmp"), base.join("regular"), base.join("pipe"));
        let file = create_private_file(&regular).expect("regular");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status().expect("mkfifo");
        assert!(made.success(), "mkfifo");
        fs::hard_link(&regular, &target).expect("the file at the path");
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let (stop, target, regular, pipe) = (Arc::clone(&stop), target.clone(), regular.clone(), pipe.clone());
            let (to_pipe, to_file) = (base.join("to-pipe"), base.join("to-file"));
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let _ = fs::hard_link(&pipe, &to_pipe);
                    let _ = fs::rename(&to_pipe, &target);
                    let _ = fs::hard_link(&regular, &to_file);
                    let _ = fs::rename(&to_file, &target);
                    for _ in 0..200 {
                        std::hint::spin_loop();
                    }
                }
            })
        };
        let (done, finished) = std::sync::mpsc::channel();
        let tightener = {
            let (stop, target) = (Arc::clone(&stop), target.clone());
            std::thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(2);
                let mut calls = 0u64;
                while !stop.load(Ordering::SeqCst) && Instant::now() < until {
                    file.set_permissions(fs::Permissions::from_mode(0o644)).expect("loosen");
                    let _ = tighten_private(&target);
                    calls += 1;
                }
                let _ = done.send(calls);
            })
        };
        let outcome = finished.recv_timeout(Duration::from_secs(20));
        stop.store(true, Ordering::SeqCst);
        swapper.join().expect("swapper");
        let Ok(calls) = outcome else {
            // Release the held open through the pipe's own name; the writer's
            // open does not wait either. The thread is not joined.
            drop(OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(&pipe));
            let _ = fs::remove_dir_all(&base);
            panic!("a tighten call waited on the named pipe swapped in");
        };
        tightener.join().expect("tightener");
        let _ = fs::remove_dir_all(&base);
        assert!(calls > 0, "no call ran");
    }

    /// A file whose mode this process may not change (another account's)
    /// is an error that names it, never a silent success; its mode stays.
    #[test]
    fn a_file_whose_mode_cannot_be_changed_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("cretula-private-chmod-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        create_private_dir(&base).expect("dir");
        let own = base.join("own");
        drop(create_private_file(&own).expect("own"));
        let me = fs::metadata(&own).expect("metadata").uid();
        let foreign = ["/etc/hosts", "/etc/passwd", "/etc/shells"].iter().map(Path::new).find(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file() && m.uid() != me && m.permissions().mode() & 0o077 != 0)
        });
        // Root may change any mode, and there is no foreign file to try then.
        if me != 0 {
            let foreign = foreign.expect("a system file of another account with group or other bits");
            let before = mode(foreign);
            let err = tighten_private(foreign).expect_err("another account's file");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
            assert!(err.to_string().contains(&foreign.display().to_string()), "{err}");
            assert_eq!(mode(foreign), before);
        }
        let _ = fs::remove_dir_all(&base);
    }
}
