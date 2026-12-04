// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Files and directories only their owner may use.
//!
//! Every place in `src` that creates a file or a directory goes through
//! these functions, or is listed with its reason in
//! `tests/write_sites_allow.txt` (`tests/stage0_write_sites.rs` checks it).
//! On Unix a file made here is 0600 and a directory 0700; the umask can
//! only take bits away. Elsewhere they create the file or directory and
//! promise nothing about its permissions.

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
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// Takes the group and other permissions off the existing file `path`
/// (Unix: 0644 becomes 0600). A missing file, or one only its owner may
/// use already, is left as it is. A symbolic link is never followed: it,
/// like anything else that is not a regular file, is an error. A file whose mode cannot be changed (another account's: only
/// its owner may; a file system or a policy that refuses) is an error that
/// names the file. The mode is changed through the file opened here, and
/// only when it is the very file looked at (same device and inode), so a
/// link swapped in meanwhile is not followed either. Elsewhere it does
/// nothing.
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
        let file = File::open(path).map_err(refuse)?;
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
