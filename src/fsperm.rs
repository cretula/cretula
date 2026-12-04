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
/// use already, is left as it is, and so is a file of another account
/// (only its owner may change its mode: `chmod` refuses with
/// `PermissionDenied`). Any other failure is an error that names the file.
/// Elsewhere it does nothing.
#[cfg_attr(not(feature = "store"), allow(dead_code))]
pub(crate) fn tighten_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = match fs::metadata(path) {
            Ok(m) => m.permissions().mode(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if mode & 0o077 == 0 {
            return Ok(());
        }
        match fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o700)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("{} could not be made private to its owner (mode {:o} to {:o}): {e}", path.display(), mode & 0o777, mode & 0o700),
            )),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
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
        let _ = fs::remove_dir_all(&base);
    }
}
