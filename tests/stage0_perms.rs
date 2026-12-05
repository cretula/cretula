// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! W2-0 (1)(2)(5)(6)(7): on Unix the files the engine makes are its
//! owner's alone (0600, directories 0700) whatever the umask lets through
//! (run under umask 022), a rewrite keeps them so, a writable open narrows
//! an older store's log and index while a read-only open changes nothing,
//! the device's pack-state directory is private, and the copy of a store a
//! compare makes sits beside the store, never takes over a path that is
//! already there, and is gone afterwards. The publish output is checked by
//! `e6b_v10`, the dump files by `e5b_dump`, a scratch copy while a compare
//! runs by the unit tests of `j1_ci`. Writing a store draws nonces from the
//! operating system: Unix only.

#![cfg(all(feature = "raw", feature = "admin"))]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod stage0_common;

use std::fs;
use std::path::Path;

use cretula::replay;
use cretula::storage::vfs::OsVfs;
use cretula::storage::{Backend, ReadStore, RewritePlan, RewritePurpose, StoreIdentity, open_snapshot, reachable};
use stage0_common as s0;

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).expect("metadata").permissions().mode() & 0o777
}

/// Every entry of `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir).expect("dir").map(|e| e.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    out.sort();
    out
}

#[cfg(unix)]
fn all_private(dir: &Path) {
    for n in names(dir) {
        let p = dir.join(&n);
        assert!(p.is_file(), "{n} is a file");
        assert_eq!(mode(&p), 0o600, "{n}");
    }
}

/// (1) A new store's log, index, and lock files.
#[cfg(unix)]
#[test]
fn perms_1_new_store_files_are_owner_only() {
    let dir = s0::scratch("p1");
    s0::build(&dir, false);
    let got = names(&dir);
    assert!(got.contains(&format!("{}.vlog", s0::NAME)), "{got:?}");
    assert!(got.len() >= 3, "{got:?}");
    all_private(&dir);
    let _ = fs::remove_dir_all(&dir);
}

/// (2) A rewrite renames a new log over the old one: it is private too.
#[cfg(unix)]
#[test]
fn perms_2_a_rewrite_keeps_the_files_owner_only() {
    use std::os::unix::fs::MetadataExt;
    let dir = s0::scratch("p2");
    s0::build(&dir, false);
    let vlog = dir.join(format!("{}.vlog", s0::NAME));
    let before = fs::metadata(&vlog).expect("metadata").ino();
    {
        let mut b = s0::open(&dir);
        let plan = {
            let s = b.snapshot().expect("snapshot");
            let m = b.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local hash"),
                keep: reachable(&*s, &replay::WALKER).expect("closure"),
            }
        };
        b.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("compact");
    }
    assert_ne!(fs::metadata(&vlog).expect("metadata").ino(), before, "the log was replaced by a rename");
    all_private(&dir);
    let _ = fs::remove_dir_all(&dir);
}

/// (5) A store whose log and index are 0644 (made by 0.1.0): a read-only
/// open leaves them; a writable open narrows them to 0600.
#[cfg(unix)]
#[test]
fn perms_5_a_writable_open_narrows_an_older_store() {
    use std::os::unix::fs::PermissionsExt;
    let dir = s0::scratch("p5");
    s0::build(&dir, false);
    let files: Vec<_> = ["vlog", "vidx"].iter().map(|x| dir.join(format!("{}.{x}", s0::NAME))).filter(|p| p.exists()).collect();
    assert!(!files.is_empty());
    for p in &files {
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    assert!(open_snapshot(OsVfs, &dir, s0::NAME, s0::config()).is_ok(), "read-only open");
    for p in &files {
        assert_eq!(mode(p), 0o644, "a read-only open changes nothing: {}", p.display());
    }
    drop(s0::open(&dir));
    for p in &files {
        assert_eq!(mode(p), 0o600, "a writable open narrows {}", p.display());
    }
    let _ = fs::remove_dir_all(&dir);
}

/// D-3: the two lock files of a store made by 0.1.0 (0644) are narrowed by
/// a writable open, as the log is: another account that may open a lock
/// file can hold it locked (`flock` needs no write access). A read-only
/// open changes nothing.
#[cfg(unix)]
#[test]
fn perms_5d_a_writable_open_narrows_the_lock_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = s0::scratch("p5d");
    s0::build(&dir, false);
    let locks: Vec<_> = ["lock", "open"].iter().map(|x| dir.join(format!("{}.{x}", s0::NAME))).collect();
    for p in &locks {
        assert!(p.exists(), "{}", p.display());
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    assert!(open_snapshot(OsVfs, &dir, s0::NAME, s0::config()).is_ok(), "read-only open");
    for p in &locks {
        assert_eq!(mode(p), 0o644, "a read-only open changes nothing: {}", p.display());
    }
    drop(s0::open(&dir));
    for p in &locks {
        assert_eq!(mode(p), 0o600, "a writable open narrows {}", p.display());
    }
    let _ = fs::remove_dir_all(&dir);
}

/// D-8: a device directory that was there already must be this account's
/// own and not a symbolic link; group and other write are taken off it,
/// and an older lock file inside is narrowed.
#[cfg(unix)]
#[test]
fn perms_6b_an_existing_device_directory_must_be_the_accounts_own() {
    use cretula::frozen::install::{FsDir, LOCK_NAME};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = s0::scratch("p6b");
    fs::create_dir_all(&base).expect("base");
    let root = base.join("dev");
    fs::create_dir(&root).expect("existing");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod");
    let lock = root.join(LOCK_NAME);
    fs::write(&lock, b"").expect("older lock");
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).expect("chmod");
    drop(FsDir::open(&root).expect("this account's own directory"));
    assert_eq!(mode(&root), 0o755, "group and other write taken off");
    assert_eq!(mode(&lock), 0o600, "the older lock file narrowed");

    let link = base.join("link");
    std::os::unix::fs::symlink(&root, &link).expect("link");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod");
    assert!(FsDir::open(&link).is_err(), "a symbolic link to a directory is refused");
    assert_eq!(mode(&root), 0o777, "and not followed");

    let me = fs::metadata(&root).expect("metadata").uid();
    if me != 0 {
        let foreign = ["/tmp", "/private/tmp", "/var/tmp"]
            .iter()
            .map(Path::new)
            .find(|p| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir() && m.uid() != me))
            .expect("a system directory of another account");
        let before = mode(foreign);
        assert!(FsDir::open(foreign).is_err(), "another account's directory is refused: {}", foreign.display());
        assert_eq!(mode(foreign), before);
    }
    let _ = fs::remove_dir_all(&base);
}

/// F1 of the store attack round, the rule of D-8 for a store's directory:
/// a lock file someone else removes is a second lock, so a writable open
/// (and a create) takes group and other write off this account's own
/// directory, keeps a sticky one as it is, and refuses a symbolic link and a
/// directory of another account (a sticky one of `root` aside). A read-only
/// open changes nothing.
#[cfg(unix)]
#[test]
fn perms_8_a_writable_open_checks_the_store_directory() {
    use cretula::storage::log::LogBackend;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let base = s0::scratch("p8");
    fs::create_dir_all(&base).expect("base");
    let dir_mode = |p: &Path| fs::symlink_metadata(p).expect("metadata").permissions().mode() & 0o7777;
    let wide = base.join("wide");
    fs::create_dir(&wide).expect("dir");
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o777)).expect("chmod");
    drop(LogBackend::create(OsVfs, &wide, s0::NAME, s0::config()).expect("create"));
    assert_eq!(dir_mode(&wide), 0o755, "a create takes group and other write off");
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o775)).expect("chmod");
    assert!(open_snapshot(OsVfs, &wide, s0::NAME, s0::config()).is_ok(), "read-only open");
    assert_eq!(dir_mode(&wide), 0o775, "a read-only open changes nothing");
    drop(s0::open(&wide));
    assert_eq!(dir_mode(&wide), 0o755, "a writable open takes group write off");

    let sticky = base.join("sticky");
    fs::create_dir(&sticky).expect("dir");
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777)).expect("chmod");
    drop(LogBackend::create(OsVfs, &sticky, s0::NAME, s0::config()).expect("a sticky directory of the account"));
    drop(s0::open(&sticky));
    assert_eq!(dir_mode(&sticky), 0o1777, "a sticky directory keeps its mode");

    let link = base.join("link");
    std::os::unix::fs::symlink(&wide, &link).expect("link");
    fs::set_permissions(&wide, fs::Permissions::from_mode(0o777)).expect("chmod");
    assert!(LogBackend::open(OsVfs, &link, s0::NAME, s0::config()).is_err(), "a symbolic link to the directory is refused");
    assert!(LogBackend::create(OsVfs, &link, "other", s0::config()).is_err(), "also by a create");
    assert_eq!(dir_mode(&wide), 0o777, "and not followed");
    assert!(!wide.join("other.vlog").exists() && !wide.join("other.open").exists(), "nothing made through it");

    let me = fs::metadata(&wide).expect("metadata").uid();
    if me != 0 {
        // Another account's directory, not sticky: refused before anything.
        let foreign = Path::new("/");
        let before = dir_mode(foreign);
        let err = LogBackend::create(OsVfs, foreign, "cretula-p8", s0::config()).err().expect("another account's directory");
        assert!(format!("{err}").contains("another account could remove"), "{err}");
        assert_eq!(dir_mode(foreign), before);
    }
    // A sticky directory of root (the shared temporary directory).
    let shared = ["/tmp", "/private/tmp"].iter().map(Path::new).find(|p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir() && m.uid() == 0 && m.permissions().mode() & 0o1000 != 0)
    });
    if let Some(shared) = shared {
        let name = format!("cretula-p8-{}", std::process::id());
        let before = dir_mode(shared);
        let made = LogBackend::create(OsVfs, shared, &name, s0::config()).map(drop);
        for ext in ["vlog", "vidx", "lock", "open"] {
            let _ = fs::remove_file(shared.join(format!("{name}.{ext}")));
        }
        assert!(made.is_ok(), "a sticky directory of root: {:?}", made.err());
        assert_eq!(dir_mode(shared), before, "keeps its mode");
    }
    // macOS: `/tmp` is a link to `/private/tmp`, so it is refused by that
    // name, before anything is made there.
    let tmp = Path::new("/tmp");
    if fs::symlink_metadata(tmp).is_ok_and(|m| m.file_type().is_symlink()) {
        let name = format!("cretula-p8-link-{}", std::process::id());
        let err = LogBackend::create(OsVfs, tmp, &name, s0::config()).err().expect("/tmp as a link");
        assert!(format!("{err}").contains("symbolic link"), "{err}");
        assert!(!tmp.join(format!("{name}.open")).exists(), "nothing made through it");
    }
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o700)).expect("chmod");
    let _ = fs::remove_dir_all(&base);
}

/// The store attack round, F3 beyond the backend: a compare reads the store
/// file whole by its path. A named pipe at that path does not hold the
/// compare: it is not a regular file, and the compare is a fault.
#[cfg(unix)]
#[test]
fn perms_9_a_named_pipe_at_a_compared_store_holds_no_compare() {
    use cretula::gitsrc::Oid;
    use cretula::j1_ci::{self, CompareRequest, CompareStatus};
    let repo = ci_common::Line::new(&[]).materialize();
    let hex = repo.hex("G");
    let dir = s0::scratch("p9");
    fs::create_dir_all(&dir).expect("dir");
    let store = dir.join("s.vlog");
    let made = std::process::Command::new("mkfifo").arg(&store).status().expect("mkfifo");
    assert!(made.success(), "mkfifo");
    let (tx, rx) = std::sync::mpsc::channel();
    let (repo_dir, at) = (repo.dir.clone(), store.clone());
    std::thread::spawn(move || {
        let oid = Oid::from_hex(&hex).expect("oid");
        let status = j1_ci::compare_root(&CompareRequest { repo: &repo_dir, oid: &oid, store: &at, now_ms: 1, genesis: ci_common::genesis() }).status;
        let _ = tx.send(status);
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(10));
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(got.ok(), Some(CompareStatus::Fault), "the compare returns at once, as a fault");
}

/// (6) The device's pack-state directory: every directory the open makes
/// is 0700; the state file, an installed pack, and the lock are 0600.
#[cfg(unix)]
#[test]
fn perms_6_the_device_state_directory_is_owner_only() {
    use cretula::frozen::install::{FsDir, LOCK_NAME};
    use cretula::frozen_state::{Cut, Durable, STATE_TEMP};
    let base = s0::scratch("p6");
    let root = base.join("a").join("b");
    let mut dir = FsDir::open(&root).expect("open");
    for made in [&base, &base.join("a"), &root] {
        assert_eq!(mode(made), 0o700, "{}", made.display());
    }
    let pack = format!("{}-{}", "a".repeat(64), "b".repeat(64));
    dir.write_sync(STATE_TEMP, b"state", Cut::StateTempSync).expect("state");
    dir.write_sync(&pack, b"pack", Cut::PackSync).expect("pack");
    dir.lock().expect("lock");
    for name in [STATE_TEMP, pack.as_str(), LOCK_NAME] {
        assert_eq!(mode(&root.join(name)), 0o600, "{name}");
    }
    dir.unlock();
    let _ = fs::remove_dir_all(&base);
}

/// (5), H3: a writable open never follows a symbolic link (an index that
/// is one fails the open, and its target keeps its mode), and narrows
/// what a create or a rewrite left beside the log before using it.
#[cfg(unix)]
#[test]
fn perms_5b_a_writable_open_refuses_a_link_and_narrows_leftovers() {
    use std::os::unix::fs::PermissionsExt;
    let dir = s0::scratch("p5b");
    s0::build(&dir, false);
    let leftover = dir.join(format!("{}.vlog-new", s0::NAME));
    fs::write(&leftover, b"left by a create that stopped").expect("leftover");
    fs::set_permissions(&leftover, fs::Permissions::from_mode(0o644)).expect("chmod");
    drop(s0::open(&dir));
    assert_eq!(mode(&leftover), 0o600, "a leftover beside the log is narrowed");
    let vidx = dir.join(format!("{}.vidx", s0::NAME));
    let target = dir.join("elsewhere.vidx");
    fs::rename(&vidx, &target).expect("move the index");
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).expect("chmod");
    std::os::unix::fs::symlink(&target, &vidx).expect("link");
    let err = cretula::storage::log::LogBackend::open(OsVfs, &dir, s0::NAME, s0::config()).err().expect("a writable open over a link fails");
    assert!(format!("{err}").contains(&format!("{}", vidx.display())), "the error names the file: {err}");
    assert_eq!(mode(&target), 0o644, "the link was not followed");
    fs::remove_file(&vidx).expect("unlink");
    drop(s0::open(&dir));
    let _ = fs::remove_dir_all(&dir);
}

/// (5), H3: the exclusive lock of a rewrite (`LockedStore::lock`) narrows
/// what an older store left beside its log, a pending rewrite included,
/// before it looks at any of it, whatever it then does with them.
#[cfg(unix)]
#[test]
fn perms_5c_a_locked_store_narrows_leftovers_before_it_settles_them() {
    use cretula::storage::log::LockedStore;
    use std::os::unix::fs::PermissionsExt;
    let dir = s0::scratch("p5c");
    s0::build(&dir, false);
    let pending = dir.join(format!("{}.rewrite-pending", s0::NAME));
    fs::write(&pending, b"left by 0.1.0").expect("pending");
    let vlog = dir.join(format!("{}.vlog", s0::NAME));
    for p in [&pending, &vlog] {
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    let locked = LockedStore::lock(OsVfs, &dir, s0::NAME, s0::config());
    drop(locked);
    assert_eq!(mode(&pending), 0o600, "the pending rewrite is narrowed");
    assert_eq!(mode(&vlog), 0o600, "the log is narrowed");
    let _ = fs::remove_dir_all(&dir);
}

/// (7) The copies a compare and a refresh make sit beside their store, under
/// names no one can guess: a directory or a symbolic link put at the old
/// predictable name stops nothing and is left as it was, two compares of one
/// store at once both work, a refresh lands its store private, an output
/// already there is refused, and nothing is left behind.
#[cfg(unix)]
#[test]
fn perms_7_copies_sit_beside_the_store_under_unpredictable_names() {
    use cretula::gitsrc::Oid;
    use cretula::j1_ci::{self, CompareRequest, CompareStatus};
    let repo = ci_common::Line::new(&[]).materialize();
    let oid = Oid::from_hex(&repo.hex("G")).expect("oid");
    let dir = s0::scratch("p7");
    fs::create_dir_all(&dir).expect("dir");
    let store = dir.join("s.vlog");
    fs::write(&store, b"not a store").expect("store");
    let compare = || {
        j1_ci::compare_root(&CompareRequest { repo: &repo.dir, oid: &oid, store: &store, now_ms: 1, genesis: ci_common::genesis() }).status
    };
    assert_eq!(compare(), CompareStatus::BadStructure, "the copy is made and refused as a store");
    assert_eq!(names(&dir), ["s.vlog"], "nothing left beside the store");
    let predictable = dir.join(format!(".s.vlog.compare-{}", std::process::id()));
    fs::create_dir(&predictable).expect("someone's directory");
    let elsewhere = dir.join("elsewhere");
    fs::create_dir(&elsewhere).expect("elsewhere");
    std::os::unix::fs::symlink(&elsewhere, dir.join(format!(".s.vlog.compare-{}-0", std::process::id()))).expect("link");
    assert_eq!(compare(), CompareStatus::BadStructure, "a path put at a predictable name stops nothing");
    assert!(names(&predictable).is_empty() && names(&elsewhere).is_empty(), "nothing written into them");
    let both: Vec<CompareStatus> = std::thread::scope(|s| {
        let hs: Vec<_> = (0..2).map(|_| s.spawn(compare)).collect();
        hs.into_iter().map(|h| h.join().expect("thread")).collect()
    });
    assert_eq!(both, [CompareStatus::BadStructure, CompareStatus::BadStructure], "two compares of one store at once");
    let left: Vec<String> = names(&dir).into_iter().filter(|n| n.contains(".compare-") && !n.ends_with(&format!("-{}", std::process::id())) && !n.ends_with(&format!("-{}-0", std::process::id()))).collect();
    assert!(left.is_empty(), "no copy left: {left:?}");
    // A refresh builds its store in a private directory beside the output.
    let out = dir.join("refreshed.vlog");
    j1_ci::refresh(&repo.dir, &oid, &out, 1, ci_common::genesis()).expect("refresh");
    assert_eq!(mode(&out), 0o600, "the refreshed store is private");
    assert!(names(&dir).iter().all(|n| !n.starts_with(".j1ci-")), "no staging left: {:?}", names(&dir));
    let before = fs::read(&out).expect("output");
    assert!(j1_ci::refresh(&repo.dir, &oid, &out, 1, ci_common::genesis()).is_err(), "an output already there");
    assert_eq!(fs::read(&out).expect("output"), before, "left as it was");
    let _ = fs::remove_dir_all(&dir);
}