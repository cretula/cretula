// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Prefetch and resolution behavior: the memory backend still checks objects
//! a transaction reads from its base; a prefetch batch that times out falls
//! back to one `diff-tree` per commit and makes the next batch smaller; and
//! `Git::resolve` tells a Git fault from a revision that names no commit.

#![cfg(feature = "store")]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use cretula::gitsrc::{Git, GitError, RawCommit};
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, BackendConfig, Durability, Hash, Head, ObjKind, SpaceBudget, WriteClass,
};

// ---------------------------------------------------------------- base object verification

#[test]
fn a_transaction_checks_objects_of_its_base() {
    let mut b = MemBackend::new(BackendConfig::new([3; 16], Hash([4; 32]))).expect("backend");
    let (rec, c1) = {
        let mut x = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        let rec = x.put_object(ObjKind::RECORD, b"base record").expect("put");
        let c1 = x.put_object(ObjKind::COMMIT, b"c1").expect("put");
        x.commit(Head { txn: 0, commit: c1, db_root: Hash::ZERO, time_ms: 1 }, Durability::Full).expect("commit");
        (rec, c1)
    };
    assert!(b.store().damage_object(&rec, b"damaged bytes"));
    let mut x = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    // The transaction's own object is served as written.
    let own = x.put_object(ObjKind::RECORD, b"own record").expect("put");
    assert_eq!(x.object(&own).expect("own").map(|o| o.bytes.into_owned()), Some(b"own record".to_vec()));
    // An object of the base that no longer matches its hash is an error,
    // not the damaged bytes.
    match x.object(&rec) {
        Err(e) => assert!(matches!(e.code(), "Tampered" | "Corrupt"), "{e}"),
        Ok(o) => panic!("a damaged base object was served: {:?}", o.map(|o| o.bytes.into_owned())),
    }
    assert!(x.object(&c1).expect("intact base object").is_some());
}

// ---------------------------------------------------------------- Git helpers

fn require_git() -> bool {
    if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
        eprintln!("skipped: CRETULA_SKIP_GIT_TESTS=1");
        return false;
    }
    Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success())
        || panic!("these tests need git; set CRETULA_SKIP_GIT_TESTS=1 to skip them")
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("n54-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("tmp");
    p
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .stdin(Stdio::null())
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
}

/// A repository whose main has `n` commits, each changing `db/note.vtx`.
fn repo(name: &str, n: usize) -> PathBuf {
    let dir = tmp(name).join("repo");
    fs::create_dir_all(dir.join("db")).expect("mkdir");
    git(&dir, &["init", "-q", "-b", "main"]);
    for i in 0..n {
        fs::write(dir.join("db/note.vtx"), format!("version {i}\n")).expect("write");
        fs::write(dir.join(format!("db/f{i}.vtx")), b"x\n").expect("write");
        git(&dir, &["add", "-A"]);
        git(&dir, &["commit", "-q", "-m", &format!("c{i}")]);
    }
    dir
}

/// A wrapper around `git` at `path`: `body` runs first and may end the
/// call; otherwise it hands over to the real `git`.
#[cfg(unix)]
fn wrapper(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, format!("#!/bin/sh\n{body}\nexec git \"$@\"\n")).expect("script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod");
}

/// `Git::open_with` on a wrapper just written. On Linux another test thread
/// may fork between the write and its exec and hold the file open for a
/// moment, so running it can fail with `ETXTBSY`: that is retried.
#[cfg(unix)]
fn open_with(dir: &Path, git: std::ffi::OsString, timeout: Duration) -> Result<Git, GitError> {
    for _ in 0..100 {
        match Git::open_with(dir, git.clone(), timeout) {
            Err(e) if format!("{e:?}").contains("ExecutableFileBusy") => std::thread::sleep(Duration::from_millis(20)),
            other => return other,
        }
    }
    Git::open_with(dir, git, timeout)
}

fn chain(g: &mut Git) -> Vec<RawCommit> {
    let head = g.resolve("main").expect("main");
    g.first_parent_chain(&head, None).expect("chain").expect("rooted")
}

// ---------------------------------------------------------------- prefetch timeout and the smaller batch

#[cfg(unix)]
#[test]
fn a_timed_out_prefetch_falls_back_and_shrinks_the_next_batch() {
    if !require_git() {
        return;
    }
    let dir = repo("prefetch", 10);
    let work = dir.parent().expect("parent").to_path_buf();
    let log = work.join("batches.log");
    let script = work.join("slow-git");
    // A `diff-tree --stdin` batch of more than two commits outlives the time
    // limit; every batch size is logged.
    wrapper(
        &script,
        &format!(
            "case \" $* \" in *\" diff-tree --stdin \"*)\n  input=$(cat)\n  n=$(printf '%s' \"$input\" | grep -c '^')\n  echo \"$n\" >> '{}'\n  if [ \"$n\" -gt 2 ]; then exec sleep 8; fi\n  printf '%s\\n' \"$input\" | git \"$@\"\n  exit $?\n  ;;\nesac",
            log.display()
        ),
    );
    let mut plain = Git::open(&dir).expect("open plain");
    let commits = chain(&mut plain);
    assert_eq!(commits.len(), 10);
    let want: Vec<_> = commits.iter().map(|c| plain.changes(c).expect("changes")).collect();

    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(3)).expect("open slow");
    g.set_prefetch_limits(4, 256 << 20);
    g.prefetch_changes(&commits).expect("a timed-out batch is not an error");
    for (c, w) in commits.iter().zip(&want) {
        assert_eq!(&g.changes(c).expect("changes"), w, "commit {}", c.oid.to_hex());
    }
    let sizes: Vec<String> = fs::read_to_string(&log).expect("log").lines().map(str::to_owned).collect();
    // 4 timed out; commits 0..4 were read one by one; then halves: 2, 2, 2.
    assert_eq!(sizes, ["4", "2", "2", "2"], "batch sizes after the time-out");
    fs::remove_dir_all(&work).ok();
}

// ---------------------------------------------------------------- resolve

#[cfg(unix)]
#[test]
fn resolve_tells_a_git_fault_from_a_missing_revision() {
    if !require_git() {
        return;
    }
    let dir = repo("resolve", 1);
    let work = dir.parent().expect("parent").to_path_buf();
    let mut g = Git::open(&dir).expect("open");
    let missing = g.resolve("no-such-branch");
    assert!(matches!(missing, Err(GitError::BadRevision { .. })), "{missing:?}");
    assert!(!missing.as_ref().err().is_some_and(GitError::is_fault));
    assert!(g.resolve("main").is_ok());

    // `git rev-parse --verify` that dies with an error message: a fault.
    let script = work.join("broken-git");
    wrapper(
        &script,
        "case \" $* \" in *\" rev-parse --verify \"*) echo 'fatal: refs are damaged' >&2; exit 128;; esac",
    );
    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(30)).expect("open");
    let broken = g.resolve("main");
    assert!(matches!(broken, Err(GitError::Failed { status: Some(128), .. })), "{broken:?}");
    assert!(broken.err().is_some_and(|e| e.is_fault()));

    // Status 1 with an error message is a fault too, not a missing revision.
    wrapper(&script, "case \" $* \" in *\" rev-parse --verify \"*) echo 'error: cannot lock ref' >&2; exit 1;; esac");
    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(30)).expect("open");
    let locked = g.resolve("main");
    assert!(locked.as_ref().err().is_some_and(GitError::is_fault), "{locked:?}");

    // Status 128 without a message (what `HEAD@{99}` gives): a fault.
    wrapper(&script, "case \" $* \" in *\" rev-parse --verify \"*) exit 128;; esac");
    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(30)).expect("open");
    let silent = g.resolve("main");
    assert!(matches!(silent, Err(GitError::Failed { status: Some(128), .. })), "{silent:?}");
    assert!(silent.err().is_some_and(|e| e.is_fault()));

    // Killed by a signal, no status and no message: a fault.
    wrapper(&script, "case \" $* \" in *\" rev-parse --verify \"*) kill -9 $$;; esac");
    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(30)).expect("open");
    let killed = g.resolve("main");
    assert!(matches!(killed, Err(GitError::Failed { status: None, .. })), "{killed:?}");
    assert!(killed.err().is_some_and(|e| e.is_fault()));

    // A time-out while resolving is a fault.
    wrapper(&script, "case \" $* \" in *\" rev-parse --verify \"*) exec sleep 8;; esac");
    let mut g = open_with(&dir, script.clone().into_os_string(), Duration::from_secs(3)).expect("open");
    let slow = g.resolve("main");
    assert!(matches!(slow, Err(GitError::Timeout { .. })), "{slow:?}");
    assert!(slow.err().is_some_and(|e| e.is_fault()));

    // No `git` at all.
    let none = open_with(&dir, work.join("no-such-git").into_os_string(), Duration::from_secs(5));
    assert!(none.as_ref().err().is_some_and(GitError::is_fault), "{none:?}");
    fs::remove_dir_all(&work).ok();
}

#[test]
fn only_answers_are_not_faults() {
    assert!(!GitError::BadRevision { rev: "x".into() }.is_fault());
    assert!(!GitError::NotCommit { oid: "00".into() }.is_fault());
    for e in [
        GitError::Timeout { what: "rev-parse" },
        GitError::Io(std::io::Error::from(std::io::ErrorKind::NotFound)),
        GitError::Failed { what: "rev-parse", status: Some(1), stderr: "error".into() },
        GitError::Missing { oid: "00".into() },
        GitError::Limit { what: "diff-tree", max: 1 },
        GitError::Protocol { what: "x".into() },
    ] {
        assert!(e.is_fault(), "{e}");
    }
}
