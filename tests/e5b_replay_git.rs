// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! on real Git: `load_git` over throw-away local repositories
//! in both object formats (SHA-1 and SHA-256), with a merge, an empty
//! commit, a trust-only commit, and a commit off the first-parent chain.
//! Needs `git` 2.36 or newer; nothing touches a remote.

#![cfg(feature = "store")]

mod replay_common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::commit;
use cretula::gitsrc::Git;
use cretula::replay::{self, Options};
use cretula::storage::mem::MemBackend;
use cretula::storage::{ReadStore};
use cretula::systables::SystemRecord;

use replay_common::{T0, data_of, file, header, header_file, rec};

/// Whether the Git tests run; see `e5b_gitsrc.rs`.
fn require_git() -> bool {
    if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
        eprintln!("skipped: CRETULA_SKIP_GIT_TESTS=1");
        return false;
    }
    let out = Command::new("git").arg("--version").output();
    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => panic!("these tests need git 2.36 or newer; set CRETULA_SKIP_GIT_TESTS=1 to skip them"),
    };
    let version = text.trim().strip_prefix("git version ").unwrap_or("");
    let mut parts = version.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    assert!((major, minor) >= (2, 36), "these tests need git 2.36 or newer, found {text:?}");
    true
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("e5b-replay-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("tmp");
    p
}

fn git_in(dir: &Path, args: &[&str], secs: i64) -> String {
    let date = format!("{secs} +0000");
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .stdin(Stdio::null())
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, bytes).expect("write");
}

fn commit_all(dir: &Path, msg: &str, secs: i64) -> String {
    git_in(dir, &["add", "-A"], secs);
    git_in(dir, &["commit", "-q", "--allow-empty", "-m", msg], secs);
    git_in(dir, &["rev-parse", "HEAD"], secs)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn run(fmt: &str, id_len: usize) {
    let dir = tmp(fmt);
    git_in(&dir, &["init", "-q", &format!("--object-format={fmt}"), "-b", "main"], T0);
    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "x", &[("text", "1")])]));
    write(&dir, "README", b"not data\n");
    let c1 = commit_all(&dir, "c1", T0);
    let s1 = header("s1", &[("note", "x"), ("note", "y")], &[]);
    let (hp, hb) = header_file(&s1);
    write(&dir, &hp, &hb);
    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "x", &[("text", "2")]), rec("note", "y", &[("text", "y")])]));
    let c2 = commit_all(&dir, "c2", T0 + 10);
    git_in(&dir, &["checkout", "-q", "-b", "side"], T0 + 20);
    write(&dir, "db/note/b.vtx", &file("note", "b", &[rec("note", "z", &[("text", "z")])]));
    let side = commit_all(&dir, "side", T0 + 20);
    git_in(&dir, &["checkout", "-q", "main"], T0 + 30);
    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "x", &[("text", "3")]), rec("note", "y", &[("text", "y")])]));
    let c3 = commit_all(&dir, "c3", T0 + 30);
    git_in(&dir, &["merge", "-q", "--no-ff", "-m", "merge", "side"], T0 + 40);
    let m = git_in(&dir, &["rev-parse", "HEAD"], T0 + 40);
    let c5 = commit_all(&dir, "empty", T0 + 50);
    write(&dir, "trust/anchor.vtx", b"anchor\n");
    let c6 = commit_all(&dir, "trust only", T0 + 60);

    let mut git = Git::open(&dir).expect("open");
    let mut b = MemBackend::new(replay::engine_config([3; 16], Hash::ZERO)).expect("backend");
    let rep = replay::load_git(&mut b, &mut git, "main", &Options::new(1)).expect("load");
    let want: Vec<Vec<u8>> = [&c1, &c2, &c3, &m, &c5, &c6].iter().map(|h| unhex(h)).collect();
    assert_eq!(rep.steps.iter().map(|s| s.git.clone()).collect::<Vec<_>>(), want, "{fmt}: only the first-parent chain");
    assert!(want.iter().all(|w| w.len() == id_len));
    let times: Vec<i64> = rep.steps.iter().map(|s| s.time_ms).collect();
    assert_eq!(times, [0, 10, 30, 40, 50, 60].map(|d| (T0 + d) * 1000).to_vec());
    let snap = b.snapshot().expect("snapshot");
    let head = commit::read_commit(&*snap, &snap.head().commit).expect("head");
    assert_eq!(head.git.as_ref().expect("git").parents, vec![unhex(&c5)]);
    let merge = commit::read_commit(&*snap, &rep.steps[3].commit).expect("merge");
    assert_eq!(merge.git.expect("git").parents, vec![unhex(&c3), unhex(&side)], "{fmt}: Git parents in order");
    assert_eq!(merge.parents, vec![rep.steps[2].commit], "one engine parent");
    let c2c = commit::read_commit(&*snap, &rep.steps[1].commit).expect("c2");
    assert_eq!(c2c.session, s1.id().expect("id"), "the header declares c2");
    let data = data_of(&*snap);
    assert!(data.contains_key(&("note".to_owned(), "z".to_owned())), "the side branch arrives with the merge");
    assert_eq!(data.len(), 3);
    assert_eq!(rep.steps[5].replay_id, replay::state(&*snap).expect("state").expect("some").id().expect("id"));
    let open: Vec<String> = replay::open_pending(&*snap).expect("open").iter().map(|p| p.kind.name().to_owned()).collect();
    let unattributed = open.iter().filter(|k| *k == "Unattributed").count();
    assert_eq!(unattributed, 3, "c1, c3, and the merge are unattributed");
    // J1: the trust file is a trust input, never data; one that is not a
    // dump opens TrustBroken and nothing else.
    let trust: Vec<Vec<u8>> = replay::open_pending(&*snap)
        .expect("open")
        .into_iter()
        .filter(|p| p.kind == replay::PendingKind::TrustBroken)
        .map(|p| p.detail[0].clone())
        .collect();
    assert_eq!(trust, vec![b"anchor-file-syntax".to_vec()], "{fmt}: the trust-only commit");
    assert_eq!(open.len(), 4);
    drop(snap);
    assert!(replay::load_git(&mut b, &mut git, "main", &Options::new(1)).expect("again").steps.is_empty());

    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "y", &[("text", "y")])]));
    commit_all(&dir, "c7", T0 + 70);
    let mut git = Git::open(&dir).expect("open");
    let more = replay::load_git(&mut b, &mut git, "main", &Options::new(1)).expect("incremental");
    assert_eq!(more.steps.len(), 1);
    let mut fresh = MemBackend::new(replay::engine_config([4; 16], Hash::ZERO)).expect("backend");
    let all = replay::load_git(&mut fresh, &mut git, "main", &Options::new(1)).expect("full");
    assert_eq!(all.steps.last().expect("last").replay_id, more.steps[0].replay_id, "{fmt}: incremental equals full");
    let s = b.snapshot().expect("s");
    assert!(replay::open_pending(&*s).expect("o").iter().any(|p| p.kind.name() == "UndeclaredDelete"));
    drop(s);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sha1_repository() {
    if require_git() {
        run("sha1", 20);
    }
}

#[test]
fn sha256_repository() {
    if require_git() {
        run("sha256", 32);
    }
}
