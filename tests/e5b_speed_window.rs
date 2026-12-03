// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! E5b speed: the read-ahead window, the batched change read, and the
//! `_sessions` cache guard.
//!
//! P5: the read-ahead window with many files on several threads keeps
//! order and attributes a read failure to its own step. With
//! `available_parallelism == 1`, `classify_all` runs on one thread and
//! these tests cannot catch a reordering; they need a machine with
//! several hardware threads to exercise the window.
//! P7: a forged `_sessions` header stays forged when its file comes back.
//! The guard that keeps `_sessions` out of the encode cache has no test
//! that fails without it: replay keeps the headers it made in the state
//! after their file is removed, so a header that comes back is known
//! either way (a mutation that removes the guard is equivalent).
//! Batches: `prefetch_changes` reads the chain in batches of `diff-tree
//! --stdin`; every batch size gives what one commit at a time gives.

#![cfg(feature = "store")]

mod replay_common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::gitsrc::{Change, DEFAULT_MAX_OUTPUT, FileRead, Git, GitError, Oid, RawCommit};
use cretula::record::{Limits, Record};
use cretula::replay::{self, Options, PendingKind};
use cretula::session::Session;
use cretula::storage::log::{LogBackend, VerifyLevel};
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{Backend, ReadStore, BackendRead, Durability, ObjKind, SpaceBudget, WriteClass};

use replay_common::*;

// ------------------------------------------------------------------ git helpers

fn git_cmd(dir: &Path, args: &[&str], secs: i64) -> Command {
    let date = format!("{secs} +0000");
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(["-c", "gc.auto=0", "-c", "maintenance.auto=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date);
    c
}

fn git_in(dir: &Path, args: &[&str], secs: i64) -> String {
    let out = git_cmd(dir, args, secs).stdin(Stdio::null()).output().expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, bytes).expect("write");
}

fn oid(s: &str) -> Oid {
    Oid::from_hex(s).expect("oid")
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dd-e5b-window-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("tmp");
    dir
}

const FILES: usize = 40;
const COMMITS: usize = 7;

/// A repository of `COMMITS` commits; every commit rewrites `FILES` files
/// `db/note/s00.vtx` ... with content that depends on file and commit, plus
/// some unusable files (CRLF header), so reads mix Usable and Bad in a
/// known order. Returns (dir, commit ids oldest first).
fn build(name: &str) -> (PathBuf, Vec<String>) {
    let dir = tmp(name);
    git_in(&dir, &["init", "-q", "--object-format=sha1", "-b", "main"], T0);
    let mut ids = Vec::new();
    for c in 0..COMMITS {
        for i in 0..FILES {
            let scope = format!("s{i:02}");
            let id = format!("r{i:02}");
            let v = format!("c{c}-f{i}");
            let bytes = if i % 13 == 5 {
                format!("bogus-text 1 table=note scope={scope}\r\n{c}\r\n").into_bytes()
            } else {
                file("note", &scope, &[rec("note", &id, &[("text", &v)])])
            };
            write(&dir, &format!("db/note/{scope}.vtx"), &bytes);
        }
        git_in(&dir, &["add", "-A"], T0 + c as i64);
        git_in(&dir, &["commit", "-q", "-m", &format!("c{c}")], T0 + c as i64);
        ids.push(git_in(&dir, &["rev-parse", "HEAD"], T0));
    }
    (dir, ids)
}

type Pairs = Vec<(Change, FileRead)>;

/// Sequential reference: `changes` then `read_change`, no read-ahead.
fn reference(dir: &Path, ids: &[String]) -> Vec<Pairs> {
    let mut g = Git::open(dir).expect("open");
    let mut out = Vec::new();
    for id in ids {
        let c = g.read_commit(&oid(id)).expect("commit");
        let mut pairs = Vec::new();
        for ch in g.changes(&c).expect("changes") {
            if ch.is_trust() {
                continue;
            }
            let r = g.read_change(&ch).expect("read");
            pairs.push((ch, r));
        }
        out.push(pairs);
    }
    out
}

#[test]
fn p5_read_ahead_window_keeps_every_file_with_its_own_change() {
    let (dir, ids) = build("p5a");
    let want = reference(&dir, &ids);
    let usable = want[0].iter().filter(|(_, r)| matches!(r, FileRead::Usable(_))).count();
    assert!(usable > 20 && usable < FILES, "the fixture mixes usable and bad files, usable={usable}");
    for batch in [256, 1, 3] {
        let mut g = Git::open(&dir).expect("open");
        g.set_prefetch_limits(batch, DEFAULT_MAX_OUTPUT);
        let chain = g.first_parent_chain(&oid(ids.last().unwrap()), None).expect("chain").expect("reached");
        assert_eq!(chain.len(), COMMITS);
        g.prefetch_changes(&chain).expect("prefetch");
        for (k, c) in chain.iter().enumerate() {
            let got = g.changes_read(c).expect("changes_read");
            assert_eq!(got.len(), want[k].len(), "batch {batch} commit {k}: count");
            for (j, (a, b)) in got.iter().zip(&want[k]).enumerate() {
                assert_eq!(a.0.path, b.0.path, "batch {batch} commit {k} item {j}: path order");
                assert_eq!(a, b, "batch {batch} commit {k} item {j}: the change and its own file read");
            }
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn p5_a_read_failure_in_the_window_belongs_to_its_own_step() {
    let (dir, ids) = build("p5b");
    let want = reference(&dir, &ids);
    // Remove one loose blob that only commit 3 has (file s07 of commit 3).
    let bad = 3usize;
    let blob = {
        let spec = format!("{}:db/note/s07.vtx", ids[bad]);
        git_in(&dir, &["rev-parse", &spec], T0)
    };
    let p = dir.join(".git/objects").join(&blob[..2]).join(&blob[2..]);
    assert!(p.exists(), "the blob is loose");
    fs::remove_file(&p).expect("remove blob");
    let mut g = Git::open(&dir).expect("open");
    let chain = g.first_parent_chain(&oid(ids.last().unwrap()), None).expect("chain").expect("reached");
    g.prefetch_changes(&chain).expect("prefetch");
    for (k, c) in chain.iter().enumerate() {
        let got = g.changes_read(c);
        if k == bad {
            match got {
                Err(GitError::Missing { oid }) => assert_eq!(oid, blob, "the missing object"),
                other => panic!("commit {k} must fail with Missing, got {other:?}"),
            }
        } else {
            let got = got.unwrap_or_else(|e| panic!("commit {k} must not fail: {e}"));
            assert_eq!(got, want[k], "commit {k}");
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ batches

/// Main commits of the long chain; commit `BIG` rewrites `BIG_FILES` files.
const LONG: usize = 300;
const BIG: usize = 210;
const BIG_FILES: usize = 60;
/// A side branch from commit 50 is merged at commit 100 (first parent:
/// main); commits whose number is a multiple of 50 change no `db/` path.
const MERGE: usize = 100;

fn data(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(format!("data {}\n", bytes.len()).as_bytes());
    out.extend_from_slice(bytes);
    out.push(b'\n');
}

fn note(scope: &str, v: &str) -> Vec<u8> {
    file("note", scope, &[rec("note", "r", &[("text", v)])])
}

/// A `LONG`-commit first-parent chain written with `git fast-import`.
/// Returns (dir, head id).
fn build_long(name: &str) -> (PathBuf, String) {
    let dir = tmp(name);
    git_in(&dir, &["init", "-q", "--object-format=sha1", "-b", "main"], T0);
    let mut s = Vec::new();
    for k in 1..=LONG {
        if k == MERGE {
            s.extend_from_slice(b"commit refs/heads/side\nmark :9000\n");
            s.extend_from_slice(format!("committer t <t@example.invalid> {} +0000\n", T0 + k as i64).as_bytes());
            data(&mut s, b"side");
            s.extend_from_slice(b"from :50\nM 100644 inline db/note/side.vtx\n");
            data(&mut s, &note("side", "side"));
        }
        s.extend_from_slice(format!("commit refs/heads/main\nmark :{k}\n").as_bytes());
        s.extend_from_slice(format!("committer t <t@example.invalid> {} +0000\n", T0 + k as i64).as_bytes());
        data(&mut s, format!("c{k}").as_bytes());
        if k > 1 {
            s.extend_from_slice(format!("from :{}\n", k - 1).as_bytes());
        }
        if k == MERGE {
            s.extend_from_slice(b"merge :9000\n");
        }
        if k % 50 == 0 {
            s.extend_from_slice(b"M 100644 inline README\n");
            data(&mut s, format!("readme {k}").as_bytes());
        } else if k == BIG {
            for i in 0..BIG_FILES {
                let scope = format!("b{i:03}");
                s.extend_from_slice(format!("M 100644 inline db/note/{scope}.vtx\n").as_bytes());
                data(&mut s, &note(&scope, &format!("big{k}")));
            }
        } else {
            let scope = format!("s{:02}", k % 5);
            s.extend_from_slice(format!("M 100644 inline db/note/{scope}.vtx\n").as_bytes());
            data(&mut s, &note(&scope, &format!("k{k}")));
        }
        s.push(b'\n');
    }
    s.extend_from_slice(b"done\n");
    let mut child = git_cmd(&dir, &["fast-import", "--quiet", "--done"], T0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("fast-import");
    child.stdin.take().expect("stdin").write_all(&s).expect("stream");
    let out = child.wait_with_output().expect("fast-import");
    assert!(out.status.success(), "fast-import: {}", String::from_utf8_lossy(&out.stderr));
    let head = git_in(&dir, &["rev-parse", "main"], T0);
    (dir, head)
}

fn chain_of(dir: &Path, head: &str) -> Vec<RawCommit> {
    let mut g = Git::open(dir).expect("open");
    g.first_parent_chain(&oid(head), None).expect("chain").expect("reached")
}

/// One `diff-tree` per commit, no prefetch.
fn one_by_one(dir: &Path, chain: &[RawCommit], max_output: usize) -> Vec<Result<Vec<Change>, String>> {
    let mut g = Git::open(dir).expect("open");
    g.set_prefetch_limits(1, max_output);
    chain.iter().map(|c| g.changes(c).map_err(|e| e.to_string())).collect()
}

fn batched(dir: &Path, chain: &[RawCommit], batch: usize, max_output: usize) -> Vec<Result<Vec<Change>, String>> {
    let mut g = Git::open(dir).expect("open");
    g.set_prefetch_limits(batch, max_output);
    g.prefetch_changes(chain).expect("prefetch");
    chain.iter().map(|c| g.changes(c).map_err(|e| e.to_string())).collect()
}

#[test]
fn every_batch_size_reads_what_one_commit_at_a_time_reads() {
    let (dir, head) = build_long("batch");
    let chain = chain_of(&dir, &head);
    assert_eq!(chain.len(), LONG);
    assert_eq!(chain[MERGE - 1].parents.len(), 2, "a merge on the chain");
    let want = one_by_one(&dir, &chain, DEFAULT_MAX_OUTPUT);
    assert!(want.iter().all(Result::is_ok));
    assert!(want[49].as_ref().is_ok_and(Vec::is_empty), "a commit with no db/ change");
    assert_eq!(want[BIG - 1].as_ref().map(Vec::len), Ok(BIG_FILES));
    for batch in [1, 2, 255, 256, 257, 1000] {
        assert_eq!(batched(&dir, &chain, batch, DEFAULT_MAX_OUTPUT), want, "batch {batch}");
    }
    // Under the default chain reading (`first_parents` of replay) too.
    let mut g = Git::open(&dir).expect("open");
    g.prefetch_changes(&chain).expect("prefetch");
    for (k, c) in chain.iter().enumerate() {
        let got: Vec<Change> = g.changes_read(c).expect("changes_read").into_iter().map(|(ch, _)| ch).collect();
        let want: Vec<Change> = want[k].clone().expect("ok").into_iter().filter(|ch| !ch.is_trust()).collect();
        assert_eq!(got, want, "changes_read {k}");
    }
    let _ = fs::remove_dir_all(&dir);
}

/// A batch over the output limit is read again in halves; the one commit
/// over the limit on its own fails at its own step, as one at a time.
#[test]
fn a_batch_over_the_output_limit_is_split_and_a_big_commit_fails_alone() {
    let (dir, head) = build_long("limit");
    let chain = chain_of(&dir, &head);
    let small = one_by_one(&dir, &chain, DEFAULT_MAX_OUTPUT);
    let per = |k: usize| small[k].as_ref().map_or(0, |v| v.len());
    assert!(per(BIG - 1) > 10 * per(BIG - 2), "one commit is much bigger than the rest");
    // About 30 ordinary commits fit; the big one alone does not.
    let max = 30 * 200;
    let want = one_by_one(&dir, &chain, max);
    assert!(matches!(&want[BIG - 1], Err(e) if e.contains("exceeds")), "the big commit alone: {:?}", want[BIG - 1]);
    assert_eq!(want.iter().filter(|r| r.is_err()).count(), 1);
    for batch in [256, 64, 7] {
        assert_eq!(batched(&dir, &chain, batch, max), want, "batch {batch}");
    }
    let _ = fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------------ E: one hash, F: parallel encoding

fn many(n: usize) -> Vec<Record> {
    let mut out: Vec<Record> = (0..n)
        .map(|i| {
            let t = if i % 3 == 0 { "note" } else { "stall" };
            rec(t, &format!("id{:05}-{}", i, "x".repeat(i % 7)), &[("text", &format!("v{i}-{}", "y".repeat(i % 13))), ("kind", &format!("k{}", i % 5))])
        })
        .collect();
    // A record that does not encode (a field name twice), in the middle.
    let mut bad = rec("note", "bad", &[("text", "a")]);
    bad.fields.push(bad.fields[0].clone());
    out.insert(n / 2, bad);
    out
}

/// The encodings of a batch are the same, in input order, on 1, 2, 3, and
/// 8 threads (the thread count is forced, so a reordered join fails on a
/// machine with one core too).
#[test]
fn parallel_encoding_gives_each_record_its_own_bytes_and_hash() {
    let recs = many(3000);
    let want: Vec<Option<(Vec<u8>, Hash)>> = recs.iter().map(|r| r.encode_with(&Limits::default()).ok()).collect();
    assert_eq!(want.iter().filter(|w| w.is_none()).count(), 1);
    for t in [1, 2, 3, 8] {
        assert_eq!(replay::encode_records(&recs, t).as_ref(), Some(&want), "threads {t}");
    }
}

/// A root commit over the parallel threshold (three files, 1,800 records)
/// replays to the same steps and data on 1, 2, and 8 encoding threads.
#[test]
fn a_root_commit_replays_the_same_on_one_and_many_encoding_threads() {
    let mut src = Fake::new(20);
    let files: Vec<(String, Vec<u8>)> = (0..3)
        .map(|f| {
            let scope = format!("p{f}");
            let recs: Vec<Record> = (0..600)
                .map(|i| rec("note", &format!("p{f}-{i:04}"), &[("text", &format!("v{f}-{i}")), ("n", &format!("{}", i * 7))]))
                .collect();
            (path_of("note", &scope), file("note", &scope, &recs))
        })
        .collect();
    let edits: Vec<(&str, Option<Vec<u8>>)> = files.iter().map(|(p, b)| (p.as_str(), Some(b.clone()))).collect();
    let c1 = src.child(None, T0, &edits);
    let mut runs = Vec::new();
    for t in [1, 2, 8] {
        replay::set_encode_threads(t);
        let mut b = mem();
        let rep = replay::load_git(&mut b, &mut src.clone(), &hex(&c1), &Options::new(T0 * 1000)).expect("load");
        let steps: Vec<(Hash, Hash)> = rep.steps.iter().map(|s| (s.commit, s.replay_id)).collect();
        runs.push((steps, db_of(&*b.snapshot().expect("s"))));
    }
    replay::set_encode_threads(0);
    assert!(runs[0].1.keys().filter(|k| k.0 == "note").count() == 1800);
    assert_eq!(runs[0], runs[1], "1 and 2 threads");
    assert_eq!(runs[0], runs[2], "1 and 8 threads");
}

/// Objects written through `put_known` and read back after the file is
/// opened again are checked as before: a changed byte is found.
#[test]
fn a_changed_byte_of_a_known_hash_object_is_found_after_reopening() {
    let vfs = MemVfs::new();
    let dir = Path::new("/k");
    let cfg = || replay::engine_config([5; 16], Hash::ZERO);
    let r = rec("note", "x", &[("text", "MARKER-VALUE-0123456789")]);
    let (bytes, h) = r.encode_with(&Limits::default()).expect("encode");
    {
        let mut b = LogBackend::create(vfs.clone(), dir, "k", cfg()).expect("create");
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("txn");
        assert_eq!(txn.put_known(ObjKind::RECORD, &bytes, &h).expect("known"), h);
        let head = BackendRead::head(&*txn);
        txn.commit(head, Durability::Full).expect("commit");
        // A later transaction, so the changed one is not a torn tail that
        // opening may drop.
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("txn");
        txn.put_object(ObjKind::BLOB, b"later").expect("blob");
        let head = BackendRead::head(&*txn);
        txn.commit(head, Durability::Full).expect("commit");
        assert!(b.verify(VerifyLevel::Full).is_ok());
    }
    let path = dir.join("k.vlog");
    let all = vfs.contents(&path).expect("vlog");
    let at = all.windows(6).position(|w| w == b"MARKER").expect("the record bytes are in the file");
    let f = vfs.open(&path, OpenMode::ReadWrite).expect("open");
    f.write_at(b"N", at as u64).expect("change a byte");
    f.sync().expect("sync");
    drop(f);
    assert_ne!(vfs.contents(&path), Some(all), "the byte is changed");
    let marks: Vec<usize> = vfs.contents(&path).expect("vlog").windows(6).enumerate().filter(|(_, w)| *w == b"MARKER" || *w == b"NARKER").map(|(i, _)| i).collect();
    let found = match LogBackend::open(vfs.clone(), dir, "k", cfg()) {
        Err(e) => format!("open: {e}"),
        Ok(b) => format!(
            "verify: {:?}; read: {:?}",
            b.verify(VerifyLevel::Full).map(|_| ()),
            b.snapshot().and_then(|s| BackendRead::object(&*s, &h).map(|o| o.map(|o| o.bytes.into_owned() == bytes)))
        ),
    };
    assert!(found.contains("Err") || found.starts_with("open"), "the changed byte is found: {found} at {at} of {marks:?}");
}

// ------------------------------------------------------------------ P7

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([7; 16], Hash::ZERO)).expect("backend")
}

fn load(b: &mut dyn Backend, src: &mut Fake, c: &[u8]) {
    replay::load_git(b, src, &hex(c), &Options::new(T0 * 1000)).expect("load_git");
}

fn x_at(scope: &str, v: &str) -> Vec<u8> {
    file("note", scope, &[rec("note", "x", &[("text", v)])])
}

fn unparseable(b: &dyn Backend) -> BTreeSet<String> {
    let s = b.snapshot().expect("s");
    replay::open_pending(&*s)
        .expect("open")
        .into_iter()
        .filter(|p| p.kind == PendingKind::Unparseable)
        .map(|p| format!("{} {}", p.part(0), String::from_utf8_lossy(&p.detail[1])))
        .collect()
}

/// A well-formed synthetic header the state does not hold: forged. It is
/// refused, its file is removed, and the same bytes come back: refused
/// again, and the header never enters the store.
#[test]
fn p7_a_forged_header_stays_forged_when_its_file_returns() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    load(&mut b, &mut src, &c1);
    let fake = Session::unattributed(vec![("note".into(), "x".into())], Vec::new(), 5).expect("s");
    let frec = fake.unattributed_record().expect("r");
    let fscope = cretula::systables::month_scope(5);
    let fpath = format!("db/_sessions/{fscope}/{}.vtx", &frec.id[..12]);
    let fbytes = file("_sessions", &fscope, std::slice::from_ref(&frec));
    let key = ("_sessions".to_owned(), frec.id.clone());
    let want = [format!("{fpath} forged-header")].into_iter().collect::<BTreeSet<_>>();

    let c2 = src.child(Some(&c1), T0 + 1, &[(fpath.as_str(), Some(fbytes.clone()))]);
    load(&mut b, &mut src, &c2);
    assert_eq!(unparseable(&b), want, "first sight: forged");
    let c3 = src.child(Some(&c2), T0 + 2, &[(fpath.as_str(), None)]);
    load(&mut b, &mut src, &c3);
    assert!(unparseable(&b).is_empty(), "the file is gone");
    let c4 = src.child(Some(&c3), T0 + 3, &[(fpath.as_str(), Some(fbytes.clone()))]);
    load(&mut b, &mut src, &c4);
    assert_eq!(unparseable(&b), want, "the same bytes again: still forged");
    assert!(!db_of(&*b.snapshot().expect("s")).contains_key(&key), "the forged header never enters the store");

    // Within one load as well: forged at d2, removed and back, all in one batch.
    let mut src = Fake::new(20);
    let mut b = mem();
    let d1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    let d2 = src.child(Some(&d1), T0 + 1, &[(fpath.as_str(), Some(fbytes.clone()))]);
    let d3 = src.child(Some(&d2), T0 + 2, &[(fpath.as_str(), None)]);
    let d4 = src.child(Some(&d3), T0 + 3, &[(fpath.as_str(), Some(fbytes))]);
    load(&mut b, &mut src, &d4);
    assert_eq!(unparseable(&b), want, "one batch: still forged");
    assert!(!db_of(&*b.snapshot().expect("s")).contains_key(&key));
}

/// A replay-made synthetic header file is accepted, removed, and comes back
/// unchanged, in one batch. The state keeps replay-made headers, so this is
/// accepted every time; it cannot tell a header cache from none.
#[test]
fn p7_a_replay_made_header_file_that_goes_and_returns_is_accepted() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    load(&mut b, &mut src, &c1);
    let syn = head_commit(&b).session;
    let (hp, hb) = {
        let s = b.snapshot().expect("s");
        let h = cretula::session::read_header(&*s, &s.head().commit, &syn).expect("r").expect("h");
        let rec = h.unattributed_record().expect("rec");
        let scope = cretula::systables::month_scope(h.started_ms);
        (format!("db/_sessions/{scope}/{}.vtx", &rec.id[..12]), file("_sessions", &scope, &[rec]))
    };
    let c2 = src.child(Some(&c1), T0 + 1, &[(hp.as_str(), Some(hb.clone()))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[(hp.as_str(), None)]);
    let c4 = src.child(Some(&c3), T0 + 3, &[(hp.as_str(), Some(hb))]);
    load(&mut b, &mut src, &c4);
    assert!(unparseable(&b).is_empty());
    assert!(db_of(&*b.snapshot().expect("s")).contains_key(&("_sessions".to_owned(), syn.to_hex())));
}
