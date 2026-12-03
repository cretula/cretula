// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! CI gate baseline copy, cold replay, refresh, and compare-root on
//! fixtures without an anchor (zero genesis): every step of these notes is
//! unattributed, so blocking entries exist at `B` and are opened at `M`.
//! The signed, anchored arms are in `j1_wiring_ci`.
//!
//! Builds throw-away Git repositories. Nothing is pushed.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod replay_common;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::dump::{self, DumpOptions, Item, Layout, Partition};
use cretula::error::{Error, Result};
use cretula::gitsrc::{Git, Oid};
use cretula::j1_anchor::Candidate;
use cretula::j1_ci::{self, CheckOutcome, CheckRequest, CompareRequest, CompareStatus};
use cretula::j1_git::Cause;
use cretula::rebuild::StepDiff;
use cretula::record::{Field, Record};
use cretula::replay::{self, GitCommit, PathChange, PathRead, Source};
use cretula::session::{self, Session, SessionKind};
use cretula::storage::LogBackend;
use cretula::storage::vfs::OsVfs;
use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};

const NOW: i64 = 1_700_000_000_000;
const GIT_SECS: i64 = 1_700_000_000;
const GENESIS: Hash = Hash::ZERO;

fn require_git() -> bool {
    if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
        eprintln!("skipped: CRETULA_SKIP_GIT_TESTS=1");
        return false;
    }
    let out = Command::new("git").arg("--version").output();
    assert!(
        out.is_ok_and(|o| o.status.success()),
        "these tests need git on the search path; set CRETULA_SKIP_GIT_TESTS=1 to skip them"
    );
    true
}

static SEQ: AtomicU32 = AtomicU32::new(0);

struct Repo {
    dir: PathBuf,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Repo {
    fn new() -> Repo {
        let dir = std::env::temp_dir().join(format!("j1-ci-git-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        let repo = Repo { dir };
        repo.git(&["init", "-q", "--object-format=sha1", "-b", "main"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let date = format!("{GIT_SECS} +0000");
        let mut child = Command::new("git");
        child
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", &date)
            .env("GIT_COMMITTER_DATE", &date)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = child.output().expect("git");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
    }

    fn blob(&self, bytes: &[u8]) -> String {
        let date = format!("{GIT_SECS} +0000");
        let mut child = Command::new("git");
        child
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["hash-object", "-w", "--stdin"])
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", &date)
            .env("GIT_COMMITTER_DATE", &date)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut proc = child.spawn().expect("spawn");
        proc.stdin.take().expect("stdin").write_all(bytes).expect("write");
        let out = proc.wait_with_output().expect("git");
        assert!(out.status.success(), "blob: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
    }

    fn tree(&self, files: &[(&str, Vec<u8>)]) -> String {
        let index = self.dir.join(format!(".git/j1-index-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
        for (path, bytes) in files {
            let blob = self.blob(bytes);
            let info = format!("100644,{blob},{path}");
            let mut child = Command::new("git");
            child
                .arg("-C")
                .arg(&self.dir)
                .args(["update-index", "--add", "--cacheinfo", &info])
                .env("GIT_INDEX_FILE", &index)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let out = child.output().expect("index");
            assert!(out.status.success(), "index: {}", String::from_utf8_lossy(&out.stderr));
        }
        let mut child = Command::new("git");
        child
            .arg("-C")
            .arg(&self.dir)
            .arg("write-tree")
            .env("GIT_INDEX_FILE", &index)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = child.output().expect("tree");
        let _ = fs::remove_file(&index);
        assert!(out.status.success(), "tree: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
    }

    fn commit(&self, tree: &str, parents: &[&str]) -> String {
        let mut args = vec!["commit-tree", tree, "-m", "c"];
        for parent in parents {
            args.push("-p");
            args.push(parent);
        }
        self.git(&args)
    }
}

fn notes(ids: &[u8]) -> Vec<u8> {
    let items = ids
        .iter()
        .map(|i| {
            Item::full(Record {
                table: "note".to_owned(),
                id: format!("n{i}"),
                fields: vec![Field {
                    name: "v".to_owned(),
                    nonce: [*i; 16],
                    value: Value::Str(format!("value {i}")),
                }],
            })
            .expect("item")
        })
        .collect();
    let layout = Layout::new().with("note", Partition::Single);
    let plan = dump::plan(items, &DumpOptions::new(&layout)).expect("plan");
    plan.files().next().expect("file").1.to_vec()
}

fn notes_n(n: u32, salt: u8) -> Vec<u8> {
    let items = (0..n)
        .map(|i| {
            let mut nonce = [salt; 16];
            nonce[..4].copy_from_slice(&i.to_le_bytes());
            Item::full(Record {
                table: "note".to_owned(),
                id: format!("n{i}"),
                fields: vec![Field {
                    name: "v".to_owned(),
                    nonce,
                    value: Value::Str(format!("v{salt}-{i}")),
                }],
            })
            .expect("item")
        })
        .collect();
    let layout = Layout::new().with("note", Partition::Single);
    let plan = dump::plan(items, &DumpOptions::new(&layout)).expect("plan");
    plan.files().next().expect("file").1.to_vec()
}

struct Hist {
    repo: Repo,
    b: String,
    h: String,
    m: String,
}

fn hist() -> Hist {
    let repo = Repo::new();
    let readme = b"a\n".to_vec();
    let t1 = repo.tree(&[("db/note.vtx", notes(&[1])), ("README", readme.clone())]);
    let root = repo.commit(&t1, &[]);
    let t12 = repo.tree(&[("db/note.vtx", notes(&[1, 2])), ("README", readme.clone())]);
    let b = repo.commit(&t12, &[&root]);
    let t13 = repo.tree(&[("db/note.vtx", notes(&[1, 3])), ("README", readme.clone())]);
    let h = repo.commit(&t13, &[&root]);
    let t123 = repo.tree(&[("db/note.vtx", notes(&[1, 2, 3])), ("README", readme)]);
    let m = repo.commit(&t123, &[&b, &h]);
    Hist { repo, b, h, m }
}

fn oid_of(hex: &str) -> Oid {
    Oid::from_hex(hex).expect("oid")
}

fn tmp_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("j1-ci-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)))
}

fn run(hist: &Hist, store: Option<&Path>) -> CheckOutcome {
    run_at(hist, store, NOW)
}

fn run_at(hist: &Hist, store: Option<&Path>, now_ms: i64) -> CheckOutcome {
    let base = oid_of(&hist.b);
    let head = oid_of(&hist.h);
    let merge = oid_of(&hist.m);
    j1_ci::check(&CheckRequest {
        repo: &hist.repo.dir,
        base: &base,
        head: &head,
        merge: &merge,
        now_ms,
        genesis: GENESIS,
        store,
    })
}

fn compare(hist: &Hist, oid: &str, store: &Path) -> j1_ci::CompareOutcome {
    let oid = oid_of(oid);
    j1_ci::compare_root(&CompareRequest {
        repo: &hist.repo.dir,
        oid: &oid,
        store,
        now_ms: NOW,
        genesis: GENESIS,
    })
}

/// A replayed store in its own directory; [`Store::file`] is the `.vlog`.
struct Store {
    dir: PathBuf,
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Store {
    fn replay_with(repo: &Path, rev: &str, opts: &replay::Options<'_>) -> Store {
        let dir = tmp_path("store");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("store dir");
        let mut be = LogBackend::create(OsVfs, &dir, j1_ci::STORE_NAME, j1_ci::backend_config(GENESIS)).expect("create");
        let mut git = Git::open(repo).expect("git");
        replay::load_git(&mut be, &mut git, rev, opts).expect("replay");
        drop(be);
        Store { dir }
    }

    /// Under the formal options, as CI stores are.
    fn replay(repo: &Path, rev: &str) -> Store {
        Store::replay_with(repo, rev, &replay::formal_options(NOW))
    }

    fn file(&self) -> PathBuf {
        self.dir.join(format!("{}.vlog", j1_ci::STORE_NAME))
    }
}

fn files_of(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push((name, fs::read(entry.path()).expect("read")));
    }
    out.sort();
    out
}

fn judgment(got: &CheckOutcome) -> &j1_ci::Judgment {
    got.judgment.as_ref().expect("judgment")
}

struct OtherRoot {
    oid: Vec<u8>,
}

impl Source for OtherRoot {
    fn id_len(&self) -> usize {
        self.oid.len()
    }

    fn resolve_rev(&mut self, _: &str) -> Result<Vec<u8>> {
        Ok(self.oid.clone())
    }

    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
        if target != self.oid.as_slice() {
            return Err(Error::invalid("revision"));
        }
        if stop.is_some() {
            return Ok(None);
        }
        Ok(Some(vec![GitCommit {
            oid: self.oid.clone(),
            tree: vec![0; self.oid.len()],
            parents: Vec::new(),
            committer_secs: GIT_SECS,
        }]))
    }

    fn commit_changes(&mut self, _: &GitCommit) -> Result<Vec<PathChange>> {
        Ok(Vec::new())
    }

    fn anchor_candidate(&mut self, _: &GitCommit) -> Result<Option<Candidate>> {
        Ok(None)
    }
}

#[test]
fn stats_difference_is_not_a_match() {
    let diff = StepDiff {
        step: 0,
        fields: vec!["opened"],
        hard: false,
        first_hard: None,
        left: None,
        right: None,
    };
    assert_eq!(j1_ci::difference_status(&diff), CompareStatus::Stats);
    assert_ne!(j1_ci::difference_status(&diff), CompareStatus::Match);
}

/// An exact store at `B` is a hit (`compared`), its judgment equals the
/// cold replay's, and the candidate is `M`, not `H`.
#[test]
fn hit_matches_cold_and_the_candidate_is_m() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    let hit = run(&hist, Some(&store.file()));
    let cold = run(&hist, None);
    assert!(hit.compared, "{:?}", hit.causes);
    assert!(!hit.cold);
    assert_eq!(hit.overlay_steps, Some(1), "M is one step on the B store");
    assert!(!cold.compared, "no store is not a comparison");
    assert!(cold.cold);
    assert!(!cold.causes.contains(&Cause::StoreDiscarded), "no store was given");
    assert_eq!(judgment(&hit).cursor, oid_of(&hist.m).as_bytes());
    assert_ne!(judgment(&hit).cursor, oid_of(&hist.h).as_bytes(), "the candidate root is M, not H");
    assert_eq!(judgment(&hit), judgment(&cold));
    assert_eq!(hit.causes, cold.causes);
    assert_eq!(hit.new_blocking, cold.new_blocking);
    assert!(!hit.base_blocking.is_empty(), "B's own unattributed entry");
    assert!(hit.new_blocking.iter().all(|e| !hit.base_blocking.contains(e)), "the difference is by id");
    assert!(hit.causes.contains(&Cause::NewPending(3)), "M's unattributed entry is new: fails closed");
}

#[test]
fn source_store_is_not_written() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    let before = files_of(&store.dir);
    let _ = run(&hist, Some(&store.file()));
    assert_eq!(files_of(&store.dir), before, "check wrote the source store");
    let _ = compare(&hist, &hist.b, &store.file());
    assert_eq!(files_of(&store.dir), before, "compare-root wrote the source store");
    let out_dir = tmp_path("out");
    fs::create_dir_all(&out_dir).expect("out");
    let merge = oid_of(&hist.m);
    j1_ci::refresh(&hist.repo.dir, &merge, &out_dir.join("store.vlog"), NOW, GENESIS).expect("refresh");
    assert_eq!(files_of(&store.dir), before, "refresh wrote the source store");
    let _ = fs::remove_dir_all(&out_dir);
}

#[test]
fn compare_root_rejects_a_wrong_cursor() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    let got = compare(&hist, &hist.m, &store.file());
    assert_eq!(got.status, CompareStatus::WrongCursor);
    assert!(!got.compared);
    assert_eq!(got.store_cursor.as_deref(), Some(oid_of(&hist.b).as_bytes()));
}

#[test]
fn compare_root_does_not_compare_the_store_to_itself() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.m);
    let mut src = OtherRoot { oid: oid_of(&hist.m).as_bytes().to_vec() };
    let got = j1_ci::compare_root_source(&mut src, oid_of(&hist.m).as_bytes(), &store.file(), &replay::formal_options(NOW), GENESIS);
    assert_ne!(got.status, CompareStatus::Match);
    assert!(!got.compared);
}

#[test]
fn missing_store_is_discarded_and_not_compared() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let missing_file = tmp_path("empty").join("store.vlog");
    let cold = run(&hist, None);
    let missing = run(&hist, Some(&missing_file));
    assert!(!missing.compared);
    assert!(missing.cold);
    assert!(missing.causes.contains(&Cause::StoreDiscarded));
    assert_eq!(missing.judgment, cold.judgment);
    let compared = compare(&hist, &hist.m, &missing_file);
    assert_eq!(compared.status, CompareStatus::MissingStore);
    assert!(!compared.compared);
}

#[test]
fn wrong_policy_and_bad_bytes_take_the_cold_path() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let cold = run(&hist, None);
    let other = replay::Options::new(NOW);
    let store = Store::replay_with(&hist.repo.dir, &hist.b, &other);
    let wrong = run(&hist, Some(&store.file()));
    assert!(!wrong.compared);
    assert!(wrong.cold);
    assert!(wrong.causes.contains(&Cause::StoreDiscarded));
    assert_eq!(wrong.judgment, cold.judgment);
    let bad = tmp_path("bad");
    fs::create_dir_all(&bad).expect("bad");
    fs::write(bad.join("store.vlog"), b"not-a-store").expect("write");
    let broken = run(&hist, Some(&bad.join("store.vlog")));
    assert!(!broken.compared);
    assert!(broken.cold);
    assert_eq!(broken.judgment, cold.judgment);
    let at_m = Store::replay_with(&hist.repo.dir, &hist.m, &other);
    let policy_cmp = compare(&hist, &hist.m, &at_m.file());
    assert_eq!(policy_cmp.status, CompareStatus::WrongPolicy);
    assert!(!policy_cmp.compared);
    let _ = fs::remove_dir_all(&bad);
}

/// An exact store replayed under the formal options (with the guard
/// step rule in the digest) is a hit.
#[test]
fn an_e8_store_at_b_is_exact() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay_with(&hist.repo.dir, &hist.b, &replay::Options::e8(NOW));
    assert!(run(&hist, Some(&store.file())).compared);
}

#[test]
fn refresh_matches_an_independent_root_and_failure_leaves_nothing() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let merge = oid_of(&hist.m);
    let missing_dir = tmp_path("miss").join("store.vlog");
    assert!(j1_ci::refresh(&hist.repo.dir, &merge, &missing_dir, NOW, GENESIS).is_err());
    assert!(!missing_dir.exists());
    let out = tmp_path("pub");
    fs::create_dir_all(&out).expect("out");
    let file = out.join("store.vlog");
    let absent = oid_of(&"9".repeat(40));
    assert!(j1_ci::refresh(&hist.repo.dir, &absent, &file, NOW, GENESIS).is_err());
    assert!(!file.exists());
    assert_eq!(fs::read_dir(&out).expect("dir").count(), 0, "no temporary directory is left");
    let published = j1_ci::refresh(&hist.repo.dir, &merge, &file, NOW, GENESIS).expect("refresh");
    assert!(!published.compared);
    assert_eq!(published.cursor, merge.as_bytes());
    assert_eq!(fs::read_dir(&out).expect("dir").count(), 1, "only the store file");
    assert!(j1_ci::refresh(&hist.repo.dir, &merge, &file, NOW, GENESIS).is_err(), "an existing output is not replaced");
    let cmp = compare(&hist, &hist.m, &file);
    assert_eq!(cmp.status, CompareStatus::Match, "{cmp:?}");
    assert!(cmp.compared);
    assert_eq!(cmp.store_replay_id, Some(published.replay_id));
    assert_eq!(cmp.root_replay_id, Some(published.replay_id));
    let _ = fs::remove_dir_all(&out);
}

/// A store without an anchor chain never issues a formal ticket.
#[test]
fn publish_needs_an_anchor_and_leaves_nothing() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let out = tmp_path("formal");
    fs::create_dir_all(&out).expect("out");
    let file = out.join("store.vlog");
    let merge = oid_of(&hist.m);
    let got = j1_ci::publish(&j1_ci::PublishRequest {
        repo: &hist.repo.dir,
        oid: &merge,
        main: &merge,
        trust: &ci_common::trust_record(false),
        previous: None,
        out: &file,
        now_ms: NOW,
        // A trusted record and genesis that the history has no anchor of.
        genesis: ci_common::genesis(),
    });
    assert_eq!(got.err(), Some(j1_ci::RefreshError::Ticket));
    assert!(!file.exists());
    assert_eq!(fs::read_dir(&out).expect("dir").count(), 0);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn overlay_admits_only_one_step_on_m() {
    let target = b"m";
    assert!(j1_ci::admits_overlay(&[target], target));
    assert!(!j1_ci::admits_overlay(&[], target), "zero steps are not a comparison");
    assert!(!j1_ci::admits_overlay(&[b"b", target], target), "two steps are not a comparison");
    assert!(!j1_ci::admits_overlay(&[b"h"], target), "a step that is not M is not a comparison");
}

#[test]
fn zero_step_candidate_is_not_compared() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    let base = oid_of(&hist.b);
    let head = oid_of(&hist.h);
    let file = store.file();
    let got = j1_ci::check(&CheckRequest {
        repo: &hist.repo.dir,
        base: &base,
        head: &head,
        merge: &base,
        now_ms: NOW,
        genesis: GENESIS,
        store: Some(&file),
    });
    assert!(got.causes.contains(&Cause::ParentMismatch));
    assert!(!got.causes.contains(&Cause::Fault));
    assert!(!got.compared);
    assert!(!got.cold);
    assert!(got.judgment.is_none());
    assert!(got.overlay_steps.is_none());
}

#[test]
fn multi_step_candidate_is_not_compared() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let readme = b"a\n".to_vec();
    let tree = hist.repo.tree(&[("db/note.vtx", notes(&[1, 2, 3, 4])), ("README", readme)]);
    let extra = hist.repo.commit(&tree, &[&hist.m]);
    let base = oid_of(&hist.b);
    let head = oid_of(&hist.h);
    let merge = oid_of(&extra);
    let got = j1_ci::check(&CheckRequest {
        repo: &hist.repo.dir,
        base: &base,
        head: &head,
        merge: &merge,
        now_ms: NOW,
        genesis: GENESIS,
        store: None,
    });
    assert!(got.causes.contains(&Cause::ParentMismatch));
    assert!(!got.compared);
    assert!(!got.cold);
    assert!(got.judgment.is_none());
}

struct SwapBlob {
    git: Git,
}

impl Source for SwapBlob {
    fn id_len(&self) -> usize {
        self.git.format().id_len()
    }

    fn resolve_rev(&mut self, rev: &str) -> Result<Vec<u8>> {
        self.git.resolve_rev(rev)
    }

    fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
        self.git.first_parents(target, stop)
    }

    fn commit_changes(&mut self, commit: &GitCommit) -> Result<Vec<PathChange>> {
        let mut changes = self.git.commit_changes(commit)?;
        for change in &mut changes {
            if let PathRead::Usable { blob, .. } = &mut change.read
                && let Some(b) = blob.first_mut()
            {
                *b ^= 0xff;
            }
        }
        Ok(changes)
    }

    fn anchor_candidate(&mut self, commit: &GitCommit) -> Result<Option<Candidate>> {
        self.git.anchor_candidate(commit)
    }
}

#[test]
fn files_mismatch_is_not_a_hit() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let dir = tmp_path("swap");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("store dir");
    let mut be = LogBackend::create(OsVfs, &dir, j1_ci::STORE_NAME, j1_ci::backend_config(GENESIS)).expect("create");
    let mut src = SwapBlob {
        git: Git::open(&hist.repo.dir).expect("git"),
    };
    replay::load_git(&mut be, &mut src, &hist.b, &replay::formal_options(NOW)).expect("replay");
    drop(be);
    let swapped = Store { dir };
    let got = run(&hist, Some(&swapped.file()));
    assert!(!got.compared, "a baseline whose files are not Git's B is not a comparison");
    assert!(got.cold);
    assert!(got.causes.contains(&Cause::StoreDiscarded));
    let cmp = compare(&hist, &hist.b, &swapped.file());
    assert_eq!(cmp.status, CompareStatus::BadStructure);
    assert!(!cmp.compared);
}

#[test]
fn drafted_head_is_not_a_root_match() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    let mut be = LogBackend::open(OsVfs, &store.dir, j1_ci::STORE_NAME, j1_ci::backend_config(GENESIS)).expect("open");
    let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    let session = Session {
        actor: "t".to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "test:draft".to_owned(),
        instruction_hash: cretula::digest::Hash(cretula::hash::sha256::sha256(b"draft")),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1,
    };
    let mut n = 0u8;
    let (_, head) = session::open_session(&mut *txn, &session, NOW, &mut || {
        n += 1;
        Ok([n; 16])
    })
    .expect("draft");
    txn.commit(head, Durability::Full).expect("commit");
    drop(be);
    let checked = run(&hist, Some(&store.file()));
    assert!(!checked.compared);
    assert!(checked.cold, "check discards a store whose head is a draft");
    assert!(checked.causes.contains(&Cause::StoreDiscarded));
    let cmp = compare(&hist, &hist.b, &store.file());
    assert_ne!(cmp.status, CompareStatus::Match);
    assert_eq!(cmp.status, CompareStatus::BadStructure);
    assert!(!cmp.compared);
}

/// The candidate is judged at `--now-ms` clamped after `B`,
/// on the hit and on the cold path alike; `event_ms` is that time.
#[test]
fn the_ci_clock_is_now_ms_clamped_after_b() {
    if !require_git() {
        return;
    }
    let hist = hist();
    let store = Store::replay(&hist.repo.dir, &hist.b);
    // Every fixture commit has one Git second: the root takes it, `B` the
    // next millisecond.
    let b_ms = GIT_SECS * 1000 + 1;
    for (now, want) in [(NOW + 3_600_000, NOW + 3_600_000), (NOW - 5, b_ms + 1), (b_ms + 40 * 86_400_000, b_ms + 30 * 86_400_000)] {
        let hit = run_at(&hist, Some(&store.file()), now);
        let cold = run_at(&hist, None, now);
        assert!(hit.compared, "now {now}");
        assert_eq!(hit.event_ms, want, "now {now}");
        assert_eq!(judgment(&hit).event_ms, want);
        assert_eq!(cold.event_ms, want);
        assert_eq!(hit.causes.contains(&Cause::TimeClamped), now > b_ms + 30 * 86_400_000, "now {now}");
    }
}

#[test]
fn timings_are_recorded() {
    if !require_git() {
        return;
    }
    for (n, salt) in [(200, 1u8), (10_000, 2u8)] {
        let repo = Repo::new();
        let readme = b"a\n".to_vec();
        let root_tree = repo.tree(&[("README", readme.clone())]);
        let root = repo.commit(&root_tree, &[]);
        let base_tree = repo.tree(&[("db/note.vtx", notes_n(n, salt)), ("README", readme)]);
        let base = repo.commit(&base_tree, &[&root]);
        let head_tree = repo.tree(&[("README", b"b\n".to_vec())]);
        let head = repo.commit(&head_tree, &[&root]);
        let merge_tree = repo.tree(&[("db/note.vtx", notes_n(n, salt.wrapping_add(1))), ("README", b"b\n".to_vec())]);
        let merge = repo.commit(&merge_tree, &[&base, &head]);
        let base_oid = oid_of(&base);
        let head_oid = oid_of(&head);
        let merge_oid = oid_of(&merge);
        let store = Store::replay(&repo.dir, &base);
        let file = store.file();
        let started = Instant::now();
        let hit = j1_ci::check(&CheckRequest {
            repo: &repo.dir,
            base: &base_oid,
            head: &head_oid,
            merge: &merge_oid,
            now_ms: NOW,
            genesis: GENESIS,
            store: Some(&file),
        });
        let overlay_ms = started.elapsed().as_millis();
        assert_eq!(hit.overlay_steps, Some(1), "n={n}");
        assert!(hit.compared, "n={n}");
        let started = Instant::now();
        let cold = j1_ci::check(&CheckRequest {
            repo: &repo.dir,
            base: &base_oid,
            head: &head_oid,
            merge: &merge_oid,
            now_ms: NOW,
            genesis: GENESIS,
            store: None,
        });
        let cold_ms = started.elapsed().as_millis();
        assert!(cold.judgment.is_some(), "n={n}");
        eprintln!("j1_ci n={n} overlay_ms={overlay_ms} cold_ms={cold_ms}");
    }
}
