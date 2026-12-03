// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Out-of-scope masks, a history-only pending difference, and a
//! root-breaking rewrite on a real Git repository.
//!
//! Ordinary session
//! headers, `_adopts`, and `_reverts` are outside the "rewrite git keeps
//! the root" promise; a rewrite is rehearsed before it is published; the
//! owner may accept a rewrite only when the pending history differs; a
//! root-breaking rewrite is not offered in v1. `allow_history_only` is
//! that owner confirmation. Each case below replaces record blocks with
//! the masked block of the same hash (committer times and the first-parent
//! length stay) and checks `rebuild_from_git` plus that the old store
//! still opens.

#![cfg(feature = "store")]

mod replay_common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::gitsrc::Git;
use cretula::record::Record;
use cretula::rebuild::{self, ChainStep, RebuildOptions, RebuildOutcome};
use cretula::replay::{self, Options};
use cretula::session::Session;
use cretula::storage::log::{LogBackend, VerifyLevel};
use cretula::storage::vfs::OsVfs;
use cretula::storage::{ReadStore, BackendConfig};
use cretula::systables::{Adopt, AdoptKind, Revert, SystemRecord};
use cretula::vtx;

use replay_common::{T0, at, header, header_file, rec, rec_n, system_file};

const NAME: &str = "store";

type FileBytes = (String, Vec<u8>);
type CommitFiles = (i64, Vec<FileBytes>);

fn cfg() -> BackendConfig {
    replay::engine_config([0x09; 16], Hash::ZERO)
}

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

fn git(dir: &Path, args: &[&str], index: Option<&Path>, input: Option<&[u8]>, secs: Option<i64>) -> Vec<u8> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args([
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.quotepath=false",
    ]);
    cmd.args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(index) = index {
        cmd.env("GIT_INDEX_FILE", index);
    }
    if let Some(secs) = secs {
        let date = format!("{secs} +0000");
        cmd.env("GIT_AUTHOR_DATE", &date);
        cmd.env("GIT_COMMITTER_DATE", &date);
    }
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("git");
    if let Some(buf) = input {
        child.stdin.take().expect("stdin").write_all(buf).expect("write stdin");
    }
    let out = child.wait_with_output().expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn git_text(dir: &Path, args: &[&str], index: Option<&Path>, input: Option<&[u8]>, secs: Option<i64>) -> String {
    String::from_utf8(git(dir, args, index, input, secs)).expect("git text").trim().to_owned()
}

fn init_git(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir");
    git(dir, &["init", "-q", "-b", "main"], None, None, None);
    for (k, v) in [("core.autocrlf", "false"), ("commit.gpgsign", "false"), ("user.name", "t"), ("user.email", "t@example.invalid")] {
        git(dir, &["config", k, v], None, None, None);
    }
}

fn write_file(dir: &Path, rel: &str, bytes: &[u8]) {
    let path = dir.join(rel);
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, bytes).expect("write");
}

fn commit_files(dir: &Path, files: &[FileBytes], secs: i64) -> String {
    for (rel, bytes) in files {
        write_file(dir, rel, bytes);
    }
    git(dir, &["add", "-A"], None, None, None);
    git(dir, &["commit", "-q", "--allow-empty", "-m", "c"], None, None, Some(secs));
    git_text(dir, &["rev-parse", "HEAD"], None, None, None)
}

/// One real repository plus the store replayed from it before any rewrite.
struct Scenario {
    root: PathBuf,
    git: PathBuf,
    store: PathBuf,
    oids: Vec<String>,
    main: Hash,
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Scenario {
    fn build(label: &str, commits: &[CommitFiles]) -> Scenario {
        let root = std::env::temp_dir().join(format!("e5b-v09-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("root");
        let git_dir = root.join("git");
        let store = root.join("store");
        init_git(&git_dir);
        let mut oids = Vec::new();
        for (secs, files) in commits {
            oids.push(commit_files(&git_dir, files, *secs));
        }
        fs::create_dir_all(&store).expect("store");
        let main = {
            let mut src = Git::open(&git_dir).expect("open");
            let mut backend = LogBackend::create(OsVfs, &store, NAME, cfg()).expect("create");
            replay::load_git(&mut backend, &mut src, "main", &Options::new(1)).expect("load");
            let snap = backend.snapshot().expect("snapshot");
            snap.local().refs.get("main").copied().expect("main")
        };
        Scenario { root, git: git_dir, store, oids, main }
    }

    /// New first-parent chain: same committer times, same length, each
    /// named block replaced where `edit` says so. Returns how many blobs
    /// changed.
    fn rewrite(&self, edit: &impl Fn(usize, &str, &[u8]) -> Option<Vec<u8>>) -> usize {
        let index = self.root.join("index");
        let mut parent: Option<String> = None;
        let mut replaced = 0usize;
        for (i, oid) in self.oids.iter().enumerate() {
            let secs: i64 = git_text(&self.git, &["log", "-1", "--format=%ct", oid], None, None, None).parse().expect("ct");
            let listed = git_text(&self.git, &["ls-tree", "-r", "--name-only", oid], None, None, None);
            let mut changed: Vec<(String, Vec<u8>)> = Vec::new();
            for path in listed.lines().filter(|l| !l.is_empty()) {
                let spec = format!("{oid}:{path}");
                let bytes = git(&self.git, &["cat-file", "blob", &spec], None, None, None);
                if let Some(new) = edit(i, path, &bytes) {
                    changed.push((path.to_owned(), new));
                }
            }
            let tree = if changed.is_empty() {
                git_text(&self.git, &["rev-parse", &format!("{oid}^{{tree}}")], None, None, None)
            } else {
                let _ = fs::remove_file(&index);
                git(&self.git, &["read-tree", oid], Some(&index), None, None);
                for (path, bytes) in &changed {
                    let blob = git_text(&self.git, &["hash-object", "-w", "--stdin"], None, Some(bytes), None);
                    let info = format!("100644,{blob},{path}");
                    git(&self.git, &["update-index", "--add", "--cacheinfo", &info], Some(&index), None, None);
                    replaced += 1;
                }
                git_text(&self.git, &["write-tree"], Some(&index), None, None)
            };
            let message = format!("c{i}");
            let mut args = vec!["commit-tree", tree.as_str(), "-m", message.as_str()];
            if let Some(p) = &parent {
                args.push("-p");
                args.push(p.as_str());
            }
            let new_oid = git_text(&self.git, &args, None, None, Some(secs));
            let got: i64 = git_text(&self.git, &["log", "-1", "--format=%ct", &new_oid], None, None, None).parse().expect("ct");
            assert_eq!(got, secs, "commit {i} committer time");
            if let Some(p) = &parent {
                let got_parent = git_text(&self.git, &["rev-parse", &format!("{new_oid}^")], None, None, None);
                assert_eq!(got_parent, *p, "commit {i} parent");
            }
            parent = Some(new_oid);
        }
        let tip = parent.expect("rewritten tip");
        git(&self.git, &["update-ref", "refs/heads/main", &tip], None, None, None);
        let n: usize = git_text(&self.git, &["rev-list", "--count", "--first-parent", "main"], None, None, None).parse().expect("count");
        assert_eq!(n, self.oids.len(), "a rewrite must not add or drop a first-parent commit");
        assert_ne!(tip.as_str(), self.oids.last().map(String::as_str).expect("old tip"), "rewrite did not produce new commits");
        let _ = fs::remove_file(&index);
        assert!(replaced > 0, "rewrite replaced nothing");
        replaced
    }

    fn mask_file(&self, path: &str, original: &[u8]) {
        let masked = masked_file(original);
        self.rewrite(&|_i, got, bytes| (got == path && bytes == original).then(|| masked.clone()));
    }

    fn rebuild(&self, allow_history_only: bool) -> RebuildOutcome {
        let mut src = Git::open(&self.git).expect("open");
        let mut opts = RebuildOptions::new(Options::new(1));
        opts.allow_history_only = allow_history_only;
        rebuild::rebuild_from_git(&OsVfs, &self.store, NAME, &cfg(), &mut src, "main", &opts).expect("rebuild")
    }

    fn steps(&self, name: &str) -> Vec<ChainStep> {
        let backend = LogBackend::open(OsVfs, &self.store, name, cfg()).expect("open");
        let snap = backend.snapshot().expect("snapshot");
        rebuild::chain_steps(&*snap).expect("steps")
    }

    /// The old store (or its backup) opens, verifies, and still has `main`.
    fn assert_opens(&self, name: &str, main: Hash) {
        let backend = LogBackend::open(OsVfs, &self.store, name, cfg()).unwrap_or_else(|e| panic!("{name} does not open: {e}"));
        let report = backend.verify(VerifyLevel::Full).unwrap_or_else(|e| panic!("{name} does not verify: {e}"));
        assert_eq!(report.derived_matches, Some(true), "{name} derived tables");
        let snap = backend.snapshot().expect("snapshot");
        assert_eq!(snap.local().refs.get("main").copied(), Some(main), "{name} main");
        assert!(!rebuild::chain_steps(&*snap).expect("steps").is_empty(), "{name} chain");
        replay::open_pending(&*snap).unwrap_or_else(|e| panic!("{name} open pending: {e}"));
        replay::closed_pending(&*snap).unwrap_or_else(|e| panic!("{name} closed pending: {e}"));
    }
}

fn masked_record(r: &Record) -> vtx::Record {
    let masked = r.mask().expect("mask");
    vtx::Record::Masked {
        id: r.id.clone(),
        record_hash: masked.hash().to_hex(),
        leaves: masked.fields.iter().map(|(name, hash)| vtx::Leaf { name: name.clone(), hash: hash.to_hex() }).collect(),
    }
}

fn masked_file(bytes: &[u8]) -> Vec<u8> {
    let dump = vtx::parse_bytes(bytes).expect("parse");
    let records = dump
        .records
        .iter()
        .map(|row| match row.to_record(&dump.table) {
            Some(full) => masked_record(&full),
            None => row.clone(),
        })
        .collect();
    vtx::write(&vtx::Dump { table: dump.table, scope: dump.scope, records }).expect("write").into_bytes()
}

fn sid(session: &Session) -> Hash {
    session.id().expect("session id")
}

fn synthetic(keys: &[(&str, &str)], secs: i64) -> Hash {
    let touched = keys.iter().map(|(table, id)| ((*table).to_owned(), (*id).to_owned())).collect();
    Session::unattributed(touched, Vec::new(), secs * 1000).expect("synthetic").id().expect("id")
}

fn note_x(value: &str) -> (String, Vec<u8>) {
    at("note", "a", &[rec("note", "x", &[("text", value)])])
}

fn adopt_write(from: Hash, id: &str, to: Hash, by: Hash) -> Adopt {
    Adopt {
        from,
        kind: AdoptKind::Write,
        table: "note".into(),
        id: id.into(),
        field: None,
        to,
        by,
        reason: None,
        supersedes: None,
    }
}

struct NonceRun {
    scenario: Scenario,
    path: String,
    first: Vec<u8>,
}

fn nonce_run(label: &str, steps: &[(&str, i64, u8)]) -> NonceRun {
    let mut commits = Vec::new();
    let mut path = String::new();
    let mut first = Vec::new();
    for (i, (actor, value, nonce)) in steps.iter().enumerate() {
        let (data_path, data) = at("t", "_", &[rec_n("t", "r", &[("y", *value, *nonce)])]);
        let (header_path, header_bytes) = header_file(&header(actor, &[("t", "r")], &[]));
        if i == 0 {
            path = data_path.clone();
            first = data.clone();
        }
        commits.push((T0 + i as i64 * 10, vec![(data_path, data), (header_path, header_bytes)]));
    }
    NonceRun { scenario: Scenario::build(label, &commits), path, first }
}

fn diff_of(out: &RebuildOutcome) -> &rebuild::StepDiff {
    match out {
        RebuildOutcome::Different { diff, .. } => diff,
        RebuildOutcome::Published(_) => panic!("published"),
    }
}

fn temp_of(out: &RebuildOutcome) -> &str {
    match out {
        RebuildOutcome::Different { temp, .. } => temp,
        RebuildOutcome::Published(_) => panic!("published"),
    }
}

fn assert_refused(scenario: &Scenario, out: &RebuildOutcome) {
    assert!(diff_of(out).hard, "{:?}", diff_of(out));
    scenario.assert_opens(NAME, scenario.main);
}

// ---------------------------------------------------------------- cases

#[test]
fn v09_masked_adopt_is_a_hard_difference() {
    if !require_git() {
        return;
    }
    let from = synthetic(&[("note", "x")], T0);
    let (note_path, note) = note_x("1");
    let owner = header("a", &[], &[]);
    let adopt = adopt_write(from, "x", sid(&owner), sid(&owner));
    let (adopt_path, adopt_bytes) = system_file(&adopt, "a");
    let (header_path, header_bytes) = header_file(&owner);
    let scenario = Scenario::build(
        "adopt",
        &[
            (T0, vec![(note_path, note)]),
            (T0 + 10, vec![(header_path, header_bytes), (adopt_path.clone(), adopt_bytes.clone())]),
        ],
    );
    let old = scenario.steps(NAME);
    scenario.mask_file(&adopt_path, &adopt_bytes);
    let out = scenario.rebuild(true);
    let diff = diff_of(&out);
    assert!(diff.hard && diff.step == 1, "{diff:?}");
    assert!(
        diff.fields.iter().any(|f| matches!(*f, "db_root" | "session" | "state_hash" | "attribution" | "current_pending")),
        "{diff:?}"
    );
    let new = scenario.steps(temp_of(&out));
    assert!(old[1].db_root != new[1].db_root || old[1].session != new[1].session || old[1].open != new[1].open, "adopt mask changed nothing hard");
    assert_refused(&scenario, &out);
}

#[test]
fn v09_masked_revert_is_a_hard_difference() {
    if !require_git() {
        return;
    }
    let from = synthetic(&[("note", "x")], T0);
    let (note_path, note) = note_x("1");
    let owner = header("r", &[], &[]);
    let revert = Revert { session: from, by_session: sid(&owner), reason: "undo".into() };
    let (revert_path, revert_bytes) = system_file(&revert, "r");
    let (header_path, header_bytes) = header_file(&owner);
    let scenario = Scenario::build(
        "revert",
        &[
            (T0, vec![(note_path, note)]),
            (T0 + 10, vec![(header_path, header_bytes), (revert_path.clone(), revert_bytes.clone())]),
        ],
    );
    let old = scenario.steps(NAME);
    scenario.mask_file(&revert_path, &revert_bytes);
    let out = scenario.rebuild(true);
    let diff = diff_of(&out);
    assert!(diff.hard && diff.step == 1, "{diff:?}");
    let new = scenario.steps(temp_of(&out));
    assert!(old[1].db_root != new[1].db_root || old[1].session != new[1].session || old[1].open != new[1].open, "revert mask changed nothing hard");
    assert_refused(&scenario, &out);
}

#[test]
fn v09_reused_still_open_is_a_hard_difference() {
    if !require_git() {
        return;
    }
    // Same nonce, different value: Reused stays open. Masking the earlier
    // version means the entry never opens, so the current set differs.
    let run = nonce_run("reused-open", &[("s0", 2, 9), ("s1", 5, 9)]);
    let old = run.scenario.steps(NAME);
    run.scenario.mask_file(&run.path, &run.first);
    let out = run.scenario.rebuild(true);
    let diff = diff_of(&out);
    assert_eq!(diff.step, 1, "{diff:?}");
    assert!(diff.hard && diff.fields.contains(&"current_pending"), "{diff:?}");
    let new = run.scenario.steps(temp_of(&out));
    assert_ne!(old[1].open, new[1].open, "Reused still open on one side only");
    assert_refused(&run.scenario, &out);
}

#[test]
fn v09_reissued_still_open_is_a_hard_difference() {
    if !require_git() {
        return;
    }
    // Same value, new nonce, not a restore: Reissued stays open.
    let run = nonce_run("reissued-open", &[("s0", 2, 9), ("s1", 2, 4)]);
    let old = run.scenario.steps(NAME);
    run.scenario.mask_file(&run.path, &run.first);
    let out = run.scenario.rebuild(true);
    let diff = diff_of(&out);
    assert_eq!(diff.step, 1, "{diff:?}");
    assert!(diff.hard && diff.fields.contains(&"current_pending"), "{diff:?}");
    let new = run.scenario.steps(temp_of(&out));
    assert_ne!(old[1].open, new[1].open, "Reissued still open on one side only");
    assert_refused(&run.scenario, &out);
}

#[test]
fn v09_one_side_of_competing_adoptions_is_a_hard_difference() {
    if !require_git() {
        return;
    }
    // Two adoptions of one event, declared by `w`. Masking one side lets
    // the other close the entry. Roots stay; the current pending set does
    // not, so owner confirmation still must not publish.
    let from = synthetic(&[("note", "x")], T0);
    let (note_path, note) = note_x("1");
    let (a, b) = (header("a", &[], &[]), header("b", &[], &[]));
    let (to_a, to_b) = (adopt_write(from, "x", sid(&a), sid(&a)), adopt_write(from, "x", sid(&b), sid(&b)));
    let (path_a, bytes_a) = system_file(&to_a, "a");
    let (path_b, bytes_b) = system_file(&to_b, "b");
    let (ka, kb) = (to_a.id().expect("id").to_hex(), to_b.id().expect("id").to_hex());
    let declarer = header("w", &[("_adopts", &ka), ("_adopts", &kb)], &[]);
    let (header_a, bytes_ha) = header_file(&a);
    let (header_b, bytes_hb) = header_file(&b);
    let (header_w, bytes_w) = header_file(&declarer);
    let scenario = Scenario::build(
        "compete",
        &[
            (T0, vec![(note_path, note)]),
            (T0 + 10, vec![(header_a, bytes_ha), (header_b, bytes_hb)]),
            (T0 + 20, vec![(header_w, bytes_w), (path_a, bytes_a), (path_b.clone(), bytes_b.clone())]),
        ],
    );
    let old = scenario.steps(NAME);
    scenario.mask_file(&path_b, &bytes_b);
    let out = scenario.rebuild(true);
    let diff = diff_of(&out);
    assert_eq!(diff.step, 2, "{diff:?}");
    assert!(diff.hard && diff.fields.contains(&"current_pending"), "{diff:?}");
    assert!(!diff.fields.contains(&"db_root"), "competing-adoption roots stay: {diff:?}");
    let new = scenario.steps(temp_of(&out));
    assert_eq!(old[2].db_root, new[2].db_root);
    assert_ne!(old[2].open, new[2].open, "masking one side closes the entry");
    assert_refused(&scenario, &out);
}

fn masked_header(label: &str, touched: &[(&str, &str)], data: Option<(String, Vec<u8>)>) {
    let session = header("h", touched, &[]);
    let (header_path, header_bytes) = header_file(&session);
    let mut files = vec![(header_path.clone(), header_bytes.clone())];
    if let Some(row) = data {
        files.push(row);
    }
    let scenario = Scenario::build(label, &[(T0, files)]);
    let old = scenario.steps(NAME);
    scenario.mask_file(&header_path, &header_bytes);
    let out = scenario.rebuild(true);
    let diff = diff_of(&out);
    assert!(diff.hard && diff.step == 0, "{diff:?}");
    assert!(diff.fields.contains(&"db_root") || diff.fields.contains(&"session"), "{diff:?}");
    let new = scenario.steps(temp_of(&out));
    assert_ne!(old[0].db_root, new[0].db_root, "an ordinary header mask breaks the root");
    assert_refused(&scenario, &out);
}

#[test]
fn v09_masked_declaring_header_breaks_the_root() {
    if !require_git() {
        return;
    }
    let (path, bytes) = note_x("kept");
    masked_header("header-declared", &[("note", "x")], Some((path, bytes)));
}

#[test]
fn v09_masked_empty_header_breaks_the_root() {
    if !require_git() {
        return;
    }
    masked_header("header-empty", &[], None);
}

#[test]
fn v09_same_step_open_and_close_stays_in_the_history_diff() {
    if !require_git() {
        return;
    }
    // c1 opens Reused. c2 closes it and, in that same step, opens
    // Unattributed for an undeclared note. A new nonce with the same value
    // would only close Reused (`nonce_check` stops there), so the open has
    // to be a different entry. Masking the earlier meter version drops the
    // Reused close; the note still opens. Current pending matches.
    let mut commits = Vec::new();
    let mut data_path = String::new();
    let mut first = Vec::new();
    for (i, (actor, value, nonce)) in [("s0", 2_i64, 9_u8), ("s1", 5, 9), ("s2", 8, 1)].into_iter().enumerate() {
        let (path, bytes) = at("t", "_", &[rec_n("t", "r", &[("y", value, nonce)])]);
        let (header_path, header_bytes) = header_file(&header(actor, &[("t", "r")], &[]));
        let mut files = vec![(path.clone(), bytes.clone()), (header_path, header_bytes)];
        if i == 0 {
            data_path = path;
            first = bytes;
        }
        if i == 2 {
            files.push(at("note", "a", &[rec("note", "z", &[("text", "z")])]));
        }
        commits.push((T0 + i as i64 * 10, files));
    }
    let scenario = Scenario::build("same-step", &commits);
    let old = scenario.steps(NAME);
    let both = old
        .iter()
        .position(|step| !step.opened.is_empty() && !step.closed.is_empty())
        .unwrap_or_else(|| panic!("no step opens and closes: {old:?}"));
    scenario.mask_file(&data_path, &first);
    let strict = scenario.rebuild(false);
    let diff = diff_of(&strict);
    assert!(!diff.hard, "{diff:?}");
    assert!(diff.fields.iter().any(|f| matches!(*f, "pending" | "opened" | "closed")), "{diff:?}");
    let new = scenario.steps(temp_of(&strict));
    assert_eq!(old.len(), new.len());
    assert!(!old[both].opened.is_empty() && !old[both].closed.is_empty());
    assert_ne!(old[both].closed, new[both].closed, "same-step close is part of the difference");
    assert_eq!(old.last().expect("last").open, new.last().expect("last").open, "current pending matches");
    scenario.assert_opens(NAME, scenario.main);
    match scenario.rebuild(true) {
        RebuildOutcome::Published(rebuilt) => scenario.assert_opens(&rebuilt.backup, scenario.main),
        RebuildOutcome::Different { diff, .. } => panic!("owner confirmation did not publish a history-only difference: {diff:?}"),
    }
}

#[test]
fn v09_history_only_publishes_only_when_allowed() {
    if !require_git() {
        return;
    }
    // Reused opens, then a later write with a new nonce and a new value
    // closes it. Masking the earlier version never opens it. Roots and the
    // current set match; the switch history does not.
    let run = nonce_run("history", &[("s0", 2, 9), ("s1", 5, 9), ("s2", 8, 1)]);
    let old = run.scenario.steps(NAME);
    run.scenario.mask_file(&run.path, &run.first);
    let strict = run.scenario.rebuild(false);
    let diff = diff_of(&strict);
    assert!(!diff.hard, "{diff:?}");
    assert_eq!(diff.step, 1, "{diff:?}");
    assert!(diff.fields.iter().any(|f| matches!(*f, "pending" | "opened" | "closed")), "{diff:?}");
    let new = run.scenario.steps(temp_of(&strict));
    assert_eq!(old.last().expect("last").open, new.last().expect("last").open);
    assert_ne!(old[1].open, new[1].open, "the middle step's pending history differs");
    for (i, (left, right)) in old.iter().zip(&new).enumerate() {
        assert_eq!(left.db_root, right.db_root, "step {i} root");
        assert_eq!(left.session, right.session, "step {i} session");
        assert_eq!(left.state_hash, right.state_hash, "step {i} state");
    }
    run.scenario.assert_opens(NAME, run.scenario.main);
    match run.scenario.rebuild(true) {
        RebuildOutcome::Published(rebuilt) => {
            run.scenario.assert_opens(&rebuilt.backup, run.scenario.main);
            let published = LogBackend::open(OsVfs, &run.scenario.store, NAME, cfg()).expect("published store");
            published.verify(VerifyLevel::Full).expect("published store verifies");
        }
        RebuildOutcome::Different { diff, .. } => panic!("allow_history_only did not publish: {diff:?}"),
    }
}

#[test]
fn v09_root_breaking_value_change_is_refused() {
    if !require_git() {
        return;
    }
    // Not a mask: the value itself changes. v1 does not publish that, even
    // when the owner set `allow_history_only`.
    let (path, first) = note_x("1");
    let (_path, second) = note_x("2");
    let (h0, b0) = header_file(&header("h0", &[("note", "x")], &[]));
    let (h1, b1) = header_file(&header("h1", &[("note", "x")], &[]));
    let scenario = Scenario::build(
        "break-root",
        &[(T0, vec![(path.clone(), first), (h0, b0)]), (T0 + 10, vec![(path.clone(), second), (h1, b1)])],
    );
    let old = scenario.steps(NAME);
    let broken = note_x("nope").1;
    scenario.rewrite(&|i, got, _| (i == 1 && got == path).then(|| broken.clone()));
    let out = scenario.rebuild(true);
    let diff = diff_of(&out);
    assert!(diff.hard && diff.step == 1 && diff.fields.contains(&"db_root"), "{diff:?}");
    let new = scenario.steps(temp_of(&out));
    assert_ne!(old[1].db_root, new[1].db_root);
    assert_refused(&scenario, &out);
}

#[test]
fn v09_purge_git_preview_agrees_on_history_only_and_masked_header() {
    use cretula::gitsrc::Oid;
    use cretula::purge_git::{FixedSource, PreviewRequest, Replacement, TargetEdit, preview};
    use cretula::purge_plan::{MaskedField, PlanClass, PurgeTarget, TargetKey, TargetScope};

    if !require_git() {
        return;
    }

    let make_edit = |commit: &Oid, path: &str, orig: &[u8], rec: &Record| -> (PurgeTarget, TargetEdit) {
        let masked = masked_file(orig);
        let start = orig.windows(2).position(|w| w == b"\n\n").expect("header") + 2;
        let end = orig.len();
        let block = masked[start..].to_vec();
        let m = rec.mask().expect("mask");
        let h = rec.hash().expect("hash");
        let target = PurgeTarget {
            table: rec.table.clone(),
            id: rec.id.clone(),
            record_hash: h,
            scope: if rec.table == "_sessions" {
                TargetScope::SessionHeader
            } else {
                TargetScope::InPromise
            },
            touches: vec![0],
            masked: m
                .fields
                .into_iter()
                .map(|(name, commitment)| MaskedField { name, commitment })
                .collect(),
            original: vec![],
        };
        let edit = TargetEdit {
            target: TargetKey {
                table: rec.table.clone(),
                id: rec.id.clone(),
                record_hash: h,
            },
            replacement: Replacement::Block {
                commit: commit.clone(),
                path: path.as_bytes().to_vec(),
                start,
                end,
                record_hash: h,
                masked: block,
            },
        };
        (target, edit)
    };

    // 1. history-only nonce reuse: purge_git::preview classifies HistoryNeedsOwner.
    let run = nonce_run("preview-history", &[("s0", 2, 9), ("s1", 5, 9), ("s2", 8, 1)]);
    let c0 = Oid::from_hex(&run.scenario.oids[0]).expect("c0");
    let tip = Oid::from_hex(run.scenario.oids.last().expect("tip")).expect("tip");
    let first_rec = vtx::parse_bytes(&run.first).expect("parse").records[0]
        .to_record("t")
        .expect("full");
    let (target, edit) = make_edit(&c0, &run.path, &run.first, &first_rec);
    let mut git = Git::open(&run.scenario.git).expect("open");
    let got = preview(
        &mut git,
        &FixedSource::at_commit(tip, Hash::ZERO, 1),
        &PreviewRequest {
            targets: vec![target],
            interactions: vec![],
            edits: vec![edit],
            max_replays: 4,
        },
    )
    .expect("preview history");
    assert_eq!(got.located().class, PlanClass::HistoryNeedsOwner);
    assert!(!got.issues_rewrite());

    // 2. out-of-promise session header mask: purge_git::preview refuses.
    let (h_path, h_bytes) = header_file(&header("fixture-declaring-actor", &[("note", "x")], &[]));
    let (n_path, n_bytes) = note_x("1");
    let scenario = Scenario::build("preview-header", &[(T0, vec![(h_path.clone(), h_bytes.clone()), (n_path, n_bytes)])]);
    let hc0 = Oid::from_hex(&scenario.oids[0]).expect("hc0");
    let h_rec = vtx::parse_bytes(&h_bytes).expect("parse").records[0]
        .to_record("_sessions")
        .expect("full");
    let (h_target, h_edit) = make_edit(&hc0, &h_path, &h_bytes, &h_rec);
    let mut hgit = Git::open(&scenario.git).expect("open");
    let hgot = preview(
        &mut hgit,
        &FixedSource::at_commit(hc0, Hash::ZERO, 1),
        &PreviewRequest {
            targets: vec![h_target],
            interactions: vec![],
            edits: vec![h_edit],
            max_replays: 4,
        },
    )
    .expect("preview header");
    assert_eq!(hgot.located().class, PlanClass::Refuse);
    assert!(!hgot.issues_rewrite());
}

