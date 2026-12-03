// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git graph of a gate check, the merges it checks, managed
//! blobs, and the nine-line verdict file. Builds throw-away repositories
//! with `git` plumbing (2.36 or newer); nothing touches a remote.

#![cfg(feature = "build")]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use cretula::ce::Value;
use cretula::dump::{self, DumpOptions, Item, Layout, Partition};
use cretula::gitsrc::{Git, Oid};
use cretula::j1_git::{
    self, Cause, GraphCheck, MAX_MERGES, REASONS, Role, SHELL_REASONS, VERDICT_VECTORS, Verdict, check_graph, outer,
};
use cretula::record::{Field, Record};
use cretula::vtx;

const T0: i64 = 1_700_000_000;
const REG: u32 = 0o100_644;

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
    n: u32,
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Repo {
    fn new(fmt: &str) -> Repo {
        let dir = std::env::temp_dir().join(format!(
            "j1-git-{fmt}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("tmp");
        let r = Repo { dir, n: 0 };
        r.git(&["init", "-q", &format!("--object-format={fmt}"), "-b", "main"], None, &[]);
        r
    }

    fn git(&self, args: &[&str], input: Option<&[u8]>, env: &[(&str, &Path)]) -> String {
        let date = format!("{T0} +0000");
        let mut c = Command::new("git");
        c.arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", &date)
            .env("GIT_COMMITTER_DATE", &date)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            c.env(k, v);
        }
        let mut child = c.spawn().expect("spawn git");
        if let Some(bytes) = input {
            child.stdin.take().expect("stdin").write_all(bytes).expect("stdin");
        }
        let out = child.wait_with_output().expect("git");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
    }

    fn blob(&self, bytes: &[u8]) -> String {
        self.git(&["hash-object", "-w", "--stdin"], Some(bytes), &[])
    }

    /// A tree of `(path, mode, blob id)` entries.
    fn tree_of(&mut self, entries: &[(&str, u32, String)], missing_ok: bool) -> String {
        self.n += 1;
        let index = self.dir.join(format!(".git/j1-index-{}", self.n));
        let env = [("GIT_INDEX_FILE", index.as_path())];
        for (path, mode, blob) in entries {
            let info = format!("{mode:o},{blob},{path}");
            self.git(&["update-index", "--add", "--cacheinfo", &info], None, &env);
        }
        let args: &[&str] = if missing_ok { &["write-tree", "--missing-ok"] } else { &["write-tree"] };
        let t = self.git(args, None, &env);
        let _ = fs::remove_file(&index);
        t
    }

    /// A tree of `(path, bytes)` files, all mode `100644`.
    fn tree(&mut self, files: &[(&str, Vec<u8>)]) -> String {
        let entries: Vec<(&str, u32, String)> = files.iter().map(|(p, b)| (*p, REG, self.blob(b))).collect();
        self.tree_of(&entries, false)
    }

    fn commit(&mut self, tree: &str, parents: &[&str]) -> String {
        self.n += 1;
        let msg = format!("c{}", self.n);
        let mut args = vec!["commit-tree", tree, "-m", &msg];
        for p in parents {
            args.push("-p");
            args.push(p);
        }
        self.git(&args, None, &[])
    }

    /// A commit object written as is (parents need not exist).
    fn raw_commit(&self, tree: &str, parents: &[&str]) -> String {
        let mut raw = format!("tree {tree}\n");
        for p in parents {
            raw.push_str(&format!("parent {p}\n"));
        }
        raw.push_str("author a <a@b> 1 +0000\ncommitter a <a@b> 1 +0000\n\nraw\n");
        self.git(&["hash-object", "-t", "commit", "-w", "--literally", "--stdin"], Some(raw.as_bytes()), &[])
    }

    fn open(&self) -> Git {
        Git::open(&self.dir).expect("open")
    }
}

fn note(ids: &[u8]) -> Vec<u8> {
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
    let l = Layout::new().with("note", Partition::Single);
    let plan = dump::plan(items, &DumpOptions::new(&l)).expect("plan");
    plan.files().next().expect("one file").1.to_vec()
}

fn anchor_file() -> Vec<u8> {
    let d = vtx::Dump {
        table: "anchor".to_owned(),
        scope: "_".to_owned(),
        records: Vec::new(),
    };
    vtx::write(&d).expect("anchor").into_bytes()
}

fn oid(s: &str) -> Oid {
    Oid::from_hex(s).expect("oid")
}

fn causes(list: &[Cause]) -> BTreeSet<Cause> {
    list.iter().copied().collect()
}

fn run(r: &Repo, b: &str, h: &str, m: &str) -> GraphCheck {
    let mut g = r.open();
    check_graph(&mut g, &oid(b), &oid(h), &oid(m))
}

/// R: note {1}. B: note {1, 2}. H: note {1, 3}. Good M: note {1, 2, 3}.
struct Base {
    r: String,
    b: String,
    h: String,
    tree123: String,
}

fn base(repo: &mut Repo) -> Base {
    let t1 = repo.tree(&[("db/note.vtx", note(&[1])), ("README", b"a\n".to_vec())]);
    let r = repo.commit(&t1, &[]);
    let t12 = repo.tree(&[("db/note.vtx", note(&[1, 2])), ("README", b"a\n".to_vec())]);
    let b = repo.commit(&t12, &[&r]);
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    let h = repo.commit(&t13, &[&r]);
    let tree123 = repo.tree(&[("db/note.vtx", note(&[1, 2, 3])), ("README", b"a\n".to_vec())]);
    Base { r, b, h, tree123 }
}

fn good_merge(fmt: &str) {
    let mut repo = Repo::new(fmt);
    let x = base(&mut repo);
    let m = repo.commit(&x.tree123, &[&x.b, &x.h]);
    let got = run(&repo, &x.b, &x.h, &m);
    assert_eq!(got.causes, causes(&[]), "{fmt}");
    assert_eq!(got.merges, vec![oid(&m)]);
    assert_eq!(got.tree, Some(oid(&x.tree123)));
    assert_eq!(got.managed, vec![(b"db/note.vtx".to_vec(), true)]);
    assert_eq!(outer(&got.causes), (0, Vec::new()));
}

#[test]
fn engine_merge_of_b_and_h_passes_sha1() {
    if require_git() {
        good_merge("sha1");
    }
}

#[test]
fn engine_merge_of_b_and_h_passes_sha256() {
    if require_git() {
        good_merge("sha256");
    }
}

#[test]
fn parents_of_m_are_exactly_b_then_h() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let reversed = repo.commit(&x.tree123, &[&x.h, &x.b]);
    assert_eq!(run(&repo, &x.b, &x.h, &reversed).causes, causes(&[Cause::ParentMismatch]), "reversed");
    let one = repo.commit(&x.tree123, &[&x.b]);
    assert_eq!(run(&repo, &x.b, &x.h, &one).causes, causes(&[Cause::ParentMismatch]), "one parent");
    let three = repo.commit(&x.tree123, &[&x.b, &x.h, &x.r]);
    assert_eq!(run(&repo, &x.b, &x.h, &three).causes, causes(&[Cause::ParentMismatch]), "three parents");
    let other = repo.commit(&x.tree123, &[&x.b, &x.r]);
    assert_eq!(run(&repo, &x.b, &x.h, &other).causes, causes(&[Cause::ParentMismatch]), "other head");
    let got = run(&repo, &x.b, &x.h, &reversed);
    assert_eq!(got.tree, Some(oid(&x.tree123)));
    assert!(got.merges.is_empty());
}

#[test]
fn ids_are_full_of_the_repository_width_and_name_commits() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let m = repo.commit(&x.tree123, &[&x.b, &x.h]);
    let wide = |s: &str| oid(&format!("{s}{}", "0".repeat(24)));
    let mut g = repo.open();
    let got = check_graph(&mut g, &wide(&x.b), &wide(&x.h), &wide(&m));
    assert_eq!(got.causes, causes(&[Cause::BadOid]), "sha256 ids in a sha1 repository");
    let got = check_graph(&mut g, &oid(&x.b), &wide(&x.h), &oid(&m));
    assert_eq!(got.causes, causes(&[Cause::BadOid]), "mixed widths");
    let got = check_graph(&mut g, &oid(&x.b), &oid(&x.h), &oid(&x.tree123));
    assert_eq!(got.causes, causes(&[Cause::BadOid]), "M names a tree");
    assert_eq!(got.tree, None);
    let tree_parent = repo.raw_commit(&x.tree123, &[&x.b, &x.tree123]);
    let mut g = repo.open();
    let got = check_graph(&mut g, &oid(&x.b), &oid(&x.tree123), &oid(&tree_parent));
    assert_eq!(got.causes, causes(&[Cause::BadOid]), "H names a tree");
    let absent = "9".repeat(40);
    let got = check_graph(&mut g, &oid(&x.b), &oid(&x.h), &oid(&absent));
    assert_eq!(got.causes, causes(&[Cause::MissingObject]), "M absent");
}

#[test]
fn m_itself_must_be_the_engine_merge() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let t12 = repo.tree(&[("db/note.vtx", note(&[1, 2])), ("README", b"a\n".to_vec())]);
    let m = repo.commit(&t12, &[&x.b, &x.h]);
    let got = run(&repo, &x.b, &x.h, &m);
    assert_eq!(got.causes, causes(&[Cause::NoManagedChange, Cause::Mismerge]), "drops H's record");
    assert_eq!(got.merges, vec![oid(&m)]);
    assert_eq!(outer(&got.causes), (4, vec!["no-managed-change".to_owned(), "reject".to_owned()]));
}

#[test]
fn range_follows_second_parents() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let s1 = x.h.clone();
    let t14 = repo.tree(&[("db/note.vtx", note(&[1, 4])), ("README", b"a\n".to_vec())]);
    let t1 = repo.commit(&t14, &[&x.r]);
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    // Y drops n4: not the engine merge, and only H2's second parent reaches it.
    let y = repo.commit(&t13, &[&s1, &t1]);
    let h2 = repo.commit(&t13, &[&s1, &y]);
    let t1234 = repo.tree(&[("db/note.vtx", note(&[1, 2, 3])), ("README", b"a\n".to_vec())]);
    let m = repo.commit(&t1234, &[&x.b, &h2]);
    let got = run(&repo, &x.b, &h2, &m);
    assert_eq!(got.causes, causes(&[Cause::Mismerge]));
    let mut want = vec![oid(&h2), oid(&y)];
    want.sort();
    want.push(oid(&m));
    assert_eq!(got.merges, want);

    // The same shape with a good Y passes.
    let t134 = repo.tree(&[("db/note.vtx", note(&[1, 3, 4])), ("README", b"a\n".to_vec())]);
    let y = repo.commit(&t134, &[&s1, &t1]);
    let h2 = repo.commit(&t134, &[&s1, &y]);
    let t1234 = repo.tree(&[("db/note.vtx", note(&[1, 2, 3, 4])), ("README", b"a\n".to_vec())]);
    let m = repo.commit(&t1234, &[&x.b, &h2]);
    let got = run(&repo, &x.b, &h2, &m);
    assert_eq!(got.causes, causes(&[]));
    assert_eq!(got.merges.len(), 3);
}

#[test]
fn merge_base_must_be_unique() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    // Criss-cross: B and H both merge b1 = x.b and h1 = x.h.
    let a = repo.commit(&x.tree123, &[&x.b, &x.h]);
    let c = repo.commit(&x.tree123, &[&x.h, &x.b]);
    let m = repo.commit(&x.tree123, &[&a, &c]);
    let got = run(&repo, &a, &c, &m);
    assert_eq!(got.causes, causes(&[Cause::NoManagedChange, Cause::Mismerge]), "two merge bases");
    assert_eq!(got.merges, vec![oid(&c), oid(&m)]);

    // No common ancestor at all.
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    let lone = repo.commit(&t13, &[]);
    let m = repo.commit(&x.tree123, &[&x.b, &lone]);
    assert_eq!(run(&repo, &x.b, &lone, &m).causes, causes(&[Cause::Mismerge]), "unrelated");
}

#[test]
fn a_commit_with_three_parents_in_range_is_refused() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    let side = repo.commit(&t13, &[&x.r]);
    let octo = repo.commit(&t13, &[&x.h, &side, &x.r]);
    let m = repo.commit(&x.tree123, &[&x.b, &octo]);
    let got = run(&repo, &x.b, &octo, &m);
    assert_eq!(got.causes, causes(&[Cause::Mismerge]));
}

fn chain_of_merges(n: usize) -> GraphCheck {
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    let mut head = x.h.clone();
    for _ in 0..n {
        let side = repo.commit(&t13, &[&x.r]);
        head = repo.commit(&t13, &[&head, &side]);
    }
    let m = repo.commit(&x.tree123, &[&x.b, &head]);
    run(&repo, &x.b, &head, &m)
}

#[test]
fn at_most_sixteen_merges_in_range() {
    if !require_git() {
        return;
    }
    let got = chain_of_merges(MAX_MERGES);
    assert_eq!(got.causes, causes(&[]), "sixteen merges");
    assert_eq!(got.merges.len(), MAX_MERGES + 1);
    let got = chain_of_merges(MAX_MERGES + 1);
    assert_eq!(got.causes, causes(&[Cause::TooManyMerges]), "seventeen merges");
    assert!(got.merges.is_empty(), "no merge is checked past the limit");
}

#[test]
fn a_missing_object_fails_and_is_never_a_root() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let t13 = repo.tree(&[("db/note.vtx", note(&[1, 3])), ("README", b"a\n".to_vec())]);
    let ghost = "8".repeat(40);
    // A shallow-like boundary: the second parent of H names a commit the
    // repository lacks.
    let h = repo.raw_commit(&t13, &[&x.h, &ghost]);
    let m = repo.commit(&x.tree123, &[&x.b, &h]);
    assert_eq!(run(&repo, &x.b, &h, &m).causes, causes(&[Cause::MissingObject]), "missing parent");

    // M keeps a managed blob that is not in the repository.
    let readme = repo.blob(b"a\n");
    let t = repo.tree_of(&[("README", REG, readme), ("db/note.vtx", REG, "7".repeat(40))], true);
    let m = repo.commit(&t, &[&x.b, &x.h]);
    assert_eq!(run(&repo, &x.b, &x.h, &m).causes, causes(&[Cause::MissingObject]), "missing blob");
}

#[test]
fn managed_blobs_must_be_canonical() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let x = base(&mut repo);
    let good = [("db/note.vtx", note(&[1, 2, 3])), ("README", b"a\n".to_vec())];
    let with = |repo: &mut Repo, extra: (&str, Vec<u8>)| {
        let mut files = good.to_vec();
        files.push(extra);
        let t = repo.tree(&files);
        repo.commit(&t, &[&x.b, &x.h])
    };

    let m = with(&mut repo, ("trust/anchor.vtx", anchor_file()));
    let got = run(&repo, &x.b, &x.h, &m);
    assert_eq!(got.causes, causes(&[]), "canonical anchor");
    assert_eq!(got.managed.len(), 2);

    let m = with(&mut repo, ("trust/anchor.vtx", b"anchor\n".to_vec()));
    assert_eq!(run(&repo, &x.b, &x.h, &m).causes, causes(&[Cause::NotCanonical]), "anchor text");

    let mut crlf = anchor_file();
    crlf.splice(crlf.len() - 1.., b"\r\n".iter().copied());
    let m = with(&mut repo, ("trust/anchor.vtx", crlf));
    assert_eq!(run(&repo, &x.b, &x.h, &m).causes, causes(&[Cause::NotCanonical]), "anchor CRLF");

    let m = with(&mut repo, ("trust/other.vtx", anchor_file()));
    assert_eq!(run(&repo, &x.b, &x.h, &m).causes, causes(&[Cause::NotCanonical]), "other trust path");

    // Mode 100755: usable for replay, not canonical for the gate.
    let n = repo.blob(&note(&[1, 2, 3]));
    let readme = repo.blob(b"a\n");
    let t = repo.tree_of(&[("README", REG, readme.clone()), ("db/note.vtx", 0o100_755, n.clone())], false);
    let m = repo.commit(&t, &[&x.b, &x.h]);
    assert_eq!(run(&repo, &x.b, &x.h, &m).causes, causes(&[Cause::NotCanonical]), "executable");

    // A dump file that is not canonical is also not the engine merge.
    let mut text = note(&[1, 2, 3]);
    text.extend_from_slice(b"\n");
    let t = repo.tree(&[("db/note.vtx", text), ("README", b"a\n".to_vec())]);
    let m = repo.commit(&t, &[&x.b, &x.h]);
    assert_eq!(
        run(&repo, &x.b, &x.h, &m).causes,
        causes(&[Cause::NotCanonical, Cause::Mismerge]),
        "trailing blank line"
    );

    assert!(j1_git::is_canonical_file("db/note.vtx", &note(&[1])));
    assert!(!j1_git::is_canonical_file("db/other.vtx", &note(&[1])), "header differs from the path");
    assert!(!j1_git::is_canonical_file("README", b"a\n"));
}

#[test]
fn a_delete_is_a_managed_change_and_needs_no_blob() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let old = || {
        let d = vtx::Dump {
            table: "old".to_owned(),
            scope: "_".to_owned(),
            records: Vec::new(),
        };
        vtx::write(&d).expect("old").into_bytes()
    };
    let t = repo.tree(&[("db/note.vtx", note(&[1])), ("db/old.vtx", old())]);
    let r = repo.commit(&t, &[]);
    let t = repo.tree(&[("db/note.vtx", note(&[1, 2])), ("db/old.vtx", old())]);
    let b = repo.commit(&t, &[&r]);
    let t = repo.tree(&[("db/note.vtx", note(&[1, 3]))]);
    let h = repo.commit(&t, &[&r]);
    let t = repo.tree(&[("db/note.vtx", note(&[1, 2, 3]))]);
    let m = repo.commit(&t, &[&b, &h]);
    let got = run(&repo, &b, &h, &m);
    assert_eq!(got.causes, causes(&[]));
    assert_eq!(got.managed, vec![(b"db/note.vtx".to_vec(), true), (b"db/old.vtx".to_vec(), true)]);
}

#[test]
fn no_managed_change_still_runs_and_passes() {
    if !require_git() {
        return;
    }
    let mut repo = Repo::new("sha1");
    let t = repo.tree(&[("db/note.vtx", note(&[1])), ("README", b"a\n".to_vec())]);
    let r = repo.commit(&t, &[]);
    let t = repo.tree(&[("db/note.vtx", note(&[1])), ("README", b"b\n".to_vec())]);
    let b = repo.commit(&t, &[&r]);
    let t = repo.tree(&[("db/note.vtx", note(&[1])), ("README", b"c\n".to_vec())]);
    let h = repo.commit(&t, &[&r]);
    let t = repo.tree(&[("db/note.vtx", note(&[1])), ("README", b"d\n".to_vec())]);
    let m = repo.commit(&t, &[&b, &h]);
    let got = run(&repo, &b, &h, &m);
    assert_eq!(got.causes, causes(&[Cause::NoManagedChange]));
    assert_eq!(got.merges, vec![oid(&m)], "the merge check still ran");
    assert!(got.managed.is_empty());
    assert_eq!(outer(&got.causes), (0, vec!["no-managed-change".to_owned()]));
}

// ---------------------------------------------------------------- verdict

#[test]
fn shared_vectors() {
    let mut names = BTreeSet::new();
    for (name, bytes, valid) in VERDICT_VECTORS {
        assert!(names.insert(*name), "vector name {name} twice");
        let got = Verdict::parse(bytes);
        assert_eq!(got.is_ok(), *valid, "{name}: {got:?}");
        if let Ok(v) = got {
            assert_eq!(v.encode().as_deref(), Ok(*bytes), "{name}: re-encodes to itself");
        }
    }
    // For the report job's parser: `J1_VECTOR_DIR=<dir>` writes
    // `<name>.valid` and `<name>.invalid`.
    if let Some(dir) = std::env::var_os("J1_VECTOR_DIR") {
        let dir = PathBuf::from(dir);
        fs::create_dir_all(&dir).expect("vector dir");
        for (name, bytes, valid) in VERDICT_VECTORS {
            let ext = if *valid { "valid" } else { "invalid" };
            fs::write(dir.join(format!("{name}.{ext}")), bytes).expect("vector");
        }
    }
}

fn oids(w: usize) -> (Oid, Oid, Oid) {
    let o = |c: u8| Oid::from_bytes(&vec![c; w]).expect("oid");
    (o(0x11), o(0x22), o(0x33))
}

#[test]
fn outer_mapping_table() {
    let cases: Vec<(Cause, u8, &[&str])> = vec![
        (Cause::Fault, 1, &[]),
        (Cause::BadOid, 5, &["bad-oid"]),
        (Cause::NoMerge, 4, &["no-merge"]),
        (Cause::ParentMismatch, 4, &["parent-mismatch"]),
        (Cause::TooManyMerges, 4, &["too-many-merges"]),
        (Cause::MissingObject, 4, &["missing-object"]),
        (Cause::NotCanonical, 4, &["not-canonical"]),
        (Cause::Mismerge, 4, &["reject"]),
        (Cause::Rejected, 4, &["reject"]),
        (Cause::GrantExpiring, 4, &["grant-expiring"]),
        (Cause::NoManagedChange, 0, &["no-managed-change"]),
        (Cause::StoreDiscarded, 0, &["store-discarded"]),
        (Cause::TimeClamped, 0, &["time-clamped"]),
        (Cause::NewPending(6), 0, &["time-clamped"]),
        (Cause::NewPending(16), 3, &["invariant"]),
        (Cause::NewPending(17), 2, &["guard-unconfirmed", "needs-owner-confirm"]),
        (Cause::NewPending(18), 4, &["grant-exceeded"]),
        (Cause::NewPending(19), 4, &["bad-signature"]),
        (Cause::NewPending(20), 4, &["guard-rejected"]),
        (Cause::NewPending(21), 4, &["trust-broken"]),
        (Cause::NeedsConfirm(Role::Maintainer), 2, &["needs-maintainer-confirm"]),
        (Cause::NeedsConfirm(Role::Owner), 2, &["needs-owner-confirm"]),
        (Cause::NeedsConfirm(Role::Unknown), 2, &["needs-owner-confirm"]),
        (
            Cause::NeedsConfirm(Role::OwnerAndMaintainer),
            2,
            &["needs-maintainer-confirm", "needs-owner-confirm"],
        ),
        (Cause::ConfirmLapsed(Role::Maintainer), 2, &["guard-unconfirmed", "needs-maintainer-confirm"]),
        (Cause::ConfirmLapsed(Role::Unknown), 2, &["guard-unconfirmed", "needs-owner-confirm"]),
    ];
    for (c, exit, reasons) in &cases {
        let want: Vec<String> = reasons.iter().map(|r| (*r).to_owned()).collect();
        assert_eq!(outer(&causes(&[*c])), (*exit, want), "{c:?}");
        for r in *reasons {
            assert!(REASONS.contains(r) && !SHELL_REASONS.contains(r), "{r}");
        }
    }
    // Every kind without an outer code fails closed.
    for k in [1u8, 2, 3, 4, 5, 7, 8, 9, 15, 22, 255] {
        assert_eq!(outer(&causes(&[Cause::NewPending(k)])), (4, vec!["reject".to_owned()]), "kind {k}");
    }
    assert_eq!(outer(&BTreeSet::new()), (0, Vec::new()));
}

#[test]
fn the_largest_exit_wins_and_a_hint_never_lowers_a_reject() {
    let got = outer(&causes(&[Cause::Rejected, Cause::NeedsConfirm(Role::Owner)]));
    assert_eq!(got, (4, vec!["needs-owner-confirm".to_owned(), "reject".to_owned()]));
    let got = outer(&causes(&[Cause::NewPending(16), Cause::NewPending(17)]));
    assert_eq!(got.0, 3);
    let got = outer(&causes(&[Cause::BadOid, Cause::MissingObject, Cause::Fault]));
    assert_eq!(got.0, 5);
    let got = outer(&causes(&[Cause::Fault, Cause::NoManagedChange]));
    assert_eq!(got, (1, vec!["no-managed-change".to_owned()]));
    // time-clamped only on a pass.
    let got = outer(&causes(&[Cause::TimeClamped, Cause::NeedsConfirm(Role::Maintainer)]));
    assert_eq!(got, (2, vec!["needs-maintainer-confirm".to_owned()]));
    let got = outer(&causes(&[Cause::TimeClamped, Cause::StoreDiscarded]));
    assert_eq!(got, (0, vec!["store-discarded".to_owned(), "time-clamped".to_owned()]));
}

#[test]
fn over_sixteen_reasons_keep_the_codes_that_decide_the_exit() {
    let all = causes(&[
        Cause::NoMerge,
        Cause::ParentMismatch,
        Cause::TooManyMerges,
        Cause::MissingObject,
        Cause::NotCanonical,
        Cause::Rejected,
        Cause::GrantExpiring,
        Cause::NewPending(18),
        Cause::NewPending(19),
        Cause::NewPending(20),
        Cause::NewPending(21),
        Cause::NewPending(16),
        Cause::ConfirmLapsed(Role::OwnerAndMaintainer),
        Cause::NoManagedChange,
        Cause::StoreDiscarded,
        Cause::TimeClamped,
    ]);
    let (exit, reasons) = outer(&all);
    assert_eq!(exit, 4);
    assert_eq!(reasons.len(), 16);
    for keep in ["too-many-merges", "trust-broken", "reject", "grant-expiring"] {
        assert!(reasons.iter().any(|r| r == keep), "{keep} decides the exit and stays");
    }
    assert!(!reasons.iter().any(|r| r == "store-discarded"), "the last non-deciding code goes");
    assert!(!reasons.iter().any(|r| r == "time-clamped"));
    let (b, h, t) = oids(20);
    let v = Verdict::from_causes(b, h, t, &all, None, 7);
    let bytes = v.encode().expect("encode");
    assert_eq!(Verdict::parse(&bytes), Ok(v));
}

#[test]
fn writer_and_reader_agree_for_every_cause_set() {
    let pool = [
        Cause::Fault,
        Cause::BadOid,
        Cause::Mismerge,
        Cause::NotCanonical,
        Cause::NoManagedChange,
        Cause::StoreDiscarded,
        Cause::TimeClamped,
        Cause::NewPending(2),
        Cause::NewPending(16),
        Cause::NewPending(17),
        Cause::NewPending(21),
        Cause::NeedsConfirm(Role::Maintainer),
        Cause::ConfirmLapsed(Role::Owner),
        Cause::GrantExpiring,
    ];
    for w in [20, 32] {
        for mask in 0u32..(1 << pool.len()) {
            let set: BTreeSet<Cause> = pool.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0).map(|(_, c)| *c).collect();
            let (b, h, t) = oids(w);
            let report = (mask % 3 == 0).then_some([0xab; 32]);
            let v = Verdict::from_causes(b, h, t, &set, report, i64::from(mask));
            let bytes = v.encode().unwrap_or_else(|e| panic!("{set:?}: {e}"));
            let back = Verdict::parse(&bytes).unwrap_or_else(|e| panic!("{set:?}: {e}"));
            assert_eq!(back, v);
            assert_eq!(back.result() == "pass", v.exit == 0);
        }
    }
}

#[test]
fn the_writer_refuses_what_the_reader_refuses() {
    let (b, h, t) = oids(20);
    let ok = Verdict {
        base: b,
        head: h,
        tree: t,
        exit: 0,
        reasons: Vec::new(),
        report: None,
        t_ms: 0,
    };
    assert!(ok.encode().is_ok());
    let bad = |f: &dyn Fn(&mut Verdict)| {
        let mut v = ok.clone();
        f(&mut v);
        assert!(v.encode().is_err(), "{v:?}");
    };
    bad(&|v| v.tree = Oid::from_bytes(&[0x33; 32]).expect("oid"));
    bad(&|v| v.head = Oid::from_bytes(&[0x22; 32]).expect("oid"));
    bad(&|v| v.exit = 7);
    bad(&|v| {
        v.exit = 2;
        v.reasons = vec!["guard-unconfirmed".to_owned()];
    });
    bad(&|v| {
        v.exit = 4;
        v.reasons = vec!["reject".to_owned(), "time-clamped".to_owned()];
    });
    bad(&|v| v.reasons = vec!["reject".to_owned(), "missing-object".to_owned()]);
    bad(&|v| v.reasons = vec!["mismerge".to_owned()]);
    bad(&|v| v.t_ms = -1);
}

#[test]
fn reasons_table_is_sorted_and_closed() {
    assert!(REASONS.windows(2).all(|w| w[0] < w[1]));
    for r in REASONS {
        assert!(!r.is_empty() && r.len() <= j1_git::MAX_REASON_LEN);
    }
    assert!(SHELL_REASONS.iter().all(|r| REASONS.contains(r)));
    assert_eq!(j1_git::canonical_decimal("0"), Some(0));
    assert_eq!(j1_git::canonical_decimal("00"), None);
    assert_eq!(j1_git::canonical_decimal("+1"), None);
    assert_eq!(j1_git::canonical_decimal("9223372036854775807"), Some(i64::MAX));
}
