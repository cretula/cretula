// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! the Git file source, on throw-away local repositories in
//! both object formats, including a shallow clone. Needs `git` 2.36 or
//! newer on the search path; nothing touches a remote.

#![cfg(feature = "build")]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use cretula::ce::Value;
use cretula::dump::{self, BadReason, DumpOptions, Item, Layout, Partition};
use cretula::gitsrc::{BlobRead, FileRead, Git, GitError, ObjectFormat, Oid};
use cretula::record::{Field, Record};

const T0: i64 = 1_700_000_000;

/// Whether the Git tests run. They need `git` 2.36 or newer
/// (`cat-file --batch-command`); without it they fail, unless
/// `CRETULA_SKIP_GIT_TESTS=1` asks to skip them.
fn require_git() -> bool {
    if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
        eprintln!("skipped: CRETULA_SKIP_GIT_TESTS=1");
        return false;
    }
    let out = Command::new("git").arg("--version").output();
    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => panic!(
            "these tests need git 2.36 or newer on the search path; \
             set CRETULA_SKIP_GIT_TESTS=1 to skip them"
        ),
    };
    let version = text.trim().strip_prefix("git version ").unwrap_or("");
    let mut parts = version.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty());
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    assert!(
        (major, minor) >= (2, 36),
        "these tests need git 2.36 or newer, found {text:?}; set CRETULA_SKIP_GIT_TESTS=1 to skip them"
    );
    true
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("e5b-git-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("tmp");
    p
}

fn git_in(dir: &Path, args: &[&str], secs: i64, input: Option<&[u8]>) -> String {
    let date = format!("{secs} +0000");
    let mut c = Command::new("git");
    c.arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().expect("spawn git");
    if let Some(bytes) = input {
        child.stdin.take().expect("stdin").write_all(bytes).expect("stdin");
    }
    let out = child.wait_with_output().expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
}

fn file_of(table: &str, id: &str, value: &str, seed: u8) -> Vec<u8> {
    let r = Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: vec![Field {
            name: "v".to_owned(),
            nonce: [seed; 16],
            value: Value::Str(value.to_owned()),
        }],
    };
    let l = Layout::new()
        .with("note", Partition::Single)
        .with("stall", Partition::ByScope { field: "v".to_owned() });
    let plan = dump::plan(vec![Item::full(r).expect("item")], &DumpOptions::new(&l)).expect("plan");
    plan.files().next().expect("one file").1.to_vec()
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, bytes).expect("write");
}

struct Repo {
    dir: PathBuf,
    c: Vec<String>,
    side: String,
    note_blob_c1: String,
}

/// c1 (root): db/note.vtx, README. c2: note changed, stall files (one
/// executable), a symlink, a path outside the grammar, a broken file, the
/// trust anchor. c3: note deleted, jp renamed to kr. c4: written by hand
/// with a committer time that does not parse. `side` branches off c1.
fn build(fmt: &str) -> Repo {
    let dir = tmp(fmt);
    git_in(&dir, &["init", "-q", &format!("--object-format={fmt}"), "-b", "main"], T0, None);
    write(&dir, "db/note.vtx", &file_of("note", "n1", "one", 1));
    write(&dir, "README", b"not data\n");
    git_in(&dir, &["add", "-A"], T0, None);
    git_in(&dir, &["commit", "-q", "-m", "c1"], T0, None);
    let c1 = git_in(&dir, &["rev-parse", "HEAD"], T0, None);
    let note_blob_c1 = git_in(&dir, &["rev-parse", "HEAD:db/note.vtx"], T0, None);
    git_in(&dir, &["branch", "side"], T0, None);

    write(&dir, "db/note.vtx", &file_of("note", "n1", "two", 2));
    write(&dir, "db/stall/jp.vtx", &file_of("stall", "s1", "jp", 3));
    write(&dir, "db/stall/gb-ie.vtx", &file_of("stall", "s2", "gb-ie", 4));
    write(&dir, "db/bad name.vtx", &file_of("note", "n9", "x", 5));
    write(&dir, "db/stall/zz.vtx", b"cretula-text 1 table=stall scope=zz\r\n");
    write(&dir, "trust/anchor.vtx", b"anchor\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::os::unix::fs::symlink("note.vtx", dir.join("db/link.vtx")).expect("symlink");
        fs::set_permissions(dir.join("db/stall/gb-ie.vtx"), fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    git_in(&dir, &["add", "-A"], T0 + 10, None);
    #[cfg(not(unix))]
    git_in(&dir, &["update-index", "--chmod=+x", "db/stall/gb-ie.vtx"], T0 + 10, None);
    git_in(&dir, &["commit", "-q", "-m", "c2"], T0 + 10, None);
    let c2 = git_in(&dir, &["rev-parse", "HEAD"], T0, None);

    fs::remove_file(dir.join("db/note.vtx")).expect("rm");
    fs::rename(dir.join("db/stall/jp.vtx"), dir.join("db/stall/kr.vtx")).expect("mv");
    git_in(&dir, &["add", "-A"], T0 + 20, None);
    git_in(&dir, &["commit", "-q", "-m", "c3"], T0 + 20, None);
    let c3 = git_in(&dir, &["rev-parse", "HEAD"], T0, None);

    let tree = git_in(&dir, &["rev-parse", "HEAD^{tree}"], T0, None);
    let raw = format!("tree {tree}\nparent {c3}\nauthor a <a@b> 1 +0000\ncommitter a <a@b> notatime +0000\n\nc4\n");
    let c4 = git_in(
        &dir,
        &["hash-object", "-t", "commit", "-w", "--literally", "--stdin"],
        T0,
        Some(raw.as_bytes()),
    );
    git_in(&dir, &["update-ref", "refs/heads/main", &c4], T0, None);

    git_in(&dir, &["checkout", "-q", "side"], T0, None);
    write(&dir, "db/note.vtx", &file_of("note", "n1", "side", 6));
    git_in(&dir, &["commit", "-q", "-a", "-m", "side"], T0 + 5, None);
    let side = git_in(&dir, &["rev-parse", "HEAD"], T0, None);
    git_in(&dir, &["checkout", "-q", "main"], T0, None);
    Repo {
        dir,
        c: vec![c1, c2, c3, c4],
        side,
        note_blob_c1,
    }
}

fn oid(s: &str) -> Oid {
    Oid::from_hex(s).expect("oid")
}

fn usable(r: FileRead) -> dump::ParsedFile {
    match r {
        FileRead::Usable(f) => f,
        other => panic!("not usable: {other:?}"),
    }
}

fn check_format(fmt: &str, want: ObjectFormat, empty: &str) {
    let repo = build(fmt);
    let mut g = Git::open(&repo.dir).expect("open");
    assert_eq!(g.format(), want);
    assert_eq!(g.empty_tree().to_hex(), empty);
    let c: Vec<Oid> = repo.c.iter().map(|s| oid(s)).collect();
    assert!(c.iter().all(|o| o.as_bytes().len() == want.id_len()));

    // Resolution: full ids only, once.
    assert_eq!(g.resolve("main").expect("main"), c[3]);
    assert_eq!(g.resolve(&repo.c[1][..10]).expect("short"), c[1]);
    assert!(matches!(g.resolve("nope"), Err(GitError::BadRevision { .. })));
    assert!(matches!(g.resolve("--all"), Err(GitError::BadRevision { .. })));

    // Raw commit objects: parents and committer time.
    let c1 = g.read_commit(&c[0]).expect("c1");
    assert!(c1.parents.is_empty());
    assert_eq!(c1.committer_secs, T0);
    let c4 = g.read_commit(&c[3]).expect("c4");
    assert_eq!(c4.parents, vec![c[2].clone()]);
    assert_eq!(c4.committer_secs, 0, "unparsable committer time reads as 0");

    // First-parent chains.
    let all = g.first_parent_chain(&c[3], None).expect("walk").expect("reached");
    assert_eq!(all.iter().map(|r| r.oid.clone()).collect::<Vec<_>>(), c);
    let tail = g.first_parent_chain(&c[3], Some(&c[1])).expect("walk").expect("reached");
    assert_eq!(tail.iter().map(|r| r.oid.clone()).collect::<Vec<_>>(), vec![c[2].clone(), c[3].clone()]);
    assert!(g.first_parent_chain(&c[3], Some(&oid(&repo.side))).expect("walk").is_none(), "diverged");
    assert!(g.first_parent_chain(&c[3], Some(&c[3])).expect("walk").expect("same").is_empty());

    // Root diff is against the empty tree; only db/ and trust/.
    let ch = g.changes(&c1).expect("changes c1");
    assert_eq!(ch.len(), 1);
    assert_eq!(ch[0].path, b"db/note.vtx");
    assert_eq!(ch[0].status, b'A');
    let note1 = usable(g.read_change(&ch[0]).expect("read"));
    assert_eq!(note1.dump.records[0].id(), "n1");

    // Second commit: every kind of path.
    let c2 = g.read_commit(&c[1]).expect("c2");
    let ch = g.changes(&c2).expect("changes c2");
    let paths: Vec<String> = ch.iter().map(|x| String::from_utf8_lossy(&x.path).into_owned()).collect();
    let mut want_paths = vec![
        "db/bad name.vtx",
        "db/note.vtx",
        "db/stall/gb-ie.vtx",
        "db/stall/jp.vtx",
        "db/stall/zz.vtx",
        "trust/anchor.vtx",
    ];
    if cfg!(unix) {
        want_paths.insert(1, "db/link.vtx");
    }
    assert_eq!(paths, want_paths);
    for x in &ch {
        let p = String::from_utf8_lossy(&x.path).into_owned();
        if x.is_trust() {
            assert_eq!(g.read_blob(x.new_mode, &x.new_oid).expect("trust"), BlobRead::Bytes(b"anchor\n".to_vec()));
            continue;
        }
        let got = g.read_change(x).expect("read");
        match p.as_str() {
            "db/bad name.vtx" => assert_eq!(got, FileRead::Bad { reason: BadReason::Path }),
            "db/link.vtx" => assert_eq!(got, FileRead::Bad { reason: BadReason::Mode }),
            "db/stall/zz.vtx" => assert!(matches!(got, FileRead::Bad { reason: BadReason::Syntax { .. } })),
            "db/stall/gb-ie.vtx" => {
                assert_eq!(x.new_mode, 0o100_755);
                assert_eq!(usable(got).dump.scope, "gb-ie");
            }
            "db/note.vtx" => assert_eq!(x.status, b'M'),
            _ => assert!(matches!(got, FileRead::Usable(_)), "{p}: {got:?}"),
        }
    }

    // Third commit: a delete, and a rename seen as delete plus add.
    let c3 = g.read_commit(&c[2]).expect("c3");
    let ch = g.changes(&c3).expect("changes c3");
    let summary: Vec<(String, u8)> = ch
        .iter()
        .map(|x| (String::from_utf8_lossy(&x.path).into_owned(), x.status))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("db/note.vtx".to_owned(), b'D'),
            ("db/stall/jp.vtx".to_owned(), b'D'),
            ("db/stall/kr.vtx".to_owned(), b'A'),
        ]
    );
    assert_eq!(g.read_change(&ch[0]).expect("read"), FileRead::Absent);
    assert_eq!(g.read_change(&ch[2]).expect("read"), FileRead::Bad { reason: BadReason::Header });

    // Reading by path: absent, present, and a directory.
    assert_eq!(g.read_path(&c[1], "db/missing.vtx").expect("read"), FileRead::Absent);
    assert_eq!(usable(g.read_path(&c[1], "db/note.vtx").expect("read")).dump.table, "note");
    assert_eq!(g.read_path(&c[2], "db/note.vtx").expect("read"), FileRead::Absent);
    assert!(matches!(g.read_path(&c[1], "db/stall").expect("read"), FileRead::Bad { .. }));
    let listed = g.list_db(&c[1]).expect("list");
    assert!(listed.iter().any(|e| e.path == b"db/stall/jp.vtx" && e.kind == "blob"));
    assert!(listed.iter().all(|e| e.path.starts_with(b"db/")));

    // A managed path whose entry says blob but names a tree: NotBlob, by
    // id and by path, without reading the tree as dump text.
    let tree = oid(&git_in(&repo.dir, &["rev-parse", &format!("{}^{{tree}}", repo.c[0])], T0, None));
    assert_eq!(g.read_blob(0o100_644, &tree).expect("read"), BlobRead::Bad(BadReason::NotBlob));
    let mut db_tree = b"100644 weird.vtx\0".to_vec();
    db_tree.extend_from_slice(tree.as_bytes());
    let db = git_in(
        &repo.dir,
        &["hash-object", "-t", "tree", "-w", "--literally", "--stdin"],
        T0,
        Some(&db_tree),
    );
    let mut top = b"40000 db\0".to_vec();
    top.extend_from_slice(oid(&db).as_bytes());
    let top = git_in(&repo.dir, &["hash-object", "-t", "tree", "-w", "--literally", "--stdin"], T0, Some(&top));
    let odd = oid(&git_in(&repo.dir, &["commit-tree", &top, "-m", "odd"], T0, None));
    assert_eq!(
        g.read_path(&odd, "db/weird.vtx").expect("read"),
        FileRead::Bad { reason: BadReason::NotBlob }
    );
    let odd_commit = g.read_commit(&odd).expect("odd commit");
    let odd_changes = g.changes(&odd_commit).expect("changes");
    assert_eq!(odd_changes.len(), 1);
    assert_eq!(g.read_change(&odd_changes[0]).expect("read"), FileRead::Bad { reason: BadReason::NotBlob });

    // Git failures are errors, not events.
    let mut fake = c[0].as_bytes().to_vec();
    fake[0] ^= 0xff;
    let fake = Oid::from_bytes(&fake).expect("fake");
    assert!(matches!(g.read_blob(0o100_644, &fake), Err(GitError::Missing { .. })));
    assert!(matches!(g.read_commit(&fake), Err(GitError::Missing { .. })));
    // The batch process keeps working after an error.
    let root_changes = g.changes(&c1).expect("c");
    assert!(matches!(g.read_change(&root_changes[0]).expect("read"), FileRead::Usable(_)));

    // Replace refs are not followed: the original blob is read.
    let other = git_in(&repo.dir, &["hash-object", "-w", "--stdin"], T0, Some(b"replaced\n"));
    git_in(&repo.dir, &["replace", &repo.note_blob_c1, &other], T0, None);
    let shown = git_in(&repo.dir, &["cat-file", "-p", &repo.note_blob_c1], T0, None);
    assert_eq!(shown, "replaced", "plain git follows the replace ref");
    let mut g2 = Git::open(&repo.dir).expect("open");
    let ch = g2.changes(&c1).expect("changes");
    assert!(matches!(g2.read_change(&ch[0]).expect("read"), FileRead::Usable(_)));

    // A time limit kills the command.
    let slow = Git::open_with(&repo.dir, "git".into(), Duration::from_nanos(1));
    assert!(matches!(slow, Err(GitError::Timeout { .. })), "{slow:?}");

    shallow(&repo, &c);
    fs::remove_dir_all(&repo.dir).ok();
}

/// A depth-2 clone of main (c4, c3): the boundary commit c3 still names c2
/// in its raw object, and walking there reports the missing parent instead
/// of treating c3 as a root.
fn shallow(repo: &Repo, c: &[Oid]) {
    let dst = repo.dir.with_extension("shallow");
    let _ = fs::remove_dir_all(&dst);
    let url = format!("file://{}", repo.dir.display());
    git_in(
        repo.dir.parent().expect("parent"),
        &["clone", "-q", "--depth", "2", "--branch", "main", &url, dst.to_str().expect("utf8")],
        T0,
        None,
    );
    let rl = git_in(&dst, &["rev-list", "--parents", "-n", "1", &c[2].to_hex()], T0, None);
    assert_eq!(rl, c[2].to_hex(), "rev-list hides the boundary parent");
    let mut g = Git::open(&dst).expect("open shallow");
    let c3 = g.read_commit(&c[2]).expect("boundary commit");
    assert_eq!(c3.parents, vec![c[1].clone()], "raw object keeps the parent");
    match g.first_parent_chain(&c[3], None) {
        Err(GitError::Missing { oid }) => assert_eq!(oid, c[1].to_hex()),
        other => panic!("expected the missing parent, got {other:?}"),
    }
    assert_eq!(g.first_parent_chain(&c[3], Some(&c[2])).expect("walk").expect("reached").len(), 1);
    fs::remove_dir_all(&dst).ok();
}

#[test]
fn sha1_repository() {
    if !require_git() {
        return;
    }
    check_format("sha1", ObjectFormat::Sha1, "4b825dc642cb6eb9a060e54bf8d69288fbee4904");
}

#[test]
fn sha256_repository() {
    if !require_git() {
        return;
    }
    check_format(
        "sha256",
        ObjectFormat::Sha256,
        "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
    );
}

#[test]
fn a_blob_over_the_limit_is_not_read() {
    if !require_git() {
        return;
    }
    let dir = tmp("big");
    git_in(&dir, &["init", "-q", "-b", "main"], T0, None);
    let big = vec![b'a'; dump::MAX_FILE_BYTES + 1];
    write(&dir, "db/note.vtx", &big);
    git_in(&dir, &["add", "-A"], T0, None);
    git_in(&dir, &["commit", "-q", "-m", "big"], T0, None);
    let mut g = Git::open(&dir).expect("open");
    let head = g.resolve("HEAD").expect("head");
    assert_eq!(g.read_path(&head, "db/note.vtx").expect("read"), FileRead::Bad { reason: BadReason::TooLarge });
    fs::remove_dir_all(&dir).ok();
}
