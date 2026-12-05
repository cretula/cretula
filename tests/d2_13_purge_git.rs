// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A Git purge plan bound to one repo, ref, and pin. The offline
//! list is reproducible, history-only delivery needs an owner, and a
//! drifted source does not pass P1 or the rename. The formal entries make
//! the local plan themselves on one view, store the binding with P1, and
//! check the source under the lock before P1, after the rescan, and
//! immediately before every rename; every other path keeps a bound
//! purge's pending file. Restoring the original pin finishes that same
//! purge once.

#![cfg(all(unix, feature = "store", feature = "admin", feature = "raw"))]

mod ci_common;
mod e4_common;
mod purge_formal_common;
mod replay_common;
mod t4b_common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cretula::ce::Value;
use cretula::error::Error;
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::gitsrc::{Git, Oid};
use cretula::hash::sha256::sha256;
use cretula::j1_anchor;
use cretula::purge_git::{
    BoundGitPlan, BoundLocal, DeliveryError, FixedSource, GitBinding, GitPurgePreview, KeepLocation, OFFLINE_FILENAME,
    PREVIEW_BUSY_MESSAGE, PREVIEW_CORRUPT_MESSAGE, PREVIEW_INVALID_MESSAGES, PREVIEW_IO_MESSAGE,
    PREVIEW_NOT_RECOVERABLE_MESSAGE, PREVIEW_PARSE_MESSAGE, PREVIEW_TAMPERED_MESSAGE, PreviewRequest, Replacement,
    TargetEdit, cold_steps, preview_bound, preview_purge_git_fixture,
};
use cretula::purge_plan::{DiffField, MaskedField, OriginalField, PlanClass, PurgeTarget, TargetKey, TargetScope};
use cretula::record::{Field, Record};
use cretula::rules::{Cmp, Cond, Level, Policy, parse_path};
use cretula::session::{Session, SessionKind};
use cretula::storage::log::{LockedStore, LogBackend};
use cretula::storage::vfs::{OpenMode, OsVfs, Vfs, VfsFile};
use cretula::storage::{
    BackendRead, RenamedRewrite, RewritePlan, RewritePurpose, RewriteState, SpaceBudget, WriteClass, is_git_resume_required, open_os,
    reachable,
};
use cretula::systables::{self, SystemRecord};
use cretula::trash::{
    self, GitPurgeStop, PendingPhase, PurgeOption, PurgeOptions, PurgePoint, PurgeProgress, PurgeReceipt, PurgeRefusal,
    PurgeRequest, PurgeStop,
};
use cretula::{Hash, replay, vtx};

use purge_formal_common as pf;

const T0: i64 = 1_700_000_000;
const REF: &str = "refs/heads/main";
const SECRET_X: &[u8] = b"SYNTHETIC-SECRET-ALPHA-9901";
const NONCE_X: [u8; 16] = *b"nonce-x-secret01";
const NONCE_Y: [u8; 16] = *b"nonce-y-secret02";
const LOCAL_PLAN: Hash = Hash([0x13; 32]);

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempRepo {
    dir: PathBuf,
}

impl TempRepo {
    fn new(label: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cretula-purge-git-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        for (k, v) in [("core.autocrlf", "false"), ("commit.gpgsign", "false"), ("user.name", "t"), ("user.email", "t@example.invalid")] {
            repo.git(&["config", k, v]);
        }
        repo
    }

    fn git(&self, args: &[&str]) -> Vec<u8> {
        self.git_at(args, None, None)
    }

    fn git_at(&self, args: &[&str], input: Option<&[u8]>, secs: Option<i64>) -> Vec<u8> {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&self.dir).args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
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
        if let Some(s) = secs {
            let d = format!("{s} +0000");
            cmd.env("GIT_AUTHOR_DATE", &d).env("GIT_COMMITTER_DATE", &d);
        }
        if input.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("git");
        if let Some(buf) = input {
            child.stdin.take().expect("stdin").write_all(buf).expect("stdin write");
        }
        let out = child.wait_with_output().expect("git wait");
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    }

    fn git_text(&self, args: &[&str], input: Option<&[u8]>, secs: Option<i64>) -> String {
        String::from_utf8(self.git_at(args, input, secs)).expect("utf8").trim().to_owned()
    }

    fn commit_tree(&self, parents: &[&Oid], files: &BTreeMap<String, Vec<u8>>, secs: i64, msg: &str) -> Oid {
        let index = self.dir.join(".git").join(format!("tmp-idx-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_file(&index);
        let tree = if files.is_empty() {
            self.git_text(&["hash-object", "-t", "tree", "--stdin"], Some(b""), None)
        } else {
            for (path, bytes) in files {
                let blob = self.git_text(&["hash-object", "-w", "--stdin"], Some(bytes), None);
                let info = format!("100644,{blob},{path}");
                let mut cmd = Command::new("git");
                let out = cmd
                    .arg("-C")
                    .arg(&self.dir)
                    .args(["update-index", "--add", "--cacheinfo", &info])
                    .env("GIT_INDEX_FILE", &index)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .output()
                    .expect("update-index");
                assert!(out.status.success(), "update-index: {}", String::from_utf8_lossy(&out.stderr));
            }
            let mut cmd = Command::new("git");
            let out = cmd
                .arg("-C")
                .arg(&self.dir)
                .args(["write-tree"])
                .env("GIT_INDEX_FILE", &index)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .expect("write-tree");
            assert!(out.status.success(), "write-tree: {}", String::from_utf8_lossy(&out.stderr));
            let _ = fs::remove_file(&index);
            String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
        };
        let mut args = vec!["commit-tree".to_owned(), tree, "-m".to_owned(), msg.to_owned()];
        for p in parents {
            args.push("-p".to_owned());
            args.push(p.to_hex());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let hex = self.git_text(&refs, None, Some(secs));
        self.git(&["update-ref", REF, &hex]);
        Oid::from_hex(&hex).expect("oid")
    }

    fn point_at(&self, oid: &Oid) {
        let hex = oid.to_hex();
        self.git(&["update-ref", REF, &hex]);
    }

    fn open(&self) -> Git {
        Git::open(&self.dir).expect("open git")
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn require_git() {
    let out = Command::new("git").arg("--version").output().expect("git");
    assert!(out.status.success(), "git is required");
}

fn rec_with_nonce(table: &str, id: &str, fields: Vec<(&str, [u8; 16], Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, nonce, value)| Field { name: n.to_owned(), nonce, value })
            .collect(),
    }
}

fn rec(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, value)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}").as_bytes())[..16]);
                Field { name: n.to_owned(), nonce, value }
            })
            .collect(),
    }
}

fn dump_bytes(table: &str, scope: &str, records: &[Record]) -> Vec<u8> {
    let recs = records
        .iter()
        .map(|r| vtx::Record::Live { id: r.id.clone(), fields: r.fields.clone() })
        .collect();
    vtx::write(&vtx::Dump { table: table.to_owned(), scope: scope.to_owned(), records: recs })
        .expect("vtx write")
        .into_bytes()
}

fn fixed_nonce(tag: u8) -> impl FnMut() -> cretula::Result<[u8; 16]> {
    let mut seq = 0u8;
    move || {
        seq = seq.wrapping_add(1);
        let mut n = [tag; 16];
        n[15] = seq;
        Ok(n)
    }
}

fn header_entry(actor: &str, tag: u8, secs: i64, touched: &[(&str, &str)]) -> (String, Vec<u8>) {
    let mut touched_pairs: Vec<(String, String)> = touched.iter().map(|(tb, id)| ((*tb).to_owned(), (*id).to_owned())).collect();
    touched_pairs.sort();
    let s = Session {
        actor: actor.into(),
        started_ms: secs * 1000,
        parent: None,
        kind: SessionKind::Work,
        scope: None,
        touched: touched_pairs,
        deletes: vec![],
        proposal_hash: None,
        grant: None,
        instruction_ref: format!("t{tag}"),
        instruction_hash: Hash([tag; 32]),
        tool: "test".into(),
    };
    let sid = s.id().expect("sid");
    let rec = s.to_record(&mut fixed_nonce(tag)).expect("rec");
    let scope = systables::month_scope(s.started_ms);
    let path = format!("db/_sessions/{scope}/{}.vtx", &sid.to_hex()[..12]);
    (path, dump_bytes("_sessions", &scope, &[rec]))
}

fn anchor_bytes() -> Vec<u8> {
    j1_anchor::write_anchor_file(std::slice::from_ref(&ci_common::genesis_statement(ci_common::OWN))).expect("anchor")
}

fn block_edit(commit: &Oid, path: &str, file_bytes: &[u8], target_rec: &Record) -> TargetEdit {
    let record_hash = target_rec.hash().expect("hash");
    let parsed = vtx::parse_bytes(file_bytes).expect("parse");
    let mut records = parsed.records.clone();
    let idx = records.iter().position(|r| r.id() == target_rec.id).expect("record present");
    let m = target_rec.mask().expect("mask");
    records[idx] = vtx::Record::Masked {
        id: target_rec.id.clone(),
        record_hash: m.hash().to_hex(),
        leaves: m.fields.iter().map(|(name, h)| vtx::Leaf { name: name.clone(), hash: h.to_hex() }).collect(),
    };
    let rewritten = vtx::write(&vtx::Dump { table: parsed.table, scope: parsed.scope, records }).expect("write").into_bytes();
    let range = |bytes: &[u8], header: String| {
        let label = header.as_bytes();
        let start = bytes.windows(label.len()).position(|w| w == label).expect("block header") + 1;
        let end = bytes[start..].windows(5).position(|w| w == b"\nend\n").expect("block end") + start + 5;
        start..end
    };
    let original = range(file_bytes, format!("\nrecord {}\n", target_rec.id));
    let block = range(&rewritten, format!("\nmasked {} ", target_rec.id));
    TargetEdit {
        target: TargetKey { table: target_rec.table.clone(), id: target_rec.id.clone(), record_hash },
        replacement: Replacement::Block {
            commit: commit.clone(),
            path: path.as_bytes().to_vec(),
            start: original.start,
            end: original.end,
            record_hash,
            masked: rewritten[block].to_vec(),
        },
    }
}

fn target_of(rec: &Record, original: Vec<OriginalField>) -> PurgeTarget {
    let m = rec.mask().expect("mask");
    PurgeTarget {
        table: rec.table.clone(),
        id: rec.id.clone(),
        record_hash: rec.hash().expect("hash"),
        scope: TargetScope::InPromise,
        touches: vec![0],
        masked: m.fields.into_iter().map(|(name, commitment)| MaskedField { name, commitment }).collect(),
        original,
    }
}

fn local_request(rec: &Record) -> cretula::trash::PurgeRequest {
    let mut header = ci_common::hdr("purger", "git", &[], &[], None);
    header.kind = SessionKind::Maintenance;
    cretula::trash::PurgeRequest {
        targets: vec![cretula::trash::PurgeTarget {
            table: rec.table.clone(),
            id: rec.id.clone(),
            version: rec.hash().expect("hash"),
        }],
        fields: vec!["text".to_owned()],
        reason: pf::REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header: t4b_common::header_record(&header),
    }
}

fn blob_oid(repo: &TempRepo, bytes: &[u8]) -> Oid {
    Oid::from_hex(&repo.git_text(&["hash-object", "--stdin"], Some(bytes), None)).expect("blob")
}

fn keep_at(commit: &Oid, path: &str, blob: &Oid, record: &Record) -> KeepLocation {
    KeepLocation {
        commit: commit.clone(),
        path: path.as_bytes().to_vec(),
        blob: blob.clone(),
        record_hash: Some(record.hash().expect("hash")),
    }
}

fn bind(
    git: &mut Git,
    fixed: &FixedSource,
    request: &PreviewRequest,
    local: &cretula::trash::PurgeRequest,
    keeps: &BTreeSet<KeepLocation>,
) -> BoundGitPlan {
    preview_bound(
        git,
        fixed,
        request,
        keeps,
        BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: local },
    )
    .expect("bound preview")
}

struct Trusted {
    snap: cretula::storage::OsSnapshot,
    _dir: pf::Dir,
}

fn trusted(tag: &str) -> Trusted {
    let dir = pf::Dir::new(tag);
    pf::create(OsVfs, &dir.0);
    let snap = open_os(&pf::path(&dir.0)).expect("snapshot");
    Trusted { snap, _dir: dir }
}

fn owner_over(req: &cretula::trash::PurgeRequest, plan: Hash, actor: &str, key: u8) -> SignedClaim {
    let targets = Value::List(
        req.targets
            .iter()
            .map(|t| Value::List(vec![Value::Str(t.table.clone()), Value::Str(t.id.clone()), Value::Bytes(t.version.0.to_vec())]))
            .collect(),
    );
    ci_common::signed_claim(
        Claim {
            kind: "purge".to_owned(),
            subject: Subject::Change(plan),
            actor: actor.to_owned(),
            valid_ms: pf::NOW - 5_000,
            body: vec![("reason".to_owned(), Value::Str(pf::REASON.to_owned())), ("targets".to_owned(), targets)],
            session: systables::parse_hex(&req.header.id).expect("header id"),
            supersedes: None,
        },
        key,
    )
}

fn no_secret(bytes: &[u8]) {
    assert!(!bytes.windows(SECRET_X.len()).any(|w| w == SECRET_X), "output holds the target value");
    assert!(!bytes.windows(NONCE_X.len()).any(|w| w == NONCE_X), "output holds the target nonce");
}

struct SamePlan {
    repo: TempRepo,
    pin: Oid,
    other: Oid,
    fixed: FixedSource,
    preview: PreviewRequest,
    local: cretula::trash::PurgeRequest,
}

fn same_plan() -> SamePlan {
    let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))]);
    let path = "db/note/a.vtx";
    let bad_path = "db/note/bad.vtx";
    let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
    let repo = TempRepo::new("same");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".into(), anchor_bytes());
    files.insert(path.into(), file.clone());
    let mut bad = b"not-a-valid-dump-".to_vec();
    bad.extend_from_slice(SECRET_X);
    files.insert(bad_path.into(), bad);
    let pin = repo.commit_tree(&[], &files, T0, "c0");
    let mut drifted = files.clone();
    drifted.insert("notes.txt".into(), b"other\n".to_vec());
    let other = repo.commit_tree(&[&pin], &drifted, T0 + 1, "c1");
    repo.point_at(&pin);
    let mut git = repo.open();
    let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
    let preview = PreviewRequest {
        targets: vec![target_of(
            &rx,
            vec![OriginalField { name: "text".into(), value: SECRET_X.to_vec(), nonce: NONCE_X }],
        )],
        interactions: vec![],
        edits: vec![
            block_edit(&pin, path, &file, &rx),
            TargetEdit {
                target: TargetKey { table: rx.table.clone(), id: rx.id.clone(), record_hash: rx.hash().expect("hash") },
                replacement: Replacement::BadFile { commit: pin.clone(), path: bad_path.as_bytes().to_vec() },
            },
        ],
        max_replays: 8,
    };
    let local = local_request(&rx);
    SamePlan { repo, pin, other, fixed, preview, local }
}

fn history_plan() -> (TempRepo, FixedSource, PreviewRequest, cretula::trash::PurgeRequest, BTreeSet<KeepLocation>) {
    let r0 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))]);
    let r1 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("second-reuse".into()))]);
    let r2 = rec_with_nonce("note", "x", vec![("text", NONCE_Y, Value::Str("third-fresh".into()))]);
    let path = "db/note/a.vtx";
    let f0 = dump_bytes("note", "a", std::slice::from_ref(&r0));
    let f1 = dump_bytes("note", "a", std::slice::from_ref(&r1));
    let (h0_p, h0_b) = header_entry("ann", 1, T0, &[("note", "x")]);
    let (h1_p, h1_b) = header_entry("ann", 2, T0 + 10, &[("note", "x")]);
    let (h2_p, h2_b) = header_entry("ann", 3, T0 + 20, &[("note", "x")]);
    let repo = TempRepo::new("history");
    let mut t0 = BTreeMap::new();
    t0.insert("trust/anchor.vtx".into(), anchor_bytes());
    t0.insert(h0_p, h0_b);
    t0.insert(path.into(), f0.clone());
    let c0 = repo.commit_tree(&[], &t0, T0, "c0");
    let mut t1 = t0.clone();
    t1.insert(h1_p, h1_b);
    t1.insert(path.into(), f1.clone());
    let c1 = repo.commit_tree(&[&c0], &t1, T0 + 10, "c1");
    let mut t2 = t1;
    t2.insert(h2_p, h2_b);
    t2.insert(path.into(), dump_bytes("note", "a", &[r2]));
    let _c2 = repo.commit_tree(&[&c1], &t2, T0 + 20, "c2");
    let mut git = repo.open();
    let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
    let mut preview = PreviewRequest {
        targets: vec![target_of(
            &r0,
            vec![OriginalField { name: "text".into(), value: SECRET_X.to_vec(), nonce: NONCE_X }],
        )],
        interactions: vec![],
        edits: vec![block_edit(&c0, path, &f0, &r0)],
        max_replays: 8,
    };
    // The history case touches steps 0, 1, and 2.
    preview.targets[0].touches = vec![0, 1, 2];
    // Commit c1 reuses the target nonce. That copy is kept, not rewritten.
    let keeps = BTreeSet::from([keep_at(&c1, path, &blob_oid(&repo, &f1), &r1)]);
    (repo, fixed, preview, local_request(&r0), keeps)
}

fn refuse_plan() -> (TempRepo, FixedSource, PreviewRequest, cretula::trash::PurgeRequest, BTreeSet<KeepLocation>) {
    let rx = rec("note", "x", vec![("status", Value::Str("ok".into()))]);
    let path = "db/note/a.vtx";
    let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
    let policy = Policy::build(
        vec![
            Level { id: 0, name: "D0".into(), require: None },
            Level {
                id: 1,
                name: "D1".into(),
                require: Some(Cond::Field { path: parse_path("status").expect("path"), cmp: Cmp::Eq(Value::Str("ok".into())) }),
            },
        ],
        vec![],
        BTreeMap::new(),
    )
    .expect("policy");
    let policy_rec = rec("_policy", "main", vec![("policy", Value::Bytes(policy.encode()))]);
    let policy_file = dump_bytes("_policy", "_", std::slice::from_ref(&policy_rec));
    let repo = TempRepo::new("refuse");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".into(), anchor_bytes());
    files.insert("db/_policy.vtx".into(), policy_file.clone());
    files.insert(path.into(), file.clone());
    let pin = repo.commit_tree(&[], &files, T0, "c0");
    let mut git = repo.open();
    let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
    let preview = PreviewRequest {
        targets: vec![target_of(&rx, vec![])],
        interactions: vec![],
        edits: vec![block_edit(&pin, path, &file, &rx)],
        max_replays: 8,
    };
    // The policy file keeps the compared value. It is not a replacement.
    let keeps = BTreeSet::from([keep_at(&pin, "db/_policy.vtx", &blob_oid(&repo, &policy_file), &policy_rec)]);
    (repo, fixed, preview, local_request(&rx), keeps)
}

#[test]
fn bound_preview_repeats_the_cold_replay_and_the_offline_list() {
    require_git();
    let plan = same_plan();
    let mut git = plan.repo.open();
    let first_steps = cold_steps(&mut git, &plan.fixed).expect("cold");
    let second_steps = cold_steps(&mut git, &plan.fixed).expect("cold again");
    let ids = |steps: &[cretula::purge_git::ColdStep]| steps.iter().map(|s| s.git.oid.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&first_steps), ids(&second_steps), "the cold replay is deterministic");
    assert!(!first_steps.is_empty());

    let a = bind(&mut git, &plan.fixed, &plan.preview, &plan.local, &BTreeSet::new());
    let b = bind(&mut git, &plan.fixed, &plan.preview, &plan.local, &BTreeSet::new());
    assert_eq!(cretula::purge_git::OFFLINE_FILENAME, "purge-git-manifest.bin");
    assert_eq!(a.diagnostic().class, PlanClass::Same);
    assert!(!a.allows_history_only());
    assert_eq!(a.diagnostic(), b.diagnostic());
    assert_eq!(a.history_summary(), b.history_summary());
    assert_eq!(a.binding().plan_hash().expect("hash"), b.binding().plan_hash().expect("hash"));
    let view = trusted("list");
    let left = a.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None).expect("list");
    let right = b.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None).expect("list again");
    assert_eq!(left, right, "the offline list does not depend on the clock");
    assert!(left.len() > 33);
    assert_eq!(&left[1..33], a.binding().plan_hash().expect("hash").0);
    let encoded = a.binding().encode().expect("encode");
    assert!(encoded.windows(32).any(|w| w == a.binding().manifest_commitment().0), "the plan hash preimage contains the list");
    let mut tampered = left.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(a.binding().verify_manifest(&tampered).is_err(), "a changed list is not this plan");
    no_secret(left);
    no_secret(a.history_summary());
    no_secret(&encoded);
}

#[test]
fn history_only_offline_list_requires_the_owner() {
    require_git();
    let (repo, fixed, preview, local, keeps) = history_plan();
    let mut git = repo.open();
    let plan = bind(&mut git, &fixed, &preview, &local, &keeps);
    assert!(plan.allows_history_only(), "a past-only difference is allow_history_only");
    assert_eq!(plan.diagnostic().class, PlanClass::HistoryNeedsOwner);
    assert!(plan.diagnostic().history_differences > 0);
    let view = trusted("owner");
    let missing = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None);
    assert!(matches!(missing, Err(DeliveryError::OwnerRequired)), "{missing:?}");
    let hash = plan.binding().plan_hash().expect("hash");
    let maintainer = owner_over(&local, hash, "owner", ci_common::MNT);
    let wrong_role = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&maintainer));
    assert!(matches!(wrong_role, Err(DeliveryError::Authorization(_))), "{wrong_role:?}");
    let other_plan = owner_over(&local, Hash([0x44; 32]), "owner", ci_common::OWN);
    let wrong_plan = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&other_plan));
    assert!(matches!(wrong_plan, Err(DeliveryError::Authorization(_))), "{wrong_plan:?}");
    let ordinary = ci_common::signed_claim(
        Claim {
            kind: "confirm".to_owned(),
            subject: Subject::Change(hash),
            actor: "owner".to_owned(),
            valid_ms: pf::NOW - 5_000,
            body: vec![("reason".to_owned(), Value::Str(pf::REASON.to_owned()))],
            session: systables::parse_hex(&local.header.id).expect("header"),
            supersedes: None,
        },
        ci_common::OWN,
    );
    let not_purge = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&ordinary));
    assert!(matches!(not_purge, Err(DeliveryError::Authorization(_))), "{not_purge:?}");
    let owner = owner_over(&local, hash, "owner", ci_common::OWN);
    let list = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&owner)).expect("owner list");
    let again = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&owner)).expect("again");
    assert_eq!(list, again);
    assert!(list.len() > plan.history_summary().len(), "the replacement list is more than the summary");
    no_secret(plan.history_summary());
    no_secret(list);
    let stale = plan.offline_manifest_fixture(&mut git, &view.snap, Hash::ZERO, Some(&owner));
    assert!(matches!(stale, Err(DeliveryError::Plan(Error::Stale))), "{stale:?}");
}

#[test]
fn a_refused_comparison_issues_no_replacement_list() {
    require_git();
    let (repo, fixed, preview, local, keeps) = refuse_plan();
    let mut git = repo.open();
    let plan = bind(&mut git, &fixed, &preview, &local, &keeps);
    assert_eq!(plan.diagnostic().class, PlanClass::Refuse);
    assert_eq!(plan.diagnostic().first.expect("first").1, DiffField::GradeRoot);
    assert!(!plan.allows_history_only());
    let view = trusted("refuse");
    let refused = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None);
    assert!(matches!(refused, Err(DeliveryError::Refused)), "{refused:?}");
    no_secret(plan.history_summary());
}

#[test]
fn source_drift_same_root_other_oid_other_repo_and_the_original_pin() {
    require_git();
    let plan = same_plan();
    let mut git = plan.repo.open();
    let bound = bind(&mut git, &plan.fixed, &plan.preview, &plan.local, &BTreeSet::new());
    bound.binding().check_source(&mut git, REF).expect("pinned");

    plan.repo.point_at(&plan.other);
    let drifted = bound.binding().check_source(&mut git, REF);
    assert!(matches!(drifted, Err(Error::Stale)), "same root, other oid: {drifted:?}");
    let view = trusted("drift");
    let listed = bound.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None);
    assert!(matches!(listed, Err(DeliveryError::Plan(Error::Stale))), "{listed:?}");

    plan.repo.point_at(&plan.pin);
    bound.binding().check_source(&mut git, REF).expect("original pin");
    let restored = bound.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, None).expect("restored list");
    no_secret(restored);

    let elsewhere = TempRepo::new("elsewhere");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".into(), anchor_bytes());
    files.insert("db/note/a.vtx".into(), b"record x\nend\n".to_vec());
    elsewhere.commit_tree(&[], &files, T0, "other-repo");
    let mut other = elsewhere.open();
    let foreign = bound.binding().check_source(&mut other, REF);
    assert!(matches!(foreign, Err(Error::Stale)), "same ref name, other repo: {foreign:?}");
}

// ---------------------------------------------------------------- the formal Git purge

/// The note a formal Git purge erases: one string field, so every form of
/// every field the Git preview withholds is long enough to look for.
fn git_secret() -> Record {
    ci_common::record("notes", "secret", vec![("name", Value::Str(pf::SECRET.to_owned()))])
}

fn git_other() -> Record {
    ci_common::record("notes", "other", vec![("name", Value::Str("ann-other-note".to_owned()))])
}

/// The store [`pf::create`] makes, replayed from a line holding the two
/// notes above.
fn git_store(dir: &Path) {
    let keys = [("notes".to_owned(), "other".to_owned()), ("notes".to_owned(), "secret".to_owned())];
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed(
        "S",
        "G",
        replay_common::T0 + 1,
        &[
            replay_common::edit(replay_common::header_file(&ci_common::hdr("writer", "S", &keys, &[], None))),
            replay_common::edit(replay_common::at("notes", "s", &[git_other(), git_secret()])),
        ],
        30,
    );
    let mut b = LogBackend::create(OsVfs, dir, pf::NAME, pf::config()).expect("store");
    let oid = line.fake_hex("S");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
}
fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// What [`Drift`] does to the OS file layer.
#[derive(Default)]
struct DriftPlan {
    /// On the next sync of a `.rewrite-pending` file (the new file written,
    /// before its rename): point [`REF`] of this repository at this commit.
    on_pending_sync: Option<(PathBuf, String)>,
    on_vidx_remove: Option<(PathBuf, String)>,
    before_vidx_remove: Option<Box<dyn FnOnce() + Send>>,
    /// After the next rename of a pending file, the directory sync fails
    /// once.
    fail_dir_sync_after_rename: bool,
    renamed: bool,
    /// Read-only opens of a pending file left before its bytes change
    /// (the second is the check before the rename).
    change_on_readonly_open: u32,
    /// `.vidx` removal fails. A Git purge keeps the synced candidate.
    fail_vidx_remove: bool,
}

/// The OS file layer with a [`DriftPlan`].
#[derive(Clone, Default)]
struct Drift(Arc<Mutex<DriftPlan>>);

impl Drift {
    fn set(&self, f: impl FnOnce(&mut DriftPlan)) {
        f(&mut self.0.lock().expect("plan"));
    }
}

fn is_pending(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s.ends_with(".rewrite-pending") || s.ends_with(".rewrite-pending-git")
}

struct DriftFile {
    f: <OsVfs as Vfs>::File,
    pending: bool,
    plan: Arc<Mutex<DriftPlan>>,
}

impl VfsFile for DriftFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        self.f.read_at(buf, off)
    }
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        self.f.write_at(buf, off)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.f.set_len(len)
    }
    fn sync(&self) -> io::Result<()> {
        self.f.sync()?;
        if self.pending {
            let moved = self.plan.lock().expect("plan").on_pending_sync.take();
            if let Some((dir, hex)) = moved {
                run_git(&dir, &["update-ref", REF, &hex]);
            }
        }
        Ok(())
    }
    fn len(&self) -> io::Result<u64> {
        self.f.len()
    }
    fn try_lock(&self) -> io::Result<bool> {
        self.f.try_lock()
    }
    fn try_lock_shared(&self) -> io::Result<bool> {
        self.f.try_lock_shared()
    }
    fn unlock(&self) -> io::Result<()> {
        self.f.unlock()
    }
}

impl Vfs for Drift {
    type File = DriftFile;
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<DriftFile> {
        if is_pending(path) && mode == OpenMode::ReadOnly && path.exists() {
            let mut p = self.0.lock().expect("plan");
            if p.change_on_readonly_open > 0 {
                p.change_on_readonly_open -= 1;
                if p.change_on_readonly_open == 0 {
                    fs::OpenOptions::new().append(true).open(path)?.write_all(b"swapped")?;
                }
            }
        }
        Ok(DriftFile { f: OsVfs.open(path, mode)?, pending: is_pending(path), plan: self.0.clone() })
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        OsVfs.rename(from, to)?;
        if is_pending(from) {
            self.0.lock().expect("plan").renamed = true;
        }
        Ok(())
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        if path.extension().is_some_and(|ext| ext == "vidx") && self.0.lock().expect("plan").fail_vidx_remove {
            let pending = path.with_file_name(format!("{}.rewrite-pending-git", pf::NAME));
            if pending.exists() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected: index removal"));
            }
        }
        OsVfs.remove(path)?;
        if path.extension().is_some_and(|ext| ext == "vidx") {
            let (observe, moved) = {
                let mut p = self.0.lock().expect("plan");
                (p.before_vidx_remove.take(), p.on_vidx_remove.take())
            };
            if let Some(observe) = observe {
                observe();
            }
            if let Some((dir, hex)) = moved {
                run_git(&dir, &["update-ref", REF, &hex]);
            }
        }
        Ok(())
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        {
            let mut p = self.0.lock().expect("plan");
            if p.renamed && p.fail_dir_sync_after_rename {
                p.fail_dir_sync_after_rename = false;
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected: directory sync"));
            }
        }
        OsVfs.sync_dir(dir)
    }
}

/// A store replayed from a signed line (two notes; `notes/secret`'s `name`
/// is the value the purge erases) and a Git repository whose pinned commit
/// holds those same two records: one purge case on both sides.
struct Case {
    repo: TempRepo,
    pin: Oid,
    other: Oid,
    fixed: FixedSource,
    preview: PreviewRequest,
    dir: pf::Dir,
    req: PurgeRequest,
}

impl Case {
    fn new(tag: &str) -> Self {
        let secret = git_secret();
        let nonce = secret.fields.iter().find(|f| f.name == "name").expect("name").nonce;
        let path = "db/notes/s.vtx";
        let file = dump_bytes("notes", "s", &[git_other(), secret.clone()]);
        let repo = TempRepo::new(tag);
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut drifted = files.clone();
        drifted.insert("notes.txt".into(), b"other\n".to_vec());
        let other = repo.commit_tree(&[&pin], &drifted, T0 + 1, "c1");
        repo.point_at(&pin);
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&secret, vec![OriginalField { name: "name".into(), value: pf::SECRET.as_bytes().to_vec(), nonce }])],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &secret)],
            max_replays: 8,
        };
        let dir = pf::Dir::new(&format!("git-{tag}"));
        git_store(&dir.0);
        let snap = open_os(&pf::path(&dir.0)).expect("snapshot");
        let req = pf::request(&snap, &secret, "purger", tag);
        drop(snap);
        Case { repo, pin, other, fixed, preview, dir, req }
    }

    fn path(&self) -> cretula::storage::StorePath<'_> {
        pf::path(&self.dir.0)
    }

    /// The formal Git preview of `req` on a fresh snapshot.
    fn preview_of(&self, git: &mut Git, req: &PurgeRequest) -> GitPurgePreview {
        let snap = open_os(&self.path()).expect("snapshot");
        let gp = preview_purge_git_fixture(&snap, git, &self.fixed, &self.preview, &BTreeSet::new(), req, pf::NOW).expect("git preview");
        assert!(gp.local.preview.refusal.is_none() && gp.local.preview.hits.is_empty(), "{:?}", gp.local.preview.refusal);
        gp
    }

    fn head(&self) -> Hash {
        open_os(&self.path()).expect("snapshot").head().commit
    }

    fn state(&self) -> RewriteState {
        open_os(&self.path()).expect("snapshot").local().rewrite.clone()
    }

    fn generation(&self) -> u64 {
        open_os(&self.path()).expect("snapshot").identity().generation
    }

    /// The Git candidate (`<name>.rewrite-pending-git`).
    fn git_pending(&self) -> PathBuf {
        self.dir.0.join(format!("{}.rewrite-pending-git", pf::NAME))
    }

    fn pending(&self) -> Option<Vec<u8>> {
        fs::read(self.git_pending()).ok()
    }
}

fn claim_of(c: &Case, gp: &GitPurgePreview) -> SignedClaim {
    pf::owner_claim(&c.req, gp.local.preview.plan_hash, pf::NOW - 5_000)
}

fn apply_git(c: &Case, vfs: Drift, git: &mut Git, gp: &GitPurgePreview, opts: &PurgeOptions<'_>) -> PurgeReceipt<GitPurgeStop> {
    trash::purge_apply_git_on(vfs, &c.path(), &c.req, &gp.intent().expect("intent"), &claim_of(c, gp), &pf::approve(&gp.local), git, opts)
}

fn resume_git(c: &Case, git: &mut Git, binding: &GitBinding, recovery: Option<&RenamedRewrite>) -> PurgeReceipt<GitPurgeStop> {
    trash::purge_resume_git_on(Drift::default(), &c.path(), recovery, binding, git, &PurgeOptions::new(pf::NOW))
}

fn git_resume_refusal(r: &Result<PurgeProgress, PurgeStop>) -> bool {
    matches!(r, Err(PurgeStop::Refused(PurgeRefusal::NeedsRecovery(e))) if is_git_resume_required(e))
}

fn source_stale(r: &Result<PurgeProgress, GitPurgeStop>, want: PendingPhase) -> bool {
    matches!(r, Err(GitPurgeStop::SourceStale { phase, cause: Error::Stale, generation: 0, .. }) if *phase == want)
}

/// The purge is finished once: generation 1, no rewrite state, no pending
/// file, no file holding the text, the P1 head kept; nothing left.
fn finished_once(c: &Case, git: &mut Git, binding: &GitBinding, p1_head: Hash, ctx: &str) {
    let snap = open_os(&c.path()).expect("snapshot");
    assert_eq!(snap.local().rewrite, RewriteState::None, "{ctx}");
    assert_eq!(snap.identity().generation, 1, "{ctx}: one rename");
    assert_eq!(snap.head().commit, p1_head, "{ctx}: no second P1");
    drop(snap);
    assert!(c.pending().is_none(), "{ctx}");
    assert_eq!(c.dir.holding(pf::SECRET.as_bytes()), Vec::<String>::new(), "{ctx}: no file holds the purged text");
    let again = resume_git(c, git, binding, None);
    assert!(matches!(again.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::NoPurge)))), "{ctx}: {:?}", again.result);
    assert_eq!(c.generation(), 1, "{ctx}: not renamed again");
}

/// One plan from the preview to the rename: the local plan made on the
/// view, the binding's effective plan hash in the report, the owner's
/// claim, and the credential; P1 stores the binding in the same commit;
/// the local entries then refuse to finish it (nothing written); the Git
/// resume finishes it once.
#[test]
fn a_formal_git_purge_binds_one_plan_from_the_preview_to_the_rename() {
    require_git();
    let c = Case::new("formal");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let plan_hash = binding.plan_hash().expect("hash");
    assert_eq!(gp.local.preview.plan_hash, plan_hash, "the local preview carries the effective plan hash");
    assert_eq!(gp.plan().diagnostic().class, PlanClass::Same);
    let report = gp.local.preview.report.as_ref().expect("report");
    assert!(matches!(report.op.args, cretula::guard::OpArgs::Purge(h) if h == plan_hash), "the report binds the Git plan");
    let snap = open_os(&c.path()).expect("snapshot");
    assert_eq!(gp.plan().check_before_signing(&mut git, &snap, &c.req).expect("before signing"), plan_hash);
    let list = gp.plan().offline_manifest(&mut git, &snap, &c.req, None).expect("offline list").to_vec();
    no_secret(&list);
    assert!(!list.windows(pf::SECRET.len()).any(|w| w == pf::SECRET.as_bytes()));
    drop(snap);

    let before = c.head();
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("power cut")) } else { Ok(()) };
    let opts = PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(pf::NOW) };
    let out = apply_git(&c, Drift::default(), &mut git, &gp, &opts);
    assert!(matches!(out.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Masked, wrote: true, .. })), "{:?}", out.result);
    assert!(out.call.p1 && out.call.store && !out.call.renamed, "{:?}", out.call);
    let p1_head = c.head();
    assert_ne!(p1_head, before);
    assert_eq!(out.call.head.map(|h| h.commit), Some(p1_head));
    let RewriteState::Masked { plan_hash: stored, .. } = c.state() else { panic!("masked") };
    assert_eq!(stored, plan_hash, "P1 holds the effective plan hash");
    let durable = trash::purge_git_binding(&open_os(&c.path()).expect("snapshot")).expect("record").expect("bound");
    assert!(durable == binding, "the binding is stored with P1");
    assert!(durable.verify_manifest(&list).is_ok(), "the list checks against the durable binding");

    // The local entries do not finish a bound purge; nothing is written.
    let bare = trash::purge_resume_on(OsVfs, &c.path(), None, pf::NOW);
    assert!(git_resume_refusal(&bare), "{bare:?}");
    let local = trash::purge_apply_on(
        OsVfs, &c.path(), &c.req, &gp.local.intent().expect("intent"), &claim_of(&c, &gp), &pf::approve(&gp.local), &PurgeOptions::new(pf::NOW),
    );
    assert!(git_resume_refusal(&local), "{local:?}");
    assert!(matches!(c.state(), RewriteState::Masked { .. }));
    assert_eq!(c.head(), p1_head);

    let done = resume_git(&c, &mut git, &binding, None);
    assert!(matches!(done.result, Ok(PurgeProgress::Done { generation: 1, wrote: true, .. })), "{:?}", done.result);
    assert!(done.call.renamed && done.call.rewritten && done.call.head.is_some(), "{:?}", done.call);
    finished_once(&c, &mut git, &binding, p1_head, "formal");
}

/// The local plan, the store, and the source are never the caller's word:
/// a binding made over another local plan hash, a request with another
/// header nonce or keep list, another repository with the same commit ids,
/// the same tree under another commit id, and claims that are not the
/// owner's `purge` claim over the effective plan are refused, and nothing
/// is written.
#[test]
fn every_dimension_of_the_plan_is_checked_and_nothing_is_written() {
    require_git();
    let c = Case::new("dimensions");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let plan_hash = binding.plan_hash().expect("hash");
    let snap = open_os(&c.path()).expect("snapshot");

    // Another header (its nonces) and another keep list: another local plan.
    let snap_req = pf::request(&snap, &git_secret(), "purger", "dimensions-other");
    assert_ne!(snap_req.header, c.req.header);
    let stale = gp.plan().check_before_signing(&mut git, &snap, &snap_req);
    assert!(matches!(stale, Err(Error::Stale)), "{stale:?}");
    let listed = gp.plan().offline_manifest(&mut git, &snap, &snap_req, None);
    assert!(matches!(listed, Err(DeliveryError::Plan(Error::Stale))), "{listed:?}");
    let mut kept = c.req.clone();
    kept.keep.insert(cretula::guard::erase::Position {
        table: "notes".into(),
        id: "other".into(),
        version: git_other().hash().expect("hash"),
        field: "name".into(),
    });
    assert!(matches!(gp.plan().check_before_signing(&mut git, &snap, &kept), Err(Error::Stale)));
    drop(snap);

    // Same commit ids in another repository; same tree under another id.
    let clone = TempRepo::new("dimensions-clone");
    run_git(&clone.dir, &["fetch", "-q", "--update-head-ok", c.repo.dir.to_str().expect("utf8"), &format!("+{REF}:{REF}")]);
    let foreign = binding.check(&mut clone.open());
    assert!(matches!(foreign, Err(Error::Stale)), "same ids, other repo: {foreign:?}");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".to_owned(), anchor_bytes());
    files.insert("db/notes/s.vtx".to_owned(), dump_bytes("notes", "s", &[git_other(), git_secret()]));
    let twin = c.repo.commit_tree(&[], &files, T0 + 7, "same tree");
    assert_ne!(twin, c.pin);
    assert!(matches!(binding.check(&mut git), Err(Error::Stale)), "same tree, other commit id");
    c.repo.point_at(&c.pin);
    binding.check(&mut git).expect("the original pin");

    // A binding over the caller's word for the local plan.
    let fake = preview_bound(&mut git, &c.fixed, &c.preview, &BTreeSet::new(), BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &c.req })
        .expect("fixture binding");
    let fake_hash = fake.binding().plan_hash().expect("hash");
    assert_ne!(fake_hash, plan_hash);
    let mut local = gp.local.intent().expect("intent");
    local.plan_hash = fake_hash;
    let intent = trash::GitPurgeIntent { local, plan: &fake };
    let claim = pf::owner_claim(&c.req, fake_hash, pf::NOW - 5_000);
    let before = c.head();
    let r = trash::purge_apply_git_on(OsVfs, &c.path(), &c.req, &intent, &claim, &pf::approve(&gp.local), &mut git, &PurgeOptions::new(pf::NOW));
    assert!(
        matches!(&r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Stale { at: Some(at) }))) if at == "git.local"),
        "{:?}",
        r.result
    );
    assert_eq!(r.call, trash::PurgeCall::default());

    // Claims: a maintainer's, an ordinary confirmation as the owner's, and
    // the owner's over the local plan hash.
    let local_hash_claim = {
        let snap = open_os(&c.path()).expect("snapshot");
        let pv = trash::preview_purge_local_fixture(&snap, &c.req, pf::NOW).expect("local preview");
        pf::owner_claim(&c.req, pv.preview.plan_hash, pf::NOW - 5_000)
    };
    for (what, claim) in [
        ("maintainer", pf::claim_by(&c.req, plan_hash, pf::NOW - 5_000, "owner", "purge", ci_common::MNT)),
        ("confirm", pf::claim_by(&c.req, plan_hash, pf::NOW - 5_000, "owner", "confirm", ci_common::OWN)),
        ("local plan", local_hash_claim),
    ] {
        let r = trash::purge_apply_git_on(
            OsVfs, &c.path(), &c.req, &gp.intent().expect("intent"), &claim, &pf::approve(&gp.local), &mut git, &PurgeOptions::new(pf::NOW),
        );
        assert!(matches!(&r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Authorization(_))))), "{what}: {:?}", r.result);
    }
    // The ordinary confirmations of the local preview (its report) do not
    // confirm the Git-bound report.
    let local_pv = {
        let snap = open_os(&c.path()).expect("snapshot");
        trash::preview_purge_local_fixture(&snap, &c.req, pf::NOW).expect("local preview")
    };
    let r = trash::purge_apply_git_on(
        OsVfs, &c.path(), &c.req, &gp.intent().expect("intent"), &claim_of(&c, &gp), &pf::approve(&local_pv), &mut git, &PurgeOptions::new(pf::NOW),
    );
    assert!(
        matches!(&r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Confirmations { states, .. })))
            if states.iter().all(|(_, s)| *s == cretula::guard::gate::REPORT_MISMATCH)),
        "{:?}",
        r.result
    );
    assert_eq!(c.head(), before, "nothing was written");
    assert_eq!(c.state(), RewriteState::None);
}

/// The five times the source may drift, each with the same case: before
/// signing and before delivery (Stale before any output); in the lock
/// before P1 (Stale, nothing written); after P1 before the new file (Stale
/// with the purge masked, no pending file); with the new file written and
/// synced, before its rename (Stale, the file kept). After the last, every
/// other entry keeps the file byte for byte: an open, a writer's start and
/// a maintenance session, the bare resume, the locked swap of compact and
/// rebuild, and the Git resume while drifted, of another plan, or with
/// another purge's evidence. Restoring the pin finishes it with one rename.
#[test]
fn five_drift_times_and_every_entry_after_a_crash() {
    require_git();
    let c = Case::new("drift");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let other_req = {
        let snap = open_os(&c.path()).expect("snapshot");
        pf::request(&snap, &git_secret(), "purger", "drift-other")
    };
    let other_binding = c.preview_of(&mut git, &other_req).plan().binding().clone();
    assert!(other_binding != binding);

    // 1 and 2: before signing, before delivery.
    c.repo.point_at(&c.other);
    let snap = open_os(&c.path()).expect("snapshot");
    assert!(matches!(gp.plan().check_before_signing(&mut git, &snap, &c.req), Err(Error::Stale)));
    assert!(matches!(gp.plan().offline_manifest(&mut git, &snap, &c.req, None), Err(DeliveryError::Plan(Error::Stale))));
    drop(snap);
    c.repo.point_at(&c.pin);

    // 3: in the lock, before P1.
    let before = c.head();
    let (dir, other_hex) = (c.repo.dir.clone(), c.other.to_hex());
    let at_lock = move |p: PurgePoint| {
        if p == PurgePoint::BeforeLock {
            run_git(&dir, &["update-ref", REF, &other_hex]);
        }
        Ok(())
    };
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions { fail_at: Some(&at_lock), ..PurgeOptions::new(pf::NOW) });
    assert!(
        matches!(&r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Stale { at: Some(at) }))) if at == "git.source"),
        "{:?}",
        r.result
    );
    assert_eq!((c.head(), c.state(), r.call), (before, RewriteState::None, trash::PurgeCall::default()));
    c.repo.point_at(&c.pin);

    // 5: the new file written and synced, before its rename.
    let vfs = Drift::default();
    vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
    assert!(r.call.p1 && !r.call.renamed, "{:?}", r.call);
    let r_head = r.call.head.expect("head");
    let p1_txn = r_head.txn;
    let stale = r.result;
    // The pending file stops every snapshot; P1 and `Rewriting` keep one head.
    let p1_head = r.call.head.expect("the Rewriting commit's head").commit;
    let left = c.pending().expect("the synced new file is kept");
    assert!(!c.dir.pending().exists(), "no file under the name an older build recovers");
    let vlog = c.dir.0.join(format!("{}.vlog", pf::NAME));
    let old = fs::read(&vlog).expect("store file");
    let kept = |ctx: &str| {
        assert!(c.pending().as_deref() == Some(left.as_slice()), "{ctx}: the pending file is kept byte for byte");
        assert!(fs::read(&vlog).expect("store file") == old, "{ctx}: the store file is the old one");
    };

    // An open, a writer's start, a maintenance session.
    match LogBackend::open(OsVfs, &c.dir.0, pf::NAME, pf::config()) {
        Err(e) => assert!(is_git_resume_required(&e), "{e}"),
        Ok(_) => panic!("an open adopted a bound rewrite"),
    }
    kept("open");
    let aside = c.dir.0.join("aside");
    fs::rename(c.git_pending(), &aside).expect("aside");
    let mut b = LogBackend::open(OsVfs, &c.dir.0, pf::NAME, pf::config()).expect("open without the file");
    fs::rename(&aside, c.git_pending()).expect("back");
    match cretula::storage::Backend::begin(&mut b, WriteClass::Normal, SpaceBudget::new(1 << 20)) {
        Err(e) => assert!(is_git_resume_required(&e), "{e}"),
        Ok(_) => panic!("a writer's start adopted a bound rewrite"),
    }
    match cretula::storage::Backend::maintain(&mut b) {
        Err(e) => assert!(is_git_resume_required(&e), "{e}"),
        Ok(_) => panic!("a maintenance session adopted a bound rewrite"),
    }
    drop(b);
    kept("start");

    // The bare resume.
    let bare = trash::purge_resume_on(OsVfs, &c.path(), None, pf::NOW);
    assert!(git_resume_refusal(&bare), "{bare:?}");
    kept("bare resume");

    // The locked swap compact and rebuild publish through.
    {
        let mut ls = LockedStore::lock(OsVfs, &c.dir.0, pf::NAME, pf::config()).expect("lock");
        let refusal = ls.discard_pending().expect_err("the Git candidate belongs to Git resume");
        assert!(refusal.to_string().contains("candidate-kept"), "{refusal}");
        let s = ls.snapshot().expect("snapshot");
        let RewriteState::Rewriting { purge_id, .. } = s.local().rewrite.clone() else { panic!("rewriting") };
        let plan = RewritePlan {
            purpose: RewritePurpose::Purge { purge_id },
            base: ls.physical().identity,
            base_head: s.head(),
            base_local: s.local_hash().expect("local"),
            keep: reachable(&*s, &replay::WALKER).expect("reachable"),
        };
        drop(s);
        match ls.prepare_rewrite(&plan, &replay::WALKER) {
            Err(e) => assert!(is_git_resume_required(&e), "{e}"),
            Ok(()) => panic!("a locked swap rewrote a bound purge"),
        }
    }
    kept("locked swap");

    // The Git resume while drifted, of another plan, with another purge's
    // evidence.
    let r = resume_git(&c, &mut git, &binding, None);
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
    kept("drifted");
    c.repo.point_at(&c.pin);
    let r = resume_git(&c, &mut git, &other_binding, None);
    assert!(matches!(r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::PurgePending)))), "{:?}", r.result);
    kept("another plan");
    let wrong = RenamedRewrite {
        purge_id: Hash([0x66; 32]),
        store_uuid: pf::UUID,
        genesis: ci_common::genesis(),
        source: (0, 1),
        generation: 1,
        head: cretula::storage::Head::default(),
        local_hash: Hash([0x67; 32]),
    };
    let r = resume_git(&c, &mut git, &binding, Some(&wrong));
    assert!(
        matches!(r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: "purge_id" })))),
        "{:?}",
        r.result
    );
    kept("another purge's evidence");
    let Err(GitPurgeStop::SourceStale { purge_id, .. }) = &stale else { panic!("{stale:?}") };
    let near = RenamedRewrite {
        purge_id: *purge_id,
        store_uuid: pf::UUID,
        genesis: ci_common::genesis(),
        source: (0, p1_txn),
        generation: 1,
        head: cretula::storage::Head { txn: p1_txn + 1, ..r_head },
        local_hash: Hash([0x67; 32]),
    };
    let r = resume_git(&c, &mut git, &binding, Some(&near));
    assert!(
        matches!(r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::RecoveryUnproven { at: "candidate" })))),
        "evidence of this purge that is not exactly the kept file: {:?}",
        r.result
    );
    kept("evidence not exactly the kept file");

    // The pin restored: the same material again renames the kept file, once.
    let done = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(!done.call.p1, "no second P1");
    assert!(matches!(done.result, Ok(PurgeProgress::Done { generation: 1, wrote: true, .. })), "{:?}", done.result);
    assert!(fs::read(&vlog).expect("store file") == left, "the kept file, byte for byte");
    finished_once(&c, &mut git, &binding, p1_head, "drift-5");
}

/// Time 4: the source drifts after P1, before the new file is written:
/// Stale with the purge masked and no pending file; the bare resume
/// refuses; the Git resume finishes once the pin is restored.
#[test]
fn a_drift_after_p1_before_the_new_file_leaves_the_purge_masked() {
    require_git();
    let c = Case::new("drift4");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let (dir, other_hex) = (c.repo.dir.clone(), c.other.to_hex());
    let after_p1 = move |p: PurgePoint| {
        if p == PurgePoint::AfterP1 {
            run_git(&dir, &["update-ref", REF, &other_hex]);
        }
        Ok(())
    };
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions { fail_at: Some(&after_p1), ..PurgeOptions::new(pf::NOW) });
    assert!(source_stale(&r.result, PendingPhase::Masked), "{:?}", r.result);
    assert!(r.call.p1 && !r.call.rewritten, "{:?}", r.call);
    assert!(c.pending().is_none(), "no new file was written");
    assert!(matches!(c.state(), RewriteState::Masked { .. }));
    assert_eq!(c.generation(), 0);
    let p1_head = c.head();
    let bare = trash::purge_resume_on(OsVfs, &c.path(), None, pf::NOW);
    assert!(git_resume_refusal(&bare), "{bare:?}");
    let r = resume_git(&c, &mut git, &binding, None);
    assert!(source_stale(&r.result, PendingPhase::Masked), "{:?}", r.result);
    assert!(matches!(c.state(), RewriteState::Masked { .. }), "still masked");
    c.repo.point_at(&c.pin);
    let done = resume_git(&c, &mut git, &binding, None);
    assert!(matches!(done.result, Ok(PurgeProgress::Done { generation: 1, .. })), "{:?}", done.result);
    finished_once(&c, &mut git, &binding, p1_head, "drift-4");
}

/// The candidate is written and synced, then the Git source check refuses
/// the rename. The receipt says this call wrote that file (`rewritten`)
/// and did not rename it. The pending file stays; the store file does not.
#[test]
fn a_git_block_after_the_candidate_is_synced_reports_the_file_written() {
    require_git();
    let c = Case::new("rewritten-kept");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let vfs = Drift::default();
    vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
    assert!(r.call.p1 && r.call.rewritten && !r.call.renamed, "the synced candidate was not renamed: {:?}", r.call);
    let pending = c.pending().expect("the synced candidate is kept");
    // P1 commits into the store file before the candidate is written, so that
    // file is not the bytes from before the call. A rename would have put the
    // candidate there and removed it. A pending file also stops every ordinary
    // open; `source_stale` already requires generation 0.
    let vlog = fs::read(c.dir.0.join(format!("{}.vlog", pf::NAME))).expect("store file");
    assert!(vlog != pending, "the store file was not replaced by the candidate");
}

/// The rename succeeded and the directory sync after it failed: renamed,
/// unconfirmed; the Git resume with the evidence only confirms that rename
/// (nothing written, no second rename).
#[test]
fn a_git_rename_whose_directory_sync_failed_is_only_confirmed_later() {
    require_git();
    let c = Case::new("dirsync");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let vfs = Drift::default();
    vfs.set(|p| p.fail_dir_sync_after_rename = true);
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    let Ok(PurgeProgress::RenamedUnconfirmed { evidence, renamed_now: true, .. }) = &r.result else { panic!("{:?}", r.result) };
    let evidence = *evidence;
    assert!(r.call.renamed && r.call.head == Some(evidence.head), "{:?}", r.call);
    let p1_head = evidence.head.commit;
    let confirmed = resume_git(&c, &mut git, &binding, Some(&evidence));
    assert!(matches!(confirmed.result, Ok(PurgeProgress::Done { generation: 1, wrote: false, .. })), "{:?}", confirmed.result);
    assert!(!confirmed.call.renamed && !confirmed.call.store, "{:?}", confirmed.call);
    finished_once(&c, &mut git, &binding, p1_head, "dirsync");
}

/// A target value equal to the fixed name the offline list is published
/// under stops the plan, with a diagnosis that does not name it.
#[test]
fn a_target_value_equal_to_the_output_name_stops_the_plan() {
    require_git();
    let value = OFFLINE_FILENAME.as_bytes();
    let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(OFFLINE_FILENAME.to_owned()))]);
    let path = "db/note/a.vtx";
    let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
    let repo = TempRepo::new("output-name");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".into(), anchor_bytes());
    files.insert(path.into(), file.clone());
    let pin = repo.commit_tree(&[], &files, T0, "c0");
    let mut git = repo.open();
    let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
    let preview = PreviewRequest {
        targets: vec![target_of(&rx, vec![OriginalField { name: "text".into(), value: value.to_vec(), nonce: NONCE_X }])],
        interactions: vec![],
        edits: vec![block_edit(&pin, path, &file, &rx)],
        max_replays: 8,
    };
    let local = local_request(&rx);
    let r = preview_bound(&mut git, &fixed, &preview, &BTreeSet::new(), BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local });
    let Err(e) = r else { panic!("the plan was issued") };
    assert!(!e.to_string().contains(OFFLINE_FILENAME), "{e}");
    assert!(e.to_string().contains("output name"), "{e}");
}

/// Defence in depth (audit): an owner's claim of another purpose, with the
/// purge body and a good signature, is refused for its purpose itself.
#[test]
fn a_claim_of_another_purpose_is_refused_as_not_a_purge_claim() {
    require_git();
    let (repo, fixed, preview, local, keeps) = history_plan();
    let mut git = repo.open();
    let plan = bind(&mut git, &fixed, &preview, &local, &keeps);
    let hash = plan.binding().plan_hash().expect("hash");
    let view = trusted("purpose");
    for kind in ["confirm", "retract", "freeze"] {
        let claim = pf::claim_by(&local, hash, pf::NOW - 5_000, "owner", kind, ci_common::OWN);
        let r = plan.offline_manifest_fixture(&mut git, &view.snap, LOCAL_PLAN, Some(&claim));
        let Err(DeliveryError::Authorization(e)) = r else { panic!("{kind}: {r:?}") };
        assert!(e.to_string().contains("not a purge claim"), "{kind}: {e}");
    }
}

/// Defence in depth (audit): a target value that only the bound plan's own
/// output carries stops the plan. The local plan commitment is the
/// caller's word here (a fixture), equal to the value: no earlier check of
/// the Git comparison, its material, its source, or its keeps sees it.
#[test]
fn a_target_value_only_in_the_binding_stops_the_plan() {
    require_git();
    let value = vec![0x13u8; 32];
    assert_eq!(LOCAL_PLAN.0.to_vec(), value);
    let rx = rec_with_nonce("note", "x", vec![("blob", NONCE_X, Value::Bytes(value.clone()))]);
    let path = "db/note/a.vtx";
    let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
    let repo = TempRepo::new("binding-leak");
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".into(), anchor_bytes());
    files.insert(path.into(), file.clone());
    let pin = repo.commit_tree(&[], &files, T0, "c0");
    let mut git = repo.open();
    let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
    let preview = PreviewRequest {
        targets: vec![target_of(&rx, vec![OriginalField { name: "blob".into(), value, nonce: NONCE_X }])],
        interactions: vec![],
        edits: vec![block_edit(&pin, path, &file, &rx)],
        max_replays: 8,
    };
    let local = local_request(&rx);
    cretula::purge_git::preview_covered(&mut git, &fixed, &preview, &BTreeSet::new()).expect("the comparison alone passes");
    let r = preview_bound(&mut git, &fixed, &preview, &BTreeSet::new(), BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local });
    let Err(e) = r else { panic!("the plan was issued") };
    assert!(e.to_string().contains("echoed a masked value"), "{e}");
}

#[test]
fn kl_ta_new_candidate_is_checked_against_its_write_handle() {
    require_git();
    let c = Case::new("first-reopen");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let vfs = Drift::default();
    vfs.set(|p| p.change_on_readonly_open = 1);
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(matches!(r.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, .. })), "{:?}", r.result);
    assert!(r.call.p1 && !r.call.renamed, "{:?}", r.call);
    assert!(c.pending().is_some_and(|b| b.ends_with(b"swapped")));
}

#[test]
fn kl_ta_recovery_refuses_a_candidate_with_a_tail() {
    require_git();
    let c = Case::new("candidate-tail");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let vfs = Drift::default();
    vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
    c.repo.point_at(&c.pin);
    let mut candidate = c.pending().expect("candidate");
    candidate.extend_from_slice(b"test tail");
    fs::write(c.git_pending(), &candidate).expect("add tail");
    let main = c.dir.0.join(format!("{}.vlog", pf::NAME));
    let before = fs::read(&main).expect("main");
    let r = resume_git(&c, &mut git, gp.plan().binding(), None);
    assert!(r.result.is_err() && !r.call.renamed, "{r:?}");
    assert_eq!(fs::read(main).expect("main"), before);
    assert_eq!(c.pending(), Some(candidate));
}

#[test]
fn kl_ta_both_renames_check_the_ref_after_index_removal() {
    require_git();
    for adopt in [false, true] {
        let c = Case::new(if adopt { "vidx-adopt" } else { "vidx-new" });
        let mut git = c.repo.open();
        let gp = c.preview_of(&mut git, &c.req);
        let main = c.dir.0.join(format!("{}.vlog", pf::NAME));
        let vidx = c.dir.0.join(format!("{}.vidx", pf::NAME));
        let vidx_tmp = c.dir.0.join(format!("{}.vidx.tmp", pf::NAME));
        let vfs = Drift::default();
        if adopt {
            vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
            let r = apply_git(&c, vfs.clone(), &mut git, &gp, &PurgeOptions::new(pf::NOW));
            assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
            c.repo.point_at(&c.pin);
        }
        let before = Arc::new(Mutex::new(None));
        let before_cleanup = before.clone();
        let main_at_cleanup = main.clone();
        let candidate_path = c.git_pending();
        let baseline = || (fs::read(&main).expect("main"), c.pending().expect("candidate"));
        if adopt {
            *before.lock().expect("baseline") = Some(baseline());
        }
        fs::write(&vidx, b"old index").expect("index");
        fs::write(&vidx_tmp, b"old temporary index").expect("temporary index");
        vfs.set(|p| {
            p.on_vidx_remove = Some((c.repo.dir.clone(), c.other.to_hex()));
            if !adopt {
                p.before_vidx_remove = Some(Box::new(move || {
                    *before_cleanup.lock().expect("baseline") =
                        Some((fs::read(main_at_cleanup).expect("main"), fs::read(candidate_path).expect("candidate")));
                }));
            }
        });
        let opts = PurgeOptions::new(pf::NOW);
        let r = if adopt {
            trash::purge_resume_git_on(vfs, &c.path(), None, gp.plan().binding(), &mut git, &opts)
        } else {
            apply_git(&c, vfs, &mut git, &gp, &opts)
        };
        assert!(source_stale(&r.result, PendingPhase::Rewriting), "adopt={adopt}: {:?}", r.result);
        assert!(!r.call.renamed);
        assert_eq!(Some(baseline()), before.lock().expect("baseline").take());
        assert!(!vidx.exists() && !vidx_tmp.exists());
    }
}

#[test]
fn kl_ta_pending_swap_during_index_removal_stops_before_rename() {
    require_git();
    for adopt in [false, true] {
        let c = Case::new(if adopt { "swap-vidx-adopt" } else { "swap-vidx-new" });
        let mut git = c.repo.open();
        let gp = c.preview_of(&mut git, &c.req);
        let main = c.dir.0.join(format!("{}.vlog", pf::NAME));
        let vidx = c.dir.0.join(format!("{}.vidx", pf::NAME));
        let vfs = Drift::default();
        if adopt {
            vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
            let r = apply_git(&c, vfs.clone(), &mut git, &gp, &PurgeOptions::new(pf::NOW));
            assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
            c.repo.point_at(&c.pin);
        }
        let main_before = Arc::new(Mutex::new(None));
        let swapped_bytes = Arc::new(Mutex::new(None));
        let main_before_cb = main_before.clone();
        let swapped_cb = swapped_bytes.clone();
        let main_cb = main.clone();
        let cand_cb = c.git_pending();
        fs::write(&vidx, b"old index").expect("index");
        vfs.set(|p| {
            p.before_vidx_remove = Some(Box::new(move || {
                *main_before_cb.lock().expect("main") = Some(fs::read(&main_cb).expect("read main"));
                let mut bytes = fs::read(&cand_cb).expect("read candidate");
                // Same-length byte flip to ensure the pre-rename check verifies
                // the full hash, not only file length.
                let last = bytes.last_mut().expect("non-empty candidate");
                *last ^= 0xFF;
                fs::write(&cand_cb, &bytes).expect("swap candidate");
                *swapped_cb.lock().expect("swapped") = Some(bytes);
            }));
        });
        let opts = PurgeOptions::new(pf::NOW);
        let r = if adopt {
            trash::purge_resume_git_on(vfs, &c.path(), None, gp.plan().binding(), &mut git, &opts)
        } else {
            apply_git(&c, vfs, &mut git, &gp, &opts)
        };
        assert!(!r.call.renamed, "adopt={adopt}: tampered candidate must be caught before rename: {r:?}");
        if adopt {
            assert!(r.result.is_err(), "adopt=true: {r:?}");
        } else {
            assert!(matches!(r.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, .. })), "adopt=false: {r:?}");
        }
        let before = main_before.lock().expect("main").take().expect("hook ran");
        let swapped = swapped_bytes.lock().expect("swapped").take().expect("swapped");
        assert_eq!(fs::read(&main).expect("main unchanged"), before, "adopt={adopt}: .vlog must never be overwritten");
        assert_eq!(c.pending().as_deref(), Some(swapped.as_slice()), "adopt={adopt}: swapped candidate stays on disk");
    }
}

#[test]
fn kl_ta_preplaced_git_candidate_stops_p1_before_any_write() {
    require_git();
    let c = Case::new("preplaced");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let local = trash::preview_purge_local_fixture(&open_os(&c.path()).expect("snapshot"), &c.req, pf::NOW).expect("local preview");
    let before = c.dir.files();
    let candidate = c.git_pending();
    // Insert it after the controlled open, just before acquiring maintenance.
    let place = |point| {
        if point == PurgePoint::BeforeLock {
            fs::write(&candidate, b"foreign file").expect("place candidate");
        }
        Ok(())
    };
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions { fail_at: Some(&place), ..PurgeOptions::new(pf::NOW) });
    assert!(r.result.is_err(), "{r:?}");
    assert_eq!(r.call, trash::PurgeCall::default());
    // Already on disk before opening: snapshot open, Git apply, local apply,
    // and locked store operations all refuse and leave the store untouched.
    assert!(open_os(&c.path()).is_err());
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(r.result.is_err(), "{r:?}");
    assert_eq!(r.call, trash::PurgeCall::default());
    let r = trash::purge_apply_on(
        OsVfs, &c.path(), &c.req, &local.intent().expect("intent"),
        &pf::owner_claim(&c.req, local.preview.plan_hash, pf::NOW - 5_000),
        &pf::approve(&local), &PurgeOptions::new(pf::NOW),
    );
    assert!(r.is_err(), "{r:?}");
    {
        let mut locked = LockedStore::lock(OsVfs, &c.dir.0, pf::NAME, pf::config()).expect("lock");
        assert!(locked.pending().is_err());
        assert!(locked.discard_pending().is_err());
    }
    assert_eq!(c.pending().as_deref(), Some(b"foreign file".as_slice()));
    fs::remove_file(candidate).expect("remove test fixture");
    assert_eq!(c.dir.files(), before);
}

#[test]
fn kl_ta_git_p1_refuses_wrong_source_wrong_commitment_and_local_confirmations() {
    require_git();
    let c = Case::new("p1-dims");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let before = c.dir.files();

    // Wrong Git source: another repository with the same commit ids.
    let clone = TempRepo::new("p1-dims-clone");
    run_git(&clone.dir, &["fetch", "-q", "--update-head-ok", c.repo.dir.to_str().expect("utf8"), &format!("+{REF}:{REF}")]);
    let mut foreign_git = clone.open();
    let r = apply_git(&c, Drift::default(), &mut foreign_git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(r.result.is_err(), "foreign repo must not land P1: {r:?}");
    assert_eq!(r.call, trash::PurgeCall::default());
    assert_eq!(c.dir.files(), before);

    // Wrong Git source: same tree under a different commit id.
    let mut files = BTreeMap::new();
    files.insert("trust/anchor.vtx".to_owned(), anchor_bytes());
    files.insert("db/notes/s.vtx".to_owned(), dump_bytes("notes", "s", &[git_other(), git_secret()]));
    let twin = c.repo.commit_tree(&[], &files, T0 + 17, "twin tree");
    assert_ne!(twin, c.pin);
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(r.result.is_err(), "twin commit must not land P1: {r:?}");
    assert_eq!(r.call, trash::PurgeCall::default());
    assert_eq!(c.dir.files(), before);
    c.repo.point_at(&c.pin);

    // Wrong commitment: tampered plan hash / report material.
    let mut bad_intent = gp.intent().expect("intent");
    let wrong_plan = cretula::Hash([0x5a; 32]);
    bad_intent.local.plan_hash = wrong_plan;
    let bad_claim = pf::owner_claim(&c.req, wrong_plan, pf::NOW - 5_000);
    let r = trash::purge_apply_git_on(
        OsVfs, &c.path(), &c.req, &bad_intent, &bad_claim, &pf::approve(&gp.local), &mut git, &PurgeOptions::new(pf::NOW),
    );
    assert!(r.result.is_err(), "wrong plan commitment must not land P1: {r:?}");
    assert_eq!(r.call, trash::PurgeCall::default());
    assert_eq!(c.dir.files(), before);

    // Ordinary confirmations signed for the local preview report must not land formal Git P1.
    let local_pv = {
        let snap = open_os(&c.path()).expect("snapshot");
        trash::preview_purge_local_fixture(&snap, &c.req, pf::NOW).expect("local preview")
    };
    let r = trash::purge_apply_git_on(
        OsVfs, &c.path(), &c.req, &gp.intent().expect("intent"), &claim_of(&c, &gp), &pf::approve(&local_pv), &mut git, &PurgeOptions::new(pf::NOW),
    );
    assert!(
        matches!(&r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Confirmations { states, .. })))
            if states.iter().all(|(_, s)| *s == cretula::guard::gate::REPORT_MISMATCH)),
        "local report confirmations must not land Git P1: {r:?}"
    );
    assert_eq!(r.call, trash::PurgeCall::default());
    assert_eq!(c.dir.files(), before);
}

/// Returns every fixed `(Display, Debug)` pair allowed from a Git preview
/// entry (derived strictly from the fixed preview error constants).
fn fixed_preview_error_pairs() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for msg in PREVIEW_INVALID_MESSAGES {
        let e = Error::invalid(msg);
        out.push((e.to_string(), format!("{e:?}")));
    }
    for e in [
        Error::Io(io::Error::other(PREVIEW_IO_MESSAGE)),
        Error::Parse { file: None, line: 0, msg: PREVIEW_PARSE_MESSAGE.to_owned() },
        Error::Corrupt { page: None, what: PREVIEW_CORRUPT_MESSAGE },
        Error::Tampered { what: PREVIEW_TAMPERED_MESSAGE },
        Error::Busy { what: PREVIEW_BUSY_MESSAGE },
        Error::NotRecoverable { reason: PREVIEW_NOT_RECOVERABLE_MESSAGE },
        Error::NotFound,
        Error::Stale,
        Error::Locked,
        Error::SnapshotExpired,
        Error::Purged,
        Error::Truncated,
        Error::Diverged,
        Error::Dirty,
        Error::PurgePending,
    ] {
        out.push((e.to_string(), format!("{e:?}")));
    }
    out
}

fn assert_in_fixed_preview_catalog(err: &Error) {
    let pair = (err.to_string(), format!("{err:?}"));
    let catalog = fixed_preview_error_pairs();
    assert!(
        catalog.contains(&pair),
        "error not in fixed preview catalog: display={:?}, debug={:?}",
        pair.0,
        pair.1
    );
}

/// Preview diagnostics are strictly fixed static strings independent of
/// target values: even when a target value happens to overlap a public fixed
/// diagnostic literal, the returned error keeps its true class, matches the
/// fixed catalog verbatim in both Display and Debug, and is identical to an
/// unrelated random control target value.
#[test]
fn a_diagnostic_holding_a_target_value_is_withheld() {
    require_git();
    let run = |text: &str| -> Error {
        let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(text.to_owned()))]);
        let ry = rec("note", "y", vec![("text", Value::Str("unrelated note".into()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("withheld");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, vec![OriginalField { name: "text".into(), value: text.as_bytes().to_vec(), nonce: NONCE_X }])],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&ry);
        let Err(e) = preview_bound(&mut git, &fixed, &preview, &BTreeSet::new(), BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local }) else {
            panic!("the plan was issued");
        };
        e
    };
    let e_overlap = run("different targets");
    let e_control = run("SYNTHETIC-CONTROL-VALUE-55aa11ee");
    assert!(matches!(e_overlap, Error::Invalid { .. }), "{e_overlap:?}");
    assert_in_fixed_preview_catalog(&e_overlap);
    assert_eq!(e_overlap.to_string(), e_control.to_string());
    assert_eq!(format!("{e_overlap:?}"), format!("{e_control:?}"));
}

/// When the caller omits `PreviewRequest.targets[].original`, the preview
/// still returns fixed static diagnostics from the catalog with true error
/// classification, identical across unrelated target values.
#[test]
fn a_diagnostic_with_empty_request_originals_withholds_record_expanded_values() {
    require_git();
    let control = "SYNTHETIC-CONTROL-VALUE-33dd77bb";

    // Case 1: failure inside `covered` (uncovered copy).
    let run_covered_fail = |secret: &str| -> Error {
        let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(secret.to_owned()))]);
        let path = "db/note/a.vtx";
        let copy_path = "db/note/b.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("empty-orig-covered");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        files.insert(copy_path.into(), format!("unparsed copy containing {secret}\n").into_bytes());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, Vec::new())],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&rx);
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("uncovered copy must fail");
        };
        err
    };
    let e1 = run_covered_fail("trusted source");
    let e1_ctrl = run_covered_fail(control);
    assert!(matches!(e1, Error::Invalid { .. }), "{e1:?}");
    assert_in_fixed_preview_catalog(&e1);
    assert_eq!(e1.to_string(), e1_ctrl.to_string());
    assert_eq!(format!("{e1:?}"), format!("{e1_ctrl:?}"));

    // Case 2: failure in `bound_preview` after `covered` (`OFFLINE_FILENAME` collision).
    let run_output_name_fail = |secret: &str| -> Error {
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![
                ("file", NONCE_X, Value::Str(OFFLINE_FILENAME.to_owned())),
                ("note", NONCE_Y, Value::Str(secret.to_owned())),
            ],
        );
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("empty-orig-output-name");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, Vec::new())],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&rx);
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("output name collision must fail");
        };
        err
    };
    let e2 = run_output_name_fail("output name");
    let e2_ctrl = run_output_name_fail(control);
    assert!(matches!(e2, Error::Invalid { .. }), "{e2:?}");
    assert_in_fixed_preview_catalog(&e2);
    assert_eq!(e2.to_string(), e2_ctrl.to_string());
    assert_eq!(format!("{e2:?}"), format!("{e2_ctrl:?}"));

    // Case 3: failure before `covered` (with or without edits).
    let run_pre_expand = |secret: &str, with_edit: bool| -> Error {
        let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str(secret.to_owned()))]);
        let ry = rec("note", "y", vec![("text", Value::Str("unrelated note".into()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("empty-orig-pre-expand");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let local = local_request(&ry);
        let edits = if with_edit { vec![block_edit(&pin, path, &file, &rx)] } else { Vec::new() };
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, Vec::new())],
            interactions: vec![],
            edits,
            max_replays: 8,
        };
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("expected error");
        };
        err
    };
    for with_edit in [true, false] {
        let e3 = run_pre_expand("different targets", with_edit);
        let e3_ctrl = run_pre_expand(control, with_edit);
        assert!(matches!(e3, Error::Invalid { .. }), "{e3:?}");
        assert_in_fixed_preview_catalog(&e3);
        assert_eq!(e3.to_string(), e3_ctrl.to_string());
        assert_eq!(format!("{e3:?}"), format!("{e3_ctrl:?}"));
    }

    // Case 4: formal fixture entry (`preview_purge_git_fixture`) with empty `original`.
    {
        let c = Case::new("empty-orig-formal");
        let mut git = c.repo.open();
        let snap = open_os(&c.path()).expect("snapshot");
        let mut preview = c.preview.clone();
        preview.targets[0].original.clear();
        let other_req = pf::request(&snap, &git_other(), "purger", "other");
        let Err(err) = preview_purge_git_fixture(&snap, &mut git, &c.fixed, &preview, &BTreeSet::new(), &other_req, pf::NOW) else {
            panic!("target mismatch must fail");
        };
        assert!(matches!(err, Error::Invalid { .. }), "classification changed: {err:?}");
        assert_in_fixed_preview_catalog(&err);
    }
}

/// Target values that collide with English prose words ("the", "withheld",
/// "base", "invalid") never alter the error variant (never fall back to
/// `Error::Stale` or `Error::NotFound`) and produce the exact same fixed
/// catalog Display and Debug as an unrelated control value.
#[test]
fn colliding_withheld_placeholders_never_leak_or_fall_back_to_stale() {
    require_git();
    let nonce_a: [u8; 16] = *b"nonce-a-collide1";
    let nonce_b: [u8; 16] = *b"nonce-b-collide2";
    let nonce_c: [u8; 16] = *b"nonce-c-collide3";

    let run = |vals: [&str; 5], explicit_orig: bool| -> Error {
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![
                ("f1", NONCE_X, Value::Str(vals[0].to_owned())),
                ("f2", NONCE_Y, Value::Str(vals[1].to_owned())),
                ("f3", nonce_a, Value::Str(vals[2].to_owned())),
                ("f4", nonce_b, Value::Str(vals[3].to_owned())),
                ("f5", nonce_c, Value::Str(vals[4].to_owned())),
            ],
        );
        let ry = rec("note", "y", vec![("text", Value::Str("unrelated note".into()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("placeholder-collide");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let local = local_request(&ry);
        let orig = if explicit_orig {
            vec![
                OriginalField { name: "f1".into(), value: vals[0].as_bytes().to_vec(), nonce: NONCE_X },
                OriginalField { name: "f2".into(), value: vals[1].as_bytes().to_vec(), nonce: NONCE_Y },
                OriginalField { name: "f3".into(), value: vals[2].as_bytes().to_vec(), nonce: nonce_a },
                OriginalField { name: "f4".into(), value: vals[3].as_bytes().to_vec(), nonce: nonce_b },
                OriginalField { name: "f5".into(), value: vals[4].as_bytes().to_vec(), nonce: nonce_c },
            ]
        } else {
            Vec::new()
        };
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, orig)],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("expected target mismatch error");
        };
        err
    };

    let ctrl = run(["ctrl-1", "ctrl-2", "ctrl-3", "ctrl-4", "ctrl-5"], false);
    assert!(matches!(ctrl, Error::Invalid { .. }), "{ctrl:?}");
    assert_in_fixed_preview_catalog(&ctrl);

    for explicit in [true, false] {
        let err = run(["the", "withheld", "base", "different targets", "invalid"], explicit);
        assert!(matches!(err, Error::Invalid { .. }), "explicit={explicit}: class changed to {err:?}");
        assert_in_fixed_preview_catalog(&err);
        assert_eq!(err.to_string(), ctrl.to_string());
        assert_eq!(format!("{err:?}"), format!("{ctrl:?}"));
    }
}

/// Uppercase and mixed-case hex encodings of a target field nonce must be
/// treated as nonce leaks in Git previews and never echoed in diagnostics.
#[test]
fn an_uppercase_or_mixed_hex_nonce_in_git_preview_is_refused_and_withheld() {
    require_git();
    let lower: String = NONCE_X.iter().map(|b| format!("{b:02x}")).collect();
    let upper: String = NONCE_X.iter().map(|b| format!("{b:02X}")).collect();
    let mut flip = false;
    let mixed: String = lower
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                flip = !flip;
                if flip { c.to_ascii_uppercase() } else { c }
            } else {
                c
            }
        })
        .collect();
    assert_ne!(upper, lower);
    assert_ne!(mixed, lower);
    assert_ne!(mixed, upper);

    for (label, variant) in [("upper", upper.as_str()), ("mixed", mixed.as_str())] {
        let rx = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("clean value".to_owned()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new(&format!("nonce-hex-{label}"));
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let ref_name = format!("refs/heads/tag-{variant}");
        repo.git(&["update-ref", &ref_name, &pin.to_hex()]);
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, &ref_name, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, Vec::new())],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&rx);
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("{label} hex nonce in ref must be refused");
        };
        assert_in_fixed_preview_catalog(&err);
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.contains(variant), "{label}: leaked in display: {display}");
        assert!(!debug.contains(variant), "{label}: leaked in debug: {debug}");
        assert!(!display.contains(&lower), "{label}: leaked lower in display: {display}");
    }
}

/// Probe values (" ", "invalid", "Invalid { what:", "NotFound", partial
/// originals, empty targets, deleted repo path) must produce the exact same
/// fixed error Display and Debug as an unrelated random control value,
/// preserving the true error class on every public Git preview entry.
#[test]
fn preview_errors_are_fixed_and_independent_of_target_values_and_paths() {
    require_git();
    let control = "SYNTHETIC-CONTROL-VALUE-91a8c3e2";
    let probes = [
        ("space", " "),
        ("invalid", "invalid"),
        ("debug-invalid-prefix", "Invalid { what:"),
        ("not-found-variant", "NotFound"),
        ("different-targets", "different targets"),
        ("withheld-word", "withheld"),
        ("base-word", "base"),
        ("path-like", "synthetic-secret-path-marker"),
    ];

    let run_mismatch = |value: &str, provide_partial_orig: bool| -> Error {
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![
                ("f1", NONCE_X, Value::Str("benign-first".to_owned())),
                ("f2", NONCE_Y, Value::Str(value.to_owned())),
            ],
        );
        let ry = rec("note", "y", vec![("text", Value::Str("unrelated note".into()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new("noninterf");
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, REF, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let orig = if provide_partial_orig {
            vec![OriginalField { name: "f1".into(), value: b"benign-first".to_vec(), nonce: NONCE_X }]
        } else {
            Vec::new()
        };
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, orig)],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&ry);
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("expected target mismatch error");
        };
        err
    };

    let ctrl_err = run_mismatch(control, false);
    assert!(matches!(ctrl_err, Error::Invalid { .. }), "{ctrl_err:?}");
    assert_in_fixed_preview_catalog(&ctrl_err);
    let ctrl_disp = ctrl_err.to_string();
    let ctrl_dbg = format!("{ctrl_err:?}");

    for (label, value) in probes {
        for partial in [false, true] {
            let err = run_mismatch(value, partial);
            assert!(matches!(err, Error::Invalid { .. }), "{label} partial={partial}: class changed to {err:?}");
            assert_in_fixed_preview_catalog(&err);
            assert_eq!(err.to_string(), ctrl_disp, "{label} partial={partial}: display depends on target value");
            assert_eq!(format!("{err:?}"), ctrl_dbg, "{label} partial={partial}: debug depends on target value");
        }
    }

    // Empty `PreviewRequest.targets` must also return a fixed Invalid error
    // rather than leaking or misclassifying.
    {
        let c = Case::new("empty-targets-fixed");
        let mut git = c.repo.open();
        let snap = open_os(&c.path()).expect("snapshot");
        let empty_preview = PreviewRequest {
            targets: Vec::new(),
            interactions: Vec::new(),
            edits: Vec::new(),
            max_replays: 8,
        };
        let Err(err_bound) = preview_bound(
            &mut git,
            &c.fixed,
            &empty_preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &c.req },
        ) else {
            panic!("empty targets must fail");
        };
        assert!(matches!(err_bound, Error::Invalid { .. }), "{err_bound:?}");
        assert_in_fixed_preview_catalog(&err_bound);
        assert_eq!(err_bound.to_string(), ctrl_disp);
        assert_eq!(format!("{err_bound:?}"), ctrl_dbg);

        let Err(err_formal) = cretula::purge_git::preview_purge_git(
            &snap,
            &mut git,
            &c.fixed,
            &empty_preview,
            &BTreeSet::new(),
            &c.req,
        ) else {
            panic!("formal empty targets must fail");
        };
        assert!(matches!(err_formal, Error::Invalid { .. }), "{err_formal:?}");
        assert_in_fixed_preview_catalog(&err_formal);
        assert_eq!(err_formal.to_string(), ctrl_disp);
        assert_eq!(format!("{err_formal:?}"), ctrl_dbg);
    }

    // Deleted Git repository triggers GitError -> Error::Io on `preview`,
    // `preview_covered`, `preview_bound`, and `preview_purge_git_fixture`:
    // every entry must preserve Error::Io with fixed Display/Debug carrying
    // no path or Git subprocess text, identical across different repo labels.
    let run_deleted_io = |repo_label: &str| -> [(String, String); 4] {
        let c = Case::new(repo_label);
        let mut git = c.repo.open();
        let snap = open_os(&c.path()).expect("snapshot");
        fs::remove_dir_all(&c.repo.dir).expect("remove repo");

        let e_prev = cretula::purge_git::preview(&mut git, &c.fixed, &c.preview).expect_err("preview io");
        assert!(matches!(e_prev, Error::Io(_)), "preview: {e_prev:?}");
        assert_in_fixed_preview_catalog(&e_prev);
        let e_cov = cretula::purge_git::preview_covered(&mut git, &c.fixed, &c.preview, &BTreeSet::new()).expect_err("covered io");
        assert!(matches!(e_cov, Error::Io(_)), "covered: {e_cov:?}");
        assert_in_fixed_preview_catalog(&e_cov);
        let Err(e_bound) = preview_bound(
            &mut git,
            &c.fixed,
            &c.preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &c.req },
        ) else {
            panic!("bound io");
        };
        assert!(matches!(e_bound, Error::Io(_)), "bound: {e_bound:?}");
        assert_in_fixed_preview_catalog(&e_bound);
        let Err(e_formal) = preview_purge_git_fixture(&snap, &mut git, &c.fixed, &c.preview, &BTreeSet::new(), &c.req, pf::NOW) else {
            panic!("formal io");
        };
        assert!(matches!(e_formal, Error::Io(_)), "formal: {e_formal:?}");
        assert_in_fixed_preview_catalog(&e_formal);

        [e_prev, e_cov, e_bound, e_formal].map(|e| (e.to_string(), format!("{e:?}")))
    };

    let io_a = run_deleted_io("synthetic-secret-path-marker-a");
    let io_b = run_deleted_io("unrelated-control-repo-b");
    assert_eq!(io_a, io_b, "Io error must be independent of repository path");
    for (disp, dbg) in &io_a {
        assert_eq!(disp, "i/o error: git-preview-io");
        assert_eq!(dbg, "Io(Custom { kind: Other, error: \"git-preview-io\" })");
    }
}

/// Base64, URL-safe Base64, b64: prefix, UUID, and separated / 0x-prefixed hex
/// encodings of a target nonce must all be refused by Git preview without
/// echoing dynamic text.
#[test]
fn encoded_nonce_variants_in_git_preview_ref_are_refused_with_fixed_error() {
    require_git();
    let nonce: [u8; 16] = [0x00, 0x0f, 0x80, 0x00, 0x0f, 0xc0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa];
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let std_b64 = cretula::base64::encode(&nonce);
    assert!(std_b64.contains('+') && std_b64.contains('/') && !std_b64.contains("//"), "{std_b64}");
    let url_b64 = std_b64.replace('+', "-").replace('/', "_").trim_end_matches('=').to_owned();
    let uuid = format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]);
    let dash_0x = nonce.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join("-");

    let cases = [
        ("std-b64", format!("refs/heads/tag-{std_b64}")),
        ("url-b64", format!("refs/heads/tag-{url_b64}")),
        ("uuid", format!("refs/heads/tag-{uuid}")),
        ("0x-dash", format!("refs/heads/tag-{dash_0x}")),
    ];

    for (label, ref_name) in cases {
        let rx = rec_with_nonce("note", "x", vec![("text", nonce, Value::Str("clean value".to_owned()))]);
        let path = "db/note/a.vtx";
        let file = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let repo = TempRepo::new(&format!("nonce-enc-{label}"));
        let mut files = BTreeMap::new();
        files.insert("trust/anchor.vtx".into(), anchor_bytes());
        files.insert(path.into(), file.clone());
        let pin = repo.commit_tree(&[], &files, T0, "c0");
        repo.git(&["update-ref", &ref_name, &pin.to_hex()]);
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, &ref_name, ci_common::genesis(), (T0 + 100) * 1000).expect("pin");
        let preview = PreviewRequest {
            targets: vec![target_of(&rx, Vec::new())],
            interactions: vec![],
            edits: vec![block_edit(&pin, path, &file, &rx)],
            max_replays: 8,
        };
        let local = local_request(&rx);
        let Err(err) = preview_bound(
            &mut git,
            &fixed,
            &preview,
            &BTreeSet::new(),
            BoundLocal { store_uuid: pf::UUID, plan_hash: LOCAL_PLAN, request: &local },
        ) else {
            panic!("{label}: encoded nonce in ref must be refused");
        };
        // The covered check's own fixed reason now reaches the caller with
        // its class kept (it is no longer folded into the generic text).
        assert_in_fixed_preview_catalog(&err);
        assert_eq!(err.to_string(), "invalid: the bound source or keep position echoed a masked value or nonce", "{label}");
        assert_eq!(
            format!("{err:?}"),
            "Invalid { what: \"the bound source or keep position echoed a masked value or nonce\" }",
            "{label}"
        );
    }
}

/// The candidate is synced, then the check of its bytes fails and the file
/// stays. The receipt says this call wrote it and did not rename it.
#[test]
fn a_git_candidate_kept_after_a_failed_image_check_was_written() {
    require_git();
    let c = Case::new("image-kept");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let vfs = Drift::default();
    vfs.set(|p| p.change_on_readonly_open = 1);
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(matches!(r.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, .. })), "{:?}", r.result);
    assert!(r.call.p1 && r.call.rewritten && !r.call.renamed, "the synced candidate was not renamed: {:?}", r.call);
    assert!(c.pending().is_some_and(|b| b.ends_with(b"swapped")), "the candidate is kept");
}

/// The candidate is synced, then removing the old index fails. A Git purge
/// keeps the candidate. The receipt says this call wrote it and did not
/// rename it.
#[test]
fn a_git_candidate_kept_when_index_removal_fails_was_written() {
    require_git();
    let c = Case::new("vidx-kept");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let vfs = Drift::default();
    vfs.set(|p| p.fail_vidx_remove = true);
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(matches!(r.result, Ok(PurgeProgress::Masked { phase: PendingPhase::Rewriting, .. })), "{:?}", r.result);
    assert!(r.call.p1 && r.call.rewritten && !r.call.renamed, "the synced candidate was not renamed: {:?}", r.call);
    let pending = c.pending().expect("the candidate is kept");
    let vlog = fs::read(c.dir.0.join(format!("{}.vlog", pf::NAME))).expect("store file");
    assert!(vlog != pending, "the store file was not replaced by the candidate");
}

// ---------------------------------------------------------------- Mythos 0.2 C-2

/// The owner's release of `c`'s Git promise, signed with `key` as `actor`.
fn release_by(c: &Case, binding: &GitBinding, actor: &str, kind: &str, key: u8) -> SignedClaim {
    pf::claim_by(&c.req, binding.release_subject().expect("release subject"), pf::NOW - 5_000, actor, kind, key)
}

fn release(c: &Case, claim: &SignedClaim) -> PurgeReceipt<GitPurgeStop> {
    trash::purge_release_git_on(OsVfs, &c.path(), None, claim, &PurgeOptions::new(pf::NOW))
}

/// Mythos C-2: the repository moves after P1 with the new file kept. The
/// Git resume stays Stale even with the pin restored there, and no other
/// entry may finish the purge. A release by a maintainer, one that names
/// the owner but is signed with a key the trust view does not let sign for
/// the owner, the claim P1 accepted, or a claim of another purpose is
/// refused with nothing
/// written; the owner's release finishes the purge once without reading
/// Git, and the receipt says the Git side was not handled.
#[test]
fn mythos_c2_a_moved_repository_is_released_by_the_owner_only() {
    require_git();
    let c = Case::new("release");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let vfs = Drift::default();
    vfs.set(|p| p.on_pending_sync = Some((c.repo.dir.clone(), c.other.to_hex())));
    let r = apply_git(&c, vfs, &mut git, &gp, &PurgeOptions::new(pf::NOW));
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "{:?}", r.result);
    let p1_head = r.call.head.expect("the Rewriting commit's head").commit;
    let left = c.pending().expect("the synced new file is kept");
    drop(git);
    let moved = c.repo.dir.with_extension("moved");
    fs::rename(&c.repo.dir, &moved).expect("move");
    run_git(&moved, &["update-ref", REF, &c.pin.to_hex()]);
    let mut git = Git::open(&moved).expect("open the moved repository");
    let r = resume_git(&c, &mut git, &binding, None);
    assert!(source_stale(&r.result, PendingPhase::Rewriting), "a moved repository never checks out: {:?}", r.result);
    assert!(c.pending().as_deref() == Some(left.as_slice()), "kept");
    drop(git);
    for (claim, what) in [
        (release_by(&c, &binding, "maintainer", "purge", ci_common::MNT), "a maintainer"),
        // Every field says owner; only the trust view refuses the key.
        (release_by(&c, &binding, "owner", "purge", ci_common::MNT), "the owner's name on a maintainer key"),
        (claim_of(&c, &gp), "the claim P1 accepted"),
        (release_by(&c, &binding, "owner", "confirm", ci_common::OWN), "another purpose"),
    ] {
        let r = release(&c, &claim);
        assert!(
            matches!(r.result, Err(GitPurgeStop::Purge(PurgeStop::Refused(PurgeRefusal::Authorization(_))))),
            "{what}: {:?}",
            r.result
        );
        assert_eq!(r.call, trash::PurgeCall::default(), "{what}");
        assert!(c.pending().as_deref() == Some(left.as_slice()), "{what}: the pending file is kept");
    }
    let done = release(&c, &release_by(&c, &binding, "owner", "purge", ci_common::OWN));
    assert!(matches!(done.result, Ok(PurgeProgress::Done { generation: 1, wrote: true, .. })), "{:?}", done.result);
    assert!(done.call.git_released && done.call.renamed, "{:?}", done.call);
    fs::rename(&moved, &c.repo.dir).expect("move back");
    let mut git = c.repo.open();
    finished_once(&c, &mut git, &binding, p1_head, "release");
}

/// Mythos C-2: a purge left `Masked` by a drift before its new file is
/// finished by the owner's release from its credential; the repository is
/// neither read nor changed (its ref stays where the drift left it).
#[test]
fn mythos_c2_a_release_finishes_a_masked_purge_from_its_credential() {
    require_git();
    let c = Case::new("release-masked");
    let mut git = c.repo.open();
    let gp = c.preview_of(&mut git, &c.req);
    let binding = gp.plan().binding().clone();
    let (dir, other_hex) = (c.repo.dir.clone(), c.other.to_hex());
    let after_p1 = move |p: PurgePoint| {
        if p == PurgePoint::AfterP1 {
            run_git(&dir, &["update-ref", REF, &other_hex]);
        }
        Ok(())
    };
    let r = apply_git(&c, Drift::default(), &mut git, &gp, &PurgeOptions { fail_at: Some(&after_p1), ..PurgeOptions::new(pf::NOW) });
    assert!(source_stale(&r.result, PendingPhase::Masked), "{:?}", r.result);
    let p1_head = c.head();
    let done = release(&c, &release_by(&c, &binding, "owner", "purge", ci_common::OWN));
    assert!(matches!(done.result, Ok(PurgeProgress::Done { generation: 1, .. })), "{:?}", done.result);
    assert!(done.call.git_released && done.call.rewritten && done.call.renamed, "{:?}", done.call);
    assert_eq!(c.repo.git_text(&["rev-parse", REF], None, None), c.other.to_hex(), "the ref is where the drift left it");
    finished_once(&c, &mut git, &binding, p1_head, "release-masked");
}