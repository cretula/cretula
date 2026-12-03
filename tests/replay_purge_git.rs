// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A Git purge plan bound over a history that already holds an owner
//! `purge` (the claim and the row's deletion in one commit), under
//! `e8-step-10`. The cold replay the binding repeats masks that earlier
//! target, and the preview and its binding are the same on every run. Every
//! key is a fixed test seed and is test only.

#![cfg(all(unix, feature = "store", feature = "admin", feature = "raw"))]

mod ci_common;
mod e4_common;
mod replay_common;

use std::collections::BTreeSet;
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::gitsrc::{Git, Oid};
use cretula::hash::sha256::sha256;
use cretula::purge_git::{
    BoundGitPlan, BoundLocal, FixedSource, PreviewRequest, Replacement, TargetEdit, cold_steps, preview_bound,
};
use cretula::purge_plan::{MaskedField, OriginalField, PlanClass, PurgeTarget, TargetKey, TargetScope};
use cretula::record::Record;
use cretula::replay::{self, PendingKind};
use cretula::session::SessionKind;
use cretula::systables::SystemRecord;
use cretula::trash::{PurgeOption, PurgeRequest};
use cretula::vtx;

use ci_common::{Line, OWN, genesis, hdr, keys_of};
use replay_common::{T0, at, edit, header_file, path_of};

const REF: &str = "refs/heads/main";
const SECRET: &str = "zq-replay-git-purge-73";
const LOCAL_PLAN: Hash = Hash([0x31; 32]);

fn secret() -> Record {
    ci_common::record("notes", "secret", vec![("name", Value::Str(SECRET.into()))])
}

fn other() -> Record {
    ci_common::record("notes", "other", vec![("name", Value::Str("ann-other-73".into()))])
}

fn old() -> Record {
    ci_common::record("notes", "old", vec![("name", Value::Str("zq-replay-old-74".into()))])
}

fn owner_purge(r: &Record) -> SignedClaim {
    let list = Value::List(vec![Value::List(vec![
        Value::Str(r.table.clone()),
        Value::Str(r.id.clone()),
        Value::Bytes(r.hash().expect("hash").0.to_vec()),
    ])]);
    ci_common::signed_claim(
        Claim {
            kind: "purge".to_owned(),
            subject: Subject::Change(Hash(sha256(b"git-case"))),
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: vec![("reason".to_owned(), Value::Str("privacy".into())), ("targets".to_owned(), list)],
            session: Hash(sha256(b"replay-purge-git")),
            supersedes: None,
        },
        OWN,
    )
}

fn claim_file(c: &SignedClaim) -> (String, Option<Vec<u8>>) {
    let tag = c.claim.id().expect("id").to_hex();
    let mut i = 0u32;
    let rec = c
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("claim record");
    let (scope, name) = cretula::systables::session_bucket(&c.claim.session);
    (format!("db/_claims/{scope}/{name}.vtx"), Some(replay_common::file("_claims", &scope, &[rec])))
}

fn block_edit(commit: &Oid, path: &str, file_bytes: &[u8], target: &Record) -> TargetEdit {
    let record_hash = target.hash().expect("hash");
    let parsed = vtx::parse_bytes(file_bytes).expect("parse");
    let mut records = parsed.records.clone();
    let idx = records.iter().position(|r| r.id() == target.id).expect("record present");
    let m = target.mask().expect("mask");
    records[idx] = vtx::Record::Masked {
        id: target.id.clone(),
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
    let original = range(file_bytes, format!("\nrecord {}\n", target.id));
    let block = range(&rewritten, format!("\nmasked {} ", target.id));
    TargetEdit {
        target: TargetKey { table: target.table.clone(), id: target.id.clone(), record_hash },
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

fn local_request(rec: &Record) -> PurgeRequest {
    let mut header = hdr("purger", "git73", &[], &[], None);
    header.kind = SessionKind::Maintenance;
    let mut i = 0u8;
    let hrec = header
        .to_record(&mut || {
            i += 1;
            Ok([0x73, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i])
        })
        .expect("header record");
    PurgeRequest {
        targets: vec![cretula::trash::PurgeTarget { table: rec.table.clone(), id: rec.id.clone(), version: rec.hash().expect("hash") }],
        fields: vec!["name".to_owned()],
        reason: "privacy".to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header: hrec,
    }
}

fn bind(git: &mut Git, fixed: &FixedSource, request: &PreviewRequest, local: &PurgeRequest) -> BoundGitPlan {
    preview_bound(git, fixed, request, &BTreeSet::new(), BoundLocal { store_uuid: [0x73; 16], plan_hash: LOCAL_PLAN, request: local })
        .expect("bound preview")
}

/// The plan of `secret` in `db/notes/d.vtx` (added at `D`, unchanged at the
/// pin `Q`), bound twice; `Q` also brings the owner's `purge` of `old` and
/// deletes its file when `with_purge`, else only deletes the file.
fn plan(with_purge: bool) -> (BoundGitPlan, BoundGitPlan) {
    let (s, o, x) = (secret(), other(), old());
    let p = owner_purge(&x);
    let mut line = Line::new(&[]);
    let first = vec![
        edit(header_file(&hdr("ada", "d", &keys_of(&[o.clone(), s.clone(), x.clone()]), &[], None))),
        edit(at("notes", "d", &[o.clone(), s.clone()])),
        edit(at("notes", "o", std::slice::from_ref(&x))),
    ];
    line.push("D", "G", T0 + 10, &first);
    let mut q = vec![(path_of("notes", "o"), None)];
    if with_purge {
        q.push(claim_file(&p));
    }
    line.push("Q", "D", T0 + 20, &q);
    let repo = line.materialize();
    let pin_hex = repo.hex("Q");
    let out = Command::new("git")
        .arg("-C")
        .arg(&repo.dir)
        .args(["update-ref", REF, &pin_hex])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .output()
        .expect("git");
    assert!(out.status.success());
    let (pin, d) = (Oid::from_hex(&pin_hex).expect("pin"), Oid::from_hex(&repo.hex("D")).expect("D"));
    let mut git = Git::open(&repo.dir).expect("git");
    let fixed = FixedSource::pin_ref(&mut git, REF, genesis(), (T0 + 100) * 1000).expect("pin");
    assert_eq!(fixed.config_digest(), replay::formal_config_digest(), "the binding's digest is the rule in force");

    // The cold replay the binding repeats, twice: the same steps; with the
    // earlier purge its target is masked at the pin and nothing is held.
    let steps = cold_steps(&mut git, &fixed).expect("cold");
    let again = cold_steps(&mut git, &fixed).expect("cold again");
    let ids = |v: &[cretula::purge_git::ColdStep]| v.iter().map(|c| (c.git.oid.clone(), c.report.replay_id)).collect::<Vec<_>>();
    assert_eq!(ids(&steps), ids(&again), "the cold replay is deterministic");
    let last = steps.last().expect("steps");
    assert_eq!(last.git.oid.as_slice(), pin.as_bytes());
    assert_eq!(last.report.masked.contains(&x.hash().expect("hash")), with_purge, "the earlier purge masks under the formal replay");
    assert!(last.open.iter().all(|e| e.kind != PendingKind::PurgeHeld), "nothing held");

    let file = at("notes", "d", &[o.clone(), s.clone()]).1;
    let nonce = s.fields.iter().find(|f| f.name == "name").expect("name").nonce;
    let m = s.mask().expect("mask");
    let target = PurgeTarget {
        table: s.table.clone(),
        id: s.id.clone(),
        record_hash: s.hash().expect("hash"),
        scope: TargetScope::InPromise,
        touches: vec![1, 2],
        masked: m.fields.into_iter().map(|(name, commitment)| MaskedField { name, commitment }).collect(),
        original: vec![OriginalField { name: "name".into(), value: SECRET.as_bytes().to_vec(), nonce }],
    };
    let path = path_of("notes", "d");
    let request = PreviewRequest {
        targets: vec![target],
        interactions: vec![],
        edits: vec![block_edit(&d, &path, &file, &s), block_edit(&pin, &path, &file, &s)],
        max_replays: 8,
    };
    let local = local_request(&s);
    let a = bind(&mut git, &fixed, &request, &local);
    let b = bind(&mut git, &fixed, &request, &local);
    (a, b)
}

/// With an owner `purge` already in the history, the bound preview and its
/// binding are the same on every run, and the plan's comparison is the one
/// the same history without that purge gives (the purge masks only its own
/// target; the D0 policy of the fixture refuses either way at the grade
/// root of the step that adds the target).
#[test]
fn a_git_purge_plan_over_a_history_with_an_earlier_purge_is_consistent() {
    let (a, b) = plan(true);
    assert_eq!(a.diagnostic(), b.diagnostic());
    assert_eq!(a.history_summary(), b.history_summary());
    assert_eq!(a.binding().plan_hash().expect("hash"), b.binding().plan_hash().expect("hash"));
    assert!(a.binding() == b.binding(), "one binding");
    let (plain, _) = plan(false);
    assert_eq!(a.diagnostic().class, plain.diagnostic().class, "{:?} {:?}", a.diagnostic(), plain.diagnostic());
    assert_eq!(a.diagnostic().first, plain.diagnostic().first);
    assert_eq!(a.diagnostic().history_differences, plain.diagnostic().history_differences);
    assert_ne!(a.diagnostic().class, PlanClass::Same, "the fixture's D0 policy refuses (grade root), as without the purge");
}