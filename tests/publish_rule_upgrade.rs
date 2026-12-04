// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A formal release made under `e8-step-9`, continued under the rule in
//! force. `tests/publish_rule_upgrade/` holds two real releases built by the
//! `e8-step-9` engine (the ignored `emit_fixture` below, run on that
//! engine): for each, the Git history as a bundle, the trust file and the
//! sealed pack of the release, and the publish floor and line files the
//! build left. In `purge` the released commit carries an unsigned `purge`
//! claim, which `e8-step-9` did not recognize.
//!
//! Under the rule in force, a clean successor of the old release gets a
//! ticket under the new configuration digest that continues the old
//! release head, and the floor moves; the successor of the release whose
//! history holds the unresolved `purge` is refused, with no output and the
//! floor files as they were. Every key is a fixed test seed and is test
//! only.

#![cfg(unix)]
#![allow(dead_code)]

mod ci_common;
mod e4_common;
mod replay_common;
mod e6b_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ci_common::{Edit, Line, hdr, insert_step};
use cretula::Hash;
use cretula::build::{FormalRequest, build_from_git, line_file};
use cretula::ce::Value;
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::frozen::source::PublishedRecord;
use cretula::frozen_profile::ReleaseProfile;
use cretula::gitsrc::{Git, Oid};
use cretula::hash::sha256::sha256;
use cretula::replay::{self, PendingKind};
use cretula::storage::ReadStore;
use cretula::systables::SystemRecord;
use e6b_support::*;
use replay_common::{T0, edit, header_file};

const OUT_VAR: &str = "PUBLISH_RULE_FIXTURE_OUT";

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn tmp(tag: &str) -> Tmp {
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("publish-rule-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("tmp");
    Tmp(dir)
}

fn git(dir: &Path, args: &[&str]) -> Vec<u8> {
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
    out.stdout
}

fn profile() -> ReleaseProfile {
    db_profile(&["w"], &[], &[])
}

/// The unsigned `purge` of the note `a00000` that `A` brings.
fn unsigned_purge() -> SignedClaim {
    let target = ci_common::note("a00000", 1);
    let list = Value::List(vec![Value::List(vec![
        Value::Str(target.table.clone()),
        Value::Str(target.id.clone()),
        Value::Bytes(target.hash().expect("hash").0.to_vec()),
    ])]);
    SignedClaim {
        sig: None,
        claim: Claim {
            kind: "purge".to_owned(),
            subject: Subject::Change(Hash(sha256(b"publish-rule-upgrade"))),
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: vec![("reason".to_owned(), Value::Str("privacy".into())), ("targets".to_owned(), list)],
            session: Hash(sha256(b"publish-rule-upgrade/session")),
            supersedes: None,
        },
    }
}

/// ada's step that brings the claim `c`, declared in its header.
fn claim_step(c: &SignedClaim) -> Vec<Edit> {
    let cid = c.claim.id().expect("id").to_hex();
    let mut i = 0u32;
    let rec = c
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&sha256(format!("claim/{cid}/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("claim record");
    let (scope, name) = cretula::systables::session_bucket(&c.claim.session);
    vec![
        edit(header_file(&hdr("ada", "p", &[("_claims".to_owned(), cid)], &[], None))),
        edit((format!("db/_claims/{scope}/{name}.vtx"), replay_common::file("_claims", &scope, &[rec]))),
    ]
}

/// `G` (anchor chain and profile), `A` (two notes), `R` (the released
/// commit: one more note, or the unsigned `purge`), and `C` after it.
fn history(with_purge: bool) -> Line {
    let p = profile();
    let mut line = Line::new(&root_with(&p));
    line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
    if with_purge {
        line.push_confirmed("R", "A", T0 + 20, &claim_step(&unsigned_purge()), 40);
    } else {
        line.push("R", "A", T0 + 20, &insert_step("ada", "r", 1));
    }
    line.push("C", "R", T0 + 30, &insert_step("ada", "c", 1));
    line
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// Writes the fixture of one case into `out`: the release of `R` as the
/// first release of a publisher, made by the engine this runs on.
fn emit(case: &str, with_purge: bool, out: &Path) {
    let p = profile();
    let repo = history(with_purge).materialize();
    let dir = tmp(&format!("emit-{case}"));
    let fl = fleet(&p);
    let signed = agreed_on(&repo, "R", None, &fl.floor, &dir.0, &spec(&p)).expect("agreed");
    let (seal, pack) = seal_pack(&signed, &fl.dev, &fl.inputs).expect("sealed");
    let trust = trust_of(&fl.dev, &seal);
    PublishedRecord::open(&device_cfg(), trust.clone(), Some(pack.clone()), &fl.inputs).expect("the release opens");
    let line = line_file(&fl.floor).expect("line name");
    fs::write(out.join(format!("{case}.trust")), &trust).expect("trust");
    fs::write(out.join(format!("{case}.pack")), &pack).expect("pack");
    fs::write(out.join(format!("{case}.floor")), fs::read(&fl.floor).expect("floor")).expect("floor");
    fs::write(out.join(format!("{case}.line")), fs::read(&line).expect("line")).expect("line");
    let bundle = out.join(format!("{case}.bundle"));
    let _ = fs::remove_file(&bundle);
    git(&repo.dir, &["bundle", "create", bundle.to_str().expect("path"), "--all"]);
    let names = format!(
        "R {}\nC {}\nconfig {}\nfloor {}\nline {}\n",
        repo.hex("R"),
        repo.hex("C"),
        hex(&replay::formal_config_digest().0),
        fl.floor.file_name().and_then(|n| n.to_str()).expect("floor name"),
        line.file_name().and_then(|n| n.to_str()).expect("line name"),
    );
    fs::write(out.join(format!("{case}.txt")), names).expect("names");
}

/// Writes the fixture into the directory `PUBLISH_RULE_FIXTURE_OUT` names.
/// Run it on the engine of the rule the fixture is for (`e8-step-9`):
/// `PUBLISH_RULE_FIXTURE_OUT=<dir> cargo test --release --features raw,admin
/// --test publish_rule_upgrade -- --ignored emit_fixture`.
#[test]
#[ignore = "writes the fixture; run on the engine of the rule it names"]
fn emit_fixture() {
    let Some(out) = std::env::var_os(OUT_VAR) else { return };
    let out = PathBuf::from(out);
    fs::create_dir_all(&out).expect("out");
    emit("clean", false, &out);
    emit("purge", true, &out);
}

/// One case of the fixture, unpacked into a directory of its own.
struct Case {
    dir: Tmp,
    repo: PathBuf,
    record: PublishedRecord,
    floor: PathBuf,
    line: PathBuf,
    released: Oid,
    next: Oid,
    config: Hash,
}

fn load(case: &str) -> Case {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("publish_rule_upgrade");
    let read = |ext: &str| fs::read(base.join(format!("{case}.{ext}"))).unwrap_or_else(|e| panic!("{case}.{ext}: {e}"));
    let names = String::from_utf8(read("txt")).expect("names");
    let field = |k: &str| {
        names.lines().find_map(|l| l.strip_prefix(&format!("{k} "))).unwrap_or_else(|| panic!("{case}: no {k}")).to_owned()
    };
    let dir = tmp(&format!("load-{case}"));
    let repo = dir.0.join("repo");
    fs::create_dir_all(&repo).expect("repo");
    git(&repo, &["init", "-q", "--object-format=sha1", "-b", "main"]);
    let bundle = base.join(format!("{case}.bundle"));
    git(&repo, &["fetch", "-q", bundle.to_str().expect("path"), "refs/heads/*:refs/heads/*"]);
    let floor = dir.0.join(field("floor"));
    let line = dir.0.join(field("line"));
    assert_eq!(line_file(&floor).expect("line name"), line, "{case}: the line file stands beside its floor");
    fs::write(&floor, read("floor")).expect("floor");
    fs::write(&line, read("line")).expect("line");
    let record = PublishedRecord::open(&device_cfg(), read("trust"), Some(read("pack")), &inputs_of(&profile())).expect("the old release opens");
    let mut config = [0u8; 32];
    config.copy_from_slice(&unhex(&field("config")));
    Case {
        record,
        floor,
        line,
        released: Oid::from_hex(&field("R")).expect("R"),
        next: Oid::from_hex(&field("C")).expect("C"),
        config: Hash(config),
        repo,
        dir,
    }
}

/// The configuration digest a formal replay under the step rule `rule`
/// stores.
fn digest_of(rule: &[u8]) -> Hash {
    let mut pre = replay::DOMAIN_REPLAY_CONFIG.to_vec();
    pre.extend_from_slice(&cretula::j1_state::RULE_VERSION.to_be_bytes());
    pre.extend_from_slice(&replay::default_policy().0);
    pre.extend_from_slice(b"step\0");
    pre.extend_from_slice(rule);
    Hash(sha256(&pre))
}

#[test]
fn the_fixture_was_built_under_e8_step_9() {
    assert_eq!(digest_of(b"e8-step-11"), replay::formal_config_digest(), "the formula is the engine's");
    for case in ["clean", "purge"] {
        let c = load(case);
        assert_eq!(c.config, digest_of(b"e8-step-9"), "{case}");
        assert_ne!(c.config, replay::formal_config_digest(), "{case}");
        assert!(c.record.last().is_some(), "{case}: a record with a release");
    }
}

/// The clean successor of the old release: a ticket under the new digest
/// that binds the old release head, the output in place, the floor moved.
#[test]
fn a_clean_successor_of_an_e8_step_9_release_gets_a_ticket_under_the_new_rule() {
    let c = load("clean");
    let out = c.dir.0.join("next.out");
    let floor_before = fs::read(&c.floor).expect("floor");
    let (ticket, body) = build_from_git(
        &FormalRequest { repo: &c.repo, oid: &c.next, main: &c.next, record: &c.record, floor: &c.floor, out: &out, now_ms: 1 },
        &spec(&profile()),
    )
    .expect("the successor builds");
    assert_eq!(ticket.config(), replay::formal_config_digest(), "the ticket is of the rule in force");
    assert_ne!(ticket.config(), c.config);
    assert_eq!(ticket.release(), c.record.bundle().release_head(), "it continues the old release head");
    assert_eq!(ticket.previous(), Some(c.released.as_bytes()), "after the released commit");
    assert!(out.exists() && !body.body().is_empty());
    assert_ne!(fs::read(&c.floor).expect("floor"), floor_before, "the floor moved to the build");
}

/// The successor of the release whose history holds the unsigned `purge`:
/// the new rule holds it (`PurgeHeld`), so no ticket, no output, and the
/// floor and line files stay as they were.
#[test]
fn a_successor_of_a_release_with_an_unresolved_purge_is_refused_and_moves_nothing() {
    let c = load("purge");
    let mut b = cretula::storage::mem::MemBackend::new(cretula::j1_ci::backend_config(ci_common::genesis())).expect("mem");
    let mut src = Git::open(&c.repo).expect("git");
    replay::load_git(&mut b, &mut src, &c.next.to_hex(), &replay::formal_options(1)).expect("replay");
    let open = replay::open_pending(&*b.snapshot().expect("s")).expect("open");
    assert_eq!(open.iter().filter(|p| p.kind == PendingKind::PurgeHeld).count(), 1, "the new rule holds the old purge");
    let out = c.dir.0.join("next.out");
    let (floor_before, line_before) = (fs::read(&c.floor).expect("floor"), fs::read(&c.line).expect("line"));
    let got = build_from_git(
        &FormalRequest { repo: &c.repo, oid: &c.next, main: &c.next, record: &c.record, floor: &c.floor, out: &out, now_ms: 1 },
        &spec(&profile()),
    );
    let err = got.expect_err("refused");
    assert!(matches!(&err, cretula::Error::Invalid { what } if what.contains("refused the ticket")), "{err:?}");
    assert!(!out.exists(), "nothing lands");
    assert_eq!(fs::read(&c.floor).expect("floor"), floor_before, "the floor does not move");
    assert_eq!(fs::read(&c.line).expect("line"), line_before, "nor the line file");
}
