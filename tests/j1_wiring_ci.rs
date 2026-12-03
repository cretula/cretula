// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! CI entries on real Git histories with an anchor and signed sessions,
//! the formal publish ticket, the header genesis of grading and the
//! publish gate, and the CI arms of the grant rules.
//!
//! Every history is built in memory and written to a throw-away Git
//! repository with `git fast-import`. Nothing is pushed.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod replay_common;

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::gitsrc::{Git, Oid};
use cretula::grade::{self, Status};
use cretula::hashing::write_nodes;
use cretula::j1_ci::{self, CheckOutcome, CheckRequest, CompareRequest, CompareStatus, PublishRequest, RefreshError};
use cretula::j1_git::{self, Cause, Role};
use cretula::j1_state::{self, AnchorLeaf, GateKey, ObjectCode};
use cretula::j1_step::{GateView, StepPolicy};
use cretula::replay::{self, PendingKind, StepRule};
use cretula::storage::mem::MemBackend;
#[allow(unused_imports)]
use cretula::storage::BackendRead;
use cretula::systables::SystemRecord;
use cretula::storage::{Backend, ReadStore, Durability, ObjKind, SpaceBudget, WriteClass};

use ci_common::{
    ADA, Edit, Line, MNT, OWN, Repo, STRANGER, broken_anchor_edit, genesis, genesis_statement, grant, grant_step, hdr,
    insert_step, keys_of, notes, notes_step,
};
use replay_common::{T0, at, edit, header_file};

/// The candidate's `--now-ms`: well after every Git time of the fixtures.
const NOW: i64 = (T0 + 1_000) * 1000;

fn oid(repo: &Repo, name: &str) -> Oid {
    Oid::from_hex(&repo.hex(name)).expect("oid")
}

fn check_at(repo: &Repo, store: Option<&Path>, now_ms: i64) -> CheckOutcome {
    let (b, h, m) = (oid(repo, "B"), oid(repo, "H"), oid(repo, "M"));
    j1_ci::check(&CheckRequest {
        repo: &repo.dir,
        base: &b,
        head: &h,
        merge: &m,
        now_ms,
        genesis: genesis(),
        store,
    })
}

fn check(repo: &Repo, store: Option<&Path>) -> CheckOutcome {
    check_at(repo, store, NOW)
}

/// Exit and outer reasons of an outcome, as the verdict writes them.
fn outer(got: &CheckOutcome) -> (u8, Vec<String>) {
    j1_git::outer(&got.causes)
}

/// `G` (anchor, root header, `g_extra`), `B` = `G` + `b_edits` (or a clean
/// step of ada), `H` = `G` + `h_edits`, `M` = the merge of `B` and `H`.
fn arm(g_extra: &[Edit], b_edits: Option<Vec<Edit>>, h_edits: &[Edit]) -> Line {
    let mut line = Line::new(g_extra);
    line.push("B", "G", T0 + 10, &b_edits.unwrap_or_else(|| insert_step("ada", "b", 3)));
    line.push("H", "G", T0 + 20, h_edits);
    line.merge("M", "B", "H", T0 + 30, h_edits);
    line
}

/// A refreshed baseline store file at `B`.
fn baseline(repo: &Repo) -> PathBuf {
    let file = repo.scratch("store.vlog");
    j1_ci::refresh(&repo.dir, &oid(repo, "B"), &file, NOW, genesis()).expect("refresh B");
    file
}

fn cleanup(file: &Path) {
    if let Some(d) = file.parent() {
        let _ = fs::remove_dir_all(d);
    }
}

/// The hit (exact `B` store) and the cold path agree; returns the hit.
fn judged(line: &Line) -> CheckOutcome {
    let repo = line.materialize();
    let file = baseline(&repo);
    let hit = check(&repo, Some(&file));
    let cold = check(&repo, None);
    cleanup(&file);
    assert!(hit.compared, "the exact store is a hit: {:?}", hit.causes);
    assert!(cold.cold && !cold.compared);
    assert_eq!(hit.judgment, cold.judgment, "hit and cold judge the same candidate");
    assert_eq!(hit.causes, cold.causes);
    assert_eq!(hit.new_blocking, cold.new_blocking);
    hit
}

/// The kinds of `entries`, each once.
fn kinds(entries: &[(Hash, u8)]) -> Vec<u8> {
    let set: BTreeSet<u8> = entries.iter().map(|(_, k)| *k).collect();
    set.into_iter().collect()
}

// ---------------------------------------------------------------- CI checks

#[test]
fn a_clean_candidate_passes_with_its_report_and_t() {
    let got = judged(&arm(&[], None, &insert_step("bob", "h", 3)));
    assert!(got.new_blocking.is_empty(), "{:?}", got.new_blocking);
    assert!(got.base_blocking.is_empty());
    assert_eq!(outer(&got), (0, Vec::new()));
    assert_eq!(got.event_ms, NOW, "t is --now-ms after the step-before clamp");
    let e8 = got.judgment.as_ref().and_then(|j| j.e8.as_ref()).expect("the step gate judged the candidate");
    assert_eq!(got.report, Some(e8.report));
}

/// A candidate that changes no managed path has no event: the step gate does not
/// judge the engine's synthetic header, nothing opens.
#[test]
fn a_code_only_candidate_passes() {
    let got = judged(&arm(&[], None, &[("README".to_owned(), Some(b"code only\n".to_vec()))]));
    assert!(got.new_blocking.is_empty(), "{:?}", got.new_blocking);
    assert_eq!(outer(&got), (0, Vec::new()));
    assert!(got.judgment.as_ref().expect("judgment").e8.is_none(), "no event, no step-gate judgement");
    assert!(got.delivery.is_none() && got.report.is_none(), "no event, no signable report");
}

/// Exact `B` and a cold replay name the same canonical report of
/// `M`. `H`'s report and a store whose cursor is not `B` are not that
/// report. Changing `H`, `M`'s tree, `B`, `t`, or the configuration digest
/// is a different delivery.
#[test]
fn exact_b_and_cold_share_m_report_and_each_pin_changes_it() {
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let file = baseline(&repo);
    let hit = check(&repo, Some(&file));
    let cold = check(&repo, None);
    assert!(hit.compared && cold.cold && !cold.compared);
    let hit_d = hit.delivery.clone().expect("exact B has M's report");
    let cold_d = cold.delivery.clone().expect("cold replay has M's report");
    assert_eq!(hit_d, cold_d);
    assert_eq!(hit.report, cold.report);
    assert_eq!(hit.report, Some(cretula::guard::report_hash(&hit_d.report_ce)));
    let e8 = hit.judgment.as_ref().and_then(|j| j.e8.as_ref()).expect("e8");
    let cold_e8 = cold.judgment.as_ref().and_then(|j| j.e8.as_ref()).expect("cold e8");
    assert_eq!(hit.report, Some(e8.report));
    assert_eq!(e8.report_ce, hit_d.report_ce);
    assert_eq!(e8.reasons, cold_e8.reasons);
    let decoded = cretula::guard::decode_report(&hit_d.report_ce).expect("canonical");
    assert_eq!(cretula::guard::encode_report(&decoded).expect("re-encode"), hit_d.report_ce);
    assert_eq!(hit_d.base, oid(&repo, "B"));
    assert_eq!(hit_d.head, oid(&repo, "H"));
    assert_eq!(hit_d.merge, oid(&repo, "M"));
    assert_eq!(hit_d.event_ms, hit.event_ms);
    assert_eq!(hit_d.config, replay::formal_config_digest());
    let mut git = Git::open(&repo.dir).expect("git");
    assert_eq!(hit_d.tree, git.read_commit(&hit_d.merge).expect("M").tree);

    let h_body = standalone_report(&repo, "H");
    let b_body = standalone_report(&repo, "B");
    assert_ne!(hit_d.report_ce, h_body, "H's report is not offered as M's");
    assert_ne!(hit_d.report_ce, b_body, "B's report is not offered as M's");

    let h_file = repo.scratch("h-store.vlog");
    j1_ci::refresh(&repo.dir, &oid(&repo, "H"), &h_file, NOW, genesis()).expect("refresh H");
    let mis = check(&repo, Some(&h_file));
    assert!(mis.causes.contains(&Cause::StoreDiscarded), "{:?}", mis.causes);
    assert_eq!(mis.delivery.as_ref().map(|d| &d.report_ce), Some(&hit_d.report_ce));
    assert_ne!(mis.report.map(|h| h.0.to_vec()), Some(cretula::guard::report_hash(&h_body).0.to_vec()));

    let later = check_at(&repo, Some(&file), NOW + 3_600_000);
    let later_d = later.delivery.expect("a later t still judged M");
    assert_ne!(later_d.event_ms, hit_d.event_ms);
    assert_ne!(later_d, hit_d);

    let other_h = judged(&arm(&[], None, &insert_step("bob", "h2", 4))).delivery.expect("other H");
    assert_ne!(other_h.head, hit_d.head);
    assert_ne!(other_h.tree, hit_d.tree);
    assert_ne!(other_h.report_ce, hit_d.report_ce);

    let other_b = judged(&arm(&[], Some(insert_step("ada", "b2", 4)), &insert_step("bob", "h", 3))).delivery.expect("other B");
    assert_ne!(other_b.base, hit_d.base);
    assert_ne!(other_b.report_ce, hit_d.report_ce);

    let mut policy = hit_d.clone();
    policy.config.0[0] ^= 0xff;
    assert_ne!(policy.config, replay::formal_config_digest());
    assert_ne!(policy, hit_d);

    cleanup(&file);
    cleanup(&h_file);
}

fn standalone_report(repo: &Repo, name: &str) -> Vec<u8> {
    let mut be = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    let mut git = Git::open(&repo.dir).expect("git");
    let loaded = replay::load_git(&mut be, &mut git, &repo.hex(name), &replay::formal_options(NOW)).expect(name);
    loaded.steps.last().and_then(|s| s.e8.as_ref()).expect("e8").report_ce.clone()
}

#[test]
fn a_block_b_already_has_continues_and_the_candidate_passes() {
    let r = notes("r", 3, 1);
    let reject = vec![edit(header_file(&hdr("ada", "r", &keys_of(&r), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r))];
    let got = judged(&arm(&[], Some(reject), &insert_step("bob", "h", 3)));
    assert_eq!(kinds(&got.base_blocking), vec![PendingKind::GuardRejected.code()], "B's own 20");
    assert!(got.new_blocking.is_empty(), "{:?}", got.new_blocking);
    assert_eq!(outer(&got).0, 0, "{:?}", got.causes);
}

#[test]
fn a_new_17_carries_the_events_role() {
    let m = notes("m", 1100, 1);
    let g = vec![edit(header_file(&hdr("root", "m", &keys_of(&m), &[], None))), edit(at("notes", "m", &m))];
    let x = notes("m", 1100, 2);
    let h = vec![edit(header_file(&hdr("ada", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))];
    let got = judged(&arm(&g, None, &h));
    assert_eq!(kinds(&got.new_blocking), vec![PendingKind::GuardUnconfirmed.code()]);
    assert!(got.causes.contains(&Cause::Unconfirmed(Role::Maintainer)), "{:?}", got.causes);
    assert_eq!(outer(&got), (2, vec!["guard-unconfirmed".to_owned(), "needs-maintainer-confirm".to_owned()]));
}

#[test]
fn a_new_20_rejects() {
    let r = notes("h", 3, 1);
    let h = vec![edit(header_file(&hdr("bob", "h", &keys_of(&r), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "h", &r))];
    let got = judged(&arm(&[], None, &h));
    assert_eq!(kinds(&got.new_blocking), vec![PendingKind::GuardRejected.code()]);
    assert_eq!(outer(&got), (4, vec!["guard-rejected".to_owned()]));
}

/// The difference is by id: `M` closes `B`'s 20 and opens its own; the
/// count of blocking entries stays one, the candidate still rejects.
#[test]
fn an_equal_count_with_another_id_still_rejects() {
    let r = notes("r", 3, 1);
    let reject = vec![edit(header_file(&hdr("ada", "r", &keys_of(&r), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r))];
    let gone = keys_of(&r);
    let h = vec![
        edit(header_file(&hdr("bob", "h", &[], &gone, Some(Hash([0x98; 32]))))),
        (replay_common::path_of("notes", "r"), None),
    ];
    let mut line = Line::new(&[]);
    line.push("B", "G", T0 + 10, &reject);
    line.push("H", "B", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let got = judged(&line);
    let after = got.judgment.as_ref().expect("judgment").blocking;
    assert!(!got.base_blocking.is_empty());
    assert_eq!(after, got.base_blocking.len(), "as many blocking entries after as before");
    assert_eq!(got.new_blocking.len(), after, "but none of them the same id");
    assert_eq!(outer(&got).0, 4);
}

/// CI margin: a grant expiring within one hour of `t` rejects; one
/// millisecond later it passes; at `t` it is expired.
#[test]
fn grant_expiry_boundary_at_one_hour() {
    let expires = NOW + 50_000_000;
    let g = grant("ada", "gx", 50, expires, "owner", OWN);
    let gid = g.id().expect("id");
    let mut line = Line::new(&[]);
    line.push("GR", "G", T0 + 5, &grant_step(&g, "gr"));
    line.push("B", "GR", T0 + 10, &insert_step("ada", "b", 3));
    let h = notes_step("ada", "h", 1, 1, Some(gid));
    line.push("H", "GR", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let repo = line.materialize();
    let file = baseline(&repo);
    let expiring = check_at(&repo, Some(&file), expires - 3_600_000);
    let fine = check_at(&repo, Some(&file), expires - 3_600_001);
    let expired = check_at(&repo, Some(&file), expires);
    cleanup(&file);
    assert!(expiring.causes.contains(&Cause::GrantExpiring), "{:?}", expiring.causes);
    assert_eq!(outer(&expiring).0, 4);
    assert!(outer(&expiring).1.contains(&"grant-expiring".to_owned()));
    assert_eq!(outer(&fine), (0, Vec::new()), "{:?}", fine.causes);
    assert!(!expired.causes.contains(&Cause::GrantExpiring), "expired is not expiring");
    assert_eq!(outer(&expired).0, 4, "{:?}", expired.causes);
    assert!(outer(&expired).1.contains(&"guard-rejected".to_owned()));
    // The same merge replayed into main (no CI margin) is allowed at the
    // time that expires within the hour in CI.
    let mut be = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    replay::load_git(&mut be, &mut git, &repo.hex("B"), &replay::formal_options(1)).expect("B");
    let r = replay::load_git(&mut be, &mut git, &repo.hex("M"), &replay::formal_options(1)).expect("M");
    assert!(!r.steps[0].e8.as_ref().expect("e8").reasons.iter().any(|(c, _, _)| c == "grant-expiring"));
}

/// The grant rules on real Git steps judged in CI. Each arm
/// is a step of `H` against `B`, which holds a grant of five inserts for
/// ada signed by the owner.
#[test]
fn grant_arms_in_ci() {
    let far = 4_000_000_000_000;
    let ok = grant("ada", "g1", 5, far, "owner", OWN);
    let gid = ok.id().expect("id");
    let self_signed = grant("ada", "g2", 5, far, "owner", ADA);
    // W 15,075: not small (over 10,000), no second signer (up to 20,000):
    // only the issuer rule refuses a maintainer issuing it.
    let big_by_maintainer = grant("ada", "g3", 15_000, far, "maintainer", MNT);
    struct Case {
        name: &'static str,
        h: Vec<Edit>,
        exit: u8,
        reason: Option<&'static str>,
        kind: Option<PendingKind>,
    }
    let cases = vec![
        Case { name: "within the grant", h: notes_step("ada", "h1", 3, 1, Some(gid)), exit: 0, reason: None, kind: None },
        Case { name: "over the insert limit", h: notes_step("ada", "h2", 6, 1, Some(gid)), exit: 4, reason: Some("grant-exceeded"), kind: Some(PendingKind::GrantExceeded) },
        Case { name: "out of scope", h: notes_step("ada", "h3", 1, 5, Some(gid)), exit: 4, reason: Some("guard-rejected"), kind: Some(PendingKind::GuardRejected) },
        Case { name: "another actor", h: notes_step("bob", "h4", 1, 1, Some(gid)), exit: 4, reason: Some("guard-rejected"), kind: Some(PendingKind::GuardRejected) },
        Case { name: "missing grant", h: notes_step("ada", "h5", 1, 1, Some(Hash([0x77; 32]))), exit: 4, reason: Some("guard-rejected"), kind: Some(PendingKind::GuardRejected) },
        Case { name: "self-signed grant", h: notes_step("ada", "h6", 1, 1, Some(self_signed.id().expect("id"))), exit: 4, reason: Some("guard-rejected"), kind: Some(PendingKind::GuardRejected) },
        Case { name: "issuer does not fit the size", h: notes_step("ada", "h7", 1, 1, Some(big_by_maintainer.id().expect("id"))), exit: 4, reason: Some("guard-rejected"), kind: Some(PendingKind::GuardRejected) },
    ];
    for c in cases {
        let mut line = Line::new(&[]);
        line.push("GR1", "G", T0 + 2, &grant_step(&ok, "gr1"));
        line.push("GR2", "GR1", T0 + 3, &grant_step(&self_signed, "gr2"));
        line.push("GR3", "GR2", T0 + 4, &grant_step(&big_by_maintainer, "gr3"));
        line.push("B", "GR3", T0 + 10, &insert_step("ada", "b", 3));
        line.push("H", "GR3", T0 + 20, &c.h);
        line.merge("M", "B", "H", T0 + 30, &c.h);
        let got = judged(&line);
        let (exit, reasons) = outer(&got);
        assert_eq!(exit, c.exit, "{}: {:?} {:?}", c.name, got.causes, got.judgment.as_ref().and_then(|j| j.e8.as_ref()).map(|e| &e.reasons));
        if let Some(r) = c.reason {
            assert!(reasons.contains(&r.to_owned()), "{}: {reasons:?}", c.name);
        }
        let want: Vec<u8> = c.kind.map(|k| vec![k.code()]).unwrap_or_default();
        assert_eq!(kinds(&got.new_blocking), want, "{}", c.name);
        // A reject no confirmation lifts stays exit 4 whatever else the step has.
        if c.exit == 4 {
            assert!(!got.causes.iter().any(|x| matches!(x, Cause::NeedsConfirm(_))), "{}", c.name);
        }
    }
}

/// A PR that breaks the anchor file opens 21 in CI.
#[test]
fn a_broken_anchor_in_the_candidate_is_trust_broken() {
    let mut h = insert_step("bob", "h", 1);
    h.push(broken_anchor_edit());
    let got = judged(&arm(&[], None, &h));
    assert!(kinds(&got.new_blocking).contains(&PendingKind::TrustBroken.code()), "{:?}", got.new_blocking);
    let (exit, reasons) = outer(&got);
    assert_eq!(exit, 4);
    assert!(reasons.contains(&"trust-broken".to_owned()), "{reasons:?}");
}

// ---------------------------------------------------------------- publish and refresh

#[test]
fn refresh_compare_root_and_check_agree() {
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let file = baseline(&repo);
    let cmp = j1_ci::compare_root(&CompareRequest {
        repo: &repo.dir,
        oid: &oid(&repo, "B"),
        store: &file,
        now_ms: NOW,
        genesis: genesis(),
    });
    assert_eq!(cmp.status, CompareStatus::Match, "{cmp:?}");
    let other_genesis = j1_ci::compare_root(&CompareRequest {
        repo: &repo.dir,
        oid: &oid(&repo, "B"),
        store: &file,
        now_ms: NOW,
        genesis: Hash([0x01; 32]),
    });
    assert_eq!(other_genesis.status, CompareStatus::BadStructure, "a store of another genesis is not admitted");
    let hit = check(&repo, Some(&file));
    assert!(hit.compared);
    // A damaged store file is discarded, never compared.
    let mut bytes = fs::read(&file).expect("read");
    let n = bytes.len();
    bytes[n / 2] ^= 0x55;
    let bad = repo.scratch("store.vlog");
    fs::write(&bad, &bytes).expect("write");
    let got = check(&repo, Some(&bad));
    assert!(!got.compared && got.causes.contains(&Cause::StoreDiscarded));
    let cmp_bad = j1_ci::compare_root(&CompareRequest {
        repo: &repo.dir,
        oid: &oid(&repo, "B"),
        store: &bad,
        now_ms: NOW,
        genesis: genesis(),
    });
    assert_ne!(cmp_bad.status, CompareStatus::Match);
    cleanup(&bad);
    cleanup(&file);
}

/// When the directory of a refreshed store
/// does not sync, the link is taken back and that is checked too; when
/// taking it back fails as well, the error says the output may be left in
/// place (it is), never that it is absent.
#[cfg(feature = "fault-injection")]
#[test]
fn a_store_that_cannot_be_taken_back_is_undetermined() {
    use cretula::j1_ci::{LandFault, arm_land_fault};
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let out = repo.scratch("unsynced.vlog");
    arm_land_fault(LandFault::ParentSyncFails);
    assert_eq!(j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &out, NOW, genesis()).err(), Some(RefreshError::Publish));
    assert!(!out.exists(), "taken back");
    arm_land_fault(LandFault::ParentSyncFails);
    arm_land_fault(LandFault::TakeBackFails);
    assert_eq!(j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &out, NOW, genesis()).err(), Some(RefreshError::Undetermined));
    assert!(out.exists(), "left in place, and said so");
    cleanup(&out);
}

/// A publish of `name` with `M` as the trusted main.
fn publish(repo: &Repo, name: &str, previous: Option<&str>, g: Hash) -> (Result<j1_ci::Published, RefreshError>, PathBuf) {
    publish_on(repo, name, "M", previous, g)
}

fn publish_on(repo: &Repo, name: &str, main: &str, previous: Option<&str>, g: Hash) -> (Result<j1_ci::Published, RefreshError>, PathBuf) {
    let out = repo.scratch("formal.vlog");
    let target = oid(repo, name);
    let main = oid(repo, main);
    let prev = previous.map(|p| oid(repo, p));
    let trust = ci_common::trust_record(previous.is_some());
    let got = j1_ci::publish(&PublishRequest {
        repo: &repo.dir,
        oid: &target,
        main: &main,
        trust: &trust,
        previous: prev.as_ref(),
        out: &out,
        now_ms: NOW,
        genesis: g,
    });
    (got, out)
}

fn open_store(file: &Path) -> cretula::storage::log::StoreSnapshot {
    cretula::storage::open_snapshot(
        cretula::storage::vfs::OsVfs,
        file.parent().expect("dir"),
        file.file_stem().and_then(|s| s.to_str()).expect("stem"),
        j1_ci::backend_config(genesis()),
    )
    .expect("open the published store")
}

/// Two independent root replays of one Git id issue the same ticket; the
/// ticket checks against each store and against no other head.
#[test]
fn two_independent_root_replays_issue_one_ticket() {
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let (a, fa) = publish(&repo, "B", Some("G"), genesis());
    let (b, fb) = publish(&repo, "B", Some("G"), genesis());
    let (a, b) = (a.expect("publish a"), b.expect("publish b"));
    assert_ne!(fa, fb, "two physical stores");
    assert_eq!(a.ticket, b.ticket);
    assert_eq!(a.ticket.encode(), b.ticket.encode());
    assert_eq!(a.ticket.git(), oid(&repo, "B").as_bytes());
    assert_eq!(a.ticket.previous(), Some(oid(&repo, "G").as_bytes()));
    assert_eq!(a.ticket.release(), ci_common::trust_record(true).release_head(), "the ticket binds the record's release head");
    assert_eq!(a.ticket.genesis(), genesis());
    assert_eq!(a.ticket.config(), replay::formal_config_digest());
    let sa = open_store(&fa);
    let sb = open_store(&fb);
    assert_eq!(grade::state_for_seal(&a.ticket, &sa).expect("seal a"), *a.ticket.state());
    assert_eq!(grade::state_for_seal(&a.ticket, &sb).expect("seal b"), *a.ticket.state());
    // The ticket of M (another head) does not describe B's store.
    let (m, fm) = publish(&repo, "M", Some("B"), genesis());
    let m = m.expect("publish M");
    assert!(matches!(grade::state_for_seal(&m.ticket, &sa), Err(cretula::Error::Tampered { .. }) | Err(cretula::Error::Invalid { .. })));
    drop((sa, sb));
    for f in [fa, fb, fm] {
        cleanup(&f);
    }
}

#[test]
fn no_ticket_for_a_blocked_head_a_foreign_previous_or_another_genesis() {
    let r = notes("r", 3, 1);
    let reject = vec![edit(header_file(&hdr("ada", "r", &keys_of(&r), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r))];
    let line = arm(&[], Some(reject), &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let (blocked, f1) = publish(&repo, "B", None, genesis());
    assert_eq!(blocked.err(), Some(RefreshError::Ticket), "an open 20 blocks the ticket");
    assert!(!f1.exists(), "nothing is left behind");
    let clean = arm(&[], None, &insert_step("bob", "h", 3)).materialize();
    let (foreign, f2) = publish(&clean, "B", Some("H"), genesis());
    assert_eq!(foreign.err(), Some(RefreshError::Ticket), "H is not on B's first-parent chain");
    assert!(!f2.exists());
    let (other, f3) = publish(&clean, "B", None, Hash([0x01; 32]));
    assert!(other.is_err(), "the anchor does not verify from another genesis");
    assert!(!f3.exists());
    // A store that already exists at the output is never the ticket's
    // source: the publish replay refuses the path instead of reading it.
    let existing = baseline(&clean);
    let before = fs::read(&existing).expect("existing");
    let got = j1_ci::publish(&PublishRequest {
        repo: &clean.dir,
        oid: &oid(&clean, "B"),
        main: &oid(&clean, "M"),
        trust: &ci_common::trust_record(false),
        previous: None,
        out: &existing,
        now_ms: NOW,
        genesis: genesis(),
    });
    assert_eq!(got.err(), Some(RefreshError::Publish));
    assert_eq!(fs::read(&existing).expect("existing"), before);
    for f in [f1, f2, f3, existing] {
        cleanup(&f);
    }
}

// ---------------------------------------------------------------- publish policy and baseline checks

/// A head that grades `Off` (no policy, a state with no level
/// root) gets no formal ticket.
#[test]
fn no_ticket_for_a_head_without_a_policy() {
    let mut g = replay_common::Fake::new(20);
    let first = vec![ci_common::anchor_edit(&[genesis_statement(OWN)]), edit(header_file(&hdr("root", "g", &[], &[], None)))];
    let c = g.child(None, T0, &replay_common::edits(&first));
    let mut names = std::collections::BTreeMap::new();
    names.insert("G".to_owned(), c);
    let mut line = Line { g, names };
    line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
    let repo = line.materialize();
    let (got, f) = publish_on(&repo, "B", "B", None, genesis());
    assert_eq!(got.err(), Some(RefreshError::Ticket));
    assert!(!f.exists());
    cleanup(&f);
}

/// Item 2: the previous position follows the trusted publish record. A
/// record with a release needs the previous position, one without forbids
/// it (the first publish is the record's word, not the caller's), a record
/// of another genesis is refused, and the ticket binds the record's head.
#[test]
fn the_previous_position_follows_the_trusted_record() {
    let repo = arm(&[], None, &insert_step("bob", "h", 3)).materialize();
    let (b, m) = (oid(&repo, "B"), oid(&repo, "M"));
    let g = oid(&repo, "G");
    let other = {
        use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, open_trust_bundle};
        let s = genesis_statement(STRANGER);
        let id = s.id().expect("id");
        let bytes = build_trust_bundle(&[s], &[], &id, &TrustFloor::default()).expect("bundle");
        open_trust_bundle(&bytes, &id, &TrustFloor::default()).expect("verified")
    };
    let first = ci_common::trust_record(false);
    let released = ci_common::trust_record(true);
    let cases: [(&str, &cretula::evidence::trust_bundle::VerifiedBundle, Option<&Oid>, bool); 5] = [
        ("first publish", &first, None, true),
        ("after a release", &released, Some(&g), true),
        ("a release but no previous", &released, None, false),
        ("no release but a previous", &first, Some(&g), false),
        ("another genesis", &other, None, false),
    ];
    for (what, trust, previous, ok) in cases {
        let out = repo.scratch("formal.vlog");
        let got = j1_ci::publish(&PublishRequest { repo: &repo.dir, oid: &b, main: &m, trust, previous, out: &out, now_ms: NOW, genesis: genesis() });
        match got {
            Ok(p) => {
                assert!(ok, "{what}: issued");
                assert_eq!(p.ticket.release(), trust.release_head(), "{what}");
            }
            Err(e) => {
                assert!(!ok, "{what}: {e:?}");
                assert_eq!(e, RefreshError::Ticket, "{what}");
                assert!(!out.exists(), "{what}");
            }
        }
        cleanup(&out);
    }
}

/// Item 4: with `B` already `TrustBroken`, a candidate that changes the
/// anchor file into another bad one keeps the same 21 (no new id), and
/// the check still refuses it.
#[test]
fn a_candidate_that_breaks_the_anchor_again_is_refused() {
    let mut line = Line::new(&[]);
    let mut b = insert_step("ada", "b", 1);
    b.push(ci_common::broken_anchor_edit());
    line.push("B", "G", T0 + 10, &b);
    let s0 = genesis_statement(OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = vec![ci_common::epk(ADA)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![ci_common::sig_over(STRANGER, &msg)];
    let mut h = insert_step("bob", "h", 1);
    h.push(ci_common::anchor_edit(&[s0, s1]));
    line.push("H", "B", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let got = judged(&line);
    assert!(kinds(&got.base_blocking).contains(&PendingKind::TrustBroken.code()), "B's 21");
    assert!(!kinds(&got.new_blocking).contains(&PendingKind::TrustBroken.code()), "the same 21 continues");
    let (exit, reasons) = outer(&got);
    assert_eq!(exit, 4, "{:?}", got.causes);
    assert!(reasons.contains(&"trust-broken".to_owned()), "{reasons:?}");
}

/// A candidate whose only change is under `trust/`
/// leaves no row but the engine's synthetic header, and the step gate still judges
/// it (the skip rests on the managed inputs, not on the rows).
#[test]
fn a_trust_only_candidate_is_judged() {
    let s0 = genesis_statement(OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.release_keys = vec![ci_common::epk(ci_common::REL)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![ci_common::sig_over(OWN, &msg)];
    let got = judged(&arm(&[], None, &[ci_common::anchor_edit(&[s0, s1])]));
    assert!(got.judgment.as_ref().expect("judgment").e8.is_some(), "the step gate judged the trust-only step: {:?}", got.causes);
}

fn git_object(repo: &Repo, args: &[&str], input: &str) -> String {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(&repo.dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env("GIT_AUTHOR_DATE", format!("@{} +0000", T0 + 30))
        .env("GIT_COMMITTER_DATE", format!("@{} +0000", T0 + 30))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("git");
    child.stdin.take().expect("stdin").write_all(input.as_bytes()).expect("input");
    let out = child.wait_with_output().expect("git result");
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("Git output")
}

fn replace_tree_entry(repo: &Repo, rev: &str, name: &str, entry: &str) -> String {
    let listing = git_object(repo, &["ls-tree", rev], "");
    let mut tree = String::new();
    for line in listing.lines().filter(|line| !line.ends_with(&format!("\t{name}"))) {
        tree.push_str(line);
        tree.push('\n');
    }
    tree.push_str(entry);
    git_object(repo, &["mktree"], &tree).trim().to_owned()
}

#[test]
fn non_tree_managed_roots_are_judged_and_blocked() {
    let line = arm(&[], None, &[("readme".to_owned(), Some(b"code".to_vec()))]);
    let mut repo = line.materialize();
    let (b, h) = (repo.hex("B"), repo.hex("H"));
    let blob = git_object(&repo, &["hash-object", "-w", "--stdin"], "root replacement");
    for (name, mode) in [("db", "100644"), ("trust", "120000")] {
        let tree = replace_tree_entry(&repo, &b, name, &format!("{mode} blob {}\t{name}\n", blob.trim()));
        let m = git_object(&repo, &["commit-tree", &tree, "-p", &b, "-p", &h], "candidate\n");
        repo.names.insert("M".to_owned(), m.trim().to_owned());

        let mut git = Git::open(&repo.dir).expect("open");
        let commit = git.read_commit(&oid(&repo, "M")).expect("commit");
        let check_root = |changes: &[cretula::gitsrc::Change]| {
            assert!(changes.iter().any(|c| c.path == name.as_bytes() && !c.is_delete()), "missing {name} root");
        };
        check_root(&git.changes(&commit).expect("single diff"));
        git.prefetch_changes(std::slice::from_ref(&commit)).expect("prefetch");
        check_root(&git.changes(&commit).expect("batch diff"));
        let got = check(&repo, None);
        assert!(got.judgment.as_ref().expect("judgment").e8.is_some(), "{name}: {:?}", got.causes);
        assert_eq!(outer(&got).0, 4, "{name}: {:?}", got.causes);
    }
}

#[test]
fn an_empty_anchor_tree_is_judged_alongside_other_changes() {
    use cretula::dump::BadReason;
    use cretula::j1_anchor::{self, Candidate, CandidateFault};

    let mut repo = arm(&[], None, &[]).materialize();
    let g = repo.hex("G");
    let b_tree = replace_tree_entry(&repo, &repo.hex("B"), "trust", "");
    let b = git_object(&repo, &["commit-tree", &b_tree, "-p", &g], "without anchor\n");
    let b = b.trim();
    repo.names.insert("B".to_owned(), b.to_owned());
    let h = repo.hex("H");
    let empty = git_object(&repo, &["mktree"], "");
    let blob = git_object(&repo, &["hash-object", "-w", "--stdin"], "other trust input");
    let trust = git_object(&repo, &["mktree"], &format!("040000 tree {}\tanchor.vtx\n100644 blob {}\textra\n", empty.trim(), blob.trim()));
    let tree = replace_tree_entry(&repo, b, "trust", &format!("040000 tree {}\ttrust\n", trust.trim()));
    let m = git_object(&repo, &["commit-tree", &tree, "-p", b, "-p", &h], "candidate\n");
    repo.names.insert("M".to_owned(), m.trim().to_owned());

    let mut git = Git::open(&repo.dir).expect("open");
    let m = oid(&repo, "M");
    let commit = git.read_commit(&m).expect("commit");
    let changes = git.changes(&commit).expect("changes");
    assert!(changes.iter().any(|c| c.path == b"trust/extra"));
    let bad = Candidate::Bad(CandidateFault::Blob(BadReason::NotBlob));
    assert_eq!(j1_anchor::candidate_at(&mut git, &m).expect("exact anchor"), bad);
    assert_eq!(j1_anchor::candidate_of_changes(&mut git, &m, &changes).expect("step anchor"), Some(bad));
    let got = check(&repo, None);
    let (exit, reasons) = outer(&got);
    assert_eq!(exit, 4, "{:?}", got.causes);
    assert!(reasons.contains(&"trust-broken".to_owned()), "{reasons:?}");
}

/// A window that is not exact (a committer time that
/// rises from `H` to its parent `B`) falls back to the whole graph, and
/// that walk is bounded: past the cap the check is a fault, under it the
/// check passes as before.
#[test]
fn the_whole_graph_fallback_is_bounded() {
    let mut line = Line::new(&[]);
    line.push("S", "G", T0 + 10, &insert_step("ada", "s", 1));
    line.push("B", "S", T0 + 20, &insert_step("ada", "b", 1));
    let h = insert_step("bob", "h", 1);
    line.push("H", "B", T0 + 5, &h);
    line.merge("M", "B", "H", T0 + 70, &h);
    let repo = line.materialize();
    let (b, hh, m) = (oid(&repo, "B"), oid(&repo, "H"), oid(&repo, "M"));
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    let small = j1_git::check_graph_capped(&mut git, &b, &hh, &m, 3);
    assert!(small.causes.contains(&Cause::Fault), "{:?}", small.causes);
    assert!(small.merges.is_empty(), "the walk stopped before any merge check");
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    let whole = j1_git::check_graph_capped(&mut git, &b, &hh, &m, 100);
    assert!(whole.causes.iter().all(|c| c.exit() == 0), "{:?}", whole.causes);
    assert_eq!(whole.merges, vec![m.clone()]);
}

// ---------------------------------------------------------------- the publish target and the original tree

/// The target of a formal publish is on the first-parent chain of the
/// trusted `main` the caller fixes: `B` and `M` on `M`'s are; `H` (only a
/// second parent of `M`) and `M` on `B`'s are not. The frozen side asks
/// the same of an old release's id.
#[test]
fn the_publish_target_is_on_the_trusted_mains_first_parent_chain() {
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let repo = line.materialize();
    let on = |main: &str, x: &str| j1_ci::on_main_first_parent(&repo.dir, &oid(&repo, main), &oid(&repo, x)).expect("walk");
    assert!(on("M", "B") && on("M", "M") && on("M", "G"));
    assert!(!on("M", "H"), "a second parent is not on the first-parent chain");
    assert!(!on("B", "M"), "a later commit is not");
    let wide = Oid::from_hex(&"ab".repeat(32)).expect("sha256-wide id");
    assert!(j1_ci::on_main_first_parent(&repo.dir, &wide, &oid(&repo, "B")).is_err(), "an id of another width");
    let (h, fh) = publish_on(&repo, "H", "M", None, genesis());
    assert_eq!(h.err(), Some(RefreshError::Ticket));
    assert!(!fh.exists());
    let (m, fm) = publish_on(&repo, "M", "B", Some("B"), genesis());
    assert_eq!(m.err(), Some(RefreshError::Ticket), "M is not on B's chain");
    assert!(!fm.exists());
    let (b, fb) = publish_on(&repo, "B", "M", None, genesis());
    assert!(b.is_ok(), "{:?}", b.err());
    for f in [fh, fm, fb] {
        cleanup(&f);
    }
}

/// The original-tree comparison before a ticket: the replayed store of `B`
/// against `B`'s own tree passes; against another commit's tree a table
/// differs; a `_sessions` row more that is a real header is refused, one
/// that is the synthetic header replay rebuilds passes; a version of the
/// `purged` index stored in full is refused.
#[test]
fn the_original_tree_is_compared_table_by_table() {
    use cretula::prolly;
    let mut line = Line::new(&[]);
    line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
    // U: a note nobody declares (a synthetic header).
    let u = notes("u", 1, 1);
    line.push("U", "B", T0 + 20, &[edit(at("notes", "u", &u))]);
    line.push("BX", "G", T0 + 15, &[edit(at("notes", "b", &notes("b", 3, 1)))]);
    let repo = line.materialize();
    let replayed = |name: &str| {
        let mut be = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
        let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
        replay::load_git(&mut be, &mut git, &repo.hex(name), &replay::formal_options(1)).expect("replay");
        be
    };
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    let b = replayed("B");
    let snap = b.snapshot().expect("s");
    assert_eq!(replay::check_original_tree(&*snap, &mut git, &oid(&repo, "B")).expect("check"), None);
    assert_eq!(replay::check_original_tree(&*snap, &mut git, &oid(&repo, "G")).expect("check"), Some("cursor"));
    drop(snap);
    let u_store = replayed("U");
    let snap = u_store.snapshot().expect("s");
    assert_eq!(replay::check_original_tree(&*snap, &mut git, &oid(&repo, "U")).expect("check"), None, "the synthetic header rebuilds");
    drop(snap);
    // B's store relabelled as U: U's note is missing (a table differs).
    // G's store relabelled as B: B's real header is not in G's tree.
    let relabel = |be: &mut MemBackend, to: &str| {
        let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("txn");
        let mut st = replay::state(&*txn).expect("state").expect("replayed");
        st.cursor = oid(&repo, to).as_bytes().to_vec();
        let sh = txn.put_object(ObjKind::PENDING, &st.encode().expect("state")).expect("state");
        replay::set_state_keeping_roots(&mut *txn, sh).expect("pending");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    };
    let mut b2 = replayed("B");
    relabel(&mut b2, "U");
    assert_eq!(replay::check_original_tree(&*b2.snapshot().expect("s"), &mut git, &oid(&repo, "U")).expect("check"), Some("table"));
    let mut u2 = replayed("U");
    relabel(&mut u2, "B");
    assert_eq!(
        replay::check_original_tree(&*u2.snapshot().expect("s"), &mut git, &oid(&repo, "B")).expect("check"),
        Some("table"),
        "U's note is not in B's tree"
    );
    // BX is B's tree without B's header: B's store relabelled as BX holds
    // one `_sessions` row more, a real header, never a synthetic one.
    let mut b3 = replayed("B");
    relabel(&mut b3, "BX");
    assert_eq!(replay::check_original_tree(&*b3.snapshot().expect("s"), &mut git, &oid(&repo, "BX")).expect("check"), Some("synthetic"));
    // The `purged` index naming a version the store holds in full.
    let mut p = replayed("B");
    {
        let mut txn = p.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("txn");
        let mut st = replay::state(&*txn).expect("state").expect("replayed");
        let full = replay_common::db_of(&*txn).into_iter().find(|((t, _), _)| t == "notes").expect("a note").1;
        let mut edits = std::collections::BTreeMap::new();
        edits.insert(full.0.to_vec(), Some(full));
        txn.put_object(ObjKind::NODE, &[0]).expect("empty");
        let up = prolly::apply(&cretula::hashing::StoreNodes(&*txn), &st.purged, &edits).expect("purged");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        st.purged = up.root;
        let sh = txn.put_object(ObjKind::PENDING, &st.encode().expect("state")).expect("state");
        replay::set_state_keeping_roots(&mut *txn, sh).expect("pending");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    assert_eq!(replay::check_original_tree(&*p.snapshot().expect("s"), &mut git, &oid(&repo, "B")).expect("check"), Some("purged-in-full"));
}

// ---------------------------------------------------------------- genesis anchor

/// The genesis grading and the publish gate verify from is the store
/// header's, never the anchor leaf's own statement 0: a store whose gate
/// holds a self-signed chain of another owner grades `TrustUnavailable`
/// and does not pass the publish gate.
#[test]
fn a_self_signed_leaf_of_another_genesis_is_trust_unavailable() {
    let line = arm(&[], None, &insert_step("bob", "h", 3));
    let mut src = line.g.clone();
    let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    replay::load_git(&mut b, &mut src, &line.fake_hex("B"), &replay::formal_options(1)).expect("replay B");
    replay::check_publish(&*b.snapshot().expect("s")).expect("the replayed head passes");
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("txn");
        let mut st = replay::state(&*txn).expect("state").expect("replayed");
        let foreign = genesis_statement(STRANGER);
        assert_ne!(foreign.id().expect("id"), genesis());
        let leaf = AnchorLeaf::new(vec![foreign]).expect("leaf");
        let blob = txn.put_object(ObjKind::BLOB, &leaf.encode()).expect("blob");
        let up = j1_state::build_gate(&[(GateKey::Anchor, blob)]).expect("gate");
        txn.put_object(ObjKind::NODE, &[0]).expect("empty");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        st.gate = up.root;
        let sh = txn.put_object(ObjKind::PENDING, &st.encode().expect("state")).expect("state");
        replay::set_state_keeping_roots(&mut *txn, sh).expect("pending");
        grade::maintain(&mut *txn).expect("maintain");
        assert_ne!(grade::read_stamp(&*txn).expect("stamp").expect("stamp").status, Status::Ready);
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("s");
    let gate = replay::state(&*s).expect("state").expect("replayed").gate;
    // From the header genesis the foreign leaf yields no trust view.
    assert!(GateView::load(&*s, &gate, &genesis(), None).map_or(true, |v| v.trust().is_none()), "trust unavailable");
    // The fixture has no policy, so the grade is `Off`; with or without one
    // the publish gate refuses the foreign chain.
    assert_ne!(grade::grade_head(&*s).expect("grade").stamp.status, Status::Ready);
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Tampered { .. })), "{:?}", replay::check_publish(&*s));
}

// ---------------------------------------------------------------- audit claims and pending closures

/// The file of a signed claim in its session bucket.
fn claim_edit(c: &cretula::evidence::SignedClaim) -> Edit {
    let tag = c.claim.id().expect("id").to_hex();
    let mut i = 0u32;
    let r = c
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&cretula::hash::sha256::sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("claim record");
    let (scope, name) = cretula::systables::session_bucket(&c.claim.session);
    edit((format!("db/_claims/{scope}/{name}.vtx"), replay_common::file("_claims", &scope, &[r])))
}

/// A rejected step that also brings an `audit` claim: once its notes are
/// gone, 20 closes; the evidence row it added is not its impact.
#[test]
fn twenty_closes_when_the_data_goes_even_with_an_audit_claim() {
    use cretula::evidence::{Claim, SignedClaim, Subject};
    let audit = Claim {
        kind: "audit".to_owned(),
        subject: Subject::Key { ns: "audit".to_owned(), key: "notes:r".to_owned() },
        actor: "ada".to_owned(),
        valid_ms: 1_000,
        body: vec![("result".to_owned(), Value::Str("pass".into()))],
        session: Hash([0x31; 32]),
        supersedes: None,
    };
    let msg = audit.signing_message().expect("msg");
    let signed = SignedClaim { sig: Some(ci_common::sig_over(ADA, &msg)), claim: audit };
    let cid = signed.claim.id().expect("id").to_hex();
    let r = notes("r", 3, 1);
    let mut touched = keys_of(&r);
    touched.push(("_claims".to_owned(), cid));
    let mut line = Line::new(&[]);
    line.push("R", "G", T0 + 10, &[
        edit(header_file(&hdr("ada", "r", &touched, &[], Some(Hash([0x99; 32]))))),
        edit(at("notes", "r", &r)),
        claim_edit(&signed),
    ]);
    line.push("Q", "R", T0 + 20, &[
        edit(header_file(&hdr("bob", "q", &[], &keys_of(&r), None))),
        (replay_common::path_of("notes", "r"), None),
    ]);
    let mut src = line.g.clone();
    let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    replay::load_git(&mut b, &mut src, &line.fake_hex("R"), &replay::formal_options(1)).expect("R");
    let open = |b: &MemBackend| -> Vec<Hash> {
        replay::open_pending(&*b.snapshot().expect("s"))
            .expect("open")
            .into_iter()
            .filter(|p| p.kind == PendingKind::GuardRejected)
            .map(|p| p.id())
            .collect()
    };
    let twenty = open(&b);
    assert!(!twenty.is_empty(), "R's reject");
    let detail = replay::open_pending(&*b.snapshot().expect("s")).expect("open").into_iter().find(|p| p.id() == twenty[0]).expect("20").detail;
    // The first part is the event's record (its impacts name every
    // group the event wrote, `_claims` among them); the keys follow it.
    assert_eq!(detail[0].first(), Some(&0x00), "the event record");
    assert!(detail[1..].iter().all(|d| !d.windows(7).any(|w| w == b"_claims")), "the claim is not part of the impact");
    replay::load_git(&mut b, &mut src, &line.fake_hex("Q"), &replay::formal_options(1)).expect("Q");
    assert!(open(&b).is_empty(), "R's notes are gone: 20 closes");
    let closed: Vec<Hash> = replay::closed_pending(&*b.snapshot().expect("s")).expect("closed").into_iter().map(|(p, _)| p.id()).collect();
    assert!(twenty.iter().all(|t| closed.contains(t)));
}

// ---------------------------------------------------------------- bad-signature retractions

/// A retraction ends a 19 only when, checked again at use, it is by the
/// target's actor or the owner: a maintainer's retraction of an owner's
/// claim leaves it open, the owner's closes it.
#[test]
fn nineteen_closes_only_by_a_retraction_of_the_targets_actor_or_the_owner() {
    use cretula::evidence::{Claim, SignedClaim, Subject};
    let sign = |c: Claim, by: u8| {
        let msg = c.signing_message().expect("msg");
        SignedClaim { sig: Some(ci_common::sig_over(by, &msg)), claim: c }
    };
    let mut bad = sign(
        Claim {
            kind: "void".to_owned(),
            subject: Subject::Key {
                ns: cretula::evidence::VOID_NS.to_owned(),
                key: format!("claim:{}", Hash([0x79; 32]).to_hex()),
            },
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: vec![("n".to_owned(), Value::Int(1))],
            session: Hash([0x41; 32]),
            supersedes: None,
        },
        OWN,
    );
    bad.claim.valid_ms += 1;
    let target = bad.claim.id().expect("id");
    let retract = |actor: &str, by: u8, n: u8| {
        sign(
            Claim {
                kind: "retract".to_owned(),
                subject: Subject::Claim(target),
                actor: actor.to_owned(),
                valid_ms: 2_000 + i64::from(n),
                body: vec![("reason".to_owned(), Value::Str("wrong".into()))],
                session: Hash([0x50 + n; 32]),
                supersedes: Some(target),
            },
            by,
        )
    };
    // The maintainer's retraction comes first: its own stamp cannot see the
    // target yet, so only the check at use keeps it from ending the target.
    let mut line = Line::new(&[]);
    line.push("M", "G", T0 + 10, &[claim_edit(&retract("maintainer", MNT, 1))]);
    line.push("X", "M", T0 + 20, &[claim_edit(&bad)]);
    line.push("Y", "X", T0 + 30, &insert_step("ada", "y", 1));
    line.push("O", "Y", T0 + 40, &[claim_edit(&retract("owner", OWN, 2))]);
    line.push("Z", "O", T0 + 50, &insert_step("ada", "z", 1));
    let mut src = line.g.clone();
    let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    let open19 = |b: &MemBackend| -> usize {
        replay::open_pending(&*b.snapshot().expect("s")).expect("open").iter().filter(|p| p.kind == PendingKind::BadSignature).count()
    };
    replay::load_git(&mut b, &mut src, &line.fake_hex("X"), &replay::formal_options(1)).expect("X");
    assert_eq!(open19(&b), 1, "the tampered claim opens 19");
    replay::load_git(&mut b, &mut src, &line.fake_hex("Y"), &replay::formal_options(1)).expect("Y");
    assert_eq!(open19(&b), 1, "a maintainer does not end an owner's claim");
    replay::load_git(&mut b, &mut src, &line.fake_hex("Z"), &replay::formal_options(1)).expect("Z");
    assert_eq!(open19(&b), 0, "the owner's retraction ends it");
}

// ---------------------------------------------------------------- adoption and revert step rule

/// `e8-step-10` decides no adoption or revert (`rule-undecided`). When adoption
/// or revert handling is wired the decision changes, and so must the rule id.
#[test]
fn adoptions_are_undecided_and_the_rule_id_is_locked_to_it() {
    let line = Line::new(&[]);
    let mut src = line.g.clone();
    let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    replay::load_git(&mut b, &mut src, &line.fake_hex("G"), &replay::formal_options(1)).expect("replay G");
    let s = b.snapshot().expect("s");
    let gate = replay::state(&*s).expect("state").expect("replayed").gate;
    let view = GateView::load(&*s, &gate, &genesis(), None).expect("view");
    assert!(view.trust().is_some());
    let rec = ci_common::record("_adopts", "a1", vec![("v", Value::Int(1))]);
    for code in [ObjectCode::Adopt, ObjectCode::Revert] {
        let got = cretula::guard::gate::E8_STEP.first_verdict(view.trust(), code, &Hash([1; 32]), &rec);
        assert_eq!(got, Some(cretula::j1_step::E8_UNDECIDED), "{code:?}");
    }
    assert_eq!(StepRule::e8().id(), b"e8-step-10", "a new adoption decision needs a new rule id");
}

// ---------------------------------------------------------------- injection

/// An error injected at any phase of a batch lands nothing
/// (head, local state, cursor as before); the same batch then lands whole
/// and equals an uninjected replay.
#[cfg(feature = "fault-injection")]
#[test]
fn an_injected_fault_at_any_phase_lands_nothing() {
    use cretula::replay::inject::{self, Phase};
    let g = grant("ada", "gi", 5, 4_000_000_000_000, "owner", OWN);
    let gid = g.id().expect("id");
    let mut line = Line::new(&[]);
    line.push("A", "G", T0 + 10, &grant_step(&g, "gr"));
    line.push("B", "A", T0 + 20, &notes_step("ada", "b", 3, 1, Some(gid)));
    line.push("C", "B", T0 + 30, &notes_step("ada", "c", 6, 1, Some(gid)));
    let reference = {
        let mut src = line.g.clone();
        let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
        replay::load_git(&mut b, &mut src, &line.fake_hex("C"), &replay::formal_options(1)).expect("reference");
        replay::state(&*b.snapshot().expect("s")).expect("state").expect("replayed").id().expect("id")
    };
    let phases = [
        Phase::BeforeStep(0),
        Phase::AfterStep(0),
        Phase::BeforeStep(2),
        Phase::AfterStep(2),
        Phase::BeforeMain,
        Phase::BeforeGrade,
        Phase::BeforeLimits,
        Phase::BeforeCommit,
    ];
    for phase in phases {
        let mut src = line.g.clone();
        let mut b = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
        replay::load_git(&mut b, &mut src, &line.fake_hex("G"), &replay::formal_options(1)).expect("G");
        let before = {
            let s = b.snapshot().expect("s");
            (s.head(), s.local_hash().expect("local"), s.local().replay_cursor.clone())
        };
        inject::arm(Some(phase));
        let got = replay::load_git(&mut b, &mut src, &line.fake_hex("C"), &replay::formal_options(1));
        inject::arm(None);
        assert!(got.is_err(), "{phase:?}");
        let s = b.snapshot().expect("s");
        assert_eq!((s.head(), s.local_hash().expect("local"), s.local().replay_cursor.clone()), before, "{phase:?}: nothing landed");
        drop(s);
        replay::load_git(&mut b, &mut src, &line.fake_hex("C"), &replay::formal_options(1)).expect("retry");
        let id = replay::state(&*b.snapshot().expect("s")).expect("state").expect("replayed").id().expect("id");
        assert_eq!(id, reference, "{phase:?}: the retried batch equals one without a fault");
    }
}

/// A failure once the baseline store was
/// admitted is a fault (exit 1), never a discarded store that the cold path
/// then turns into a success.
#[cfg(feature = "fault-injection")]
#[test]
fn a_failure_on_an_admitted_store_is_a_fault() {
    use cretula::replay::inject::{self, Phase};
    let repo = arm(&[], None, &insert_step("bob", "h", 3)).materialize();
    let file = baseline(&repo);
    inject::arm(Some(Phase::Overlay));
    let got = check(&repo, Some(&file));
    inject::arm(None);
    assert!(got.causes.contains(&Cause::Fault), "{:?}", got.causes);
    assert!(!got.causes.contains(&Cause::StoreDiscarded), "{:?}", got.causes);
    assert_eq!(outer(&got).0, 1, "{:?}", got.causes);
    let again = check(&repo, Some(&file));
    assert!(again.compared && outer(&again).0 == 0, "{:?}", again.causes);
    cleanup(&file);
}

// ---------------------------------------------------------------- speed

fn median(v: &mut [u128]) -> u128 {
    v.sort_unstable();
    v[v.len() / 2]
}

/// CI speed: a CI check on an exact baseline of `n` signed rows, the
/// candidate a small signed step. Prints the hit and cold timings; the hit
/// median of five runs is held to 1 s for 200 rows and 10 s for 10,000.
#[test]
fn speed_of_a_ci_check_on_200_and_10000_rows() {
    for (n, limit_ms) in [(200usize, 1_000u128), (10_000, 10_000)] {
        let m = notes("m", n, 1);
        let g = vec![edit(header_file(&hdr("root", "m", &keys_of(&m), &[], None))), edit(at("notes", "m", &m))];
        let line = arm(&g, None, &insert_step("bob", "h", 3));
        let repo = line.materialize();
        let file = baseline(&repo);
        let mut hits = Vec::new();
        for _ in 0..5 {
            let t = Instant::now();
            let got = check(&repo, Some(&file));
            hits.push(t.elapsed().as_millis());
            assert!(got.compared && got.new_blocking.is_empty(), "n={n}: {:?}", got.causes);
        }
        let t = Instant::now();
        let cold = check(&repo, None);
        let cold_ms = t.elapsed().as_millis();
        assert!(cold.cold);
        let p50 = median(&mut hits);
        eprintln!("ci-speed n={n} hit_ms={hits:?} p50={p50} cold_ms={cold_ms}");
        cleanup(&file);
        assert!(p50 < limit_ms, "n={n}: hit p50 {p50} ms");
    }
}

/// The history arm: a fixed
/// candidate (`H` on `B`, merged as `M`), a fixed baseline content (the
/// earlier steps rewrite one note back and forth, ending at the same
/// value), a fixed A14 window (the earlier steps are a day and an hour
/// apart), and ten times the first-parent history before the window. The
/// Git reads of the graph check and of the exact-`B` check do not change;
/// the timings of both, and of each part, are printed for the paired
/// comparison.
fn history_arm(steps: usize) -> (Line, i64) {
    let base = notes("k", 50, 1);
    let mut line = Line::new(&[edit(header_file(&hdr("root", "k", &keys_of(&base), &[], None))), edit(at("notes", "k", &base))]);
    let mut prev = "G".to_owned();
    let mut secs = T0;
    for i in 0..steps {
        secs += 90_000;
        let name = format!("S{i}");
        let w = 1 + (i as i64 % 2);
        let one = vec![ci_common::note("k00000", w)];
        let mut all = base.clone();
        all[0] = one[0].clone();
        line.push(&name, &prev, secs, &[edit(header_file(&hdr("ada", &format!("s{i}"), &keys_of(&one), &[], None))), edit(at("notes", "k", &all))]);
        prev = name;
    }
    let mut all = base.clone();
    all[0] = ci_common::note("k00000", 2);
    let b = vec![edit(header_file(&hdr("ada", "b", &keys_of(&all[..1]), &[], None))), edit(at("notes", "k", &all))];
    line.push("B", &prev, secs + 90_000, &b);
    let h = insert_step("bob", "h", 3);
    line.push("H", "B", secs + 90_010, &h);
    line.merge("M", "B", "H", secs + 90_020, &h);
    (line, (secs + 100_000) * 1000)
}

#[test]
fn speed_over_ten_times_the_history() {
    let mut out = Vec::new();
    for steps in [10usize, 100] {
        let (line, now) = history_arm(steps);
        let repo = line.materialize();
        let file = repo.scratch("store.vlog");
        j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &file, now, genesis()).expect("refresh B");
        let mut hits = Vec::new();
        let mut reads = BTreeSet::new();
        let mut graphs = Vec::new();
        let mut graph_reads = BTreeSet::new();
        let mut segs: std::collections::BTreeMap<&str, u128> = std::collections::BTreeMap::new();
        for _ in 0..7 {
            let t = Instant::now();
            let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
            let graph = j1_git::check_graph(&mut git, &oid(&repo, "B"), &oid(&repo, "H"), &oid(&repo, "M"));
            graphs.push(t.elapsed().as_micros());
            graph_reads.insert(git.reads());
            assert!(graph.causes.iter().all(|c| c.exit() == 0), "{:?}", graph.causes);
            let _ = cretula::storage::probe::take();
            let t = Instant::now();
            let got = check_at(&repo, Some(&file), now);
            hits.push(t.elapsed().as_micros());
            for (seg, d, _) in cretula::storage::probe::take() {
                *segs.entry(seg.name()).or_insert(0u128) += d.as_micros();
            }
            assert!(got.compared, "{steps}: {:?}", got.causes);
            assert_eq!(outer(&got).0, 0, "{steps}: {:?}", got.causes);
            reads.insert(got.git_reads);
        }
        assert_eq!(graph_reads.len(), 1, "{steps}: the same reads each time");
        assert_eq!(reads.len(), 1);
        let (gr, cr) = (*graph_reads.first().expect("one"), *reads.first().expect("one"));
        let p50 = median(&mut hits);
        let g50 = median(&mut graphs);
        let size = fs::metadata(&file).expect("store").len();
        eprintln!("ci-history steps={steps} graph_reads={gr} check_reads={cr} graph_us_p50={g50} check_us_p50={p50} store_bytes={size} check_us={hits:?}");
        let segs: Vec<String> = segs.iter().map(|(k, v)| format!("{k}={}", v / 7)).collect();
        eprintln!("ci-history-segments steps={steps} mean_us {}", segs.join(" "));
        out.push((steps, gr, cr));
        cleanup(&file);
    }
    assert_eq!(out[0].1, out[1].1, "the graph check reads as much over ten times the history");
    assert_eq!(out[0].2, out[1].2, "so does the check of the candidate on the exact baseline");
}

/// The paired timing of the history arm: blocks that
/// alternate the 10-step and the 100-step history, the difference of each
/// pair (long minus short) for the graph check and for the exact-`B` check,
/// its median, and the one-sided 95 % upper bound of that median (a sign
/// test over the ordered differences). Both are asserted: the graph check
/// does not grow, and the check grows by no more than the store's own
/// integrity hash of the extra bytes. A timing bound holds only on a quiet
/// host: it runs alone, one test at a time, in its own CI step:
///
/// ```text
/// cargo test --release --features raw --test j1_wiring_ci -- --ignored --exact history_arm_paired_timing --test-threads=1
/// ```
#[test]
#[ignore = "performance: run alone and sequentially (--ignored --exact history_arm_paired_timing --test-threads=1, release)"]
fn history_arm_paired_timing() {
    let p = history_pairs(21);
    // The graph check reads the same Git objects for either history (the
    // `history_arm` tests): its time does not grow either, within a fifth
    // of the short arm and a millisecond of noise.
    assert!(p.gu <= p.short_graph / 5 + 1_000, "graph time grows with old history: upper95 {} us over a short median of {} us", p.gu, p.short_graph);
    // The check reads no closure and opens an
    // in-memory copy once. What still grows is the handling of the store
    // file's own bytes (read, one open that hashes the whole log, read
    // again), and, inside the candidate step, the storage transaction's
    // key-value tables (`begin`, `history`, `commit` of the segments that
    // `speed_over_ten_times_the_history` prints: about 2.4 ms more at ten
    // times the history). Beyond the file the check stays within 5 ms.
    assert!(p.bu <= 5_000, "check time grows with old history beyond the store file's own handling: upper95 {} us (check {} us)", p.bu, p.cu);
}

/// The functional half of the paired arm, in the normal matrix: every pair
/// judges both histories on their exact baselines and leaves the store
/// files as they were. No timing is asserted here.
#[test]
fn history_arm_paired() {
    let p = history_pairs(3);
    assert_eq!(p.pairs, 3);
}

struct Paired {
    pairs: usize,
    short_graph: i128,
    gu: i128,
    cu: i128,
    bu: i128,
}

fn history_pairs(pairs: usize) -> Paired {
    let arms: Vec<_> = [10usize, 100]
        .into_iter()
        .map(|steps| {
            let (line, now) = history_arm(steps);
            let repo = line.materialize();
            let file = repo.scratch("store.vlog");
            j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &file, now, genesis()).expect("refresh B");
            (repo, file, now)
        })
        .collect();
    let time = |(repo, file, now): &(Repo, PathBuf, i64)| {
        let t = Instant::now();
        let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
        j1_git::check_graph(&mut git, &oid(repo, "B"), &oid(repo, "H"), &oid(repo, "M"));
        let g = t.elapsed().as_micros() as i128;
        let t = Instant::now();
        let got = check_at(repo, Some(file), *now);
        assert!(got.compared);
        let c = t.elapsed().as_micros() as i128;
        // What the check does with the store file itself, which grows with
        // its bytes: it reads it, opens an in-memory copy once (the log
        // read and every object hashed), and reads the file again to see it
        // unchanged.
        let t = Instant::now();
        let bytes = fs::read(file).expect("read");
        drop(open_store(file));
        assert_eq!(fs::read(file).expect("again"), bytes);
        (g, c, t.elapsed().as_micros() as i128)
    };
    let mut dg = Vec::new();
    let mut dc = Vec::new();
    let mut beyond = Vec::new();
    let mut short_g = Vec::new();
    for i in 0..pairs {
        let (s, l) = if i % 2 == 0 { (time(&arms[0]), time(&arms[1])) } else {
            let l = time(&arms[1]);
            (time(&arms[0]), l)
        };
        dg.push(l.0 - s.0);
        dc.push(l.1 - s.1);
        beyond.push((l.1 - s.1) - (l.2 - s.2));
        short_g.push(s.0);
    }
    short_g.sort_unstable();
    let short_graph = short_g[short_g.len() / 2];
    let upper = |v: &mut Vec<i128>| {
        v.sort_unstable();
        let n = v.len();
        let mut cdf = 0.0;
        let mut c = 1.0f64;
        let mut k = n - 1;
        for j in 0..=n {
            if j > 0 {
                c = c * (n - j + 1) as f64 / j as f64;
            }
            cdf += c / 2f64.powi(n as i32);
            if cdf >= 0.95 {
                k = j.min(n - 1);
                break;
            }
        }
        (v[n / 2], v[k])
    };
    let (gm, gu) = upper(&mut dg);
    let (cm, cu) = upper(&mut dc);
    let (bm, bu) = upper(&mut beyond);
    let size = |f: &PathBuf| fs::metadata(f).expect("store").len();
    eprintln!(
        "ci-history-paired pairs={pairs} graph_short_median_us={short_graph} graph_diff_us median={gm} upper95={gu} check_diff_us median={cm} upper95={cu} beyond_file_us median={bm} upper95={bu} store_bytes={}/{}",
        size(&arms[0].1),
        size(&arms[1].1)
    );
    for (_, f, _) in &arms {
        cleanup(f);
    }
    Paired { pairs, short_graph, gu, cu, bu }
}

/// The CI speed table again: an exact `B` of 200, 10,000,
/// and 100,000 rows, a candidate with two merges in `H`; p50 and its
/// one-sided 95 % upper bound, p95, p99, and the cold path. Heavy: run it
/// by name with `--ignored`.
#[test]
#[ignore = "heavy: the CI speed table, run by name"]
fn ci_speed_table() {
    fn pct(v: &[u128], p: f64) -> u128 {
        let i = ((v.len() as f64 - 1.0) * p).round() as usize;
        v[i.min(v.len() - 1)]
    }
    // The smallest order statistic that is a one-sided 95 % upper bound of
    // the median: P(Bin(n, 1/2) <= k - 1) >= 0.95.
    fn median_upper(v: &[u128]) -> u128 {
        let n = v.len();
        let mut cdf = 0.0;
        let mut c = 1.0f64;
        for k in 0..=n {
            if k > 0 {
                c = c * (n - k + 1) as f64 / k as f64;
            }
            cdf += c / 2f64.powi(n as i32);
            if cdf >= 0.95 {
                return v[k.min(n - 1)];
            }
        }
        v[n - 1]
    }
    for (n, runs, limit_ms) in [(200usize, 41usize, 1_000u128), (10_000, 21, 10_000), (100_000, 11, u128::MAX)] {
        let m = notes("m", n, 1);
        let mut line = Line::new(&[edit(header_file(&hdr("root", "m", &keys_of(&m), &[], None))), edit(at("notes", "m", &m))]);
        line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
        let h1 = insert_step("bob", "h1", 3);
        let s1 = insert_step("carol", "s1", 2);
        let s2 = insert_step("dave", "s2", 2);
        line.push("H1", "B", T0 + 20, &h1);
        line.push("S1", "B", T0 + 21, &s1);
        line.merge("HM", "H1", "S1", T0 + 22, &s1);
        line.push("S2", "B", T0 + 23, &s2);
        line.merge("H", "HM", "S2", T0 + 24, &s2);
        let mut all = h1.clone();
        all.extend(s1.iter().cloned());
        all.extend(s2.iter().cloned());
        line.merge("M", "B", "H", T0 + 30, &all);
        let repo = line.materialize();
        let t = Instant::now();
        let file = baseline(&repo);
        let refresh_ms = t.elapsed().as_millis();
        let graph = j1_git::check_graph(&mut cretula::gitsrc::Git::open(&repo.dir).expect("git"), &oid(&repo, "B"), &oid(&repo, "H"), &oid(&repo, "M"));
        assert_eq!(graph.merges.len(), 3, "two merges in H and M: {:?}", graph.causes);
        assert!(graph.causes.iter().all(|c| c.exit() == 0), "{:?}", graph.causes);
        let mut hits = Vec::with_capacity(runs);
        for _ in 0..runs {
            let t = Instant::now();
            let got = check(&repo, Some(&file));
            hits.push(t.elapsed().as_millis());
            assert!(got.compared && got.new_blocking.is_empty(), "n={n}: {:?}", got.causes);
        }
        let t = Instant::now();
        let cold = check(&repo, None);
        let cold_ms = t.elapsed().as_millis();
        assert!(cold.cold);
        hits.sort_unstable();
        let (p50, up, p95, p99) = (pct(&hits, 0.5), median_upper(&hits), pct(&hits, 0.95), pct(&hits, 0.99));
        eprintln!("ci-speed n={n} runs={runs} p50_ms={p50} p50_upper95_ms={up} p95_ms={p95} p99_ms={p99} cold_ms={cold_ms} refresh_ms={refresh_ms}");
        cleanup(&file);
        assert!(up < limit_ms, "n={n}: the upper bound of the p50 {up} ms");
    }
}

// ---------------------------------------------------------------- step-before levels and confirmation

/// The CI check reads the same step-before levels as the
/// replay into main, so a step main blocks is blocked in CI too: bob
/// changes 300 notes ada audited (each D1); with every record D0 the step
/// would pass (1,501 fifths, no A7).
#[test]
fn a_step_main_blocks_is_blocked_in_ci() {
    let g = ci_common::graded_edits(300);
    let x = notes("m", 300, 2);
    let h = vec![edit(header_file(&hdr("bob", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))];
    let line = arm(&g, None, &h);
    let got = judged(&line);
    let e8 = got.judgment.as_ref().and_then(|j| j.e8.clone()).expect("the step gate judged the candidate");
    assert_eq!(e8.own_fifths, 3_001, "300 modifies of D1 records and the header: {:?}", e8.reasons);
    assert_eq!(kinds(&got.new_blocking), vec![PendingKind::GuardUnconfirmed.code()]);
    assert_eq!(outer(&got).0, 2, "{:?}", got.causes);
    // The same merge replayed into main opens 17 for the same event.
    let repo = line.materialize();
    let mut be = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    replay::load_git(&mut be, &mut git, &repo.hex("B"), &replay::formal_options(1)).expect("B");
    let r = replay::load_git(&mut be, &mut git, &repo.hex("M"), &replay::formal_options(1)).expect("M");
    let main = r.steps[0].e8.clone().expect("e8");
    assert_eq!(main.own_fifths, e8.own_fifths, "main and CI weigh the step alike");
    assert_eq!(main.change_digest, e8.change_digest);
    let open = replay::open_pending(&*be.snapshot().expect("s")).expect("open");
    assert!(open.iter().any(|p| p.kind == PendingKind::GuardUnconfirmed && p.object[1] == main.change_digest.0.to_vec()), "main blocks it too");
}

/// A PR that brings the owner's confirmation of an event
/// that is open at `B` closes that 17: the candidate leaves fewer blocking
/// entries than `B`, and the check passes.
#[test]
fn a_pr_that_confirms_an_open_event_passes() {
    use cretula::evidence::{Claim, Subject};
    use cretula::guard::ConfirmBody;
    let m = notes("m", 1100, 1);
    let g = vec![edit(header_file(&hdr("root", "m", &keys_of(&m), &[], None))), edit(at("notes", "m", &m))];
    let x = notes("m", 1100, 2);
    let b = vec![edit(header_file(&hdr("ada", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))];
    // What B asks, from a replay of B.
    let mut probe = Line::new(&g);
    probe.push("B", "G", T0 + 10, &b);
    let mut src = probe.g.clone();
    let mut be = MemBackend::new(j1_ci::backend_config(genesis())).expect("mem");
    let r = replay::load_git(&mut be, &mut src, &probe.fake_hex("B"), &replay::formal_options(1)).expect("B");
    let e = r.steps.last().and_then(|s| s.e8.clone()).expect("e8");
    let mut acked: Vec<Hash> = e.reasons.iter().filter(|(_, _, s)| s.confirmable()).map(|(_, k, _)| *k).collect();
    acked.sort();
    acked.dedup();
    let mut bounds = e.bounds.clone();
    bounds.sort();
    let body = ConfirmBody {
        expires_ms: None,
        bounds,
        max_severity: cretula::guard::Severity::Low,
        reasons_acked: acked,
        report_hash_seen: e.report,
    };
    let confirm = ci_common::signed_claim(
        Claim {
            kind: "confirm".to_owned(),
            subject: Subject::Change(e.change_digest),
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: body.to_entries().expect("body"),
            session: Hash([0x6c; 32]),
            supersedes: None,
        },
        OWN,
    );
    let h = vec![edit(header_file(&hdr("carol", "c", &[], &[], None))), ci_common::claims_edit(std::slice::from_ref(&confirm))];
    let mut line = Line::new(&g);
    line.push("B", "G", T0 + 10, &b);
    line.push("H", "B", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let got = judged(&line);
    assert_eq!(kinds(&got.base_blocking), vec![PendingKind::GuardUnconfirmed.code()], "B's own 17");
    assert!(got.new_blocking.is_empty(), "{:?}", got.new_blocking);
    assert_eq!(got.judgment.as_ref().expect("judgment").blocking, 0, "the candidate closes B's 17");
    assert_eq!(outer(&got), (0, Vec::new()), "{:?}", got.causes);
}

#[test]
fn ci_candidate_writes_no_sidecar() {
    let (line, now) = history_arm(100);
    let repo = line.materialize();
    let file = repo.scratch("store.vlog");
    j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &file, now, genesis()).expect("refresh B");
    let image = fs::read(&file).expect("baseline");
    let before: BTreeSet<_> = fs::read_dir(file.parent().expect("parent")).expect("directory")
        .map(|entry| entry.expect("entry").file_name()).collect();
    #[cfg(feature = "fault-injection")]
    let hit = {
        let (hit, work) = cretula::storage::growth_probe::measure(|| check_at(&repo, Some(&file), now));
        assert_eq!(work.tail_checks, 0, "{work:?}");
        assert_eq!(work.sidecar_bases, 0, "{work:?}");
        assert!(work.objects_written > 0 && work.append_bytes > 0, "{work:?}");
        hit
    };
    #[cfg(not(feature = "fault-injection"))]
    let hit = check_at(&repo, Some(&file), now);
    let cold = check_at(&repo, None, now);
    assert!(hit.compared && cold.cold);
    assert_eq!(hit.overlay_steps, Some(1));
    assert_eq!(hit.judgment, cold.judgment);
    assert_eq!(hit.report, cold.report);
    assert_eq!(hit.causes, cold.causes);
    assert_eq!(fs::read(&file).expect("readback"), image);
    let after: BTreeSet<_> = fs::read_dir(file.parent().expect("parent")).expect("directory")
        .map(|entry| entry.expect("entry").file_name()).collect();
    assert_eq!(after, before);

    use cretula::storage::{DerivedState, LogBackend, vfs::OsVfs};
    let mut writer = LogBackend::create(OsVfs, file.parent().expect("parent"), "writer", j1_ci::backend_config(genesis())).expect("OS writer");
    let txn = writer.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    let h = txn.head();
    let receipt = txn.commit(h, Durability::Full).expect("commit");
    assert_eq!(receipt.derived, DerivedState::Current);
    assert!(file.with_file_name("writer.vidx").is_file());
    cleanup(&file);
}
