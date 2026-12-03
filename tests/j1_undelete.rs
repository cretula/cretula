// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal single-record restoration on a verified replay's first-parent line.
//!
//! Unix only: stores are written on Unix; off Unix the entry
//! refuses before anything is read (`d2_3_write::writes_are_unix_only`).
#![cfg(unix)]

mod ci_common;
mod e4_common;
mod headers;
mod replay_common;
mod t4b_common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::evidence::{SignedClaim, Subject};
use cretula::guard::{self, ConfirmBody, GroupKey, Severity, Verdict, authorization, gate};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::Record;
use cretula::replay;
use cretula::storage::{
    Backend, BackendRead, Durability, LocalChange, LogBackend, ObjKind, ReadStore, SpaceBudget, SpaceLimits, StorePath, WriteClass, open_os,
};
use cretula::storage::vfs::OsVfs;
use cretula::evidence::TrustView;
use cretula::j1_state::ObjectCode;
use cretula::j1_step::{ControlChange, StepPolicy};
use cretula::systables::{SignedGrant, Suspension, SystemRecord};
use cretula::session::{Deletion, SessionKind};
use cretula::trash::{self, UndeleteRequest};
use cretula::{Error, Hash};

const UUID: [u8; 16] = [71; 16];

struct Store(PathBuf);

impl Store {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("j1-undelete-{tag}-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    fn path(&self) -> StorePath<'_> {
        StorePath { dir: &self.0, name: "s", store_uuid: UUID, genesis: ci_common::genesis() }
    }

    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        ["s.vlog", "s.vidx"].into_iter().map(|name| {
            (name.to_owned(), fs::read(self.0.join(name)).expect("read store file"))
        }).collect()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn setup(store: &Store, older: &Record, newer: &Record) {
    use ci_common::{Line, hdr};
    use replay_common::{T0, at, edit, header_file};
    let mut b = LogBackend::create(OsVfs, &store.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
    let key = [("notes".to_owned(), "a".to_owned())];
    let mut line = Line::new(&[]);
    let mut path = String::new();
    for (name, parent, at_secs, row) in [("A", "G", T0 + 1, older), ("B", "A", T0 + 2, newer)] {
        let file = at("notes", "a", std::slice::from_ref(row));
        path.clone_from(&file.0);
        line.push(name, parent, at_secs, &[edit(header_file(&hdr("writer", name, &key, &[], None))), edit(file)]);
    }
    line.push("D", "B", T0 + 3, &[edit(header_file(&hdr("writer", "D", &[], &key, None))), (path, None)]);
    let oid = line.fake_hex("D");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
}

fn confirm(preview: &gate::Preview, actor: &str, key: u8, expires_ms: Option<i64>) -> SignedClaim {
    let report = &preview.report;
    let Verdict::Confirm(severity) = report.verdict else { panic!("confirmation expected: {:?}", report.verdict) };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let bounds = authorization::report_impacts(report, Some(&own)).expect("impacts").iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
    let body = ConfirmBody {
        expires_ms,
        max_severity: severity,
        bounds,
        reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect(),
        report_hash_seen: preview.report_hash,
    };
    let claim = guard::confirm_claim(Subject::Change(report.change_digest), actor, 1_000, Hash([72; 32]), &body).expect("claim");
    ci_common::signed_claim(claim, key)
}

fn request(version: Option<Hash>) -> UndeleteRequest {
    t4b_common::request("notes", "a", version, 123)
}

#[test]
fn earlier_version_is_proven_and_requires_the_effective_owner() {
    let s = Store::new("owner");
    let old = ci_common::record("notes", "a", vec![("w", Value::Int(1)), ("body", Value::Str("a\u{fffd}b".into()))]);
    let new = ci_common::note("a", 2);
    setup(&s, &old, &new);
    let path = s.path();
    let snap = open_os(&path).expect("snapshot");
    let recent = trash::preview_undelete(&snap, &request(None)).expect("default");
    assert_eq!(recent.version, new.hash().expect("hash"));
    let req = request(Some(old.hash().expect("hash")));
    let p = trash::preview_undelete(&snap, &req).expect("old version");
    assert_eq!(p.baseline_seq, recent.baseline_seq);
    assert_eq!(p.gate.report.verdict, Verdict::Confirm(Severity::High));
    assert!(p.gate.report.reasons.iter().any(|r| r.instance.code() == "a4-replacement-char"
        && r.raw == Severity::Reject && r.effective == Severity::High));
    let before = snap.head();
    drop(snap);
    let files = s.files();
    let intent = t4b_common::intent(&p);
    let apply = |claims: &[SignedClaim]| trash::undelete_apply_os(&path, &req, &intent, claims);
    assert!(matches!(apply(&[]), Err(gate::Refusal::Unconfirmed { .. })));
    let wrong = confirm(&p.gate, "owner", ci_common::STRANGER, None);
    assert!(matches!(apply(&[wrong]), Err(gate::Refusal::Confirmations(_))));
    let expired = confirm(&p.gate, "owner", ci_common::OWN, Some(2_000));
    assert!(matches!(apply(&[expired]), Err(gate::Refusal::Confirmations(_))));
    let mut edited = req.clone();
    edited.version = None;
    assert!(matches!(
        trash::undelete_apply_os(&path, &edited, &intent, &[]),
        Err(gate::Refusal::Stale { at: Some(_) })
    ));
    assert_eq!(s.files(), files);
    let signed = confirm(&p.gate, "owner", ci_common::OWN, None);
    std::thread::sleep(std::time::Duration::from_millis(2));
    let landed = apply(&[signed]).expect("owner confirmed");
    assert_eq!(landed.receipt.head.txn, before.txn + 1);
    assert_eq!(landed.operation_root, p.gate.report.db_root);
    assert_ne!(landed.operation_root, landed.landing_root);
    let snap = open_os(&path).expect("reopen");
    let commit = commit::read_commit(&snap, &snap.head().commit).expect("commit");
    assert_eq!(commit.parents, vec![before.commit]);
    assert_eq!(commit.impact, Some(p.gate.report_hash));
    assert_eq!(commit.session, p.gate.report.session);
    assert!(trash::tombstone(&snap, "notes", "a").expect("tombstone").is_none());
    let version = history::history(&snap, "notes", "a").expect("history").pop().expect("version");
    assert_eq!(version.version, Some(p.version));
    assert_eq!(version.session, p.gate.report.session);
    let object = snap.object(&p.version).expect("object").expect("present");
    assert_eq!(&*object.bytes, old.encode().expect("bytes"));
    let writes = history::record_writes_of(&snap, "notes", "a").expect("field writes");
    assert!(writes.iter().any(|w| w.session == commit.session));
    assert!(matches!(apply(&[]), Err(gate::Refusal::Stale { at: None })));
}

#[test]
fn no_policy_and_pending_recovery_leave_store_files_untouched() {
    let s = Store::new("recovery");
    let a = ci_common::note("a", 1);
    setup(&s, &a, &a);
    let path = s.path();
    let req = request(None);
    let p = trash::preview_undelete(&open_os(&path).expect("open"), &req).expect("preview");
    fs::write(s.0.join("s.rewrite-pending"), b"unresolved").expect("pending");
    let before = s.files();
    assert!(matches!(trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]),
        Err(gate::Refusal::Error(Error::Busy { .. }))));
    assert_eq!(s.files(), before);
    assert_eq!(fs::read(s.0.join("s.rewrite-pending")).expect("pending"), b"unresolved");
    fs::remove_file(s.0.join("s.rewrite-pending")).expect("remove pending");
    let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, path.genesis)).expect("open");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(128 << 10)).expect("begin");
    txn.set_local(LocalChange::SetPending(None)).expect("clear replay state");
    txn.set_local(LocalChange::SetLimits(SpaceLimits::default())).expect("limits");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("write");
    drop(b);
    let before = s.files();
    assert!(matches!(trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]),
        Err(gate::Refusal::Error(Error::Invalid { .. }))));
    assert_eq!(s.files(), before);
}

fn store_with_deleted_note(tag: &str) -> (Store, Record, Record) {
    let s = Store::new(tag);
    let old = ci_common::note("a", 1);
    let new = ci_common::note("a", 2);
    setup(&s, &old, &new);
    (s, old, new)
}

#[test]
fn the_default_version_lands_without_confirmation_in_one_commit() {
    let (s, _, new) = store_with_deleted_note("default");
    let path = s.path();
    let snap = open_os(&path).expect("snapshot");
    let req = request(None);
    let p = trash::preview_undelete(&snap, &req).expect("preview");
    assert_eq!(p.gate.report.verdict, Verdict::Allow);
    let before = snap.head();
    drop(snap);
    let landed = trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]).expect("lands unconfirmed");
    assert_eq!(landed.receipt.head.txn, before.txn + 1, "one transaction");
    assert_eq!(landed.report_hash, p.gate.report_hash);
    let snap = open_os(&path).expect("reopen");
    let c = commit::read_commit(&snap, &snap.head().commit).expect("commit");
    assert_eq!((c.parents.clone(), c.impact, c.session), (vec![before.commit], Some(p.gate.report_hash), p.gate.report.session));
    assert_eq!(history::history(&snap, "notes", "a").expect("history").pop().expect("restored").version, Some(new.hash().expect("hash")));
    let header = history::history(&snap, "_sessions", &p.gate.report.session.to_hex()).expect("header history");
    assert_eq!(header.len(), 1, "the new header is written once");
    assert!(trash::tombstone(&snap, "notes", "a").expect("tombstone").is_none());
    let version = snap.object(&new.hash().expect("hash")).expect("object").expect("present");
    assert_eq!(&*version.bytes, new.encode().expect("bytes"));
    drop(snap);
    let again = trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]);
    assert!(matches!(again, Err(gate::Refusal::Stale { at: None })), "{again:?}");
    assert_eq!(open_os(&path).expect("reopen").head().txn, before.txn + 1, "no second step");
}

#[test]
fn unprovable_requests_are_refused_and_write_nothing() {
    let (s, _, _) = store_with_deleted_note("refuse");
    let path = s.path();
    let snap = open_os(&path).expect("snapshot");
    let good = request(None);
    let p = trash::preview_undelete(&snap, &good).expect("preview");
    drop(snap);
    let before = s.files();
    let other_record = ci_common::note("zz", 5).hash().expect("hash");
    let cases: Vec<(&str, UndeleteRequest)> = vec![
        ("no tombstone", t4b_common::request("notes", "nothing", None, 123)),
        ("system table", t4b_common::request("_sessions", "a", None, 123)),
        ("another record's version", t4b_common::request("notes", "a", Some(other_record), 123)),
        ("work header", t4b_common::request_with("notes", "a", None, 123, |h| h.kind = SessionKind::Work)),
        ("other touched row", t4b_common::request_with("notes", "a", None, 123, |h| h.touched = vec![("notes".into(), "b".into())])),
        ("extra touched row", t4b_common::request_with("notes", "a", None, 123, |h| h.touched.push(("notes".into(), "b".into())))),
        ("a declared delete", t4b_common::request_with("notes", "a", None, 123, |h| {
            h.deletes = vec![Deletion { table: "notes".into(), id: "b".into(), reason: "cleanup".into() }];
        })),
        ("a grant", t4b_common::request_with("notes", "a", None, 123, |h| h.grant = Some(Hash([5; 32])))),
        ("a proposal", t4b_common::request_with("notes", "a", None, 123, |h| h.proposal_hash = Some(Hash([5; 32])))),
    ];
    for (what, req) in &cases {
        let snap = open_os(&path).expect("snapshot");
        assert!(trash::preview_undelete(&snap, req).is_err(), "{what}: preview");
        drop(snap);
        assert!(trash::undelete_apply_os(&path, req, &t4b_common::intent(&p), &[]).is_err(), "{what}: apply");
        assert_eq!(s.files(), before, "{what} wrote");
    }
}

#[test]
fn every_part_of_the_preview_binds_the_apply() {
    let (s, old, _) = store_with_deleted_note("bind");
    let path = s.path();
    let snap = open_os(&path).expect("snapshot");
    let good = request(None);
    let p = trash::preview_undelete(&snap, &good).expect("preview");
    let other = trash::preview_undelete(&snap, &request(Some(old.hash().expect("hash")))).expect("older version");
    drop(snap);
    let before = s.files();
    let intent = t4b_common::intent(&p);
    let stale = |r: &Result<gate::Landed, gate::Refusal>| matches!(r, Err(gate::Refusal::Stale { .. }));
    let moved = gate::Intent { expected_base: Hash([9; 32]), ..t4b_common::intent(&p) };
    assert!(stale(&trash::undelete_apply_os(&path, &good, &moved, &[])), "base");
    let renonced = t4b_common::request_with("notes", "a", None, 124, |_| {});
    assert!(stale(&trash::undelete_apply_os(&path, &renonced, &intent, &[])), "header");
    let version = request(Some(old.hash().expect("hash")));
    assert!(stale(&trash::undelete_apply_os(&path, &version, &intent, &[])), "version");
    let foreign = gate::Intent { report_hash: other.gate.report_hash, report_body: &other.gate.body, ..t4b_common::intent(&p) };
    assert!(stale(&trash::undelete_apply_os(&path, &good, &foreign, &[])), "another report");
    let hash_only = gate::Intent { report_hash: other.gate.report_hash, ..t4b_common::intent(&p) };
    assert!(matches!(trash::undelete_apply_os(&path, &good, &hash_only, &[]), Err(gate::Refusal::Error(Error::Invalid { .. }))), "hash alone");
    let mut body = p.gate.body.clone();
    body.push(0);
    let broken = gate::Intent { report_body: &body, ..t4b_common::intent(&p) };
    assert!(trash::undelete_apply_os(&path, &good, &broken, &[]).is_err(), "body");
    assert_eq!(s.files(), before, "nothing was written");
}
/// One ungated local commit of session `by` on the store: what an earlier
/// stage or a damaged store could leave in the head tree.
fn raw_commit(s: &Store, by: &str, edits: &[(&str, &str, Record)]) {
    let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let hd = headers::header_record(by);
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, r) in edits.iter().map(|(t, i, r)| ((*t).to_owned(), (*i).to_owned(), r.clone())).chain([("_sessions".to_owned(), hd.id.clone(), hd.clone())]) {
        let v = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
        per.entry(t).or_default().insert(id.into_bytes(), Some(v));
    }
    let head = txn.head();
    let db = commit::read_db(&*txn, &commit::read_commit(&*txn, &head.commit).expect("commit").db_root).expect("db");
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
    let c = Commit {
        parents: vec![head.commit],
        db_root,
        level_roots: Vec::new(),
        time_ms: head.time_ms + 1000,
        session: headers::session_id(by),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let id = commit::write_commit(&mut *txn, &c).expect("commit");
    history::step(&mut *txn, id).expect("step");
    let published = txn.head();
    txn.commit(published, Durability::Full).expect("write");
}

#[test]
fn raw_control_rows_in_the_head_are_not_the_effective_policy() {
    use cretula::guard::GuardRow;
    let (s, _, new) = store_with_deleted_note("rawfreeze");
    let path = s.path();
    // A frozen store, as far as the head tree says. The policy the replay
    // verified says otherwise, and only that one decides.
    let frozen = GuardRow::Freeze(cretula::guard::FreezeRow { frozen: true, epoch: 0, reason: Some("ops-halt".into()), sig: Some((vec![1; 32], vec![2; 64])) });
    let rec = Record {
        table: "_guard".into(),
        id: frozen.id().to_owned(),
        fields: frozen
            .fields()
            .expect("fields")
            .into_iter()
            .map(|(name, value)| cretula::record::Field { nonce: [3; 16], name, value })
            .collect(),
    };
    raw_commit(&s, "freezer", &[("_guard", "freeze", rec)]);
    let req = request(None);
    let p = trash::preview_undelete(&open_os(&path).expect("snapshot"), &req).expect("preview");
    assert!(!p.gate.report.reasons.iter().any(|r| r.instance.code() == "store-frozen"), "{:?}", p.gate.report.reasons);
    let landed = trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]).expect("the verified policy is not frozen");
    let snap = open_os(&path).expect("reopen");
    assert_eq!(history::history(&snap, "notes", "a").expect("history").pop().expect("restored").version, Some(new.hash().expect("hash")));
    assert_eq!(landed.report_hash, p.gate.report_hash);
}

#[test]
fn the_parent_session_must_exist_and_not_be_suspended() {
    let (s, _, _) = store_with_deleted_note("parent");
    let path = s.path();
    let before = s.files();
    let with_parent = |parent: Hash| t4b_common::request_with("notes", "a", None, 123, move |h| h.parent = Some(parent));
    let good = request(None);
    let p = trash::preview_undelete(&open_os(&path).expect("snapshot"), &good).expect("preview");
    let missing = with_parent(Hash([7; 32]));
    assert!(trash::preview_undelete(&open_os(&path).expect("snapshot"), &missing).is_err(), "a parent without a header");
    assert!(trash::undelete_apply_os(&path, &missing, &t4b_common::intent(&p), &[]).is_err());
    assert_eq!(s.files(), before);
    let mut n = 0u8;
    let suspend = Suspension::Suspend { session: headers::session_id("elder"), by: "kim".into(), reason: "ops-halt".into() }
        .to_record(&mut || {
            n += 1;
            Ok([n; 16])
        })
        .expect("suspension");
    raw_commit(&s, "elder", &[]);
    let id = suspend.id.clone();
    raw_commit(&s, "halter", &[("_suspends", &id, suspend)]);
    // A _suspends row written outside the formal entry is
    // never read as in force; the formal read refuses and asks for a trusted
    // rebuild, and nothing is written.
    let elder = with_parent(headers::session_id("elder"));
    let refused = trash::preview_undelete(&open_os(&path).expect("snapshot"), &elder).expect_err("an unjudged suspension refuses");
    assert!(format!("{refused:?}").contains("suspends-unjudged"), "{refused:?}");
    let before = s.files();
    let r = trash::undelete_apply_os(&path, &elder, &t4b_common::intent(&p), &[]);
    assert!(r.is_err(), "{r:?}");
    assert_eq!(s.files(), before, "an unjudged suspension wrote nothing");
}
struct ReleaseAll;

impl StepPolicy for ReleaseAll {
    fn first_verdict(&self, _: Option<&TrustView>, _: ObjectCode, _: &Hash, _: &Record) -> Option<&'static str> {
        None
    }

    fn need_second(&self, _: &SignedGrant) -> bool {
        false
    }

    fn release(&self, _: &ControlChange) -> bool {
        true
    }
}

static RELEASE_ALL: ReleaseAll = ReleaseAll;

fn limits_of(max: u64) -> SpaceLimits {
    SpaceLimits { max_file_bytes: max, warn_file_bytes: 0, reserve_percent: 10, emergency_bytes: 0 }
}

/// The note history of [`setup`] plus a released `limits` leaf of `max`.
fn limits_store(store: &Store, max: u64) {
    use ci_common::{Line, hdr};
    use replay_common::{T0, at, edit, header_file};
    let int = |n: u64| Value::Int(i64::try_from(n).expect("fits"));
    let leaf = ci_common::record(
        "_guard",
        "limits",
        vec![
            ("emergency_bytes", int(0)),
            ("max_file_bytes", int(max)),
            ("reserve_percent", int(10)),
            ("warn_file_bytes", int(0)),
        ],
    );
    let mut b = LogBackend::create(OsVfs, &store.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
    let key = [("notes".to_owned(), "a".to_owned())];
    let mut line = Line::new(&[]);
    let first = at("notes", "a", &[ci_common::note("a", 1)]);
    let path = first.0.clone();
    let touched = [key[0].clone(), ("_guard".to_owned(), "limits".to_owned())];
    line.push("A", "G", T0 + 1, &[edit(header_file(&hdr("writer", "A", &touched, &[], None))), edit(first), edit(at("_guard", "_", &[leaf]))]);
    line.push("D", "A", T0 + 2, &[edit(header_file(&hdr("writer", "D", &[], &key, None))), (path, None)]);
    let opts = replay::Options {
        step: Some(replay::StepRule::custom(&RELEASE_ALL)),
        policy: Hash([0x5b; 32]),
        budget: SpaceBudget::new(1 << 30),
        ..replay::Options::new(1)
    };
    let oid = line.fake_hex("D");
    replay::load_git(&mut b, &mut line.g, &oid, &opts).expect("replay");
}

fn local_limits(s: &Store) -> (Option<SpaceLimits>, bool) {
    let snap = open_os(&s.path()).expect("snapshot");
    let applied = replay::limits_status(&snap).expect("status").is_some_and(|st| st.applied);
    (snap.snapshot().expect("view").local().limits, applied)
}

#[test]
fn the_limits_retry_rides_the_landing_transaction_and_a_refusal_leaves_it_alone() {
    let s = Store::new("limits");
    limits_store(&s, 1 << 33);
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 33)), true));
    {
        let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(128 << 10)).expect("begin");
        txn.set_local(LocalChange::SetLimits(limits_of(1 << 32))).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 32)), false), "the leaf is no longer the local row");
    let path = s.path();
    let req = request(None);
    let p = trash::preview_undelete(&open_os(&path).expect("snapshot"), &req).expect("preview");
    let before = s.files();
    let moved = gate::Intent { expected_base: Hash([9; 32]), ..t4b_common::intent(&p) };
    assert!(trash::undelete_apply_os(&path, &req, &moved, &[]).is_err());
    assert_eq!(s.files(), before, "opening for the write retried nothing");
    let txn = open_os(&path).expect("snapshot").head().txn;
    let landed = trash::undelete_apply_os(&path, &req, &t4b_common::intent(&p), &[]).expect("lands");
    assert_eq!(landed.receipt.head.txn, txn + 1, "the retry is part of the one commit");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 33)), true));
}

#[test]
fn a_refused_resume_leaves_no_limits_transaction() {
    let s = Store::new("resume");
    limits_store(&s, 1 << 33);
    {
        let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(128 << 10)).expect("begin");
        txn.set_local(LocalChange::SetLimits(limits_of(1 << 32))).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let path = s.path();
    let txn = open_os(&path).expect("snapshot").head().txn;
    let before = s.files();
    assert!(
        matches!(trash::purge_resume_os(&path, None), Err(trash::PurgeStop::Refused(trash::PurgeRefusal::NoPurge))),
        "no purge is in progress"
    );
    assert_eq!(open_os(&path).expect("snapshot").head().txn, txn, "nothing committed");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 32)), false), "the limits row is untouched");
    assert_eq!(s.files(), before);
}