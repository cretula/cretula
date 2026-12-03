// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The in-lock gate and the write entry. Each test name states the promise it
//! keeps:
//! 1 `a_failure_in_the_lock_leaves_head_pending_local_state_and_index_as_they_were`,
//! 2 `stale_names_the_first_differing_field_of_the_callers_body_and_a_hash_alone_names_none`,
//! 3 `three_paths_judge_on_one_step_before_view` and
//! `local_success_releases_its_control_rows_in_the_same_transaction`,
//! 4 `the_landing_root_without_report_and_confirmations_is_the_operation_root`,
//! 5 `replay_from_the_root_writes_no_impact_for_a_step_that_carries_a_report`,
//! 6 the `agent_check` crate (`compile_fail`),
//! 7 `of_two_competing_writers_the_later_sees_the_earlier_commit_and_is_stale`,
//! 8 the local, CI, and replay tests above and
//! `ci_does_not_count_the_candidates_own_new_keys`,
//! 9 the ordinary and capacity entries refuse undelete arguments,
//! 10 `admission_counts_report_and_confirmations_while_the_report_stays_the_same`,
//! 11 `an_unreadable_control_row_never_takes_effect_and_candidates_wait_for_release`.
//! Every key is made here from a fixed test seed and is test only.

#![forbid(unsafe_code)]
#![cfg(all(feature = "store", feature = "admin"))]

mod e4_common;
mod headers;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cretula::Hash;
use cretula::index::maint::{self, IndexConfig};
use cretula::query::exec::ReplayHolds;
use cretula::query::{FieldType, FixedSpecs, IndexSpec};
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::{Error, FullCause, Result};
use cretula::evidence::{
    ActorKey, AnchorStatement, NAMESPACE, PublicKey, Role, Sig, SignedClaim, Subject, TrustView, freeze_signing_message,
    verify_anchor_chain,
};
use cretula::guard::authorization::{self, Approval, Event, StepSigners};
use cretula::guard::emergency::{self, FreezeOutcome};
use cretula::guard::gate::{
    self, AdoptionCase, AdoptionSource, Extras, FixedView, GateJudge, GuardAdopt, HeadView, Intent, Options, Preview,
    Refusal, Request, StepInput, StepView, ViewSource,
};
use cretula::guard::{
    self, Committer, ConfirmBody, Entry, GroupKey, GuardRow, Levels, LimitsRow, Op, OpArgs, OpKind, PolicyRoots,
    ReasonInstance, Report, RetentionRow, Review, Severity, Snapshot, Verdict, Version, WriteOp,
};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{self, Field, Record};
use cretula::replay::{self, AdoptPolicy, Pending, PendingKind};
use cretula::session::Deletion;
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::MemVfs;
use cretula::storage::{
    Backend, ReadStore, BackendRead, Durability, Head, KeyRange, Kv, LocalChange, ObjKind, ScanStep, SpaceBudget, SpaceLimits,
    WriteClass,
};
use cretula::systables::{self, Adopt, AdoptKind, Revert, Suspension, SystemRecord};
use cretula::trash::{self, PurgeOption, PurgeOptions, PurgeOutcome, PurgePoint, PurgeRequest, PurgeTarget};

const OWN: u8 = 1;
const ADA: u8 = 2;
const MNT: u8 = 4;
const BOB: u8 = 6;
const STRANGER: u8 = 8;
const MNT_NEW: u8 = 21;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn key(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

fn pk(n: u8) -> PublicKey {
    PublicKey::Ed25519(e4_common::public_key(&e4_common::seed(n)))
}

fn sig_over(n: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(
        e4_common::public_key(&e4_common::seed(n)),
        e4_common::sshsig_sign(&e4_common::seed(n), NAMESPACE, msg),
    )
}

fn nonce(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

fn fresh(tag: &str) -> impl FnMut() -> Result<[u8; 16]> + '_ {
    let mut i = 0u32;
    move || {
        i += 1;
        Ok(nonce(&format!("{tag}/{i}")))
    }
}

// ---------------------------------------------------------------- trust views

fn sorted_keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| pk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

/// Owner `OWN`, maintainers `maint`, no automation, no `_actors`.
fn view_with(maint: &[u8]) -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: sorted_keys(&[OWN]),
        maintainer_keys: sorted_keys(maint),
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = s0.signing_message().expect("msg");
    s0.sigs = vec![sig_over(OWN, &msg)];
    let id0 = s0.id().expect("id");
    let anchor = verify_anchor_chain(&[s0], &id0, None).expect("chain").latest();
    TrustView::new(anchor, &[] as &[ActorKey], h(0x77))
}

fn view() -> TrustView {
    view_with(&[MNT])
}

// ---------------------------------------------------------------- records and the store

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([0x77; 16], Hash::ZERO)).expect("mem")
}

fn rec(table: &str, id: &str, pairs: Vec<(String, Value)>, tag: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("{tag}/{table}/{id}/{name}")),
                name,
                value,
            })
            .collect(),
    }
}

fn t_rec(id: &str, name: &str, tag: &str) -> Record {
    rec("t", id, vec![("name".into(), s(name)), ("tag".into(), s(tag))], "t")
}

fn guard_rec(row: &GuardRow, tag: &str) -> Record {
    rec("_guard", row.id(), row.fields().expect("row"), tag)
}

fn actor_rec(name: &str, k: u8) -> Record {
    rec(
        "_actors",
        name,
        vec![("keys".into(), Value::List(vec![Value::Bytes(pk(k).bytes())])), ("revoked".into(), Value::List(vec![]))],
        "actor",
    )
}

fn tuned() -> LimitsRow {
    LimitsRow {
        max_file_bytes: 8 << 30,
        ..LimitsRow::default()
    }
}

fn ins(r: Record) -> WriteOp {
    WriteOp::Insert((r.table.clone(), r.id.clone()), Version::Full(r))
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("c").db_root).expect("db")
}

fn leaf(r: &dyn BackendRead, table: &str, id: &str) -> Option<Hash> {
    let root = head_db(r).get(table)?;
    prolly::get(&StoreNodes(r), &root, id.as_bytes()).expect("get")
}

/// One raw commit of session `by` (its header included): what earlier
/// stages wrote, not through the gate.
fn raw(b: &mut dyn Backend, by: &str, edits: &[(&str, &str, Option<&Record>)]) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
    let db = head_db(&*txn);
    let hdr = headers::header_record(by);
    let mut all: Vec<(String, String, Option<Record>)> =
        edits.iter().map(|(t, i, r)| ((*t).to_owned(), (*i).to_owned(), r.cloned())).collect();
    all.push(("_sessions".to_owned(), hdr.id.clone(), Some(hdr)));
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for (t, id, r) in &all {
        let v = r.as_ref().map(|r| txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put"));
        per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> =
        tables.iter().filter(|(_, x)| **x != prolly::empty_root()).map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: head.time_ms.max(T0) + 1000,
        session: headers::session_id(by),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let hd = commit::write_commit(&mut *txn, &c).expect("commit");
    history::step(&mut *txn, hd).expect("step");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

/// `t` holds `a` and `c` (tag `alpha`) and `b` (tag `beta`).
fn seeded() -> MemBackend {
    let mut b = mem();
    let (a, bb, c) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("c", "cy", "alpha"));
    raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "c", Some(&c))]);
    b
}

fn mask(b: &mut dyn Backend, v: &Hash) {
    let masked = {
        let s = b.snapshot().expect("s");
        record::mask_bytes(&s.object(v).expect("o").expect("stored").bytes).expect("mask bytes")
    };
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    txn.mask_object(v, &masked).expect("mask");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

/// Head, open pending entries, the local state (limits and the rest), and
/// the index tables: the four things a failure in the lock leaves alone.
#[derive(Debug, PartialEq)]
struct Four {
    head: Head,
    pending: Vec<Pending>,
    local: Hash,
    index: Vec<(Vec<u8>, Vec<u8>)>,
}

fn index_of(b: &dyn Backend) -> Vec<(Vec<u8>, Vec<u8>)> {
    let s = b.snapshot().expect("s");
    let mut index = Vec::new();
    s.kv_scan(Kv::IndexMeta, KeyRange::all(), &mut |k, v| {
        index.push((k.to_vec(), v.to_vec()));
        ScanStep::Continue
    })
    .expect("scan");
    index
}

fn four(b: &dyn Backend) -> Four {
    let index = index_of(b);
    let s = b.snapshot().expect("s");
    Four {
        head: s.head(),
        pending: replay::open_pending(&*s).expect("pending"),
        local: s.local_hash().expect("local"),
        index,
    }
}

/// [`seeded`] on a store whose index covers `t.name` (as `e3_t5_more.rs`).
fn indexed() -> (MemBackend, IndexConfig) {
    let spec = IndexSpec::new(&[("name", FieldType::Str)]);
    let cfg = IndexConfig::new(Arc::new(FixedSpecs([("t".to_owned(), spec)].into())), Arc::new(ReplayHolds));
    let mut b = MemBackend::new(maint::with_index(replay::engine_config([0x78; 16], Hash::ZERO), cfg.clone())).expect("mem");
    let (a, bb, c) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("c", "cy", "alpha"));
    raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "c", Some(&c))]);
    (b, cfg)
}

// ---------------------------------------------------------------- requests

fn gate_header(actor: &str, touched: &[(String, String)], deletes: &[(String, String)]) -> Record {
    let mut hd = headers::header(actor);
    hd.started_ms = T0;
    let mut t = touched.to_vec();
    t.sort();
    hd.touched = t;
    let mut d = deletes.to_vec();
    d.sort();
    hd.deletes = d
        .into_iter()
        .map(|(table, id)| Deletion {
            table,
            id,
            reason: "cleanup".to_owned(),
        })
        .collect();
    let mut i = 0u32;
    hd.to_record(&mut || {
        i += 1;
        Ok(nonce(&format!("t7-header/{actor}/{i}")))
    })
    .expect("header")
}

fn op_key(op: &WriteOp) -> (String, String) {
    match op {
        WriteOp::Insert(k, _) | WriteOp::Replace(k, _) | WriteOp::Delete(k) | WriteOp::Patch { key: k, .. } => k.clone(),
    }
}

fn request(actor: &str, ops: Vec<WriteOp>) -> Request {
    let touched: Vec<(String, String)> = ops.iter().filter(|o| !matches!(o, WriteOp::Delete(_))).map(op_key).collect();
    let deletes: Vec<(String, String)> = ops.iter().filter(|o| matches!(o, WriteOp::Delete(_))).map(op_key).collect();
    Request {
        entry: Entry::Commit,
        args: OpArgs::None,
        header: gate_header(actor, &touched, &deletes),
        ops,
    }
}

fn header_id(r: &Record) -> Hash {
    systables::parse_hex(&r.id).expect("hex")
}

fn extras() -> Extras {
    Extras {
        levels: Some(Levels::new()),
        rate: Some(Vec::new()),
        ..Extras::default()
    }
}

fn intent(p: &Preview) -> Intent<'_> {
    Intent {
        expected_base: p.base,
        report_hash: p.report_hash,
        report_body: &p.body,
    }
}

fn signed(c: cretula::evidence::Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

/// Confirmations covering every confirmable reason, the bounds, and the
/// severity of `report` (`signers` as `(actor, key seed)`).
fn confirmations(report: &Report, hash: Hash, signers: &[(&str, u8)]) -> Vec<SignedClaim> {
    confirmations_until(report, hash, signers, None)
}

/// [`confirmations`] with an expiry (an automation confirmation needs one).
fn confirmations_until(report: &Report, hash: Hash, signers: &[(&str, u8)], expires_ms: Option<i64>) -> Vec<SignedClaim> {
    let Verdict::Confirm(sev) = report.verdict else { return Vec::new() };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let impacts = authorization::report_impacts(report, Some(&own)).expect("impacts");
    let body = ConfirmBody {
        expires_ms,
        bounds: impacts.iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect(),
        max_severity: sev,
        reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("k")).collect(),
        report_hash_seen: hash,
    };
    signers
        .iter()
        .map(|(actor, k)| {
            signed(guard::confirm_claim(Subject::Change(report.change_digest), actor, 1_000, h(0xa3), &body).expect("claim"), *k)
        })
        .collect()
}

/// The confirmations a preview's verdict needs: the owner, and the
/// maintainer too for `critical`.
fn approve(p: &Preview) -> Vec<SignedClaim> {
    let signers: &[(&str, u8)] = match p.report.verdict {
        Verdict::Confirm(Severity::Critical) => &[("owner", OWN), ("maintainer", MNT)],
        _ => &[("owner", OWN)],
    };
    confirmations(&p.report, p.report_hash, signers)
}

fn land(b: &mut MemBackend, req: &Request, views: &dyn ViewSource) -> std::result::Result<gate::Landed, Refusal> {
    land_with(b, req, views, &Options::new(NOW))
}

fn land_with(b: &mut MemBackend, req: &Request, views: &dyn ViewSource, opts: &Options<'_>) -> std::result::Result<gate::Landed, Refusal> {
    let x = extras();
    let pv = gate::preview(&*b, req, &[], views, &x, NOW).expect("preview");
    let claims = approve(&pv);
    gate::apply(b, req, &intent(&pv), &claims, views, &x, opts)
}

fn codes(r: &Report) -> BTreeSet<&'static str> {
    r.reasons.iter().map(|x| x.instance.code()).collect()
}

/// The batch's suggested reviews reach A7 through `Extras::reviews`:
/// five with one reason are `a7-tidy-reviews` low, on the
/// preview and in the lock; none, or four, are not judged tidy.
#[test]
fn suggested_reviews_reach_a7() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let req = request("ada", vec![ins(t_rec("d", "dee", "alpha"))]);
    let reviews = |n: u8| -> Vec<Review> {
        (0..n)
            .map(|i| Review {
                claim: h(0x40 + i),
                reason: h(0x99),
                passed: i % 2 == 0,
            })
            .collect()
    };
    let plain = gate::preview(&b, &req, &[], &hv, &extras(), NOW).expect("preview");
    assert!(!codes(&plain.report).contains("a7-tidy-reviews"));
    let four = Extras {
        reviews: Some(reviews(4)),
        ..extras()
    };
    assert!(!codes(&gate::preview(&b, &req, &[], &hv, &four, NOW).expect("preview").report).contains("a7-tidy-reviews"));
    let x = Extras {
        reviews: Some(reviews(5)),
        ..extras()
    };
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert!(codes(&pv.report).contains("a7-tidy-reviews"), "{:?}", codes(&pv.report));
    let a7 = pv.report.reasons.iter().find(|r| r.instance.code() == "a7-tidy-reviews").expect("a7");
    assert_eq!(a7.effective, Severity::Low);
    // The lock recomputes the report from its own extras: without the
    // reviews it is another report.
    let claims = confirmations(&pv.report, pv.report_hash, &[("owner", OWN)]);
    assert!(matches!(
        gate::apply(&mut b, &req, &intent(&pv), &claims, &hv, &extras(), &Options::new(NOW)),
        Err(Refusal::Stale { .. })
    ));
    gate::apply(&mut b, &req, &intent(&pv), &claims, &hv, &x, &Options::new(NOW)).expect("lands with the same reviews");
}

// ---------------------------------------------------------------- 1. nothing on failure

#[test]
fn a_failure_in_the_lock_leaves_head_pending_local_state_and_index_as_they_were() {
    let (mut b, cfg) = indexed();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let opts = Options {
        index: Some(&cfg),
        ..Options::new(NOW)
    };
    // A landed write through `maint::finish` fills the index first.
    let empty = index_of(&b);
    land_with(&mut b, &request("first", vec![ins(t_rec("f", "fay", "alpha"))]), &hv, &opts).expect("lands");
    assert!(index_of(&b).len() > empty.len(), "the landed write went through maint::finish");
    // A reject: a `limits` row that does not decode (control-row-invalid).
    let mut fields = GuardRow::Limits(LimitsRow::default()).fields().expect("f");
    for (n, v) in &mut fields {
        if n == "reserve_percent" {
            *v = Value::Int(101);
        }
    }
    let req = request("bad", vec![ins(rec("_guard", "limits", fields, "bad"))]);
    let before = four(&b);
    assert!(!before.index.is_empty(), "the index tables are not empty");
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Reject);
    let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &opts);
    assert!(matches!(r, Err(Refusal::Rejected { .. })), "{r:?}");
    assert_eq!(four(&b), before, "a reject writes nothing");
    // A confirmation that is not `ok`: the call fails and lists it.
    let req = request("cap", vec![ins(guard_rec(&GuardRow::Limits(tuned()), "cap"))]);
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::Low));
    let stranger = confirmations(&pv.report, pv.report_hash, &[("owner", STRANGER)]);
    let r = gate::apply(&mut b, &req, &intent(&pv), &stranger, &hv, &x, &opts);
    match &r {
        Err(Refusal::Confirmations(states)) => {
            assert_eq!(states.len(), 1);
            assert_ne!(states[0].1, "ok");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before, "a confirmation that does not count writes nothing");
    // No confirmation at all for a `confirm` verdict.
    let r = gate::apply(&mut b, &req, &intent(&pv), &[], &hv, &x, &opts);
    assert!(matches!(r, Err(Refusal::Unconfirmed { approval: Approval::Unconfirmed, .. })), "{r:?}");
    assert_eq!(four(&b), before);
    // Another base.
    let moved = Intent {
        expected_base: h(0x99),
        ..intent(&pv)
    };
    let r = gate::apply(&mut b, &req, &moved, &approve(&pv), &hv, &x, &opts);
    assert!(matches!(r, Err(Refusal::Stale { at: None })), "{r:?}");
    assert_eq!(four(&b), before);
}

// ---------------------------------------------------------------- 2. stale and the first field

#[test]
fn stale_names_the_first_differing_field_of_the_callers_body_and_a_hash_alone_names_none() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let anna = rec("t", "a", vec![("name".into(), s("anna")), ("tag".into(), s("alpha"))], "edit");
    let req = request("edit", vec![WriteOp::Replace(key("t", "a"), Version::Full(anna))]);
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    // Same root: `c` is masked, the head does not move.
    mask(&mut b, &t_rec("c", "cy", "alpha").hash().expect("h"));
    let before = four(&b);
    assert_eq!(before.head.commit, pv.base, "masking keeps the root");
    let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
    match &r {
        Err(Refusal::Stale { at }) => assert_eq!(at.as_deref(), Some("9[1]"), "key 9 (groups), the `t` row"),
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before);
    // Only the hash, no body: refused, nothing derived from the hash.
    let bare = Intent {
        report_body: &[],
        ..intent(&pv)
    };
    let r = gate::apply(&mut b, &req, &bare, &approve(&pv), &hv, &x, &Options::new(NOW));
    match &r {
        Err(Refusal::Error(Error::Invalid { what })) => assert!(what.contains("report_hash"), "{what}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before);
    assert_eq!(gate::first_difference(&[], &pv.body), None);
}

// ---------------------------------------------------------------- 3. one view, three paths

fn groups_fixture() -> StepView {
    let groups = GuardRow::Groups(vec![("t".to_owned(), vec!["tag".to_owned()])]);
    StepView {
        controls: Snapshot::from([(key("_guard", "groups"), Version::Full(guard_rec(&groups, "groups")))]),
        trust: Some(view()),
    }
}

#[test]
fn three_paths_judge_on_one_step_before_view() {
    let b = seeded();
    let sv = groups_fixture();
    let fixed = FixedView(sv.clone());
    let x = extras();
    let req = request("tri", vec![ins(t_rec("x", "xia", "alpha"))]);
    let pv = gate::preview(&b, &req, &[], &fixed, &x, NOW).expect("preview");
    // The fixture's step-before row decides the groups; the store has none.
    assert!(pv.report.groups.iter().any(|g| g.group == GroupKey::new("t", Some(vec![s("alpha")]))));
    let base: Snapshot = ["a", "b", "c"]
        .iter()
        .zip(["ann", "ben", "cy"])
        .zip(["alpha", "beta", "alpha"])
        .map(|((id, n), t)| (key("t", id), Version::Full(t_rec(id, n, t))))
        .collect();
    let mut ops = vec![ins(req.header.clone())];
    ops.extend(req.ops.iter().cloned());
    let input = |committer: Committer, entry: Entry| StepInput {
        view: &sv,
        base: &base,
        ops: &ops,
        committer,
        entry,
        args: OpArgs::None,
        op_root: pv.report.db_root,
        t_ms: NOW,
        extras: &x,
        state: Vec::new(),
    };
    let ci = gate::ci_judge(input(Committer::replay(NOW), Entry::Merge), None, &[]).expect("ci");
    let rp = gate::replay_judge(input(Committer::replay(NOW), Entry::Replay)).expect("replay");
    for other in [&ci.judged.report, &rp.report] {
        assert_eq!(other.groups, pv.report.groups);
        assert_eq!(other.reasons, pv.report.reasons);
        assert_eq!(other.change_digest, pv.report.change_digest);
        assert_eq!(other.policy, pv.report.policy);
        assert_eq!(other.trust_view, pv.report.trust_view);
        assert_eq!(other.verdict, pv.report.verdict);
    }
}

#[test]
fn local_success_releases_its_control_rows_in_the_same_transaction() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let row = guard_rec(&GuardRow::Limits(tuned()), "tuned");
    let req = request("lim", vec![ins(row.clone())]);
    let landed = land(&mut b, &req, &hv).expect("lands");
    assert_eq!(landed.confirmations.len(), 1);
    let s = b.snapshot().expect("s");
    assert_eq!(s.local().limits, Some(tuned().space_limits().expect("limits")), "the one SetLimits write point");
    assert!(replay::open_pending(&*s).expect("pending").is_empty(), "no pending entry is left");
    let after = hv.view(&*s).expect("view");
    assert_eq!(after.controls.get(&key("_guard", "limits")), Some(&Version::Full(row)));
}

// ---------------------------------------------------------------- 4. receipt roots

#[test]
fn the_landing_root_without_report_and_confirmations_is_the_operation_root() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let req = request("root", vec![ins(guard_rec(&GuardRow::Limits(tuned()), "root"))]);
    let landed = land(&mut b, &req, &hv).expect("lands");
    assert_eq!(landed.added.len(), 2, "the report and one confirmation");
    assert_eq!(landed.operation_root, landed.report.db_root);
    let s = b.snapshot().expect("s");
    let c = commit::read_commit(&*s, &s.head().commit).expect("commit");
    assert_eq!(c.impact, Some(landed.report_hash), "a local commit's impact is its report hash");
    assert!(c.level_roots.is_empty());
    assert_eq!(c.db_root, landed.landing_root);
    assert_ne!(landed.landing_root, landed.operation_root);
    let db = commit::read_db(&*s, &landed.landing_root).expect("db");
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, id) in &landed.added {
        let edits: BTreeMap<Vec<u8>, Option<Hash>> = BTreeMap::from([(id.as_bytes().to_vec(), None)]);
        let up = prolly::apply(&StoreNodes(&*s), &tables[t], &edits).expect("apply");
        if up.root == prolly::empty_root() {
            tables.remove(t);
        } else {
            tables.insert(t.clone(), up.root);
        }
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, x)| (n.as_str(), *x)).collect();
    assert_eq!(DbRoot::new(&pairs).expect("db").hash().expect("hash"), landed.operation_root);
    // The report row is the body the receipt names.
    let v = leaf(&*s, "_reports", &landed.report_hash.to_hex()).expect("report row");
    let row = Record::decode(&s.object(&v).expect("o").expect("stored").bytes).expect("rec");
    let body = systables::Report::from_record(&row).expect("report").body;
    assert_eq!(guard::decode_report(&body).expect("decode"), landed.report);
}

// ---------------------------------------------------------------- 5. replay writes no impact

#[test]
fn replay_from_the_root_writes_no_impact_for_a_step_that_carries_a_report() {
    use replay_common::{Fake, edit, edits, file, header, header_file, hex};
    let report = Report::new(
        Op::plain(OpKind::Work, Entry::Commit),
        h(1),
        "ana",
        "test:ana",
        PolicyRoots::default(),
        h(0x32),
        h(0x33),
        h(0x34),
    );
    let body = guard::encode_report(&report).expect("body");
    let row = systables::Report {
        hash: guard::report_hash(&body),
        body,
    };
    let rep = row.to_record(&mut fresh("rep")).expect("report record");
    let scope = systables::id_scope("_reports", &rep.id).expect("scope");
    let path = format!("db/_reports/{scope}/{}.vtx", &rep.id[..12]);
    let mut src = Fake::new(20);
    let e = vec![edit(header_file(&header("ana", &[], &[]))), edit((path, file("_reports", &scope, &[rep])))];
    let tip = src.child(None, replay_common::T0, &edits(&e));
    let mut b = mem();
    replay::load_git(&mut b, &mut src, &hex(&tip), &replay::Options::new(1)).expect("load");
    let s = b.snapshot().expect("s");
    let c = commit::read_commit(&*s, &s.head().commit).expect("commit");
    assert!(leaf(&*s, "_reports", &row.hash.to_hex()).is_some(), "the report row is replayed");
    assert_eq!(c.impact, None, "a replayed commit never carries impact");
    assert!(c.level_roots.is_empty());
}

// ---------------------------------------------------------------- 7. competing writers

#[test]
fn of_two_competing_writers_the_later_sees_the_earlier_commit_and_is_stale() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let ra = request("wa", vec![ins(t_rec("p", "pia", "alpha"))]);
    let rb = request("wb", vec![ins(t_rec("q", "quin", "beta"))]);
    let pa = gate::preview(&b, &ra, &[], &hv, &x, NOW).expect("a");
    let pb = gate::preview(&b, &rb, &[], &hv, &x, NOW).expect("b");
    assert_eq!(pa.base, pb.base);
    let ca = approve(&pa);
    // A lands after B's admission and before B takes the lock.
    let hook = |bk: &mut dyn Backend| -> Result<()> {
        gate::apply(bk, &ra, &intent(&pa), &ca, &hv, &x, &Options::new(NOW))
            .map(|_| ())
            .map_err(|e| Error::invalid(&format!("{e:?}")))
    };
    let opts = Options {
        before_lock: Some(&hook),
        ..Options::new(NOW)
    };
    let r = gate::apply(&mut b, &rb, &intent(&pb), &approve(&pb), &hv, &x, &opts);
    assert!(matches!(r, Err(Refusal::Stale { at: None })), "{r:?}");
    let s = b.snapshot().expect("s");
    let c = commit::read_commit(&*s, &s.head().commit).expect("commit");
    assert_eq!(c.session, header_id(&ra.header), "the head is the earlier writer's");
    assert!(leaf(&*s, "t", "p").is_some());
    assert!(leaf(&*s, "t", "q").is_none(), "the later writer wrote nothing");
}

// ---------------------------------------------------------------- 8. CI

#[test]
fn ci_does_not_count_the_candidates_own_new_keys() {
    let gate_view = view_with(&[MNT]);
    let candidate = view_with(&[MNT, MNT_NEW]);
    let sv = StepView {
        controls: Snapshot::new(),
        trust: Some(gate_view),
    };
    let x = extras();
    let hdr = gate_header("cand", &[key("_actors", "ada")], &[]);
    let ops = vec![ins(hdr), ins(actor_rec("ada", ADA))];
    let empty = Snapshot::new();
    let input = || StepInput {
        view: &sv,
        base: &empty,
        ops: &ops,
        committer: Committer::replay(NOW),
        entry: Entry::Merge,
        args: OpArgs::None,
        op_root: h(0x44),
        t_ms: NOW,
        extras: &x,
        state: Vec::new(),
    };
    let j = gate::judge(input()).expect("judge");
    assert_eq!(j.report.verdict, Verdict::Confirm(Severity::Critical), "{:?}", codes(&j.report));
    let hash = guard::report_hash(&guard::encode_report(&j.report).expect("body"));
    let with = |m: u8| -> Vec<(SignedClaim, Hash)> {
        confirmations(&j.report, hash, &[("owner", OWN), ("maintainer", m)]).into_iter().zip([h(0xc1), h(0xc2)]).collect()
    };
    let out = gate::ci_judge(input(), Some(&candidate), &with(MNT_NEW)).expect("ci");
    assert!(!out.released, "a key only the candidate adds approves nothing");
    assert_eq!(out.approval, Approval::PairMissing);
    assert!(out.confirmations.iter().any(|(_, st)| *st == "confirm-new-key"), "{:?}", out.confirmations);
    let out = gate::ci_judge(input(), Some(&candidate), &with(MNT)).expect("ci");
    assert!(out.released, "the base maintainer key does: {:?}", out.confirmations);
}

// ---------------------------------------------------------------- 9. old undelete hash

#[test]
fn ordinary_and_capacity_entries_cannot_claim_an_undelete() {
    let mut b = seeded();
    raw(&mut b, "del", &[("t", "a", None)]);
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let a = t_rec("a", "ann", "alpha");
    let mut req = request("und", vec![ins(a.clone())]);
    let normal = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    req.entry = Entry::Undelete;
    req.args = OpArgs::Undelete(vec![("t".to_owned(), "a".to_owned(), a.hash().expect("h"))]);
    let before = four(&b);
    assert!(gate::preview(&b, &req, &[], &hv, &x, NOW).is_err());
    assert!(gate::apply(&mut b, &req, &intent(&normal), &[], &hv, &x, &Options::new(NOW)).is_err());
    assert!(gate::apply_capacity(&mut b, &req, &intent(&normal), &[], &hv, &x, &Options::new(NOW)).is_err());
    assert_eq!(four(&b), before);
}

// ---------------------------------------------------------------- 10. admission

#[test]
fn admission_counts_report_and_confirmations_while_the_report_stays_the_same() {
    let b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let row = guard_rec(&GuardRow::Limits(tuned()), "adm");
    let req = request("adm", vec![ins(row.clone())]);
    let bare = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    let claims = approve(&bare);
    assert_eq!(claims.len(), 1);
    let with = gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("preview");
    assert_eq!(with.body, bare.body, "confirmations do not change the report");
    assert_eq!(with.report_hash, bare.report_hash);
    assert!(with.admission.object_bytes > bare.admission.object_bytes, "{:?} {:?}", with.admission, bare.admission);
    assert!(with.admission.objects > bare.admission.objects);
    let records = (req.header.encode().expect("e").len() + row.encode().expect("e").len() + bare.body.len()) as u64;
    assert!(bare.admission.object_bytes >= records, "records and the report are counted");
    assert!(bare.admission.kv_entries > 0 && bare.admission.kv_bytes > 0, "derived entries and the index are counted");
    assert!(bare.admission.local_changes, "a limits row changes the local state");
    assert_eq!(bare.admission.steps, 1);
}

// ---------------------------------------------------------------- 11. control rows

#[test]
fn an_unreadable_control_row_never_takes_effect_and_candidates_wait_for_release() {
    let l1 = guard_rec(&GuardRow::Limits(LimitsRow::default()), "l1");
    let l2 = guard_rec(&GuardRow::Limits(tuned()), "l2");
    let before = StepView {
        controls: Snapshot::from([
            (key("_guard", "limits"), Version::Full(l1.clone())),
            (key("_actors", "ada"), Version::Full(actor_rec("ada", ADA))),
        ]),
        trust: None,
    };
    let hdr = gate_header("ctl", &[], &[]);
    let hid = header_id(&hdr);
    let ops = vec![
        ins(hdr.clone()),
        ins(actor_rec("bob", BOB)),
        WriteOp::Replace(key("_guard", "limits"), Version::Full(l2.clone())),
        WriteOp::Delete(key("_actors", "ada")),
    ];
    let m = guard::materialize(&before.controls, &ops, Committer::Local(hid)).expect("materialize");
    let kept = gate::released_view(&before, &m.rows, false).expect("kept");
    assert_eq!(kept, before.controls, "a new key is not in, a replaced row reads old, a deleted row stays");
    let released = gate::released_view(&before, &m.rows, true).expect("released");
    assert!(released.contains_key(&key("_actors", "bob")));
    assert!(!released.contains_key(&key("_actors", "ada")));
    assert_eq!(released.get(&key("_guard", "limits")), Some(&Version::Full(l2.clone())));
    // A candidate that cannot be read never becomes a leaf, released or not.
    let masked = vec![ins(hdr), WriteOp::Replace(key("_guard", "limits"), Version::Masked(l2.hash().expect("h")))];
    let m = guard::materialize(&before.controls, &masked, Committer::Local(hid)).expect("materialize");
    let after = gate::released_view(&before, &m.rows, true).expect("released");
    assert_eq!(after.get(&key("_guard", "limits")), Some(&Version::Full(l1)));
    // Through the entry: a row that does not decode is refused and the
    // effective view stays.
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let bad = rec("_guard", "limits", vec![("min_age_days".into(), Value::Int(3))], "bad-limits");
    let r = land(&mut b, &request("badrow", vec![ins(bad)]), &hv);
    assert!(matches!(r, Err(Refusal::Rejected { .. })), "{r:?}");
    assert!(hv.view(&*b.snapshot().expect("s")).expect("view").controls.is_empty());
}

// ---------------------------------------------------------------- wiring carried to T7

#[test]
fn step_signers_are_derived_from_the_steps_new_headers_and_the_view() {
    let sv = StepView {
        controls: Snapshot::new(),
        trust: Some(view()),
    };
    let x = extras();
    let h1 = gate_header("maintainer", &[key("t", "x")], &[]);
    let h2 = gate_header("kim", &[], &[]);
    let ops = vec![ins(h1.clone()), ins(h2), ins(t_rec("x", "xia", "alpha"))];
    let empty = Snapshot::new();
    let j = gate::judge(StepInput {
        view: &sv,
        base: &empty,
        ops: &ops,
        committer: Committer::Local(header_id(&h1)),
        entry: Entry::Commit,
        args: OpArgs::None,
        op_root: h(0x45),
        t_ms: NOW,
        extras: &x,
        state: Vec::new(),
    })
    .expect("judge");
    assert_eq!(j.event.signers.actors, BTreeSet::from(["kim".to_owned(), "maintainer".to_owned()]));
    assert_eq!(j.event.signers.keys, BTreeSet::from([pk(MNT).bytes()]));
    assert_eq!(gate::step_signers(&j.step, None).keys, BTreeSet::new());
}

/// A12 reads the scope the nominal header declares. A header with a grant stays undeclared `low` until the grant's
/// scope is read; an empty scope declares nothing; a record moved out of
/// the scope (in before, out after) is outside it.
#[test]
fn a12_reads_the_scope_the_nominal_header_declares() {
    let sv = StepView {
        controls: Snapshot::new(),
        trust: Some(view()),
    };
    let x = extras();
    let base = Snapshot::from([(key("t", "a"), Version::Full(t_rec("a", "ada", "alpha")))]);
    let a12 = |scope: Option<&str>, grant: Option<Hash>, op: WriteOp| -> Vec<(&'static str, Severity)> {
        let mut hd = headers::header("kim");
        hd.started_ms = T0;
        hd.scope = scope.map(str::to_owned);
        hd.grant = grant;
        hd.touched = vec![op_key(&op)];
        let mut i = 0u32;
        let header = hd
            .to_record(&mut || {
                i += 1;
                Ok(nonce(&format!("t8b-header/{i}")))
            })
            .expect("header");
        let ops = vec![ins(header.clone()), op];
        let j = gate::judge(StepInput {
            view: &sv,
            base: &base,
            ops: &ops,
            committer: Committer::Local(header_id(&header)),
            entry: Entry::Commit,
            args: OpArgs::None,
            op_root: h(0x46),
            t_ms: NOW,
            extras: &x,
            state: Vec::new(),
        })
        .expect("judge");
        j.report.reasons.iter().filter(|r| r.instance.code().starts_with("a12-")).map(|r| (r.instance.code(), r.effective)).collect()
    };
    let inside = || ins(t_rec("b", "bob", "alpha"));
    let outside = || ins(t_rec("c", "cy", "beta"));
    let moved_out = || WriteOp::Replace(key("t", "a"), Version::Full(t_rec("a", "ada", "beta")));
    let scope = Some("tag = alpha");
    let undeclared = vec![("a12-scope-undeclared", Severity::Low)];
    let violation = vec![("a12-scope-violation", Severity::Low)];
    assert_eq!(a12(scope, None, inside()), Vec::<(&str, Severity)>::new());
    assert_eq!(a12(scope, None, outside()), violation);
    assert_eq!(a12(scope, None, moved_out()), violation);
    assert_eq!(a12(None, None, inside()), undeclared);
    for empty in ["", "   "] {
        assert_eq!(a12(Some(empty), None, inside()), undeclared, "{empty:?}");
    }
    for op in [inside(), outside(), moved_out()] {
        assert_eq!(a12(scope, Some(h(0x99)), op), undeclared);
    }
}

#[test]
fn the_views_roles_decide_whether_a_signed_freeze_is_legal() {
    let tv = view();
    let sig = sig_over(OWN, &freeze_signing_message("ops-halt", 0).expect("msg"));
    let roles = emergency::view_roles(&tv);
    let FreezeOutcome::Write(row) = emergency::freeze(None, "ops-halt", 0, &sig, &roles).expect("freeze") else {
        panic!("a freeze to write");
    };
    let hdr = gate_header("frz", &[key("_guard", "freeze")], &[]);
    let ops = vec![ins(hdr.clone()), ins(guard_rec(&GuardRow::Freeze(row), "frz"))];
    let x = extras();
    let empty = Snapshot::new();
    let judge = |trust: Option<TrustView>| {
        let sv = StepView {
            controls: Snapshot::new(),
            trust,
        };
        gate::judge(StepInput {
            view: &sv,
            base: &empty,
            ops: &ops,
            committer: Committer::Local(header_id(&hdr)),
            entry: Entry::Freeze,
            args: OpArgs::Freeze {
                reason: "ops-halt".to_owned(),
                epoch: 0,
            },
            op_root: h(0x46),
            t_ms: NOW,
            extras: &x,
            state: Vec::new(),
        })
        .expect("judge")
        .report
    };
    let with_roles = judge(Some(tv.clone()));
    assert!(!codes(&with_roles).contains("guard-freeze-direct"), "{:?}", codes(&with_roles));
    let without = judge(None);
    assert!(codes(&without).contains("guard-freeze-direct"));
    assert_eq!(without.verdict, Verdict::Reject);
}

#[test]
fn an_unreadable_suspension_gives_no_right_to_write() {
    let mut b = seeded();
    let sus = Suspension::Suspend {
        session: h(0x70),
        by: "owner".into(),
        reason: "ops-halt".into(),
    };
    let sus_rec = sus.to_record(&mut fresh("sus")).expect("suspend");
    raw(&mut b, "sus", &[("_suspends", &sus_rec.id.clone(), Some(&sus_rec))]);
    mask(&mut b, &sus_rec.hash().expect("h"));
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let req = request("late", vec![ins(t_rec("y", "yuki", "beta"))]);
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert!(codes(&pv.report).contains("session-suspended"));
    assert_eq!(pv.report.verdict, Verdict::Reject);
    let before = four(&b);
    let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
    match &r {
        Err(Refusal::Error(Error::Invalid { what })) => assert!(what.contains("session-suspended"), "{what}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before);
}

#[test]
fn the_gate_judges_p1_and_its_erase_gate_refuses_a_reintroduced_value() {
    let mut b = seeded();
    let z = t_rec("z", "zed", "alpha");
    raw(&mut b, "writer", &[("t", "z", Some(&z))]);
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge {
        views: &hv,
        extras: &x,
        t_ms: NOW,
    };
    use cretula::trash::PurgeJudge;
    let snap = b.snapshot().expect("s");
    assert!(judge.owner_may_sign(&*snap, &pk(OWN)));
    assert!(!judge.owner_may_sign(&*snap, &pk(MNT)));
    assert!(judge.active_controls(&*snap).expect("controls").is_empty());
    drop(snap);
    let targets = vec![PurgeTarget {
        table: "t".to_owned(),
        id: "z".to_owned(),
        version: z.hash().expect("h"),
    }];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("s"), &targets).expect("deletes");
    let mut hd = headers::header("purger");
    hd.kind = cretula::session::SessionKind::Maintenance;
    hd.deletes = deletes
        .iter()
        .map(|(table, id)| Deletion {
            table: table.clone(),
            id: id.clone(),
            reason: "privacy".to_owned(),
        })
        .collect();
    let header = hd.to_record(&mut fresh("purger")).expect("header");
    let req = PurgeRequest {
        targets: targets.clone(),
        fields: vec!["name".to_owned()],
        reason: "privacy".to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header,
    };
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    assert_eq!(pv.refusal, None);
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
    assert!(pv.report.is_some(), "the gate judged P1");
    let claim = cretula::evidence::Claim {
        kind: "purge".to_owned(),
        subject: Subject::Change(pv.plan_hash),
        actor: "owner".to_owned(),
        valid_ms: 1_000,
        body: vec![
            ("reason".to_owned(), s("privacy")),
            (
                "targets".to_owned(),
                Value::List(vec![Value::List(vec![s("t"), s("z"), Value::Bytes(z.hash().expect("h").0.to_vec())])]),
            ),
        ],
        session: header_id(&req.header),
        supersedes: None,
    };
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop after P1")) } else { Ok(()) };
    let opts = PurgeOptions {
        fail_at: Some(&stop),
        ..PurgeOptions::new(NOW)
    };
    // P1's report asks for the ordinary confirmation (`a12-scope-undeclared`).
    let report = pv.report.as_ref().expect("report");
    let hash = pv.report_hash.expect("report hash");
    let it = Intent {
        expected_base: pv.base.commit,
        report_hash: hash,
        report_body: pv.body.as_deref().expect("body"),
    };
    let claims = confirmations(report, hash, &[("owner", OWN)]);
    let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &signed(claim, OWN), &it, &claims, &judge, &opts).expect("P1");
    assert!(matches!(out, PurgeOutcome::MaskedPendingRewrite { .. }), "{out:?}");
    // While the rewrite waits, a local write that brings the value back is
    // refused by the purge gate and writes nothing.
    let back = request("back", vec![ins(t_rec("y", "zed", "beta"))]);
    let before = four(&b);
    let r = land(&mut b, &back, &hv);
    match &r {
        Err(Refusal::Error(Error::Invalid { what })) => assert!(what.contains("purge-target-reintroduced"), "{what}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before);
}

struct Source(Option<AdoptionCase>);

impl AdoptionSource for Source {
    fn adoption(&self, _: &Adopt, _: &Pending) -> Option<AdoptionCase> {
        self.0.clone()
    }
}

#[test]
fn replays_adoption_policy_counts_only_adoptions_their_confirmations_approve() {
    let adopt = Adopt {
        from: h(1),
        kind: AdoptKind::Write,
        table: "t".to_owned(),
        id: "a".to_owned(),
        field: None,
        to: h(2),
        by: h(3),
        reason: None,
        supersedes: None,
    };
    let id = adopt.id().expect("id");
    let pending = Pending {
        kind: PendingKind::Unattributed,
        first_ms: 10,
        origin_ms: 10,
        object: Vec::new(),
        detail: Vec::new(),
    };
    let inst = ReasonInstance::new("a13-unattributed", Some("t"), None, None).expect("instance");
    let event = Event {
        subject: id,
        verdict: Verdict::Confirm(Severity::Low),
        reasons: vec![(inst.clone(), Severity::Low)],
        impacts: Vec::new(),
        signers: StepSigners::default(),
        anchor_extension: false,
    };
    let body = ConfirmBody {
        expires_ms: None,
        bounds: Vec::new(),
        max_severity: Severity::Low,
        reasons_acked: vec![inst.key().expect("key")],
        report_hash_seen: h(5),
    };
    let case = |k: u8| AdoptionCase {
        event: event.clone(),
        confirmations: vec![(signed(guard::confirm_claim(Subject::Change(id), "owner", 1_000, h(0xa3), &body).expect("c"), k), h(0xc1))],
        gate: view(),
        event_ms: T0,
    };
    assert!(!GuardAdopt(&Source(None)).allows(&adopt, &pending), "no material, no right");
    assert!(GuardAdopt(&Source(Some(case(OWN)))).allows(&adopt, &pending));
    assert!(!GuardAdopt(&Source(Some(case(STRANGER)))).allows(&adopt, &pending), "an unknown key does not count");
    let rv = Revert {
        session: h(4),
        by_session: h(5),
        reason: "mistake".to_owned(),
    };
    assert!(!GuardAdopt(&Source(None)).allows_revert(&rv, &pending));
    assert!(!GuardAdopt(&Source(Some(case(OWN)))).allows_revert(&rv, &pending), "no revert resolves an event yet");
    assert_ne!(gate::guard_adopt_policy(), replay::default_policy(), "another rule set, another policy id");
}

// ---------------------------------------------------------------- index, built-in rules, signers, old entry, freeze, space

#[test]
fn a_landed_write_goes_through_maint_finish_and_grows_the_index() {
    let (mut b, cfg) = indexed();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let opts = Options {
        index: Some(&cfg),
        ..Options::new(NOW)
    };
    land_with(&mut b, &request("ix1", vec![ins(t_rec("g", "gil", "beta"))]), &hv, &opts).expect("lands");
    let before = index_of(&b);
    assert!(!before.is_empty());
    land_with(&mut b, &request("ix2", vec![ins(t_rec("h", "hal", "beta"))]), &hv, &opts).expect("lands");
    let after = index_of(&b);
    assert_ne!(after, before, "the second write changed the index tables through maint::finish");
}

fn inv_targets(r: &Report, code: &str) -> BTreeSet<String> {
    r.reasons
        .iter()
        .filter(|x| x.instance.code() == code)
        .filter_map(|x| x.instance.target().map(str::to_owned))
        .collect()
}

#[test]
fn the_gate_refuses_a_retention_window_shorter_than_the_recycle_age() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let short = RetentionRow {
        keep_last: Some(1),
        keep_sealed: true,
        keep_since: Some(29),
        keep_tags: true,
    };
    let req = request("ret", vec![ins(guard_rec(&GuardRow::Retention(short), "ret"))]);
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert!(inv_targets(&pv.report, "inv-violated").contains("retention_ge_window"), "{:?}", codes(&pv.report));
    let before = four(&b);
    let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
    assert!(matches!(r, Err(Refusal::Rejected { .. })), "{r:?}");
    assert_eq!(four(&b), before);
    // A window as long as the age keeps the rule.
    let long = RetentionRow {
        keep_since: Some(30),
        ..short
    };
    let pv = gate::preview(&b, &request("ret2", vec![ins(guard_rec(&GuardRow::Retention(long), "ret2"))]), &[], &hv, &x, NOW)
        .expect("preview");
    assert!(!inv_targets(&pv.report, "inv-violated").contains("retention_ge_window"));
    // A step that writes only `limits` is not judged by the rule.
    let pv = gate::preview(&b, &request("lim2", vec![ins(guard_rec(&GuardRow::Limits(tuned()), "lim2"))]), &[], &hv, &x, NOW)
        .expect("preview");
    assert!(inv_targets(&pv.report, "inv-violated").is_empty() && inv_targets(&pv.report, "inv-unverified").is_empty());
}

#[test]
fn the_gate_refuses_actors_rows_naming_a_reserved_actor_the_owner_role_or_an_anchor_key() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let keys = |k: &[u8]| Value::List(k.iter().map(|n| Value::Bytes(pk(*n).bytes())).collect());
    let cases = vec![
        ("a reserved name", actor_rec("owner", ADA)),
        ("the owner role", rec("_actors", "ada", vec![("keys".into(), keys(&[ADA])), ("revoked".into(), keys(&[])), ("role".into(), s("owner"))], "role")),
        ("an anchor key", actor_rec("ada", OWN)),
        ("a revoked anchor key", rec("_actors", "ada", vec![("keys".into(), keys(&[ADA])), ("revoked".into(), keys(&[MNT]))], "rev")),
    ];
    for (i, (what, row)) in cases.into_iter().enumerate() {
        let req = request(&format!("act{i}"), vec![ins(row)]);
        let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
        assert!(inv_targets(&pv.report, "inv-violated").contains("actors_not_anchor"), "{what}: {:?}", codes(&pv.report));
        let before = four(&b);
        let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
        assert!(matches!(r, Err(Refusal::Rejected { .. })), "{what}: {r:?}");
        assert_eq!(four(&b), before);
    }
    // An ordinary actor with its own key keeps the rule.
    let ok = request("actok", vec![ins(actor_rec("ada", ADA))]);
    let pv = gate::preview(&b, &ok, &[], &hv, &x, NOW).expect("preview");
    assert!(!inv_targets(&pv.report, "inv-violated").contains("actors_not_anchor"));
    assert!(!inv_targets(&pv.report, "inv-unverified").contains("actors_not_anchor"));
    // Without a trust view there is no anchor to compare the key with.
    let blind = HeadView { trust: None };
    let pv = gate::preview(&b, &ok, &[], &blind, &x, NOW).expect("preview");
    assert!(inv_targets(&pv.report, "inv-unverified").contains("actors_not_anchor"), "{:?}", codes(&pv.report));
    assert_eq!(pv.report.verdict, Verdict::Reject);
}

#[test]
fn a_candidate_whose_new_header_cannot_be_read_approves_nothing() {
    let sv = StepView {
        controls: Snapshot::new(),
        trust: Some(view()),
    };
    let x = extras();
    let hdr = gate_header("maintainer", &[key("_actors", "ada")], &[]);
    let empty = Snapshot::new();
    let run = |ops: &[WriteOp]| {
        let input = || StepInput {
            view: &sv,
            base: &empty,
            ops,
            committer: Committer::replay(NOW),
            entry: Entry::Merge,
            args: OpArgs::None,
            op_root: h(0x47),
            t_ms: NOW,
            extras: &x,
            state: Vec::new(),
        };
        let j = gate::judge(input()).expect("judge");
        let hash = guard::report_hash(&guard::encode_report(&j.report).expect("body"));
        let pairs: Vec<(SignedClaim, Hash)> =
            confirmations(&j.report, hash, &[("owner", OWN), ("maintainer", MNT)]).into_iter().zip([h(0xd1), h(0xd2)]).collect();
        (j.signers_known, gate::ci_judge(input(), None, &pairs).expect("ci"))
    };
    let readable = [ins(hdr.clone()), ins(actor_rec("ada", ADA))];
    let (known, out) = run(&readable);
    assert!(known);
    assert!(!out.released, "the header's own actor cannot confirm");
    assert!(out.confirmations.iter().any(|(_, st)| *st == "confirm-self"));
    let masked = [
        WriteOp::Insert(key("_sessions", &hdr.id), Version::Masked(hdr.hash().expect("h"))),
        ins(actor_rec("ada", ADA)),
    ];
    let (known, out) = run(&masked);
    assert!(!known, "a masked new header hides the step's signers");
    assert!(!out.released, "unknown signers approve nothing: {:?}", out.confirmations);
    assert!(out.confirmations.iter().all(|(_, st)| *st == "confirm-self"), "{:?}", out.confirmations);
}

#[test]
fn a_frozen_store_refuses_every_write_but_its_unfreeze() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let sig = sig_over(OWN, &freeze_signing_message("ops-halt", 0).expect("msg"));
    let roles = emergency::view_roles(&tv);
    let FreezeOutcome::Write(row) = emergency::freeze(None, "ops-halt", 0, &sig, &roles).expect("freeze") else {
        panic!("a freeze to write");
    };
    raw(&mut b, "freezer", &[("_guard", "freeze", Some(&guard_rec(&GuardRow::Freeze(row.clone()), "frozen")))]);
    let req = request("late", vec![ins(t_rec("y", "yuki", "beta"))]);
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert!(codes(&pv.report).contains("store-frozen"));
    let before = four(&b);
    let r = gate::apply(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
    match &r {
        Err(Refusal::Error(Error::Invalid { what })) => assert!(what.contains("store-frozen"), "{what}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(four(&b), before);
    // The unfreeze step itself may write.
    let FreezeOutcome::Write(open) = emergency::unfreeze(Some(&row), Some(Role::Owner)).expect("unfreeze") else {
        panic!("an unfreeze to write");
    };
    let thaw = request("thaw", vec![WriteOp::Replace(key("_guard", "freeze"), Version::Full(guard_rec(&GuardRow::Freeze(open), "thaw")))]);
    let pv = gate::preview(&b, &thaw, &[], &hv, &x, NOW).expect("preview");
    assert!(!codes(&pv.report).contains("store-frozen"));
    assert!(codes(&pv.report).contains("a10-unfreeze"));
    land(&mut b, &thaw, &hv).expect("the unfreeze lands");
    land(&mut b, &req, &hv).expect("after it the write lands");
}

#[test]
fn admission_counts_records_report_confirmations_nodes_and_slack_part_by_part() {
    let b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let row = guard_rec(&GuardRow::Limits(tuned()), "parts");
    let req = request("parts", vec![ins(row.clone())]);
    let bare = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    let claims = approve(&bare);
    let with = gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("preview");
    let report_row = systables::Report {
        hash: bare.report_hash,
        body: bare.body.clone(),
    }
    .to_record(&mut fresh("parts-report"))
    .expect("report row");
    let len = |r: &Record| r.encode().expect("encode").len() as u64;
    let claim_rows: u64 = claims.iter().map(|c| len(&c.to_record(&mut fresh("parts-claim")).expect("claim row"))).sum();
    let base = len(&req.header) + len(&row) + len(&report_row);
    assert_eq!(bare.parts.records, base, "the header, the row, and the report row");
    assert_eq!(with.parts.records, base + claim_rows, "and each confirmation row");
    assert!(bare.parts.nodes > 0);
    assert!(with.parts.nodes > bare.parts.nodes, "the `_claims` nodes");
    for p in [&bare, &with] {
        assert_eq!(p.admission.object_bytes, p.parts.records + p.parts.nodes + p.parts.fixed + gate::ADMISSION_SLACK);
        assert!(p.parts.kv_records > 0);
        assert_eq!(p.admission.kv_bytes, p.parts.kv_records + gate::ADMISSION_SLACK);
    }
}

#[test]
fn a_write_the_store_cannot_admit_fails_full_and_writes_nothing() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let fb = b.space().expect("space").file_bytes;
    let limits = SpaceLimits {
        max_file_bytes: fb + 1024,
        warn_file_bytes: fb + 1024,
        reserve_percent: 0,
        emergency_bytes: 0,
    };
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 12)).expect("begin");
    txn.set_local(LocalChange::SetLimits(limits)).expect("limits");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
    let before = four(&b);
    let r = land(&mut b, &request("big", vec![ins(t_rec("q", "quin", "beta"))]), &hv);
    assert!(matches!(r, Err(Refusal::Error(Error::Full { .. }))), "{r:?}");
    assert_eq!(four(&b), before);
}

// ---------------------------------------------------------------- lowering and raising max_file_bytes

const AUTO: u8 = 10;
const MIB: i64 = 1 << 20;
const DAY_MS: i64 = 86_400_000;
const OWNER_AND_MAINTAINER: &[(&str, u8)] = &[("owner", OWN), ("maintainer", MNT)];

/// Owner `OWN`, maintainer `MNT`, automation `AUTO`.
fn view_auto() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: sorted_keys(&[OWN]),
        maintainer_keys: sorted_keys(&[MNT]),
        release_keys: vec![],
        automation_keys: sorted_keys(&[AUTO]),
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = s0.signing_message().expect("msg");
    s0.sigs = vec![sig_over(OWN, &msg)];
    let id0 = s0.id().expect("id");
    let anchor = verify_anchor_chain(&[s0], &id0, None).expect("chain").latest();
    TrustView::new(anchor, &[] as &[ActorKey], h(0x77))
}

fn lim(max: i64, warn: i64, emergency: i64) -> LimitsRow {
    LimitsRow {
        emergency_bytes: emergency,
        max_file_bytes: max,
        reserve_percent: 10,
        warn_file_bytes: warn,
    }
}

/// The write of `row` as the `limits` row: a replace when one is there.
fn limits_op(b: &dyn Backend, row: LimitsRow, tag: &str) -> WriteOp {
    let r = guard_rec(&GuardRow::Limits(row), tag);
    let present = leaf(&*b.snapshot().expect("s"), "_guard", "limits").is_some();
    if present { WriteOp::Replace(key("_guard", "limits"), Version::Full(r)) } else { ins(r) }
}

fn limits_req(b: &dyn Backend, tag: &str, row: LimitsRow) -> Request {
    request(tag, vec![limits_op(b, row, tag)])
}

fn land_by(b: &mut dyn Backend, req: &Request, views: &dyn ViewSource, signers: &[(&str, u8)]) -> std::result::Result<gate::Landed, Refusal> {
    let x = extras();
    let pv = gate::preview(&*b, req, &[], views, &x, NOW).expect("preview");
    let claims = confirmations(&pv.report, pv.report_hash, signers);
    gate::apply(b, req, &intent(&pv), &claims, views, &x, &Options::new(NOW))
}

/// `n` unreferenced records of about `chunk` bytes in one transaction of
/// `class` that keeps the head: the store grows, nothing else changes.
fn grow(b: &mut dyn Backend, class: WriteClass, n: usize, chunk: usize, tag: &str) -> Result<()> {
    let budget = (n * (chunk + (8 << 10)) + (64 << 10)) as u64;
    let mut txn = b.begin(class, SpaceBudget::new(budget))?;
    for i in 0..n {
        let r = rec("filler", &format!("{tag}-{i}"), vec![("blob".into(), Value::Bytes(vec![i as u8; chunk]))], tag);
        txn.put_object(ObjKind::RECORD, &r.encode()?)?;
    }
    let hd = txn.head();
    txn.commit(hd, Durability::Full)?;
    Ok(())
}

/// Ordinary writes until the store admits no more of them, in smaller and
/// smaller pieces: a store that grew to its limit by itself.
fn fill_to_the_limit(b: &mut dyn Backend) {
    let mut k = 0;
    for chunk in [1 << 20, 64 << 10, 4 << 10] {
        loop {
            k += 1;
            match grow(b, WriteClass::Normal, 1, chunk, &format!("fill{k}")) {
                Ok(()) => {}
                Err(Error::Full { .. }) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
    }
}

fn max_now(b: &dyn Backend) -> Option<u64> {
    b.snapshot().expect("s").local().limits.map(|l| l.max_file_bytes)
}

fn files(vfs: &MemVfs) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    vfs.paths()
        .into_iter()
        .map(|p| {
            let c = vfs.contents(&p);
            (p, c)
        })
        .collect()
}

fn full_limit(r: &std::result::Result<gate::Landed, Refusal>) -> Option<u64> {
    match r {
        Err(Refusal::Error(Error::Full {
            cause: FullCause::Growth { .. },
            limit,
            ..
        })) => Some(*limit),
        _ => None,
    }
}

/// through the gate: an automation or maintainer confirmation
/// cannot land a lowered `max_file_bytes` (high); the owner's can. The
/// same automation key lands a raise (`a10-capacity`, low).
#[test]
fn only_the_owner_confirms_a_lowered_max_file_bytes() {
    let mut b = seeded();
    let tv = view_auto();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let down = limits_req(&b, "down", lim(3 << 30, 2 << 30, 16 * MIB));
    let pv = gate::preview(&b, &down, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::High));
    assert!(codes(&pv.report).contains("a10-rule-tightened"), "{:?}", codes(&pv.report));
    assert!(!codes(&pv.report).contains("a10-capacity"));
    let before = four(&b);
    for (who, seed) in [("automation", AUTO), ("maintainer", MNT)] {
        let claims = confirmations_until(&pv.report, pv.report_hash, &[(who, seed)], Some(NOW + DAY_MS));
        let r = gate::apply(&mut b, &down, &intent(&pv), &claims, &hv, &x, &Options::new(NOW));
        match &r {
            Err(Refusal::Confirmations(states)) => assert_ne!(states[0].1, "ok", "{who}"),
            other => panic!("{who}: {other:?}"),
        }
        assert_eq!(four(&b), before, "{who}");
    }
    let claims = confirmations(&pv.report, pv.report_hash, &[("owner", OWN)]);
    gate::apply(&mut b, &down, &intent(&pv), &claims, &hv, &x, &Options::new(NOW)).expect("the owner lands it");
    assert_eq!(max_now(&b), Some(3 << 30));
    let up = limits_req(&b, "up", lim(8 << 30, 2 << 30, 16 * MIB));
    let pv = gate::preview(&b, &up, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::Low));
    assert!(codes(&pv.report).contains("a10-capacity"));
    let claims = confirmations_until(&pv.report, pv.report_hash, &[("automation", AUTO)], Some(NOW + DAY_MS));
    gate::apply(&mut b, &up, &intent(&pv), &claims, &hv, &x, &Options::new(NOW)).expect("automation raises it");
    assert_eq!(max_now(&b), Some(8 << 30));
}

/// Grows the store by exactly `d` bytes (one unreferenced record; the
/// memory backend counts the encoded bytes).
fn grow_exactly(b: &mut dyn Backend, d: u64) {
    let d = usize::try_from(d).expect("d");
    let r = (d.saturating_sub(400)..=d)
        .rev()
        .map(|n| rec("filler", "exact", vec![("blob".into(), Value::Bytes(vec![7; n]))], "exact"))
        .find(|r| r.encode().expect("encode").len() == d)
        .expect("a record of exactly d bytes");
    let before = b.space().expect("space").file_bytes;
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new((d + (64 << 10)) as u64)).expect("begin");
    txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
    assert_eq!(b.space().expect("space").file_bytes, before + d as u64);
}

/// A store whose next step lowers `max_file_bytes` to 40 MiB: the request,
/// its bare preview, and the owner's confirmation, on a store `extra`
/// bytes over what that step can take (store + growth + 16 MiB = limit at
/// `extra` 0). Built the same way each time.
fn at_the_boundary(hv: &dyn ViewSource, extra: u64) -> (MemBackend, Request, Preview, Vec<SignedClaim>, u64) {
    let mut b = seeded();
    let x = extras();
    // A 1 MiB emergency allowance first (critical), so that the step can
    // lower `max_file_bytes` alone.
    let base = limits_req(&b, "base", lim(64 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, hv, OWNER_AND_MAINTAINER).expect("baseline");
    grow(&mut b, WriteClass::Normal, 22, 1 << 20, "bulk").expect("grow");
    let req = limits_req(&b, "lower", lim(40 * MIB, 8 * MIB, MIB));
    let bare = gate::preview(&b, &req, &[], hv, &x, NOW).expect("bare preview");
    assert_eq!(bare.report.verdict, Verdict::Confirm(Severity::High));
    let claims = confirmations(&bare.report, bare.report_hash, &[("owner", OWN)]);
    let with = gate::preview(&b, &req, &claims, hv, &x, NOW).expect("preview fits");
    let growth = b.estimate(&with.admission).expect("estimate").growth_bytes;
    // The design's 16 MiB, written out: the boundary pins the constant.
    let target = (40 << 20) - growth - HEADROOM_16_MIB + extra;
    let used = b.space().expect("space").file_bytes;
    grow_exactly(&mut b, target - used);
    (b, req, bare, claims, target)
}

/// the store after the step plus 16 MiB must fit the lowered
/// limit. One byte over: the preview and the entry say `Full` with the
/// new limit and write nothing, signed by owner and maintainer too.
/// Exactly enough: it lands, and the limit can still be raised through the
/// ordinary entry.
#[test]
fn a_lowered_limit_needs_room_for_the_store_plus_16_mib_and_can_be_raised_again() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    // One byte over.
    let (mut b, req, bare, claims, used) = at_the_boundary(&hv, 1);
    match gate::preview(&b, &req, &claims, &hv, &x, NOW) {
        Err(Error::Full {
            cause: FullCause::Growth { .. },
            file_bytes,
            limit,
        }) => assert_eq!((file_bytes, limit), (used, 40 << 20)),
        other => panic!("{other:?}"),
    }
    let before = four(&b);
    let both = confirmations(&bare.report, bare.report_hash, OWNER_AND_MAINTAINER);
    let r = gate::apply(&mut b, &req, &intent(&bare), &both, &hv, &x, &Options::new(NOW));
    assert_eq!(full_limit(&r), Some(40 << 20), "{r:?}");
    assert_eq!(four(&b), before);
    // Exactly enough.
    let (mut b, req, bare, claims, _) = at_the_boundary(&hv, 0);
    gate::apply(&mut b, &req, &intent(&bare), &claims, &hv, &x, &Options::new(NOW)).expect("lands at the boundary");
    assert_eq!(max_now(&b), Some(40 << 20));
    // The 16 MiB left is room to raise it again as an ordinary write.
    let raise = limits_req(&b, "raise", lim(64 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &raise, &hv, &[("owner", OWN)]).expect("raised");
    assert_eq!(max_now(&b), Some(64 << 20));
}

/// in the lock: the store grows between the admission and the
/// lock, so the lowered limit no longer fits. The step (critical, owner and
/// maintainer) fails `Full` at step 7 and the store's files stay byte for
/// byte as they were; after that the preview and the entry refuse it
/// before the lock.
#[test]
fn a_lowered_limit_that_no_longer_fits_in_the_lock_is_full_and_writes_no_byte() {
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs.clone(), Path::new("/db"), "n80", replay::engine_config([0x7a; 16], Hash::ZERO)).expect("create");
    raw(&mut b, "init", &[("t", "a", Some(&t_rec("a", "ann", "alpha")))]);
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let used = b.space().expect("space").file_bytes;
    let m = used + gate::LIMITS_HEADROOM + (4 << 20);
    let req = limits_req(&b, "squeeze", lim(i64::try_from(m).expect("m"), MIB, MIB));
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::Critical));
    let claims = confirmations(&pv.report, pv.report_hash, OWNER_AND_MAINTAINER);
    gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("fits before the lock");
    let after_hook = std::cell::RefCell::new(None);
    let hook = |bk: &mut dyn Backend| -> Result<()> {
        grow(bk, WriteClass::Normal, 8, 1 << 20, "late")?;
        *after_hook.borrow_mut() = Some(files(&vfs));
        Ok(())
    };
    let opts = Options {
        before_lock: Some(&hook),
        ..Options::new(NOW)
    };
    let r = gate::apply(&mut b, &req, &intent(&pv), &claims, &hv, &x, &opts);
    assert_eq!(full_limit(&r), Some(m), "{r:?}");
    let grown = after_hook.take().expect("the hook ran");
    assert_eq!(files(&vfs), grown, "nothing written after the hook");
    assert_eq!(max_now(&b), None, "the limits did not change");
    let again = gate::preview(&b, &req, &claims, &hv, &x, NOW);
    assert!(matches!(again, Err(Error::Full { limit, .. }) if limit == m), "{again:?}");
    let r = gate::apply(&mut b, &req, &intent(&pv), &claims, &hv, &x, &Options::new(NOW));
    assert_eq!(full_limit(&r), Some(m), "{r:?}");
    assert_eq!(files(&vfs), grown);
}

/// a store that grew to its limit cannot raise it through the
/// ordinary entry (the finding: `Full`); the capacity entry lands it from
/// the remedy reserve. The same entry refuses another row, a lower
/// `max_file_bytes`, and a looser emergency allowance.
#[test]
fn a_full_store_raises_its_limit_through_the_capacity_entry_only() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let base = limits_req(&b, "base", lim(24 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, &hv, OWNER_AND_MAINTAINER).expect("baseline");
    fill_to_the_limit(&mut b);
    let up = limits_req(&b, "up", lim(48 * MIB, 8 * MIB, MIB));
    let pv = gate::preview(&b, &up, &[], &hv, &x, NOW).expect("preview");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::Low));
    assert!(codes(&pv.report).contains("a10-capacity"));
    let before = four(&b);
    let r = gate::apply(&mut b, &up, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
    assert!(matches!(r, Err(Refusal::Error(Error::Full { cause: FullCause::Growth { .. }, .. }))), "{r:?}");
    assert_eq!(four(&b), before, "the ordinary entry writes nothing");
    gate::apply_capacity(&mut b, &up, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW)).expect("capacity lands");
    assert_eq!(max_now(&b), Some(48 << 20));
    land(&mut b, &request("after", vec![ins(t_rec("n", "nia", "beta"))]), &hv).expect("ordinary writes land again");
    let mixed = request("mixed", vec![limits_op(&b, lim(64 * MIB, 8 * MIB, MIB), "mixed"), ins(t_rec("m", "mo", "beta"))]);
    let cases = [
        ("another row", mixed),
        ("a lower max", limits_req(&b, "lower", lim(47 * MIB, 8 * MIB, MIB))),
        ("a looser allowance", limits_req(&b, "loose", lim(64 * MIB, 8 * MIB, 2 * MIB))),
    ];
    for (what, req) in cases {
        let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview");
        let before = four(&b);
        let r = gate::apply_capacity(&mut b, &req, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW));
        assert!(matches!(r, Err(Refusal::Error(Error::Invalid { .. }))), "{what}: {r:?}");
        assert_eq!(four(&b), before, "{what}");
    }
}

/// 16 MiB, the design's number.
const HEADROOM_16_MIB: u64 = 16 << 20;

#[test]
fn the_headroom_after_a_lowered_limit_is_16_mib() {
    assert_eq!(gate::LIMITS_HEADROOM, HEADROOM_16_MIB);
}

/// `BackendTxn::file_bytes` is the store size the transaction began on,
/// on both backends; on the log it is read under the writer lock, so a
/// write through another handle is seen.
#[test]
fn a_transaction_reports_the_store_size_it_began_on() {
    fn txn_size(b: &mut dyn Backend) -> u64 {
        let txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 12)).expect("begin");
        txn.file_bytes()
    }
    let mut m = seeded();
    grow(&mut m, WriteClass::Normal, 3, 10_000, "mem").expect("grow");
    let size = m.space().expect("space").file_bytes;
    assert!(size > 30_000);
    assert_eq!(txn_size(&mut m), size, "memory backend");
    let vfs = MemVfs::new();
    let cfg = replay::engine_config([0x7b; 16], Hash::ZERO);
    let mut a = LogBackend::create(vfs.clone(), Path::new("/db"), "fb", cfg.clone()).expect("create");
    raw(&mut a, "init", &[("t", "a", Some(&t_rec("a", "ann", "alpha")))]);
    let size = a.space().expect("space").file_bytes;
    assert!(size > 0);
    assert_eq!(txn_size(&mut a), size, "log backend");
    let mut other = LogBackend::open(vfs.clone(), Path::new("/db"), "fb", cfg).expect("open");
    grow(&mut other, WriteClass::Normal, 2, 10_000, "other").expect("grow");
    let grown = other.space().expect("space").file_bytes;
    assert!(grown >= size + 20_000);
    assert_eq!(txn_size(&mut a), grown, "the other handle's write is seen in the lock");
}

/// raising the limit is not held to the 16 MiB room. A store at
/// 24 MiB raises its limit by 6 MiB through the capacity entry, though 30
/// MiB is less than the store plus 16 MiB.
#[test]
fn a_small_raise_of_a_full_store_is_not_held_to_the_headroom() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let base = limits_req(&b, "base", lim(24 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, &hv, OWNER_AND_MAINTAINER).expect("baseline");
    fill_to_the_limit(&mut b);
    let used = b.space().expect("space").file_bytes;
    assert!(used + HEADROOM_16_MIB > 30 << 20);
    let up = limits_req(&b, "small", lim(30 * MIB, 8 * MIB, MIB));
    let pv = gate::preview(&b, &up, &[], &hv, &x, NOW).expect("a raise previews");
    assert!(codes(&pv.report).contains("a10-capacity"));
    gate::apply_capacity(&mut b, &up, &intent(&pv), &approve(&pv), &hv, &x, &Options::new(NOW)).expect("the small raise lands");
    assert_eq!(max_now(&b), Some(30 << 20));
}