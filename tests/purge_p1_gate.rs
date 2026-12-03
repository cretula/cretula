// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The ordinary gate of an immediate purge's P1 step.
//! The owner's `purge` claim authorizes the masking; P1's deletions still
//! need what `gate::apply` asks of any deletion: the report recomputed in
//! the lock and bound to the preview, every confirmation `ok` and the
//! verdict covered, no frozen store or suspended session, and invariants
//! judged on every table a rule guards. Each test name states the promise;
//! the first four cover core gate bypass invariants. The `formal` module runs
//! the formal entry on a trusted OS store: both authorizations with
//! real signatures, the whole base first, the material checked on its own
//! and against the lock, `claim-future` at the time read under the lock,
//! and a pending file left to the resume. Every key is made here from a
//! fixed test seed and is test only.

#![forbid(unsafe_code)]
#![cfg(all(feature = "store", feature = "admin"))]

mod ci_common;
mod e4_common;
mod headers;
mod purge_formal_common;
mod replay_common;
mod t4b_common;

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::{Error, Result};
use cretula::evidence::{
    ActorKey, AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, freeze_signing_message,
    verify_anchor_chain,
};
use cretula::guard::emergency::{self, FreezeOutcome};
use cretula::guard::gate::{Extras, GateJudge, HeadView, Intent};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{self, ConfirmBody, GroupKey, GuardRow, Levels, Report, Severity, Verdict, authorization};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::{Deletion, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, Durability, Head, ObjKind, Repr, SpaceBudget, WriteClass};
use cretula::systables::{self, Suspension, SystemRecord};
use cretula::trash::{self, PurgeOption, PurgeOptions, PurgeOutcome, PurgePreview, PurgeRequest, PurgeTarget};

const OWN: u8 = 1;
const MNT: u8 = 4;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;
const REASON: &str = "privacy";

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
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

/// Owner `OWN`, maintainer `MNT`, no automation, no `_actors`.
fn view() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![pk(OWN)],
        maintainer_keys: vec![pk(MNT)],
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

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([0x79; 16], Hash::ZERO)).expect("mem")
}

fn rec(table: &str, id: &str, pairs: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("p1g/{table}/{id}/{name}")),
                name: name.to_owned(),
                value,
            })
            .collect(),
    }
}

fn t_rec(id: &str, name: &str, tag: &str) -> Record {
    rec("t", id, vec![("name", s(name)), ("tag", s(tag))])
}

fn guard_rec(row: &GuardRow, tag: &str) -> Record {
    let fields = row.fields().expect("row");
    Record {
        table: "_guard".to_owned(),
        id: row.id().to_owned(),
        fields: fields
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("p1g-guard/{tag}/{name}")),
                name,
                value,
            })
            .collect(),
    }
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

/// `t` holds `a`, `c` (tag `alpha`), `b` (tag `beta`), and `z` (tag
/// `gamma`, the only one); the session `lead` has a header.
fn seeded() -> (MemBackend, Record) {
    let mut b = mem();
    let (a, bb, c, z) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("c", "cy", "alpha"), t_rec("z", "zed", "gamma"));
    raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "c", Some(&c)), ("t", "z", Some(&z))]);
    raw(&mut b, "lead", &[]);
    (b, z)
}

fn groups_row() -> Record {
    guard_rec(&GuardRow::Groups(vec![("t".to_owned(), vec!["tag".to_owned()])]), "groups")
}

fn extras() -> Extras {
    Extras {
        levels: Some(Levels::new()),
        rate: Some(Vec::new()),
        ..Extras::default()
    }
}

fn header_id(r: &Record) -> Hash {
    systables::parse_hex(&r.id).expect("hex")
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

// ---------------------------------------------------------------- the purge

fn target_of(r: &Record) -> PurgeTarget {
    PurgeTarget {
        table: r.table.clone(),
        id: r.id.clone(),
        version: r.hash().expect("h"),
    }
}

fn p1_header(actor: &str, parent: Option<Hash>, deletes: &[(String, String)]) -> Record {
    let mut hd = headers::header(actor);
    hd.kind = SessionKind::Maintenance;
    hd.parent = parent;
    hd.started_ms = T0;
    hd.deletes = deletes
        .iter()
        .map(|(table, id)| Deletion {
            table: table.clone(),
            id: id.clone(),
            reason: REASON.to_owned(),
        })
        .collect();
    hd.to_record(&mut fresh(&format!("p1g-header/{actor}"))).expect("header")
}

fn request(b: &dyn Backend, actor: &str, parent: Option<Hash>, target: &Record) -> PurgeRequest {
    let targets = vec![target_of(target)];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("s"), &targets).expect("deletes");
    PurgeRequest {
        targets,
        fields: vec!["name".to_owned()],
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header: p1_header(actor, parent, &deletes),
    }
}

fn purge_claim(req: &PurgeRequest, plan: Hash, valid_ms: i64) -> SignedClaim {
    let targets = Value::List(
        req.targets
            .iter()
            .map(|x| Value::List(vec![s(&x.table), s(&x.id), Value::Bytes(x.version.0.to_vec())]))
            .collect(),
    );
    let claim = Claim {
        kind: "purge".to_owned(),
        subject: Subject::Change(plan),
        actor: "owner".to_owned(),
        valid_ms,
        body: vec![("reason".to_owned(), s(REASON)), ("targets".to_owned(), targets)],
        session: header_id(&req.header),
        supersedes: None,
    };
    signed(claim, OWN)
}

fn intent(pv: &PurgePreview) -> Intent<'_> {
    Intent {
        expected_base: pv.base.commit,
        report_hash: pv.report_hash.expect("report hash"),
        report_body: pv.body.as_deref().expect("report body"),
    }
}

/// Confirmations covering every confirmable reason, the bounds, and the
/// severity of `report` (`signers` as `(actor, key seed)`), expiring at
/// `expires_ms`; `acked` false leaves `reasons_acked` empty.
fn confirmations_with(report: &Report, hash: Hash, signers: &[(&str, u8)], expires_ms: Option<i64>, acked: bool) -> Vec<SignedClaim> {
    confirmations_at(report, hash, signers, expires_ms, acked, 1_000)
}

/// [`confirmations_with`] dated `valid_ms`.
fn confirmations_at(
    report: &Report,
    hash: Hash,
    signers: &[(&str, u8)],
    expires_ms: Option<i64>,
    acked: bool,
    valid_ms: i64,
) -> Vec<SignedClaim> {
    let Verdict::Confirm(sev) = report.verdict else { return Vec::new() };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let impacts = authorization::report_impacts(report, Some(&own)).expect("impacts");
    let body = ConfirmBody {
        expires_ms,
        bounds: impacts.iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect(),
        max_severity: sev,
        reasons_acked: if acked {
            report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("k")).collect()
        } else {
            Vec::new()
        },
        report_hash_seen: hash,
    };
    signers
        .iter()
        .map(|(actor, k)| signed(guard::confirm_claim(Subject::Change(report.change_digest), actor, valid_ms, h(0xa3), &body).expect("claim"), *k))
        .collect()
}

/// What the preview's verdict needs from the owner (none for `reject`).
fn approve(pv: &PurgePreview) -> Vec<SignedClaim> {
    confirmations_with(pv.report.as_ref().expect("report"), pv.report_hash.expect("hash"), &[("owner", OWN)], None, true)
}

fn apply(b: &mut dyn Backend, req: &PurgeRequest, pv: &PurgePreview, it: &Intent<'_>, confirms: &[SignedClaim], judge: &GateJudge<'_>) -> Result<PurgeOutcome> {
    trash::purge_apply(b, req, &pv.plan_hash, &purge_claim(req, pv.plan_hash, 1_000), it, confirms, judge, &PurgeOptions::new(NOW))
}

fn what(r: &Result<PurgeOutcome>) -> String {
    match r {
        Err(Error::Invalid { what }) => what.clone(),
        other => format!("{other:?}"),
    }
}

/// Head, local state, and the target: what a refusal leaves alone.
#[derive(Debug, PartialEq)]
struct Untouched {
    head: Head,
    local: Hash,
    repr: Option<Repr>,
    leaf: Option<Hash>,
}

fn untouched(b: &dyn Backend, target: &Record) -> Untouched {
    let s = b.snapshot().expect("s");
    let v = target.hash().expect("h");
    Untouched {
        head: s.head(),
        local: s.local_hash().expect("local"),
        repr: s.object(&v).expect("o").map(|o| o.repr),
        leaf: leaf(&*s, &target.table, &target.id),
    }
}

fn claims_of_kind(r: &dyn BackendRead, kind: &str) -> usize {
    let Some(root) = head_db(r).get("_claims") else { return 0 };
    let mut versions = Vec::new();
    prolly::scan(&StoreNodes(r), &root, None, &mut |_, v| {
        versions.push(*v);
        std::ops::ControlFlow::Continue(())
    })
    .expect("scan");
    versions
        .iter()
        .filter_map(|v| r.object(v).expect("o"))
        .filter_map(|o| Record::decode(&o.bytes).ok())
        .filter_map(|rec| SignedClaim::from_record(&rec).ok())
        .filter(|c| c.claim.kind == kind)
        .count()
}

fn assert_refused(r: &Result<PurgeOutcome>, b: &dyn Backend, target: &Record, before: &Untouched, wants: &[&str]) {
    let w = what(r);
    assert!(r.is_err(), "refused: {r:?}");
    for want in wants {
        assert!(w.contains(want), "{want:?} in {w}");
    }
    assert_eq!(&untouched(b, target), before, "nothing written");
    assert_eq!(untouched(b, target).repr, Some(Repr::Full), "the target is not masked");
}

// ---------------------------------------------------------------- the audit's four bypasses

/// Audit bypass 1: the P1 report asks for `high` (`a2-group-zeroed`, the
/// group's only row deleted) and the owner's `purge` claim alone does not
/// land it; with the owner's ordinary confirmation it lands, and the
/// confirmation is written with the claim in the P1 commit.
#[test]
fn a_high_p1_without_a_confirmation_is_refused_and_one_with_it_lands() {
    let (mut b, z) = seeded();
    raw(&mut b, "grp", &[("_guard", "groups", Some(&groups_row()))]);
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    assert_eq!(pv.refusal, None);
    let report = pv.report.as_ref().expect("report");
    assert_eq!(report.verdict, Verdict::Confirm(Severity::High), "{:?}", report.reasons);
    assert!(report.reasons.iter().any(|r| r.instance.code() == "a2-group-zeroed"));
    let before = untouched(&b, &z);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &[], &judge);
    assert_refused(&r, &b, &z, &before, &["not confirmed", "Unconfirmed"]);
    // The owner's confirmation of the same report lands it.
    let claims = approve(&pv);
    assert_eq!(claims.len(), 1);
    let out = apply(&mut b, &req, &pv, &intent(&pv), &claims, &judge);
    assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    let s = b.snapshot().expect("s");
    assert_eq!(leaf(&*s, "t", "z"), None);
    assert_eq!(s.object(&z.hash().expect("h")).expect("o").map(|o| o.repr), Some(Repr::Masked));
    assert_eq!(claims_of_kind(&*s, "confirm"), 1, "the confirmation is in _claims");
    assert_eq!(claims_of_kind(&*s, "purge"), 1, "and the purge claim");
    let c = commit::read_commit(&*s, &s.head().commit).expect("head");
    assert_eq!(c.impact, pv.report_hash, "the commit's impact is the previewed report");
    assert_eq!(c.session, header_id(&req.header));
}

/// Audit bypass 2: a P1 header whose actor is `owner` makes the owner's
/// confirmation `confirm-self`; a maintainer's confirmation of the `low`
/// report lands it.
#[test]
fn an_owner_p1_header_makes_the_owner_confirmation_confirm_self() {
    let (mut b, z) = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "owner", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    let report = pv.report.as_ref().expect("report");
    assert_eq!(report.verdict, Verdict::Confirm(Severity::Low), "{:?}", report.reasons);
    let hash = pv.report_hash.expect("hash");
    let before = untouched(&b, &z);
    let own = approve(&pv);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &own, &judge);
    assert_refused(&r, &b, &z, &before, &["confirm-self"]);
    let maint = confirmations_with(report, hash, &[("maintainer", MNT)], None, true);
    let out = apply(&mut b, &req, &pv, &intent(&pv), &maint, &judge);
    assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
}

/// Audit bypass 3a: a frozen store refuses P1 (`store-frozen`), in the
/// preview and in the lock.
#[test]
fn a_frozen_store_refuses_p1() {
    let (mut b, z) = seeded();
    let tv = view();
    let sig = sig_over(OWN, &freeze_signing_message("ops-halt", 0).expect("msg"));
    let roles = emergency::view_roles(&tv);
    let FreezeOutcome::Write(row) = emergency::freeze(None, "ops-halt", 0, &sig, &roles).expect("freeze") else {
        panic!("a freeze to write");
    };
    raw(&mut b, "freezer", &[("_guard", "freeze", Some(&guard_rec(&GuardRow::Freeze(row), "frozen")))]);
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    assert!(pv.refusal.as_deref().is_some_and(|r| r.contains("store-frozen")), "{:?}", pv.refusal);
    let before = untouched(&b, &z);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &approve(&pv), &judge);
    assert_refused(&r, &b, &z, &before, &["store-frozen"]);
}

/// Audit bypass 3b: a suspended P1 session, or a suspended parent of it,
/// refuses P1 (`session-suspended`).
#[test]
fn a_suspended_p1_session_or_parent_refuses_p1() {
    for whose in ["parent", "own"] {
        let (mut b, z) = seeded();
        let lead = headers::session_id("lead");
        let req = request(&b, "purger", Some(lead), &z);
        let session = if whose == "parent" { lead } else { header_id(&req.header) };
        let sus = Suspension::Suspend {
            session,
            by: "owner".into(),
            reason: "ops-halt".into(),
        };
        let sus_rec = sus.to_record(&mut fresh(&format!("sus/{whose}"))).expect("suspend");
        raw(&mut b, "sus", &[("_suspends", &sus_rec.id.clone(), Some(&sus_rec))]);
        let tv = view();
        let hv = HeadView { trust: Some(&tv) };
        let x = extras();
        let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
        let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
        assert!(pv.refusal.as_deref().is_some_and(|r| r.contains("session-suspended")), "{whose}: {:?}", pv.refusal);
        let before = untouched(&b, &z);
        let r = apply(&mut b, &req, &pv, &intent(&pv), &approve(&pv), &judge);
        assert_refused(&r, &b, &z, &before, &["session-suspended"]);
    }
}

/// Audit bypass 4: a hard `ref_exists` rule on `orders` (the deleted
/// `users` row is referenced) is judged with every row of `orders` in the
/// base, and P1 is refused `inv-violated`.
#[test]
fn a_cross_table_ref_exists_violation_refuses_p1() {
    let mut b = mem();
    let u1 = rec("users", "u1", vec![("name", s("una"))]);
    let o1 = rec("orders", "o1", vec![("item", s("book")), ("user_id", s("u1"))]);
    let rule = Rule {
        id: "orders-user".to_owned(),
        table: "orders".to_owned(),
        strength: Strength::Hard,
        kind: RuleKind::RefExists {
            field: "user_id".to_owned(),
            target: "users".to_owned(),
        },
    };
    let inv = guard_rec(&GuardRow::invariant(rule), "inv");
    raw(&mut b, "init", &[("users", "u1", Some(&u1)), ("orders", "o1", Some(&o1)), ("_guard", &inv.id.clone(), Some(&inv))]);
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &u1);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    assert!(pv.refusal.as_deref().is_some_and(|r| r.contains("inv-violated")), "{:?}", pv.refusal);
    let before = untouched(&b, &u1);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &approve(&pv), &judge);
    assert_refused(&r, &b, &u1, &before, &["reject", "inv-violated"]);
}

// ---------------------------------------------------------------- binding and confirmation states

/// The lock recomputes the report and compares it with the preview's: a
/// report judged on other inputs is `Stale` even with confirmations that
/// would cover the right one, and a body that does not hash to its
/// `report_hash` is refused before the lock.
#[test]
fn a_stale_or_unhashed_report_is_refused() {
    let (mut b, z) = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    let other_x = Extras::default();
    let other = GateJudge { views: &hv, extras: &other_x, t_ms: NOW };
    let old = trash::preview_purge(&b, &req, &other).expect("preview");
    assert_eq!(old.plan_hash, pv.plan_hash, "same plan");
    assert_ne!(old.report_hash, pv.report_hash, "another report");
    let before = untouched(&b, &z);
    let claims = approve(&pv);
    let r = apply(&mut b, &req, &pv, &intent(&old), &claims, &judge);
    assert!(matches!(r, Err(Error::Stale)), "{r:?}");
    assert_eq!(untouched(&b, &z), before);
    let mut tampered = pv.body.clone().expect("body");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let bad = Intent {
        expected_base: pv.base.commit,
        report_hash: pv.report_hash.expect("hash"),
        report_body: &tampered,
    };
    let r = apply(&mut b, &req, &pv, &bad, &claims, &judge);
    assert_refused(&r, &b, &z, &before, &["does not hash to report_hash"]);
    let moved = Intent {
        expected_base: h(0x0b),
        ..intent(&pv)
    };
    let r = apply(&mut b, &req, &pv, &moved, &claims, &judge);
    assert!(matches!(r, Err(Error::Stale)), "{r:?}");
    assert_eq!(untouched(&b, &z), before);
    let out = apply(&mut b, &req, &pv, &intent(&pv), &claims, &judge);
    assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
}

/// Every presented confirmation must be `ok`: an expired one
/// (`confirmation-expired`) or one that acknowledges no reason
/// (`confirm-reasons`) refuses P1 even when another covers the verdict.
#[test]
fn a_confirmation_that_is_not_ok_refuses_p1() {
    let (mut b, z) = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    let report = pv.report.as_ref().expect("report");
    let hash = pv.report_hash.expect("hash");
    let good = approve(&pv);
    let before = untouched(&b, &z);
    let expired = confirmations_with(report, hash, &[("maintainer", MNT)], Some(T0), true);
    let mut both = good.clone();
    both.extend(expired);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &both, &judge);
    assert_refused(&r, &b, &z, &before, &["confirmation-expired"]);
    let unacked = confirmations_with(report, hash, &[("owner", OWN)], None, false);
    let r = apply(&mut b, &req, &pv, &intent(&pv), &unacked, &judge);
    assert_refused(&r, &b, &z, &before, &["confirm-reasons"]);
}

/// A `purge` claim or a confirmation dated more than an hour after the P1
/// commit is `claim-future` and writes nothing; dated exactly an hour
/// after, it lands.
#[test]
fn a_claim_dated_more_than_an_hour_after_the_p1_commit_is_claim_future() {
    const HOUR: i64 = 3_600_000;
    let (mut b, z) = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    let report = pv.report.as_ref().expect("report");
    let hash = pv.report_hash.expect("hash");
    let opts = PurgeOptions::new(NOW);
    let before = untouched(&b, &z);
    // The P1 commit's time is NOW (the head is older).
    let late = purge_claim(&req, pv.plan_hash, NOW + HOUR + 1);
    let r = trash::purge_apply(&mut b, &req, &pv.plan_hash, &late, &intent(&pv), &approve(&pv), &judge, &opts);
    assert_refused(&r, &b, &z, &before, &["claim-future", "purge claim"]);
    let on_time = purge_claim(&req, pv.plan_hash, NOW + HOUR);
    let late_confirm = confirmations_at(report, hash, &[("owner", OWN)], None, true, NOW + HOUR + 1);
    let r = trash::purge_apply(&mut b, &req, &pv.plan_hash, &on_time, &intent(&pv), &late_confirm, &judge, &opts);
    assert_refused(&r, &b, &z, &before, &["claim-future", "confirmation"]);
    let edge_confirm = confirmations_at(report, hash, &[("owner", OWN)], None, true, NOW + HOUR);
    let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &on_time, &intent(&pv), &edge_confirm, &judge, &opts);
    assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    let s = b.snapshot().expect("s");
    assert_eq!(commit::read_commit(&*s, &s.head().commit).expect("head").time_ms, NOW);
}

/// On the fixture route, a confirmation that has not expired at the
/// P1 time but has less than an hour left counts locally (a CI run judges
/// it `confirmation-expiring`; P1 is a local step).
#[test]
fn an_expiring_confirmation_counts_on_the_fixture_route() {
    let (mut b, z) = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let judge = GateJudge { views: &hv, extras: &x, t_ms: NOW };
    let req = request(&b, "purger", None, &z);
    let pv = trash::preview_purge(&b, &req, &judge).expect("preview");
    let report = pv.report.as_ref().expect("report");
    let expiring = confirmations_with(report, pv.report_hash.expect("hash"), &[("owner", OWN)], Some(NOW + 1_800_000), true);
    let out = apply(&mut b, &req, &pv, &intent(&pv), &expiring, &judge);
    assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
}

// ---------------------------------------------------------------- the formal P1

#[cfg(unix)]
mod formal {
    use super::purge_formal_common::{self as f, Dir, HOUR, NOW};
    use super::*;
    use cretula::storage::log::LogBackend;
    use cretula::storage::open_os;
    use cretula::storage::vfs::OsVfs;
    use cretula::trash::{PurgeIntent, PurgeLocalPreview, PurgePoint, PurgeProgress, PurgeRefusal, PurgeStop};

    type Applied = std::result::Result<PurgeProgress, PurgeStop>;

    struct Case {
        d: Dir,
        req: PurgeRequest,
        pv: PurgeLocalPreview,
    }

    fn case(tag: &str) -> Case {
        let d = Dir::new(&format!("p1g-{tag}"));
        f::create(OsVfs, &d.0);
        let snap = open_os(&f::path(&d.0)).expect("snapshot");
        let req = f::request(&snap, &f::secret(), "purger", tag);
        let pv = f::preview(&snap, &req);
        drop(snap);
        Case { d, req, pv }
    }

    fn apply_at(c: &Case, it: &PurgeIntent<'_>, claim: &SignedClaim, cs: &[SignedClaim], opts: &PurgeOptions<'_>) -> Applied {
        trash::purge_apply_on(OsVfs, &f::path(&c.d.0), &c.req, it, claim, cs, opts)
    }

    fn apply(c: &Case, claim: &SignedClaim, cs: &[SignedClaim]) -> Applied {
        apply_at(c, &c.pv.intent().expect("intent"), claim, cs, &PurgeOptions::new(NOW))
    }

    fn refused(r: &Applied) -> Option<&PurgeRefusal> {
        match r {
            Err(PurgeStop::Refused(x)) => Some(x),
            _ => None,
        }
    }

    fn code(r: &Applied) -> String {
        refused(r).map_or_else(|| format!("{r:?}"), |x| x.code().to_owned())
    }

    fn stale_at(r: &Applied) -> Option<Option<String>> {
        match refused(r) {
            Some(PurgeRefusal::Stale { at }) => Some(at.clone()),
            _ => None,
        }
    }

    fn done(r: &Applied) -> bool {
        matches!(r, Ok(PurgeProgress::Done { .. }))
    }

    fn good(c: &Case) -> SignedClaim {
        f::owner_claim(&c.req, c.pv.preview.plan_hash, NOW - 5_000)
    }

    /// The store landed the purge once: the text is in no file, the target
    /// is gone from the head, and `_claims` holds one `purge` claim.
    fn landed_once(c: &Case) {
        assert_eq!(c.d.holding(f::SECRET.as_bytes()), Vec::<String>::new(), "no file holds the purged text");
        let snap = open_os(&f::path(&c.d.0)).expect("snapshot");
        assert_eq!(leaf(&snap, "notes", "secret"), None);
        assert_eq!(claims_of_kind(&snap, "purge"), 1);
    }

    fn writer(d: &Dir) -> LogBackend<OsVfs> {
        LogBackend::open(OsVfs, &d.0, f::NAME, f::config()).expect("writer")
    }

    fn add_ref(d: &Dir, name: &str) {
        let mut b = writer(d);
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        let to = txn.head().commit;
        commit::set_ref(&mut *txn, name, to).expect("ref");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }

    fn secret_again(d: &Dir) {
        let again = ci_common::record("notes", "secret", vec![("w", Value::Int(1)), ("name", s("zq-formal-later"))]);
        raw(&mut writer(d), "later", &[("notes", "secret", Some(&again))]);
    }

    fn replaced(d: &Dir, uuid: [u8; 16], genesis: Hash) {
        for name in d.files().keys() {
            std::fs::remove_file(d.0.join(name)).expect("remove");
        }
        let _ = std::fs::remove_file(d.0.join(format!("{}.open", f::NAME)));
        LogBackend::create(OsVfs, &d.0, f::NAME, replay::engine_config(uuid, genesis)).expect("another store");
    }

    /// Acceptance 1: the owner's `purge` claim authorizes the masking and the
    /// ordinary confirmations the P1 report; neither stands in for the other,
    /// every refusal writes nothing, and both together land P1 once.
    #[test]
    fn formal_p1_needs_the_owner_claim_and_the_ordinary_confirmations() {
        let c = case("auth");
        let plan = c.pv.preview.plan_hash;
        let report = c.pv.preview.report.clone().expect("report");
        let hash = c.pv.preview.report_hash.expect("hash");
        assert!(matches!(report.verdict, Verdict::Confirm(_)), "the P1 report asks for confirmation: {:?}", report.verdict);
        let enough = f::approve(&c.pv);
        let signers = f::signers(&report);
        let mut unsigned = good(&c);
        unsigned.sig = None;
        let files = c.d.files();
        let claims = [
            ("an ordinary confirmation for the owner's claim", enough[0].clone()),
            ("another purpose", f::claim_by(&c.req, plan, NOW - 5_000, "owner", "retract", ci_common::OWN)),
            ("a maintainer key signing as owner", f::claim_by(&c.req, plan, NOW - 5_000, "owner", "purge", ci_common::MNT)),
            ("a maintainer's claim", f::claim_by(&c.req, plan, NOW - 5_000, "maintainer", "purge", ci_common::MNT)),
            ("another plan", f::owner_claim(&c.req, Hash([9; 32]), NOW - 5_000)),
            ("no signature", unsigned),
        ];
        for (what, bad) in &claims {
            let r = apply(&c, bad, &enough);
            assert_eq!(code(&r), "authorization", "{what}: {r:?}");
            assert_eq!(c.d.files(), files, "{what}: nothing written");
        }
        let short = [
            ("no confirmation", Vec::new()),
            ("no reason acknowledged", f::confirmations(&report, hash, signers, None, NOW - 5_000, false)),
            ("expired", f::confirmations(&report, hash, signers, Some(NOW - 1_000), NOW - 5_000, true)),
        ];
        for (what, cs) in &short {
            let r = apply(&c, &good(&c), cs);
            assert!(
                matches!(refused(&r), Some(PurgeRefusal::Confirmations { .. } | PurgeRefusal::Unconfirmed { .. })),
                "{what}: {r:?}"
            );
            assert_eq!(c.d.files(), files, "{what}: nothing written");
        }
        let r = apply(&c, &good(&c), &enough);
        assert!(done(&r), "{r:?}");
        landed_once(&c);
        // The same material again: the base moved.
        let again = apply(&c, &good(&c), &enough);
        assert_eq!(stale_at(&again), Some(Some("base.head".to_owned())), "{again:?}");
    }

    /// Acceptance 2: a base that moved is Stale at its first field before
    /// anything else is judged, whether it moved before the store was
    /// opened or between the check before the lock and the lock; nothing of
    /// P1 (and no limits transaction) is written.
    #[test]
    fn formal_p1_is_stale_at_the_first_field_that_moved() {
        type Drift = fn(&Dir);
        let drifts: [(&str, Drift, &str); 4] = [
            ("a reference at the same head", |d| add_ref(d, "proposal/0123456789ab"), "base.refs.proposal/0123456789ab"),
            ("the target is history now", secret_again, "base.head"),
            ("another store id", |d| replaced(d, [0x11; 16], ci_common::genesis()), "base.store_uuid"),
            ("another genesis anchor", |d| replaced(d, f::UUID, Hash([7; 32])), "base.genesis_anchor"),
        ];
        for (i, (what, drift, at)) in drifts.into_iter().enumerate() {
            for in_lock in [false, true] {
                let c = case(&format!("drift-{i}-{in_lock}"));
                let enough = f::approve(&c.pv);
                let after = std::cell::RefCell::new(None);
                let r = if in_lock {
                    let hook = |p: PurgePoint| {
                        if p == PurgePoint::BeforeLock {
                            drift(&c.d);
                            *after.borrow_mut() = Some(c.d.files());
                        }
                        Ok(())
                    };
                    let opts = PurgeOptions { fail_at: Some(&hook), ..PurgeOptions::new(NOW) };
                    apply_at(&c, &c.pv.intent().expect("intent"), &good(&c), &enough, &opts)
                } else {
                    drift(&c.d);
                    *after.borrow_mut() = Some(c.d.files());
                    apply(&c, &good(&c), &enough)
                };
                if in_lock && (at == "base.store_uuid" || at == "base.genesis_anchor") {
                    // The open handle reads the file it verified or refuses;
                    // either way nothing is written.
                    assert!(refused(&r).is_some(), "{what} (in the lock): {r:?}");
                } else {
                    assert_eq!(stale_at(&r), Some(Some(at.to_owned())), "{what} (in the lock: {in_lock}): {r:?}");
                }
                assert_eq!(Some(c.d.files()), *after.borrow(), "{what} (in the lock: {in_lock}): nothing written");
            }
        }
    }

    /// Acceptance 2: the material is checked on its own (a CE that does not
    /// hash, Malformed) and against the store under the lock (a canonical
    /// report that differs, another plan, one base field changed: Stale);
    /// nothing is written; the material as previewed lands.
    #[test]
    fn formal_material_is_checked_on_its_own_and_against_the_lock() {
        let c = case("material");
        let enough = f::approve(&c.pv);
        let it = c.pv.intent().expect("intent");
        let files = c.d.files();
        let mut damaged = it.report_body.to_vec();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let r = apply_at(&c, &PurgeIntent { report_body: &damaged, ..it }, &good(&c), &enough, &PurgeOptions::new(NOW));
        assert_eq!(code(&r), "malformed", "{r:?}");
        let mut rep = guard::decode_report(it.report_body).expect("report");
        rep.db_root = h(0x0d);
        let other = guard::encode_report(&rep).expect("encode");
        let differs = PurgeIntent { report_body: &other, report_hash: guard::report_hash(&other), ..it };
        let r = apply_at(&c, &differs, &good(&c), &enough, &PurgeOptions::new(NOW));
        assert!(matches!(stale_at(&r), Some(Some(_))), "a report one key off is Stale at that key: {r:?}");
        // A plan hash of another layout or request: the owner signed it, the
        // lock does not make it.
        let old = h(0x05);
        let r = apply_at(&c, &PurgeIntent { plan_hash: old, ..it }, &f::owner_claim(&c.req, old, NOW - 5_000), &enough, &PurgeOptions::new(NOW));
        assert_eq!(stale_at(&r), Some(Some("plan_hash".to_owned())), "{r:?}");
        let mut moved = it.base.clone();
        moved.held_digest = h(0x0e);
        let r = apply_at(&c, &PurgeIntent { base: &moved, ..it }, &good(&c), &enough, &PurgeOptions::new(NOW));
        assert_eq!(stale_at(&r), Some(Some("base.held_digest".to_owned())), "{r:?}");
        assert_eq!(c.d.files(), files, "nothing written");
        assert!(done(&apply(&c, &good(&c), &enough)));
        landed_once(&c);
    }

    /// Acceptance 1: a confirmation with less than an hour left at the P1
    /// time counts on the formal route (a CI run would judge it
    /// `confirmation-expiring`).
    #[test]
    fn an_expiring_confirmation_counts_on_the_formal_route() {
        let c = case("expiring");
        let report = c.pv.preview.report.clone().expect("report");
        let hash = c.pv.preview.report_hash.expect("hash");
        let cs = f::confirmations(&report, hash, f::signers(&report), Some(NOW + HOUR / 2), NOW - 5_000, true);
        let r = apply(&c, &good(&c), &cs);
        assert!(done(&r), "{r:?}");
    }

    /// Acceptance 1: `claim-future` of the owner's claim and of a
    /// confirmation at the P1 time read under the lock: an hour after lands,
    /// an hour and a millisecond is refused, and a time with no hour left in
    /// `i64` is `Limit`.
    #[test]
    fn formal_claim_future_is_judged_at_the_time_read_under_the_lock() {
        let c = case("future");
        let plan = c.pv.preview.plan_hash;
        let report = c.pv.preview.report.clone().expect("report");
        let hash = c.pv.preview.report_hash.expect("hash");
        let signers = f::signers(&report);
        let enough = f::approve(&c.pv);
        let files = c.d.files();
        let late = f::owner_claim(&c.req, plan, NOW + HOUR + 1);
        let r = apply(&c, &late, &enough);
        assert!(matches!(refused(&r), Some(PurgeRefusal::Policy(e)) if e.to_string().contains("claim-future")), "{r:?}");
        let on_time = f::owner_claim(&c.req, plan, NOW + HOUR);
        let late_cs = f::confirmations(&report, hash, signers, None, NOW + HOUR + 1, true);
        let r = apply(&c, &on_time, &late_cs);
        assert!(matches!(refused(&r), Some(PurgeRefusal::Policy(e)) if e.to_string().contains("claim-future")), "{r:?}");
        let it = c.pv.intent().expect("intent");
        let r = apply_at(&c, &it, &on_time, &enough, &PurgeOptions::new(i64::MAX - 1));
        assert!(matches!(refused(&r), Some(PurgeRefusal::Error(Error::Limit { .. }))), "{r:?}");
        assert_eq!(c.d.files(), files, "nothing written");
        let edge_cs = f::confirmations(&report, hash, signers, None, NOW + HOUR, true);
        let r = apply(&c, &on_time, &edge_cs);
        assert!(done(&r), "{r:?}");
        let snap = open_os(&f::path(&c.d.0)).expect("snapshot");
        assert_eq!(commit::read_commit(&snap, &snap.head().commit).expect("head").time_ms, NOW, "the P1 commit's time");
    }

    /// Acceptance 2: a pending file, there at the open or appearing between
    /// the check before the lock and the lock, is `needs-recovery`: neither
    /// adopted nor removed, nothing written. The resume owns it.
    #[test]
    fn a_pending_file_is_left_for_the_resume() {
        let c = case("pending");
        let enough = f::approve(&c.pv);
        std::fs::write(c.d.pending(), b"left by a crash").expect("pending");
        let files = c.d.files();
        let r = apply(&c, &good(&c), &enough);
        assert_eq!(code(&r), "needs-recovery", "{r:?}");
        assert_eq!(c.d.files(), files, "kept, nothing written");
        std::fs::remove_file(c.d.pending()).expect("remove");
        let files = c.d.files();
        let hook = |p: PurgePoint| {
            if p == PurgePoint::BeforeLock {
                std::fs::write(c.d.pending(), b"appeared").expect("pending");
            }
            Ok(())
        };
        let opts = PurgeOptions { fail_at: Some(&hook), ..PurgeOptions::new(NOW) };
        let r = apply_at(&c, &c.pv.intent().expect("intent"), &good(&c), &enough, &opts);
        assert_eq!(code(&r), "needs-recovery", "{r:?}");
        let mut now = c.d.files();
        assert_eq!(now.remove(&format!("{}.rewrite-pending", f::NAME)).as_deref(), Some(b"appeared".as_slice()), "kept");
        assert_eq!(now, files, "nothing else written");
        let r = trash::purge_resume_on(OsVfs, &f::path(&c.d.0), None, NOW);
        assert!(matches!(r, Err(PurgeStop::Refused(PurgeRefusal::NoPurge))), "the resume removes it and finds no purge: {r:?}");
        assert!(!c.d.pending().exists());
        assert!(done(&apply(&c, &good(&c), &enough)));
    }

    /// The confirmations of `pv` must all be refused as `report-mismatch`.
    fn report_mismatch(r: &Applied) -> bool {
        matches!(refused(r), Some(PurgeRefusal::Confirmations { states, .. })
            if !states.is_empty() && states.iter().all(|(_, s)| *s == cretula::guard::gate::REPORT_MISMATCH))
    }

    /// Cross-plan isolation: an ordinary confirmation signed for
    /// one P1 report does not confirm another plan of the same change (a
    /// keep list added: same `change_digest`, another plan and report).
    /// Refused as `report-mismatch`, nothing written; the new report's own
    /// confirmations land it.
    #[test]
    fn cross_plan_confirmations_do_not_land_another_plan() {
        let c = case("cross-plan");
        let old = f::approve(&c.pv);
        let mut req = c.req.clone();
        req.keep.insert(cretula::guard::erase::Position {
            table: "notes".into(),
            id: "other".into(),
            version: f::other().hash().expect("hash"),
            field: "name".into(),
        });
        let snap = open_os(&f::path(&c.d.0)).expect("snapshot");
        let pv = f::preview(&snap, &req);
        drop(snap);
        assert_ne!(pv.preview.plan_hash, c.pv.preview.plan_hash);
        assert_ne!(pv.preview.report_hash, c.pv.preview.report_hash);
        let digest = |p: &PurgeLocalPreview| p.preview.report.as_ref().expect("report").change_digest;
        assert_eq!(digest(&pv), digest(&c.pv), "the same change: the old confirmations' subject matches");
        let claim = f::owner_claim(&req, pv.preview.plan_hash, NOW - 5_000);
        let files = c.d.files();
        let path = f::path(&c.d.0);
        let r = trash::purge_apply_on(OsVfs, &path, &req, &pv.intent().expect("intent"), &claim, &old, &PurgeOptions::new(NOW));
        assert!(report_mismatch(&r), "{r:?}");
        assert_eq!(c.d.files(), files, "nothing written");
        let r = trash::purge_apply_on(OsVfs, &path, &req, &pv.intent().expect("intent"), &claim, &f::approve(&pv), &PurgeOptions::new(NOW));
        assert!(done(&r), "{r:?}");
    }

    /// Cross-store isolation: a store of another id with the same
    /// line and the same request: the first store's confirmations do not
    /// land P1 there.
    #[test]
    fn cross_store_confirmations_do_not_land_on_another_store() {
        const OTHER: [u8; 16] = [0x7e; 16];
        let a = case("cross-store-a");
        let d = Dir::new("p1g-cross-store-b");
        {
            let mut line = f::line();
            let mut b = LogBackend::create(OsVfs, &d.0, f::NAME, replay::engine_config(OTHER, ci_common::genesis())).expect("store");
            let oid = line.fake_hex("S");
            replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
        }
        let path = cretula::storage::StorePath { dir: &d.0, name: f::NAME, store_uuid: OTHER, genesis: ci_common::genesis() };
        let snap = open_os(&path).expect("snapshot");
        let pv = trash::preview_purge_local_fixture(&snap, &a.req, NOW).expect("preview");
        drop(snap);
        let digest = |p: &PurgeLocalPreview| p.preview.report.as_ref().expect("report").change_digest;
        assert_eq!(digest(&pv), digest(&a.pv), "the same change on both stores");
        assert_ne!(pv.preview.report_hash, a.pv.preview.report_hash);
        let claim = f::owner_claim(&a.req, pv.preview.plan_hash, NOW - 5_000);
        let files = d.files();
        let r = trash::purge_apply_on(OsVfs, &path, &a.req, &pv.intent().expect("intent"), &claim, &f::approve(&a.pv), &PurgeOptions::new(NOW));
        assert!(report_mismatch(&r), "{r:?}");
        assert_eq!(d.files(), files, "nothing written");
        let r = trash::purge_apply_on(OsVfs, &path, &a.req, &pv.intent().expect("intent"), &claim, &f::approve(&pv), &PurgeOptions::new(NOW));
        assert!(done(&r), "{r:?}");
    }
}