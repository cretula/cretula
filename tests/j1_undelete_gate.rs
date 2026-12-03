// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Single-record undelete through the gate on fixtures with an explicit
//! policy: invariants against the deletion's parent, the one exception a
//! proven restoration gets, confirmations, and the claim-future bound.

mod e4_common;
mod headers;
mod t4b_common;

use std::collections::BTreeMap;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::Error;
use cretula::evidence::{AnchorStatement, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, verify_anchor_chain};
use cretula::evidence::ActorKey;
use cretula::guard::authorization;
use cretula::guard::gate::{self, HeadView, Landed, Options, Refusal};
use cretula::guard::hard_reject::{Exceptions, Gate, decide};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{self, ConfirmBody, GroupKey, GuardRow, ReasonInstance, ReasonRow, Severity, Verdict};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendRead, Head, ObjKind, ReadStore, SpaceBudget, WriteClass, Durability};
use cretula::trash::{self, UndeletePreview, UndeleteRequest};
use cretula::replay;

const OWN: u8 = 1;
const MNT: u8 = 4;
const STRANGER: u8 = 8;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;
const HOUR: i64 = 3_600_000;

fn pk(n: u8) -> PublicKey {
    PublicKey::Ed25519(e4_common::public_key(&e4_common::seed(n)))
}

fn sig_over(n: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(e4_common::public_key(&e4_common::seed(n)), e4_common::sshsig_sign(&e4_common::seed(n), NAMESPACE, msg))
}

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
    TrustView::new(anchor, &[] as &[ActorKey], Hash([0x77; 32]))
}

fn nonce(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

fn rec(table: &str, id: &str, pairs: Vec<(&str, &str)>, tag: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("{tag}/{table}/{id}/{name}")),
                name: name.to_owned(),
                value: Value::Str(value.to_owned()),
            })
            .collect(),
    }
}

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([0x79; 16], Hash::ZERO)).expect("mem")
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("commit").db_root).expect("db")
}

fn leaf(r: &dyn BackendRead, table: &str, id: &str) -> Option<Hash> {
    let root = head_db(r).get(table)?;
    prolly::get(&StoreNodes(r), &root, id.as_bytes()).expect("get")
}

/// One ungated commit of session `by`: what earlier stages wrote.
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

fn unique_name() -> Record {
    let row = GuardRow::invariant(Rule {
        id: "names".to_owned(),
        table: "t".to_owned(),
        strength: Strength::Hard,
        kind: RuleKind::Unique { field: "name".to_owned(), scope: vec![] },
    });
    Record {
        table: "_guard".to_owned(),
        id: row.id().to_owned(),
        fields: row
            .fields()
            .expect("fields")
            .into_iter()
            .map(|(name, value)| Field { nonce: nonce(&format!("rule/{name}")), name, value })
            .collect(),
    }
}

fn extras() -> gate::Extras {
    t4b_common::extras()
}

fn preview(b: &dyn ReadStore, tv: &TrustView, req: &UndeleteRequest) -> cretula::Result<UndeletePreview> {
    gate::preview_undelete_fixture(b, req, &HeadView { trust: Some(tv) }, &extras(), NOW)
}

fn apply(
    b: &mut MemBackend,
    tv: &TrustView,
    req: &UndeleteRequest,
    p: &UndeletePreview,
    claims: &[SignedClaim],
) -> Result<Landed, Refusal> {
    trash::undelete_apply(b, req, &t4b_common::intent(p), claims, &HeadView { trust: Some(tv) }, &extras(), &Options::new(NOW))
}

fn request(id: &str, version: Option<Hash>) -> UndeleteRequest {
    t4b_common::request("t", id, version, T0)
}

fn head(b: &dyn ReadStore) -> Head {
    b.snapshot().expect("snapshot").head()
}

fn signed(c: cretula::evidence::Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim { sig: Some(sig_over(by, &msg)), claim: c }
}

struct Spec<'a> {
    actor: &'a str,
    key: u8,
    subject: Option<Subject>,
    valid_ms: i64,
    expires: Option<i64>,
    severity: Option<Severity>,
    ack: bool,
}

impl Default for Spec<'_> {
    fn default() -> Self {
        Self { actor: "owner", key: OWN, subject: None, valid_ms: 1_000, expires: None, severity: None, ack: true }
    }
}

fn confirm(p: &UndeletePreview, s: Spec<'_>) -> SignedClaim {
    let report = &p.gate.report;
    let Verdict::Confirm(severity) = report.verdict else { panic!("confirmation expected: {:?}", report.verdict) };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let bounds = authorization::report_impacts(report, Some(&own))
        .expect("impacts")
        .iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
        .collect();
    let body = ConfirmBody {
        expires_ms: s.expires,
        max_severity: s.severity.unwrap_or(severity),
        bounds,
        reasons_acked: if s.ack {
            report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect()
        } else {
            Vec::new()
        },
        report_hash_seen: p.gate.report_hash,
    };
    let subject = s.subject.unwrap_or(Subject::Change(report.change_digest));
    signed(guard::confirm_claim(subject, s.actor, s.valid_ms, Hash([0xa3; 32]), &body).expect("claim"), s.key)
}

/// `t/a` is one version with a replacement character, then a clean one, then
/// deleted: bringing the first back is an A4 hit that a proven restoration
/// lowers from reject to high.
fn replacement_store() -> (MemBackend, Record, Record) {
    let mut b = mem();
    let old = rec("t", "a", vec![("body", "a\u{fffd}b")], "old");
    let new = rec("t", "a", vec![("body", "ab")], "new");
    raw(&mut b, "init", &[("t", "a", Some(&old))]);
    raw(&mut b, "edit", &[("t", "a", Some(&new))]);
    raw(&mut b, "del", &[("t", "a", None)]);
    (b, old, new)
}

#[test]
fn a_new_hard_violation_is_refused_with_every_confirmation_and_a_restored_old_one_passes() {
    let tv = view();
    let rule = unique_name();
    // The earlier version of `a` repeats the name of `c`: a violation the
    // parent of the deletion did not have.
    let mut b = mem();
    let (v1, v2, c) = (rec("t", "a", vec![("name", "ann")], "v1"), rec("t", "a", vec![("name", "bob")], "v2"), rec("t", "c", vec![("name", "ann")], "c"));
    raw(&mut b, "init", &[("_guard", &rule.id, Some(&rule)), ("t", "a", Some(&v1)), ("t", "c", Some(&c))]);
    raw(&mut b, "edit", &[("t", "a", Some(&v2))]);
    raw(&mut b, "del", &[("t", "a", None)]);
    let req = request("a", Some(v1.hash().expect("hash")));
    let p = preview(&b, &tv, &req);
    // The base before the deletion held a=bob, c=ann: the old version adds a
    // duplicate name there.
    let p = p.expect("preview");
    assert_eq!(p.gate.report.verdict, Verdict::Reject, "{:?}", p.gate.report.reasons.iter().map(|r| r.instance.code()).collect::<Vec<_>>());
    let before = head(&b);
    match apply(&mut b, &tv, &req, &p, &[]) {
        Err(Refusal::Rejected { classes, .. }) => assert!(classes.contains(&guard::hard_reject::HardClass::Invariant), "{classes:?}"),
        other => panic!("{other:?}"),
    }
    let owner = apply(&mut b, &tv, &req, &p, &[confirm_any(&p)]);
    assert!(matches!(owner, Err(Refusal::Confirmations(_) | Refusal::Rejected { .. })), "{owner:?}");
    assert_eq!(head(&b), before);
    let own = request("a", None);
    let p = preview(&b, &tv, &own).expect("the clean version");
    assert_ne!(p.gate.report.verdict, Verdict::Reject);
    apply(&mut b, &tv, &own, &p, &[]).expect("lands");
    assert_eq!(leaf(&*b.snapshot().expect("s"), "t", "a"), Some(v2.hash().expect("hash")));

    // The violation was already there before the deletion: restoring it is
    // not a new one.
    let mut b = mem();
    let (v1, c) = (rec("t", "a", vec![("name", "ann")], "v1"), rec("t", "c", vec![("name", "ann")], "c"));
    raw(&mut b, "init", &[("_guard", &rule.id, Some(&rule)), ("t", "a", Some(&v1)), ("t", "c", Some(&c))]);
    raw(&mut b, "del", &[("t", "a", None)]);
    let req = request("a", None);
    let p = preview(&b, &tv, &req).expect("preview");
    assert_ne!(p.gate.report.verdict, Verdict::Reject, "an old violation comes back with its record");
    apply(&mut b, &tv, &req, &p, &[]).expect("lands");
}

fn confirm_any(p: &UndeletePreview) -> SignedClaim {
    let body = ConfirmBody {
        expires_ms: None,
        max_severity: Severity::Critical,
        bounds: Vec::new(),
        reasons_acked: Vec::new(),
        report_hash_seen: p.gate.report_hash,
    };
    signed(guard::confirm_claim(Subject::Change(p.gate.report.change_digest), "owner", 1_000, Hash([0xa3; 32]), &body).expect("claim"), OWN)
}

#[test]
fn a_proven_restoration_lowers_a_reject_to_high_and_a9_stays_critical() {
    let row = |code: &str, table: Option<&str>, target: Option<&str>, raw: Severity| ReasonRow {
        instance: ReasonInstance::new(code, table, None, target).expect("instance"),
        raw,
        waived: raw,
        effective: raw,
        count: 1,
        samples: Vec::new(),
    };
    let verdict = |rows: Vec<ReasonRow>, revert_proven: bool, confirmed: Option<Severity>| {
        let d = decide(&Gate {
            reasons: rows,
            failures: Vec::new(),
            exceptions: Exceptions { revert_proven, ..Exceptions::default() },
            confirmed,
        })
        .expect("decide");
        (d.verdict, d.released)
    };
    let a4 = || row("a4-replacement-char", Some("t"), Some("a"), Severity::Reject);
    assert_eq!(verdict(vec![a4()], false, Some(Severity::Critical)), (Verdict::Reject, false));
    assert_eq!(verdict(vec![a4()], true, None), (Verdict::Confirm(Severity::High), false));
    assert_eq!(verdict(vec![a4()], true, Some(Severity::High)), (Verdict::Confirm(Severity::High), true));
    let id = "a".repeat(64);
    let a9 = || row("a9-canary", Some("_canary"), Some(&id), Severity::Critical);
    assert_eq!(verdict(vec![a9()], true, None), (Verdict::Confirm(Severity::Critical), false));
    assert_eq!(verdict(vec![a9()], true, Some(Severity::High)), (Verdict::Confirm(Severity::Critical), false));
    assert_eq!(verdict(vec![a9()], true, Some(Severity::Critical)), (Verdict::Confirm(Severity::Critical), true));
}

#[test]
fn confirmations_must_each_count_and_all_must_be_valid() {
    let tv = view();
    let (mut b, old, _) = replacement_store();
    let req = request("a", Some(old.hash().expect("hash")));
    let p = preview(&b, &tv, &req).expect("preview");
    assert_eq!(p.gate.report.verdict, Verdict::Confirm(Severity::High));
    let before = head(&b);
    let good = || confirm(&p, Spec::default());
    let wrong_subject = Spec { subject: Some(Subject::Change(Hash([1; 32]))), ..Spec::default() };
    let self_signed = Spec { actor: "restorer", ..Spec::default() };
    let outsider = Spec { key: STRANGER, ..Spec::default() };
    let expired = Spec { expires: Some(2_000), ..Spec::default() };
    let silent = Spec { ack: false, ..Spec::default() };
    let too_low = Spec { severity: Some(Severity::Low), ..Spec::default() };
    let rejected: Vec<(&str, Vec<SignedClaim>)> = vec![
        ("none", vec![]),
        ("wrong subject", vec![confirm(&p, wrong_subject)]),
        ("self signed", vec![confirm(&p, self_signed)]),
        ("outsider key", vec![confirm(&p, outsider)]),
        ("expired", vec![confirm(&p, expired)]),
        ("reasons not acknowledged", vec![confirm(&p, silent)]),
        ("severity too low", vec![confirm(&p, too_low)]),
        ("one bad among good", vec![good(), confirm(&p, Spec { key: STRANGER, ..Spec::default() })]),
    ];
    for (what, claims) in &rejected {
        let r = apply(&mut b, &tv, &req, &p, claims);
        assert!(matches!(r, Err(Refusal::Confirmations(_) | Refusal::Unconfirmed { .. })), "{what}: {r:?}");
        assert_eq!(head(&b), before, "{what} wrote");
    }
    let landed = apply(&mut b, &tv, &req, &p, &[good()]).expect("one real owner confirmation lands");
    assert_eq!(landed.receipt.head.txn, before.txn + 1);
    assert_eq!(leaf(&*b.snapshot().expect("s"), "t", "a"), Some(old.hash().expect("hash")));
}

#[test]
fn claim_future_refuses_only_past_an_hour_after_the_commit() {
    let tv = view();
    let future = |r: &Result<Landed, Refusal>| {
        matches!(r, Err(Refusal::Error(Error::Invalid { what })) if what.contains("claim-future"))
    };
    let probe = |valid_ms: i64| {
        let (mut b, old, _) = replacement_store();
        let req = request("a", Some(old.hash().expect("hash")));
        let p = preview(&b, &tv, &req).expect("preview");
        let before = head(&b);
        let r = apply(&mut b, &tv, &req, &p, &[confirm(&p, Spec { valid_ms, ..Spec::default() })]);
        if r.is_err() {
            assert_eq!(head(&b), before, "a refusal wrote");
        }
        r
    };
    let edge = probe(NOW + HOUR);
    assert!(edge.is_ok(), "exactly one hour is not claim-future: {edge:?}");
    let over = probe(NOW + HOUR + 1);
    assert!(future(&over), "one millisecond more is: {over:?}");
    let max = probe(i64::MAX);
    assert!(matches!(max, Err(Refusal::Error(_))), "{max:?}");
}
