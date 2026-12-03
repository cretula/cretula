// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal local stage and apply: the candidate kept apart from the
//! working line, the base and the report checked again under the writer
//! lock, the step, its confirmations, the local gate, and the usage in one
//! transaction, capacity, crash recovery, and opening without side effects.
//! Landing a step draws record nonces from the operating system, so the
//! writing cases are Unix only; off Unix the entries refuse.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use std::collections::BTreeMap;

use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::evidence::{SignedClaim, Subject};
use cretula::guard::authorization::Approval;
use cretula::guard::gate::{LocalHooks, LocalIntent, LocalLanded, LocalRefusal, LocalSource, Refusal, StageReceipt};
use cretula::guard::{self, ConfirmBody, GroupKey, GuardRow, Severity, Verdict, gate};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::j1_state::GateKey;
use cretula::record::Record;
use cretula::replay::{self, LocalGateState, LocalRoots};
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, BackendTxn, Durability, Head, LocalChange, LocalState, ObjKind, ReadStore, SpaceBudget, WriteClass,
};
use cretula::systables::SystemRecord;
use cretula::{Error, Hash, history, prolly};

const UUID: [u8; 16] = [74; 16];
const T0: i64 = replay_common::T0 * 1000;
const T: i64 = T0 + 120_000;

type Applied = Result<LocalLanded, LocalRefusal>;

fn replayed(line: &mut ci_common::Line, name: &str) -> MemBackend {
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex(name);
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    b
}

fn operation(before: Option<Record>, after: Option<Record>) -> gate::LocalOperation {
    let record = after.as_ref().or(before.as_ref()).expect("version");
    gate::LocalOperation { key: (record.table.clone(), record.id.clone()), before, after }
}

fn input(b: &dyn ReadStore, tag: &str, actor: &str, ops: Vec<gate::LocalOperation>, grant: Option<Hash>) -> gate::LocalInput {
    let touched: Vec<_> = ops.iter().filter(|o| o.after.is_some()).map(|o| o.key.clone()).collect();
    let deletes: Vec<_> = ops.iter().filter(|o| o.after.is_none()).map(|o| o.key.clone()).collect();
    let header = ci_common::hdr(actor, tag, &touched, &deletes, grant);
    gate::LocalInput {
        header: t4b_common::header_record(&header),
        session_id: header.id().expect("header id"),
        operations: ops,
        source_base: b.snapshot().expect("snapshot").head().commit,
        proposal_hash: None,
        grant,
    }
}

fn insert(b: &dyn ReadStore, tag: &str) -> gate::LocalInput {
    input(b, tag, "writer", vec![operation(None, Some(ci_common::note(tag, 1)))], None)
}

fn at(now: i64) -> LocalHooks<'static> {
    LocalHooks { now_ms: Some(now), ..LocalHooks::default() }
}

fn preview_at(b: &dyn ReadStore, input: &gate::LocalInput, claims: &[SignedClaim], now: i64) -> gate::LocalPreview {
    gate::preview_local_fixture(b, input, None, claims, now).expect("preview")
}

fn preview(b: &dyn ReadStore, input: &gate::LocalInput, claims: &[SignedClaim]) -> gate::LocalPreview {
    preview_at(b, input, claims, T)
}

fn apply_intent(b: &mut dyn Backend, input: &gate::LocalInput, intent: &LocalIntent<'_>, claims: &[SignedClaim]) -> Applied {
    gate::apply_local_fixture(b, LocalSource::Direct, input, intent, claims, false, &at(T))
}

fn apply(b: &mut dyn Backend, input: &gate::LocalInput, p: &gate::LocalPreview, claims: &[SignedClaim]) -> Applied {
    apply_intent(b, input, &p.intent(), claims)
}

fn stage(b: &mut dyn Backend, input: &gate::LocalInput, p: &gate::LocalPreview) -> Result<StageReceipt, LocalRefusal> {
    gate::stage_local_fixture(b, input, &p.intent(), &at(T))
}

/// Everything a refused write must leave as it was.
#[derive(Debug, PartialEq)]
struct Seen {
    head: Head,
    local: LocalState,
    db: BTreeMap<(String, String), Hash>,
    reachable: usize,
    tip: Option<Hash>,
}

fn seen(b: &dyn ReadStore) -> Seen {
    let s = b.snapshot().expect("snapshot");
    Seen {
        head: s.head(),
        local: s.local().clone(),
        db: replay_common::db_of(&*s),
        reachable: cretula::storage::reachable(&*s, &replay::WALKER).expect("closure").len(),
        tip: history::tip(&*s).expect("tip").map(|e| e.commit),
    }
}

fn stale_at<R>(r: &Result<R, LocalRefusal>) -> Option<Option<String>> {
    match r {
        Err(LocalRefusal::Gate(Refusal::Stale { at })) => Some(at.clone()),
        _ => None,
    }
}

fn invalid<R>(r: &Result<R, LocalRefusal>) -> bool {
    matches!(r, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { .. }))))
}

fn set_ref(b: &mut dyn Backend, name: &str, target: Hash) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    commit::set_ref(&mut *txn, name, target).expect("ref");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("ref commit");
}

fn add_records(txn: &mut dyn BackendTxn, records: &[Record]) -> Hash {
    let mut tables: BTreeMap<_, _> = commit::read_db(txn, &txn.head().db_root).expect("db").tables.into_iter().collect();
    let mut edits = BTreeMap::<&str, BTreeMap<Vec<u8>, Option<Hash>>>::new();
    for r in records {
        let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("row bytes")).expect("row");
        edits.entry(&r.table).or_default().insert(r.id.as_bytes().to_vec(), Some(h));
    }
    for (table, edits) in edits {
        let root = tables.get(table).copied().unwrap_or_else(prolly::empty_root);
        let u = prolly::apply(&StoreNodes(txn), &root, &edits).expect("table update");
        write_nodes(txn, &u.nodes).expect("table nodes");
        tables.insert(table.to_owned(), u.root);
    }
    let pairs: Vec<_> = tables.iter().map(|(table, root)| (table.as_str(), *root)).collect();
    commit::write_db(txn, &pairs).expect("db")
}

fn confirm(p: &gate::LocalPreview, actor: &str, signer: u8, valid_ms: i64, expires_ms: Option<i64>) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own)).expect("impacts")
        .iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
    let body = ConfirmBody {
        max_severity: Severity::Critical, bounds, expires_ms, report_hash_seen: p.report_hash,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable())
            .map(|r| r.instance.key().expect("reason")).collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, Hash([4; 32]), &body)
        .expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

/// The confirmations a previewed step asks for: none, the owner's, or the
/// owner's and the maintainer's. `again` previews it with some.
fn sign(asked: &gate::LocalPreview, again: &dyn Fn(&[SignedClaim]) -> gate::LocalPreview) -> Vec<SignedClaim> {
    if !matches!(asked.report.verdict, Verdict::Confirm(_)) {
        return Vec::new();
    }
    let t = asked.time_ms;
    let mut claims = vec![confirm(asked, "owner", ci_common::OWN, t - 5, None)];
    if again(&claims).approval != Approval::Approved {
        claims.push(confirm(asked, "maintainer", ci_common::MNT, t - 6, None));
    }
    claims
}

fn approvals(b: &dyn ReadStore, input: &gate::LocalInput, now: i64) -> Vec<SignedClaim> {
    sign(&preview_at(b, input, &[], now), &|c| preview_at(b, input, c, now))
}

/// The preview with the confirmations it asks for.
fn signed(b: &dyn ReadStore, input: &gate::LocalInput, now: i64) -> (gate::LocalPreview, Vec<SignedClaim>) {
    let claims = approvals(b, input, now);
    (preview_at(b, input, &claims, now), claims)
}

/// Previews, confirms, and lands an ordinary write at `now`.
fn land(b: &mut dyn Backend, input: &gate::LocalInput, now: i64) -> LocalLanded {
    let (p, claims) = signed(&*b, input, now);
    gate::apply_local_fixture(b, LocalSource::Direct, input, &p.intent(), &claims, false, &at(now)).expect("lands")
}

/// The staged preview of `candidate` with the confirmations it asks for.
fn signed_staged(b: &dyn ReadStore, input: &gate::LocalInput, candidate: Hash) -> (gate::LocalPreview, Vec<SignedClaim>) {
    let staged = |c: &[SignedClaim]| gate::preview_local_fixture(b, input, Some(candidate), c, T).expect("staged preview");
    let claims = sign(&staged(&[]), &staged);
    (staged(&claims), claims)
}

fn int(n: u64) -> Value {
    Value::Int(i64::try_from(n).expect("fits"))
}

fn limits_row(emergency: u64, max: u64, reserve: u64, warn: u64) -> Record {
    ci_common::record("_guard", "limits", vec![
        ("emergency_bytes", int(emergency)),
        ("max_file_bytes", int(max)),
        ("reserve_percent", int(reserve)),
        ("warn_file_bytes", int(warn)),
    ])
}

fn freeze_row(frozen: bool) -> Record {
    let row = GuardRow::Freeze(guard::FreezeRow {
        frozen, epoch: 1, reason: frozen.then(|| "ops-halt".to_owned()),
        sig: frozen.then(|| (vec![1; 32], vec![2; 64])),
    });
    ci_common::record("_guard", row.id(), row.fields().expect("freeze fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect())
}

#[cfg(unix)]
#[test]
fn stage_and_promote_isolation() {
    let mut line = ci_common::Line::new(&[]);
    let mut b = replayed(&mut line, "G");
    let state = replay::state(&*b.snapshot().expect("snapshot")).expect("state").expect("replayed");
    let staged = insert(&b, "staged");
    let p = preview(&b, &staged, &[]);
    let before = seen(&b);
    let r = stage(&mut b, &staged, &p).expect("stage");
    assert!(!r.already_staged());
    let after = seen(&b);
    assert_eq!(after.head.commit, before.head.commit, "a stage never moves the working head");
    assert_eq!(after.tip, before.tip, "nor the history");
    assert_eq!(after.db, before.db);
    assert_eq!((&after.local.pending, &after.local.replay_cursor, &after.local.limits),
        (&before.local.pending, &before.local.replay_cursor, &before.local.limits));
    assert_eq!(after.head.txn, before.head.txn + 1, "one transaction");
    let mut refs = after.local.refs.clone();
    assert_eq!(refs.remove(&r.reference), Some(r.candidate), "exactly one reference");
    assert_eq!(refs, before.local.refs);
    {
        let s = b.snapshot().expect("snapshot");
        let c = commit::read_commit(&*s, &r.candidate).expect("candidate readable");
        assert_eq!(c.parents, vec![before.head.commit]);
        assert_eq!(c.db_root, p.operation_root);
        assert_eq!((c.impact, c.session), (None, staged.session_id));
        let now = replay::state(&*s).expect("state").expect("replayed");
        assert_eq!((now.gate, now.cursor, now.commit), (state.gate, state.cursor, state.commit), "Git state untouched");
    }
    let ordinary = preview(&b, &insert(&b, "ordinary"), &[]);
    assert_eq!((ordinary.base.head, ordinary.base.gate), (p.base.head, p.base.gate), "ordinary reads keep their roots");

    let again = stage(&mut b, &staged, &p).expect("resend");
    assert!(again.already_staged());
    assert_eq!(again.candidate, r.candidate);
    assert_eq!(seen(&b), after, "a resend writes nothing");

    let (sp, claims) = signed_staged(&b, &staged, r.candidate);
    assert_eq!(sp.report.op.entry, guard::Entry::Promote);
    let landed = gate::apply_local_fixture(&mut b, LocalSource::Staged(r.candidate), &staged, &sp.intent(), &claims, false, &at(T))
        .expect("promote");
    assert_eq!(landed.consumed.as_deref(), Some(r.reference.as_str()));
    let promoted = seen(&b);
    assert!(!promoted.local.refs.contains_key(&r.reference), "the reference is consumed in the same transaction");
    assert_eq!(promoted.head.txn, after.head.txn + 1);
    let c = commit::read_commit(&*b.snapshot().expect("snapshot"), &landed.landed.commit).expect("landed");
    assert_eq!(c.parents, vec![before.head.commit], "same parent: one parent");
    assert_eq!(landed.landed.operation_root, p.operation_root);
    assert_eq!(landed.gate.head, landed.landed.commit);

    // A short name another candidate holds, and a candidate that is not
    // the child of its source: refused, nothing written.
    let next = insert(&b, "collide");
    let q = preview(&b, &next, &[]);
    let name = format!("proposal/{}", &next.session_id.to_hex()[..12]);
    set_ref(&mut b, &name, landed.landed.commit);
    let held = seen(&b);
    assert!(invalid(&stage(&mut b, &next, &q)), "the name is taken");
    let mut orphan = next.clone();
    orphan.source_base = Hash([9; 32]);
    assert!(gate::apply_local_fixture(&mut b, LocalSource::Staged(landed.landed.commit), &orphan, &q.intent(), &[], false, &at(T)).is_err());
    assert_eq!(seen(&b), held);

    // A conflict on one key, and a clean three-way merge onto a later head.
    let mut b = replayed(&mut line, "G");
    let seed = insert(&b, "k");
    land(&mut b, &seed, T);
    let change = |b: &MemBackend, tag: &str, w: i64| {
        input(b, tag, "writer", vec![operation(Some(ci_common::note("k", 1)), Some(ci_common::note("k", w)))], None)
    };
    let a = insert(&b, "a");
    let pa = preview(&b, &a, &[]);
    let ra = stage(&mut b, &a, &pa).expect("stage a");
    let k2 = change(&b, "k2", 2);
    let pk2 = preview(&b, &k2, &[]);
    let rk2 = stage(&mut b, &k2, &pk2).expect("stage k2");
    let other = insert(&b, "b");
    land(&mut b, &other, T);
    let k3 = change(&b, "k3", 3);
    land(&mut b, &k3, T);
    assert!(matches!(gate::preview_local_fixture(&b, &k2, Some(rk2.candidate), &[], T), Err(gate::StagedPreviewError::NeedsRebase(_))));
    let held = seen(&b);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Staged(rk2.candidate), &k2, &pk2.intent(), &[], false, &at(T));
    assert_eq!(stale_at(&got), Some(Some("base.head".to_owned())), "an old base is Stale before any plan");
    let mut base = preview(&b, &insert(&b, "probe-k"), &[]).base;
    base.refs = BTreeMap::from([(rk2.reference.clone(), Some(rk2.candidate))]);
    let current = LocalIntent { base: &base, report_body: &pk2.body, report_hash: pk2.report_hash };
    let got = gate::apply_local_fixture(&mut b, LocalSource::Staged(rk2.candidate), &k2, &current, &[], false, &at(T));
    assert!(matches!(got, Err(LocalRefusal::NeedsRebase(_))), "{got:?}");
    assert_eq!(seen(&b), held);
    let (merged, claims) = signed_staged(&b, &a, ra.candidate);
    assert_eq!(merged.report.op.entry, guard::Entry::Merge);
    let independent = {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("scratch");
        add_records(&mut *txn, &[a.header.clone(), ci_common::note("a", 1)])
    };
    assert_eq!(merged.operation_root, independent, "the CE root is the independent difference on the current head");
    let landed = gate::apply_local_fixture(&mut b, LocalSource::Staged(ra.candidate), &a, &merged.intent(), &claims, false, &at(T))
        .expect("merge");
    let c = commit::read_commit(&*b.snapshot().expect("snapshot"), &landed.landed.commit).expect("merge commit");
    assert_eq!(c.parents, vec![held.head.commit, ra.candidate], "the current head first, the candidate second");
    let db = seen(&b).db;
    assert_eq!(db.get(&("notes".to_owned(), "k".to_owned())), Some(&ci_common::note("k", 3).hash().expect("hash")), "the head's change stays");
    assert!(db.contains_key(&("notes".to_owned(), "a".to_owned())) && db.contains_key(&("notes".to_owned(), "b".to_owned())));
    assert!(!seen(&b).local.refs.contains_key(&ra.reference));
    assert!(seen(&b).local.refs.contains_key(&rk2.reference), "the conflicting candidate stays");
}

#[cfg(unix)]
#[test]
fn lock_rechecks_full_base_and_ce() {
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::graded_edits(1), 8);
    let mut b = replayed(&mut line, "A");

    // Same head, a drift of the safety state: the grade stamp no longer
    // binds the head, so the report computed in the lock differs.
    let change = input(&b, "change", "writer", vec![
        operation(Some(ci_common::note("m00000", 1)), Some(ci_common::note("m00000", 2))),
    ], None);
    let pc = preview(&b, &change, &[]);
    assert_eq!(pc.report.trust.records_dropped, vec![(1, 0, 1)]);
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let mut stamp = cretula::grade::read_stamp(&*txn).expect("stamp read").expect("stamp");
        stamp.db_root = Hash([5; 32]);
        txn.kv_put(cretula::storage::Kv::Upper(cretula::grade::store::GRADE_UPPER_ID), &[cretula::grade::KEY_STAMP], &stamp.encode())
            .expect("stale stamp");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let fresh = preview(&b, &change, &[]);
    let diff = gate::first_difference(&pc.body, &fresh.body);
    assert!(diff.is_some());
    let held = seen(&b);
    // The fault takes the hash computed in the lock from the preview: the
    // byte comparison alone must still refuse the old report.
    let faulty = LocalHooks { now_ms: Some(T), trust_preview_hash: true, ..LocalHooks::default() };
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &change, &pc.intent(), &[], false, &faulty);
    assert_eq!(stale_at(&got), Some(diff.clone()), "{got:?}");
    assert_eq!(stale_at(&apply(&mut b, &change, &pc, &[])), Some(diff));
    assert_eq!(seen(&b), held);

    // The caller's CE before any lock: its hash, then its canonical form.
    assert_eq!(fresh.body, guard::encode_report(&guard::decode_report(&fresh.body).expect("decode")).expect("encode"));
    let wrong_hash = LocalIntent { report_hash: Hash([1; 32]), ..fresh.intent() };
    assert!(invalid(&apply_intent(&mut b, &change, &wrong_hash, &[])));
    let mut padded = fresh.body.clone();
    padded.push(0);
    let padded_intent = LocalIntent { base: &fresh.base, report_body: &padded, report_hash: guard::report_hash(&padded) };
    let got = apply_intent(&mut b, &change, &padded_intent, &[]);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Error(_)))), "{got:?}");
    assert_eq!(seen(&b), held);
    land(&mut b, &change, T);

    // Two writers on one base: the first lands, the second is stale.
    let one = insert(&b, "one");
    let two = insert(&b, "two");
    let ((p1, c1), p2) = (signed(&b, &one, T), preview(&b, &two, &[]));
    apply(&mut b, &one, &p1, &c1).expect("first");
    let held = seen(&b);
    assert_eq!(stale_at(&apply(&mut b, &two, &p2, &[])), Some(Some("base.head".to_owned())));
    assert_eq!(seen(&b), held);
    // Another writer lands between the estimate and the lock.
    let three = insert(&b, "three");
    let four = insert(&b, "four");
    let (p3, (p4, c4)) = (preview(&b, &three, &[]), signed(&b, &four, T));
    let race = |be: &mut dyn Backend| -> cretula::Result<()> {
        apply(be, &four, &p4, &c4).map(|_| ()).map_err(|e| Error::invalid(&format!("race: {e:?}")))
    };
    let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&race), ..LocalHooks::default() };
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &three, &p3.intent(), &[], false, &hooks);
    assert_eq!(stale_at(&got), Some(Some("base.head".to_owned())), "{got:?}");

    // Same head: this session's proposal reference moved (stale); an
    // unrelated tag moved (lands).
    let five = insert(&b, "five");
    let p5 = preview(&b, &five, &[]);
    let name = format!("proposal/{}", &five.session_id.to_hex()[..12]);
    let head = b.snapshot().expect("snapshot").head().commit;
    set_ref(&mut b, &name, head);
    let held = seen(&b);
    assert_eq!(stale_at(&apply(&mut b, &five, &p5, &[])), Some(Some(format!("base.refs.{name}"))));
    assert_eq!(seen(&b), held);
    let six = insert(&b, "six");
    let (p6, c6) = signed(&b, &six, T);
    set_ref(&mut b, "tag/unrelated", head);
    apply(&mut b, &six, &p6, &c6).expect("an unrelated tag does not stale the base");

    os::busy_while_another_writer_holds_the_lock(&mut line);
}

#[cfg(unix)]
#[test]
fn atomic_grant_and_policy() {
    let mut line = ci_common::Line::new(&[]);
    let g = ci_common::grant("writer", "grant", 2, T + 48 * 3_600_000, "owner", ci_common::OWN);
    let gid = g.id().expect("grant id");
    line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::grant_step(&g, "grant"), 12);
    let mut b = replayed(&mut line, "A");
    let notes = |b: &MemBackend, tag: &str, n: usize| {
        input(b, tag, "writer", (0..n).map(|i| operation(None, Some(ci_common::note(&format!("{tag}{i}"), 1)))).collect(), Some(gid))
    };
    let state = replay::state(&*b.snapshot().expect("snapshot")).expect("state").expect("replayed");
    let main = seen(&b).local.refs.get("main").copied();

    let first = notes(&b, "first", 1);
    let (p, claims) = signed(&b, &first, T);
    assert_eq!(p.report.grant.as_ref().expect("usage").used_after, [1, 0, 0, 0, 0]);
    let before = seen(&b);
    let landed = apply(&mut b, &first, &p, &claims).expect("within the grant");
    let after = seen(&b);
    assert_eq!(after.head.txn, before.head.txn + 1, "one transaction");
    let c = commit::read_commit(&*b.snapshot().expect("snapshot"), &landed.landed.commit).expect("commit");
    assert_eq!((c.parents, c.impact), (vec![p.base.head], Some(p.report_hash)));
    assert_eq!((landed.landed.operation_root, landed.landed.report_hash), (p.operation_root, p.report_hash));
    assert_eq!(c.db_root, landed.landed.landing_root);
    assert_eq!(after.local.refs.get("main").copied(), main, "main keeps the Git replay");
    {
        let s = b.snapshot().expect("snapshot");
        let now = replay::state(&*s).expect("state").expect("replayed");
        assert_eq!((now.gate, now.cursor, now.commit), (state.gate, state.cursor, state.commit), "Git state untouched");
    }
    assert_eq!((landed.gate.replay_state, landed.gate.main, landed.gate.head), (p.base.replay_state, p.base.main, landed.landed.commit));
    assert_ne!(landed.gate.gate, p.base.gate, "the event and the usage are in the new local gate");

    // The next step reads the usage and the event the step left.
    let second = notes(&b, "second", 2);
    let q = preview_at(&b, &second, &[], T + 1_000);
    assert_eq!(q.report.grant.as_ref().expect("usage").used_before, [1, 0, 0, 0, 0], "the usage landed with the step");
    assert!(q.report.rate.events.iter().any(|(t, _)| *t == p.time_ms), "the event landed with the step");
    assert_eq!(q.report.verdict, Verdict::Reject);
    assert!(q.report.reasons.iter().any(|r| r.instance.code() == "grant-exceeded-insert"));
    let held = seen(&b);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &second, &q.intent(), &[], false, &at(T + 1_000));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Rejected { .. }))), "{got:?}");
    assert_eq!(seen(&b), held);
    let third = notes(&b, "third", 1);
    let (r, claims) = signed(&b, &third, T + 2_000);
    gate::apply_local_fixture(&mut b, LocalSource::Direct, &third, &r.intent(), &claims, false, &at(T + 2_000)).expect("the last unit");
    assert_eq!(preview_at(&b, &notes(&b, "fourth", 1), &[], T + 3_000).report.grant.as_ref().expect("usage").used_before, [2, 0, 0, 0, 0]);

    // A grant this very step brings is refused before anything.
    let held = seen(&b);
    let record = ci_common::grant("writer", "self", 1, T + 60_000, "owner", ci_common::OWN).to_record(&mut || Ok([3; 16])).expect("grant row");
    let self_grant = input(&b, "self-grant", "writer", vec![operation(None, Some(record))], None);
    assert!(gate::preview_local_fixture(&b, &self_grant, None, &[], T + 3_000).is_err());
    assert!(gate::apply_local_fixture(&mut b, LocalSource::Direct, &self_grant, &r.intent(), &[], false, &at(T + 3_000)).is_err());
    assert_eq!(seen(&b), held);

    // A control row: one kind of signature missing, an expired one, then
    // both; the released row is in the next step's view.
    let now = T + 4_000;
    let request = input(&b, "new-actor", "writer", vec![operation(None, Some(ci_common::ada_actor()))], None);
    let asked = preview_at(&b, &request, &[], now);
    let owner = confirm(&asked, "owner", ci_common::OWN, now - 5, None);
    let maintainer = confirm(&asked, "maintainer", ci_common::MNT, now - 6, None);
    let expired = confirm(&asked, "owner", ci_common::OWN, now - 5, Some(now - 1));
    let held = seen(&b);
    let half = preview_at(&b, &request, std::slice::from_ref(&owner), now);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &request, &half.intent(), std::slice::from_ref(&owner), false, &at(now));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Unconfirmed { .. }))), "{got:?}");
    let stale_pair = [expired, maintainer.clone()];
    let pe = preview_at(&b, &request, &stale_pair, now);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &request, &pe.intent(), &stale_pair, false, &at(now));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Confirmations(_)))), "{got:?}");
    assert_eq!(seen(&b), held);
    let pair = [owner.clone(), maintainer];
    let pp = preview_at(&b, &request, &pair, now);
    assert_eq!(pp.approval, Approval::Approved);
    let landed = gate::apply_local_fixture(&mut b, LocalSource::Direct, &request, &pp.intent(), &pair, false, &at(now)).expect("approved");
    assert_eq!(landed.landed.added.len(), 3, "the report and both confirmations");
    let later = now + 1_000;
    let next = input(&b, "after-ada", "writer", vec![operation(None, Some(ci_common::note("x", 1)))], None);
    let probe = preview_at(&b, &next, &[], later);
    let ada = confirm(&probe, "ada", ci_common::ADA, later - 5, None);
    assert_ne!(preview_at(&b, &next, &[ada], later).confirmations[0].1, "unknown-actor", "the released key is known");
    // A stored confirmation presented with other content.
    let forged = SignedClaim { sig: Some(ci_common::sig_over(ci_common::MNT, b"forged")), claim: owner.claim.clone() };
    let pf = preview_at(&b, &next, std::slice::from_ref(&forged), later);
    assert_eq!(pf.confirmations[0].1, "stored-claim-mismatch");
    let held = seen(&b);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &next, &pf.intent(), &[forged], false, &at(later));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Confirmations(_)))), "{got:?}");
    assert_eq!(seen(&b), held);

    // A14 drift: the earlier event falls out of the window by the time of
    // the write.
    let mut b = replayed(&mut line, "A");
    let e1 = insert(&b, "e1");
    let first = land(&mut b, &e1, T).landed.commit;
    let t1 = commit::read_commit(&*b.snapshot().expect("snapshot"), &first).expect("event commit").time_ms;
    let e2 = insert(&b, "e2");
    let p2 = preview_at(&b, &e2, &[], T + 1_000);
    assert!(p2.report.rate.events.iter().any(|(t, _)| *t == t1), "{:?}", p2.report.rate);
    let held = seen(&b);
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &e2, &p2.intent(), &[], false, &at(t1 + guard::A14_WINDOW_MS + 1));
    assert!(matches!(stale_at(&got), Some(Some(_))), "{got:?}");
    assert_eq!(seen(&b), held);

    // A frozen effective state: the report already says so, a policy refusal.
    let mut b = replayed(&mut line, "G");
    frozen_draft(&mut b);
    let w = insert(&b, "while-frozen");
    let pw = preview(&b, &w, &[]);
    assert!(pw.report.reasons.iter().any(|r| r.instance.code() == "store-frozen"));
    let held = seen(&b);
    let got = apply(&mut b, &w, &pw, &[]);
    assert!(invalid(&got), "{got:?}");
    assert_eq!(seen(&b), held);

    os::grant_usage_survives_reopen();
}

/// Points the pending set at `association` with a bare pending change,
/// outside the engine's line switch.
fn raw_adopt(txn: &mut dyn BackendTxn, association: &LocalGateState) -> cretula::Result<()> {
    let roots = txn.local().pending.and_then(|h| replay::state_ref(&*txn, &h).expect("state ref").1).unwrap_or_else(LocalRoots::empty);
    txn.put_object(ObjKind::NODE, &[0])?;
    let bytes = replay::encode_local_pointer(association, &roots)?;
    let pointer = txn.put_object(ObjKind::PENDING, &bytes)?;
    txn.set_local(LocalChange::SetPending(Some(pointer)))
}

/// The local gate is created, moved, and dropped only through the engine's
/// line switch, and a failed switch leaves nothing open behind it.
#[test]
fn the_local_gate_moves_only_through_the_switch() {
    let mut line = ci_common::Line::new(&[]);
    let mut b = replayed(&mut line, "G");
    let p = preview(&b, &insert(&b, "switch"), &[]);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    // The rule reads the association only; the head need not be a commit here.
    let good = LocalGateState { replay_state: p.base.replay_state, main: p.base.main, head: Hash([3; 32]), gate: p.base.gate };
    assert!(raw_adopt(&mut *txn, &good).is_err(), "no raw creation");
    let other_state = LocalGateState { replay_state: Hash([7; 32]), ..good };
    assert!(replay::set_local_gate(&mut *txn, &other_state).is_err(), "another replay state");
    assert!(raw_adopt(&mut *txn, &good).is_err(), "a failed switch leaves nothing open");
    let on_main = LocalGateState { head: p.base.main, ..good };
    assert!(replay::set_local_gate(&mut *txn, &on_main).is_err(), "a local gate is never on main");
    assert!(raw_adopt(&mut *txn, &good).is_err(), "a refused switch leaves nothing open");
    replay::set_local_gate(&mut *txn, &good).expect("created on the replay state in force");
    let moved = LocalGateState { head: Hash([9; 32]), ..good };
    assert!(raw_adopt(&mut *txn, &moved).is_err(), "no raw move");
    assert!(replay::set_state_keeping_roots(&mut *txn, p.base.replay_state).is_err(), "no drop without a replay that set the draft aside");
    replay::set_local_gate(&mut *txn, &moved).expect("moved by the switch");
    let other_main = LocalGateState { main: Hash([5; 32]), head: Hash([4; 32]), ..good };
    assert!(replay::set_local_gate(&mut *txn, &other_main).is_err(), "a move keeps main");
    assert!(raw_adopt(&mut *txn, &good).is_err());
}

/// A controlled local successor whose effective `_guard` freeze is on
/// (the d2_3_report fixture), adopted through the line switch.
fn frozen_draft(b: &mut MemBackend) {
    let source = insert(&*b, "source");
    let p = preview(&*b, &source, &[]);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let frozen = freeze_row(true);
    let value = txn.put_object(ObjKind::RECORD, &frozen.encode().expect("effective")).expect("record");
    let edits = BTreeMap::from([(GateKey::Control { table: "_guard".into(), id: "freeze".into() }.encode().expect("key"), Some(value))]);
    let up = prolly::apply(&StoreNodes(&*txn), &p.base.gate, &edits).expect("gate update");
    write_nodes(&mut *txn, &up.nodes).expect("gate nodes");
    let receipt = cretula::systables::Report { hash: p.report_hash, body: p.body.clone() };
    let report_row = receipt.to_record(&mut || Ok([1; 16])).expect("report");
    let db_root = add_records(&mut *txn, &[source.header.clone(), report_row, frozen]);
    let parent = txn.head();
    let head = commit::write_commit(&mut *txn, &Commit {
        parents: vec![parent.commit], db_root, level_roots: vec![], time_ms: parent.time_ms + 1,
        session: source.session_id, attribution: None, proposal: None, impact: Some(p.report_hash), git: None,
    }).expect("draft");
    history::step(&mut *txn, head).expect("step");
    let association = LocalGateState { replay_state: p.base.replay_state, main: p.base.main, head: head.commit, gate: up.root };
    assert!(raw_adopt(&mut *txn, &association).is_err(), "a raw pending change does not create a local gate");
    replay::set_local_gate(&mut *txn, &association).expect("the line switch adopts it");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("write");
}

#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn capacity_and_crash_recovery() {
    use cretula::storage::crash::CrashVfs;
    use cretula::storage::vfs::FaultOp;
    use cretula::storage::{FullCause, LogBackend, SpaceLimits};
    use std::path::Path;

    // A lowered limit fits at the minimum and is Full one byte
    // under it (tags of one length: equal header sizes).
    let mut line = ci_common::Line::new(&[]);
    let b = replayed(&mut line, "G");
    let lowered = |b: &MemBackend, tag: &str, max: u64| {
        input(b, tag, "writer", vec![operation(None, Some(limits_row(16 << 20, max, 100, 0)))], None)
    };
    let file = b.space().expect("space").file_bytes;
    let probe = preview(&b, &lowered(&b, "cap-0", 20 << 20), &[]);
    let minimum = file + probe.growth_bytes + gate::LIMITS_HEADROOM;
    let fits = gate::preview_local_fixture(&b, &lowered(&b, "cap-1", minimum), None, &[], T);
    assert!(fits.is_ok(), "{fits:?}");
    let under = gate::preview_local_fixture(&b, &lowered(&b, "cap-2", minimum - 1), None, &[], T);
    assert!(matches!(under, Err(gate::StagedPreviewError::Error(Error::Full { cause: FullCause::Growth { .. }, limit, .. })) if limit == minimum - 1), "{under:?}");

    // The same in the lock, with the confirmations counted: the minimum
    // reported there is the new limit itself.
    let mut b = replayed(&mut line, "G");
    let claims = approvals(&b, &lowered(&b, "cap-3", 20 << 20), T);
    let probe = preview(&b, &lowered(&b, "cap-3", 20 << 20), &claims);
    let minimum = b.space().expect("space").file_bytes + probe.growth_bytes + gate::LIMITS_HEADROOM;
    let exact = lowered(&b, "cap-4", minimum);
    let claims = approvals(&b, &exact, T);
    let pe = preview(&b, &exact, &claims);
    let seen_min = std::cell::Cell::new(None);
    let sink = |d: gate::CapacityDiagnostic| seen_min.set(Some((d.minimum, d.new_limit)));
    let hooks = LocalHooks { now_ms: Some(T), on_capacity: Some(&sink), ..LocalHooks::default() };
    gate::apply_local_fixture(&mut b, LocalSource::Direct, &exact, &pe.intent(), &claims, false, &hooks).expect("exactly at the minimum");
    assert_eq!(seen_min.get(), Some((minimum, minimum)));

    // A store at its normal limit: a normal write is Full, a capacity step
    // lands in the remedy reserve, and the capacity entry takes one row only.
    let mut b = replayed(&mut line, "G");
    let w = insert(&b, "normal");
    let pw = preview(&b, &w, &[]);
    let raise = input(&b, "raise", "writer", vec![operation(None, Some(limits_row(16 << 20, 8 << 30, 10, 2 << 30)))], None);
    let (pr, cr) = signed(&b, &raise, T);
    assert!(matches!(pr.report.verdict, Verdict::Allow | Verdict::Confirm(Severity::Low)), "a10-capacity is low");
    let wider = input(&b, "raise-more", "writer", vec![
        operation(None, Some(limits_row(16 << 20, 8 << 30, 10, 2 << 30))),
        operation(None, Some(ci_common::note("extra", 1))),
    ], None);
    let (pwide, cwide) = signed(&b, &wider, T);
    {
        // The normal write no longer fits; the reserve (100 % of the limit)
        // still holds the capacity step.
        let file = b.space().expect("space").file_bytes;
        let max = file + pw.growth_bytes - 1;
        let mut txn = b.begin(WriteClass::Remedy, SpaceBudget::new(1 << 16)).expect("begin");
        txn.set_local(LocalChange::SetLimits(SpaceLimits { max_file_bytes: max, warn_file_bytes: 0, reserve_percent: 100, emergency_bytes: 0 }))
            .expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let held = seen(&b);
    let got = apply(&mut b, &w, &pw, &[]);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Error(Error::Full { .. })))), "the same head with a lower limit: {got:?}");
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &wider, &pwide.intent(), &cwide, true, &at(T));
    assert!(invalid(&got), "{got:?}");
    assert_eq!(seen(&b), held);
    let landed = gate::apply_local_fixture(&mut b, LocalSource::Direct, &raise, &pr.intent(), &cr, true, &at(T)).expect("remedy");
    assert_eq!(b.snapshot().expect("snapshot").local().limits.map(|l| l.max_file_bytes), Some(8 << 30));
    assert_eq!(landed.landed.commit, seen(&b).head.commit);

    // Crashes at every boundary of a stage and of an apply with two
    // confirmations: the store reopens as it was or with the whole step.
    let dir = Path::new("/d23w");
    let cfg = replay::engine_config(UUID, ci_common::genesis());
    let vfs = CrashVfs::new(dir);
    let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg.clone()).expect("create");
    let g_oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &g_oid, &replay::formal_options(1)).expect("replay");
    let state = |b: &dyn ReadStore| {
        let s = seen(b);
        let claims = s.db.keys().filter(|(t, _)| t == "_claims").count();
        (s.head.commit, s.local.refs, s.local.pending, claims, s.tip)
    };
    let staged = insert(&b, "crash-stage");
    let ps = preview(&b, &staged, &[]);
    let old = state(&b);
    let from = vfs.boundaries();
    let r = stage(&mut b, &staged, &ps).expect("stage");
    let new = state(&b);
    let request = input(&b, "crash-actor", "writer", vec![operation(None, Some(ci_common::ada_actor()))], None);
    let claims = approvals(&b, &request, T);
    assert_eq!(claims.len(), 2);
    let pa = preview(&b, &request, &claims);
    let mid = vfs.boundaries();
    let landed = apply(&mut b, &request, &pa, &claims).expect("lands");
    let last = state(&b);
    drop(b);
    let to = vfs.boundaries();
    let (mut olds, mut news) = (0, 0);
    for (range, before, after) in [(from..mid, &old, &new), (mid..to, &new, &last)] {
        for point in range {
            let cp = vfs.crash_at(point);
            for plan in [cp.keep_all(), cp.lose_all()] {
                let rv = cp.recover(&plan).expect("recover");
                let b = LogBackend::open(rv, dir, "s", cfg.clone()).expect("reopen");
                let got = state(&b);
                if &got == before {
                    olds += 1;
                } else {
                    assert_eq!(&got, after, "boundary {point}: the old store or the whole step");
                    news += 1;
                }
            }
        }
    }
    assert!(olds > 0 && news > 0, "both outcomes reached ({olds} old, {news} new)");
    assert!(last.1.contains_key(&r.reference) && landed.consumed.is_none());

    // An I/O failure before the commit point writes nothing; a failure
    // after it is CommitUncertain; a landed step sent again adds nothing.
    let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg.clone()).expect("reopen");
    let w = insert(&b, "io");
    let (pw, cw) = signed(&b, &w, T);
    let held = seen(&b);
    vfs.fail_op(FaultOp::Write, 0, std::io::ErrorKind::Other);
    let got = apply(&mut b, &w, &pw, &cw);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Error(Error::Io(_))))), "{got:?}");
    assert_eq!(seen(&b), held);
    drop(b);
    let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg.clone()).expect("reopen");
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let got = apply(&mut b, &w, &pw, &cw);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { .. })))), "{got:?}");
    drop(b);
    let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg.clone()).expect("reopen after an uncertain commit");
    let after = seen(&b);
    assert!(after.head.commit == held.head.commit || after.head.txn == held.head.txn + 1, "the old head or the whole step");
    let again = apply(&mut b, &w, &pw, &cw);
    if after.head.commit != held.head.commit {
        assert_eq!(stale_at(&again), Some(Some("base.head".to_owned())), "a landed step sent again is stale");
        assert_eq!(seen(&b), after);
    } else {
        again.expect("the step lands once");
    }

    // Compaction keeps the local gate's closure; a rebuild sets the draft
    // aside and starts the new line from the Git state, without the usage.
    let after = seen(&b);
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        cretula::storage::RewritePlan {
            purpose: cretula::storage::RewritePurpose::Compact,
            base: cretula::storage::StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: cretula::storage::reachable(&*s, &replay::WALKER).expect("closure"),
        }
    };
    b.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("compact");
    assert_eq!(seen(&b).head, after.head);
    let next = insert(&b, "after-compact");
    let pn = preview(&b, &next, &[]);
    assert_eq!(pn.base.head, after.head.commit);
    drop(b);
    let opts = cretula::rebuild::RebuildOptions::new(replay::formal_options(T));
    let out = cretula::rebuild::rebuild_from_git(&vfs, dir, "s", &cfg, &mut line.g, &g_oid, &opts).expect("rebuild");
    assert!(matches!(out, cretula::rebuild::RebuildOutcome::Published(_)));
    let b = LogBackend::open(vfs.clone(), dir, "s", cfg).expect("rebuilt");
    let rebuilt = seen(&b);
    let main = rebuilt.local.refs.get("main").copied().expect("main");
    assert_eq!(rebuilt.head.commit, main, "the new work line starts at main");
    assert!(rebuilt.local.refs.iter().any(|(n, h)| n.starts_with("local-archive/") && *h == after.head.commit), "the draft is kept");
    let fresh = preview(&b, &insert(&b, "after-rebuild"), &[]);
    let st = replay::state(&*b.snapshot().expect("snapshot")).expect("state").expect("replayed");
    assert_eq!((fresh.base.head, fresh.base.gate), (main, st.gate), "no local gate is carried");
}

#[cfg(unix)]
mod os {
    use super::*;
    use cretula::guard::gate::OsOptions;
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{BackendRead, LogBackend, StorePath, open_os};
    use std::fs;
    use std::path::PathBuf;

    pub struct Store(pub PathBuf);

    impl Store {
        pub fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("cretula-write-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }

        pub fn replayed(tag: &str, line: &mut ci_common::Line, name: &str) -> Self {
            let s = Self::new(tag);
            let mut b = LogBackend::create(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
            let oid = line.fake_hex(name);
            replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
            s
        }

        pub fn path(&self) -> StorePath<'_> {
            StorePath { dir: &self.0, name: "s", store_uuid: UUID, genesis: ci_common::genesis() }
        }

        pub fn files(&self) -> BTreeMap<String, Vec<u8>> {
            fs::read_dir(&self.0).expect("list").filter_map(|e| {
                let p = e.expect("entry").path();
                let name = p.file_name()?.to_str()?.to_owned();
                (name != "s.open").then(|| (name, fs::read(&p).expect("store file")))
            }).collect()
        }

        pub fn txn(&self) -> u64 {
            open_os(&self.path()).expect("snapshot").head().txn
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// [`super::signed`] on an OS snapshot at the engine's clock.
    pub fn os_signed(snap: &cretula::storage::OsSnapshot, w: &gate::LocalInput) -> (gate::LocalPreview, Vec<SignedClaim>) {
        let again = |c: &[SignedClaim]| gate::preview_local(snap, w, c).expect("OS preview");
        let claims = sign(&again(&[]), &again);
        (again(&claims), claims)
    }

    pub fn busy_while_another_writer_holds_the_lock(line: &mut ci_common::Line) {
        let s = Store::replayed("busy", line, "A");
        let path = s.path();
        let snap = open_os(&path).expect("snapshot");
        let w = insert(&snap, "busy");
        let (p, claims) = os_signed(&snap, &w);
        let st = gate::preview_local(&snap, &insert(&snap, "busy-stage"), &[]).expect("OS preview");
        drop(snap);
        let files = s.files();
        {
            let mut other = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("other writer");
            let _held = other.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("hold the lock");
            let got = gate::apply_os(&path, LocalSource::Direct, &w, &p.intent(), &claims, &OsOptions::default());
            assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Error(Error::Locked | Error::Busy { .. })))), "{got:?}");
        }
        assert_eq!(s.files(), files, "a busy store is not written");
        let landed = gate::apply_os(&path, LocalSource::Direct, &w, &p.intent(), &claims, &OsOptions::default()).expect("lands once the lock is free");
        assert_eq!(open_os(&path).expect("snapshot").head().commit, landed.landed.commit);
        // A stage on the OS entry, and a store that needs recovery.
        let staged = insert(&open_os(&path).expect("snapshot"), "busy-stage");
        assert!(stale_at(&gate::stage_os(&path, &staged, &st.intent())).is_some(), "the head moved since that preview");
        let snap = open_os(&path).expect("snapshot");
        let ps = gate::preview_local(&snap, &staged, &[]).expect("preview");
        drop(snap);
        fs::write(s.0.join("s.rewrite-pending"), b"left by a crash").expect("pending");
        let files = s.files();
        let got = gate::stage_os(&path, &staged, &ps.intent());
        assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(e))) if cretula::storage::is_needs_recovery(e)), "{got:?}");
        let got = gate::apply_os(&path, LocalSource::Direct, &staged, &ps.intent(), &[], &OsOptions::default());
        assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(e))) if cretula::storage::is_needs_recovery(e)), "{got:?}");
        assert_eq!(s.files(), files, "no recovery, nothing written");
        fs::remove_file(s.0.join("s.rewrite-pending")).expect("remove");
        let r = gate::stage_os(&path, &staged, &ps.intent()).expect("OS stage");
        assert_eq!(open_os(&path).expect("snapshot").head().commit, landed.landed.commit);
        assert_eq!(open_os(&path).expect("snapshot").local().refs.get(&r.reference), Some(&r.candidate));
    }

    pub fn grant_usage_survives_reopen() {
        let mut line = ci_common::Line::new(&[]);
        let g = ci_common::grant("writer", "os-grant", 2, i64::MAX / 4, "owner", ci_common::OWN);
        let gid = g.id().expect("grant id");
        line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::grant_step(&g, "os-grant"), 12);
        let s = Store::replayed("grant", &mut line, "A");
        let path = s.path();
        let notes = |r: &dyn ReadStore, tag: &str, n: usize| {
            input(r, tag, "writer", (0..n).map(|i| operation(None, Some(ci_common::note(&format!("{tag}{i}"), 1)))).collect(), Some(gid))
        };
        let snap = open_os(&path).expect("snapshot");
        let first = notes(&snap, "first", 1);
        let (p, claims) = os_signed(&snap, &first);
        drop(snap);
        let txn = s.txn();
        gate::apply_os(&path, LocalSource::Direct, &first, &p.intent(), &claims, &OsOptions::default()).expect("lands");
        assert_eq!(s.txn(), txn + 1, "one transaction, any limits retry included");
        let snap = open_os(&path).expect("reopened");
        let q = gate::preview_local(&snap, &notes(&snap, "second", 2), &[]).expect("preview");
        assert_eq!(q.report.grant.as_ref().expect("usage").used_before, [1, 0, 0, 0, 0], "the usage survives a reopen");
        assert_eq!(q.report.verdict, Verdict::Reject);
    }
}

/// A replay that sets the draft line aside drops its local gate; the new
/// line starts from the Git state.
#[cfg(unix)]
#[test]
fn replay_sets_the_draft_aside_and_drops_its_gate() {
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::insert_step("writer", "git-a", 1), 30);
    let mut b = replayed(&mut line, "G");
    let draft = insert(&b, "draft");
    let landed = land(&mut b, &draft, T);
    let oid = line.fake_hex("A");
    let held = seen(&b);
    assert!(matches!(replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)), Err(Error::Dirty)));
    assert_eq!(seen(&b), held, "a refused replay keeps the draft and its gate");
    let mut opts = replay::formal_options(T);
    opts.set_aside_local = true;
    replay::load_git(&mut b, &mut line.g, &oid, &opts).expect("replay sets the draft aside");
    let after = seen(&b);
    let main = after.local.refs.get("main").copied().expect("main");
    assert_eq!(after.head.commit, main);
    assert!(after.local.refs.iter().any(|(n, h)| n.starts_with("local-archive/") && *h == landed.landed.commit), "the draft is kept");
    let st = replay::state(&*b.snapshot().expect("snapshot")).expect("state").expect("replayed");
    let next = insert(&b, "after-replay");
    let p = preview(&b, &next, &[]);
    assert_eq!((p.base.head, p.base.gate), (main, st.gate), "the new line reads the Git state's gate");
    assert_ne!(p.base.gate, landed.gate.gate, "no usage or event of the old draft is carried");
    land(&mut b, &next, T + 1_000);
}

/// The narrow entries on OS stores, at the engine's clock.
#[cfg(unix)]
mod narrow {
    use super::*;
    use cretula::evidence::Claim;
    use cretula::guard::Report;
    use cretula::guard::gate::OsOptions;
    use cretula::session::{Deletion, SessionKind};
    use cretula::storage::{BackendRead, StorePath, open_os};
    use cretula::trash::{self, PurgeOption, PurgeProgress, PurgeRequest, PurgeTarget};

    pub fn now_ms() -> i64 {
        let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock");
        i64::try_from(d.as_millis()).expect("ms")
    }

    fn confirm_report(report: &Report, hash: Hash, signers: &[(&str, u8)]) -> Vec<SignedClaim> {
        let Verdict::Confirm(severity) = report.verdict else { return Vec::new() };
        let own = GroupKey::new("_sessions", Some(Vec::new()));
        let bounds = guard::authorization::report_impacts(report, Some(&own)).expect("impacts")
            .iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
        let body = ConfirmBody {
            max_severity: severity, bounds, expires_ms: None, report_hash_seen: hash,
            reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect(),
        };
        signers.iter().map(|(actor, key)| {
            let claim = guard::confirm_claim(Subject::Change(report.change_digest), actor, now_ms() - 5_000, Hash([4; 32]), &body)
                .expect("confirmation");
            ci_common::signed_claim(claim, *key)
        }).collect()
    }

    /// A formal write of `w` with the confirmations it asks for.
    pub fn formal(path: &StorePath<'_>, w: &dyn Fn(&dyn ReadStore) -> gate::LocalInput) -> LocalLanded {
        let snap = open_os(path).expect("snapshot");
        let w = w(&snap);
        let (p, claims) = os::os_signed(&snap, &w);
        drop(snap);
        gate::apply_os(path, LocalSource::Direct, &w, &p.intent(), &claims, &OsOptions::default()).expect("a formal write")
    }

    /// The base a formal write previews on now.
    pub fn base(path: &StorePath<'_>) -> gate::LocalBase {
        let snap = open_os(path).expect("snapshot");
        gate::preview_local(&snap, &insert(&snap, "probe"), &[]).expect("the formal line is usable").base
    }

    pub fn head(path: &StorePath<'_>) -> Hash {
        open_os(path).expect("snapshot").head().commit
    }

    pub fn session(path: &StorePath<'_>, tag: &str) {
        let mut n = 0u8;
        let mut fresh = || {
            n += 1;
            Ok::<_, Error>([n; 16])
        };
        cretula::session::open_session_os(path, &ci_common::hdr("writer", tag, &[], &[], None), now_ms(), &mut fresh)
            .expect("a session opens");
    }

    /// Restores the newest deleted version of `notes/<id>`.
    pub fn undelete(path: &StorePath<'_>, id: &str) -> gate::Landed {
        let req = t4b_common::request("notes", id, None, now_ms());
        let pv = trash::preview_undelete(&open_os(path).expect("snapshot"), &req).expect("undelete preview");
        let intent = gate::Intent { expected_base: pv.gate.base, report_hash: pv.gate.report_hash, report_body: &pv.gate.body };
        let mut claims = confirm_report(&pv.gate.report, pv.gate.report_hash, &[("owner", ci_common::OWN)]);
        let mut got = trash::undelete_apply_os(path, &req, &intent, &claims);
        if matches!(got, Err(Refusal::Unconfirmed { .. })) {
            claims = confirm_report(&pv.gate.report, pv.gate.report_hash, &[("owner", ci_common::OWN), ("maintainer", ci_common::MNT)]);
            got = trash::undelete_apply_os(path, &req, &intent, &claims);
        }
        got.expect("the undelete lands")
    }

    /// A note whose `name` a purge erases.
    pub fn secret() -> Record {
        ci_common::record("notes", "secret", vec![("w", Value::Int(1)), ("name", Value::Str("zq-unlisted-17".into()))])
    }

    /// Purges the `name` of `secret` (the head's version) to the end.
    pub fn purge(path: &StorePath<'_>, secret: &Record) {
        let snap = open_os(path).expect("snapshot");
        let targets = vec![PurgeTarget { table: secret.table.clone(), id: secret.id.clone(), version: secret.hash().expect("hash") }];
        let deletes = trash::purge_deletes(&snap, &targets).expect("deletes");
        let mut header = ci_common::hdr("purger", "purge", &[], &[], None);
        header.kind = SessionKind::Maintenance;
        header.deletes = deletes.iter().map(|(table, id)| Deletion { table: table.clone(), id: id.clone(), reason: "privacy".into() }).collect();
        let req = PurgeRequest {
            targets: targets.clone(), fields: vec!["name".into()], reason: "privacy".into(), option: PurgeOption::Delete,
            keep: Default::default(), header: t4b_common::header_record(&header),
        };
        let formal = trash::preview_purge_local(&snap, &req).expect("purge preview");
        drop(snap);
        let pv = &formal.preview;
        assert!(pv.refusal.is_none() && pv.hits.is_empty(), "{:?} {:?}", pv.refusal, pv.hits);
        let report = pv.report.as_ref().expect("report");
        let report_hash = pv.report_hash.expect("report hash");
        let listed = Value::List(targets.iter().map(|t| Value::List(vec![
            Value::Str(t.table.clone()), Value::Str(t.id.clone()), Value::Bytes(t.version.0.to_vec()),
        ])).collect());
        let claim = ci_common::signed_claim(Claim {
            kind: "purge".into(), subject: Subject::Change(pv.plan_hash), actor: "owner".into(), valid_ms: now_ms() - 5_000,
            body: vec![("reason".into(), Value::Str("privacy".into())), ("targets".into(), listed)],
            session: header.id().expect("header id"), supersedes: None,
        }, ci_common::OWN);
        let intent = formal.intent().expect("intent");
        let signers: &[(&str, u8)] = if report.verdict == Verdict::Confirm(Severity::Critical) {
            &[("owner", ci_common::OWN), ("maintainer", ci_common::MNT)]
        } else {
            &[("owner", ci_common::OWN)]
        };
        let confirmations = confirm_report(report, report_hash, signers);
        let out = trash::purge_apply_os(path, &req, &intent, &claim, &confirmations);
        assert!(matches!(out, Ok(PurgeProgress::Done { .. })), "{out:?}");
    }
}

/// The narrow entries that move the head move a local gate with them, so
/// the formal line stays usable: a session header, an undelete, a purge.
#[cfg(unix)]
#[test]
fn narrow_entries_move_the_local_gate() {
    let mut line = ci_common::Line::new(&[]);
    let s = os::Store::replayed("narrow", &mut line, "G");
    let path = s.path();
    let land_os = |w: &dyn Fn(&dyn ReadStore) -> gate::LocalInput| narrow::formal(&path, w);
    let base = || narrow::base(&path);
    let head = || narrow::head(&path);

    // A session header.
    let first = land_os(&|r| insert(r, "n1"));
    narrow::session(&path, "session");
    let after = base();
    assert_eq!((after.head, after.gate), (head(), first.gate.gate), "the gate moved to the header commit unchanged");
    land_os(&|r| insert(r, "n2"));

    // An undelete.
    land_os(&|r| insert(r, "u"));
    land_os(&|r| input(r, "del-u", "writer", vec![operation(Some(ci_common::note("u", 1)), None)], None));
    let undone = narrow::undelete(&path, "u");
    let after = base();
    assert_eq!(after.head, undone.commit, "the gate moved to the undelete");
    land_os(&|r| insert(r, "n3"));

    // A purge.
    let secret = narrow::secret();
    let kept = secret.clone();
    land_os(&move |r| input(r, "secret", "writer", vec![operation(None, Some(kept.clone()))], None));
    narrow::purge(&path, &secret);
    let after = base();
    assert_eq!(after.head, head(), "the gate moved to the P1 commit");
    land_os(&|r| insert(r, "n4"));
}

/// On a clean `main` with no local gate yet, each narrow
/// entry starts the local gate on its new head (same replay state and
/// `main`), so a formal write can follow it.
/// A Git line whose `D` deleted `notes/a`, which `A` added.
#[cfg(unix)]
fn note_deleted_in_git() -> ci_common::Line {
    use replay_common::{edit, header_file};
    let note = [("notes".to_owned(), "a".to_owned())];
    let file = replay_common::at("notes", "a", &[ci_common::note("a", 1)]);
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[
        edit(header_file(&ci_common::hdr("writer", "A", &note, &[], None))), edit(file.clone()),
    ], 30);
    line.push_confirmed("D", "A", replay_common::T0 + 2, &[
        edit(header_file(&ci_common::hdr("writer", "D", &[], &note, None))), (file.0, None),
    ], 40);
    line
}

#[cfg(unix)]
#[test]
fn narrow_entries_start_the_local_gate_on_main() {
    use replay_common::{edit, header_file};
    let secret = narrow::secret();
    let mut line = note_deleted_in_git();
    line.push_confirmed("S", "D", replay_common::T0 + 3, &[
        edit(header_file(&ci_common::hdr("writer", "S", &[("notes".to_owned(), "secret".to_owned())], &[], None))),
        edit(replay_common::at("notes", "secret", std::slice::from_ref(&secret))),
    ], 50);
    for entry in ["session", "undelete", "purge"] {
        let s = os::Store::replayed(&format!("main-{entry}"), &mut line, "S");
        let path = s.path();
        let st = {
            let snap = cretula::storage::open_os(&path).expect("snapshot");
            replay::state(&*snap.snapshot().expect("view")).expect("state").expect("replayed")
        };
        let before = narrow::base(&path);
        assert_eq!((before.head, before.gate), (before.main, st.gate), "{entry}: a clean main without a local gate");
        match entry {
            "session" => narrow::session(&path, "on-main"),
            "undelete" => assert_eq!(narrow::undelete(&path, "a").commit, narrow::head(&path)),
            _ => narrow::purge(&path, &secret),
        }
        let after = narrow::base(&path);
        assert_eq!(after.head, narrow::head(&path), "{entry}: the local gate names the new head");
        assert_ne!(after.head, before.main, "{entry}: the head left main");
        assert_eq!((after.main, after.replay_state), (before.main, before.replay_state), "{entry}: same main and replay state");
        if entry != "undelete" {
            assert_eq!(after.gate, st.gate, "{entry}: it starts on the replay state's gate tree");
        }
        let landed = narrow::formal(&path, &|r| insert(r, "after"));
        assert_eq!(landed.landed.commit, narrow::head(&path), "{entry}: a formal write lands after it");
    }
}

/// An undelete that carries the local gate admits the
/// gate leaves it writes, as a formal write does: a limit with room for
/// its rows only refuses it before anything is written.
#[cfg(unix)]
#[test]
fn an_undelete_admits_its_local_gate_leaves() {
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{LogBackend, SpaceLimits, open_os};
    let mut line = note_deleted_in_git();
    let s = os::Store::replayed("admit", &mut line, "D");
    let path = s.path();
    let req = t4b_common::request("notes", "a", None, narrow::now_ms());
    let pv = cretula::trash::preview_undelete(&open_os(&path).expect("snapshot"), &req).expect("preview");
    assert_eq!(pv.gate.report.verdict, Verdict::Allow);
    let intent = gate::Intent { expected_base: pv.gate.base, report_hash: pv.gate.report_hash, report_body: &pv.gate.body };
    let limit = |room: u64| {
        let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
        let rows = b.estimate(&pv.gate.admission).expect("estimate").growth_bytes;
        let file = b.space().expect("space").file_bytes;
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).expect("begin");
        txn.set_local(LocalChange::SetLimits(SpaceLimits {
            max_file_bytes: file + rows + room, warn_file_bytes: 0, reserve_percent: 0, emergency_bytes: 0,
        })).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    };
    limit(32 << 10);
    let again = cretula::trash::preview_undelete(&open_os(&path).expect("snapshot"), &req);
    assert!(matches!(again, Err(Error::Full { .. })), "the preview admits what the landing admits: {again:?}");
    let files = s.files();
    let got = cretula::trash::undelete_apply_os(&path, &req, &intent, &[]);
    assert!(matches!(got, Err(Refusal::Error(Error::Full { .. }))), "room for the rows only: {got:?}");
    assert_eq!(s.files(), files, "refused before anything is written");
    limit(4 << 20);
    let landed = narrow::undelete(&path, "a");
    assert_eq!(narrow::base(&path).head, landed.commit, "room for the gate leaves too: the local gate starts on the undelete");
}

/// The raw limits retry reads the gate in force at the
/// head (the local gate's `limits` leaf), as a write does.
#[cfg(unix)]
#[test]
fn the_limits_retry_reads_the_local_gate() {
    use cretula::storage::SpaceLimits;
    let old = limits_row(16 << 20, 1 << 33, 10, 2 << 30);
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[
        replay_common::edit(replay_common::header_file(&ci_common::hdr("writer", "limits", &[("_guard".to_owned(), "limits".to_owned())], &[], None))),
        replay_common::edit(replay_common::at("_guard", "_", std::slice::from_ref(&old))),
    ], 20);
    let mut b = replayed(&mut line, "A");
    let max = |b: &MemBackend| b.snapshot().expect("snapshot").local().limits.map(|l| l.max_file_bytes);
    assert_eq!(max(&b), Some(1 << 33));
    let raised = limits_row(16 << 20, 1 << 34, 10, 2 << 30);
    let raise = input(&b, "raise", "writer", vec![operation(Some(old), Some(raised))], None);
    land(&mut b, &raise, T);
    assert_eq!(max(&b), Some(1 << 34), "the landed step released its limits row");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).expect("begin");
    txn.set_local(LocalChange::SetLimits(SpaceLimits {
        max_file_bytes: 1 << 32, warn_file_bytes: 2 << 30, reserve_percent: 10, emergency_bytes: 16 << 20,
    })).expect("limits");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("write");
    assert!(replay::retry_limits(&mut b).expect("retry").is_some());
    assert_eq!(max(&b), Some(1 << 34), "the local gate's leaf, not the replay state's");
}

/// Off Unix the write entries refuse first, and create nothing.
#[cfg(not(unix))]
#[test]
fn writes_are_unix_only() {
    let mut line = ci_common::Line::new(&[]);
    let b = replayed(&mut line, "G");
    let w = insert(&b, "unix-only");
    let p = preview(&b, &w, &[]);
    let dir = std::env::temp_dir().join(format!("cretula-write-unix-only-{}", std::process::id()));
    let path = cretula::storage::StorePath { dir: &dir, name: "s", store_uuid: UUID, genesis: ci_common::genesis() };
    let unsupported = |r: Result<(), LocalRefusal>| {
        matches!(r, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what }))) if what.starts_with("unsupported-platform"))
    };
    assert!(unsupported(gate::stage_os(&path, &w, &p.intent()).map(|_| ())));
    assert!(unsupported(gate::apply_os(&path, LocalSource::Direct, &w, &p.intent(), &[], &gate::OsOptions::default()).map(|_| ())));
    assert!(unsupported(gate::apply_capacity_os(&path, &w, &p.intent(), &[], &gate::OsOptions::default()).map(|_| ())));
    // The older narrow entries refuse the same way.
    use cretula::evidence::Claim;
    use cretula::trash::{self, PurgeOption, PurgeRequest};
    let intent = gate::Intent { expected_base: Hash([1; 32]), report_hash: Hash([2; 32]), report_body: &[] };
    let undelete = trash::undelete_apply_os(&path, &t4b_common::request("notes", "a", None, T), &intent, &[]);
    assert!(matches!(&undelete, Err(Refusal::Error(Error::Invalid { what })) if what.starts_with("unsupported-platform")), "{undelete:?}");
    let header = ci_common::hdr("purger", "unix-only", &[], &[], None);
    let req = PurgeRequest {
        targets: Vec::new(), fields: Vec::new(), reason: "privacy".into(), option: PurgeOption::Delete,
        keep: Default::default(), header: t4b_common::header_record(&header),
    };
    let claim = SignedClaim {
        claim: Claim {
            kind: "purge".into(), subject: Subject::Change(Hash([3; 32])), actor: "owner".into(), valid_ms: T,
            body: Vec::new(), session: header.id().expect("header id"), supersedes: None,
        },
        sig: None,
    };
    let unsupported_purge = |r: Result<(), trash::PurgeStop>| {
        matches!(r, Err(trash::PurgeStop::Refused(trash::PurgeRefusal::Error(Error::Invalid { what }))) if what.starts_with("unsupported-platform"))
    };
    let base = gate::LocalBase {
        store_uuid: UUID, genesis_anchor: ci_common::genesis(), head: Hash([1; 32]), main: Hash([1; 32]), refs: BTreeMap::new(),
        replay_state: Hash([1; 32]), gate: Hash([1; 32]), held_digest: Hash([1; 32]), rewrite: cretula::storage::RewriteState::None,
    };
    let purge_intent = trash::PurgeIntent { base: &base, plan_hash: Hash([3; 32]), report_body: &[], report_hash: Hash([2; 32]) };
    assert!(unsupported_purge(trash::purge_apply_os(&path, &req, &purge_intent, &claim, &[]).map(|_| ())));
    assert!(unsupported_purge(trash::purge_resume_os(&path, None).map(|_| ())));
    assert!(!dir.exists(), "nothing was created");
}

/// Opening a store to write leaves no limits
/// transaction behind a refusal; the retry rides the one successful commit.
#[cfg(unix)]
#[test]
fn opening_for_a_write_leaves_no_limits_transaction() {
    use cretula::rebuild::{self, OsRebuild, RebuildOutcome};
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{LogBackend, SpaceLimits, open_os};
    use os::Store;

    fn limits_of(max: u64) -> SpaceLimits {
        SpaceLimits { max_file_bytes: max, warn_file_bytes: 2 << 30, reserve_percent: 10, emergency_bytes: 16 << 20 }
    }
    fn local_limits(s: &Store) -> (Option<SpaceLimits>, bool) {
        let snap = open_os(&s.path()).expect("snapshot");
        let applied = replay::limits_status(&snap).expect("status").is_some_and(|st| st.applied);
        (snap.snapshot().expect("view").local().limits, applied)
    }
    fn unsync(s: &Store) {
        let mut b = LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(128 << 10)).expect("begin");
        txn.set_local(LocalChange::SetLimits(limits_of(1 << 32))).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let mut line = ci_common::Line::new(&[]);
    let leaf = limits_row(16 << 20, 1 << 33, 10, 2 << 30);
    let header = ci_common::hdr("writer", "limits", &[("_guard".to_owned(), "limits".to_owned())], &[], None);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[
        replay_common::edit(replay_common::header_file(&header)),
        replay_common::edit(replay_common::at("_guard", "_", &[leaf])),
    ], 20);

    // B2: a refused session open commits nothing; a good one commits once.
    let s = Store::replayed("session", &mut line, "A");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 33)), true));
    unsync(&s);
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 32)), false));
    let (txn, files) = (s.txn(), s.files());
    let mut orphan = ci_common::hdr("writer", "orphan", &[], &[], None);
    orphan.parent = Some(Hash([7; 32]));
    let mut n = 0u8;
    let mut fresh = || {
        n += 1;
        Ok::<_, Error>([n; 16])
    };
    let got = cretula::session::open_session_os(&s.path(), &orphan, T, &mut fresh);
    assert!(matches!(got, Err(cretula::trash::OsWriteError::Write(Error::Invalid { .. }))), "{got:?}");
    assert_eq!((s.txn(), s.files()), (txn, files), "nothing committed, nothing retried");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 32)), false));
    let good = ci_common::hdr("writer", "session", &[], &[], None);
    let (_, receipt) = cretula::session::open_session_os(&s.path(), &good, T, &mut fresh).expect("opens");
    assert_eq!(receipt.head.txn, txn + 1, "the retry is part of the one commit");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 33)), true));

    // The rebuild apply of the store's own preview is not stale from
    // opening the old store; a wrong plan leaves its txn and limits alone.
    let repo = line.materialize();
    let s = Store::new("rebuild");
    {
        let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
        let mut b = LogBackend::create(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
        replay::load_git(&mut b, &mut git, &repo.hex("A"), &replay::formal_options(1)).expect("replay");
    }
    unsync(&s);
    let path = s.path();
    let oid = repo.hex("A");
    let opts = OsRebuild { now_ms: 1, ..OsRebuild::default() };
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    let preview = rebuild::preview_os(&path, &mut git, &oid, &opts).expect("preview");
    let RebuildOutcome::Published(planned) = preview.outcome else { panic!("the copy publishes") };
    let (txn, files) = (s.txn(), s.files());
    let mut refs = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    let wrong = rebuild::apply_os(&path, &mut git, &mut refs, &oid, &opts, planned.base, Hash([1; 32]));
    assert!(matches!(wrong.result, Err(Error::Stale)), "{:?}", wrong.result);
    assert_eq!(wrong.progress.stale, Some(rebuild::StaleReason::Plan));
    assert_eq!((s.txn(), s.files()), (txn, files), "a refused apply leaves the old store as it was");
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 32)), false));
    fs_pending(&s, true);
    let refused = rebuild::apply_os(&path, &mut git, &mut refs, &oid, &opts, planned.base, planned.plan);
    assert!(refused.result.as_ref().err().is_some_and(cretula::storage::is_needs_recovery), "{:?}", refused.result);
    fs_pending(&s, false);
    let applied = rebuild::apply_os(&path, &mut git, &mut refs, &oid, &opts, planned.base, planned.plan);
    assert!(matches!(applied.result, Ok(RebuildOutcome::Published(_))), "{:?} {:?}", applied.result, applied.progress.stale);
    assert_eq!(local_limits(&s), (Some(limits_of(1 << 33)), true), "the rebuilt store's own replay retried the limits");

    fn fs_pending(s: &Store, on: bool) {
        let p = s.0.join("s.rewrite-pending");
        if on {
            std::fs::write(p, b"left by a crash").expect("pending");
        } else {
            std::fs::remove_file(p).expect("remove");
        }
    }
}

/// The limits preview classifies a step that writes only `limits`,
/// refuses anything else, and gives the lowered-limit numbers of its own
/// admission.
#[cfg(unix)]
#[test]
fn the_limits_preview_classifies_its_step() {
    use cretula::storage::open_os;
    let mut line = ci_common::Line::new(&[]);
    let s = os::Store::replayed("limits", &mut line, "G");
    let snap = open_os(&s.path()).expect("snapshot");
    let step = |tag: &str, row: Record| input(&snap, tag, "writer", vec![operation(None, Some(row))], None);
    let quiet = gate::OsOptions::default();
    let class = |w: &gate::LocalInput, o: &gate::OsOptions<'_>| gate::preview_limits_local(&snap, w, &[], o).map(|(_, a)| a);

    assert_eq!(class(&step("raise", limits_row(16 << 20, 8 << 30, 10, 2 << 30)), &quiet).expect("raise"), gate::LimitsAction::RaiseOrWarn);
    assert_eq!(class(&step("warns", limits_row(16 << 20, 4 << 30, 10, 3 << 30)), &quiet).expect("warn"), gate::LimitsAction::RaiseOrWarn);

    let seen = std::cell::Cell::new(None);
    let sink = |d: gate::CapacityDiagnostic| seen.set(Some(d));
    let told = gate::OsOptions { on_capacity: Some(&sink) };
    assert_eq!(class(&step("low-0", limits_row(16 << 20, 1 << 30, 10, 0)), &told).expect("lower"), gate::LimitsAction::Lower);
    let d = seen.take().expect("a lowering step is diagnosed");
    assert_eq!(d.new_limit, 1 << 30);
    assert!(!d.refuses() && d.minimum > d.file_bytes, "{d:?}");
    // The lowest limit the default emergency bytes allow (10 % reserve).
    let low = class(&step("low-1", limits_row(16 << 20, 160 << 20, 10, 0)), &told);
    assert_eq!(low.expect("lower"), gate::LimitsAction::Lower);
    let e = seen.take().expect("diagnosed");
    assert_eq!((e.new_limit, e.file_bytes), (160 << 20, d.file_bytes), "{e:?}");
    assert_eq!(e.minimum, e.file_bytes + e.admitted_growth + gate::LIMITS_HEADROOM, "the admission's own growth");

    for (tag, row) in [
        ("rsrv", limits_row(16 << 20, 1 << 30, 20, 512 << 20)),
        ("emrg", limits_row(8 << 20, 1 << 30, 10, 512 << 20)),
        ("note", ci_common::note("plain", 1)),
    ] {
        let got = class(&step(tag, row), &quiet);
        assert!(matches!(got, Err(Error::Invalid { .. })), "{tag}: {got:?}");
    }
    let wider = input(&snap, "wide", "writer", vec![
        operation(None, Some(limits_row(16 << 20, 8 << 30, 10, 2 << 30))),
        operation(None, Some(ci_common::note("extra", 1))),
    ], None);
    assert!(matches!(class(&wider, &quiet), Err(Error::Invalid { .. })));
}

/// Measurement: preview and apply of 200 records on the append log.
#[cfg(unix)]
#[test]
#[ignore = "measurement"]
fn bench_apply_200() {
    use cretula::guard::gate::OsOptions;
    use cretula::storage::open_os;
    let mut line = ci_common::Line::new(&[]);
    let s = os::Store::replayed("bench", &mut line, "G");
    let path = s.path();
    let snap = open_os(&path).expect("snapshot");
    let ops = (0..200).map(|i| operation(None, Some(ci_common::note(&format!("b{i:05}"), 1)))).collect();
    let w = input(&snap, "bench", "writer", ops, None);
    let claims = os::os_signed(&snap, &w).1;
    let started = std::time::Instant::now();
    let p = gate::preview_local(&snap, &w, &claims).expect("preview");
    let previewed = started.elapsed();
    drop(snap);
    let started = std::time::Instant::now();
    gate::apply_os(&path, LocalSource::Direct, &w, &p.intent(), &claims, &OsOptions::default()).expect("apply");
    let applied = started.elapsed();
    println!("bench_apply_200: preview {previewed:?}, apply with I/O and sync {applied:?}");
    assert!(previewed < std::time::Duration::from_secs(1), "the preview's computation is under a second");
}

/// Local write cases: the actual limit in capacity
/// admission, the identity of the view a step is planned on, the base read
/// field by field before the trusted view, ordinary confirmations,
/// and the size checked again under the lock.
#[cfg(unix)]
mod localwrite {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use cretula::guard::gate::{BaseEntry, HeadView, LocalBase, OsOptions, StagedPreviewError};
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{
        BackendSnap, ChangeSize, FullCause, LogBackend, Maintenance, RewritePlan, RewritePurpose, RewriteState,
        SpaceLimits, SpaceReport, StoreIdentity, StoreMeta, StorePath, identity_changed, open_os, reachable,
    };
    use cretula::trash;

    const UUID2: [u8; 16] = [75; 16];
    const MIB: u64 = 1 << 20;

    fn replayed_as(line: &mut ci_common::Line, name: &str, uuid: [u8; 16], genesis: Hash) -> MemBackend {
        let mut b = MemBackend::new(replay::engine_config(uuid, genesis)).expect("backend");
        let oid = line.fake_hex(name);
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
        b
    }

    fn os_replayed_as(tag: &str, line: &mut ci_common::Line, name: &str, uuid: [u8; 16]) -> os::Store {
        let s = os::Store::new(tag);
        let mut b = LogBackend::create(OsVfs, &s.0, "s", replay::engine_config(uuid, ci_common::genesis())).expect("store");
        let oid = line.fake_hex(name);
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
        s
    }

    fn path_as(s: &os::Store, uuid: [u8; 16]) -> StorePath<'_> {
        StorePath { dir: &s.0, name: "s", store_uuid: uuid, genesis: ci_common::genesis() }
    }

    fn writer(s: &os::Store) -> LogBackend<OsVfs> {
        LogBackend::open(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("writer")
    }

    /// `mib` distinct 1 MiB blobs, the head unchanged.
    fn grow(b: &mut dyn Backend, mib: u8) {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new((u64::from(mib) + 1) * MIB)).expect("begin");
        for byte in 0..mib {
            txn.put_object(ObjKind::BLOB, &vec![byte; MIB as usize]).expect("blob");
        }
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("grow");
    }

    fn set_actual(b: &mut dyn Backend, max: u64) -> cretula::Result<()> {
        let mut txn = b.begin(WriteClass::Remedy, SpaceBudget::new(1 << 16))?;
        txn.set_local(LocalChange::SetLimits(SpaceLimits { max_file_bytes: max, warn_file_bytes: 0, reserve_percent: 10, emergency_bytes: 0 }))?;
        let head = txn.head();
        txn.commit(head, Durability::Full)?;
        Ok(())
    }

    fn actual_max(b: &dyn ReadStore) -> u64 {
        b.space().expect("space").limit
    }

    fn set_main(b: &mut dyn Backend, to: Option<Hash>) -> cretula::Result<()> {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 16))?;
        txn.set_local(match to {
            Some(target) => LocalChange::SetRef { name: "main".to_owned(), target },
            None => LocalChange::DeleteRef { name: "main".to_owned() },
        })?;
        let head = txn.head();
        txn.commit(head, Durability::Full)?;
        Ok(())
    }

    /// The `_guard/limits` record at the head.
    fn limits_leaf(b: &dyn ReadStore) -> Option<Record> {
        let s = b.snapshot().expect("snapshot");
        let c = commit::read_commit(&*s, &s.head().commit).expect("head");
        let root = commit::read_db(&*s, &c.db_root).expect("db").get("_guard")?;
        let leaf = prolly::get(&StoreNodes(&*s), &root, b"limits").expect("leaf")?;
        Some(Record::decode(&s.object(&leaf).expect("read").expect("limits record").bytes).expect("decode"))
    }

    /// A step that sets the `limits` leaf's `max_file_bytes` to `max`.
    fn set_leaf(b: &dyn ReadStore, tag: &str, max: u64) -> gate::LocalInput {
        input(b, tag, "writer", vec![operation(limits_leaf(b), Some(limits_row(0, max, 10, 0)))], None)
    }

    fn limits_step(line: &mut ci_common::Line, name: &str, parent: &str, offset: i64, max: u64) {
        let leaf = limits_row(0, max, 10, 0);
        let header = ci_common::hdr("writer", name, &ci_common::keys_of(std::slice::from_ref(&leaf)), &[], None);
        line.push_confirmed(name, parent, replay_common::T0 + offset, &[
            replay_common::edit(replay_common::header_file(&header)),
            replay_common::edit(replay_common::at("_guard", "_", &[leaf])),
        ], 20 * offset);
    }

    /// `S` sets a 4 GiB leaf, `A` a 24 MiB one.
    fn limits_line() -> ci_common::Line {
        let mut line = ci_common::Line::new(&[]);
        limits_step(&mut line, "S", "G", 1, 4 << 30);
        limits_step(&mut line, "A", "S", 2, 24 * MIB);
        line
    }

    /// One Git line replayed into two stores. `applied`
    /// took `A`'s 24 MiB leaf; `grown` had outgrown it when `A` was
    /// replayed, so its actual limit stays `S`'s 4 GiB above the leaf.
    fn limits_twins(line: &mut ci_common::Line) -> (MemBackend, MemBackend) {
        let applied = replayed(line, "A");
        let mut grown = replayed(line, "S");
        grow(&mut grown, 40);
        let oid = line.fake_hex("A");
        replay::load_git(&mut grown, &mut line.g, &oid, &replay::formal_options(1)).expect("replay A");
        assert_eq!(actual_max(&applied), 24 * MIB);
        assert_eq!(actual_max(&grown), 4 << 30, "the replay kept the file's own limit");
        (applied, grown)
    }

    /// The base of a probe step, its proposal reference set to `like`'s.
    fn base_like(b: &dyn ReadStore, like: &LocalBase) -> LocalBase {
        LocalBase { refs: like.refs.clone(), ..preview(b, &insert(b, "probe"), &[]).base }
    }

    /// A raw backend whose path can name another store from the hook on,
    /// recording the class of every writer lock.
    struct Swap {
        a: MemBackend,
        b: Option<MemBackend>,
        on_b: Arc<AtomicBool>,
        classes: Arc<Mutex<Vec<WriteClass>>>,
    }

    impl Swap {
        fn new(a: MemBackend, b: Option<MemBackend>) -> Self {
            Swap { a, b, on_b: Arc::new(AtomicBool::new(false)), classes: Arc::new(Mutex::new(Vec::new())) }
        }

        fn active(&self) -> &MemBackend {
            if self.on_b.load(Ordering::SeqCst) { self.b.as_ref().expect("other store") } else { &self.a }
        }

        fn classes(&self) -> Vec<WriteClass> {
            self.classes.lock().expect("classes").clone()
        }
    }

    impl ReadStore for Swap {
        fn meta(&self) -> StoreMeta {
            self.active().meta()
        }

        fn snapshot(&self) -> cretula::Result<Box<dyn BackendSnap + '_>> {
            self.active().snapshot()
        }

        fn space(&self) -> cretula::Result<SpaceReport> {
            self.active().space()
        }

        fn estimate(&self, change: &ChangeSize) -> cretula::Result<SpaceBudget> {
            self.active().estimate(change)
        }

        fn configured_limits(&self) -> SpaceLimits {
            self.active().configured_limits()
        }
    }

    impl Backend for Swap {
        fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> cretula::Result<Box<dyn BackendTxn + '_>> {
            self.classes.lock().expect("classes").push(class);
            if self.on_b.load(Ordering::SeqCst) { self.b.as_mut().expect("other store").begin(class, budget) } else { self.a.begin(class, budget) }
        }

        fn maintain(&mut self) -> cretula::Result<Box<dyn Maintenance + '_>> {
            if self.on_b.load(Ordering::SeqCst) { self.b.as_mut().expect("other store").maintain() } else { self.a.maintain() }
        }
    }

    fn full_at<R: std::fmt::Debug>(r: &Result<R, LocalRefusal>, target: u64) -> bool {
        matches!(r, Err(LocalRefusal::Gate(Refusal::Error(Error::Full { cause: FullCause::Growth { .. }, limit, .. }))) if *limit == target)
    }

    // ------------------------------------------------------------ leaf against the actual limit

    /// The leaf goes up (24 to 48 MiB) but under the file's actual
    /// 4 GiB, and the store after the step plus 16 MiB is over 48 MiB. The
    /// preview and both landing classes are Full at the target, though the
    /// old remedy class had room for it; nothing moves; a real raise lands.
    #[test]
    fn e1_a_leaf_raise_under_the_actual_limit_is_full_at_its_target() {
        let mut line = limits_line();
        let (applied, mut grown) = limits_twins(&mut line);
        let target = 48 * MIB;
        assert!(grown.space().expect("space").file_bytes + gate::LIMITS_HEADROOM > target);
        assert!(grown.space().expect("space").remedy_available > 64 * MIB, "the remedy reserve would hold it");
        let w = set_leaf(&applied, "raise-48", target);
        assert_eq!(w, set_leaf(&grown, "raise-48", target), "one logical request");
        // Where the target is not under the actual limit it previews; the
        // report does not see the actual limit.
        let (p, claims) = signed(&applied, &w, T);
        assert_eq!(base_like(&grown, &p.base), p.base, "one logical base");
        let got = gate::preview_local_fixture(&grown, &w, None, &claims, T);
        assert!(matches!(&got, Err(StagedPreviewError::Error(Error::Full { cause: FullCause::Growth { .. }, limit, .. })) if *limit == target), "{got:?}");
        let held = seen(&grown);
        for capacity in [true, false] {
            let got = gate::apply_local_fixture(&mut grown, LocalSource::Direct, &w, &p.intent(), &claims, capacity, &at(T));
            assert!(full_at(&got, target), "remedy {capacity}: {got:?}");
            assert_eq!(seen(&grown), held, "file, head, refs, and the actual limit as they were");
        }
        assert_eq!(actual_max(&grown), 4 << 30);
        let up = set_leaf(&grown, "raise-8g", 8 << 30);
        let (pu, cu) = signed(&grown, &up, T);
        gate::apply_local_fixture(&mut grown, LocalSource::Direct, &up, &pu.intent(), &cu, true, &at(T)).expect("a raise over the actual limit");
        assert_eq!(actual_max(&grown), 8 << 30);
    }

    /// With room under the target, two stores of one history and two
    /// actual limits give one CE; the store whose limit the step lowers
    /// lands it as a normal write only (the remedy class is Stale before
    /// any lock); exactly the minimum fits and one byte under is Full.
    #[test]
    fn e1_two_actual_limits_one_ce_the_lowering_lands_as_normal() {
        let mut line = limits_line();
        let (applied, grown) = limits_twins(&mut line);
        let target = 512 * MIB;
        let w = set_leaf(&applied, "raise-512", target);
        let (pa, ca) = signed(&applied, &w, T);
        let (pg, cg) = signed(&grown, &w, T);
        assert_eq!((&pa.base, &pa.body, pa.report_hash), (&pg.base, &pg.body, pg.report_hash), "one CE and one base");
        assert_eq!(ca.len(), cg.len());
        let mut g = Swap::new(grown, None);
        let held = seen(&g);
        let got = gate::apply_local_fixture(&mut g, LocalSource::Direct, &w, &pg.intent(), &cg, true, &at(T));
        assert_eq!(stale_at(&got), Some(None), "{got:?}");
        assert_eq!((seen(&g), g.classes()), (held, Vec::new()), "refused before the writer lock");
        gate::apply_local_fixture(&mut g, LocalSource::Direct, &w, &pg.intent(), &cg, false, &at(T)).expect("a normal write");
        assert_eq!(g.classes(), vec![WriteClass::Normal]);
        assert_eq!(actual_max(&g), target);

        // The exact minimum, and one byte under it (ints of one width).
        let (_, mut grown) = limits_twins(&mut line);
        let probe = set_leaf(&grown, "edge-0", 100 * MIB);
        let (pp, cp) = signed(&grown, &probe, T);
        let minimum = grown.space().expect("space").file_bytes + pp.growth_bytes + gate::LIMITS_HEADROOM;
        assert!(minimum < 100 * MIB && minimum > 32 * MIB);
        let under = set_leaf(&grown, "edge-1", minimum - 1);
        let got = gate::preview_local_fixture(&grown, &under, None, &cp, T);
        assert!(matches!(&got, Err(StagedPreviewError::Error(Error::Full { limit, .. })) if *limit == minimum - 1), "{got:?}");
        let exact = set_leaf(&grown, "edge-2", minimum);
        let (pe, ce) = signed(&grown, &exact, T);
        assert_eq!(pe.growth_bytes, pp.growth_bytes);
        let seen_min = std::cell::Cell::new(None);
        let sink = |d: gate::CapacityDiagnostic| seen_min.set(Some((d.minimum, d.new_limit)));
        let hooks = LocalHooks { now_ms: Some(T), on_capacity: Some(&sink), ..LocalHooks::default() };
        gate::apply_local_fixture(&mut grown, LocalSource::Direct, &exact, &pe.intent(), &ce, false, &hooks).expect("exactly at the minimum");
        assert_eq!(seen_min.get(), Some((minimum, minimum)));
        assert_eq!(actual_max(&grown), minimum);
    }

    /// The actual limit alone moves between the estimate and the
    /// lock (head, refs, and CE as they were). The remedy class chosen
    /// before is Stale when the store still fits under the target and Full
    /// at the target when it does not; nothing is written either way.
    #[test]
    fn e1_an_actual_limit_raised_before_the_lock_voids_the_remedy_class() {
        let mut line = limits_line();
        for (target, grows) in [(512 * MIB, false), (48 * MIB, true)] {
            let mut b = replayed(&mut line, "A");
            let w = set_leaf(&b, "remedy", target);
            let (p, claims) = signed(&b, &w, T);
            let after = std::cell::RefCell::new(None);
            let hook = |be: &mut dyn Backend| -> cretula::Result<()> {
                set_actual(be, 4 << 30)?;
                if grows {
                    grow(be, 40);
                }
                *after.borrow_mut() = Some(seen(&*be));
                Ok(())
            };
            let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&hook), ..LocalHooks::default() };
            let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &p.intent(), &claims, true, &hooks);
            if grows {
                assert!(full_at(&got, target), "{got:?}");
            } else {
                assert_eq!(stale_at(&got), Some(None), "{got:?}");
            }
            assert_eq!(Some(seen(&b)), after.into_inner(), "nothing written after the hook");
            assert_eq!(base_like(&b, &p.base), p.base, "head, refs, and the base as they were");
            if !grows {
                assert_eq!(preview_at(&b, &w, &claims, T).body, p.body, "and the CE");
            }
        }
    }

    /// The limits preview's class is the landing route; it reads the
    /// actual limit of its own snapshot. The capacity entry refuses a step
    /// that would lower the file's limit; the ordinary entry lands it.
    #[test]
    fn e1_the_limits_route_reads_the_actual_limit() {
        let mut line = limits_line();
        let applied = os::Store::replayed("route-a", &mut line, "A");
        let grown = os::Store::replayed("route-g", &mut line, "S");
        {
            let mut b = writer(&grown);
            grow(&mut b, 40);
            let oid = line.fake_hex("A");
            replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay A");
        }
        let target = 512 * MIB;
        let route = |s: &os::Store| {
            let snap = open_os(&s.path()).expect("snapshot");
            let w = set_leaf(&snap, "route", target);
            let (p, action) = gate::preview_limits_local(&snap, &w, &[], &OsOptions::default()).expect("limits preview");
            (w, p.body, action, actual_max(&snap))
        };
        let (wa, ba, aa, la) = route(&applied);
        let (wg, bg, ag, lg) = route(&grown);
        assert_eq!((la, lg), (24 * MIB, 4 << 30));
        assert_eq!((wa, ba), (wg.clone(), bg), "one request, one report");
        assert_eq!((aa, ag), (gate::LimitsAction::RaiseOrWarn, gate::LimitsAction::Lower));
        let snap = open_os(&grown.path()).expect("snapshot");
        let (p, claims) = os::os_signed(&snap, &wg);
        drop(snap);
        let files = grown.files();
        let got = gate::apply_capacity_os(&grown.path(), &wg, &p.intent(), &claims, &OsOptions::default());
        assert_eq!(stale_at(&got), Some(None), "{got:?}");
        assert_eq!(grown.files(), files, "nothing written");
        gate::apply_os(&grown.path(), LocalSource::Direct, &wg, &p.intent(), &claims, &OsOptions::default()).expect("a normal write");
        assert_eq!(actual_max(&open_os(&grown.path()).expect("snapshot")), target);
    }

    // ------------------------------------------------------------ another store under the path

    /// Another store of the same history is renamed under the path
    /// after the estimate. The writer's start refuses it before admission,
    /// and the gate names the field: Stale at `base.store_uuid`; neither
    /// file changes. A store of the same identity rewritten in place lands.
    #[test]
    fn e2_a_store_swapped_under_the_path_is_stale_at_its_uuid() {
        let mut line = ci_common::Line::new(&[]);
        for staging in [false, true] {
            let a = os_replayed_as(&format!("swap-a-{staging}"), &mut line, "G", UUID);
            let b = os_replayed_as(&format!("swap-b-{staging}"), &mut line, "G", UUID2);
            let sa = open_os(&path_as(&a, UUID)).expect("a");
            let sb = open_os(&path_as(&b, UUID2)).expect("b");
            let w = insert(&sa, "swapped");
            assert_eq!(w, insert(&sb, "swapped"));
            let (pa, claims) = signed(&sa, &w, T);
            let pb = preview(&sb, &w, &claims);
            drop((sa, sb));
            assert_ne!(pa.base.store_uuid, pb.base.store_uuid);
            assert_eq!(LocalBase { store_uuid: pa.base.store_uuid, ..pb.base.clone() }, pa.base, "only the id differs");
            assert_eq!((&pa.body, pa.report_hash), (&pb.body, pb.report_hash), "and not the CE");
            let mut wa = writer(&a);
            let (a_vlog, b_vlog, kept) = (a.0.join("s.vlog"), b.0.join("s.vlog"), a.0.join("old.vlog"));
            let (a_bytes, b_bytes) = (fs::read(&a_vlog).expect("a"), fs::read(&b_vlog).expect("b"));
            let swap = |_: &mut dyn Backend| -> cretula::Result<()> {
                fs::hard_link(&a_vlog, &kept)?;
                fs::rename(&b_vlog, &a_vlog)?;
                let _ = fs::remove_file(a.0.join("s.vidx"));
                Ok(())
            };
            let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&swap), ..LocalHooks::default() };
            let got = if staging {
                gate::stage_local_fixture(&mut wa, &w, &pa.intent(), &hooks).map(|_| ())
            } else {
                gate::apply_local_fixture(&mut wa, LocalSource::Direct, &w, &pa.intent(), &claims, false, &hooks).map(|_| ())
            };
            assert_eq!(stale_at(&got), Some(Some("base.store_uuid".to_owned())), "staging {staging}: {got:?}");
            drop(wa);
            assert_eq!(fs::read(&kept).expect("old"), a_bytes, "the first store as it was");
            assert_eq!(fs::read(&a_vlog).expect("new"), b_bytes, "the store now under the path as it was");
        }

        // The same store rewritten under its path (a compaction: the same
        // identity, a new generation and file) lands.
        let a = os_replayed_as("swap-same", &mut line, "G", UUID);
        let sa = open_os(&path_as(&a, UUID)).expect("a");
        let w = insert(&sa, "same");
        let (p, claims) = signed(&sa, &w, T);
        drop(sa);
        let mut wa = writer(&a);
        let generation = wa.meta().generation;
        let rewrite = |be: &mut dyn Backend| compact(be);
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&rewrite), ..LocalHooks::default() };
        gate::apply_local_fixture(&mut wa, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks).expect("same identity");
        assert_eq!(wa.meta().generation, generation + 1);
    }

    fn compact(b: &mut dyn Backend) -> cretula::Result<()> {
        let plan = {
            let s = b.snapshot()?;
            let m = b.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash()?,
                keep: reachable(&*s, &replay::WALKER)?,
            }
        };
        b.maintain()?.rewrite(&plan, &replay::WALKER)?;
        Ok(())
    }

    /// The storage layer alone: a writer's start that finds another
    /// store under its path refuses before admission, the id first, then
    /// the genesis anchor; the file is not written.
    #[test]
    fn e2_a_writer_start_refuses_another_store_under_its_path() {
        let g = ci_common::genesis();
        let (a, b) = (os::Store::new("start-a"), os::Store::new("start-b"));
        let mut wa = LogBackend::create(OsVfs, &a.0, "s", replay::engine_config(UUID, g)).expect("a");
        drop(LogBackend::create(OsVfs, &b.0, "s", replay::engine_config(UUID2, g)).expect("b"));
        let bytes = fs::read(b.0.join("s.vlog")).expect("b");
        fs::rename(b.0.join("s.vlog"), a.0.join("s.vlog")).expect("swap");
        let got = wa.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).map(|_| ());
        assert_eq!(got.as_ref().err().and_then(|e| identity_changed(e)), Some("store_uuid"), "{got:?}");
        assert_eq!(fs::read(a.0.join("s.vlog")).expect("a"), bytes);

        // Same id, another genesis anchor: a compacted file (generation 1).
        let (c, d) = (os::Store::new("start-c"), os::Store::new("start-d"));
        let mut wd = LogBackend::create(OsVfs, &d.0, "s", replay::engine_config(UUID, g)).expect("d");
        {
            let mut wc = LogBackend::create(OsVfs, &c.0, "s", replay::engine_config(UUID, Hash([9; 32]))).expect("c");
            compact(&mut wc).expect("compact");
        }
        let bytes = fs::read(c.0.join("s.vlog")).expect("c");
        fs::rename(c.0.join("s.vlog"), d.0.join("s.vlog")).expect("swap");
        let got = wd.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).map(|_| ());
        assert_eq!(got.as_ref().err().and_then(|e| identity_changed(e)), Some("genesis_anchor"), "{got:?}");
        assert_eq!(fs::read(d.0.join("s.vlog")).expect("d"), bytes);
    }

    /// The gate layer alone: a raw backend whose writer lock gives a
    /// transaction of another store (no storage check in between). The
    /// gate takes the identity from the view it plans on: Stale at
    /// `base.store_uuid`, then at `base.genesis_anchor`; neither store moves.
    #[test]
    fn e2_the_gate_reads_the_identity_of_the_view_it_plans_on() {
        let mut line = ci_common::Line::new(&[]);
        let other_genesis = MemBackend::new(replay::engine_config(UUID, Hash([9; 32]))).expect("empty");
        for (other, field) in [
            (replayed_as(&mut line, "G", UUID2, ci_common::genesis()), "base.store_uuid"),
            (other_genesis, "base.genesis_anchor"),
        ] {
            let a = replayed(&mut line, "G");
            let w = insert(&a, "raw-swap");
            let (p, claims) = signed(&a, &w, T);
            if field == "base.store_uuid" {
                let pb = preview(&other, &w, &claims);
                assert_eq!(LocalBase { store_uuid: p.base.store_uuid, ..pb.base }, p.base, "only the id differs");
                assert_eq!(pb.body, p.body);
            }
            let (held_a, held_b) = (seen(&a), seen(&other));
            let mut s = Swap::new(a, Some(other));
            let flip = s.on_b.clone();
            let hook = move |_: &mut dyn Backend| -> cretula::Result<()> {
                flip.store(true, Ordering::SeqCst);
                Ok(())
            };
            let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&hook), ..LocalHooks::default() };
            let got = gate::apply_local_fixture(&mut s, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks);
            assert_eq!(stale_at(&got), Some(Some(field.to_owned())), "{got:?}");
            assert_eq!((seen(&s.a), seen(s.b.as_ref().expect("other"))), (held_a, held_b));
        }
    }

    // ------------------------------------------------------------ base fields under the lock

    /// `main` moved or removed under the lock, the head kept: the base
    /// is Stale at `base.main` (the full trusted read would be Invalid),
    /// for an apply and for a stage, and nothing is written.
    #[test]
    fn e3_a_moved_or_removed_main_is_stale_at_main_under_the_lock() {
        for (staging, remove) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut line = ci_common::Line::new(&[]);
            let mut b = replayed(&mut line, "G");
            let first = insert(&b, "first");
            land(&mut b, &first, T);
            let before = seen(&b);
            let head = before.head.commit;
            assert_ne!(before.local.refs.get("main"), Some(&head), "the head is off main");
            let w = insert(&b, "moved");
            let (p, claims) = signed(&b, &w, T);
            let after = std::cell::RefCell::new(None);
            let hook = |be: &mut dyn Backend| -> cretula::Result<()> {
                set_main(be, if remove { None } else { Some(head) })?;
                *after.borrow_mut() = Some(seen(&*be));
                Ok(())
            };
            let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&hook), ..LocalHooks::default() };
            let got = if staging {
                gate::stage_local_fixture(&mut b, &w, &p.intent(), &hooks).map(|_| ())
            } else {
                gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks).map(|_| ())
            };
            assert_eq!(stale_at(&got), Some(Some("base.main".to_owned())), "staging {staging}, remove {remove}: {got:?}");
            assert_eq!(Some(seen(&b)), after.into_inner());
        }
    }

    /// The rewrite state moved under the lock is Stale at
    /// `base.rewrite`; a store whose base is the same but which has no
    /// trusted view any more (its replay cursor moved) keeps the read's
    /// error; a base that does not list its absent reference is Stale at
    /// that reference; a direct apply whose reference has since come to
    /// name a staged candidate is Stale there, and the stage sent again is
    /// already staged and writes nothing.
    #[test]
    fn e3_known_drift_is_stale_and_a_lost_trusted_view_keeps_its_error() {
        let fresh = || {
            let mut line = ci_common::Line::new(&[]);
            let mut b = replayed(&mut line, "G");
            let first = insert(&b, "first");
            land(&mut b, &first, T);
            let w = insert(&b, "drift");
            let (p, claims) = signed(&b, &w, T);
            (b, w, p, claims)
        };
        let masked = |be: &mut dyn Backend| -> cretula::Result<()> {
            let mut m = be.maintain()?;
            let mut txn = m.begin(WriteClass::Normal, SpaceBudget::new(1 << 16))?;
            txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: Hash([3; 32]), plan_hash: Hash([4; 32]) }))?;
            let head = txn.head();
            txn.commit(head, Durability::Full)?;
            Ok(())
        };
        let cursor = |be: &mut dyn Backend| -> cretula::Result<()> {
            let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(1 << 16))?;
            txn.set_local(LocalChange::SetReplayCursor(Some(b"elsewhere".to_vec())))?;
            let head = txn.head();
            txn.commit(head, Durability::Full)?;
            Ok(())
        };
        let (mut b, w, p, claims) = fresh();
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&masked), ..LocalHooks::default() };
        let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks);
        assert_eq!(stale_at(&got), Some(Some("base.rewrite".to_owned())), "{got:?}");

        let (mut b, w, p, claims) = fresh();
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&cursor), ..LocalHooks::default() };
        let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks);
        assert!(invalid(&got), "the same base without a trusted view: the read's own error, {got:?}");

        let (mut b, w, p, claims) = fresh();
        let name = format!("proposal/{}", &w.session_id.to_hex()[..12]);
        assert_eq!(p.base.refs.get(&name), Some(&None), "the preview lists its absent reference");
        let mut bare = p.base.clone();
        bare.refs.clear();
        let held = seen(&b);
        let got = apply_intent(&mut b, &w, &LocalIntent { base: &bare, report_body: &p.body, report_hash: p.report_hash }, &claims);
        assert_eq!(stale_at(&got), Some(Some(format!("base.refs.{name}"))), "{got:?}");
        assert_eq!(seen(&b), held);
        let r = stage(&mut b, &w, &p).expect("stage");
        let staged = seen(&b);
        assert_eq!(stale_at(&apply(&mut b, &w, &p, &claims)), Some(Some(format!("base.refs.{name}"))), "no stage exception for an apply");
        let again = stage(&mut b, &w, &p).expect("the same candidate");
        assert!(again.already_staged() && again.candidate == r.candidate);
        assert_eq!(seen(&b), staged, "no second transaction");
    }

    /// The read-only check of a material's base (for the CLI before it
    /// previews or signs again): the same field as the writers, the stage
    /// exception for a stage only.
    #[test]
    fn e3_the_read_only_base_check() {
        let mut line = ci_common::Line::new(&[]);
        let s = os::Store::replayed("check", &mut line, "G");
        let path = s.path();
        narrow::formal(&path, &|r| insert(r, "first"));
        let snap = open_os(&path).expect("snapshot");
        let w = insert(&snap, "check");
        let p = gate::preview_local(&snap, &w, &[]).expect("preview");
        drop(snap);
        let name = format!("proposal/{}", &w.session_id.to_hex()[..12]);
        let check = |base: &LocalBase, entry: BaseEntry| gate::check_local_base(&open_os(&path).expect("snapshot"), base, entry, w.session_id);
        for entry in [BaseEntry::Direct, BaseEntry::Limits, BaseEntry::Stage] {
            assert!(check(&p.base, entry).is_ok(), "{entry:?}");
        }
        let mut bare = p.base.clone();
        bare.refs.clear();
        assert_eq!(stale_at(&check(&bare, BaseEntry::Direct)), Some(Some(format!("base.refs.{name}"))));
        assert!(invalid(&check(&p.base, BaseEntry::Staged(Hash([5; 32])))));
        let files = s.files();
        let r = gate::stage_os(&path, &w, &p.intent()).expect("stage");
        assert_ne!(s.files(), files);
        assert!(check(&p.base, BaseEntry::Stage).is_ok(), "the stage's own reference may name a candidate");
        assert_eq!(stale_at(&check(&p.base, BaseEntry::Direct)), Some(Some(format!("base.refs.{}", r.reference))));
        let head = p.base.head;
        set_main(&mut writer(&s), Some(head)).expect("move main");
        let files = s.files();
        for entry in [BaseEntry::Direct, BaseEntry::Stage] {
            assert_eq!(stale_at(&check(&p.base, entry)), Some(Some("base.main".to_owned())), "{entry:?}");
        }
        assert_eq!(s.files(), files, "the check writes nothing");
    }

    // ------------------------------------------------------------ ordinary confirmations

    /// An ordinary local confirmation counts for
    /// another report of the same change (a direct report signed, the
    /// staged promote landed); a critical pair needs one body, so a half
    /// whose body names another report breaks it.
    #[test]
    fn e4_ordinary_confirmations_follow_n47() {
        let mut line = ci_common::Line::new(&[]);
        let mut b = replayed(&mut line, "G");
        let w = input(&b, "ada", "writer", vec![operation(None, Some(ci_common::ada_actor()))], None);
        let direct = preview(&b, &w, &[]);
        assert_eq!(direct.report.verdict, Verdict::Confirm(Severity::Critical));
        let r = stage(&mut b, &w, &direct).expect("stage");
        let staged = |c: &[SignedClaim]| gate::preview_local_fixture(&b, &w, Some(r.candidate), c, T).expect("staged preview");
        let promote = staged(&[]);
        assert_ne!(direct.report_hash, promote.report_hash, "two reports");
        assert_eq!(direct.report.change_digest, promote.report.change_digest, "one change");
        let owner = confirm(&direct, "owner", ci_common::OWN, T - 5, None);
        let maintainer = confirm(&direct, "maintainer", ci_common::MNT, T - 6, None);
        let pair = [owner.clone(), maintainer];
        assert_eq!(staged(&pair).approval, Approval::Approved, "confirmations naming the direct report");
        let mut other = direct.clone();
        other.report_hash = Hash([7; 32]);
        let odd = [owner, confirm(&other, "maintainer", ci_common::MNT, T - 6, None)];
        let shown = staged(&odd);
        assert!(shown.confirmations.iter().all(|(_, s)| *s == "ok"), "each half alone is ok: {:?}", shown.confirmations);
        assert_ne!(shown.approval, Approval::Approved, "two bodies make no pair");
        let promoted = staged(&pair);
        let held = seen(&b);
        let got = gate::apply_local_fixture(&mut b, LocalSource::Staged(r.candidate), &w, &shown.intent(), &odd, false, &at(T));
        assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Unconfirmed { .. }))), "{got:?}");
        assert_eq!(seen(&b), held);
        gate::apply_local_fixture(&mut b, LocalSource::Staged(r.candidate), &w, &promoted.intent(), &pair, false, &at(T))
            .expect("the promote lands on the direct report's confirmations");
    }

    // ------------------------------------------------------------ size checked under the lock

    fn objects(s: &mut ChangeSize) {
        s.objects += 1;
    }

    fn object_bytes(s: &mut ChangeSize) {
        s.object_bytes += 1;
    }

    fn kv_entries(s: &mut ChangeSize) {
        s.kv_entries += 1;
    }

    fn kv_bytes(s: &mut ChangeSize) {
        s.kv_bytes += 1;
    }

    const GROWN: [fn(&mut ChangeSize); 4] = [objects, object_bytes, kv_entries, kv_bytes];

    /// The size a formal write computes under the lock is over what it
    /// admitted before, in any one part (same head, CE, and policy): Stale
    /// from the size check, nothing written; the same write then lands.
    #[test]
    fn e6_a_formal_size_grown_in_the_lock_is_stale() {
        let mut line = ci_common::Line::new(&[]);
        let mut b = replayed(&mut line, "G");
        let w = insert(&b, "e6");
        let (p, claims) = signed(&b, &w, T);
        let held = seen(&b);
        for fault in GROWN {
            let hooks = LocalHooks { now_ms: Some(T), size_in_lock: Some(fault), ..LocalHooks::default() };
            let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks);
            assert_eq!(stale_at(&got), Some(None), "{got:?}");
            assert_eq!(seen(&b), held);
        }
        apply(&mut b, &w, &p, &claims).expect("the admitted size lands");
    }

    /// The undelete's own size check under the lock.
    #[test]
    fn e6_an_undelete_size_grown_in_the_lock_is_stale() {
        let mut line = note_deleted_in_git();
        let mut b = replayed(&mut line, "D");
        let now = b.snapshot().expect("snapshot").head().time_ms + 1;
        let req = t4b_common::request("notes", "a", None, now);
        let pv = t4b_common::preview(&b, &req).expect("preview");
        let held = seen(&b);
        for fault in GROWN {
            let opts = gate::Options { size_in_lock: Some(fault), ..gate::Options::new(now) };
            let got = trash::undelete_apply(&mut b, &req, &t4b_common::intent(&pv), &[], &HeadView::default(), &t4b_common::extras(), &opts);
            assert!(matches!(got, Err(Refusal::Stale { at: None })), "{got:?}");
            assert_eq!(seen(&b), held);
        }
        t4b_common::apply(&mut b, &req, &t4b_common::intent(&pv), now).expect("the admitted size lands");
    }

    // ------------------------------------------------------------ the file under the path

    fn swap_in(from: &os::Store, to: &os::Store) {
        fs::rename(from.0.join("s.vlog"), to.0.join("s.vlog")).expect("swap");
        let _ = fs::remove_file(to.0.join("s.vidx"));
    }

    /// A store of the same id and generation but another genesis
    /// anchor renamed under the path of an open writer. Its start and its
    /// maintenance rewrite take the path's file and refuse it before
    /// anything is written (the old file's index would have let them on).
    #[test]
    fn a_same_generation_store_of_another_genesis_is_refused() {
        let g = ci_common::genesis();
        let (a, b) = (os::Store::new("gen-a"), os::Store::new("gen-b"));
        let mut wa = LogBackend::create(OsVfs, &a.0, "s", replay::engine_config(UUID, g)).expect("a");
        drop(LogBackend::create(OsVfs, &b.0, "s", replay::engine_config(UUID, Hash([9; 32]))).expect("b"));
        assert_eq!(wa.meta().generation, 0);
        let plan = {
            let s = wa.snapshot().expect("snapshot");
            let m = wa.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity { store_uuid: m.store_uuid, generation: m.generation, txn: s.head().txn },
                base_head: s.head(),
                base_local: s.local_hash().expect("local hash"),
                keep: reachable(&*s, &replay::WALKER).expect("closure"),
            }
        };
        let bytes = fs::read(b.0.join("s.vlog")).expect("b");
        swap_in(&b, &a);
        let got = wa.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).map(|_| ());
        assert_eq!(got.as_ref().err().and_then(|e| identity_changed(e)), Some("genesis_anchor"), "{got:?}");
        let got = wa.maintain().and_then(|mut m| m.rewrite(&plan, &replay::WALKER).map(|_| ()));
        assert_eq!(got.as_ref().err().and_then(|e| identity_changed(e)), Some("genesis_anchor"), "{got:?}");
        assert_eq!(fs::read(a.0.join("s.vlog")).expect("a"), bytes, "the store under the path as it was");
        assert!(!a.0.join("s.rewrite-pending").exists(), "no rewrite began");
    }

    /// The path names the material's store, but another store
    /// is under it before the read-only open and before a writer opens: the
    /// read-only open for the material and every formal writer are Stale at
    /// the identity field; a path that names another store than the
    /// material's keeps its own refusal. Nothing is written.
    #[test]
    fn a_store_swapped_before_any_open_is_stale_at_its_field() {
        let mut line = ci_common::Line::new(&[]);
        for field in ["base.store_uuid", "base.genesis_anchor"] {
            let a = os_replayed_as(&format!("open-a-{field}"), &mut line, "G", UUID);
            let other = if field == "base.store_uuid" {
                os_replayed_as(&format!("open-b-{field}"), &mut line, "G", UUID2)
            } else {
                let s = os::Store::new(&format!("open-c-{field}"));
                drop(LogBackend::create(OsVfs, &s.0, "s", replay::engine_config(UUID, Hash([9; 32]))).expect("c"));
                s
            };
            let path = path_as(&a, UUID);
            let snap = open_os(&path).expect("a");
            let w = insert(&snap, "open-swap");
            let (p, claims) = os::os_signed(&snap, &w);
            drop(snap);
            swap_in(&other, &a);
            let files = a.files();
            let read = gate::open_for_base(&path, &p.base);
            assert!(matches!(&read, Err(gate::BaseOpen::Stale { at }) if at == field), "{read:?}");
            let opts = OsOptions::default();
            let refusals = [
                gate::apply_os(&path, LocalSource::Direct, &w, &p.intent(), &claims, &opts).map(|_| ()),
                gate::apply_capacity_os(&path, &w, &p.intent(), &claims, &opts).map(|_| ()),
                gate::stage_os(&path, &w, &p.intent()).map(|_| ()),
            ];
            for got in &refusals {
                assert_eq!(stale_at(got), Some(Some(field.to_owned())), "{got:?}");
            }
            // Flags that name a third store: not the material's, their own refusal.
            let elsewhere = StorePath { store_uuid: [1; 16], ..path };
            let read = gate::open_for_base(&elsewhere, &p.base);
            assert!(matches!(read, Err(gate::BaseOpen::Open(cretula::storage::OpenSnap::InvalidId))), "{read:?}");
            let got = gate::apply_os(&elsewhere, LocalSource::Direct, &w, &p.intent(), &claims, &opts);
            assert!(invalid(&got), "{got:?}");
            assert_eq!(a.files(), files, "nothing written");
        }
    }

    fn set_limit_txn(b: &mut dyn Backend, max: u64) -> cretula::Result<u64> {
        let mut txn = b.begin(WriteClass::Remedy, SpaceBudget::new(1 << 16))?;
        txn.set_local(LocalChange::SetLimits(SpaceLimits { max_file_bytes: max, warn_file_bytes: 0, reserve_percent: 10, emergency_bytes: 0 }))?;
        let head = txn.head();
        Ok(txn.commit(head, Durability::Full)?.head.txn)
    }

    /// The head and the local limits of the store the path names, read only.
    fn on_disk(s: &os::Store) -> (cretula::storage::Head, Option<u64>) {
        use cretula::storage::BackendRead as _;
        let snap = open_os(&s.path()).expect("snapshot");
        (snap.head(), snap.local().limits.map(|l| l.max_file_bytes))
    }

    /// A byte copy of the store, or a fork of it that
    /// moved on, with the same id, generation, and genesis anchor, renamed
    /// under the path of an open writer. The writer's start takes the file
    /// the path names (the fork's own index; the copy's handle): what it
    /// commits is on the path's file, reopened. A formal write whose base
    /// the fork kept lands there as well.
    #[test]
    fn a_same_identity_copy_or_fork_under_the_path_takes_the_writes() {
        let cfg = || replay::engine_config(UUID, ci_common::genesis());
        for fork in [false, true] {
            let (a, b) = (os::Store::new(&format!("same-a-{fork}")), os::Store::new(&format!("same-b-{fork}")));
            let mut wa = LogBackend::create(OsVfs, &a.0, "s", cfg()).expect("a");
            set_limit_txn(&mut wa, 1 << 30).expect("txn 1");
            fs::copy(a.0.join("s.vlog"), b.0.join("s.vlog")).expect("copy");
            if fork {
                let mut wb = LogBackend::open(OsVfs, &b.0, "s", cfg()).expect("b");
                assert_eq!(set_limit_txn(&mut wb, 2 << 30).expect("the fork moves on"), 2);
            }
            swap_in(&b, &a);
            let txn = set_limit_txn(&mut wa, 3 << 30).expect("the writer commits");
            drop(wa);
            assert_eq!(txn, if fork { 3 } else { 2 }, "fork {fork}");
            let (head, max) = on_disk(&a);
            assert_eq!((head.txn, max), (txn, Some(3 << 30)), "fork {fork}: the path's file holds the commit");
        }

        let mut line = ci_common::Line::new(&[]);
        let a = os::Store::replayed("same-formal-a", &mut line, "G");
        let b = os::Store::new("same-formal-b");
        let snap = open_os(&a.path()).expect("snapshot");
        let w = insert(&snap, "same-fork");
        let (p, claims) = signed(&snap, &w, T);
        drop(snap);
        let mut wa = writer(&a);
        let forked = std::cell::Cell::new(0);
        let fork = |_: &mut dyn Backend| -> cretula::Result<()> {
            fs::copy(a.0.join("s.vlog"), b.0.join("s.vlog"))?;
            let mut wb = LogBackend::open(OsVfs, &b.0, "s", cfg())?;
            forked.set(set_limit_txn(&mut wb, 5 << 30)?);
            drop(wb);
            swap_in(&b, &a);
            Ok(())
        };
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&fork), ..LocalHooks::default() };
        let landed = gate::apply_local_fixture(&mut wa, LocalSource::Direct, &w, &p.intent(), &claims, false, &hooks).expect("lands");
        drop(wa);
        let (head, _) = on_disk(&a);
        assert_eq!(head.commit, landed.landed.commit, "the formal write is on the path's file");
        assert_eq!(head.txn, forked.get() + 1, "right after the fork's own commit");
    }

    /// A raw backend whose first space report comes after another writer
    /// committed (the race between a plan's view and its space read).
    struct Racer {
        inner: MemBackend,
        armed: AtomicBool,
        race: fn(&mut MemBackend),
    }

    impl ReadStore for Racer {
        fn meta(&self) -> StoreMeta {
            self.inner.meta()
        }

        fn snapshot(&self) -> cretula::Result<Box<dyn BackendSnap + '_>> {
            self.inner.snapshot()
        }

        fn space(&self) -> cretula::Result<SpaceReport> {
            if self.armed.swap(false, Ordering::SeqCst) {
                let mut other = self.inner.store().open()?;
                (self.race)(&mut other);
            }
            self.inner.space()
        }

        fn estimate(&self, change: &ChangeSize) -> cretula::Result<SpaceBudget> {
            self.inner.estimate(change)
        }

        fn configured_limits(&self) -> SpaceLimits {
            self.inner.configured_limits()
        }
    }

    impl Backend for Racer {
        fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> cretula::Result<Box<dyn BackendTxn + '_>> {
            self.inner.begin(class, budget)
        }

        fn maintain(&mut self) -> cretula::Result<Box<dyn Maintenance + '_>> {
            self.inner.maintain()
        }
    }

    fn step_and_grow(b: &mut MemBackend) {
        let w = insert(&*b, "racer");
        land(b, &w, T);
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(41 * MIB)).expect("begin");
        for byte in 100..140u8 {
            txn.put_object(ObjKind::BLOB, &vec![byte; MIB as usize]).expect("blob");
        }
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("grow");
    }

    fn raise_actual(b: &mut MemBackend) {
        set_actual(b, 4 << 30).expect("actual limit");
    }

    /// Another writer commits between the plan's view and its
    /// space read. The decision before the lock takes the plan, the size,
    /// and the actual limit from one state: a moved head is Stale at
    /// `base.head`, not a `Full` of the old plan against the new file; a
    /// change of the actual limit alone (same CE) decides on the new state.
    #[test]
    fn the_plan_and_the_space_before_the_lock_are_one_state() {
        let mut line = limits_line();
        for previewing in [true, false] {
            let (_, grown) = limits_twins(&mut line);
            let probe = set_leaf(&grown, "edge-0", 100 * MIB);
            let (pp, _) = signed(&grown, &probe, T);
            let minimum = grown.space().expect("space").file_bytes + pp.growth_bytes + gate::LIMITS_HEADROOM;
            let exact = set_leaf(&grown, "edge-2", minimum);
            let (pe, ce) = signed(&grown, &exact, T);
            let mut r = Racer { inner: grown, armed: AtomicBool::new(true), race: step_and_grow };
            if previewing {
                let got = gate::preview_local_fixture(&r, &exact, None, &ce, T);
                assert!(matches!(got, Err(StagedPreviewError::Error(Error::Stale))), "a raw preview on a moved store: {got:?}");
            } else {
                let got = gate::apply_local_fixture(&mut r, LocalSource::Direct, &exact, &pe.intent(), &ce, false, &at(T));
                assert_eq!(stale_at(&got), Some(Some("base.head".to_owned())), "not Full of the old plan: {got:?}");
                assert!(!r.armed.load(Ordering::SeqCst), "the race ran");
            }
        }

        let applied = replayed(&mut line, "A");
        let w = set_leaf(&applied, "remedy", 512 * MIB);
        let (p, claims) = signed(&applied, &w, T);
        let mut r = Racer { inner: applied, armed: AtomicBool::new(true), race: raise_actual };
        let got = gate::apply_local_fixture(&mut r, LocalSource::Direct, &w, &p.intent(), &claims, true, &at(T));
        assert_eq!(stale_at(&got), Some(None), "the remedy class on the new actual limit: {got:?}");
        assert_eq!(actual_max(&r), 4 << 30);
        assert_eq!(base_like(&r, &p.base), p.base, "the same base");
    }

    /// A stage material made where the session's reference
    /// already names a candidate; under the lock the reference is removed
    /// or names another commit, and the trusted read fails in the same
    /// transaction. The reference is Stale at its name, not the read's
    /// Invalid; the same in the read-only check.
    #[test]
    fn a_known_stage_reference_change_is_stale_before_the_trusted_read() {
        for replaced in [false, true] {
            let mut line = ci_common::Line::new(&[]);
            let mut b = replayed(&mut line, "G");
            let first = insert(&b, "first");
            land(&mut b, &first, T);
            let w = insert(&b, "staged-ref");
            let p0 = preview(&b, &w, &[]);
            let r = stage(&mut b, &w, &p0).expect("stage");
            let p = preview(&b, &w, &[]);
            assert_eq!(p.base.refs.get(&r.reference), Some(&Some(r.candidate)));
            let head = seen(&b).head.commit;
            let name = r.reference.clone();
            let hook = |be: &mut dyn Backend| -> cretula::Result<()> {
                let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(1 << 16))?;
                txn.set_local(if replaced {
                    LocalChange::SetRef { name: name.clone(), target: head }
                } else {
                    LocalChange::DeleteRef { name: name.clone() }
                })?;
                txn.set_local(LocalChange::SetReplayCursor(Some(b"elsewhere".to_vec())))?;
                let h = txn.head();
                txn.commit(h, Durability::Full)?;
                Ok(())
            };
            let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&hook), ..LocalHooks::default() };
            let got = gate::stage_local_fixture(&mut b, &w, &p.intent(), &hooks);
            assert_eq!(stale_at(&got), Some(Some(format!("base.refs.{}", r.reference))), "replaced {replaced}: {got:?}");
        }

        let mut line = ci_common::Line::new(&[]);
        let s = os::Store::replayed("stage-ref", &mut line, "G");
        let path = s.path();
        narrow::formal(&path, &|r| insert(r, "first"));
        let snap = open_os(&path).expect("snapshot");
        let w = insert(&snap, "staged-ref");
        let p0 = gate::preview_local(&snap, &w, &[]).expect("preview");
        drop(snap);
        let r = gate::stage_os(&path, &w, &p0.intent()).expect("stage");
        let p = gate::preview_local(&open_os(&path).expect("snapshot"), &w, &[]).expect("preview");
        {
            let mut wr = writer(&s);
            let mut txn = wr.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).expect("begin");
            txn.set_local(LocalChange::DeleteRef { name: r.reference.clone() }).expect("delete");
            txn.set_local(LocalChange::SetReplayCursor(Some(b"elsewhere".to_vec()))).expect("cursor");
            let h = txn.head();
            txn.commit(h, Durability::Full).expect("commit");
        }
        let got = gate::check_local_base(&open_os(&path).expect("snapshot"), &p.base, BaseEntry::Stage, w.session_id);
        assert_eq!(stale_at(&got), Some(Some(format!("base.refs.{}", r.reference))), "{got:?}");
    }
}
