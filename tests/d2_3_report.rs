// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal local reports on replayed fixtures with actual anchors and signatures.

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use std::collections::BTreeMap;
use cretula::commit::{self, Commit};
use cretula::ce::Value;
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::grade;
use cretula::guard::authorization::Approval;
use cretula::guard::{self, ConfirmBody, GroupKey, GuardRow, Severity, Verdict, gate};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::j1_state::{GateKey, ObjectCode, Stamp, WindowEvent};
use cretula::record::Record;
use cretula::replay::{self, LocalGateState};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendTxn, Durability, Head, Kv, ObjKind, ReadStore, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::{Hash, history, prolly};

const UUID: [u8; 16] = [73; 16];
const T0: i64 = replay_common::T0 * 1000;
const T: i64 = T0 + 120_000;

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

fn preview(b: &MemBackend, input: &gate::LocalInput, claims: &[SignedClaim]) -> gate::LocalPreview {
    gate::preview_local_fixture(b, input, None, claims, T).expect("preview")
}

fn gate_edit(txn: &mut dyn BackendTxn, root: Hash, values: &[(GateKey, Hash)]) -> Hash {
    let edits = values.iter().map(|(k, v)| (k.encode().expect("gate key"), Some(*v))).collect();
    let update = prolly::apply(&StoreNodes(txn), &root, &edits).expect("gate update");
    write_nodes(txn, &update.nodes).expect("gate nodes");
    update.root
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

fn adopt_mock_state(txn: &mut dyn BackendTxn, association: LocalGateState) {
    replay::set_local_gate(txn, &association).expect("adopt pointer");
}

fn draft(txn: &mut dyn BackendTxn, input: &gate::LocalInput, records: &[Record], impact: Option<Hash>) -> Head {
    let db_root = add_records(txn, records);
    let parent = txn.head();
    commit::write_commit(txn, &Commit {
        parents: vec![parent.commit],
        db_root, level_roots: vec![], time_ms: parent.time_ms + 1,
        session: input.session_id, attribution: None, proposal: input.proposal_hash, impact, git: None,
    }).expect("draft")
}

fn receipt_row(p: &gate::LocalPreview) -> Record {
    cretula::systables::Report { hash: p.report_hash, body: p.body.clone() }
        .to_record(&mut || Ok([1; 16])).expect("report")
}

#[test]
fn effective_control_and_exact_base() {
    let mut line = ci_common::Line::new(&[]);
    let mut b = replayed(&mut line, "G");
    let stage = insert(&b, "candidate");
    let first = preview(&b, &stage, &[]);
    let candidate;
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        candidate = draft(&mut *txn, &stage, &[stage.header.clone(), stage.operations[0].after.clone().expect("new row")], None).commit;
        let name = format!("proposal/{}", &stage.session_id.to_hex()[..12]);
        commit::set_ref(&mut *txn, &name, candidate).expect("proposal");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("stage");
    }
    let staged = gate::preview_local_fixture(&b, &stage, Some(candidate), &[], T).expect("staged preview");
    assert_eq!(staged.report.op.entry, guard::Entry::Promote);
    assert_eq!(first.operation_root, staged.operation_root);
    assert_eq!(staged.base.head, first.base.head);

    let empty = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("empty store");
    assert!(gate::preview_local_fixture(&empty, &insert(&empty, "empty"), None, &[], T).is_err());

    for (raw_frozen, effective_frozen, binding, accept) in [
        (false, true, "right", false), (true, false, "right", true),
        (false, false, "absent", false), (false, false, "wrong", false),
    ] {
        let mut b = replayed(&mut line, "G");
        let source = insert(&b, "source");
        let p = preview(&b, &source, &[]);
        let freeze = |frozen| {
            let row = GuardRow::Freeze(guard::FreezeRow {
                frozen, epoch: 1, reason: frozen.then(|| "ops-halt".to_owned()),
                sig: frozen.then(|| (vec![1; 32], vec![2; 64])),
            });
            ci_common::record("_guard", row.id(), row.fields().expect("freeze fields")
                .iter().map(|(n,v)| (n.as_str(),v.clone())).collect())
        };
        let historic = freeze(effective_frozen);
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let gate_value = txn.put_object(ObjKind::RECORD, &historic.encode().expect("effective")).expect("record");
        let root = gate_edit(&mut *txn, p.base.gate, &[(GateKey::Control { table: "_guard".into(), id: "freeze".into() }, gate_value)]);
        let head = draft(&mut *txn, &source, &[source.header.clone(), receipt_row(&p), freeze(raw_frozen)], Some(p.report_hash));
        history::step(&mut *txn, head).expect("step");
        if binding != "absent" {
            adopt_mock_state(&mut *txn, LocalGateState {
                replay_state: p.base.replay_state, main: p.base.main,
                head: if binding == "wrong" { Hash([31; 32]) } else { head.commit },
                gate: root,
            });
            if binding == "right" {
                assert!(cretula::storage::reachable(&*txn, &replay::WALKER).expect("closure").contains(&gate_value));
                assert!(replay::set_state_keeping_roots(&mut *txn, p.base.replay_state).is_err());
            }
        }
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
        let new = insert(&b, "next");
        let got = gate::preview_local_fixture(&b, &new, None, &[], T);
        if binding == "right" {
            let got = got.expect("valid pointer");
            assert_eq!(!got.report.reasons.iter().any(|r| r.instance.code() == "store-frozen"), accept);
        } else {
            assert!(got.is_err(), "an absent or mismatched pointer cannot vouch for a local draft");
        }
    }
}

#[test]
fn report_ce_levels_and_window() {
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::graded_edits(1), 8);
    let mut b = replayed(&mut line, "A");
    let change = |b: &MemBackend| input(b, "change", "writer", vec![
        operation(Some(ci_common::note("m00000", 1)), Some(ci_common::note("m00000", 2))),
    ], None);
    let p = preview(&b, &change(&b), &[]);
    assert_eq!(p.report.trust.records_dropped, vec![(1, 0, 1)]);
    let p2 = preview(&b, &change(&b), &[]);
    assert_eq!(p.body, p2.body);
    assert_eq!(p.body, guard::encode_report(&guard::decode_report(&p.body).expect("decode")).expect("encode"));
    assert_eq!(p.report_hash, guard::report_hash(&p.body));
    assert_eq!(p.report.db_root, p.operation_root);
    assert_eq!(gate::first_difference(&p.body, &p2.body), None);

    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let mut stamp = grade::read_stamp(&*txn).expect("stamp read").expect("stamp");
        stamp.db_root = Hash([5; 32]);
        txn.kv_put(Kv::Upper(grade::store::GRADE_UPPER_ID), &[grade::KEY_STAMP], &stamp.encode()).expect("stale stamp");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let stale = preview(&b, &change(&b), &[]);
    assert!(stale.report.trust.records_dropped.is_empty());
    assert!(gate::first_difference(&p.body, &stale.body).is_some());

    let source = insert(&b, "window-source");
    let p = preview(&b, &source, &[]);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let value = txn.put_object(ObjKind::BLOB, &WindowEvent { score: 5 }.encode()).expect("event");
    let cutoff = T - guard::A14_WINDOW_MS;
    let events = [(cutoff, "writer"), (cutoff + 1, "writer"), (cutoff + 2, "other")].map(|(ms, actor)| (
        GateKey::Window { event_ms: ms as u64, actor: actor.into(), change: Hash([7; 32]) }, value
    ));
    let before = txn.head();
    let state = commit::State { db_root: before.db_root, level_roots: vec![] };
    let mut seal = cretula::evidence::Seal {
        scope: cretula::evidence::Scope::Snapshot,
        root: state.hash().expect("state hash"), state: Some(state), chain: String::new(),
        prev: None, seq: 0, actor: "owner".into(), time_ms: before.time_ms,
        sig: ci_common::sig_over(ci_common::OWN, b"fixture"),
    };
    seal.sig = ci_common::sig_over(ci_common::OWN, &seal.signing_message().expect("seal message"));
    let seal_id = seal.id().expect("seal id");
    let seal_row = seal.to_record(&mut || Ok([3; 16])).expect("seal row");
    let stamp = Stamp { verdict: true, event_ms: before.time_ms + 1, reason: String::new(), carry: None };
    let hash = txn.put_object(ObjKind::BLOB, &stamp.encode().expect("stamp")).expect("seal stamp");
    let mut entries = events.to_vec();
    entries.push((GateKey::Stamp { object: ObjectCode::Seal, id: seal_id }, hash));
    let root = gate_edit(&mut *txn, p.base.gate, &entries);
    let head = draft(&mut *txn, &source, &[source.header.clone(), receipt_row(&p), seal_row], Some(p.report_hash));
    history::step(&mut *txn, head).expect("draft step");
    adopt_mock_state(&mut *txn, LocalGateState { replay_state: p.base.replay_state, main: p.base.main, head: head.commit, gate: root });
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("write");
    let next = insert(&b, "window-next");
    let window = preview(&b, &next, &[]);
    assert_eq!(window.report.rate.events, vec![(cutoff + 1, 5)]);
    assert_eq!(window.delta.window.window_sum as i64, window.report.rate.window_sum);
    assert_eq!(window.report.drift.expect("earlier seal").baseline, before.db_root);
    #[cfg(unix)]
    real_snapshot_is_unchanged();
}

#[cfg(unix)]
fn real_snapshot_is_unchanged() {
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{BackendRead, LogBackend, StorePath, open_os};
    use std::fs;
    let dir = std::env::temp_dir().join(format!("cretula-report-{}", std::process::id()));
    fs::create_dir(&dir).expect("fixture directory");
    let mut line = ci_common::Line::new(&[]);
    let oid = line.fake_hex("G");
    let mut backend = LogBackend::create(OsVfs, &dir, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
    replay::load_git(&mut backend, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    drop(backend);
    let path = StorePath { dir: &dir, name: "s", store_uuid: UUID, genesis: ci_common::genesis() };
    let view = open_os(&path).expect("OS snapshot");
    let files = || -> BTreeMap<_, _> {
        fs::read_dir(&dir).expect("list").map(|e| {
            let p = e.expect("entry").path();
            let bytes = fs::read(&p).expect("store file");
            (p, bytes)
        }).collect()
    };
    let before = files();
    let request = insert(&view, "os");
    let p = gate::preview_local(&view, &request, &[]).expect("OS preview");
    assert_eq!(p.base.head, view.head().commit);
    assert_eq!(before, files());
    drop(view);
    fs::remove_dir_all(dir).expect("remove fixture");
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

#[test]
fn grant_and_confirmation_standing() {
    let mut line = ci_common::Line::new(&[]);
    let g = ci_common::grant("writer", "grant", 1, T + 60_000, "owner", ci_common::OWN);
    let gid = g.id().expect("grant id");
    line.push_confirmed("A", "G", replay_common::T0 + 1, &ci_common::grant_step(&g, "grant"), 12);
    let b = replayed(&mut line, "A");
    let ops = |count, w| (0..count).map(|i| operation(None, Some(ci_common::note(&format!("new{i}"), w)))).collect();
    let one = input(&b, "grant-one", "writer", ops(1, 1), Some(gid));
    let p = preview(&b, &one, &[]);
    assert_eq!(p.delta.grant.expect("grant").decision, guard::grant::Decision::Allowed);
    assert_eq!(p.report.grant.expect("usage").used_after, [1, 0, 0, 0, 0]);
    for (tag, count, w, code) in [("over", 2, 1, "grant-exceeded-insert"), ("outside", 1, 99, "grant-mismatch")] {
        let q = preview(&b, &input(&b, tag, "writer", ops(count, w), Some(gid)), &[]);
        assert_eq!(q.report.verdict, Verdict::Reject);
        assert!(q.report.reasons.iter().any(|r| r.instance.code() == code));
        assert!(q.delta.grant.expect("grant").usage.is_none());
    }
    let no_grant = replayed(&mut line, "G");
    let q = preview(&no_grant, &input(&no_grant, "absent", "writer", ops(1, 1), Some(gid)), &[]);
    assert_eq!(q.delta.grant.expect("grant").decision, guard::grant::Decision::Rejected("grant-missing"));
    let record = g.to_record(&mut || Ok([3; 16])).expect("grant record");
    let self_grant = input(&no_grant, "self-grant", "writer", vec![operation(None, Some(record))], Some(gid));
    assert!(gate::preview_local_fixture(&no_grant, &self_grant, None, &[], T).is_err());

    let request = input(&b, "new-actor", "writer", vec![operation(None, Some(ci_common::ada_actor()))], None);
    let asked = preview(&b, &request, &[]);
    let owner = confirm(&asked, "owner", ci_common::OWN, T - 5, None);
    let valid = preview(&b, &request, std::slice::from_ref(&owner));
    assert_eq!(valid.confirmations[0].1, "ok");
    assert_eq!(valid.body, asked.body);
    assert_eq!(valid.approval, Approval::PairMissing);
    let maintainer = confirm(&asked, "maintainer", ci_common::MNT, T - 6, None);
    assert_eq!(preview(&b, &request, &[owner.clone(), maintainer]).approval, Approval::Approved);
    for (actor, n) in [("maintainer", 7), ("owner", 8)] {
        let same_key = confirm(&asked, actor, ci_common::OWN, T - n, None);
        assert_eq!(preview(&b, &request, &[owner.clone(), same_key]).approval, Approval::PairMissing, "{actor}");
    }
    let own_request = input(&b, "self", "owner", vec![operation(None, Some(ci_common::ada_actor()))], None);
    let own_report = preview(&b, &own_request, &[]);
    let own = confirm(&own_report, "owner", ci_common::OWN, T - 5, None);
    assert_eq!(preview(&b, &own_request, &[own]).confirmations[0].1, "confirm-self");
    let expired = confirm(&asked, "owner", ci_common::OWN, T - 5, Some(T - 1));
    assert_eq!(preview(&b, &request, &[expired]).confirmations[0].1, "confirmation-expired");
    // A wall clock at the head time lifts the step to head + 1: a
    // confirmation that expires exactly there is judged at the step's t, as
    // replay judges it, not at the unlifted clock.
    let behind = gate::preview_local_fixture(&b, &request, None, &[], 1).expect("preview with a clock behind the head");
    let t = behind.time_ms;
    assert!(t > 1, "the step time is lifted past the head");
    let edge = confirm(&behind, "owner", ci_common::OWN, t - 5, Some(t));
    let q = gate::preview_local_fixture(&b, &request, None, std::slice::from_ref(&edge), 1).expect("preview");
    assert_eq!(q.confirmations[0].1, "confirmation-expired");
    let candidate = confirm(&asked, "ada", ci_common::ADA, T - 5, None);
    // The key only the candidate step adds is unknown to the step-before view.
    assert_eq!(preview(&b, &request, &[candidate]).confirmations[0].1, "unknown-actor");
    for (delta, expected) in [(0, "ok"), (1, "claim-future")] {
        let c = confirm(&asked, "owner", ci_common::OWN, T + 3_600_000 + delta, None);
        let q = preview(&b, &request, &[c]);
        assert_eq!(q.confirmations[0].1, expected);
        assert_eq!(q.report.reasons.iter().any(|r| r.instance.code() == "claim-future"), delta == 1);
    }

    // A confirmation already stored and then retracted, and a stored grant
    // without a gate stamp, on a controlled local successor.
    let mut b = replayed(&mut line, "A");
    let cid = owner.claim.id().expect("claim id");
    let retract = ci_common::signed_claim(Claim {
        kind: "retract".into(), subject: Subject::Claim(cid), actor: "owner".into(), valid_ms: T - 4,
        body: vec![("reason".into(), Value::Str("noise".into()))], session: Hash([4; 32]), supersedes: Some(cid),
    }, ci_common::OWN);
    let unstamped = ci_common::grant("writer", "unstamped", 1, T + 60_000, "owner", ci_common::OWN);
    let source = insert(&b, "evidence-source");
    let p = preview(&b, &source, &[]);
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        let stamp = Stamp { verdict: true, event_ms: txn.head().time_ms + 1, reason: String::new(), carry: None };
        let stamp = txn.put_object(ObjKind::BLOB, &stamp.encode().expect("stamp")).expect("claim stamp");
        let entries: Vec<_> = [&owner, &retract].iter()
            .map(|c| (GateKey::Stamp { object: ObjectCode::Claim, id: c.claim.id().expect("id") }, stamp)).collect();
        let root = gate_edit(&mut *txn, p.base.gate, &entries);
        let rows = [
            source.header.clone(), receipt_row(&p),
            owner.to_record(&mut || Ok([5; 16])).expect("confirm row"),
            retract.to_record(&mut || Ok([6; 16])).expect("retract row"),
            unstamped.to_record(&mut || Ok([7; 16])).expect("grant row"),
        ];
        let head = draft(&mut *txn, &source, &rows, Some(p.report_hash));
        history::step(&mut *txn, head).expect("draft step");
        adopt_mock_state(&mut *txn, LocalGateState { replay_state: p.base.replay_state, main: p.base.main, head: head.commit, gate: root });
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let request = input(&b, "new-actor", "writer", vec![operation(None, Some(ci_common::ada_actor()))], None);
    assert_eq!(preview(&b, &request, std::slice::from_ref(&owner)).confirmations[0].1, "retracted");
    let gid = unstamped.id().expect("grant id");
    let q = preview(&b, &input(&b, "unstamped-use", "writer", ops(1, 1), Some(gid)), &[]);
    assert!(matches!(q.delta.grant.expect("grant").decision, guard::grant::Decision::Rejected(_)));
    assert_ne!(q.report.grant.expect("summary").status, guard::GrantStatus::Ok);
}
