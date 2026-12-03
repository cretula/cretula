// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Lowered-limit capacity diagnostic entry. [`capacity_diagnostic`] reports the
//! same numbers the admission check uses, and [`preview`] / [`apply`] still
//! return the same `Full`. The minimum stays out of the report hash.
//!
//! A missed growth, a 15 MiB headroom, a `>=` comparison, the pre-lock file
//! size inside the lock, a lowered-limit diagnostic on a generic `Full`, or the
//! minimum inside `report_hash` fails one of the tests below.

#![forbid(unsafe_code)]
#![cfg(all(feature = "store", feature = "admin"))]

mod e4_common;
mod headers;

use std::cell::RefCell;
use std::collections::BTreeMap;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::error::{Error, FullCause, Result};
use cretula::evidence::{
    ActorKey, AnchorStatement, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, verify_anchor_chain,
};
use cretula::guard::authorization;
use cretula::guard::gate::{
    self, CapacityDiagnostic, CapacityFinding, Extras, HeadView, Intent, Options, Preview, Refusal, Request, ViewSource,
};
use cretula::guard::{
    self, ConfirmBody, Entry, GroupKey, GuardRow, LimitsRow, OpArgs, Report, Severity, Verdict, Version, WriteOp,
    report_hash,
};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::Deletion;
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, BackendRead, Durability, Head, LocalChange, ObjKind, SpaceBudget, SpaceLimits, WriteClass,
};
use cretula::systables::SystemRecord;

const OWN: u8 = 1;
const MNT: u8 = 4;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;
const MIB: i64 = 1 << 20;
/// The design's 16 MiB, written out so a 15 MiB headroom fails this file.
const HEADROOM: u64 = 16 << 20;
const LIMIT: u64 = 40 << 20;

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
    Sig::ed25519(e4_common::public_key(&e4_common::seed(n)), e4_common::sshsig_sign(&e4_common::seed(n), NAMESPACE, msg))
}

fn nonce(tag: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(tag.as_bytes())[..16]);
    n
}

fn sorted_keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| pk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn view() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: sorted_keys(&[OWN]),
        maintainer_keys: sorted_keys(&[MNT]),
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
    MemBackend::new(replay::engine_config([0x7c; 16], Hash::ZERO)).expect("mem")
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

fn ins(r: Record) -> WriteOp {
    WriteOp::Insert((r.table.clone(), r.id.clone()), Version::Full(r))
}

fn head_db(r: &dyn BackendRead) -> commit::DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return commit::DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("c").db_root).expect("db")
}

fn leaf(r: &dyn BackendRead, table: &str, id: &str) -> Option<Hash> {
    let root = head_db(r).get(table)?;
    prolly::get(&StoreNodes(r), &root, id.as_bytes()).expect("get")
}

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

fn seeded() -> MemBackend {
    let mut b = mem();
    let (a, bb, c) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("c", "cy", "alpha"));
    raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "c", Some(&c))]);
    b
}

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
        Ok(nonce(&format!("n80-header/{actor}/{i}")))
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

fn extras() -> Extras {
    Extras {
        levels: Some(cretula::guard::Levels::new()),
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

fn confirmations(report: &Report, hash: Hash, signers: &[(&str, u8)]) -> Vec<SignedClaim> {
    let Verdict::Confirm(sev) = report.verdict else { return Vec::new() };
    let own = GroupKey::new("_sessions", Some(vec![]));
    let impacts = authorization::report_impacts(report, Some(&own)).expect("impacts");
    let body = ConfirmBody {
        expires_ms: None,
        bounds: impacts.iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect(),
        max_severity: sev,
        reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("k")).collect(),
        report_hash_seen: hash,
    };
    signers
        .iter()
        .map(|(actor, k)| signed(guard::confirm_claim(Subject::Change(report.change_digest), actor, 1_000, h(0xa3), &body).expect("claim"), *k))
        .collect()
}

fn lim(max: i64, warn: i64, emergency: i64) -> LimitsRow {
    LimitsRow {
        emergency_bytes: emergency,
        max_file_bytes: max,
        reserve_percent: 10,
        warn_file_bytes: warn,
    }
}

fn limits_op(b: &dyn Backend, row: LimitsRow, tag: &str) -> WriteOp {
    let r = guard_rec(&GuardRow::Limits(row), tag);
    let present = leaf(&*b.snapshot().expect("s"), "_guard", "limits").is_some();
    if present { WriteOp::Replace(key("_guard", "limits"), Version::Full(r)) } else { ins(r) }
}

fn limits_req(b: &dyn Backend, tag: &str, row: LimitsRow) -> Request {
    request(tag, vec![limits_op(b, row, tag)])
}

fn land_by(b: &mut dyn Backend, req: &Request, views: &dyn ViewSource, signers: &[(&str, u8)]) {
    let x = extras();
    let pv = gate::preview(&*b, req, &[], views, &x, NOW).expect("preview");
    let claims = confirmations(&pv.report, pv.report_hash, signers);
    gate::apply(b, req, &intent(&pv), &claims, views, &x, &Options::new(NOW)).expect("land");
}

/// `n` unreferenced records. The head stays; the file grows.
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

/// Grows the store by exactly `d` bytes. The head commit stays.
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

fn file_bytes(b: &dyn Backend) -> u64 {
    b.space().expect("space").file_bytes
}

fn growth_of(b: &dyn Backend, parts: &gate::Admission) -> u64 {
    b.estimate(&parts.size).expect("estimate").growth_bytes
}

/// `file + growth + 16 MiB`. The 16 is the literal, not [`gate::LIMITS_HEADROOM`].
fn room(file_bytes: u64, growth: u64) -> u64 {
    file_bytes.saturating_add(growth).saturating_add(HEADROOM)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    head: Head,
    local: Hash,
    file_bytes: u64,
}

fn stamp(b: &dyn Backend) -> Stamp {
    let s = b.snapshot().expect("s");
    Stamp {
        head: s.head(),
        local: s.local_hash().expect("local"),
        file_bytes: b.space().expect("space").file_bytes,
    }
}

fn max_now(b: &dyn Backend) -> Option<u64> {
    b.snapshot().expect("s").local().limits.map(|l| l.max_file_bytes)
}

fn lowering(found: CapacityFinding) -> (CapacityDiagnostic, Option<Error>) {
    match found {
        CapacityFinding::Lowering { diagnostic, full } => (diagnostic, full),
        CapacityFinding::NotLowering => panic!("expected a lowered limit"),
    }
}

fn assert_formula(d: CapacityDiagnostic) {
    assert_eq!(gate::LIMITS_HEADROOM, HEADROOM, "headroom is 16 MiB");
    assert_eq!(d.minimum, room(d.file_bytes, d.admitted_growth));
    assert_eq!(d.new_limit, LIMIT);
    assert!(d.admitted_growth > 0, "admitted growth is counted");
}

fn assert_same_full(err: &Error, d: CapacityDiagnostic) {
    match err {
        Error::Full {
            cause: FullCause::Growth {
                history_bytes,
                unreferenced_bytes: 0,
            },
            file_bytes,
            limit,
        } => {
            assert_eq!(*file_bytes, d.file_bytes);
            assert_eq!(*history_bytes, d.file_bytes);
            assert_eq!(*limit, d.new_limit);
            assert!(d.refuses());
        }
        other => panic!("{other:?}"),
    }
}

/// A store whose next step lowers `max_file_bytes` to 40 MiB, with the file
/// `extra` bytes over the exact fit (`file + growth + 16 MiB == limit` at 0).
fn at_boundary(hv: &dyn ViewSource, extra: u64) -> (MemBackend, Request, Preview, Vec<SignedClaim>, u64) {
    let mut b = seeded();
    let x = extras();
    let base = limits_req(&b, "base", lim(64 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, hv, &[("owner", OWN), ("maintainer", MNT)]);
    // Most of the file in 1 MiB pieces, so the exact remainder stays small.
    grow(&mut b, WriteClass::Normal, 22, 1 << 20, "bulk").expect("bulk");
    let req = limits_req(&b, "lower", lim(i64::try_from(LIMIT).expect("limit"), 8 * MIB, MIB));
    let bare = gate::preview(&b, &req, &[], hv, &x, NOW).expect("bare");
    let claims = confirmations(&bare.report, bare.report_hash, &[("owner", OWN)]);
    let with = gate::preview(&b, &req, &claims, hv, &x, NOW).expect("with claims, still small");
    let growth = growth_of(&b, &with.parts);
    let bare_growth = growth_of(&b, &bare.parts);
    assert!(growth > bare_growth, "confirmation rows add admitted growth");
    let target = LIMIT + extra - growth - HEADROOM;
    let used = file_bytes(&b);
    assert!(target > used, "target {target} used {used}");
    grow_exactly(&mut b, target - used);
    assert_eq!(file_bytes(&b), target);
    (b, req, bare, claims, growth)
}

#[test]
fn the_headroom_literal_is_16_mib() {
    assert_eq!(gate::LIMITS_HEADROOM, 16 << 20);
    assert_eq!(HEADROOM, 16 << 20);
}

#[test]
fn confirmations_are_in_the_growth_and_the_minimum_uses_16_mib() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let mut b = seeded();
    let x = extras();
    let base = limits_req(&b, "base", lim(64 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, &hv, &[("owner", OWN), ("maintainer", MNT)]);
    let req = limits_req(&b, "lower", lim(i64::try_from(LIMIT).expect("limit"), 8 * MIB, MIB));
    let bare = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("bare fits");
    let claims = confirmations(&bare.report, bare.report_hash, &[("owner", OWN)]);
    let with = gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("with claims fits");
    assert_eq!(bare.report_hash, with.report_hash, "the minimum is not in the report hash");
    assert_eq!(bare.body, with.body);
    assert_eq!(bare.report_hash, report_hash(&bare.body));
    let (d_bare, full_bare) = lowering(gate::capacity_diagnostic(&b, &req, &[], &hv, &x, NOW).expect("bare diag"));
    let (d_with, full_with) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("with diag"));
    assert!(full_bare.is_none() && full_with.is_none());
    assert_eq!(d_bare.file_bytes, file_bytes(&b));
    assert_eq!(d_with.file_bytes, d_bare.file_bytes);
    assert_eq!(d_bare.admitted_growth, growth_of(&b, &bare.parts));
    assert_eq!(d_with.admitted_growth, growth_of(&b, &with.parts));
    assert!(d_with.admitted_growth > d_bare.admitted_growth);
    assert_formula(d_with);
    assert_ne!(d_bare.minimum, d_with.minimum);
    // One byte past the with-claims minimum, still under the bare minimum.
    grow(&mut b, WriteClass::Normal, 22, 1 << 20, "bulk").expect("bulk");
    let bare_fit = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("bare still fits");
    let with_fit = gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("with claims still fits");
    let growth = growth_of(&b, &with_fit.parts);
    let bare_growth = growth_of(&b, &bare_fit.parts);
    assert!(growth > bare_growth, "confirmation rows still add growth");
    let target = LIMIT + 1 - growth - HEADROOM;
    let used = file_bytes(&b);
    assert!(target > used, "target {target} used {used}");
    grow_exactly(&mut b, target - used);
    let bare_after = gate::preview(&b, &req, &[], &hv, &x, NOW);
    assert!(bare_after.is_ok(), "without the confirmation growth it still fits: {bare_after:?}");
    let before = stamp(&b);
    match gate::preview(&b, &req, &claims, &hv, &x, NOW) {
        Err(e) => {
            let (d, full) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("diag"));
            assert_formula(d);
            assert_eq!(d.admitted_growth, growth);
            assert!(d.admitted_growth > bare_growth);
            assert_eq!(d.minimum, LIMIT + 1);
            assert!(d.refuses());
            let full = full.expect("the diagnostic carries the same Full");
            assert_same_full(&e, d);
            assert_same_full(&full, d);
        }
        other => panic!("omitting growth would let this land: {other:?}"),
    }
    assert_eq!(stamp(&b), before, "a refused preview writes nothing");
}

#[test]
fn the_exact_minimum_fits_and_one_byte_over_is_the_same_full() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let (mut b, req, bare, claims, growth) = at_boundary(&hv, 0);
    let (d, full) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("diag"));
    assert_formula(d);
    assert_eq!(d.admitted_growth, growth);
    assert_eq!(d.file_bytes, file_bytes(&b));
    assert_eq!(d.minimum, d.new_limit, "equal fits; >= would refuse this");
    assert!(!d.refuses());
    assert!(full.is_none());
    gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("preview fits at the minimum");
    gate::apply(&mut b, &req, &intent(&bare), &claims, &hv, &x, &Options::new(NOW)).expect("apply fits at the minimum");
    assert_eq!(max_now(&b), Some(LIMIT));

    let (mut b, req, bare, claims, growth) = at_boundary(&hv, 1);
    let before = stamp(&b);
    let preview_err = match gate::preview(&b, &req, &claims, &hv, &x, NOW) {
        Err(e) => e,
        other => panic!("{other:?}"),
    };
    let (d, full) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("diag"));
    assert_formula(d);
    assert_eq!(d.admitted_growth, growth);
    assert_eq!(d.minimum, LIMIT + 1);
    assert!(d.refuses());
    assert_same_full(&preview_err, d);
    assert_same_full(&full.expect("full"), d);
    let seen = RefCell::new(Vec::new());
    let on_capacity: &dyn Fn(CapacityDiagnostic) = &|d| seen.borrow_mut().push(d);
    let opts = Options {
        on_capacity: Some(on_capacity),
        ..Options::new(NOW)
    };
    let r = gate::apply(&mut b, &req, &intent(&bare), &claims, &hv, &x, &opts);
    match r {
        Err(Refusal::Error(e)) => assert_same_full(&e, d),
        other => panic!("{other:?}"),
    }
    let seen = seen.borrow();
    assert_eq!(seen.len(), 1, "the pre-lock check refuses, so the lock never runs");
    assert_eq!(seen[0], d, "preview and the pre-lock check read the same file size");
    assert_eq!(stamp(&b), before, "the failed apply writes nothing");
    assert_eq!(max_now(&b), Some(64 << 20));
}

#[test]
fn the_in_lock_check_reads_the_grown_file_and_a_failure_writes_nothing() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let (mut b, req, bare, claims, growth) = at_boundary(&hv, 0);
    let pre = file_bytes(&b);
    let (before_diag, _) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("diag"));
    assert!(!before_diag.refuses());
    assert_eq!(before_diag.file_bytes, pre);
    let after = RefCell::new(None);
    let hook = |bk: &mut dyn Backend| -> Result<()> {
        grow(bk, WriteClass::Normal, 8, 1 << 20, "late")?;
        *after.borrow_mut() = Some(stamp(bk));
        Ok(())
    };
    let seen = RefCell::new(Vec::new());
    let on_capacity: &dyn Fn(CapacityDiagnostic) = &|d| seen.borrow_mut().push(d);
    let opts = Options {
        before_lock: Some(&hook),
        on_capacity: Some(on_capacity),
        ..Options::new(NOW)
    };
    let r = gate::apply(&mut b, &req, &intent(&bare), &claims, &hv, &x, &opts);
    let grown = after.borrow().expect("the hook ran");
    let seen = seen.into_inner();
    assert_eq!(seen.len(), 2, "pre-lock, then the in-lock check");
    assert_eq!(seen[0].file_bytes, pre);
    assert_eq!(seen[0].admitted_growth, growth);
    assert!(!seen[0].refuses());
    assert_eq!(seen[1].file_bytes, grown.file_bytes);
    assert!(seen[1].file_bytes > pre, "the lock must not keep the pre-lock size");
    assert_eq!(seen[1].admitted_growth, growth, "growth stays the admitted budget");
    assert_eq!(seen[1].minimum, room(seen[1].file_bytes, growth));
    assert_eq!(seen[1].new_limit, LIMIT);
    assert!(seen[1].refuses());
    match r {
        Err(Refusal::Error(e)) => assert_same_full(&e, seen[1]),
        other => panic!("the grown file must not fit: {other:?}"),
    }
    assert_eq!(stamp(&b), grown, "nothing written after the hook");
    assert_eq!(max_now(&b), Some(64 << 20));
}

#[test]
fn a_generic_full_is_not_a_lowered_limit_diagnostic() {
    let mut b = seeded();
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let fb = file_bytes(&b);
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
    let req = request("big", vec![ins(t_rec("q", "quin", "beta"))]);
    match gate::capacity_diagnostic(&b, &req, &[], &hv, &x, NOW).expect("diag") {
        CapacityFinding::NotLowering => {}
        CapacityFinding::Lowering { diagnostic, .. } => panic!("generic growth is not a lowered-limit diagnostic: {diagnostic:?}"),
    }
    let pv = gate::preview(&b, &req, &[], &hv, &x, NOW).expect("preview does not begin the write");
    let before = stamp(&b);
    let seen = RefCell::new(Vec::new());
    let on_capacity: &dyn Fn(CapacityDiagnostic) = &|d| seen.borrow_mut().push(d);
    let opts = Options {
        on_capacity: Some(on_capacity),
        ..Options::new(NOW)
    };
    let r = gate::apply(&mut b, &req, &intent(&pv), &confirmations(&pv.report, pv.report_hash, &[("owner", OWN)]), &hv, &x, &opts);
    match r {
        Err(Refusal::Error(Error::Full {
            cause: FullCause::Growth { .. },
            ..
        })) => {}
        other => panic!("expected a generic Full: {other:?}"),
    }
    assert!(seen.borrow().is_empty(), "a generic Full does not carry a lowered-limit diagnostic");
    assert_eq!(stamp(&b), before);
}

#[test]
fn a_raise_has_no_lowered_limit_diagnostic() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let mut b = seeded();
    let base = limits_req(&b, "base", lim(64 * MIB, 8 * MIB, MIB));
    land_by(&mut b, &base, &hv, &[("owner", OWN), ("maintainer", MNT)]);
    let up = limits_req(&b, "up", lim(96 * MIB, 8 * MIB, MIB));
    let pv = gate::preview(&b, &up, &[], &hv, &x, NOW).expect("a raise previews");
    assert_eq!(pv.report.verdict, Verdict::Confirm(Severity::Low));
    match gate::capacity_diagnostic(&b, &up, &[], &hv, &x, NOW).expect("diag") {
        CapacityFinding::NotLowering => {}
        CapacityFinding::Lowering { diagnostic, .. } => panic!("a raise is not a lowered limit: {diagnostic:?}"),
    }
}

#[test]
fn two_file_sizes_keep_one_report_hash() {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = extras();
    let (b, req, bare, claims, _) = at_boundary(&hv, 0);
    let again = gate::preview(&b, &req, &claims, &hv, &x, NOW).expect("still fits");
    assert_eq!(again.report_hash, bare.report_hash);
    assert_eq!(again.body, bare.body);
    assert_eq!(again.report_hash, report_hash(&again.body));
    let (small, _) = lowering(gate::capacity_diagnostic(&b, &req, &[], &hv, &x, NOW).expect("bare diag"));
    let (grown, _) = lowering(gate::capacity_diagnostic(&b, &req, &claims, &hv, &x, NOW).expect("diag"));
    assert_eq!(small.minimum, room(small.file_bytes, small.admitted_growth));
    assert_eq!(grown.minimum, room(grown.file_bytes, grown.admitted_growth));
    assert_ne!(small.minimum, grown.minimum, "the two previews differ by the minimum, not by the report");
}
