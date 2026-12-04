// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Purge and session edge-case checks, one test each: a session header
//! opened while a purge waits for its rewrite passes the purge gate; P1 is
//! admitted on its estimated space, never on a fixed 1 GiB; once P1 is
//! durable, a failure of step 5 is `MaskedPendingRewrite`; a purge preview
//! takes no OS randomness; a stale base is `Stale` before the plan is
//! judged; a reused `SessionReasons` does not show a masked header's
//! reason. Every key is made here from a fixed test seed and is test only.

#![forbid(unsafe_code)]
#![cfg(all(feature = "raw", feature = "admin"))]

mod e4_common;
mod headers;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::{Error, Result};
use cretula::evidence::{
    ActorKey, AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, verify_anchor_chain,
};
use cretula::guard::gate::{Extras, GateJudge, HeadView, Intent};
use cretula::guard::{self, ConfirmBody, GroupKey, Levels, Severity, Verdict, authorization};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::{Deletion, SessionKind, SessionReasons};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::MemVfs;
use cretula::storage::{
    Backend, BackendConfig, BackendRead, Durability, FullCause, Head, LocalChange, ObjKind, ReadStore, Repr, RewriteState,
    SpaceBudget, SpaceLimits, WriteClass,
};
use cretula::systables::{self, SystemRecord};
use cretula::trash::{
    self, PendingReason, PurgeOption, PurgeOptions, PurgeOutcome, PurgePoint, PurgePreview, PurgeRequest, PurgeTarget, TrashFilter,
};

const OWN: u8 = 1;
const T0: i64 = 1_700_000_000_000;
const NOW: i64 = T0 + 1_000_000;
const REASON: &str = "privacy";
const SECRET: &str = "zq-unlisted-83";
const UUID: [u8; 16] = [0x5e; 16];
const NAME: &str = "s";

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

fn cfg() -> BackendConfig {
    replay::engine_config(UUID, Hash::ZERO)
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn log_dir() -> &'static Path {
    Path::new("/s")
}

/// Owner `OWN`, no other key.
fn view() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![pk(OWN)],
        maintainer_keys: vec![pk(4)],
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

/// Runs `f` with the ordinary gate as P1's judge.
fn with_judge<R>(f: impl FnOnce(&GateJudge<'_>) -> R) -> R {
    let tv = view();
    let hv = HeadView { trust: Some(&tv) };
    let x = Extras {
        levels: Some(Levels::new()),
        rate: Some(Vec::new()),
        ..Extras::default()
    };
    f(&GateJudge { views: &hv, extras: &x, t_ms: NOW })
}

fn rec(table: &str, id: &str, pairs: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .into_iter()
            .map(|(name, value)| Field {
                nonce: nonce(&format!("presec/{table}/{id}/{name}/{value:?}")),
                name: name.to_owned(),
                value,
            })
            .collect(),
    }
}

fn t_rec(id: &str, name: &str, tag: &str) -> Record {
    rec("t", id, vec![("name", s(name)), ("tag", s(tag))])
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

/// One raw commit whose session is `header`'s (the header included): what
/// earlier stages wrote, not through the gate.
fn raw_with(b: &mut dyn Backend, header: &Record, edits: &[(&str, &str, Option<&Record>)]) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    let db = head_db(&*txn);
    let mut all: Vec<(String, String, Option<Record>)> =
        edits.iter().map(|(t, i, r)| ((*t).to_owned(), (*i).to_owned(), r.cloned())).collect();
    all.push(("_sessions".to_owned(), header.id.clone(), Some(header.clone())));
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
        session: systables::parse_hex(&header.id).expect("session id"),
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

fn raw(b: &mut dyn Backend, by: &str, edits: &[(&str, &str, Option<&Record>)]) {
    raw_with(b, &headers::header_record(by), edits);
}

/// `t` holds `a`, `b`, and `z` (its `name` is [`SECRET`]). Returns `z`.
fn seeded(b: &mut dyn Backend) -> Record {
    let (a, bb, z) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("z", SECRET, "gamma"));
    raw(b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "z", Some(&z))]);
    raw(b, "lead", &[]);
    z
}

fn request(b: &dyn Backend, target: &Record, fields: &[&str]) -> PurgeRequest {
    let targets = vec![PurgeTarget {
        table: target.table.clone(),
        id: target.id.clone(),
        version: target.hash().expect("h"),
    }];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("s"), &targets).expect("deletes");
    let mut hd = headers::header("purger");
    hd.kind = SessionKind::Maintenance;
    hd.started_ms = T0;
    hd.deletes = deletes
        .iter()
        .map(|(table, id)| Deletion {
            table: table.clone(),
            id: id.clone(),
            reason: REASON.to_owned(),
        })
        .collect();
    PurgeRequest {
        targets,
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header: hd.to_record(&mut fresh("presec-header")).expect("header"),
    }
}

fn purge_claim(req: &PurgeRequest, plan: Hash) -> SignedClaim {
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
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), s(REASON)), ("targets".to_owned(), targets)],
        session: systables::parse_hex(&req.header.id).expect("hex"),
        supersedes: None,
    };
    let msg = claim.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(OWN, &msg)),
        claim,
    }
}

fn intent(pv: &PurgePreview) -> Intent<'_> {
    Intent {
        expected_base: pv.base.commit,
        report_hash: pv.report_hash.expect("report hash"),
        report_body: pv.body.as_deref().expect("report body"),
    }
}

/// The owner's confirmation the preview's verdict asks for (none when it
/// asks for none).
fn approve(pv: &PurgePreview) -> Vec<SignedClaim> {
    let report = pv.report.as_ref().expect("report");
    let Verdict::Confirm(sev) = report.verdict else { return Vec::new() };
    approve_up_to(pv, sev, "owner")
}

/// The confirmation of the preview's report by `actor` (signed with the
/// owner key) with ceiling `sev`.
fn approve_up_to(pv: &PurgePreview, sev: Severity, actor: &str) -> Vec<SignedClaim> {
    let report = pv.report.as_ref().expect("report");
    let own = GroupKey::new("_sessions", Some(vec![]));
    let impacts = authorization::report_impacts(report, Some(&own)).expect("impacts");
    let body = ConfirmBody {
        expires_ms: None,
        bounds: impacts.iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect(),
        max_severity: sev,
        reasons_acked: report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("k")).collect(),
        report_hash_seen: pv.report_hash.expect("hash"),
    };
    let c = guard::confirm_claim(Subject::Change(report.change_digest), actor, 1_000, h(0xa3), &body).expect("claim");
    let msg = c.signing_message().expect("msg");
    vec![SignedClaim {
        sig: Some(sig_over(OWN, &msg)),
        claim: c,
    }]
}

fn preview(b: &dyn ReadStore, req: &PurgeRequest, j: &GateJudge<'_>) -> PurgePreview {
    let pv = trash::preview_purge(b, req, j).expect("preview");
    assert_eq!(pv.refusal, None, "{pv:?}");
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
    pv
}

fn apply(b: &mut dyn Backend, req: &PurgeRequest, pv: &PurgePreview, j: &GateJudge<'_>, o: &PurgeOptions<'_>) -> Result<PurgeOutcome> {
    trash::purge_apply(b, req, &pv.plan_hash, &purge_claim(req, pv.plan_hash), &intent(pv), &approve(pv), j, o)
}

fn stop_at(point: PurgePoint) -> impl Fn(PurgePoint) -> Result<()> {
    move |p| if p == point { Err(Error::invalid("injected")) } else { Ok(()) }
}

#[cfg(feature = "fault-injection")]
fn what<T: std::fmt::Debug>(r: &Result<T>) -> String {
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

// ---------------------------------------------------------------- high: the session header

/// High: while a purge waits for its rewrite, `open_session_os` stores a
/// header only after the purge gate: a target value in it is
/// `purge-target-reintroduced` and leaves the head, the transaction count,
/// the files, and the pending purge as they were; a clean header lands.
#[cfg(unix)]
#[test]
fn a_session_header_is_gated_while_the_rewrite_waits() {
    use cretula::session::open_session_os;
    use cretula::storage::vfs::OsVfs;
    use cretula::storage::{StorePath, open_os};
    use cretula::trash::OsWriteError;

    let dir = std::env::temp_dir().join(format!("purge-presec-session-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    {
        let mut b = LogBackend::create(OsVfs, &dir, NAME, cfg()).expect("store");
        let z = seeded(&mut b);
        with_judge(|j| {
            let req = request(&b, &z, &["name"]);
            let pv = preview(&b, &req, j);
            let stop = stop_at(PurgePoint::AfterP1);
            let o = PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(NOW) };
            let out = apply(&mut b, &req, &pv, j, &o);
            assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{out:?}");
        });
    }
    let path = StorePath { dir: &dir, name: NAME, store_uuid: UUID, genesis: Hash::ZERO };
    let files = || -> BTreeMap<String, Vec<u8>> {
        std::fs::read_dir(&dir)
            .expect("list")
            .filter_map(|e| {
                let p = e.expect("entry").path();
                let name = p.file_name()?.to_str()?.to_owned();
                (name != "s.open").then(|| (name, std::fs::read(&p).expect("store file")))
            })
            .collect()
    };
    let seen = || {
        let snap = open_os(&path).expect("snapshot");
        (snap.head(), snap.local().rewrite.clone())
    };
    let (before_files, (before_head, before_state)) = (files(), seen());
    assert!(matches!(before_state, RewriteState::Masked { .. }));
    let mut dirty = headers::header("writer");
    dirty.tool = SECRET.to_owned();
    let got = open_session_os(&path, &dirty, NOW, &mut fresh("dirty"));
    assert!(
        matches!(&got, Err(OsWriteError::Write(Error::Invalid { what })) if what.starts_with("purge-target-reintroduced")),
        "{got:?}"
    );
    assert_eq!(seen(), (before_head, before_state.clone()), "head, transaction, and the pending purge as they were");
    assert_eq!(files(), before_files, "no byte written");
    let (_, receipt) = open_session_os(&path, &headers::header("writer"), NOW, &mut fresh("clean")).expect("a clean header lands");
    let (head, state) = seen();
    assert_eq!(head, receipt.head, "the clean header is the head");
    assert_eq!(state, before_state, "the purge still waits for its rewrite");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------- medium: space

/// Medium: P1 is admitted on its estimate. A reserve of a few MiB holds a
/// small purge: the preview shows its budget and the purge lands, where a
/// fixed 1 GiB budget was `ReserveInsufficient`.
#[test]
fn a_small_purge_lands_in_a_small_reserve() {
    let mut c = cfg();
    c.limits = SpaceLimits {
        max_file_bytes: 4 << 20,
        warn_file_bytes: 2 << 20,
        reserve_percent: 50,
        emergency_bytes: 0,
    };
    let mut b = MemBackend::new(c).expect("mem");
    let z = seeded(&mut b);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let pv = preview(&b, &req, j);
        let budget = pv.budget.expect("the preview shows the P1 budget");
        let space = b.space().expect("space");
        assert!(space.remedy_available < 1 << 30);
        assert!(budget.growth_bytes <= space.remedy_available, "{budget:?} {space:?}");
        let out = apply(&mut b, &req, &pv, j, &PurgeOptions::new(NOW));
        assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    });
}

/// Medium: a reserve that cannot hold the estimated P1 is `Full` in the
/// preview, not a report that cannot land.
#[test]
fn a_purge_preview_refuses_a_reserve_that_cannot_hold_p1() {
    let mut b = mem();
    let z = seeded(&mut b);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let need = preview(&b, &req, j).budget.expect("budget").growth_bytes;
        let used = b.space().expect("space").file_bytes;
        let max = used + need / 2;
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.set_local(LocalChange::SetLimits(SpaceLimits {
            max_file_bytes: max,
            warn_file_bytes: max,
            reserve_percent: 0,
            emergency_bytes: 0,
        }))
        .expect("limits");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
        let got = trash::preview_purge(&b, &req, j);
        assert!(matches!(got, Err(Error::Full { cause: FullCause::ReserveInsufficient { .. }, .. })), "{got:?}");
    });
}

// ---------------------------------------------------------------- medium: after P1

/// Medium: once P1 is durable, a failure of step 5 (the rescan, the
/// transaction that sets `Rewriting`) is `MaskedPendingRewrite` with its
/// reason, not a plain error; reopened, the store is still `Masked` with
/// the target masked, and `--resume` finishes it.
#[test]
fn a_failure_after_p1_is_masked_pending_rewrite() {
    for point in [PurgePoint::BeforeRescan, PurgePoint::BeforeRewritingState] {
        let vfs = MemVfs::new();
        let mut b = LogBackend::create(vfs.clone(), log_dir(), NAME, cfg()).expect("create");
        let z = seeded(&mut b);
        let p1_head = with_judge(|j| {
            let req = request(&b, &z, &["name"]);
            let pv = preview(&b, &req, j);
            let stop = stop_at(point);
            let o = PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(NOW) };
            let out = apply(&mut b, &req, &pv, j, &o);
            match &out {
                Ok(PurgeOutcome::MaskedPendingRewrite { reason: PendingReason::Rewrite(why) }) => {
                    assert!(why.contains("injected"), "{point:?}: {why}");
                }
                other => panic!("{point:?}: not reported as masked: {other:?}"),
            }
            b.snapshot().expect("s").head().commit
        });
        drop(b);
        let mut b = LogBackend::open(vfs.clone(), log_dir(), NAME, cfg()).expect("reopen");
        {
            let s = b.snapshot().expect("s");
            assert!(matches!(s.local().rewrite, RewriteState::Masked { .. }), "{point:?}: {:?}", s.local().rewrite);
            assert_eq!(s.head().commit, p1_head, "{point:?}");
            assert_eq!(s.object(&z.hash().expect("h")).expect("o").map(|o| o.repr), Some(Repr::Masked), "{point:?}");
        }
        let out = trash::purge_resume(&mut b, &PurgeOptions::new(NOW));
        assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{point:?}: {out:?}");
    }
}

// ---------------------------------------------------------------- medium: the preview's nonces

/// Medium: a purge preview builds its salt and the rows it simulates
/// without the OS random source (none off Unix, emulated here), and gives
/// the same report as with it; landing P1 still needs it and is refused
/// before anything is written.
#[cfg(feature = "fault-injection")]
#[test]
fn a_purge_preview_takes_no_os_randomness() {
    let mut b = mem();
    let z = seeded(&mut b);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        trash::emulate_no_os_random(true);
        let pv = trash::preview_purge(&b, &req, j);
        let pv = pv.expect("a preview needs no OS random source");
        assert!(pv.report.is_some() && pv.refusal.is_none(), "{pv:?}");
        let before = untouched(&b, &z);
        let r = apply(&mut b, &req, &pv, j, &PurgeOptions::new(NOW));
        assert!(what(&r).contains("no operating-system random source"), "{r:?}");
        assert_eq!(untouched(&b, &z), before, "nothing written");
        trash::emulate_no_os_random(false);
        let again = preview(&b, &req, j);
        assert_eq!((&again.body, again.report_hash, again.plan_hash), (&pv.body, pv.report_hash, pv.plan_hash));
        let out = apply(&mut b, &req, &again, j, &PurgeOptions::new(NOW));
        assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    });
}

// ---------------------------------------------------------------- stale base before plan

/// A preview of a head version whose record changed since
/// is `Stale`, not the plan's `Invalid` (the header declares a leaf that
/// is history now), and nothing is written.
#[test]
fn a_stale_base_is_stale_before_the_plan() {
    let mut b = mem();
    let z = seeded(&mut b);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let pv = preview(&b, &req, j);
        raw(&mut b, "later", &[("t", "z", Some(&t_rec("z", "zed", "gamma")))]);
        let before = untouched(&b, &z);
        let r = apply(&mut b, &req, &pv, j, &PurgeOptions::new(NOW));
        assert!(matches!(r, Err(Error::Stale)), "{r:?}");
        assert_eq!(untouched(&b, &z), before);
        assert_eq!(before.repr, Some(Repr::Full));
    });
}

/// Under the lock: another writer moves the head between
/// the estimate and the lock; the base is judged first there too.
#[test]
fn a_base_moved_before_the_lock_is_stale() {
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs.clone(), log_dir(), NAME, cfg()).expect("create");
    let z = seeded(&mut b);
    let z2 = t_rec("z", "zed", "gamma");
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let pv = preview(&b, &req, j);
        let other = |p: PurgePoint| {
            if p == PurgePoint::BeforeLock {
                let mut o = LogBackend::open(vfs.clone(), log_dir(), NAME, cfg()).expect("another writer");
                raw(&mut o, "later", &[("t", "z", Some(&z2))]);
            }
            Ok(())
        };
        let txn = b.snapshot().expect("s").head().txn;
        let o = PurgeOptions { fail_at: Some(&other), ..PurgeOptions::new(NOW) };
        let r = apply(&mut b, &req, &pv, j, &o);
        assert!(matches!(r, Err(Error::Stale)), "{r:?}");
        let s = b.snapshot().expect("s");
        assert_eq!(s.head().txn, txn + 1, "only the other writer's commit");
        assert_eq!(s.local().rewrite, RewriteState::None);
        assert_eq!(s.object(&z.hash().expect("h")).expect("o").map(|o| o.repr), Some(Repr::Full));
        assert_eq!(leaf(&*s, "t", "z"), Some(z2.hash().expect("h")));
    });
}

// ---------------------------------------------------------------- low: deletion reasons

/// Low: a `SessionReasons` reused across views does not show the reason of
/// a deleting header masked since it was cached, neither while the rewrite
/// waits nor after it; a new resolver answers the same.
#[test]
fn a_reused_resolver_drops_a_masked_reason() {
    let mut b = mem();
    let x = t_rec("x", "xan", "alpha");
    raw(&mut b, "init", &[("t", "x", Some(&x))]);
    let mut del = headers::header("zq-deleter-41");
    del.deletes = vec![Deletion {
        table: "t".to_owned(),
        id: "x".to_owned(),
        reason: REASON.to_owned(),
    }];
    let del_rec = del.to_record(&mut fresh("deleter")).expect("header");
    raw_with(&mut b, &del_rec, &[("t", "x", None)]);
    raw(&mut b, "lead", &[]);
    let reason = |b: &MemBackend, rs: &SessionReasons| {
        let listed = trash::trash_with(&*b.snapshot().expect("s"), &TrashFilter::default(), rs).expect("trash");
        listed.into_iter().find(|e| e.id == "x").expect("tombstone").reason
    };
    let reused = SessionReasons::new();
    assert_eq!(reason(&b, &reused).as_deref(), Some(REASON), "cached from the full header");
    with_judge(|j| {
        let req = request(&b, &del_rec, &["actor"]);
        let pv = preview(&b, &req, j);
        let stop = stop_at(PurgePoint::AfterP1);
        let o = PurgeOptions { fail_at: Some(&stop), ..PurgeOptions::new(NOW) };
        let out = apply(&mut b, &req, &pv, j, &o);
        assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{out:?}");
    });
    assert!(matches!(b.snapshot().expect("s").local().rewrite, RewriteState::Masked { .. }));
    assert_eq!(reason(&b, &reused), None, "P1 committed, not rewritten: the reused cache");
    assert_eq!(reason(&b, &SessionReasons::new()), None, "P1 committed, not rewritten: a new resolver");
    assert!(matches!(trash::purge_resume(&mut b, &PurgeOptions::new(NOW)), Ok(PurgeOutcome::Done { .. })));
    assert_eq!(reason(&b, &reused), None, "after the rewrite: the reused cache");
    assert_eq!(reason(&b, &SessionReasons::new()), None, "after the rewrite: a new resolver");
}

// ---------------------------------------------------------------- size check under the lock

/// P1 is admitted on its size before the lock. Another writer then
/// derives history entries (the head, the plan, and the report as they
/// were): P1's own size under the lock counts them and is over what was
/// admitted, so P1 is Stale and nothing of it is written (no mask, no
/// state, no pending file). The same purge previewed again lands.
#[test]
fn a_p1_that_grew_before_the_lock_is_stale_and_writes_nothing() {
    use cretula::storage::Kv;
    let vfs = MemVfs::new();
    let mut b = LogBackend::create(vfs.clone(), log_dir(), NAME, cfg()).expect("create");
    let z = seeded(&mut b);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let pv = preview(&b, &req, j);
        let after = std::cell::RefCell::new(None);
        let derive = |p: PurgePoint| {
            if p == PurgePoint::BeforeLock {
                let mut o = LogBackend::open(vfs.clone(), log_dir(), NAME, cfg()).expect("another writer");
                {
                    let mut txn = o.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
                    for i in 0..8u32 {
                        let key = [b"\xffe6-derived/".as_slice(), &i.to_be_bytes()].concat();
                        txn.kv_put(Kv::FieldWrites, &key, b"x").expect("a derived entry");
                    }
                    let hd = txn.head();
                    txn.commit(hd, Durability::Full).expect("commit");
                }
                *after.borrow_mut() = Some(untouched(&o, &z));
            }
            Ok(())
        };
        let o = PurgeOptions { fail_at: Some(&derive), ..PurgeOptions::new(NOW) };
        let r = apply(&mut b, &req, &pv, j, &o);
        assert!(matches!(r, Err(Error::Stale)), "{r:?}");
        let now = untouched(&b, &z);
        assert_eq!(Some(&now), after.borrow().as_ref(), "nothing after the other writer");
        assert_eq!(now.repr, Some(Repr::Full));
        assert_eq!(b.snapshot().expect("s").local().rewrite, RewriteState::None);
        let pending = log_dir().join(format!("{NAME}.rewrite-pending"));
        assert!(cretula::storage::vfs::Vfs::open(&vfs, &pending, cretula::storage::vfs::OpenMode::ReadOnly).is_err(), "no pending file");
        let again = preview(&b, &req, j);
        let out = apply(&mut b, &req, &again, j, &PurgeOptions::new(NOW));
        assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{out:?}");
    });
}

/// Fourth recheck N2-a: a target equal to the `max_severity` the owner's
/// confirmation signs (`high`), or to a reserved actor (`owner`, also an
/// earlier session's actor), purges through the full confirmation flow.
#[test]
fn a_target_equal_to_a_confirmation_code_purges_with_its_confirmation() {
    for word in ["high", "owner"] {
        let mut b = mem();
        let (a, bb, z) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("z", word, "gamma"));
        raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "z", Some(&z))]);
        raw(&mut b, "owner", &[]);
        raw(&mut b, "lead", &[]);
        with_judge(|j| {
            let req = request(&b, &z, &["name"]);
            let pv = preview(&b, &req, j);
            assert!(matches!(pv.report.as_ref().expect("report").verdict, Verdict::Confirm(_)), "{word}: the verdict asks for a confirmation");
            // The owner signs a ceiling of `high` (at least what the verdict asks).
            let confirms = approve_up_to(&pv, Severity::High, "owner");
            let severity = confirms[0].claim.body.iter().find(|(k, _)| k == "max_severity").map(|(_, v)| v.clone());
            assert_eq!(severity, Some(s("high")), "{word}: the confirmation signs high");
            let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &purge_claim(&req, pv.plan_hash), &intent(&pv), &confirms, j, &PurgeOptions::new(NOW));
            assert!(matches!(out, Ok(PurgeOutcome::Done { .. })), "{word}: {out:?}");
            assert_eq!(untouched(&b, &z).repr, Some(Repr::Masked), "{word}");
        });
    }
}
/// A confirmation P1 writes whose actor equals the target: the refusal
/// names the confirmation's field and what to change.
#[test]
fn an_output_hit_in_a_confirmation_names_the_confirmation() {
    let mut b = mem();
    let (a, bb, z) = (t_rec("a", "ann", "alpha"), t_rec("b", "ben", "beta"), t_rec("z", "zed-person", "gamma"));
    raw(&mut b, "init", &[("t", "a", Some(&a)), ("t", "b", Some(&bb)), ("t", "z", Some(&z))]);
    raw(&mut b, "lead", &[]);
    with_judge(|j| {
        let req = request(&b, &z, &["name"]);
        let pv = preview(&b, &req, j);
        let confirms = approve_up_to(&pv, Severity::High, "zed-person");
        let out = trash::purge_apply(&mut b, &req, &pv.plan_hash, &purge_claim(&req, pv.plan_hash), &intent(&pv), &confirms, j, &PurgeOptions::new(NOW));
        let msg = match &out {
            Err(Error::Invalid { what }) => what.clone(),
            other => format!("{other:?}"),
        };
        assert!(msg.starts_with("purge-output-hit") && msg.contains("field actor") && msg.contains("actor of a confirmation"), "{msg}");
        assert!(!msg.contains("zed-person"), "the refusal must not repeat the value");
    });
}