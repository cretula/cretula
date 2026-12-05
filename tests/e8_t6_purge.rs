// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Immediate purge. P1 leaves, the state machine and its resume points, the four
//! entrances that wait for `purge --resume`, the purge gate, the dimension
//! fixtures (table `t`, dimension `tag`, value `alpha`), and the replay
//! wiring of `purge_step`. Every key is made here from a fixed test seed
//! and is test only.

#![cfg(feature = "store")]

mod e4_common;
mod headers;
mod t4b_common;
mod replay_common;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::dump::{self, Body, Layout, Partition};
use cretula::error::{Error, Result};
use cretula::evidence::{
    AnchorStatement, Claim, GateStamp, NAMESPACE, OpenHold, PublicKey, RetractFact, Sig, SignedClaim, Subject, TrustView,
    verify_anchor_chain,
};
use cretula::guard::authorization::Approval;
use cretula::guard::erase::Position;
use cretula::guard::gate::Intent;
use cretula::guard::{
    self, Committer, DetectInput, Dims, DriftInput, Entry, GroupKey, GroupRow, GuardConfig, Levels, Metric, Op, OpKind,
    PolicyRoots, RateInput, ReasonInstance, ReasonRow, Report, Scope, Severity, Snapshot, TrustInputs, Version, WriteOp,
};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::rebuild::{self, RebuildOptions};
use cretula::record::{Field, Record};
use cretula::replay::{self, HoldAll, MaskDecision, MaskVerdict, Options, PurgeFacts, StepDecision};
use cretula::session::{Deletion, Session, SessionKind, SessionReasons};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{
    Backend, ReadStore, BackendConfig, BackendRead, BackendTxn, Durability, LocalChange, ObjKind, Repr, RewritePlan, RewritePurpose,
    RewriteSource, RewriteState, SpaceBudget, StoreIdentity, WriteClass,
};
use cretula::systables::{self, SystemRecord};
use cretula::trash::{
    self, P1Judged, P1Step, PendingReason, PurgeJudge, PurgeOption, PurgeOptions, PurgeOutcome, PurgePoint, PurgePreview,
    PurgeRequest, PurgeTarget, TrashFilter, Unerasable,
};

use replay_common::{Fake, T0, hex};

const OWN: u8 = 1;
const MNT: u8 = 4;
const STRANGER: u8 = 8;
const NAME: &str = "store";
const REASON: &str = "privacy";

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn key(seed: u8) -> PublicKey {
    PublicKey::Ed25519(e4_common::public_key(&e4_common::seed(seed)))
}

fn sign(seed: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(
        e4_common::public_key(&e4_common::seed(seed)),
        e4_common::sshsig_sign(&e4_common::seed(seed), NAMESPACE, msg),
    )
}

fn cfg() -> BackendConfig {
    replay::engine_config([0x86; 16], Hash::ZERO)
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn dir() -> &'static Path {
    Path::new("/s")
}

fn log_create(vfs: &MemVfs) -> LogBackend<MemVfs> {
    LogBackend::create(vfs.clone(), dir(), NAME, cfg()).expect("create")
}

fn log_open(vfs: &MemVfs) -> LogBackend<MemVfs> {
    LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open")
}

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 30)
}

fn nonce_of(tag: &str) -> [u8; 16] {
    replay_common::nonce_of(tag)
}

/// A record of string fields; the nonce follows from `salt` and the value.
fn rec_s(table: &str, id: &str, fields: &[(&str, &str)], salt: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .iter()
            .map(|(n, v)| Field {
                name: (*n).to_owned(),
                nonce: nonce_of(&format!("{salt}/{n}/{v}")),
                value: s(v),
            })
            .collect(),
    }
}

fn t(id: &str, name: &str, tag: &str) -> Record {
    rec_s("t", id, &[("name", name), ("tag", tag)], "t")
}

fn dims() -> Dims {
    [("t".to_owned(), vec!["tag".to_owned()])].into()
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

fn repr(r: &dyn BackendRead, v: &Hash) -> Option<Repr> {
    r.object(v).expect("object").map(|o| o.repr)
}

fn session(name: &str) -> Hash {
    headers::session_id(name)
}

/// One local commit of session `by` with `edits` (`None` deletes), its
/// header rows added when `headers` names them, `impact` as given.
fn commit_local(txn: &mut dyn BackendTxn, by: &str, edits: &[(&str, &str, Option<&Record>)], hdrs: &[&str], impact: Option<Hash>) {
    let db = head_db(&*txn);
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    let mut all: Vec<(String, String, Option<Record>)> = edits.iter().map(|(a, b, r)| ((*a).to_owned(), (*b).to_owned(), r.cloned())).collect();
    for n in hdrs {
        all.push(("_sessions".to_owned(), session(n).to_hex(), Some(headers::header_record(n))));
    }
    for (table, id, r) in &all {
        let v = r.as_ref().map(|r| txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put"));
        per.entry(table.clone()).or_default().insert(id.as_bytes().to_vec(), v);
    }
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (table, e) in per {
        let root = tables.get(&table).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(txn, &up.nodes).expect("nodes");
        tables.insert(table, up.root);
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().filter(|(_, x)| **x != prolly::empty_root()).map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(txn, &pairs).expect("db");
    let head = txn.head();
    let c = Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms: head.time_ms.max(T0 * 1000) + 1000,
        session: session(by),
        attribution: None,
        proposal: None,
        impact,
        git: None,
    };
    let hd = commit::write_commit(txn, &c).expect("commit");
    history::step(txn, hd).expect("step");
}

fn write(b: &mut dyn Backend, by: &str, edits: &[(&str, &str, Option<&Record>)], hdrs: &[&str], impact: Option<Hash>) {
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    commit_local(&mut *txn, by, edits, hdrs, impact);
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

/// A system record with nonces from `tag`.
fn sys<T: SystemRecord>(v: &T, tag: &str) -> Record {
    let mut i = 0u32;
    v.to_record(&mut || {
        i += 1;
        Ok(nonce_of(&format!("sys/{tag}/{i}")))
    })
    .expect("system record")
}

fn report_row(body: Vec<u8>, tag: &str) -> Record {
    let r = systables::Report {
        hash: guard::report_hash(&body),
        body,
    };
    let mut i = 0u32;
    r.to_record(&mut || {
        i += 1;
        Ok(nonce_of(&format!("rep/{tag}/{i}")))
    })
    .expect("report record")
}

fn plain_report(n: u8) -> Vec<u8> {
    let r = Report::new(Op::plain(OpKind::Work, Entry::Commit), h(n), "ana", "test:ana", PolicyRoots::default(), h(0x32), h(0x33), h(0x34));
    guard::encode_report(&r).expect("report")
}

// ---------------------------------------------------------------- the judge fixture

/// The P1 judge of these tests: declared dimensions, the control leaves in
/// force, the real detectors on the materialized step, the owner key.
struct J {
    dims: Dims,
    controls: BTreeSet<Hash>,
}

impl J {
    fn new(dims: Dims) -> J {
        J {
            dims,
            controls: BTreeSet::new(),
        }
    }
}

impl PurgeJudge for J {
    fn dims(&self, _: &dyn BackendRead) -> Result<Dims> {
        Ok(self.dims.clone())
    }

    fn active_controls(&self, _: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        Ok(self.controls.clone())
    }

    fn guarded_tables(&self, _: &dyn BackendRead) -> Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }

    fn judge(&self, _: &dyn BackendRead, st: &P1Step<'_>, confirmations: &[(SignedClaim, Hash)]) -> Result<P1Judged> {
        let config = GuardConfig {
            groups: self.dims.clone(),
            ..GuardConfig::default()
        };
        let levels = Levels::new();
        let controls = Snapshot::new();
        let input = DetectInput {
            base: st.base,
            step: st.step,
            groups: st.groups,
            config: &config,
            controls: &controls,
            levels: Some(&levels),
            trust: TrustInputs::default(),
            scripts: None,
            reviews: None,
            anchor_extended: false,
            scope: Scope::Undeclared,
            rate: Some(RateInput {
                t_ms: T0 * 1000 + 10_000_000,
                history: vec![],
            }),
            drift: DriftInput::NeverReleased,
            missing: &[],
            roles: &|_| None,
        };
        let det = guard::detect(&input)?;
        let n = &st.step.nominal;
        let mut r = Report::new(
            Op::plain(n.kind, Entry::Purge),
            n.session,
            &n.actor,
            &n.instruction_ref,
            PolicyRoots::default(),
            h(0x32),
            st.step.change_digest()?,
            st.db_root,
        );
        r.fields = det.fields.clone();
        r.trust = det.trust.clone();
        r.drift = det.drift.clone();
        r.rate = det.rate.clone();
        r.reasons = det.reasons()?;
        r.unverified = det.unverified.clone();
        r.disabled = det.disabled.clone();
        r.budget = guard::budget_of(&st.step.rows)?;
        // No trust view here: a presented confirmation never counts.
        Ok(P1Judged {
            report: r,
            confirmations: confirmations.iter().map(|(c, _)| (c.claim.id().ok(), "unknown-actor")).collect(),
            approval: Approval::NotNeeded,
        })
    }

    fn owner_may_sign(&self, _: &dyn BackendRead, k: &PublicKey) -> bool {
        *k == key(OWN)
    }
}

// ---------------------------------------------------------------- purge helpers

fn target(table: &str, id: &str, version: Hash) -> PurgeTarget {
    PurgeTarget {
        table: table.to_owned(),
        id: id.to_owned(),
        version,
    }
}

fn p1_header(name: &str, deletes: &[(String, String)]) -> Record {
    let mut hd = headers::header(name);
    hd.kind = SessionKind::Maintenance;
    hd.deletes = deletes
        .iter()
        .map(|(table, id)| Deletion {
            table: table.clone(),
            id: id.clone(),
            reason: REASON.to_owned(),
        })
        .collect();
    let mut i = 0u32;
    hd.to_record(&mut || {
        i += 1;
        Ok(nonce_of(&format!("p1/{name}/{i}")))
    })
    .expect("header")
}

fn request(b: &dyn Backend, header: &str, mut targets: Vec<PurgeTarget>, fields: &[&str], keep: BTreeSet<Position>) -> PurgeRequest {
    targets.sort();
    let deletes = trash::purge_deletes(&*b.snapshot().expect("s"), &targets).expect("deletes");
    PurgeRequest {
        targets,
        fields: fields.iter().map(|f| (*f).to_owned()).collect(),
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep,
        header: p1_header(header, &deletes),
    }
}

fn purge_claim(req: &PurgeRequest, plan: Hash, signer: u8) -> SignedClaim {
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
        session: systables::parse_hex(&req.header.id).expect("header id"),
        supersedes: None,
    };
    let msg = claim.signing_message().expect("msg");
    SignedClaim {
        claim,
        sig: Some(sign(signer, &msg)),
    }
}

fn opts() -> PurgeOptions<'static> {
    PurgeOptions::new(T0 * 1000 + 5_000_000)
}

/// `purge_apply` of `plan` with the preview's intent and no confirmation
/// (the fixture judge's verdicts ask for none). Without a preview report
/// (a refused preview, or none) the intent carries a plain report body that
/// hashes right: the lock refuses before it compares the report.
fn apply_at(
    b: &mut dyn Backend,
    req: &PurgeRequest,
    plan: &Hash,
    pv: Option<&PurgePreview>,
    claim: &SignedClaim,
    j: &dyn PurgeJudge,
    o: &PurgeOptions<'_>,
) -> Result<PurgeOutcome> {
    let plain = plain_report(0x5b);
    let (body, report_hash) = match pv.and_then(|p| p.body.as_deref().zip(p.report_hash)) {
        Some(x) => x,
        None => (plain.as_slice(), guard::report_hash(&plain)),
    };
    let intent = Intent {
        expected_base: pv.map_or(Hash::ZERO, |p| p.base.commit),
        report_hash,
        report_body: body,
    };
    trash::purge_apply(b, req, plan, claim, &intent, &[], j, o)
}

/// [`apply_at`] of the preview's plan.
fn apply(b: &mut dyn Backend, req: &PurgeRequest, pv: &PurgePreview, claim: &SignedClaim, j: &dyn PurgeJudge, o: &PurgeOptions<'_>) -> Result<PurgeOutcome> {
    apply_at(b, req, &pv.plan_hash, Some(pv), claim, j, o)
}

/// Preview, sign, apply.
fn purge(b: &mut dyn Backend, req: &PurgeRequest, j: &J, o: &PurgeOptions<'_>) -> Result<PurgeOutcome> {
    let pv = trash::preview_purge(&*b, req, j)?;
    if let Some(r) = &pv.refusal {
        return Err(Error::invalid(r));
    }
    let claim = purge_claim(req, pv.plan_hash, OWN);
    apply(b, req, &pv, &claim, j, o)
}

fn done(o: &Result<PurgeOutcome>) -> bool {
    matches!(o, Ok(PurgeOutcome::Done { .. }))
}

fn what(r: &Result<impl std::fmt::Debug>) -> String {
    match r {
        Err(Error::Invalid { what }) => what.clone(),
        other => format!("{other:?}"),
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn p1_commit(r: &dyn BackendRead) -> Commit {
    commit::read_commit(r, &r.head().commit).expect("head commit")
}

fn report_of(r: &dyn BackendRead, c: &Commit) -> Report {
    let id = c.impact.expect("impact").to_hex();
    let v = leaf(r, "_reports", &id).expect("report row");
    let rec = Record::decode(&r.object(&v).expect("o").expect("stored").bytes).expect("rec");
    guard::decode_report(&systables::Report::from_record(&rec).expect("row").body).expect("body")
}

// ---------------------------------------------------------------- P1 leaves

/// Current user row, current system row, history version in one purge
/// Tombstone and `deletes`, roots and masked forms, A1 and
/// A2 count the user deletion, the system row is no deleted leaf, the
/// history version leaves the tree alone.
#[test]
fn three_targets_one_purge() {
    let mut b = mem();
    let (x, y1, y2, w) = (t("x", "x-secret", "alpha"), t("y", "y-secret", "beta"), t("y", "y-public", "beta"), t("w", "w-public", "beta"));
    let sysrow = report_row(plain_report(0x51), "r1");
    write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "y", Some(&y1)), ("t", "w", Some(&w)), ("_reports", &sysrow.id, Some(&sysrow))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "y", Some(&y2))], &[], None);
    let (vx, vy1, vy2, vw, vr) = (x.hash().expect("h"), y1.hash().expect("h"), y2.hash().expect("h"), w.hash().expect("h"), sysrow.hash().expect("h"));
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", vx), target("_reports", &sysrow.id, vr), target("t", "y", vy1)], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert_eq!(pv.deletes, vec![("t".to_owned(), "x".to_owned())], "only the current user leaf is deleted");
    assert!(pv.hits.is_empty() && pv.refusal.is_none(), "{pv:?}");
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
    assert!(done(&out), "{out:?}");
    let s = b.snapshot().expect("s");
    // User row: the leaf is gone, a tombstone with the purge reason.
    assert_eq!(leaf(&*s, "t", "x"), None, "P1 deletes the current user leaf");
    let tomb = trash::tombstone(&*s, "t", "x").expect("tomb").expect("tombstone");
    assert_eq!(tomb.version, vx);
    let listed = trash::trash_with(&*s, &TrashFilter::default(), &SessionReasons::new()).expect("trash");
    assert_eq!(listed.iter().find(|e| e.id == "x").and_then(|e| e.reason.clone()).as_deref(), Some(REASON));
    // System row: same leaf, masked object.
    assert_eq!(leaf(&*s, "_reports", &sysrow.id), Some(vr), "a system leaf keeps its hash");
    // History version: the tree keeps the newer version.
    assert_eq!(leaf(&*s, "t", "y"), Some(vy2), "a history version leaves the tree alone");
    assert_eq!(leaf(&*s, "t", "w"), Some(vw));
    for v in [vx, vr, vy1] {
        assert_eq!(repr(&*s, &v), Some(Repr::Masked), "target {v:?} is masked");
    }
    assert_eq!(repr(&*s, &vy2), Some(Repr::Full));
    // The header, the claim, the report.
    let c = p1_commit(&*s);
    let hdr = header_at(&*s, &c);
    assert_eq!(
        hdr.deletes.iter().map(|d| (d.table.as_str(), d.id.as_str(), d.reason.as_str())).collect::<Vec<_>>(),
        vec![("t", "x", REASON)]
    );
    let rep = report_of(&*s, &c);
    let alpha = GroupKey::new("t", Some(vec![Value::Str("alpha".to_owned())]));
    let g = rep.groups.iter().find(|g| g.group == alpha).expect("group t/alpha");
    assert_eq!((g.removed, g.after), (1, 0), "A2 input: the user deletion empties the group");
    assert!(rep.groups.iter().all(|g| !g.group.table.starts_with('_') || g.removed == 0), "no system row is a deleted leaf");
    assert!(rep.reasons.iter().any(|r| r.instance.code() == "a2-group-zeroed"), "{:?}", rep.reasons);
    assert!(rep.trust.a1_score >= 15, "A1 counts the deletion: {}", rep.trust.a1_score);
    assert_eq!(rep.op.args, guard::OpArgs::Purge(pv.plan_hash));
    // The dump: no block for the deleted row, the system leaf masked.
    let items = dump::snapshot_items(&*s, &s.head().db_root).expect("items");
    assert!(!items.iter().any(|i| i.table() == "t" && i.id() == "x"));
    assert!(items.iter().any(|i| i.hash == vr && matches!(i.body, Body::Masked(_))));
    assert!(commit::verify_commit(&*s, &c, false).is_ok(), "the P1 commit passes the publish check");
}

/// A target value equal to a fixed map key of the report (`actor`,
/// `policy`, `version`, `budget`, and `Actor` by its normal form) purges:
/// P1's own report and an earlier report hold the word as schema, not as
/// a value (Hydrogen recheck, residue 3).
#[test]
fn a_target_equal_to_a_report_schema_key_purges() {
    for word in ["actor", "policy", "Actor", "version", "budget"] {
        let mut b = mem();
        let (x, w) = (t("x", word, "alpha"), t("w", "w-public", "alpha"));
        let sysrow = report_row(plain_report(0x51), "r1");
        write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w)), ("_reports", &sysrow.id, Some(&sysrow))], &["S", "T"], None);
        let vx = x.hash().expect("h");
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", "x", vx)], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        assert!(pv.hits.is_empty() && pv.refusal.is_none(), "{word}: hits {:?}, refusal {:?}", pv.hits, pv.refusal);
        let out = purge(&mut b, &req, &j, &opts());
        assert!(done(&out), "{word}: {out:?}");
        let s = b.snapshot().expect("s");
        assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "{word}: the target is masked");
        assert_eq!(leaf(&*s, "t", "x"), None, "{word}");
    }
}

/// The same word as a map key of a user record is a value of that record:
/// the preview lists it.
#[test]
fn a_user_map_key_equal_to_the_target_still_hits() {
    let mut b = mem();
    let x = t("x", "actor", "alpha");
    let m = Record {
        table: "o".to_owned(),
        id: "m".to_owned(),
        fields: vec![Field {
            name: "v".to_owned(),
            nonce: nonce_of("o/m/v"),
            value: Value::Map(vec![("actor".to_owned(), Value::Int(1))]),
        }],
    };
    write(&mut b, "S", &[("t", "x", Some(&x)), ("o", "m", Some(&m))], &["S", "T"], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    let at: Vec<(&str, &str, &str)> = pv.hits.iter().map(|p| (p.table.as_str(), p.id.as_str(), p.field.as_str())).collect();
    assert_eq!(at, vec![("o", "m", "v")]);
    assert!(!done(&purge(&mut b, &req, &j, &opts())), "a hit outside the targets stops P1");
}

/// Structured binary of the four shapes of the second recheck, ended by
/// `0xFF` so it is never a whole `CE` value.
fn structured(shape: &str, len: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(len + 32);
    let mut i: u32 = 0;
    while b.len() < len {
        match shape {
            "counters" => b.extend_from_slice(&(i % 100).to_le_bytes()),
            "index" => b.extend_from_slice(&i.to_le_bytes()),
            "strings" => {
                b.extend_from_slice(format!("name-{i}").as_bytes());
                b.push(0);
            }
            _ => {
                let mut block = [0u8; 16];
                block[i as usize % 16] = (i % 50) as u8 + 1;
                b.extend_from_slice(&block);
            }
        }
        i += 1;
    }
    b.truncate(len - 1);
    b.push(0xFF);
    b
}

/// A store holding structured binary (small counters, an index, a string
/// table, sparse data; 1 KiB and 15 MiB current, 4 KiB in history): the
/// preview proves it clean and P1 completes.
#[test]
fn stored_structured_binaries_do_not_stop_a_purge() {
    let mut b = mem();
    let x = t("x", "x-secret", "alpha");
    let w = t("w", "w-public", "alpha");
    let mut blobs = Vec::new();
    for shape in ["counters", "index", "strings", "sparse"] {
        for (len, tag) in [(1 << 10, "1k"), (15 << 20, "15m"), (4 << 10, "old")] {
            blobs.push(rec_v("o", &format!("{shape}-{tag}"), vec![("v", Value::Bytes(structured(shape, len)))], "bin"));
        }
    }
    let mut first: Vec<(&str, &str, Option<&Record>)> = vec![("t", "x", Some(&x)), ("t", "w", Some(&w))];
    first.extend(blobs.iter().map(|r| ("o", r.id.as_str(), Some(r))));
    write(&mut b, "S", &first, &["S", "T"], None);
    let later: Vec<Record> = blobs.iter().filter(|r| r.id.ends_with("-old")).map(|r| rec_v("o", &r.id, vec![("v", s("later"))], "later")).collect();
    let edits: Vec<(&str, &str, Option<&Record>)> = later.iter().map(|r| ("o", r.id.as_str(), Some(r))).collect();
    write(&mut b, "T", &edits, &[], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.hits.is_empty() && pv.unproven.is_empty() && pv.refusal.is_none(), "{:?} {:?} {:?}", pv.hits, pv.unproven, pv.refusal);
    let out = purge(&mut b, &req, &j, &opts());
    assert!(done(&out), "{out:?}");
}

/// A value too costly to scan is a hit the preview cannot prove clean, not
/// a failed preview: kept by the owner, the purge completes.
#[test]
fn a_value_too_costly_to_scan_can_be_kept_and_the_purge_completes() {
    let mut b = mem();
    let x = t("x", "x-secret", "alpha");
    let w = t("w", "w-public", "alpha");
    let mut dense = Vec::new();
    while dense.len() < (1 << 20) - 7 {
        dense.extend_from_slice(&[0x05, 0x04, b'a', b'b', b'c', b'd']);
    }
    dense.push(0xFF);
    let costly = rec_v("o", "costly", vec![("v", Value::Bytes(dense))], "costly");
    write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w)), ("o", "costly", Some(&costly))], &["S", "T"], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("the work budget does not fail the preview");
    let at: Vec<(&str, &str)> = pv.hits.iter().map(|p| (p.table.as_str(), p.id.as_str())).collect();
    assert_eq!(at, vec![("o", "costly")]);
    assert_eq!(pv.unproven, pv.hits);
    assert!(!done(&purge(&mut b, &req, &j, &opts())), "an unproven hit stops P1 like any hit");
    let keep: BTreeSet<Position> = pv.hits.iter().cloned().collect();
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], keep);
    let out = purge(&mut b, &req, &j, &opts());
    assert!(done(&out), "{out:?}");
}

/// Third recheck N1: a copy of the target hidden behind 1 MiB of padding in
/// a searched field is an unproven hit; added to the targets as the
/// preview suggests, the purge completes and masks that version.
#[test]
fn an_unproven_searched_field_can_be_a_target() {
    let mut b = mem();
    let x = t("x", "x-secret", "alpha");
    let w = t("w", "w-public", "alpha");
    let mut padded = Vec::new();
    while padded.len() < (1 << 20) - 16 {
        padded.extend_from_slice(&[0x05, 0x04, b'a', b'b', b'c', b'd']);
    }
    padded.extend_from_slice(&cretula::ce::encode(&s("x-secret")).expect("enc"));
    padded.push(0xFF);
    let y = rec_v("t", "y", vec![("name", Value::Bytes(padded)), ("tag", s("beta"))], "y");
    write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w)), ("t", "y", Some(&y))], &["S", "T"], None);
    let (vx, vy) = (x.hash().expect("h"), y.hash().expect("h"));
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", vx)], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    let at: Vec<(&str, &str, &str)> = pv.unproven.iter().map(|p| (p.table.as_str(), p.id.as_str(), p.field.as_str())).collect();
    assert_eq!(at, vec![("t", "y", "name")]);
    let req = request(&b, "P", vec![target("t", "x", vx), target("t", "y", vy)], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("an unproven target does not fail the preview");
    assert!(pv.hits.is_empty() && pv.refusal.is_none(), "{:?} {:?}", pv.hits, pv.refusal);
    let out = purge(&mut b, &req, &j, &opts());
    assert!(done(&out), "{out:?}");
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vy), Some(Repr::Masked), "the padded version is masked");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
}

/// Third recheck N2: a report dimension value from user data equal to an
/// engine code word still hits and still lists its unsalted key.
#[test]
fn a_report_dimension_equal_to_an_engine_code_still_hits() {
    let mut b = mem();
    let x = t("x", "purge", "alpha");
    let w = t("w", "w-public", "alpha");
    let mut rep = Report::new(Op::plain(OpKind::Work, Entry::Commit), h(0x61), "ana", "test:ana", PolicyRoots::default(), h(0x32), h(0x33), h(0x34));
    rep.groups = vec![GroupRow {
        group: GroupKey::new("t", Some(vec![s("purge")])),
        before: 0,
        inserted: 1,
        changed: 0,
        removed: 0,
        moved_in: 0,
        after: 1,
    }];
    let sysrow = report_row(guard::encode_report(&rep).expect("report"), "dims");
    write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w)), ("_reports", &sysrow.id, Some(&sysrow))], &["S", "T"], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    let at: Vec<(&str, &str)> = pv.hits.iter().map(|p| (p.table.as_str(), p.field.as_str())).collect();
    assert_eq!(at, vec![("_reports", "body")], "{:?}", pv.hits);
    assert!(
        pv.unerasable.iter().any(|u| matches!(u, Unerasable::UnsaltedKey { bound: true, .. })),
        "{:?}",
        pv.unerasable
    );
}

/// A target value equal to an engine constant P1 writes itself (`purge`,
/// `maintenance`, the `owner` actor of the claim) purges.
#[test]
fn a_target_equal_to_an_engine_constant_purges() {
    for word in ["purge", "maintenance", "owner"] {
        let mut b = mem();
        let (x, w) = (t("x", word, "alpha"), t("w", "w-public", "alpha"));
        let sysrow = report_row(plain_report(0x51), "r1");
        write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w)), ("_reports", &sysrow.id, Some(&sysrow))], &["S", "T"], None);
        let vx = x.hash().expect("h");
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", "x", vx)], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        assert!(pv.hits.is_empty() && pv.refusal.is_none(), "{word}: hits {:?}, refusal {:?}", pv.hits, pv.refusal);
        let out = purge(&mut b, &req, &j, &opts());
        assert!(done(&out), "{word}: {out:?}");
        assert_eq!(repr(&*b.snapshot().expect("s"), &vx), Some(Repr::Masked), "{word}");
    }
}

/// A target value equal to the acting actor id or to the purge reason is
/// refused, and the refusal names the field and what to change.
#[test]
fn an_output_hit_names_the_field_and_the_remedy() {
    for (word, header, want) in [("alice-ops", "alice-ops", ["field actor", "actor id"]), (REASON, "P", ["field deletes", "reason"])] {
        let mut b = mem();
        let (x, w) = (t("x", word, "alpha"), t("w", "w-public", "alpha"));
        write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "w", Some(&w))], &["S", "T"], None);
        let j = J::new(dims());
        let req = request(&b, header, vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        let refusal = pv.refusal.clone().unwrap_or_default();
        assert!(refusal.contains("purge-output-hit"), "{word}: {refusal}");
        for w in want {
            assert!(refusal.contains(w), "{word}: {refusal}");
        }
        assert!(!refusal.contains(word), "{word}: the refusal must not repeat the value");
        let claim = purge_claim(&req, pv.plan_hash, OWN);
        let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
        assert!(what(&out).starts_with("purge-output-hit") && what(&out).contains(want[0]), "{out:?}");
    }
}

fn header_at(r: &dyn BackendRead, c: &Commit) -> Session {
    let v = leaf(r, "_sessions", &c.session.to_hex()).expect("header row");
    Session::from_record(&Record::decode(&r.object(&v).expect("o").expect("s").bytes).expect("rec")).expect("header")
}

/// `preview_undelete` without a version on a purged record is `Purged`; an
/// earlier unmasked version comes back.
#[test]
fn undelete_after_purge() {
    let mut b = mem();
    let (x0, x1) = (t("x", "x-old", "beta"), t("x", "x-secret", "beta"));
    write(&mut b, "S", &[("t", "x", Some(&x0))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x1))], &[], None);
    let j = J::new(Dims::new());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["name"], BTreeSet::new());
    assert!(done(&purge(&mut b, &req, &j, &opts())));
    assert!(matches!(t4b_common::preview(&b, &t4b_common::request("t", "x", None, 1)), Err(Error::Purged)));
    let back = t4b_common::preview(&b, &t4b_common::request("t", "x", Some(x0.hash().expect("h")), 1)).expect("an earlier version comes back");
    assert_eq!(back.version, x0.hash().expect("h"));
}

// ---------------------------------------------------------------- replay follows the files

fn file_of(table: &str, scope: &str, recs: &[Record]) -> Vec<u8> {
    replay_common::file(table, scope, recs)
}

fn claims_file(claims: &[SignedClaim]) -> (String, Vec<u8>) {
    let sess = claims[0].claim.session;
    let (scope, file) = systables::session_bucket(&sess);
    let recs: Vec<Record> = claims.iter().enumerate().map(|(i, c)| sys(c, &format!("claim{i}"))).collect();
    (format!("db/_claims/{scope}/{file}.vtx"), file_of("_claims", &scope, &recs))
}

fn owner_purge(targets: &[(&str, &str, Hash)], sess: Hash, signer: u8) -> SignedClaim {
    let mut t: Vec<(&str, &str, Hash)> = targets.to_vec();
    t.sort_by(|a, b| (a.0.as_bytes(), a.1.as_bytes(), a.2.0).cmp(&(b.0.as_bytes(), b.1.as_bytes(), b.2.0)));
    let list = Value::List(t.iter().map(|(a, b, c)| Value::List(vec![s(a), s(b), Value::Bytes(c.0.to_vec())])).collect());
    let claim = Claim {
        kind: "purge".to_owned(),
        subject: Subject::Change(h(0x5c)),
        actor: "owner".to_owned(),
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), s(REASON)), ("targets".to_owned(), list)],
        session: sess,
        supersedes: None,
    };
    let msg = claim.signing_message().expect("msg");
    SignedClaim {
        claim,
        sig: Some(sign(signer, &msg)),
    }
}

fn retract_of(target: Hash, sess: Hash, signer: u8) -> SignedClaim {
    let claim = Claim {
        kind: "retract".to_owned(),
        subject: Subject::Claim(target),
        actor: "owner".to_owned(),
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), s("noise"))],
        session: sess,
        supersedes: Some(target),
    };
    let msg = claim.signing_message().expect("msg");
    SignedClaim {
        claim,
        sig: Some(sign(signer, &msg)),
    }
}

fn view() -> TrustView {
    let mut s0 = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![key(OWN)],
        maintainer_keys: vec![key(MNT)],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = s0.signing_message().expect("msg");
    s0.sigs = vec![sign(OWN, &msg)];
    let id0 = s0.id().expect("id");
    let anchor = verify_anchor_chain(&[s0], &id0, None).expect("chain").latest();
    TrustView::new(anchor, &[], h(0x77))
}

/// Facts of `purge_step` for the smoke tests: stamps that count
/// or not, retractions read from the head's `_claims`.
struct Facts {
    view: TrustView,
    counts: bool,
}

impl PurgeFacts for Facts {
    fn hold(&self, claim: &Record) -> Option<OpenHold> {
        let c = SignedClaim::from_record(claim).ok()?;
        let targets = c.claim.purge_targets()?;
        Some(OpenHold {
            purge: c.claim.id().ok()?,
            targets,
            signer: c.sig.as_ref().map(|g| g.key().clone()),
            stamp: GateStamp {
                counts: self.counts,
                reason: (!self.counts).then_some("unsigned"),
                event_ms: 1,
            },
        })
    }

    fn retracts(&self, r: &dyn BackendRead, purge: &Hash) -> Vec<RetractFact> {
        let mut out = Vec::new();
        for ((table, _), v) in replay_common::db_of(r) {
            if table != "_claims" {
                continue;
            }
            let Some(o) = r.object(&v).ok().flatten() else { continue };
            let Ok(rec) = Record::decode(&o.bytes) else { continue };
            let Ok(c) = SignedClaim::from_record(&rec) else { continue };
            if c.claim.retract_target() == Some(*purge) {
                out.push(RetractFact {
                    id: c.claim.id().expect("id"),
                    target: *purge,
                    actor: c.claim.actor.clone(),
                    signer: c.sig.as_ref().map(|g| g.key().clone()),
                    session: c.claim.session,
                    stamp: Some(GateStamp {
                        counts: true,
                        reason: None,
                        event_ms: 1,
                    }),
                });
            }
        }
        out
    }

    fn reverted(&self, _: &dyn BackendRead) -> BTreeSet<Hash> {
        BTreeSet::new()
    }

    fn view(&self) -> &TrustView {
        &self.view
    }
}

fn step_opts<'a>(d: &'a dyn MaskDecision, policy: u8) -> Options<'a> {
    Options {
        purge: Some(&replay::recognize_purge),
        decide: d,
        policy: h(policy),
        ..Options::new(1)
    }
}

/// replay, load, and rebuild never add or remove a leaf for a
/// purge; the leaf follows the dump files.
#[test]
fn replay_follows_the_dump_files_only() {
    let x = t("x", "x-secret", "beta");
    let vx = x.hash().expect("h");
    let mut g = Fake::new(20);
    let p = owner_purge(&[("t", "x", vx)], session("S"), OWN);
    let (pp, pb) = claims_file(std::slice::from_ref(&p));
    let c0 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", std::slice::from_ref(&x)))), (pp.as_str(), Some(pb))]);
    let v = t("v", "v-name", "beta");
    // c0b moves the row to another file: replay reads it again.
    let c0b = g.child(
        Some(&c0),
        T0 + 5,
        &[("db/t/a.vtx", Some(file_of("t", "a", &[v]))), ("db/t/b.vtx", Some(file_of("t", "b", std::slice::from_ref(&x))))],
    );
    let c1 = g.child(Some(&c0b), T0 + 10, &[("db/t/b.vtx", None)]);
    let facts = Facts { view: view(), counts: true };
    let d = StepDecision::new(&facts);
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c0), &step_opts(&d, 0x61)).expect("c0");
    replay::load_git(&mut b, &mut g, &hex(&c0b), &step_opts(&d, 0x61)).expect("c0b: the file is read again");
    {
        let s = b.snapshot().expect("s");
        assert_eq!(leaf(&*s, "t", "x"), Some(vx), "the masked leaf stays on the tree");
        assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "the purge step masks it");
        assert!(replay_common::open_kind(&*s, "PurgeHeld").is_empty(), "a masked leaf is a legal state, nothing pending");
        let items = dump::snapshot_items(&*s, &s.head().db_root).expect("items");
        assert!(items.iter().any(|i| i.hash == vx && matches!(i.body, Body::Masked(_))), "dumped as a masked block");
    }
    replay::load_git(&mut b, &mut g, &hex(&c1), &step_opts(&d, 0x61)).expect("c1");
    assert_eq!(leaf(&*b.snapshot().expect("s"), "t", "x"), None, "the file without the row removes the leaf");
}

// ---------------------------------------------------------------- smoke: the real wiring

/// An open hold released once by a good owner retraction does not open
/// again: not when the retraction stays, not when the same purge comes
/// back. Nothing is masked.
#[test]
fn n48_a_released_hold_never_reopens() {
    let x = t("x", "x-secret", "beta");
    let vx = x.hash().expect("h");
    let sa = session("S");
    let p = owner_purge(&[("t", "x", vx)], sa, OWN);
    let r = retract_of(p.claim.id().expect("id"), session("T"), OWN);
    let data = ("db/t/a.vtx", Some(file_of("t", "a", std::slice::from_ref(&x))));
    let (pp, pb) = claims_file(std::slice::from_ref(&p));
    let (rp, rb) = claims_file(std::slice::from_ref(&r));
    let mut g = Fake::new(20);
    let c0 = g.child(None, T0, &[data.clone(), (pp.as_str(), Some(pb.clone()))]);
    let c1 = g.child(Some(&c0), T0 + 10, &[(rp.as_str(), Some(rb))]);
    let c2 = g.child(Some(&c1), T0 + 20, &[(pp.as_str(), None)]);
    let c3 = g.child(Some(&c2), T0 + 30, &[(pp.as_str(), Some(pb))]);
    let facts = Facts { view: view(), counts: false };
    let d = StepDecision::new(&facts);
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c0), &step_opts(&d, 0x62)).expect("c0");
    assert_eq!(replay_common::open_kind(&*b.snapshot().expect("s"), "PurgeHeld").len(), 1, "an unauthorized purge is held");
    for c in [&c1, &c2, &c3] {
        replay::load_git(&mut b, &mut g, &hex(c), &step_opts(&d, 0x62)).expect("step");
        let s = b.snapshot().expect("s");
        assert!(replay_common::open_kind(&*s, "PurgeHeld").is_empty(), "released once, closed for good");
        assert_eq!(repr(&*s, &vx), Some(Repr::Full), "a release masks nothing");
    }
    assert_eq!(d.closed().get(&p.claim.id().expect("id")), Some(&r.claim.id().expect("id")));
}

/// An authorized purge: a target not stored yet and a target whose hash
/// names another record keep the hold open; the stored target of its own
/// record is masked; the waiting one is masked when it arrives.
#[test]
fn n48_waiting_and_mismatched_targets_keep_the_hold_open() {
    let (x, y, wv) = (t("x", "x-secret", "beta"), t("y", "y-other", "beta"), t("w", "w-later", "beta"));
    let (vx, vy, vw) = (x.hash().expect("h"), y.hash().expect("h"), wv.hash().expect("h"));
    let q = owner_purge(&[("t", "x", vx), ("t", "w", vw)], session("S"), OWN);
    let m = owner_purge(&[("t", "z", vy)], session("T"), OWN);
    let (qp, qb) = claims_file(std::slice::from_ref(&q));
    let (mp, mb) = claims_file(std::slice::from_ref(&m));
    let mut g = Fake::new(20);
    let c0 = g.child(
        None,
        T0,
        &[("db/t/a.vtx", Some(file_of("t", "a", &[x.clone(), y.clone()]))), (qp.as_str(), Some(qb)), (mp.as_str(), Some(mb))],
    );
    let c1 = g.child(Some(&c0), T0 + 10, &[("db/t/b.vtx", Some(file_of("t", "b", std::slice::from_ref(&wv))))]);
    let facts = Facts { view: view(), counts: true };
    let d = StepDecision::new(&facts);
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c0), &step_opts(&d, 0x63)).expect("c0");
    {
        let s = b.snapshot().expect("s");
        assert_eq!(replay_common::open_kind(&*s, "PurgeHeld").len(), 2, "waiting and target-mismatch stay open");
        assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
        assert_eq!(repr(&*s, &vy), Some(Repr::Full), "a mismatched target is not masked");
        assert!(replay::held_versions(&*s).expect("held").contains(&vy), "but it stays hidden while held");
    }
    replay::load_git(&mut b, &mut g, &hex(&c1), &step_opts(&d, 0x63)).expect("c1");
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vw), Some(Repr::Masked), "the waiting target is masked when it arrives");
    assert_eq!(replay_common::open_kind(&*s, "PurgeHeld").len(), 1, "only the mismatched hold is left");
}

// ----------------------------------------------------------------

/// A version an open `PurgeHeld` names is unreadable to replay as to the
/// guard (`Version::Held`): its nonces are not compared, and a hold and a
/// mask give the same roots.
#[test]
fn n56_a_held_version_reads_as_unreadable() {
    let a1 = rec_s("t", "a", &[("name", "one")], "n56");
    let mut a2 = rec_s("t", "a", &[("name", "two")], "n56");
    a2.fields[0].nonce = a1.fields[0].nonce;
    let va1 = a1.hash().expect("h");
    let p = owner_purge(&[("t", "a", va1)], session("S"), OWN);
    let (pp, pb) = claims_file(std::slice::from_ref(&p));
    let mut g = Fake::new(20);
    let c0 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", std::slice::from_ref(&a1)))), (pp.as_str(), Some(pb))]);
    let c1 = g.child(Some(&c0), T0 + 10, &[("db/t/a.vtx", Some(file_of("t", "a", std::slice::from_ref(&a2))))]);
    struct MaskAll;
    impl MaskDecision for MaskAll {
        fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
            MaskVerdict::Mask
        }
    }
    let mut roots = Vec::new();
    for (i, d) in [&HoldAll as &dyn MaskDecision, &MaskAll].into_iter().enumerate() {
        let mut b = mem();
        let o = step_opts(d, 0x64 + u8::try_from(i).expect("i"));
        replay::load_git(&mut b, &mut g, &hex(&c0), &o).expect("c0");
        let rep = replay::load_git(&mut b, &mut g, &hex(&c1), &o).expect("c1");
        let s = b.snapshot().expect("s");
        assert!(replay_common::open_kind(&*s, "NonceMismatch").is_empty(), "held or masked: the nonce is not judged");
        assert!(rep.steps[0].undecidable.iter().any(|(t, id, _)| t == "t" && id == "a"), "{:?}", rep.steps[0].undecidable);
        roots.push(replay_common::data_of(&*s));
    }
    assert_eq!(roots[0], roots[1], "hold and mask give the same data roots");
}

// ---------------------------------------------------------------- dimension fixtures

fn snapshot_state(b: &dyn Backend) -> (Hash, Hash, RewriteState) {
    let s = b.snapshot().expect("s");
    (s.head().commit, s.local_hash().expect("local"), s.local().rewrite.clone())
}

/// Fixture 1: purging the current `tag = alpha` row: `purge-output-hit`; store,
/// pending set, and head unchanged.
#[test]
fn dim_1_purging_the_current_row_is_an_output_hit() {
    let mut b = mem();
    let x = t("x", "x-name", "alpha");
    write(&mut b, "S", &[("t", "x", Some(&x)), ("t", "y", Some(&t("y", "y-name", "beta")))], &["S"], None);
    let before = snapshot_state(&b);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["tag"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.refusal.as_deref().is_some_and(|r| r.contains("purge-output-hit")), "{:?}", pv.refusal);
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
    assert!(what(&out).starts_with("purge-output-hit"), "{out:?}");
    assert_eq!(snapshot_state(&b), before, "nothing written");
    assert_eq!(repr(&*b.snapshot().expect("s"), &x.hash().expect("h")), Some(Repr::Full));
}

fn walk_files(root: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(root).expect("dir") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            walk_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("e8t6-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("tmp");
    p
}

/// Fixture 2: change `tag` first, then purge the old version: no byte of `alpha`
/// (nor its normal form) in this report, the P1 commit, the claim, or any
/// dumped file.
#[test]
fn dim_2_change_then_purge_leaves_no_alpha() {
    let mut b = mem();
    let (x1, x2) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"));
    write(&mut b, "S", &[("t", "x", Some(&x1))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x2))], &[], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], BTreeSet::new());
    let out = purge(&mut b, &req, &j, &opts());
    assert!(done(&out), "{out:?}");
    let s = b.snapshot().expect("s");
    let c = p1_commit(&*s);
    let report_v = leaf(&*s, "_reports", &c.impact.expect("impact").to_hex()).expect("report");
    let mut blobs: Vec<Vec<u8>> = vec![
        c.encode().expect("commit"),
        s.object(&report_v).expect("o").expect("r").bytes.into_owned(),
        guard::encode_report(&report_of(&*s, &c)).expect("body"),
    ];
    for ((table, _), v) in replay_common::db_of(&*s) {
        if table == "_claims" {
            blobs.push(s.object(&v).expect("o").expect("claim").bytes.into_owned());
        }
    }
    drop(s);
    let root = tmp("dim2");
    replay::dump_store(&mut b, &root, &Layout::new().with_default(Partition::Single)).expect("dump");
    let mut files = Vec::new();
    walk_files(&root, &mut files);
    assert!(!files.is_empty());
    for f in &files {
        blobs.push(std::fs::read(f).expect("read"));
    }
    for (i, bl) in blobs.iter().enumerate() {
        assert!(!contains(bl, b"alpha"), "blob {i} holds alpha");
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn old_report_alpha() -> Vec<u8> {
    let alpha = GroupKey::new("t", Some(vec![s("alpha")]));
    let beta = GroupKey::new("t", Some(vec![s("beta")]));
    let mut r = Report::new(Op::plain(OpKind::Work, Entry::Commit), session("T"), "T", "test:T", PolicyRoots::default(), h(0x32), h(0x33), h(0x34));
    r.groups = vec![
        GroupRow {
            group: alpha,
            before: 1,
            inserted: 0,
            changed: 1,
            removed: 0,
            moved_in: 0,
            after: 0,
        },
        GroupRow {
            group: beta,
            before: 0,
            inserted: 0,
            changed: 0,
            removed: 0,
            moved_in: 1,
            after: 1,
        },
    ];
    r.reasons = vec![ReasonRow {
        instance: ReasonInstance::new("a2-group-zeroed", Some("t"), Some(vec![s("alpha")]), None).expect("instance"),
        raw: Severity::High,
        waived: Severity::High,
        effective: Severity::High,
        count: 1,
        samples: vec![],
    }];
    guard::encode_report(&r).expect("old report")
}

/// Fixtures 3 and 4: the report the change made still has `alpha`: the preview
/// lists it as a hit, and lists the confirmation citing it and the unsalted
/// reason and bound keys (they sit in pending keys and confirmations). As
/// a target it is masked whole; its `_reports` leaf and hash stay, and the
/// commit carrying it as `impact` still passes the publish check.
#[test]
fn dim_3_4_an_old_report_is_a_hit_and_its_digests_are_unerasable() {
    let mut b = mem();
    let (x1, x2) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"));
    write(&mut b, "S", &[("t", "x", Some(&x1))], &["S", "T"], None);
    let body = old_report_alpha();
    let rh = guard::report_hash(&body);
    let row = report_row(body, "old");
    let confirm = SignedClaim {
        claim: Claim {
            kind: "confirm".to_owned(),
            subject: Subject::Change(h(0x44)),
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: vec![("report_hash_seen".to_owned(), Value::Bytes(rh.0.to_vec()))],
            session: session("T"),
            supersedes: None,
        },
        sig: None,
    };
    let crec = sys(&confirm, "confirm");
    write(&mut b, "T", &[("t", "x", Some(&x2)), ("_reports", &row.id, Some(&row)), ("_claims", &crec.id, Some(&crec))], &[], Some(rh));
    let changed_at = b.snapshot().expect("s").head().commit;
    let vrow = row.hash().expect("h");
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.hits.iter().any(|p| p.version == vrow && p.table == "_reports"), "the old report is a hit: {:?}", pv.hits);
    let reason_key = ReasonInstance::new("a2-group-zeroed", Some("t"), Some(vec![s("alpha")]), None).expect("i").key().expect("key");
    let bound = guard::bound_key(Some(&GroupKey::new("t", Some(vec![s("alpha")]))), Metric::Changed).expect("bound");
    for want in [
        Unerasable::Confirmation {
            claim: confirm.claim.id().expect("id"),
            report: rh,
        },
        Unerasable::UnsaltedKey {
            report: rh,
            key: reason_key,
            bound: false,
        },
        Unerasable::UnsaltedKey {
            report: rh,
            key: bound,
            bound: true,
        },
    ] {
        assert!(pv.unerasable.contains(&want), "missing {want:?} in {:?}", pv.unerasable);
    }
    // Not listed yet: P1 refuses.
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    assert!(what(&apply(&mut b, &req, &pv, &claim, &j, &opts())).contains("neither targets nor kept"));
    // As a target: masked whole, leaf and hash unchanged.
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h")), target("_reports", &row.id, vrow)], &["tag"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
    assert!(pv.unerasable.iter().any(|u| matches!(u, Unerasable::UnsaltedKey { key, .. } if *key == reason_key)), "still listed as a target");
    let out = purge(&mut b, &req, &j, &opts());
    assert!(done(&out), "{out:?}");
    let s = b.snapshot().expect("s");
    assert_eq!(leaf(&*s, "_reports", &row.id), Some(vrow));
    assert_eq!(repr(&*s, &vrow), Some(Repr::Masked));
    let with_impact = commit::read_commit(&*s, &changed_at).expect("c");
    assert!(commit::verify_commit(&*s, &with_impact, false).is_ok(), "a masked impact report still passes the key check");
}

fn delete_report(r: &dyn BackendRead, id: &str) -> Report {
    let v = leaf(r, "t", id).expect("leaf");
    let rec = Record::decode(&r.object(&v).expect("o").expect("s").bytes).expect("rec");
    let mut base = Snapshot::new();
    base.insert(("t".to_owned(), id.to_owned()), Version::Full(rec));
    let hdr = headers::header_record("D");
    let ops = vec![
        WriteOp::Insert(("_sessions".to_owned(), hdr.id.clone()), Version::Full(hdr)),
        WriteOp::Delete(("t".to_owned(), id.to_owned())),
    ];
    let m = guard::materialize(&base, &ops, Committer::Local(session("D"))).expect("m");
    let mut rep = Report::new(Op::plain(OpKind::Work, Entry::Commit), session("D"), "D", "test:D", PolicyRoots::default(), h(1), m.change_digest().expect("d"), h(2));
    rep.groups = m.groups(&base, &dims()).expect("groups");
    rep
}

/// Fixtures 5 and 6: while the purge waits for its rewrite: deleting another
/// `tag = alpha` row is `purge-target-reintroduced` (the value is only in
/// this new report, no stored report has it), writing the value or its
/// nonce again is too; after `--resume` the delete passes.
#[test]
fn dim_5_6_the_gate_while_the_rewrite_waits() {
    let mut b = mem();
    let (x1, x2, z) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"), t("z", "z-name", "alpha"));
    write(&mut b, "S", &[("t", "x", Some(&x1)), ("t", "z", Some(&z))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x2))], &[], None);
    let vz = z.hash().expect("h");
    let keep: BTreeSet<Position> = [Position {
        table: "t".into(),
        id: "z".into(),
        version: vz,
        field: "tag".into(),
    }]
    .into();
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], keep);
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert_eq!(pv.kept.len(), 1, "z keeps alpha by the owner's keep list");
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions {
        fail_at: Some(&stop),
        ..opts()
    };
    let out = purge(&mut b, &req, &j, &o);
    assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{out:?}");
    {
        let s = b.snapshot().expect("s");
        assert!(matches!(s.local().rewrite, RewriteState::Masked { .. }));
        let stored_alpha = replay_common::db_of(&*s).into_iter().filter(|((t, _), _)| t == "_reports").any(|(_, v)| {
            s.object(&v).expect("o").is_some_and(|o| o.repr == Repr::Full && contains(&o.bytes, b"alpha"))
        });
        assert!(!stored_alpha, "no stored report has alpha: only the new one would");
        let rep = delete_report(&*s, "z");
        let gate = trash::erase_gate(&*s, &[], Some(&rep));
        assert!(what(&gate).starts_with("purge-target-reintroduced"), "{gate:?}");
        let again = t("q", "q-name", "alpha");
        assert!(what(&trash::erase_gate(&*s, &[again], None)).starts_with("purge-target-reintroduced"));
        let mut same_nonce = t("q", "q-name", "gamma");
        same_nonce.fields[1].nonce = x1.fields[1].nonce;
        assert!(what(&trash::erase_gate(&*s, &[same_nonce], None)).starts_with("purge-target-reintroduced"), "a target nonce is a hit");
        assert!(trash::erase_gate(&*s, &[t("q", "q-name", "delta")], None).is_ok());
    }
    let resumed = trash::purge_resume(&mut b, &opts());
    assert!(done(&resumed), "{resumed:?}");
    let s = b.snapshot().expect("s");
    assert!(trash::erase_gate(&*s, &[], Some(&delete_report(&*s, "z"))).is_ok(), "after --resume the delete passes");
}

/// Undelete is a local write: while the rewrite waits, bringing back a
/// version that holds a target value is `purge-target-reintroduced`;
/// after `--resume` it lands.
#[test]
fn undelete_is_gated_while_the_rewrite_waits() {
    let mut b = MemBackend::new(history::engine_config([0x87; 16], Hash::ZERO)).expect("mem");
    let (x1, x2, z) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"), t("z", "z-name", "alpha"));
    write(&mut b, "S", &[("t", "x", Some(&x1)), ("t", "z", Some(&z))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x2)), ("t", "z", None)], &[], None);
    let keep: BTreeSet<Position> = [Position {
        table: "t".into(),
        id: "z".into(),
        version: z.hash().expect("h"),
        field: "tag".into(),
    }]
    .into();
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], keep);
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let undelete = |b: &mut MemBackend| {
        let req = t4b_common::request("t", "z", None, 1);
        let rep = t4b_common::preview(&*b, &req)?;
        t4b_common::apply(b, &req, &t4b_common::intent(&rep), T0 * 1000 + 9_000_000)
    };
    let before = snapshot_state(&b);
    let r = undelete(&mut b);
    assert!(what(&r).starts_with("purge-target-reintroduced"), "{r:?}");
    assert_eq!(snapshot_state(&b), before);
    assert!(done(&trash::purge_resume(&mut b, &opts())));
    let after = undelete(&mut b);
    assert!(after.is_ok(), "after --resume the undelete lands: {after:?}");
    assert_eq!(leaf(&*b.snapshot().expect("s"), "t", "z"), Some(z.hash().expect("h")));
}

/// The new header of an undelete is scanned too: a target value in it is a
/// reintroduction while the rewrite waits, though the restored record is
/// clean.
#[test]
fn undelete_header_is_scanned_while_the_rewrite_waits() {
    let mut b = MemBackend::new(history::engine_config([0x88; 16], Hash::ZERO)).expect("mem");
    let (x1, x2, z) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"), t("z", "z-name", "omega"));
    write(&mut b, "S", &[("t", "x", Some(&x1)), ("t", "z", Some(&z))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x2)), ("t", "z", None)], &[], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], BTreeSet::new());
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let undelete = |b: &mut MemBackend, tool: &str| {
        let req = t4b_common::request_with("t", "z", None, 1, |h| h.tool = tool.to_owned());
        let rep = t4b_common::preview(&*b, &req)?;
        t4b_common::apply(b, &req, &t4b_common::intent(&rep), T0 * 1000 + 9_000_000)
    };
    let before = snapshot_state(&b);
    let r = undelete(&mut b, "alpha");
    assert!(what(&r).starts_with("purge-target-reintroduced"), "{r:?}");
    assert_eq!(snapshot_state(&b), before);
    let clean = undelete(&mut b, "other-tool");
    assert!(clean.is_ok(), "a clean header and record land while the rewrite waits: {clean:?}");
}

/// "A secret" through Git lands in the `Null` group; no report body holds
/// the string (`GuardRejected` is J1's, not recorded here).
#[test]
fn a_git_value_outside_the_dimension_codes_is_the_null_group() {
    let sec = t("s", "s-name", "A secret");
    let mut g = Fake::new(20);
    let c0 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", std::slice::from_ref(&sec))))]);
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c0), &Options::new(1)).expect("load");
    let rep = delete_report(&*b.snapshot().expect("s"), "s");
    let of_t: Vec<_> = rep.groups.iter().filter(|g| g.group.table == "t").map(|g| g.group.dims.clone()).collect();
    assert_eq!(of_t, vec![Some(vec![Value::Null])]);
    let body = guard::encode_report(&rep).expect("body");
    assert!(!contains(&body, b"A secret") && !contains(&body, b"a secret"));
}

// ---------------------------------------------------------------- control rows

/// A control version in force (a `0x02` leaf of the fixture) is refused
/// `purge-active-control [table, Null, id]`, even when it is no longer the
/// raw head; a newer candidate that is not in force can be purged.
#[test]
fn an_active_control_version_is_refused() {
    let mut b = mem();
    let (c1, c2) = (rec_s("_schema", "notes", &[("profile", "prose")], "c"), rec_s("_schema", "notes", &[("profile", "code")], "c"));
    write(&mut b, "S", &[("_schema", "notes", Some(&c1))], &["S", "T"], None);
    write(&mut b, "T", &[("_schema", "notes", Some(&c2))], &[], None);
    let (v1, v2) = (c1.hash().expect("h"), c2.hash().expect("h"));
    let mut j = J::new(Dims::new());
    j.controls = [v1].into();
    let before = j.controls.clone();
    let req = request(&b, "P", vec![target("_schema", "notes", v1)], &["profile"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert_eq!(pv.refusal.as_deref(), Some("invalid: purge-active-control: List([Str(\"_schema\"), Null, Str(\"notes\")])"));
    assert_eq!(j.controls, before, "the fixture's 0x02 leaf is unchanged");
    let req = request(&b, "P", vec![target("_schema", "notes", v2)], &["profile"], BTreeSet::new());
    assert_eq!(trash::preview_purge(&b, &req, &j).expect("preview").refusal, None, "a candidate not in force can be purged");
}

// ---------------------------------------------------------------- state machine and resume points

fn replayed_log(vfs: &MemVfs) -> (Fake, Vec<u8>, Record) {
    let x = t("x", "x-secret", "beta");
    let mut g = Fake::new(20);
    let c0 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", &[x.clone(), t("y", "y-name", "beta")])))]);
    let mut b = log_create(vfs);
    replay::load_git(&mut b, &mut g, &hex(&c0), &Options::new(1)).expect("load");
    (g, c0, x)
}

fn x_request(b: &dyn Backend, x: &Record) -> PurgeRequest {
    request(b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new())
}

fn count_purge_claims(r: &dyn BackendRead) -> usize {
    replay_common::db_of(r).keys().filter(|(t, _)| t == "_claims").count()
}

/// `Masked` resumes from step 5; `Rewriting` drops the unfinished new file
/// first. The same request again after a failure finishes it without a
/// second P1, and after `Done` it writes nothing new.
#[test]
fn resume_points_and_no_second_result() {
    for point in [PurgePoint::AfterP1, PurgePoint::AfterRewriting] {
        let vfs = MemVfs::new();
        let (_, _, x) = replayed_log(&vfs);
        let mut b = log_open(&vfs);
        let j = J::new(Dims::new());
        let req = x_request(&b, &x);
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        let claim = purge_claim(&req, pv.plan_hash, OWN);
        let stop = move |p: PurgePoint| if p == point { Err(Error::invalid("power cut")) } else { Ok(()) };
        let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
        let out = apply(&mut b, &req, &pv, &claim, &j, &o);
        assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { reason: PendingReason::Rewrite(_) })), "{out:?}");
        let (purge_id, head) = {
            let s = b.snapshot().expect("s");
            let pid = match &s.local().rewrite {
                RewriteState::Masked { purge_id, .. } => {
                    assert_eq!(point, PurgePoint::AfterP1);
                    *purge_id
                }
                RewriteState::Rewriting { purge_id, .. } => {
                    assert_eq!(point, PurgePoint::AfterRewriting);
                    *purge_id
                }
                RewriteState::None => panic!("no purge state"),
            };
            assert!(s.object(&pid).expect("o").is_some(), "the credential is in the old file");
            (pid, s.head().commit)
        };
        drop(b);
        let pending = dir().join(format!("{NAME}.rewrite-pending"));
        if point == PurgePoint::AfterRewriting {
            let f = vfs.open(&pending, OpenMode::CreateNew).expect("pending");
            f.write_at(b"half a new file", 0).expect("write");
        }
        let mut b = log_open(&vfs);
        let generation = b.meta().generation;
        let again = apply(&mut b, &req, &pv, &claim, &j, &opts());
        assert!(done(&again), "{point:?}: {again:?}");
        let s = b.snapshot().expect("s");
        assert_eq!(s.head().commit, head, "{point:?}: no second P1");
        assert_eq!(count_purge_claims(&*s), 1);
        assert_eq!(s.local().rewrite, RewriteState::None);
        assert!(s.object(&purge_id).expect("o").is_none(), "the new file has no credential");
        assert_eq!(b.meta().generation, generation + 1);
        assert!(!vfs.paths().contains(&pending), "the unfinished file is gone");
        drop(s);
        let third = apply(&mut b, &req, &pv, &claim, &j, &opts());
        // The head is P1's now: the base is judged first.
        assert!(matches!(third, Err(Error::Stale)), "after Done the same request writes nothing: {third:?}");
        assert_eq!(b.snapshot().expect("s").head().commit, head);
    }
}

/// A value inserted after P1 with a new nonce, by a path that skipped the
/// gate, keeps the purge from `Done`.
#[test]
fn a_value_written_after_p1_is_not_done() {
    let mut b = mem();
    let x = t("x", "x-secret", "beta");
    write(&mut b, "S", &[("t", "x", Some(&x))], &["S", "T"], None);
    let j = J::new(Dims::new());
    let req = x_request(&b, &x);
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let mut copy = t("q", "x-secret", "beta");
    copy.fields[0].nonce = nonce_of("fresh");
    write(&mut b, "T", &[("t", "q", Some(&copy))], &[], None);
    let out = trash::purge_resume(&mut b, &opts());
    match out {
        Ok(PurgeOutcome::MaskedPendingRewrite {
            reason: PendingReason::NewHits(hits),
        }) => assert_eq!(hits.iter().map(|p| (p.id.as_str(), p.field.as_str())).collect::<Vec<_>>(), vec![("q", "name")]),
        other => panic!("not refused: {other:?}"),
    }
    assert!(matches!(b.snapshot().expect("s").local().rewrite, RewriteState::Masked { .. }));
}

/// Without the credential of the plan in progress, resume is an error,
/// never `Done`.
#[test]
fn resume_without_the_credential_is_never_done() {
    for (n, forge) in [(0u8, false), (1, true)] {
        let mut b = mem();
        write(&mut b, "S", &[("t", "x", Some(&t("x", "x", "beta")))], &["S"], None);
        {
            let mut m = b.maintain().expect("m");
            let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
            let pid = if forge {
                let other = cretula::guard::erase::ScanCredential::new(h(0x99), [7; 32], &[], &[], BTreeSet::new()).expect("cred");
                txn.put_object(ObjKind::BLOB, &other.encode().expect("enc")).expect("put")
            } else {
                h(0x42)
            };
            txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: pid, plan_hash: h(0x98) })).expect("state");
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
        let out = trash::purge_resume(&mut b, &opts());
        assert!(matches!(out, Err(Error::Corrupt { .. })), "{n}: {out:?}");
        assert!(matches!(b.snapshot().expect("s").local().rewrite, RewriteState::Masked { .. }));
        assert!(matches!(trash::erase_gate(&*b.snapshot().expect("s"), &[], None), Err(Error::Corrupt { .. })), "the gate fails closed");
    }
}

// ---------------------------------------------------------------- the four entrances

fn compact(b: &mut dyn Backend) -> Result<()> {
    let plan = {
        let s = b.snapshot()?;
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash()?,
            keep: cretula::storage::reachable(&*s, &replay::WALKER)?,
        }
    };
    let mut m = b.maintain()?;
    m.rewrite(&plan, &replay::WALKER).map(|_| ())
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

/// `load_git`, compaction, `rebuild_from_git`, and another purge are all
/// `PurgePending` in `Masked` and in `Rewriting`; the old file keeps its
/// bytes. After `--resume` they run again.
#[test]
fn the_four_entrances_wait_in_masked_and_rewriting() {
    let vfs = MemVfs::new();
    let (mut g, c0, x) = replayed_log(&vfs);
    let mut b = log_open(&vfs);
    let j = J::new(Dims::new());
    let req = x_request(&b, &x);
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let y = leaf(&*b.snapshot().expect("s"), "t", "y").expect("y");
    let other = request(&b, "Q", vec![target("t", "y", y)], &["name"], BTreeSet::new());
    let c1 = g.child(Some(&c0), T0 + 10, &[("db/t/b.vtx", Some(file_of("t", "b", &[t("v", "v", "beta")])))]);
    for state in ["Masked", "Rewriting"] {
        if state == "Rewriting" {
            let stop2 = |p: PurgePoint| if p == PurgePoint::AfterRewriting { Err(Error::invalid("stop")) } else { Ok(()) };
            let o2 = PurgeOptions { fail_at: Some(&stop2), ..opts() };
            assert!(matches!(trash::purge_resume(&mut b, &o2), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
            assert!(matches!(b.snapshot().expect("s").local().rewrite, RewriteState::Rewriting { .. }));
        }
        let vlog = dir().join(format!("{NAME}.vlog"));
        let before = vfs.contents(&vlog);
        let r1 = replay::load_git(&mut b, &mut g, &hex(&c1), &Options::new(1));
        assert!(matches!(r1, Err(Error::PurgePending)), "{state}: load_git {r1:?}");
        let r2 = compact(&mut b);
        assert!(matches!(r2, Err(Error::PurgePending)), "{state}: compact {r2:?}");
        let r4 = trash::preview_purge(&b, &other, &j);
        assert!(matches!(r4, Err(Error::PurgePending)), "{state}: another purge {r4:?}");
        let claim = purge_claim(&other, h(0x5a), OWN);
        let r5 = apply_at(&mut b, &other, &h(0x5a), None, &claim, &j, &opts());
        assert!(matches!(r5, Err(Error::PurgePending)), "{state}: another purge apply {r5:?}");
        drop(b);
        let r3 = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&c0), &RebuildOptions::new(Options::new(1)));
        assert!(matches!(r3, Err(Error::PurgePending)), "{state}: rebuild {r3:?}");
        assert_eq!(vfs.contents(&vlog), before, "{state}: the old file keeps its bytes");
        assert_eq!(vfs.paths().iter().filter(|p| p.extension().is_some_and(|e| e == "vlog")).count(), 1, "{state}: no temporary store");
        b = log_open(&vfs);
    }
    assert!(done(&trash::purge_resume(&mut b, &opts())));
    assert!(compact(&mut b).is_ok(), "compaction runs again after --resume");
}

/// The second purge check of `rebuild_from_git`, inside the maintenance
/// session: the sync point lets the first check pass and starts a purge
/// (`Masked`, then `Rewriting`) before the view is taken.
#[test]
fn rebuild_checks_again_at_the_sync_point() {
    for rewriting in [false, true] {
        let vfs = MemVfs::new();
        let (mut g, c0, _) = replayed_log(&vfs);
        let vlog = dir().join(format!("{NAME}.vlog"));
        let seen: RefCell<Option<Vec<u8>>> = RefCell::new(None);
        let start = |b: &mut dyn Backend| {
            let meta = b.meta();
            let mut m = b.maintain().expect("m");
            {
                let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
                txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id: h(1), plan_hash: h(2) })).expect("masked");
                let hd = txn.head();
                txn.commit(hd, Durability::Full).expect("commit");
            }
            if rewriting {
                let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
                let source = RewriteSource {
                    store_uuid: meta.store_uuid,
                    generation: meta.generation,
                    txn: txn.head().txn,
                };
                txn.set_local(LocalChange::SetRewrite(RewriteState::Rewriting {
                    purge_id: h(1),
                    pending_file: "x".into(),
                    source,
                }))
                .expect("rewriting");
                let hd = txn.head();
                txn.commit(hd, Durability::Full).expect("commit");
            }
            drop(m);
            *seen.borrow_mut() = vfs.contents(&vlog);
        };
        let ro = RebuildOptions {
            before_view: Some(&start),
            ..RebuildOptions::new(Options::new(1))
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&c0), &ro);
        assert!(matches!(out, Err(Error::PurgePending)), "rewriting={rewriting}: {out:?}");
        assert_eq!(vfs.contents(&vlog), *seen.borrow(), "the old file keeps its bytes after the sync point");
        assert_eq!(vfs.paths().iter().filter(|p| p.extension().is_some_and(|e| e == "vlog")).count(), 1, "no temporary store");
    }
}

/// P1 puts the targets in the erased root: a rebuild from Git, whose
/// history still holds the full text, keeps them masked.
#[test]
fn a_rebuild_after_the_purge_keeps_the_target_masked() {
    let vfs = MemVfs::new();
    let (mut g, c0, x) = replayed_log(&vfs);
    let vx = x.hash().expect("h");
    {
        let mut b = log_open(&vfs);
        let j = J::new(Dims::new());
        let req = x_request(&b, &x);
        assert!(done(&purge(&mut b, &req, &j, &opts())));
    }
    let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&c0), &RebuildOptions::new(Options::new(1)));
    assert!(out.is_ok(), "{out:?}");
    let b = log_open(&vfs);
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "the rebuilt store holds the target masked");
    let full_x = s.object(&vx).expect("o").is_some_and(|o| o.repr == Repr::Full);
    assert!(!full_x);
}

/// a configuration without the pending rule never rebuilds, and no
/// file changes.
#[test]
fn rebuild_without_the_pending_rule_is_invalid() {
    let vfs = MemVfs::new();
    let (mut g, c0, _) = replayed_log(&vfs);
    let before = files(&vfs);
    let bare = history::engine_config([0x86; 16], Hash::ZERO);
    assert!(bare.pending.is_none());
    let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &bare, &mut g, &hex(&c0), &RebuildOptions::new(Options::new(1)));
    assert!(matches!(out, Err(Error::Invalid { .. })), "{out:?}");
    assert_eq!(files(&vfs), before);
}

/// After P1 the erased root
/// holds the targets; a bare `SetPending` there is `Invalid`.
#[test]
fn maintenance_cannot_drop_the_erased_root() {
    for log in [false, true] {
        let vfs = MemVfs::new();
        let mut b: Box<dyn Backend> = if log {
            Box::new(log_create(&vfs))
        } else {
            Box::new(mem())
        };
        let x = t("x", "x-secret", "beta");
        write(&mut *b, "S", &[("t", "x", Some(&x))], &["S"], None);
        let j = J::new(Dims::new());
        let req = x_request(&*b, &x);
        assert!(done(&purge(&mut *b, &req, &j, &opts())));
        assert!(rebuild::erased_versions(&*b.snapshot().expect("s")).expect("erased").contains(&x.hash().expect("h")));
        let mut m = b.maintain().expect("m");
        let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
        let r = txn.set_local(LocalChange::SetPending(None));
        assert!(matches!(r, Err(Error::Invalid { .. })), "log={log}: {r:?}");
    }
}

/// The owner's single signature is required: another key, or no key, is
/// refused before anything is written.
#[test]
fn only_an_owner_single_signature_authorizes() {
    let mut b = mem();
    let x = t("x", "x-secret", "beta");
    write(&mut b, "S", &[("t", "x", Some(&x))], &["S"], None);
    let j = J::new(Dims::new());
    let req = x_request(&b, &x);
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    let before = snapshot_state(&b);
    let stranger = purge_claim(&req, pv.plan_hash, STRANGER);
    assert!(what(&apply(&mut b, &req, &pv, &stranger, &j, &opts())).contains("owner key"));
    let mut unsigned = purge_claim(&req, pv.plan_hash, OWN);
    unsigned.sig = None;
    assert!(what(&apply(&mut b, &req, &pv, &unsigned, &j, &opts())).contains("single signature"));
    let wrong_plan = purge_claim(&req, h(0x13), OWN);
    assert!(what(&apply(&mut b, &req, &pv, &wrong_plan, &j, &opts())).contains("does not sign this plan"));
    assert_eq!(snapshot_state(&b), before);
}

// ---------------------------------------------------------------- return of: P1's own writes

fn rec_v(table: &str, id: &str, fields: Vec<(&str, Value)>, salt: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .enumerate()
            .map(|(i, (n, v))| Field {
                name: n.to_owned(),
                nonce: nonce_of(&format!("{salt}/{id}/{n}/{i}")),
                value: v,
            })
            .collect(),
    }
}

fn state_of(b: &dyn Backend) -> RewriteState {
    b.snapshot().expect("s").local().rewrite.clone()
}

/// The record id equals the searched value. The id
/// sits in the claim's targets, the report samples, and the header's
/// `deletes` as a key position; the purge finishes, as a head leaf and as
/// a history version.
#[test]
fn return_an_id_equal_to_the_value_finishes() {
    let id = "jo@example.test";
    for history in [false, true] {
        let mut b = mem();
        let v1 = rec_v("t", id, vec![("name", s(id)), ("tag", s("beta"))], "id");
        write(&mut b, "S", &[("t", id, Some(&v1))], &["S", "T"], None);
        if history {
            let v2 = rec_v("t", id, vec![("name", s("someone")), ("tag", s("beta"))], "id2");
            write(&mut b, "T", &[("t", id, Some(&v2))], &[], None);
        }
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", id, v1.hash().expect("h"))], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        assert!(pv.unerasable.iter().any(|u| matches!(u, Unerasable::Key { id: i, .. } if i == id)), "{:?}", pv.unerasable);
        assert!(pv.hits.is_empty() && pv.refusal.is_none(), "history={history}: {pv:?}");
        let claim = purge_claim(&req, pv.plan_hash, OWN);
        let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
        assert!(done(&out), "history={history}: {out:?}");
        assert_eq!(state_of(&b), RewriteState::None);
        assert_eq!(repr(&*b.snapshot().expect("s"), &v1.hash().expect("h")), Some(Repr::Masked));
    }
}

/// The key-position exemption is for system tables only: when the target
/// id equals the value, the same text in another user record is still a
/// hit.
#[test]
fn return_a_key_text_in_a_user_record_still_hits() {
    let id = "jo@example.test";
    let mut b = mem();
    let v1 = rec_v("t", id, vec![("name", s(id)), ("tag", s("beta"))], "id");
    let other = rec_v("u", "y", vec![("note", s(id)), ("tag", s("beta"))], "other");
    write(&mut b, "S", &[("t", id, Some(&v1)), ("u", "y", Some(&other))], &["S", "T"], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", id, v1.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.unerasable.iter().any(|u| matches!(u, Unerasable::Key { id: i, .. } if i == id)), "{:?}", pv.unerasable);
    assert!(
        pv.hits.iter().any(|p| p.table == "u" && p.id == "y" && p.field == "note"),
        "the user record's copy is a hit: {:?}",
        pv.hits
    );
}

/// A small Int value equals what P1 writes itself
/// (the header's `started_ms`, report counts). Keeping the old headers
/// does not help; the preview refuses `purge-output-hit` and apply writes
/// nothing.
#[test]
fn return_a_small_int_value_is_refused_in_the_preview() {
    let mut b = mem();
    let v1 = rec_v("t", "x", vec![("age", Value::Int(1)), ("tag", s("beta"))], "int");
    write(&mut b, "S", &[("t", "x", Some(&v1))], &["S", "T"], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", v1.hash().expect("h"))], &["age"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(!pv.hits.is_empty(), "the old headers' started_ms hit");
    let keep: BTreeSet<Position> = pv.hits.iter().cloned().collect();
    let req = request(&b, "P", vec![target("t", "x", v1.hash().expect("h"))], &["age"], keep);
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
    assert!(pv.refusal.as_deref().is_some_and(|r| r.contains("purge-output-hit")), "{:?}", pv.refusal);
    let before = snapshot_state(&b);
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
    assert!(what(&out).starts_with("purge-output-hit"), "{out:?}");
    assert_eq!(snapshot_state(&b), before, "nothing written");
}

/// Property: whatever the target value (Int, Bool, short string, a record
/// id), a purge either is refused before anything is written or, once P1
/// landed, reaches `Done` through `--resume`.
#[test]
fn return_every_landed_purge_reaches_done() {
    let mut rng = cretula::rand::SplitMix64::new(0x7e86);
    let ids = ["a", "b", "x1", "jo@example.test"];
    let (mut landed, mut refused) = (0, 0);
    for round in 0..48u64 {
        let mut b = mem();
        let mut recs = Vec::new();
        for (n, id) in ids.iter().enumerate() {
            let value = match rng.next_below(7) {
                0 => Value::Int(i64::try_from(rng.next_below(3)).expect("i")),
                1 => Value::Bool(rng.next_below(2) == 1),
                2 => s(["a", "b", "x"][usize::try_from(rng.next_below(3)).expect("i")]),
                3 => s(id),
                4 => s(ids[usize::try_from(rng.next_below(4)).expect("i")]),
                5 => Value::Int(1),
                _ => s(&format!("v{round}-{n}")),
            };
            recs.push(rec_v("t", id, vec![("name", value), ("tag", s(["alpha", "beta"][n % 2]))], &format!("p{round}")));
        }
        let edits: Vec<(&str, &str, Option<&Record>)> = recs.iter().map(|r| ("t", r.id.as_str(), Some(r))).collect();
        write(&mut b, "S", &edits, &["S", "T"], None);
        let pick = usize::try_from(rng.next_below(4)).expect("i");
        let victim = recs[pick].clone();
        if rng.next_below(2) == 1 {
            let newer = rec_v("t", &victim.id, vec![("name", s(&format!("new{round}"))), ("tag", s("beta"))], &format!("q{round}"));
            write(&mut b, "T", &[("t", &victim.id.clone(), Some(&newer))], &[], None);
        }
        let j = J::new(dims());
        let tg = vec![target("t", &victim.id, victim.hash().expect("h"))];
        let req = request(&b, "P", tg.clone(), &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        let req = request(&b, "P", tg, &["name"], pv.hits.iter().cloned().collect());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        let before = snapshot_state(&b);
        let claim = purge_claim(&req, pv.plan_hash, OWN);
        let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
        let o = PurgeOptions {
            fail_at: if round % 2 == 0 { Some(&stop) } else { None },
            ..opts()
        };
        match apply(&mut b, &req, &pv, &claim, &j, &o) {
            Err(e) => {
                refused += 1;
                assert_eq!(snapshot_state(&b), before, "round {round}: refused but written ({e:?})");
            }
            Ok(PurgeOutcome::Done { .. }) => landed += 1,
            Ok(PurgeOutcome::MaskedPendingRewrite { reason }) => {
                assert!(matches!(reason, PendingReason::Rewrite(_)), "round {round}: P1 found its own writes: {reason:?}");
                let resumed = trash::purge_resume(&mut b, &opts());
                assert!(done(&resumed), "round {round}: {resumed:?}");
                landed += 1;
            }
        }
        if pv.refusal.is_some() {
            assert_eq!(snapshot_state(&b), before, "round {round}: a refused preview never lands");
        }
    }
    assert!(landed >= 10 && refused >= 3, "landed {landed}, refused {refused}");
}

// ---------------------------------------------------------------- the gate reads keys 14 and 17 and the normal form

/// While the rewrite waits: a dimension value only in key 14 (drift
/// groups) or only in key 17 (a reason object) is reintroduced; so is a
/// value whose text differs but whose `text::normalize` form is a target's.
#[test]
fn return_the_gate_reads_keys_14_17_and_the_normal_form() {
    let mut b = mem();
    let (x1, x2) = (t("x", "x-name", "alpha"), t("x", "x-name", "beta"));
    write(&mut b, "S", &[("t", "x", Some(&x1))], &["S", "T"], None);
    write(&mut b, "T", &[("t", "x", Some(&x2))], &[], None);
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x1.hash().expect("h"))], &["tag"], BTreeSet::new());
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let s = b.snapshot().expect("s");
    let alpha = GroupKey::new("t", Some(vec![Value::Str("alpha".to_owned())]));
    let empty = || Report::new(Op::plain(OpKind::Work, Entry::Commit), session("T"), "T", "test:T", PolicyRoots::default(), h(1), h(2), h(3));
    let mut k14 = empty();
    k14.drift = Some(guard::Drift {
        baseline: h(9),
        groups: vec![guard::DriftRow {
            group: alpha.clone(),
            base_count: 1,
            cumulative: 1,
        }],
    });
    let r14 = trash::erase_gate(&*s, &[], Some(&k14));
    assert!(what(&r14).starts_with("purge-target-reintroduced"), "key 14: {r14:?}");
    let mut k17 = empty();
    k17.reasons = vec![ReasonRow {
        instance: ReasonInstance::new("a2-group-zeroed", Some("t"), Some(vec![Value::Str("alpha".to_owned())]), None).expect("i"),
        raw: Severity::High,
        waived: Severity::High,
        effective: Severity::High,
        count: 1,
        samples: vec![],
    }];
    let r17 = trash::erase_gate(&*s, &[], Some(&k17));
    assert!(what(&r17).starts_with("purge-target-reintroduced"), "key 17: {r17:?}");
    let mut beta = empty();
    beta.groups = vec![GroupRow {
        group: GroupKey::new("t", Some(vec![Value::Str("beta".to_owned())])),
        before: 1,
        inserted: 0,
        changed: 0,
        removed: 1,
        moved_in: 0,
        after: 0,
    }];
    assert!(trash::erase_gate(&*s, &[], Some(&beta)).is_ok(), "another dimension value passes");
    let wide = "ＡＬＰＨＡ";
    assert_ne!(wide, "alpha");
    assert_eq!(cretula::text::normalize(wide), cretula::text::normalize("alpha"));
    let q = rec_v("t", "q", vec![("tag", Value::Str(wide.to_owned()))], "wide");
    let rn = trash::erase_gate(&*s, &[q], None);
    assert!(what(&rn).starts_with("purge-target-reintroduced"), "normal form: {rn:?}");
}

// ---------------------------------------------------------------- the minor gaps

/// The lock checks `purge-active-control` again: a control version that
/// came into force after the preview is refused, nothing written.
#[test]
fn return_p1_checks_the_active_control_again_under_the_lock() {
    let mut b = mem();
    let c1 = rec_s("_schema", "notes", &[("profile", "prose")], "c");
    write(&mut b, "S", &[("_schema", "notes", Some(&c1))], &["S"], None);
    let v1 = c1.hash().expect("h");
    let j = J::new(Dims::new());
    let req = request(&b, "P", vec![target("_schema", "notes", v1)], &["profile"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert_eq!(pv.refusal, None);
    let mut in_force = J::new(Dims::new());
    in_force.controls = [v1].into();
    let before = snapshot_state(&b);
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    let out = apply(&mut b, &req, &pv, &claim, &in_force, &opts());
    assert!(what(&out).starts_with("purge-active-control"), "{out:?}");
    assert_eq!(snapshot_state(&b), before);
}

/// The adoption cache follows the held set: an adoption that closed an
/// `Unattributed` entry is held by a purge in a later step (the `_adopts`
/// root does not change), so it no longer counts and the entry opens again.
#[test]
fn return_the_adoption_cache_follows_the_held_set() {
    use cretula::systables::{Adopt, AdoptKind};
    let mut g = Fake::new(20);
    let mut b = mem();
    let o = Options {
        purge: Some(&replay::recognize_purge),
        policy: h(0x71),
        ..Options::new(1)
    };
    let c1 = g.child(None, T0, &[("db/note/a.vtx", Some(file_of("note", "a", &[rec_s("note", "n1", &[("text", "1")], "n")])))]);
    replay::load_git(&mut b, &mut g, &hex(&c1), &o).expect("c1");
    let syn1 = p1_commit(&*b.snapshot().expect("s")).session;
    let k1 = replay_common::header("k1", &[], &[]);
    let k1_id = k1.id().expect("id");
    let a = Adopt {
        from: syn1,
        kind: AdoptKind::Write,
        table: "note".into(),
        id: "n1".into(),
        field: None,
        to: k1_id,
        by: k1_id,
        reason: None,
        supersedes: None,
    };
    let a_version = sys(&a, "x1").hash().expect("h");
    let (hp, hb) = replay_common::header_file(&k1);
    let (ap, ab) = replay_common::system_file(&a, "x1");
    let c2 = g.child(Some(&c1), T0 + 1, &[(hp.as_str(), Some(hb)), (ap.as_str(), Some(ab))]);
    let p = owner_purge(&[("_adopts", &a.id().expect("id").to_hex(), a_version)], session("S"), OWN);
    let (pp, pb) = claims_file(std::slice::from_ref(&p));
    let c3 = g.child(Some(&c2), T0 + 2, &[(pp.as_str(), Some(pb))]);
    // c2 and c3 in one load: the adoption cache built at c2 lives on.
    let rep = replay::load_git(&mut b, &mut g, &hex(&c3), &o).expect("c2 and c3");
    assert!(!rep.steps[0].closed.is_empty(), "the adoption closes the entry at c2");
    assert!(!rep.steps[1].reopened.is_empty(), "the held adoption reopens it at c3");
    let s = b.snapshot().expect("s");
    assert!(replay::held_versions(&*s).expect("held").contains(&a_version));
    let open_syn1 = replay::open_pending(&*s)
        .expect("o")
        .into_iter()
        .filter(|p| p.kind == replay::PendingKind::Unattributed && p.detail[0] == syn1.0.to_vec())
        .count();
    assert_eq!(open_syn1, 1, "a held adoption no longer counts: the entry opens again");
}

/// Replay rules version 2: a new state says so, and a store replayed
/// under version 1 refuses to continue (rebuild it from Git).
#[test]
fn return_rule_version_2_refuses_an_old_state() {
    let mut g = Fake::new(20);
    let c1 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", &[t("x", "x", "beta")])))]);
    let c2 = g.child(Some(&c1), T0 + 1, &[("db/t/b.vtx", Some(file_of("t", "b", &[t("y", "y", "beta")])))]);
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c1), &Options::new(1)).expect("c1");
    let mut st = replay::state(&*b.snapshot().expect("s")).expect("state").expect("replayed");
    assert_eq!(st.rule_version, 2, "a state of this build is version 2");
    st.rule_version = 1;
    {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("txn");
        let old = txn.put_object(ObjKind::PENDING, &st.encode().expect("encode")).expect("put");
        replay::set_state_keeping_roots(&mut *txn, old).expect("state");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let out = replay::load_git(&mut b, &mut g, &hex(&c2), &Options::new(1));
    assert!(what(&out).contains("rebuild it from Git"), "{out:?}");
}

/// A real `CommitUncertain` (a failed sync on the file layer), then a
/// reopen and the same request again: one P1, `Done`.
#[test]
fn return_commit_uncertain_then_the_same_request_finishes_once() {
    use cretula::storage::vfs::FaultOp;
    let mut uncertain = 0;
    for k in 0..8u64 {
        let vfs = MemVfs::new();
        let (_, _, x) = replayed_log(&vfs);
        let mut b = log_open(&vfs);
        let j = J::new(Dims::new());
        let req = x_request(&b, &x);
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        let claim = purge_claim(&req, pv.plan_hash, OWN);
        vfs.fail_op(FaultOp::Sync, k, std::io::ErrorKind::Other);
        let first = apply(&mut b, &req, &pv, &claim, &j, &opts());
        if matches!(first, Err(Error::CommitUncertain { .. })) {
            uncertain += 1;
        }
        drop(b);
        if done(&first) {
            continue;
        }
        // A fault the first run did not reach fires once here, on the open.
        let mut b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).unwrap_or_else(|_| log_open(&vfs));
        let mut out = apply(&mut b, &req, &pv, &claim, &j, &opts());
        if matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })) {
            out = trash::purge_resume(&mut b, &opts());
        }
        assert!(done(&out), "k={k}: first {first:?}, then {out:?}");
        let s = b.snapshot().expect("s");
        assert_eq!(count_purge_claims(&*s), 1, "k={k}: one P1");
        assert_eq!(repr(&*s, &x.hash().expect("h")), Some(Repr::Masked));
    }
    assert!(uncertain > 0, "no sync fault gave CommitUncertain");
}

// ---------------------------------------------------------------- Mythos 0.2 C

/// Mythos C-1: a `NonceMismatch` keeps the nonce of the version that opened
/// it. P1 does not change the entry and the rewrite copies it, so after
/// `Done` the new file still holds the nonce of a purged field. The preview
/// lists the entry as what the purge cannot erase (before, it said
/// nothing); a purge of another value lists no entry.
#[test]
fn mythos_c1_a_nonce_mismatch_entry_is_listed_as_unerasable() {
    let a1 = rec_s("t", "a", &[("name", "c1-one-value")], "c1");
    let mut a2 = rec_s("t", "a", &[("name", "c1-two-value")], "c1");
    a2.fields[0].nonce = a1.fields[0].nonce;
    let nonce = a1.fields[0].nonce;
    let z = rec_s("t", "z", &[("name", "c1-zzz-value")], "c1");
    let mut g = Fake::new(20);
    let c0 = g.child(None, T0, &[("db/t/a.vtx", Some(file_of("t", "a", &[a1.clone(), z.clone()])))]);
    let c1 = g.child(Some(&c0), T0 + 10, &[("db/t/a.vtx", Some(file_of("t", "a", &[a2.clone(), z.clone()])))]);
    let vfs = MemVfs::new();
    let mut b = log_create(&vfs);
    replay::load_git(&mut b, &mut g, &hex(&c0), &Options::new(1)).expect("c0");
    replay::load_git(&mut b, &mut g, &hex(&c1), &Options::new(1)).expect("c1");
    assert_eq!(replay_common::open_kind(&*b.snapshot().expect("s"), "NonceMismatch").len(), 1, "the reused nonce opens one entry");
    let j = J::new(Dims::new());
    let listed = |pv: &PurgePreview| pv.unerasable.iter().any(|u| matches!(u, Unerasable::Pending { kind: replay::PendingKind::NonceMismatch, .. }));
    let other = request(&b, "Q", vec![target("t", "z", z.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &other, &j).expect("preview");
    assert!(!listed(&pv), "another value's purge lists no entry: {:?}", pv.unerasable);
    let req = request(&b, "P", vec![target("t", "a", a1.hash().expect("h")), target("t", "a", a2.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    assert!(pv.hits.is_empty() && pv.refusal.is_none(), "{pv:?}");
    assert!(listed(&pv), "the entry holding the nonce is listed: {:?}", pv.unerasable);
    let claim = purge_claim(&req, pv.plan_hash, OWN);
    let out = apply(&mut b, &req, &pv, &claim, &j, &opts());
    assert!(done(&out), "{out:?}");
    drop(b);
    let bytes = vfs.contents(&dir().join(format!("{NAME}.vlog"))).expect("store file");
    assert!(!contains(&bytes, b"c1-one-value") && !contains(&bytes, b"c1-two-value"), "the values are erased");
    assert!(contains(&bytes, &nonce), "the listed entry still holds the nonce");
}

/// Whole trees of the fake repository by the strict rules.
struct Trees<'a>(&'a Fake);

impl rebuild::TreeSource for Trees<'_> {
    fn tree(&mut self, rev: &str) -> Result<rebuild::TreeFiles> {
        let c = self.0.commits.values().find(|c| hex(&c.oid) == rev).ok_or(Error::NotFound)?;
        Ok(rebuild::TreeFiles {
            oid: c.oid.clone(),
            parents: c.parents.clone(),
            committer_secs: c.secs,
            files: c
                .tree
                .iter()
                .map(|(p, b)| (p.as_bytes().to_vec(), dump::classify(p, b).map_err(|r| r.code().to_owned())))
                .collect(),
        })
    }
}

/// Mythos C-3: `import_git_rev` waits like the other entrances while a
/// purge waits for its rewrite: a Git version holding the target value is
/// not stored in full past the purge gate, and the old file keeps its
/// bytes. After `--resume` it runs again.
#[test]
fn mythos_c3_an_import_waits_while_the_purge_waits() {
    let vfs = MemVfs::new();
    let (mut g, c0, x) = replayed_log(&vfs);
    let mut b = log_open(&vfs);
    let j = J::new(Dims::new());
    let req = x_request(&b, &x);
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let c1 = g.child(Some(&c0), T0 + 10, &[("db/t/b.vtx", Some(file_of("t", "b", &[t("z", "x-secret", "beta")])))]);
    let vlog = dir().join(format!("{NAME}.vlog"));
    let before = vfs.contents(&vlog);
    let r = rebuild::import_git_rev(&mut b, &mut Trees(&g), &hex(&c1));
    assert!(matches!(r, Err(Error::PurgePending)), "{r:?}");
    assert_eq!(vfs.contents(&vlog), before, "nothing written");
    assert!(done(&trash::purge_resume(&mut b, &opts())));
    let r = rebuild::import_git_rev(&mut b, &mut Trees(&g), &hex(&c1));
    assert!(matches!(r, Ok(Ok(_))), "it runs again after --resume: {r:?}");
}

/// Mythos C-6: the slot that publishes P1 is damaged while the purge waits
/// for its rewrite. `.vidx` proves P1 committed, so the open refuses
/// (`commit-slot-lost`) instead of settling on the state before P1, where
/// the target is whole again and nothing says a purge ever ran.
#[test]
fn mythos_c6_a_damaged_p1_slot_is_not_undone_in_silence() {
    let vfs = MemVfs::new();
    let (_, _, x) = replayed_log(&vfs);
    let mut b = log_open(&vfs);
    let j = J::new(Dims::new());
    let req = x_request(&b, &x);
    let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
    let o = PurgeOptions { fail_at: Some(&stop), ..opts() };
    assert!(matches!(purge(&mut b, &req, &j, &o), Ok(PurgeOutcome::MaskedPendingRewrite { .. })));
    let txn = b.snapshot().expect("s").head().txn;
    drop(b);
    let vlog = dir().join(format!("{NAME}.vlog"));
    let mut bytes = vfs.contents(&vlog).expect("vlog");
    bytes[usize::try_from((txn % 2) * 4096).expect("slot") + 16] ^= 1;
    let f = vfs.open(&vlog, OpenMode::Create).expect("open");
    f.write_at(&bytes, 0).expect("write");
    drop(f);
    match LogBackend::open(vfs.clone(), dir(), NAME, cfg()) {
        Err(Error::Corrupt { what, .. }) if what.contains("commit-slot-lost") => {}
        Err(e) => panic!("another error: {e}"),
        Ok(b) => panic!("opened at txn {} with P1 at txn {txn}", b.snapshot().expect("s").head().txn),
    }
}

// ---------------------------------------------------------------- key positions only at their places (0.2 attack round, purge A)

const ATK_V: &str = "zq-atk-person-77";

fn atk_report_by(actor: &str, n: u8) -> Vec<u8> {
    let r = Report::new(Op::plain(OpKind::Work, Entry::Commit), h(n), actor, "test:ana", PolicyRoots::default(), h(0x32), h(0x33), h(0x34));
    guard::encode_report(&r).expect("report")
}

fn atk_report_actor(r: &dyn BackendRead, v: &Hash) -> String {
    let o = r.object(v).expect("o").expect("stored");
    assert_eq!(o.repr, Repr::Full, "the report row is stored in full");
    let rec = Record::decode(&o.bytes).expect("rec");
    guard::decode_report(&systables::Report::from_record(&rec).expect("row").body).expect("body").actor
}

/// A record id equal to the target value (any user table) does not turn
/// an equal data value of a system record into a key position: the report
/// row whose actor is the target is a hit, listed by the preview, and P1
/// refuses; the row keeps its actor because nothing was written.
#[test]
fn key_id_equal_to_the_target_does_not_hide_a_report_actor() {
    for with_key in [false, true] {
        let mut b = mem();
        let x = t("x", ATK_V, "alpha");
        let w = t("w", "w-public", "beta");
        let rep = report_row(atk_report_by(ATK_V, 0x61), "atk");
        let k = rec_s("people", ATK_V, &[("note", "n")], "p");
        let mut edits: Vec<(&str, &str, Option<&Record>)> = vec![("t", "x", Some(&x)), ("t", "w", Some(&w)), ("_reports", rep.id.as_str(), Some(&rep))];
        if with_key {
            edits.push(("people", ATK_V, Some(&k)));
        }
        write(&mut b, "S", &edits, &["S", "T"], None);
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        assert!(
            pv.hits.iter().any(|p| p.table == "_reports" && p.id == rep.id && p.field == "body"),
            "with_key={with_key}: the report actor is a hit: {:?}",
            pv.hits
        );
        assert_eq!(
            pv.unerasable.iter().any(|u| matches!(u, Unerasable::Key { table, id } if table == "people" && id == ATK_V)),
            with_key,
            "{:?}",
            pv.unerasable
        );
        let out = purge(&mut b, &req, &j, &opts());
        assert!(!done(&out), "with_key={with_key}: P1 refuses: {out:?}");
        let s = b.snapshot().expect("s");
        assert_eq!(repr(&*s, &x.hash().expect("h")), Some(Repr::Full), "nothing was masked");
        assert_eq!(atk_report_actor(&*s, &rep.hash().expect("h")), ATK_V);
    }
}

/// The same in the write gate while the rewrite waits: a new `_reports`
/// row whose actor is the target is `purge-target-reintroduced`, with or
/// without a record id equal to the target.
#[test]
fn key_id_equal_to_the_target_does_not_open_the_write_gate() {
    for with_key in [false, true] {
        let vfs = MemVfs::new();
        let mut b = log_create(&vfs);
        let x = t("x", ATK_V, "alpha");
        let w = t("w", "w-public", "beta");
        let k = rec_s("people", ATK_V, &[("note", "n")], "p");
        let mut edits: Vec<(&str, &str, Option<&Record>)> = vec![("t", "x", Some(&x)), ("t", "w", Some(&w))];
        if with_key {
            edits.push(("people", ATK_V, Some(&k)));
        }
        write(&mut b, "S", &edits, &["S", "T"], None);
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
        let stop = |p: PurgePoint| if p == PurgePoint::AfterP1 { Err(Error::invalid("stop")) } else { Ok(()) };
        let o = PurgeOptions {
            fail_at: Some(&stop),
            ..opts()
        };
        let out = purge(&mut b, &req, &j, &o);
        assert!(matches!(out, Ok(PurgeOutcome::MaskedPendingRewrite { .. })), "{out:?}");
        let back = report_row(atk_report_by(ATK_V, 0x62), "atk-back");
        let gate = {
            let s = b.snapshot().expect("s");
            trash::erase_gate(&*s, std::slice::from_ref(&back), None)
        };
        assert!(what(&gate).starts_with("purge-target-reintroduced"), "with_key={with_key}: {gate:?}");
        let resumed = trash::purge_resume(&mut b, &opts());
        assert!(done(&resumed), "with_key={with_key}: {resumed:?}");
    }
}

/// A recorded key is a key position only at a place the layout fixes for
/// a table name or record id: a session header's `touched` key and an
/// adoption's `id` equal to the key are not hits; the same header's
/// `scope` equal to it is.
#[test]
fn key_positions_are_the_fixed_key_places_only() {
    let mut b = mem();
    let x = t("x", ATK_V, "alpha");
    let k = rec_s("people", ATK_V, &[("note", "n")], "p");
    let mut hd = headers::header("atk-scope");
    hd.scope = Some(ATK_V.to_owned());
    hd.touched = vec![("people".to_owned(), ATK_V.to_owned())];
    let hd = sys(&hd, "atk-scope");
    let adopt = sys(
        &systables::Adopt {
            from: h(0x41),
            kind: systables::AdoptKind::Write,
            table: "people".to_owned(),
            id: ATK_V.to_owned(),
            field: None,
            to: h(0x42),
            by: h(0x43),
            reason: None,
            supersedes: None,
        },
        "atk",
    );
    write(
        &mut b,
        "S",
        &[
            ("t", "x", Some(&x)),
            ("people", ATK_V, Some(&k)),
            ("_sessions", hd.id.as_str(), Some(&hd)),
            ("_adopts", adopt.id.as_str(), Some(&adopt)),
        ],
        &["S", "T"],
        None,
    );
    let j = J::new(dims());
    let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
    let pv = trash::preview_purge(&b, &req, &j).expect("preview");
    let hits: BTreeSet<(String, String, String)> = pv.hits.iter().map(|p| (p.table.clone(), p.id.clone(), p.field.clone())).collect();
    let at = |table: &str, id: &str, field: &str| hits.contains(&(table.to_owned(), id.to_owned(), field.to_owned()));
    assert!(at("_sessions", &hd.id, "scope"), "the scope is a data value: {hits:?}");
    assert!(!at("_sessions", &hd.id, "touched"), "the touched key is a key position: {hits:?}");
    assert!(!hits.iter().any(|(t, _, _)| t == "_adopts"), "the adoption's table and id are key positions: {hits:?}");
}

/// A `_guard` control row with the given fields, in order.
fn guard_row(id: &str, fields: Vec<(&str, Value)>) -> Record {
    rec_v("_guard", id, fields, "guard")
}

/// The target value is also a table name, and the `_guard` rows `groups`,
/// `protected`, and an invariant rule name that table: those places are
/// table names, so the preview lists no hit and the purge finishes. The
/// same text as a protected field name is a data value: a hit, and P1
/// refuses.
#[test]
fn a_table_name_equal_to_the_target_in_guard_rows_is_a_key() {
    const TBL: &str = "zq-atk-table-78";
    let l = Value::List;
    for data in [false, true] {
        let mut b = mem();
        let x = t("x", TBL, "alpha");
        let k = rec_s(TBL, "r1", &[("note", "n")], "tbl");
        let groups = guard_row("groups", vec![("tables", l(vec![l(vec![s(TBL), l(vec![s("note")])])]))]);
        let mut protected = vec![l(vec![s(TBL), s("note")])];
        if data {
            protected.insert(0, l(vec![s("t"), s(TBL)]));
        }
        let protected = guard_row("protected", vec![("fields", l(protected))]);
        let rule = guard_row(
            "inv-r1",
            vec![("field", s("note")), ("kind", s("not_empty")), ("strength", s("soft")), ("table", s(TBL))],
        );
        write(
            &mut b,
            "S",
            &[
                ("t", "x", Some(&x)),
                (TBL, "r1", Some(&k)),
                ("_guard", "groups", Some(&groups)),
                ("_guard", "inv-r1", Some(&rule)),
                ("_guard", "protected", Some(&protected)),
            ],
            &["S", "T"],
            None,
        );
        let j = J::new(dims());
        let req = request(&b, "P", vec![target("t", "x", x.hash().expect("h"))], &["name"], BTreeSet::new());
        let pv = trash::preview_purge(&b, &req, &j).expect("preview");
        assert!(pv.unerasable.iter().any(|u| matches!(u, Unerasable::Key { table, .. } if table == TBL)), "{:?}", pv.unerasable);
        let guard_hits: Vec<(String, String)> = pv.hits.iter().filter(|p| p.table == "_guard").map(|p| (p.id.clone(), p.field.clone())).collect();
        let out = purge(&mut b, &req, &j, &opts());
        if data {
            assert_eq!(guard_hits, vec![("protected".to_owned(), "fields".to_owned())], "the field name is data");
            assert!(!done(&out), "{out:?}");
            continue;
        }
        assert!(guard_hits.is_empty(), "table names are keys: {guard_hits:?}");
        assert!(done(&out), "{out:?}");
        assert_eq!(repr(&*b.snapshot().expect("s"), &x.hash().expect("h")), Some(Repr::Masked));
    }
}