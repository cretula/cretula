// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The purge preview scans every full record version the store still
//! reaches. Unrelated bytes that are not one whole canonical value (cut
//! short, or followed by more bytes) are opaque and never stop the scan; a
//! value nested too deep to open stops the preview with a depth error
//! instead of a partial scan; a target value hidden inside bytes within the
//! depth budget is found.

#![cfg(feature = "store")]

mod headers;
mod replay_common;

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::{self, MAX_DEPTH, Value};
use cretula::commit::{self, Commit, DbRoot};
use cretula::error::{Error, Result};
use cretula::evidence::{PublicKey, SignedClaim};
use cretula::guard::authorization::Approval;
use cretula::guard::{
    self, DetectInput, Dims, DriftInput, Entry, GuardConfig, Levels, Op, PolicyRoots, RateInput, Report, Scope, Snapshot, TrustInputs,
};
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::replay;
use cretula::session::{Deletion, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendRead, BackendTxn, Durability, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::trash::{self, P1Judged, P1Step, PurgeJudge, PurgeOption, PurgeRequest, PurgeTarget};

use replay_common::{T0, nonce_of};

const REASON: &str = "privacy";
const SECRET: &str = "x-secret";

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([0x86; 16], Hash::ZERO)).expect("mem")
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let hd = r.head();
    if hd.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &commit::read_commit(r, &hd.commit).expect("c").db_root).expect("db")
}

fn rec(table: &str, id: &str, fields: Vec<(&str, Value)>, salt: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, value)| Field { name: n.to_owned(), nonce: nonce_of(&format!("{salt}/{id}/{n}")), value })
            .collect(),
    }
}

/// The target record: table `t`, dimension `tag`.
fn target_row() -> Record {
    rec("t", "x", vec![("name", Value::Str(SECRET.to_owned())), ("tag", Value::Str("alpha".to_owned()))], "t")
}

fn other(id: &str, value: Value, salt: &str) -> Record {
    rec("o", id, vec![("v", value)], salt)
}

/// One commit of session `by` with `edits` (`None` deletes) and the header
/// rows of `hdrs`.
fn write(b: &mut dyn Backend, by: &str, edits: &[&Record], hdrs: &[&str]) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
    commit_local(&mut *txn, by, edits, hdrs);
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
}

fn commit_local(txn: &mut dyn BackendTxn, by: &str, edits: &[&Record], hdrs: &[&str]) {
    let db = head_db(&*txn);
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    let mut all: Vec<(String, String, Record)> = edits.iter().map(|r| (r.table.clone(), r.id.clone(), (*r).clone())).collect();
    for n in hdrs {
        all.push(("_sessions".to_owned(), headers::session_id(n).to_hex(), headers::header_record(n)));
    }
    for (table, id, r) in &all {
        let v = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
        per.entry(table.clone()).or_default().insert(id.as_bytes().to_vec(), Some(v));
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
        session: headers::session_id(by),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let hd = commit::write_commit(txn, &c).expect("commit");
    history::step(txn, hd).expect("step");
}

/// A judge with the real detectors and no confirmation.
struct J;

fn dims() -> Dims {
    [("t".to_owned(), vec!["tag".to_owned()])].into()
}

impl PurgeJudge for J {
    fn dims(&self, _: &dyn BackendRead) -> Result<Dims> {
        Ok(dims())
    }

    fn active_controls(&self, _: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        Ok(BTreeSet::new())
    }

    fn guarded_tables(&self, _: &dyn BackendRead) -> Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }

    fn judge(&self, _: &dyn BackendRead, st: &P1Step<'_>, _: &[(SignedClaim, Hash)]) -> Result<P1Judged> {
        let config = GuardConfig { groups: dims(), ..GuardConfig::default() };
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
            rate: Some(RateInput { t_ms: T0 * 1000 + 10_000_000, history: vec![] }),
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
            Hash([0x32; 32]),
            st.step.change_digest()?,
            st.db_root,
        );
        r.fields = det.fields.clone();
        r.reasons = det.reasons()?;
        r.budget = guard::budget_of(&st.step.rows)?;
        Ok(P1Judged { report: r, confirmations: Vec::new(), approval: Approval::NotNeeded })
    }

    fn owner_may_sign(&self, _: &dyn BackendRead, _: &PublicKey) -> bool {
        false
    }
}

fn request(b: &dyn Backend) -> PurgeRequest {
    let x = target_row();
    let targets = vec![PurgeTarget { table: "t".to_owned(), id: "x".to_owned(), version: x.hash().expect("hash") }];
    let deletes = trash::purge_deletes(&*b.snapshot().expect("snapshot"), &targets).expect("deletes");
    let mut hd = headers::header("P");
    hd.kind = SessionKind::Maintenance;
    hd.deletes = deletes.iter().map(|(table, id)| Deletion { table: table.clone(), id: id.clone(), reason: REASON.to_owned() }).collect();
    let mut i = 0u32;
    let header = hd
        .to_record(&mut || {
            i += 1;
            Ok(nonce_of(&format!("p1/{i}")))
        })
        .expect("header");
    PurgeRequest {
        targets,
        fields: vec!["name".to_owned()],
        reason: REASON.to_owned(),
        option: PurgeOption::Delete,
        keep: BTreeSet::new(),
        header,
    }
}

fn nest(levels: usize, inner: Value) -> Value {
    (0..levels).fold(inner, |v, _| Value::List(vec![v]))
}

fn bytes_of(v: &Value) -> Value {
    Value::Bytes(ce::encode(v).expect("encodes"))
}

/// A store with the target and `others`; each of `history` is written and
/// then replaced, so only an older version holds it.
fn store(others: &[Record], history: &[Record]) -> MemBackend {
    let mut b = mem();
    let x = target_row();
    let mut first: Vec<&Record> = vec![&x];
    first.extend(others.iter());
    first.extend(history.iter());
    write(&mut b, "S", &first, &["S", "T"]);
    let replaced: Vec<Record> = history.iter().map(|r| other(&r.id, Value::Str("later".to_owned()), "later")).collect();
    let refs: Vec<&Record> = replaced.iter().collect();
    if !refs.is_empty() {
        write(&mut b, "T", &refs, &[]);
    }
    b
}

#[test]
fn unrelated_opaque_bytes_do_not_stop_the_purge_scan() {
    let deep = MAX_DEPTH - 1;
    let opaque = |blob: &[u8]| nest(deep, Value::Bytes(blob.to_vec()));
    let current = [other("cut-list", opaque(&[0x07]), "a"), other("cut-map", opaque(&[0x08]), "a"), other("trailing", opaque(&[0x07, 0x00, 0x00]), "a")];
    let old = [other("old-cut-list", opaque(&[0x07]), "b"), other("old-trailing", opaque(&[0x08, 0x00, 0x00]), "b")];
    let b = store(&current, &old);
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("the scan reads every version to the end");
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
}

#[test]
fn a_hidden_target_value_inside_the_budget_is_found() {
    let hidden = other("hidden", nest(30, bytes_of(&nest(MAX_DEPTH - 31, Value::Str(SECRET.to_owned())))), "a");
    let b = store(std::slice::from_ref(&hidden), &[]);
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("preview");
    let at: Vec<(&str, &str)> = pv.hits.iter().map(|p| (p.table.as_str(), p.id.as_str())).collect();
    assert_eq!(at, vec![("o", "hidden")]);
}

#[test]
fn an_old_version_too_deep_to_open_stops_the_preview() {
    // No target value inside, and only an older version holds it: the
    // scan still cannot vouch for it.
    let too_deep = other("too-deep", bytes_of(&nest(MAX_DEPTH, Value::Str("harmless".to_owned()))), "a");
    let b = store(&[], std::slice::from_ref(&too_deep));
    let e = trash::preview_purge(&b, &request(&b), &J).expect_err("a partial scan never passes");
    assert!(matches!(e, Error::Limit { what: "purge scan depth", .. }), "{e:?}");
}
