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
use cretula::guard::erase::{PURGE_TARGET_REINTRODUCED, ScanCredential};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendRead, BackendTxn, Durability, LocalChange, ObjKind, ReadStore, RewriteState, SpaceBudget, WriteClass};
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

fn overlong_u64(v: u64, extra_zero_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut x = v;
    loop {
        let mut b = (x & 0x7F) as u8;
        x >>= 7;
        if x != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
    if extra_zero_bytes > 0 {
        if let Some(last) = out.last_mut() {
            *last |= 0x80;
        }
        out.extend(std::iter::repeat_n(0x80, extra_zero_bytes - 1));
        out.push(0x00);
    }
    out
}

fn deterministic_noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn preview_purge_finds_malformed_ce_variants_in_current_and_history() {
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // 1) Trailing byte after encoded secret.
    let mut trailing = enc_secret.clone();
    trailing.push(0xFF);

    // 2) Truncated list claiming u64::MAX items.
    let mut trunc_list = vec![0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    trunc_list.extend_from_slice(&enc_secret);

    // 3) Non-canonical 2-byte overlong varint length on TAG_STR.
    let mut noncanon = vec![0x05];
    noncanon.extend_from_slice(&overlong_u64(SECRET.len() as u64, 1));
    noncanon.extend_from_slice(SECRET.as_bytes());

    // 4) Duplicate-key map holding secret in second entry.
    let mut dup_map = vec![0x08, 0x02, 0x01, b'k'];
    dup_map.extend_from_slice(&ce::encode(&Value::Int(1)).expect("enc"));
    dup_map.extend_from_slice(&[0x01, b'k']);
    dup_map.extend_from_slice(&enc_secret);

    // 5) Malformed bytes wrapped inside a legal Map/List container.
    let wrapped_legal = Value::Map(vec![("nested".to_owned(), Value::List(vec![Value::Bytes(trailing.clone())]))]);

    // Clean controls: 64 KiB random blob and harmless malformed bytes must not hit.
    let mut clean_noise = vec![0x89, 0x50, 0x4E, 0x47];
    clean_noise.extend_from_slice(&deterministic_noise(64 * 1024, 0xBEEF_1234));
    let mut harmless_tail = ce::encode(&Value::Str("not-the-secret".to_owned())).expect("enc");
    harmless_tail.push(0xFF);

    let current = [
        other("cur-trailing", Value::Bytes(trailing.clone()), "c1"),
        other("cur-noncanon", Value::Bytes(noncanon.clone()), "c2"),
        other("cur-wrapped", wrapped_legal, "c3"),
        other("clean-noise", Value::Bytes(clean_noise), "c4"),
        other("clean-harmless", Value::Bytes(harmless_tail), "c5"),
    ];
    let history = [
        other("old-trunc-list", Value::Bytes(trunc_list), "h1"),
        other("old-dup-map", Value::Bytes(dup_map), "h2"),
        other("old-noncanon", Value::Bytes(noncanon), "h3"),
    ];

    let b = store(&current, &history);
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("preview scans malformed CE");
    let ids: BTreeSet<&str> = pv.hits.iter().map(|p| p.id.as_str()).collect();
    let expected: BTreeSet<&str> = [
        "cur-trailing",
        "cur-noncanon",
        "cur-wrapped",
        "old-trunc-list",
        "old-dup-map",
        "old-noncanon",
    ]
    .into_iter()
    .collect();
    assert_eq!(ids, expected, "unexpected preview hits: {:?}", pv.hits);
}

#[test]
fn preview_purge_fails_closed_on_malformed_deep_nesting() {
    let enc_harmless = ce::encode(&Value::Str("harmless".to_owned())).expect("enc");

    // Case 1: leading junk + 64 nested lists (plus outer Value::Bytes = 65 levels).
    let mut leading_65 = vec![0xFF];
    for _ in 0..MAX_DEPTH {
        leading_65.extend_from_slice(&[0x07, 0x01]);
    }
    leading_65.extend_from_slice(&enc_harmless);

    // Case 2: non-canonical varint 64 nested lists.
    let mut noncanon_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        noncanon_65.extend_from_slice(&[0x07, 0x81, 0x00]);
    }
    noncanon_65.extend_from_slice(&enc_harmless);

    // Case 3: 65 nested TAG_BYTES each with a trailing byte.
    let mut bytes_65 = enc_harmless.clone();
    bytes_65.push(0xFF);
    for _ in 0..MAX_DEPTH {
        let mut w = Vec::with_capacity(bytes_65.len() + 12);
        w.push(0x06);
        w.extend_from_slice(&overlong_u64(bytes_65.len() as u64, 0));
        w.extend_from_slice(&bytes_65);
        w.push(0xFF);
        bytes_65 = w;
    }

    for (label, blob) in [("leading-65", leading_65), ("noncanon-65", noncanon_65), ("bytes-65", bytes_65)] {
        let deep = other(label, Value::Bytes(blob), "d");
        let b = store(&[], std::slice::from_ref(&deep));
        let e = trash::preview_purge(&b, &request(&b), &J).expect_err("deep malformed CE must fail closed");
        assert!(matches!(e, Error::Limit { what: "purge scan depth", .. }), "{label}: {e:?}");
    }
}

#[test]
fn erase_gate_blocks_malformed_ce_reintroduction_during_masked_purge() {
    let mut b = store(&[], &[]);
    let target = target_row();
    let plan_hash = Hash([0x44; 32]);
    let cred = ScanCredential::new(plan_hash, [0x99; 32], &[target], &["name".to_owned()], BTreeSet::new()).expect("cred");
    let cred_bytes = cred.encode().expect("encode cred");

    // Persist the scan credential and put the store into RewriteState::Masked.
    {
        let mut m = b.maintain().expect("maintain");
        let mut txn = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 30)).expect("begin");
        let purge_id = txn.put_object(ObjKind::BLOB, &cred_bytes).expect("put cred");
        txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id, plan_hash }))
            .expect("set local");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }

    let snap = b.snapshot().expect("snapshot");
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    let mut trailing = enc_secret.clone();
    trailing.push(0xFF);
    let mut trunc_list = vec![0x07, 0x05];
    trunc_list.extend_from_slice(&enc_secret);
    let mut noncanon = vec![0x05];
    noncanon.extend_from_slice(&overlong_u64(SECRET.len() as u64, 1));
    noncanon.extend_from_slice(SECRET.as_bytes());

    for (label, val) in [
        ("trailing", Value::Bytes(trailing)),
        ("trunc-list", Value::Bytes(trunc_list)),
        ("noncanon", Value::Bytes(noncanon)),
        ("nested-in-map", Value::Map(vec![("x".to_owned(), Value::Bytes({
            let mut v = enc_secret.clone();
            v.push(0x00);
            v
        }))])),
    ] {
        let rec = other(label, val, "gate");
        let e = trash::erase_gate(&*snap, &[rec], None).expect_err("erase_gate must refuse malformed reintroduction");
        assert!(
            matches!(&e, Error::Invalid { what } if what.starts_with(PURGE_TARGET_REINTRODUCED)),
            "{label}: {e:?}"
        );
    }

    // 65-level malformed CE fails closed at erase_gate too.
    let mut noncanon_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        noncanon_65.extend_from_slice(&[0x07, 0x81, 0x00]);
    }
    noncanon_65.extend_from_slice(&enc_secret);
    let deep_rec = other("deep-65", Value::Bytes(noncanon_65), "gate-deep");
    let e = trash::erase_gate(&*snap, &[deep_rec], None).expect_err("erase_gate fails closed on depth > 64");
    assert!(matches!(e, Error::Limit { what: "purge scan depth", .. }), "{e:?}");

    // Clean random bytes still pass erase_gate.
    let clean = other("clean-rand", Value::Bytes(deterministic_noise(16 * 1024, 0x55AA)), "gate-clean");
    trash::erase_gate(&*snap, &[clean], None).expect("clean write passes erase_gate");
}
