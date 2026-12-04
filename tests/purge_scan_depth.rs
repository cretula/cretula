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
use cretula::guard::erase::{self, PURGE_TARGET_REINTRODUCED, ScanCredential};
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
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // Strict 65-level CE (triggers ce::Error::DepthLimit) and strict empty containers at depth 65 fail closed.
    let mut strict_65 = Vec::new();
    for _ in 0..=MAX_DEPTH {
        strict_65.extend_from_slice(&[0x07, 0x01]);
    }
    strict_65.extend_from_slice(&enc_harmless);

    for (label, val) in [
        ("strict-65", Value::Bytes(strict_65)),
        ("strict-empty-list-63", nest(MAX_DEPTH - 1, bytes_of(&Value::List(vec![])))),
        ("strict-empty-map-64", nest(MAX_DEPTH, bytes_of(&Value::Map(vec![])))),
    ] {
        let deep = other(label, val, "d");
        let b = store(&[], std::slice::from_ref(&deep));
        let e = trash::preview_purge(&b, &request(&b), &J).expect_err("strict deep CE must fail closed");
        assert!(matches!(e, Error::Limit { what: "purge scan depth", .. }), "{label}: {e:?}");
    }

    // Malformed 65-level nesting carrying SECRET is found directly by per-offset scanning.
    let mut leading_65 = vec![0xFF];
    for _ in 0..MAX_DEPTH {
        leading_65.extend_from_slice(&[0x07, 0x01]);
    }
    leading_65.extend_from_slice(&enc_secret);

    let mut noncanon_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        noncanon_65.extend_from_slice(&[0x07, 0x81, 0x00]);
    }
    noncanon_65.extend_from_slice(&enc_secret);

    let mut bytes_65 = enc_secret.clone();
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
        let pv = trash::preview_purge(&b, &request(&b), &J).expect("per-offset scan finds deeply hidden secret");
        let ids: BTreeSet<&str> = pv.hits.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.contains(label), "{label}: expected hit, got {:?}", pv.hits);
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

    // 65-level malformed CE carrying SECRET is caught directly at erase_gate.
    let mut noncanon_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        noncanon_65.extend_from_slice(&[0x07, 0x81, 0x00]);
    }
    noncanon_65.extend_from_slice(&enc_secret);
    let deep_rec = other("deep-65", Value::Bytes(noncanon_65), "gate-deep");
    let e = trash::erase_gate(&*snap, &[deep_rec], None).expect_err("erase_gate blocks deep malformed secret");
    assert!(matches!(&e, Error::Invalid { what } if what.starts_with(PURGE_TARGET_REINTRODUCED)), "{e:?}");

    // Strict 65-level CE fails closed with depth limit at erase_gate.
    let mut strict_65 = Vec::new();
    for _ in 0..=MAX_DEPTH {
        strict_65.extend_from_slice(&[0x07, 0x01]);
    }
    strict_65.extend_from_slice(&enc_secret);
    let strict_deep_rec = other("strict-deep-65", Value::Bytes(strict_65), "gate-deep-strict");
    let e = trash::erase_gate(&*snap, &[strict_deep_rec], None).expect_err("erase_gate fails closed on strict depth > 64");
    assert!(matches!(e, Error::Limit { what: "purge scan depth", .. }), "{e:?}");

    // Clean random bytes still pass erase_gate.
    let clean = other("clean-rand", Value::Bytes(deterministic_noise(16 * 1024, 0x55AA)), "gate-clean");
    trash::erase_gate(&*snap, &[clean], None).expect("clean write passes erase_gate");
}

#[test]
fn preview_and_erase_gate_catch_h1_h2_h3_h5_probes() {
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // H1: 0x03 prefix eating CE(Str(SECRET)) tag.
    let mut h1_tag_eat = vec![0x03];
    h1_tag_eat.extend_from_slice(&enc_secret);

    // H2: depth 63 TAG_BYTES wrapping 0xFF + CE(SECRET) + 0xFF.
    let mut h2_inner = vec![0xFF];
    h2_inner.extend_from_slice(&enc_secret);
    h2_inner.push(0xFF);
    let mut h2_wrap = vec![0x06];
    h2_wrap.extend_from_slice(&overlong_u64(h2_inner.len() as u64, 0));
    h2_wrap.extend_from_slice(&h2_inner);
    h2_wrap.push(0xFF); // Malformed outer bytes (Hydrogen H2 probe).

    // H3: legal Map key + truncated TAG_MAP untagged key.
    let h3_legal_map_key = Value::Map(vec![(SECRET.to_owned(), Value::Null)]);
    let mut h3_trunc_key = vec![0x08, 0x01];
    h3_trunc_key.extend_from_slice(&overlong_u64(SECRET.len() as u64, 0));
    h3_trunc_key.extend_from_slice(SECRET.as_bytes());

    // H5 clean controls: 0x01-leading binary and 64 KiB random at depth 63 must not false-positive or Limit.
    let mut lead_01 = vec![0x01];
    lead_01.extend_from_slice(&deterministic_noise(4096, 0x1010));
    let deep_rand64k = nest(MAX_DEPTH - 1, Value::Bytes(deterministic_noise(64 * 1024, 0x6363)));

    let current = [
        other("h1-tag-eat", Value::Bytes(h1_tag_eat.clone()), "p1"),
        other("h2-deep-bytes", nest(MAX_DEPTH - 1, Value::Bytes(h2_wrap.clone())), "p2"),
        other("h3-map-key", h3_legal_map_key.clone(), "p3"),
        other("clean-lead-01", Value::Bytes(lead_01.clone()), "p4"),
        other("clean-deep-64k", deep_rand64k.clone(), "p5"),
    ];
    let history = [other("h3-old-trunc-key", Value::Bytes(h3_trunc_key.clone()), "p6")];

    let mut b = store(&current, &history);
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("preview catches H1-H3 without H5 false limit");
    let ids: BTreeSet<&str> = pv.hits.iter().map(|p| p.id.as_str()).collect();
    let expected: BTreeSet<&str> = ["h1-tag-eat", "h2-deep-bytes", "h3-map-key", "h3-old-trunc-key"].into_iter().collect();
    assert_eq!(ids, expected, "unexpected preview hits: {:?}", pv.hits);

    // Verify erase_gate on the same H1-H3 probes and H5 clean controls.
    let target = target_row();
    let plan_hash = Hash([0x77; 32]);
    let cred = ScanCredential::new(plan_hash, [0x88; 32], &[target], &["name".to_owned()], BTreeSet::new()).expect("cred");
    let cred_bytes = cred.encode().expect("encode cred");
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
    for (label, val) in [
        ("gate-h1", Value::Bytes(h1_tag_eat)),
        ("gate-h2", nest(MAX_DEPTH - 1, Value::Bytes(h2_wrap))),
        ("gate-h3-map", h3_legal_map_key),
        ("gate-h3-trunc", Value::Bytes(h3_trunc_key)),
    ] {
        let rec = other(label, val, "g");
        let e = trash::erase_gate(&*snap, &[rec], None).expect_err("erase_gate must refuse H1-H3");
        assert!(matches!(&e, Error::Invalid { what } if what.starts_with(PURGE_TARGET_REINTRODUCED)), "{label}: {e:?}");
    }
    trash::erase_gate(&*snap, &[other("ok-01", Value::Bytes(lead_01), "g1"), other("ok-64k", deep_rand64k, "g2")], None)
        .expect("clean binary and deep 64k pass erase_gate");
}

/// 1 MiB of `05 04 "abcd"`: more hash work than the budget allows.
fn too_costly_blob() -> Vec<u8> {
    let mut v = Vec::with_capacity(1 << 20);
    while v.len() < (1 << 20) - 7 {
        v.extend_from_slice(&[0x05, 0x04, b'a', b'b', b'c', b'd']);
    }
    v.push(0xFF);
    v
}

/// A value the scan cannot finish within its work budget does not stop the
/// preview: it is a hit the scan cannot prove clean, listed in `hits` and
/// `unproven`, current or old. The write gate refuses it with a readable
/// `Limit`.
#[test]
fn a_value_too_costly_to_scan_is_an_unproven_hit_not_a_failed_preview() {
    let costly = other("costly", Value::Bytes(too_costly_blob()), "c");
    let old = other("old-costly", Value::Bytes(too_costly_blob()), "c-old");
    let mut b = store(std::slice::from_ref(&costly), std::slice::from_ref(&old));
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("the preview does not fail on the work budget");
    let ids: BTreeSet<&str> = pv.hits.iter().map(|p| p.id.as_str()).collect();
    let unproven: BTreeSet<&str> = pv.unproven.iter().map(|p| p.id.as_str()).collect();
    let expected: BTreeSet<&str> = ["costly", "old-costly"].into_iter().collect();
    assert_eq!(ids, expected, "{:?}", pv.hits);
    assert_eq!(unproven, expected, "{:?}", pv.unproven);

    // Kept by the owner: no hit left, nothing unproven.
    let mut req = request(&b);
    req.keep = pv.hits.iter().cloned().collect();
    let pv = trash::preview_purge(&b, &req, &J).expect("preview with keep");
    assert!(pv.hits.is_empty() && pv.unproven.is_empty(), "{:?} {:?}", pv.hits, pv.unproven);
    assert_eq!(pv.kept.len(), 2, "{:?}", pv.kept);

    let cred = ScanCredential::new(Hash([0x47; 32]), [0x48; 32], &[target_row()], &["name".to_owned()], BTreeSet::new()).expect("cred");
    {
        let mut m = b.maintain().expect("maintain");
        let mut txn = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 30)).expect("begin");
        let purge_id = txn.put_object(ObjKind::BLOB, &cred.encode().expect("encode cred")).expect("put cred");
        txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id, plan_hash: cred.plan_hash })).expect("set local");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let snap = b.snapshot().expect("snapshot");
    let e = trash::erase_gate(&*snap, &[other("new-costly", Value::Bytes(too_costly_blob()), "w")], None)
        .expect_err("the write gate fails closed");
    assert!(matches!(&e, Error::Limit { what, .. } if *what == erase::GATE_WORK), "{e:?}");
    assert!(e.to_string().contains("finish the purge"), "{e}");
}

/// Hydrogen recheck H3: a map key after the first, or after the header of
/// an empty map, followed by a byte that is no tag.
fn h3_later_key_probes() -> Vec<(&'static str, Vec<u8>)> {
    let ff_last = |v: &Value| {
        let mut b = ce::encode(v).expect("enc");
        *b.last_mut().expect("not empty") = 0xFF;
        b
    };
    let mut key = overlong_u64(SECRET.len() as u64, 0);
    key.extend_from_slice(SECRET.as_bytes());
    let mut map0 = vec![0x08, 0x00];
    map0.extend_from_slice(&key);
    map0.push(0xFF);
    let mut bad_first = vec![0x08, 0x02, 0x01, 0xFF, 0x00];
    bad_first.extend_from_slice(&key);
    bad_first.push(0xFF);
    vec![
        ("h3-map-2nd-key", ff_last(&Value::Map(vec![("a".to_owned(), Value::Null), (SECRET.to_owned(), Value::Null)]))),
        ("h3-map0-key", map0),
        ("h3-bad-first-key", bad_first),
        (
            "h3-after-list",
            ff_last(&Value::Map(vec![("a".to_owned(), Value::List(vec![Value::Int(7)])), (SECRET.to_owned(), Value::Null)])),
        ),
    ]
}

#[test]
fn preview_and_erase_gate_catch_later_untagged_map_keys() {
    let probes = h3_later_key_probes();
    let current: Vec<Record> = probes.iter().map(|(l, blob)| other(l, Value::Bytes(blob.clone()), "k")).collect();
    let history = [other("h3-old-map0", Value::Bytes(probes[1].1.clone()), "k-old")];
    let mut b = store(&current, &history);
    let pv = trash::preview_purge(&b, &request(&b), &J).expect("preview");
    let ids: BTreeSet<&str> = pv.hits.iter().map(|p| p.id.as_str()).collect();
    let mut expected: BTreeSet<&str> = probes.iter().map(|(l, _)| *l).collect();
    expected.insert("h3-old-map0");
    assert_eq!(ids, expected, "unexpected preview hits: {:?}", pv.hits);

    let cred = ScanCredential::new(Hash([0x45; 32]), [0x46; 32], &[target_row()], &["name".to_owned()], BTreeSet::new()).expect("cred");
    {
        let mut m = b.maintain().expect("maintain");
        let mut txn = m.begin(WriteClass::Remedy, SpaceBudget::new(1 << 30)).expect("begin");
        let purge_id = txn.put_object(ObjKind::BLOB, &cred.encode().expect("encode cred")).expect("put cred");
        txn.set_local(LocalChange::SetRewrite(RewriteState::Masked { purge_id, plan_hash: cred.plan_hash })).expect("set local");
        let hd = txn.head();
        txn.commit(hd, Durability::Full).expect("commit");
    }
    let snap = b.snapshot().expect("snapshot");
    for (label, blob) in probes {
        let e = trash::erase_gate(&*snap, &[other(label, Value::Bytes(blob), "g")], None).expect_err("erase_gate must refuse");
        assert!(matches!(&e, Error::Invalid { what } if what.starts_with(PURGE_TARGET_REINTRODUCED)), "{label}: {e:?}");
    }
}
