// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Guard formats against `tests/ref_py/e8_vectors.json` (computed by
//! `e8_ref.py`, not by this crate).

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::evidence::{Claim, Subject, freeze_signing_message};
use cretula::guard::{
    self, CHANGE_MAP_HEAD, Change, ConfirmBody, ConfirmStatus, DriftRow, Entry, ExportKind, ExportRow, FieldRow,
    FreezeRow, GrantStatus, GrantSummary, GroupKey, GroupRow, Hit, InvariantRow, InvariantStatus, Metric, Op, OpArgs, OpKind,
    PolicyRoots, Rate, ReasonInstance, ReasonRow, Report, Sample, Severity, Shape, TrustSummary, Unparseable,
    UnverifiedCause, UnverifiedRow, Verdict,
};
use cretula::guard::emergency;
use cretula::hash::sha256::sha256;
use cretula::prolly;
use cretula::record::{Field, Record};
use cretula::systables::reason_code;

const VECTORS: &str = include_str!("ref_py/e8_vectors.json");
/// Top-level groups of `e8_vectors.json` that tests/e8_t1b.rs compares.
const T1B_GROUPS: [&str; 2] = ["closed_table.", "materialize."];

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

const SESS: Hash = Hash([0xAB; 32]);
const SESS2: Hash = Hash([0xCD; 32]);
const DB: Hash = Hash([0x33; 32]);
const VIEW: Hash = Hash([0x32; 32]);
const ANCHOR: Hash = Hash([0x90; 32]);
const VALID_MS: i64 = 1_700_000_000_000;
const HOUR_MS: i64 = 3_600_000;
const MIB4: usize = 4 << 20;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn enc(v: &Value) -> Vec<u8> {
    ce::encode(v).expect("ce")
}

fn code(e: &cretula::Error) -> &'static str {
    e.code()
}

// ---------------------------------------------------------------- fixtures (mirror test_e8_ref.py)

/// `freeze_row(True, 7, "ops-halt", SIG)`.
fn freeze_row_7() -> FreezeRow {
    FreezeRow {
        frozen: true,
        epoch: 7,
        reason: Some("ops-halt".to_owned()),
        sig: Some((vec![0x51; 32], [vec![0x52; 32], vec![0x53; 32]].concat())),
    }
}

fn work_sorted_rows() -> Vec<Change> {
    vec![Change::new("b", "a", None, Some(h(0x11))), Change::new("A", "z", Some(h(0x22)), None)]
}

fn confirm(table: &str, id: &str, before: Option<Hash>, after: Option<Hash>) -> Change {
    Change {
        readable_confirm: true,
        ..Change::new(table, id, before, after)
    }
}

fn work_filtered_rows() -> Vec<Change> {
    vec![
        Change::new("_reports", "r1", None, Some(h(0x46))),
        confirm("_claims", "c-ok", None, Some(h(0x45))),
        Change::new("_claims", "c-mask", None, Some(h(0x44))),
        Change::new("places", "p", Some(h(0x11)), Some(h(0x11))),
        Change::new("places", "q", None, Some(h(0x47))),
        confirm("_claims", "c-edit", Some(h(0x48)), Some(h(0x49))),
    ]
}

fn revert_sessions() -> Vec<Hash> {
    guard::collect_revert_sessions(&[(SESS2, SESS), (SESS, SESS2), (SESS, SESS), (SESS2, SESS2)], &SESS)
}

fn empty_digest() -> Hash {
    guard::change_digest(OpKind::Work, &[], &[]).expect("digest")
}

fn commit_op() -> Op {
    Op::plain(OpKind::Work, Entry::Commit)
}

fn minimal_report() -> Report {
    Report::new(commit_op(), SESS, "owner", "", PolicyRoots::default(), VIEW, empty_digest(), DB)
}

fn dims(items: &[Value]) -> Option<Vec<Value>> {
    Some(items.to_vec())
}

fn gb() -> Option<Vec<Value>> {
    dims(&[s("gb"), Value::Null])
}

fn inst(code: &str, table: Option<&str>, d: Option<Vec<Value>>, target: Option<&str>) -> ReasonInstance {
    ReasonInstance::new(code, table, d, target).expect("instance")
}

fn blast() -> ReasonInstance {
    inst("a1-blast-radius", None, None, None)
}

fn churn() -> ReasonInstance {
    inst("a1-group-churn", Some("places"), gb(), None)
}

fn row(instance: ReasonInstance, sev: [Severity; 3], count: i64, samples: Vec<Sample>) -> ReasonRow {
    ReasonRow {
        instance,
        raw: sev[0],
        waived: sev[1],
        effective: sev[2],
        count,
        samples,
    }
}

fn group(table: &str, d: Option<Vec<Value>>, n: [i64; 6]) -> GroupRow {
    GroupRow {
        group: GroupKey::new(table, d),
        before: n[0],
        inserted: n[1],
        changed: n[2],
        removed: n[3],
        moved_in: n[4],
        after: n[5],
    }
}

fn report_with_reason() -> Report {
    let mut r = Report::new(
        commit_op(),
        SESS,
        "owner",
        "ticket-1",
        PolicyRoots {
            guard: Some(h(0x61)),
            policy: None,
            schema: Some(h(0x62)),
        },
        VIEW,
        guard::change_digest(OpKind::Work, &work_sorted_rows(), &[]).expect("digest"),
        DB,
    );
    r.reasons = vec![row(
        churn(),
        [Severity::Low, Severity::None, Severity::Low],
        2,
        vec![Sample::new("places", "p1", None), Sample::new("places", "p1", Some("name"))],
    )];
    r.groups = vec![group("places", gb(), [4, 1, 1, 0, 0, 5])];
    r.verdict = Verdict::Confirm(Severity::Low);
    r
}

fn leaves(rows: &[(&str, u8)]) -> Vec<(String, Hash)> {
    rows.iter().map(|(id, b)| ((*id).to_owned(), h(*b))).collect()
}

fn guard_original() -> Vec<(String, Hash)> {
    leaves(&[("freeze", 0x71), ("limits", 0x73)])
}

fn guard_kept() -> Vec<(String, Hash)> {
    leaves(&[("limits", 0x72), ("freeze", 0x71)])
}

fn actors() -> Vec<(String, Hash)> {
    leaves(&[("kim", 0x75), ("lee", 0x74)])
}

fn projected_report(g: &[(String, Hash)], p: &[(String, Hash)], sc: &[(String, Hash)], a: &[(String, Hash)]) -> Report {
    Report::new(
        commit_op(),
        SESS,
        "owner",
        "",
        guard::projected_policy(g, p, sc).expect("policy"),
        guard::projected_trust_view(&ANCHOR, a).expect("view"),
        empty_digest(),
        DB,
    )
}

fn order<T>(mut v: Vec<T>, shuffle: bool) -> Vec<T> {
    if shuffle {
        v.reverse();
    }
    v
}

fn full_report(shuffle: bool) -> Report {
    let sessions = revert_sessions();
    let digest =
        guard::change_digest(OpKind::Revert, &order(work_sorted_rows(), shuffle), &order(sessions.clone(), shuffle))
            .expect("digest");
    let keys = order(
        vec![("b".to_owned(), "1".to_owned()), ("A".to_owned(), "2".to_owned()), ("b".to_owned(), "1".to_owned())],
        shuffle,
    );
    let op = Op {
        kind: OpKind::Revert,
        params: order(sessions, shuffle),
        entry: Entry::RestoreAt,
        args: OpArgs::RestoreAt { at_ms: VALID_MS, keys },
    };
    let mut r = Report::new(
        op,
        SESS,
        "owner",
        "ticket-9",
        PolicyRoots {
            guard: Some(h(0x61)),
            policy: Some(h(0x63)),
            schema: Some(h(0x62)),
        },
        VIEW,
        digest,
        DB,
    );
    let lo = [Severity::Low; 3];
    let rej = [Severity::Reject; 3];
    r.reasons = order(
        vec![
            row(
                churn(),
                lo,
                3,
                order(vec![Sample::new("places", "p2", None), Sample::new("places", "p1", None)], shuffle),
            ),
            row(
                blast(),
                [Severity::High, Severity::None, Severity::High],
                2,
                order(vec![Sample::new("z", "m", None), Sample::new("aa", "m", Some("name"))], shuffle),
            ),
            row(inst("nonce-reissue", Some("places"), None, None), rej, 1, vec![Sample::new("places", "p9", None)]),
        ],
        shuffle,
    );
    r.groups = order(
        vec![
            group("places", gb(), [4, 1, 1, 0, 0, 5]),
            group("places", None, [0, 0, 1, 0, 0, 0]),
            group("places", dims(&[]), [2, 0, 0, 1, 0, 1]),
            group("places", dims(&[Value::Null]), [1, 0, 0, 0, 1, 2]),
            group("_sessions", dims(&[]), [7, 1, 0, 0, 0, 8]),
        ],
        shuffle,
    );
    let field = |f: &str, n: [i64; 4]| FieldRow {
        table: "places".to_owned(),
        field: f.to_owned(),
        baseline: n[0],
        cleared: n[1],
        shrunk: n[2],
        changed: n[3],
    };
    r.fields = order(vec![field("name", [10, 1, 0, 2]), field("addr", [10, 0, 1, 0])], shuffle);
    r.trust = TrustSummary {
        loss_weight: 12,
        records_dropped: order(vec![(3, 1, 2), (2, 0, 1), (3, 1, 1), (4, 2, 0)], shuffle),
        audits_invalidated: 1,
        claims_gained: 2,
        claims_lost: 3,
        a1_score: 4000,
    };
    let export = |n: &str, b: i64, a: i64, k: ExportKind, v: i64| ExportRow {
        name: n.to_owned(),
        before: b,
        after: a,
        kind: k,
        version: v,
    };
    r.export = order(
        vec![export("public-csv", 100, 90, ExportKind::Exact, 2), export("api", 5, 5, ExportKind::Estimate, 1)],
        shuffle,
    );
    r.grant = Some(GrantSummary {
        id: h(0x81),
        status: GrantStatus::Ok,
        used_before: [1, 2, 3, 0, 0],
        used_after: [2, 3, 4, 0, 0],
        limits: [10, 10, 10, 1, 50],
    });
    r.drift = Some(guard::Drift {
        baseline: h(0x82),
        groups: order(
            vec![
                DriftRow {
                    group: GroupKey::new("places", gb()),
                    base_count: 100,
                    cumulative: 7,
                },
                DriftRow {
                    group: GroupKey::new("places", None),
                    base_count: 0,
                    cumulative: 1,
                },
            ],
            shuffle,
        ),
    });
    r.rate = Rate {
        window_sum: 4500,
        events: order(vec![(VALID_MS - 10_000, 500), (VALID_MS - 20_000, 1000)], shuffle),
    };
    let key1 = guard::unique_instance_key("t", "r1").expect("key").to_hex();
    let key2 = guard::unique_instance_key("t", "r2").expect("key").to_hex();
    r.invariants = order(
        vec![
            InvariantRow {
                rule_id: "uniq-name".to_owned(),
                status: InvariantStatus::Violated,
                count: 25,
                violations: order(vec![(key2, 1), (key1, 2)], shuffle),
            },
            InvariantRow {
                rule_id: "count-min".to_owned(),
                status: InvariantStatus::Ok,
                count: 0,
                violations: vec![],
            },
        ],
        shuffle,
    );
    let unv = |n: &str, c: UnverifiedCause| UnverifiedRow { name: n.to_owned(), cause: c };
    r.unverified = order(
        vec![
            unv("a5", UnverifiedCause::NoIndex),
            unv("a2", UnverifiedCause::MaskedInput),
            unv("a5", UnverifiedCause::NoIndex),
        ],
        shuffle,
    );
    r.disabled = order(vec!["a2".to_owned(), "a10".to_owned(), "a2".to_owned()], shuffle);
    r.verdict = Verdict::Confirm(Severity::High);
    r.budget = guard::Budget { objects: 3, bytes: 184 };
    r
}

fn loss_bound() -> Hash {
    guard::bound_key(None, Metric::LossWeight).expect("bound")
}

fn body(expires_ms: Option<i64>, report: Hash) -> ConfirmBody {
    ConfirmBody {
        expires_ms,
        bounds: vec![(loss_bound(), 5)],
        max_severity: Severity::Low,
        reasons_acked: vec![blast().key().expect("key")],
        report_hash_seen: report,
    }
}

fn minimal_body() -> Vec<u8> {
    guard::encode_report(&minimal_report()).expect("minimal")
}

fn confirm_claim(expires_ms: Option<i64>) -> Claim {
    let report = guard::report_hash(&minimal_body());
    guard::confirm_claim(Subject::Change(empty_digest()), "owner", VALID_MS, SESS, &body(expires_ms, report))
        .expect("claim")
}

fn record_len_x(n: usize) -> i64 {
    guard::record_len("t", "r1", &[("a".to_owned(), s(&"x".repeat(n)))]).expect("len")
}

fn samples_list(samples: Vec<Sample>) -> Vec<u8> {
    let mut r = minimal_report();
    r.reasons = vec![row(inst("a3-fields-cleared", Some("places"), None, Some("name")), [Severity::Low; 3], 2, samples)];
    let v = ce::decode(&guard::encode_report(&r).expect("report")).expect("decode");
    let Value::Map(m) = v else { panic!("map") };
    let Value::List(rows) = &m[16].1 else { panic!("reasons") };
    let Value::List(items) = &rows[0] else { panic!("row") };
    enc(&items[7])
}

// ---------------------------------------------------------------- minimal JSON reader

enum Json {
    Str(String),
    Num(String),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"');
        self.i += 1;
        let start = self.i;
        while self.b[self.i] != b'"' {
            assert_ne!(self.b[self.i], b'\\', "escapes are not used in e8_vectors.json");
            self.i += 1;
        }
        let out = std::str::from_utf8(&self.b[start..self.i]).expect("utf8").to_owned();
        self.i += 1;
        out
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'"' => Json::Str(self.string()),
            b'{' => {
                self.i += 1;
                let mut out = Vec::new();
                loop {
                    self.ws();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(out);
                    }
                    if self.b[self.i] == b',' {
                        self.i += 1;
                        self.ws();
                    }
                    let k = self.string();
                    self.ws();
                    assert_eq!(self.b[self.i], b':');
                    self.i += 1;
                    out.push((k, self.value()));
                }
            }
            _ => {
                let start = self.i;
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                Json::Num(std::str::from_utf8(&self.b[start..self.i]).expect("num").to_owned())
            }
        }
    }
}

fn flatten(prefix: &str, j: &Json, out: &mut Vec<(String, String)>) {
    match j {
        Json::Str(v) | Json::Num(v) => out.push((prefix.to_owned(), v.clone())),
        Json::Obj(m) => {
            for (k, v) in m {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                flatten(&p, v, out);
            }
        }
    }
}

fn engine_vectors() -> Vec<(String, String)> {
    let digest = |k: OpKind, rows: &[Change], ss: &[Hash]| guard::change_digest(k, rows, ss).expect("digest").to_hex();
    let bk = |g: Option<GroupKey>, m: Metric| guard::bound_key(g.as_ref(), m).expect("bound").to_hex();
    let places = || Some(GroupKey::new("places", gb()));
    let rh = |r: &Report| guard::report_hash(&guard::encode_report(r).expect("report")).to_hex();
    let rk = |i: ReasonInstance| i.key().expect("key").to_hex();
    let open = confirm_claim(None);
    let expires = confirm_claim(Some(VALID_MS + HOUR_MS));
    let report_min = minimal_body();
    let unknown = Value::List(vec![GroupKey::new("t", None).to_value().expect("group"), s("removed")]);
    let mut v: Vec<(&str, String)> = vec![
        ("bound_key.loss_weight", bk(None, Metric::LossWeight)),
        ("bound_key.records_dropped", bk(None, Metric::RecordsDropped)),
        ("bound_key.audits_invalidated", bk(None, Metric::AuditsInvalidated)),
        ("bound_key.export_bytes", bk(None, Metric::ExportBytes)),
        ("bound_key.inserted", bk(places(), Metric::Inserted)),
        ("bound_key.changed", bk(places(), Metric::Changed)),
        ("bound_key.removed", bk(places(), Metric::Removed)),
        ("bound_key.moved_in", bk(places(), Metric::MovedIn)),
        ("bound_key.removed_unknown_group", bk(Some(GroupKey::new("t", None)), Metric::Removed)),
        ("bound_key.removed_empty_dims", bk(Some(GroupKey::new("t", dims(&[]))), Metric::Removed)),
        ("bound_key.removed_null_dim", bk(Some(GroupKey::new("t", dims(&[Value::Null]))), Metric::Removed)),
        (
            "budget_bytes.three_rows",
            guard::budget_bytes(&[
                ("t".to_owned(), "r1".to_owned(), Some(vec![("a".to_owned(), s("x"))])),
                ("t".to_owned(), "r2".to_owned(), Some(vec![("a".to_owned(), s(&"y".repeat(126)))])),
                ("t".to_owned(), "r3".to_owned(), None),
            ])
            .expect("budget")
            .to_string(),
        ),
        ("bytes.change_map_head", hex(CHANGE_MAP_HEAD)),
        ("bytes.change_map_work_empty", hex(&enc(&guard::change_map(OpKind::Work, &[], &[]).expect("map")))),
        (
            "bytes.confirm_body",
            hex(&enc(&body(Some(1000), guard::report_hash(&report_min)).to_value().expect("body"))),
        ),
        ("bytes.freeze_message_ops_halt_7", hex(&freeze_signing_message("ops-halt", 7).expect("freeze"))),
        ("bytes.freeze_row", hex(&enc(&emergency::freeze_row_value(&freeze_row_7()).expect("freeze row")))),
        ("bytes.reason_blast", hex(&enc(&blast().to_value()))),
        ("bytes.reason_group", hex(&enc(&churn().to_value()))),
        ("bytes.report_minimal", hex(&report_min)),
        (
            "bytes.samples_aa_before_z",
            hex(&samples_list(vec![Sample::new("z", "m", None), Sample::new("aa", "m", Some("name"))])),
        ),
        (
            "bytes.change_map_work_sorted",
            hex(&enc(&guard::change_map(OpKind::Work, &work_sorted_rows(), &[]).expect("map"))),
        ),
        (
            "bytes.op_params_two_sessions",
            hex(&enc(&guard::op_params_value(OpKind::Revert, &revert_sessions()).expect("p"))),
        ),
        ("bytes.bound_removed_unknown_group", hex(&enc(&unknown))),
        ("bytes.inv_instance_t_r1", hex(&enc(&Value::List(vec![s("t"), s("r1")])))),
        ("bytes.report_full", hex(&guard::encode_report(&full_report(false)).expect("full"))),
        (
            "bytes.report_projected_no_leaf",
            hex(&guard::encode_report(&projected_report(&[], &[], &[], &[])).expect("no leaf")),
        ),
        ("bytes.confirm_claim_open", hex(&open.canonical().expect("ce"))),
        ("bytes.confirm_claim_expires", hex(&expires.canonical().expect("ce"))),
        ("change_digest.maintenance_empty", digest(OpKind::Maintenance, &[], &[])),
        ("change_digest.migration_empty", digest(OpKind::Migration, &[], &[])),
        ("change_digest.revert_empty", digest(OpKind::Revert, &[], &[])),
        ("change_digest.revert_two_sessions", digest(OpKind::Revert, &work_sorted_rows(), &revert_sessions())),
        ("change_digest.work_empty", digest(OpKind::Work, &[], &[])),
        ("change_digest.work_filtered", digest(OpKind::Work, &work_filtered_rows(), &[])),
        ("change_digest.work_sorted", digest(OpKind::Work, &work_sorted_rows(), &[])),
        ("confirm_claim.open_id", open.id().expect("id").to_hex()),
        ("confirm_claim.open_message", hex(&open.signing_message().expect("msg"))),
        ("confirm_claim.expires_id", expires.id().expect("id").to_hex()),
        ("confirm_claim.expires_message", hex(&expires.signing_message().expect("msg"))),
        ("inv_instance.t_r1", guard::unique_instance_key("t", "r1").expect("key").to_hex()),
        ("op_params.empty_list", guard::op_params_hash(OpKind::Revert, &[]).expect("p").to_hex()),
        ("op_params.null", guard::op_params_hash(OpKind::Work, &[]).expect("p").to_hex()),
        ("op_params.two_sessions", guard::op_params_hash(OpKind::Revert, &revert_sessions()).expect("p").to_hex()),
        (
            "projection.guard_original",
            guard::projected_root(&guard_original()).expect("root").expect("leaf").to_hex(),
        ),
        ("projection.guard_kept", guard::projected_root(&guard_kept()).expect("root").expect("leaf").to_hex()),
        ("projection.trust_view_actors", guard::projected_trust_view(&ANCHOR, &actors()).expect("view").to_hex()),
        ("projection.trust_view_no_leaf", guard::projected_trust_view(&ANCHOR, &[]).expect("view").to_hex()),
        ("reason_key.actor", rk(inst("a14-rate", None, None, Some("owner")))),
        ("reason_key.anchor", rk(inst("a10-trust-anchor", None, None, Some("trust/anchor.vtx")))),
        ("reason_key.blast", rk(blast())),
        ("reason_key.canary", rk(inst("a9-canary", Some("_canary"), None, Some("c1")))),
        ("reason_key.group_churn", rk(churn())),
        ("reason_key.nonce_reissue", rk(inst("nonce-reissue", Some("places"), None, None))),
        ("record_len.str1", record_len_x(1).to_string()),
        ("record_len.str125", record_len_x(125).to_string()),
        ("record_len.str126", record_len_x(126).to_string()),
        ("record_len.str1048576", record_len_x(1_048_576).to_string()),
        ("report_hash.minimal", guard::report_hash(&report_min).to_hex()),
        ("report_hash.with_reason", rh(&report_with_reason())),
        ("report_hash.full", rh(&full_report(false))),
        ("report_hash.projected_no_candidate", rh(&projected_report(&guard_original(), &leaves(&[("p", 0x76)]), &[], &actors()))),
        ("report_hash.projected_kept", rh(&projected_report(&guard_kept(), &leaves(&[("p", 0x76)]), &[], &actors()))),
        ("report_hash.projected_no_leaf", rh(&projected_report(&[], &[], &[], &[]))),
    ];
    v.sort_by(|a, b| a.0.cmp(b.0));
    v.into_iter().map(|(k, x)| (k.to_owned(), x)).collect()
}

#[test]
fn every_python_vector_matches_byte_for_byte() {
    let mut p = Parser { b: VECTORS.as_bytes(), i: 0 };
    let doc = p.value();
    let Json::Obj(top) = doc else { panic!("object") };
    let vectors = &top.iter().find(|(k, _)| k == "vectors").expect("vectors").1;
    let mut want = Vec::new();
    flatten("", vectors, &mut want);
    // `closed_table` and `materialize` are compared leaf by leaf in tests/e8_t1b.rs.
    want.retain(|(k, _)| !T1B_GROUPS.iter().any(|g| k.starts_with(g)));
    assert_eq!(want.len(), 64, "leaf count");
    let got = engine_vectors();
    for (k, v) in &want {
        let mine = got.iter().find(|(g, _)| g == k).unwrap_or_else(|| panic!("engine has no vector {k}"));
        assert_eq!(&mine.1, v, "{k}");
    }
    assert_eq!(want.len(), got.len(), "engine computes a vector the file does not hold");
}

/// The frozen row of `bytes.freeze_row` (`test_e8_ref.py` `SIG`): the
/// placeholder key and signature have the Ed25519 shape, 32 and 64 bytes.
#[test]
fn the_freeze_row_vector_decodes_as_a_frozen_row() {
    let v = emergency::freeze_row_value(&freeze_row_7()).expect("freeze row");
    let Value::Map(fields) = v else { panic!("map") };
    let rec = Record {
        table: "_guard".into(),
        id: "freeze".into(),
        fields: fields.into_iter().map(|(name, value)| Field { name, nonce: [7; 16], value }).collect(),
    };
    assert_eq!(emergency::decode_freeze(&rec).expect("decodes"), freeze_row_7());
    assert!(guard::decode_control(&rec).is_ok());
}

// ---------------------------------------------------------------- domains and fixed preimages

#[test]
fn domains_are_the_spelled_literals() {
    for (c, lit) in [
        (guard::DOMAIN_CHANGE, &b"cretula/v1/change\0"[..]),
        (guard::DOMAIN_CHANGE_PARAMS, b"cretula/v1/change-params\0"),
        (guard::DOMAIN_REPORT, b"cretula/v1/report\0"),
        (guard::DOMAIN_CONFIRM_REASON, b"cretula/v1/confirm-reason\0"),
        (guard::DOMAIN_CONFIRM_BOUND, b"cretula/v1/confirm-bound\0"),
        (guard::DOMAIN_INV_INSTANCE, b"cretula/v1/inv-instance\0"),
    ] {
        assert_eq!(c, lit);
    }
}

#[test]
fn addendum_instance_key_and_preimages() {
    let l = enc(&Value::List(vec![s("t"), s("r1")]));
    assert_eq!(hex(&l), "070205017405027231");
    let key = guard::unique_instance_key("t", "r1").expect("key");
    assert_eq!(key.to_hex(), "5c0b16d47bda68cf2a1620b1bd9f8dc4208571201c0fe3cacd4c260a73164527");
    assert_eq!(key.0, sha256(&[guard::DOMAIN_INV_INSTANCE, &l].concat()));
    assert_eq!(guard::violation_key(&[s("t"), s("r1")]).expect("key"), key.to_hex());
    let unknown = enc(&Value::List(vec![GroupKey::new("t", None).to_value().expect("g"), s("removed")]));
    let bk = guard::bound_key(Some(&GroupKey::new("t", None)), Metric::Removed).expect("bound");
    assert_eq!(bk.0, sha256(&[guard::DOMAIN_CONFIRM_BOUND, &unknown].concat()));
    let p = enc(&guard::op_params_value(OpKind::Revert, &revert_sessions()).expect("p"));
    assert_eq!(guard::op_params_hash(OpKind::Revert, &revert_sessions()).expect("p").0, sha256(&[guard::DOMAIN_CHANGE_PARAMS, &p].concat()));
    let map = enc(&guard::change_map(OpKind::Work, &work_sorted_rows(), &[]).expect("map"));
    assert!(map.starts_with(CHANGE_MAP_HEAD));
    assert_eq!(guard::change_digest(OpKind::Work, &work_sorted_rows(), &[]).expect("d").0, sha256(&[guard::DOMAIN_CHANGE, &map].concat()));
    let blast_ce = enc(&blast().to_value());
    assert_eq!(blast().key().expect("key").0, sha256(&[guard::DOMAIN_CONFIRM_REASON, &blast_ce].concat()));
}

#[test]
fn addendum_record_lengths_are_the_full_object() {
    for (n, want) in [(1usize, 29i64), (125, 153), (126, 155), (1_048_576, 1_048_608)] {
        assert_eq!(record_len_x(n), want, "{n}");
        let rec = Record {
            table: "t".to_owned(),
            id: "r1".to_owned(),
            fields: vec![Field {
                name: "a".to_owned(),
                nonce: [7; 16],
                value: s(&"x".repeat(n)),
            }],
        };
        assert_eq!(rec.encode().expect("encode").len() as i64, want, "{n}");
        // The record_hash preimage is 56 bytes for all four: not the budget.
        let preimage = cretula::hashing::DOMAIN_RECORD.len() + 1 + 1 + 2 + 1 + 1 + 32;
        assert_eq!(preimage, 56);
    }
    let masked = guard::budget_bytes(&[("t".to_owned(), "r1".to_owned(), None)]).expect("budget");
    assert_eq!(masked, 0);
}

// ---------------------------------------------------------------- change digest

#[test]
fn change_digest_order_exclusion_and_nominal_session() {
    let fwd = guard::change_digest(OpKind::Work, &work_sorted_rows(), &[]).expect("d");
    let mut rev = work_sorted_rows();
    rev.reverse();
    assert_eq!(guard::change_digest(OpKind::Work, &rev, &[]).expect("d"), fwd);
    let kept: Vec<(String, String)> = guard::normalize_changes(&work_filtered_rows())
        .expect("norm")
        .into_iter()
        .map(|c| (c.table, c.id))
        .collect();
    let want = [("_claims", "c-edit"), ("_claims", "c-mask"), ("places", "q")];
    assert_eq!(kept, want.map(|(a, b)| (a.to_owned(), b.to_owned())));
    let dup = [Change::new("t", "a", None, Some(h(1))), Change::new("t", "a", None, Some(h(2)))];
    assert_eq!(code(&guard::change_digest(OpKind::Work, &dup, &[]).unwrap_err()), "Invalid");
    assert_eq!(code(&guard::op_params_value(OpKind::Work, &[SESS]).unwrap_err()), "Invalid");
    let headers = [("s2", "owner"), ("s1", "maintainer"), ("s0", "unattributed")]
        .map(|(a, b)| (a.to_owned(), b.to_owned()));
    assert_eq!(guard::nominal_session_id(&headers).expect("nominal").as_deref(), Some("s1"));
    let only = [("s0".to_owned(), "unattributed".to_owned())];
    assert_eq!(guard::nominal_session_id(&only).expect("nominal"), None);
    let own = GroupKey::new("_sessions", dims(&[]));
    let three = [guard::Impact {
        group: Some(own.clone()),
        metric: Metric::Inserted,
        value: 3,
    }];
    assert_eq!(guard::without_own_session_header(&three, &own).expect("own")[0].value, 2);
}

// ---------------------------------------------------------------- samples and aggregation

#[test]
fn samples_order_by_utf8_keys_not_row_ce() {
    let list = samples_list(vec![
        Sample::new("z", "m", Some("name")),
        Sample::new("aa", "m", Some("name")),
        Sample::new("aa", "m", None),
    ]);
    let Value::List(rows) = ce::decode(&list).expect("decode") else { panic!("list") };
    let firsts: Vec<Value> = rows
        .iter()
        .map(|r| {
            let Value::List(i) = r else { panic!("row") };
            Value::List(vec![i[0].clone(), i[2].clone()])
        })
        .collect();
    assert_eq!(
        firsts,
        vec![
            Value::List(vec![s("aa"), Value::Null]),
            Value::List(vec![s("aa"), s("name")]),
            Value::List(vec![s("z"), s("name")]),
        ]
    );
}

#[test]
fn twenty_one_positions_then_the_ladder() {
    let positions: Vec<Sample> = (0..21).rev().map(|i| Sample::new("places", &format!("p{i:02}"), None)).collect();
    let hits: Vec<Hit> = positions
        .iter()
        .map(|p| Hit {
            instance: blast(),
            raw: Severity::Low,
            unit: s(&p.id),
            sample: Some(p.clone()),
        })
        .collect();
    let agg = guard::aggregate_reason_hits(&hits).expect("agg");
    assert_eq!(agg.len(), 1);
    assert_eq!(agg[0].count, 21);
    assert_eq!(agg[0].samples.len(), 20);
    assert_eq!(agg[0].samples[0].id, "p00");
    assert_eq!(agg[0].samples[19].id, "p19");
    let mut r = minimal_report();
    r.reasons = vec![row(blast(), [Severity::Low; 3], agg[0].count, agg[0].samples.clone())];
    let ids = |body: &[u8]| -> (i64, Vec<String>) {
        let rep = guard::decode_report(body).expect("decode");
        let row = &rep.reasons[0];
        (row.count, row.samples.iter().map(|s| s.id.clone()).collect())
    };
    let small = guard::encode_report(&r).expect("report");
    assert_eq!(ids(&small).1.len(), 20);
    // Push the body past 4 MiB by exactly one byte: the ladder keeps the first 5.
    let base = small.len() - 1;
    r.instruction_ref = "i".repeat(MIB4 - base - 4 + 1);
    let cut = guard::encode_report(&r).expect("cut");
    assert!(cut.len() <= MIB4);
    let (count, kept) = ids(&cut);
    assert_eq!(count, 21);
    assert_eq!(kept, ["p00", "p01", "p02", "p03", "p04"]);
}

#[test]
fn aggregation_takes_the_largest_raw_and_distinct_units() {
    let hit = |raw: Severity, unit: &str, sample: Sample| Hit {
        instance: blast(),
        raw,
        unit: s(unit),
        sample: Some(sample),
    };
    let hits = vec![
        hit(Severity::Low, "u1", Sample::new("z", "m", None)),
        hit(Severity::High, "u1", Sample::new("aa", "m", Some("name"))),
        hit(Severity::Low, "u2", Sample::new("aa", "m", Some("name"))),
    ];
    let mut rev = hits.clone();
    rev.reverse();
    let one = guard::aggregate_reason_hits(&hits).expect("agg");
    let two = guard::aggregate_reason_hits(&rev).expect("agg");
    assert_eq!(one, two);
    assert_eq!(one[0].raw, Severity::High);
    assert_eq!(one[0].count, 2);
    assert_eq!(one[0].samples[0].table, "aa");
    let body = |a: &guard::Aggregate| {
        let mut r = minimal_report();
        r.reasons = vec![row(a.instance.clone(), [a.raw, Severity::None, Severity::High], a.count, a.samples.clone())];
        guard::encode_report(&r).expect("report")
    };
    assert_eq!(body(&one[0]), body(&two[0]));
}

// ---------------------------------------------------------------- report lists

#[test]
fn full_report_shuffled_inputs_give_the_same_body() {
    let a = guard::encode_report(&full_report(false)).expect("a");
    let b = guard::encode_report(&full_report(true)).expect("b");
    assert_eq!(a, b);
    let back = guard::decode_report(&a).expect("decode");
    assert_eq!(guard::encode_report(&back).expect("again"), a);
    assert_eq!(back.disabled, ["a10", "a2"]);
    assert_eq!(back.unverified.len(), 2);
    assert_eq!(back.trust.records_dropped, [(2, 0, 1), (3, 1, 3)]);
    let OpArgs::RestoreAt { keys, .. } = &back.op.args else { panic!("args") };
    assert_eq!(keys.iter().map(|(t, _)| t.as_str()).collect::<Vec<_>>(), ["A", "b"]);
    let places: Vec<Vec<u8>> = back
        .groups
        .iter()
        .filter(|g| g.group.table == "places")
        .map(|g| enc(&g.group.dims.clone().map_or(Value::Null, Value::List)))
        .collect();
    assert_eq!(places[..3], [vec![0x00], vec![0x07, 0x00], vec![0x07, 0x01, 0x00]]);
    let drift: Vec<bool> = back.drift.as_ref().expect("drift").groups.iter().map(|g| g.group.dims.is_none()).collect();
    assert_eq!(drift, [true, false]);
}

fn swap_key(body: &[u8], key: &str, new: Value) -> Vec<u8> {
    let Value::Map(m) = ce::decode(body).expect("decode") else { panic!("map") };
    enc(&Value::Map(m.into_iter().map(|(k, v)| if k == key { (k, new.clone()) } else { (k, v) }).collect()))
}

fn get(body: &[u8], key: &str) -> Value {
    let Value::Map(m) = ce::decode(body).expect("decode") else { panic!("map") };
    m.into_iter().find(|(k, _)| k == key).expect("key").1
}

#[test]
fn shuffled_encoded_lists_are_rejected() {
    let body = guard::encode_report(&full_report(false)).expect("full");
    for key in ["groups", "fields", "export", "invariants", "reasons", "unverified", "disabled"] {
        let Value::List(mut items) = get(&body, key) else { panic!("{key}") };
        items.reverse();
        let bad = swap_key(&body, key, Value::List(items));
        assert_eq!(code(&guard::decode_report(&bad).unwrap_err()), "Invalid", "{key}");
    }
    let dup = swap_key(&body, "disabled", Value::List(vec![s("a10"), s("a10")]));
    assert_eq!(code(&guard::decode_report(&dup).unwrap_err()), "Invalid");
    let undelete = |rows: Vec<(&str, u8)>| Op {
        kind: OpKind::Work,
        params: vec![],
        entry: Entry::Undelete,
        args: OpArgs::Undelete(rows.into_iter().map(|(id, b)| ("t".to_owned(), id.to_owned(), h(b))).collect()),
    };
    assert_eq!(
        enc(&undelete(vec![("b", 1), ("a", 2)]).to_value().expect("op")),
        enc(&undelete(vec![("a", 2), ("b", 1)]).to_value().expect("op"))
    );
    for rows in [vec![("a", 1), ("a", 1)], vec![("a", 1), ("a", 2)]] {
        assert_eq!(code(&undelete(rows).to_value().unwrap_err()), "Invalid");
    }
    let mut r = minimal_report();
    r.op = undelete(vec![("b", 1), ("a", 2)]);
    let good = guard::encode_report(&r).expect("undelete report");
    let Value::Map(op) = get(&good, "op") else { panic!("op") };
    let Value::List(mut args) = op[3].1.clone() else { panic!("args") };
    args.reverse();
    let mut op = op;
    op[3].1 = Value::List(args);
    assert_eq!(code(&guard::decode_report(&swap_key(&good, "op", Value::Map(op))).unwrap_err()), "Invalid");
}

#[test]
fn records_dropped_and_disabled_aggregate() {
    let mut r = minimal_report();
    r.trust.records_dropped = vec![(3, 1, 2), (3, 1, 5), (2, 1, 0)];
    r.disabled = vec!["a2".to_owned(), "a10".to_owned()];
    let back = guard::decode_report(&guard::encode_report(&r).expect("r")).expect("d");
    assert_eq!(back.trust.records_dropped, [(3, 1, 7)]);
    assert_eq!(back.disabled, ["a10", "a2"]);
    r.trust.records_dropped = vec![(1, 1, 1)];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    r.trust.records_dropped = vec![(1, 2, 1)];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    r.trust.records_dropped = vec![(2, 1, i64::MAX), (2, 1, 1)];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Limit");
}

#[test]
fn four_bad_bodies_and_the_loader() {
    let good = guard::encode_report(&report_with_reason()).expect("good");
    let Value::List(reasons) = get(&good, "reasons") else { panic!("reasons") };
    let Value::List(first) = reasons[0].clone() else { panic!("row") };
    let mut many = first.clone();
    many[7] = Value::List((0..21).map(|i| Value::List(vec![s("places"), s(&format!("p{i:02}")), Value::Null])).collect());
    let bads = [
        swap_key(&good, "roots", Value::Map(vec![("db".to_owned(), Value::Null), ("levels".to_owned(), Value::Null)])),
        swap_key(&good, "reasons", Value::List(vec![Value::List(first[..3].to_vec())])),
        swap_key(&good, "reasons", Value::List(vec![Value::List(many)])),
        swap_key(&good, "invariants", Value::List(vec![Value::List(vec![s("r"), s("ok"), Value::Int(0)])])),
    ];
    for bad in &bads {
        assert_eq!(code(&guard::decode_report(bad).unwrap_err()), "Invalid");
        let loaded = guard::load_report_record(&guard::report_id(bad), bad);
        assert!(matches!(loaded, Err(Unparseable::Decode(_))), "{loaded:?}");
    }
    assert!(guard::load_report_record(&guard::report_id(&good), &good).is_ok());
    let mut wrong = guard::report_id(&good);
    wrong.replace_range(63.., if wrong.ends_with('0') { "1" } else { "0" });
    assert_eq!(guard::load_report_record(&wrong, &good), Err(Unparseable::IdMismatch));
    let levels = swap_key(&good, "roots", Value::Map(vec![("db".to_owned(), Value::Bytes(DB.0.to_vec())), ("levels".to_owned(), Value::List(vec![]))]));
    assert_eq!(code(&guard::decode_report(&levels).unwrap_err()), "Invalid");
}

#[test]
fn invariant_rows_keys_and_verdicts() {
    let key = guard::unique_instance_key("t", "r1").expect("key").to_hex();
    let inv = |rule: &str, count: i64, v: Vec<(String, i64)>| {
        let mut r = minimal_report();
        r.invariants = vec![InvariantRow {
            rule_id: rule.to_owned(),
            status: InvariantStatus::Violated,
            count,
            violations: v,
        }];
        guard::encode_report(&r)
    };
    assert!(inv("u", 1, vec![(key.clone(), 1)]).is_ok());
    let mut short = key.clone();
    short.pop();
    for wrong in [key.to_uppercase(), short, format!("{key}0")] {
        assert_eq!(code(&inv("u", 1, vec![(wrong, 1)]).unwrap_err()), "Invalid");
    }
    assert_eq!(code(&inv("u", 2, vec![(key.clone(), 1), (key.clone(), 2)]).unwrap_err()), "Invalid");
    assert_eq!(code(&inv("a12", 0, vec![]).unwrap_err()), "Invalid");
    assert_eq!(code(&inv("u", 0, vec![(key.clone(), 1)]).unwrap_err()), "Invalid");
    let good = inv("u", 1, vec![(key.clone(), 1)]).expect("good");
    let upper = swap_key(
        &good,
        "invariants",
        Value::List(vec![Value::List(vec![s("u"), s("violated"), Value::Int(1), Value::List(vec![Value::List(vec![s(&key.to_uppercase()), Value::Int(1)])])])]),
    );
    assert_eq!(code(&guard::decode_report(&upper).unwrap_err()), "Invalid");
    let twenty_five: Vec<(String, i64)> =
        (0..25).map(|i| (guard::unique_instance_key("t", &format!("r{i}")).expect("k").to_hex(), 1)).collect();
    assert_eq!(code(&inv("u", 25, twenty_five.clone()).unwrap_err()), "Invalid");
    let mut sorted = twenty_five;
    sorted.sort();
    let back = guard::decode_report(&inv("u", 25, sorted[..20].to_vec()).expect("20")).expect("d");
    assert_eq!((back.invariants[0].count, back.invariants[0].violations.len()), (25, 20));
    let mut r = minimal_report();
    for (v, ok) in [
        (Verdict::Allow, true),
        (Verdict::Reject, true),
        (Verdict::Confirm(Severity::Low), true),
        (Verdict::Confirm(Severity::High), true),
        (Verdict::Confirm(Severity::Critical), true),
        (Verdict::Confirm(Severity::None), false),
        (Verdict::Confirm(Severity::Reject), false),
    ] {
        r.verdict = v;
        assert_eq!(guard::encode_report(&r).is_ok(), ok, "{v:?}");
    }
    let body = guard::encode_report(&minimal_report()).expect("m");
    for (kind, sev) in [("allow", s("low")), ("confirm", Value::Null), ("reject", s("high")), ("confirm", s("none"))] {
        let bad = swap_key(&body, "verdict", Value::Map(vec![("kind".to_owned(), s(kind)), ("severity".to_owned(), sev)]));
        assert_eq!(code(&guard::decode_report(&bad).unwrap_err()), "Invalid", "{kind}");
    }
}

#[test]
fn report_size_ladder_with_real_lengths() {
    let samples: Vec<Sample> = (0..20).map(|i| Sample::new("places", &format!("p{i:02}"), None)).collect();
    let keys: Vec<(String, i64)> =
        (0..20).map(|i| (guard::unique_instance_key("t", &format!("r{i:02}")).expect("k").to_hex(), 1)).collect();
    let mut keys_sorted = keys.clone();
    keys_sorted.sort();
    let build = |keep: usize, pad: usize| {
        let mut r = minimal_report();
        r.reasons = vec![row(blast(), [Severity::Low; 3], 20, samples[..keep].to_vec())];
        r.invariants = vec![InvariantRow {
            rule_id: "uniq".to_owned(),
            status: InvariantStatus::Violated,
            count: 20,
            violations: keys_sorted[..keep].to_vec(),
        }];
        r.instruction_ref = "i".repeat(pad);
        r
    };
    let pad0 = 3_000_000;
    let len_at = |keep: usize| guard::encode_report(&build(keep, pad0)).expect("len").len() - pad0;
    let (full, five, zero) = (len_at(20), len_at(5), len_at(0));
    let exact = guard::encode_report(&build(20, MIB4 - full)).expect("exact");
    assert_eq!(exact.len(), MIB4);
    assert_eq!(guard::decode_report(&exact).expect("d").reasons[0].samples.len(), 20);
    let to_five = guard::encode_report(&build(20, MIB4 - full + 1)).expect("five");
    let back = guard::decode_report(&to_five).expect("d");
    assert_eq!((back.reasons[0].count, back.reasons[0].samples.len()), (20, 5));
    assert_eq!((back.invariants[0].count, back.invariants[0].violations.len()), (20, 5));
    let to_zero = guard::encode_report(&build(20, MIB4 - five + 1)).expect("zero");
    let back = guard::decode_report(&to_zero).expect("d");
    assert_eq!((back.reasons[0].samples.len(), back.invariants[0].violations.len()), (0, 0));
    let over = guard::encode_report(&build(20, MIB4 - zero + 1)).unwrap_err();
    assert_eq!(code(&over), "Limit");
    let mut long = exact.clone();
    long.push(0);
    assert_eq!(code(&guard::decode_report(&long).unwrap_err()), "Invalid");
    assert!(matches!(guard::load_report_record(&guard::report_id(&long), &long), Err(Unparseable::Decode(_))));
}

// ---------------------------------------------------------------- closed table and dimensions

fn example(code: &str, shape: Shape) -> ReasonInstance {
    let hexid = "ab".repeat(32);
    let (t, d, x): (Option<&str>, Option<Vec<Value>>, Option<&str>) = match shape {
        Shape::AllNull => (None, None, None),
        Shape::Group => (Some("places"), gb(), None),
        Shape::Table => (Some("places"), None, None),
        Shape::Field => (Some("places"), None, Some("name")),
        Shape::Canary => (Some("_canary"), None, Some("c1")),
        Shape::Anchor => (None, None, Some("trust/anchor.vtx")),
        Shape::Actor => (None, None, Some("owner")),
        Shape::Control => (Some("_policy"), None, Some("rule-1")),
        Shape::GuardFreeze => (Some("_guard"), None, Some("freeze")),
        Shape::GuardLimits => (Some("_guard"), None, Some("limits")),
        Shape::Session => (Some("_sessions"), None, Some(hexid.as_str())),
        Shape::Claim => (Some("_claims"), None, Some(hexid.as_str())),
        Shape::Grant => (Some("_grants"), None, Some(hexid.as_str())),
        Shape::InvRule => (Some("_guard"), None, Some("uniq-name")),
    };
    let i = ReasonInstance::new(code, t, d, x).unwrap_or_else(|e| panic!("{code} {shape:?}: {e}"));
    assert_eq!(ReasonInstance::from_value(&i.to_value()).expect("back"), i);
    i
}

#[test]
fn closed_table_one_positive_per_code_and_wrong_content() {
    let codes: Vec<&str> = guard::reason_codes().collect();
    assert_eq!(codes.len(), 89);
    assert_eq!(codes.iter().filter(|c| guard::is_confirmable(c) == Some(true)).count(), 52);
    for c in &codes {
        for shape in guard::code_shapes(c).expect("shapes") {
            example(c, *shape);
        }
    }
    let bad = |c: &str, t: Option<&str>, d: Option<Vec<Value>>, x: Option<&str>| {
        assert_eq!(code(&ReasonInstance::new(c, t, d, x).unwrap_err()), "Invalid", "{c}");
    };
    bad("a10-trust-anchor", Some("places"), None, Some("trust/anchor.vtx"));
    bad("a10-trust-anchor", None, None, None);
    bad("a10-trust-anchor", None, None, Some("trust/other"));
    bad("a2-unverified", Some("places"), gb(), None);
    bad("grant-missing", Some("_grants"), None, Some("name"));
    bad("a9-canary", Some("places"), None, Some("c1"));
    bad("a1-blast-radius", Some("places"), None, None);
    bad("a1-unknown", None, None, None);
    bad("inv-violated", Some("_guard"), None, Some("a3"));
    bad("a10-rule-loosened", Some("places"), None, Some("r"));
    let v = Value::List(vec![s("a1-blast-radius"), Value::Int(2), Value::List(vec![Value::Null; 3])]);
    assert_eq!(code(&ReasonInstance::from_value(&v).unwrap_err()), "Invalid");
    // The report table and are separate checks.
    assert!(reason_code("a1-blast-radius", "deletes").is_err());
    assert!(reason_code("nonce-reissue", "deletes").is_ok());
    let mut r = minimal_report();
    r.reasons = vec![row(blast(), [Severity::Low; 3], 1, vec![])];
    assert!(guard::encode_report(&r).is_ok());
    r.reasons = vec![row(inst("nonce-reissue", Some("t"), None, None), [Severity::Reject, Severity::Reject, Severity::Low], 1, vec![])];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    r.reasons = vec![row(churn(), [Severity::High, Severity::High, Severity::High], 1, vec![])];
    assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
}

#[test]
fn dimension_domain_edges_and_projection() {
    let ok = |v: Value| guard::dim_code_ok(&v);
    assert!(ok(Value::Int(9999)) && !ok(Value::Int(10000)) && !ok(Value::Int(-1)));
    assert!(ok(s(&"a".repeat(32))) && !ok(s(&"a".repeat(33))));
    assert!(ok(s("ab1234")) && !ok(s("ab12345")));
    assert!(!ok(s("Gb")) && !ok(s("台北")) && !ok(s("gb-")) && !ok(s("-gb")) && !ok(s("g--b")) && !ok(s("")));
    assert!(ok(s("a-b.c_d")) && ok(Value::Bool(true)) && ok(Value::Null));
    assert!(!ok(Value::Bytes(vec![1])) && !ok(Value::Num("1.5".to_owned())));
    assert_eq!(guard::dim_project(None), Value::Null);
    assert_eq!(guard::dim_project(Some(&Value::Null)), Value::Null);
    assert_eq!(guard::dim_project(Some(&s("gb"))), s("gb"));
    assert_eq!(guard::dim_project(Some(&s("A secret"))), Value::Null);
    assert_eq!(guard::dim_project(Some(&Value::List(vec![s("gb")]))), Value::Null);
    assert_eq!(guard::dim_project(Some(&Value::Map(vec![]))), Value::Null);
    let nine = vec![s("a"); 9];
    assert!(GroupKey::new("t", Some(nine)).to_value().is_err());
}

#[test]
fn unknown_group_rows_and_bound_keys() {
    let mut r = minimal_report();
    r.groups = vec![group("t", None, [0, 0, 1, 2, 0, 0])];
    assert!(guard::encode_report(&r).is_ok());
    for n in [[1, 0, 0, 1, 0, 0], [0, 0, 0, 1, 0, 1]] {
        r.groups = vec![group("t", None, n)];
        assert_eq!(code(&guard::encode_report(&r).unwrap_err()), "Invalid");
    }
    let k = |d: Option<Vec<Value>>| guard::bound_key(Some(&GroupKey::new("t", d)), Metric::Removed).expect("k");
    let (a, b, c) = (k(None), k(dims(&[])), k(dims(&[Value::Null])));
    assert!(a != b && b != c && a != c);
    assert!(guard::bound_key(None, Metric::Inserted).is_err());
    assert!(guard::bound_key(Some(&GroupKey::new("t", None)), Metric::LossWeight).is_err());
}

// ---------------------------------------------------------------- projection (report keys 6 and 7)

#[test]
fn projection_three_cases() {
    let original: Vec<(Vec<u8>, Hash)> = guard_original().into_iter().map(|(k, v)| (k.into_bytes(), v)).collect();
    let raw_root = prolly::build(&original).expect("build").root;
    assert_eq!(guard::projected_root(&guard_original()).expect("p"), Some(raw_root));
    let kept = guard::projected_root(&guard_kept()).expect("p").expect("leaf");
    assert_ne!(kept, raw_root);
    assert_eq!(guard::projected_root(&[]).expect("p"), None);
    let none = guard::encode_report(&projected_report(&[], &[], &[], &[])).expect("r");
    assert_eq!(
        get(&none, "policy"),
        Value::Map(vec![
            ("guard".to_owned(), Value::Null),
            ("policy".to_owned(), Value::Null),
            ("schema".to_owned(), Value::Null),
        ])
    );
    assert_eq!(
        guard::projected_trust_view(&ANCHOR, &[]).expect("v"),
        cretula::evidence::view_id(&ANCHOR, &prolly::empty_root())
    );
    let dup = leaves(&[("a", 1), ("a", 2)]);
    assert!(guard::projected_root(&dup).is_err());
}

// ---------------------------------------------------------------- confirmation bodies

fn raw_claim(body: Vec<(String, Value)>) -> Claim {
    Claim {
        kind: "confirm".to_owned(),
        subject: Subject::Change(empty_digest()),
        actor: "owner".to_owned(),
        valid_ms: VALID_MS,
        body,
        session: SESS,
        supersedes: None,
    }
}

fn padded(pairs: usize, bumps: usize) -> ConfirmBody {
    ConfirmBody {
        expires_ms: None,
        bounds: (0..pairs).map(|i| (Hash(sha256(&i.to_be_bytes())), if i < bumps { 64 } else { 0 })).collect(),
        max_severity: Severity::Low,
        reasons_acked: vec![],
        report_hash_seen: h(9),
    }
}

#[test]
fn confirm_body_four_kib_and_limits() {
    let size = |p: usize, b: usize| raw_claim(padded(p, b).to_entries().expect("e")).canonical().expect("ce").len();
    let mut pairs = 0;
    while size(pairs + 1, 0) <= 4096 {
        pairs += 1;
    }
    let bumps = 4096 - size(pairs, 0);
    let exact = raw_claim(padded(pairs, bumps).to_entries().expect("e"));
    assert_eq!(exact.canonical().expect("ce").len(), 4096);
    assert_eq!(exact.malformed(), None);
    assert!(ConfirmBody::read(&exact.body).is_some());
    assert!(guard::confirm_claim(Subject::Change(empty_digest()), "owner", VALID_MS, SESS, &padded(pairs, bumps)).is_ok());
    let over = raw_claim(padded(pairs, bumps + 1).to_entries().expect("e"));
    assert_eq!(over.canonical().expect("ce").len(), 4097);
    assert!(over.malformed().is_some());
    let err = guard::confirm_claim(Subject::Change(empty_digest()), "owner", VALID_MS, SESS, &padded(pairs, bumps + 1));
    assert_eq!(code(&err.unwrap_err()), "Limit");
    // The item caps fire before the 4 KiB check, so a cut to 128 or 256 shows.
    let which = |r: cretula::Result<Vec<(String, Value)>>| match r {
        Err(cretula::Error::Limit { what, max }) => (what, max),
        other => panic!("{other:?}"),
    };
    assert_eq!(which(padded(129, 0).to_entries()), ("impact_bounds_seen pairs", 128));
    let acked = ConfirmBody {
        reasons_acked: (0..257u32).map(|i| Hash(sha256(&i.to_be_bytes()))).collect(),
        ..padded(0, 0)
    };
    assert_eq!(which(acked.to_entries()), ("reasons_acked", 256));
    assert_eq!(which(padded(128, 0).to_entries()), ("confirm body", 4096));
    let fits = ConfirmBody {
        reasons_acked: acked.reasons_acked[..256].to_vec(),
        ..padded(0, 0)
    };
    assert_eq!(code(&fits.to_entries().unwrap_err()), "Limit", "256 keys alone are over 4 KiB");
}

#[test]
fn confirm_body_shapes_e4_and_e8() {
    let good = body(Some(VALID_MS + HOUR_MS), h(7)).to_entries().expect("good");
    assert!(ConfirmBody::read(&good).is_some());
    assert_eq!(raw_claim(good.clone()).malformed(), None);
    let mut reversed = good.clone();
    reversed.reverse();
    assert!(raw_claim(reversed).malformed().is_some(), "E4 judges key order");
    let e8_only = |entries: Vec<(String, Value)>, what: &str| {
        assert_eq!(raw_claim(entries.clone()).malformed(), None, "{what} passes E4");
        assert!(ConfirmBody::read(&entries).is_none(), "{what} is confirm-shape");
    };
    let without = |name: &str| good.iter().filter(|(n, _)| n != name).cloned().collect::<Vec<_>>();
    e8_only(without("report_hash_seen"), "missing key");
    let mut extra = good.clone();
    extra.push(("zzz".to_owned(), s("x")));
    e8_only(extra, "extra key");
    let with = |name: &str, v: Value| good.iter().map(|(n, x)| (n.clone(), if n == name { v.clone() } else { x.clone() })).collect::<Vec<_>>();
    let k1 = Value::Bytes(h(1).0.to_vec());
    let k2 = Value::Bytes(h(2).0.to_vec());
    e8_only(with("impact_bounds_seen", Value::List(vec![k1.clone()])), "odd list");
    e8_only(with("impact_bounds_seen", Value::List(vec![k1.clone(), Value::Int(0), k1.clone(), Value::Int(0)])), "repeated bound");
    e8_only(with("impact_bounds_seen", Value::List(vec![k2.clone(), Value::Int(0), k1.clone(), Value::Int(0)])), "bounds out of order");
    e8_only(with("reasons_acked", Value::List(vec![k1.clone(), k1.clone()])), "repeated reason");
    e8_only(with("reasons_acked", Value::List(vec![k2, k1])), "reasons out of order");
    e8_only(with("max_severity", s("none")), "severity none");
    assert_eq!(ConfirmStatus::FAILURES.len(), 12);
    assert_eq!(ConfirmStatus::first([ConfirmStatus::Bounds, ConfirmStatus::Subject, ConfirmStatus::Shape]), ConfirmStatus::Shape);
    assert_eq!(ConfirmStatus::first([]), ConfirmStatus::Ok);
    let codes: Vec<&str> = ConfirmStatus::FAILURES.iter().map(|c| c.code()).collect();
    assert_eq!(
        codes,
        [
            "confirm-shape",
            "confirm-subject",
            "confirm-unconfirmable",
            "confirm-self",
            "confirm-new-key",
            "confirm-role",
            "confirm-automation-window",
            "confirmation-expired",
            "confirmation-expiring",
            "confirm-reasons",
            "confirm-severity",
            "confirm-bounds",
        ]
    );
    assert_eq!(guard::CONFIRM_PAIR_MISSING, "confirm-pair-missing");
}
