// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Emergency stop as pure state (`guard::emergency`). Case by case
//! against `tests/ref_py/e8_t4_emergency_vectors.json` (computed by
//! `e8_t4_emergency_ref.py` from the `e8_ref.py` freeze fixtures, not by this
//! crate), plus the acceptance cases the fixtures do not cover, and the
//! integration of `guard::detect` with `step_freeze`, `exempt_rows`, and
//! `classify_suspends_row`. Every key is made here from a fixed test
//! seed and is test only.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};
use std::slice;
use std::sync::OnceLock;

use cretula::ce::{self, Value};
use cretula::evidence::{
    ActorKey, AnchorStatement, NAMESPACE, PublicKey, Role, Sig, TrustView, freeze_signing_message,
    suspend_signing_message, verify_anchor_chain,
};
use cretula::guard::emergency::{
    self as em, FreezeEdit, FreezeOutcome, Refusal, Standing, SuspendEdit, SuspendOutcome, Suspensions,
};
use cretula::guard::hard_reject::{Layer, code_layer};
use cretula::guard::{
    self, DetectInput, Detection, DriftInput, FreezeRow, GuardConfig, GuardRow, Key, Levels, Materialized, Nominal,
    OpKind, RateInput, Row, Scope, Severity, Shape, Snapshot, TrustInputs, Version, code_shapes, is_confirmable,
    raw_severities,
};
use cretula::record::{Field, Nonce, Record};
use cretula::systables::{Suspension, SystemRecord};
use cretula::{Error, Hash};
use e4_common::{public_key, seed, sshsig_sign};

const VECTORS: &str = include_str!("ref_py/e8_t4_emergency_vectors.json");
const T1A_VECTORS: &str = include_str!("ref_py/e8_vectors.json");
const REASON: &str = "ops-halt";
const OTHER: &str = "disk-full";
const MAX: i64 = i64::MAX;

/// Name, seed, role before the step. Same names as the Python driver.
const SIGNERS: [(&str, u8, Option<Role>); 6] = [
    ("owner", 1, Some(Role::Owner)),
    ("maintainer", 2, Some(Role::Maintainer)),
    ("automation", 3, Some(Role::Automation)),
    ("release", 4, Some(Role::Release)),
    ("stranger", 5, None),
    ("ada", 6, None),
];

fn keys() -> &'static [(&'static str, PublicKey, Option<Role>)] {
    static KEYS: OnceLock<Vec<(&'static str, PublicKey, Option<Role>)>> = OnceLock::new();
    KEYS.get_or_init(|| SIGNERS.iter().map(|(n, s, r)| (*n, PublicKey::Ed25519(public_key(&seed(*s))), *r)).collect())
}

fn seed_of(name: &str) -> u8 {
    SIGNERS.iter().find(|s| s.0 == name).expect("signer").1
}

fn key_of(name: &str) -> PublicKey {
    keys().iter().find(|k| k.0 == name).expect("signer").1.clone()
}

fn name_of(key: &PublicKey) -> &'static str {
    keys().iter().find(|k| k.1 == *key).expect("known key").0
}

/// The fixture's view before the step.
fn roles(key: &PublicKey) -> Option<Role> {
    keys().iter().find(|k| k.1 == *key).and_then(|k| k.2)
}

fn role_named(name: &str) -> Option<Role> {
    SIGNERS.iter().find(|s| s.0 == name).and_then(|s| s.2)
}

fn sig_over(name: &str, msg: &[u8]) -> Sig {
    let s = seed(seed_of(name));
    Sig::ed25519(public_key(&s), sshsig_sign(&s, NAMESPACE, msg))
}

/// A freeze signature; `good = false` signs another message.
fn freeze_sig(name: &str, reason: &str, epoch: i64, good: bool) -> Sig {
    let msg = match u64::try_from(epoch) {
        Ok(e) if good => freeze_signing_message(reason, e).unwrap_or_else(|_| b"not a reason".to_vec()),
        _ => b"another message".to_vec(),
    };
    sig_over(name, &msg)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn record(table: &str, id: &str, fields: Vec<(String, Value)>, seed: u8) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields.into_iter().enumerate().map(|(i, (name, value))| Field { name, nonce: nonce(seed, i), value }).collect(),
    }
}

fn key(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

// ---------------------------------------------------------------- freeze row specs (mirror the Python driver)

#[derive(Clone, Copy)]
enum Spec {
    Open(i64),
    Frozen { epoch: i64, reason: &'static str, signer: &'static str, good: bool },
    Garbled,
    BadKey(i64),
}

fn frozen(epoch: i64) -> Spec {
    Spec::Frozen { epoch, reason: REASON, signer: "owner", good: true }
}

fn frozen_by(epoch: i64, signer: &'static str) -> Spec {
    Spec::Frozen { epoch, reason: REASON, signer, good: true }
}

fn row_of(spec: Spec) -> FreezeRow {
    match spec {
        Spec::Open(epoch) => FreezeRow { frozen: false, epoch, reason: None, sig: None },
        Spec::Frozen { epoch, reason, signer, good } => {
            let sig = freeze_sig(signer, reason, epoch, good);
            FreezeRow { frozen: true, epoch, reason: Some(reason.to_owned()), sig: Some((sig.key().bytes(), sig.sig().to_vec())) }
        }
        Spec::BadKey(epoch) => {
            FreezeRow { frozen: true, epoch, reason: Some(REASON.to_owned()), sig: Some((vec![0x61; 31], vec![0; 64])) }
        }
        Spec::Garbled => unreachable!("a garbled row has no typed form"),
    }
}

fn freeze_record(spec: Spec) -> Record {
    let fields = match spec {
        Spec::Garbled => vec![
            ("frozen".to_owned(), Value::Int(1)),
            ("freeze_epoch".to_owned(), Value::Int(2)),
            ("reason".to_owned(), Value::Null),
            ("sig".to_owned(), Value::Null),
        ],
        // Control encoding and decoding both refuse the bad key now (one
        // E4 shape rule), so the candidate is written field by field.
        Spec::BadKey(_) => raw_freeze_fields(&row_of(spec)),
        _ => match em::freeze_row_value(&row_of(spec)).expect("row") {
            Value::Map(m) => m,
            _ => unreachable!(),
        },
    };
    record("_guard", "freeze", fields, 0x40)
}

/// The four freeze fields in order, unchecked: a malformed candidate or
/// leaf.
fn raw_freeze_fields(row: &FreezeRow) -> Vec<(String, Value)> {
    let sig = row.sig.as_ref().map_or(Value::Null, |(k, s)| {
        Value::Map(vec![("key".into(), Value::Bytes(k.clone())), ("sig".into(), Value::Bytes(s.clone()))])
    });
    vec![
        ("frozen".into(), Value::Bool(row.frozen)),
        ("freeze_epoch".into(), Value::Int(row.epoch)),
        ("reason".into(), row.reason.clone().map_or(Value::Null, Value::Str)),
        ("sig".into(), sig),
    ]
}

fn version(spec: Spec) -> Version {
    Version::Full(freeze_record(spec))
}

fn desc(row: &FreezeRow) -> String {
    match (&row.reason, &row.sig) {
        (Some(r), Some((k, _))) if row.frozen => {
            format!("1/{}/{r}/{}", row.epoch, name_of(&PublicKey::from_bytes(k).expect("key")))
        }
        _ => format!("0/{}/-/-", row.epoch),
    }
}

fn error_kind(e: &Error) -> &'static str {
    match e {
        Error::Invalid { .. } => "invalid",
        Error::Limit { .. } => "limit",
        _ => "other",
    }
}

fn outcome(r: cretula::Result<FreezeOutcome>) -> String {
    match r {
        Ok(FreezeOutcome::Write(row)) => format!("write:{}", desc(&row)),
        Ok(FreezeOutcome::Unchanged(row)) => format!("unchanged:{}", desc(&row)),
        Ok(FreezeOutcome::Stale { .. }) => "reject:epoch-mismatch".to_owned(),
        Ok(FreezeOutcome::Refused(x)) => format!("reject:{}", x.code()),
        Err(e) => format!("error:{}", error_kind(&e)),
    }
}

fn edit_code(e: FreezeEdit) -> String {
    e.code().unwrap_or("no-reason").to_owned()
}

// ---------------------------------------------------------------- the cases, same names as the driver

type FreezeCase = (&'static str, Option<Spec>, &'static str, i64, &'static str, bool);

fn freeze_cases() -> Vec<FreezeCase> {
    vec![
        ("af_absent_e0_owner", None, REASON, 0, "owner", true),
        ("af_open3_e3_automation", Some(Spec::Open(3)), REASON, 3, "automation", true),
        ("af_open3_e3_maintainer", Some(Spec::Open(3)), REASON, 3, "maintainer", true),
        ("af_open3_e2_owner", Some(Spec::Open(3)), REASON, 2, "owner", true),
        ("af_open3_e4_owner", Some(Spec::Open(3)), REASON, 4, "owner", true),
        ("af_frozen3_same_automation", Some(frozen(3)), REASON, 3, "automation", true),
        ("af_frozen3_other_reason_owner", Some(frozen(3)), OTHER, 3, "owner", true),
        ("af_frozen3_badsig_automation", Some(frozen(3)), REASON, 3, "automation", false),
        ("af_frozen3_release", Some(frozen(3)), REASON, 3, "release", true),
        ("af_frozen3_stranger", Some(frozen(3)), REASON, 3, "stranger", true),
        ("af_frozen3_e2_owner", Some(frozen(3)), REASON, 2, "owner", true),
        ("af_open3_badsig_owner", Some(Spec::Open(3)), REASON, 3, "owner", false),
        ("af_open3_release", Some(Spec::Open(3)), REASON, 3, "release", true),
        ("af_open3_badsig_release", Some(Spec::Open(3)), REASON, 3, "release", false),
        ("af_open3_bad_reason_owner", Some(Spec::Open(3)), "BAD!", 3, "owner", true),
        ("af_open3_negative_owner", Some(Spec::Open(3)), REASON, -1, "owner", true),
    ]
}

fn unfreeze_cases() -> Vec<(&'static str, Option<Spec>, &'static str)> {
    vec![
        ("uf_frozen3_owner", Some(frozen(3)), "owner"),
        ("uf_frozen3_maintainer", Some(frozen(3)), "maintainer"),
        ("uf_frozen3_automation", Some(frozen(3)), "automation"),
        ("uf_frozen3_release", Some(frozen(3)), "release"),
        ("uf_open3_owner", Some(Spec::Open(3)), "owner"),
        ("uf_absent_owner", None, "owner"),
        ("uf_open3_automation", Some(Spec::Open(3)), "automation"),
        ("uf_frozenmax_owner", Some(frozen(MAX)), "owner"),
    ]
}

fn direct_cases() -> Vec<(&'static str, Option<Spec>, Option<Spec>)> {
    let bad = |epoch| Spec::Frozen { epoch, reason: REASON, signer: "owner", good: false };
    let other_reason = Spec::Frozen { epoch: 2, reason: OTHER, signer: "owner", good: true };
    vec![
        ("cd_absent_absent", None, None),
        ("cd_absent_freeze0_owner", None, Some(frozen(0))),
        ("cd_absent_freeze0_automation", None, Some(frozen_by(0, "automation"))),
        ("cd_absent_freeze0_release", None, Some(frozen_by(0, "release"))),
        ("cd_absent_freeze0_badsig", None, Some(bad(0))),
        ("cd_absent_freeze1_owner", None, Some(frozen(1))),
        ("cd_absent_open1", None, Some(Spec::Open(1))),
        ("cd_open2_freeze2_owner", Some(Spec::Open(2)), Some(frozen(2))),
        ("cd_open2_freeze1_owner", Some(Spec::Open(2)), Some(frozen(1))),
        ("cd_open2_freeze3_owner", Some(Spec::Open(2)), Some(frozen(3))),
        ("cd_open2_deleted", Some(Spec::Open(2)), None),
        ("cd_open2_same", Some(Spec::Open(2)), Some(Spec::Open(2))),
        ("cd_open2_open3", Some(Spec::Open(2)), Some(Spec::Open(3))),
        ("cd_open2_open1", Some(Spec::Open(2)), Some(Spec::Open(1))),
        ("cd_frozen2_unfreeze3", Some(frozen(2)), Some(Spec::Open(3))),
        ("cd_frozen2_open4", Some(frozen(2)), Some(Spec::Open(4))),
        ("cd_frozen2_open2", Some(frozen(2)), Some(Spec::Open(2))),
        ("cd_frozen2_same", Some(frozen(2)), Some(frozen(2))),
        ("cd_frozen2_other_signer", Some(frozen(2)), Some(frozen_by(2, "maintainer"))),
        ("cd_frozen2_other_reason", Some(frozen(2)), Some(other_reason)),
        ("cd_frozen2_freeze3", Some(frozen(2)), Some(frozen(3))),
        ("cd_frozen2_deleted", Some(frozen(2)), None),
        ("cd_frozenmax_openmax", Some(frozen(MAX)), Some(Spec::Open(MAX))),
        ("cd_open3_old_epoch_freeze2", Some(Spec::Open(3)), Some(frozen(2))),
        ("cd_open2_garbled", Some(Spec::Open(2)), Some(Spec::Garbled)),
        ("cd_open2_badkey", Some(Spec::Open(2)), Some(Spec::BadKey(2))),
    ]
}

fn placeholder(frozen: bool, epoch: i64, reason: Option<&str>) -> FreezeRow {
    let sig = frozen.then(|| (vec![0x51; 32], [vec![0x52; 32], vec![0x53; 32]].concat()));
    FreezeRow { frozen, epoch, reason: reason.map(str::to_owned), sig }
}

fn encode_cases() -> Vec<(&'static str, FreezeRow)> {
    vec![
        ("enc_frozen7", placeholder(true, 7, Some(REASON))),
        ("enc_frozen0", placeholder(true, 0, Some(OTHER))),
        ("enc_open1", placeholder(false, 1, None)),
        ("enc_openmax", placeholder(false, MAX, None)),
    ]
}

fn engine_vectors() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, before, reason, epoch, signer, good) in freeze_cases() {
        let cur = before.map(row_of);
        let sig = freeze_sig(signer, reason, epoch, good);
        out.insert(name.to_owned(), outcome(em::freeze(cur.as_ref(), reason, epoch, &sig, &roles)));
    }
    for (name, before, by) in unfreeze_cases() {
        let cur = before.map(row_of);
        out.insert(name.to_owned(), outcome(em::unfreeze(cur.as_ref(), role_named(by))));
    }
    for (name, before, after) in direct_cases() {
        let old = before.map(row_of);
        let new = after.map(version);
        out.insert(name.to_owned(), edit_code(em::classify_freeze_edit(old.as_ref(), new.as_ref(), &roles)));
    }
    for (name, row) in encode_cases() {
        let v = em::freeze_row_value(&row).expect("row");
        out.insert(name.to_owned(), hex(&ce::encode(&v).expect("ce")));
    }
    out
}

fn file_vectors(text: &str) -> BTreeMap<String, String> {
    let start = text.find("\"vectors\"").expect("vectors key");
    let body = &text[start + "\"vectors\"".len()..];
    let open = body.find('{').expect("open");
    let close = body.find('}').expect("close");
    let mut out = BTreeMap::new();
    let mut quoted = body[open + 1..close].split('"').skip(1).step_by(2);
    while let (Some(k), Some(v)) = (quoted.next(), quoted.next()) {
        assert!(out.insert(k.to_owned(), v.to_owned()).is_none(), "repeated key {k}");
    }
    out
}

/// Every case, the four differences included: `e8_ref.py`
/// now checks the signature before the role, refuses a reason that is not
/// a reason code as invalid input, and reads `{key, sig}` with the E4 `Sig`
/// shape.
#[test]
fn every_python_case_matches() {
    let want = file_vectors(VECTORS);
    let got = engine_vectors();
    assert_eq!(want.len(), 54, "case count");
    assert_eq!(want.keys().collect::<Vec<_>>(), got.keys().collect::<Vec<_>>());
    for (name, py) in &want {
        assert_eq!(&got[name], py, "{name}");
    }
}

#[test]
fn freeze_row_bytes_match_the_t1a_vector() {
    let tag = "\"freeze_row\": \"";
    let at = T1A_VECTORS.find(tag).expect("freeze_row vector") + tag.len();
    let want = &T1A_VECTORS[at..at + T1A_VECTORS[at..].find('"').expect("end")];
    let v = em::freeze_row_value(&placeholder(true, 7, Some(REASON))).expect("row");
    assert_eq!(want, hex(&ce::encode(&v).expect("ce")));
}

// ---------------------------------------------------------------- local freeze and unfreeze

#[test]
fn same_epoch_retry_checks_signature_and_role_then_returns_the_original_row() {
    let cur = row_of(frozen(3));
    for (signer, reason) in [("automation", REASON), ("maintainer", OTHER), ("owner", REASON)] {
        let out = em::freeze(Some(&cur), reason, 3, &freeze_sig(signer, reason, 3, true), &roles).expect("freeze");
        assert_eq!(out, FreezeOutcome::Unchanged(cur.clone()), "{signer}");
        assert!(!out.needs_write());
    }
    let refused = |signer, good| em::freeze(Some(&cur), REASON, 3, &freeze_sig(signer, REASON, 3, good), &roles).expect("f");
    assert_eq!(refused("automation", false), FreezeOutcome::Refused(Refusal::BadSignature));
    assert_eq!(refused("release", true), FreezeOutcome::Refused(Refusal::Role));
    assert_eq!(refused("stranger", true), FreezeOutcome::Refused(Refusal::Role));
    assert_eq!(refused("ada", true), FreezeOutcome::Refused(Refusal::Role));
    // A signature over another epoch does not verify for this one.
    let wrong_epoch = freeze_sig("owner", REASON, 4, true);
    assert_eq!(em::freeze(Some(&cur), REASON, 3, &wrong_epoch, &roles).expect("f"), FreezeOutcome::Refused(Refusal::BadSignature));
}

#[test]
fn freeze_writes_the_signed_row_from_absent_and_from_unfrozen() {
    let sig = freeze_sig("automation", REASON, 0, true);
    let FreezeOutcome::Write(row) = em::freeze(None, REASON, 0, &sig, &roles).expect("freeze") else {
        panic!("write expected");
    };
    assert_eq!(row, FreezeRow { frozen: true, epoch: 0, reason: Some(REASON.into()), sig: Some((sig.key().bytes(), sig.sig().to_vec())) });
    assert!(em::is_frozen(Some(&row)));
    assert_eq!(em::decode_freeze(&record("_guard", "freeze", match em::freeze_row_value(&row).expect("v") {
        Value::Map(m) => m,
        _ => unreachable!(),
    }, 1)).expect("decode"), row);
    let open = row_of(Spec::Open(5));
    assert!(em::freeze(Some(&open), REASON, 5, &freeze_sig("maintainer", REASON, 5, true), &roles).expect("f").needs_write());
    assert_eq!(em::freeze_state(None), FreezeRow { frozen: false, epoch: 0, reason: None, sig: None });
    assert!(!em::is_frozen(None) && !em::is_frozen(Some(&open)));
}

#[test]
fn an_old_epoch_after_unfreeze_is_stale_locally_and_direct_on_git() {
    let cur = row_of(frozen(3));
    let FreezeOutcome::Write(open) = em::unfreeze(Some(&cur), Some(Role::Owner)).expect("unfreeze") else {
        panic!("write expected");
    };
    assert_eq!(open, row_of(Spec::Open(4)));
    assert_eq!(
        em::freeze(Some(&open), REASON, 3, &freeze_sig("owner", REASON, 3, true), &roles).expect("f"),
        FreezeOutcome::Stale { current_epoch: 4 }
    );
    assert_eq!(
        em::classify_freeze_edit(Some(&open), Some(&version(frozen(3))), &roles),
        FreezeEdit::Direct,
        "the old signed row comes back through Git"
    );
    assert!(em::freeze(Some(&open), REASON, 4, &freeze_sig("owner", REASON, 4, true), &roles).expect("f").needs_write());
    assert_eq!(em::classify_freeze_edit(Some(&open), Some(&version(frozen(4))), &roles), FreezeEdit::Freeze);
}

#[test]
fn unfreeze_increments_the_epoch_and_checks_overflow() {
    let out = em::unfreeze(Some(&row_of(frozen(MAX - 1))), Some(Role::Maintainer)).expect("unfreeze");
    assert_eq!(out, FreezeOutcome::Write(row_of(Spec::Open(MAX))));
    match em::unfreeze(Some(&row_of(frozen(MAX))), Some(Role::Owner)) {
        Err(Error::Limit { what, max }) => {
            assert_eq!(what, "freeze_epoch");
            assert_eq!(max, MAX.unsigned_abs());
        }
        other => panic!("Limit expected, got {other:?}"),
    }
    for by in [Some(Role::Automation), Some(Role::Release), None] {
        assert_eq!(em::unfreeze(Some(&row_of(frozen(3))), by).expect("u"), FreezeOutcome::Refused(Refusal::Role));
    }
    assert_eq!(em::unfreeze(None, Some(Role::Owner)).expect("u"), FreezeOutcome::Refused(Refusal::NotFrozen));
}

#[test]
fn legal_unfreeze_is_a10_unfreeze_critical() {
    let cur = row_of(frozen(6));
    let FreezeOutcome::Write(next) = em::unfreeze(Some(&cur), Some(Role::Owner)).expect("u") else { panic!("write") };
    let new = Version::Full(record("_guard", "freeze", match em::freeze_row_value(&next).expect("v") {
        Value::Map(m) => m,
        _ => unreachable!(),
    }, 9));
    let edit = em::classify_freeze_edit(Some(&cur), Some(&new), &roles);
    assert_eq!(edit, FreezeEdit::Unfreeze);
    assert_eq!((edit.code(), edit.severity()), (Some("a10-unfreeze"), Severity::Critical));
}

#[test]
fn reason_codes_are_in_the_closed_table_with_their_shapes() {
    let freeze = [FreezeEdit::Unfreeze, FreezeEdit::Direct, FreezeEdit::Invalid, FreezeEdit::Unverified];
    for e in freeze {
        let code = e.code().expect("code");
        assert!(raw_severities(code).expect("closed table").contains(&e.severity()), "{code}");
        assert_eq!(is_confirmable(code), Some(e.severity() != Severity::Reject), "{code}");
    }
    for e in [FreezeEdit::Same, FreezeEdit::Freeze] {
        assert_eq!((e.code(), e.severity()), (None, Severity::None));
    }
    assert_eq!(code_shapes("guard-freeze-direct"), Some(&[Shape::GuardFreeze][..]));
    assert_eq!(code_shapes("a10-unfreeze"), Some(&[Shape::GuardFreeze][..]));
    let suspends = [SuspendEdit::Suspend(h(1)), SuspendEdit::Lift(h(1)), SuspendEdit::Invalid, SuspendEdit::Unverified, SuspendEdit::AppendOnly];
    for e in suspends {
        assert!(raw_severities(e.code()).expect("closed table").contains(&e.severity()), "{}", e.code());
        assert_eq!(is_confirmable(e.code()), Some(e.severity() != Severity::Reject), "{}", e.code());
    }
}

#[test]
fn a_frozen_row_needs_the_e4_sig_shape() {
    assert!(em::decode_freeze(&freeze_record(Spec::BadKey(2))).is_err());
    assert!(em::freeze_row_value(&row_of(Spec::BadKey(2))).is_err());
    let short_sig = FreezeRow { sig: Some((key_of("owner").bytes(), vec![0; 63])), ..row_of(frozen(2)) };
    assert!(em::freeze_sig(&short_sig).is_err());
    let mut wrong_id = freeze_record(frozen(2));
    wrong_id.id = "limits".into();
    assert!(em::decode_freeze(&wrong_id).is_err());
    assert_eq!(em::classify_freeze_edit(None, Some(&Version::Masked(h(3))), &roles), FreezeEdit::Unverified);
}

// ---------------------------------------------------------------- one step

fn place(id: &str) -> Record {
    record("places", id, vec![("name".into(), Value::Str("Kim".into()))], 0x22)
}

fn detectors_row(a7: i64) -> Record {
    detectors_with(a7, &[])
}

fn detectors_with(a7: i64, off: &[&str]) -> Record {
    let f = |n: &str, v: Value| (n.to_owned(), v);
    record(
        "_guard",
        "detectors",
        vec![
            f("a2_coverage_min", Value::Null),
            f("a2_drop_pct", Value::Int(30)),
            f("a3_count", Value::Int(5)),
            f("a3_pct", Value::Int(2)),
            f("a5_max_pairs", Value::Int(5_000_000)),
            f("a7_loss", Value::Int(a7)),
            f("off", Value::List(off.iter().map(|d| Value::Str((*d).to_owned())).collect())),
        ],
        0x33,
    )
}

#[test]
fn a_legal_freeze_and_a_data_delete_in_one_step_exempt_only_the_freeze_row() {
    let controls = Snapshot::from([(key("_guard", "freeze"), version(Spec::Open(2)))]);
    let rows = |after: Spec| {
        vec![
            Row { table: "_guard".into(), id: "detectors".into(), before: None, after: Some(Version::Full(detectors_row(500))) },
            // The row's own old side lies; the effective leaf decides.
            Row { table: "_guard".into(), id: "freeze".into(), before: Some(version(frozen(2))), after: Some(version(after)) },
            Row { table: "places".into(), id: "p1".into(), before: Some(Version::Full(place("p1"))), after: None },
        ]
    };
    let legal = rows(frozen_by(2, "automation"));
    assert_eq!(em::step_freeze(&controls, &legal, &roles).expect("step"), Some(FreezeEdit::Freeze));
    assert_eq!(em::exempt_rows(&controls, &legal, &roles).expect("exempt"), BTreeSet::from([key("_guard", "freeze")]));
    let forged = rows(Spec::Frozen { epoch: 2, reason: REASON, signer: "automation", good: false });
    assert_eq!(em::step_freeze(&controls, &forged, &roles).expect("step"), Some(FreezeEdit::Direct));
    assert!(em::exempt_rows(&controls, &forged, &roles).expect("exempt").is_empty());
    let none = vec![legal[2].clone()];
    assert_eq!(em::step_freeze(&controls, &none, &roles).expect("step"), None);
    assert!(em::exempt_rows(&controls, &none, &roles).expect("exempt").is_empty());
    let corrupt = Snapshot::from([(key("_guard", "freeze"), Version::Masked(h(4)))]);
    assert!(em::step_freeze(&corrupt, &legal, &roles).is_err(), "an unreadable effective leaf is a corrupt view");
}

/// An effective leaf
/// that only the bare control format accepts is a corrupt view, not a state.
#[test]
fn a_malformed_effective_freeze_leaf_fails_closed() {
    let short_sig = FreezeRow { sig: Some((key_of("owner").bytes(), vec![0; 63])), ..row_of(frozen(2)) };
    let leaves = [
        freeze_record(Spec::BadKey(2)),
        record("_guard", "freeze", raw_freeze_fields(&short_sig), 0x41),
    ];
    let rows = vec![Row {
        table: "_guard".into(),
        id: "freeze".into(),
        before: None,
        after: Some(version(Spec::Open(3))),
    }];
    for leaf in leaves {
        let controls = Snapshot::from([(key("_guard", "freeze"), Version::Full(leaf))]);
        assert!(em::effective_freeze(&controls).is_err());
        assert!(em::step_freeze(&controls, &rows, &roles).is_err(), "no unfreeze judged against a malformed leaf");
        assert!(em::exempt_rows(&controls, &rows, &roles).is_err());
    }
    let good = Snapshot::from([(key("_guard", "freeze"), version(frozen(2)))]);
    assert_eq!(em::effective_freeze(&good).expect("good leaf"), Some(row_of(frozen(2))));
    assert_eq!(em::step_freeze(&good, &rows, &roles).expect("step"), Some(FreezeEdit::Unfreeze));
    let held = Snapshot::from([(key("_guard", "freeze"), Version::Held(freeze_record(frozen(2))))]);
    assert!(em::effective_freeze(&held).is_err());
    assert_eq!(em::effective_freeze(&Snapshot::new()).expect("absent"), None);
}

// ---------------------------------------------------------------- _suspends

fn fresh(seed: u8) -> impl FnMut() -> cretula::Result<Nonce> {
    let mut i = 0;
    move || {
        i += 1;
        Ok(nonce(seed, i))
    }
}

fn suspend_of(session: Hash, by: &str, reason: &str) -> Suspension {
    Suspension::Suspend { session, by: by.into(), reason: reason.into() }
}

fn suspends_record(s: &Suspension) -> Record {
    s.to_record(&mut fresh(0x55)).expect("record")
}

fn insert(rec: Record) -> Row {
    Row { table: rec.table.clone(), id: rec.id.clone(), before: None, after: Some(Version::Full(rec)) }
}

#[test]
fn suspends_rows_are_judged_by_content_not_by_insert() {
    let s = suspend_of(h(7), "automation", REASON);
    let sid = s.id().expect("id");
    let lift = Suspension::Lift { suspend: sid, by: "owner".into() };
    let a = em::classify_suspends_row(&insert(suspends_record(&s))).expect("c");
    let b = em::classify_suspends_row(&insert(suspends_record(&lift))).expect("c");
    assert_eq!((a, a.code(), a.severity()), (SuspendEdit::Suspend(sid), "a10-rule-tightened", Severity::High));
    assert_eq!((b, b.code(), b.severity()), (SuspendEdit::Lift(sid), "a10-suspend-lift", Severity::High));
    let rec = suspends_record(&s);
    let changed = Row { before: Some(Version::Full(rec.clone())), ..insert(suspends_record(&suspend_of(h(8), "owner", REASON))) };
    let deleted = Row { before: Some(Version::Full(rec.clone())), after: None, ..insert(rec.clone()) };
    for r in [changed, deleted] {
        assert_eq!(em::classify_suspends_row(&r).expect("c"), SuspendEdit::AppendOnly);
    }
    let mut garbled = rec.clone();
    garbled.fields[0].value = Value::Str("pause".into());
    assert_eq!(em::classify_suspends_row(&insert(garbled)).expect("c"), SuspendEdit::Invalid);
    let moved = Row { id: "00".repeat(32), ..insert(rec.clone()) };
    assert_eq!(em::classify_suspends_row(&moved).expect("c"), SuspendEdit::Invalid);
    let masked = Row { after: Some(Version::Masked(h(9))), ..insert(rec) };
    assert_eq!(em::classify_suspends_row(&masked).expect("c"), SuspendEdit::Unverified);
    assert!(em::classify_suspends_row(&insert(place("p1"))).is_err());
}

fn suspends_view(items: &[&Suspension]) -> Snapshot {
    items.iter().map(|s| {
        let r = suspends_record(s);
        (key(&r.table, &r.id), Version::Full(r))
    }).collect()
}

#[test]
fn a_lifted_suspension_never_takes_effect_again() {
    let s1 = suspend_of(h(7), "automation", REASON);
    let s1id = s1.id().expect("id");
    let lift = Suspension::Lift { suspend: s1id, by: "owner".into() };
    let before = Suspensions::from_view(&suspends_view(&[&s1]));
    assert!(before.is_active(&s1id));
    assert_eq!(before.standing(&h(7)), Standing::Suspended);
    let after = Suspensions::from_view(&suspends_view(&[&s1, &lift]));
    assert!(after.is_lifted(&s1id) && !after.is_active(&s1id));
    assert_eq!(after.standing(&h(7)), Standing::Clear);
    assert!(after.active().is_empty());
    // Replaying the same Suspend record (same content id) stays lifted.
    let replayed = Suspensions::from_view(&suspends_view(&[&lift, &s1]));
    assert_eq!(replayed, after);
    // A new suspension of the same session has a new id and takes effect.
    let s2 = suspend_of(h(7), "owner", OTHER);
    let again = Suspensions::from_view(&suspends_view(&[&s1, &lift, &s2]));
    assert_eq!(again.standing(&h(7)), Standing::Suspended);
    assert_eq!(again.active(), BTreeSet::from([s2.id().expect("id")]));
    // A row that cannot be read leaves sessions it might name unknown.
    let mut view = suspends_view(&[&s2]);
    view.insert(key("_suspends", &"ab".repeat(32)), Version::Masked(h(1)));
    view.insert(key("places", "p1"), Version::Full(place("p1")));
    let unknown = Suspensions::from_view(&view);
    assert_eq!((unknown.unknown(), unknown.standing(&h(7)), unknown.standing(&h(8))), (1, Standing::Suspended, Standing::Unknown));
}

#[test]
fn local_suspend_checks_signature_role_and_actor_before_the_original_result() {
    let s = suspend_of(h(7), "automation", REASON);
    let sid = s.id().expect("id");
    let sig = |who: &str| sig_over(who, &suspend_signing_message(&sid));
    let empty = Suspensions::default();
    let out = em::suspend(&empty, &s, &sig("automation"), &roles).expect("s");
    assert_eq!(out, SuspendOutcome::Write(sid));
    assert!(out.needs_write());
    let active = Suspensions::from_view(&suspends_view(&[&s]));
    let again = em::suspend(&active, &s, &sig("automation"), &roles).expect("s");
    assert_eq!(again, SuspendOutcome::Unchanged(sid));
    assert!(!again.needs_write());
    let bad = sig_over("automation", b"another message");
    assert_eq!(em::suspend(&active, &s, &bad, &roles).expect("s"), SuspendOutcome::Refused(Refusal::BadSignature));
    assert_eq!(em::suspend(&active, &s, &sig("release"), &roles).expect("s"), SuspendOutcome::Refused(Refusal::Role));
    assert_eq!(em::suspend(&active, &s, &sig("owner"), &roles).expect("s"), SuspendOutcome::Refused(Refusal::Actor));
    let lifted = Suspensions::from_view(&suspends_view(&[&s, &Suspension::Lift { suspend: sid, by: "owner".into() }]));
    assert_eq!(em::suspend(&lifted, &s, &sig("automation"), &roles).expect("s"), SuspendOutcome::Refused(Refusal::Lifted));
    let lift = Suspension::Lift { suspend: sid, by: "owner".into() };
    assert_eq!(em::suspend(&empty, &lift, &sig("owner"), &roles).expect("s"), SuspendOutcome::Refused(Refusal::NotSuspend));
    assert!(em::suspend(&empty, &suspend_of(h(7), "automation", "BAD!"), &sig("automation"), &roles).is_err());
}

/// The append-only key of
/// a signed `Suspend` is taken by a row that cannot be read; resending it
/// must not ask for a write.
#[test]
fn an_unreadable_existing_suspend_id_is_never_reinserted() {
    let s = suspend_of(h(7), "automation", REASON);
    let sid = s.id().expect("id");
    let sig = sig_over("automation", &suspend_signing_message(&sid));
    let at = key("_suspends", &sid.to_hex());
    let mut garbled = suspends_record(&s);
    garbled.fields[0].value = Value::Str("pause".into());
    for taken in [Version::Masked(h(0x5A)), Version::Held(suspends_record(&s)), Version::Full(garbled)] {
        let view = Snapshot::from([(at.clone(), taken)]);
        let current = Suspensions::from_view(&view);
        assert!(current.is_unreadable(&sid));
        let out = em::suspend(&current, &s, &sig, &roles).expect("s");
        assert_eq!(out, SuspendOutcome::Unverified(sid));
        assert!(!out.needs_write());
        assert_eq!(current.standing(&h(7)), Standing::Unknown);
        // Signature and role still come first.
        let bad = sig_over("automation", b"another message");
        assert_eq!(em::suspend(&current, &s, &bad, &roles).expect("s"), SuspendOutcome::Refused(Refusal::BadSignature));
    }
    // An unreadable row elsewhere does not block a new id.
    let elsewhere = Snapshot::from([(key("_suspends", &"ab".repeat(32)), Version::Masked(h(1)))]);
    assert_eq!(em::suspend(&Suspensions::from_view(&elsewhere), &s, &sig, &roles).expect("s"), SuspendOutcome::Write(sid));
    assert_eq!(em::suspend(&Suspensions::default(), &s, &sig, &roles).expect("s"), SuspendOutcome::Write(sid));
}

// ---------------------------------------------------------------- roles from a real trust view

fn trust_view() -> TrustView {
    let sorted = |names: &[&str]| {
        let mut k: Vec<PublicKey> = names.iter().map(|n| key_of(n)).collect();
        k.sort_by_key(PublicKey::bytes);
        k
    };
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: sorted(&["owner"]),
        maintainer_keys: sorted(&["maintainer"]),
        release_keys: sorted(&["release"]),
        automation_keys: sorted(&["automation"]),
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![sig_over("owner", &msg)];
    let id0 = a.id().expect("id");
    let anchor = verify_anchor_chain(slice::from_ref(&a), &id0, None).expect("chain").latest();
    let ada = ActorKey { actor: "ada".into(), key: key_of("ada"), revoked: false };
    TrustView::new(anchor, &[ada], h(0x77))
}

#[test]
fn roles_come_from_the_trust_view_before_the_step() {
    let view = trust_view();
    let from_view = em::view_roles(&view);
    for (name, _, role) in SIGNERS {
        assert_eq!(from_view(&key_of(name)), role, "{name}");
    }
    let cur = row_of(Spec::Open(1));
    let by = |who| em::freeze(Some(&cur), REASON, 1, &freeze_sig(who, REASON, 1, true), &from_view).expect("f");
    assert!(by("automation").needs_write());
    assert_eq!(by("ada"), FreezeOutcome::Refused(Refusal::Role), "an _actors key is no emergency signer");
    assert_eq!(by("release"), FreezeOutcome::Refused(Refusal::Role));
    assert!(em::may_sign_emergency(Some(Role::Automation)) && !em::may_sign_emergency(None));
}

// ---------------------------------------------------------------- the detectors (E8 integration)

const T_MS: i64 = 1_700_000_000_000;

/// The detectors on one step: `controls` are the effective leaves before
/// it, the roles are the fixture's, every `places` row is at level D4. The
/// configuration is read without the freeze leaf, so only
/// [`em::step_freeze`] inside `detect` sees it.
fn detect_step(controls: &Snapshot, rows: Vec<Row>) -> cretula::Result<Detection> {
    let base: Snapshot =
        rows.iter().filter_map(|r| r.before.clone().map(|b| (key(&r.table, &r.id), b))).collect();
    let levels: Levels = rows.iter().filter(|r| r.table == "places").map(|r| (key(&r.table, &r.id), (4, 4))).collect();
    let step = Materialized {
        nominal: Nominal {
            session: h(0x77),
            actor: "kim".into(),
            instruction_ref: "ticket-1".into(),
            kind: OpKind::Work,
            synthetic: false,
        },
        rows,
        revert_sessions: vec![],
        revert_semantics: true,
    };
    let leaves: Snapshot = controls.iter().filter(|(k, _)| k.1 != "freeze").map(|(k, v)| (k.clone(), v.clone())).collect();
    let cfg = GuardConfig::from_effective(&leaves)?;
    let groups = step.groups(&base, &cfg.groups)?;
    let input = DetectInput {
        base: &base,
        step: &step,
        groups: &groups,
        config: &cfg,
        controls,
        levels: Some(&levels),
        trust: TrustInputs::default(),
        scripts: None,
        reviews: None,
        anchor_extended: false,
        scope: Scope::Undeclared,
        rate: Some(RateInput { t_ms: T_MS, history: vec![] }),
        drift: DriftInput::NeverReleased,
        missing: &[],
        roles: &roles,
    };
    guard::detect(&input)
}

/// `(code, table, target, raw, count)` of every reason row.
fn reasons_of(d: &Detection) -> Vec<(String, String, String, Severity, i64)> {
    d.reasons()
        .expect("reasons")
        .into_iter()
        .map(|r| {
            (
                r.instance.code().to_owned(),
                r.instance.table().unwrap_or_default().to_owned(),
                r.instance.target().unwrap_or_default().to_owned(),
                r.raw,
                r.count,
            )
        })
        .collect()
}

/// Reason rows on `_guard/freeze`: `(code, raw)`.
fn freeze_reasons(d: &Detection) -> Vec<(String, Severity)> {
    reasons_of(d).into_iter().filter(|r| r.1 == "_guard" && r.2 == "freeze").map(|r| (r.0, r.3)).collect()
}

fn blast_count(d: &Detection) -> i64 {
    reasons_of(d).into_iter().find(|r| r.0 == "a1-blast-radius").map_or(0, |r| r.4)
}

/// The step's freeze row (its own old side lies on purpose) and ten D4
/// deletes: 10 × 16 × 15 = 2,400 fifths, a low A1 on every counted row.
fn freeze_and_deletes(after: Option<Version>) -> Vec<Row> {
    let mut rows =
        vec![Row { table: "_guard".into(), id: "freeze".into(), before: Some(version(frozen(9))), after }];
    for i in 0..10 {
        let id = format!("p{i}");
        rows.push(Row { table: "places".into(), id: id.clone(), before: Some(Version::Full(place(&id))), after: None });
    }
    rows
}

#[test]
fn detect_judges_the_freeze_row_with_step_freeze_and_exempts_only_it() {
    let open2 = Snapshot::from([(key("_guard", "freeze"), version(Spec::Open(2)))]);
    let frozen2 = Snapshot::from([(key("_guard", "freeze"), version(frozen(2)))]);
    let run = |controls: &Snapshot, after: Option<Version>| detect_step(controls, freeze_and_deletes(after)).expect("detect");
    // A legal freeze: no reason of its own, and not counted by A1.
    let legal = run(&open2, Some(version(frozen_by(2, "automation"))));
    assert!(freeze_reasons(&legal).is_empty());
    assert_eq!(blast_count(&legal), 10, "only the ten deletes are counted");
    // No change against the effective leaf (the row's own old side differs).
    let same = run(&open2, Some(version(Spec::Open(2))));
    assert!(freeze_reasons(&same).is_empty());
    assert_eq!(blast_count(&same), 10);
    // A forged freeze is a direct edit and is counted like any row.
    let forged = Spec::Frozen { epoch: 2, reason: REASON, signer: "automation", good: false };
    let d = run(&open2, Some(version(forged)));
    assert_eq!(freeze_reasons(&d), vec![("guard-freeze-direct".to_owned(), Severity::Reject)]);
    assert_eq!(blast_count(&d), 11);
    // A release key is no emergency signer.
    let d = run(&open2, Some(version(frozen_by(2, "release"))));
    assert_eq!(freeze_reasons(&d), vec![("guard-freeze-direct".to_owned(), Severity::Reject)]);
    // The epoch going down, and a deleted row.
    let d = run(&open2, Some(version(Spec::Open(1))));
    assert_eq!(freeze_reasons(&d), vec![("guard-freeze-direct".to_owned(), Severity::Reject)]);
    let d = run(&open2, None);
    assert_eq!(freeze_reasons(&d), vec![("guard-freeze-direct".to_owned(), Severity::Reject)]);
    // A legal unfreeze is critical.
    let d = run(&frozen2, Some(version(Spec::Open(3))));
    assert_eq!(freeze_reasons(&d), vec![("a10-unfreeze".to_owned(), Severity::Critical)]);
    // A new side without the E4 shape, and one that cannot be read.
    let d = run(&open2, Some(version(Spec::BadKey(2))));
    assert_eq!(freeze_reasons(&d), vec![("control-row-invalid".to_owned(), Severity::Reject)]);
    let d = run(&open2, Some(Version::Masked(h(5))));
    assert_eq!(freeze_reasons(&d), vec![("a10-unverified".to_owned(), Severity::Low)]);
    // No rule-direction code for the freeze row in any of these.
    assert!(!reasons_of(&d).iter().any(|r| r.0 == "a10-rule-loosened"));
}

#[test]
fn detect_fails_closed_on_a_corrupt_effective_freeze_leaf() {
    for leaf in [Version::Masked(h(4)), Version::Full(freeze_record(Spec::BadKey(2)))] {
        let controls = Snapshot::from([(key("_guard", "freeze"), leaf)]);
        let out = detect_step(&controls, freeze_and_deletes(Some(version(Spec::Open(3)))));
        assert!(matches!(out, Err(Error::Invalid { .. })), "{out:?}");
    }
    // Without a freeze row in the step the leaf is not read here.
    let controls = Snapshot::from([(key("_guard", "freeze"), Version::Masked(h(4)))]);
    let rows = freeze_and_deletes(None).split_off(1);
    assert!(detect_step(&controls, rows).is_ok());
}

#[test]
fn control_decoding_of_the_freeze_row_checks_the_e4_sig_shape() {
    let short_sig = FreezeRow { sig: Some((key_of("owner").bytes(), vec![0; 63])), ..row_of(frozen(2)) };
    assert!(GuardRow::Freeze(short_sig.clone()).fields().is_err(), "control encoding refuses it too");
    assert!(GuardRow::Freeze(row_of(Spec::BadKey(2))).fields().is_err());
    let short = record("_guard", "freeze", raw_freeze_fields(&short_sig), 0x41);
    for bad in [freeze_record(Spec::BadKey(2)), short] {
        assert!(guard::decode_control(&bad).is_err());
        let leaf = Snapshot::from([(key("_guard", "freeze"), Version::Full(bad.clone()))]);
        assert!(GuardConfig::from_effective(&leaf).is_err(), "an effective leaf without the shape is a corrupt view");
        let old = Snapshot::from([(key("_guard", "freeze"), version(Spec::Open(2)))]);
        let rows = vec![Row {
            table: "_guard".into(),
            id: "freeze".into(),
            before: Some(version(Spec::Open(2))),
            after: Some(Version::Full(bad)),
        }];
        assert_eq!(guard::release_controls(&old, &rows, true).expect("release"), old, "never becomes a leaf");
    }
    assert!(guard::decode_control(&freeze_record(frozen(2))).is_ok());
    assert!(GuardConfig::from_effective(&Snapshot::from([(key("_guard", "freeze"), version(frozen(2)))])).is_ok());
}

#[test]
fn detect_judges_suspends_rows_by_content_and_append_only() {
    let s = suspend_of(h(7), "automation", REASON);
    let rec = suspends_record(&s);
    let empty = Snapshot::new();
    // The rows A10 and append-only give `_suspends`.
    let judged = |d: &Detection| -> Vec<(String, String, Severity)> {
        reasons_of(d)
            .into_iter()
            .filter(|r| r.1 == "_suspends" && (r.0 == "append-only" || r.0.starts_with("a10-")))
            .map(|r| (r.0, r.2, r.3))
            .collect()
    };
    let d = detect_step(&empty, vec![insert(rec.clone())]).expect("detect");
    assert_eq!(judged(&d), vec![("a10-rule-tightened".to_owned(), rec.id.clone(), Severity::High)]);
    let changed = Row { before: Some(Version::Full(rec.clone())), ..insert(suspends_record(&suspend_of(h(8), "owner", REASON))) };
    let deleted = Row { before: Some(Version::Full(rec.clone())), after: None, ..insert(rec) };
    for r in [changed, deleted] {
        let d = detect_step(&empty, vec![r]).expect("detect");
        assert_eq!(judged(&d), vec![("append-only".to_owned(), String::new(), Severity::Reject)]);
    }
    // Only the detectors decide it.
    assert_eq!(code_layer("append-only"), Some(Layer::Detect));
}

/// The exemption is the
/// freeze row only, never the rest of `_guard` in the same step.
#[test]
fn a_legal_freeze_does_not_exempt_another_guard_row_of_the_step() {
    let controls = Snapshot::from([
        (key("_guard", "detectors"), Version::Full(detectors_row(50))),
        (key("_guard", "freeze"), version(Spec::Open(2))),
    ]);
    let rows = vec![
        Row {
            table: "_guard".into(),
            id: "detectors".into(),
            before: Some(Version::Full(detectors_row(50))),
            after: Some(Version::Full(detectors_row(500))),
        },
        Row {
            table: "_guard".into(),
            id: "freeze".into(),
            before: Some(version(Spec::Open(2))),
            after: Some(version(frozen_by(2, "automation"))),
        },
    ];
    let d = detect_step(&controls, rows).expect("detect");
    let guard_rows: Vec<_> = reasons_of(&d).into_iter().filter(|r| r.1 == "_guard").map(|r| (r.0, r.2, r.3)).collect();
    assert_eq!(guard_rows, vec![("a10-rule-loosened".to_owned(), "detectors".to_owned(), Severity::Critical)]);
}

/// `off = ["a10"]` silences neither lifting the
/// emergency stop nor lifting a suspension; other A10 codes stay silenced.
#[test]
fn a10_off_does_not_silence_unfreeze_or_suspend_lift() {
    let off = |extra: Vec<(Key, Version)>| {
        let mut c = Snapshot::from([(key("_guard", "detectors"), Version::Full(detectors_with(500, &["a10"])))]);
        c.extend(extra);
        c
    };
    let a10 = |d: &Detection| -> Vec<(String, String, Severity)> {
        reasons_of(d).into_iter().filter(|r| r.0.starts_with("a10-")).map(|r| (r.0, r.2, r.3)).collect()
    };
    let unfreeze = vec![Row {
        table: "_guard".into(),
        id: "freeze".into(),
        before: Some(version(frozen(2))),
        after: Some(version(Spec::Open(3))),
    }];
    let d = detect_step(&off(vec![(key("_guard", "freeze"), version(frozen(2)))]), unfreeze).expect("detect");
    assert_eq!(d.disabled, vec!["a10".to_owned()]);
    assert_eq!(a10(&d), vec![("a10-unfreeze".to_owned(), "freeze".to_owned(), Severity::Critical)]);
    let s = suspend_of(h(7), "automation", REASON);
    let lift = suspends_record(&Suspension::Lift { suspend: s.id().expect("id"), by: "owner".into() });
    let mut rows = vec![insert(lift.clone()), insert(suspends_record(&s))];
    rows.sort_by(|a, b| (&a.table, &a.id).cmp(&(&b.table, &b.id)));
    let d = detect_step(&off(vec![]), rows).expect("detect");
    assert_eq!(a10(&d), vec![("a10-suspend-lift".to_owned(), lift.id.clone(), Severity::High)]);
}
