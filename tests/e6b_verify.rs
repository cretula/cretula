// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! private half. Synthetic required lists and the verified type.
//! Pack bytes stay in `e6b_frame`. This file also runs with
//! `--no-default-features --features frozen`.

use cretula::frozen::verified::{
    Admission, EvidenceSource, Gate, IndexNeed, ObservedIndex, ObservedPack, ObservedRow, ObservedTable, PackQuery,
    Position, PrefixNeed, RequiredManifest, TableNeed, GATE_ORDER, verify,
};
use cretula::{Error, Hash};

#[test]
fn verified_queries_run_only_after_every_gate() {
    let pack = verify(good()).expect("verified");
    assert_queryable(&pack);
    assert_eq!(pack.get("card", "r000:s000001").expect("row").id(), "r000:s000001");
    assert!(pack.proof("card", "r000:s000001").is_some());
    assert!(pack.get("card", "missing").is_none());
    assert!(pack.proof("card", "missing").is_none());
    let table = pack.table("card").expect("card");
    assert_eq!(table.name(), "card");
    assert_eq!(table.len(), 1);
    assert!(!table.is_empty());
    assert_eq!(table.rows_with_prefix("r000:"), 1);
    assert_eq!(table.rows_with_prefix("zz"), 0);
    assert_eq!(pack.root(), mark(2));
    assert_eq!(pack.profile_hash(), mark(1));
    assert_eq!(pack.pack_hash(), mark(4));
}

fn assert_queryable(pack: &impl PackQuery) {
    assert!(pack.table("card").is_some());
    assert!(pack.get("card", "r000:s000001").is_some());
    assert!(pack.proof("card", "r000:s000001").is_some());
}

#[test]
fn gate_order_ends_with_selftest() {
    assert_eq!(GATE_ORDER[0], Gate::Source);
    assert_eq!(GATE_ORDER[GATE_ORDER.len() - 2], Gate::IndexKeys);
    assert_eq!(GATE_ORDER[GATE_ORDER.len() - 1], Gate::Selftest);
    let schema = GATE_ORDER.iter().position(|gate| *gate == Gate::Schema).expect("schema");
    let selftest = GATE_ORDER.iter().position(|gate| *gate == Gate::Selftest).expect("selftest");
    assert!(schema < selftest);
}

#[test]
fn public_frozen_is_not_verified() {
    let mut admission = good();
    admission.source = EvidenceSource::E6aFrozen;
    expect_invalid(verify(admission).expect_err("frozen"), "public frozen is not verified");
}

#[test]
fn e6a_full_is_not_source_proof() {
    let mut admission = good();
    admission.source = EvidenceSource::E6aFull;
    expect_invalid(verify(admission).expect_err("full"), "e6a full is not source proof");
}

#[test]
fn self_reported_reqm_does_not_relax_the_list() {
    let mut admission = good();
    admission.pack.tables[0].rows.clear();
    admission.pack.indexes.clear();
    admission.self_reported = Some(RequiredManifest::try_new(vec![], vec![]).expect("empty"));
    expect_invalid(verify(admission).expect_err("reqm"), "required id");
}

#[test]
fn index_key_must_match_the_row() {
    let mut admission = good();
    admission.pack.indexes[0].key = "other".into();
    expect_tampered(verify(admission).expect_err("key"), "index key");
}

#[test]
fn index_must_name_a_real_row() {
    let mut admission = good();
    admission.pack.indexes[0].key = "absent".into();
    admission.pack.indexes[0].row_id = "absent".into();
    expect_tampered(verify(admission).expect_err("row"), "index row");
}

#[test]
fn required_index_must_be_present() {
    let mut admission = good();
    admission.pack.indexes.clear();
    expect_invalid(verify(admission).expect_err("index"), "index key");
}

#[test]
fn schema_too_new_is_not_verified() {
    let mut admission = good();
    admission.pack.tables[0].schema_version = 3;
    expect_invalid(verify(admission).expect_err("new"), "schema version");
}

#[test]
fn schema_below_the_range_is_not_verified() {
    let mut admission = good();
    admission.trusted = card_manifest(2, 3);
    expect_invalid(verify(admission).expect_err("old"), "schema version");
}

#[test]
fn schema_in_range_still_needs_the_id() {
    let mut admission = good();
    admission.pack.tables[0].rows.clear();
    expect_invalid(verify(admission).expect_err("id"), "required id");
}

#[test]
fn schema_in_range_still_needs_the_prefix_rows() {
    let mut admission = good();
    let prefix = PrefixNeed::try_new("r000:", 2).expect("prefix");
    let table = TableNeed::try_new("card", 1, 2, vec!["r000:s000001".into()], vec![prefix], vec!["title".into()])
        .expect("table");
    admission.trusted = RequiredManifest::try_new(vec![table], vec![IndexNeed::try_new("hidx").expect("index")])
        .expect("manifest");
    expect_invalid(verify(admission).expect_err("prefix"), "prefix rows");
}

#[test]
fn schema_in_range_still_needs_the_opened_column() {
    let mut admission = good();
    admission.pack.tables[0].opened_columns.clear();
    expect_invalid(verify(admission).expect_err("column"), "opened column");
}

#[test]
fn schema_is_reported_before_selftest() {
    let mut admission = good();
    admission.pack.tables[0].schema_version = 3;
    admission.selftest_recomputed = mark(8);
    expect_invalid(verify(admission).expect_err("order"), "schema version");
}

#[test]
fn selftest_mismatch_is_not_verified() {
    let mut admission = good();
    admission.selftest_recomputed = mark(8);
    expect_tampered(verify(admission).expect_err("selftest"), "selftest");
}

#[test]
fn withdrawn_pack_is_not_verified() {
    let mut admission = good();
    admission.withdrawn = true;
    expect_invalid(verify(admission).expect_err("withdrawn"), "withdrawn");
}

#[test]
fn voided_position_is_not_verified() {
    let mut admission = good();
    admission.position = Position::Voided;
    expect_invalid(verify(admission).expect_err("position"), "position");
}

#[test]
fn profile_must_match_the_trusted_hash() {
    let mut admission = good();
    admission.observed_profile = mark(7);
    expect_tampered(verify(admission).expect_err("profile"), "profile hash");
}

#[test]
fn header_root_must_match_the_state_root() {
    let mut admission = good();
    admission.header_root = mark(7);
    expect_tampered(verify(admission).expect_err("root"), "tree root");
}

#[test]
fn snapshot_must_bind_the_state() {
    let mut admission = good();
    admission.snapshot_binds = mark(7);
    expect_tampered(verify(admission).expect_err("snapshot"), "snapshot seal");
}

#[test]
fn release_must_bind_the_pack() {
    let mut admission = good();
    admission.release_binds = mark(7);
    expect_tampered(verify(admission).expect_err("release"), "release seal");
}

#[test]
fn slice_claim_must_hold() {
    let mut admission = good();
    admission.slice_ok = false;
    expect_invalid(verify(admission).expect_err("slice"), "slice claim");
}

#[test]
fn delivery_must_be_complete() {
    let mut admission = good();
    admission.delivered = false;
    expect_invalid(verify(admission).expect_err("delivery"), "delivery");
}

#[test]
fn empty_table_passes_without_a_minimum() {
    let table = TableNeed::try_new("card", 1, 1, vec![], vec![], vec![]).expect("table");
    let mut admission = good();
    admission.trusted = RequiredManifest::try_new(vec![table], vec![]).expect("manifest");
    admission.pack.tables[0].rows.clear();
    admission.pack.tables[0].opened_columns.clear();
    admission.pack.tables[0].declared_columns.clear();
    admission.pack.indexes.clear();
    let pack = verify(admission).expect("empty");
    assert!(pack.table("card").expect("card").is_empty());
    assert!(pack.get("card", "r000:s000001").is_none());
}

#[test]
fn empty_table_fails_a_prefix_minimum() {
    let prefix = PrefixNeed::try_new("r000:", 1).expect("prefix");
    let table = TableNeed::try_new("card", 1, 1, vec![], vec![prefix], vec![]).expect("table");
    let mut admission = good();
    admission.trusted = RequiredManifest::try_new(vec![table], vec![]).expect("manifest");
    admission.pack.tables[0].rows.clear();
    admission.pack.indexes.clear();
    expect_invalid(verify(admission).expect_err("prefix"), "prefix rows");
}

#[test]
fn unlisted_table_does_not_block_verify() {
    let mut admission = good();
    admission.pack.tables.push(ObservedTable {
        name: "notes".into(),
        schema_version: 9,
        declared_columns: vec![],
        opened_columns: vec![],
        rows: vec![row("n1", false)],
    });
    let pack = verify(admission).expect("notes");
    assert_eq!(pack.get("notes", "n1").expect("note").id(), "n1");
    assert!(pack.proof("notes", "n1").is_none());
    assert!(pack.get("card", "r000:s000001").is_some());
}

#[test]
fn prefix_minimum_must_be_at_least_one() {
    expect_invalid(PrefixNeed::try_new("r000:", 0).expect_err("zero"), "prefix rows");
}

#[test]
fn schema_range_must_start_at_one() {
    let err = TableNeed::try_new("card", 0, 1, vec![], vec![], vec![]).expect_err("range");
    expect_invalid(err, "schema range");
}

#[test]
fn ids_must_be_strictly_ascending() {
    let err = TableNeed::try_new("card", 1, 1, vec!["b".into(), "a".into()], vec![], vec![]).expect_err("order");
    expect_invalid(err, "order");
}

#[test]
fn table_name_over_128_is_limited() {
    let mut admission = good();
    admission.pack.tables[0].name = "n".repeat(129);
    expect_limit(verify(admission).expect_err("limit"), "table name", 128);
}

#[test]
fn nul_in_a_table_name_is_corrupt() {
    let mut admission = good();
    admission.pack.tables[0].name = "ca\0rd".into();
    expect_corrupt(verify(admission).expect_err("nul"), "table name");
}

#[test]
fn duplicate_table_name_is_corrupt() {
    let mut admission = good();
    let extra = admission.pack.tables[0].clone();
    admission.pack.tables.push(extra);
    expect_corrupt(verify(admission).expect_err("dup"), "table name");
}

// Needs the `build` feature: `frozen::trust` is compiled only with it. Every other
// test in this file runs under `--no-default-features --features frozen`.
#[cfg(feature = "build")]
#[test]
fn adopted_pack_hash_is_what_the_release_seal_must_bind() {
    use cretula::frozen::trust::Adopted;
    let adopted = Adopted {
        seq: 2,
        seal_id: mark(5),
        pack_hash: mark(4),
    };
    let mut admission = good();
    admission.pack_hash = adopted.pack_hash;
    assert!(verify(admission.clone()).is_ok());
    admission.release_binds = mark(6);
    expect_tampered(verify(admission).expect_err("release"), "release seal");
}

fn good() -> Admission {
    let profile = mark(1);
    let root = mark(2);
    let state = mark(3);
    let pack_hash = mark(4);
    let digest = mark(9);
    Admission {
        source: EvidenceSource::Formal,
        trusted_profile: profile,
        observed_profile: profile,
        state_hash: state,
        snapshot_binds: state,
        pack_hash,
        release_binds: pack_hash,
        header_root: root,
        state_root: root,
        slice_ok: true,
        position: Position::Valid,
        withdrawn: false,
        delivered: true,
        trusted: card_manifest(1, 2),
        self_reported: None,
        pack: ObservedPack {
            tables: vec![ObservedTable {
                name: "card".into(),
                schema_version: 1,
                declared_columns: vec!["title".into()],
                opened_columns: vec!["title".into()],
                rows: vec![row("r000:s000001", true)],
            }],
            indexes: vec![ObservedIndex {
                name: "hidx".into(),
                key: "r000:s000001".into(),
                table: "card".into(),
                row_id: "r000:s000001".into(),
            }],
        },
        selftest_claimed: digest,
        selftest_recomputed: digest,
    }
}

fn card_manifest(schema_min: u64, schema_max: u64) -> RequiredManifest {
    let prefix = PrefixNeed::try_new("r000:", 1).expect("prefix");
    let table = TableNeed::try_new(
        "card",
        schema_min,
        schema_max,
        vec!["r000:s000001".into()],
        vec![prefix],
        vec!["title".into()],
    )
    .expect("table");
    RequiredManifest::try_new(vec![table], vec![IndexNeed::try_new("hidx").expect("index")]).expect("manifest")
}

fn row(id: &str, has_proof: bool) -> ObservedRow {
    ObservedRow { id: id.into(), has_proof }
}

fn mark(byte: u8) -> Hash {
    let mut raw = [0u8; 32];
    raw[0] = byte;
    Hash(raw)
}

fn expect_invalid(err: Error, what: &str) {
    match err {
        Error::Invalid { what: got } => assert_eq!(got, what),
        other => panic!("expected Invalid {what}, got {other}"),
    }
}

fn expect_tampered(err: Error, what: &str) {
    match err {
        Error::Tampered { what: got } => assert_eq!(got, what),
        other => panic!("expected Tampered {what}, got {other}"),
    }
}

fn expect_corrupt(err: Error, what: &str) {
    match err {
        Error::Corrupt { page: None, what: got } => assert_eq!(got, what),
        other => panic!("expected Corrupt {what}, got {other}"),
    }
}

fn expect_limit(err: Error, what: &str, max: u64) {
    match err {
        Error::Limit { what: got, max: got_max } => {
            assert_eq!(got, what);
            assert_eq!(got_max, max);
        }
        other => panic!("expected Limit {what}, got {other}"),
    }
}
