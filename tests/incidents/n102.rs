// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Synthetic acceptance for the protected-field and language-floor controls,
//! run before signed activation against the formal corpus.

use cretula::Hash;
use cretula::ce::Value;
use cretula::guard::estimate::{KW_LANG_FLOOR_SCAN_LIMIT, judge_kw_lang_floor_step, synth_keyword_root};
use cretula::guard::{
    self, Committer, DetectInput, DriftInput, GuardConfig, GuardRow, InvariantStatus, Overlay, Scope, Severity,
    Snapshot, TrustInputs, Version, WriteOp,
};
use cretula::record::{Field, Record};
use cretula::session::{Session, SessionKind};
use cretula::systables::SystemRecord as _;

#[test]
fn n102_protected_fields_reject_single_clears() {
    let protected = guard::defaults::protected_row();
    let record_of = |row: &GuardRow| Record {
        table: "_guard".to_owned(),
        id: row.id().to_owned(),
        fields: row
            .fields()
            .expect("control fields")
            .into_iter()
            .map(|(name, value)| Field {
                name,
                value,
                nonce: [6; 16],
            })
            .collect(),
    };
    let controls: Snapshot = [&protected, &guard::defaults::groups_row()]
        .into_iter()
        .map(|row| {
            let rec = record_of(row);
            ((rec.table.clone(), rec.id.clone()), Version::Full(rec))
        })
        .collect();
    let config = GuardConfig::from_effective(&controls).expect("decode the control configuration");
    let header = Session {
        actor: "writer".to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "incident-n102".to_owned(),
        instruction_hash: Hash([5; 32]),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1_700_000_000_000,
    };
    let sr = header.to_record(&mut || Ok([3; 16])).expect("header");
    for (table, field) in [
        ("scam_kw", "text"),
        ("scam_kw", "lang"),
        ("scam_kw", "mode"),
        ("scam_kw", "typology"),
        ("dial_rule", "kind"),
        ("dial_rule", "sim"),
    ] {
        let key = (table.to_owned(), "n102".to_owned());
        let row = |value: &str, nonce| Record {
            table: key.0.clone(),
            id: key.1.clone(),
            fields: vec![Field {
                name: field.to_owned(),
                value: Value::Str(value.to_owned()),
                nonce,
            }],
        };
        let base = Snapshot::from([(key.clone(), Version::Full(row("original", [1; 16])))]);
        let ops = [
            WriteOp::Insert((sr.table.clone(), sr.id.clone()), Version::Full(sr.clone())),
            WriteOp::Replace(key.clone(), Version::Full(row("", [2; 16]))),
        ];
        let step = guard::materialize(&base, &ops, Committer::Local(header.id().expect("id"))).expect("materialize");
        let groups = step.groups(&base, &config.groups).expect("protected-field groups");
        let d = guard::detect(&DetectInput {
            base: &base,
            step: &step,
            groups: &groups,
            config: &config,
            controls: &controls,
            levels: None,
            trust: TrustInputs::default(),
            scripts: None,
            reviews: None,
            anchor_extended: false,
            scope: Scope::Undeclared,
            rate: None,
            drift: DriftInput::NeverReleased,
            missing: &[],
            roles: &|_| None,
        })
        .expect("detectors");
        let proof: Vec<_> = d
            .hits
            .iter()
            .filter(|hit| hit.instance.code() == "a3-protected-field")
            .collect();
        let [hit] = proof.as_slice() else {
            panic!("missing or extra protected-field hit for {table}.{field}")
        };
        assert_eq!(hit.instance.table(), Some(table));
        assert_eq!(hit.instance.target(), Some(field));
        assert_eq!(hit.raw, Severity::Reject);
    }
}

#[test]
fn n102_language_floor_distinguishes_the_last_projected_language() {
    let root = synth_keyword_root().expect("synthetic corpus");
    let mut removed = Overlay::new();
    for key in root.keys().filter(|(_, id)| id.starts_with("s/zh-TW/")) {
        removed.insert(key.clone(), None);
    }
    assert!(!removed.is_empty());
    let judge = |overlay: &Overlay| {
        judge_kw_lang_floor_step(&root, overlay, KW_LANG_FLOOR_SCAN_LIMIT, false)
            .expect("lang-floor")
            .status
    };
    assert_eq!(judge(&removed), InvariantStatus::Ok);
    let first_count = removed.len();
    for key in root.keys().filter(|(_, id)| id.starts_with("s/zh-CN/")) {
        removed.insert(key.clone(), None);
    }
    assert!(removed.len() > first_count);
    assert_eq!(judge(&removed), InvariantStatus::Violated);
}
