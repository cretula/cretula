// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git purge plan. Hand-built replay steps; no Git and no replay.

use cretula::Hash;
use cretula::hash::sha256::Sha256;
use cretula::purge_plan::{
    BadFile, CaseKind, CompareInput, DiffField, Effect, Interaction, MaskedField, OpenCase, OriginalField, ParentLink,
    PlanClass, PurgeTarget, Release, ReplayStep, TargetScope, Unpromised, UnpromisedDiff, compare, empty_grade_root,
};

const SECRET: &[u8] = b"PLAINTEXT-PHONE-555-0100";
const NONCE: &[u8; 16] = b"nonce-keep-out!!";

fn h(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn quiet() -> Unpromised {
    Unpromised {
        commit_hash: h(1),
        replay_id: h(2),
        files_root: h(3),
        diagnostics: vec![b"note".to_vec()],
        named_refs: vec![(b"main".to_vec(), h(4))],
        checkpoints: vec![(b"tip".to_vec(), h(5))],
    }
}

fn step(index: u64) -> ReplayStep {
    ReplayStep {
        index,
        committer_ms: 1_700_000_000_000 + index as i64,
        engine_ms: 50 + index as i64,
        parents: if index == 0 {
            Vec::new()
        } else {
            vec![ParentLink {
                key: format!("p{index}").into_bytes(),
            }]
        },
        db_root: h(10),
        grade_root: h(11),
        state_hash: h(12),
        session: h(13),
        attribution: b"attr".to_vec(),
        open: vec![OpenCase { pending_id: h(20) }],
        releases: vec![Release {
            pending_id: h(21),
            released_ms: 40,
        }],
        bad_files: Vec::new(),
        unpromised: quiet(),
        from_cache: false,
        empty_commit: false,
    }
}

fn chain(n: u64) -> Vec<ReplayStep> {
    (0..n).map(step).collect()
}

fn target() -> PurgeTarget {
    PurgeTarget {
        table: "people".into(),
        id: "rec-1".into(),
        record_hash: h(30),
        scope: TargetScope::InPromise,
        touches: vec![0],
        masked: vec![MaskedField {
            name: "phone".into(),
            commitment: h(31),
        }],
        original: vec![OriginalField {
            name: "phone".into(),
            value: SECRET.to_vec(),
            nonce: *NONCE,
        }],
    }
}

fn input(before: Vec<ReplayStep>, after: Vec<ReplayStep>) -> CompareInput {
    CompareInput {
        pin: b"pinned-history".to_vec(),
        before,
        after,
        targets: vec![target()],
        interactions: Vec::new(),
    }
}

fn run(before: Vec<ReplayStep>, after: Vec<ReplayStep>) -> cretula::purge_plan::GitPurgePlan {
    let plan = compare(&input(before, after)).expect("plan");
    assert!(!plan.contains_plaintext(SECRET), "masked value leaked");
    assert!(!plan.contains_plaintext(NONCE), "masked nonce leaked");
    plan
}

fn domain_hash(body: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(cretula::purge_plan::DOMAIN);
    hasher.update(body);
    Hash(hasher.finalize())
}

#[test]
fn identical_chains_are_same() {
    let live = chain(2);
    let plan = run(live.clone(), live);
    assert_eq!(plan.class, PlanClass::Same);
    assert!(plan.issues_rewrite());
    assert!(!plan.needs_owner());
    assert!(plan.historical.is_empty());
    assert!(plan.first.is_none());
    assert!(plan.unpromised.is_empty());
    assert_eq!(plan.before_steps, 2);
    assert_eq!(plan.after_steps, 2);
    assert_eq!(plan.canonical()[0], cretula::purge_plan::FORMAT_VERSION);
    assert_eq!(plan.hash(), domain_hash(plan.canonical()));
    assert_eq!(plan.targets[0].masked[0].name, "phone");
    assert_eq!(plan.targets[0].masked[0].commitment, h(31));
}

#[test]
fn comparing_twice_is_the_same_bytes() {
    let live = chain(2);
    let left = run(live.clone(), live.clone());
    let right = run(live.clone(), live);
    assert_eq!(left.hash(), right.hash());
    assert_eq!(left.canonical(), right.canonical());
}

#[test]
fn unpromised_values_are_listed_and_stay_same() {
    let live = chain(2);
    let mut rewritten = live.clone();
    let mut changed = quiet();
    changed.commit_hash = h(61);
    changed.replay_id = h(62);
    changed.files_root = h(63);
    changed.diagnostics = vec![b"other".to_vec()];
    changed.named_refs = vec![(b"main".to_vec(), h(64))];
    changed.checkpoints = vec![(b"tip".to_vec(), h(65))];
    rewritten[0].unpromised = changed;
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Same);
    assert!(plan.issues_rewrite());
    assert_eq!(plan.unpromised.len(), 6);
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::CommitHash { step: 0, .. })));
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::ReplayId { step: 0, .. })));
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::FilesRoot { step: 0, .. })));
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::Diagnostics { step: 0, .. })));
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::NamedRefs { step: 0, .. })));
    assert!(plan.unpromised.iter().any(|d| matches!(d, UnpromisedDiff::Checkpoints { step: 0, .. })));
}

#[test]
fn ref_and_diagnostic_order_does_not_change_the_plan() {
    let mut live = chain(1);
    live[0].unpromised.named_refs = vec![(b"b".to_vec(), h(4)), (b"a".to_vec(), h(7))];
    live[0].unpromised.diagnostics = vec![b"z".to_vec(), b"a".to_vec()];
    let mut rewritten = live.clone();
    rewritten[0].unpromised.named_refs.reverse();
    rewritten[0].unpromised.diagnostics.reverse();
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Same);
    assert!(plan.unpromised.is_empty());
}

#[test]
fn cache_and_empty_flags_are_signed_but_do_not_reclassify() {
    let live = chain(1);
    let mut rewritten = live.clone();
    rewritten[0].from_cache = true;
    rewritten[0].empty_commit = true;
    let plain = run(live.clone(), live.clone());
    let flagged = run(live, rewritten);
    assert_eq!(plain.class, PlanClass::Same);
    assert_eq!(flagged.class, PlanClass::Same);
    assert_ne!(plain.hash(), flagged.hash());
}

#[test]
fn past_open_sets_need_the_owner_and_list_every_case() {
    let mut live = chain(3);
    let mut rewritten = live.clone();
    live[0].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(22) }];
    rewritten[0].open = vec![OpenCase { pending_id: h(23) }];
    live[1].open = vec![OpenCase { pending_id: h(24) }];
    rewritten[1].open = vec![OpenCase { pending_id: h(25) }];
    for step in &mut live {
        if step.index < 2 {
            step.releases.clear();
        }
    }
    for step in &mut rewritten {
        if step.index < 2 {
            step.releases.clear();
        }
    }
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.needs_owner());
    assert!(!plan.issues_rewrite());
    assert!(plan.first.is_none());
    let steps: Vec<u64> = plan.historical.iter().map(|d| d.step).collect();
    assert!(steps.contains(&0) && steps.contains(&1));
    assert!(plan.historical.iter().any(|d| d.pending_id == h(22)));
    assert!(plan.historical.iter().any(|d| d.pending_id == h(25)));
    assert!(plan.historical.iter().all(|d| d.step != 2));
}

#[test]
fn release_time_on_the_current_step_needs_the_owner() {
    let live = chain(2);
    let mut rewritten = live.clone();
    rewritten[1].releases[0].released_ms += 9;
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert_eq!(plan.historical.len(), 1);
    assert_eq!(plan.historical[0].step, 1);
    assert_eq!(plan.historical[0].pending_id, h(21));
    assert!(matches!(
        plan.historical[0].kind,
        CaseKind::Release {
            before: Some(40),
            after: Some(49)
        }
    ));
}

#[test]
fn current_open_set_refuses() {
    let live = chain(2);
    let mut rewritten = live.clone();
    rewritten[1].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(22) }];
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(!plan.issues_rewrite());
    let first = plan.first.expect("first");
    assert_eq!(first.step, 1);
    assert_eq!(first.field, DiffField::CurrentOpen);
}

#[test]
fn open_set_not_just_the_count() {
    let mut live = chain(1);
    live[0].releases.clear();
    live[0].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(21) }];
    let mut rewritten = live.clone();
    rewritten[0].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(22) }];
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.first.expect("first").field, DiffField::CurrentOpen);
}

#[test]
fn past_open_ids_not_just_the_count() {
    let mut live = chain(3);
    let mut rewritten = live.clone();
    live[1].releases.clear();
    rewritten[1].releases.clear();
    live[1].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(21) }];
    rewritten[1].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(22) }];
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.historical.iter().any(|d| d.step == 1 && d.pending_id == h(21)));
    assert!(plan.historical.iter().any(|d| d.step == 1 && d.pending_id == h(22)));
}

#[test]
fn middle_root_is_not_only_the_last_root() {
    let live = chain(3);
    let mut rewritten = live.clone();
    rewritten[1].db_root = h(77);
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    let first = plan.first.expect("first");
    assert_eq!(first.step, 1);
    assert_eq!(first.field, DiffField::DbRoot);
}

#[test]
fn cache_hit_is_still_compared() {
    let mut live = chain(3);
    let mut rewritten = live.clone();
    live[1].from_cache = true;
    rewritten[1].from_cache = true;
    rewritten[1].db_root = h(77);
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    let first = plan.first.expect("first");
    assert_eq!(first.step, 1);
    assert_eq!(first.field, DiffField::DbRoot);
    assert_eq!(plan.before_steps, 3);
    assert_eq!(plan.after_steps, 3);
}

#[test]
fn empty_commit_difference_is_kept() {
    let mut live = chain(3);
    let mut rewritten = live.clone();
    live[1].empty_commit = true;
    rewritten[1].empty_commit = true;
    rewritten[1].db_root = h(77);
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    let first = plan.first.expect("first");
    assert_eq!(first.step, 1);
    assert_eq!(first.field, DiffField::DbRoot);
    assert_eq!(plan.before_steps, 3);
}

#[test]
fn plan_withholds_original_bytes() {
    let plan = run(chain(1), chain(1));
    assert!(!plan.contains_plaintext(SECRET));
    assert!(!plan.contains_plaintext(NONCE));
    assert!(plan.canonical().windows(SECRET.len()).all(|w| w != SECRET));
    assert!(plan.canonical().windows(NONCE.len()).all(|w| w != NONCE));
}

#[test]
fn a_later_root_break_still_refuses_and_keeps_the_earlier_case() {
    let live = chain(3);
    let mut rewritten = live.clone();
    rewritten[0].open = vec![OpenCase { pending_id: h(40) }];
    rewritten[2].db_root = h(99);
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.first.expect("first").step, 2);
    assert!(plan.historical.iter().any(|d| d.step == 0 && d.pending_id == h(40)));
}

#[test]
fn bad_placeholder_that_stays_bad_matches() {
    let mut live = chain(1);
    live[0].bad_files = vec![BadFile {
        path: b"db/bad.vtx".to_vec(),
        placeholder: h(50),
        still_bad: true,
    }];
    let plan = run(live.clone(), live);
    assert_eq!(plan.class, PlanClass::Same);
}

#[test]
fn bad_placeholder_parsed_or_dropped_or_replaced_refuses() {
    let mut live = chain(1);
    live[0].bad_files = vec![BadFile {
        path: b"db/bad.vtx".to_vec(),
        placeholder: h(50),
        still_bad: true,
    }];
    let mut parsed = live.clone();
    parsed[0].bad_files[0].still_bad = false;
    let plan = run(live.clone(), parsed);
    assert_eq!(plan.first.expect("parsed").field, DiffField::BadFile);

    let mut dropped = live.clone();
    dropped[0].bad_files.clear();
    let plan = run(live.clone(), dropped);
    assert_eq!(plan.first.expect("dropped").field, DiffField::BadFile);

    let mut replaced = live.clone();
    replaced[0].bad_files[0].placeholder = h(51);
    let plan = run(live, replaced);
    assert_eq!(plan.first.expect("replaced").field, DiffField::BadFile);
}

#[test]
fn parent_order_time_and_step_count_are_preserved() {
    let live = chain(2);
    let mut parents = live.clone();
    parents[1].parents = vec![ParentLink {
        key: b"other".to_vec(),
    }];
    let plan = run(live.clone(), parents);
    let first = plan.first.expect("parents");
    assert_eq!(first.field, DiffField::ParentOrder);
    assert_eq!(first.step, 1);

    let mut timed = live.clone();
    timed[0].committer_ms += 1;
    let plan = run(live.clone(), timed);
    assert_eq!(plan.first.expect("time").field, DiffField::CommitterTime);

    let plan = run(live, chain(3));
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.before_steps, 2);
    assert_eq!(plan.after_steps, 3);
    let first = plan.first.expect("count");
    assert_eq!(first.field, DiffField::StepCount);
    assert_eq!(first.step, 2);
}

fn refuse_one(edit: fn(&mut ReplayStep), field: DiffField) {
    let live = chain(1);
    let mut rewritten = live.clone();
    edit(&mut rewritten[0]);
    let plan = run(live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.first.expect("field").field, field);
}

#[test]
fn promised_hard_fields_refuse() {
    refuse_one(|s| s.engine_ms += 1, DiffField::EngineTime);
    refuse_one(|s| s.db_root = h(80), DiffField::DbRoot);
    refuse_one(|s| s.grade_root = h(81), DiffField::GradeRoot);
    refuse_one(|s| s.state_hash = h(82), DiffField::StateHash);
    refuse_one(|s| s.session = h(83), DiffField::Session);
    refuse_one(|s| s.attribution.push(b'x'), DiffField::Attribution);
}

#[test]
fn a_touching_out_of_scope_target_is_named() {
    let live = chain(1);
    let mut rewritten = live.clone();
    rewritten[0].db_root = h(90);
    let mut inp = input(live, rewritten);
    inp.targets[0].scope = TargetScope::SessionHeader;
    inp.targets[0].touches = vec![0];
    let plan = compare(&inp).expect("plan");
    let first = plan.first.expect("first");
    assert_eq!(first.field, DiffField::DbRoot);
    assert_eq!(first.scope, Some(TargetScope::SessionHeader));
    let key = first.target.expect("target");
    assert_eq!(key.table, "people");
    assert_eq!(key.id, "rec-1");
    assert_eq!(key.record_hash, h(30));
}

#[test]
fn a_scope_label_alone_does_not_refuse() {
    let mut inp = input(chain(1), chain(1));
    inp.targets[0].scope = TargetScope::PurgeClaim;
    let plan = compare(&inp).expect("plan");
    assert_eq!(plan.class, PlanClass::Same);
    assert_eq!(plan.targets[0].scope, TargetScope::PurgeClaim);
}

#[test]
fn nonce_mismatch_release_history_names_the_target() {
    let live = chain(2);
    let mut rewritten = live.clone();
    rewritten[0].releases[0].released_ms = 41;
    let mut inp = input(live, rewritten);
    inp.targets[0].scope = TargetScope::NonceMismatch;
    inp.targets[0].touches = vec![0];
    let plan = compare(&inp).expect("plan");
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert_eq!(plan.historical[0].scope, Some(TargetScope::NonceMismatch));
    assert_eq!(plan.historical[0].target.as_ref().expect("target").id, "rec-1");
}

#[test]
fn interactions_are_bound_into_the_hash() {
    let mut inp = input(chain(1), chain(1));
    inp.interactions.push(Interaction {
        table: "people".into(),
        id: "rec-1".into(),
        record_hash: h(30),
        step: 0,
        pending_id: h(20),
        effect: Effect::Closed,
    });
    let with = compare(&inp).expect("with");
    assert_eq!(with.interactions.len(), 1);
    assert_eq!(with.interactions[0].effect, Effect::Closed);
    let bare = run(chain(1), chain(1));
    assert_ne!(with.hash(), bare.hash());
    let err = compare(&{
        let mut bad = input(chain(1), chain(1));
        bad.interactions.push(Interaction {
            table: "other".into(),
            id: "nope".into(),
            record_hash: h(1),
            step: 0,
            pending_id: h(20),
            effect: Effect::Opened,
        });
        bad
    })
    .expect_err("missing target")
    .to_string();
    assert!(err.contains("interaction names no target"), "{err}");
}

#[test]
fn input_order_does_not_change_the_hash() {
    let mut live = chain(1);
    live[0].releases.clear();
    live[0].open = vec![OpenCase { pending_id: h(22) }, OpenCase { pending_id: h(20) }];
    let mut flipped = live.clone();
    flipped[0].open.reverse();
    let a = run(live, flipped);
    let mut again = chain(1);
    again[0].releases.clear();
    again[0].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(22) }];
    let b = run(again.clone(), again);
    assert_eq!(a.hash(), b.hash());

    let mut inp = input(chain(1), chain(1));
    let mut extra = target();
    extra.table = "aaa".into();
    extra.id = "z".into();
    extra.masked = vec![
        MaskedField {
            name: "zeta".into(),
            commitment: h(32),
        },
        MaskedField {
            name: "alpha".into(),
            commitment: h(33),
        },
    ];
    inp.targets.push(extra);
    let plan = compare(&inp).expect("sorted");
    assert_eq!(plan.targets[0].table, "aaa");
    assert_eq!(plan.targets[1].table, "people");
    assert_eq!(plan.targets[0].masked[0].name, "zeta");
    assert_eq!(plan.targets[0].masked[1].name, "alpha");
}

#[test]
fn a_commitment_change_changes_the_hash() {
    let bare = run(chain(1), chain(1));
    let mut inp = input(chain(1), chain(1));
    inp.targets[0].masked[0].commitment = h(99);
    let changed = compare(&inp).expect("changed");
    assert_ne!(bare.hash(), changed.hash());
}

#[test]
fn shape_errors_are_invalid() {
    let mut gap = step(0);
    gap.index = 4;
    let err = compare(&input(vec![gap], chain(1))).expect_err("gap").to_string();
    assert!(err.contains("not dense"), "{err}");

    let mut dup = chain(1);
    dup[0].open.push(OpenCase { pending_id: h(20) });
    let err = compare(&input(dup, chain(1))).expect_err("dup open").to_string();
    assert!(err.contains("open set"), "{err}");

    let mut both = chain(1);
    both[0].open = vec![OpenCase { pending_id: h(21) }];
    let err = compare(&input(both, chain(1))).expect_err("overlap").to_string();
    assert!(err.contains("open and released"), "{err}");

    let mut inp = input(chain(1), chain(1));
    inp.pin.clear();
    let err = compare(&inp).expect_err("pin").to_string();
    assert!(err.contains("pin is empty"), "{err}");

    inp = input(chain(1), chain(1));
    inp.targets.clear();
    let err = compare(&inp).expect_err("target").to_string();
    assert!(err.contains("no target"), "{err}");

    inp = input(chain(1), chain(1));
    inp.targets.push(target());
    let err = compare(&inp).expect_err("dup target").to_string();
    assert!(err.contains("listed twice"), "{err}");

    inp = input(chain(1), chain(1));
    inp.targets[0].masked.push(MaskedField {
        name: "phone".into(),
        commitment: h(1),
    });
    let err = compare(&inp).expect_err("dup field").to_string();
    assert!(err.contains("masked field"), "{err}");

    inp = input(chain(1), chain(1));
    inp.targets[0].touches = vec![9];
    let err = compare(&inp).expect_err("touch").to_string();
    assert!(err.contains("was not replayed"), "{err}");
}

#[test]
fn empty_grade_root_is_the_spec_digest() {
    assert_eq!(
        empty_grade_root().to_hex(),
        "f22c64ed33bfb68a3292daf9833f8ed3ddc84c528501360a121cdb42c2908ae7"
    );
}

fn scoped(scope: TargetScope, touches: Vec<u64>) -> PurgeTarget {
    let mut t = target();
    t.scope = scope;
    t.touches = touches;
    t
}

fn named(table: &str, id: &str, record: u8, scope: TargetScope, touches: Vec<u64>) -> PurgeTarget {
    let mut t = scoped(scope, touches);
    t.table = table.into();
    t.id = id.into();
    t.record_hash = h(record);
    t.original.clear();
    t
}

fn set(step: &mut ReplayStep, open: &[u8], releases: &[(u8, i64)]) {
    step.open = open.iter().map(|b| OpenCase { pending_id: h(*b) }).collect();
    step.releases = releases
        .iter()
        .map(|(b, ms)| Release {
            pending_id: h(*b),
            released_ms: *ms,
        })
        .collect();
}

type Edit = fn(&mut ReplayStep);

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("utf8")
}

const OUT_OF_PROMISE: [TargetScope; 6] = [
    TargetScope::SessionHeader,
    TargetScope::AdoptOrRevert,
    TargetScope::PurgeClaim,
    TargetScope::NonceMismatch,
    TargetScope::Signature,
    TargetScope::Control,
];

fn scoped_plan(scope: TargetScope, touches: Vec<u64>, live: Vec<ReplayStep>, rewritten: Vec<ReplayStep>) -> cretula::purge_plan::GitPurgePlan {
    let mut inp = input(live, rewritten);
    inp.targets[0] = scoped(scope, touches);
    compare(&inp).expect("plan")
}

#[test]
fn every_out_of_promise_scope_names_its_target_on_a_root_break() {
    for scope in OUT_OF_PROMISE {
        let live = chain(2);
        let mut rewritten = live.clone();
        rewritten[1].db_root = h(90);
        let plan = scoped_plan(scope, vec![1], live, rewritten);
        assert_eq!(plan.class, PlanClass::Refuse, "{scope:?}");
        let first = plan.first.expect("first");
        assert_eq!((first.step, first.field), (1, DiffField::DbRoot), "{scope:?}");
        assert_eq!(first.scope, Some(scope));
        assert_eq!(first.target.expect("target").id, "rec-1");
    }
}

#[test]
fn every_scope_label_is_a_distinct_signed_value() {
    let mut hashes = Vec::new();
    for scope in [TargetScope::InPromise].into_iter().chain(OUT_OF_PROMISE) {
        let mut inp = input(chain(1), chain(1));
        inp.targets[0].scope = scope;
        let plan = compare(&inp).expect("plan");
        assert_eq!(plan.class, PlanClass::Same, "{scope:?}");
        hashes.push(plan.hash());
    }
    for (i, a) in hashes.iter().enumerate() {
        for b in &hashes[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn declared_header_masked_breaks_the_root_and_opens_unattributed() {
    let live = chain(2);
    let mut rewritten = live.clone();
    rewritten[1].db_root = h(91);
    rewritten[1].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(26) }];
    let plan = scoped_plan(TargetScope::SessionHeader, vec![1], live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    let first = plan.first.expect("first");
    assert_eq!(first.field, DiffField::DbRoot);
    assert_eq!(first.scope, Some(TargetScope::SessionHeader));
}

#[test]
fn header_with_empty_touched_masked_moves_its_own_row() {
    let live = chain(3);
    let mut rewritten = live.clone();
    rewritten[1].state_hash = h(92);
    rewritten[1].session = h(93);
    let plan = scoped_plan(TargetScope::SessionHeader, vec![1], live, rewritten);
    let first = plan.first.expect("first");
    assert_eq!((first.step, first.field), (1, DiffField::StateHash));
    assert_eq!(first.scope, Some(TargetScope::SessionHeader));
}

#[test]
fn released_entry_that_stays_open_refuses_when_it_is_current() {
    for scope in [TargetScope::AdoptOrRevert, TargetScope::PurgeClaim] {
        let mut live = chain(3);
        let mut rewritten = live.clone();
        set(&mut live[2], &[20], &[(27, 30)]);
        set(&mut rewritten[2], &[20, 27], &[]);
        let plan = scoped_plan(scope, vec![2], live, rewritten);
        assert_eq!(plan.class, PlanClass::Refuse, "{scope:?}");
        let first = plan.first.expect("first");
        assert_eq!((first.step, first.field), (2, DiffField::CurrentOpen));
        assert_eq!(first.scope, Some(scope));
    }
}

#[test]
fn released_entry_reopened_only_in_the_past_needs_the_owner() {
    for scope in [TargetScope::AdoptOrRevert, TargetScope::Signature, TargetScope::Control] {
        let mut live = chain(3);
        let mut rewritten = live.clone();
        for step in live.iter_mut().chain(rewritten.iter_mut()) {
            set(step, &[20], &[]);
        }
        set(&mut live[1], &[20], &[(27, 30)]);
        set(&mut rewritten[1], &[20, 27], &[]);
        set(&mut live[2], &[20], &[(27, 30)]);
        set(&mut rewritten[2], &[20], &[(27, 31)]);
        let plan = scoped_plan(scope, vec![1], live, rewritten);
        assert_eq!(plan.class, PlanClass::HistoryNeedsOwner, "{scope:?}");
        assert!(plan.historical.iter().any(|d| d.step == 1 && d.pending_id == h(27) && d.kind == CaseKind::OnlyAfter));
        assert!(plan.historical.iter().any(|d| {
            d.step == 2 && d.pending_id == h(27) && d.kind == (CaseKind::Release { before: Some(30), after: Some(31) })
        }));
        let at_one = plan.historical.iter().find(|d| d.step == 1).expect("step 1");
        assert_eq!(at_one.scope, Some(scope));
        assert_eq!(at_one.target.as_ref().expect("target").id, "rec-1");
    }
}

#[test]
fn competing_claim_masked_closes_the_blocked_entry() {
    let mut live = chain(2);
    let mut rewritten = live.clone();
    set(&mut live[1], &[20, 28], &[]);
    set(&mut rewritten[1], &[20], &[(28, 44)]);
    let plan = scoped_plan(TargetScope::PurgeClaim, vec![1], live, rewritten);
    assert_eq!(plan.class, PlanClass::Refuse);
    let first = plan.first.expect("first");
    assert_eq!(first.field, DiffField::CurrentOpen);
    assert_eq!(first.scope, Some(TargetScope::PurgeClaim));
}

#[test]
fn reused_closed_and_open_reissued_closed_and_open() {
    let id = |b: u8| OpenCase { pending_id: h(b) };
    // Reused, still open: the previous version masked opens nothing.
    let mut live = chain(3);
    let mut rewritten = live.clone();
    live[2].open = vec![id(20), id(29)];
    let plan = run(live, rewritten.clone());
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.first.expect("open").field, DiffField::CurrentOpen);
    // Reused, already closed: only the past differs.
    let mut live = chain(3);
    set(&mut live[1], &[20, 29], &[]);
    set(&mut live[2], &[20], &[(29, 44)]);
    set(&mut rewritten[1], &[20], &[]);
    set(&mut rewritten[2], &[20], &[]);
    let plan = run(live, rewritten.clone());
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.historical.iter().any(|d| d.step == 1 && d.kind == CaseKind::OnlyBefore));
    assert!(plan.historical.iter().any(|d| {
        d.step == 2 && d.kind == (CaseKind::Release { before: Some(44), after: None })
    }));
    // Reissued, still open: same count, new id.
    let mut live = chain(2);
    let mut after = live.clone();
    set(&mut live[1], &[29], &[]);
    set(&mut after[1], &[30], &[]);
    let plan = run(live, after);
    assert_eq!(plan.first.expect("reissued").field, DiffField::CurrentOpen);
    // Reissued, already closed: a new id in the past and a new release time.
    let mut live = chain(3);
    let mut after = live.clone();
    set(&mut live[1], &[29], &[]);
    set(&mut after[1], &[30], &[]);
    set(&mut live[2], &[20], &[(29, 50)]);
    set(&mut after[2], &[20], &[(30, 50)]);
    let plan = run(live, after);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert_eq!(plan.historical.iter().filter(|d| d.step == 2).count(), 2);
}

#[test]
fn grade_state_and_attribution_win_over_a_later_step() {
    let edits: [(Edit, DiffField); 3] = [
        (|s| s.grade_root = h(80), DiffField::GradeRoot),
        (|s| s.state_hash = h(81), DiffField::StateHash),
        (|s| s.attribution.push(b'z'), DiffField::Attribution),
    ];
    for (edit, field) in edits {
        let live = chain(3);
        let mut rewritten = live.clone();
        edit(&mut rewritten[0]);
        rewritten[2].db_root = h(99);
        let plan = run(live, rewritten);
        let first = plan.first.expect("first");
        assert_eq!((first.step, first.field), (0, field));
    }
}

#[test]
fn inside_one_step_the_earlier_field_is_reported() {
    let edits: [(Edit, DiffField); 6] = [
        (|s| s.engine_ms += 1, DiffField::EngineTime),
        (|s| s.db_root = h(80), DiffField::DbRoot),
        (|s| s.grade_root = h(81), DiffField::GradeRoot),
        (|s| s.state_hash = h(82), DiffField::StateHash),
        (|s| s.session = h(83), DiffField::Session),
        (|s| s.attribution.push(b'z'), DiffField::Attribution),
    ];
    for i in 0..edits.len() - 1 {
        let live = chain(1);
        let mut rewritten = live.clone();
        (edits[i + 1].0)(&mut rewritten[0]);
        (edits[i].0)(&mut rewritten[0]);
        let plan = run(live, rewritten);
        assert_eq!(plan.first.expect("first").field, edits[i].1);
    }
}

#[test]
fn release_time_missing_on_one_side_or_early() {
    let live = chain(3);
    let mut dropped = live.clone();
    dropped[0].releases.clear();
    let plan = run(live.clone(), dropped);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.historical.iter().any(|d| {
        d.step == 0 && d.kind == (CaseKind::Release { before: Some(40), after: None })
    }));
    let mut gained = live.clone();
    gained[1].releases.push(Release {
        pending_id: h(35),
        released_ms: 12,
    });
    let plan = run(live.clone(), gained);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.historical.iter().any(|d| {
        d.step == 1 && d.pending_id == h(35) && d.kind == (CaseKind::Release { before: None, after: Some(12) })
    }));
    let mut moved = live.clone();
    moved[0].releases[0].released_ms = 41;
    moved[1].releases[0].released_ms = 42;
    let plan = run(live, moved);
    let steps: Vec<u64> = plan.historical.iter().map(|d| d.step).collect();
    assert_eq!(steps, vec![0, 1]);
}

#[test]
fn two_targets_on_one_step_blame_the_one_outside_the_promise() {
    let live = chain(2);
    let mut rewritten = live.clone();
    rewritten[1].db_root = h(90);
    let mut inp = input(live, rewritten);
    inp.targets = vec![
        named("aaa", "first", 1, TargetScope::InPromise, vec![1]),
        named("zzz", "later", 2, TargetScope::PurgeClaim, vec![1]),
    ];
    let plan = compare(&inp).expect("plan");
    let first = plan.first.expect("first");
    assert_eq!(first.scope, Some(TargetScope::PurgeClaim));
    assert_eq!(first.target.expect("target").id, "later");

    inp.targets = vec![
        named("aaa", "first", 1, TargetScope::AdoptOrRevert, vec![1]),
        named("zzz", "later", 2, TargetScope::PurgeClaim, vec![1]),
    ];
    let plan = compare(&inp).expect("plan");
    assert_eq!(plan.first.expect("first").target.expect("target").id, "first");
}

#[test]
fn two_targets_on_different_steps_name_only_the_one_that_touches() {
    let live = chain(3);
    let mut rewritten = live.clone();
    rewritten[1].db_root = h(90);
    rewritten[2].db_root = h(91);
    let mut inp = input(live, rewritten);
    inp.targets = vec![
        named("aaa", "early", 1, TargetScope::InPromise, vec![0]),
        named("zzz", "mid", 2, TargetScope::Signature, vec![1]),
        named("zzz", "late", 3, TargetScope::Control, vec![2]),
    ];
    let plan = compare(&inp).expect("plan");
    let first = plan.first.expect("first");
    assert_eq!(first.step, 1);
    assert_eq!(first.target.expect("target").id, "mid");
    assert_eq!(first.scope, Some(TargetScope::Signature));
}

#[test]
fn interactions_are_sorted_and_a_repeat_is_refused() {
    let note = |id: &str, record: u8, step: u64, pending: u8, effect: Effect| Interaction {
        table: "people".into(),
        id: id.into(),
        record_hash: h(record),
        step,
        pending_id: h(pending),
        effect,
    };
    let mut inp = input(chain(2), chain(2));
    inp.targets = vec![
        named("people", "a", 1, TargetScope::InPromise, vec![0]),
        named("people", "b", 2, TargetScope::InPromise, vec![1]),
    ];
    inp.interactions = vec![
        note("b", 2, 1, 21, Effect::Closed),
        note("a", 1, 1, 20, Effect::Opened),
        note("a", 1, 0, 20, Effect::ReleaseMoved),
    ];
    let plan = compare(&inp).expect("plan");
    let order: Vec<(&str, u64)> = plan.interactions.iter().map(|n| (n.id.as_str(), n.step)).collect();
    assert_eq!(order, vec![("a", 0), ("a", 1), ("b", 1)]);

    let mut flipped = inp.clone();
    flipped.interactions.reverse();
    assert_eq!(compare(&flipped).expect("flipped").hash(), plan.hash());

    let mut other = inp.clone();
    other.interactions[0].effect = Effect::Attribution;
    assert_ne!(compare(&other).expect("other").hash(), plan.hash());

    inp.interactions.push(note("a", 1, 1, 20, Effect::Opened));
    let err = compare(&inp).expect_err("repeat").to_string();
    assert!(err.contains("listed twice"), "{err}");
}

#[test]
fn an_empty_step_is_counted_not_skipped() {
    let mut live = chain(4);
    live[1].empty_commit = true;
    live[1].db_root = live[0].db_root;
    let mut skipped = live.clone();
    skipped.remove(1);
    for (i, step) in skipped.iter_mut().enumerate() {
        step.index = i as u64;
    }
    let plan = run(live.clone(), skipped);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!((plan.before_steps, plan.after_steps), (4, 3));
    let first = plan.first.expect("first");
    assert_eq!((first.step, first.field), (1, DiffField::ParentOrder));

    let mut last = live.clone();
    last.pop();
    let plan = run(live.clone(), last);
    let first = plan.first.expect("count");
    assert_eq!((first.step, first.field), (3, DiffField::StepCount));

    let plan = run(live.clone(), live);
    assert_eq!(plan.class, PlanClass::Same);
}

#[test]
fn an_empty_step_is_compared_field_by_field() {
    let mut live = chain(3);
    live[1].empty_commit = true;
    let edits: [(Edit, DiffField); 4] = [
        (|s| s.committer_ms += 1, DiffField::CommitterTime),
        (|s| s.db_root = h(95), DiffField::DbRoot),
        (|s| s.session = h(96), DiffField::Session),
        (|s| s.parents.clear(), DiffField::ParentOrder),
    ];
    for (edit, field) in edits {
        let mut rewritten = live.clone();
        edit(&mut rewritten[1]);
        let plan = run(live.clone(), rewritten);
        let first = plan.first.expect("first");
        assert_eq!((first.step, first.field), (1, field));
    }
    let mut past = live.clone();
    set(&mut past[1], &[20, 24], &[]);
    set(&mut live[1], &[20], &[]);
    let plan = run(live, past);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.historical.iter().any(|d| d.step == 1 && d.pending_id == h(24)));
}

#[test]
fn merge_parent_order_is_kept() {
    let link = |k: &str| ParentLink { key: k.as_bytes().to_vec() };
    let mut live = chain(3);
    live[2].parents = vec![link("p1"), link("side")];
    let plan = run(live.clone(), live.clone());
    assert_eq!(plan.class, PlanClass::Same);

    let mut swapped = live.clone();
    swapped[2].parents.reverse();
    let first = run(live.clone(), swapped).first.expect("swapped");
    assert_eq!((first.step, first.field), (2, DiffField::ParentOrder));

    let mut one = live.clone();
    one[2].parents.pop();
    assert_eq!(run(live.clone(), one).first.expect("one").field, DiffField::ParentOrder);

    let mut third = live.clone();
    third[2].parents.push(link("extra"));
    assert_eq!(run(live, third).first.expect("third").field, DiffField::ParentOrder);
}

#[test]
fn a_bad_file_turned_into_data_or_removed_refuses_beside_an_untouched_one() {
    let bad = |path: &str, byte: u8| BadFile {
        path: path.as_bytes().to_vec(),
        placeholder: h(byte),
        still_bad: true,
    };
    let mut live = chain(2);
    live[1].bad_files = vec![bad("db/b.vtx", 50), bad("db/a.vtx", 51)];
    let mut reordered = live.clone();
    reordered[1].bad_files.reverse();
    assert_eq!(run(live.clone(), reordered).class, PlanClass::Same);

    let mut legal = live.clone();
    legal[1].bad_files[1].still_bad = false;
    assert_eq!(run(live.clone(), legal).first.expect("legal").field, DiffField::BadFile);

    let mut removed = live.clone();
    removed[1].bad_files.pop();
    assert_eq!(run(live.clone(), removed).first.expect("removed").field, DiffField::BadFile);

    let mut added = live.clone();
    added[1].bad_files.push(bad("db/c.vtx", 52));
    assert_eq!(run(live, added).first.expect("added").field, DiffField::BadFile);
}

fn clean(what: &str, error: cretula::Error) {
    for rendered in [error.to_string(), format!("{error:?}")] {
        assert!(!rendered.contains(text(SECRET)), "{what}: value in error");
        assert!(!rendered.contains(text(NONCE)), "{what}: nonce in error");
        assert!(!rendered.contains("PLAINTEXT"), "{what}: fragment in error");
    }
}

#[test]
fn errors_never_carry_the_target_original() {
    let secret = text(SECRET);
    let nonce = text(NONCE);

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].id = secret.into();
    let err = compare(&inp).expect_err("id");
    assert!(err.to_string().contains("echoed a masked value"));
    clean("id", err);

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].table = secret.into();
    clean("table", compare(&inp).expect_err("table"));

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].masked[0].name = secret.into();
    clean("field name", compare(&inp).expect_err("field"));

    let mut inp = input(chain(1), chain(1));
    inp.pin = SECRET.to_vec();
    clean("pin", compare(&inp).expect_err("pin"));

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].id = nonce.into();
    let err = compare(&inp).expect_err("nonce");
    assert!(err.to_string().contains("echoed a masked nonce"));
    clean("nonce", err);

    let mut live = chain(2);
    live[1].parents = vec![ParentLink { key: SECRET.to_vec() }];
    clean("parent", compare(&input(live.clone(), live)).expect_err("parent"));

    let mut live = chain(1);
    live[0].bad_files = vec![BadFile {
        path: SECRET.to_vec(),
        placeholder: h(50),
        still_bad: true,
    }];
    clean("bad path", compare(&input(live.clone(), live)).expect_err("bad"));

    let live = chain(1);
    let mut rewritten = live.clone();
    rewritten[0].unpromised.diagnostics = vec![SECRET.to_vec()];
    clean("diagnostic", compare(&input(live, rewritten)).expect_err("diag"));

    let live = chain(1);
    let mut rewritten = live.clone();
    rewritten[0].unpromised.named_refs = vec![(SECRET.to_vec(), h(4))];
    clean("named ref", compare(&input(live, rewritten)).expect_err("ref"));

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].id = format!("{secret}\0");
    clean("shape id", compare(&inp).expect_err("shape id"));

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].touches = vec![9];
    clean("touch", compare(&inp).expect_err("touch"));

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].original[0].value = vec![b'x'; 70_000];
    clean("limit", compare(&inp).expect_err("limit"));
}

#[test]
fn a_busy_plan_still_carries_no_original_in_its_bytes() {
    let live = chain(4);
    let mut rewritten = live.clone();
    rewritten[0].unpromised.diagnostics = vec![b"other".to_vec()];
    set(&mut rewritten[1], &[24], &[]);
    set(&mut rewritten[2], &[20], &[(21, 99)]);
    let mut inp = input(live, rewritten);
    inp.targets.push(named("aaa", "second", 9, TargetScope::PurgeClaim, vec![1, 2]));
    inp.interactions.push(Interaction {
        table: "aaa".into(),
        id: "second".into(),
        record_hash: h(9),
        step: 1,
        pending_id: h(24),
        effect: Effect::Opened,
    });
    let plan = compare(&inp).expect("plan");
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(!plan.contains_plaintext(SECRET));
    assert!(!plan.contains_plaintext(NONCE));
    assert!(plan.canonical().windows(SECRET.len()).all(|w| w != SECRET));
    assert!(plan.canonical().windows(NONCE.len()).all(|w| w != NONCE));
    assert!(plan.contains_plaintext(b"second"));
    assert!(!plan.contains_plaintext(b""));
}


#[test]
fn an_empty_chain_is_never_same() {
    let cases: [(Vec<ReplayStep>, Vec<ReplayStep>); 3] = [
        (Vec::new(), Vec::new()),
        (chain(2), Vec::new()),
        (Vec::new(), chain(2)),
    ];
    for (live, rewritten) in cases {
        let mut inp = input(live, rewritten);
        inp.targets[0].touches = Vec::new();
        let plan = compare(&inp).expect("plan");
        assert_eq!(plan.class, PlanClass::Refuse);
        assert!(!plan.issues_rewrite());
        let first = plan.first.expect("first");
        assert_eq!((first.step, first.field), (0, DiffField::StepCount));
    }
}

type Plant = fn(&mut ReplayStep, &[u8]);

fn copies_out() -> [(&'static str, Plant, bool); 5] {
    [
        ("diagnostic", |s, v| s.unpromised.diagnostics = vec![v.to_vec()], false),
        ("parent key", |s, v| s.parents = vec![ParentLink { key: v.to_vec() }], true),
        (
            "bad path",
            |s, v| {
                s.bad_files = vec![BadFile {
                    path: v.to_vec(),
                    placeholder: h(50),
                    still_bad: true,
                }];
            },
            true,
        ),
        ("named ref", |s, v| s.unpromised.named_refs = vec![(v.to_vec(), h(4))], false),
        ("checkpoint", |s, v| s.unpromised.checkpoints = vec![(v.to_vec(), h(5))], false),
    ]
}

#[test]
fn a_short_original_is_refused_wherever_it_is_copied_out() {
    for (name, plant, both) in copies_out() {
        for value in [b"7".as_slice(), b"1234567", b"12345678"] {
            let live = if both { let mut l = chain(1); plant(&mut l[0], value); l } else { chain(1) };
            let mut rewritten = live.clone();
            plant(&mut rewritten[0], value);
            let mut inp = input(live, rewritten);
            inp.targets[0].original[0].value = value.to_vec();
            let err = compare(&inp).expect_err(name).to_string();
            assert!(err.contains("echoed a masked value"), "{name} {value:?}: {err}");
            assert!(!err.contains("1234567"), "{err}");
        }
    }
}

#[test]
fn a_vtx_hex_nonce_is_refused_in_each_published_comparison_field() {
    let hex: String = NONCE.iter().map(|b| format!("{b:02x}")).collect();
    for (name, plant, both) in copies_out() {
        let mut live = chain(1);
        if both {
            plant(&mut live[0], hex.as_bytes());
        }
        let mut rewritten = live.clone();
        plant(&mut rewritten[0], hex.as_bytes());
        let err = compare(&input(live, rewritten)).expect_err(name).to_string();
        assert!(err.contains("echoed a masked nonce"), "{name}: {err}");
        assert!(!err.contains(&hex), "{name}: {err}");
    }
}

#[test]
fn an_uppercase_or_mixed_case_hex_nonce_is_refused_in_each_published_comparison_field() {
    let lower: String = NONCE.iter().map(|b| format!("{b:02x}")).collect();
    let upper: String = NONCE.iter().map(|b| format!("{b:02X}")).collect();
    let mut flip = false;
    let mixed: String = lower
        .chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                flip = !flip;
                if flip { c.to_ascii_uppercase() } else { c }
            } else {
                c
            }
        })
        .collect();
    assert_ne!(upper, lower);
    assert_ne!(mixed, lower);
    assert_ne!(mixed, upper);

    for (label, variant) in [("upper", upper.as_str()), ("mixed", mixed.as_str())] {
        for (name, plant, both) in copies_out() {
            let mut live = chain(1);
            if both {
                plant(&mut live[0], variant.as_bytes());
            }
            let mut rewritten = live.clone();
            plant(&mut rewritten[0], variant.as_bytes());
            let err = compare(&input(live, rewritten)).expect_err(&format!("{label} {name}"));
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(display.contains("echoed a masked nonce"), "{label} {name}: {display}");
            assert!(!display.contains(variant), "{label} {name}: leaked in display");
            assert!(!debug.contains(variant), "{label} {name}: leaked in debug");
            assert!(!display.contains(&lower), "{label} {name}: leaked lower in display");
        }

        let mut inp = input(chain(1), chain(1));
        inp.targets[0].id = variant.into();
        let err = compare(&inp).expect_err(&format!("{label} target.id"));
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(display.contains("echoed a masked nonce"), "{label} id: {display}");
        assert!(!display.contains(variant), "{label} id: leaked in display");
        assert!(!debug.contains(variant), "{label} id: leaked in debug");
    }
}

fn assert_nonce_variant_refused(nonce: [u8; 16], label: &str, variant: &str) {
    for (name, plant, both) in copies_out() {
        if name == "parent key" && variant.len() > cretula::purge_plan::MAX_PARENT_KEY {
            continue;
        }
        let mut live = chain(1);
        if both {
            plant(&mut live[0], variant.as_bytes());
        }
        let mut rewritten = live.clone();
        plant(&mut rewritten[0], variant.as_bytes());
        let mut inp = input(live, rewritten);
        inp.targets[0].original[0].nonce = nonce;
        let err = compare(&inp).expect_err(&format!("{label} {name}"));
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert_eq!(display, "invalid: plan echoed a masked nonce", "{label} {name}: {display}");
        assert_eq!(debug, "Invalid { what: \"plan echoed a masked nonce\" }", "{label} {name}: {debug}");
    }
    let mut inp = input(chain(1), chain(1));
    inp.targets[0].original[0].nonce = nonce;
    inp.targets[0].id = variant.into();
    let err = compare(&inp).expect_err(&format!("{label} target.id"));
    assert_eq!(err.to_string(), "invalid: plan echoed a masked nonce");
    assert_eq!(format!("{err:?}"), "Invalid { what: \"plan echoed a masked nonce\" }");
}

#[test]
fn a_0x_prefixed_hex_nonce_is_refused() {
    let lower: String = NONCE.iter().map(|b| format!("{b:02x}")).collect();
    let upper: String = NONCE.iter().map(|b| format!("{b:02X}")).collect();
    let per_byte_dash = NONCE.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join("-");
    let per_byte_colon = NONCE.iter().map(|b| format!("0X{b:02X}")).collect::<Vec<_>>().join(":");
    let per_byte_space = NONCE.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(" ");
    for (label, variant) in [
        ("0x-lower", format!("0x{lower}")),
        ("0X-upper", format!("0X{upper}")),
        ("0x-per-byte-dash", per_byte_dash),
        ("0X-per-byte-colon", per_byte_colon),
        ("0x-per-byte-space", per_byte_space),
    ] {
        assert_nonce_variant_refused(*NONCE, label, &variant);
    }
}

#[test]
fn a_byte_separated_hex_nonce_is_refused() {
    let colon_lower = NONCE.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":");
    let colon_upper = NONCE.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    let space_lower = NONCE.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    let space_upper = NONCE.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ");
    let dash_lower = NONCE.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("-");
    let dash_upper = NONCE.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("-");
    for (label, variant) in [
        ("colon-lower", colon_lower),
        ("colon-upper", colon_upper),
        ("space-lower", space_lower),
        ("space-upper", space_upper),
        ("dash-lower", dash_lower),
        ("dash-upper", dash_upper),
    ] {
        assert_nonce_variant_refused(*NONCE, label, &variant);
    }
}

#[test]
fn hex_with_any_separator_or_without_zero_padding_is_refused() {
    // Several bytes below 0x10 so the unpadded forms differ from the padded ones.
    let nonce: [u8; 16] = [0x05, 0xa1, 0x0c, 0xff, 0x00, 0x3e, 0x07, 0x81, 0x1b, 0x09, 0xd4, 0x02, 0x66, 0x0e, 0x90, 0x4f];
    let padded = |sep: &str| nonce.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(sep);
    let unpadded = |sep: &str| nonce.iter().map(|b| format!("0x{b:x}")).collect::<Vec<_>>().join(sep);
    for (label, variant) in [
        ("colon-space", padded(": ")),
        ("semicolon", padded(";")),
        ("dot", padded(".")),
        ("slash", padded("/")),
        ("double-space", padded("  ")),
        ("unpadded-0x-comma", unpadded(",")),
        ("unpadded-0x-space", unpadded(" ")),
        ("unpadded-bare-dot", nonce.iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join(".")),
    ] {
        assert_nonce_variant_refused(nonce, label, &variant);
    }
}

#[test]
fn a_uuid_formatted_nonce_is_refused() {
    let hex: String = NONCE.iter().map(|b| format!("{b:02x}")).collect();
    let uuid_lower = format!("{}-{}-{}-{}-{}", &hex[0..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..32]);
    let uuid_upper = uuid_lower.to_ascii_uppercase();
    for (label, variant) in [("uuid-lower", uuid_lower), ("uuid-upper", uuid_upper)] {
        assert_nonce_variant_refused(*NONCE, label, &variant);
    }
}

#[test]
fn a_standard_and_url_safe_base64_nonce_is_refused() {
    // Nonce whose standard base64 contains both '+' and '/' so URL-safe
    // ('-' and '_') genuinely differs from standard base64.
    let nonce: [u8; 16] = [0xfb, 0xff, 0xfe, 0x3e, 0x3f, 0xfb, 0xef, 0xbe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let std_padded = cretula::base64::encode(&nonce);
    assert!(std_padded.contains('+') && std_padded.contains('/'), "{std_padded}");
    let std_unpadded = std_padded.trim_end_matches('=').to_owned();
    let url_padded = std_padded.replace('+', "-").replace('/', "_");
    let url_unpadded = std_unpadded.replace('+', "-").replace('/', "_");
    assert_ne!(url_padded, std_padded);
    for (label, variant) in [
        ("std-b64-padded", std_padded.clone()),
        ("std-b64-unpadded", std_unpadded.clone()),
        ("url-b64-padded", url_padded.clone()),
        ("url-b64-unpadded", url_unpadded.clone()),
        ("prefixed-std-b64", format!("b64:{std_padded}")),
        ("prefixed-url-b64", format!("b64:{url_unpadded}")),
    ] {
        assert_nonce_variant_refused(nonce, label, &variant);
    }
}

#[test]
fn a_short_original_does_not_hit_fixed_fields_or_unemitted_text() {
    for byte in [0x0a_u8, 0x01, 0xff, 0x0b, 0x28] {
        let mut inp = input(chain(2), chain(2));
        inp.targets[0].original[0].value = vec![byte];
        let plan = compare(&inp).expect("fixed fields are not searched");
        assert_eq!(plan.class, PlanClass::Same, "{byte}");
    }
    let mut live = chain(1);
    live[0].unpromised.diagnostics = vec![b"same-7-both".to_vec()];
    let mut inp = input(live.clone(), live);
    inp.targets[0].original[0].value = b"7".to_vec();
    assert_eq!(compare(&inp).expect("not emitted").class, PlanClass::Same);

    let mut inp = input(chain(1), chain(1));
    inp.targets[0].original[0].value = Vec::new();
    assert_eq!(compare(&inp).expect("empty value").class, PlanClass::Same);
}

#[test]
fn grade_root_vectors_freeze_ready_empty_levels_off_and_errors() {
    use cretula::hash::sha256::sha256;
    use cretula::purge_plan::{empty_grade_root, grade_root};

    // 1. Off: no levels -> empty_grade_root() = SHA256("cretula/v1/db\0").
    let off = grade_root(&[]).expect("off");
    assert_eq!(off, empty_grade_root());
    assert_eq!(off, Hash(sha256(b"cretula/v1/db\0")));

    // 2. Ready with multiple empty levels: each empty level carries empty_grade_root(),
    //    which is NOT prolly::empty_root(), so each level is hashed under its 3-digit ASCII key.
    let one_empty = grade_root(&[(0, empty_grade_root())]).expect("one empty");
    let multi_empty = grade_root(&[(0, empty_grade_root()), (1, empty_grade_root()), (2, empty_grade_root())]).expect("multi empty");
    assert_ne!(one_empty, off, "single empty level differs from Off");
    assert_ne!(multi_empty, off, "multiple empty levels differ from Off");
    assert_ne!(multi_empty, one_empty, "level count changes grade_root");

    // 3. Ready non-empty: fixed 3-digit ASCII keys ("000", "001", "010") sort numerically.
    let r0 = h(0x31);
    let r1 = h(0x32);
    let r10 = h(0x3a);
    let ready = grade_root(&[(0, r0), (1, r1), (10, r10)]).expect("ready");
    let ready_unsorted = grade_root(&[(10, r10), (0, r0), (1, r1)]).expect("unsorted");
    assert_eq!(ready, ready_unsorted, "order-independent by level");
    assert_ne!(ready, off);
    assert_ne!(ready, multi_empty);

    // Exact byte formula: SHA256("cretula/v1/db\0" || len("000") "000" r0 || len("001") "001" r1 || len("010") "010" r10).
    let mut manual = b"cretula/v1/db\0".to_vec();
    for (k, r) in [(b"000", r0), (b"001", r1), (b"010", r10)] {
        manual.push(3);
        manual.extend_from_slice(k);
        manual.extend_from_slice(&r.0);
    }
    assert_eq!(ready, Hash(sha256(&manual)));

    // Equivalence with hashing::db_root when `build` is enabled.
    #[cfg(feature = "build")]
    {
        use cretula::hashing::db_root;
        assert_eq!(off, db_root(&[]).expect("db_root off"));
        assert_eq!(
            multi_empty,
            db_root(&[("000", empty_grade_root()), ("001", empty_grade_root()), ("002", empty_grade_root())]).expect("db_root multi")
        );
        assert_eq!(
            ready,
            db_root(&[("000", r0), ("001", r1), ("010", r10)]).expect("db_root ready")
        );
    }

    // 4. Reject duplicate levels and zero roots.
    assert!(grade_root(&[(1, r0), (1, r1)]).is_err(), "duplicate level");
    assert!(grade_root(&[(0, Hash::ZERO)]).is_err(), "zero root");
}
