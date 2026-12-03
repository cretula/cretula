// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Located purge plan. Hand-built chains: the pure core only. No Git, no
//! replay, no adapter. The full run decides first, then one solo run per
//! target, then any interaction group run.

use cretula::Hash;
use cretula::purge_git::{
    DOMAIN, GroupReplay, LocateInput, LocatedPlan, Source, interaction_groups, locate, required_solos,
};
use cretula::purge_plan::{
    BadFile, CompareInput, DiffField, Effect, Interaction, MaskedField, OpenCase, OriginalField, ParentLink, PlanClass,
    PurgeTarget, Release, ReplayStep, TargetKey, TargetScope, Unpromised,
};

const SECRET_A: &[u8] = b"PLAINTEXT-PHONE-555-0100";
const SECRET_B: &[u8] = b"PLAINTEXT-MAIL-zed@example";
const SECRET_C: &[u8] = b"PLAINTEXT-THIRD-value";
const NONCE_A: &[u8; 16] = b"nonce-a-keep-out";
const NONCE_B: &[u8; 16] = b"nonce-b-keep-out";
const NONCE_C: &[u8; 16] = b"nonce-c-keep-out";

fn h(byte: u8) -> Hash {
    Hash([byte; 32])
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
        unpromised: Unpromised {
            commit_hash: h(1),
            replay_id: h(2),
            files_root: h(3),
            diagnostics: Vec::new(),
            named_refs: Vec::new(),
            checkpoints: Vec::new(),
        },
        from_cache: false,
        empty_commit: false,
    }
}

fn chain(n: u64) -> Vec<ReplayStep> {
    (0..n).map(step).collect()
}

fn tgt(id: &str, record: u8, touches: Vec<u64>, secret: &[u8], nonce: &[u8; 16]) -> PurgeTarget {
    PurgeTarget {
        table: "people".into(),
        id: id.into(),
        record_hash: h(record),
        scope: TargetScope::InPromise,
        touches,
        masked: vec![MaskedField {
            name: "phone".into(),
            commitment: h(record + 100),
        }],
        original: vec![OriginalField {
            name: "phone".into(),
            value: secret.to_vec(),
            nonce: *nonce,
        }],
    }
}

fn a() -> PurgeTarget {
    tgt("a", 1, vec![0], SECRET_A, NONCE_A)
}

fn b() -> PurgeTarget {
    tgt("b", 2, vec![1], SECRET_B, NONCE_B)
}

fn c() -> PurgeTarget {
    tgt("c", 3, vec![2], SECRET_C, NONCE_C)
}

fn key(id: &str, record: u8) -> TargetKey {
    TargetKey {
        table: "people".into(),
        id: id.into(),
        record_hash: h(record),
    }
}

fn ka() -> TargetKey {
    key("a", 1)
}

fn kb() -> TargetKey {
    key("b", 2)
}

fn kc() -> TargetKey {
    key("c", 3)
}

fn note(id: &str, record: u8, pending: u8) -> Interaction {
    Interaction {
        table: "people".into(),
        id: id.into(),
        record_hash: h(record),
        step: 1,
        pending_id: h(pending),
        effect: Effect::Opened,
    }
}

fn base(targets: Vec<PurgeTarget>, interactions: Vec<Interaction>, after: Vec<ReplayStep>) -> CompareInput {
    CompareInput {
        pin: b"pinned-history".to_vec(),
        before: chain(3),
        after,
        targets,
        interactions,
    }
}

fn broken(at: usize) -> Vec<ReplayStep> {
    let mut rows = chain(3);
    rows[at].db_root = h(70 + at as u8);
    rows
}

fn run(members: &[TargetKey], after: Vec<ReplayStep>, ns: u64) -> GroupReplay {
    GroupReplay {
        members: members.to_vec(),
        after,
        elapsed_ns: ns,
    }
}

fn clean_solos() -> Vec<GroupReplay> {
    vec![run(&[ka()], chain(3), 1), run(&[kb()], chain(3), 2)]
}

fn input(full: CompareInput, solos: Vec<GroupReplay>, groups: Vec<GroupReplay>) -> LocateInput {
    LocateInput {
        full,
        before_ns: 5,
        full_after_ns: 6,
        solos,
        groups,
    }
}

fn located_with(full: CompareInput, solos: Vec<GroupReplay>, groups: Vec<GroupReplay>) -> LocatedPlan {
    let plan = locate(&input(full, solos, groups)).expect("located");
    for secret in [SECRET_A, SECRET_B, SECRET_C] {
        assert!(!plan.contains_plaintext(secret), "original leaked");
    }
    for nonce in [NONCE_A, NONCE_B, NONCE_C] {
        assert!(!plan.contains_plaintext(nonce), "nonce leaked");
    }
    plan
}

fn located(full: CompareInput, solos: Vec<GroupReplay>) -> LocatedPlan {
    located_with(full, solos, Vec::new())
}

fn two(after: Vec<ReplayStep>) -> CompareInput {
    base(vec![a(), b()], Vec::new(), after)
}

fn domain_hash(body: &[u8]) -> Hash {
    use cretula::hash::sha256::Sha256;
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(body);
    Hash(hasher.finalize())
}

#[test]
fn one_target_is_only_the_full_run() {
    let inp = base(vec![a()], Vec::new(), broken(1));
    assert!(required_solos(&inp).expect("solos").is_empty());
    let plan = located(inp.clone(), Vec::new());
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(plan.solos.is_empty() && plan.groups.is_empty());
    assert!(!plan.cancelled);
    assert!(!plan.joint_only());
    assert!(plan.culprits.is_empty());
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step, first.diff.field), (Source::Full, 1, DiffField::DbRoot));

    let same = located(base(vec![a()], Vec::new(), chain(3)), Vec::new());
    assert_eq!(same.class, PlanClass::Same);
    assert!(same.issues_rewrite());
    assert!(same.first.is_none());

    let err = locate(&input(inp, vec![run(&[ka()], broken(1), 0)], Vec::new()))
        .expect_err("extra solo")
        .to_string();
    assert!(err.contains("do not match"), "{err}");
}

#[test]
fn every_target_needs_its_own_solo_run_even_when_they_interact() {
    let apart = two(chain(3));
    assert_eq!(required_solos(&apart).expect("solos"), vec![ka(), kb()]);

    let joined = base(vec![a(), b()], vec![note("a", 1, 40), note("b", 2, 40)], chain(3));
    assert_eq!(required_solos(&joined).expect("solos"), vec![ka(), kb()]);
    assert!(interaction_groups(&joined).expect("groups").is_empty());

    let all_joined = base(
        vec![c(), b(), a()],
        vec![note("a", 1, 40), note("b", 2, 40), note("b", 2, 41), note("c", 3, 41)],
        chain(3),
    );
    assert_eq!(required_solos(&all_joined).expect("solos"), vec![ka(), kb(), kc()]);
    assert!(interaction_groups(&all_joined).expect("groups").is_empty());

    let twice = base(vec![a(), a()], Vec::new(), chain(3));
    assert!(required_solos(&twice).is_err());
}

#[test]
fn a_group_can_be_a_proper_subset_of_the_targets_only() {
    let apart = base(vec![a(), b()], vec![note("a", 1, 40), note("b", 2, 41)], chain(3));
    assert!(interaction_groups(&apart).expect("groups").is_empty());

    let mixed = base(vec![c(), b(), a()], vec![note("b", 2, 40), note("a", 1, 40)], chain(3));
    assert_eq!(interaction_groups(&mixed).expect("groups"), vec![vec![ka(), kb()]]);

    let mut lone = base(vec![a(), b()], vec![note("a", 1, 40)], chain(3));
    assert!(interaction_groups(&lone).expect("groups").is_empty());
    lone.interactions.push(note("nobody", 9, 40));
    assert!(interaction_groups(&lone).is_err());
}

#[test]
fn a_shared_pending_case_cancelling_on_one_step_is_not_a_guarantee() {
    let inp = base(vec![a(), b()], vec![note("a", 1, 40), note("b", 2, 40)], chain(3));
    let solos = vec![run(&[ka()], broken(1), 1), run(&[kb()], broken(1), 2)];
    let plan = located(inp.clone(), solos);
    assert_eq!(plan.full.class, PlanClass::Same);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(plan.cancelled);
    assert!(!plan.issues_rewrite());
    assert_eq!(plan.culprits, vec![ka(), kb()]);
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step), (Source::Solo(0), 1));

    assert!(locate(&input(inp.clone(), Vec::new(), Vec::new())).is_err(), "no solo runs");
    assert!(locate(&input(inp.clone(), vec![run(&[ka()], chain(3), 0)], Vec::new())).is_err(), "one solo");
    assert!(
        locate(&input(inp, Vec::new(), vec![run(&[ka(), kb()], broken(1), 0)])).is_err(),
        "the all-target group is not a replacement for solos"
    );
}

#[test]
fn a_group_run_only_attributes() {
    let inp = base(vec![a(), b(), c()], vec![note("a", 1, 40), note("b", 2, 40)], broken(2));
    let solos = || vec![run(&[ka()], chain(3), 1), run(&[kb()], chain(3), 2), run(&[kc()], chain(3), 3)];
    let plan = located_with(inp.clone(), solos(), vec![run(&[kb(), ka()], chain(3), 4)]);
    assert_eq!(plan.solos.len(), 3);
    assert_eq!(plan.groups.len(), 1);
    assert_eq!(plan.groups[0].members, vec![ka(), kb()]);
    assert_eq!(plan.groups[0].plan.interactions.len(), 2);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(plan.culprits.is_empty());
    assert!(plan.joint_only());
    assert_eq!(plan.timing.solo_after_ns, vec![1, 2, 3]);
    assert_eq!(plan.timing.group_after_ns, vec![4]);

    let bare = located(inp.clone(), solos());
    assert!(bare.groups.is_empty());
    assert_ne!(bare.hash(), plan.hash());

    let worse = located_with(inp.clone(), solos(), vec![run(&[ka(), kb()], broken(1), 4)]);
    assert_eq!(worse.culprits, vec![ka(), kb()]);
    assert!(!worse.cancelled && worse.class == PlanClass::Refuse);
    let first = worse.first.expect("first");
    assert_eq!((first.source, first.diff.step), (Source::Group(0), 1));

    assert!(locate(&input(inp.clone(), solos(), vec![run(&[ka(), kc()], chain(3), 0)])).is_err(), "not an interaction group");
    assert!(locate(&input(inp.clone(), solos(), vec![run(&[kc()], chain(3), 0)])).is_err(), "single member group");
    assert!(
        locate(&input(
            inp.clone(),
            solos(),
            vec![run(&[ka(), kb()], chain(3), 0), run(&[kb(), ka()], chain(3), 0)]
        ))
        .is_err(),
        "group twice"
    );
    assert!(locate(&input(inp, solos(), vec![run(&[], chain(3), 0)])).is_err(), "empty group");
}

#[test]
fn offsetting_targets_are_not_a_guarantee() {
    let plan = located(
        two(chain(3)),
        vec![run(&[kb()], broken(1), 8), run(&[ka()], broken(0), 7)],
    );
    assert_eq!(plan.full.class, PlanClass::Same);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(plan.cancelled);
    assert!(!plan.issues_rewrite());
    assert_eq!(plan.culprits, vec![ka(), kb()]);
    assert!(!plan.joint_only());
    let first = plan.first.expect("first");
    assert_eq!(first.source, Source::Solo(0));
    assert_eq!((first.diff.step, first.diff.field), (0, DiffField::DbRoot));
    assert_eq!(first.diff.target.expect("target").id, "a");
}

#[test]
fn a_past_only_solo_difference_still_needs_the_owner() {
    let mut late = chain(3);
    late[1].open = vec![OpenCase { pending_id: h(20) }, OpenCase { pending_id: h(24) }];
    let plan = located(two(chain(3)), vec![run(&[ka()], chain(3), 1), run(&[kb()], late, 2)]);
    assert_eq!(plan.full.class, PlanClass::Same);
    assert_eq!(plan.class, PlanClass::HistoryNeedsOwner);
    assert!(plan.cancelled);
    assert!(plan.first.is_none());
    assert_eq!(plan.culprits, vec![kb()]);
    assert!(!plan.issues_rewrite());
    assert!(plan.solos[1].plan.historical.iter().any(|d| d.step == 1 && d.pending_id == h(24)));
}

#[test]
fn a_joint_break_with_clean_solos_is_found() {
    let plan = located(two(broken(1)), clean_solos());
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(!plan.cancelled);
    assert!(plan.joint_only());
    assert!(plan.culprits.is_empty());
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step), (Source::Full, 1));
}

#[test]
fn the_culprit_target_is_named() {
    let plan = located(
        two(broken(2)),
        vec![run(&[ka()], chain(3), 1), run(&[kb()], broken(2), 2)],
    );
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.culprits, vec![kb()]);
    assert!(!plan.cancelled);
    assert!(!plan.joint_only());
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step), (Source::Full, 2));

    let earlier = located(
        two(broken(2)),
        vec![run(&[ka()], chain(3), 1), run(&[kb()], broken(1), 2)],
    );
    let first = earlier.first.expect("first");
    assert_eq!(first.source, Source::Solo(1));
    assert_eq!(first.diff.step, 1);
    let named = first.diff.target.expect("target");
    assert_eq!(named.id, "b");
}

#[test]
fn all_runs_the_same_issues_a_rewrite() {
    let plan = located(two(chain(3)), clean_solos());
    assert_eq!(plan.class, PlanClass::Same);
    assert!(plan.issues_rewrite());
    assert!(!plan.cancelled);
    assert!(!plan.joint_only());
    assert!(plan.first.is_none());
    assert!(plan.culprits.is_empty());
    assert_eq!(plan.hash(), domain_hash(plan.canonical()));
    assert_eq!(plan.canonical()[0], cretula::purge_git::FORMAT_VERSION);
}

#[test]
fn an_empty_chain_is_never_a_guarantee() {
    let mut inp = base(vec![a()], Vec::new(), Vec::new());
    inp.before = Vec::new();
    inp.targets[0].touches = Vec::new();
    let plan = located(inp, Vec::new());
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(!plan.issues_rewrite());
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step, first.diff.field), (Source::Full, 0, DiffField::StepCount));

    let mut one_side = two(Vec::new());
    one_side.targets.iter_mut().for_each(|t| t.touches = Vec::new());
    let plan = located(one_side, vec![run(&[ka()], Vec::new(), 0), run(&[kb()], Vec::new(), 0)]);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert!(!plan.issues_rewrite());
}

#[test]
fn an_empty_step_dropped_by_one_solo_is_located() {
    let mut live = chain(4);
    live[1].empty_commit = true;
    let mut dropped = live.clone();
    dropped.remove(1);
    for (i, row) in dropped.iter_mut().enumerate() {
        row.index = i as u64;
    }
    let mut inp = two(live.clone());
    inp.before = live.clone();
    inp.targets[1].touches = vec![3];
    let plan = located(inp, vec![run(&[ka()], live, 1), run(&[kb()], dropped, 2)]);
    assert_eq!(plan.class, PlanClass::Refuse);
    assert_eq!(plan.culprits, vec![kb()]);
    let first = plan.first.expect("first");
    assert_eq!((first.source, first.diff.step, first.diff.field), (Source::Solo(1), 1, DiffField::ParentOrder));
}

#[test]
fn a_bad_file_made_legal_by_one_solo_is_located() {
    let bad = BadFile {
        path: b"db/bad.vtx".to_vec(),
        placeholder: h(50),
        still_bad: true,
    };
    let mut live = chain(3);
    live[0].bad_files = vec![bad];
    let mut parsed = live.clone();
    parsed[0].bad_files[0].still_bad = false;
    let mut inp = two(live.clone());
    inp.before = live.clone();
    let plan = located(inp, vec![run(&[ka()], live, 1), run(&[kb()], parsed, 2)]);
    assert_eq!(plan.culprits, vec![kb()]);
    assert_eq!(plan.first.expect("first").diff.field, DiffField::BadFile);
}

#[test]
fn supplied_solos_must_be_exactly_one_per_target() {
    let try_solos = |solos: Vec<GroupReplay>| locate(&input(two(chain(3)), solos, Vec::new()));
    assert!(try_solos(clean_solos()).is_ok());
    assert!(try_solos(Vec::new()).is_err(), "missing solos");
    assert!(try_solos(vec![run(&[ka()], chain(3), 0)]).is_err(), "one missing");
    assert!(try_solos(vec![run(&[ka()], chain(3), 0), run(&[ka()], chain(3), 0)]).is_err(), "duplicate");
    assert!(try_solos(vec![run(&[ka(), kb()], chain(3), 0), run(&[kb()], chain(3), 0)]).is_err(), "overlap");
    assert!(try_solos(vec![run(&[ka(), kb()], chain(3), 0)]).is_err(), "a pair is not two solos");
    assert!(try_solos(vec![run(&[ka()], chain(3), 0), run(&[kc()], chain(3), 0)]).is_err(), "unknown");
    assert!(try_solos(vec![run(&[ka()], chain(3), 0), run(&[], chain(3), 0)]).is_err(), "empty");
    assert!(try_solos(vec![run(&[ka()], chain(3), 0), run(&[kb(), kb()], chain(3), 0)]).is_err(), "member twice");
    let err = try_solos(vec![run(&[ka()], chain(3), 0)]).expect_err("count").to_string();
    assert!(err.contains("do not match"), "{err}");
}

#[test]
fn order_of_runs_and_members_does_not_change_the_bytes() {
    let solos = |order: [usize; 3]| {
        let all = [
            run(&[ka()], chain(3), 10),
            run(&[kb()], chain(3), 20),
            run(&[kc()], chain(3), 30),
        ];
        order.iter().map(|i| all[*i].clone()).collect::<Vec<_>>()
    };
    let straight = located_with(
        base(vec![a(), b(), c()], vec![note("a", 1, 40), note("b", 2, 40)], chain(3)),
        solos([0, 1, 2]),
        vec![run(&[ka(), kb()], chain(3), 1)],
    );
    let shuffled = located_with(
        base(vec![c(), b(), a()], vec![note("b", 2, 40), note("a", 1, 40)], chain(3)),
        solos([2, 0, 1]),
        vec![run(&[kb(), ka()], chain(3), 9)],
    );
    assert_eq!(straight.canonical(), shuffled.canonical());
    assert_eq!(straight.hash(), shuffled.hash());
}

#[test]
fn timing_is_recorded_and_stays_out_of_the_bytes() {
    let go = |before: u64, full_after: u64, ns: (u64, u64)| {
        locate(&LocateInput {
            full: two(chain(3)),
            before_ns: before,
            full_after_ns: full_after,
            solos: vec![run(&[kb()], chain(3), ns.1), run(&[ka()], chain(3), ns.0)],
            groups: Vec::new(),
        })
        .expect("located")
    };
    let slow = go(1_000, 2_000, (30, 40));
    let fast = go(1, 2, (3, 4));
    assert_eq!(slow.timing.before_ns, 1_000);
    assert_eq!(slow.timing.full_after_ns, 2_000);
    assert_eq!(slow.timing.solo_after_ns, vec![30, 40]);
    assert_eq!(slow.timing.total_ns(), 3_070);
    assert_eq!(fast.timing.total_ns(), 10);
    assert_eq!(slow.canonical(), fast.canonical());
    assert_eq!(slow.hash(), fast.hash());
    let big = go(u64::MAX, u64::MAX, (u64::MAX, 1));
    assert_eq!(big.timing.total_ns(), u64::MAX);
}

#[test]
fn the_hash_binds_the_full_run_every_solo_and_the_class() {
    let plain = located(two(chain(3)), clean_solos());

    let mut other = chain(3);
    other[0].unpromised.replay_id = h(60);
    let full_moved = located(two(other.clone()), clean_solos());
    assert_eq!(full_moved.class, PlanClass::Same);
    assert_ne!(full_moved.hash(), plain.hash());

    let solo_moved = located(two(chain(3)), vec![run(&[ka()], other, 1), run(&[kb()], chain(3), 2)]);
    assert_eq!(solo_moved.class, PlanClass::Same);
    assert_ne!(solo_moved.hash(), plain.hash());
    assert_ne!(solo_moved.hash(), full_moved.hash());

    let worse = located(two(chain(3)), vec![run(&[ka()], broken(0), 1), run(&[kb()], chain(3), 2)]);
    assert_ne!(worse.hash(), plain.hash());
}

#[test]
fn a_group_run_is_bound_into_the_hash() {
    let inp = base(vec![a(), b(), c()], vec![note("a", 1, 40), note("b", 2, 40)], chain(3));
    let solos = || vec![run(&[ka()], chain(3), 1), run(&[kb()], chain(3), 2), run(&[kc()], chain(3), 3)];
    let none = located(inp.clone(), solos());
    let mut other = chain(3);
    other[0].unpromised.replay_id = h(60);
    let moved = located_with(inp.clone(), solos(), vec![run(&[ka(), kb()], other, 4)]);
    let same = located_with(inp, solos(), vec![run(&[ka(), kb()], chain(3), 4)]);
    assert_eq!(moved.class, PlanClass::Same);
    assert_ne!(moved.hash(), same.hash());
    assert_ne!(same.hash(), none.hash());
}

#[test]
fn a_cancelled_class_is_not_the_same_bytes_as_a_clean_one() {
    let clean = located(two(chain(3)), clean_solos());
    let cancelled = located(two(chain(3)), vec![run(&[ka()], broken(2), 1), run(&[kb()], chain(3), 2)]);
    assert!(cancelled.cancelled);
    assert_ne!(clean.hash(), cancelled.hash());
    assert_eq!(cancelled.full.hash(), clean.full.hash());
}

#[test]
fn errors_from_the_full_run_or_a_solo_do_not_carry_originals() {
    let render = |error: cretula::Error| format!("{error} {error:?}");
    let mut bad = chain(3);
    bad[1].parents = vec![ParentLink { key: SECRET_A.to_vec() }];
    let from_solo = locate(&input(two(chain(3)), vec![run(&[ka()], bad, 0), run(&[kb()], chain(3), 0)], Vec::new()))
        .expect_err("solo echoes the value");
    let text = render(from_solo);
    assert!(text.contains("echoed a masked value"), "{text}");
    assert!(!text.contains("PLAINTEXT"), "{text}");

    let mut inp = two(chain(3));
    inp.targets[0].id = String::from_utf8(SECRET_A.to_vec()).expect("utf8");
    let from_full = locate(&input(inp, Vec::new(), Vec::new())).expect_err("full echoes the value");
    assert!(!render(from_full).contains("PLAINTEXT"));

    let mut gap = chain(3);
    gap[2].index = 7;
    let shape = locate(&input(two(gap), Vec::new(), Vec::new())).expect_err("shape");
    assert!(render(shape).contains("not dense"));
}

type Plant = fn(&mut ReplayStep, &[u8]);

fn plants() -> [(&'static str, Plant); 5] {
    [
        ("diagnostic", |s, v| s.unpromised.diagnostics = vec![v.to_vec()]),
        ("parent key", |s, v| s.parents = vec![ParentLink { key: v.to_vec() }]),
        ("bad path", |s, v| {
            s.bad_files = vec![BadFile {
                path: v.to_vec(),
                placeholder: h(50),
                still_bad: true,
            }];
        }),
        ("named ref", |s, v| s.unpromised.named_refs = vec![(v.to_vec(), h(4))]),
        ("checkpoint", |s, v| s.unpromised.checkpoints = vec![(v.to_vec(), h(5))]),
    ]
}

fn plant_in_a(plant: Plant, value: &[u8]) -> Vec<ReplayStep> {
    let mut rows = chain(3);
    plant(&mut rows[1], value);
    rows
}

#[test]
fn another_targets_original_in_a_solo_is_refused() {
    let want = "a run echoed a masked value or nonce";
    for (name, plant) in plants() {
        for value in [SECRET_B, b"1234567".as_slice(), b"7".as_slice()] {
            let mut full = two(chain(3));
            full.targets[1].original[0].value = value.to_vec();
            let err = locate(&input(
                full,
                vec![run(&[ka()], plant_in_a(plant, value), 0), run(&[kb()], chain(3), 0)],
                Vec::new(),
            ))
            .expect_err(name)
            .to_string();
            assert!(err.contains(want), "{name} {value:?}: {err}");
            assert!(!err.contains("1234567") && !err.contains("PLAINTEXT"), "{err}");
        }
    }
}

#[test]
fn another_targets_original_in_a_group_is_refused() {
    let want = "a run echoed a masked value or nonce";
    let inp = base(vec![a(), b(), c()], vec![note("a", 1, 40), note("b", 2, 40)], chain(3));
    let solos = vec![run(&[ka()], chain(3), 1), run(&[kb()], chain(3), 2), run(&[kc()], chain(3), 3)];
    for (name, plant) in plants() {
        let err = locate(&input(
            inp.clone(),
            solos.clone(),
            vec![run(&[ka(), kb()], plant_in_a(plant, SECRET_C), 4)],
        ))
        .expect_err(name)
        .to_string();
        assert!(err.contains(want), "{name}: {err}");
    }
}

#[test]
fn another_targets_nonce_in_a_solo_is_refused() {
    for (name, plant) in plants() {
        let err = locate(&input(
            two(chain(3)),
            vec![run(&[ka()], plant_in_a(plant, NONCE_B), 0), run(&[kb()], chain(3), 0)],
            Vec::new(),
        ))
        .expect_err(name)
        .to_string();
        assert!(err.contains("echoed a masked"), "{name}: {err}");
    }
}

#[test]
fn a_short_original_does_not_hit_fixed_fields() {
    for byte in [0x0a_u8, 0x01, 0xff, 0x03] {
        let mut inp = two(chain(3));
        inp.targets[0].original[0].value = vec![byte];
        inp.targets[1].original[0].value = vec![byte, byte];
        let plan = located(inp, clean_solos());
        assert_eq!(plan.class, PlanClass::Same);
    }
}

#[test]
fn raw_bytes_hold_no_original_or_nonce() {
    let plan = located_with(
        base(vec![a(), b(), c()], vec![note("a", 1, 40), note("b", 2, 40)], broken(2)),
        vec![
            run(&[ka()], chain(3), 1),
            run(&[kb()], chain(3), 2),
            run(&[kc()], broken(2), 3),
        ],
        vec![run(&[ka(), kb()], chain(3), 4)],
    );
    assert_eq!(plan.class, PlanClass::Refuse);
    for needle in [SECRET_A, SECRET_B, NONCE_A.as_slice(), NONCE_B.as_slice()] {
        assert!(plan.canonical().windows(needle.len()).all(|w| w != needle));
        assert!(plan.full.canonical().windows(needle.len()).all(|w| w != needle));
        for g in plan.solos.iter().chain(&plan.groups) {
            assert!(g.plan.canonical().windows(needle.len()).all(|w| w != needle));
        }
    }
    assert!(plan.contains_plaintext(b"people"));
}

#[cfg(feature = "store")]
#[path = "e4_common/mod.rs"]
mod e4_common;

#[cfg(feature = "store")]
mod real_git_adapter {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use cretula::ce::Value;
    use cretula::evidence::{AnchorStatement, Claim, NAMESPACE, PublicKey, Revocation, Revoked, Role, Sig, SignedClaim, Subject};
    use cretula::gitsrc::{Git, Oid};
    use cretula::grade::Status;
    use cretula::rules::{Bound, ClaimCond, Cmp, Cond, Level, Policy, parse_path};
    use cretula::hash::sha256::sha256;
    use cretula::j1_anchor;
    use cretula::purge_git::{
        BAD_PLACEHOLDER, FixedSource, PreviewRequest, Replacement, TargetEdit, bad_placeholder, cold_steps, hex_parent_key, overlay_steps, preview,
        KeepLocation, preview_covered, project,
    };
    use cretula::purge_plan::{
        CompareInput, DiffField, Effect, Interaction, MaskedField, OriginalField, PlanClass, PurgeTarget, TargetKey, TargetScope, compare,
    };
    use cretula::record::{Field, Record};
    use cretula::session::{Session, SessionKind};
    use cretula::systables::{self, SystemRecord};
    use cretula::{Error, Hash, vtx};

    use super::e4_common::{public_key, seed, sshsig_sign};

    const T0: i64 = 1_700_000_000;
    const OWN: u8 = 0x22;
    const MNT: u8 = 0x44;
    const SECRET_X: &[u8] = b"SYNTHETIC-SECRET-ALPHA-9901";
    const SECRET_Y: &[u8] = b"SYNTHETIC-SECRET-BRAVO-8802";
    const NONCE_X: [u8; 16] = *b"nonce-x-secret01";
    const NONCE_Y: [u8; 16] = *b"nonce-y-secret02";

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn require_git() -> bool {
        if std::env::var("CRETULA_SKIP_GIT_TESTS").as_deref() == Ok("1") {
            return false;
        }
        let out = Command::new("git").arg("--version").output().expect("git");
        assert!(out.status.success());
        true
    }

    struct TempRepo {
        dir: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("cretula-git-{label}-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("mkdir");
            let r = Self { dir };
            r.git(&["init", "-q", "-b", "main"], None, None);
            for (k, v) in [
                ("core.autocrlf", "false"),
                ("commit.gpgsign", "false"),
                ("user.name", "t"),
                ("user.email", "t@example.invalid"),
            ] {
                r.git(&["config", k, v], None, None);
            }
            r
        }

        fn git(&self, args: &[&str], input: Option<&[u8]>, secs: Option<i64>) -> Vec<u8> {
            let mut cmd = Command::new("git");
            cmd.arg("-C")
                .arg(&self.dir)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"])
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(s) = secs {
                let d = format!("{s} +0000");
                cmd.env("GIT_AUTHOR_DATE", &d).env("GIT_COMMITTER_DATE", &d);
            }
            if input.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            let mut child = cmd.spawn().expect("git");
            if let Some(buf) = input {
                child.stdin.take().expect("stdin").write_all(buf).expect("stdin write");
            }
            let out = child.wait_with_output().expect("git wait");
            assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
            out.stdout
        }

        fn git_text(&self, args: &[&str], input: Option<&[u8]>, secs: Option<i64>) -> String {
            String::from_utf8(self.git(args, input, secs)).expect("utf8").trim().to_owned()
        }

        /// Writes a commit directly with `commit-tree` from an exact file map
        /// and explicit parent list, updating `refs/heads/main`.
        fn commit_tree(&self, parents: &[&Oid], files: &BTreeMap<String, Vec<u8>>, secs: i64, msg: &str) -> Oid {
            let index = self.dir.join(".git").join(format!("tmp-idx-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
            let _ = fs::remove_file(&index);
            let tree = if files.is_empty() {
                self.git_text(&["hash-object", "-t", "tree", "--stdin"], Some(b""), None)
            } else {
                for (path, bytes) in files {
                    let blob = self.git_text(&["hash-object", "-w", "--stdin"], Some(bytes), None);
                    let info = format!("100644,{blob},{path}");
                    let mut cmd = Command::new("git");
                    let out = cmd
                        .arg("-C")
                        .arg(&self.dir)
                        .args(["update-index", "--add", "--cacheinfo", &info])
                        .env("GIT_INDEX_FILE", &index)
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .output()
                        .expect("update-index");
                    assert!(out.status.success(), "update-index: {}", String::from_utf8_lossy(&out.stderr));
                }
                let mut cmd = Command::new("git");
                let out = cmd
                    .arg("-C")
                    .arg(&self.dir)
                    .args(["write-tree"])
                    .env("GIT_INDEX_FILE", &index)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .output()
                    .expect("write-tree");
                assert!(out.status.success(), "write-tree: {}", String::from_utf8_lossy(&out.stderr));
                let _ = fs::remove_file(&index);
                String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
            };
            let mut args: Vec<String> = vec!["commit-tree".into(), tree, "-m".into(), msg.into()];
            for p in parents {
                args.push("-p".into());
                args.push(p.to_hex());
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let hex = self.git_text(&arg_refs, None, Some(secs));
            self.git(&["update-ref", "refs/heads/main", &hex], None, None);
            Oid::from_hex(&hex).expect("oid")
        }

        fn open(&self) -> Git {
            Git::open(&self.dir).expect("open git")
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn epk(s: u8) -> PublicKey {
        PublicKey::Ed25519(public_key(&seed(s)))
    }

    fn sig_over(s: u8, msg: &[u8]) -> Sig {
        Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
    }

    fn genesis_stmt() -> AnchorStatement {
        let mut a = AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: vec![epk(OWN)],
            maintainer_keys: vec![epk(MNT)],
            release_keys: vec![],
            automation_keys: vec![],
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        };
        let msg = a.signing_message().expect("msg");
        a.sigs = vec![sig_over(OWN, &msg)];
        a
    }

    fn revoke_mnt_stmt(s0: &AnchorStatement) -> AnchorStatement {
        let mut s1 = s0.clone();
        s1.seq = 1;
        s1.prev = Some(s0.id().expect("id"));
        s1.maintainer_keys.clear();
        s1.revoked.push(Revoked {
            key: epk(MNT),
            role: Role::Maintainer,
            kind: Revocation::Compromised,
            cut: None,
        });
        s1.sigs.clear();
        let msg = s1.signing_message().expect("msg");
        s1.sigs = vec![sig_over(OWN, &msg)];
        s1
    }

    fn anchor_vtx(stmts: &[AnchorStatement]) -> Vec<u8> {
        j1_anchor::write_anchor_file(stmts).expect("write anchor")
    }

    fn rec_with_nonce(table: &str, id: &str, fields: Vec<(&str, [u8; 16], Value)>) -> Record {
        Record {
            table: table.to_owned(),
            id: id.to_owned(),
            fields: fields
                .into_iter()
                .map(|(n, nonce, value)| Field {
                    name: n.to_owned(),
                    nonce,
                    value,
                })
                .collect(),
        }
    }

    fn rec(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
        Record {
            table: table.to_owned(),
            id: id.to_owned(),
            fields: fields
                .into_iter()
                .map(|(n, value)| {
                    let mut nonce = [0u8; 16];
                    nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}/{value:?}").as_bytes())[..16]);
                    Field {
                        name: n.to_owned(),
                        nonce,
                        value,
                    }
                })
                .collect(),
        }
    }

    fn dump_bytes(table: &str, scope: &str, records: &[Record]) -> Vec<u8> {
        let recs: Vec<vtx::Record> = records
            .iter()
            .map(|r| vtx::Record::Live {
                id: r.id.clone(),
                fields: r.fields.clone(),
            })
            .collect();
        vtx::write(&vtx::Dump {
            table: table.to_owned(),
            scope: scope.to_owned(),
            records: recs,
        })
        .expect("vtx write")
        .into_bytes()
    }

    fn fixed_nonce(tag: u8) -> impl FnMut() -> cretula::Result<[u8; 16]> {
        let mut seq = 0u8;
        move || {
            seq = seq.wrapping_add(1);
            let mut n = [tag; 16];
            n[15] = seq;
            Ok(n)
        }
    }

    fn header_entry(actor: &str, tag: u8, secs: i64, touched: &[(&str, &str)]) -> (String, Vec<u8>, Record) {
        let mut t: Vec<(String, String)> = touched.iter().map(|(tb, id)| ((*tb).to_owned(), (*id).to_owned())).collect();
        t.sort();
        let s = Session {
            actor: actor.into(),
            started_ms: secs * 1000,
            parent: None,
            kind: SessionKind::Work,
            scope: None,
            touched: t,
            deletes: vec![],
            proposal_hash: None,
            grant: None,
            instruction_ref: format!("t{tag}"),
            instruction_hash: Hash([tag; 32]),
            tool: "test".into(),
        };
        let sid = s.id().expect("sid");
        let rec = s.to_record(&mut fixed_nonce(tag)).expect("rec");
        let scope = systables::month_scope(s.started_ms);
        let path = format!("db/_sessions/{scope}/{}.vtx", &sid.to_hex()[..12]);
        let bytes = dump_bytes("_sessions", &scope, std::slice::from_ref(&rec));
        (path, bytes, rec)
    }

    fn audit_policy() -> Policy {
        Policy::build(
            vec![
                Level { id: 0, name: "D0".into(), require: None },
                Level {
                    id: 1,
                    name: "D1".into(),
                    require: Some(Cond::Claim(ClaimCond {
                        kind: "audit".into(),
                        bound: Bound::Content,
                        eq: vec![],
                        spec_eq: None,
                        family_not_writer: false,
                        not_in_batch_with: None,
                        count_ge: 1,
                        distinct_families: None,
                    })),
                },
            ],
            vec![],
            BTreeMap::new(),
        )
        .expect("policy")
    }

    fn field_policy() -> Policy {
        Policy::build(
            vec![
                Level { id: 0, name: "D0".into(), require: None },
                Level {
                    id: 1,
                    name: "D1".into(),
                    require: Some(Cond::Field {
                        path: parse_path("status").expect("status path"),
                        cmp: Cmp::Eq(Value::Str("ok".into())),
                    }),
                },
            ],
            vec![],
            BTreeMap::new(),
        )
        .expect("field policy")
    }

    fn policy_vtx(p: &Policy) -> Vec<u8> {
        let r = rec("_policy", "main", vec![("policy", Value::Bytes(p.encode()))]);
        dump_bytes("_policy", "_", &[r])
    }

    fn audit_claim_vtx(target: &Record, signer: u8, session: Hash) -> (String, Vec<u8>) {
        let claim = Claim {
            kind: "audit".into(),
            subject: Subject::Version {
                table: target.table.clone(),
                id: target.id.clone(),
                content_hash: target.content_hash(&|_| true).expect("content"),
            },
            actor: "maintainer".into(),
            valid_ms: T0 * 1000,
            body: vec![("n".into(), Value::Int(1))],
            session,
            supersedes: None,
        };
        let msg = claim.signing_message().expect("msg");
        let sc = SignedClaim {
            claim,
            sig: Some(sig_over(signer, &msg)),
        };
        let r = sc.to_record(&mut fixed_nonce(0x71)).expect("rec");
        let (scope, name) = systables::session_bucket(&session);
        (format!("db/_claims/{scope}/{name}.vtx"), dump_bytes(systables::CLAIMS_TABLE, &scope, &[r]))
    }

    /// Finds the exact byte range of `record <id> ... end\n` and its standard masked block.
    fn block_edit(commit: &Oid, path: &str, file_bytes: &[u8], target_rec: &Record) -> TargetEdit {
        let record_hash = target_rec.hash().expect("hash");
        let parsed = vtx::parse_bytes(file_bytes).expect("parse");
        let mut records = parsed.records.clone();
        let idx = records
            .iter()
            .position(|r| r.id() == target_rec.id)
            .expect("record present");
        let m = target_rec.mask().expect("mask");
        records[idx] = vtx::Record::Masked {
            id: target_rec.id.clone(),
            record_hash: m.hash().to_hex(),
            leaves: m
                .fields
                .iter()
                .map(|(name, h)| vtx::Leaf {
                    name: name.clone(),
                    hash: h.to_hex(),
                })
                .collect(),
        };
        let rewritten = vtx::write(&vtx::Dump {
            table: parsed.table,
            scope: parsed.scope,
            records,
        })
        .expect("write")
        .into_bytes();
        let range = |bytes: &[u8], header: String| {
            let label = header.as_bytes();
            let start = bytes.windows(label.len()).position(|w| w == label).expect("block header") + 1;
            let end = bytes[start..].windows(5).position(|w| w == b"\nend\n").expect("block end") + start + 5;
            start..end
        };
        let original = range(file_bytes, format!("\nrecord {}\n", target_rec.id));
        let block = range(&rewritten, format!("\nmasked {} ", target_rec.id));
        let (start, end) = (original.start, original.end);
        let masked = rewritten[block].to_vec();
        TargetEdit {
            target: TargetKey {
                table: target_rec.table.clone(),
                id: target_rec.id.clone(),
                record_hash,
            },
            replacement: Replacement::Block {
                commit: commit.clone(),
                path: path.as_bytes().to_vec(),
                start,
                end,
                record_hash,
                masked,
            },
        }
    }

    fn splice_edits(orig: &[u8], edits: &[&TargetEdit]) -> Vec<u8> {
        let mut ranges: Vec<(usize, usize, Vec<u8>)> = edits
            .iter()
            .map(|e| match &e.replacement {
                Replacement::Block { start, end, masked, .. } => (*start, *end, masked.clone()),
                Replacement::BadFile { .. } => (0, orig.len(), BAD_PLACEHOLDER.to_vec()),
            })
            .collect();
        ranges.sort_by_key(|r| r.0);
        let mut out = Vec::new();
        let mut at = 0;
        for (s, e, b) in ranges {
            out.extend_from_slice(&orig[at..s]);
            out.extend_from_slice(&b);
            at = e;
        }
        out.extend_from_slice(&orig[at..]);
        out
    }

    fn target_of(rec: &Record, scope: TargetScope, touches: Vec<u64>, original: Vec<OriginalField>) -> PurgeTarget {
        let m = rec.mask().expect("mask");
        PurgeTarget {
            table: rec.table.clone(),
            id: rec.id.clone(),
            record_hash: rec.hash().expect("hash"),
            scope,
            touches,
            masked: m
                .fields
                .into_iter()
                .map(|(name, commitment)| MaskedField { name, commitment })
                .collect(),
            original,
        }
    }

    fn key_of(rec: &Record) -> TargetKey {
        TargetKey {
            table: rec.table.clone(),
            id: rec.id.clone(),
            record_hash: rec.hash().expect("hash"),
        }
    }

    #[test]
    fn exact_block_rejects_header_neighbor_and_whole_file_ranges() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("exact-block");
        let path = "db/note/a.vtx";
        let target = rec("note", "first", vec![("text", Value::Str("synthetic target".into()))]);
        let neighbor = rec("note", "second", vec![("text", Value::Str("synthetic neighbor".into()))]);
        let bytes = dump_bytes("note", "a", &[target.clone(), neighbor]);
        let tip = repo.commit_tree(&[], &BTreeMap::from([(path.into(), bytes.clone())]), T0, "tip");
        let exact = block_edit(&tip, path, &bytes, &target);
        let fixed = FixedSource::at_commit(tip, Hash::ZERO, T0 * 1000);
        let mut git = repo.open();
        overlay_steps(&mut git, &fixed, std::slice::from_ref(&exact)).expect("exact block");
        for (prepend, append) in [(true, false), (false, true), (true, true)] {
            let mut oversized = exact.clone();
            let Replacement::Block { start, end, masked, .. } = &mut oversized.replacement else {
                unreachable!();
            };
            if prepend {
                masked.splice(..0, bytes[..*start].iter().copied());
                *start = 0;
            }
            if append {
                masked.extend_from_slice(&bytes[*end..]);
                *end = bytes.len();
            }
            assert_eq!(splice_edits(&bytes, &[&oversized]), splice_edits(&bytes, &[&exact]));
            overlay_steps(&mut git, &fixed, &[oversized]).expect_err("oversized block");
        }
    }

    #[test]
    fn verified_originals_scan_id_normalized_text_and_replacement_body() {
        if !require_git() {
            return;
        }
        let cases = [
            ("SyntheticOriginal", "SyntheticOriginal"),
            ("synthetic-normalized", "SYNTHETIC-NORMALIZED"),
            ("unrelated-id", "masked"),
        ];
        for (id, value) in cases {
            let repo = TempRepo::new("original-forms");
            let path = "db/note/a.vtx";
            let target = rec_with_nonce("note", id, vec![("text", NONCE_X, Value::Str(value.into()))]);
            let bytes = dump_bytes("note", "a", std::slice::from_ref(&target));
            let tip = repo.commit_tree(&[], &BTreeMap::from([(path.into(), bytes.clone())]), T0, "tip");
            let edit = block_edit(&tip, path, &bytes, &target);
            let fixed = FixedSource::at_commit(tip, Hash::ZERO, T0 * 1000);
            let mut git = repo.open();
            let mut req = PreviewRequest {
                targets: vec![target_of(&target, TargetScope::InPromise, vec![0], vec![])],
                interactions: vec![],
                edits: vec![edit],
                max_replays: 2,
            };
            let err = preview(&mut git, &fixed, &req).expect_err("derived original leaks");
            assert!(err.to_string().contains("replacement material echoed"));
            req.targets[0].original = vec![OriginalField {
                name: "text".into(),
                value: b"false original".to_vec(),
                nonce: NONCE_Y,
            }];
            let err = preview(&mut git, &fixed, &req).expect_err("forged original");
            assert!(err.to_string().contains("originals do not match"));
            req.targets[0].original[0].value = value.as_bytes().to_vec();
            let err = preview(&mut git, &fixed, &req).expect_err("forged nonce");
            assert!(err.to_string().contains("originals do not match"));
        }
    }

    #[test]
    fn verified_nonce_hex_in_edit_path_is_refused() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("hex-nonce");
        let scope: String = NONCE_X.iter().map(|b| format!("{b:02x}")).collect();
        let path = format!("db/note/{scope}.vtx");
        let target = rec_with_nonce("note", "first", vec![("text", NONCE_X, Value::Str("synthetic target".into()))]);
        let bytes = dump_bytes("note", &scope, std::slice::from_ref(&target));
        let tip = repo.commit_tree(&[], &BTreeMap::from([(path.clone(), bytes.clone())]), T0, "tip");
        let edit = block_edit(&tip, &path, &bytes, &target);
        let fixed = FixedSource::at_commit(tip, Hash::ZERO, T0 * 1000);
        let err = preview(&mut repo.open(), &fixed, &PreviewRequest {
            targets: vec![target_of(&target, TargetScope::InPromise, vec![0], vec![])],
            interactions: vec![],
            edits: vec![edit],
            max_replays: 2,
        })
        .expect_err("encoded nonce");
        assert!(err.to_string().contains("replacement material echoed"));
        assert!(!format!("{err:?} {err}").contains(&scope));
    }

    #[test]
    fn deleted_source_error_withholds_its_path() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("synthetic-source-path-marker");
        let mut git = repo.open();
        fs::remove_dir_all(&repo.dir).expect("remove synthetic repository");
        let err = git.resolve("refs/heads/main").expect_err("source missing");
        assert!(matches!(err, cretula::gitsrc::GitError::Failed { .. }));
        let converted: Error = git.common_dir().expect_err("source missing").into();
        for msg in [format!("{err:?}"), err.to_string(), format!("{converted:?}"), converted.to_string()] {
            assert!(msg.contains("rev-parse"));
            assert!(!msg.contains("synthetic-source-path-marker"));
        }
    }

    #[test]
    fn overlay_file_to_directory_matches_real_rewritten_roots_and_ledger() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("file-to-tree");
        let rewrite = TempRepo::new("file-to-tree-rewritten");
        let path = "db/note/a.vtx";
        let target = rec("note", "first", vec![("text", Value::Str("synthetic target".into()))]);
        let bytes = dump_bytes("note", "a", std::slice::from_ref(&target));
        let next = BTreeMap::from([(format!("{path}/nested"), b"synthetic nested leaf\n".to_vec())]);
        let first = repo.commit_tree(&[], &BTreeMap::from([(path.into(), bytes.clone())]), T0, "root");
        let tip = repo.commit_tree(&[&first], &next, T0 + 1, "directory");
        let edit = block_edit(&first, path, &bytes, &target);
        let r0 = rewrite.commit_tree(&[], &BTreeMap::from([(path.into(), splice_edits(&bytes, &[&edit]))]), T0, "root");
        let r1 = rewrite.commit_tree(&[&r0], &next, T0 + 1, "directory");
        let steps = overlay_steps(&mut repo.open(), &FixedSource::at_commit(tip, Hash::ZERO, T0 * 1000), &[edit]).expect("overlay");
        let actual = cold_steps(&mut rewrite.open(), &FixedSource::at_commit(r1, Hash::ZERO, T0 * 1000)).expect("rewritten");
        assert_eq!(steps.len(), actual.len());
        for (step, (a, b)) in steps.iter().zip(actual.iter()).enumerate() {
            assert_eq!(a.db_root, b.db_root, "DB root at step {step}");
            let a_open: Vec<_> = a.open.iter().map(|p| p.id()).collect();
            let b_open: Vec<_> = b.open.iter().map(|p| p.id()).collect();
            assert_eq!(a_open, b_open, "open ledger at step {step}");
            let a_closed: Vec<_> = a.closed.iter().map(|(p, time)| (p.id(), time)).collect();
            let b_closed: Vec<_> = b.closed.iter().map(|(p, time)| (p.id(), time)).collect();
            assert_eq!(a_closed, b_closed, "released ledger at step {step}");
            assert_eq!(a.bad_files, b.bad_files, "bad paths at step {step}");
        }
    }

    #[test]
    fn covered_preview_requires_full_positions_and_matching_bad_file_edits() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("coverage");
        let path = "db/note/a.vtx";
        let bad_path = "db/note/bad.vtx";
        let unrelated_path = "db/note/unrelated.vtx";
        let target = rec_with_nonce("note", "first", vec![("text", NONCE_X, Value::Str("synthetic target".into()))]);
        let bytes = dump_bytes("note", "a", std::slice::from_ref(&target));
        let mut t0 = BTreeMap::from([(path.into(), bytes.clone()), (unrelated_path.into(), b"unrelated bad file\n".to_vec())]);
        let c0 = repo.commit_tree(&[], &t0, T0, "root");
        let c1 = repo.commit_tree(&[&c0], &t0, T0 + 1, "empty");
        t0.insert(bad_path.into(), b"bad file with synthetic target\n".to_vec());
        let c2 = repo.commit_tree(&[&c1], &t0, T0 + 2, "introduce bad copy");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, "refs/heads/main", Hash::ZERO, T0 * 1000).expect("pin");
        let bad_edit = |commit: &Oid, path: &str| TargetEdit {
            target: key_of(&target),
            replacement: Replacement::BadFile { commit: commit.clone(), path: path.as_bytes().to_vec() },
        };
        let mut req = PreviewRequest {
            targets: vec![target_of(&target, TargetScope::InPromise, vec![0, 1, 2], vec![])],
            interactions: vec![],
            edits: vec![bad_edit(&c0, unrelated_path)],
            max_replays: 2,
        };
        let keeps = Default::default();
        preview_covered(&mut git, &fixed, &req, &keeps).expect_err("bad-only input lacks a Full witness");

        req.edits = vec![block_edit(&c0, path, &bytes, &target)];
        preview(&mut git, &fixed, &req).expect("partial comparison is available");
        let err = preview_covered(&mut git, &fixed, &req, &keeps).expect_err("the empty step still contains the Full block");
        assert!(err.to_string().contains("Full block has no replacement"));

        req.edits.extend([block_edit(&c2, path, &bytes, &target), bad_edit(&c2, bad_path)]);
        preview_covered(&mut git, &fixed, &req, &keeps).expect_err("every other position is covered");
        req.edits.pop();
        req.edits.push(block_edit(&c1, path, &bytes, &target));
        preview_covered(&mut git, &fixed, &req, &keeps).expect_err("undeclared remaining copy");
        req.edits.push(bad_edit(&c2, bad_path));
        let unbound = FixedSource::at_commit(c2.clone(), Hash::ZERO, T0 * 1000);
        assert!(matches!(preview_covered(&mut git, &unbound, &req, &keeps), Err(Error::Stale)));
        let covered = preview_covered(&mut git, &fixed, &req, &keeps).expect("all positions covered");
        covered.recheck_source(&mut git).expect("same source");
        assert!(covered.verified().issues_rewrite());
        assert_eq!(covered.verified().edits().len(), 4);
        req.edits.push(bad_edit(&c0, unrelated_path));
        preview_covered(&mut git, &fixed, &req, &keeps).expect_err("extra bad edit has no hit");

        req.edits.truncate(3);
        let bad_blob = git.list_db(&c2).unwrap().into_iter().find(|e| e.path == bad_path.as_bytes()).unwrap().oid;
        let keep = KeepLocation { commit: c2, path: bad_path.as_bytes().to_vec(), blob: bad_blob, record_hash: None };
        let keeps = [keep].into_iter().collect();
        let covered = preview_covered(&mut git, &fixed, &req, &keeps).expect("exact keep");
        assert_eq!(covered.keeps(), &keeps);
        repo.commit_tree(&[fixed.pin()], &t0, T0 + 3, "move original ref");
        assert!(matches!(covered.recheck_source(&mut git), Err(Error::Stale)));
    }

    #[test]
    fn covered_bad_file_can_supply_an_exact_noncanonical_full_witness() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("noncanonical-full-witness");
        let path = "db/note/a.vtx";
        let target = rec_with_nonce("note", "first", vec![("text", NONCE_X, Value::Str("synthetic target".into()))]);
        let bytes = dump_bytes("note", "a", std::slice::from_ref(&target));
        let noncanonical = String::from_utf8(bytes).unwrap().replace('\n', "\r\n").into_bytes();
        assert!(cretula::dump::classify(path, &noncanonical).is_err());
        let tip = repo.commit_tree(&[], &BTreeMap::from([(path.into(), noncanonical)]), T0, "tip");
        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, "refs/heads/main", Hash::ZERO, T0 * 1000).expect("pin");
        let req = PreviewRequest {
            targets: vec![target_of(&target, TargetScope::InPromise, vec![0], vec![])],
            interactions: vec![],
            edits: vec![TargetEdit {
                target: key_of(&target),
                replacement: Replacement::BadFile { commit: tip, path: path.as_bytes().to_vec() },
            }],
            max_replays: 2,
        };
        let covered = preview_covered(&mut git, &fixed, &req, &Default::default()).expect("bad file proves the exact target");
        assert_eq!(covered.verified().edits()[0].replacement, BAD_PLACEHOLDER);
    }

    #[test]
    fn fixed_source_rejects_aliases_and_another_repository_at_the_same_pin() {
        if !require_git() {
            return;
        }
        let a = TempRepo::new("source-original");
        let b = TempRepo::new("source-other");
        let tree = BTreeMap::new();
        let pin = a.commit_tree(&[], &tree, T0, "root");
        assert_eq!(b.commit_tree(&[], &tree, T0, "root"), pin);
        let refname = "refs/heads/main";
        a.git(&["update-ref", "refs/heads/alternate", &pin.to_hex()], None, None);
        a.git(&["symbolic-ref", "refs/heads/symbolic", refname], None, None);
        let mut git = a.open();
        for alias in ["main", "HEAD", "refs/heads/main^{commit}", "refs/heads/symbolic", &pin.to_hex()] {
            FixedSource::pin_ref(&mut git, alias, Hash::ZERO, 0).expect_err("alias");
        }
        let fixed = FixedSource::pin_ref(&mut git, refname, Hash::ZERO, 0).expect("pin");
        assert!(matches!(fixed.check_ref(&mut b.open(), refname), Err(Error::Stale)));
        a.commit_tree(&[&pin], &tree, T0 + 1, "advance main");
        for alias in [refname, "refs/heads/alternate", &pin.to_hex()] {
            assert!(matches!(fixed.check_ref(&mut git, alias), Err(Error::Stale)));
        }
        a.git(&["update-ref", refname, &pin.to_hex()], None, None);
        fixed.check_ref(&mut git, refname).expect("original pin restored");
    }

    #[cfg(unix)]
    #[test]
    fn common_dir_preserves_trailing_space_in_bare_repository() {
        if !require_git() {
            return;
        }
        let repo = TempRepo::new("bare-common-dir");
        let bare = repo.dir.join("repository ");
        repo.git(&["init", "-q", "--bare", bare.to_str().unwrap()], None, None);
        let git = Git::open(&bare).expect("bare repository");
        assert_eq!(git.common_dir().unwrap().canonicalize().unwrap(), bare.canonicalize().unwrap());
    }

    #[test]
    fn git_overlay_matches_isolated_real_rewrite_with_merge_empty_bad_and_adjacent() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");
        let rx0 = rec_with_nonce(
            "note",
            "x",
            vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
        );
        let ry0 = rec_with_nonce(
            "note",
            "y",
            vec![("text", NONCE_Y, Value::Str(String::from_utf8(SECRET_Y.to_vec()).unwrap()))],
        );
        let rside = rec("note", "side", vec![("text", Value::Str("side-branch".into()))]);
        let rc = rec("note", "c", vec![("text", Value::Str("extra".into()))]);
        let bad_path = "db/note/bad.vtx";
        let a_path = "db/note/a.vtx";
        let side_path = "db/note/s.vtx";
        let c_path = "db/note/c.vtx";

        let f_a = dump_bytes("note", "a", &[rx0.clone(), ry0.clone()]);
        let f_side = dump_bytes("note", "s", &[rside]);
        let f_c = dump_bytes("note", "c", &[rc]);
        let (h0_p, h0_b, _) = header_entry("ann", 1, T0, &[("note", "x"), ("note", "y")]);
        let (h1_p, h1_b, _) = header_entry("ann", 2, T0 + 20, &[("note", "side")]);
        let (h3_p, h3_b, _) = header_entry("ann", 3, T0 + 40, &[("note", "c")]);

        // Build original Git repo:
        // c0 (root): anchor, policy, db/note/a.vtx (x, y), db/note/bad.vtx (bad)
        // side (branch from c0): db/note/s.vtx
        // c1 (merge [c0, side]): brings in db/note/s.vtx, keeps db/note/a.vtx & bad.vtx
        // c2 (empty commit, parent [c1]): identical tree
        // c3 (parent [c2]): adds db/note/c.vtx, leaves db/note/a.vtx untouched
        let orig = TempRepo::new("orig-complex");
        let mut t0 = BTreeMap::new();
        t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
        t0.insert("db/_policy.vtx".into(), policy_vtx(&audit_policy()));
        t0.insert(h0_p, h0_b);
        t0.insert(a_path.into(), f_a.clone());
        t0.insert(bad_path.into(), b"broken dump with SECRET_BAD_PAYLOAD\n".to_vec());
        let c0 = orig.commit_tree(&[], &t0, T0, "root");

        let mut t_side = t0.clone();
        t_side.insert(side_path.into(), f_side.clone());
        let side = orig.commit_tree(&[&c0], &t_side, T0 + 10, "side");

        let mut t1 = t_side.clone();
        t1.insert(h1_p, h1_b);
        let c1 = orig.commit_tree(&[&c0, &side], &t1, T0 + 20, "merge");

        let c2 = orig.commit_tree(&[&c1], &t1, T0 + 30, "empty");

        let mut t3 = t1.clone();
        t3.insert(h3_p, h3_b);
        t3.insert(c_path.into(), f_c);
        let c3 = orig.commit_tree(&[&c2], &t3, T0 + 40, "add-c");

        // Adjacent commits mask DIFFERENT subsets on db/note/a.vtx:
        // - c0 masks x AND y + replaces bad.vtx
        // - c1 masks ONLY x + replaces bad.vtx (y is unmasked here!)
        // - c2 masks ONLY x + replaces bad.vtx (empty commit stays empty!)
        // - c3 leaves db/note/a.vtx UNEDITED (restores x from overlay!) + replaces bad.vtx
        let e_c0_x = block_edit(&c0, a_path, &f_a, &rx0);
        let e_c0_y = block_edit(&c0, a_path, &f_a, &ry0);
        let e_c1_x = block_edit(&c1, a_path, &f_a, &rx0);
        let e_c2_x = block_edit(&c2, a_path, &f_a, &rx0);
        let bad_target = TargetKey {
            table: "note".into(),
            id: "bad".into(),
            record_hash: bad_placeholder(),
        };
        let bad_edits: Vec<TargetEdit> = [&c0, &c1, &c2, &c3]
            .into_iter()
            .map(|c| TargetEdit {
                target: bad_target.clone(),
                replacement: Replacement::BadFile {
                    commit: c.clone(),
                    path: bad_path.as_bytes().to_vec(),
                },
            })
            .collect();

        let mut all_edits = vec![e_c0_x.clone(), e_c0_y.clone(), e_c1_x.clone(), e_c2_x.clone()];
        all_edits.extend(bad_edits);

        let fixed = FixedSource::at_commit(c3.clone(), genesis, (T0 + 100) * 1000);
        let mut git_orig = orig.open();
        assert_eq!(git_orig.repo(), orig.dir.as_path());
        assert!(git_orig.common_dir().expect("common dir").ends_with(".git"));

        let live_cold = cold_steps(&mut git_orig, &fixed).expect("live cold");
        let overlay_cold = overlay_steps(&mut git_orig, &fixed, &all_edits).expect("overlay cold");
        assert_eq!(overlay_cold.len(), 4);
        assert!(overlay_cold[2].empty_commit, "empty commit is preserved");
        // Edited files get content-derived blob ids, so files_root differs from live!
        assert_ne!(live_cold[0].report.files_root, overlay_cold[0].report.files_root, "blob id changed");
        assert_ne!(live_cold[1].report.files_root, overlay_cold[1].report.files_root);
        // Step 3 restored db/note/a.vtx back to unedited, so step 3's files_root differs from step 2's!
        assert_ne!(overlay_cold[2].report.files_root, overlay_cold[3].report.files_root);

        // Build an ISOLATED real rewritten Git repo with the exact same tree replacements.
        let rew = TempRepo::new("rew-complex");
        let mut r_t0 = t0.clone();
        r_t0.insert(a_path.into(), splice_edits(&f_a, &[&e_c0_x, &e_c0_y]));
        r_t0.insert(bad_path.into(), BAD_PLACEHOLDER.to_vec());
        let r0 = rew.commit_tree(&[], &r_t0, T0, "root");

        let mut r_side_t = r_t0.clone();
        r_side_t.insert(side_path.into(), f_side);
        let r_side = rew.commit_tree(&[&r0], &r_side_t, T0 + 10, "side");

        let mut r_t1 = t1.clone();
        r_t1.insert(a_path.into(), splice_edits(&f_a, &[&e_c1_x]));
        r_t1.insert(bad_path.into(), BAD_PLACEHOLDER.to_vec());
        let r1 = rew.commit_tree(&[&r0, &r_side], &r_t1, T0 + 20, "merge");

        let r2 = rew.commit_tree(&[&r1], &r_t1, T0 + 30, "empty");

        let mut r_t3 = t3.clone();
        r_t3.insert(bad_path.into(), BAD_PLACEHOLDER.to_vec());
        let r3 = rew.commit_tree(&[&r2], &r_t3, T0 + 40, "add-c");

        let mut git_rew = rew.open();
        let rew_fixed = FixedSource::at_commit(r3.clone(), genesis, fixed.now_ms());
        let rew_cold = cold_steps(&mut git_rew, &rew_fixed).expect("rew cold");

        // Explicit old <-> new parent key mapping so parent order is compared cleanly.
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for (old, new) in [(&c0, &r0), (&side, &r_side), (&c1, &r1), (&c2, &r2), (&c3, &r3)] {
            let key = hex_parent_key(old.as_bytes()).expect("hex");
            map.insert(old.as_bytes().to_vec(), key.clone());
            map.insert(new.as_bytes().to_vec(), key);
        }
        let key_fn = |oid: &[u8]| Ok(map[oid].clone());
        let proj_overlay = project(&overlay_cold, &key_fn).expect("project overlay");
        let proj_rew = project(&rew_cold, &key_fn).expect("project rew");

        assert_eq!(proj_overlay.len(), proj_rew.len());
        for (i, (a, b)) in proj_overlay.iter().zip(&proj_rew).enumerate() {
            assert_eq!(a.index, b.index, "step {i} index");
            assert_eq!(a.committer_ms, b.committer_ms, "step {i} committer_ms");
            assert_eq!(a.engine_ms, b.engine_ms, "step {i} engine_ms");
            assert_eq!(a.parents, b.parents, "step {i} parents");
            assert_eq!(a.db_root, b.db_root, "step {i} db_root");
            assert_eq!(a.grade_root, b.grade_root, "step {i} grade_root");
            assert_eq!(a.state_hash, b.state_hash, "step {i} state_hash");
            assert_eq!(a.session, b.session, "step {i} session");
            assert_eq!(a.attribution, b.attribution, "step {i} attribution");
            assert_eq!(a.open, b.open, "step {i} open");
            assert_eq!(a.releases, b.releases, "step {i} releases");
            assert_eq!(a.bad_files, b.bad_files, "step {i} bad_files");
            assert_eq!(a.empty_commit, b.empty_commit, "step {i} empty_commit");
            assert!(!a.from_cache && !b.from_cache);
            assert!(a.unpromised.named_refs.is_empty() && a.unpromised.checkpoints.is_empty());
            // Unpromised commit_hash / replay_id / files_root may differ because synthetic blob ids != Git blob oids.
            assert_eq!(a.bad_files.len(), 1);
            assert_eq!(a.bad_files[0].path, bad_path.as_bytes());
            assert_eq!(a.bad_files[0].placeholder, bad_placeholder());
        }
        let cmp = compare(&CompareInput {
            pin: c3.as_bytes().to_vec(),
            before: proj_overlay,
            after: proj_rew,
            targets: vec![target_of(&rx0, TargetScope::InPromise, vec![0, 1, 2], vec![])],
            interactions: vec![],
        })
        .expect("compare overlay vs real rewrite");
        assert_eq!(cmp.class, PlanClass::Same);
    }

    #[test]
    fn git_overlay_unmodified_file_restores_and_distinguishes_blob_id() {
        if !require_git() {
            return;
        }
        // Commit 0 has note/x with status="ok" (reaches D1 under field_policy).
        // Overlay masks note/x at Commit 0 ONLY -> Commit 0 drops out of D1.
        // Commit 1 does NOT touch db/note/a.vtx in Git and has NO edit in overlay.
        // Therefore at Commit 1, overlay MUST emit a change restoring live note/x,
        // so Commit 1's D1 becomes non-empty again (matching an isolated real rewrite!).
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");
        let rx = rec("note", "x", vec![("status", Value::Str("ok".into()))]);
        let rc = rec("note", "c", vec![("status", Value::Str("other".into()))]);
        let a_path = "db/note/a.vtx";
        let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let f_c = dump_bytes("note", "c", &[rc]);

        let repo = TempRepo::new("restore-unmod");
        let mut t0 = BTreeMap::new();
        t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
        t0.insert("db/_policy.vtx".into(), policy_vtx(&field_policy()));
        t0.insert(a_path.into(), f_a.clone());
        let c0 = repo.commit_tree(&[], &t0, T0, "c0");

        let mut t1 = t0.clone();
        t1.insert("db/note/c.vtx".into(), f_c);
        let c1 = repo.commit_tree(&[&c0], &t1, T0 + 10, "c1");

        let edit0 = block_edit(&c0, a_path, &f_a, &rx);
        let fixed = FixedSource::at_commit(c1.clone(), genesis, (T0 + 100) * 1000);
        let mut git = repo.open();
        let live = cold_steps(&mut git, &fixed).expect("live");
        let over = overlay_steps(&mut git, &fixed, std::slice::from_ref(&edit0)).expect("overlay");

        // Step 0: masked -> unreadable -> D1 empty, files_root != live!
        assert_ne!(over[0].report.files_root, live[0].report.files_root, "edited file must not reuse live blob id");
        let l0_live = live[0].report.grade.as_ref().unwrap().levels.as_ref().unwrap();
        let l0_over = over[0].report.grade.as_ref().unwrap().levels.as_ref().unwrap();
        assert_ne!(l0_live[1].1, l0_over[1].1, "step 0 masked drops out of D1");

        // Step 1: unedited in overlay -> restored from Git tree (live blob id returns).
        assert_eq!(over[1].report.files_root, live[1].report.files_root, "step 1 files_root matches restored live blob");
    }

    #[test]
    fn git_overlay_forwards_anchor_rotation_without_db_change() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let s1 = revoke_mnt_stmt(&s0);
        let genesis = s0.id().expect("genesis");
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
        );
        let ry = rec("note", "y", vec![("text", Value::Str("audited".into()))]);
        let a_path = "db/note/a.vtx";
        let b_path = "db/note/b.vtx";
        let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));
        let f_b = dump_bytes("note", "b", std::slice::from_ref(&ry));
        let (claim_p, claim_b) = audit_claim_vtx(&ry, MNT, Hash([9; 32]));

        let repo = TempRepo::new("anchor-rot");
        let mut t0 = BTreeMap::new();
        t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
        t0.insert("db/_policy.vtx".into(), policy_vtx(&audit_policy()));
        t0.insert(a_path.into(), f_a.clone());
        t0.insert(b_path.into(), f_b);
        t0.insert(claim_p, claim_b);
        let c0 = repo.commit_tree(&[], &t0, T0, "c0");

        // Step 1 changes ONLY trust/anchor.vtx (revokes MNT); zero db/ changes.
        let mut t1 = t0.clone();
        t1.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0, s1]));
        let c1 = repo.commit_tree(&[&c0], &t1, T0 + 10, "c1-anchor-only");

        let fixed = FixedSource::at_commit(c1.clone(), genesis, (T0 + 100) * 1000);
        let mut git = repo.open();
        let edits = vec![block_edit(&c0, a_path, &f_a, &rx), block_edit(&c1, a_path, &f_a, &rx)];
        let steps = overlay_steps(&mut git, &fixed, &edits).expect("overlay");
        assert_eq!(steps.len(), 2);
        assert!(!steps[1].empty_commit, "anchor-only commit is not empty");
        let g0 = steps[0].report.grade.as_ref().unwrap();
        let g1 = steps[1].report.grade.as_ref().unwrap();
        assert_eq!(g0.status, Status::Ready);
        assert_eq!(g1.status, Status::Ready);
        assert_ne!(g0.levels.as_ref().unwrap()[1].1, cretula::purge_plan::empty_grade_root(), "step 0 D1 non-empty");
        assert_eq!(g1.levels.as_ref().unwrap()[1].1, cretula::purge_plan::empty_grade_root(), "step 1 D1 empty after revoke");
    }

    #[test]
    fn git_preview_ref_drift_wrong_parent_order_and_missing_object() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
        );
        let a_path = "db/note/a.vtx";
        let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));

        let repo = TempRepo::new("drift-parent-missing");
        let mut t0 = BTreeMap::new();
        t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
        t0.insert(a_path.into(), f_a.clone());
        let c0 = repo.commit_tree(&[], &t0, T0, "c0");

        let mut t_side = t0.clone();
        t_side.insert("db/note/s.vtx".into(), dump_bytes("note", "s", &[rec("note", "s", vec![("text", Value::Str("s".into()))])]));
        let side = repo.commit_tree(&[&c0], &t_side, T0 + 10, "side");
        let merge = repo.commit_tree(&[&c0, &side], &t_side, T0 + 20, "merge");

        let mut git = repo.open();
        let fixed = FixedSource::pin_ref(&mut git, "refs/heads/main", genesis, (T0 + 100) * 1000).expect("pin_ref");
        assert_eq!(fixed.pin(), &merge);
        fixed.check_ref(&mut git, "refs/heads/main").expect("ref matches pin");

        let req = PreviewRequest {
            targets: vec![target_of(
                &rx,
                TargetScope::InPromise,
                vec![0, 1],
                vec![OriginalField {
                    name: "text".into(),
                    value: SECRET_X.to_vec(),
                    nonce: NONCE_X,
                }],
            )],
            interactions: vec![],
            edits: vec![block_edit(&c0, a_path, &f_a, &rx), block_edit(&merge, a_path, &f_a, &rx)],
            max_replays: 4,
        };
        let before_drift = preview(&mut git, &fixed, &req).expect("preview before drift");
        assert_eq!(before_drift.located().class, PlanClass::Same);

        // Move refs/heads/main forward -> ref drift!
        let _moved = repo.commit_tree(&[&merge], &t_side, T0 + 30, "moved-main");
        assert!(matches!(fixed.check_ref(&mut git, "refs/heads/main"), Err(Error::Stale)));
        assert!(matches!(fixed.check_ref(&mut git, "refs/heads/nonexistent"), Err(Error::Stale)));
        // Pinned preview still reads fixed.pin and gives identical canonical hashes!
        let after_drift = preview(&mut git, &fixed, &req).expect("preview after drift");
        assert_eq!(before_drift.located().hash(), after_drift.located().hash());
        assert_eq!(before_drift.edits_hash(), after_drift.edits_hash());

        // Wrong parent order: compare merge [c0, side] against swapped [side, c0].
        let swapped = repo.commit_tree(&[&side, &c0], &t_side, T0 + 20, "swapped-merge");
        let mut p_orig = project(&cold_steps(&mut git, &fixed).expect("orig"), &hex_parent_key).expect("proj");
        // For swapped, its first-parent chain has 3 commits [c0, side, swapped];
        // take the 2-step chain where step 1 has reversed parents [side, c0] to test ParentOrder directly.
        let mut p_bad = p_orig.clone();
        p_bad[1].parents.reverse();
        let _ = swapped;
        let cmp_parent = compare(&CompareInput {
            pin: merge.as_bytes().to_vec(),
            before: std::mem::take(&mut p_orig),
            after: p_bad,
            targets: req.targets.clone(),
            interactions: vec![],
        })
        .expect("compare parent order");
        assert_eq!(cmp_parent.class, PlanClass::Refuse);
        assert_eq!(cmp_parent.first.as_ref().expect("first").field, DiffField::ParentOrder);

        // Missing Git object: remove merge's second parent loose object -> rejected!
        let side_hex = side.to_hex();
        let obj_path = repo.dir.join(".git").join("objects").join(&side_hex[..2]).join(&side_hex[2..]);
        fs::remove_file(&obj_path).expect("remove loose 2nd parent");
        let mut git2 = repo.open();
        let err = preview(&mut git2, &fixed, &req).expect_err("missing merge 2nd parent");
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn git_preview_three_classifications_same_history_needs_owner_and_refuse() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");

        // 1. Same: business record masked across history + bad file replaced.
        {
            let rx = rec_with_nonce(
                "note",
                "x",
                vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
            );
            let a_path = "db/note/a.vtx";
            let bad_path = "db/note/bad.vtx";
            let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));
            let repo = TempRepo::new("class-same");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
            t0.insert(a_path.into(), f_a.clone());
            let mut bad_bytes = b"not-a-valid-dump-".to_vec();
            bad_bytes.extend_from_slice(SECRET_X);
            t0.insert(bad_path.into(), bad_bytes);
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");

            let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![
                    target_of(
                        &rx,
                        TargetScope::InPromise,
                        vec![0],
                        vec![OriginalField {
                            name: "text".into(),
                            value: SECRET_X.to_vec(),
                            nonce: NONCE_X,
                        }],
                    ),
                ],
                interactions: vec![],
                edits: vec![
                    block_edit(&c0, a_path, &f_a, &rx),
                    TargetEdit {
                        target: key_of(&rx),
                        replacement: Replacement::BadFile {
                            commit: c0,
                            path: bad_path.as_bytes().to_vec(),
                        },
                    },
                ],
                max_replays: 6,
            };
            let mut git = repo.open();
            let got = preview(&mut git, &fixed, &req).expect("same preview");
            assert_eq!(got.located().class, PlanClass::Same, "first={:?}", got.located().first);
            assert!(got.issues_rewrite());
            assert_eq!(got.edits().len(), 2);
            assert!(!got.contains_plaintext(SECRET_X));
            assert!(!got.contains_plaintext(&NONCE_X));
        }

        // 2. HistoryNeedsOwner: nonce reuse opens at step 1, closes at step 2; masking step 0 removes intermediate open/release.
        {
            let r0 = rec_with_nonce(
                "note",
                "x",
                vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
            );
            let r1 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("second-reuse".into()))]);
            let r2 = rec_with_nonce("note", "x", vec![("text", NONCE_Y, Value::Str("third-fresh".into()))]);
            let a_path = "db/note/a.vtx";
            let f0 = dump_bytes("note", "a", std::slice::from_ref(&r0));
            let f1 = dump_bytes("note", "a", &[r1]);
            let f2 = dump_bytes("note", "a", &[r2]);
            let (h0_p, h0_b, _) = header_entry("ann", 1, T0, &[("note", "x")]);
            let (h1_p, h1_b, _) = header_entry("ann", 2, T0 + 10, &[("note", "x")]);
            let (h2_p, h2_b, _) = header_entry("ann", 3, T0 + 20, &[("note", "x")]);

            let repo = TempRepo::new("class-history");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
            t0.insert(h0_p, h0_b);
            t0.insert(a_path.into(), f0.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");

            let mut t1 = t0.clone();
            t1.insert(h1_p, h1_b);
            t1.insert(a_path.into(), f1);
            let c1 = repo.commit_tree(&[&c0], &t1, T0 + 10, "c1");

            let mut t2 = t1.clone();
            t2.insert(h2_p, h2_b);
            t2.insert(a_path.into(), f2);
            let c2 = repo.commit_tree(&[&c1], &t2, T0 + 20, "c2");

            let fixed = FixedSource::at_commit(c2, genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![target_of(
                    &r0,
                    TargetScope::InPromise,
                    vec![0, 1, 2],
                    vec![OriginalField {
                        name: "text".into(),
                        value: SECRET_X.to_vec(),
                        nonce: NONCE_X,
                    }],
                )],
                interactions: vec![],
                edits: vec![block_edit(&c0, a_path, &f0, &r0)],
                max_replays: 4,
            };
            let mut git = repo.open();
            let got = preview(&mut git, &fixed, &req).expect("history preview");
            assert_eq!(got.located().class, PlanClass::HistoryNeedsOwner);
            assert!(!got.issues_rewrite());
            assert!(!got.located().full.historical.is_empty());
            assert!(!got.contains_plaintext(SECRET_X));
            assert!(!got.contains_plaintext(&NONCE_X));
        }

        // 3. HistoryNeedsOwner (same endpoint, different intermediate release time):
        //    c0 writes v0 (nonce N), c1 writes v1 (nonce N -> opens NonceReused),
        //    c2 writes v2 (nonce M -> closes NonceReused at c2),
        //    c3 writes v3 (nonce N -> reuses c1's nonce? No, different nonces: we test
        //    c0 nonce N -> c1 nonce N (opens) -> c2 nonce N (still open) -> c3 nonce M (closes):
        //    masking c0 opens at c2 instead of c1, still closes at c3 (same endpoint, different open history).
        {
            let r0 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("v0".into()))]);
            let r1 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("v1".into()))]);
            let r2 = rec_with_nonce("note", "x", vec![("text", NONCE_X, Value::Str("v2".into()))]);
            let r3 = rec_with_nonce("note", "x", vec![("text", NONCE_Y, Value::Str("v3".into()))]);
            let a_path = "db/note/a.vtx";
            let f0 = dump_bytes("note", "a", std::slice::from_ref(&r0));
            let (h0_p, h0_b, _) = header_entry("ann", 1, T0, &[("note", "x")]);
            let (h1_p, h1_b, _) = header_entry("ann", 2, T0 + 10, &[("note", "x")]);
            let (h2_p, h2_b, _) = header_entry("ann", 3, T0 + 20, &[("note", "x")]);
            let (h3_p, h3_b, _) = header_entry("ann", 4, T0 + 30, &[("note", "x")]);

            let repo = TempRepo::new("class-history-shift");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
            t0.insert(h0_p, h0_b);
            t0.insert(a_path.into(), f0.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");

            let mut t1 = t0.clone();
            t1.insert(h1_p, h1_b);
            t1.insert(a_path.into(), dump_bytes("note", "a", &[r1]));
            let c1 = repo.commit_tree(&[&c0], &t1, T0 + 10, "c1");

            let mut t2 = t1.clone();
            t2.insert(h2_p, h2_b);
            t2.insert(a_path.into(), dump_bytes("note", "a", &[r2]));
            let c2 = repo.commit_tree(&[&c1], &t2, T0 + 20, "c2");

            let mut t3 = t2.clone();
            t3.insert(h3_p, h3_b);
            t3.insert(a_path.into(), dump_bytes("note", "a", &[r3]));
            let c3 = repo.commit_tree(&[&c2], &t3, T0 + 30, "c3");

            let fixed = FixedSource::at_commit(c3, genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![target_of(&r0, TargetScope::InPromise, vec![0, 1, 2, 3], vec![])],
                interactions: vec![],
                edits: vec![block_edit(&c0, a_path, &f0, &r0)],
                max_replays: 4,
            };
            let mut git = repo.open();
            let got = preview(&mut git, &fixed, &req).expect("shifted history");
            assert_eq!(got.located().class, PlanClass::HistoryNeedsOwner);
            assert!(!got.issues_rewrite());
        }

        // 4. Refuse (GradeRoot differs while db_root is identical!):
        {
            let rx = rec("note", "x", vec![("status", Value::Str("ok".into()))]);
            let a_path = "db/note/a.vtx";
            let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));
            let repo = TempRepo::new("class-refuse-grade");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
            t0.insert("db/_policy.vtx".into(), policy_vtx(&field_policy()));
            t0.insert(a_path.into(), f_a.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");

            let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![target_of(&rx, TargetScope::InPromise, vec![0], vec![])],
                interactions: vec![],
                edits: vec![block_edit(&c0, a_path, &f_a, &rx)],
                max_replays: 4,
            };
            let mut git = repo.open();
            let got = preview(&mut git, &fixed, &req).expect("refuse grade");
            assert_eq!(got.located().class, PlanClass::Refuse);
            assert!(!got.issues_rewrite());
            assert_eq!(got.located().first.as_ref().expect("first").diff.field, DiffField::GradeRoot);
        }

        // 5. Refuse (out-of-promise session header masked -> Session / Attribution differs):
        {
            let rx = rec("note", "x", vec![("text", Value::Str("hi".into()))]);
            let (h0_p, h0_b, h0_rec) = header_entry("ann", 1, T0, &[("note", "x")]);
            let repo = TempRepo::new("class-refuse-header");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
            t0.insert(h0_p.clone(), h0_b.clone());
            t0.insert("db/note/a.vtx".into(), dump_bytes("note", "a", &[rx]));
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");

            let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![target_of(&h0_rec, TargetScope::SessionHeader, vec![0], vec![])],
                interactions: vec![],
                edits: vec![block_edit(&c0, &h0_p, &h0_b, &h0_rec)],
                max_replays: 4,
            };
            let mut git = repo.open();
            let got = preview(&mut git, &fixed, &req).expect("refuse header");
            assert_eq!(got.located().class, PlanClass::Refuse);
            assert!(!got.issues_rewrite());
        }
    }

    #[test]
    fn git_preview_unknown_grade_and_invalid_materials_are_refused() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");
        let rx = rec("note", "x", vec![("text", Value::Str("val".into()))]);
        let a_path = "db/note/a.vtx";
        let f_a = dump_bytes("note", "a", std::slice::from_ref(&rx));

        // 1. TrustUnavailable (valid policy, no anchor) -> Err(Invalid), no plan.
        {
            let repo = TempRepo::new("grade-trust-unavail");
            let mut t0 = BTreeMap::new();
            t0.insert("db/_policy.vtx".into(), policy_vtx(&audit_policy()));
            t0.insert(a_path.into(), f_a.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");
            let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
            let req = PreviewRequest {
                targets: vec![target_of(&rx, TargetScope::InPromise, vec![0], vec![])],
                interactions: vec![],
                edits: vec![block_edit(&c0, a_path, &f_a, &rx)],
                max_replays: 4,
            };
            let mut git = repo.open();
            let err = preview(&mut git, &fixed, &req).expect_err("TrustUnavailable refuses");
            assert!(err.to_string().contains("grade is not known"), "{err}");
        }

        // 2. PolicyInvalid in projected ColdStep refuses full comparison (never treated as Off).
        {
            let repo = TempRepo::new("grade-policy-invalid");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(std::slice::from_ref(&s0)));
            t0.insert("db/_policy.vtx".into(), policy_vtx(&audit_policy()));
            t0.insert(a_path.into(), f_a.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");
            let fixed = FixedSource::at_commit(c0, genesis, (T0 + 100) * 1000);
            let mut git = repo.open();
            let mut steps = cold_steps(&mut git, &fixed).expect("cold steps");
            steps[0].report.grade = Some(cretula::replay::ObservedGrade {
                status: Status::PolicyInvalid,
                levels: None,
                state_hash: None,
            });
            let err = project(&steps, &hex_parent_key).expect_err("PolicyInvalid refuses");
            assert!(err.to_string().contains("grade is not known"), "{err}");
        }

        // 3. Invalid replacement materials: bad range, tampered masked bytes, wrong target.masked,
        //    BadFile on usable file, off-chain commit, trust/ path, overlapping blocks, wrong OID width.
        {
            let repo = TempRepo::new("invalid-materials");
            let mut t0 = BTreeMap::new();
            t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
            t0.insert(a_path.into(), f_a.clone());
            let c0 = repo.commit_tree(&[], &t0, T0, "c0");
            let off_chain = repo.commit_tree(&[], &t0, T0 + 5, "off-chain");
            let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
            let good_edit = block_edit(&c0, a_path, &f_a, &rx);
            let good_tgt = target_of(&rx, TargetScope::InPromise, vec![0], vec![]);
            let mut git = repo.open();

            // Bad target.masked commitment
            let mut bad_commit_tgt = good_tgt.clone();
            bad_commit_tgt.masked[0].commitment = Hash([0xff; 32]);
            let err = preview(
                &mut git,
                &fixed,
                &PreviewRequest {
                    targets: vec![bad_commit_tgt],
                    interactions: vec![],
                    edits: vec![good_edit.clone()],
                    max_replays: 4,
                },
            )
            .expect_err("wrong masked commitment");
            assert!(matches!(err, Error::Invalid { .. }));

            // Tampered masked bytes
            let mut tampered = good_edit.clone();
            if let Replacement::Block { masked, .. } = &mut tampered.replacement {
                masked.push(b'\n');
            }
            assert!(matches!(
                overlay_steps(&mut git, &fixed, &[tampered]),
                Err(Error::Invalid { .. })
            ));

            // BadFile on usable file
            let bad_on_usable = TargetEdit {
                target: key_of(&rx),
                replacement: Replacement::BadFile {
                    commit: c0.clone(),
                    path: a_path.as_bytes().to_vec(),
                },
            };
            assert!(matches!(
                overlay_steps(&mut git, &fixed, &[bad_on_usable]),
                Err(Error::Invalid { .. })
            ));

            // Off-chain commit
            let off_edit = block_edit(&off_chain, a_path, &f_a, &rx);
            assert!(matches!(
                overlay_steps(&mut git, &fixed, &[off_edit]),
                Err(Error::Invalid { .. })
            ));

            // trust/ path refused
            let trust_edit = TargetEdit {
                target: key_of(&rx),
                replacement: Replacement::BadFile {
                    commit: c0.clone(),
                    path: b"trust/anchor.vtx".to_vec(),
                },
            };
            assert!(matches!(
                overlay_steps(&mut git, &fixed, &[trust_edit]),
                Err(Error::Invalid { .. })
            ));

            // Overlapping blocks
            assert!(matches!(
                overlay_steps(&mut git, &fixed, &[good_edit.clone(), good_edit]),
                Err(Error::Invalid { .. })
            ));

            // Wrong OID width (32 bytes on SHA-1 repo)
            let wide_fixed = FixedSource::at_commit(Oid::from_bytes(&[7; 32]).expect("32"), genesis, fixed.now_ms());
            assert!(matches!(
                overlay_steps(&mut git, &wide_fixed, &[]),
                Err(Error::Invalid { .. })
            ));
        }
    }

    #[test]
    fn git_preview_budget_multi_target_timing_and_privacy_leak_refusal() {
        if !require_git() {
            return;
        }
        let s0 = genesis_stmt();
        let genesis = s0.id().expect("genesis");
        let rx = rec_with_nonce(
            "note",
            "x",
            vec![("text", NONCE_X, Value::Str(String::from_utf8(SECRET_X.to_vec()).unwrap()))],
        );
        let ry = rec_with_nonce(
            "note",
            "y",
            vec![("text", NONCE_Y, Value::Str(String::from_utf8(SECRET_Y.to_vec()).unwrap()))],
        );
        let rz = rec("note", "z", vec![("text", Value::Str("third".into()))]);
        let a_path = "db/note/a.vtx";
        let f_a = dump_bytes("note", "a", &[rx.clone(), ry.clone(), rz.clone()]);

        let repo = TempRepo::new("budget-multi");
        let mut t0 = BTreeMap::new();
        t0.insert("trust/anchor.vtx".into(), anchor_vtx(&[s0]));
        t0.insert(a_path.into(), f_a.clone());
        let c0 = repo.commit_tree(&[], &t0, T0, "c0");

        let fixed = FixedSource::at_commit(c0.clone(), genesis, (T0 + 100) * 1000);
        let req = PreviewRequest {
            targets: vec![
                target_of(
                    &rx,
                    TargetScope::InPromise,
                    vec![0],
                    vec![OriginalField {
                        name: "text".into(),
                        value: SECRET_X.to_vec(),
                        nonce: NONCE_X,
                    }],
                ),
                target_of(
                    &ry,
                    TargetScope::InPromise,
                    vec![0],
                    vec![OriginalField {
                        name: "text".into(),
                        value: SECRET_Y.to_vec(),
                        nonce: NONCE_Y,
                    }],
                ),
                target_of(&rz, TargetScope::InPromise, vec![0], vec![]),
            ],
            // x and y share a pending case -> 1 interaction group [x, y] (proper subset of 3 targets).
            interactions: vec![
                Interaction {
                    table: "note".into(),
                    id: "x".into(),
                    record_hash: rx.hash().expect("h"),
                    step: 0,
                    pending_id: Hash([0x55; 32]),
                    effect: Effect::Opened,
                },
                Interaction {
                    table: "note".into(),
                    id: "y".into(),
                    record_hash: ry.hash().expect("h"),
                    step: 0,
                    pending_id: Hash([0x55; 32]),
                    effect: Effect::Opened,
                },
            ],
            edits: vec![
                block_edit(&c0, a_path, &f_a, &rx),
                block_edit(&c0, a_path, &f_a, &ry),
                block_edit(&c0, a_path, &f_a, &rz),
            ],
            // Needs: 1 live + 1 full + 3 solos + 1 group = 6 runs.
            max_replays: 5,
        };

        // 1. Over budget -> Err(Limit) BEFORE any Git read!
        let mut git = repo.open();
        let reads_before = git.reads();
        let err = preview(&mut git, &fixed, &req).expect_err("over max_replays");
        assert!(matches!(err, Error::Limit { what: "git purge replays", max: 5 }), "{err:?}");
        assert_eq!(git.reads(), reads_before, "budget refusal reads nothing from Git");

        // 2. Within budget -> succeeds, records full/solo/group timings, timing not in canonical hash!
        let mut ok_req = req.clone();
        ok_req.max_replays = 6;
        let p1 = preview(&mut git, &fixed, &ok_req).expect("run 1");
        let p2 = preview(&mut git, &fixed, &ok_req).expect("run 2");
        assert_eq!(p1.located().class, PlanClass::Same);
        assert_eq!(p1.located().solos.len(), 3);
        assert_eq!(p1.located().groups.len(), 1);
        assert_eq!(p1.located().timing.solo_after_ns.len(), 3);
        assert_eq!(p1.located().timing.group_after_ns.len(), 1);
        assert!(p1.located().timing.total_ns() > 0);
        assert_eq!(p1.located().hash(), p2.located().hash(), "timing is outside canonical hash");
        assert_eq!(p1.edits_hash(), p2.edits_hash());
        for secret in [SECRET_X, SECRET_Y, NONCE_X.as_slice(), NONCE_Y.as_slice()] {
            assert!(!p1.contains_plaintext(secret), "no secret/nonce in GitPreview");
        }

        // 3. Privacy leak in path (bad-file path contains target original value) -> refused without echoing secret!
        let leak_path = "db/note/SYNTHETIC-SECRET-ALPHA-9901.vtx";
        let leak_repo = TempRepo::new("privacy-leak");
        let mut tl = BTreeMap::new();
        tl.insert(a_path.into(), f_a.clone());
        tl.insert(leak_path.into(), b"not-a-valid-dump\n".to_vec());
        let cl = leak_repo.commit_tree(&[], &tl, T0, "leak");
        let leak_fixed = FixedSource::at_commit(cl.clone(), Hash::ZERO, (T0 + 100) * 1000);
        let leak_req = PreviewRequest {
            targets: vec![target_of(
                &rx,
                TargetScope::InPromise,
                vec![0],
                vec![OriginalField {
                    name: "text".into(),
                    value: SECRET_X.to_vec(),
                    nonce: NONCE_X,
                }],
            )],
            interactions: vec![],
            edits: vec![block_edit(&cl, a_path, &f_a, &rx)],
            max_replays: 4,
        };
        let mut lgit = leak_repo.open();
        let err = preview(&mut lgit, &leak_fixed, &leak_req).expect_err("path echoes secret");
        let msg = err.to_string();
        assert!(msg.contains("echoed a masked value"), "{msg}");
        assert!(!msg.contains("SYNTHETIC-SECRET-ALPHA-9901"), "error must not echo secret: {msg}");
    }
}

