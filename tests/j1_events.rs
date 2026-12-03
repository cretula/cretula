// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Replay event scoring: 24-hour window, frozen scores, the session header, the
//! `db_root` index, A15 net drift, seal placement, and the CI margin.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use cretula::{Error, Hash};
use cretula::guard::authorization::EXPIRING_MS;
use cretula::j1_events::{
    Advance, BaselineHit, ChainStep, Change, ConfirmAt, ConfirmRole, DriftLevel, DriftOutcome, GrantAt, GroupNet,
    JudgeInput, Mode, Op, RootIndex, SealIn, SealPlace, StoredEvent, Weights, advance_window, format_fifths, judge_step,
    score_changes, SEAL_UNBOUND, confirm_at, grant_at,
};
use cretula::j1_state::{GateKey, WindowEvent};

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn ev(ms: u64, actor: &str, score: u64) -> StoredEvent {
    StoredEvent {
        event_ms: ms,
        actor: actor.to_owned(),
        change: h(3),
        score,
        judged_then: Vec::new(),
    }
}

fn step(t: i64, actor: &str, changes: Vec<Change>, history: Vec<StoredEvent>) -> Advance {
    Advance {
        t_ms: t,
        actor: actor.to_owned(),
        change: h(9),
        changes,
        header_level: 0,
        weights: Weights::A1,
        history,
    }
}

fn judge_of(advance: Advance) -> JudgeInput {
    JudgeInput {
        mode: Mode::Replay,
        advance,
        current: 1,
        chain: Vec::new(),
        seals: Vec::new(),
        groups: Vec::new(),
        confirm_expires_ms: None,
        confirm_role: ConfirmRole::Maintainer,
        grant_expires_ms: None,
    }
}

#[test]
fn cutoff_drops_the_exact_boundary_and_keeps_one_millisecond() {
    let day: u64 = 86_400_000;
    let t = day + 5_000;
    let history = vec![ev(4_999, "clerk-1", 7), ev(5_000, "clerk-1", 11), ev(5_001, "clerk-1", 13), ev(t - 1, "clerk-1", 17)];
    let plan = advance_window(&step(t as i64, "clerk-1", Vec::new(), history)).expect("window");
    let times: Vec<u64> = plan.leaves.iter().map(|e| e.event_ms).collect();
    assert_eq!(times, vec![5_001, t - 1, t]);
    assert_eq!(plan.own_fifths, 1);
    assert_eq!(plan.window_sum, 13 + 17 + 1);
    assert!(!plan.rate_high);
    assert!(plan.hit_times.is_empty());
}

#[test]
fn same_actor_accumulates_and_counts_the_header() {
    let changes = vec![Change { op: Op::Modify, level: 0, n: 1_100 }];
    let t: u64 = 200_000_000;
    let history = vec![
        ev(t - 1_000, "clerk-1", 5_501),
        StoredEvent {
            event_ms: t - 2_000,
            actor: "other".to_owned(),
            change: h(4),
            score: 50_000,
            judged_then: Vec::new(),
        },
    ];
    let plan = advance_window(&step(t as i64, "clerk-1", changes, history)).expect("window");
    assert_eq!(plan.own_fifths, 5_501, "own score includes the session header");
    assert_eq!(format_fifths(plan.own_fifths), "1100.2");
    assert_eq!(plan.window_sum, 11_002);
    assert_eq!(format_fifths(plan.window_sum), "2200.4");
    assert!(plan.rate_high);
    assert_eq!(plan.hit_times, vec![t - 1_000, t]);
    assert!(plan.leaves.iter().any(|e| e.actor == "other" && e.score == 50_000));
    let written = plan.leaves.iter().find(|e| e.event_ms == t).expect("this step");
    let key = written.key().expect("key");
    let bytes = key.encode().expect("encode");
    assert_eq!(GateKey::decode(&bytes).expect("decode"), key);
    assert_eq!(WindowEvent::decode(&written.blob()).expect("blob").score, 5_501);

    let alone = advance_window(&step(t as i64, "clerk-1", vec![Change { op: Op::Modify, level: 0, n: 1_100 }], Vec::new())).expect("one step");
    assert_eq!(alone.own_fifths, 5_501);
    assert!(!alone.rate_high);
    assert!(alone.hit_times.is_empty());
}

#[test]
fn outside_history_does_not_add_weight_or_join_the_hit() {
    let day: u64 = 86_400_000;
    let t = day + 5_000;
    let quiet = vec![ev(5_000, "clerk-1", 100_000), ev(5_001, "clerk-1", 1)];
    let quiet = advance_window(&step(t as i64, "clerk-1", Vec::new(), quiet)).expect("quiet");
    assert_eq!(quiet.window_sum, 2);
    assert!(!quiet.rate_high);
    assert!(quiet.hit_times.is_empty());

    let loud = vec![ev(5_000, "clerk-1", 100_000), ev(5_001, "clerk-1", 10_001)];
    let loud = advance_window(&step(t as i64, "clerk-1", Vec::new(), loud)).expect("loud");
    assert!(loud.rate_high);
    assert_eq!(loud.hit_times, vec![5_001, t]);
    assert_eq!(loud.window_sum, 10_001 + 1);
}

#[test]
fn history_keeps_the_score_frozen_at_the_event() {
    let ops = vec![Change { op: Op::Modify, level: 0, n: 20 }];
    let old_w = Weights { modify: 5, ..Weights::A1 };
    let new_w = Weights { modify: 15, ..Weights::A1 };
    let frozen = score_changes(&ops, &old_w).expect("old");
    let rescored = score_changes(&ops, &new_w).expect("new");
    assert_eq!((frozen, rescored), (100, 300));
    let t: u64 = 200_000_000;
    let history = vec![StoredEvent {
        event_ms: t - 1,
        actor: "clerk-1".to_owned(),
        change: h(4),
        score: frozen,
        judged_then: ops,
    }];
    let mut adv = step(t as i64, "clerk-1", Vec::new(), history);
    adv.weights = new_w;
    let plan = advance_window(&adv).expect("window");
    assert_eq!(plan.own_fifths, 1);
    assert_eq!(plan.window_sum, frozen + plan.own_fifths);
    assert_ne!(plan.window_sum, rescored + plan.own_fifths);
}

#[test]
fn root_index_rebuild_finds_the_earlier_step() {
    let steps = vec![
        ChainStep { index: 0, db_root: h(1) },
        ChainStep { index: 1, db_root: h(2) },
        ChainStep { index: 2, db_root: h(1) },
    ];
    let forward = RootIndex::rebuild(&steps).expect("forward");
    let mut rev = steps.clone();
    rev.reverse();
    let backward = RootIndex::rebuild(&rev).expect("backward");
    assert_eq!(forward.latest(&h(1), 3), Some(2));
    assert_eq!(backward.latest(&h(1), 3), Some(2));
    assert_eq!(forward.latest(&h(1), 2), Some(0));
    assert_eq!(forward.latest(&h(2), 3), Some(1));
    assert_eq!(forward.latest(&h(9), 3), None);
    assert!(RootIndex::rebuild(&[steps[0], steps[0]]).is_err());
}

fn chain() -> Vec<ChainStep> {
    vec![
        ChainStep { index: 0, db_root: h(1) },
        ChainStep { index: 1, db_root: h(2) },
        ChainStep { index: 2, db_root: h(1) },
    ]
}

fn seal(id: u8, root: u8, place: SealPlace) -> SealIn {
    SealIn { id: h(id), db_root: h(root), place }
}

#[test]
fn this_step_and_second_parent_seals_are_not_baselines() {
    let seals = vec![
        seal(11, 1, SealPlace::ThisStep),
        seal(12, 2, SealPlace::SecondParent),
    ];
    let mut input = judge_of(step(2_000, "clerk-1", Vec::new(), Vec::new()));
    input.current = 3;
    input.chain = chain();
    input.seals = seals;
    let judged = judge_step(&input).expect("judge");
    assert!(judged.baseline.baseline.is_none());
    assert_eq!(judged.baseline.this_step, vec![h(11)]);
    assert_eq!(judged.baseline.second_parent, vec![h(12)]);
    assert!(!judged.blocks_publish);
    assert!(matches!(judged.drift, DriftOutcome::NoBaseline));

    input.seals.push(seal(10, 1, SealPlace::FirstParent { at: 1 }));
    let judged = judge_step(&input).expect("with earlier");
    assert_eq!(
        judged.baseline.baseline,
        Some(BaselineHit { seal: h(10), step: 2, db_root: h(1) })
    );
    assert_eq!(judged.baseline.this_step, vec![h(11)]);
    assert_eq!(judged.baseline.second_parent, vec![h(12)]);
}

#[test]
fn seal_unbound_is_diagnostic_and_does_not_block() {
    let mut input = judge_of(step(2_000, "clerk-1", Vec::new(), Vec::new()));
    input.current = 3;
    input.chain = chain();
    input.seals = vec![seal(13, 9, SealPlace::FirstParent { at: 1 })];
    input.groups = vec![note_group(100, &["a", "b", "c", "d"], &[])];
    let judged = judge_step(&input).expect("judge");
    assert_eq!(judged.baseline.unbound, vec![h(13)]);
    assert_eq!(judged.baseline.diagnostics(), vec![SEAL_UNBOUND]);
    assert!(matches!(judged.drift, DriftOutcome::NoBaseline));
    assert!(!judged.blocks_publish);
}

#[test]
fn seal_unbound_covers_this_step_and_second_parent() {
    let mut input = judge_of(step(2_000, "clerk-1", Vec::new(), Vec::new()));
    input.current = 3;
    input.chain = chain();
    input.seals = vec![seal(11, 9, SealPlace::ThisStep)];
    let judged = judge_step(&input).expect("this step");
    assert_eq!(judged.baseline.unbound, vec![h(11)]);
    assert_eq!(judged.baseline.diagnostics(), vec![SEAL_UNBOUND]);
    assert_eq!(judged.baseline.this_step, vec![h(11)]);
    assert!(judged.baseline.baseline.is_none());
    assert!(!judged.blocks_publish);

    input.seals = vec![seal(12, 8, SealPlace::SecondParent)];
    let judged = judge_step(&input).expect("second parent");
    assert_eq!(judged.baseline.unbound, vec![h(12)]);
    assert_eq!(judged.baseline.diagnostics(), vec![SEAL_UNBOUND]);
    assert_eq!(judged.baseline.second_parent, vec![h(12)]);
    assert!(judged.baseline.baseline.is_none());
    assert!(!judged.blocks_publish);

    input.seals = vec![seal(11, 1, SealPlace::ThisStep), seal(12, 2, SealPlace::SecondParent)];
    let judged = judge_step(&input).expect("bound");
    assert!(judged.baseline.unbound.is_empty());
    assert!(judged.baseline.diagnostics().is_empty());
}

#[test]
fn ci_margin_overflow_is_a_limit_not_a_saturation() {
    let margin = EXPIRING_MS;
    let last_ok = i64::MAX - margin;
    assert_eq!(confirm_at(Mode::CandidateCi, last_ok, i64::MAX).expect("fits"), ConfirmAt::Expiring);
    assert_eq!(grant_at(Mode::CandidateCi, last_ok, i64::MAX).expect("fits"), GrantAt::Expiring);
    for t in [last_ok + 1, i64::MAX - 1] {
        assert!(matches!(confirm_at(Mode::CandidateCi, t, i64::MAX), Err(Error::Limit { .. })));
        assert!(matches!(grant_at(Mode::CandidateCi, t, i64::MAX), Err(Error::Limit { .. })));
        assert_eq!(confirm_at(Mode::Replay, t, i64::MAX).expect("replay"), ConfirmAt::Counts);
    }
    let mut input = judge_of(step(i64::MAX - 1, "clerk-1", Vec::new(), Vec::new()));
    input.mode = Mode::CandidateCi;
    input.confirm_expires_ms = Some(i64::MAX);
    assert!(matches!(judge_step(&input), Err(Error::Limit { .. })));
}

fn ids(names: &[&str], byte: u8) -> BTreeMap<String, Hash> {
    names.iter().map(|n| ((*n).to_owned(), h(byte))).collect()
}

fn note_group(base: u64, drifted: &[&str], writes: &[(&str, Option<u8>)]) -> GroupNet {
    let mut release = ids(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"], 1);
    if base < 20 {
        release = ids(drifted, 1);
    }
    GroupNet {
        table: format!("g{base}-{}", drifted.len()),
        base_count: base,
        grouped: true,
        release,
        drifted: drifted.iter().map(|n| (*n).to_owned()).collect(),
        writes: writes.iter().map(|(n, b)| ((*n).to_owned(), b.map(h))).collect(),
    }
}

#[test]
fn net_drift_zeroes_a_restore_and_stops_without_a_baseline() {
    let four = note_group(
        100,
        &["a", "b"],
        &[("c", Some(2)), ("d", None), ("z", Some(3))],
    );
    let back = GroupNet {
        table: "back".to_owned(),
        base_count: 100,
        grouped: true,
        release: ids(&["a", "b"], 1),
        drifted: BTreeSet::from(["a".to_owned(), "b".to_owned()]),
        writes: BTreeMap::from([("a".to_owned(), Some(h(1))), ("b".to_owned(), Some(h(1)))]),
    };
    let exact3 = note_group(100, &["a", "b", "c"], &[]);
    let exact10 = note_group(100, &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"], &[]);
    let over10 = note_group(100, &["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"], &[]);
    let small = note_group(19, &["a"], &[]);
    let hits = cretula::j1_events::net_drift(&[four, back, exact3, exact10, over10, small]).expect("net");
    assert_eq!(hits[0].cumulative, 4);
    assert_eq!(hits[0].level, DriftLevel::Low);
    assert_eq!(hits[1].cumulative, 0);
    assert_eq!(hits[1].level, DriftLevel::None);
    assert_eq!(hits[2].level, DriftLevel::None);
    assert_eq!(hits[3].level, DriftLevel::Low);
    assert_eq!(hits[4].level, DriftLevel::High);
    assert_eq!(hits[5].level, DriftLevel::None);

    let mut input = judge_of(step(2_000, "clerk-1", Vec::new(), Vec::new()));
    input.groups = vec![four_again()];
    let bare = judge_step(&input).expect("no seal");
    assert!(matches!(bare.drift, DriftOutcome::NoBaseline));
    assert!(!bare.blocks_publish);

    input.current = 3;
    input.chain = chain();
    input.seals = vec![seal(10, 1, SealPlace::FirstParent { at: 1 })];
    let measured = judge_step(&input).expect("baseline");
    match measured.drift {
        DriftOutcome::Measured(rows) => {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].level, DriftLevel::Low);
            assert_eq!(rows[0].cumulative, 4);
        }
        DriftOutcome::NoBaseline => panic!("baseline should measure"),
    }
}

fn four_again() -> GroupNet {
    note_group(100, &["a", "b"], &[("c", Some(2)), ("d", None), ("z", Some(3))])
}

#[test]
fn candidate_ci_keeps_confirmation_and_grant_expiry() {
    assert_eq!(EXPIRING_MS, cretula::guard::grant::EXPIRING_MS);
    let t: i64 = 1_700_000_000;
    let mut input = judge_of(step(t, "clerk-1", Vec::new(), Vec::new()));

    input.confirm_expires_ms = Some(t + EXPIRING_MS);
    input.mode = Mode::CandidateCi;
    let ci = judge_step(&input).expect("ci margin");
    let confirm = ci.confirm.expect("confirm");
    assert_eq!(confirm.at, ConfirmAt::Expiring);
    assert_eq!(confirm.at.code(), "confirmation-expiring");
    assert_eq!(confirm.role, ConfirmRole::Maintainer);
    assert!(!ci.blocks_publish);

    input.mode = Mode::Replay;
    let replay = judge_step(&input).expect("replay");
    assert_eq!(replay.confirm.expect("confirm").at, ConfirmAt::Counts);

    input.mode = Mode::CandidateCi;
    input.confirm_expires_ms = Some(t + EXPIRING_MS + 1);
    let open = judge_step(&input).expect("past the margin");
    assert_eq!(open.confirm.expect("confirm").at, ConfirmAt::Counts);

    input.confirm_expires_ms = Some(t);
    let expired = judge_step(&input).expect("expired");
    assert_eq!(expired.confirm.expect("confirm").at, ConfirmAt::Expired);
    assert_eq!(expired.confirm.expect("confirm").at.code(), "confirmation-expired");
    input.mode = Mode::Replay;
    let expired_replay = judge_step(&input).expect("expired replay");
    assert_eq!(expired_replay.confirm.expect("confirm").at, ConfirmAt::Expired);

    input.confirm_expires_ms = None;
    input.grant_expires_ms = Some(t + EXPIRING_MS);
    input.mode = Mode::CandidateCi;
    let grant = judge_step(&input).expect("grant ci");
    assert_eq!(grant.grant, Some(GrantAt::Expiring));
    assert_eq!(grant.grant.expect("grant").code(), "grant-expiring");
    assert!(grant.blocks_publish);
    input.mode = Mode::Replay;
    let grant_replay = judge_step(&input).expect("grant replay");
    assert_eq!(grant_replay.grant, Some(GrantAt::Open));
    assert!(!grant_replay.blocks_publish);

    input.grant_expires_ms = Some(t);
    let grant_dead = judge_step(&input).expect("grant expired");
    assert_eq!(grant_dead.grant, Some(GrantAt::Expired));
    assert!(grant_dead.blocks_publish);
}
