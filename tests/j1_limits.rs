// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Local limits on replay. Fixtures
//! stand in for `load_git` and `rebuild --from-git`. Those paths are not
//! wired here.

#![cfg(feature = "store")]

use cretula::error::Error;
use cretula::guard::gate::LIMITS_HEADROOM as GATE_HEADROOM;
use cretula::j1_limits::{
    self, ApplyError, BatchEnd, Decision, Direction, Input, InvalidLeaf, LocalHold, OpenMode, Persist, Step,
    WarningKind,
};
use cretula::storage::SpaceLimits;

const MIB: u64 = 1 << 20;

fn leaf(max: u64, warn: u64, reserve: u8, emergency: u64) -> SpaceLimits {
    SpaceLimits {
        max_file_bytes: max,
        warn_file_bytes: warn,
        reserve_percent: reserve,
        emergency_bytes: emergency,
    }
}

fn wide() -> SpaceLimits {
    SpaceLimits::default()
}

/// Changes every column. A 64 MiB projection does not fit.
fn tight() -> SpaceLimits {
    leaf(32 * MIB, 8 * MIB, 5, MIB)
}

fn step(released: Option<SpaceLimits>, projected_file_bytes: u64) -> Step {
    Step { released, projected_file_bytes }
}

fn input(incumbent: SpaceLimits, effective: SpaceLimits, steps: Vec<Step>, mode: OpenMode) -> Input {
    Input {
        incumbent,
        effective,
        steps,
        open_file_bytes: 0,
        commit_file_bytes: None,
        persisted_file_bytes: 0,
        mode,
        cursor: 1,
    }
}

/// Fills a missing lock size with the last projection, which is then an
/// upper bound of itself.
fn commit(mut spec: Input) -> (LocalHold, Decision) {
    if spec.commit_file_bytes.is_none()
        && let Some(last) = spec.steps.last()
    {
        spec.commit_file_bytes = Some(last.projected_file_bytes);
    }
    let mut hold = LocalHold::at(spec.incumbent, 0);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("batch succeeds");
    (hold, decision)
}

fn expect_full(spec: &Input, cursor_before: u64) -> (u64, u64) {
    let mut hold = LocalHold::at(spec.incumbent, cursor_before);
    let err = hold.finish(spec, BatchEnd::Commit).expect_err("projection does not fit");
    assert_eq!(hold.local(), spec.incumbent);
    assert_eq!(hold.cursor(), cursor_before);
    match err {
        ApplyError::Full(Error::Full { file_bytes, limit, .. }) => (file_bytes, limit),
        ApplyError::InvalidLeaf(leaf) => panic!("invalid leaf {leaf}"),
        ApplyError::Full(other) => panic!("expected growth full, got {other}"),
    }
}

#[test]
fn headroom_matches_the_gate_constant() {
    assert_eq!(j1_limits::LIMITS_HEADROOM, 16 * MIB);
    assert_eq!(j1_limits::LIMITS_HEADROOM, GATE_HEADROOM);
}

#[test]
fn projection_over_the_step_limit_returns_full_and_keeps_four_columns() {
    let incumbent = tight();
    let spec = input(incumbent, incumbent, vec![step(None, 64 * MIB)], OpenMode::Write);
    let (file_bytes, limit) = expect_full(&spec, 4);
    assert_eq!(file_bytes, 64 * MIB);
    assert_eq!(limit, incumbent.max_file_bytes);
}

#[test]
fn a_later_step_that_does_not_fit_drops_the_whole_batch() {
    let incumbent = wide();
    let mid = leaf(200 * MIB, 40 * MIB, 20, MIB);
    let spec = input(
        incumbent,
        incumbent,
        vec![step(Some(mid), 10 * MIB), step(Some(tight()), 250 * MIB)],
        OpenMode::Write,
    );
    let (file_bytes, limit) = expect_full(&spec, 4);
    assert_eq!(file_bytes, 250 * MIB);
    assert_eq!(limit, mid.max_file_bytes);
    assert_ne!(limit, tight().max_file_bytes);
}

#[test]
fn projection_underestimate_does_not_apply() {
    let incumbent = wide();
    let released = leaf(40 * MIB, 8 * MIB, 20, MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(released), 10 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(80 * MIB);
    spec.cursor = 9;
    let mut hold = LocalHold::at(incumbent, 4);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("replay still succeeds");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(decision.stored, incumbent);
    assert_eq!(decision.local, incumbent);
    assert_eq!(decision.effective, released);
    assert!(!decision.applied);
    assert_eq!(decision.persist, Persist::None);
    assert!(j1_limits::set_limits_value(&decision).is_none());
    assert_eq!(hold.cursor(), 9);
    let warning = decision.warning.expect("not applied");
    assert_eq!(warning.kind, WarningKind::DoesNotFit);
    assert_eq!(warning.file_bytes, 80 * MIB);
    assert_eq!(
        warning.text,
        format!("有效設定的上限 {} 放不下本機檔案 {}，未套用", released.max_file_bytes, 80 * MIB)
    );
    assert!(j1_limits::fits(released.max_file_bytes, 10 * MIB));
    assert!(!j1_limits::fits(released.max_file_bytes, 80 * MIB));
}

#[test]
fn lock_check_mismatch_reverts_all_four_columns() {
    let incumbent = wide();
    let mid = leaf(200 * MIB, 40 * MIB, 20, MIB);
    let mut spec = input(
        incumbent,
        incumbent,
        vec![step(Some(mid), 10 * MIB), step(None, 30 * MIB)],
        OpenMode::Write,
    );
    spec.commit_file_bytes = Some(50 * MIB);
    spec.cursor = 9;
    let mut hold = LocalHold::at(incumbent, 4);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("replay still succeeds");
    assert_eq!(hold.local(), incumbent);
    assert_ne!(hold.local(), mid);
    assert_eq!(decision.effective, mid);
    assert!(!decision.applied);
    assert_eq!(hold.cursor(), 9);
    let actual = spec.commit_file_bytes.expect("lock size");
    let projected = spec.steps.last().expect("last step").projected_file_bytes;
    assert!(actual > projected);
    assert!(j1_limits::fits(mid.max_file_bytes, actual));
    let warning = decision.warning.expect("bound warning");
    assert_eq!(warning.kind, WarningKind::Bound);
    assert_eq!(warning.projected_file_bytes, Some(projected));
    assert_eq!(warning.file_bytes, actual);
    assert_eq!(
        warning.text,
        format!("有效設定的上限 {} 未套用：投影 {projected}，實際 {actual}", mid.max_file_bytes)
    );
    assert!(!warning.text.contains("放不下"));
}

/// When the batch's own row already is the effective leaf, the
/// lock-check fallback has nothing unapplied, so it gives no warning.
#[test]
fn fallback_to_a_row_that_already_is_effective_warns_nothing() {
    let incumbent = wide();
    let mut spec = input(incumbent, incumbent, vec![step(None, 30 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(40 * MIB);
    let mut hold = LocalHold::at(incumbent, 4);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("replay succeeds");
    assert_eq!(hold.local(), incumbent);
    assert!(decision.applied);
    assert!(decision.warning.is_none(), "applied rows give no 未套用 warning: {:?}", decision.warning);
}

#[test]
fn an_overestimate_still_applies_when_the_bound_holds() {
    let incumbent = wide();
    let released = leaf(200 * MIB, 50 * MIB, 10, 16 * MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(released), 80 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(10 * MIB);
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), released);
    assert!(decision.applied);
    assert!(decision.warning.is_none());
}

#[test]
fn a_later_relaxation_applies_all_four_columns() {
    let incumbent = wide();
    let raised = leaf(200 * MIB, 50 * MIB, 5, MIB);
    let spec = input(
        incumbent,
        incumbent,
        vec![step(Some(tight()), MIB), step(Some(raised), MIB)],
        OpenMode::Write,
    );
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), raised);
    assert!(decision.applied);
    assert_eq!(decision.report.directions, vec![Direction::Loosened, Direction::Capacity]);
}

#[test]
fn same_cursor_reopen_after_compact_applies() {
    let incumbent = wide();
    let effective = tight();
    let mut blocked = input(incumbent, effective, Vec::new(), OpenMode::Write);
    blocked.open_file_bytes = 64 * MIB;
    blocked.cursor = 42;
    let (hold, blocked_decision) = commit(blocked.clone());
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 42);
    assert_eq!(blocked_decision.cursor, 42);
    assert!(blocked_decision.warning.is_some());

    let mut opened = blocked;
    opened.incumbent = hold.local();
    opened.open_file_bytes = MIB;
    let (hold, decision) = commit(opened);
    assert_eq!(decision.cursor, 42);
    assert_eq!(hold.cursor(), 42);
    assert_eq!(hold.local(), effective);
    assert!(decision.applied);
    assert!(decision.warning.is_none());
}

#[test]
fn two_store_sizes_share_the_report() {
    let incumbent = wide();
    let released = leaf(48 * MIB, 8 * MIB, 100, 16 * MIB);
    let mut small = input(incumbent, incumbent, vec![step(Some(released), 20 * MIB)], OpenMode::Write);
    small.persisted_file_bytes = MIB;
    small.commit_file_bytes = Some(10 * MIB);
    small.cursor = 3;
    let mut large = input(incumbent, incumbent, vec![step(Some(released), 20 * MIB)], OpenMode::Write);
    large.persisted_file_bytes = 100 * MIB;
    large.commit_file_bytes = Some(80 * MIB);
    large.open_file_bytes = 90 * MIB;
    large.cursor = 9;
    let (_, fits_here) = commit(small);
    let (_, too_big) = commit(large);
    assert!(fits_here.applied);
    assert!(!too_big.applied);
    assert_eq!(fits_here.report.id, too_big.report.id);
    assert_eq!(fits_here.report.directions, vec![Direction::Tightened]);
    assert_eq!(fits_here.report.directions, too_big.report.directions);
    assert_eq!(fits_here.report.leaves, too_big.report.leaves);
}

#[test]
fn half_batch_persisted_length_is_not_the_step_size() {
    let incumbent = wide();
    let released = leaf(20 * MIB, 4 * MIB, 10, MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(released), 64 * MIB)], OpenMode::Write);
    spec.persisted_file_bytes = MIB;
    spec.commit_file_bytes = Some(64 * MIB);
    spec.cursor = 9;
    let mut hold = LocalHold::at(incumbent, 4);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("the wide limit still holds");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 9);
    assert!(!decision.applied);
    assert!(j1_limits::fits(released.max_file_bytes, spec.persisted_file_bytes));
    assert!(!j1_limits::fits(released.max_file_bytes, 64 * MIB));
}

#[test]
fn old_persisted_length_does_not_block_a_fitting_projection() {
    let incumbent = wide();
    let released = tight();
    let mut spec = input(incumbent, incumbent, vec![step(Some(released), MIB)], OpenMode::Write);
    spec.persisted_file_bytes = 200 * MIB;
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), released);
    assert!(decision.applied);
}

#[test]
fn equal_to_the_limit_fits_and_one_byte_over_is_full() {
    let incumbent = wide();
    let file = 32 * MIB;
    let exact = leaf(file + j1_limits::LIMITS_HEADROOM, 0, 0, 0);
    let over = leaf(file + j1_limits::LIMITS_HEADROOM - 1, 0, 0, 0);
    let (hold, decision) = commit(input(incumbent, incumbent, vec![step(Some(exact), file)], OpenMode::Write));
    assert_eq!(hold.local(), exact);
    assert!(decision.applied);
    let mut short = input(incumbent, incumbent, vec![step(Some(over), file)], OpenMode::Write);
    short.cursor = 6;
    let mut hold = LocalHold::at(incumbent, 2);
    let decision = hold.finish(&short, BatchEnd::Commit).expect("one byte short is not full");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 6);
    assert_eq!(decision.effective, over);
    assert!(!decision.applied);
    let warning = decision.warning.expect("the new leaf lacks headroom");
    assert_eq!(warning.kind, WarningKind::DoesNotFit);
}

#[test]
fn aborted_batch_keeps_the_local_limits() {
    let incumbent = wide();
    let released = tight();
    let mut spec = input(incumbent, incumbent, vec![step(Some(released), MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(MIB);
    spec.cursor = 8;
    let mut hold = LocalHold::at(incumbent, 3);
    let decision = hold.finish(&spec, BatchEnd::Abort).expect("the leaf fits");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 3);
    assert_eq!(decision.stored, incumbent);
    assert_eq!(decision.persist, Persist::None);
    assert!(j1_limits::set_limits_value(&decision).is_none());
    assert_eq!(decision.local, released);
    assert!(!decision.promotes_writable);
}

#[test]
fn read_only_open_warns_and_does_not_write_or_promote() {
    let incumbent = wide();
    let released = tight();
    let spec = input(incumbent, incumbent, vec![step(Some(released), MIB)], OpenMode::ReadOnly);
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), incumbent);
    assert_eq!(decision.stored, incumbent);
    assert_eq!(decision.local, released);
    assert_eq!(decision.persist, Persist::Defer);
    assert!(!decision.promotes_writable);
    assert!(j1_limits::set_limits_value(&decision).is_none());
    let warning = decision.warning.expect("read-only warning");
    assert_eq!(warning.kind, WarningKind::ReadOnly);
    assert!(warning.text.contains("唯讀未套用"));
}

#[test]
fn the_next_write_lock_persists_a_deferred_retry() {
    let incumbent = wide();
    let released = tight();
    let mut opened = input(incumbent, released, Vec::new(), OpenMode::ReadOnly);
    opened.open_file_bytes = MIB;
    let (hold, decision) = commit(opened.clone());
    assert_eq!(hold.local(), incumbent);
    assert_eq!(decision.persist, Persist::Defer);

    let mut again = opened;
    again.mode = OpenMode::Write;
    again.incumbent = hold.local();
    let (hold, decision) = commit(again);
    assert_eq!(hold.local(), released);
    assert_eq!(decision.persist, Persist::Write);
    assert_eq!(j1_limits::set_limits_value(&decision), Some(released));
    assert!(!decision.promotes_writable);
}

#[test]
fn an_invalid_leaf_does_not_change_the_local_row() {
    let incumbent = wide();
    let bad = leaf(0, 0, 0, 0);
    let spec = input(incumbent, incumbent, vec![step(Some(bad), MIB)], OpenMode::Write);
    let mut hold = LocalHold::at(incumbent, 5);
    let err = hold.finish(&spec, BatchEnd::Commit).expect_err("max below 1");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 5);
    match err {
        ApplyError::InvalidLeaf(leaf) => {
            assert_eq!(leaf, InvalidLeaf { what: "limits max_file_bytes is below 1" });
        }
        ApplyError::Full(_) => panic!("expected an invalid leaf"),
    }
}

#[test]
fn a_tighter_leaf_one_byte_short_stays_unapplied() {
    let incumbent = wide();
    let file = 24 * MIB;
    let short = leaf(file + j1_limits::LIMITS_HEADROOM - 1, 0, 0, 0);
    let mut spec = input(incumbent, incumbent, vec![step(Some(short), file)], OpenMode::Write);
    spec.cursor = 8;
    let mut hold = LocalHold::at(incumbent, 3);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("replay continues");
    assert_eq!(hold.local(), incumbent);
    assert_ne!(hold.local().max_file_bytes, short.max_file_bytes);
    assert_eq!(hold.cursor(), 8);
    assert_eq!(decision.effective, short);
    assert!(!decision.applied);
    assert_eq!(decision.persist, Persist::None);
    assert_eq!(decision.warning.expect("not applied").kind, WarningKind::DoesNotFit);
}

#[test]
fn an_applied_limit_keeps_its_remaining_room() {
    let incumbent = tight();
    let mut spec = input(incumbent, incumbent, vec![step(None, 20 * MIB)], OpenMode::Write);
    spec.cursor = 7;
    let mut hold = LocalHold::at(incumbent, 2);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("20 MiB still fits under 32 MiB");
    assert_eq!(hold.local(), incumbent);
    assert_eq!(hold.cursor(), 7);
    assert!(decision.applied);
    assert!(decision.warning.is_none());
    assert!(!j1_limits::fits(incumbent.max_file_bytes, 20 * MIB));
}

#[test]
fn a_later_relaxation_still_runs_after_a_leaf_without_headroom() {
    let incumbent = wide();
    let raised = leaf(200 * MIB, 40 * MIB, 10, MIB);
    let spec = input(
        incumbent,
        incumbent,
        vec![step(Some(tight()), 24 * MIB), step(Some(raised), 24 * MIB)],
        OpenMode::Write,
    );
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), raised);
    assert!(decision.applied);
    assert!(decision.warning.is_none());
}

#[test]
fn a_projection_over_the_local_limit_in_effect_is_full() {
    let incumbent = leaf(32 * MIB, 0, 0, 0);
    let at_limit = input(incumbent, incumbent, vec![step(None, 32 * MIB)], OpenMode::Write);
    let (hold, decision) = commit(at_limit);
    assert_eq!(hold.local(), incumbent);
    assert!(decision.applied);
    let over = input(incumbent, incumbent, vec![step(None, 32 * MIB + 1)], OpenMode::Write);
    let (file_bytes, limit) = expect_full(&over, 4);
    assert_eq!(file_bytes, 32 * MIB + 1);
    assert_eq!(limit, incumbent.max_file_bytes);
}

#[test]
fn withdrawn_widening_that_exceeds_the_old_limit_is_full() {
    let incumbent = tight();
    let widened = leaf(128 * MIB, 16 * MIB, 10, MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(widened), 30 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(40 * MIB);
    let (file_bytes, limit) = expect_full(&spec, 5);
    assert_eq!(file_bytes, 40 * MIB);
    assert_eq!(limit, incumbent.max_file_bytes);
    assert!(j1_limits::fits(widened.max_file_bytes, 30 * MIB));
    let actual = spec.commit_file_bytes.expect("lock size");
    assert!(actual > incumbent.max_file_bytes);
}

#[test]
fn withdrawn_widening_under_the_old_limit_continues() {
    let incumbent = tight();
    let widened = leaf(128 * MIB, 16 * MIB, 10, MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(widened), 10 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(20 * MIB);
    spec.cursor = 9;
    let mut hold = LocalHold::at(incumbent, 4);
    let decision = hold.finish(&spec, BatchEnd::Commit).expect("32 MiB still admits 20 MiB");
    assert_eq!(hold.local(), incumbent);
    assert_ne!(hold.local(), widened);
    assert_eq!(hold.cursor(), 9);
    assert!(!decision.applied);
    let warning = decision.warning.expect("not applied");
    assert_eq!(warning.kind, WarningKind::Bound);
    assert!(!warning.text.contains("放不下"));
}

#[test]
fn a_checked_widening_applies_above_the_old_limit() {
    let incumbent = tight();
    let widened = leaf(128 * MIB, 16 * MIB, 10, MIB);
    let mut spec = input(incumbent, incumbent, vec![step(Some(widened), 80 * MIB)], OpenMode::Write);
    spec.commit_file_bytes = Some(40 * MIB);
    let actual = spec.commit_file_bytes.expect("lock size");
    let (hold, decision) = commit(spec);
    assert_eq!(hold.local(), widened);
    assert!(decision.applied);
    assert!(decision.warning.is_none());
    assert!(actual > incumbent.max_file_bytes);
    assert!(j1_limits::fits(widened.max_file_bytes, actual));
}

/// Empty-step branch: a leaf already in the local row that the file has
/// since outgrown stays applied, and emits no unapplied warning. A leaf
/// not applied yet still warns.
#[test]
fn an_applied_leaf_the_file_outgrew_stays_applied_without_a_not_applied_warning() {
    let mut i = input(tight(), tight(), Vec::new(), OpenMode::Write);
    i.open_file_bytes = 31 * MIB;
    let d = j1_limits::decide(&i).expect("decide");
    assert!(d.applied, "{d:?}");
    assert!(d.warning.is_none(), "applied and 未套用 at once: {d:?}");
    assert_eq!(d.persist, Persist::None);
    let mut ro = input(tight(), tight(), Vec::new(), OpenMode::ReadOnly);
    ro.open_file_bytes = 31 * MIB;
    let d = j1_limits::decide(&ro).expect("decide");
    assert!(d.applied && d.warning.is_none(), "{d:?}");
    // Not applied yet: the same file keeps the incumbent and warns.
    let mut new = input(wide(), tight(), Vec::new(), OpenMode::Write);
    new.open_file_bytes = 31 * MIB;
    let d = j1_limits::decide(&new).expect("decide");
    assert!(!d.applied);
    assert_eq!(d.warning.expect("warning").kind, WarningKind::DoesNotFit);
}