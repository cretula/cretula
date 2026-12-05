// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! W2-0 (4a)(4b): the gate acts on the grade the store file holds (its
//! stamp and rows), so a grade someone wrote into the file must not reach
//! it. Each test builds a store, writes a false grade into the file as
//! someone who can write it would, and then, in a new process that checked
//! nothing yet, lands the local gate's write of the graded note: the gate
//! must judge it at the level a full regrade without any cache gives.
//! Writing a store draws nonces from the operating system: Unix only.

#![cfg(all(feature = "raw", feature = "admin"))]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod stage0_common;

use stage0_common as s0;

/// (4a) A forged audit, a verification cache row for it, and the stamp and
/// rows a grade that took the cache row as verified would leave (the note at
/// D1): the gate judges the note at D0, as a regrade does.
#[cfg(unix)]
#[test]
fn gate_4a_planted_cache_and_grade_of_a_forged_audit_are_regraded() {
    if let Some(dir) = s0::child_dir() {
        let mut b = s0::open(&dir);
        assert_eq!(s0::stored_level(&b), Some(1), "the file holds the planted D1");
        assert!(s0::holds_cache_row(&b, &s0::forged_cache_key()), "and the planted cache row");
        assert_eq!(s0::regraded_level(&b), Some(0), "a regrade without any cache: the forged audit does not count");
        assert_eq!(s0::change_note(&mut b), Vec::<(i64, i64, i64)>::new(), "the gate took the planted D1");
        return;
    }
    let dir = s0::scratch("4a");
    s0::build(&dir, true);
    assert_eq!(s0::stored_level(&s0::open(&dir)), Some(0));
    s0::plant(&dir, Some(1), true);
    s0::in_new_process("gate_4a_planted_cache_and_grade_of_a_forged_audit_are_regraded", &dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// (4b) No cache: an honest D1 note, and a stamp and row that put it at D0
/// (a change would then drop no level and ask less): the gate judges the
/// drop from D1, as a regrade does.
#[cfg(unix)]
#[test]
fn gate_4b_planted_stamp_and_row_are_regraded() {
    if let Some(dir) = s0::child_dir() {
        let mut b = s0::open(&dir);
        assert_eq!(s0::stored_level(&b), Some(0), "the file holds the planted D0");
        assert_eq!(s0::regraded_level(&b), Some(1), "a regrade: the honest audit counts");
        assert_eq!(s0::change_note(&mut b), vec![(1, 0, 1)], "the gate took the planted D0");
        return;
    }
    let dir = s0::scratch("4b");
    s0::build(&dir, false);
    assert_eq!(s0::stored_level(&s0::open(&dir)), Some(1));
    s0::plant(&dir, Some(0), false);
    s0::in_new_process("gate_4b_planted_stamp_and_row_are_regraded", &dir);
    let _ = std::fs::remove_dir_all(&dir);
}

/// H1: in one process, a stamp checked for one store does not vouch for
/// another store with the same id and the same stamp whose row was changed
/// in the file: the gate regrades the second.
#[cfg(unix)]
#[test]
fn gate_h1_a_stamp_checked_for_one_store_does_not_vouch_for_another() {
    let a = s0::scratch("h1a");
    let b = s0::scratch("h1b");
    s0::build(&a, false);
    s0::build(&b, false);
    s0::plant_row(&b, 0);
    let mut sa = s0::open(&a);
    assert_eq!(s0::change_note(&mut sa), vec![(1, 0, 1)], "store A, honest");
    let mut sb = s0::open(&b);
    assert_eq!(s0::stored_level(&sb), Some(0), "store B holds the planted D0 under the same stamp");
    assert_eq!(s0::change_note(&mut sb), vec![(1, 0, 1)], "the gate took B's planted D0 on A's check");
    drop((sa, sb));
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// D-1: a process that keeps a warm grade base for a store, closes it, and
/// opens it again after someone rewrote the whole file with one grade row
/// changed under the same stamp (m00001 from D1 to D0): its next write
/// recomputes the whole head instead of stepping from the warm base, so
/// the changed row is written back and never reaches a trusted stamp, and
/// a later change of m00001 drops a level, as a regrade says. The whole
/// test runs in a process of its own: the warm base is process-wide.
#[cfg(unix)]
#[test]
fn gate_d1_a_row_rewritten_under_the_stamp_is_no_base_for_an_incremental_step() {
    use cretula::grade::{self, Path};
    const NAME: &str = "gate_d1_a_row_rewritten_under_the_stamp_is_no_base_for_an_incremental_step";
    let path = || grade::last_maintained().expect("maintained").path;
    let Some(dir) = s0::child_dir() else {
        let dir = s0::scratch("d1");
        s0::in_new_process_as(NAME, &dir, "victim");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };
    if s0::child_role() == "attack" {
        s0::rewrite_row(&dir, "m00001", 0);
        return;
    }
    s0::build_notes(&dir, false, 3);
    let mut b = s0::open(&dir);
    assert_eq!(s0::stored_level_of(&b, "m00001"), Some(1));
    assert_eq!(s0::change(&mut b, "m00000", s0::T), vec![(1, 0, 1)], "honest");
    assert!(matches!(path(), Path::Incremental(_)), "a checked stamp keeps the incremental step: {:?}", path());
    drop(b);
    s0::in_new_process_as(NAME, &dir, "attack");
    let mut b = s0::open(&dir);
    assert_eq!(s0::stored_level_of(&b, "m00001"), Some(0), "the file holds the rewritten D0");
    assert_eq!(s0::regraded_level_of(&b, "m00001"), Some(1), "a regrade: the honest audit counts");
    assert_eq!(s0::change(&mut b, "m00002", s0::T + 60_000), vec![(1, 0, 1)], "an unrelated write");
    assert_eq!(path(), Path::Full("stamp-not-checked"), "a stamp this open did not check is no incremental base");
    assert_eq!(s0::stored_level_of(&b, "m00001"), Some(1), "the rewritten row is written back");
    assert_eq!(s0::change(&mut b, "m00001", s0::T + 120_000), vec![(1, 0, 1)], "the gate took the rewritten D0");
    drop(b);
}

/// H1: a stamp maintenance wrote in a transaction that was then dropped is
/// not trusted: the file holds the same stamp with a changed row, and the
/// gate regrades it.
#[cfg(unix)]
#[test]
fn gate_h1_a_stamp_of_a_dropped_transaction_is_not_trusted() {
    use cretula::grade;
    use cretula::storage::{Backend, ReadStore, SpaceBudget, WriteClass};
    let dir = s0::scratch("h1t");
    s0::build(&dir, false);
    s0::plant_row(&dir, 0);
    let mut b = s0::open(&dir);
    let file_stamp = grade::read_stamp(&*b.snapshot().expect("snapshot")).expect("stamp");
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
        grade::maintain(&mut *txn).expect("maintain");
        assert_eq!(grade::read_stamp(&*txn).expect("stamp"), file_stamp, "the same stamp as the file's");
    }
    assert_eq!(s0::stored_level(&b), Some(0), "the dropped transaction left the file as it was");
    assert_eq!(s0::change_note(&mut b), vec![(1, 0, 1)], "the gate took the file's D0 on the dropped transaction's stamp");
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
}