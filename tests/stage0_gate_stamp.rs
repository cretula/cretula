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
