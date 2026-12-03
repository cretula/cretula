// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The general exit codes ( (G-03)): 0 allow,
//! 1 a failure that is not a verdict (usage, `Io`, `Busy`, `Corrupt`),
//! 2 needs confirmation, 3 an invariant, 4 reject, 5 bad input or proposal
//! format, 6 pending entries after a replay. When several hold, the largest
//! number wins. `merge-fix`'s own 3 ("partial write") is not this table.

#![allow(dead_code)]

pub const ALLOW: i64 = 0;
pub const FAILURE: i64 = 1;
pub const CONFIRM: i64 = 2;
pub const INVARIANT: i64 = 3;
pub const REJECT: i64 = 4;
pub const INPUT: i64 = 5;
pub const PENDING: i64 = 6;

/// The exit code of every outcome that holds at once: the largest. No
/// outcome at all is 0.
pub fn combine(codes: &[i64]) -> i64 {
    codes.iter().copied().max().unwrap_or(ALLOW)
}

/// The class of an engine error code (`Error::code`). names `Io`,
/// `Busy`, and `Corrupt` as 1 and bad input as 5: `Invalid` (a request or
/// proposal the engine refuses) and `Parse` (text that is not a proposal
/// or a record) are 5. Every other code (`Full/*`, `Locked`, `Limit`,
/// `Stale`, `Tampered`, ...) is a failure that is not a verdict, 1.
pub fn of_error_code(code: &str) -> i64 {
    match code {
        "Invalid" | "Parse" => INPUT,
        _ => FAILURE,
    }
}
