// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Independent level grading oracle.
//!
//! The walk does not call `src/rules` or `src/evidence`. [`GradeEngine`] is the
//! seam the engine implements later; [`Oracle`] is the expected side.
//! Gate-once stamps are replay state and are not an input: every claim is
//! judged again on this snapshot's trust view. Confirm expiry uses
//! [`Snapshot::as_of_ms`], the engine event time.

#![forbid(unsafe_code)]

mod corpus;
mod eval;
mod model;
mod status;

pub use corpus::{SEED_10K, SEED_200, check_sample, generate, row_digest, self_check};
pub use eval::interpret;
pub use model::*;

/// Trait implemented by an engine that grades a snapshot.
pub trait GradeEngine {
    /// Grade `snap`. The same snapshot must return an equal book.
    fn grade_all(&mut self, snap: &Snapshot) -> GradeBook;
}

/// The independent interpreter.
#[derive(Clone, Debug, Default)]
pub struct Oracle;

impl GradeEngine for Oracle {
    fn grade_all(&mut self, snap: &Snapshot) -> GradeBook {
        interpret(snap)
    }
}
