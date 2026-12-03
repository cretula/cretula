// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Which layer an `expect` item belongs to: the engine, J1 (CI,
//! the merge tree, release and publish, A14's event leaves), or D2 (the
//! application layer: `propose check` paragraphs, grading and trust
//! levels, script labels the CLI has not published yet). Only engine items
//! can pass in this loader; J1 and D2 items are recorded as pending and
//! never count as passed.

#![allow(dead_code)]

use super::model::Step;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    Engine,
    J1,
    D2,
}

impl Layer {
    pub fn name(self) -> &'static str {
        match self {
            Layer::Engine => "engine",
            Layer::J1 => "J1",
            Layer::D2 => "D2",
        }
    }
}

/// Keys whose value only J1 can produce. The cumulative A1 score is A14's
/// input, which comes from J1's event leaves.
pub const J1_KEYS: &[&str] = &["ci", "key_after_merge", "publishable", "pack_seal_publish", "cumulative_a1_score"];

/// Keys whose value only D2 can produce: the `propose check` paragraph and
/// the outputs of the grade stage.
pub const D2_KEYS: &[&str] = &["paragraph", "loss_weight", "records_dropped", "audits_invalidated", "grade"];

/// Reason labels of the scripts that are not engine codes yet.
pub const D2_REASONS: &[&str] = &["ERR", "NoIntent", "undeclared_delete", "restore_at"];

/// Keys a step decides as a whole.
const OUTCOME_KEYS: &[&str] = &["verdict", "exit", "applied", "canon"];

/// The layer of a top-level `expect` key of `step`.
///
/// A step whose paragraph is `ERR` is refused by `propose check` before
/// the engine sees it, so its verdict and exit code are D2's. A step with
/// `intent: absent` has no `CommitIntent`: `gate::apply` cannot be called
/// without one (its signature takes it), so the engine gives no verdict,
/// exit code, or write to compare and those items are D2's.
pub fn of_key(key: &str, step: &Step) -> Layer {
    if J1_KEYS.contains(&key) {
        return Layer::J1;
    }
    if D2_KEYS.contains(&key) {
        return Layer::D2;
    }
    if matches!(key, "verdict" | "exit") && step.expect_scalar("paragraph") == Some("ERR") {
        return Layer::D2;
    }
    if OUTCOME_KEYS.contains(&key) && step.scalar("intent") == Some("absent") {
        return Layer::D2;
    }
    Layer::Engine
}

/// The layer of one reason label in `reasons_required` or
/// `reasons_forbidden`. A14 reads J1's event leaves. A7 is the engine's:
/// the loader gives it the premise levels and the proposal's
/// suggested reviews (`Extras::reviews`).
pub fn of_reason(label: &str) -> Layer {
    match label {
        "A14" => Layer::J1,
        _ if D2_REASONS.contains(&label) => Layer::D2,
        _ => Layer::Engine,
    }
}
