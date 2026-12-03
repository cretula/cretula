// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Prepare-only host check. [`super::grade`] does not take this trait
//! and cannot call it. Offline recompute therefore makes zero calls.
//! A failure or a limit writes nothing.

/// Fixed input. The seed and the spec bytes come from the caller, not from a clock.
#[derive(Clone, Copy, Debug)]
pub struct HostInput<'a> {
    /// Spec bytes the hook was asked to run.
    pub spec: &'a [u8],
    /// Sampling seed supplied by the caller.
    pub seed: u64,
    /// Record table.
    pub table: &'a str,
    /// Record id.
    pub id: &'a str,
}

/// A candidate claim. It does not count until it is signed and admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostCandidate {
    /// Claim kind.
    pub kind: String,
    /// Short code, not free text.
    pub code: String,
}

/// What the hook returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostOutput {
    /// Candidates to be signed by the normal path.
    Candidates(Vec<HostCandidate>),
    /// The hook failed. No candidate is written.
    Failed {
        /// Stable code.
        code: String,
    },
    /// The hook exceeded its own cap. No candidate is written.
    Limit,
}

/// Read-only hook used while preparing a commit, never while grading.
pub trait HostCheck {
    /// Inspect the fixed input and return candidates or a structured failure.
    fn prepare(&mut self, input: &HostInput<'_>) -> HostOutput;
}

/// Output of [`host_prepare`], including the write set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPrep {
    /// Raw hook result.
    pub output: HostOutput,
    /// Candidates only when the hook returned [`HostOutput::Candidates`].
    pub writes: Vec<HostCandidate>,
}

/// Runs the hook once. Failed and limit results have an empty write set.
#[must_use]
pub fn host_prepare(hook: &mut dyn HostCheck, input: &HostInput<'_>) -> HostPrep {
    let output = hook.prepare(input);
    let writes = match &output {
        HostOutput::Candidates(items) => items.clone(),
        HostOutput::Failed { .. } | HostOutput::Limit => Vec::new(),
    };
    HostPrep { output, writes }
}
