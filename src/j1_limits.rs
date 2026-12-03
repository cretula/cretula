// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Local `limits` on replay.
//!
//! The effective leaf always stays released into the root. This module
//! chooses the local [`SpaceLimits`] row for one batch. It does not import
//! [`crate::guard::gate`], so `guard::gate::set_limits` can call into it
//! without a cycle.
//! `LIMITS_HEADROOM` is the same 16 MiB as `guard::gate::LIMITS_HEADROOM`.
//!
//! Wired:
//!
//! - `guard::gate::set_limits` is the one `LocalChange::SetLimits` site;
//!   replay reaches it through `guard::gate::replay_limits` with
//!   [`set_limits_value`], and skips the write when it is `None`.
//! - `replay::load_git` records, per step, the released leaf and the
//!   backend's projection of the commit if it committed then
//!   (`BackendTxn::projected_file_bytes`, never the size at `begin`); the
//!   last step's projection is taken again after `main`, the grade, and the
//!   step's state are written. In the lock it passes
//!   `BackendTxn::commit_file_bytes` as [`Input::commit_file_bytes`] and
//!   checks the staged row once more after writing it. A batch that is
//!   [`Error::Full`] commits nothing and the cursor stays.
//! - The same cursor, `replay::retry_limits` (a writable open, and after a
//!   compact), and `replay::limits_status` (read-only: `recycle-status`
//!   and the end of a command) run [`decide`] with an empty
//!   [`Input::steps`]; only the writer-lock paths write, and only the local
//!   row, never the cursor.
//!
//! File size never enters the report id. [`Input::persisted_file_bytes`] is
//! ignored on purpose.
//!
//! # Decisions
//!
//! - A new leaf is staged only when `projection + 16 MiB <=` its max. Equal
//!   to that limit is staged. Otherwise the local four columns already in
//!   effect for this step stay, and the walk continues. A later leaf can
//!   still be staged. This is not [`Error::Full`].
//! - [`Error::Full`] is the projection exceeding the local max in effect
//!   after that choice (`projection > max`, with no second 16 MiB). The
//!   whole batch stores nothing and the cursor does not move. An
//!   already-applied max may cover a projection inside its last 16 MiB.
//! - Inside the lock, [`Input::commit_file_bytes`] is the real commit size.
//!   When it is at most the last projection, the staged row is kept. A
//!   widening whose check succeeds may exceed the pre-batch max.
//! - When the actual commit is above the last projection, every staged row
//!   returns to the pre-batch four columns. If that commit is above the
//!   pre-batch max, the batch is [`Error::Full`]. If the pre-batch max can
//!   still admit it, the replay succeeds, the cursor moves, and nothing
//!   from the batch is kept. A missing commit size is the same refusal
//!   without the `Full` re-check.
//! - [`WarningKind::DoesNotFit`] is only when the effective max has no 16
//!   MiB of room for the file. A projection that was not an upper bound,
//!   while the effective max can still hold the actual file, is
//!   [`WarningKind::Bound`]: 「未套用」, with the projection and the actual
//!   size, and without 「放不下」.
//! - An empty step list is an open retry, including the same cursor, against
//!   [`Input::open_file_bytes`]. It does not return [`Error::Full`].
//! - Read-only never writes and never promotes the store to writable.
//!   A leaf that fits but cannot be written warns 「唯讀未套用」.
//!   The warning is computed. It is not a new local-state field.
//! - The report id is the effective leaves only. Local file size is not in it.
//!
use crate::error::{Error, FullCause};
use crate::hash::sha256::sha256;
use crate::storage::SpaceLimits;

/// Room under `max_file_bytes`. Same value as
/// `guard::gate::LIMITS_HEADROOM`.
pub const LIMITS_HEADROOM: u64 = 16 << 20;

/// The marker both warning sentences carry.
pub const NOT_APPLIED: &str = "未套用";

/// Whether this decision may write the local row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// Compute the warning. Do not write. Do not become writable.
    ReadOnly,
    /// May persist a new local row in the caller's write transaction.
    Write,
}

/// What the caller does with [`Decision::local`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Persist {
    /// Write [`Decision::local`] once, in the same transaction as the batch.
    Write,
    /// The row should change, but this open must not write it.
    Defer,
    /// The stored row is already the chosen row.
    None,
}

/// Why the effective leaf is not the stored row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarningKind {
    /// `file + headroom` is above the effective `max_file_bytes`.
    DoesNotFit,
    /// The projection was not an upper bound. The effective max can still
    /// hold the actual file, so this is not a capacity failure.
    Bound,
    /// The leaf fits, and this open is read-only.
    ReadOnly,
}

/// A status line. Not stored on the local row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// Which sentence was built.
    pub kind: WarningKind,
    /// Effective `max_file_bytes` (`X`).
    pub max_file_bytes: u64,
    /// File size the sentence quotes (`Y`), or the actual commit for
    /// [`WarningKind::Bound`].
    pub file_bytes: u64,
    /// Last projection, when [`WarningKind::Bound`] quotes both sizes.
    pub projected_file_bytes: Option<u64>,
    /// The full sentence, including [`NOT_APPLIED`].
    pub text: String,
}

impl Warning {
    fn does_not_fit(max_file_bytes: u64, file_bytes: u64) -> Self {
        Self {
            kind: WarningKind::DoesNotFit,
            max_file_bytes,
            file_bytes,
            projected_file_bytes: None,
            text: format!("有效設定的上限 {max_file_bytes} 放不下本機檔案 {file_bytes}，未套用"),
        }
    }

    fn bound(max_file_bytes: u64, projected: u64, actual: u64) -> Self {
        Self {
            kind: WarningKind::Bound,
            max_file_bytes,
            file_bytes: actual,
            projected_file_bytes: Some(projected),
            text: format!("有效設定的上限 {max_file_bytes} 未套用：投影 {projected}，實際 {actual}"),
        }
    }

    fn read_only(max_file_bytes: u64, file_bytes: u64) -> Self {
        Self {
            kind: WarningKind::ReadOnly,
            max_file_bytes,
            file_bytes,
            projected_file_bytes: None,
            text: format!("有效設定的上限 {max_file_bytes} 放得下本機檔案 {file_bytes}，唯讀未套用"),
        }
    }
}

/// Direction of one limits leaf against the previous effective leaf.
/// File size is not an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// `reserve_percent` down, or `emergency_bytes` changed.
    Loosened,
    /// `reserve_percent` up, or `max_file_bytes` down.
    Tightened,
    /// `max_file_bytes` up, or `warn_file_bytes` changed.
    Capacity,
    /// The four columns are the same.
    Same,
}

/// One replay step, or none when a leaf is not released on that step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// The limits leaf this step releases. `None` still retries the current
    /// effective leaf against [`Self::projected_file_bytes`].
    pub released: Option<SpaceLimits>,
    /// Backend projection of the file size after this step. Not the
    /// persisted length and not the size at `begin`.
    pub projected_file_bytes: u64,
}

/// One batch, or an open with an empty [`Self::steps`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// Local row in effect before this batch.
    pub incumbent: SpaceLimits,
    /// Effective leaf before this batch.
    pub effective: SpaceLimits,
    /// Replay steps in order. Empty means open, including the same cursor.
    pub steps: Vec<Step>,
    /// Current file size for an empty-step open (after compact, the new size).
    pub open_file_bytes: u64,
    /// Size the backend will commit, checked inside the lock. `None` on a
    /// read-only open.
    pub commit_file_bytes: Option<u64>,
    /// On-disk length, including a length flushed halfway through a batch.
    /// The decision does not read this.
    pub persisted_file_bytes: u64,
    /// Read-only warns. Write may persist.
    pub mode: OpenMode,
    /// Echoed on the decision. A retry does not need a new cursor.
    pub cursor: u64,
}

/// Effective leaves and their directions. The id covers neither file size
/// nor whether the local row was updated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// Starting effective leaf, then each released leaf.
    pub leaves: Vec<SpaceLimits>,
    /// One direction per released leaf, against the previous effective leaf.
    pub directions: Vec<Direction>,
    /// SHA-256 of the leaves and directions only.
    pub id: [u8; 32],
}

/// The local row to keep for this batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Effective leaf after the steps. Always released, even when not applied.
    pub effective: SpaceLimits,
    /// Row a committed write would store. All four columns move together.
    pub local: SpaceLimits,
    /// Row stored after the mode and [`BatchEnd`] are honored.
    pub stored: SpaceLimits,
    /// [`Self::stored`] is the effective leaf.
    pub applied: bool,
    /// Present when the effective leaf is not stored.
    pub warning: Option<Warning>,
    /// Whether the caller writes [`Self::local`].
    pub persist: Persist,
    /// Always `false`. A retry must not make a read-only store writable.
    pub promotes_writable: bool,
    /// E8-facing leaf sequence. Independent of file size.
    pub report: Report,
    /// [`Input::cursor`], unchanged.
    pub cursor: u64,
}

/// A released leaf that breaks the limits row. A leaf that does not fit the
/// file is not this error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLeaf {
    /// What is wrong with the row.
    pub what: &'static str,
}

impl std::fmt::Display for InvalidLeaf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.what)
    }
}

impl std::error::Error for InvalidLeaf {}

/// Why a batch did not produce a decision.
#[derive(Debug)]
pub enum ApplyError {
    /// A released leaf, or the starting effective leaf, breaks the row rules.
    InvalidLeaf(InvalidLeaf),
    /// A projection exceeds the local max in effect, or the actual commit
    /// exceeds the pre-batch max after a widening is withdrawn. Nothing is
    /// stored and the cursor does not move.
    Full(Error),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidLeaf(leaf) => leaf.fmt(f),
            Self::Full(_) => f.write_str("limits projection does not fit"),
        }
    }
}

impl std::error::Error for ApplyError {}

/// Commit or drop the local row with the rest of the batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BatchEnd {
    /// Persist [`Persist::Write`] into the hold.
    Commit,
    /// Leave the hold's row as it was.
    Abort,
}

/// Stored local limits. A staged row is not visible, and [`BatchEnd::Abort`]
/// drops it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalHold {
    committed: SpaceLimits,
    cursor: u64,
}

impl LocalHold {
    /// A hold whose stored row is `local` and whose cursor is 0.
    #[must_use]
    pub fn new(local: SpaceLimits) -> Self {
        Self::at(local, 0)
    }

    /// A hold whose stored row is `local` and whose cursor is `cursor`.
    #[must_use]
    pub fn at(local: SpaceLimits, cursor: u64) -> Self {
        Self { committed: local, cursor }
    }

    /// The row that survived the last committed batch.
    #[must_use]
    pub fn local(&self) -> SpaceLimits {
        self.committed
    }

    /// The cursor last committed with a successful batch. [`ApplyError::Full`]
    /// leaves it unchanged.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Decides `input` and, on [`BatchEnd::Commit`], stores a write.
    ///
    /// `input.incumbent` must be [`Self::local`]. On [`BatchEnd::Abort`] the
    /// stored row and the cursor do not change. A successful batch, including
    /// one that refuses the new row inside the lock, sets the cursor to
    /// [`Input::cursor`].
    ///
    /// # Errors
    ///
    /// [`ApplyError::InvalidLeaf`] when a released leaf breaks the row rules,
    /// or the incumbent does not match this hold. [`ApplyError::Full`] when a
    /// projection exceeds the local max in effect, or the actual commit
    /// exceeds the pre-batch max after a widening is withdrawn. Either way
    /// the stored row and the cursor stay as they were.
    pub fn finish(&mut self, input: &Input, end: BatchEnd) -> Result<Decision, ApplyError> {
        if input.incumbent != self.committed {
            return Err(ApplyError::InvalidLeaf(InvalidLeaf { what: "incumbent does not match the stored local limits" }));
        }
        let mut decision = decide(input)?;
        match end {
            BatchEnd::Abort => {
                decision.persist = Persist::None;
                decision.stored = self.committed;
                decision.applied = self.committed == decision.effective;
                decision.promotes_writable = false;
            }
            BatchEnd::Commit => {
                if decision.persist == Persist::Write {
                    self.committed = decision.local;
                }
                self.cursor = input.cursor;
                decision.stored = self.committed;
                decision.applied = self.committed == decision.effective;
                decision.promotes_writable = false;
            }
        }
        Ok(decision)
    }
}

/// `file_bytes + 16 MiB <= max_file_bytes`. Overflow does not fit a smaller max.
#[must_use]
pub const fn fits(max_file_bytes: u64, file_bytes: u64) -> bool {
    file_bytes.saturating_add(LIMITS_HEADROOM) <= max_file_bytes
}

/// The [`SpaceLimits`] a `LocalChange::SetLimits` may carry, or `None` when
/// the local row stays.
pub fn set_limits_value(decision: &Decision) -> Option<SpaceLimits> {
    match decision.persist {
        Persist::Write => Some(decision.local),
        Persist::Defer | Persist::None => None,
    }
}

/// Why the staged row is not the effective leaf.
enum Notice {
    /// The effective max cannot take this file plus 16 MiB.
    DoesNotFit { file: u64 },
    /// The projection was below the actual commit. The effective max can
    /// still hold that commit.
    Bound { projected: u64, actual: u64 },
    /// No capacity or bound warning.
    None,
}

/// Chooses the local row for one batch.
///
/// A new leaf that cannot leave 16 MiB is left unapplied. [`ApplyError::Full`]
/// is a projection above the local max in effect, or an actual commit above
/// the pre-batch max after that widening is withdrawn.
///
/// # Errors
///
/// [`ApplyError::InvalidLeaf`] for a released leaf or the starting effective
/// leaf. [`ApplyError::Full`] when the file exceeds the max that would remain
/// in force. The cursor does not move.
pub fn decide(input: &Input) -> Result<Decision, ApplyError> {
    check_leaf(input.effective)?;
    for step in &input.steps {
        if let Some(leaf) = step.released {
            check_leaf(leaf)?;
        }
    }
    if input.steps.is_empty() {
        let file = input.open_file_bytes;
        // A leaf already in the local row stays applied: only a leaf that is
        // not yet applied can be "not applied".
        let (local, notice) = if fits(input.effective.max_file_bytes, file) || input.incumbent == input.effective {
            (input.effective, Notice::None)
        } else {
            (input.incumbent, Notice::DoesNotFit { file })
        };
        return Ok(outcome(input, local, input.effective, notice, file));
    }
    let mut effective = input.effective;
    let mut local = input.incumbent;
    for step in &input.steps {
        if let Some(leaf) = step.released {
            effective = leaf;
        }
        let projected = step.projected_file_bytes;
        if fits(effective.max_file_bytes, projected) {
            local = effective;
        } else if projected > local.max_file_bytes {
            return Err(ApplyError::Full(full_error(projected, local.max_file_bytes)));
        }
    }
    let last = input.steps.last().map(|step| step.projected_file_bytes).unwrap_or(0);
    let (local, notice, file) = match input.commit_file_bytes {
        Some(actual) if actual <= last => {
            if actual > local.max_file_bytes {
                return Err(ApplyError::Full(full_error(actual, local.max_file_bytes)));
            }
            let notice = if local == effective {
                Notice::None
            } else {
                Notice::DoesNotFit { file: last }
            };
            (local, notice, actual)
        }
        Some(actual) => {
            if actual > input.incumbent.max_file_bytes {
                return Err(ApplyError::Full(full_error(actual, input.incumbent.max_file_bytes)));
            }
            // Back to the batch's own row: when that row already is the
            // effective leaf nothing is unapplied, so no warning.
            let notice = if input.incumbent == effective {
                Notice::None
            } else if fits(effective.max_file_bytes, actual) {
                Notice::Bound { projected: last, actual }
            } else {
                Notice::DoesNotFit { file: actual }
            };
            (input.incumbent, notice, actual)
        }
        None => {
            let notice = if local == effective {
                Notice::None
            } else {
                Notice::DoesNotFit { file: last }
            };
            (input.incumbent, notice, last)
        }
    };
    Ok(outcome(input, local, effective, notice, file))
}

fn full_error(file_bytes: u64, limit: u64) -> Error {
    Error::Full {
        cause: FullCause::Growth { history_bytes: file_bytes, unreferenced_bytes: 0 },
        file_bytes,
        limit,
    }
}

fn outcome(input: &Input, local: SpaceLimits, effective: SpaceLimits, notice: Notice, file: u64) -> Decision {
    let report = report_of(input);
    let mut warning = match notice {
        Notice::DoesNotFit { file } => Some(Warning::does_not_fit(effective.max_file_bytes, file)),
        Notice::Bound { projected, actual } => Some(Warning::bound(effective.max_file_bytes, projected, actual)),
        Notice::None => None,
    };
    let persist = match input.mode {
        OpenMode::ReadOnly => {
            if local != input.incumbent {
                if warning.is_none() {
                    warning = Some(Warning::read_only(effective.max_file_bytes, file));
                }
                Persist::Defer
            } else {
                Persist::None
            }
        }
        OpenMode::Write => {
            if local != input.incumbent {
                Persist::Write
            } else {
                Persist::None
            }
        }
    };
    let stored = if persist == Persist::Write { local } else { input.incumbent };
    Decision {
        effective,
        local,
        stored,
        applied: stored == effective,
        warning,
        persist,
        promotes_writable: false,
        report,
        cursor: input.cursor,
    }
}

fn report_of(input: &Input) -> Report {
    let mut leaves = vec![input.effective];
    let mut directions = Vec::new();
    let mut previous = input.effective;
    for step in &input.steps {
        if let Some(leaf) = step.released {
            directions.push(direction(previous, leaf));
            leaves.push(leaf);
            previous = leaf;
        }
    }
    let id = report_id(&leaves, &directions);
    Report { leaves, directions, id }
}

fn direction(old: SpaceLimits, new: SpaceLimits) -> Direction {
    if new.reserve_percent < old.reserve_percent || new.emergency_bytes != old.emergency_bytes {
        Direction::Loosened
    } else if new.reserve_percent > old.reserve_percent || new.max_file_bytes < old.max_file_bytes {
        Direction::Tightened
    } else if new.max_file_bytes > old.max_file_bytes || new.warn_file_bytes != old.warn_file_bytes {
        Direction::Capacity
    } else {
        Direction::Same
    }
}

fn report_id(leaves: &[SpaceLimits], directions: &[Direction]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(2 + leaves.len() * 25 + directions.len());
    buf.push(1);
    for leaf in leaves {
        buf.extend_from_slice(&leaf.max_file_bytes.to_be_bytes());
        buf.extend_from_slice(&leaf.warn_file_bytes.to_be_bytes());
        buf.push(leaf.reserve_percent);
        buf.extend_from_slice(&leaf.emergency_bytes.to_be_bytes());
    }
    buf.push(0xff);
    for kind in directions {
        buf.push(match kind {
            Direction::Same => 0,
            Direction::Loosened => 1,
            Direction::Tightened => 2,
            Direction::Capacity => 3,
        });
    }
    sha256(&buf)
}

fn check_leaf(leaf: SpaceLimits) -> Result<(), ApplyError> {
    let what = if leaf.max_file_bytes < 1 {
        "limits max_file_bytes is below 1"
    } else if leaf.reserve_percent > 100 {
        "limits reserve_percent is over 100"
    } else if leaf.warn_file_bytes > leaf.max_file_bytes {
        "limits warn_file_bytes is above max_file_bytes"
    } else {
        let reserve = u128::from(leaf.max_file_bytes) * u128::from(leaf.reserve_percent) / 100;
        if u128::from(leaf.emergency_bytes) > reserve {
            "limits emergency_bytes is larger than the reserve"
        } else {
            return Ok(());
        }
    };
    Err(ApplyError::InvalidLeaf(InvalidLeaf { what }))
}
