// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Segment timers for replay benchmarking: per-thread sums of the wall
//! time spent in named parts of a replay, and the number and time of file
//! syncs. They change no result; the bench reads and clears them with
//! [`take`].

use std::cell::RefCell;
use std::time::{Duration, Instant};

/// A timed part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    /// `load_git`: the transaction and the index check.
    Begin,
    /// `load_git`: the prior replay state and the state trees it names.
    Prior,
    /// Every changed path of a commit (includes [`Seg::Encode`]).
    Paths,
    /// Encoding and storing the records of usable files.
    Encode,
    /// Candidates and the new state of affected records.
    Candidates,
    /// Nonces, sessions, and attribution.
    Attrib,
    /// Table trees, the database root, and the commit object.
    Tables,
    /// The history step of the commit.
    History,
    /// Pending entries of the commit.
    Pending,
    /// The five state trees of the commit.
    StateTrees,
    /// `load_git`: the state object, the pending pointer, the cursor, and
    /// `main`.
    Finish,
    /// `load_git`: the store commit (includes [`Seg::Sync`]).
    Commit,
    /// File syncs of the file layer.
    Sync,
}

/// Every part, in output order.
pub const SEGS: [Seg; 13] = [
    Seg::Begin,
    Seg::Prior,
    Seg::Paths,
    Seg::Encode,
    Seg::Candidates,
    Seg::Attrib,
    Seg::Tables,
    Seg::History,
    Seg::Pending,
    Seg::StateTrees,
    Seg::Finish,
    Seg::Commit,
    Seg::Sync,
];

impl Seg {
    /// Short name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Seg::Begin => "begin",
            Seg::Prior => "prior",
            Seg::Paths => "paths",
            Seg::Encode => "encode",
            Seg::Candidates => "cands",
            Seg::Attrib => "attrib",
            Seg::Tables => "tables",
            Seg::History => "history",
            Seg::Pending => "pending",
            Seg::StateTrees => "state_trees",
            Seg::Finish => "finish",
            Seg::Commit => "commit",
            Seg::Sync => "sync",
        }
    }
}

thread_local! {
    static SUMS: RefCell<[(Duration, u64); SEGS.len()]> = const { RefCell::new([(Duration::ZERO, 0); SEGS.len()]) };
}

/// Adds `d` to `seg`.
pub fn add(seg: Seg, d: Duration) {
    SUMS.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(e) = s.get_mut(seg as usize) {
            e.0 += d;
            e.1 += 1;
        }
    });
}

/// Times `seg` until dropped.
pub struct Span(Seg, Instant);

/// Starts timing `seg`.
#[must_use]
pub fn span(seg: Seg) -> Span {
    Span(seg, Instant::now())
}

impl Drop for Span {
    fn drop(&mut self) {
        add(self.0, self.1.elapsed());
    }
}

/// This thread's sums and counts, in [`SEGS`] order; clears them.
pub fn take() -> Vec<(Seg, Duration, u64)> {
    SUMS.with(|s| {
        let mut s = s.borrow_mut();
        let out = SEGS.iter().zip(s.iter()).map(|(g, (d, n))| (*g, *d, *n)).collect();
        *s = [(Duration::ZERO, 0); SEGS.len()];
        out
    })
}
