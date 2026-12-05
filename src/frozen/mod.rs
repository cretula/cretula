// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Frozen-pack readers.
//!
//! Keyword matching is the byte automaton and the cold-start fallback.
//! Pack layout, the reader, and the builder live beside them.
//!
//! `Candidate::open` checks the 1.1 frame and leaves `REQM` and `SLCW`
//! opaque. `pack::bind_release` decodes those two sections afterwards,
//! rebuilds the slice from `RECS` and `PROOF`, and checks the caller's
//! profile. The formal write in `build` stays closed.

/// On-disk pack layout.
mod format;
/// Read-only frozen pack.
pub mod pack;
/// Member container and offline checks.
pub mod member;
/// Verified formal pack and its required manifest.
pub mod verified;
/// Byte-level Aho-Corasick automaton and its pack section.
pub mod automaton;
/// First-byte fallback used when the automaton is not ready.
pub mod fallback;
/// Offline recompute from a bounded container. Present with `frozen`.
pub mod recomputed;
/// Pack builder. Compiled with the `build` feature.
#[cfg(feature = "build")]
pub mod build;
/// Snapshot and Release trust for a formal pack. Uses the evidence codec,
/// which is part of `build`, and does not open a store, Git, or a write path.
#[cfg(feature = "build")]
pub mod trust;
/// SRCS source section and publish gate.
#[cfg(feature = "build")]
pub mod source;
/// Two-build handoff list, body check, and the floor from the last issued trust file.
#[cfg(feature = "build")]
pub mod handoff;
/// Real directory for the device pack state: synced files, rename, update lock.
#[cfg(feature = "build")]
pub mod install;
/// Offline check of a formal pack against trust material the caller got
/// apart from the pack: the facade of `cretula-verify pack`.
#[cfg(feature = "build")]
pub mod offline;

/// Compiled byte automaton.
pub use automaton::Automaton;
/// Borrowed view of an automaton section.
pub use automaton::AutomatonRef;
/// One keyword hit: pattern index and a half-open byte range.
pub use automaton::Hit;
/// Cold-start matcher used before the automaton is ready.
pub use fallback::FallbackMatcher;
