// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
#![cfg_attr(not(feature = "accel"), forbid(unsafe_code))]
#![cfg_attr(feature = "accel", deny(unsafe_code))]
#![deny(missing_docs)]

//! Storage, query, policy-gating, and frozen-pack engine.
//!
//! `cretula` implements a content-addressed local store, canonical
//! `.vtx` dumps and `.vtp` proposals, Prolly trees and standalone inclusion
//! proofs, full-text and SimHash indexing, rule-based grading, guarded write
//! workflows, Git history replay and rebuild, and read-only frozen packs.
//! Every cryptographic primitive, hash, checksum, and byte codec is
//! implemented using the Rust standard library only; the default build
//! contains no `unsafe` code.
//!
//! # Feature Boundaries
//!
//! Cargo features separate read-only verification, pack building, local store
//! access, and administrative writes:
//!
//! - `frozen` (default): read and verify read-only frozen packs and standalone
//!   inclusion proofs.
//! - `build` (default): build frozen packs and work with canonical dumps,
//!   proposals, proofs, queries, and grading without local store persistence.
//! - `store` (default): local storage backends, history, indexing, replay,
//!   and rebuild.
//! - `admin` (default): narrow gated write entry points (such as
//!   `guard::gate::apply`), which open their own writer and re-verify under
//!   the writer lock.
//! - `agent`: preview-only build (`store` without `admin`, `raw`, `install`,
//!   or `fault-injection`). An `agent` build exposes no gated write entry.
//! - `raw`: low-level storage backends, transactions, file layers, bare
//!   writers, and hooks for tests and tooling. Without `raw`, stores are read
//!   through [`storage::open_os`] and mutated only through the `admin` entry
//!   points.
//! - `install`: pack installation into an engine-managed state directory.
//! - `accel`: opt-in hardware-accelerated SHA-256 on `aarch64` with runtime
//!   detection and portable fallback.
//! - `fault-injection`: test-only fault injection (requires `raw`; not for
//!   release builds).

#[cfg(all(feature = "agent", feature = "admin"))]
compile_error!("an agent build has no write entry: enable `agent` without `admin` (no default features)");

#[cfg(all(feature = "agent", feature = "raw"))]
compile_error!("an agent build has no low-level store access: enable `agent` without `raw` or `fault-injection`");

#[cfg(all(feature = "agent", feature = "install"))]
compile_error!("an agent build does not install packs: enable `agent` without `install`");

/// An item that is public with feature `raw` and crate-visible without it.
/// The crate shares one implementation; only the outside path needs `raw`.
#[allow(unused_macros)]
macro_rules! raw_pub {
    ($(#[$m:meta])* pub $($rest:tt)*) => {
        #[cfg(feature = "raw")]
        $(#[$m])* pub $($rest)*
        #[cfg(not(feature = "raw"))]
        #[allow(dead_code, unused_imports, unreachable_pub)]
        $(#[$m])* pub(crate) $($rest)*
    };
}

/// An item that is public with features `admin` and `raw`, crate-visible
/// otherwise.
#[allow(unused_macros)]
macro_rules! admin_raw_pub {
    ($(#[$m:meta])* pub $($rest:tt)*) => {
        #[cfg(all(feature = "admin", feature = "raw"))]
        $(#[$m])* pub $($rest)*
        #[cfg(not(all(feature = "admin", feature = "raw")))]
        #[allow(dead_code, unused_imports, unreachable_pub)]
        $(#[$m])* pub(crate) $($rest)*
    };
}

/// CRC-32C (Castagnoli) checksums.
pub mod crc32c;
/// SHA-256 and SHA-512.
pub mod hash;
/// Unsigned LEB128 and zigzag signed integers.
pub mod varint;
/// RFC 4648 standard Base64.
pub mod base64;
/// SplitMix64 pseudorandom generator.
pub mod rand;
/// Canonical value encoding (CE).
pub mod ce;
/// VLZ LZ77-family compression.
pub mod vlz;
/// Ed25519 signature verification (RFC 8032), verify only.
pub mod ed25519;
/// OpenSSH SSHSIG parser and verifier.
pub mod sshsig;
pub mod rsa;
/// `.vtx` text dump: parse, write, and canonical formatting.
#[cfg(feature = "build")]
pub mod vtx;
/// `.vtp` proposal files written by agents.
#[cfg(feature = "build")]
pub mod vtp;
/// The 32-byte object name.
pub mod digest;
/// The crate-wide error type.
pub mod error;
/// Files and directories only their owner may use.
mod fsperm;
/// Git purge plan derived from two already-replayed commit chains.
pub mod purge_plan;
/// Locate a Git purge plan difference per target group.
pub mod purge_git;
/// Storage interface, memory reference backend, and file layer.
#[cfg(feature = "store")]
pub mod storage;
/// Hash rules of records, nodes, and roots, and their storage glue.
#[cfg(feature = "build")]
pub mod hashing;
/// Records, their object encoding, and their masked form.
#[cfg(feature = "build")]
pub mod record;
/// Prolly trees: history-independent table trees.
#[cfg(feature = "build")]
pub mod prolly;
/// Commits, database root objects, and named references.
#[cfg(feature = "build")]
pub mod commit;
/// Record history, as-of reads, the session index, and field write
/// attribution.
#[cfg(feature = "store")]
pub mod history;
/// Differences between two versions: tables, records, and fields.
#[cfg(feature = "build")]
pub mod diff;
/// Three-way merge of records, dump files, and table trees.
#[cfg(feature = "build")]
pub mod merge;
/// Inclusion proofs, field proofs, and slices; verification needs no store.
pub mod proof;
/// Who last wrote each field of a record, and in which commit.
#[cfg(feature = "store")]
pub mod blame;
/// Tombstones, the recycle bin, and undelete with preview and apply.
#[cfg(feature = "store")]
pub mod trash;
/// Record layouts of the system tables `_reverts`, `_suspends`, `_grants`,
/// `_adopts`, and `_reports`; append-only tables and system dump scopes.
#[cfg(feature = "build")]
pub mod systables;
/// Session headers, their ids, opening a session, and deletion reasons.
#[cfg(feature = "build")]
pub mod session;
/// Evidence records: claims, batches, seals, and anchor statements; their
/// ids, signed messages, and batch inclusion proofs.
#[cfg(feature = "build")]
pub mod evidence;
/// Named references and `local-archive/`.
#[cfg(feature = "store")]
pub mod refs;
/// Dump of a snapshot into the managed file table, and its strict loader.
#[cfg(feature = "build")]
pub mod dump;
/// Dump files read from a local Git repository through `git`.
#[cfg(feature = "build")]
pub mod gitsrc;
/// First-parent replay of a Git history (`load_git`), its candidate state,
/// and pending issues.
#[cfg(feature = "store")]
pub mod replay;
/// `rebuild --from-git`, replay checkpoints, and strict snapshots and
/// imports of Git revisions.
#[cfg(feature = "store")]
pub mod rebuild;
#[cfg(feature = "build")] pub mod rebuild_authorization;
#[cfg(feature = "store")] pub mod compact;
#[cfg(feature = "store")] pub mod j1_state;
#[cfg(feature = "store")] pub mod j1_anchor;
#[cfg(feature = "store")] pub mod j1_step;
#[cfg(feature = "store")] pub mod j1_events;
#[cfg(feature = "store")] pub mod j1_limits;
#[cfg(feature = "store")] pub mod j1_pending;
#[cfg(feature = "build")] pub mod j1_git;
#[cfg(feature = "store")] pub mod j1_ci;
/// Text normalization version 1 and full-text term matching.
#[cfg(feature = "build")]
pub mod text;
/// SimHash fingerprint version 1.
#[cfg(feature = "build")]
pub mod simhash;
/// The query language, index specs, and the brute-force executor.
#[cfg(feature = "build")]
pub mod query;
/// Closed rule evaluator: policy AST, three-valued grade, pins, and host prepare.
pub mod rules;
/// Level roots and derived grade queries of a snapshot and of the head.
#[cfg(feature = "build")]
pub mod grade;
/// Guard formats: change digests, the 22-key report, reason, bound, and
/// invariant instance keys, confirmation bodies, and `budget.bytes`.
#[cfg(feature = "build")]
pub mod guard;
/// Roaring bitmaps, segment dictionaries, and column blocks.
pub mod index;
/// Read-only frozen packs.
pub mod frozen;
#[cfg(feature = "build")] pub mod frozen_state;
/// Formal release profile and the direct SLCW skeleton. Present with `frozen`.
#[cfg(feature = "frozen")]
pub mod frozen_profile;
/// Pack builder. Present with the `build` feature.
#[cfg(feature = "build")]
pub use frozen::build;

pub use digest::Hash;
pub use error::{Error, Result};
