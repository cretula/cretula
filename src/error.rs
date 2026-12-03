// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The crate-wide error type.
//!
//! One non-exhaustive enum for every feature, so `frozen`-only users can
//! name it without enabling `store`. Variants that carry upper-layer types
//! (merge conflicts, invariant violations, guard verdicts, grant
//! violations, pending issues) are added by the stages that define those
//! types.

use std::fmt;
use std::io;

use crate::digest::Hash;

/// Which limit made a write fail with [`Error::Full`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullCause {
    /// The store grew to the normal write limit.
    Growth {
        /// Bytes in use.
        history_bytes: u64,
        /// Bytes no named reference reaches, when the backend knows; else 0.
        unreferenced_bytes: u64,
    },
    /// Long-lived readers stop page reuse (page backend).
    Readers {
        /// When the writer first failed to get the readers lock.
        since_ms: i64,
    },
    /// The retention window protects pruned pages (after pruning ships).
    Window {
        /// Bytes the window protects.
        protected_bytes: u64,
        /// Release time of the oldest protected page.
        oldest_protected_ms: i64,
    },
    /// The worst-case budget does not fit in what this class may still use.
    ReserveInsufficient {
        /// Bytes the budget asks for.
        need: u64,
        /// Bytes still usable by this class.
        have: u64,
    },
    /// Nothing is left for this class.
    ReserveExhausted,
}

/// Enough to decide, after reopening, whether a commit whose outcome was
/// unknown took effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitIdentity {
    /// Store id.
    pub store_uuid: [u8; 16],
    /// File generation the commit was written to.
    pub generation: u64,
    /// Transaction number the commit would have.
    pub txn: u64,
    /// Commit of the head it would publish.
    pub head_commit: Hash,
    /// Hash of the local state it would publish.
    pub local_hash: Hash,
    /// Digest of everything the transaction would publish (see
    /// `storage::TxnDigest`). Two different transactions that end up with
    /// the same number, head, and local state still differ here.
    pub digest: Hash,
}

/// Why an operation failed.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// The operating system or file layer failed. Includes a full disk.
    Io(io::Error),
    /// Stored bytes are damaged.
    Corrupt {
        /// Page number, when the backend has pages.
        page: Option<u32>,
        /// What failed the check.
        what: &'static str,
    },
    /// A Merkle hash, a pack hash, or a signature does not match.
    Tampered {
        /// What failed.
        what: &'static str,
    },
    /// The physical format version is not readable by this build.
    Unsupported {
        /// Version found.
        found: (u16, u16),
        /// Newest version this build reads.
        supported: (u16, u16),
    },
    /// Another writer holds the writer lock.
    Locked,
    /// A size or count limit was exceeded.
    Limit {
        /// Which limit.
        what: &'static str,
        /// The limit.
        max: u64,
    },
    /// The request breaks an interface rule.
    Invalid {
        /// Which rule.
        what: String,
    },
    /// The named item does not exist.
    NotFound,
    /// Text input could not be parsed.
    Parse {
        /// File, when known.
        file: Option<String>,
        /// 1-based line.
        line: u32,
        /// What is wrong.
        msg: String,
    },
    /// The base or preview a plan was computed from has changed.
    Stale,
    /// A page is newer than the snapshot reading it. Reopen the snapshot.
    SnapshotExpired,
    /// The object was masked; its values are gone.
    Purged,
    /// A pruned version can no longer be recovered.
    NotRecoverable {
        /// Why.
        reason: &'static str,
    },
    /// The write does not fit in the space this write class may use.
    Full {
        /// Which limit stopped it.
        cause: FullCause,
        /// Current store size in bytes.
        file_bytes: u64,
        /// Normal write limit in bytes.
        limit: u64,
    },
    /// A query ran out of its budget.
    Truncated,
    /// Another process has the store open.
    Busy {
        /// What is busy.
        what: &'static str,
    },
    /// The commit may or may not have taken effect: the failure came after
    /// the commit point could have been reached. Do not retry blindly;
    /// reopen and check the identity first (see
    /// `storage::commit_landed`).
    CommitUncertain {
        /// The commit in question (boxed to keep `Error` small).
        id: Box<CommitIdentity>,
    },
    /// The replay cursor is not a first-parent ancestor of the target
    /// (forced update, rewind, cursor on a second-parent side, or a target
    /// older than the cursor). The store is unchanged; rebuild into a new
    /// store instead.
    Diverged,
    /// The head holds local commits that were not dumped. Dump them first,
    /// or set them aside explicitly.
    Dirty,
    /// Open pending issues block building, sealing, and publishing.
    Pending {
        /// Blocking issues open.
        count: u64,
    },
    /// A purge is masked but its whole-file rewrite is not done (rewrite
    /// state `Masked` or `Rewriting`). `load_git`, compaction,
    /// `rebuild_from_git`, and another purge wait for `purge --resume`.
    PurgePending,
}

impl Error {
    /// Short stable name of the variant, for logs and test transcripts.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "Io",
            Self::Corrupt { .. } => "Corrupt",
            Self::Tampered { .. } => "Tampered",
            Self::Unsupported { .. } => "Unsupported",
            Self::Locked => "Locked",
            Self::Limit { .. } => "Limit",
            Self::Invalid { .. } => "Invalid",
            Self::NotFound => "NotFound",
            Self::Parse { .. } => "Parse",
            Self::Stale => "Stale",
            Self::SnapshotExpired => "SnapshotExpired",
            Self::Purged => "Purged",
            Self::NotRecoverable { .. } => "NotRecoverable",
            Self::Full { cause, .. } => match cause {
                FullCause::Growth { .. } => "Full/Growth",
                FullCause::Readers { .. } => "Full/Readers",
                FullCause::Window { .. } => "Full/Window",
                FullCause::ReserveInsufficient { .. } => "Full/ReserveInsufficient",
                FullCause::ReserveExhausted => "Full/ReserveExhausted",
            },
            Self::Truncated => "Truncated",
            Self::Busy { .. } => "Busy",
            Self::CommitUncertain { .. } => "CommitUncertain",
            Self::Diverged => "Diverged",
            Self::Dirty => "Dirty",
            Self::Pending { .. } => "Pending",
            Self::PurgePending => "PurgePending",
        }
    }

    /// [`Error::Invalid`] with `what`.
    #[must_use]
    pub fn invalid(what: &str) -> Self {
        Self::Invalid {
            what: what.to_owned(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Corrupt { page: Some(p), what } => write!(f, "corrupt page {p}: {what}"),
            Self::Corrupt { page: None, what } => write!(f, "corrupt: {what}"),
            Self::Tampered { what } => write!(f, "tampered: {what}"),
            Self::Unsupported { found, supported } => write!(
                f,
                "format {}.{} is not supported (newest {}.{})",
                found.0, found.1, supported.0, supported.1
            ),
            Self::Locked => f.write_str("another writer holds the lock"),
            Self::Limit { what, max } => write!(f, "{what} exceeds {max}"),
            Self::Invalid { what } => write!(f, "invalid: {what}"),
            Self::NotFound => f.write_str("not found"),
            Self::Parse { file, line, msg } => match file {
                Some(name) => write!(f, "{name}:{line}: {msg}"),
                None => write!(f, "line {line}: {msg}"),
            },
            Self::Stale => f.write_str("base changed since the plan was made"),
            Self::SnapshotExpired => f.write_str("snapshot expired; reopen it"),
            Self::Purged => f.write_str("object was purged"),
            Self::NotRecoverable { reason } => write!(f, "not recoverable: {reason}"),
            Self::Full {
                cause,
                file_bytes,
                limit,
            } => write!(f, "store full ({file_bytes} of {limit} bytes): {cause:?}"),
            Self::Truncated => f.write_str("query budget exhausted"),
            Self::Busy { what } => write!(f, "busy: {what}"),
            Self::CommitUncertain { id } => write!(
                f,
                "commit outcome unknown for txn {} (generation {}); reopen and check before retrying",
                id.txn, id.generation
            ),
            Self::Diverged => f.write_str("the replay cursor is not a first-parent ancestor of the target"),
            Self::Dirty => f.write_str("the head has local commits that were not dumped"),
            Self::Pending { count } => write!(f, "{count} blocking pending issues are open"),
            Self::PurgePending => f.write_str("a purge is waiting for its whole-file rewrite; run purge --resume first"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Result with [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
