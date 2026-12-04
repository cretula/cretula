// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git purge plan: compare two already-replayed first-parent chains.
//!
//! It does not read Git, does not call replay, and does not rewrite a
//! store. The caller supplies the pinned history and both chains. Signing
//! [`GitPurgePlan::hash`] and binding it to a source oid is outside this
//! module.
//!
//! Register this module from `src/lib.rs` (not feature-gated):
//!
//! ```text
//! /// Git purge plan from two already-replayed chains.
//! pub mod purge_plan;
//! ```
//!
//! # What is compared
//!
//! For each common first-parent index, in order: parent-key order, committer
//! time, bad-file placeholders, engine time, `db_root`, grade root,
//! `state_hash`, session, attribution bytes, the open set (by `pending_id`),
//! and each release time. Cache hits and empty commits are still compared.
//!
//! # Classification
//!
//! * [`PlanClass::Same`] — every promised field matches, and parent order,
//!   committer time, step count, and bad-file placeholders were preserved.
//!   A rewrite plan may be issued.
//! * [`PlanClass::HistoryNeedsOwner`] — every step's hard fields match and
//!   the current open set matches, but an earlier open set or a release time
//!   differs. The plan lists every such case. It is not issued until the
//!   owner confirms.
//! * [`PlanClass::Refuse`] — an empty chain on either side (a missing history
//!   is never a guarantee), a preservation failure, any hard field mismatch
//!   (root, grade, state, session, attribution, engine time), or the current
//!   open set gained or lost a case. The plan names the first refusing step.
//!   Issuance stays off. A local purge can still proceed on its own gate.
//!
//! Values that are allowed to change (engine commit hash, `replay_id`, the
//! files tree, pending diagnostics, named refs, checkpoints) are listed and
//! do not by themselves change the class. A scope label on a target does not
//! override the chains: the chains are the preview.

use std::collections::BTreeMap;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::{Sha256, sha256};
use crate::varint;

/// Domain of [`GitPurgePlan::hash`]: `SHA256(DOMAIN || canonical)`.
pub const DOMAIN: &[u8] = b"cretula/v1/git-purge-plan\0";
/// First byte of [`GitPurgePlan::canonical`].
pub const FORMAT_VERSION: u8 = 1;

/// Longest pin, in bytes. Interior NUL is allowed (raw oid bytes).
pub const MAX_PIN: usize = 128;
/// Most purge targets in one plan (the purge claim cap).
pub const MAX_TARGETS: usize = 4096;
/// Most first-parent steps on one chain.
pub const MAX_STEPS: usize = 4096;
/// Most open cases on one step.
pub const MAX_OPEN: usize = 4096;
/// Most releases on one step.
pub const MAX_RELEASES: usize = 4096;
/// Longest attribution object accepted for hashing, in bytes.
pub const MAX_ATTR: usize = 16 << 20;
/// Most masked fields on one target.
pub const MAX_FIELDS: usize = 64;
/// Longest table name, field name, in bytes.
pub const MAX_NAME: usize = 128;
/// Longest record id, in bytes.
pub const MAX_ID: usize = 1024;
/// Most parents on one commit.
pub const MAX_PARENTS: usize = 16;
/// Longest stable parent key, in bytes.
pub const MAX_PARENT_KEY: usize = 64;
/// Most bad-file placeholders on one step.
pub const MAX_BAD: usize = 1024;
/// Longest bad-file path, in bytes.
pub const MAX_PATH: usize = 380;
/// Most diagnostic blobs on one step.
pub const MAX_DIAG: usize = 64;
/// Longest one diagnostic blob, in bytes.
pub const MAX_DIAG_BYTES: usize = 1024;
/// Most named refs or checkpoints on one step.
pub const MAX_REFS: usize = 256;
/// Longest ref or checkpoint name, in bytes.
pub const MAX_REF_NAME: usize = 255;
/// Most caller-supplied interactions.
pub const MAX_INTERACTIONS: usize = 4096;
/// Most step indexes one target may name.
pub const MAX_TOUCHES: usize = 4096;
/// Longest original field value accepted for the withhold check, in bytes.
pub const MAX_ORIGINAL: usize = 65_536;

const PART_ATTRIB: u8 = 1;

/// Empty grade root: `db_root` of no tables, `SHA256("cretula/v1/db\0")`.
/// Digest of the empty level.
#[must_use]
pub fn empty_grade_root() -> Hash {
    Hash(sha256(b"cretula/v1/db\0"))
}

/// Grade root of `(level, root)` pairs: the same rule as
/// `hashing::db_root` with fixed three-digit ASCII decimal level keys
/// (`"000"`..`"255"`), sorted by level. An empty list gives
/// [`empty_grade_root`].
///
/// # Errors
///
/// [`Error::Invalid`] if a level appears twice or a level root is zero.
pub fn grade_root(levels: &[(u8, Hash)]) -> Result<Hash> {
    let mut sorted: Vec<(u8, Hash)> = levels.to_vec();
    sorted.sort_unstable_by_key(|(level, _)| *level);
    let empty_node = Hash(sha256(b"cretula/v1/node\0\0"));
    let mut body = Vec::new();
    let mut prev: Option<u8> = None;
    for (level, root) in sorted {
        if root == Hash::ZERO {
            return Err(Error::invalid("grade level root is zero"));
        }
        if prev == Some(level) {
            return Err(Error::invalid("grade level appears twice"));
        }
        prev = Some(level);
        if root == empty_node {
            continue;
        }
        let key = format!("{level:03}");
        varint::encode_u64(key.len() as u64, &mut body);
        body.extend_from_slice(key.as_bytes());
        body.extend_from_slice(&root.0);
    }
    let mut h = Sha256::new();
    h.update(b"cretula/v1/db\0");
    h.update(&body);
    Ok(Hash(h.finalize()))
}

/// Outcome of comparing the two chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanClass {
    /// Promised fields match. A rewrite plan may be issued.
    Same,
    /// Only past open/close history differs. The owner must confirm.
    HistoryNeedsOwner,
    /// Do not issue a rewrite plan.
    Refuse,
}

impl PlanClass {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Same => 1,
            Self::HistoryNeedsOwner => 2,
            Self::Refuse => 3,
        }
    }
}

/// Why a step refused a rewrite plan. Lower checks win inside one step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffField {
    /// The chains do not have the same number of first-parent steps.
    StepCount,
    /// Parent keys differ, or their order differs.
    ParentOrder,
    /// Committer time differs.
    CommitterTime,
    /// A bad-file placeholder was dropped, parsed, or replaced.
    BadFile,
    /// Engine time differs.
    EngineTime,
    /// `db_root` differs.
    DbRoot,
    /// Grade root differs.
    GradeRoot,
    /// `state_hash` differs.
    StateHash,
    /// Commit session differs.
    Session,
    /// Attribution content differs.
    Attribution,
    /// The open set at the shared last step differs.
    CurrentOpen,
}

impl DiffField {
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::StepCount => 1,
            Self::ParentOrder => 2,
            Self::CommitterTime => 3,
            Self::BadFile => 4,
            Self::EngineTime => 5,
            Self::DbRoot => 6,
            Self::GradeRoot => 7,
            Self::StateHash => 8,
            Self::Session => 9,
            Self::Attribution => 10,
            Self::CurrentOpen => 11,
        }
    }
}

/// Why the caller believes a target is inside or outside the promise.
/// The chains decide the class. This label is reported with the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetScope {
    /// Ordinary data, a synthetic header, `_grants`, `_suspends`, `_reports`,
    /// history, or a losing candidate.
    InPromise,
    /// An ordinary session header whose actor is not `unattributed`.
    SessionHeader,
    /// An `_adopts` or `_reverts` row.
    AdoptOrRevert,
    /// A `_claims` row recognized as `purge`.
    PurgeClaim,
    /// A version that opened or closed `NonceMismatch`.
    NonceMismatch,
    /// A confirm, credential, or seal signature that a judgement reads.
    Signature,
    /// A purge-active-control value that a judgement reads.
    Control,
}

impl TargetScope {
    fn code(self) -> u8 {
        match self {
            Self::InPromise => 0,
            Self::SessionHeader => 1,
            Self::AdoptOrRevert => 2,
            Self::PurgeClaim => 3,
            Self::NonceMismatch => 4,
            Self::Signature => 5,
            Self::Control => 6,
        }
    }
}

/// How the caller says a target interacted with a pending case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// The case opened.
    Opened,
    /// The case closed.
    Closed,
    /// The case's release time moved.
    ReleaseMoved,
    /// Attribution of a write moved.
    Attribution,
}

impl Effect {
    fn code(self) -> u8 {
        match self {
            Self::Opened => 1,
            Self::Closed => 2,
            Self::ReleaseMoved => 3,
            Self::Attribution => 4,
        }
    }
}

/// One side of a past open/close difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaseKind {
    /// `pending_id` was open on the live chain only.
    OnlyBefore,
    /// `pending_id` was open on the rewritten chain only.
    OnlyAfter,
    /// The release time differs. `None` means that side has no release.
    Release {
        /// Live chain.
        before: Option<i64>,
        /// Rewritten chain.
        after: Option<i64>,
    },
}

impl CaseKind {
    fn code(self) -> u8 {
        match self {
            Self::OnlyBefore => 1,
            Self::OnlyAfter => 2,
            Self::Release { .. } => 3,
        }
    }
}

/// Stable parent identity. Not a rewritten commit oid: those change when
/// the trees change. The first parent of step `k > 0` is whatever key the
/// caller uses for "the previous step"; only order and equality matter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentLink {
    /// 1..=[`MAX_PARENT_KEY`] bytes, no NUL.
    pub key: Vec<u8>,
}

/// One open pending case. Diagnostics are not compared.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCase {
    /// `pending_id`.
    pub pending_id: Hash,
}

/// One release time. The id must not also be open on the same step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// `pending_id`.
    pub pending_id: Hash,
    /// Engine time the case closed.
    pub released_ms: i64,
}

/// A file the replay kept as a bad-file placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadFile {
    /// Path bytes, 1..=[`MAX_PATH`], no NUL.
    pub path: Vec<u8>,
    /// Hash of the placeholder bytes.
    pub placeholder: Hash,
    /// `false` means the file was parsed or removed. That refuses the plan.
    pub still_bad: bool,
}

/// Values that may change and are not part of the promise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unpromised {
    /// Engine commit hash, git source included.
    pub commit_hash: Hash,
    /// `replay_id`.
    pub replay_id: Hash,
    /// Files-tree root.
    pub files_root: Hash,
    /// Pending diagnostic blobs. Order is not significant.
    pub diagnostics: Vec<Vec<u8>>,
    /// Named refs: name, then the engine commit they point at.
    pub named_refs: Vec<(Vec<u8>, Hash)>,
    /// Checkpoints: name, then the engine commit they point at.
    pub checkpoints: Vec<(Vec<u8>, Hash)>,
}

/// One first-parent step after replay, oldest at index 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayStep {
    /// Dense index, `0..len`.
    pub index: u64,
    /// Git committer time. Must be preserved.
    pub committer_ms: i64,
    /// Engine time of the replayed commit.
    pub engine_ms: i64,
    /// Parent keys in parent order.
    pub parents: Vec<ParentLink>,
    /// `db_root`.
    pub db_root: Hash,
    /// Grade root. Empty is [`empty_grade_root`].
    pub grade_root: Hash,
    /// Snapshot `state_hash`.
    pub state_hash: Hash,
    /// Commit session.
    pub session: Hash,
    /// Canonical attribution object bytes. Compared by a domain-separated
    /// SHA-256 of these bytes, and not copied into the plan.
    pub attribution: Vec<u8>,
    /// Cases open after this step.
    pub open: Vec<OpenCase>,
    /// Releases known as of this step.
    pub releases: Vec<Release>,
    /// Bad files still in the tree.
    pub bad_files: Vec<BadFile>,
    /// Unpromised values. Listed when they differ, ignored for the class.
    pub unpromised: Unpromised,
    /// The replay served this step from a cache. It is still compared.
    pub from_cache: bool,
    /// The commit's tree diff was empty. It is still compared and counted.
    pub empty_commit: bool,
}

/// Masked field: name and value commitment. No value and no nonce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaskedField {
    /// Field name.
    pub name: String,
    /// Value commitment.
    pub commitment: Hash,
}

/// Original field bytes. Checked for size, then withheld from the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginalField {
    /// Field name.
    pub name: String,
    /// Plain value. Must not appear in the plan.
    pub value: Vec<u8>,
    /// Field nonce. Must not appear in the plan.
    pub nonce: [u8; 16],
}

/// One purge target the caller is considering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeTarget {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hash. Unchanged by masking.
    pub record_hash: Hash,
    /// Caller's scope label.
    pub scope: TargetScope,
    /// Steps the caller says this target can affect.
    pub touches: Vec<u64>,
    /// Masked block, in field order. Not re-sorted.
    pub masked: Vec<MaskedField>,
    /// Original bytes, withheld from the plan.
    pub original: Vec<OriginalField>,
}

/// Caller-supplied interaction between a target and a pending case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interaction {
    /// Target table.
    pub table: String,
    /// Target id.
    pub id: String,
    /// Target record hash.
    pub record_hash: Hash,
    /// Step index.
    pub step: u64,
    /// Pending case.
    pub pending_id: Hash,
    /// What the caller says happened.
    pub effect: Effect,
}

/// Both chains, the pin, the targets, and the interactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareInput {
    /// Caller-chosen pin of the history (tip oid or a hash). Not read from Git.
    pub pin: Vec<u8>,
    /// Live chain, oldest first.
    pub before: Vec<ReplayStep>,
    /// Rewritten chain, oldest first, same pin.
    pub after: Vec<ReplayStep>,
    /// Targets. At least one.
    pub targets: Vec<PurgeTarget>,
    /// Interactions. Each must name a target.
    pub interactions: Vec<Interaction>,
}

/// Identity of a target, in plan order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetKey {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hash.
    pub record_hash: Hash,
}

/// One target as it appears on the plan. Original bytes are not here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedTarget {
    /// Table name.
    pub table: String,
    /// Record id.
    pub id: String,
    /// Record hash.
    pub record_hash: Hash,
    /// Scope label.
    pub scope: TargetScope,
    /// Touched steps, ascending, duplicates removed.
    pub touches: Vec<u64>,
    /// Masked fields, in the caller's field order.
    pub masked: Vec<MaskedField>,
}

impl PlannedTarget {
    /// Key of this target.
    #[must_use]
    pub fn key(&self) -> TargetKey {
        TargetKey {
            table: self.table.clone(),
            id: self.id.clone(),
            record_hash: self.record_hash,
        }
    }
}

/// One past open/close difference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaseDiff {
    /// Step index.
    pub step: u64,
    /// Pending case.
    pub pending_id: Hash,
    /// Which side, or the release times.
    pub kind: CaseKind,
    /// Scope of a target that touches `step`, preferring one outside the promise.
    pub scope: Option<TargetScope>,
    /// That target, when one touches `step`.
    pub target: Option<TargetKey>,
}

/// The first step that refuses a rewrite plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstDiff {
    /// Step index. For [`DiffField::StepCount`] this is the first missing index.
    pub step: u64,
    /// What refused.
    pub field: DiffField,
    /// Scope of a target that touches `step`, when one does.
    pub scope: Option<TargetScope>,
    /// That target.
    pub target: Option<TargetKey>,
}

/// One unpromised value that differed. Both sides are kept so the owner can see them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnpromisedDiff {
    /// Engine commit hash.
    CommitHash {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Hash,
        /// Rewritten chain.
        after: Hash,
    },
    /// `replay_id`.
    ReplayId {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Hash,
        /// Rewritten chain.
        after: Hash,
    },
    /// Files-tree root.
    FilesRoot {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Hash,
        /// Rewritten chain.
        after: Hash,
    },
    /// Diagnostic blobs, each side sorted by bytes.
    Diagnostics {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Vec<Vec<u8>>,
        /// Rewritten chain.
        after: Vec<Vec<u8>>,
    },
    /// Named refs, each side sorted by name.
    NamedRefs {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Vec<(Vec<u8>, Hash)>,
        /// Rewritten chain.
        after: Vec<(Vec<u8>, Hash)>,
    },
    /// Checkpoints, each side sorted by name.
    Checkpoints {
        /// Step index.
        step: u64,
        /// Live chain.
        before: Vec<(Vec<u8>, Hash)>,
        /// Rewritten chain.
        after: Vec<(Vec<u8>, Hash)>,
    },
}

impl UnpromisedDiff {
    fn step(&self) -> u64 {
        match self {
            Self::CommitHash { step, .. }
            | Self::ReplayId { step, .. }
            | Self::FilesRoot { step, .. }
            | Self::Diagnostics { step, .. }
            | Self::NamedRefs { step, .. }
            | Self::Checkpoints { step, .. } => *step,
        }
    }

    fn code(&self) -> u8 {
        match self {
            Self::CommitHash { .. } => 1,
            Self::ReplayId { .. } => 2,
            Self::FilesRoot { .. } => 3,
            Self::Diagnostics { .. } => 4,
            Self::NamedRefs { .. } => 5,
            Self::Checkpoints { .. } => 6,
        }
    }
}

/// The plan. `issues_rewrite` is true only for [`PlanClass::Same`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitPurgePlan {
    /// Classification.
    pub class: PlanClass,
    /// Pin copied from the input.
    pub pin: Vec<u8>,
    /// Steps on the live chain.
    pub before_steps: u64,
    /// Steps on the rewritten chain.
    pub after_steps: u64,
    /// Targets, sorted by table, id, record hash. No original bytes.
    pub targets: Vec<PlannedTarget>,
    /// Interactions, sorted, each naming a target.
    pub interactions: Vec<Interaction>,
    /// Past open/close differences at steps before the first refusal.
    pub historical: Vec<CaseDiff>,
    /// First refusing step. `None` unless the class is [`PlanClass::Refuse`].
    pub first: Option<FirstDiff>,
    /// Unpromised values that differed on the common prefix.
    pub unpromised: Vec<UnpromisedDiff>,
    canonical: Vec<u8>,
    hash: Hash,
    echo: Vec<Vec<u8>>,
}

impl GitPurgePlan {
    /// Whether this plan copies `field` verbatim: the value inside a text the
    /// plan carries as a variable-length field, or the nonce anywhere in the
    /// canonical bytes. Fixed-width fields (hashes, times) are not searched,
    /// so a short value cannot hit them by accident. An empty value never hits.
    pub(crate) fn leaks(&self, field: &OriginalField) -> bool {
        (!field.value.is_empty() && self.echo.iter().any(|text| contains_bytes(text, &field.value)))
            || nonce_leaks(&self.canonical, &field.nonce)
    }

    /// `SHA256(DOMAIN || canonical)`. This is the value a later signature binds.
    #[must_use]
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// Canonical plan bytes, version [`FORMAT_VERSION`].
    #[must_use]
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    /// A rewrite plan may be issued only when the chains agree.
    #[must_use]
    pub fn issues_rewrite(&self) -> bool {
        matches!(self.class, PlanClass::Same)
    }

    /// The owner must confirm before this plan is issued.
    #[must_use]
    pub fn needs_owner(&self) -> bool {
        matches!(self.class, PlanClass::HistoryNeedsOwner)
    }

    /// Whether `bytes` occurs in the canonical plan or in any text the plan retains.
    /// Empty `bytes` is never a hit. Used to prove a masked value was withheld.
    #[must_use]
    pub fn contains_plaintext(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        if contains_bytes(&self.canonical, bytes) || contains_bytes(&self.pin, bytes) {
            return true;
        }
        for target in &self.targets {
            if contains_bytes(target.table.as_bytes(), bytes)
                || contains_bytes(target.id.as_bytes(), bytes)
                || target.masked.iter().any(|f| contains_bytes(f.name.as_bytes(), bytes))
            {
                return true;
            }
        }
        for note in &self.interactions {
            if contains_bytes(note.table.as_bytes(), bytes) || contains_bytes(note.id.as_bytes(), bytes) {
                return true;
            }
        }
        for diff in &self.historical {
            if key_has(&diff.target, bytes) {
                return true;
            }
        }
        if self.first.as_ref().is_some_and(|d| key_has(&d.target, bytes)) {
            return true;
        }
        self.unpromised.iter().any(|d| unpromised_has(d, bytes))
    }
}

/// Compare `input`. The chains are not replayed here.
///
/// # Errors
///
/// [`Error::Invalid`] when the input breaks a shape rule.
/// [`Error::Limit`] when a count or a length is over the cap.
pub fn compare(input: &CompareInput) -> Result<GitPurgePlan> {
    check_pin(&input.pin)?;
    let before = normalize_chain(&input.before)?;
    let after = normalize_chain(&input.after)?;
    let span = before.len().max(after.len()) as u64;
    let built = normalize_targets(&input.targets, span)?;
    let mut targets = Vec::with_capacity(built.len());
    let mut originals = Vec::with_capacity(built.len());
    for row in built {
        targets.push(row.planned);
        originals.push(row.original);
    }
    let interactions = normalize_interactions(&input.interactions, &targets, span)?;
    let outcome = classify(&before, &after, &targets);
    let unpromised = unpromised_diffs(&before, &after);
    let body = encode(
        input,
        &before,
        &after,
        &targets,
        &originals,
        &interactions,
        &outcome,
        &unpromised,
    );
    let echo = echo_texts(&input.pin, &before, &after, &targets, &interactions, &unpromised);
    withhold(&echo, &body, &originals)?;
    let hash = plan_hash(&body);
    Ok(GitPurgePlan {
        class: outcome.class,
        pin: input.pin.clone(),
        before_steps: before.len() as u64,
        after_steps: after.len() as u64,
        targets,
        interactions,
        historical: outcome.historical,
        first: outcome.first,
        unpromised,
        canonical: body,
        hash,
        echo,
    })
}

fn plan_hash(body: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(body);
    Hash(h.finalize())
}

fn part_hash(tag: u8, bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(b"cretula/v1/git-purge-plan-part\0");
    h.update(&[tag]);
    let mut len = Vec::new();
    varint::encode_u64(bytes.len() as u64, &mut len);
    h.update(&len);
    h.update(bytes);
    Hash(h.finalize())
}

fn check_pin(pin: &[u8]) -> Result<()> {
    if pin.is_empty() {
        return Err(Error::invalid("pin is empty"));
    }
    if pin.len() > MAX_PIN {
        return Err(limit("pin", MAX_PIN));
    }
    Ok(())
}

fn limit(what: &'static str, max: usize) -> Error {
    Error::Limit {
        what,
        max: max as u64,
    }
}

fn check_token(bytes: &[u8], max: usize, what: &'static str) -> Result<()> {
    if bytes.is_empty() || bytes.len() > max || bytes.contains(&0) {
        return Err(Error::invalid(what));
    }
    Ok(())
}

struct BadNorm {
    path: Vec<u8>,
    placeholder: Hash,
    still_bad: bool,
}

struct UnpromisedNorm {
    commit_hash: Hash,
    replay_id: Hash,
    files_root: Hash,
    diagnostics: Vec<Vec<u8>>,
    named_refs: Vec<(Vec<u8>, Hash)>,
    checkpoints: Vec<(Vec<u8>, Hash)>,
}

struct NormStep {
    index: u64,
    committer_ms: i64,
    engine_ms: i64,
    parents: Vec<Vec<u8>>,
    db_root: Hash,
    grade_root: Hash,
    state_hash: Hash,
    session: Hash,
    attribution: Hash,
    open: Vec<Hash>,
    releases: Vec<(Hash, i64)>,
    bad: Vec<BadNorm>,
    unpromised: UnpromisedNorm,
    from_cache: bool,
    empty_commit: bool,
}

fn normalize_chain(steps: &[ReplayStep]) -> Result<Vec<NormStep>> {
    if steps.len() > MAX_STEPS {
        return Err(limit("git purge plan steps", MAX_STEPS));
    }
    let mut out = Vec::with_capacity(steps.len());
    for (i, step) in steps.iter().enumerate() {
        if step.index != i as u64 {
            return Err(Error::invalid("replay step index is not dense from zero"));
        }
        out.push(normalize_step(step)?);
    }
    Ok(out)
}

fn normalize_step(step: &ReplayStep) -> Result<NormStep> {
    if step.attribution.len() > MAX_ATTR {
        return Err(limit("attribution", MAX_ATTR));
    }
    if step.parents.len() > MAX_PARENTS {
        return Err(limit("parents", MAX_PARENTS));
    }
    let mut parents = Vec::with_capacity(step.parents.len());
    for link in &step.parents {
        check_token(&link.key, MAX_PARENT_KEY, "parent key")?;
        parents.push(link.key.clone());
    }
    let open = normalize_open(&step.open)?;
    let releases = normalize_releases(&step.releases)?;
    if releases.iter().any(|(id, _)| open.binary_search(id).is_ok()) {
        return Err(Error::invalid("pending id is open and released in one step"));
    }
    Ok(NormStep {
        index: step.index,
        committer_ms: step.committer_ms,
        engine_ms: step.engine_ms,
        parents,
        db_root: step.db_root,
        grade_root: step.grade_root,
        state_hash: step.state_hash,
        session: step.session,
        attribution: part_hash(PART_ATTRIB, &step.attribution),
        open,
        releases,
        bad: normalize_bad(&step.bad_files)?,
        unpromised: normalize_unpromised(&step.unpromised)?,
        from_cache: step.from_cache,
        empty_commit: step.empty_commit,
    })
}

fn normalize_open(open: &[OpenCase]) -> Result<Vec<Hash>> {
    if open.len() > MAX_OPEN {
        return Err(limit("open set", MAX_OPEN));
    }
    let mut ids: Vec<Hash> = open.iter().map(|c| c.pending_id).collect();
    ids.sort();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::invalid("open set lists one pending id twice"));
    }
    Ok(ids)
}

fn normalize_releases(rows: &[Release]) -> Result<Vec<(Hash, i64)>> {
    if rows.len() > MAX_RELEASES {
        return Err(limit("releases", MAX_RELEASES));
    }
    let mut out: Vec<(Hash, i64)> = rows.iter().map(|r| (r.pending_id, r.released_ms)).collect();
    out.sort();
    if out.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::invalid("release list lists one pending id twice"));
    }
    Ok(out)
}

fn normalize_bad(rows: &[BadFile]) -> Result<Vec<BadNorm>> {
    if rows.len() > MAX_BAD {
        return Err(limit("bad files", MAX_BAD));
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_token(&row.path, MAX_PATH, "bad file path")?;
        out.push(BadNorm {
            path: row.path.clone(),
            placeholder: row.placeholder,
            still_bad: row.still_bad,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    if out.windows(2).any(|w| w[0].path == w[1].path) {
        return Err(Error::invalid("bad file path is listed twice"));
    }
    Ok(out)
}

fn normalize_unpromised(u: &Unpromised) -> Result<UnpromisedNorm> {
    if u.diagnostics.len() > MAX_DIAG {
        return Err(limit("diagnostics", MAX_DIAG));
    }
    let mut diagnostics = Vec::with_capacity(u.diagnostics.len());
    for blob in &u.diagnostics {
        if blob.len() > MAX_DIAG_BYTES {
            return Err(limit("diagnostic", MAX_DIAG_BYTES));
        }
        diagnostics.push(blob.clone());
    }
    diagnostics.sort();
    Ok(UnpromisedNorm {
        commit_hash: u.commit_hash,
        replay_id: u.replay_id,
        files_root: u.files_root,
        diagnostics,
        named_refs: normalize_refs(&u.named_refs, "named ref")?,
        checkpoints: normalize_refs(&u.checkpoints, "checkpoint")?,
    })
}

fn normalize_refs(rows: &[(Vec<u8>, Hash)], what: &'static str) -> Result<Vec<(Vec<u8>, Hash)>> {
    if rows.len() > MAX_REFS {
        return Err(limit(what, MAX_REFS));
    }
    let mut out = Vec::with_capacity(rows.len());
    for (name, hash) in rows {
        check_token(name, MAX_REF_NAME, what)?;
        out.push((name.clone(), *hash));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    if out.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::invalid(what));
    }
    Ok(out)
}

struct BuiltTarget {
    planned: PlannedTarget,
    original: Vec<OriginalField>,
}

fn normalize_targets(rows: &[PurgeTarget], span: u64) -> Result<Vec<BuiltTarget>> {
    if rows.is_empty() {
        return Err(Error::invalid("purge plan has no target"));
    }
    if rows.len() > MAX_TARGETS {
        return Err(limit("purge targets", MAX_TARGETS));
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_token(row.table.as_bytes(), MAX_NAME, "target table")?;
        check_token(row.id.as_bytes(), MAX_ID, "target id")?;
        if row.masked.len() > MAX_FIELDS {
            return Err(limit("masked fields", MAX_FIELDS));
        }
        if row.touches.len() > MAX_TOUCHES {
            return Err(limit("target touches", MAX_TOUCHES));
        }
        let mut touches = row.touches.clone();
        touches.sort_unstable();
        touches.dedup();
        if touches.iter().any(|s| *s >= span) {
            return Err(Error::invalid("target touches a step that was not replayed"));
        }
        let mut masked = Vec::with_capacity(row.masked.len());
        for field in &row.masked {
            check_token(field.name.as_bytes(), MAX_NAME, "masked field name")?;
            masked.push(MaskedField {
                name: field.name.clone(),
                commitment: field.commitment,
            });
        }
        let mut names: Vec<&str> = masked.iter().map(|f| f.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(Error::invalid("masked field name is listed twice"));
        }
        let mut original = Vec::with_capacity(row.original.len());
        for field in &row.original {
            check_token(field.name.as_bytes(), MAX_NAME, "original field name")?;
            if field.value.len() > MAX_ORIGINAL {
                return Err(limit("original field value", MAX_ORIGINAL));
            }
            original.push(field.clone());
        }
        out.push(BuiltTarget {
            planned: PlannedTarget {
                table: row.table.clone(),
                id: row.id.clone(),
                record_hash: row.record_hash,
                scope: row.scope,
                touches,
                masked,
            },
            original,
        });
    }
    out.sort_by(|a, b| {
        (&a.planned.table, &a.planned.id, &a.planned.record_hash).cmp(&(
            &b.planned.table,
            &b.planned.id,
            &b.planned.record_hash,
        ))
    });
    if out.windows(2).any(|w| {
        w[0].planned.table == w[1].planned.table
            && w[0].planned.id == w[1].planned.id
            && w[0].planned.record_hash == w[1].planned.record_hash
    }) {
        return Err(Error::invalid("target is listed twice"));
    }
    Ok(out)
}

fn normalize_interactions(rows: &[Interaction], targets: &[PlannedTarget], span: u64) -> Result<Vec<Interaction>> {
    if rows.len() > MAX_INTERACTIONS {
        return Err(limit("interactions", MAX_INTERACTIONS));
    }
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        check_token(row.table.as_bytes(), MAX_NAME, "interaction table")?;
        check_token(row.id.as_bytes(), MAX_ID, "interaction id")?;
        if row.step >= span {
            return Err(Error::invalid("interaction names a step that was not replayed"));
        }
        let known = targets
            .iter()
            .any(|t| t.table == row.table && t.id == row.id && t.record_hash == row.record_hash);
        if !known {
            return Err(Error::invalid("interaction names no target"));
        }
        out.push(row.clone());
    }
    out.sort_by(|a, b| {
        (&a.table, &a.id, &a.record_hash, a.step, &a.pending_id, a.effect).cmp(&(
            &b.table,
            &b.id,
            &b.record_hash,
            b.step,
            &b.pending_id,
            b.effect,
        ))
    });
    if out.windows(2).any(|w| w[0] == w[1]) {
        return Err(Error::invalid("interaction is listed twice"));
    }
    Ok(out)
}

struct Outcome {
    class: PlanClass,
    historical: Vec<CaseDiff>,
    first: Option<FirstDiff>,
}

fn classify(before: &[NormStep], after: &[NormStep], targets: &[PlannedTarget]) -> Outcome {
    let n = before.len().min(after.len());
    let same_len = before.len() == after.len();
    let mut historical = Vec::new();
    for i in 0..n {
        let current = same_len && i + 1 == n;
        if let Some(field) = hard(&before[i], &after[i], current) {
            sort_history(&mut historical);
            return Outcome {
                class: PlanClass::Refuse,
                historical,
                first: Some(first_diff(i as u64, field, targets)),
            };
        }
        push_history(&mut historical, &before[i], &after[i], targets);
    }
    sort_history(&mut historical);
    if !same_len || n == 0 {
        return Outcome {
            class: PlanClass::Refuse,
            historical,
            first: Some(first_diff(n as u64, DiffField::StepCount, targets)),
        };
    }
    if historical.is_empty() {
        Outcome {
            class: PlanClass::Same,
            historical,
            first: None,
        }
    } else {
        Outcome {
            class: PlanClass::HistoryNeedsOwner,
            historical,
            first: None,
        }
    }
}

/// Pending-id set equality. The length alone is not the open set.
fn open_differs(a: &[Hash], b: &[Hash]) -> bool {
    a != b
}

fn hard(a: &NormStep, b: &NormStep, current: bool) -> Option<DiffField> {
    if a.parents != b.parents {
        return Some(DiffField::ParentOrder);
    }
    if a.committer_ms != b.committer_ms {
        return Some(DiffField::CommitterTime);
    }
    if !bad_same(&a.bad, &b.bad) {
        return Some(DiffField::BadFile);
    }
    if a.engine_ms != b.engine_ms {
        return Some(DiffField::EngineTime);
    }
    if a.db_root != b.db_root {
        return Some(DiffField::DbRoot);
    }
    if a.grade_root != b.grade_root {
        return Some(DiffField::GradeRoot);
    }
    if a.state_hash != b.state_hash {
        return Some(DiffField::StateHash);
    }
    if a.session != b.session {
        return Some(DiffField::Session);
    }
    if a.attribution != b.attribution {
        return Some(DiffField::Attribution);
    }
    if current && open_differs(&a.open, &b.open) {
        return Some(DiffField::CurrentOpen);
    }
    None
}

fn bad_same(a: &[BadNorm], b: &[BadNorm]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| x.path == y.path && x.placeholder == y.placeholder && x.still_bad && y.still_bad)
}

fn first_diff(step: u64, field: DiffField, targets: &[PlannedTarget]) -> FirstDiff {
    let (scope, target) = blame(targets, step);
    FirstDiff {
        step,
        field,
        scope,
        target,
    }
}

fn blame(targets: &[PlannedTarget], step: u64) -> (Option<TargetScope>, Option<TargetKey>) {
    let mut touching = targets.iter().filter(|t| t.touches.binary_search(&step).is_ok());
    let Some(first) = touching.next() else {
        return (None, None);
    };
    let chosen = if first.scope == TargetScope::InPromise {
        touching.find(|t| t.scope != TargetScope::InPromise).unwrap_or(first)
    } else {
        first
    };
    (Some(chosen.scope), Some(chosen.key()))
}

fn push_history(out: &mut Vec<CaseDiff>, a: &NormStep, b: &NormStep, targets: &[PlannedTarget]) {
    let (scope, target) = blame(targets, a.index);
    if open_differs(&a.open, &b.open) {
        for id in only_left(&a.open, &b.open) {
            out.push(case(a.index, id, CaseKind::OnlyBefore, scope, target.clone()));
        }
        for id in only_left(&b.open, &a.open) {
            out.push(case(a.index, id, CaseKind::OnlyAfter, scope, target.clone()));
        }
    }
    let left: BTreeMap<Hash, i64> = a.releases.iter().copied().collect();
    let right: BTreeMap<Hash, i64> = b.releases.iter().copied().collect();
    let mut ids: Vec<Hash> = left.keys().copied().chain(right.keys().copied()).collect();
    ids.sort();
    ids.dedup();
    for id in ids {
        let before = left.get(&id).copied();
        let after = right.get(&id).copied();
        if before != after {
            out.push(case(a.index, id, CaseKind::Release { before, after }, scope, target.clone()));
        }
    }
}

fn case(step: u64, pending_id: Hash, kind: CaseKind, scope: Option<TargetScope>, target: Option<TargetKey>) -> CaseDiff {
    CaseDiff {
        step,
        pending_id,
        kind,
        scope,
        target,
    }
}

fn only_left(a: &[Hash], b: &[Hash]) -> Vec<Hash> {
    a.iter().copied().filter(|id| b.binary_search(id).is_err()).collect()
}

fn sort_history(rows: &mut [CaseDiff]) {
    rows.sort_by(|a, b| (a.step, &a.pending_id, a.kind.code()).cmp(&(b.step, &b.pending_id, b.kind.code())));
}

fn unpromised_diffs(before: &[NormStep], after: &[NormStep]) -> Vec<UnpromisedDiff> {
    let n = before.len().min(after.len());
    let mut out = Vec::new();
    for i in 0..n {
        let step = i as u64;
        let a = &before[i].unpromised;
        let b = &after[i].unpromised;
        if a.commit_hash != b.commit_hash {
            out.push(UnpromisedDiff::CommitHash {
                step,
                before: a.commit_hash,
                after: b.commit_hash,
            });
        }
        if a.replay_id != b.replay_id {
            out.push(UnpromisedDiff::ReplayId {
                step,
                before: a.replay_id,
                after: b.replay_id,
            });
        }
        if a.files_root != b.files_root {
            out.push(UnpromisedDiff::FilesRoot {
                step,
                before: a.files_root,
                after: b.files_root,
            });
        }
        if a.diagnostics != b.diagnostics {
            out.push(UnpromisedDiff::Diagnostics {
                step,
                before: a.diagnostics.clone(),
                after: b.diagnostics.clone(),
            });
        }
        if a.named_refs != b.named_refs {
            out.push(UnpromisedDiff::NamedRefs {
                step,
                before: a.named_refs.clone(),
                after: b.named_refs.clone(),
            });
        }
        if a.checkpoints != b.checkpoints {
            out.push(UnpromisedDiff::Checkpoints {
                step,
                before: a.checkpoints.clone(),
                after: b.checkpoints.clone(),
            });
        }
    }
    out
}

/// Every variable-length text the canonical bytes carry verbatim.
fn echo_texts(
    pin: &[u8],
    before: &[NormStep],
    after: &[NormStep],
    targets: &[PlannedTarget],
    interactions: &[Interaction],
    unpromised: &[UnpromisedDiff],
) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![pin.to_vec()];
    for side in [before, after] {
        for step in side.iter().take(before.len().min(after.len())) {
            out.extend(step.parents.iter().cloned());
            out.extend(step.bad.iter().map(|b| b.path.clone()));
        }
    }
    for target in targets {
        out.push(target.table.as_bytes().to_vec());
        out.push(target.id.as_bytes().to_vec());
        out.extend(target.masked.iter().map(|f| f.name.as_bytes().to_vec()));
    }
    for note in interactions {
        out.push(note.table.as_bytes().to_vec());
        out.push(note.id.as_bytes().to_vec());
    }
    for diff in unpromised {
        match diff {
            UnpromisedDiff::Diagnostics { before, after, .. } => {
                out.extend(before.iter().cloned());
                out.extend(after.iter().cloned());
            }
            UnpromisedDiff::NamedRefs { before, after, .. } | UnpromisedDiff::Checkpoints { before, after, .. } => {
                out.extend(before.iter().chain(after).map(|(name, _)| name.clone()));
            }
            UnpromisedDiff::CommitHash { .. } | UnpromisedDiff::ReplayId { .. } | UnpromisedDiff::FilesRoot { .. } => {}
        }
    }
    out
}

fn withhold(echo: &[Vec<u8>], canonical: &[u8], originals: &[Vec<OriginalField>]) -> Result<()> {
    for group in originals {
        for field in group {
            if !field.value.is_empty() && echo.iter().any(|text| contains_bytes(text, &field.value)) {
                return Err(Error::invalid("plan echoed a masked value"));
            }
            if nonce_leaks(canonical, &field.nonce) {
                return Err(Error::invalid("plan echoed a masked nonce"));
            }
        }
    }
    Ok(())
}

fn withheld_len(original: &[OriginalField]) -> usize {
    original.iter().map(|field| field.value.len().saturating_add(field.nonce.len())).sum()
}

#[allow(clippy::too_many_arguments)]
fn encode(
    input: &CompareInput,
    before: &[NormStep],
    after: &[NormStep],
    targets: &[PlannedTarget],
    originals: &[Vec<OriginalField>],
    interactions: &[Interaction],
    outcome: &Outcome,
    unpromised: &[UnpromisedDiff],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(FORMAT_VERSION);
    put_raw(&mut out, &input.pin);
    put_leb(&mut out, before.len() as u64);
    put_leb(&mut out, after.len() as u64);
    let n = before.len().min(after.len());
    put_leb(&mut out, n as u64);
    for i in 0..n {
        encode_step(&mut out, &before[i], &after[i]);
    }
    put_leb(&mut out, targets.len() as u64);
    for (target, original) in targets.iter().zip(originals) {
        encode_target(&mut out, target, original);
    }
    put_leb(&mut out, interactions.len() as u64);
    for note in interactions {
        encode_interaction(&mut out, note);
    }
    out.push(outcome.class.code());
    put_leb(&mut out, outcome.historical.len() as u64);
    for diff in &outcome.historical {
        encode_case(&mut out, diff);
    }
    match &outcome.first {
        None => out.push(0),
        Some(diff) => {
            out.push(1);
            encode_first(&mut out, diff);
        }
    }
    put_leb(&mut out, unpromised.len() as u64);
    for diff in unpromised {
        encode_unpromised(&mut out, diff);
    }
    out
}

fn encode_step(out: &mut Vec<u8>, a: &NormStep, b: &NormStep) {
    put_leb(out, a.index);
    put_i64(out, a.committer_ms);
    put_i64(out, b.committer_ms);
    put_parents(out, &a.parents);
    put_parents(out, &b.parents);
    put_i64(out, a.engine_ms);
    put_i64(out, b.engine_ms);
    put_hash(out, &a.db_root);
    put_hash(out, &b.db_root);
    put_hash(out, &a.grade_root);
    put_hash(out, &b.grade_root);
    put_hash(out, &a.state_hash);
    put_hash(out, &b.state_hash);
    put_hash(out, &a.session);
    put_hash(out, &b.session);
    put_hash(out, &a.attribution);
    put_hash(out, &b.attribution);
    put_ids(out, &a.open);
    put_ids(out, &b.open);
    put_releases(out, &a.releases);
    put_releases(out, &b.releases);
    put_bad(out, &a.bad);
    put_bad(out, &b.bad);
    out.push(u8::from(a.from_cache));
    out.push(u8::from(b.from_cache));
    out.push(u8::from(a.empty_commit));
    out.push(u8::from(b.empty_commit));
}

fn encode_target(out: &mut Vec<u8>, target: &PlannedTarget, original: &[OriginalField]) {
    // Sizes are counted so a later edit cannot drop the originals on the floor
    // unnoticed. The bytes themselves stay out of `out`.
    out.reserve(withheld_len(original));
    put_str(out, &target.table);
    put_str(out, &target.id);
    put_hash(out, &target.record_hash);
    out.push(target.scope.code());
    put_leb(out, target.touches.len() as u64);
    for step in &target.touches {
        put_leb(out, *step);
    }
    put_leb(out, target.masked.len() as u64);
    for field in &target.masked {
        put_str(out, &field.name);
        put_hash(out, &field.commitment);
    }
}

fn encode_interaction(out: &mut Vec<u8>, note: &Interaction) {
    put_str(out, &note.table);
    put_str(out, &note.id);
    put_hash(out, &note.record_hash);
    put_leb(out, note.step);
    put_hash(out, &note.pending_id);
    out.push(note.effect.code());
}

fn encode_case(out: &mut Vec<u8>, diff: &CaseDiff) {
    put_leb(out, diff.step);
    put_hash(out, &diff.pending_id);
    out.push(diff.kind.code());
    if let CaseKind::Release { before, after } = diff.kind {
        put_opt_i64(out, before);
        put_opt_i64(out, after);
    }
    put_opt_scope(out, diff.scope);
    put_opt_key(out, diff.target.as_ref());
}

fn encode_first(out: &mut Vec<u8>, diff: &FirstDiff) {
    put_leb(out, diff.step);
    out.push(diff.field.code());
    put_opt_scope(out, diff.scope);
    put_opt_key(out, diff.target.as_ref());
}

fn encode_unpromised(out: &mut Vec<u8>, diff: &UnpromisedDiff) {
    put_leb(out, diff.step());
    out.push(diff.code());
    match diff {
        UnpromisedDiff::CommitHash { before, after, .. }
        | UnpromisedDiff::ReplayId { before, after, .. }
        | UnpromisedDiff::FilesRoot { before, after, .. } => {
            put_hash(out, before);
            put_hash(out, after);
        }
        UnpromisedDiff::Diagnostics { before, after, .. } => {
            put_blobs(out, before);
            put_blobs(out, after);
        }
        UnpromisedDiff::NamedRefs { before, after, .. } | UnpromisedDiff::Checkpoints { before, after, .. } => {
            put_refs(out, before);
            put_refs(out, after);
        }
    }
}

fn put_leb(out: &mut Vec<u8>, n: u64) {
    varint::encode_u64(n, out);
}

fn put_raw(out: &mut Vec<u8>, bytes: &[u8]) {
    put_leb(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn put_str(out: &mut Vec<u8>, text: &str) {
    put_raw(out, text.as_bytes());
}

fn put_hash(out: &mut Vec<u8>, hash: &Hash) {
    out.extend_from_slice(&hash.0);
}

fn put_i64(out: &mut Vec<u8>, n: i64) {
    out.extend_from_slice(&n.to_be_bytes());
}

fn put_opt_i64(out: &mut Vec<u8>, n: Option<i64>) {
    match n {
        Some(v) => {
            out.push(1);
            put_i64(out, v);
        }
        None => out.push(0),
    }
}

fn put_parents(out: &mut Vec<u8>, parents: &[Vec<u8>]) {
    put_leb(out, parents.len() as u64);
    for key in parents {
        put_raw(out, key);
    }
}

fn put_ids(out: &mut Vec<u8>, ids: &[Hash]) {
    put_leb(out, ids.len() as u64);
    for id in ids {
        put_hash(out, id);
    }
}

fn put_releases(out: &mut Vec<u8>, rows: &[(Hash, i64)]) {
    put_leb(out, rows.len() as u64);
    for (id, ms) in rows {
        put_hash(out, id);
        put_i64(out, *ms);
    }
}

fn put_bad(out: &mut Vec<u8>, rows: &[BadNorm]) {
    put_leb(out, rows.len() as u64);
    for row in rows {
        put_raw(out, &row.path);
        put_hash(out, &row.placeholder);
        out.push(u8::from(row.still_bad));
    }
}

fn put_blobs(out: &mut Vec<u8>, rows: &[Vec<u8>]) {
    put_leb(out, rows.len() as u64);
    for row in rows {
        put_raw(out, row);
    }
}

fn put_refs(out: &mut Vec<u8>, rows: &[(Vec<u8>, Hash)]) {
    put_leb(out, rows.len() as u64);
    for (name, hash) in rows {
        put_raw(out, name);
        put_hash(out, hash);
    }
}

fn put_opt_scope(out: &mut Vec<u8>, scope: Option<TargetScope>) {
    match scope {
        Some(s) => {
            out.push(1);
            out.push(s.code());
        }
        None => out.push(0),
    }
}

fn put_opt_key(out: &mut Vec<u8>, key: Option<&TargetKey>) {
    match key {
        Some(k) => {
            out.push(1);
            put_str(out, &k.table);
            put_str(out, &k.id);
            put_hash(out, &k.record_hash);
        }
        None => out.push(0),
    }
}

/// Returns `true` if `hay` contains `nonce` in any supported encoding:
/// raw 16 bytes, contiguous or separated/UUID ASCII hex (any case, optional
/// `0x`/`0X` prefix per value or per byte), or standard / URL-safe Base64
/// (padded, unpadded, or `b64:`-prefixed).
pub(crate) fn nonce_leaks(hay: &[u8], nonce: &[u8; 16]) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hex = [0u8; 32];
    for (pair, byte) in hex.chunks_exact_mut(2).zip(nonce) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    if contains_bytes(hay, nonce)
        || contains_ascii_case_insensitive(hay, &hex)
        || contains_separated_hex(hay, nonce, &hex)
    {
        return true;
    }
    // 16 bytes encode to 22 base64 payload characters followed by "==".
    // Matching the 22-character payload catches padded, unpadded, and
    // `b64:`-prefixed forms for both standard and URL-safe alphabets.
    let std_b64 = crate::base64::encode(nonce);
    let std_payload = &std_b64.as_bytes()[..22];
    if contains_bytes(hay, std_payload) {
        return true;
    }
    let mut url_payload = [0u8; 22];
    for (dst, &src) in url_payload.iter_mut().zip(std_payload) {
        *dst = match src {
            b'+' => b'-',
            b'/' => b'_',
            other => other,
        };
    }
    contains_bytes(hay, &url_payload)
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_case_insensitive(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && hay.len() >= needle.len()
        && hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// Hex written with any separators: every hex digit of `hay` in order,
/// with `0x`/`0X` prefixes dropped, must not contain the nonce's 32 digits,
/// and no 16 consecutive hex runs of one or two digits each (bytes written
/// without zero padding, such as `0x5`) may spell the nonce. A random
/// 128-bit nonce makes an accidental match negligible.
fn contains_separated_hex(hay: &[u8], nonce: &[u8; 16], hex: &[u8; 32]) -> bool {
    let mut digits = Vec::with_capacity(hay.len());
    let mut runs: Vec<Vec<u8>> = Vec::new();
    let mut run: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < hay.len() {
        let c = hay[i];
        let prefix = c == b'0'
            && run.is_empty()
            && i + 2 < hay.len()
            && matches!(hay[i + 1], b'x' | b'X')
            && hay[i + 2].is_ascii_hexdigit();
        if prefix {
            i += 2;
            continue;
        }
        if c.is_ascii_hexdigit() {
            let lower = c.to_ascii_lowercase();
            digits.push(lower);
            run.push(lower);
        } else if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
        i += 1;
    }
    if !run.is_empty() {
        runs.push(run);
    }
    if contains_bytes(&digits, hex) {
        return true;
    }
    // One byte as one or two digits. The first and last runs of a match may
    // touch other hex-looking bytes of the surrounding text, so they only
    // have to end (first) or start (last) with the byte.
    let forms = |b: u8| -> ([u8; 2], Option<u8>) {
        const H: &[u8; 16] = b"0123456789abcdef";
        let two = [H[usize::from(b >> 4)], H[usize::from(b & 15)]];
        (two, if b < 16 { Some(H[usize::from(b)]) } else { None })
    };
    let exact = |d: &[u8], b: u8| {
        let (two, one) = forms(b);
        d == two || one.is_some_and(|o| d == [o])
    };
    let ends = |d: &[u8], b: u8| {
        let (two, one) = forms(b);
        d.ends_with(&two) || one.is_some_and(|o| d.ends_with(&[o]))
    };
    let starts = |d: &[u8], b: u8| {
        let (two, one) = forms(b);
        d.starts_with(&two) || one.is_some_and(|o| d.starts_with(&[o]))
    };
    runs.windows(16).any(|w| {
        ends(&w[0], nonce[0])
            && w[1..15].iter().zip(&nonce[1..15]).all(|(d, b)| exact(d, *b))
            && starts(&w[15], nonce[15])
    })
}

fn key_has(key: &Option<TargetKey>, needle: &[u8]) -> bool {
    key.as_ref().is_some_and(|k| contains_bytes(k.table.as_bytes(), needle) || contains_bytes(k.id.as_bytes(), needle))
}

fn unpromised_has(diff: &UnpromisedDiff, needle: &[u8]) -> bool {
    match diff {
        UnpromisedDiff::Diagnostics { before, after, .. } => {
            before.iter().any(|b| contains_bytes(b, needle)) || after.iter().any(|b| contains_bytes(b, needle))
        }
        UnpromisedDiff::NamedRefs { before, after, .. } | UnpromisedDiff::Checkpoints { before, after, .. } => {
            ref_has(before, needle) || ref_has(after, needle)
        }
        UnpromisedDiff::CommitHash { .. } | UnpromisedDiff::ReplayId { .. } | UnpromisedDiff::FilesRoot { .. } => false,
    }
}

fn ref_has(rows: &[(Vec<u8>, Hash)], needle: &[u8]) -> bool {
    rows.iter().any(|(name, _)| contains_bytes(name, needle))
}
