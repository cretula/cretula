// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git purge plan: locate a difference per target or interaction group.
//!
//! This is the pure part on top of [`crate::purge_plan`]. It reads no
//! Git and replays nothing. The caller replays the live chain once, replays the
//! overlay once with every target masked (the full run), and, when there is
//! more than one target, replays the overlay once per target with only that
//! target masked (the solo runs). Targets that share a pending case in an
//! interaction may also get one extra replay per interaction group. This
//! module compares those chains and says where a difference comes from.
//!
//! Register this module from `src/lib.rs` (not feature-gated):
//!
//! ```text
//! /// Locate a Git purge plan difference per target group.
//! pub mod purge_git;
//! ```
//!
//! # Rules
//!
//! * The full run decides first. A solo or group run can only make the answer worse.
//! * The final class is the worst class over the full run, every solo, and every
//!   group. A full run that looks cleaner than one of them is reported as
//!   `cancelled`: two targets that offset each other's effect are not a guarantee.
//! * With more than one target, every target gets its own solo run, whether or
//!   not an interaction ties it to another target. A group run never replaces a
//!   solo run; it only helps say which targets act together.
//! * [`required_solos`] says which solo runs the caller must supply. It is empty
//!   for one target, because the full run is then the only run.
//!   [`interaction_groups`] says which group runs may be supplied.
//! * The first difference is the lowest step over every run. Ties go to the
//!   full run, then to a solo, then to a group, each by index.
//! * After every comparison succeeds, every target's original value and nonce
//!   is searched for in every run and in the located bytes. A hit is an error.
//! * Timing is recorded and kept out of the canonical bytes and the hash.
//!
//! # From Git (feature `store`)
//!
//! [`preview`] produces those chains itself from a fixed source
//! ([`FixedSource`]: the full pinned commit id, the trusted genesis, the
//! formal step rule, one replay time). Every run is a cold replay from the Git
//! root into a new memory store, observed step by step
//! (`replay::observe_cold_git`); nothing with an original value is written
//! to disk. The live run reads Git as it is. Each other run reads it
//! through an overlay that replaces, tree by tree, only the addressed
//! record blocks with their standard masked blocks ([`Replacement::Block`])
//! and bad files with [`BAD_PLACEHOLDER`] ([`Replacement::BadFile`]); every
//! other file and `trust/` stay as they are. A step's changes in the
//! overlay come from the two overlay trees around it, so a file the Git
//! commit left alone but whose replacement differs from the step before is
//! still a change. Each step is projected ([`project`]) from what that step
//! left: its engine commit, its grade ([`crate::replay::ObservedGrade`],
//! never the commit's level roots), its whole open set and release times,
//! its bad files. A step whose grade is unknown refuses the whole
//! comparison. The result carries the fixed source, the
//! replacement material ([`GitPreview::edits_hash`]), and the located plan.

use std::collections::BTreeMap;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::hash::sha256::Sha256;
use crate::purge_plan::{
    CompareInput, FirstDiff, GitPurgePlan, OriginalField, PlanClass, PurgeTarget, TargetKey, compare,
};
use crate::varint;

#[cfg(feature = "store")]
pub use cold::{
    BAD_PLACEHOLDER, BoundGitPlan, ColdStep, CoveredGitPreview, DeliveryError, EDITS_DOMAIN, EDITS_FORMAT,
    EditMaterial, FixedSource, GitBinding, GitDiagnostic, GitPreview, GitPurgePreview, KeepLocation, OFFLINE_FILENAME, PreviewRequest,
    Replacement, TargetEdit, bad_placeholder, cold_steps, hex_parent_key, overlay_steps, preview, preview_covered, preview_purge_git, project,
};
#[cfg(all(feature = "store", feature = "raw"))]
pub use cold::{BoundLocal, preview_bound, preview_purge_git_fixture};

/// Domain of [`LocatedPlan::hash`]: `SHA256(DOMAIN || canonical)`.
pub const DOMAIN: &[u8] = b"cretula/v1/git-purge-located\0";
/// First byte of [`LocatedPlan::canonical`].
pub const FORMAT_VERSION: u8 = 2;

/// One replay of the overlay with only `members` masked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupReplay {
    /// The masked targets, in any order. One target for a solo run.
    pub members: Vec<TargetKey>,
    /// Rewritten chain of this overlay, oldest first.
    pub after: Vec<crate::purge_plan::ReplayStep>,
    /// Wall time the caller spent replaying this overlay, in nanoseconds.
    pub elapsed_ns: u64,
}

/// The full run, the solo runs, and the optional group runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocateInput {
    /// Live chain, the full overlay chain, every target, every interaction.
    pub full: CompareInput,
    /// Wall time of the live replay, in nanoseconds.
    pub before_ns: u64,
    /// Wall time of the full overlay replay, in nanoseconds.
    pub full_after_ns: u64,
    /// Exactly one replay per target, as [`required_solos`] lists them, in any
    /// order. Empty for one target.
    pub solos: Vec<GroupReplay>,
    /// Any of the replays [`interaction_groups`] lists, each at most once.
    pub groups: Vec<GroupReplay>,
}

/// Where a first difference was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The full run.
    Full,
    /// The solo run at this index of [`LocatedPlan::solos`].
    Solo(usize),
    /// The group run at this index of [`LocatedPlan::groups`].
    Group(usize),
}

/// The lowest differing step over every run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatedFirst {
    /// Which run found it.
    pub source: Source,
    /// The step, field, and target.
    pub diff: FirstDiff,
}

/// One solo or group run and its comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupResult {
    /// Members, sorted by table, id, record hash.
    pub members: Vec<TargetKey>,
    /// These members alone against the live chain.
    pub plan: GitPurgePlan,
}

/// Wall time of the replays. Kept out of the canonical bytes and the hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayTiming {
    /// Live replay.
    pub before_ns: u64,
    /// Full overlay replay.
    pub full_after_ns: u64,
    /// Solo overlay replays, in the order of [`LocatedPlan::solos`].
    pub solo_after_ns: Vec<u64>,
    /// Group overlay replays, in the order of [`LocatedPlan::groups`].
    pub group_after_ns: Vec<u64>,
}

impl ReplayTiming {
    /// Sum of every replay, saturating.
    #[must_use]
    pub fn total_ns(&self) -> u64 {
        self.solo_after_ns
            .iter()
            .chain(&self.group_after_ns)
            .fold(self.before_ns.saturating_add(self.full_after_ns), |sum, n| sum.saturating_add(*n))
    }
}

/// The located plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocatedPlan {
    /// Worst class over the full run, every solo, and every group.
    pub class: PlanClass,
    /// All targets together against the live chain.
    pub full: GitPurgePlan,
    /// One run per target, sorted by member. Empty for one target.
    pub solos: Vec<GroupResult>,
    /// Interaction group runs, sorted by first member.
    pub groups: Vec<GroupResult>,
    /// The full run was better than a solo or a group: effects offset each other.
    pub cancelled: bool,
    /// Lowest differing step. `None` unless the class is [`PlanClass::Refuse`].
    pub first: Option<LocatedFirst>,
    /// Targets named by a solo or group that is not [`PlanClass::Same`], sorted.
    pub culprits: Vec<TargetKey>,
    /// Replay wall times.
    pub timing: ReplayTiming,
    canonical: Vec<u8>,
    hash: Hash,
}

impl LocatedPlan {
    /// `SHA256(DOMAIN || canonical)`.
    #[must_use]
    pub fn hash(&self) -> Hash {
        self.hash
    }

    /// Canonical bytes, version [`FORMAT_VERSION`]. Timing is not in them.
    #[must_use]
    pub fn canonical(&self) -> &[u8] {
        &self.canonical
    }

    /// A rewrite plan may be issued only when every run is [`PlanClass::Same`].
    #[must_use]
    pub fn issues_rewrite(&self) -> bool {
        matches!(self.class, PlanClass::Same)
    }

    /// The class is bad only when targets are masked together: every target
    /// and every group alone is fine.
    #[must_use]
    pub fn joint_only(&self) -> bool {
        self.class != PlanClass::Same && !self.solos.is_empty() && self.culprits.is_empty()
    }

    /// Whether `bytes` occurs in the canonical bytes or in any text a run retains.
    #[must_use]
    pub fn contains_plaintext(&self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        contains_bytes(&self.canonical, bytes)
            || self.full.contains_plaintext(bytes)
            || self.solos.iter().chain(&self.groups).any(|g| {
                g.plan.contains_plaintext(bytes)
                    || g.members.iter().any(|m| contains_bytes(m.table.as_bytes(), bytes) || contains_bytes(m.id.as_bytes(), bytes))
            })
    }
}

fn keys_of(input: &CompareInput) -> Result<Vec<TargetKey>> {
    let mut keys: Vec<TargetKey> = input
        .targets
        .iter()
        .map(|t| TargetKey {
            table: t.table.clone(),
            id: t.id.clone(),
            record_hash: t.record_hash,
        })
        .collect();
    keys.sort_by(key_order);
    if keys.windows(2).any(|w| key_order(&w[0], &w[1]).is_eq()) {
        return Err(Error::invalid("target is listed twice"));
    }
    Ok(keys)
}

/// The solo runs the caller must supply: one per target, sorted. Empty for one
/// target (the full run is then the only run).
///
/// # Errors
///
/// [`Error::Invalid`] when a target is listed twice.
pub fn required_solos(input: &CompareInput) -> Result<Vec<TargetKey>> {
    let keys = keys_of(input)?;
    Ok(if keys.len() < 2 { Vec::new() } else { keys })
}

/// The group runs the caller may supply: targets that share a pending case in
/// an interaction are one group. Groups of one target and the group that holds
/// every target are not listed (a solo and the full run already are those).
///
/// # Errors
///
/// [`Error::Invalid`] when a target is listed twice or an interaction names no target.
pub fn interaction_groups(input: &CompareInput) -> Result<Vec<Vec<TargetKey>>> {
    let keys = keys_of(input)?;
    let mut parent: Vec<usize> = (0..keys.len()).collect();
    let mut first_seen: BTreeMap<Hash, usize> = BTreeMap::new();
    for note in &input.interactions {
        let probe = TargetKey {
            table: note.table.clone(),
            id: note.id.clone(),
            record_hash: note.record_hash,
        };
        let Ok(at) = keys.binary_search_by(|k| key_order(k, &probe)) else {
            return Err(Error::invalid("interaction names no target"));
        };
        match first_seen.get(&note.pending_id) {
            Some(&other) => union(&mut parent, at, other),
            None => {
                first_seen.insert(note.pending_id, at);
            }
        }
    }
    let mut by_root: BTreeMap<usize, Vec<TargetKey>> = BTreeMap::new();
    for (i, key) in keys.iter().enumerate() {
        let root = find(&mut parent, i);
        by_root.entry(root).or_default().push(key.clone());
    }
    let mut groups: Vec<Vec<TargetKey>> = by_root
        .into_values()
        .filter(|g| g.len() >= 2 && g.len() < keys.len())
        .collect();
    groups.sort_by(|a, b| key_order(&a[0], &b[0]));
    Ok(groups)
}

/// Compare the full run first, then each solo and each group, and locate the difference.
///
/// # Errors
///
/// Whatever [`compare`] returns for any run, [`Error::Invalid`] when `solos`
/// is not exactly [`required_solos`] or `groups` is not a subset of
/// [`interaction_groups`], and [`Error::Invalid`] when any target's original
/// value or nonce shows up in any run or in the located bytes.
pub fn locate(input: &LocateInput) -> Result<LocatedPlan> {
    let full = compare(&input.full)?;
    let required: Vec<Vec<TargetKey>> = required_solos(&input.full)?.into_iter().map(|k| vec![k]).collect();
    let allowed = interaction_groups(&input.full)?;
    let solo_runs = match_exact(&required, &input.solos)?;
    let group_runs = match_subset(&allowed, &input.groups)?;
    let solos = run_all(&input.full, &solo_runs)?;
    let groups = run_all(&input.full, &group_runs)?;
    let worst = solos.iter().chain(&groups).map(|g| rank(g.plan.class)).max();
    let class = solos.iter().chain(&groups).fold(full.class, |w, g| worse(w, g.plan.class));
    let cancelled = worst.is_some_and(|w| rank(full.class) < w);
    let first = lowest_first(&full, &solos, &groups);
    let mut culprits: Vec<TargetKey> = solos
        .iter()
        .chain(&groups)
        .filter(|g| g.plan.class != PlanClass::Same)
        .flat_map(|g| g.members.iter().cloned())
        .collect();
    culprits.sort_by(key_order);
    culprits.dedup();
    let canonical = encode(&full, &solos, &groups, class, cancelled, first.as_ref(), &culprits);
    check_leaks(&input.full.targets, &full, &solos, &groups, &culprits, &canonical)?;
    let hash = located_hash(&canonical);
    Ok(LocatedPlan {
        class,
        full,
        solos,
        groups,
        cancelled,
        first,
        culprits,
        timing: ReplayTiming {
            before_ns: input.before_ns,
            full_after_ns: input.full_after_ns,
            solo_after_ns: solo_runs.iter().map(|r| r.1.elapsed_ns).collect(),
            group_after_ns: group_runs.iter().map(|r| r.1.elapsed_ns).collect(),
        },
        canonical,
        hash,
    })
}

type Matched<'a> = Vec<(Vec<TargetKey>, &'a GroupReplay)>;

fn run_all(full: &CompareInput, runs: &Matched<'_>) -> Result<Vec<GroupResult>> {
    let mut out = Vec::with_capacity(runs.len());
    for (members, replay) in runs {
        out.push(GroupResult {
            members: members.clone(),
            plan: compare(&group_input(full, members, replay))?,
        });
    }
    Ok(out)
}

/// Every target's original value and nonce, searched in every run and in the
/// located bytes. `compare` only looks for a run's own targets.
fn check_leaks(
    targets: &[PurgeTarget],
    full: &GitPurgePlan,
    solos: &[GroupResult],
    groups: &[GroupResult],
    culprits: &[TargetKey],
    canonical: &[u8],
) -> Result<()> {
    let mut key_texts: Vec<&[u8]> = Vec::new();
    for key in solos.iter().chain(groups).flat_map(|g| &g.members).chain(culprits) {
        key_texts.push(key.table.as_bytes());
        key_texts.push(key.id.as_bytes());
    }
    for target in targets {
        for field in &target.original {
            let hit = full.leaks(field)
                || solos.iter().chain(groups).any(|g| g.plan.leaks(field))
                || located_leaks(&key_texts, canonical, field);
            if hit {
                return Err(Error::invalid("a run echoed a masked value or nonce"));
            }
        }
    }
    Ok(())
}

fn located_leaks(key_texts: &[&[u8]], canonical: &[u8], field: &OriginalField) -> bool {
    (!field.value.is_empty() && key_texts.iter().any(|t| contains_bytes(t, &field.value)))
        || crate::purge_plan::nonce_leaks(canonical, &field.nonce)
}

fn key_order(a: &TargetKey, b: &TargetKey) -> std::cmp::Ordering {
    (&a.table, &a.id, &a.record_hash).cmp(&(&b.table, &b.id, &b.record_hash))
}

fn find(parent: &mut [usize], mut at: usize) -> usize {
    while parent[at] != at {
        parent[at] = parent[parent[at]];
        at = parent[at];
    }
    at
}

fn union(parent: &mut [usize], a: usize, b: usize) {
    let ra = find(parent, a);
    let rb = find(parent, b);
    if ra != rb {
        parent[ra.max(rb)] = ra.min(rb);
    }
}

fn rank(class: PlanClass) -> u8 {
    match class {
        PlanClass::Same => 0,
        PlanClass::HistoryNeedsOwner => 1,
        PlanClass::Refuse => 2,
    }
}

fn worse(a: PlanClass, b: PlanClass) -> PlanClass {
    if rank(b) > rank(a) { b } else { a }
}

const MISMATCH: &str = "replays do not match the targets";

fn sorted_replays(supplied: &[GroupReplay]) -> Result<Matched<'_>> {
    let mut sorted: Matched<'_> = Vec::with_capacity(supplied.len());
    for replay in supplied {
        if replay.members.is_empty() {
            return Err(Error::invalid("replay has no member"));
        }
        let mut members = replay.members.clone();
        members.sort_by(key_order);
        sorted.push((members, replay));
    }
    sorted.sort_by(|a, b| key_order(&a.0[0], &b.0[0]));
    Ok(sorted)
}

/// Pair every required member list with the one supplied replay that has exactly those members.
fn match_exact<'a>(required: &[Vec<TargetKey>], supplied: &'a [GroupReplay]) -> Result<Matched<'a>> {
    if supplied.len() != required.len() {
        return Err(Error::invalid(MISMATCH));
    }
    let sorted = sorted_replays(supplied)?;
    for (want, (have, _)) in required.iter().zip(&sorted) {
        if want != have {
            return Err(Error::invalid(MISMATCH));
        }
    }
    Ok(sorted)
}

/// Every supplied replay must be one of `allowed`, and none twice.
fn match_subset<'a>(allowed: &[Vec<TargetKey>], supplied: &'a [GroupReplay]) -> Result<Matched<'a>> {
    let sorted = sorted_replays(supplied)?;
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) {
        return Err(Error::invalid(MISMATCH));
    }
    if sorted.iter().any(|(have, _)| !allowed.contains(have)) {
        return Err(Error::invalid(MISMATCH));
    }
    Ok(sorted)
}

fn group_input(full: &CompareInput, members: &[TargetKey], replay: &GroupReplay) -> CompareInput {
    let has = |table: &str, id: &str, record_hash: &Hash| {
        members
            .iter()
            .any(|m| m.table == table && m.id == id && m.record_hash == *record_hash)
    };
    let targets: Vec<PurgeTarget> = full
        .targets
        .iter()
        .filter(|t| has(&t.table, &t.id, &t.record_hash))
        .cloned()
        .collect();
    let interactions = full
        .interactions
        .iter()
        .filter(|n| has(&n.table, &n.id, &n.record_hash))
        .cloned()
        .collect();
    CompareInput {
        pin: full.pin.clone(),
        before: full.before.clone(),
        after: replay.after.clone(),
        targets,
        interactions,
    }
}

fn lowest_first(full: &GitPurgePlan, solos: &[GroupResult], groups: &[GroupResult]) -> Option<LocatedFirst> {
    let mut best: Option<LocatedFirst> = full.first.clone().map(|diff| LocatedFirst {
        source: Source::Full,
        diff,
    });
    let runs = solos
        .iter()
        .enumerate()
        .map(|(i, g)| (Source::Solo(i), g))
        .chain(groups.iter().enumerate().map(|(i, g)| (Source::Group(i), g)));
    for (source, run) in runs {
        let Some(diff) = &run.plan.first else {
            continue;
        };
        if best.as_ref().is_none_or(|b| diff.step < b.diff.step) {
            best = Some(LocatedFirst {
                source,
                diff: diff.clone(),
            });
        }
    }
    best
}

fn located_hash(canonical: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(canonical);
    Hash(h.finalize())
}

fn encode(
    full: &GitPurgePlan,
    solos: &[GroupResult],
    groups: &[GroupResult],
    class: PlanClass,
    cancelled: bool,
    first: Option<&LocatedFirst>,
    culprits: &[TargetKey],
) -> Vec<u8> {
    let mut out = vec![FORMAT_VERSION];
    out.extend_from_slice(&full.hash().0);
    out.push(class.code());
    out.push(u8::from(cancelled));
    put_runs(&mut out, solos);
    put_runs(&mut out, groups);
    match first {
        None => out.push(0),
        Some(found) => {
            out.push(1);
            match found.source {
                Source::Full => out.push(0),
                Source::Solo(i) => {
                    out.push(1);
                    put_leb(&mut out, i as u64);
                }
                Source::Group(i) => {
                    out.push(2);
                    put_leb(&mut out, i as u64);
                }
            }
            put_leb(&mut out, found.diff.step);
            out.push(found.diff.field.code());
        }
    }
    put_keys(&mut out, culprits);
    out
}

fn put_runs(out: &mut Vec<u8>, runs: &[GroupResult]) {
    put_leb(out, runs.len() as u64);
    for run in runs {
        put_keys(out, &run.members);
        out.extend_from_slice(&run.plan.hash().0);
        out.push(run.plan.class.code());
    }
}

fn put_keys(out: &mut Vec<u8>, keys: &[TargetKey]) {
    put_leb(out, keys.len() as u64);
    for key in keys {
        put_raw(out, key.table.as_bytes());
        put_raw(out, key.id.as_bytes());
        out.extend_from_slice(&key.record_hash.0);
    }
}

fn put_leb(out: &mut Vec<u8>, n: u64) {
    varint::encode_u64(n, out);
}

fn put_raw(out: &mut Vec<u8>, bytes: &[u8]) {
    put_leb(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.len() >= needle.len() && hay.windows(needle.len()).any(|w| w == needle)
}

#[cfg(feature = "store")]
mod cold {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;

    use super::{GroupReplay, LocateInput, LocatedPlan, OriginalField, contains_bytes, interaction_groups, key_order, locate, put_leb, put_raw, required_solos};
    use crate::ce::{self, Value};
    use crate::commit;
    use crate::digest::Hash;
    use crate::dump;
    use crate::error::{Error, Result};
    use crate::evidence::{Role, SignedClaim, Subject};
    use crate::gitsrc::{BlobRead, Git, GitError, Oid, RawCommit, TreeEntry};
    use crate::hash::sha256::Sha256;
    use crate::j1_anchor::Candidate;
    use crate::purge_plan::{
        self, BadFile, CompareInput, Interaction, MAX_DIAG, OpenCase, ParentLink, PurgeTarget, Release, ReplayStep, TargetKey, Unpromised,
    };
    use crate::replay::{self, GitCommit, PathChange, PathRead, Pending, Source, StepReport};
    use crate::storage::{BackendRead, OsSnapshot};
    use crate::systables::SystemRecord;
    use crate::trash::PurgeRequest;
    use crate::vtx;

    /// The whole-file placeholder a bad file is replaced with. It is not
    /// dump text, so the strict loader refuses it at every path and the file
    /// stays bad (`Unparseable`).
    pub const BAD_PLACEHOLDER: &[u8] = b"cretula-purged-bad-file 1\n";
    /// Domain of [`GitPreview::edits_hash`].
    pub const EDITS_DOMAIN: &[u8] = b"cretula/v1/git-purge-edits\0";
    /// First byte of [`GitPreview::edits_canonical`].
    pub const EDITS_FORMAT: u8 = 1;
    const DOMAIN_BAD: &[u8] = b"cretula/v1/git-purge-bad-file\0";
    const DOMAIN_BLOB: &[u8] = b"cretula/v1/git-purge-overlay-blob\0";
    const DOMAIN_BYTES: &[u8] = b"cretula/v1/git-purge-edit-bytes\0";
    const DOMAIN_DIAG: &[u8] = b"cretula/v1/git-purge-diagnostic\0";
    const KIND_BLOCK: u8 = 1;
    const KIND_BAD: u8 = 2;

    fn sha(parts: &[&[u8]]) -> Hash {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        Hash(h.finalize())
    }

    /// The placeholder commitment of every bad file a step keeps, on either
    /// side: `SHA256("cretula/v1/git-purge-bad-file\0" ‖ BAD_PLACEHOLDER)`.
    /// The original bytes of a bad file never stand for it.
    #[must_use]
    pub fn bad_placeholder() -> Hash {
        sha(&[DOMAIN_BAD, BAD_PLACEHOLDER])
    }

    /// The parent key [`preview`] uses: the lower-case hex of the original
    /// commit id. The overlay keeps the original commits, so both sides
    /// name the same parents.
    ///
    /// # Errors
    ///
    /// None; the signature fits [`project`].
    pub fn hex_parent_key(oid: &[u8]) -> Result<Vec<u8>> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        Ok(oid.iter().flat_map(|b| [HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]).collect())
    }

    /// What every replay of one preview shares.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FixedSource {
        pin: Oid,
        genesis: Hash,
        now_ms: i64,
        binding: Option<RefBinding>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RefBinding {
        repo: Hash,
        name: String,
    }

    fn repository_identity(git: &Git) -> Result<Hash> {
        let mut h = Sha256::new();
        h.update(b"cretula/v1/git-source-repository\0");
        for path in [git.common_dir()?, git.git_dir()?] {
            let path = path.canonicalize().map_err(GitError::from)?;
            let bytes = path.as_os_str().as_encoded_bytes();
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let metadata = path.metadata().map_err(GitError::from)?;
                h.update(&metadata.dev().to_le_bytes());
                h.update(&metadata.ino().to_le_bytes());
            }
        }
        Ok(Hash(h.finalize()))
    }

    impl FixedSource {
        /// Uses a commit directly for comparison without ref authority.
        #[must_use]
        pub fn at_commit(pin: Oid, genesis: Hash, now_ms: i64) -> Self {
            Self { pin, genesis, now_ms, binding: None }
        }

        /// Pins an exact, fully qualified Git ref which directly names a commit.
        ///
        /// # Errors
        ///
        /// Invalid ref syntax, a ref that does not directly name a commit,
        /// or a repository read error.
        pub fn pin_ref(git: &mut Git, rev: &str, genesis: Hash, now_ms: i64) -> Result<Self> {
            let repo = repository_identity(git)?;
            let pin = match git.resolve_full_ref(rev) {
                Ok(pin) => pin,
                Err(GitError::BadRevision { .. }) => return Err(invalid("an exact, direct commit ref is required")),
                Err(e) => return Err(e.into()),
            };
            let fixed = Self { pin, genesis, now_ms, binding: Some(RefBinding { repo, name: rev.to_owned() }) };
            fixed.check_ref(git, rev)?;
            Ok(fixed)
        }

        /// The original full commit id.
        #[must_use]
        pub fn pin(&self) -> &Oid {
            &self.pin
        }

        /// The store's trusted genesis.
        #[must_use]
        pub fn genesis(&self) -> Hash {
            self.genesis
        }

        /// The replay cutoff time in milliseconds.
        #[must_use]
        pub fn now_ms(&self) -> i64 {
            self.now_ms
        }

        /// The digest of the bound repository identity, when pinned by ref.
        #[must_use]
        pub fn repo_identity(&self) -> Option<Hash> {
            self.binding.as_ref().map(|b| b.repo)
        }

        /// The exact ref bound at pinning, if any.
        #[must_use]
        pub fn ref_name(&self) -> Option<&str> {
            self.binding.as_ref().map(|b| b.name.as_str())
        }

        /// Verifies the original repository, ref and commit together.
        ///
        /// # Errors
        ///
        /// [`Error::Stale`] when the binding is absent or differs, or when
        /// the original ref has moved or disappeared; Git or I/O errors.
        pub fn check_ref(&self, git: &mut Git, rev: &str) -> Result<()> {
            let binding = self.binding.as_ref().ok_or(Error::Stale)?;
            if rev != binding.name || repository_identity(git)? != binding.repo {
                return Err(Error::Stale);
            }
            match git.resolve_full_ref(&binding.name) {
                Ok(oid) if oid == self.pin => Ok(()),
                Ok(_) | Err(GitError::BadRevision { .. }) => Err(Error::Stale),
                Err(e) => Err(e.into()),
            }
        }

        /// The configuration digest of every run: the formal step rule
        /// ([`replay::formal_config_digest`]).
        #[must_use]
        pub fn config_digest(&self) -> Hash {
            replay::formal_config_digest()
        }
    }

    /// One step of a cold replay, read right after the step.
    #[derive(Clone, Debug)]
    pub struct ColdStep {
        /// The Git commit, its parents in their original order.
        pub git: GitCommit,
        /// The step's report, with its grade.
        pub report: StepReport,
        /// The engine commit's session.
        pub session: Hash,
        /// The engine commit's database root.
        pub db_root: Hash,
        /// The engine commit's attribution object bytes; empty without one.
        pub attribution: Vec<u8>,
        /// Every entry open after the step.
        pub open: Vec<Pending>,
        /// Every entry closed by the step or before it, with its time.
        pub closed: Vec<(Pending, i64)>,
        /// Files-tree keys of the bad files the step keeps.
        pub bad_files: Vec<Vec<u8>>,
        /// The commit changed no `db/` path and no trust input.
        pub empty_commit: bool,
    }

    type Empties = RefCell<BTreeMap<Vec<u8>, bool>>;

    /// A source that remembers which commits changed nothing.
    struct Recorder<'a> {
        inner: &'a mut dyn Source,
        empty: &'a Empties,
        last_empty: bool,
    }

    impl Source for Recorder<'_> {
        fn id_len(&self) -> usize {
            self.inner.id_len()
        }

        fn resolve_rev(&mut self, _: &str) -> Result<Vec<u8>> {
            Err(Error::invalid("a fixed source resolves no revision"))
        }

        fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
            self.inner.first_parents(target, stop)
        }

        fn commit_changes(&mut self, c: &GitCommit) -> Result<Vec<PathChange>> {
            let out = self.inner.commit_changes(c)?;
            self.last_empty = out.is_empty();
            Ok(out)
        }

        fn anchor_candidate(&mut self, c: &GitCommit) -> Result<Option<Candidate>> {
            let got = self.inner.anchor_candidate(c)?;
            self.empty.borrow_mut().insert(c.oid.clone(), self.last_empty && got.is_none());
            Ok(got)
        }
    }

    /// The cold replay of `fixed` from `src` as it is, step by step.
    ///
    /// # Errors
    ///
    /// Whatever the observed replay returns.
    pub fn cold_steps(src: &mut dyn Source, fixed: &FixedSource) -> Result<Vec<ColdStep>> {
        let empty = Empties::default();
        let mut rec = Recorder {
            inner: src,
            empty: &empty,
            last_empty: false,
        };
        observe(&mut rec, fixed, &empty)
    }

    fn observe(src: &mut dyn Source, fixed: &FixedSource, empty: &Empties) -> Result<Vec<ColdStep>> {
        let mut steps = Vec::new();
        let opts = replay::formal_options(fixed.now_ms);
        replay::observe_cold_git(src, &fixed.pin, fixed.genesis, &opts, &mut |_: usize, c: &GitCommit, report: &StepReport, r: &dyn BackendRead| -> Result<()> {
            let e = empty.borrow().get(&c.oid).copied().ok_or_else(|| Error::invalid("the source did not report a step"))?;
            steps.push(read_step(c, report, r, e)?);
            Ok(())
        })?;
        Ok(steps)
    }

    fn read_step(git: &GitCommit, report: &StepReport, r: &dyn BackendRead, empty_commit: bool) -> Result<ColdStep> {
        let st = replay::state(r)?.ok_or_else(|| Error::invalid("an observed step has no replay state"))?;
        if st.commit != report.commit || r.head().commit != report.commit || st.cursor != git.oid {
            return Err(Error::invalid("an observed step is not the step replayed"));
        }
        let cm = commit::read_commit(r, &report.commit)?;
        let attribution = match cm.attribution {
            None => Vec::new(),
            Some(h) => match r.object(&h)? {
                Some(o) => o.bytes.into_owned(),
                None => {
                    return Err(Error::Corrupt {
                        page: None,
                        what: "attribution object is missing",
                    });
                }
            },
        };
        Ok(ColdStep {
            git: git.clone(),
            report: report.clone(),
            session: cm.session,
            db_root: cm.db_root,
            attribution,
            open: replay::open_pending(r)?,
            closed: replay::closed_pending(r)?,
            bad_files: replay::bad_file_keys(r, &report.files_root)?,
            empty_commit,
        })
    }

    /// The compared form of each step ([`ReplayStep`]): committer time and
    /// parent keys from the Git commit, engine time, database root, session
    /// and attribution from the engine commit, grade root
    /// ([`purge_plan::grade_root`]) and state hash from the step's grade, the
    /// whole open set and every release time, the bad files under
    /// [`bad_placeholder`]. Not promised: the engine commit, `replay_id`,
    /// the files root, a digest per open entry's diagnostics; a cold store
    /// has no named refs or checkpoints.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a step's grade is not known (`PolicyInvalid`,
    /// `TrustUnavailable`, or no grade): no full comparison is made;
    /// errors of `parent_key`.
    pub fn project(steps: &[ColdStep], parent_key: &dyn Fn(&[u8]) -> Result<Vec<u8>>) -> Result<Vec<ReplayStep>> {
        steps.iter().enumerate().map(|(i, s)| project_one(i, s, parent_key)).collect()
    }

    fn project_one(index: usize, s: &ColdStep, parent_key: &dyn Fn(&[u8]) -> Result<Vec<u8>>) -> Result<ReplayStep> {
        let unknown = || Error::invalid("a step's grade is not known; no full comparison");
        let grade = s.report.grade.as_ref().ok_or_else(unknown)?;
        if !matches!(grade.status, crate::grade::Status::Ready | crate::grade::Status::Off) {
            return Err(unknown());
        }
        let levels = grade.levels.as_ref().ok_or_else(unknown)?;
        let state_hash = grade.state_hash.ok_or_else(unknown)?;
        let committer_ms = s.git.committer_secs.checked_mul(1000).ok_or(Error::Limit {
            what: "committer time",
            max: (i64::MAX / 1000) as u64,
        })?;
        let parents = s
            .git
            .parents
            .iter()
            .map(|p| parent_key(p).map(|key| ParentLink { key }))
            .collect::<Result<Vec<_>>>()?;
        let placeholder = bad_placeholder();
        Ok(ReplayStep {
            index: index as u64,
            committer_ms,
            engine_ms: s.report.time_ms,
            parents,
            db_root: s.db_root,
            grade_root: purge_plan::grade_root(levels)?,
            state_hash,
            session: s.session,
            attribution: s.attribution.clone(),
            open: s.open.iter().map(|p| OpenCase { pending_id: p.id() }).collect(),
            releases: s
                .closed
                .iter()
                .map(|(p, t)| Release {
                    pending_id: p.id(),
                    released_ms: *t,
                })
                .collect(),
            bad_files: s
                .bad_files
                .iter()
                .map(|path| BadFile {
                    path: path.clone(),
                    placeholder,
                    still_bad: true,
                })
                .collect(),
            unpromised: Unpromised {
                commit_hash: s.report.commit,
                replay_id: s.report.replay_id,
                files_root: s.report.files_root,
                diagnostics: diagnostics(&s.open),
                named_refs: Vec::new(),
                checkpoints: Vec::new(),
            },
            from_cache: false,
            empty_commit: s.empty_commit,
        })
    }

    /// One blob per open entry: kind, id, and a digest of its detail (never
    /// the detail itself); past [`MAX_DIAG`] entries, one digest of them all.
    fn diagnostics(open: &[Pending]) -> Vec<Vec<u8>> {
        let mut rows: Vec<Vec<u8>> = open
            .iter()
            .map(|p| {
                let mut detail = Vec::new();
                for part in &p.detail {
                    put_raw(&mut detail, part);
                }
                let mut row = vec![p.kind.code()];
                row.extend_from_slice(&p.id().0);
                row.extend_from_slice(&sha(&[DOMAIN_DIAG, &detail]).0);
                row
            })
            .collect();
        rows.sort();
        if rows.len() > MAX_DIAG {
            let all: Vec<u8> = rows.concat();
            let mut one = vec![0xff];
            one.extend_from_slice(&sha(&[DOMAIN_DIAG, &all]).0);
            rows = vec![one];
        }
        rows
    }

    // ------------------------------------------------------------ replacements

    /// One replacement in the overlay, addressed in one original tree.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Replacement {
        /// Bytes `start..end` of `path` in `commit`'s tree are one live
        /// record block of version `record_hash`. The range starts at
        /// `record` and includes the newline after `end`. `masked` is
        /// exactly one block from the canonical writer, with those same
        /// boundaries and no separating blank line.
        Block {
            /// Original commit on the pinned first-parent chain.
            commit: Oid,
            /// Original path bytes, under `db/`.
            path: Vec<u8>,
            /// First byte of the block.
            start: usize,
            /// One past its last byte.
            end: usize,
            /// The version; its masked hash is the same.
            record_hash: Hash,
            /// The masked block.
            masked: Vec<u8>,
        },
        /// `path` in `commit`'s tree is a blob the strict loader refuses; the
        /// whole file becomes [`BAD_PLACEHOLDER`].
        BadFile {
            /// Original commit on the pinned first-parent chain.
            commit: Oid,
            /// Original path bytes, under `db/`.
            path: Vec<u8>,
        },
    }

    /// A replacement and the target it masks.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TargetEdit {
        /// The target.
        pub target: TargetKey,
        /// Where and what.
        pub replacement: Replacement,
    }

    struct Verified {
        target: TargetKey,
        commit: Oid,
        path: Vec<u8>,
        start: usize,
        end: usize,
        inserted: Vec<u8>,
        removed: Vec<u8>,
        masked_fields: Option<Vec<(String, Hash)>>,
        originals: Vec<OriginalField>,
        bad: bool,
    }

    fn invalid(what: &str) -> Error {
        Error::invalid(what)
    }

    fn splice(original: &[u8], blocks: &[(usize, usize, Vec<u8>)]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(original.len());
        let mut at = 0usize;
        for (start, end, bytes) in blocks {
            if *start < at || *end < *start || *end > original.len() {
                return Err(invalid("replaced blocks overlap or leave the file"));
            }
            out.extend_from_slice(&original[at..*start]);
            out.extend_from_slice(bytes);
            at = *end;
        }
        out.extend_from_slice(&original[at..]);
        Ok(out)
    }

    fn masked_record(m: &crate::record::Masked) -> vtx::Record {
        vtx::Record::Masked {
            id: m.id.clone(),
            record_hash: m.hash().to_hex(),
            leaves: m
                .fields
                .iter()
                .map(|(name, h)| vtx::Leaf {
                    name: name.clone(),
                    hash: h.to_hex(),
                })
                .collect(),
        }
    }

    fn originals(full: &crate::record::Record) -> Result<Vec<OriginalField>> {
        let mut out = Vec::new();
        for f in &full.fields {
            let canonical = if f.value == Value::Null {
                // A null has no content to withhold. Its nonce still does.
                Vec::new()
            } else {
                ce::encode(&f.value).map_err(|_| invalid("a live field does not encode"))?
            };
            let mut forms = vec![canonical];
            match &f.value {
                Value::Str(s) => {
                    forms.push(s.as_bytes().to_vec());
                    forms.push(crate::text::normalize(s).into_bytes());
                    forms.push(vtx::quote_text(s).into_bytes());
                }
                Value::Ref(s) | Value::Num(s) => forms.push(s.as_bytes().to_vec()),
                Value::Bytes(b) => forms.push(b.clone()),
                _ => {}
            }
            if matches!(f.value, Value::Str(_) | Value::Ref(_) | Value::Num(_) | Value::Bytes(_))
                && let Ok(text) = vtx::render_scalar(&f.value)
            {
                forms.push(text.into_bytes());
            }
            forms.sort_unstable();
            forms.dedup();
            out.extend(forms.into_iter().map(|value| OriginalField { name: f.name.clone(), value, nonce: f.nonce }));
        }
        Ok(out)
    }

    // Strict classification has already compared these bytes to the canonical
    // writer. Only top-level block headers and terminators are unindented.
    fn record_range(bytes: &[u8], id: &str) -> Result<(usize, usize)> {
        let mut offset = 0;
        let mut start = None;
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            if line.strip_prefix(b"record ").and_then(|s| s.strip_suffix(b"\n")) == Some(id.as_bytes()) {
                start = Some(offset);
            }
            offset += line.len();
            if line == b"end\n" && let Some(start) = start {
                return Ok((start, offset));
            }
        }
        Err(invalid("the live block is missing"))
    }

    fn matching_full(dump: &vtx::Dump, target: &TargetKey) -> Result<Option<crate::record::Record>> {
        if dump.table != target.table {
            return Ok(None);
        }
        let mut hit = None;
        for row in dump.records.iter().filter(|r| r.id() == target.id) {
            if let Some(full) = row.to_record(&dump.table)
                && full.hash()? == target.record_hash
                && hit.replace(full).is_some()
            {
                return Err(invalid("a target version is in the file twice"));
            }
        }
        Ok(hit)
    }

    fn verify_one(
        git: &mut Git,
        chain: &BTreeSet<Vec<u8>>,
        e: &TargetEdit,
        mut observed: Option<(&PreviewRequest, &mut ObservedOriginals)>,
    ) -> Result<Verified> {
        let (commit, path) = match &e.replacement {
            Replacement::Block { commit, path, .. } | Replacement::BadFile { commit, path } => (commit, path),
        };
        if !chain.contains(commit.as_bytes()) {
            return Err(invalid("a replacement is not on the pinned first-parent chain"));
        }
        let text = std::str::from_utf8(path)
            .ok()
            .filter(|t| t.starts_with("db/") && !t.ends_with('/'))
            .ok_or_else(|| invalid("a replacement path is not a db/ file path"))?;
        let entry = git.path_entry(commit, text)?.ok_or_else(|| invalid("a replacement names no file"))?;
        let original = match git.read_blob(entry.mode, &entry.oid)? {
            BlobRead::Bytes(b) => b,
            BlobRead::Bad(_) => return Err(invalid("a replacement names a file that is not a readable blob")),
        };
        match &e.replacement {
            Replacement::Block {
                start,
                end,
                record_hash,
                masked,
                ..
            } => {
                if *record_hash != e.target.record_hash {
                    return Err(invalid("a replaced block is not its target's version"));
                }
                let parsed = dump::classify(text, &original).map_err(|_| invalid("a replaced block is not in a usable dump"))?;
                let full = matching_full(&parsed.dump, &e.target)?
                    .ok_or_else(|| invalid("the file holds no live record of that version"))?;
                let origs = originals(&full)?;
                if let Some((req, obs)) = observed.as_mut() {
                    obs.record_for(req, &e.target, &origs);
                }
                let masked_full = full.mask()?;
                if masked_full.hash() != *record_hash {
                    return Err(invalid("a masked hash differs from its version"));
                }
                let (block_start, block_end) = record_range(&original, &full.id)?;
                let singleton = vtx::write(&vtx::Dump {
                    table: parsed.dump.table,
                    scope: parsed.dump.scope,
                    records: vec![masked_record(&masked_full)],
                })
                .map_err(|_| invalid("the masked block does not write"))?;
                let (_, inserted) = singleton.split_once("\n\n").ok_or_else(|| invalid("the masked block is missing"))?;
                if (*start, *end) != (block_start, block_end) || masked != inserted.as_bytes() {
                    return Err(invalid("a replacement must match the exact canonical masked block"));
                }
                let removed = original[block_start..block_end].to_vec();
                Ok(Verified {
                    target: e.target.clone(),
                    commit: commit.clone(),
                    path: path.clone(),
                    start: block_start,
                    end: block_end,
                    inserted: inserted.as_bytes().to_vec(),
                    removed,
                    masked_fields: Some(masked_full.fields),
                    originals: origs,
                    bad: false,
                })
            }
            Replacement::BadFile { .. } => {
                if dump::classify(text, &original).is_ok() {
                    return Err(invalid("a bad-file replacement names a usable file"));
                }
                if dump::classify(text, BAD_PLACEHOLDER).is_ok() {
                    return Err(invalid("the bad-file placeholder parses"));
                }
                // A noncanonical or misfiled VTX dump can still supply an
                // exact Full witness. Arbitrary malformed bytes cannot.
                let full = match vtx::parse_loose_bytes(&original) {
                    Ok(dump) => matching_full(&dump, &e.target)?,
                    Err(_) => None,
                };
                let (masked_fields, originals) = match full {
                    Some(full) => {
                        let origs = originals(&full)?;
                        if let Some((req, obs)) = observed.as_mut() {
                            obs.record_for(req, &e.target, &origs);
                        }
                        (Some(full.mask()?.fields), origs)
                    }
                    None => (None, Vec::new()),
                };
                Ok(Verified {
                    target: e.target.clone(),
                    commit: commit.clone(),
                    path: path.clone(),
                    start: 0,
                    end: original.len(),
                    inserted: BAD_PLACEHOLDER.to_vec(),
                    removed: original,
                    masked_fields,
                    originals,
                    bad: true,
                })
            }
        }
    }

    /// Every replacement checked against its original tree, then each file's
    /// replacements together: no overlap, a bad file alone, still usable.
    fn pinned_chain(git: &mut Git, fixed: &FixedSource) -> Result<Vec<RawCommit>> {
        if let Some(repo) = fixed.repo_identity()
            && repository_identity(git)? != repo
        {
            return Err(Error::Stale);
        }
        if fixed.pin.as_bytes().len() != git.format().id_len() {
            return Err(invalid("the repository's object format differs from the replay's"));
        }
        let raw_chain = git.first_parent_chain(&fixed.pin, None)?.unwrap_or_default();
        if raw_chain.len() > purge_plan::MAX_STEPS {
            return Err(Error::Limit {
                what: "replay steps",
                max: purge_plan::MAX_STEPS as u64,
            });
        }
        Ok(raw_chain)
    }

    fn verify(git: &mut Git, raw_chain: &[RawCommit], edits: &[TargetEdit]) -> Result<Vec<Verified>> {
        verify_with(git, raw_chain, edits, None)
    }

    fn verify_with(
        git: &mut Git,
        raw_chain: &[RawCommit],
        edits: &[TargetEdit],
        mut observed: Option<(&PreviewRequest, &mut ObservedOriginals)>,
    ) -> Result<Vec<Verified>> {
        let chain: BTreeSet<Vec<u8>> = raw_chain.iter().map(|c| c.oid.as_bytes().to_vec()).collect();
        let mut out = Vec::with_capacity(edits.len());
        for e in edits {
            out.push(verify_one(git, &chain, e, observed.as_mut().map(|(r, o)| (*r, &mut **o)))?);
        }
        out.sort_by(|a, b| (a.commit.as_bytes(), &a.path, a.start).cmp(&(b.commit.as_bytes(), &b.path, b.start)));
        let mut files: BTreeMap<(Vec<u8>, Vec<u8>), Vec<&Verified>> = BTreeMap::new();
        for v in &out {
            files.entry((v.commit.as_bytes().to_vec(), v.path.clone())).or_default().push(v);
        }
        for ((_, path), list) in files {
            if list.iter().any(|v| v.bad) {
                if list.len() > 1 {
                    return Err(invalid("a bad file takes one replacement"));
                }
                continue;
            }
            let first = list[0];
            let text = std::str::from_utf8(path.as_slice()).map_err(|_| invalid("a replacement path is not UTF-8"))?;
            let original = {
                let entry = git.path_entry(&first.commit, text)?.ok_or_else(|| invalid("a replacement names no file"))?;
                match git.read_blob(entry.mode, &entry.oid)? {
                    BlobRead::Bytes(b) => b,
                    BlobRead::Bad(_) => return Err(invalid("a replacement names a file that is not a readable blob")),
                }
            };
            let blocks: Vec<(usize, usize, Vec<u8>)> = list.iter().map(|v| (v.start, v.end, v.inserted.clone())).collect();
            let whole = splice(&original, &blocks)?;
            if dump::classify(text, &whole).is_err() {
                return Err(invalid("the masked file is not usable"));
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------ the overlay

    enum FileEdit {
        Blocks(Vec<(usize, usize, Vec<u8>)>),
        Bad,
    }

    enum Content {
        Absent,
        BadBlob { oid: Oid, reason: &'static str },
        Bytes { oid: Oid, bytes: Vec<u8>, edited: bool },
    }

    impl Content {
        fn same(&self, other: &Content) -> bool {
            match (self, other) {
                (Content::Absent, Content::Absent) => true,
                (Content::BadBlob { oid: a, reason: x }, Content::BadBlob { oid: b, reason: y }) => a == b && x == y,
                (Content::Bytes { bytes: a, .. }, Content::Bytes { bytes: b, .. }) => a == b,
                _ => false,
            }
        }
    }

    /// Git read through the replacements of one run.
    struct Overlay<'a> {
        git: &'a mut Git,
        edits: BTreeMap<(Vec<u8>, Vec<u8>), FileEdit>,
        paths: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
        empty: &'a Empties,
        last_empty: bool,
    }

    impl<'a> Overlay<'a> {
        fn new(git: &'a mut Git, edits: &[&Verified], empty: &'a Empties) -> Overlay<'a> {
            let mut files: BTreeMap<(Vec<u8>, Vec<u8>), FileEdit> = BTreeMap::new();
            let mut paths: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>> = BTreeMap::new();
            for v in edits {
                let key = (v.commit.as_bytes().to_vec(), v.path.clone());
                paths.entry(key.0.clone()).or_default().insert(v.path.clone());
                if v.bad {
                    files.insert(key, FileEdit::Bad);
                } else if let FileEdit::Blocks(list) = files.entry(key).or_insert_with(|| FileEdit::Blocks(Vec::new())) {
                    list.push((v.start, v.end, v.inserted.clone()));
                }
            }
            for f in files.values_mut() {
                if let FileEdit::Blocks(list) = f {
                    list.sort_by_key(|b| b.0);
                }
            }
            Overlay {
                git,
                edits: files,
                paths,
                empty,
                last_empty: false,
            }
        }

        fn content(&mut self, commit: &[u8], path: &[u8]) -> Result<Content> {
            let oid = Oid::from_bytes(commit).ok_or_else(|| invalid("git id must be 20 or 32 bytes"))?;
            let text = std::str::from_utf8(path).map_err(|_| invalid("a replacement path is not UTF-8"))?;
            let Some(entry) = self.git.path_entry(&oid, text)? else { return Ok(Content::Absent) };
            if entry.mode == 0o040000 {
                return Ok(Content::Absent);
            }
            let original = match self.git.read_blob(entry.mode, &entry.oid)? {
                BlobRead::Bad(reason) => {
                    return Ok(Content::BadBlob {
                        oid: entry.oid,
                        reason: reason.code(),
                    });
                }
                BlobRead::Bytes(b) => b,
            };
            let (bytes, edited) = match self.edits.get(&(commit.to_vec(), path.to_vec())) {
                None => (original, false),
                Some(FileEdit::Bad) => (BAD_PLACEHOLDER.to_vec(), true),
                Some(FileEdit::Blocks(list)) => (splice(&original, list)?, true),
            };
            Ok(Content::Bytes {
                oid: entry.oid,
                bytes,
                edited,
            })
        }

        fn change(path: &[u8], c: Content) -> PathChange {
            let read = match c {
                Content::Absent => PathRead::Absent,
                Content::BadBlob { oid, reason } => PathRead::Bad {
                    blob: oid.as_bytes().to_vec(),
                    reason: reason.to_owned(),
                },
                Content::Bytes { oid, bytes, edited } => {
                    // A replaced file gets an id of its own content, as wide
                    // as a Git id of this repository.
                    let width = oid.as_bytes().len();
                    let blob = if edited { sha(&[DOMAIN_BLOB, &bytes]).0[..width].to_vec() } else { oid.as_bytes().to_vec() };
                    match std::str::from_utf8(path).ok().map(|t| dump::classify(t, &bytes)) {
                        Some(Ok(file)) => PathRead::Usable { blob, file },
                        Some(Err(reason)) => PathRead::Bad {
                            blob,
                            reason: reason.code().to_owned(),
                        },
                        None => PathRead::Bad {
                            blob,
                            reason: dump::BadReason::Path.code().to_owned(),
                        },
                    }
                }
            };
            PathChange { path: path.to_vec(), read }
        }
    }

    impl Source for Overlay<'_> {
        fn id_len(&self) -> usize {
            Source::id_len(&*self.git)
        }

        fn resolve_rev(&mut self, _: &str) -> Result<Vec<u8>> {
            Err(Error::invalid("a fixed source resolves no revision"))
        }

        fn first_parents(&mut self, target: &[u8], stop: Option<&[u8]>) -> Result<Option<Vec<GitCommit>>> {
            let chain = Source::first_parents(&mut *self.git, target, stop)?;
            // Every parent the raw commits name exists, merges' other
            // parents included.
            for c in chain.iter().flatten() {
                for p in c.parents.iter().skip(1) {
                    let oid = Oid::from_bytes(p).ok_or_else(|| invalid("git id must be 20 or 32 bytes"))?;
                    self.git.read_commit(&oid)?;
                }
            }
            Ok(chain)
        }

        fn commit_changes(&mut self, c: &GitCommit) -> Result<Vec<PathChange>> {
            let inner = Source::commit_changes(&mut *self.git, c)?;
            let mut special: BTreeSet<Vec<u8>> = self.paths.get(&c.oid).cloned().unwrap_or_default();
            if let Some(p) = c.parents.first() {
                special.extend(self.paths.get(p).cloned().unwrap_or_default());
            }
            let out = if special.is_empty() {
                inner
            } else {
                let mut by_path: BTreeMap<Vec<u8>, PathChange> =
                    inner.into_iter().filter(|ch| !special.contains(&ch.path)).map(|ch| (ch.path.clone(), ch)).collect();
                for path in special {
                    let new = self.content(&c.oid, &path)?;
                    let old = match c.parents.first() {
                        Some(p) => self.content(p, &path)?,
                        None => Content::Absent,
                    };
                    if !new.same(&old) {
                        by_path.insert(path.clone(), Overlay::change(&path, new));
                    }
                }
                by_path.into_values().collect()
            };
            self.last_empty = out.is_empty();
            Ok(out)
        }

        fn anchor_candidate(&mut self, c: &GitCommit) -> Result<Option<Candidate>> {
            let got = Source::anchor_candidate(&mut *self.git, c)?;
            self.empty.borrow_mut().insert(c.oid.clone(), self.last_empty && got.is_none());
            Ok(got)
        }
    }

    fn overlay_run(git: &mut Git, fixed: &FixedSource, edits: &[&Verified]) -> Result<Vec<ColdStep>> {
        let empty = Empties::default();
        let mut overlay = Overlay::new(git, edits, &empty);
        observe(&mut overlay, fixed, &empty)
    }

    /// The cold replay of `fixed` from `git` through `edits` (none: Git as
    /// it is), each replacement first checked against its original tree.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a replacement that does not check (off the
    /// pinned chain, not a db/ file, no such file, a range that is not the
    /// version's live block, a masked block that is not the standard one,
    /// a bad-file replacement of a usable file, overlapping ranges) or a
    /// tree where a replaced block is still present; errors of Git and of
    /// the observed replay.
    pub fn overlay_steps(git: &mut Git, fixed: &FixedSource, edits: &[TargetEdit]) -> Result<Vec<ColdStep>> {
        let chain = pinned_chain(git, fixed)?;
        let verified = verify(git, &chain, edits)?;
        let refs: Vec<&Verified> = verified.iter().collect();
        overlay_run(git, fixed, &refs)
    }

    // ------------------------------------------------------------ the preview

    /// What [`preview`] compares.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PreviewRequest {
        /// Every target, at least one.
        pub targets: Vec<PurgeTarget>,
        /// Interactions, each naming a target.
        pub interactions: Vec<Interaction>,
        /// Every replacement; each target has at least one.
        pub edits: Vec<TargetEdit>,
        /// Most replays the preview may run: the live run, the full run,
        /// one per target when there are two or more, one per interaction
        /// group.
        pub max_replays: usize,
    }

    /// One replacement as the Git purge binds it. No original bytes.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct EditMaterial {
        /// The target.
        pub target: TargetKey,
        /// Original commit.
        pub commit: Oid,
        /// Original path bytes.
        pub path: Vec<u8>,
        /// First replaced byte.
        pub start: u64,
        /// One past the last replaced byte.
        pub end: u64,
        /// 1 a masked block, 2 the bad-file placeholder.
        pub kind: u8,
        /// `SHA256("cretula/v1/git-purge-edit-bytes\0" ‖ bytes taken out)`.
        pub removed: Hash,
        /// The same digest of the bytes put in.
        pub inserted: Hash,
        /// Verified standard masked block or [`BAD_PLACEHOLDER`]; never original bytes.
        pub replacement: Vec<u8>,
    }

    /// The preview of one Git purge.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct GitPreview {
        /// The fixed source of every run.
        fixed: FixedSource,
        /// Configuration digest of every run.
        config: Hash,
        /// Every replacement, by commit, path, first byte.
        edits: Vec<EditMaterial>,
        /// The comparison.
        located: LocatedPlan,
        edits_canonical: Vec<u8>,
        edits_hash: Hash,
    }

    impl GitPreview {
        /// The fixed source of every run.
        #[must_use]
        pub fn fixed(&self) -> &FixedSource {
            &self.fixed
        }

        /// The digest of the replay configuration.
        #[must_use]
        pub fn config(&self) -> Hash {
            self.config
        }

        /// The verified replacements, ordered by commit, path and offset.
        #[must_use]
        pub fn edits(&self) -> &[EditMaterial] {
            &self.edits
        }

        /// The immutable comparison used for this preview.
        #[must_use]
        pub fn located(&self) -> &LocatedPlan {
            &self.located
        }

        /// Canonical bytes of [`GitPreview::edits()`], version [`EDITS_FORMAT`].
        #[must_use]
        pub fn edits_canonical(&self) -> &[u8] {
            &self.edits_canonical
        }

        /// `SHA256(EDITS_DOMAIN ‖ edits_canonical)`.
        #[must_use]
        pub fn edits_hash(&self) -> Hash {
            self.edits_hash
        }

        /// Whether the comparison permits a rewrite without a history exception.
        /// Formal delivery also requires position coverage.
        #[must_use]
        pub fn issues_rewrite(&self) -> bool {
            self.located.issues_rewrite()
        }

        /// Whether `bytes` occurs in the located plan, replacement canonical
        /// bytes, replacement paths, or replacement bodies.
        #[must_use]
        pub fn contains_plaintext(&self, bytes: &[u8]) -> bool {
            if bytes.is_empty() {
                return false;
            }
            self.located.contains_plaintext(bytes)
                || self.fixed.ref_name().is_some_and(|r| contains_bytes(r.as_bytes(), bytes))
                || contains_bytes(&self.edits_canonical, bytes)
                || self.edits.iter().any(|e| {
                    contains_bytes(&e.path, bytes)
                        || contains_bytes(&e.replacement, bytes)
                        || contains_bytes(e.target.table.as_bytes(), bytes)
                        || contains_bytes(e.target.id.as_bytes(), bytes)
                })
        }
    }

    fn nanos(t: Instant) -> u64 {
        u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn run(git: &mut Git, fixed: &FixedSource, edits: &[&Verified]) -> Result<(Vec<ReplayStep>, u64)> {
        let t = Instant::now();
        let steps = overlay_run(git, fixed, edits)?;
        let projected = project(&steps, &hex_parent_key)?;
        Ok((projected, nanos(t)))
    }

    fn material(verified: &[Verified]) -> Vec<EditMaterial> {
        verified
            .iter()
            .map(|v| EditMaterial {
                target: v.target.clone(),
                commit: v.commit.clone(),
                path: v.path.clone(),
                start: v.start as u64,
                end: v.end as u64,
                kind: if v.bad { KIND_BAD } else { KIND_BLOCK },
                removed: sha(&[DOMAIN_BYTES, &v.removed]),
                inserted: sha(&[DOMAIN_BYTES, &v.inserted]),
                replacement: v.inserted.clone(),
            })
            .collect()
    }

    fn encode_edits(edits: &[EditMaterial]) -> Vec<u8> {
        let mut out = vec![EDITS_FORMAT];
        put_leb(&mut out, edits.len() as u64);
        for e in edits {
            put_raw(&mut out, e.target.table.as_bytes());
            put_raw(&mut out, e.target.id.as_bytes());
            out.extend_from_slice(&e.target.record_hash.0);
            put_raw(&mut out, e.commit.as_bytes());
            put_raw(&mut out, &e.path);
            put_leb(&mut out, e.start);
            put_leb(&mut out, e.end);
            out.push(e.kind);
            out.extend_from_slice(&e.removed.0);
            out.extend_from_slice(&e.inserted.0);
        }
        out
    }

    fn hits_original(bytes: &[u8], field: &OriginalField) -> bool {
        contains_bytes(bytes, &field.value) || purge_plan::nonce_leaks(bytes, &field.nonce)
    }

    fn material_leaks(targets: &[PurgeTarget], edits: &[EditMaterial], canonical: &[u8]) -> bool {
        targets.iter().flat_map(|t| &t.original).any(|f| {
            purge_plan::nonce_leaks(canonical, &f.nonce)
                || edits.iter().any(|e| {
                    hits_original(&e.replacement, f)
                        || hits_original(&e.path, f)
                        || hits_original(e.target.table.as_bytes(), f)
                        || hits_original(e.target.id.as_bytes(), f)
                })
        })
    }

    fn same_key(a: &TargetKey, t: &PurgeTarget) -> bool {
        a.table == t.table && a.id == t.id && a.record_hash == t.record_hash
    }

    /// One exact occurrence of a copy explicitly allowed to retain a value.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct KeepLocation {
        /// Original commit.
        pub commit: Oid,
        /// Original path bytes under `db/`.
        pub path: Vec<u8>,
        /// The blob whose bytes must be kept.
        pub blob: Oid,
        /// A Full record within that blob, or `None` for a bad blob.
        pub record_hash: Option<Hash>,
    }

    /// A preview with verified position coverage and a bound Git source.
    /// Holding this value does not recheck the source: the caller must
    /// recheck the Git source before signing ([`BoundGitPlan::check_before_signing`]),
    /// before delivery, and before local writes, each through that stage's
    /// own entry point (the preview offers an explicit `recheck_source`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CoveredGitPreview {
        verified: GitPreview,
        keeps: BTreeSet<KeepLocation>,
    }

    impl CoveredGitPreview {
        /// The immutable comparison and replacement material.
        #[must_use]
        pub fn verified(&self) -> &GitPreview {
            &self.verified
        }

        /// Exact keep positions to include in the signed request.
        #[must_use]
        pub fn keeps(&self) -> &BTreeSet<KeepLocation> {
            &self.keeps
        }

        /// Checks the original repository and ref against the pinned commit again.
        ///
        /// # Errors
        ///
        /// As [`FixedSource::check_ref`].
        pub fn recheck_source(&self, git: &mut Git) -> Result<()> {
            let fixed = self.verified.fixed();
            fixed.check_ref(git, fixed.ref_name().ok_or(Error::Stale)?)
        }
    }

    /// Computes a preview and verifies every occurrence in the original
    /// first-parent trees under `db/`. The caller still applies the comparison's class
    /// and any owner authorization required for delivery.
    ///
    /// # Errors
    ///
    /// As [`preview`], plus stale/unbound sources, missing Full occurrences,
    /// unmatched bad-file edits, unverified keeps or unreadable coverage.
    pub fn preview_covered(
        git: &mut Git,
        fixed: &FixedSource,
        req: &PreviewRequest,
        keeps: &BTreeSet<KeepLocation>,
    ) -> Result<CoveredGitPreview> {
        let (verified, _) = covered(git, fixed, req, keeps, None)?;
        Ok(CoveredGitPreview { verified, keeps: keeps.clone() })
    }

    fn covered(
        git: &mut Git,
        fixed: &FixedSource,
        req: &PreviewRequest,
        keeps: &BTreeSet<KeepLocation>,
        observed: Option<&mut ObservedOriginals>,
    ) -> Result<(GitPreview, Vec<PurgeTarget>)> {
        let name = fixed.ref_name().ok_or(Error::Stale)?;
        fixed.check_ref(git, name)?;
        let built = build_preview(git, fixed, req, Some(keeps), observed)?;
        fixed.check_ref(git, name)?;
        Ok(built)
    }

    enum CoverageHit {
        Full(Option<usize>, Hash),
        Bad { targets: Vec<usize>, contains_full: bool },
    }

    fn coverage_hits(git: &mut Git, entry: &TreeEntry, targets: &[PurgeTarget]) -> Result<Vec<CoverageHit>> {
        if entry.kind != "blob" {
            return Ok(Vec::new());
        }
        // Includes symlink contents in the scan. Symlinks cannot be edited
        // by the replacement protocol, so a hit there needs an exact keep.
        let BlobRead::Bytes(bytes) = git.read_blob(0o100644, &entry.oid)? else {
            return Err(invalid("a blob could not be read to verify purge coverage"));
        };
        let parsed = std::str::from_utf8(&entry.path).ok().and_then(|p| dump::classify(p, &bytes).ok());
        if let Some(parsed) = parsed.filter(|_| matches!(entry.mode, 0o100644 | 0o100755)) {
            let mut out = Vec::new();
            for row in &parsed.dump.records {
                let Some(full) = row.to_record(&parsed.dump.table) else { continue };
                let hash = full.hash()?;
                let own = targets.iter().position(|t| t.record_hash == hash && t.table == full.table && t.id == full.id);
                if own.is_some() || originals(&full)?.iter().any(|f| {
                    targets.iter().flat_map(|t| &t.original).any(|o| {
                        f.nonce == o.nonce || contains_bytes(&f.value, &o.value)
                    })
                }) {
                    out.push(CoverageHit::Full(own, hash));
                }
            }
            Ok(out)
        } else {
            let loose = vtx::parse_loose_bytes(&bytes).ok();
            let mut matched = Vec::new();
            let mut contains_full = false;
            for (index, t) in targets.iter().enumerate() {
                let key = TargetKey { table: t.table.clone(), id: t.id.clone(), record_hash: t.record_hash };
                let full = match &loose {
                    Some(dump) => matching_full(dump, &key)?.is_some(),
                    None => false,
                };
                if full || t.original.iter().any(|f| hits_original(&bytes, f)) {
                    matched.push(index);
                    contains_full |= full;
                }
            }
            if matched.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![CoverageHit::Bad { targets: matched, contains_full }])
            }
        }
    }

    fn verify_coverage(
        git: &mut Git,
        chain: &[RawCommit],
        targets: &[PurgeTarget],
        edits: &[Verified],
        keeps: &BTreeSet<KeepLocation>,
    ) -> Result<()> {
        // Index edit positions by the immutable commit and leaf. Enumerate
        // the entire tree at each step even when that step did not change a
        // file, since overlays and the offline manifest are commit-local.
        let mut by_location: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for edit in edits {
            by_location.entry((&edit.commit, edit.path.as_slice())).or_default().push(edit);
        }
        let mut used_keeps = BTreeSet::new();
        let mut used_bad = 0;
        let mut cached = BTreeMap::new();
        let mut tree_entries = Vec::new();
        let mut last_tree = None;
        for c in chain {
            if last_tree != Some(&c.tree) {
                tree_entries = git.list_db(&c.oid)?;
                last_tree = Some(&c.tree);
            }
            for entry in &tree_entries {
                let hits = match cached.entry((entry.path.clone(), entry.mode, entry.oid.clone())) {
                    std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::btree_map::Entry::Vacant(e) => e.insert(coverage_hits(git, entry, targets)?),
                };
                let here = by_location.get(&(&c.oid, entry.path.as_slice())).map_or(&[][..], Vec::as_slice);
                for hit in hits {
                    let record_hash = match hit {
                        CoverageHit::Full(Some(index), _) => {
                            if !here.iter().any(|e| !e.bad && same_key(&e.target, &targets[*index])) {
                                return Err(invalid("a target Full block has no replacement in this commit"));
                            }
                            continue;
                        }
                        CoverageHit::Full(None, hash) => Some(*hash),
                        CoverageHit::Bad { targets: matched, contains_full } => {
                            if here.iter().any(|e| e.bad && matched.iter().any(|i| same_key(&e.target, &targets[*i]))) {
                                used_bad += 1;
                                continue;
                            }
                            if *contains_full {
                                return Err(invalid("a target Full block in a bad file has no replacement"));
                            }
                            None
                        }
                    };
                    let keep = KeepLocation {
                        commit: c.oid.clone(),
                        path: entry.path.clone(),
                        blob: entry.oid.clone(),
                        record_hash,
                    };
                    if !keeps.contains(&keep) {
                        return Err(invalid("a retained copy has no verified keep position"));
                    }
                    used_keeps.insert(keep);
                }
            }
        }
        if used_bad != edits.iter().filter(|e| e.bad).count() || &used_keeps != keeps {
            return Err(invalid("a bad-file replacement or keep position has no matching source hit"));
        }
        Ok(())
    }

    fn check_target(target: &mut PurgeTarget, v: &Verified) -> Result<()> {
        let Some(expected) = &v.masked_fields else { return Ok(()) };
        if target.masked.len() != expected.len()
            || target.masked.iter().zip(expected).any(|(f, (name, commitment))| f.name != *name || f.commitment != *commitment)
        {
            return Err(invalid("a target's masked commitments do not match its record"));
        }
        if !target.original.is_empty()
            && (target.original.iter().any(|f| !v.originals.contains(f))
                || v.originals.iter().any(|f| !target.original.iter().any(|o| o.name == f.name)))
        {
            return Err(invalid("a target's originals do not match its record"));
        }
        target.original.clone_from(&v.originals);
        Ok(())
    }

    /// Replays the live chain and the overlays a Git purge plan needs, then
    /// locates the difference ([`locate`]): the full run with every
    /// replacement, one run per target when there are two or more
    /// ([`required_solos`]), one per interaction group
    /// ([`interaction_groups`]). Replay times are recorded and kept out of
    /// every canonical byte.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when the runs needed exceed `max_replays`, before any
    /// replay; [`Error::Invalid`] for no target, a replacement of no target,
    /// a target without a replacement, a replacement that does not check
    /// ([`overlay_steps`]), a step whose grade is not known, or an original
    /// value or nonce in any output; whatever [`locate`] returns. No plan
    /// and no replacement material come out of an error.
    pub fn preview(git: &mut Git, fixed: &FixedSource, req: &PreviewRequest) -> Result<GitPreview> {
        build_preview(git, fixed, req, None, None).map(|(preview, _)| preview)
    }

    fn build_preview(
        git: &mut Git,
        fixed: &FixedSource,
        req: &PreviewRequest,
        keeps: Option<&BTreeSet<KeepLocation>>,
        observed: Option<&mut ObservedOriginals>,
    ) -> Result<(GitPreview, Vec<PurgeTarget>)> {
        if req.targets.is_empty() {
            return Err(invalid("purge plan has no target"));
        }
        let mut shape = CompareInput {
            pin: fixed.pin.as_bytes().to_vec(),
            before: Vec::new(),
            after: Vec::new(),
            targets: req.targets.clone(),
            interactions: req.interactions.clone(),
        };
        let solos = required_solos(&shape)?;
        let groups = interaction_groups(&shape)?;
        let runs = 2 + solos.len() + groups.len();
        if runs > req.max_replays {
            return Err(Error::Limit {
                what: "git purge replays",
                max: req.max_replays as u64,
            });
        }
        if req.edits.iter().any(|e| !req.targets.iter().any(|t| same_key(&e.target, t))) {
            return Err(invalid("a replacement names no target"));
        }
        if req.targets.iter().any(|t| !req.edits.iter().any(|e| same_key(&e.target, t))) {
            return Err(invalid("a target has no replacement"));
        }
        let chain = pinned_chain(git, fixed)?;
        let verified = verify_with(git, &chain, &req.edits, observed.map(|o| (req, o)))?;
        for v in &verified {
            let target = shape.targets.iter_mut().find(|t| same_key(&v.target, t))
                .ok_or_else(|| invalid("a replacement names no target"))?;
            check_target(target, v)?;
        }
        for target in &shape.targets {
            let mine = || verified.iter().filter(|e| same_key(&e.target, target));
            if !mine().any(|e| e.masked_fields.is_some()) {
                return Err(invalid("a target has no verified Full witness"));
            }
            if mine().any(|e| e.bad && e.masked_fields.is_none()
                && !target.original.iter().any(|f| hits_original(&e.removed, f)))
            {
                return Err(invalid("a bad-file replacement has no matching source hit"));
            }
        }
        if let Some(keeps) = keeps {
            verify_coverage(git, &chain, &shape.targets, &verified, keeps)?;
        }
        if shape.targets.iter().flat_map(|t| &t.original).any(|f| {
            fixed.ref_name().is_some_and(|r| hits_original(r.as_bytes(), f))
                || keeps.is_some_and(|ks| ks.iter().any(|k| hits_original(&k.path, f)))
        }) {
            return Err(invalid("the bound source or keep position echoed a masked value or nonce"));
        }
        let mut edits = material(&verified);
        edits.sort_by(|a, b| {
            (&a.commit, &a.path, a.start).cmp(&(&b.commit, &b.path, b.start))
                .then_with(|| key_order(&a.target, &b.target))
        });
        let edits_canonical = encode_edits(&edits);
        if material_leaks(&shape.targets, &edits, &edits_canonical)
        {
            return Err(invalid("the replacement material echoed a masked value or nonce"));
        }
        let all: Vec<&Verified> = verified.iter().collect();
        let (before, before_ns) = run(git, fixed, &[])?;
        let (after, full_after_ns) = run(git, fixed, &all)?;
        let mut solo_runs = Vec::with_capacity(solos.len());
        for key in &solos {
            let mine: Vec<&Verified> = verified.iter().filter(|v| v.target == *key).collect();
            let (steps, ns) = run(git, fixed, &mine)?;
            solo_runs.push(GroupReplay {
                members: vec![key.clone()],
                after: steps,
                elapsed_ns: ns,
            });
        }
        let mut group_runs = Vec::with_capacity(groups.len());
        for members in &groups {
            let mine: Vec<&Verified> = verified.iter().filter(|v| members.contains(&v.target)).collect();
            let (steps, ns) = run(git, fixed, &mine)?;
            group_runs.push(GroupReplay {
                members: members.clone(),
                after: steps,
                elapsed_ns: ns,
            });
        }
        shape.before = before;
        shape.after = after;
        let input = LocateInput {
            full: shape,
            before_ns,
            full_after_ns,
            solos: solo_runs,
            groups: group_runs,
        };
        let located = locate(&input)?;
        let edits_hash = sha(&[EDITS_DOMAIN, &edits_canonical]);
        Ok((GitPreview {
            fixed: fixed.clone(),
            config: fixed.config_digest(),
            edits,
            located,
            edits_canonical,
            edits_hash,
        }, input.full.targets))
    }

    const BIND_DOMAIN: &[u8] = b"cretula/v1/git-purge-bound-plan\0";
    const MANIFEST_DOMAIN: &[u8] = b"cretula/v1/git-purge-offline-manifest\0";
    const OWNER_DOMAIN: &[u8] = b"cretula/v1/git-purge-owner-scope\0";
    const BIND_VERSION: i64 = 1;
    const MAX_BINDING_BYTES: usize = 8192;
    const MANIFEST_VERSION: u8 = 1;

    raw_pub! {
    /// Inputs of [`preview_bound`]: the caller's word for the local plan.
    /// A fixture's only; the formal entry ([`preview_purge_git`]) makes the
    /// local plan hash itself on the view it previews, and P1 makes it
    /// again under the lock. Public with `raw` only.
    pub struct BoundLocal<'a> {
        /// Store identity from the local preview.
        pub store_uuid: [u8; 16],
        /// Complete local plan commitment before adding Git.
        pub plan_hash: Hash,
        /// Fixed local request, including the P1 header.
        pub request: &'a PurgeRequest,
    }
    }

    /// Durable Git commitment, stored in P1 with the scan credential and
    /// accepted authorization. Decoding checks the expected commitment.
    #[derive(Clone, PartialEq, Eq)]
    pub struct GitBinding {
        fixed: FixedSource,
        store_uuid: [u8; 16],
        local_hash: Hash,
        config: Hash,
        class: purge_plan::PlanClass,
        comparison: Hash,
        edits: Hash,
        owner_scope: Hash,
        manifest: Hash,
    }

    impl GitBinding {
        /// Versioned CE preimage of the effective plan hash, after its domain.
        ///
        /// # Errors
        ///
        /// The source lacks a ref binding or the CE cannot be encoded.
        pub fn encode(&self) -> Result<Vec<u8>> {
            let binding = self.fixed.binding.as_ref().ok_or(Error::Stale)?;
            let hash = |h: Hash| Value::Bytes(h.0.to_vec());
            ce::encode(&Value::List(vec![
                Value::Int(BIND_VERSION), Value::Bytes(self.store_uuid.to_vec()),
                hash(self.local_hash), hash(binding.repo), Value::Str(binding.name.clone()),
                Value::Bytes(self.fixed.pin.as_bytes().to_vec()), hash(self.fixed.genesis),
                Value::Int(self.fixed.now_ms), hash(self.config), Value::Int(i64::from(self.class.code())),
                hash(self.comparison), hash(self.edits), hash(self.owner_scope), hash(self.manifest),
            ])).map_err(|_| invalid("invalid Git plan binding"))
        }

        /// Reads a binding against a plan hash from trusted P1 state.
        ///
        /// # Errors
        ///
        /// Invalid layout, unknown format, or a commitment mismatch.
        pub fn decode(bytes: &[u8], expected: Hash) -> Result<Self> {
            let bad = || invalid("invalid Git plan binding");
            if bytes.len() > MAX_BINDING_BYTES {
                return Err(bad());
            }
            let Value::List(values) = ce::decode(bytes).map_err(|_| bad())? else { return Err(bad()) };
            let [
                Value::Int(BIND_VERSION), Value::Bytes(uuid), Value::Bytes(local), Value::Bytes(repo),
                Value::Str(name), Value::Bytes(pin), Value::Bytes(genesis), Value::Int(now_ms), Value::Bytes(config),
                Value::Int(class), Value::Bytes(comparison), Value::Bytes(edits), Value::Bytes(owner), Value::Bytes(manifest),
            ] = values.as_slice() else { return Err(bad()) };
            let hash = |v: &[u8]| v.try_into().map(Hash).map_err(|_| bad());
            let pin = Oid::from_bytes(pin).filter(|p| !p.is_zero()).ok_or_else(bad)?;
            if !valid_bound_ref(name) {
                return Err(bad());
            }
            let class = match class {
                1 => purge_plan::PlanClass::Same,
                2 => purge_plan::PlanClass::HistoryNeedsOwner,
                3 => purge_plan::PlanClass::Refuse,
                _ => return Err(bad()),
            };
            let fixed = FixedSource {
                pin, genesis: hash(genesis)?, now_ms: *now_ms,
                binding: Some(RefBinding { repo: hash(repo)?, name: name.clone() }),
            };
            let out = Self {
                fixed, store_uuid: uuid.as_slice().try_into().map_err(|_| bad())?,
                local_hash: hash(local)?, config: hash(config)?, class,
                comparison: hash(comparison)?, edits: hash(edits)?,
                owner_scope: hash(owner)?, manifest: hash(manifest)?,
            };
            if sha(&[BIND_DOMAIN, bytes]) != expected {
                return Err(Error::Tampered { what: "Git plan binding" });
            }
            Ok(out)
        }

        /// Effective P1 plan hash for the owner claim, report and credential.
        ///
        /// # Errors
        ///
        /// As for [Self::encode].
        pub fn plan_hash(&self) -> Result<Hash> {
            Ok(sha(&[BIND_DOMAIN, &self.encode()?]))
        }

        /// Checks the original repo, exact ref, full pin and replay rule.
        /// Call again inside the maintenance lock immediately before rename.
        ///
        /// # Errors
        ///
        /// A stale source or rule, unsupported identity, or source I/O.
        pub fn check_source(&self, git: &mut Git, ref_name: &str) -> Result<()> {
            stable_repo_identity()?;
            if self.config != self.fixed.config_digest() {
                return Err(Error::Stale);
            }
            self.fixed.check_ref(git, ref_name).map_err(safe_error)
        }

        /// [`Self::check_source`] at the exact ref the binding commits to:
        /// what the formal entries run under the maintenance lock before P1
        /// and immediately before every rename.
        ///
        /// # Errors
        ///
        /// As [`Self::check_source`].
        pub fn check(&self, git: &mut Git) -> Result<()> {
            let name = self.fixed.ref_name().ok_or(Error::Stale)?.to_owned();
            self.check_source(git, &name)
        }

        /// The exact ref the binding commits to.
        #[must_use]
        pub fn ref_name(&self) -> Option<&str> {
            self.fixed.ref_name()
        }

        /// Checks the freshly recomputed local-plan commitment.
        ///
        /// # Errors
        ///
        /// Stale when the complete local plan changed.
        pub fn check_local(&self, local_hash: Hash) -> Result<()> {
            if local_hash != self.local_hash {
                return Err(Error::Stale);
            }
            Ok(())
        }

        /// Verifies the exact offline bytes against this trusted binding.
        /// Suitable after P1, when the original values are unavailable.
        ///
        /// # Errors
        ///
        /// Invalid format, stale for another plan, or a tampered body.
        pub fn verify_manifest(&self, bytes: &[u8]) -> Result<()> {
            if self.class == purge_plan::PlanClass::Refuse {
                return Err(invalid("the Git comparison refused replacement"));
            }
            let Some((&MANIFEST_VERSION, bytes)) = bytes.split_first() else {
                return Err(invalid("invalid Git offline manifest format"));
            };
            let Some((plan, body)) = bytes.split_at_checked(32) else {
                return Err(invalid("truncated Git offline manifest"));
            };
            if plan != self.plan_hash()?.0 {
                return Err(Error::Stale);
            }
            if sha(&[MANIFEST_DOMAIN, body]) != self.manifest {
                return Err(Error::Tampered { what: "Git offline manifest" });
            }
            Ok(())
        }

        /// Verifies the single owner purge claim in the snapshot's effective
        /// trust view, for this store and plan.
        ///
        /// # Errors
        ///
        /// Authentication failure, stale store identity, or unreadable trust.
        pub fn verify_owner(&self, view: &OsSnapshot, owner: &SignedClaim) -> Result<()> {
            self.verify_owner_in(view, owner)
        }

        /// Same check as [`Self::verify_owner`] against any trusted reader.
        ///
        /// # Errors
        ///
        /// As for [`Self::verify_owner`].
        pub(crate) fn verify_owner_in(&self, view: &dyn BackendRead, owner: &SignedClaim) -> Result<()> {
            self.check_store(view)?;
            let key = verify_owner_claim(self, owner)?;
            let (_, trust_view) = crate::guard::gate::trusted_view(view).map_err(safe_error)?;
            if !trust_view.trust.is_some_and(|trust| trust.anchor().may_sign(Role::Owner, key)) {
                return Err(invalid("the purge signer is not an effective owner"));
            }
            Ok(())
        }

        fn check_store(&self, view: &dyn BackendRead) -> Result<()> {
            if view.store_uuid() != Some(self.store_uuid) || view.genesis_anchor() != Some(self.fixed.genesis) {
                return Err(Error::Stale);
            }
            Ok(())
        }

        /// History differs only inside the promised past. The rule requires an
        /// owner for this allowance (`allow_history_only`); a maintainer or
        /// an ordinary confirmation does not qualify.
        #[must_use]
        pub fn allows_history_only(&self) -> bool {
            self.class == purge_plan::PlanClass::HistoryNeedsOwner
        }

        /// Digest of the offline body. It is a field of [`Self::encode`], so
        /// [`Self::plan_hash`] changes when the list changes.
        #[must_use]
        pub fn manifest_commitment(&self) -> Hash {
            self.manifest
        }
    }

    fn owner_scope(session: Hash, reason: &str, targets: &[(String, String, Hash)]) -> Hash {
        let mut bytes = session.0.to_vec();
        put_raw(&mut bytes, reason.as_bytes());
        put_leb(&mut bytes, targets.len() as u64);
        for (table, id, version) in targets {
            put_raw(&mut bytes, table.as_bytes());
            put_raw(&mut bytes, id.as_bytes());
            bytes.extend_from_slice(&version.0);
        }
        sha(&[OWNER_DOMAIN, &bytes])
    }

    fn verify_owner_claim<'a>(binding: &GitBinding, owner: &'a SignedClaim) -> Result<&'a crate::evidence::PublicKey> {
        let bad = || invalid("the owner purge authorization does not match this Git plan");
        let c = &owner.claim;
        // The purpose first, on its own: an ordinary confirmation, an
        // emergency, or a maintenance authorization is never this claim,
        // whatever its body (audit: not only through `purge_targets`).
        if c.kind != "purge" {
            return Err(invalid("the owner authorization is not a purge claim"));
        }
        if binding.class == purge_plan::PlanClass::Refuse
            || owner.malformed().is_some() || c.actor != Role::Owner.as_str()
            || c.subject != Subject::Change(binding.plan_hash()?)
        {
            return Err(bad());
        }
        let targets = c.purge_targets().ok_or_else(bad)?;
        let reason = c.body.iter().find_map(|(k, v)| match v {
            Value::Str(reason) if k == "reason" => Some(reason.as_str()),
            _ => None,
        }).ok_or_else(bad)?;
        if owner_scope(c.session, reason, &targets) != binding.owner_scope || !owner.verify_sig().unwrap_or(false) {
            return Err(bad());
        }
        Ok(owner.sig.as_ref().ok_or_else(bad)?.key())
    }

    /// Safe summary before replacement material may be issued.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GitDiagnostic {
        /// Worst class over all verified runs.
        pub class: purge_plan::PlanClass,
        /// Some effects cancelled in the full run.
        pub cancelled: bool,
        /// Number of history differences across all runs.
        pub history_differences: usize,
        /// Earliest refused step and its failing promised field.
        pub first: Option<(u64, purge_plan::DiffField)>,
    }

    /// Why a request for offline replacement bytes stopped.
    #[derive(Debug)]
    pub enum DeliveryError {
        /// The comparison found a difference in the promise.
        Refused,
        /// The history exception requires an owner claim.
        OwnerRequired,
        /// A supplied claim failed the authorization check.
        Authorization(Error),
        /// The plan or source is stale, unreadable or invalid.
        Plan(Error),
    }

    /// Engine-produced bound comparison. Replacement bytes are available
    /// only after checking the class, current source and authorization.
    pub struct BoundGitPlan {
        binding: GitBinding,
        diagnostic: GitDiagnostic,
        /// Class, counts, the earliest refusal, and the pinned commit id.
        /// No path, replacement, or target value.
        summary: Vec<u8>,
        offline: Vec<u8>,
    }

    impl BoundGitPlan {
        /// Commitment for the bound P1 preview and durable record.
        #[must_use]
        pub fn binding(&self) -> &GitBinding {
            &self.binding
        }

        /// Summary with no source paths, record keys or replacement bytes.
        #[must_use]
        pub fn diagnostic(&self) -> GitDiagnostic {
            self.diagnostic
        }

        /// Whether the offline replacement list needs an owner (`allow_history_only`).
        #[must_use]
        pub fn allows_history_only(&self) -> bool {
            self.binding.allows_history_only()
        }

        /// History-difference summary safe to show before an owner claim.
        /// Replacement bytes stay in [`Self::offline_manifest`].
        #[must_use]
        pub fn history_summary(&self) -> &[u8] {
            &self.summary
        }

        /// Checks the same plan immediately before signing: on `view`, a
        /// fresh snapshot of the store, the local version 2 plan of `req`
        /// is made again with the whole local base and must be the one the
        /// binding commits to; then the store and the Git source. Returns
        /// the effective plan hash the owner signs.
        ///
        /// # Errors
        ///
        /// Refused comparisons, stale plan, store or source, or source I/O.
        pub fn check_before_signing(&self, git: &mut Git, view: &OsSnapshot, req: &PurgeRequest) -> Result<Hash> {
            self.check_signing_at(git, view, crate::trash::formal_local_hash(view, req).map_err(safe_error)?)
        }

        raw_pub! {
        /// [`Self::check_before_signing`] with the caller's local plan hash
        /// (fixtures). Public with `raw` only.
        ///
        /// # Errors
        ///
        /// As [`Self::check_before_signing`].
        pub fn check_before_signing_fixture(&self, git: &mut Git, view: &OsSnapshot, local_hash: Hash) -> Result<Hash> {
            self.check_signing_at(git, view, local_hash)
        }
        }

        fn check_signing_at(&self, git: &mut Git, view: &OsSnapshot, local_hash: Hash) -> Result<Hash> {
            if self.diagnostic.class == purge_plan::PlanClass::Refuse {
                return Err(invalid("the Git comparison refused replacement"));
            }
            self.binding.check_store(view)?;
            self.binding.check_local(local_hash)?;
            self.binding.check(git)?;
            self.binding.plan_hash()
        }

        /// Issues checked bytes for the fixed name [`OFFLINE_FILENAME`].
        /// Publish via the safe single-file publisher. On `view`, a fresh
        /// snapshot of the store, the local version 2 plan of `req` is made
        /// again with the whole local base and must be the one the binding
        /// commits to; the store, the Git source (before and after), the
        /// class, the owner's claim, and the list's commitment are checked.
        /// No caller's word for the local plan is taken.
        ///
        /// # Errors
        ///
        /// Source, plan, classification or owner authorization failure.
        pub fn offline_manifest(
            &self, git: &mut Git, view: &OsSnapshot, req: &PurgeRequest, owner: Option<&SignedClaim>,
        ) -> std::result::Result<&[u8], DeliveryError> {
            if self.diagnostic.class == purge_plan::PlanClass::Refuse {
                return Err(DeliveryError::Refused);
            }
            let local_hash = crate::trash::formal_local_hash(view, req).map_err(|e| DeliveryError::Plan(safe_error(e)))?;
            self.manifest_at(git, view, local_hash, owner)
        }

        raw_pub! {
        /// [`Self::offline_manifest`] with the caller's local plan hash
        /// (fixtures). Public with `raw` only.
        ///
        /// # Errors
        ///
        /// As [`Self::offline_manifest`].
        pub fn offline_manifest_fixture(
            &self, git: &mut Git, view: &OsSnapshot, local_hash: Hash, owner: Option<&SignedClaim>,
        ) -> std::result::Result<&[u8], DeliveryError> {
            self.manifest_at(git, view, local_hash, owner)
        }
        }

        fn manifest_at(
            &self, git: &mut Git, view: &OsSnapshot, local_hash: Hash, owner: Option<&SignedClaim>,
        ) -> std::result::Result<&[u8], DeliveryError> {
            if self.diagnostic.class == purge_plan::PlanClass::Refuse {
                return Err(DeliveryError::Refused);
            }
            let ref_name = self.binding.ref_name().ok_or(DeliveryError::Plan(Error::Stale))?.to_owned();
            let ref_name = ref_name.as_str();
            self.binding.check_store(view).map_err(DeliveryError::Plan)?;
            self.binding.check_local(local_hash).map_err(DeliveryError::Plan)?;
            self.binding.check_source(git, ref_name).map_err(DeliveryError::Plan)?;
            if self.allows_history_only() {
                let claim = owner.ok_or(DeliveryError::OwnerRequired)?;
                self.binding.verify_owner(view, claim).map_err(DeliveryError::Authorization)?;
            } else if let Some(claim) = owner {
                self.binding.verify_owner(view, claim).map_err(DeliveryError::Authorization)?;
            }
            self.binding.verify_manifest(&self.offline).map_err(DeliveryError::Plan)?;
            self.binding.check_source(git, ref_name).map_err(DeliveryError::Plan)?;
            Ok(&self.offline)
        }
    }

    /// Fixed, checked filename for offline publication.
    pub const OFFLINE_FILENAME: &str = "purge-git-manifest.bin";

    fn valid_bound_ref(name: &str) -> bool {
        name.starts_with("refs/") && name.len() <= purge_plan::MAX_REF_NAME
    }

    fn stable_repo_identity() -> Result<()> {
        if cfg!(unix) {
            Ok(())
        } else {
            Err(invalid("Git plan binding requires a stable repository directory identity"))
        }
    }

    fn safe_error(error: Error) -> Error {
        match error {
            Error::Stale | Error::NotFound | Error::Limit { .. } => error,
            Error::Io(e) => Error::Io(e.raw_os_error().map_or_else(|| e.kind().into(), std::io::Error::from_raw_os_error)),
            _ => invalid("the Git plan or its trusted source could not be verified"),
        }
    }

    /// A formal Git purge preview: the local formal preview made on
    /// one view with the binding's effective plan hash (its report, the
    /// simulated claim, and the credential), and the bound Git plan whose
    /// local commitment is the version 2 plan hash made on that same view.
    pub struct GitPurgePreview {
        /// The local preview. Its `plan_hash` is the effective plan hash
        /// ([`GitBinding::plan_hash`]), the subject of the owner's `purge`
        /// claim; its report and report hash are what the ordinary
        /// confirmations sign.
        pub local: crate::trash::PurgeLocalPreview,
        plan: BoundGitPlan,
    }

    impl GitPurgePreview {
        /// The bound Git plan: diagnostic, summary, the binding, and the
        /// offline list behind its checks.
        #[must_use]
        pub fn plan(&self) -> &BoundGitPlan {
            &self.plan
        }

        /// What `trash::purge_apply_git_os` takes; `None` when the local
        /// preview has no report (it was refused).
        #[must_use]
        pub fn intent(&self) -> Option<crate::trash::GitPurgeIntent<'_>> {
            Some(crate::trash::GitPurgeIntent { local: self.local.intent()?, plan: &self.plan })
        }
    }

    /// The formal Git purge preview on an engine-opened snapshot,
    /// at the engine's clock: the local plan of `req` is made on the one
    /// view with its whole local base (version 2), the Git plan bound to it
    /// ([`preview_bound`]'s checks), and the local report, the simulated
    /// claim, and the credential made with the binding's effective plan
    /// hash. No caller's word for the local plan is taken. Read only.
    ///
    /// # Errors
    ///
    /// As [`crate::trash::preview_purge_local`] and the bound Git preview;
    /// Stale when the snapshot is not of the source's genesis.
    pub fn preview_purge_git(
        snapshot: &OsSnapshot, git: &mut Git, fixed: &FixedSource, request: &PreviewRequest, keeps: &BTreeSet<KeepLocation>,
        req: &PurgeRequest,
    ) -> Result<GitPurgePreview> {
        let now_ms = match crate::guard::gate::local_clock() {
            Ok(now) => now,
            Err(e) => {
                let mut observed = ObservedOriginals::from_request(request);
                observed.try_expand_from_git(git, fixed, request);
                observed.try_expand_from_store(snapshot, request);
                return Err(withhold(e, &observed));
            }
        };
        preview_git_at(snapshot, git, fixed, request, keeps, req, now_ms)
    }

    raw_pub! {
    /// [`preview_purge_git`] on a caller's store at `now_ms` (tests).
    /// Public with `raw` only.
    ///
    /// # Errors
    ///
    /// As [`preview_purge_git`].
    pub fn preview_purge_git_fixture(
        b: &dyn crate::storage::ReadStore, git: &mut Git, fixed: &FixedSource, request: &PreviewRequest, keeps: &BTreeSet<KeepLocation>,
        req: &PurgeRequest, now_ms: i64,
    ) -> Result<GitPurgePreview> {
        preview_git_at(b, git, fixed, request, keeps, req, now_ms)
    }
    }

    fn preview_git_at(
        b: &dyn crate::storage::ReadStore, git: &mut Git, fixed: &FixedSource, request: &PreviewRequest, keeps: &BTreeSet<KeepLocation>,
        req: &PurgeRequest, now_ms: i64,
    ) -> Result<GitPurgePreview> {
        let mut observed = ObservedOriginals::from_request(request);
        let result = (|| -> Result<GitPurgePreview> {
            let mut bound = None;
            let local = crate::trash::preview_local_bound(
                b,
                req,
                now_ms,
                Some(&mut |r: &dyn BackendRead, local_hash: Hash| {
                    if r.genesis_anchor() != Some(fixed.genesis()) {
                        return Err(Error::Stale);
                    }
                    let store_uuid = r.store_uuid().ok_or(Error::Stale)?;
                    let plan = bound_preview(
                        git,
                        fixed,
                        request,
                        keeps,
                        BoundLocal { store_uuid, plan_hash: local_hash, request: req },
                        &mut observed,
                    )?;
                    let out = (plan.binding.plan_hash()?, plan.binding.encode()?.len());
                    bound = Some(plan);
                    Ok(out)
                }),
            )?;
            let plan = bound.ok_or(Error::Stale)?;
            Ok(GitPurgePreview { local, plan })
        })();
        match result {
            Ok(ok) => Ok(ok),
            Err(e) => {
                observed.try_expand_from_git(git, fixed, request);
                observed.try_expand_from_store(b, request);
                Err(withhold(e, &observed))
            }
        }
    }

    raw_pub! {
    /// Previews the bound plan using verified coverage and matching local
    /// targets, with the caller's word for the local plan (`local`): a
    /// fixture's. The formal entry is [`preview_purge_git`]. Public with
    /// `raw` only.
    ///
    /// # Errors
    ///
    /// Unstable source identity, stale ref, inconsistent targets or request,
    /// a replay or coverage failure, or sensitive data in output (the fixed
    /// output name [`OFFLINE_FILENAME`] included).
    pub fn preview_bound(
        git: &mut Git, fixed: &FixedSource, request: &PreviewRequest, keeps: &BTreeSet<KeepLocation>, local: BoundLocal<'_>,
    ) -> Result<BoundGitPlan> {
        let mut observed = ObservedOriginals::from_request(request);
        match bound_preview(git, fixed, request, keeps, local, &mut observed) {
            Ok(plan) => Ok(plan),
            Err(e) => {
                observed.try_expand_from_git(git, fixed, request);
                Err(withhold(e, &observed))
            }
        }
    }
    }

    struct ObservedOriginals {
        fields: Vec<OriginalField>,
        covered_targets: Vec<bool>,
    }

    impl ObservedOriginals {
        fn from_request(request: &PreviewRequest) -> Self {
            let mut fields = Vec::new();
            let mut covered_targets = Vec::with_capacity(request.targets.len());
            for t in &request.targets {
                fields.extend(t.original.iter().cloned());
                covered_targets.push(!t.original.is_empty());
            }
            Self { fields, covered_targets }
        }

        fn record_for(&mut self, request: &PreviewRequest, key: &TargetKey, origs: &[OriginalField]) {
            self.fields.extend(origs.iter().cloned());
            for (idx, t) in request.targets.iter().enumerate() {
                if same_key(key, t) {
                    self.covered_targets[idx] = true;
                }
            }
        }

        fn all_known(&self) -> bool {
            self.covered_targets.iter().all(|&ok| ok)
        }

        fn try_expand_from_git(&mut self, git: &mut Git, fixed: &FixedSource, request: &PreviewRequest) {
            if self.all_known() {
                return;
            }
            let Ok(raw_chain) = pinned_chain(git, fixed) else { return };
            let chain: BTreeSet<Vec<u8>> = raw_chain.iter().map(|c| c.oid.as_bytes().to_vec()).collect();
            for e in &request.edits {
                let Some(idx) = request.targets.iter().position(|t| same_key(&e.target, t)) else { continue };
                if self.covered_targets[idx] {
                    continue;
                }
                let (commit, path, is_block) = match &e.replacement {
                    Replacement::Block { commit, path, .. } => (commit, path, true),
                    Replacement::BadFile { commit, path } => (commit, path, false),
                };
                if !chain.contains(commit.as_bytes()) {
                    continue;
                }
                let Some(text) = std::str::from_utf8(path).ok().filter(|t| t.starts_with("db/") && !t.ends_with('/')) else {
                    continue;
                };
                let Ok(Some(entry)) = git.path_entry(commit, text) else { continue };
                let Ok(BlobRead::Bytes(bytes)) = git.read_blob(entry.mode, &entry.oid) else { continue };
                let full = if is_block {
                    dump::classify(text, &bytes).ok().and_then(|p| matching_full(&p.dump, &e.target).ok().flatten())
                } else {
                    vtx::parse_loose_bytes(&bytes).ok().and_then(|d| matching_full(&d, &e.target).ok().flatten())
                };
                if let Some(full) = full
                    && let Ok(origs) = originals(&full)
                {
                    self.record_for(request, &e.target, &origs);
                }
            }
        }

        fn try_expand_from_store(&mut self, b: &dyn crate::storage::ReadStore, request: &PreviewRequest) {
            if self.all_known() {
                return;
            }
            let Ok(snap) = b.snapshot() else { return };
            for (idx, t) in request.targets.iter().enumerate() {
                if self.covered_targets[idx] {
                    continue;
                }
                let Ok(Some(obj)) = snap.object(&t.record_hash) else { continue };
                if obj.kind != crate::storage::ObjKind::RECORD {
                    continue;
                }
                let Ok(full) = crate::record::Record::decode(&obj.bytes) else { continue };
                if full.table == t.table
                    && full.id == t.id
                    && full.hash().ok() == Some(t.record_hash)
                    && let Ok(origs) = originals(&full)
                {
                    self.fields.extend(origs);
                    self.covered_targets[idx] = true;
                }
            }
        }
    }

    const WITHHELD: [&str; 6] = [
        "git-diagnostic-withheld: the diagnostic would echo a masked value or nonce",
        "withheld",
        "E0",
        "E1",
        "#",
        "",
    ];

    /// Structured codes carrying no English prose words, used when a preview
    /// fails before every target's originals could be expanded.
    const STRUCTURED_SAFE: [&str; 4] = ["E0", "E1", "#", ""];

    fn leaks_any(text: &str, fields: &[OriginalField]) -> bool {
        fields.iter().any(|f| {
            purge_plan::nonce_leaks(text.as_bytes(), &f.nonce) || contains_bytes(text.as_bytes(), &f.value)
        })
    }

    fn same_class_safe(e: &Error, allow_prose: bool, fields: &[OriginalField]) -> Option<Error> {
        let codes: &[&str] = if allow_prose { &WITHHELD } else { &STRUCTURED_SAFE };
        let ok = |cand: Error| (!leaks_any(&cand.to_string(), fields)).then_some(cand);
        match e {
            Error::Invalid { .. } => codes.iter().find_map(|w| ok(invalid(w))),
            Error::Io(io_e) => {
                if allow_prose {
                    ok(Error::Io(std::io::Error::from(io_e.kind())))
                        .or_else(|| ok(Error::Io(std::io::Error::other(""))))
                } else {
                    ok(Error::Io(std::io::Error::other("")))
                }
            }
            Error::Corrupt { .. } => {
                let first = if allow_prose { ok(Error::Corrupt { page: None, what: "withheld" }) } else { None };
                first.or_else(|| ok(Error::Corrupt { page: None, what: "" }))
            }
            Error::Tampered { .. } => {
                let first = if allow_prose { ok(Error::Tampered { what: "withheld" }) } else { None };
                first.or_else(|| ok(Error::Tampered { what: "" }))
            }
            Error::Busy { .. } => {
                let first = if allow_prose { ok(Error::Busy { what: "withheld" }) } else { None };
                first.or_else(|| ok(Error::Busy { what: "" }))
            }
            Error::NotRecoverable { .. } => {
                let first = if allow_prose { ok(Error::NotRecoverable { reason: "withheld" }) } else { None };
                first.or_else(|| ok(Error::NotRecoverable { reason: "" }))
            }
            Error::Limit { max, .. } => {
                let first = if allow_prose { ok(Error::Limit { what: "withheld", max: *max }) } else { None };
                first.or_else(|| ok(Error::Limit { what: "", max: 0 }))
            }
            Error::Parse { .. } => ok(Error::Parse { file: None, line: 0, msg: String::new() }),
            _ => None,
        }
    }

    fn fallback_safe(fields: &[OriginalField], codes: &[&str]) -> Error {
        let ok = |cand: Error| (!leaks_any(&cand.to_string(), fields)).then_some(cand);
        if let Some(found) = codes.iter().find_map(|w| ok(invalid(w))) {
            return found;
        }
        for cand in [
            Error::NotFound,
            Error::Corrupt { page: None, what: "" },
            Error::Tampered { what: "" },
            Error::Busy { what: "" },
            Error::Purged,
            Error::Locked,
            Error::Truncated,
            Error::Limit { what: "", max: 0 },
            Error::Io(std::io::Error::other("")),
            Error::Parse { file: None, line: 0, msg: String::new() },
            Error::Stale,
        ] {
            if let Some(found) = ok(cand) {
                return found;
            }
        }
        invalid("")
    }

    /// An error of a Git purge preview whose text holds a target's
    /// original value or nonce (supplied by the caller or expanded from a
    /// verified record) is replaced by a safe code of the same error class
    /// that holds neither; every fallback candidate is re-checked against
    /// the full set. When a preview fails before every target's originals
    /// can be expanded, dynamic prose is withheld into a structured safe
    /// code while preserving the error class.
    fn withhold(e: Error, observed: &ObservedOriginals) -> Error {
        if observed.all_known() {
            if !leaks_any(&e.to_string(), &observed.fields) {
                return e;
            }
            same_class_safe(&e, true, &observed.fields)
                .unwrap_or_else(|| fallback_safe(&observed.fields, &WITHHELD))
        } else {
            if let Some(safe) = same_class_safe(&e, false, &observed.fields) {
                return safe;
            }
            let has_dynamic_text = matches!(
                e,
                Error::Invalid { .. }
                    | Error::Io(_)
                    | Error::Corrupt { .. }
                    | Error::Tampered { .. }
                    | Error::Busy { .. }
                    | Error::NotRecoverable { .. }
                    | Error::Limit { .. }
                    | Error::Parse { .. }
            );
            if !has_dynamic_text && !leaks_any(&e.to_string(), &observed.fields) {
                return e;
            }
            fallback_safe(&observed.fields, &STRUCTURED_SAFE)
        }
    }

    fn bound_preview(
        git: &mut Git,
        fixed: &FixedSource,
        request: &PreviewRequest,
        keeps: &BTreeSet<KeepLocation>,
        local: BoundLocal<'_>,
        observed: &mut ObservedOriginals,
    ) -> Result<BoundGitPlan> {
        stable_repo_identity()?;
        let ref_name = fixed.ref_name().ok_or(Error::Stale)?;
        if !valid_bound_ref(ref_name) {
            return Err(invalid("invalid Git plan ref"));
        }
        let targets: Vec<_> = local.request.targets.iter().map(|t| (t.table.clone(), t.id.clone(), t.version)).collect();
        let git_keys = request.targets.iter().map(|t| (&t.table, &t.id, t.record_hash)).collect::<BTreeSet<_>>();
        if targets.len() != git_keys.len() || targets.windows(2).any(|w| w[0] >= w[1])
            || !targets.iter().all(|(t, i, h)| git_keys.contains(&(t, i, *h)))
        {
            return Err(invalid("the local and Git plans name different targets"));
        }
        let session = crate::session::Session::from_record(&local.request.header).and_then(|s| s.id()).map_err(safe_error)?;
        let (verified, witnesses) = covered(git, fixed, request, keeps, Some(observed)).map_err(safe_error)?;
        let located = verified.located();
        let diagnostic = GitDiagnostic {
            class: located.class, cancelled: located.cancelled,
            history_differences: located.full.historical.len()
                + located.solos.iter().chain(&located.groups).map(|g| g.plan.historical.len()).sum::<usize>(),
            first: located.first.as_ref().map(|f| (f.diff.step, f.diff.field)),
        };
        let summary = history_summary_bytes(&diagnostic, fixed.pin());
        let body = manifest_body(&verified, keeps);
        let binding = GitBinding {
            fixed: fixed.clone(), store_uuid: local.store_uuid, local_hash: local.plan_hash,
            config: verified.config(), class: located.class, comparison: located.hash(), edits: verified.edits_hash(),
            owner_scope: owner_scope(session, &local.request.reason, &targets), manifest: sha(&[MANIFEST_DOMAIN, &body]),
        };
        let mut offline = vec![MANIFEST_VERSION];
        offline.extend_from_slice(&binding.plan_hash()?.0);
        offline.extend_from_slice(&body);
        let encoded = binding.encode()?;
        let leaks = |out: &[u8]| {
            witnesses.iter().flat_map(|t| &t.original).any(|f| purge_plan::nonce_leaks(out, &f.nonce) || contains_bytes(out, &f.value))
        };
        if [&offline[..], &encoded[..], &summary[..]].into_iter().any(leaks) {
            return Err(invalid("the Git plan output echoed a masked value or nonce"));
        }
        // The fixed name the list is published under is output too: a
        // target value or nonce it holds stops the plan before anything is
        // issued, with a diagnosis that names neither.
        if leaks(OFFLINE_FILENAME.as_bytes()) {
            return Err(invalid("the Git plan output name echoes a masked value"));
        }
        if diagnostic.class == purge_plan::PlanClass::Refuse {
            offline.clear();
        }
        Ok(BoundGitPlan { binding, diagnostic, summary, offline })
    }

    fn history_summary_bytes(diag: &GitDiagnostic, pin: &Oid) -> Vec<u8> {
        let mut out = vec![diag.class.code(), u8::from(diag.cancelled)];
        put_leb(&mut out, diag.history_differences as u64);
        match diag.first {
            Some((step, field)) => {
                out.push(1);
                put_leb(&mut out, step);
                out.push(field.code());
            }
            None => out.push(0),
        }
        put_raw(&mut out, pin.as_bytes());
        out
    }

    // The body contains length-prefixed located and full comparison bytes,
    // then a run count and each run's comparison (solos, then groups).
    // Next come the edit index, replacement count and bodies in index order,
    // then the count and exact positions of explicit keeps.
    fn manifest_body(preview: &GitPreview, keeps: &BTreeSet<KeepLocation>) -> Vec<u8> {
        let located = preview.located();
        let mut body = Vec::new();
        put_raw(&mut body, located.canonical());
        put_raw(&mut body, located.full.canonical());
        put_leb(&mut body, (located.solos.len() + located.groups.len()) as u64);
        for run in located.solos.iter().chain(&located.groups) {
            put_raw(&mut body, run.plan.canonical());
        }
        put_raw(&mut body, preview.edits_canonical());
        put_leb(&mut body, preview.edits().len() as u64);
        for edit in preview.edits() {
            put_raw(&mut body, &edit.replacement);
        }
        put_leb(&mut body, keeps.len() as u64);
        for keep in keeps {
            put_raw(&mut body, keep.commit.as_bytes());
            put_raw(&mut body, &keep.path);
            put_raw(&mut body, keep.blob.as_bytes());
            match keep.record_hash {
                Some(hash) => put_raw(&mut body, &hash.0),
                None => put_raw(&mut body, &[]),
            }
        }
        body
    }
}
