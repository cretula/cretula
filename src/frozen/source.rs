// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Formal source section (`SRCS`) and the publish gate.
//!
//! The payload is one CE map of exactly five keys, in order: `version`
//! (int 1), `tree`, `state`, `git`, `policy`. `tree` is `["db"]` or
//! `["level", L]` with `L` in `0..=255`. `Level(0)` is a grade level, not
//! the database. `state` is the two-key map `db_root`, `level_roots`. There
//! is no `as_of_ms` and no `seen`; a sixth key of any name is refused.
//!
//! The header root is the database root or the one selected level root.
//! The snapshot root is [`State::hash`]. A zero root still decodes: the
//! frame allows it, and the state hash then refuses it.
//!
//! [`check_build`], [`check_snapshot_message`], and [`check_release_message`]
//! are the three entries. Each takes `Option<&T>` with `T: TicketFacts`; the
//! only production ticket is `replay::PublishTicket`. Any open held version
//! refuses first ([`Error::Pending`]), then a missing ticket refuses
//! ([`Error::Invalid`]), then the ticket must name the same state, state
//! hash, target Git id, and policy as the bound source. None of them writes
//! a pack or builds signing bytes: they return a [`Cleared`] marker only.
//!
//! `source_of` makes the source of a ticket, and `check_previous` ties the
//! ticket's previous published position to the last formal release. That
//! release is a [`PreviousRelease`] of a [`PublishedRecord`] (the last
//! issued trust file and its release's pack, verified again in full), never
//! a caller-built [`Source`]. It is the previous point itself while its Git
//! id is still on the replayed chain; only when the id is really off the
//! chain does the owner's signed [`OwnerPoint`] stand in.

use super::format::SEC_SRCS;
use super::pack::Candidate;
use crate::ce::{self, Value};
use crate::commit::State;
use crate::error::{Error, Result};
#[cfg(feature = "store")]
use crate::evidence::{AnchorView, Role};
use crate::evidence::Sig;
use crate::evidence::trust_bundle::{TrustFloor, VerifiedBundle, open_trust_bundle, seal_from_bytes};
use crate::frozen::verified::TrustedInputs;
use crate::frozen_state::{Device, DeviceConfig, MemDir};
use crate::Hash;

/// `SRCS` keys, in order. Any other key, including a timing field, is refused.
pub const KEYS: [&str; 5] = ["version", "tree", "state", "git", "policy"];

/// The only `version` a source carries.
pub const VERSION: i64 = 1;

/// Which root the pack header names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tree {
    /// The database root on the state.
    Db,
    /// Grade level `L`. Zero is a level, not [`Tree::Db`].
    Level(u8),
}

/// Git object id: 20 bytes or 32 bytes. A ref name is not an id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitId {
    bytes: Vec<u8>,
}

impl GitId {
    /// Raw object id.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `bytes` is not 20 or 32 bytes long.
    pub fn from_oid(bytes: &[u8]) -> Result<Self> {
        if matches!(bytes.len(), 20 | 32) {
            return Ok(Self { bytes: bytes.to_vec() });
        }
        Err(Error::invalid("git object id must be 20 or 32 bytes"))
    }

    /// A branch name or a repository path. Never an object id.
    ///
    /// # Errors
    ///
    /// Always [`Error::Invalid`]. Length does not matter: a 20-byte name is
    /// still a name.
    pub fn from_ref_name(name: &str) -> Result<Self> {
        let _ = name;
        Err(Error::invalid("a branch name or a repository path is not a git object id"))
    }

    /// The raw id.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// One formal source: five fields, no clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    tree: Tree,
    state: State,
    git: GitId,
    policy: [u8; 32],
}

impl Source {
    /// Builds a source. Levels must strictly ascend. A zero root is allowed
    /// here; [`bind`] refuses it when the state hash does.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when level numbers do not strictly ascend.
    pub fn new(tree: Tree, state: State, git: GitId, policy: [u8; 32]) -> Result<Self> {
        check_levels(&state, false)?;
        Ok(Self { tree, state, git, policy })
    }

    /// Canonical `SRCS` bytes. Key order is [`KEYS`].
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when the bytes exceed the source cap.
    /// [`Error::Invalid`] when the value is not encodable.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = ce::encode(&self.value()).map_err(|_| Error::invalid("source value is not canonical"))?;
        super::pack::srcs_budget(&bytes)?;
        Ok(bytes)
    }

    /// Decodes canonical `SRCS` bytes.
    ///
    /// The length cap and every list or map count are applied before CE
    /// decode allocates. A sixth key, a timing key, a null state, and bytes
    /// that are not the canonical encoding are [`Error::Tampered`].
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] over the cap. [`Error::Unsupported`] for a `version`
    /// other than 1. [`Error::Tampered`] with `source section`
    /// for a bad map.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        super::pack::srcs_budget(bytes)?;
        let value = ce::decode(bytes).map_err(|_| section())?;
        let source = Self::from_value(&value)?;
        if source.encode()? != bytes {
            return Err(section());
        }
        Ok(source)
    }

    /// Selected tree.
    #[must_use]
    pub fn tree(&self) -> Tree {
        self.tree
    }

    /// Database root and every level root.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Git object id.
    #[must_use]
    pub fn git(&self) -> &GitId {
        &self.git
    }

    /// Policy id. Thirty-two bytes, not resolved here.
    #[must_use]
    pub fn policy(&self) -> &[u8; 32] {
        &self.policy
    }

    /// Root the header must carry: the database root, or level `L`'s root.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] with `header root` when level `L` is not on the state.
    pub fn selected_root(&self) -> Result<Hash> {
        match self.tree {
            Tree::Db => Ok(self.state.db_root),
            Tree::Level(level) => self.state.level(level).ok_or(Error::Tampered { what: "header root" }),
        }
    }

    fn value(&self) -> Value {
        Value::Map(vec![
            (KEYS[0].to_owned(), Value::Int(VERSION)),
            (KEYS[1].to_owned(), tree_value(self.tree)),
            (KEYS[2].to_owned(), state_value(&self.state)),
            (KEYS[3].to_owned(), Value::Bytes(self.git.as_bytes().to_vec())),
            (KEYS[4].to_owned(), Value::Bytes(self.policy.to_vec())),
        ])
    }

    fn from_value(value: &Value) -> Result<Self> {
        let Value::Map(pairs) = value else {
            return Err(section());
        };
        if pairs.len() != KEYS.len() {
            return Err(section());
        }
        for (pair, key) in pairs.iter().zip(KEYS) {
            if pair.0 != key {
                return Err(section());
            }
        }
        match &pairs[0].1 {
            Value::Int(VERSION) => {}
            // A version this build does not read is unsupported, not a malformed source.
            Value::Int(other) => {
                return Err(Error::Unsupported { found: (u16::try_from(*other).unwrap_or(u16::MAX), 0), supported: (u16::try_from(VERSION).unwrap_or(1), 0) });
            }
            _ => return Err(section()),
        }
        let tree = parse_tree(&pairs[1].1)?;
        let state = parse_state(&pairs[2].1)?;
        let git = parse_git(&pairs[3].1)?;
        let policy = parse_bytes32(&pairs[4].1)?;
        Ok(Self { tree, state, git, policy })
    }
}

/// Both sources carry the same five fields. Every level root counts, not
/// only the root the header selected.
///
/// # Errors
///
/// [`Error::Tampered`] naming the first field that differs: `source tree`,
/// `source state`, `source git`, or `source policy`.
pub fn strict_eq(left: &Source, right: &Source) -> Result<()> {
    if left.tree != right.tree {
        return Err(Error::Tampered { what: "source tree" });
    }
    if left.state != right.state {
        return Err(Error::Tampered { what: "source state" });
    }
    if left.git != right.git {
        return Err(Error::Tampered { what: "source git" });
    }
    if left.policy != right.policy {
        return Err(Error::Tampered { what: "source policy" });
    }
    Ok(())
}

/// A source whose header root and snapshot root have been checked.
///
/// This is not a pack and not a signing message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    source: Source,
    header_root: Hash,
    snapshot_root: Hash,
    state_hash: Hash,
}

impl Bound {
    /// The source that was checked.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Header root that matched [`Source::selected_root`].
    #[must_use]
    pub fn header_root(&self) -> Hash {
        self.header_root
    }

    /// Snapshot root that matched the state hash.
    #[must_use]
    pub fn snapshot_root(&self) -> Hash {
        self.snapshot_root
    }

    /// [`State::hash`] of the source.
    #[must_use]
    pub fn state_hash(&self) -> Hash {
        self.state_hash
    }
}

/// Checks the header root and the snapshot root against one source.
///
/// The header check is the same structural check the formal reader runs.
/// The snapshot root must be the state hash. Neither check writes a pack.
///
/// # Errors
///
/// [`Error::Tampered`] with `header root` or `source section` from the
/// reader check, [`Error::Tampered`] with `snapshot root` when the hash
/// differs, [`Error::Invalid`] when a root is zero, and [`Error::Limit`]
/// when the section is over its cap.
pub fn bind(source: &Source, header_root: Hash, snapshot_root: Hash) -> Result<Bound> {
    if source.selected_root()? != header_root {
        return Err(Error::Tampered { what: "header root" });
    }
    let bytes = source.encode()?;
    super::pack::srcs_fault(&bytes, &header_root.0).map_err(|what| Error::Tampered { what })?;
    let state_hash = source.state.hash()?;
    if state_hash != snapshot_root {
        return Err(Error::Tampered { what: "snapshot root" });
    }
    Ok(Bound {
        source: source.clone(),
        header_root,
        snapshot_root,
        state_hash,
    })
}

/// How many held versions are open.
///
/// Zero is clear. Any positive count blocks all three entries. Nothing in a
/// visibility view lowers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldSet {
    count: u64,
}

impl HeldSet {
    /// No held version.
    #[must_use]
    pub const fn none() -> Self {
        Self { count: 0 }
    }

    /// `count` open held versions. Zero is the same as [`HeldSet::none`].
    #[must_use]
    pub const fn from_count(count: u64) -> Self {
        Self { count }
    }

    /// The open count.
    #[must_use]
    pub const fn count(self) -> u64 {
        self.count
    }
}

/// What a publish ticket vouches for, as far as this module reads it.
///
/// The only production ticket is `replay::PublishTicket`; its other
/// bindings (engine commit, `replay_id`, genesis and anchor, grade, view,
/// visibility) are checked against the store by
/// `grade::state_for_seal`. This module compares the state, the target
/// Git id, and the policy it carries with the bound source. The entries
/// here return a [`Cleared`] marker only; the formal body builder
/// (`build::build_formal_body`) takes the production ticket itself.
pub trait TicketFacts {
    /// The state the ticket recomputed.
    fn state(&self) -> &State;
    /// `State::hash` of that state.
    fn state_hash(&self) -> Hash;
    /// The full target Git id.
    fn git(&self) -> &[u8];
    /// The policy id a source names: the replay configuration digest.
    fn policy(&self) -> [u8; 32];
}

#[cfg(feature = "store")]
impl TicketFacts for crate::replay::PublishTicket {
    fn state(&self) -> &State {
        Self::state(self)
    }

    fn state_hash(&self) -> Hash {
        Self::state_hash(self)
    }

    fn git(&self) -> &[u8] {
        Self::git(self)
    }

    fn policy(&self) -> [u8; 32] {
        self.config().0
    }
}

/// The three entries that need a ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Building the formal pack.
    Build,
    /// The pending Snapshot signing message.
    SnapshotMessage,
    /// The pending Release signing message.
    ReleaseMessage,
}

/// Marker that an entry passed every check this module owns. It carries no
/// pack bytes and no signing bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cleared {
    entry: Entry,
    header_root: Hash,
    state_hash: Hash,
}

impl Cleared {
    /// The entry that passed.
    #[must_use]
    pub fn entry(&self) -> Entry {
        self.entry
    }

    /// Header root of the checked source.
    #[must_use]
    pub fn header_root(&self) -> Hash {
        self.header_root
    }

    /// State hash of the checked source.
    #[must_use]
    pub fn state_hash(&self) -> Hash {
        self.state_hash
    }
}

/// Gate for building the formal pack.
///
/// # Errors
///
/// [`Error::Pending`] when `held` is not empty; [`Error::Invalid`] without a
/// ticket; [`Error::Tampered`] when the ticket's state or state hash differs
/// from the bound source.
pub fn check_build<T: TicketFacts>(ticket: Option<&T>, bound: &Bound, held: HeldSet) -> Result<Cleared> {
    gate(Entry::Build, ticket, bound, held)
}

/// Gate for the pending Snapshot signing message. Same checks as [`check_build`].
///
/// # Errors
///
/// As [`check_build`].
pub fn check_snapshot_message<T: TicketFacts>(ticket: Option<&T>, bound: &Bound, held: HeldSet) -> Result<Cleared> {
    gate(Entry::SnapshotMessage, ticket, bound, held)
}

/// Gate for the pending Release signing message. Same checks as [`check_build`].
///
/// # Errors
///
/// As [`check_build`].
pub fn check_release_message<T: TicketFacts>(ticket: Option<&T>, bound: &Bound, held: HeldSet) -> Result<Cleared> {
    gate(Entry::ReleaseMessage, ticket, bound, held)
}

fn gate<T: TicketFacts>(entry: Entry, ticket: Option<&T>, bound: &Bound, held: HeldSet) -> Result<Cleared> {
    if held.count() > 0 {
        return Err(Error::Pending { count: held.count() });
    }
    let Some(ticket) = ticket else {
        return Err(Error::invalid(match entry {
            Entry::Build => "formal write is closed until a publish ticket is issued",
            Entry::SnapshotMessage => "snapshot message is closed until a publish ticket is issued",
            Entry::ReleaseMessage => "release message is closed until a publish ticket is issued",
        }));
    };
    if ticket.state() != bound.source.state() {
        return Err(Error::Tampered { what: "ticket state" });
    }
    if ticket.state_hash() != bound.state_hash {
        return Err(Error::Tampered { what: "ticket state hash" });
    }
    if ticket.git() != bound.source.git().as_bytes() {
        return Err(Error::Tampered { what: "ticket git" });
    }
    if ticket.policy() != *bound.source.policy() {
        return Err(Error::Tampered { what: "ticket policy" });
    }
    Ok(Cleared {
        entry,
        header_root: bound.header_root,
        state_hash: bound.state_hash,
    })
}

/// Domain of the owner's correspondence-point message.
pub const OWNER_POINT_DOMAIN: &[u8] = b"cretula/v1/owner-point\0";

/// The owner's signed correspondence point after a history rewrite.
///
/// The last formal pack's `SRCS` names `published`. Only when that id is
/// really not on the trusted main's first-parent chain, the owner names the commit
/// `point` that stands for it now and signs
/// [`OwnerPoint::signing_message`] with a current owner key of the trusted
/// anchor chain. The engine never picks the point itself, and an unsigned or
/// wrongly signed point is nothing: [`check_previous`] verifies the
/// signature (the evidence signature, namespace `cretula`) and the owner
/// role against the effective anchor view, and both ends must match the
/// last release and the ticket exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerPoint {
    published: GitId,
    point: GitId,
    sig: Sig,
}

impl OwnerPoint {
    /// The bytes the owner signs: the domain, the last published id, the
    /// point, and the genesis anchor of the trust root, each id length
    /// prefixed.
    #[must_use]
    pub fn signing_message(published: &GitId, point: &GitId, genesis: &Hash) -> Vec<u8> {
        let mut out = OWNER_POINT_DOMAIN.to_vec();
        for id in [published.as_bytes(), point.as_bytes()] {
            out.push(u8::try_from(id.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&genesis.0);
        out
    }

    /// The owner maps the last published id `published` to `point` and
    /// signed it. Nothing is checked until [`check_previous`].
    #[must_use]
    pub fn new(published: GitId, point: GitId, sig: Sig) -> Self {
        Self { published, point, sig }
    }

    /// The id the last formal pack was built from.
    #[must_use]
    pub fn published(&self) -> &GitId {
        &self.published
    }

    /// The commit that stands for it in the current history.
    #[must_use]
    pub fn point(&self) -> &GitId {
        &self.point
    }

    /// The owner's signature.
    #[must_use]
    pub fn signature(&self) -> &Sig {
        &self.sig
    }

    #[cfg(feature = "store")]
    fn authorised(&self, genesis: &Hash, view: &AnchorView) -> Result<()> {
        let message = Self::signing_message(&self.published, &self.point, genesis);
        if self.sig.verify(&message).is_err() {
            return Err(Error::Tampered { what: "owner point signature" });
        }
        if !view.may_sign(Role::Owner, self.sig.key()) {
            return Err(Error::Tampered { what: "owner point role" });
        }
        Ok(())
    }
}

/// The trusted publish record: the trust file that was last issued and, when it names a
/// release, that release's pack, both verified again in full by the engine.
/// It is the one source of everything a formal build takes from the last
/// release: whether this is the first publish, the release head the ticket
/// binds ([`PublishTicket::release`](crate::replay::PublishTicket::release)),
/// the previous published Git id (the `SRCS` of that pack), and the pack the
/// signing device must stand on.
///
/// [`PublishedRecord::open`] is the only constructor: the trust file is
/// verified against the device's genesis, and the pack goes through the
/// device's full candidate verification
/// ([`Device::verify_candidate`](crate::frozen_state::Device::verify_candidate):
/// the trust file judged against a device that holds the built-in seal, the
/// pack admitted as the chain endpoint, the slice rebuilt against the
/// trusted profile, the required list, the self-test); its Release seal
/// must be the record's release head. A release that the record withdrew or
/// voided does not verify, and no build continues from it.
#[derive(Clone, Debug)]
pub struct PublishedRecord {
    genesis: Hash,
    trust: Vec<u8>,
    bundle: VerifiedBundle,
    last: Option<PreviousRelease>,
    pack: Option<Vec<u8>>,
}

impl PublishedRecord {
    /// Opens the record: `trust` is the last issued trust file and `pack`
    /// the pack of its release head (`None` exactly when the file names no
    /// release: the first publish). `device` is the signing device's
    /// configuration (genesis and built-in seal), `inputs` what the app of
    /// that release trusts.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a pack is missing or given without a release;
    /// [`Error::Tampered`] with the device's fault code when the pack does
    /// not verify, or `previous release record` when its Release seal is not
    /// the record's head; the errors of
    /// [`open_trust_bundle`](crate::evidence::trust_bundle::open_trust_bundle).
    pub fn open(device: &DeviceConfig, trust: Vec<u8>, pack: Option<Vec<u8>>, inputs: &TrustedInputs) -> Result<Self> {
        let bundle = open_trust_bundle(&trust, &device.genesis, &TrustFloor::default())?;
        let (last, pack) = match (bundle.release_head(), pack) {
            (None, None) => (None, None),
            (Some(head), Some(pack)) => (Some(PreviousRelease::verified(device, &trust, pack.clone(), inputs, head)?), Some(pack)),
            (None, Some(_)) => return Err(Error::invalid("the record names no release: it carries no pack")),
            (Some(_), None) => return Err(Error::invalid("the record names a release: its pack is needed")),
        };
        Ok(Self { genesis: device.genesis, trust, bundle, last, pack })
    }

    /// The pack of the record's release head, as it was verified. The
    /// signing process stands a device on it (`SigningDevice`, `admin`
    /// builds).
    #[must_use]
    #[cfg_attr(not(feature = "admin"), allow(dead_code))]
    pub(crate) fn pack(&self) -> Option<&[u8]> {
        self.pack.as_deref()
    }

    /// The genesis anchor the record was opened against.
    #[must_use]
    pub fn genesis(&self) -> Hash {
        self.genesis
    }

    /// The verified trust file.
    #[must_use]
    pub fn bundle(&self) -> &VerifiedBundle {
        &self.bundle
    }

    /// The trust file bytes.
    #[must_use]
    pub fn trust(&self) -> &[u8] {
        &self.trust
    }

    /// The last release, verified with its pack; `None` before the first.
    #[must_use]
    pub fn last(&self) -> Option<&PreviousRelease> {
        self.last.as_ref()
    }

    /// `(seq, seal_id)` of the record's release head.
    #[must_use]
    pub fn release_head(&self) -> Option<(u64, Hash)> {
        self.bundle.release_head()
    }

    /// The floor this record sets: its anchor head and release head.
    #[must_use]
    pub fn floor(&self) -> TrustFloor {
        self.bundle.floor()
    }

    /// Whether the record reaches `floor`: its anchor chain reaches the
    /// floor's anchor and its release chain holds the floor's release at the
    /// same `seq` with the same `seal_id` (a record behind or beside the
    /// floor is a rollback).
    ///
    /// # Errors
    ///
    /// The faults of [`TrustBundle::verify`](crate::evidence::trust_bundle::TrustBundle::verify)
    /// (`ReleaseBehind`, `ReleaseMismatch`, an anchor behind the floor).
    pub fn check_floor(&self, floor: &TrustFloor) -> Result<()> {
        open_trust_bundle(&self.trust, &self.genesis, floor)?;
        Ok(())
    }
}

/// The last formal release, read from the pack of a [`PublishedRecord`]
/// after its full verification and nothing else. Nobody can hand the engine
/// a built [`Source`] for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviousRelease {
    source: Source,
    seq: u64,
    seal_id: Hash,
    pack_hash: Hash,
}

impl PreviousRelease {
    /// The pack verified in full by a device that holds the built-in seal
    /// only, its Release seal the record's head `head`, and its `SRCS`.
    fn verified(device: &DeviceConfig, trust: &[u8], pack: Vec<u8>, inputs: &TrustedInputs, head: (u64, Hash)) -> Result<Self> {
        let candidate = Candidate::open(&pack)?;
        let release = seal_from_bytes(candidate.release_seal())?;
        if (release.seq, release.id()?) != head || release.root != candidate.pack_hash() {
            return Err(Error::Tampered { what: "previous release record" });
        }
        let checker = Device::boot(&MemDir::new(), device.clone());
        let verified = checker.verify_candidate(pack.clone(), trust.to_vec(), inputs).map_err(|fault| Error::Tampered { what: fault.code() })?;
        if verified.pack_hash() != candidate.pack_hash() || verified.root() != candidate.root() {
            return Err(Error::Tampered { what: "previous release pack" });
        }
        let entry = candidate
            .sections()
            .iter()
            .find(|section| section.kind == SEC_SRCS)
            .ok_or(Error::Tampered { what: "source section" })?;
        let start = usize::try_from(entry.offset).map_err(|_| section())?;
        let end = start.checked_add(usize::try_from(entry.length).map_err(|_| section())?).ok_or_else(section)?;
        let source = Source::decode(pack.get(start..end).ok_or_else(section)?)?;
        if source.selected_root()? != candidate.root() {
            return Err(Error::Tampered { what: "header root" });
        }
        Ok(Self { source, seq: head.0, seal_id: head.1, pack_hash: candidate.pack_hash() })
    }

    /// The source of that pack.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The Git id it was built from.
    #[must_use]
    pub fn git(&self) -> &GitId {
        &self.source.git
    }

    /// Release `seq` of that pack.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// `seal_id` of its Release seal.
    #[must_use]
    pub fn seal_id(&self) -> Hash {
        self.seal_id
    }

    /// `pack_hash` of its body.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.pack_hash
    }
}

/// The formal source of `ticket` for the tree `tree`: the ticket's state,
/// target Git id, and policy (its configuration digest).
///
/// # Errors
///
/// [`Error::Invalid`] when the Git id is not an object id, the levels do
/// not ascend, or [`Error::Tampered`] with `header root` when `tree` names
/// a level the state does not list.
#[cfg(feature = "store")]
pub fn source_of(ticket: &crate::replay::PublishTicket, tree: Tree) -> Result<Source> {
    let source = Source::new(tree, ticket.state().clone(), GitId::from_oid(ticket.git())?, ticket.config().0)?;
    source.selected_root()?;
    Ok(source)
}

/// The two Git chains [`check_previous`] judges the last release against.
/// They are different questions and are never mixed.
#[cfg(feature = "store")]
pub struct Lineage<'a> {
    /// Whether a Git id is on the first-parent chain of the trusted `main`
    /// (the caller's trusted source, never a candidate's work tree). It
    /// decides whether a history was rewritten: an id that is on `main` was
    /// not.
    pub on_main: &'a dyn Fn(&[u8]) -> Result<bool>,
    /// Whether a Git id is on the first-parent chain the publish replay walked
    /// to the target (the target's own ancestors, itself included). It
    /// decides whether the target descends from an id.
    pub on_target: &'a dyn Fn(&[u8]) -> bool,
}

/// Ties the ticket's previous published position to the last formal release.
///
/// `last` is the previous release of the trusted publish record
/// ([`PreviousRelease`]); `None` is the first publish. `lineage` carries the
/// trusted main's first-parent chain and the target's replayed chain
/// ([`Lineage`]); `view` is the effective anchor view of the replayed store.
///
/// The ticket's `previous` must be on the target's chain. The last release's
/// own id is then judged on the trusted main's chain:
///
/// - on `main` and an ancestor of the target: nothing was rewritten.
///   `previous` must be exactly that id and an owner point is refused, so a
///   caller cannot call a live history a rewrite;
/// - on `main` but not an ancestor of the target: the target is older than
///   the last release, a step back. It is refused, owner point or not;
/// - not on `main`: the history was rewritten. Only then may an
///   [`OwnerPoint`] stand in, and it must name exactly that id and exactly
///   the ticket's previous point and carry a current owner's signature.
///
/// # Errors
///
/// [`Error::Invalid`] for a missing or unneeded previous release or owner
/// point, or a target older than the last release; [`Error::Tampered`] for a
/// previous point off the chain, an owner point that names another id, or
/// one without a valid owner signature; the Git faults of `on_main`.
#[cfg(feature = "store")]
pub fn check_previous(
    ticket: &crate::replay::PublishTicket,
    last: Option<&PreviousRelease>,
    owner: Option<&OwnerPoint>,
    lineage: &Lineage<'_>,
    view: &AnchorView,
) -> Result<()> {
    match (last, ticket.previous()) {
        (None, None) => {
            if owner.is_some() {
                return Err(Error::invalid("an owner point needs a previous release"));
            }
            Ok(())
        }
        (None, Some(_)) => Err(Error::invalid("the ticket names a previous release but none was given")),
        (Some(_), None) => Err(Error::invalid("a release exists: the ticket must descend from it")),
        (Some(last), Some(point)) => {
            // The ticket was issued under the
            // trusted publish record's release head; the last release is
            // that same one (one source for both).
            if ticket.release() != Some((last.seq(), last.seal_id())) {
                return Err(Error::Tampered { what: "previous release record" });
            }
            if !(lineage.on_target)(point) {
                return Err(Error::Tampered { what: "previous point is not on the replayed chain" });
            }
            let published = last.git().as_bytes();
            if (lineage.on_main)(published)? {
                if !(lineage.on_target)(published) {
                    return Err(Error::invalid("the target is older than the last release: a release never steps back"));
                }
                if owner.is_some() {
                    return Err(Error::invalid("an owner point is for a rewritten history only"));
                }
                if published != point {
                    return Err(Error::invalid("the last release is still on the chain: it is the previous point, not a rewrite"));
                }
                return Ok(());
            }
            if (lineage.on_target)(published) {
                return Err(Error::Tampered { what: "the last release is on the target chain but not on the trusted main" });
            }
            let Some(owner) = owner else {
                return Err(Error::invalid(
                    "the last release is not on the chain: a history rewrite needs the owner's correspondence point",
                ));
            };
            if owner.published.as_bytes() != published {
                return Err(Error::Tampered { what: "owner point published" });
            }
            if owner.point.as_bytes() != point {
                return Err(Error::Tampered { what: "owner point" });
            }
            owner.authorised(&ticket.genesis(), view)
        }
    }
}

fn tree_value(tree: Tree) -> Value {
    match tree {
        Tree::Db => Value::List(vec![Value::Str("db".to_owned())]),
        Tree::Level(level) => Value::List(vec![Value::Str("level".to_owned()), Value::Int(i64::from(level))]),
    }
}

fn state_value(state: &State) -> Value {
    Value::Map(vec![
        ("db_root".to_owned(), Value::Bytes(state.db_root.0.to_vec())),
        (
            "level_roots".to_owned(),
            Value::List(
                state
                    .level_roots
                    .iter()
                    .map(|(level, root)| Value::List(vec![Value::Int(i64::from(*level)), Value::Bytes(root.0.to_vec())]))
                    .collect(),
            ),
        ),
    ])
}

fn parse_tree(value: &Value) -> Result<Tree> {
    let Value::List(items) = value else {
        return Err(section());
    };
    if items.len() == 1 && items[0] == Value::Str("db".to_owned()) {
        return Ok(Tree::Db);
    }
    if items.len() == 2 && items[0] == Value::Str("level".to_owned()) {
        let Value::Int(level) = items[1] else {
            return Err(section());
        };
        let level = u8::try_from(level).map_err(|_| section())?;
        return Ok(Tree::Level(level));
    }
    Err(section())
}

fn parse_state(value: &Value) -> Result<State> {
    let Value::Map(pairs) = value else {
        return Err(section());
    };
    if pairs.len() != 2 || pairs[0].0 != "db_root" || pairs[1].0 != "level_roots" {
        return Err(section());
    }
    let db_root = Hash(parse_bytes32(&pairs[0].1)?);
    let Value::List(levels) = &pairs[1].1 else {
        return Err(section());
    };
    let mut level_roots = Vec::with_capacity(levels.len());
    for level in levels {
        let Value::List(pair) = level else {
            return Err(section());
        };
        if pair.len() != 2 {
            return Err(section());
        }
        let Value::Int(n) = pair[0] else {
            return Err(section());
        };
        let n = u8::try_from(n).map_err(|_| section())?;
        level_roots.push((n, Hash(parse_bytes32(&pair[1])?)));
    }
    let state = State { db_root, level_roots };
    check_levels(&state, true)?;
    Ok(state)
}

fn parse_git(value: &Value) -> Result<GitId> {
    let Value::Bytes(bytes) = value else {
        return Err(section());
    };
    GitId::from_oid(bytes).map_err(|_| section())
}

fn parse_bytes32(value: &Value) -> Result<[u8; 32]> {
    let Value::Bytes(bytes) = value else {
        return Err(section());
    };
    bytes.as_slice().try_into().map_err(|_| section())
}

fn check_levels(state: &State, from_bytes: bool) -> Result<()> {
    if state.level_roots.windows(2).any(|pair| matches!(pair, [a, b] if a.0 >= b.0)) {
        return Err(if from_bytes {
            section()
        } else {
            Error::invalid("state levels must strictly ascend")
        });
    }
    Ok(())
}

fn section() -> Error {
    Error::Tampered { what: "source section" }
}
