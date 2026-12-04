// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Two-build handoff list and the floor taken from the last issued trust file.
//!
//! A formal publish compares two lists built apart from each other, then
//! the bodies those lists name. The ten columns are the git object id, the
//! genesis anchor, the policy id, `profile_hash`, `replay_id`, the engine
//! commit, `State` together with `state_hash`, `view_id`, the body length,
//! and `pack_hash`. Any difference, a missing ticket, or body bytes that
//! are not the bytes just hashed stops before a signature is asked for.
//! [`Seal::signing_message`](crate::evidence::Seal::signing_message) is not
//! this gate: the snapshot message covers `state_hash` and the release
//! message covers `pack_hash`.
//!
//! The signing process builds its own side: [`side_of`] takes the real
//! publish ticket and the formal body built under it, and the other build is
//! only a [`Peer`] of data to compare with. [`ready_to_sign`] takes
//! the two and re-derives the local side first.
//!
//! `pack_hash` is [`body_pack_hash`], SHA-256 of the body alone. The
//! whole-file digest is [`transport_sha256`] and is reported beside it.
//!
//! The floor a later trust file is checked against comes only from the
//! previous file that was actually issued: reopen it, verify it, and take
//! [`VerifiedBundle::floor`](crate::evidence::trust_bundle::VerifiedBundle::floor)
//! and the path stored with that issue. The first issue, which has no
//! previous file, uses an empty floor. A hand-filled [`TrustFloor`] is not
//! a source. Bytes that do not verify are a stop, not a floor. After the
//! new anchor chain verifies, the release half of the floor retreats only
//! when [`position_status`](crate::evidence::position_status) on the stored
//! path is [`Position::Voided`](crate::evidence::Position::Voided), and then
//! only to that `last_good`. The activating verify uses that floor. The
//! committed floor is the new file's own floor, and only after commit.

use crate::commit::State;
use crate::crc32c::crc32c;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::trust_bundle::{TrustFloor, VerifiedBundle, open_trust_bundle};
use crate::evidence::{AnchorView, Position, Role, Revocation, Seal, position_status};
#[cfg(feature = "store")]
use crate::evidence::{MAINTAINER, OWNER, PublicKey, Scope, Sig};
#[cfg(feature = "store")]
use crate::frozen_profile::{ProfileTree, ReleaseProfile};
use crate::hash::sha256::sha256;

#[cfg(feature = "store")]
use super::source::{Source, Tree, bind};

/// Magic of a handoff list.
pub const HANDOFF_MAGIC: [u8; 4] = *b"HDFF";
/// The one list version.
pub const HANDOFF_VERSION: u16 = 1;
/// Longest policy id, in bytes.
pub const MAX_POLICY_LEN: usize = 256;
/// Most grade levels a list may name.
pub const MAX_LEVELS: usize = 64;
/// Largest body a list may name, in bytes (1 GiB).
pub const MAX_BODY_LEN: u64 = 1 << 30;
/// Largest encoded list, in bytes.
pub const MAX_LIST_LEN: usize = 4096;
/// Largest ticket a side may present, in bytes.
pub const MAX_TICKET_LEN: usize = 4096;
/// Domain of the snapshot message. The root that follows is `state_hash`.
pub const SNAPSHOT_DOMAIN: &[u8] = b"cretula/v1/handoff-snapshot\0";
/// Domain of the release message. The root that follows is `pack_hash`.
pub const RELEASE_DOMAIN: &[u8] = b"cretula/v1/handoff-release\0";

const CRC_LEN: usize = 4;
const HASH_LEN: usize = 32;
/// Body, the 32-byte `pack_hash` copy, and an 8 KiB trailer.
#[cfg(feature = "store")]
const MAX_TRANSPORT_LEN: usize = (1 << 30) + 32 + 8192;

/// SHA-256 of a pack body. This is the release root, not the whole-file digest.
#[must_use]
pub fn body_pack_hash(body: &[u8]) -> Hash {
    Hash(sha256(body))
}

/// SHA-256 of the whole file that carries the body. It is not [`body_pack_hash`].
#[must_use]
pub fn transport_sha256(file: &[u8]) -> Hash {
    Hash(sha256(file))
}

/// One column of the ten. [`Column::State`] is `State` and `state_hash` together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Column {
    /// Git object id the build replayed.
    Oid,
    /// Pinned genesis anchor.
    Genesis,
    /// Policy id.
    PolicyId,
    /// `profile_hash`.
    ProfileHash,
    /// `replay_id`.
    ReplayId,
    /// Engine commit the build used.
    EngineCommit,
    /// `State` and `state_hash`.
    State,
    /// `view_id`.
    ViewId,
    /// Body length in bytes.
    BodyLen,
    /// SHA-256 of the body.
    PackHash,
}

impl Column {
    /// Stable name of the column.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::Oid => "handoff-oid",
            Self::Genesis => "handoff-genesis",
            Self::PolicyId => "handoff-policy",
            Self::ProfileHash => "handoff-profile",
            Self::ReplayId => "handoff-replay",
            Self::EngineCommit => "handoff-engine",
            Self::State => "handoff-state",
            Self::ViewId => "handoff-view",
            Self::BodyLen => "handoff-body-len",
            Self::PackHash => "handoff-pack-hash",
        }
    }
}

/// One build's ten columns.
///
/// [`HandoffList::check`] is the column rules. The body itself is not in
/// the list; [`ready_to_sign`] hashes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffList {
    /// Git object id.
    pub oid: Hash,
    /// Genesis anchor.
    pub genesis: Hash,
    /// Policy id, UTF-8, 1 to [`MAX_POLICY_LEN`] bytes, no NUL.
    pub policy_id: String,
    /// `profile_hash`.
    pub profile_hash: Hash,
    /// `replay_id`.
    pub replay_id: Hash,
    /// Engine commit.
    pub engine_commit: Hash,
    /// Database root and level roots.
    pub state: State,
    /// [`State::hash`](crate::commit::State::hash) of [`HandoffList::state`].
    pub state_hash: Hash,
    /// `view_id`.
    pub view_id: Hash,
    /// Body length in bytes, from 1 through [`MAX_BODY_LEN`].
    pub body_len: u64,
    /// [`body_pack_hash`] of that body.
    pub pack_hash: Hash,
}

impl HandoffList {
    /// Column rules: non-empty policy, no zero hash, `state_hash` is the
    /// hash of `state`, level count at most [`MAX_LEVELS`], body length in
    /// range.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a broken rule; [`Error::Limit`] when the body
    /// length is over [`MAX_BODY_LEN`]. [`State::hash`](crate::commit::State::hash)
    /// refuses a zero root or levels that do not strictly ascend.
    pub fn check(&self) -> Result<()> {
        if self.policy_id.is_empty()
            || self.policy_id.len() > MAX_POLICY_LEN
            || self.policy_id.bytes().any(|b| b == 0)
        {
            return Err(Error::invalid("handoff policy id"));
        }
        let hashes = [
            (self.oid, "handoff oid"),
            (self.genesis, "handoff genesis"),
            (self.profile_hash, "handoff profile hash"),
            (self.replay_id, "handoff replay id"),
            (self.engine_commit, "handoff engine commit"),
            (self.view_id, "handoff view id"),
            (self.pack_hash, "handoff pack hash"),
        ];
        for (hash, what) in hashes {
            if hash == Hash::ZERO {
                return Err(Error::invalid(what));
            }
        }
        if self.state.level_roots.len() > MAX_LEVELS {
            return Err(Error::invalid("handoff state has too many levels"));
        }
        if self.state.hash()? != self.state_hash {
            return Err(Error::invalid("handoff state hash"));
        }
        if self.body_len == 0 {
            return Err(Error::invalid("handoff body length"));
        }
        if self.body_len > MAX_BODY_LEN {
            return Err(Error::Limit {
                what: "handoff body",
                max: MAX_BODY_LEN,
            });
        }
        Ok(())
    }

    /// Canonical bytes. One list has one encoding.
    ///
    /// ```text
    /// "HDFF" | version u16 = 1 | reserved u16 = 0
    /// | oid[32] | genesis[32] | policy_len u16 | policy
    /// | profile_hash[32] | replay_id[32] | engine_commit[32]
    /// | db_root[32] | level_count u16 | (level u8 | root[32]) × count
    /// | state_hash[32] | view_id[32] | body_len u64 | pack_hash[32]
    /// | crc32c u32
    /// ```
    ///
    /// Integers are little-endian. Lengths are checked before the bytes are
    /// taken. The CRC covers every preceding byte.
    ///
    /// # Errors
    ///
    /// As [`HandoffList::check`]. [`Error::Limit`] when the encoding would
    /// pass [`MAX_LIST_LEN`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let policy = self.policy_id.as_bytes();
        let policy_len = u16::try_from(policy.len()).map_err(|_| Error::invalid("handoff policy id"))?;
        let levels = u16::try_from(self.state.level_roots.len())
            .map_err(|_| Error::invalid("handoff state has too many levels"))?;
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&HANDOFF_MAGIC);
        out.extend_from_slice(&HANDOFF_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&self.oid.0);
        out.extend_from_slice(&self.genesis.0);
        out.extend_from_slice(&policy_len.to_le_bytes());
        out.extend_from_slice(policy);
        out.extend_from_slice(&self.profile_hash.0);
        out.extend_from_slice(&self.replay_id.0);
        out.extend_from_slice(&self.engine_commit.0);
        out.extend_from_slice(&self.state.db_root.0);
        out.extend_from_slice(&levels.to_le_bytes());
        for (level, root) in &self.state.level_roots {
            out.push(*level);
            out.extend_from_slice(&root.0);
        }
        out.extend_from_slice(&self.state_hash.0);
        out.extend_from_slice(&self.view_id.0);
        out.extend_from_slice(&self.body_len.to_le_bytes());
        out.extend_from_slice(&self.pack_hash.0);
        if out.len() + CRC_LEN > MAX_LIST_LEN {
            return Err(Error::Limit {
                what: "handoff list",
                max: MAX_LIST_LEN as u64,
            });
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Reads a list and refuses any other encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] over [`MAX_LIST_LEN`]. [`Error::Corrupt`] for a short
    /// file, a bad CRC, a bad magic, or bytes left over. [`Error::Invalid`]
    /// for a bad version, a non-zero reserved word, or a list that fails
    /// [`HandoffList::check`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_LIST_LEN {
            return Err(Error::Limit {
                what: "handoff list",
                max: MAX_LIST_LEN as u64,
            });
        }
        if bytes.len() < 12 {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff truncated",
            });
        }
        let split = bytes.len() - CRC_LEN;
        let (body, crc) = bytes.split_at(split);
        if crc32c(body).to_le_bytes().as_slice() != crc {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff crc",
            });
        }
        let mut r = Reader { bytes: body, pos: 0 };
        if r.take(4)? != HANDOFF_MAGIC {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff magic",
            });
        }
        if r.u16()? != HANDOFF_VERSION {
            return Err(Error::invalid("handoff version"));
        }
        if r.u16()? != 0 {
            return Err(Error::invalid("handoff reserved"));
        }
        let oid = r.hash()?;
        let genesis = r.hash()?;
        let policy_len = usize::from(r.u16()?);
        if policy_len == 0 || policy_len > MAX_POLICY_LEN {
            return Err(Error::invalid("handoff policy id"));
        }
        let policy_raw = r.take(policy_len)?;
        if policy_raw.contains(&0) {
            return Err(Error::invalid("handoff policy id"));
        }
        let policy_id = std::str::from_utf8(policy_raw)
            .map_err(|_| Error::invalid("handoff policy id"))?
            .to_owned();
        let profile_hash = r.hash()?;
        let replay_id = r.hash()?;
        let engine_commit = r.hash()?;
        let db_root = r.hash()?;
        let level_count = usize::from(r.u16()?);
        if level_count > MAX_LEVELS {
            return Err(Error::invalid("handoff state has too many levels"));
        }
        let level_bytes = level_count.saturating_mul(1 + HASH_LEN);
        if r.left() < level_bytes {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff truncated",
            });
        }
        let mut level_roots = Vec::with_capacity(level_count);
        for _ in 0..level_count {
            let level = r.take(1)?[0];
            level_roots.push((level, r.hash()?));
        }
        let list = Self {
            oid,
            genesis,
            policy_id,
            profile_hash,
            replay_id,
            engine_commit,
            state: State { db_root, level_roots },
            state_hash: r.hash()?,
            view_id: r.hash()?,
            body_len: r.u64()?,
            pack_hash: r.hash()?,
        };
        if r.pos != body.len() {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff trailing",
            });
        }
        list.check()?;
        Ok(list)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn left(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.bytes.len());
        let Some(end) = end else {
            return Err(Error::Corrupt {
                page: None,
                what: "handoff truncated",
            });
        };
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    fn hash(&mut self) -> Result<Hash> {
        let b = self.take(HASH_LEN)?;
        let mut a = [0u8; HASH_LEN];
        a.copy_from_slice(b);
        Ok(Hash(a))
    }
}

/// The first column on which `a` and `b` differ.
fn column_diff(a: &HandoffList, b: &HandoffList) -> Option<Column> {
    if a.oid != b.oid {
        return Some(Column::Oid);
    }
    if a.genesis != b.genesis {
        return Some(Column::Genesis);
    }
    if a.policy_id != b.policy_id {
        return Some(Column::PolicyId);
    }
    if a.profile_hash != b.profile_hash {
        return Some(Column::ProfileHash);
    }
    if a.replay_id != b.replay_id {
        return Some(Column::ReplayId);
    }
    if a.engine_commit != b.engine_commit {
        return Some(Column::EngineCommit);
    }
    if a.state != b.state || a.state_hash != b.state_hash {
        return Some(Column::State);
    }
    if a.view_id != b.view_id {
        return Some(Column::ViewId);
    }
    if a.body_len != b.body_len {
        return Some(Column::BodyLen);
    }
    if a.pack_hash != b.pack_hash {
        return Some(Column::PackHash);
    }
    None
}

/// Compares the ten columns. The first difference is [`Error::Tampered`]
/// with [`Column::code`].
///
/// # Errors
///
/// [`Error::Tampered`] naming the column.
#[must_use = "a column difference has to stop the publish"]
pub fn compare_lists(a: &HandoffList, b: &HandoffList) -> Result<()> {
    if let Some(column) = column_diff(a, b) {
        return Err(Error::Tampered { what: column.code() });
    }
    Ok(())
}

/// Pure data from the other build: its ten columns, its ticket bytes, and
/// the digest of its whole file. It is a comparison, never an authority
/// Nothing a peer sends is signed on, and it has no way to become a
/// [`Signable`] by itself. [`Peer::of`] is what a build sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The ten columns the peer says it derived.
    pub list: HandoffList,
    /// The canonical bytes of the publish ticket the peer built under.
    pub ticket: Vec<u8>,
    /// [`transport_sha256`] of the peer's file (`body ‖ pack_hash`).
    pub transport_sha256: Hash,
}

/// This process's own build, ready for the comparison.
///
/// A side has no public constructor and no public field, and no byte
/// decoding: [`side_of`] is the only way to one, from the real publish
/// ticket this process holds and the [`FormalBody`](super::build::FormalBody)
/// it built under that ticket and the approved release profile. The signing
/// process therefore has replayed the Git id itself; a peer's list, ticket
/// bytes, or digest can only be compared against it.
///
/// ```compile_fail
/// use cretula::frozen::handoff::Side;
/// fn peek(local: &Side) -> usize {
///     // The fields are private: nothing outside builds or edits a side.
///     local.body.len()
/// }
/// ```
///
/// ```compile_fail
/// use cretula::frozen::handoff::{Peer, Side, ready_to_sign};
/// fn forged(peer: &Peer) {
///     // No literal either.
///     let local = Side { list: peer.list.clone() };
///     let _ = ready_to_sign(&local, peer);
/// }
/// ```
///
/// ```compile_fail
/// use cretula::frozen::handoff::{Peer, ready_to_sign};
/// fn two_peers(a: &Peer, b: &Peer) {
///     // Two outside data sets never make a signable.
///     let _ = ready_to_sign(a, b);
/// }
/// ```
#[cfg(feature = "store")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Side {
    list: HandoffList,
    body: Vec<u8>,
    facts: Facts,
    ticket_bytes: Vec<u8>,
    ticket_digest: Hash,
    profile: ReleaseProfile,
    view: AnchorView,
    transport: Vec<u8>,
    previous: Option<Previous>,
}

/// The last release the body continues from, as the trusted publish record
/// verified it with its pack: `seq`, `seal_id`, and `pack_hash`.
#[cfg(feature = "store")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Previous {
    seq: u64,
    seal_id: Hash,
    pack_hash: Hash,
}

#[cfg(feature = "store")]
impl Side {
    /// The ten columns, as derived from the ticket and the body.
    #[must_use]
    pub fn list(&self) -> &HandoffList {
        &self.list
    }

    /// Body bytes this process built, as read back from the disk after the
    /// formal build synced them ([`build_from_git`](super::build::build_from_git)).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Canonical bytes of the publish ticket this process holds.
    #[must_use]
    pub fn ticket_bytes(&self) -> Vec<u8> {
        self.ticket_bytes.clone()
    }

    /// `body ‖ pack_hash`.
    #[must_use]
    pub fn transport(&self) -> &[u8] {
        &self.transport
    }

    /// What this side sends to the other one.
    #[must_use]
    pub fn peer(&self) -> Peer {
        Peer { list: self.list.clone(), ticket: self.ticket_bytes.clone(), transport_sha256: transport_sha256(&self.transport) }
    }
}

/// A zero signature of the right length for key, to be replaced by the signer.
#[cfg(feature = "store")]
fn blank_sig(key: &PublicKey) -> Result<Sig> {
    let len = match key {
        PublicKey::Ed25519(_) => 64,
        PublicKey::Rsa4096(_) => crate::evidence::RSA_SIG_LEN,
    };
    Sig::new(key.clone(), &vec![0u8; len])
}

/// SHA-256 of the canonical ticket bytes: the digest a body is built under.
#[cfg(feature = "store")]
fn digest_of(ticket_bytes: &[u8]) -> Hash {
    Hash(sha256(ticket_bytes))
}

/// What a side takes from the real ticket: the columns and the body checks
/// need these, and the ticket itself is not copied (a ticket is not `Clone`).
#[cfg(feature = "store")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct Facts {
    git: Vec<u8>,
    config: Hash,
    genesis: Hash,
    replay_id: Hash,
    head: Hash,
    view_id: Hash,
    state_hash: Hash,
    state: State,
    /// The release head of the trusted publish record the ticket was issued
    /// under: the release the new one follows.
    release: Option<(u64, Hash)>,
}

#[cfg(feature = "store")]
fn facts_of(ticket: &crate::replay::PublishTicket) -> Facts {
    Facts {
        git: ticket.git().to_vec(),
        config: ticket.config(),
        genesis: ticket.genesis(),
        replay_id: ticket.replay_id(),
        head: ticket.head(),
        view_id: ticket.view_id(),
        state_hash: ticket.state_hash(),
        state: ticket.state().clone(),
        release: ticket.release(),
    }
}

/// The ten columns the real ticket and the body bytes say, and whether the
/// body is the one that ticket and the approved profile describe: its `SRCS`
/// names the ticket's Git id, state, and policy and selects the header root,
/// its `REQM` is the approved profile, and its header carries that profile's
/// hash. A 20-byte Git id fills the `oid` column from the left, zero after it.
#[cfg(feature = "store")]
fn derive(ticket: &Facts, body: &[u8], approved: &ReleaseProfile) -> Result<HandoffList> {
    let facts = super::build::body_facts(body)?;
    let pack_hash = body_pack_hash(body);
    let src = Source::decode(&facts.srcs)?;
    let bound = bind(&src, facts.root, ticket.state_hash).map_err(|_| Error::Tampered { what: "handoff-body" })?;
    let tree_differs = match (src.tree(), approved.tree) {
        (Tree::Db, ProfileTree::Db) => false,
        (Tree::Level(a), ProfileTree::Level(b)) => a != b,
        _ => true,
    };
    if bound.source().state() != &ticket.state
        || src.git().as_bytes() != ticket.git.as_slice()
        || *src.policy() != ticket.config.0
        || tree_differs
    {
        return Err(Error::Tampered { what: "handoff-body" });
    }
    if approved.to_ce()? != facts.reqm || approved.profile_hash()? != facts.profile_hash {
        return Err(Error::Tampered { what: "handoff-profile" });
    }
    let git = ticket.git.as_slice();
    if git.len() > HASH_LEN {
        return Err(Error::invalid("handoff git id is longer than 32 bytes"));
    }
    let mut oid = [0u8; HASH_LEN];
    oid[..git.len()].copy_from_slice(git);
    let list = HandoffList {
        oid: Hash(oid),
        genesis: ticket.genesis,
        policy_id: ticket.config.to_hex(),
        profile_hash: facts.profile_hash,
        replay_id: ticket.replay_id,
        engine_commit: ticket.head,
        state: ticket.state.clone(),
        state_hash: ticket.state_hash,
        view_id: ticket.view_id,
        body_len: body.len() as u64,
        pack_hash,
    };
    list.check()?;
    Ok(list)
}

/// This process's side of the handoff, from the real publish ticket and the
/// formal body built under it. The body carries the credential it
/// was built under (the whole ticket, its digest, the approved release
/// profile and its hash, the effective anchor view); the ticket given here
/// must be exactly that one, a ticket of the same state is another ticket.
/// The approved profile is not an argument: it is the file
/// [`PROFILE_PATH`](super::build::PROFILE_PATH) of the target commit, read
/// by the build. The ten columns are derived from the ticket and
/// the body bytes, and the transport before signing is `body ‖ pack_hash`.
///
/// # Errors
///
/// [`Error::Tampered`] with `handoff-ticket` when the body was built under
/// another ticket (even one with the same state), `handoff-profile` when the
/// body's profile is not the one its header hashes, `handoff-previous` when
/// the verified last release the body carries is not the ticket's release
/// head, `handoff-body` when the
/// body does not belong to the ticket; [`Error::Invalid`] for a column that fails
/// [`HandoffList::check`]; the frame errors of the body.
#[cfg(feature = "store")]
pub fn side_of(ticket: &crate::replay::PublishTicket, body: &super::build::FormalBody) -> Result<Side> {
    let bytes = ticket.encode();
    if body.ticket_digest() != digest_of(&bytes) || body.ticket_bytes() != bytes.as_slice() {
        return Err(Error::Tampered { what: "handoff-ticket" });
    }
    let approved = body.approved_profile();
    if approved.profile_hash()? != body.profile_hash() {
        return Err(Error::Tampered { what: "handoff-profile" });
    }
    let facts = facts_of(ticket);
    let previous = body.previous().map(|last| Previous { seq: last.seq(), seal_id: last.seal_id(), pack_hash: last.pack_hash() });
    if previous.map(|p| (p.seq, p.seal_id)) != facts.release {
        return Err(Error::Tampered { what: "handoff-previous" });
    }
    let list = derive(&facts, body.body(), approved)?;
    let mut transport = body.body().to_vec();
    transport.extend_from_slice(&list.pack_hash.0);
    Ok(Side {
        list,
        body: body.body().to_vec(),
        facts,
        ticket_digest: digest_of(&bytes),
        ticket_bytes: bytes,
        profile: approved.clone(),
        view: body.view().clone(),
        transport,
        previous,
    })
}

/// Messages an external signer may receive. Produced only by [`ready_to_sign`].
#[cfg(feature = "store")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signable {
    snapshot_message: Vec<u8>,
    release_message: Vec<u8>,
    snapshot_root: Hash,
    release_root: Hash,
    pack_hash: Hash,
    transport_sha256: Hash,
    list: HandoffList,
    body: Vec<u8>,
    facts: Facts,
    ticket_bytes: Vec<u8>,
    ticket_digest: Hash,
    profile: ReleaseProfile,
    view: AnchorView,
    previous: Option<Previous>,
}

#[cfg(feature = "store")]
impl Signable {
    /// `"cretula/v1/handoff-snapshot\0" || state_hash`.
    #[must_use]
    pub fn snapshot_message(&self) -> &[u8] {
        &self.snapshot_message
    }

    /// `"cretula/v1/handoff-release\0" || pack_hash`.
    #[must_use]
    pub fn release_message(&self) -> &[u8] {
        &self.release_message
    }

    /// Root the snapshot signer covers. This is `state_hash`.
    #[must_use]
    pub fn snapshot_root(&self) -> Hash {
        self.snapshot_root
    }

    /// Root the release signer covers. This is `pack_hash`.
    #[must_use]
    pub fn release_root(&self) -> Hash {
        self.release_root
    }

    /// [`body_pack_hash`] of the agreed body.
    #[must_use]
    pub fn pack_hash(&self) -> Hash {
        self.pack_hash
    }

    /// [`transport_sha256`] of the agreed whole file.
    #[must_use]
    pub fn transport_sha256(&self) -> Hash {
        self.transport_sha256
    }

    /// The agreed list.
    #[must_use]
    pub fn list(&self) -> &HandoffList {
        &self.list
    }

    /// The agreed body bytes.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The effective anchor view the roles are checked under.
    #[must_use]
    pub fn view(&self) -> &AnchorView {
        &self.view
    }

    /// The place the new Release seal takes in the chain: one after the head
    /// of the signing device's release path, and linked to it. The caller
    /// gives neither a `seq` nor a `prev`. That head must be the release the
    /// ticket was issued under (the trusted publish record's head, the same
    /// one the build tied its previous release to), and its root the pack
    /// the record verified in full; with no release in the record the device
    /// holds the built-in seal only.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] with `handoff-release-chain` when the device's
    /// head is not the record's.
    pub(crate) fn next_release(&self, device: &crate::frozen_state::Device) -> Result<(u64, Hash)> {
        let head = device.path().last().ok_or(Error::Tampered { what: "handoff-release-chain" })?;
        let id = head.id()?;
        let fits = match (self.facts.release, self.previous) {
            (Some(record), Some(last)) => record == (head.seq, id) && (last.seq, last.seal_id, last.pack_hash) == (head.seq, id, head.root),
            (None, None) => device.path().len() == 1,
            _ => false,
        };
        if !fits {
            return Err(Error::Tampered { what: "handoff-release-chain" });
        }
        let seq = head.seq.checked_add(1).ok_or(Error::Tampered { what: "handoff-release-chain" })?;
        Ok((seq, id))
    }

    /// The Release seal the engine builds for this body, to be signed by
    /// `key`: its root is `pack_hash`, its `seq` and `prev` follow the
    /// release head of `device` ([`Signable::next_release`], never given by
    /// the caller), and `key` must be a current release key of the ticket's
    /// effective anchor. The signature is a placeholder; sign
    /// [`Seal::signing_message`] and set `sig`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] with `handoff release key` when `key` is not a
    /// current release key; [`Error::Tampered`] with `handoff-release-chain`
    /// when the device is not at the record's release head.
    pub fn unsigned_release(&self, device: &crate::frozen_state::Device, key: &PublicKey, time_ms: i64) -> Result<Seal> {
        if !self.view.may_sign(Role::Release, key) {
            return Err(Error::invalid("handoff release key"));
        }
        let (seq, prev) = self.next_release(device)?;
        Ok(Seal {
            scope: Scope::Release,
            root: self.list.pack_hash,
            state: None,
            chain: "release".to_owned(),
            prev: Some(prev),
            seq,
            actor: "release".to_owned(),
            time_ms,
            sig: blank_sig(key)?,
        })
    }

    /// The Snapshot seal the engine builds, to be signed by `key`: its root
    /// is the agreed `state_hash` and its state the ticket's, and `key` must
    /// be a current owner or maintainer key of the effective anchor.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] with `handoff snapshot key` otherwise.
    pub fn unsigned_snapshot(&self, key: &PublicKey, time_ms: i64) -> Result<Seal> {
        let actor = if self.view.may_sign(Role::Owner, key) {
            OWNER
        } else if self.view.may_sign(Role::Maintainer, key) {
            MAINTAINER
        } else {
            return Err(Error::invalid("handoff snapshot key"));
        };
        Ok(Seal {
            scope: Scope::Snapshot,
            root: self.list.state_hash,
            state: Some(self.list.state.clone()),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: actor.to_owned(),
            time_ms,
            sig: blank_sig(key)?,
        })
    }

    /// The narrow signing step: the signer
    /// is called only after everything that decides what it covers has
    /// passed. This value exists only after both builds agreed
    /// ([`ready_to_sign`]) on a body read back from the disk; it is derived
    /// again here; the Release seal's place follows the device's head, which
    /// must be the trusted record's fully verified last release
    /// ([`Signable::unsigned_release`]); and both keys are checked for their
    /// roles under the effective anchor. Then `signer` is called once for
    /// the Snapshot seal's [`Seal::signing_message`] and then once for the
    /// Release seal's, each with the key it must sign with, and each
    /// signature must verify under that key.
    ///
    /// # Errors
    ///
    /// The errors of [`Signable::unsigned_release`] and
    /// [`Signable::unsigned_snapshot`] and of the credential check, all
    /// before `signer` is called; the signer's own error; [`Error::Tampered`]
    /// with `seal signature` for a signature that does not verify.
    pub fn sign_seals(
        &self,
        device: &crate::frozen_state::Device,
        release_key: &PublicKey,
        snapshot_key: &PublicKey,
        time_ms: i64,
        signer: &mut dyn FnMut(&PublicKey, &[u8]) -> Result<Sig>,
    ) -> Result<(Seal, Seal)> {
        self.sign_seals_after(device, release_key, snapshot_key, time_ms, &|_, _| Ok(()), signer)
    }

    /// [`Signable::sign_seals`] with one more gate before the signer: the
    /// two unsigned seals pass their shape rules ([`Seal::check`]) and then
    /// `before`, which judges everything about them that needs no signature
    /// (the release path's content rules). Both are judged before the first signer call.
    pub(crate) fn sign_seals_after(
        &self,
        device: &crate::frozen_state::Device,
        release_key: &PublicKey,
        snapshot_key: &PublicKey,
        time_ms: i64,
        before: &dyn Fn(&Seal, &Seal) -> Result<()>,
        signer: &mut dyn FnMut(&PublicKey, &[u8]) -> Result<Sig>,
    ) -> Result<(Seal, Seal)> {
        self.recheck()?;
        let mut release = self.unsigned_release(device, release_key, time_ms)?;
        let mut snapshot = self.unsigned_snapshot(snapshot_key, time_ms)?;
        for seal in [&release, &snapshot] {
            seal.check().map_err(|fault| Error::invalid(&format!("an unsigned seal does not pass its rules before signing ({})", fault.code())))?;
        }
        before(&release, &snapshot)?;
        // The Snapshot first: when its signer fails (a hardware key not
        // there), no Release signature for this seq exists. A Release signed
        // and then dropped would leave a second seal of the same seq the
        // next attempt does not match.
        for (seal, key) in [(&mut snapshot, snapshot_key), (&mut release, release_key)] {
            let message = seal.signing_message()?;
            seal.sig = signer(key, &message)?;
            if seal.sig.key() != key || seal.verify_sig().is_err() {
                return Err(Error::Tampered { what: "seal signature" });
            }
        }
        Ok((release, snapshot))
    }

    /// A sealed file read back from where it was written: the body in it is
    /// the agreed body, its hash is computed again from the bytes read (not
    /// the hash this value holds), and the hash copy, the frame, and the
    /// agreed `pack_hash` are the same. The writer of the file
    /// calls this on the bytes it reads back after the write.
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] with `handoff-written` for any difference; the
    /// frame errors of [`Candidate::open`](super::pack::Candidate::open).
    pub fn check_written(&self, file: &[u8]) -> Result<()> {
        let body_len = self.body.len();
        let (body, rest) = file.split_at_checked(body_len).ok_or(Error::Tampered { what: "handoff-written" })?;
        let again = Hash(sha256(body));
        if body != self.body.as_slice() || again != self.pack_hash || rest.get(..HASH_LEN) != Some(&again.0[..]) {
            return Err(Error::Tampered { what: "handoff-written" });
        }
        let candidate = super::pack::Candidate::open(file)?;
        if candidate.pack_hash() != again || candidate.profile_hash() != self.list.profile_hash {
            return Err(Error::Tampered { what: "handoff-written" });
        }
        Ok(())
    }

    /// Derives the list again from the agreed ticket, body bytes, and approved
    /// profile and compares everything this value holds. The seals are
    /// attached under this and nothing else
    /// ([`attach_seals`](super::build::attach_seals)).
    ///
    /// # Errors
    ///
    /// [`Error::Tampered`] with `handoff-credential` when something is not
    /// what the ticket and body say; the errors of the derivation.
    pub(crate) fn recheck(&self) -> Result<()> {
        let again = derive(&self.facts, &self.body, &self.profile)?;
        let mut transport = self.body.clone();
        transport.extend_from_slice(&again.pack_hash.0);
        if again != self.list
            || digest_of(&self.ticket_bytes) != self.ticket_digest
            || self.pack_hash != self.list.pack_hash
            || self.snapshot_root != self.list.state_hash
            || self.release_root != self.list.pack_hash
            || transport_sha256(&transport) != self.transport_sha256
            || self.previous.map(|p| (p.seq, p.seal_id)) != self.facts.release
        {
            return Err(Error::Tampered { what: "handoff-credential" });
        }
        Ok(())
    }
}

/// Snapshot root then release root. The two are not interchangeable.
#[cfg(feature = "store")]
fn role_roots(list: &HandoffList) -> (Hash, Hash) {
    (list.state_hash, list.pack_hash)
}

#[cfg(feature = "store")]
fn message(domain: &[u8], root: &Hash) -> Vec<u8> {
    let mut out = Vec::with_capacity(domain.len() + HASH_LEN);
    out.extend_from_slice(domain);
    out.extend_from_slice(&root.0);
    out
}

#[cfg(feature = "store")]
fn ticket_present(ticket: &[u8]) -> Result<()> {
    if ticket.is_empty() {
        return Err(Error::invalid("handoff ticket is missing"));
    }
    if ticket.len() > MAX_TICKET_LEN {
        return Err(Error::Limit {
            what: "handoff ticket",
            max: MAX_TICKET_LEN as u64,
        });
    }
    Ok(())
}

/// This process's own side against the other build's data. The local
/// side is re-derived from its ticket and body first (the body hashes to the
/// list's `pack_hash` and length, the transport is that body and its hash,
/// the ticket is still the one it was built under); then the peer's ten
/// columns, its ticket bytes, and its file digest must equal ours. Equal
/// fields on both sides are not enough: only a local side, which only a
/// real ticket and a real body produce, can reach a signing message.
///
/// The returned messages are what an external signer covers. This function
/// does not sign and does not write a trailer.
///
/// # Errors
///
/// [`Error::Tampered`] for a column, the ticket, the body, or the transport
/// file. [`Error::Invalid`] when a list fails [`HandoffList::check`] or the
/// peer's ticket is missing. [`Error::Limit`] when a ticket is over its cap.
#[cfg(feature = "store")]
pub fn ready_to_sign(local: &Side, peer: &Peer) -> Result<Signable> {
    if local.transport.len() > MAX_TRANSPORT_LEN {
        return Err(Error::Limit { what: "handoff transport", max: MAX_TRANSPORT_LEN as u64 });
    }
    let signable = Signable {
        snapshot_message: message(SNAPSHOT_DOMAIN, &role_roots(&local.list).0),
        release_message: message(RELEASE_DOMAIN, &role_roots(&local.list).1),
        snapshot_root: local.list.state_hash,
        release_root: local.list.pack_hash,
        pack_hash: local.list.pack_hash,
        transport_sha256: transport_sha256(&local.transport),
        list: local.list.clone(),
        body: local.body.clone(),
        facts: local.facts.clone(),
        ticket_bytes: local.ticket_bytes.clone(),
        ticket_digest: local.ticket_digest,
        profile: local.profile.clone(),
        view: local.view.clone(),
        previous: local.previous,
    };
    signable.recheck()?;
    peer.list.check()?;
    compare_lists(&local.list, &peer.list)?;
    ticket_present(&peer.ticket)?;
    if peer.ticket != local.ticket_bytes {
        return Err(Error::Tampered { what: "handoff-ticket" });
    }
    if peer.transport_sha256 != transport_sha256(&local.transport) {
        return Err(Error::Tampered { what: "handoff-transport" });
    }
    Ok(signable)
}

/// A trust file that was actually issued, and the path it was stored at.
///
/// The core does not open the path. The caller passes the bytes it read
/// from that path after the issue committed.
#[derive(Clone, Copy, Debug)]
pub struct Issued<'a> {
    /// `VTB1` bytes of that issue.
    pub bytes: &'a [u8],
    /// Path stored for that issue. Empty is refused.
    pub path: &'a str,
}

/// The floor and path taken from an issued file, or empty when nothing
/// has been issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    floor: TrustFloor,
    path: Option<String>,
    bytes: Option<Vec<u8>>,
}

impl Baseline {
    /// Floor the next trust file must reach.
    #[must_use]
    pub fn floor(&self) -> TrustFloor {
        self.floor
    }

    /// Path of the issued file. [`None`] before the first issue.
    #[must_use]
    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }

    /// Bytes of the issued file. [`None`] before the first issue.
    #[must_use]
    pub fn bytes(&self) -> Option<&[u8]> {
        self.bytes.as_deref()
    }
}

/// Verified floor of an issued file. A file that does not verify has no floor.
fn verified_floor(bytes: &[u8], genesis: &Hash) -> Result<TrustFloor> {
    Ok(open_trust_bundle(bytes, genesis, &TrustFloor::default())?.floor())
}

fn reopen(file: &Issued<'_>, genesis: &Hash) -> Result<Baseline> {
    if file.path.is_empty() {
        return Err(Error::invalid("issued trust file has no stored path"));
    }
    let floor = verified_floor(file.bytes, genesis)?;
    Ok(Baseline {
        floor,
        path: Some(file.path.to_owned()),
        bytes: Some(file.bytes.to_vec()),
    })
}

/// Floor to publish against. `offered` is never that floor.
fn floor_from_issued(reopened: Option<TrustFloor>, offered: Option<TrustFloor>) -> TrustFloor {
    let keep_reopened = reopened.is_some() || offered.is_none();
    if keep_reopened {
        reopened.unwrap_or_default()
    } else {
        TrustFloor::default()
    }
}

/// The publish floor.
///
/// `issued` is the previous file, reopened and verified. Without one, the
/// floor is empty: this is the first issue. `offered` is ignored, whether
/// or not a file was issued. A file that fails verification is an error
/// and does not fall through to `offered`.
///
/// # Errors
///
/// [`Error::Invalid`] when the path is empty, or when
/// [`open_trust_bundle`](crate::evidence::trust_bundle::open_trust_bundle)
/// refuses the bytes.
pub fn notification_floor(
    issued: Option<Issued<'_>>,
    offered: Option<TrustFloor>,
    genesis: &Hash,
) -> Result<Baseline> {
    let reopened = match &issued {
        None => None,
        Some(file) => Some(reopen(file, genesis)?),
    };
    let floor = floor_from_issued(reopened.as_ref().map(Baseline::floor), offered);
    match reopened {
        Some(mut base) => {
            base.floor = floor;
            Ok(base)
        }
        None => Ok(Baseline {
            floor,
            path: None,
            bytes: None,
        }),
    }
}

/// Whether the release endpoint is still live. Withdrawn is not live.
fn endpoint_live(view: &AnchorView, seq: u64, id: &Hash) -> bool {
    !view.is_withdrawn(seq, id)
}

fn compromised_next(verified: &VerifiedBundle, published_anchor: Option<(u64, Hash)>) -> Result<()> {
    let before = match published_anchor {
        None => Vec::new(),
        Some((seq, _)) => verified
            .chain()
            .view(seq)
            .map(|view| view.statement().revoked.clone())
            .unwrap_or_default(),
    };
    for revoked in &verified.view().statement().revoked {
        if revoked.role != Role::Release || revoked.kind != Revocation::Compromised || before.contains(revoked) {
            continue;
        }
        let live = match verified.seals().last() {
            Some(seal) => {
                let id = seal.id()?;
                verified.view().may_sign(Role::Release, seal.sig.key()) && endpoint_live(&verified.view(), seal.seq, &id)
            }
            None => false,
        };
        if !live {
            return Err(Error::invalid(
                "compromised release key ships without a live next seal",
            ));
        }
    }
    Ok(())
}

fn accept_endpoint(verified: &VerifiedBundle, published_anchor: Option<(u64, Hash)>) -> Result<()> {
    if let Some((seq, id)) = verified.release_head() {
        let Some(last) = verified.seals().last() else {
            return Err(Error::invalid("handoff release head is missing"));
        };
        if !verified.view().may_sign(Role::Release, last.sig.key()) {
            return Err(Error::invalid("trust endpoint is not a current release key"));
        }
        if !endpoint_live(&verified.view(), seq, &id) {
            return Err(Error::invalid("trust endpoint is withdrawn"));
        }
    }
    compromised_next(verified, published_anchor)
}

/// Release floor the activating verify uses.
///
/// [`Position::Valid`] keeps the shipped release floor. [`Position::Voided`]
/// retreats to `last_good` and not to `replacement_head`. `last_good` of
/// [`None`] clears the release floor. The anchor floor is not decided here
/// and never retreats.
fn release_limit(
    position: Position,
    shipped: Option<(u64, Hash)>,
    replacement_head: Option<(u64, Hash)>,
) -> Option<(u64, Hash)> {
    let _ = replacement_head;
    match position {
        Position::Valid => shipped,
        Position::Voided { last_good } => last_good,
    }
}

/// A publish that does not move the release head, or one that swaps packs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishKind {
    /// Trust file only. The release `(seq, seal_id)` is unchanged.
    /// `seq` is that release seq, or [`None`] when the file has no release.
    TrustOnly {
        /// Release seq that stayed.
        seq: Option<u64>,
    },
    /// A new release seal, including a resign of the same body.
    PackSwap {
        /// Seq of the previous release head, or 0 when there was none.
        prev_seq: u64,
        /// Seq of the new release head.
        new_seq: u64,
        /// Root of the new release seal, which is the pack hash.
        pack_hash: Hash,
    },
}

fn kept_seq(head: Option<(u64, Hash)>) -> Option<u64> {
    head.map(|(seq, _id)| seq)
}

fn classify(old: Option<(u64, Hash)>, verified: &VerifiedBundle) -> Result<PublishKind> {
    let new = verified.release_head();
    if old == new {
        return Ok(PublishKind::TrustOnly { seq: kept_seq(new) });
    }
    let Some((new_seq, _)) = new else {
        return Err(Error::invalid("a publish drops the release chain"));
    };
    let prev_seq = match old {
        Some((seq, _)) => seq,
        None => 0,
    };
    let pack_hash = verified
        .seals()
        .last()
        .map(|seal| seal.root)
        .ok_or_else(|| Error::invalid("handoff release head is missing"))?;
    Ok(PublishKind::PackSwap {
        prev_seq,
        new_seq,
        pack_hash,
    })
}

/// A trust file that verified against the retreated floor and has not
/// replaced the shipped baseline.
#[derive(Clone, Debug)]
pub struct Staged {
    baseline_floor: TrustFloor,
    verify_floor: TrustFloor,
    verified: VerifiedBundle,
    bytes: Vec<u8>,
    kind: PublishKind,
}

impl Staged {
    /// Floor the shipped file still holds. Commit has not moved it.
    #[must_use]
    pub fn baseline_floor(&self) -> TrustFloor {
        self.baseline_floor
    }

    /// Floor the activating verify used. This is not the probe that ran
    /// with an empty release floor, and it is not the new file's own head
    /// when the path was voided.
    #[must_use]
    pub fn verify_floor(&self) -> TrustFloor {
        self.verify_floor
    }

    /// Floor commit will store: the new file's own
    /// [`VerifiedBundle::floor`](crate::evidence::trust_bundle::VerifiedBundle::floor).
    #[must_use]
    pub fn committed_floor(&self) -> TrustFloor {
        self.verified.floor()
    }

    /// Whether this issue is trust-only or a pack swap.
    #[must_use]
    pub fn kind(&self) -> PublishKind {
        self.kind
    }

    /// Replaces the baseline. `path` is the path of this new file.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `path` is empty. The previous baseline is
    /// untouched until this returns.
    pub fn commit(self, path: &str) -> Result<Baseline> {
        if path.is_empty() {
            return Err(Error::invalid("committed trust file has no stored path"));
        }
        Ok(Baseline {
            floor: self.verified.floor(),
            path: Some(path.to_owned()),
            bytes: Some(self.bytes),
        })
    }
}

/// Checks a new trust file against `baseline` and the stored release path.
///
/// The first verify uses the shipped anchor floor and an empty release
/// floor, and only to read the anchor view. That result is not activation.
/// The release floor then follows [`release_limit`]. The second verify is
/// the one that counts. A withdrawn endpoint, or a new `Compromised`
/// release-key revocation without a live next seal, stops the stage.
/// `baseline` itself does not change.
///
/// # Errors
///
/// Trust-bundle and release-path errors from the two verifies, a broken
/// stored path, a withdrawn endpoint, a `Compromised` revocation without a
/// live next seal, or a file that drops the release chain.
pub fn stage_trust(
    new_bytes: &[u8],
    genesis: &Hash,
    baseline: &Baseline,
    stored_path: &[Seal],
) -> Result<Staged> {
    let probe_floor = TrustFloor {
        anchor: baseline.floor.anchor,
        release: None,
    };
    let probe = open_trust_bundle(new_bytes, genesis, &probe_floor)?;
    let position = position_status(&probe.view(), stored_path)?;
    let release = release_limit(position, baseline.floor.release, probe.release_head());
    let verify_floor = TrustFloor {
        anchor: baseline.floor.anchor,
        release,
    };
    let verified = open_trust_bundle(new_bytes, genesis, &verify_floor)?;
    accept_endpoint(&verified, baseline.floor.anchor)?;
    let kind = classify(baseline.floor.release, &verified)?;
    Ok(Staged {
        baseline_floor: baseline.floor,
        verify_floor,
        verified,
        bytes: new_bytes.to_vec(),
        kind,
    })
}
