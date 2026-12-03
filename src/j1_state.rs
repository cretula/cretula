// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! J1 replay state (format `0x04`) and its `gate` tree: bytes, canonical
//! decoding, diagnosis of older states, and the walker.
//!
//! # State object (`ObjKind::PENDING`, kind 7)
//!
//! ```text
//! 0x04 | id_len u8 (20 or 32) | cursor[id_len] | engine commit[32]
//!      | rule version LEB128 | config digest[32]
//!      | files[32] | paths[32] | open[32] | closed[32] | purged[32] | gate[32]
//! ```
//!
//! The first byte of a kind-7 object picks its use: `0x01` the state before
//! J1 (five roots, [`LEGACY_STATE_FORMAT`]), `0x02` the local-roots pointer
//! ([`replay::POINTER_FORMAT`]), `0x03` a checkpoint entry
//! ([`replay::CHECKPOINT_FORMAT`]), `0x04` this state. A `0x01` state, bare
//! or behind a pointer or a checkpoint, is not damage: it was replayed under
//! other rules, and the store is rebuilt from Git ([`REBUILD_FROM_GIT`]). The
//! rule version alone does not tell them apart: `0x01` states already carry
//! rule version 2.
//!
//! # The `gate` tree
//!
//! A prolly tree; the first key byte is the key space, a closed set:
//!
//! | Space | Key | Value |
//! |---|---|---|
//! | `0x01` effective anchor chain | `0x01` | blob `0x04` ([`AnchorLeaf`]) |
//! | `0x02` effective control row | `0x02 ‖ table ‖ 0x00 ‖ id` | the effective record version itself |
//! | `0x03` first judgement | `0x03 ‖ object code u8 ‖ id[32]` | blob `0x05` ([`Stamp`]) |
//! | `0x04` grant usage | `0x04 ‖ grant_id[32]` | blob `0x06` ([`GrantUsage`]) |
//! | `0x05` A14 window event | `0x05 ‖ event_ms u64 ‖ actor ‖ 0x00 ‖ change_digest[32]` | blob `0x07` ([`WindowEvent`]) |
//! | `0x06` `PurgeHeld` hold | `0x06 ‖ claim_id[32]` | blob `0x08` ([`HoldLeaf`]) |
//!
//! Blobs are kind-6 objects with a version byte `0x01` after the tag;
//! integers are big-endian unless marked LEB. Each key and blob has one
//! valid form: decoding re-encodes and compares, and trailing bytes are
//! refused. Leaf values are tree edges, so [`WALKER`] keeps every blob and
//! every effective control version (full or masked) through walks, copies,
//! and whole-file rewrites.
//!
//! `replay::ReplayState` is [`J1State`] and `replay::WALKER` is [`WALKER`]:
//! `load_git`, `rebuild`, and every rewrite use these bytes.
use std::collections::BTreeSet;
use std::ops::ControlFlow;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{AnchorStatement, PublicKey};
use crate::hashing::{StoreNodes, WalkerWith};
use crate::prolly::{self, Node};
use crate::record::{Masked, Record};
use crate::replay;
use crate::storage::{BackendRead, ObjKind, ObjectWalker, Repr};
use crate::varint;

/// First byte of a J1 replay state object.
pub const STATE_FORMAT: u8 = 0x04;
/// First byte of the replay state before J1 (five roots).
pub const LEGACY_STATE_FORMAT: u8 = 0x01;
/// Replay rule version of the J1 state. The value stays 2.
pub const RULE_VERSION: u64 = 2;
/// The error text for a state replayed under other rules: the same refusal
/// `load_git` gives for another rule version or policy.
pub const REBUILD_FROM_GIT: &str = "the store was replayed under other rules or policies; rebuild it from Git";

/// Key space of the effective anchor chain.
pub const KEY_ANCHOR: u8 = 0x01;
/// Key space of effective control rows.
pub const KEY_CONTROL: u8 = 0x02;
/// Key space of first judgements.
pub const KEY_STAMP: u8 = 0x03;
/// Key space of grant usage.
pub const KEY_GRANT: u8 = 0x04;
/// Key space of A14 window events.
pub const KEY_WINDOW: u8 = 0x05;
/// Key space of `PurgeHeld` holds (`e8-step-10`): one leaf per
/// `purge` the formal replay ever judged, open or closed; a closed leaf is
/// never removed.
pub const KEY_HOLD: u8 = 0x06;

/// Blob tag of the effective anchor chain.
pub const ANCHOR_TAG: u8 = 0x04;
/// Blob tag of a first judgement.
pub const STAMP_TAG: u8 = 0x05;
/// Blob tag of grant usage.
pub const USAGE_TAG: u8 = 0x06;
/// Blob tag of an A14 window event.
pub const WINDOW_TAG: u8 = 0x07;
/// Blob tag of a `PurgeHeld` hold.
pub const HOLD_TAG: u8 = 0x08;
/// Version byte after every gate blob tag.
pub const BLOB_VERSION: u8 = 0x01;

/// Longest table name in a control key.
pub const MAX_CONTROL_TABLE: usize = 100;
/// Longest id in a control key.
pub const MAX_CONTROL_ID: usize = 512;

const HASH_LEN: usize = 32;
/// Longest actor in a window key: the rest of a 1024-byte tree key.
const MAX_WINDOW_ACTOR: usize = prolly::MAX_KEY_LEN - 1 - 8 - 1 - HASH_LEN;
const MAX_REASON: usize = 32;

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// The refusal for a state replayed under other rules ([`REBUILD_FROM_GIT`]).
#[must_use]
pub fn legacy_error() -> Error {
    Error::invalid(REBUILD_FROM_GIT)
}

/// Whether `e` is the refusal of [`legacy_error`].
#[must_use]
pub fn is_rebuild_from_git(e: &Error) -> bool {
    matches!(e, Error::Invalid { what } if what == REBUILD_FROM_GIT)
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(corrupt("gate bytes are truncated"))?;
        let s = self.b.get(self.pos..end).ok_or(corrupt("gate bytes are truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or(corrupt("gate bytes are truncated"))
    }

    fn hash(&mut self) -> Result<Hash> {
        let mut h = [0u8; HASH_LEN];
        h.copy_from_slice(self.take(HASH_LEN)?);
        Ok(Hash(h))
    }

    fn u64(&mut self) -> Result<u64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(b))
    }

    fn i64(&mut self) -> Result<i64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(i64::from_be_bytes(b))
    }

    fn leb(&mut self) -> Result<u64> {
        let rest = self.b.get(self.pos..).unwrap_or(&[]);
        let (v, used) = varint::decode_u64(rest).map_err(|_| corrupt("gate varint"))?;
        self.pos += used;
        Ok(v)
    }

    fn len(&mut self) -> Result<usize> {
        usize::try_from(self.leb()?).map_err(|_| corrupt("gate length"))
    }

    fn done(&self) -> bool {
        self.pos == self.b.len()
    }
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

// ---------------------------------------------------------------- the state object

/// A decoded J1 replay state object (module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct J1State {
    /// Git object id length: 20 (SHA-1) or 32 (SHA-256).
    pub id_len: u8,
    /// Git commit the replay stopped at.
    pub cursor: Vec<u8>,
    /// Engine commit of that Git commit.
    pub commit: Hash,
    /// Rule version of the replay.
    pub rule_version: u64,
    /// Digest of the replay configuration.
    pub config: Hash,
    /// Root of `files`.
    pub files: Hash,
    /// Root of `paths`.
    pub paths: Hash,
    /// Root of `open`.
    pub open: Hash,
    /// Root of `closed`.
    pub closed: Hash,
    /// Root of `purged`.
    pub purged: Hash,
    /// Root of `gate` (the empty tree's root when it has no leaf).
    pub gate: Hash,
}

impl J1State {
    /// Object bytes. Refuses an id length other than 20 or 32, or a cursor
    /// of another length.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if (self.id_len != 20 && self.id_len != 32) || self.cursor.len() != usize::from(self.id_len) {
            return Err(Error::invalid("replay state cursor is 20 or 32 bytes and matches id_len"));
        }
        let mut out = Vec::with_capacity(2 + self.cursor.len() + 8 * HASH_LEN + 10);
        out.push(STATE_FORMAT);
        out.push(self.id_len);
        out.extend_from_slice(&self.cursor);
        out.extend_from_slice(&self.commit.0);
        varint::encode_u64(self.rule_version, &mut out);
        out.extend_from_slice(&self.config.0);
        for h in self.roots() {
            out.extend_from_slice(&h.0);
        }
        Ok(out)
    }

    /// Decodes and checks object bytes. A `0x01` state is refused with
    /// [`legacy_error`]; a pointer, a checkpoint entry, or anything else
    /// that is not exactly this layout is [`Error::Corrupt`].
    pub fn decode(b: &[u8]) -> Result<J1State> {
        let mut r = Rd::new(b);
        match r.byte()? {
            STATE_FORMAT => {}
            LEGACY_STATE_FORMAT => return Err(legacy_error()),
            replay::POINTER_FORMAT | replay::CHECKPOINT_FORMAT => {
                return Err(corrupt("a state pointer or checkpoint entry is not a replay state"));
            }
            _ => return Err(corrupt("unknown replay state format")),
        }
        let id_len = r.byte()?;
        if id_len != 20 && id_len != 32 {
            return Err(corrupt("replay state git id length"));
        }
        let cursor = r.take(usize::from(id_len))?.to_vec();
        let commit = r.hash()?;
        let rule_version = r.leb()?;
        let st = J1State {
            id_len,
            cursor,
            commit,
            rule_version,
            config: r.hash()?,
            files: r.hash()?,
            paths: r.hash()?,
            open: r.hash()?,
            closed: r.hash()?,
            purged: r.hash()?,
            gate: r.hash()?,
        };
        if !r.done() || st.encode()? != b {
            return Err(corrupt("replay state is not canonical"));
        }
        Ok(st)
    }

    /// `replay_id`: the hash of the object.
    pub fn id(&self) -> Result<Hash> {
        Ok(crate::hashing::object_hash(ObjKind::PENDING.0, &self.encode()?))
    }

    /// The six tree roots, in object order.
    #[must_use]
    pub fn roots(&self) -> [Hash; 6] {
        [self.files, self.paths, self.open, self.closed, self.purged, self.gate]
    }
}

/// The five roots of a `0x01` state's bytes, in object order (files, paths,
/// open, closed, purged), for maintenance of an old store only: walking it,
/// carrying its erasures and holds into a rebuild. Never a replay state.
pub(crate) fn legacy_trees(b: &[u8]) -> Result<[Hash; 5]> {
    legacy_roots(b)
}

/// The five roots of a `0x01` state (for walking an old store only).
fn legacy_roots(b: &[u8]) -> Result<[Hash; 5]> {
    let mut r = Rd::new(b);
    if r.byte()? != LEGACY_STATE_FORMAT {
        return Err(corrupt("not a pre-J1 replay state"));
    }
    let id_len = r.byte()?;
    if id_len != 20 && id_len != 32 {
        return Err(corrupt("replay state git id length"));
    }
    r.take(usize::from(id_len))?;
    r.hash()?;
    r.leb()?;
    r.hash()?;
    let roots = [r.hash()?, r.hash()?, r.hash()?, r.hash()?, r.hash()?];
    if !r.done() {
        return Err(corrupt("pre-J1 replay state has trailing bytes"));
    }
    Ok(roots)
}

// ---------------------------------------------------------------- diagnosis

/// What `LocalState::pending` leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Located {
    /// No replay state: no pending set, or a pointer of a store never
    /// replayed.
    Unreplayed {
        /// The pointer, when there is one.
        pointer: Option<Hash>,
    },
    /// A J1 (`0x04`) state.
    Current {
        /// The state object.
        state: Hash,
        /// The pointer it was reached through, when there is one.
        pointer: Option<Hash>,
    },
    /// A pre-J1 (`0x01`) state, bare or through a pointer: rebuild from Git.
    Legacy {
        /// The `0x01` object.
        state: Hash,
        /// The pointer it was reached through, when there is one.
        pointer: Option<Hash>,
    },
}

impl Located {
    /// The J1 state, if any; [`legacy_error`] for a pre-J1 state.
    pub fn state(&self) -> Result<Option<Hash>> {
        match self {
            Located::Unreplayed { .. } => Ok(None),
            Located::Current { state, .. } => Ok(Some(*state)),
            Located::Legacy { .. } => Err(legacy_error()),
        }
    }
}

fn pending_bytes(r: &dyn BackendRead, h: &Hash) -> Result<Vec<u8>> {
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
        Some(_) => Err(corrupt("object is not a replay object")),
        None => Err(Error::NotFound),
    }
}

/// The state a pointer or checkpoint names: `0x04` or `0x01`, nothing else.
fn named_state(r: &dyn BackendRead, state: &Hash, pointer: Option<Hash>) -> Result<Located> {
    let b = pending_bytes(r, state)?;
    match b.first() {
        Some(&STATE_FORMAT) => {
            J1State::decode(&b)?;
            Ok(Located::Current { state: *state, pointer })
        }
        Some(&LEGACY_STATE_FORMAT) => {
            legacy_roots(&b)?;
            Ok(Located::Legacy { state: *state, pointer })
        }
        _ => Err(corrupt("a pointer or checkpoint names an object that is not a replay state")),
    }
}

/// Follows `LocalState::pending`: a bare state, or a pointer (`0x02`) to
/// one. A checkpoint entry (`0x03`) in its place, or a pointer naming
/// anything but a state, is [`Error::Corrupt`].
pub fn locate(r: &dyn BackendRead) -> Result<Located> {
    let Some(p) = r.local().pending else { return Ok(Located::Unreplayed { pointer: None }) };
    let b = pending_bytes(r, &p)?;
    match b.first() {
        Some(&replay::POINTER_FORMAT) => match replay::decode_pointer(&b)?.0 {
            None => Ok(Located::Unreplayed { pointer: Some(p) }),
            Some(s) => named_state(r, &s, Some(p)),
        },
        Some(&STATE_FORMAT | &LEGACY_STATE_FORMAT) => named_state(r, &p, None),
        Some(&replay::CHECKPOINT_FORMAT) => Err(corrupt("the pending set is a checkpoint entry")),
        _ => Err(corrupt("unknown replay object")),
    }
}

/// The J1 state `LocalState::pending` leads to, if any; [`legacy_error`]
/// for a pre-J1 state.
pub fn read_state(r: &dyn BackendRead) -> Result<Option<J1State>> {
    match locate(r)?.state()? {
        None => Ok(None),
        Some(h) => J1State::decode(&pending_bytes(r, &h)?).map(Some),
    }
}

/// `(state, engine commit)` of a checkpoint entry's bytes; [`legacy_error`]
/// when it names a pre-J1 state.
pub fn checkpoint_state(r: &dyn BackendRead, entry: &[u8]) -> Result<(J1State, Hash)> {
    let (state, commit) = replay::decode_checkpoint(entry)?;
    match named_state(r, &state, None)? {
        Located::Current { state, .. } => Ok((J1State::decode(&pending_bytes(r, &state)?)?, commit)),
        _ => Err(legacy_error()),
    }
}

// ---------------------------------------------------------------- the walker

/// Walker for replay objects: a J1 state's six roots, a pointer's state and
/// local roots, a checkpoint's state and commit. A pre-J1 state lists its
/// five roots, so an old store keeps everything until it is rebuilt.
#[derive(Clone, Copy, Debug, Default)]
pub struct J1Walker;

impl ObjectWalker for J1Walker {
    fn children(&self, kind: ObjKind, repr: Repr, bytes: &[u8]) -> Result<Vec<Hash>> {
        if kind != ObjKind::PENDING || repr != Repr::Full {
            return Err(Error::invalid("no walker for this object kind"));
        }
        match bytes.first() {
            Some(&STATE_FORMAT) => Ok(J1State::decode(bytes)?.roots().to_vec()),
            Some(&LEGACY_STATE_FORMAT) => Ok(legacy_roots(bytes)?.to_vec()),
            Some(&replay::POINTER_FORMAT) => {
                let (state, l, local) = replay::decode_pending_pointer(bytes)?;
                Ok(state.into_iter().chain([l.checkpoints, l.erased, l.imports])
                    .chain(local.into_iter().flat_map(|s| [s.main, s.head, s.gate])).collect())
            }
            Some(&replay::CHECKPOINT_FORMAT) => {
                let (state, commit) = replay::decode_checkpoint(bytes)?;
                Ok(vec![state, commit])
            }
            _ => Err(corrupt("unknown replay object")),
        }
    }
}

/// The engine's walker with J1 replay objects.
pub const WALKER: WalkerWith<'static> = WalkerWith { upper: &J1Walker };

// ---------------------------------------------------------------- object codes

/// Object code shared by stamp keys, `BadSignature` objects, and `void`
/// subjects.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectCode {
    /// `_claims`, by `claim_id`.
    Claim,
    /// `_grants`, by `grant_id`.
    Grant,
    /// `_adopts`, by content id.
    Adopt,
    /// `_reverts`, by content id.
    Revert,
    /// `_seals`, by `seal_id`.
    Seal,
}

impl ObjectCode {
    /// Every code, in order.
    pub const ALL: [ObjectCode; 5] = [Self::Claim, Self::Grant, Self::Adopt, Self::Revert, Self::Seal];

    /// Code byte (1 to 5).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Claim => 1,
            Self::Grant => 2,
            Self::Adopt => 3,
            Self::Revert => 4,
            Self::Seal => 5,
        }
    }

    /// The object of a code byte.
    #[must_use]
    pub fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == c)
    }
}

// ---------------------------------------------------------------- keys

/// A `gate` key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateKey {
    /// `0x01`: the effective anchor chain.
    Anchor,
    /// `0x02 ‖ table ‖ 0x00 ‖ id`: an effective control row.
    Control {
        /// Table name: 1 to [`MAX_CONTROL_TABLE`] (100) bytes, no NUL.
        table: String,
        /// Record id: 1 to 512 bytes, no NUL.
        id: String,
    },
    /// `0x03 ‖ code ‖ id`: the first judgement of an object.
    Stamp {
        /// What kind of object.
        object: ObjectCode,
        /// Its id.
        id: Hash,
    },
    /// `0x04 ‖ grant_id`: usage of a grant.
    Grant {
        /// The grant.
        grant_id: Hash,
    },
    /// `0x05 ‖ event_ms u64 ‖ actor ‖ 0x00 ‖ change_digest`: an A14 event.
    Window {
        /// Engine time of the event.
        event_ms: u64,
        /// Nominal actor: not empty, no NUL.
        actor: String,
        /// `change_digest` of that step.
        change: Hash,
    },
    /// `0x06 ‖ claim_id`: the `PurgeHeld` hold of a `purge`.
    Hold {
        /// `claim_id` of the `purge`.
        claim_id: Hash,
    },
}

fn name_ok(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.contains('\0')
}

impl GateKey {
    /// The key space byte.
    #[must_use]
    pub fn space(&self) -> u8 {
        match self {
            GateKey::Anchor => KEY_ANCHOR,
            GateKey::Control { .. } => KEY_CONTROL,
            GateKey::Stamp { .. } => KEY_STAMP,
            GateKey::Grant { .. } => KEY_GRANT,
            GateKey::Window { .. } => KEY_WINDOW,
            GateKey::Hold { .. } => KEY_HOLD,
        }
    }

    fn fault(&self) -> Option<&'static str> {
        match self {
            GateKey::Control { table, id } => {
                if !name_ok(table, MAX_CONTROL_TABLE) || !name_ok(id, MAX_CONTROL_ID) {
                    return Some("control key table is 1 to 100 bytes and id 1 to 512 bytes, without NUL");
                }
            }
            GateKey::Window { actor, .. } => {
                if !name_ok(actor, MAX_WINDOW_ACTOR) {
                    return Some("window key actor is not empty and has no NUL");
                }
            }
            GateKey::Anchor | GateKey::Stamp { .. } | GateKey::Grant { .. } | GateKey::Hold { .. } => {}
        }
        None
    }

    /// Key bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if let Some(what) = self.fault() {
            return Err(Error::invalid(what));
        }
        let mut out = vec![self.space()];
        match self {
            GateKey::Anchor => {}
            GateKey::Control { table, id } => {
                out.extend_from_slice(table.as_bytes());
                out.push(0);
                out.extend_from_slice(id.as_bytes());
            }
            GateKey::Stamp { object, id } => {
                out.push(object.code());
                out.extend_from_slice(&id.0);
            }
            GateKey::Grant { grant_id } => out.extend_from_slice(&grant_id.0),
            GateKey::Hold { claim_id } => out.extend_from_slice(&claim_id.0),
            GateKey::Window { event_ms, actor, change } => {
                out.extend_from_slice(&event_ms.to_be_bytes());
                out.extend_from_slice(actor.as_bytes());
                out.push(0);
                out.extend_from_slice(&change.0);
            }
        }
        Ok(out)
    }

    /// Decodes a stored key; anything but the six layouts is
    /// [`Error::Corrupt`].
    pub fn decode(k: &[u8]) -> Result<GateKey> {
        let (&space, rest) = k.split_first().ok_or(corrupt("gate key is empty"))?;
        let key = match space {
            KEY_ANCHOR => {
                if !rest.is_empty() {
                    return Err(corrupt("anchor key has trailing bytes"));
                }
                GateKey::Anchor
            }
            KEY_CONTROL => {
                let cut = rest.iter().position(|b| *b == 0).ok_or(corrupt("control key has no id"))?;
                let (t, i) = (rest.get(..cut).unwrap_or_default(), rest.get(cut + 1..).unwrap_or_default());
                GateKey::Control {
                    table: utf8(t)?,
                    id: utf8(i)?,
                }
            }
            KEY_STAMP => {
                let mut r = Rd::new(rest);
                let object = ObjectCode::from_code(r.byte()?).ok_or(corrupt("unknown object code"))?;
                let id = r.hash()?;
                if !r.done() {
                    return Err(corrupt("stamp key has trailing bytes"));
                }
                GateKey::Stamp { object, id }
            }
            KEY_GRANT => {
                let mut r = Rd::new(rest);
                let grant_id = r.hash()?;
                if !r.done() {
                    return Err(corrupt("grant key has trailing bytes"));
                }
                GateKey::Grant { grant_id }
            }
            KEY_HOLD => {
                let mut r = Rd::new(rest);
                let claim_id = r.hash()?;
                if !r.done() {
                    return Err(corrupt("hold key has trailing bytes"));
                }
                GateKey::Hold { claim_id }
            }
            KEY_WINDOW => {
                let mut r = Rd::new(rest);
                let event_ms = r.u64()?;
                let tail = rest.len().checked_sub(1 + HASH_LEN).filter(|t| *t >= 8).ok_or(corrupt("window key is truncated"))?;
                let actor = rest.get(8..tail).unwrap_or_default();
                if rest.get(tail) != Some(&0) {
                    return Err(corrupt("window key actor is not ended by NUL"));
                }
                let mut change = [0u8; HASH_LEN];
                change.copy_from_slice(rest.get(tail + 1..).ok_or(corrupt("window key is truncated"))?);
                GateKey::Window {
                    event_ms,
                    actor: utf8(actor)?,
                    change: Hash(change),
                }
            }
            _ => return Err(corrupt("unknown gate key space")),
        };
        if key.fault().is_some() || key.encode()? != k {
            return Err(corrupt("gate key is not canonical"));
        }
        Ok(key)
    }
}

fn utf8(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| corrupt("gate key text is not utf-8"))
}

fn blob_head(r: &mut Rd<'_>, tag: u8) -> Result<()> {
    if r.byte()? != tag {
        return Err(corrupt("gate blob tag"));
    }
    if r.byte()? != BLOB_VERSION {
        return Err(corrupt("gate blob version"));
    }
    Ok(())
}

// ---------------------------------------------------------------- blob 0x04: the effective anchor chain

/// The effective anchor chain (blob `0x04`):
/// `0x04 | 0x01 | tail anchor_id[32] | LEB(n) | n × (LEB(len) | statement CE)`,
/// `n ≥ 1`, statement `i` has `seq = i`, and the tail is the last
/// statement's `anchor_id`. Signatures and the chain rules are checked
/// where the chain is verified, not here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorLeaf {
    statements: Vec<AnchorStatement>,
    encoded: Vec<Vec<u8>>,
    tail: Hash,
}

impl AnchorLeaf {
    /// A leaf of `statements`, in seq order from 0.
    pub fn new(statements: Vec<AnchorStatement>) -> Result<AnchorLeaf> {
        if statements.is_empty() {
            return Err(Error::invalid("an anchor leaf holds at least one statement"));
        }
        let mut encoded = Vec::with_capacity(statements.len());
        for (i, s) in statements.iter().enumerate() {
            if usize::try_from(s.seq).ok() != Some(i) {
                return Err(Error::invalid("anchor leaf statements are in seq order from 0"));
            }
            encoded.push(s.encode()?);
        }
        let tail = statements.last().map(AnchorStatement::id).transpose()?.unwrap_or(Hash::ZERO);
        Ok(AnchorLeaf {
            statements,
            encoded,
            tail,
        })
    }

    /// The statements, seq 0 first.
    #[must_use]
    pub fn statements(&self) -> &[AnchorStatement] {
        &self.statements
    }

    /// The `anchor_id` of the last statement.
    #[must_use]
    pub fn tail(&self) -> Hash {
        self.tail
    }

    /// Blob bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ANCHOR_TAG, BLOB_VERSION];
        out.extend_from_slice(&self.tail.0);
        put_len(&mut out, self.encoded.len());
        for e in &self.encoded {
            put_len(&mut out, e.len());
            out.extend_from_slice(e);
        }
        out
    }

    /// Decodes a stored blob; [`Error::Corrupt`] for anything not exactly
    /// this layout.
    pub fn decode(b: &[u8]) -> Result<AnchorLeaf> {
        let mut r = Rd::new(b);
        blob_head(&mut r, ANCHOR_TAG)?;
        let tail = r.hash()?;
        let n = r.len()?;
        if n == 0 {
            return Err(corrupt("anchor leaf is empty"));
        }
        let mut statements = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            let len = r.len()?;
            if len > crate::evidence::MAX_ANCHOR_LEN {
                return Err(corrupt("anchor leaf statement is too long"));
            }
            statements.push(AnchorStatement::decode(r.take(len)?).map_err(|_| corrupt("anchor leaf statement is not canonical"))?);
        }
        if !r.done() {
            return Err(corrupt("anchor leaf has trailing bytes"));
        }
        let leaf = AnchorLeaf::new(statements).map_err(|_| corrupt("anchor leaf statements are not in seq order from 0"))?;
        if leaf.tail != tail {
            return Err(corrupt("anchor leaf tail is not the last anchor_id"));
        }
        if leaf.encode() != b {
            return Err(corrupt("anchor leaf is not canonical"));
        }
        Ok(leaf)
    }
}

// ---------------------------------------------------------------- blob 0x05: first judgement

/// The owner's Carry seal that made a stamp count later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carry {
    /// `seal_id` of the Carry seal.
    pub seal_id: Hash,
    /// Engine time of the step it first appeared in; at least `event_ms`.
    pub carry_ms: i64,
}

/// A first judgement (blob `0x05`):
/// `0x05 | 0x01 | verdict u8 | event_ms i64 | LEB(len) | reason | carry`,
/// carry `0x00` or `0x01 | seal_id[32] | carry_ms i64`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Whether it counted when it first appeared.
    pub verdict: bool,
    /// Engine time of that step, at least 1.
    pub event_ms: i64,
    /// Empty when it counted; else the first reason code, 1 to 32 bytes of
    /// `^[a-z]+(-[a-z]+)*$`.
    pub reason: String,
    /// Only on a stamp that did not count.
    pub carry: Option<Carry>,
}

fn reason_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REASON && s.split('-').all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_lowercase()))
}

impl Stamp {
    fn fault(&self) -> Option<&'static str> {
        if self.event_ms < 1 {
            return Some("stamp event_ms is at least 1");
        }
        if self.verdict != self.reason.is_empty() {
            return Some("a stamp has a reason exactly when it does not count");
        }
        if !self.verdict && !reason_ok(&self.reason) {
            return Some("stamp reason is 1 to 32 bytes of ^[a-z]+(-[a-z]+)*$");
        }
        match self.carry {
            Some(_) if self.verdict => Some("only a stamp that does not count carries"),
            Some(c) if c.carry_ms < self.event_ms => Some("carry_ms is at least event_ms"),
            _ => None,
        }
    }

    /// Whether the object counts at the gate: it counted, or a Carry seal
    /// took it over.
    #[must_use]
    pub fn counts(&self) -> bool {
        self.verdict || self.carry.is_some()
    }

    /// Blob bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if let Some(what) = self.fault() {
            return Err(Error::invalid(what));
        }
        let mut out = vec![STAMP_TAG, BLOB_VERSION, u8::from(self.verdict)];
        out.extend_from_slice(&self.event_ms.to_be_bytes());
        put_len(&mut out, self.reason.len());
        out.extend_from_slice(self.reason.as_bytes());
        match self.carry {
            None => out.push(0),
            Some(c) => {
                out.push(1);
                out.extend_from_slice(&c.seal_id.0);
                out.extend_from_slice(&c.carry_ms.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// Decodes a stored blob; [`Error::Corrupt`] for anything not exactly
    /// this layout.
    pub fn decode(b: &[u8]) -> Result<Stamp> {
        let mut r = Rd::new(b);
        blob_head(&mut r, STAMP_TAG)?;
        let verdict = match r.byte()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt("stamp verdict")),
        };
        let event_ms = r.i64()?;
        let len = r.len()?;
        if len > MAX_REASON {
            return Err(corrupt("stamp reason is too long"));
        }
        let reason = String::from_utf8(r.take(len)?.to_vec()).map_err(|_| corrupt("stamp reason is not utf-8"))?;
        let carry = match r.byte()? {
            0 => None,
            1 => Some(Carry {
                seal_id: r.hash()?,
                carry_ms: r.i64()?,
            }),
            _ => return Err(corrupt("stamp carry flag")),
        };
        if !r.done() {
            return Err(corrupt("stamp has trailing bytes"));
        }
        let s = Stamp {
            verdict,
            event_ms,
            reason,
            carry,
        };
        if s.fault().is_some() || s.encode()? != b {
            return Err(corrupt("stamp is not canonical"));
        }
        Ok(s)
    }

    /// Whether `new` may replace `old` in the same leaf: written once, then
    /// only a missing carry may be filled in.
    #[must_use]
    pub fn may_replace(old: &Stamp, new: &Stamp) -> bool {
        new == old
            || (old.carry.is_none()
                && new.carry.is_some()
                && new.verdict == old.verdict
                && new.event_ms == old.event_ms
                && new.reason == old.reason)
    }
}

// ---------------------------------------------------------------- blob 0x06: grant usage

/// Usage of a grant (blob `0x06`):
/// `0x06 | 0x01 | insert u64 | modify u64 | delete u64 | level u8 | loss u64`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrantUsage {
    /// Inserted records.
    pub insert: u64,
    /// Modified records.
    pub modify: u64,
    /// Deleted records.
    pub delete: u64,
    /// Highest level touched.
    pub level: u8,
    /// Loss weight.
    pub loss: u64,
}

const USAGE_LEN: usize = 2 + 8 * 4 + 1;

impl GrantUsage {
    /// Blob bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(USAGE_LEN);
        out.extend_from_slice(&[USAGE_TAG, BLOB_VERSION]);
        for n in [self.insert, self.modify, self.delete] {
            out.extend_from_slice(&n.to_be_bytes());
        }
        out.push(self.level);
        out.extend_from_slice(&self.loss.to_be_bytes());
        out
    }

    /// Decodes a stored blob; [`Error::Corrupt`] for anything not exactly
    /// this layout.
    pub fn decode(b: &[u8]) -> Result<GrantUsage> {
        let mut r = Rd::new(b);
        blob_head(&mut r, USAGE_TAG)?;
        let u = GrantUsage {
            insert: r.u64()?,
            modify: r.u64()?,
            delete: r.u64()?,
            level: r.byte()?,
            loss: r.u64()?,
        };
        if !r.done() {
            return Err(corrupt("grant usage has trailing bytes"));
        }
        Ok(u)
    }

    /// Whether `new` may replace `old`: no field falls.
    #[must_use]
    pub fn may_replace(old: &GrantUsage, new: &GrantUsage) -> bool {
        new.insert >= old.insert
            && new.modify >= old.modify
            && new.delete >= old.delete
            && new.level >= old.level
            && new.loss >= old.loss
    }
}

// ---------------------------------------------------------------- blob 0x07: A14 window event

/// An A14 window event (blob `0x07`): `0x07 | 0x01 | score u64`, the A1
/// score in fifths of a point as judged then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowEvent {
    /// The score.
    pub score: u64,
}

impl WindowEvent {
    /// Blob bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![WINDOW_TAG, BLOB_VERSION];
        out.extend_from_slice(&self.score.to_be_bytes());
        out
    }

    /// Decodes a stored blob; [`Error::Corrupt`] for anything not exactly
    /// this layout.
    pub fn decode(b: &[u8]) -> Result<WindowEvent> {
        let mut r = Rd::new(b);
        blob_head(&mut r, WINDOW_TAG)?;
        let e = WindowEvent { score: r.u64()? };
        if !r.done() {
            return Err(corrupt("window event has trailing bytes"));
        }
        Ok(e)
    }
}

// ---------------------------------------------------------------- blob 0x08: PurgeHeld hold

/// Where a `PurgeHeld` hold stands. A closed hold never opens
/// again and its leaf is never removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldState {
    /// Open: it blocks, and its targets read as unreadable.
    Open,
    /// Closed by an owner retraction (`Release`): it never masks.
    Released,
    /// Closed because it was authorized and every target is masked.
    Masked,
}

impl HoldState {
    /// State byte (1 to 3).
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            HoldState::Open => 1,
            HoldState::Released => 2,
            HoldState::Masked => 3,
        }
    }

    /// The state of a byte.
    #[must_use]
    pub fn from_code(c: u8) -> Option<HoldState> {
        [HoldState::Open, HoldState::Released, HoldState::Masked].into_iter().find(|s| s.code() == c)
    }
}

/// A `PurgeHeld` hold (blob `0x08`):
/// `0x08 | 0x01 | state u8 | by[32] | LEB(len) claim table | LEB(len) claim id
/// | LEB(n) | n × (LEB(len) table | LEB(len) id | record_hash[32]) | signer`,
/// signer `0x00` or `0x01 | LEB(len) | key` ([`PublicKey::bytes`]). It keeps
/// what judging the hold needs after its `purge` row is deleted, held, or
/// masked: the targets and the signing key as the `purge` named them, and
/// the claim's own row key (the object of its `PurgeHeld` entry). The
/// `purge`'s first stamp stays in its `0x03` leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldLeaf {
    /// Where it stands.
    pub state: HoldState,
    /// The retraction that released it; `Hash::ZERO` unless released.
    pub by: Hash,
    /// Table of the `purge` row.
    pub table: String,
    /// Id of the `purge` row.
    pub id: String,
    /// The targets `(table, id, record_hash)` as the `purge` lists them.
    pub targets: Vec<(String, String, Hash)>,
    /// Key of the `purge`'s single signature, if any.
    pub signer: Option<PublicKey>,
}

fn put_text(out: &mut Vec<u8>, s: &str) {
    put_len(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn get_text(r: &mut Rd<'_>) -> Result<String> {
    let len = r.len()?;
    String::from_utf8(r.take(len)?.to_vec()).map_err(|_| corrupt("hold text is not utf-8"))
}

impl HoldLeaf {
    fn fault(&self) -> Option<&'static str> {
        if (self.state == HoldState::Released) == (self.by == Hash::ZERO) {
            return Some("a hold names its retraction exactly when it is released");
        }
        if !name_ok(&self.table, MAX_CONTROL_TABLE) || !name_ok(&self.id, MAX_CONTROL_ID) {
            return Some("hold claim table is 1 to 100 bytes and id 1 to 512 bytes, without NUL");
        }
        None
    }

    /// Blob bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a release without its retraction (or a
    /// retraction without a release), or a claim key out of bounds.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if let Some(what) = self.fault() {
            return Err(Error::invalid(what));
        }
        let mut out = vec![HOLD_TAG, BLOB_VERSION, self.state.code()];
        out.extend_from_slice(&self.by.0);
        put_text(&mut out, &self.table);
        put_text(&mut out, &self.id);
        put_len(&mut out, self.targets.len());
        for (t, i, h) in &self.targets {
            put_text(&mut out, t);
            put_text(&mut out, i);
            out.extend_from_slice(&h.0);
        }
        match &self.signer {
            None => out.push(0),
            Some(k) => {
                out.push(1);
                let b = k.bytes();
                put_len(&mut out, b.len());
                out.extend_from_slice(&b);
            }
        }
        Ok(out)
    }

    /// Decodes a stored blob; [`Error::Corrupt`] for anything not exactly
    /// this layout (an unknown state byte included).
    pub fn decode(b: &[u8]) -> Result<HoldLeaf> {
        let mut r = Rd::new(b);
        blob_head(&mut r, HOLD_TAG)?;
        let state = HoldState::from_code(r.byte()?).ok_or(corrupt("unknown hold state"))?;
        let by = r.hash()?;
        let table = get_text(&mut r)?;
        let id = get_text(&mut r)?;
        let n = r.len()?;
        // Each target takes at least 34 bytes.
        let mut targets = Vec::with_capacity(n.min(b.len() / 34));
        for _ in 0..n {
            let t = get_text(&mut r)?;
            let i = get_text(&mut r)?;
            targets.push((t, i, r.hash()?));
        }
        let signer = match r.byte()? {
            0 => None,
            1 => {
                let len = r.len()?;
                Some(PublicKey::from_bytes(r.take(len)?).map_err(|_| corrupt("hold signer key"))?)
            }
            _ => return Err(corrupt("hold signer flag")),
        };
        if !r.done() {
            return Err(corrupt("hold has trailing bytes"));
        }
        let h = HoldLeaf {
            state,
            by,
            table,
            id,
            targets,
            signer,
        };
        if h.fault().is_some() || h.encode()? != b {
            return Err(corrupt("hold is not canonical"));
        }
        Ok(h)
    }
}

// ---------------------------------------------------------------- the tree

/// A decoded `gate` leaf value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateLeaf {
    /// The effective anchor chain.
    Anchor(AnchorLeaf),
    /// An effective control row: the version, and whether it is stored
    /// masked (then it counts for no one).
    Control {
        /// The record version.
        version: Hash,
        /// Stored masked.
        masked: bool,
    },
    /// A first judgement.
    Stamp(Stamp),
    /// Grant usage.
    Grant(GrantUsage),
    /// An A14 window event.
    Window(WindowEvent),
    /// A `PurgeHeld` hold.
    Hold(HoldLeaf),
}

/// Builds a `gate` tree from entries in strictly ascending key order. The
/// caller stores the values and the returned nodes.
pub fn build_gate(entries: &[(GateKey, Hash)]) -> Result<prolly::Update> {
    let mut kv = Vec::with_capacity(entries.len());
    for (k, v) in entries {
        kv.push((k.encode()?, *v));
    }
    prolly::build(&kv)
}

fn blob_bytes(r: &dyn BackendRead, v: &Hash) -> Result<Vec<u8>> {
    match r.object(v)? {
        Some(o) if o.kind == ObjKind::BLOB && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
        Some(_) => Err(corrupt("this gate leaf value is a blob")),
        None => Err(corrupt("a gate leaf value is missing")),
    }
}

/// Decodes one stored leaf and checks its value object.
fn leaf(r: &dyn BackendRead, k: &[u8], v: &Hash) -> Result<(GateKey, GateLeaf)> {
    let key = GateKey::decode(k)?;
    let value = match &key {
        GateKey::Anchor => GateLeaf::Anchor(AnchorLeaf::decode(&blob_bytes(r, v)?)?),
        GateKey::Control { table, id } => {
            let o = r.object(v)?.ok_or(corrupt("a gate leaf value is missing"))?;
            if o.kind != ObjKind::RECORD {
                return Err(corrupt("a control leaf names a record version"));
            }
            let (t, i) = match o.repr {
                Repr::Full => {
                    let rec = Record::decode(&o.bytes).map_err(|_| corrupt("control leaf record"))?;
                    (rec.table, rec.id)
                }
                Repr::Masked => {
                    let m = Masked::decode(&o.bytes).map_err(|_| corrupt("control leaf record"))?;
                    (m.table, m.id)
                }
            };
            if t != *table || i != *id {
                return Err(corrupt("a control leaf names another record"));
            }
            GateLeaf::Control {
                version: *v,
                masked: o.repr == Repr::Masked,
            }
        }
        GateKey::Stamp { object, .. } => {
            let s = Stamp::decode(&blob_bytes(r, v)?)?;
            if s.carry.is_some() && !matches!(object, ObjectCode::Claim | ObjectCode::Grant) {
                return Err(corrupt("only claims and grants carry"));
            }
            GateLeaf::Stamp(s)
        }
        GateKey::Grant { .. } => GateLeaf::Grant(GrantUsage::decode(&blob_bytes(r, v)?)?),
        GateKey::Window { .. } => GateLeaf::Window(WindowEvent::decode(&blob_bytes(r, v)?)?),
        GateKey::Hold { .. } => GateLeaf::Hold(HoldLeaf::decode(&blob_bytes(r, v)?)?),
    };
    Ok((key, value))
}

/// Every `PurgeHeld` hold (`0x06`) of the `gate` tree at `root`, ascending by
/// `claim_id`.
///
/// # Errors
///
/// Storage errors; [`Error::Corrupt`] for a key or blob that does not
/// decode.
pub fn hold_leaves(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(Hash, HoldLeaf)>> {
    let start = [KEY_HOLD];
    let mut leaves = Vec::new();
    prolly::scan(&StoreNodes(r), root, Some(&start), &mut |k, v| {
        if k.first() != Some(&KEY_HOLD) {
            return ControlFlow::Break(());
        }
        leaves.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    let mut out = Vec::with_capacity(leaves.len());
    for (k, v) in leaves {
        let GateKey::Hold { claim_id } = GateKey::decode(&k)? else {
            return Err(corrupt("a hold key is out of its space"));
        };
        out.push((claim_id, HoldLeaf::decode(&blob_bytes(r, &v)?)?));
    }
    Ok(out)
}

/// Calls `f` on every leaf of the `gate` tree at `root`, in key order, after
/// checking its key and value; stops at the first error.
pub fn scan_gate(r: &dyn BackendRead, root: &Hash, f: &mut dyn FnMut(GateKey, GateLeaf) -> Result<()>) -> Result<()> {
    let mut failed = None;
    prolly::scan(&StoreNodes(r), root, None, &mut |k, v| match leaf(r, k, v).and_then(|(key, value)| f(key, value)) {
        Ok(()) => ControlFlow::Continue(()),
        Err(e) => {
            failed = Some(e);
            ControlFlow::Break(())
        }
    })?;
    failed.map_or(Ok(()), Err)
}

/// Every object the `gate` tree at `root` needs: its nodes, the blobs, and
/// the effective control versions. Checks every leaf as [`scan_gate`] does.
pub fn gate_objects(r: &dyn BackendRead, root: &Hash) -> Result<BTreeSet<Hash>> {
    let mut out = BTreeSet::new();
    let mut stack = vec![*root];
    while let Some(h) = stack.pop() {
        if !out.insert(h) {
            continue;
        }
        let node = match r.object(&h)? {
            Some(o) if o.kind == ObjKind::NODE && o.repr == Repr::Full => Node::decode(&o.bytes)?,
            Some(_) => return Err(corrupt("tree node has the wrong kind")),
            None => return Err(corrupt("tree node is missing")),
        };
        if node.height > 0 {
            stack.extend(node.entries.iter().map(|(_, c)| *c));
            continue;
        }
        for (k, v) in &node.entries {
            leaf(r, k, v)?;
            out.insert(*v);
        }
    }
    Ok(out)
}
