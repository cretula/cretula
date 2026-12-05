// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Snapshot and Release trust for a formal pack.
//!
//! The reader calls the evidence codec. It does not open a store, read Git,
//! or write. A trust file's CRC is structural. [`judge`] opens the trust
//! file (which verifies the anchor chain and the release seals of the
//! anchor's own release keys), then checks the signature of each device path
//! seal whose key the anchor chain ever named as a release key; a seal by any
//! other key is not checked and voids the path from it on. The first path seal
//! must be the caller's built-in `seal_id`. Decoding a seal does not grant
//! that exemption, and an empty path is not a first install from the network.
//!
//! A Snapshot is adopted only when its state hash equals the body's `SRCS`
//! state and the header root is the root that `SRCS` tree selects: the
//! database root, or the named level. Listing the header on another level
//! does not raise that level.
//!
//! [`position_status`] and [`AnchorView::is_withdrawn`] are both called.
//! `position_status` does not re-check path signatures, so this module checks
//! the release-key ones itself, after the trust file is open. The release floor moves only after the new anchor has
//! verified and `position_status` on the device's whole stored path returns
//! `Voided { last_good }`, and then only to that `last_good`. `Valid`,
//! `ReleaseMismatch`, `ReleaseBehind`, and a `last_good` named by the file
//! do not move it. The anchor floor never moves.

use crate::ce;
use crate::commit::State;
use crate::digest::Hash;
use crate::evidence::trust_bundle::{
    BundleError, TrustFloor, VerifiedBundle, open_trust_bundle, seal_bytes, seal_from_bytes,
};
use crate::evidence::{
    AnchorView, MAINTAINER, OWNER, Position, ReleaseError, Role, Scope, Seal, position_status, verify_release_chain,
};
use crate::frozen::pack::Candidate;

/// Why a formal pack or its trust file was refused. [`TrustFault::code`] is stable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustFault {
    /// The trust file failed [`open_trust_bundle`].
    Bundle(BundleError),
    /// The device path or the release segment failed.
    Release(ReleaseError),
    /// A pack-side rule. The string is the stable code.
    Pack(&'static str),
}

impl TrustFault {
    /// Stable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            TrustFault::Bundle(err) => err.fault.code(),
            TrustFault::Release(err) => err.fault.code(),
            TrustFault::Pack(code) => code,
        }
    }

    fn pack(code: &'static str) -> TrustFault {
        TrustFault::Pack(code)
    }
}

/// What the device already accepted. The built-in id is the caller's constant.
#[derive(Clone, Copy)]
pub struct Device<'a> {
    /// `seal_id` of the program's built-in pack. Not read from the file.
    pub builtin_seal_id: &'a Hash,
    /// Release seals from the built-in pack through the current one.
    pub path: &'a [Seal],
    /// Highest anchor and release the device has accepted.
    pub floor: &'a TrustFloor,
    /// Backup pack `(seq, seal_id)`, if one is kept.
    pub backup: Option<(u64, Hash)>,
}

/// Where the kept path stands after a trust file is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The path head is still a pack the device may use.
    Current {
        /// Release `seq`.
        seq: u64,
        /// `seal_id`.
        seal_id: Hash,
    },
    /// The head was withdrawn or voided. An earlier path seal is still usable.
    Fallback {
        /// Release `seq`.
        seq: u64,
        /// `seal_id`.
        seal_id: Hash,
    },
    /// Nothing on the path is usable. The built-in pack stays in use.
    BuiltinWithdrawn,
}

/// A trust file that verified against a device path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgment {
    bundle: VerifiedBundle,
    kept: usize,
    backup: Option<(u64, Hash)>,
}

/// A formal pack admitted as the new current release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adopted {
    /// Release `seq` of the pack.
    pub seq: u64,
    /// `seal_id` of the trailer, equal to the chain endpoint.
    pub seal_id: Hash,
    /// SHA-256 of the pack body.
    pub pack_hash: Hash,
}

impl Judgment {
    /// How many path seals survive the new anchor. The voided suffix is dropped.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.kept
    }

    /// Release seals in the trust file, seq 1 first.
    #[must_use]
    pub fn seals(&self) -> &[Seal] {
        self.bundle.seals()
    }

    /// `(seq, seal_id)` of the last release seal in the file.
    #[must_use]
    pub fn release_head(&self) -> Option<(u64, Hash)> {
        self.bundle.release_head()
    }

    /// Whether the backup pack is withdrawn under the new anchor.
    ///
    /// `None` when the device has no backup. This calls [`AnchorView::is_withdrawn`].
    #[must_use]
    pub fn backup_withdrawn(&self) -> Option<bool> {
        let view = self.bundle.view();
        self.backup.map(|(seq, id)| view.is_withdrawn(seq, &id))
    }

    /// Usable pack after cuts and withdrawals. Calls [`AnchorView::is_withdrawn`]
    /// on each kept seal, from the head backward.
    ///
    /// # Errors
    ///
    /// [`TrustFault::Pack`] `pack-path-signature` when a kept seal has no id.
    /// That seal was checked in [`judge`]; a different `path` was passed.
    pub fn standing(&self, path: &[Seal]) -> Result<Standing, TrustFault> {
        let kept = path.get(..self.kept).ok_or(TrustFault::pack("pack-path-signature"))?;
        let Some(head) = kept.last() else {
            return Ok(Standing::BuiltinWithdrawn);
        };
        let view = self.bundle.view();
        let mut chosen: Option<(u64, Hash)> = None;
        for seal in kept.iter().rev() {
            let id = seal.id().map_err(|_| TrustFault::pack("pack-path-signature"))?;
            if view.is_withdrawn(seal.seq, &id) {
                continue;
            }
            chosen = Some((seal.seq, id));
            break;
        }
        match chosen {
            None => Ok(Standing::BuiltinWithdrawn),
            Some((seq, seal_id)) if seq == head.seq => Ok(Standing::Current { seq, seal_id }),
            Some((seq, seal_id)) => Ok(Standing::Fallback { seq, seal_id }),
        }
    }
}

/// Verifies `trust` and judges `device.path` under the new anchor.
///
/// The path's seals must be well-formed release seals before the trust file
/// is opened. The signature of each one whose key the anchor chain ever
/// named as a release key is checked after the file's [`position_status`]
/// and before anything is returned; a seal by any other key voids the path
/// from it on whatever its signature says, and is not checked. The first seal's
/// id must equal [`Device::builtin_seal_id`]. The anchor is verified with
/// the caller's anchor floor and an empty release floor; that result is not
/// adopted. The release floor then stays, clears, or becomes `last_good`
/// only as the voided-fork floor rule says, and the file is verified again with that floor. A
/// mismatch or a shorter chain at the caller's floor stops, as does a bad
/// signature under a matching CRC and a truncated file.
///
/// # Errors
///
/// The first fault.
pub fn judge(trust: &[u8], genesis: &Hash, device: &Device<'_>) -> Result<Judgment, TrustFault> {
    if device.path.is_empty() {
        return Err(TrustFault::pack("pack-path-empty"));
    }
    if device.path.iter().any(|seal| seal.scope != Scope::Release || seal.check().is_err()) {
        return Err(TrustFault::pack("pack-path-signature"));
    }
    let (bundle, kept) = open_for(trust, genesis, device.floor, device.path)?;
    // A seal whose key the anchor chain never named as a release key breaks
    // the cut rules, so `position_status` voids the path from it on: neither
    // it nor a later seal is kept or vouches for an earlier one. Its
    // signature is not checked, as in the trust file (ATK-2), so a stored
    // path of such seals costs no signature check each.
    let view = bundle.view();
    for seal in device.path {
        if view.ever_role(seal.sig.key()) == Some(Role::Release) && seal.verify_sig().is_err() {
            return Err(TrustFault::pack("pack-path-signature"));
        }
    }
    let first = device.path.first().ok_or(TrustFault::pack("pack-path-empty"))?;
    let first_id = first.id().map_err(|_| TrustFault::pack("pack-path-signature"))?;
    if first_id != *device.builtin_seal_id {
        return Err(TrustFault::pack("pack-not-builtin"));
    }
    Ok(Judgment {
        bundle,
        kept,
        backup: device.backup,
    })
}

/// Admits `seal_ce` as the next release pack: the bytes must be a seal in
/// the trust file, past `after` and past the kept head, and the chain
/// endpoint id must be that seal's id.
///
/// # Errors
///
/// [`TrustFault::Pack`] `pack-tail-bytes` when the bytes are not in the file,
/// `pack-tail-id` when they are not the chain endpoint, `release-withdrawn`
/// or `release-endpoint-key` when the endpoint is not a pack the device may move to
/// (`release-withdrawn` also when a listed-withdrawn seal of the chain seals
/// the same body).
pub fn admit_release(judgment: &Judgment, path: &[Seal], seal_ce: &[u8], after: u64) -> Result<(u64, Hash), TrustFault> {
    if judgment.kept == 0 {
        return Err(TrustFault::pack("pack-not-builtin"));
    }
    let kept = path.get(..judgment.kept).ok_or(TrustFault::pack("pack-path-signature"))?;
    let head = kept.last().ok_or(TrustFault::pack("pack-not-builtin"))?;
    let view = judgment.bundle.view();
    let (target_seq, id, key, root) = {
        let target = match_tail(judgment, seal_ce)?;
        let id = target.id().map_err(|_| TrustFault::pack("pack-tail-bytes"))?;
        (target.seq, id, target.sig.key().clone(), target.root)
    };
    if target_seq <= after || target_seq <= head.seq {
        return Err(TrustFault::pack("release-behind"));
    }
    if view.is_withdrawn(target_seq, &id) || judgment.bundle.withdraws_body(&root) {
        return Err(TrustFault::pack("release-withdrawn"));
    }
    if !view.may_sign(Role::Release, &key) {
        return Err(TrustFault::pack("release-endpoint-key"));
    }
    let segment: Vec<Seal> = judgment
        .seals()
        .iter()
        .filter(|seal| seal.seq > head.seq && seal.seq <= target_seq)
        .cloned()
        .collect();
    let (seq, endpoint) = verify_release_chain(&view, kept, &segment).map_err(TrustFault::Release)?;
    if seq != target_seq || endpoint != id {
        return Err(TrustFault::pack("pack-tail-id"));
    }
    Ok((seq, id))
}

/// Opens a formal pack and admits it. The trailer Release bytes must be the
/// chain endpoint, the seal root must be the body hash, and the Snapshot
/// must be in scope for a current owner or maintainer on the same anchor
/// view. Its state must equal the body's `SRCS` state, and the header root
/// must be the root that `SRCS` tree selects.
///
/// # Errors
///
/// As [`admit_release`], plus frame and Snapshot faults.
pub fn adopt(judgment: &Judgment, path: &[Seal], pack: &[u8], after: u64) -> Result<Adopted, TrustFault> {
    // A version or a seal scope this build does not know is unsupported, not a bad frame.
    let candidate = Candidate::open(pack).map_err(|e| match e {
        crate::error::Error::Unsupported { .. } => TrustFault::pack("pack-unsupported"),
        _ => TrustFault::pack("pack-frame"),
    })?;
    let (seq, seal_id) = admit_release(judgment, path, candidate.release_seal(), after)?;
    let release = seal_from_bytes(candidate.release_seal()).map_err(|_| TrustFault::pack("pack-tail-bytes"))?;
    if release.root != candidate.pack_hash() {
        return Err(TrustFault::pack("pack-tail-id"));
    }
    snapshot_ok(
        &judgment.bundle.view(),
        candidate.snapshot_seal(),
        candidate.root(),
        pack,
        &candidate,
    )?;
    Ok(Adopted {
        seq,
        seal_id,
        pack_hash: candidate.pack_hash(),
    })
}

fn match_tail<'a>(judgment: &'a Judgment, seal_ce: &[u8]) -> Result<&'a Seal, TrustFault> {
    for seal in judgment.seals() {
        let bytes = seal_bytes(seal).map_err(|_| TrustFault::pack("pack-tail-bytes"))?;
        if bytes == seal_ce {
            return Ok(seal);
        }
    }
    Err(TrustFault::pack("pack-tail-bytes"))
}

fn snapshot_ok(
    view: &AnchorView,
    bytes: &[u8],
    header: Hash,
    pack: &[u8],
    candidate: &Candidate,
) -> Result<(), TrustFault> {
    let seal = seal_from_bytes(bytes).map_err(|_| TrustFault::pack("pack-snapshot-scope"))?;
    if seal.scope != Scope::Snapshot || seal.check().is_err() {
        return Err(TrustFault::pack("pack-snapshot-scope"));
    }
    if seal.verify_sig().is_err() {
        return Err(TrustFault::pack("pack-snapshot-role"));
    }
    let role = match seal.actor.as_str() {
        OWNER => Role::Owner,
        MAINTAINER => Role::Maintainer,
        _ => return Err(TrustFault::pack("pack-snapshot-role")),
    };
    if !view.may_sign(role, seal.sig.key()) {
        return Err(TrustFault::pack("pack-snapshot-role"));
    }
    let Some(state) = seal.state.as_ref() else {
        return Err(TrustFault::pack("pack-snapshot-state"));
    };
    let hash = state.hash().map_err(|_| TrustFault::pack("pack-snapshot-state"))?;
    if hash != seal.root {
        return Err(TrustFault::pack("pack-snapshot-state"));
    }
    // Dropping this call, and accepting the header as any listed root, lets a
    // Level 3 body through when the Snapshot lists that root only as Level 0.
    srcs_binding(state, header, pack, candidate)
}

fn snapshot_state() -> TrustFault {
    TrustFault::pack("pack-snapshot-state")
}

/// Snapshot state hash equals the `SRCS` state, and `header` is the root
/// `SRCS.tree` selects in that state.
fn srcs_binding(state: &State, header: Hash, pack: &[u8], candidate: &Candidate) -> Result<(), TrustFault> {
    let bytes = srcs_bytes(pack, candidate)?;
    let value = ce::decode(bytes).map_err(|_| snapshot_state())?;
    let ce::Value::Map(pairs) = value else {
        return Err(snapshot_state());
    };
    if pairs.len() != 5 || pairs[0].0 != "version" || pairs[1].0 != "tree" || pairs[2].0 != "state" {
        return Err(snapshot_state());
    }
    let srcs = state_from_ce(&pairs[2].1)?;
    let snap = state.hash().map_err(|_| snapshot_state())?;
    let body = srcs.hash().map_err(|_| snapshot_state())?;
    if snap != body {
        return Err(snapshot_state());
    }
    if header != selected_root(&pairs[1].1, &srcs)? {
        return Err(snapshot_state());
    }
    Ok(())
}

fn srcs_bytes<'a>(pack: &'a [u8], candidate: &Candidate) -> Result<&'a [u8], TrustFault> {
    let section = candidate
        .sections()
        .iter()
        .find(|section| section.kind == super::format::SEC_SRCS)
        .ok_or_else(snapshot_state)?;
    let start = usize::try_from(section.offset).map_err(|_| snapshot_state())?;
    let len = usize::try_from(section.length).map_err(|_| snapshot_state())?;
    let end = start.checked_add(len).ok_or_else(snapshot_state)?;
    pack.get(start..end).ok_or_else(snapshot_state)
}

fn state_from_ce(value: &ce::Value) -> Result<State, TrustFault> {
    let ce::Value::Map(pairs) = value else {
        return Err(snapshot_state());
    };
    let [db, levels] = pairs.as_slice() else {
        return Err(snapshot_state());
    };
    if db.0 != "db_root" || levels.0 != "level_roots" {
        return Err(snapshot_state());
    }
    let ce::Value::List(items) = &levels.1 else {
        return Err(snapshot_state());
    };
    let mut level_roots = Vec::with_capacity(items.len());
    for item in items {
        let ce::Value::List(pair) = item else {
            return Err(snapshot_state());
        };
        let [level, root] = pair.as_slice() else {
            return Err(snapshot_state());
        };
        let ce::Value::Int(level) = level else {
            return Err(snapshot_state());
        };
        let level = u8::try_from(*level).map_err(|_| snapshot_state())?;
        level_roots.push((level, bytes32(root)?));
    }
    Ok(State {
        db_root: bytes32(&db.1)?,
        level_roots,
    })
}

fn selected_root(tree: &ce::Value, state: &State) -> Result<Hash, TrustFault> {
    let ce::Value::List(items) = tree else {
        return Err(snapshot_state());
    };
    if items.len() == 1 && items[0] == ce::Value::Str("db".to_owned()) {
        return Ok(state.db_root);
    }
    if items.len() == 2 && items[0] == ce::Value::Str("level".to_owned()) {
        let ce::Value::Int(level) = &items[1] else {
            return Err(snapshot_state());
        };
        let level = u8::try_from(*level).map_err(|_| snapshot_state())?;
        return state.level(level).ok_or_else(snapshot_state);
    }
    Err(snapshot_state())
}

fn bytes32(value: &ce::Value) -> Result<Hash, TrustFault> {
    let ce::Value::Bytes(bytes) = value else {
        return Err(snapshot_state());
    };
    let raw: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| snapshot_state())?;
    Ok(Hash(raw))
}

/// Verifies the anchor with an empty release floor, judges the stored path,
/// then verifies the file again at the decided floor. The first bundle is
/// returned only when that floor is the empty release floor.
///
/// Seeing a release mismatch and walking `path` for a lower seal would
/// accept a fork whose path is still [`Position::Valid`].
fn open_for(trust: &[u8], genesis: &Hash, floor: &TrustFloor, path: &[Seal]) -> Result<(VerifiedBundle, usize), TrustFault> {
    let probed = TrustFloor {
        anchor: floor.anchor,
        release: None,
    };
    let probe = open_trust_bundle(trust, genesis, &probed).map_err(TrustFault::Bundle)?;
    let status = {
        let view = probe.view();
        position_status(&view, path).map_err(TrustFault::Release)?
    };
    let (release, kept) = release_floor(status, path, floor.release)?;
    let decided = TrustFloor {
        anchor: floor.anchor,
        release,
    };
    if decided.release == probed.release {
        return Ok((probe, kept));
    }
    let bundle = open_trust_bundle(trust, genesis, &decided).map_err(TrustFault::Bundle)?;
    Ok((bundle, kept))
}

/// `Valid` keeps `current`. `Voided { last_good }` moves to that pair, or
/// clears the release floor when `last_good` is `None`. Skipping
/// [`position_status`] and returning `path.len()` would keep a fork that
/// sits on a cut's seq with another id.
fn release_floor(
    status: Position,
    path: &[Seal],
    current: Option<(u64, Hash)>,
) -> Result<(Option<(u64, Hash)>, usize), TrustFault> {
    match status {
        Position::Valid => Ok((current, path.len())),
        Position::Voided { last_good: None } => Ok((None, 0)),
        Position::Voided { last_good: Some((seq, id)) } => {
            let found = path.iter().position(|seal| seal.seq == seq && seal.id().ok() == Some(id));
            let kept = found.map(|index| index + 1).ok_or(TrustFault::pack("pack-cut"))?;
            Ok((Some((seq, id)), kept))
        }
    }
}
