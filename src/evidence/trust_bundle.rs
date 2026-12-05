// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The trust bundle `VTB1`: the whole
//! anchor chain and the whole release chain in one file, shipped apart from
//! the packs.
//!
//! ```text
//! "VTB1" | version u16 = 1 | reserved u16 = 0 | anchor_count u32 | seal_count u32
//! | anchor_count × ( len u32 | AnchorStatement::encode )   seq 0, 1, …
//! | seal_count   × ( len u32 | CE(seal, eleven fields) )   release seals, seq 1, 2, …
//! | crc32c u32                                            over every byte before it
//! ```
//!
//! Integers are little-endian. `anchor_count` is at least 1; `seal_count`
//! may be 0. The file is at most [`MAX_TRUST_BUNDLE_LEN`], a statement at
//! most [`MAX_ANCHOR_LEN`], a seal at most [`MAX_SEAL_LEN`]; every length
//! and count is checked against what is left before anything is read or
//! allocated, and one byte too many is refused. Each item has one encoding
//! only, so a file has one encoding only.
//!
//! A seal's bytes are [`seal_bytes`], the preimage of its `seal_id`, never
//! the `_seals` record (that one carries a fresh nonce per field). The same
//! release seal has the same bytes here, in a pack trailer, and in
//! `pack-state`.
//!
//! The CRC only catches accidents. Trust comes from
//! [`TrustBundle::verify`]: the anchor chain from the pinned genesis
//! ([`verify_anchor_chain`]), every seal's signature and link, and the
//! release chain's standing under the newest anchor ([`position_status`],
//! without the built-in exemption for the first seal). Only [`build_trust_bundle`] writes a bundle; it also refuses to ship a
//! `Compromised` release-key revocation without the next seal by a current
//! release key, not withdrawn, in the same file.
//! Every other tightening ships on its own.

use super::{
    AnchorChain, AnchorStatement, AnchorView, ChainFault, MAX_ANCHOR_LEN, MAX_SEAL_LEN, Position, ReleaseFault, Revocation,
    Role, Scope, Seal, position_status, verify_anchor_chain,
};
use crate::ce::{self, Value};
use crate::crc32c::crc32c;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::systables::SystemRecord;

/// Magic of a trust bundle.
pub const TRUST_BUNDLE_MAGIC: [u8; 4] = *b"VTB1";
/// The one bundle version.
pub const TRUST_BUNDLE_VERSION: u16 = 1;
/// Largest trust bundle, in bytes (16 MiB).
pub const MAX_TRUST_BUNDLE_LEN: usize = 16 << 20;
/// Fixed header: magic, version, reserved, two counts.
const HEADER_LEN: usize = 16;
/// Trailing CRC-32C.
const CRC_LEN: usize = 4;
/// Length prefix of one item.
const ITEM_LEN: usize = 4;
/// Items reserved ahead of decoding; more grow as they decode.
const PREALLOC_ITEMS: usize = 64;

/// The canonical bytes of a seal: `CE` of its eleven-field map, whose
/// `SHA256("cretula/v1/seal-id\0" || bytes)` is its `seal_id`.
///
/// # Errors
///
/// [`Error::Invalid`] when `seq` is past `i64::MAX`.
pub fn seal_bytes(seal: &Seal) -> Result<Vec<u8>> {
    ce::encode(&Value::Map(seal.id_fields()?)).map_err(|e| Error::invalid(&format!("seal: {e}")))
}

/// Reads a seal from [`seal_bytes`] and refuses any other encoding.
///
/// # Errors
///
/// [`Error::Limit`] past [`MAX_SEAL_LEN`]; [`Error::Invalid`] for anything
/// that is not the canonical eleven-field map.
pub fn seal_from_bytes(bytes: &[u8]) -> Result<Seal> {
    if bytes.len() > MAX_SEAL_LEN {
        return Err(Error::Limit {
            what: "seal",
            max: MAX_SEAL_LEN as u64,
        });
    }
    let Value::Map(fields) = ce::decode(bytes).map_err(|e| Error::invalid(&format!("seal: {e}")))? else {
        return Err(Error::invalid("seal must be a map"));
    };
    let seal = Seal::from_fields(&fields)?;
    if seal_bytes(&seal)? != bytes {
        return Err(Error::invalid("seal is not in its canonical layout"));
    }
    Ok(seal)
}

/// Why a trust bundle was refused. [`BundleFault::code`] is the stable code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleFault {
    /// Over [`MAX_TRUST_BUNDLE_LEN`].
    TooLarge,
    /// Shorter than its header and CRC, or an item runs past the end.
    Truncated,
    /// Not `VTB1`.
    Magic,
    /// Not version 1.
    Version,
    /// Reserved is not 0.
    Reserved,
    /// The CRC-32C does not match.
    Crc,
    /// No anchor statement, or more items than the file can hold.
    Counts,
    /// An item is over its limit.
    ItemTooLarge,
    /// Bytes are left between the last item and the CRC.
    TrailingBytes,
    /// An anchor statement is not canonical.
    AnchorMalformed,
    /// A seal is not canonical.
    SealMalformed,
    /// The anchor chain is refused.
    Anchor(ChainFault),
    /// The release chain is refused.
    Release(ReleaseFault),
    /// Under the newest anchor the release chain is voided from this seal
    /// on ([`position_status`]).
    ReleaseVoided,
    /// The release chain does not reach the accepted release seal.
    ReleaseBehind,
    /// The release chain has another seal at the accepted release seq.
    ReleaseMismatch,
    /// The newest anchor withdraws a seal at a seq where the release chain
    /// has another seal, and no cut explains the fork: a twin signed over
    /// the withdrawn release.
    WithdrawnMismatch,
    /// Writing only: a `Compromised` release-key revocation without the next
    /// seal by a current release key, not withdrawn, last.
    CompromisedAlone,
}

impl BundleFault {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            BundleFault::TooLarge => "trust-too-large",
            BundleFault::Truncated => "trust-truncated",
            BundleFault::Magic => "trust-magic",
            BundleFault::Version => "trust-version",
            BundleFault::Reserved => "trust-reserved",
            BundleFault::Crc => "trust-crc",
            BundleFault::Counts => "trust-counts",
            BundleFault::ItemTooLarge => "trust-item-too-large",
            BundleFault::TrailingBytes => "trust-trailing-bytes",
            BundleFault::AnchorMalformed => "trust-anchor-malformed",
            BundleFault::SealMalformed => "trust-seal-malformed",
            BundleFault::Anchor(f) => f.code(),
            BundleFault::Release(f) => f.code(),
            BundleFault::ReleaseVoided => "trust-release-voided",
            BundleFault::ReleaseBehind => "trust-release-behind",
            BundleFault::ReleaseMismatch => "trust-release-mismatch",
            BundleFault::WithdrawnMismatch => "trust-withdrawn-mismatch",
            BundleFault::CompromisedAlone => "trust-compromised-alone",
        }
    }
}

/// A refused trust bundle: the fault and the item it is about (anchor or
/// seal position; 0 for the file as a whole).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundleError {
    /// Position.
    pub index: usize,
    /// Why.
    pub fault: BundleFault,
}

impl From<BundleError> for Error {
    fn from(e: BundleError) -> Error {
        Error::invalid(&format!("trust bundle item {}: {}", e.index, e.fault.code()))
    }
}

fn whole(fault: BundleFault) -> BundleError {
    BundleError { index: 0, fault }
}

/// What a bundle must not go behind: the highest anchor and the highest
/// release seal a device accepted, or that the publisher last shipped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrustFloor {
    /// `(seq, anchor_id)`.
    pub anchor: Option<(u64, Hash)>,
    /// `(seq, seal_id)` of a release seal.
    pub release: Option<(u64, Hash)>,
}

/// A trust bundle that decoded: framing, CRC, limits, and canonical items.
/// Nothing is verified yet; [`TrustBundle::verify`] does that.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustBundle {
    anchors: Vec<AnchorStatement>,
    seals: Vec<Seal>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], BundleError> {
        let end = self.pos.checked_add(n).filter(|e| *e <= self.bytes.len());
        let Some(end) = end else {
            return Err(whole(BundleFault::Truncated));
        };
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> std::result::Result<u16, BundleError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> std::result::Result<u32, BundleError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// One length-prefixed item of at most `max` bytes.
    fn item(&mut self, index: usize, max: usize) -> std::result::Result<&'a [u8], BundleError> {
        let at = |fault| BundleError { index, fault };
        let len = usize::try_from(self.u32().map_err(|e| at(e.fault))?).map_err(|_| at(BundleFault::ItemTooLarge))?;
        if len > max {
            return Err(at(BundleFault::ItemTooLarge));
        }
        self.take(len).map_err(|e| at(e.fault))
    }
}

impl TrustBundle {
    /// Reads a bundle: size, header, CRC, counts against what the file can
    /// hold, each item's length against its limit and what is left, each
    /// item canonical, nothing left over. Checks no signature or link.
    ///
    /// # Errors
    ///
    /// [`BundleError`] with the first fault.
    pub fn decode(bytes: &[u8]) -> std::result::Result<TrustBundle, BundleError> {
        if bytes.len() > MAX_TRUST_BUNDLE_LEN {
            return Err(whole(BundleFault::TooLarge));
        }
        if bytes.len() < HEADER_LEN + CRC_LEN {
            return Err(whole(BundleFault::Truncated));
        }
        let body_len = bytes.len() - CRC_LEN;
        let (body, crc) = bytes.split_at(body_len);
        let mut r = Reader { bytes: body, pos: 0 };
        if r.take(4)? != TRUST_BUNDLE_MAGIC {
            return Err(whole(BundleFault::Magic));
        }
        if r.u16()? != TRUST_BUNDLE_VERSION {
            return Err(whole(BundleFault::Version));
        }
        if r.u16()? != 0 {
            return Err(whole(BundleFault::Reserved));
        }
        if crc32c(body).to_le_bytes() != crc {
            return Err(whole(BundleFault::Crc));
        }
        let anchor_count = r.u32()?;
        let seal_count = r.u32()?;
        let room = (body_len - HEADER_LEN) / ITEM_LEN;
        let total = u64::from(anchor_count) + u64::from(seal_count);
        if anchor_count == 0 || total > room as u64 {
            return Err(whole(BundleFault::Counts));
        }
        // Both counts fit in `room`, which fits in usize.
        let (anchor_count, seal_count) = (anchor_count as usize, seal_count as usize);
        // A count only has to fit four bytes per item, far less than a
        // decoded item takes: reserve a few slots and grow with what decodes.
        let mut anchors = Vec::with_capacity(anchor_count.min(PREALLOC_ITEMS));
        for i in 0..anchor_count {
            let b = r.item(i, MAX_ANCHOR_LEN)?;
            anchors.push(AnchorStatement::decode(b).map_err(|_| BundleError {
                index: i,
                fault: BundleFault::AnchorMalformed,
            })?);
        }
        let mut seals = Vec::with_capacity(seal_count.min(PREALLOC_ITEMS));
        for i in 0..seal_count {
            let b = r.item(i, MAX_SEAL_LEN)?;
            seals.push(seal_from_bytes(b).map_err(|_| BundleError {
                index: i,
                fault: BundleFault::SealMalformed,
            })?);
        }
        if r.pos != body_len {
            return Err(whole(BundleFault::TrailingBytes));
        }
        Ok(TrustBundle { anchors, seals })
    }

    /// The anchor statements, seq 0 first.
    #[must_use]
    pub fn anchors(&self) -> &[AnchorStatement] {
        &self.anchors
    }

    /// The release seals, seq 1 first.
    #[must_use]
    pub fn seals(&self) -> &[Seal] {
        &self.seals
    }

    /// Verifies both chains:
    ///
    /// 1. the anchor chain whole from `genesis`, reaching `floor.anchor`
    ///    ([`verify_anchor_chain`]; a shorter or forked chain fails);
    /// 2. the release seals from seq 1, each a well-formed release seal
    ///    whose signature verifies, each `seq` the previous plus 1 and each
    ///    `prev` the previous `seal_id`; from the first seal whose key the
    ///    anchor chain never named as a release key on, signatures are not
    ///    checked, since step 3 refuses the file from that seal anyway;
    /// 3. under the newest anchor, the release chain is
    ///    [`Position::Valid`] ([`position_status`]: every key was a release
    ///    key, every revoked key's seals at or before its cut, the chain
    ///    passes each cut's `seq` with the cut's seal, and every seal of a
    ///    `Compromised` key is pinned to the real chain), the first seal
    ///    included: it came from the network, so it gets no built-in
    ///    exemption;
    /// 4. the release chain reaches `floor.release`.
    ///
    /// Middle and last seals may be withdrawn, and the last seal need not be
    /// signed by a current key: a tightening ships on its own. Whether a
    /// device may move to a pack is [`super::verify_release_chain`]'s
    /// question.
    ///
    /// # Errors
    ///
    /// [`BundleError`] with the first fault.
    pub fn verify(&self, genesis: &Hash, floor: &TrustFloor) -> std::result::Result<VerifiedBundle, BundleError> {
        let chain = verify_anchor_chain(&self.anchors, genesis, floor.anchor).map_err(|e| BundleError {
            index: e.index,
            fault: BundleFault::Anchor(e.fault),
        })?;
        let view = chain.latest();
        // A seal whose key the anchor chain never named as a release key
        // voids the chain from there on (`position_status`), whatever its
        // signature says: from the first such seal on, a signature is not
        // checked, so a file of seals by a stranger key costs no signature
        // check each.
        let mut stranger = false;
        let mut ids: Vec<Hash> = Vec::with_capacity(self.seals.len());
        for (i, seal) in self.seals.iter().enumerate() {
            let at = |fault| BundleError {
                index: i,
                fault: BundleFault::Release(fault),
            };
            if seal.scope != Scope::Release || seal.check().is_err() {
                return Err(at(ReleaseFault::NotRelease));
            }
            if usize::try_from(seal.seq).ok() != Some(i + 1) {
                return Err(at(ReleaseFault::Seq));
            }
            if seal.prev != ids.last().copied() {
                return Err(at(ReleaseFault::Prev));
            }
            stranger |= view.ever_role(seal.sig.key()) != Some(Role::Release);
            if !stranger && seal.verify_sig().is_err() {
                return Err(at(ReleaseFault::BadSignature));
            }
            ids.push(seal.id().map_err(|_| at(ReleaseFault::NotRelease))?);
        }
        if !self.seals.is_empty() {
            match position_status(&view, &self.seals) {
                Ok(Position::Valid) if stranger => {
                    return Err(BundleError {
                        index: 0,
                        fault: BundleFault::Release(ReleaseFault::NotReleaseKey),
                    });
                }
                Ok(Position::Valid) if !first_seal_pinned(&view, &self.seals, &ids) => {
                    return Err(BundleError {
                        index: 0,
                        fault: BundleFault::ReleaseVoided,
                    });
                }
                Ok(Position::Valid) => {}
                Ok(Position::Voided { last_good }) => {
                    let mut index = last_good.map_or(0, |(seq, _)| usize::try_from(seq).unwrap_or(usize::MAX));
                    // `position_status` kept seal 1 under the device exemption;
                    // a bundle's good prefix must pin it on its own.
                    if index > 0
                        && index <= self.seals.len()
                        && !first_seal_pinned(&view, &self.seals[..index], &ids[..index])
                    {
                        index = 0;
                    }
                    return Err(BundleError {
                        index,
                        fault: BundleFault::ReleaseVoided,
                    });
                }
                Err(e) => {
                    return Err(BundleError {
                        index: e.index,
                        fault: BundleFault::Release(e.fault),
                    });
                }
            }
        }
        if let Some(index) = withdrawn_fork(&view, &ids) {
            return Err(BundleError {
                index,
                fault: BundleFault::WithdrawnMismatch,
            });
        }
        if let Some((seq, id)) = floor.release {
            match usize::try_from(seq).ok().and_then(|s| s.checked_sub(1)).and_then(|i| ids.get(i)) {
                None => {
                    return Err(BundleError {
                        index: ids.len(),
                        fault: BundleFault::ReleaseBehind,
                    });
                }
                Some(have) if *have != id => {
                    return Err(BundleError {
                        index: usize::try_from(seq - 1).unwrap_or(usize::MAX),
                        fault: BundleFault::ReleaseMismatch,
                    });
                }
                Some(_) => {}
            }
        }
        Ok(VerifiedBundle {
            chain,
            seals: self.seals.clone(),
            ids,
        })
    }
}

/// The trust-bundle half of [`position_status`]: that function
/// pins a device path's first entry unconditionally, because the device
/// checked it against its built-in `seal_id` first. A bundle's seal 1 came
/// from the network and gets no such exemption: signed by a `Compromised`
/// key, it needs the pin every other seal needs, a later seal by a key that
/// did not leak, or a cut at or above its `seq` whose `(seq, seal_id)` is on
/// the chain. Called only once `position_status` found the chain
/// [`Position::Valid`], so every seal passed the cut rules and every later
/// one is already judged without the exemption. `ids[i]` is the id of the
/// seal with `seq` `i + 1`.
fn first_seal_pinned(view: &AnchorView, seals: &[Seal], ids: &[Hash]) -> bool {
    let leaked = |s: &Seal| view.revocation(s.sig.key()).is_some_and(|r| r.kind == Revocation::Compromised);
    let Some((first, later)) = seals.split_first() else {
        return true;
    };
    if !leaked(first) {
        return true;
    }
    let on_chain = |seq: u64| usize::try_from(seq).ok().and_then(|s| s.checked_sub(1)).and_then(|i| ids.get(i));
    later.iter().any(|s| !leaked(s)) || view.cuts().any(|(c, cid)| c >= first.seq && on_chain(c) == Some(&cid))
}

/// The index of the first seal that forks the release chain at a seq the
/// newest anchor withdraws, if any. A withdrawal names `(seq, seal_id)`; a
/// second seal at that seq (the same body signed again by the release key)
/// is not on the list and would pass where the first is refused. So the list
/// pins the chain at each listed seq, as a cut does: the chain's seal there
/// must be one the list names. A listed seq with any cut below it is
/// skipped: past a cut on a revoked key the chain may fork for the cut's
/// reasons, and the cut rules judge it, not this one. Those rules only
/// limit the revoked key's own seals and the seal at the cut's seq, so a
/// fork above the cut signed by the current release key passes: once a
/// rotation has left a cut, a withdrawal no longer stops that key signing
/// the withdrawn body again at the same seq (Mythos final A, FA-1;
/// `tests/verify_pack_binding.rs` pins it). Skipping only for a cut that
/// came after the withdrawal was listed is planned for 0.3.
/// `ids[i]` is the id of the seal with `seq` `i + 1`.
fn withdrawn_fork(view: &AnchorView, ids: &[Hash]) -> Option<usize> {
    let listed = view.withdrawn();
    for (seq, _) in listed {
        if view.cuts().any(|(cut, _)| cut < *seq) {
            continue;
        }
        let Some(index) = usize::try_from(*seq).ok().and_then(|s| s.checked_sub(1)) else {
            continue;
        };
        let Some(have) = ids.get(index) else {
            continue;
        };
        if !listed.iter().any(|(s, id)| s == seq && id == have) {
            return Some(index);
        }
    }
    None
}

/// A trust bundle whose two chains verified ([`TrustBundle::verify`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBundle {
    chain: AnchorChain,
    seals: Vec<Seal>,
    ids: Vec<Hash>,
}

impl VerifiedBundle {
    /// The verified anchor chain.
    #[must_use]
    pub fn chain(&self) -> &AnchorChain {
        &self.chain
    }

    /// The keys in force at the newest anchor.
    #[must_use]
    pub fn view(&self) -> AnchorView {
        self.chain.latest()
    }

    /// `(seq, anchor_id)` of the newest anchor.
    #[must_use]
    pub fn anchor_head(&self) -> (u64, Hash) {
        self.chain.head()
    }

    /// The release seals, seq 1 first.
    #[must_use]
    pub fn seals(&self) -> &[Seal] {
        &self.seals
    }

    /// `(seq, seal_id)` of the last release seal; `None` with no seals.
    #[must_use]
    pub fn release_head(&self) -> Option<(u64, Hash)> {
        self.seals.last().zip(self.ids.last()).map(|(s, id)| (s.seq, *id))
    }

    /// Whether a seal of this release chain that the newest anchor lists as
    /// withdrawn seals the body `root`. A withdrawal names one seal; the same
    /// body signed again under another `seq` is the same withdrawn release.
    /// Only listed seals on this chain count: where a cut below the listed
    /// `seq` lets another seal stand there (`withdrawn_fork`), the listed
    /// seal is off the chain and the body signed again later is not found
    /// (Mythos final A, FA-1; planned for 0.3).
    /// `release_floor` is not a listing: an unchanged body may ship again
    /// above a raised floor.
    #[must_use]
    pub fn withdraws_body(&self, root: &Hash) -> bool {
        let view = self.view();
        let listed = view.withdrawn();
        self.seals.iter().zip(&self.ids).any(|(seal, id)| seal.root == *root && listed.binary_search(&(seal.seq, *id)).is_ok())
    }

    /// The floor this bundle sets: its anchor head and release head.
    #[must_use]
    pub fn floor(&self) -> TrustFloor {
        TrustFloor {
            anchor: Some(self.anchor_head()),
            release: self.release_head(),
        }
    }
}

/// Reads and verifies a trust bundle: [`TrustBundle::decode`], then
/// [`TrustBundle::verify`].
///
/// # Errors
///
/// [`BundleError`] with the first fault.
pub fn open_trust_bundle(
    bytes: &[u8],
    genesis: &Hash,
    accepted: &TrustFloor,
) -> std::result::Result<VerifiedBundle, BundleError> {
    TrustBundle::decode(bytes)?.verify(genesis, accepted)
}

fn frame(anchors: &[Vec<u8>], seals: &[Vec<u8>]) -> std::result::Result<Vec<u8>, BundleError> {
    let count = |n: usize| u32::try_from(n).map_err(|_| whole(BundleFault::TooLarge));
    let mut out = Vec::new();
    out.extend_from_slice(&TRUST_BUNDLE_MAGIC);
    out.extend_from_slice(&TRUST_BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count(anchors.len())?.to_le_bytes());
    out.extend_from_slice(&count(seals.len())?.to_le_bytes());
    for item in anchors.iter().chain(seals) {
        out.extend_from_slice(&count(item.len())?.to_le_bytes());
        out.extend_from_slice(item);
        if out.len() + CRC_LEN > MAX_TRUST_BUNDLE_LEN {
            return Err(whole(BundleFault::TooLarge));
        }
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

/// The writer's rule for leaked release keys: each
/// `Compromised` release-key revocation that is new since `published` (all
/// of them when nothing was published) ships only with the next seal by a
/// current release key: the last seal of the file is signed by a release
/// key in force at the newest anchor and is not withdrawn there (below
/// `release_floor` or listed), the end a device climbs to
/// ([`super::verify_release_chain`]), so a device that falls back below the
/// leak can climb back to a seal it accepts.
fn compromise_ships_with_next_seal(
    verified: &VerifiedBundle,
    published: &TrustFloor,
) -> std::result::Result<(), BundleError> {
    let view = verified.view();
    let before = match published.anchor {
        None => Vec::new(),
        Some((seq, _)) => verified.chain.view(seq).map(|v| v.statement().revoked.clone()).unwrap_or_default(),
    };
    let last = verified.seals.last().zip(verified.ids.last());
    for r in &view.statement().revoked {
        if r.role != Role::Release || r.kind != Revocation::Compromised || before.contains(r) {
            continue;
        }
        let shipped =
            last.is_some_and(|(s, id)| view.may_sign(Role::Release, s.sig.key()) && !view.is_withdrawn(s.seq, id));
        if !shipped {
            // The anchor statement that first revokes the key.
            let index = verified.chain.statements().iter().position(|s| s.revoked.contains(r)).unwrap_or(0);
            return Err(BundleError {
                index,
                fault: BundleFault::CompromisedAlone,
            });
        }
    }
    Ok(())
}

/// Writes a trust bundle, the only writer. `published` is what the
/// publisher last shipped; the new bundle must reach it. The bundle is
/// framed, read back, and verified as a device would ([`open_trust_bundle`]
/// from `genesis`), then the leaked-key rule applies: a `Compromised`
/// release-key revocation new since `published` ships only together with
/// the next seal, signed by a current release key and not withdrawn. Every other tightening (retiring a key, withdrawing,
/// a higher floor, revoking any other role's key) ships on its own.
///
/// Where `published` comes from is the caller's contract, kept
/// by the publish command, not by this type: it is the
/// [`VerifiedBundle::floor`] of the last `VTB1` actually shipped, reopened
/// and verified, and [`TrustFloor::default`] only for a first publication
/// (then every leaked-key revocation counts as new). Never a typed number:
/// an anchor floor set too high hides a new leak from the rule. The one
/// change allowed is the shared voided-fork rule: when
/// the newest anchor voids the shipped release path, the release half
/// drops to exactly the `last_good` that [`super::position_status`] gives
/// for that path; the anchor half never drops. A [`VerifiedBundle`]
/// parameter could not express that step, so the type stays a floor.
///
/// # Errors
///
/// [`BundleError`] with the first fault; [`BundleFault::CompromisedAlone`]
/// for the leaked-key rule.
pub fn build_trust_bundle(
    anchors: &[AnchorStatement],
    seals: &[Seal],
    genesis: &Hash,
    published: &TrustFloor,
) -> std::result::Result<Vec<u8>, BundleError> {
    let mut a = Vec::with_capacity(anchors.len());
    for (i, s) in anchors.iter().enumerate() {
        let b = s.encode().map_err(|_| BundleError {
            index: i,
            fault: BundleFault::AnchorMalformed,
        })?;
        if b.len() > MAX_ANCHOR_LEN {
            return Err(BundleError {
                index: i,
                fault: BundleFault::ItemTooLarge,
            });
        }
        a.push(b);
    }
    let mut s = Vec::with_capacity(seals.len());
    for (i, seal) in seals.iter().enumerate() {
        let b = seal_bytes(seal).map_err(|_| BundleError {
            index: i,
            fault: BundleFault::SealMalformed,
        })?;
        if b.len() > MAX_SEAL_LEN {
            return Err(BundleError {
                index: i,
                fault: BundleFault::ItemTooLarge,
            });
        }
        s.push(b);
    }
    let bytes = frame(&a, &s)?;
    let verified = open_trust_bundle(&bytes, genesis, published)?;
    compromise_ships_with_next_seal(&verified, published)?;
    Ok(bytes)
}
