// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline verification of a formal VPK 1.1 pack, the facade behind
//! `cretula-verify pack`.
//!
//! [`verify_pack`] takes the pack bytes and the trusted inputs in
//! [`PackInputs`]: the trust bundle (`VTB1`), the genesis anchor id, the
//! lowest anchor the caller accepts, the release profile, and the required
//! list. None of these is read from the pack. The publisher hands them out
//! apart from the pack (a web site, a contract annex, an app's built-in
//! copy). When the trust material and the pack come from the same place, a
//! pass only says that the pack agrees with what that place claims.
//!
//! Three layers, all of which must hold:
//!
//! 1. [`PackLevel::Structure`], with no trust material: the 1.1 frame, the
//!    hash copy, every checksum, both seal encodings and signatures, the
//!    Release seal bound to the pack hash, and the Snapshot seal bound to
//!    the `SRCS` state and the header root. Nothing the pack sizes itself is
//!    decoded here beyond fixed caps.
//! 2. [`PackLevel::Chain`]: the trust bundle verifies from the pinned
//!    genesis through the lowest accepted anchor
//!    ([`PackInputs::min_anchor`]; the anchor chain must contain exactly that
//!    `(seq, anchor_id)`), the pack's Release seal is a seal of that bundle's
//!    release chain, is not withdrawn under its newest anchor (nor is the
//!    same body under another listed-withdrawn seal of that chain), and is
//!    signed by a key that is a release key there (a revoked or retired
//!    release key no longer vouches for a pack, as on a device), and the
//!    Snapshot key is a current owner or maintainer key there. A bundle whose
//!    release chain a cut voids, or that forks at a withdrawn seq, is
//!    refused whole; but when the newest anchor holds any cut below that
//!    seq (a routine release-key rotation leaves one), another seal at the
//!    withdrawn seq is not refused for the withdrawal, so the current
//!    release key can sign the withdrawn body again and pass. A release key
//!    in doubt must be revoked, not only its release withdrawn; narrowing
//!    that exemption is planned for 0.3. Only then are the self-test and the `REQM` and `SLCW`
//!    sections decoded (each length against its cap first; `REQM` bound to
//!    the header profile hash): the heavy parsing runs on a body the trusted
//!    release key signed.
//! 3. [`PackLevel::Admitted`]: the pack delivers the trusted profile and the
//!    trusted required list, through the engine's formal admission: `SRCS`
//!    names the profile's tree, the slice climbs to a state of that tree, and
//!    the slice root is the Snapshot state hash.
//!
//! A version this build does not read (the pack, a section, a seal scope,
//! the trust bundle, the profile) is [`PackFault::Unsupported`]. A trusted
//! input over its cap ([`MAX_TRUST_LEN`], [`MAX_PROFILE_LEN`],
//! [`MAX_MANIFEST_LEN`]) is [`PackFault::Input`]: the caller chose that
//! input, so it is a usage error, and it is not decoded.
//!
//! The lowest accepted anchor is not optional: a caller who pins only the
//! genesis passes `(0, genesis)` and the report says so
//! ([`PackReport::genesis_only`]). Without it, a chain forked from the
//! genesis would pass. Offline verification knows only the revocations in
//! the trust bundle it was given; compare [`PackReport::anchor_head`],
//! [`PackReport::release_seal_id`], and [`PackReport::pack_hash`] (not the
//! seq alone: two seals can share a seq) with what the publisher currently
//! announces. An accepted pack is acceptable under the given trust
//! material, not necessarily the newest release: [`PackReport::superseded`]
//! says the bundle holds a later one ([`PackReport::release_head`]).
//!
//! A VPK 1.0 local pack passes at most the first layer and is reported as
//! [`PackFault::LocalPack`]: it is not a formal release.
//!
//! This module does not open a store, call Git, or use the network.
//!
//! # Trusted input formats
//!
//! The profile is the canonical `CE` bytes of a
//! [`ReleaseProfile`](crate::frozen_profile::ReleaseProfile), the same bytes
//! as the approved profile file of a release.
//!
//! The required list is the text format `cretula-manifest 1`: UTF-8, lines
//! ended by LF (no CR anywhere), the first line exactly
//! `cretula-manifest 1`, no empty line, then any of:
//!
//! ```text
//! table <schema_min> <schema_max> <name>
//! id <record id>
//! prefix <min_rows> <id prefix>
//! column <column name>
//! index <index name>
//! ```
//!
//! Numbers are decimal digits with no sign and no leading zero. The value is
//! the rest of the line after one space and may contain spaces. `id`,
//! `prefix`, and `column` belong to the last `table` line. Tables, and the
//! ids, prefixes, columns, and indexes, each strictly ascend, as
//! [`RequiredManifest::try_new`](super::verified::RequiredManifest::try_new)
//! and [`TableNeed::try_new`](super::verified::TableNeed::try_new) require.
//! A file with the first line only requires nothing.

use super::format::{MAGIC, MAJOR, MINOR, REQM_MAX, SEC_REQM, SEC_SLCW, SEC_SRCS, TRAILER};
use super::pack::{Candidate, Frozen, OpenCheck, bind_release, selftest_formal};
use super::source::Source;
use super::trust::Adopted;
use super::verified::{IndexNeed, PrefixNeed, RequiredManifest, TableNeed, TrustedInputs, verify_formal};
use crate::digest::Hash;
use crate::error::Error;
use crate::evidence::trust_bundle::{BundleFault, MAX_TRUST_BUNDLE_LEN, TrustFloor, open_trust_bundle, seal_bytes, seal_from_bytes};
use crate::evidence::{MAINTAINER, OWNER, Role, Scope, Seal};
use crate::frozen_profile::{ReleaseProfile, SLCW_MAX, Skeleton};

/// First line of a required list file.
pub const MANIFEST_MAGIC: &str = "cretula-manifest 1";

/// Largest pack file: a formal body, the hash copy, and a trailer at their caps.
pub const MAX_PACK_LEN: usize = super::format::BODY_MAX as usize + TRAILER + super::format::TRAILER_MAX as usize;

/// Largest trust bundle file.
pub const MAX_TRUST_LEN: usize = MAX_TRUST_BUNDLE_LEN;

/// Largest release profile file.
pub const MAX_PROFILE_LEN: usize = 1 << 20;

/// Largest required list file.
pub const MAX_MANIFEST_LEN: usize = 1 << 20;

/// What the caller trusts. Every field comes from outside the pack.
#[derive(Clone, Copy, Debug)]
pub struct PackInputs<'a> {
    /// The trust bundle (`VTB1`) bytes.
    pub trust_bundle: &'a [u8],
    /// `anchor_id` of statement 0.
    pub genesis: Hash,
    /// Lowest anchor the caller accepts, `(seq, anchor_id)`. The anchor chain
    /// must contain it. `(0, genesis)` pins the genesis only.
    pub min_anchor: (u64, Hash),
    /// Canonical `CE` bytes of the trusted release profile.
    pub profile: &'a [u8],
    /// The trusted required list, format `cretula-manifest 1`.
    pub manifest: &'a [u8],
}

/// How far a pack got. Each layer needs the one before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackLevel {
    /// Frame, hashes, and seal signatures. No trust material.
    Structure,
    /// The release chain reaches the trusted genesis and lowest anchor.
    Chain,
    /// The pack delivers the trusted profile and required list.
    Admitted,
}

impl PackLevel {
    /// Stable lowercase name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            PackLevel::Structure => "structure",
            PackLevel::Chain => "chain",
            PackLevel::Admitted => "admitted",
        }
    }
}

/// An accepted pack.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackReport {
    /// Always [`PackLevel::Admitted`].
    pub level: PackLevel,
    /// `(seq, anchor_id)` of the newest anchor in the trust bundle.
    pub anchor_head: (u64, Hash),
    /// `seq` of the pack's Release seal.
    pub release_seal_seq: u64,
    /// `seal_id` of the pack's Release seal.
    pub release_seal_id: Hash,
    /// SHA-256 of the pack body.
    pub pack_hash: Hash,
    /// The lowest accepted anchor was the genesis itself.
    pub genesis_only: bool,
    /// `(seq, seal_id)` of the last release seal in the trust bundle.
    pub release_head: (u64, Hash),
    /// The trust bundle holds a later release than this pack. The pack is
    /// still acceptable under that bundle; it is not the newest release.
    pub superseded: bool,
}

/// Why a pack was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PackFault {
    /// A hash, a seal encoding, or a signature does not match. Exit 2.
    Tampered(String),
    /// Bytes are short, damaged, or over a cap. Exit 2.
    Corrupt(String),
    /// A version, section, scope, or algorithm this build does not read. Exit 5.
    Unsupported(String),
    /// A VPK 1.0 local pack: its structure holds, but it is not a formal
    /// release. Exit 3.
    LocalPack,
    /// The structure holds and trust or policy does not. Exit 3.
    Untrusted {
        /// Highest layer that held.
        passed: PackLevel,
        /// Stable code.
        code: &'static str,
    },
    /// A trusted input (the profile or the required list) is not well
    /// formed. Exit 4.
    Input(String),
}

impl PackFault {
    /// Process status of `cretula-verify pack`.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            PackFault::Tampered(_) | PackFault::Corrupt(_) => 2,
            PackFault::LocalPack | PackFault::Untrusted { .. } => 3,
            PackFault::Input(_) => 4,
            PackFault::Unsupported(_) => 5,
        }
    }

    /// The `verdict` word.
    #[must_use]
    pub fn verdict(&self) -> &'static str {
        match self {
            PackFault::Tampered(_) => "tampered",
            PackFault::Corrupt(_) => "corrupt",
            PackFault::Unsupported(_) => "unsupported",
            PackFault::LocalPack => "local-pack",
            PackFault::Untrusted { .. } => "untrusted",
            PackFault::Input(_) => "usage",
        }
    }

    /// Highest layer that held, if any.
    #[must_use]
    pub fn passed(&self) -> Option<PackLevel> {
        match self {
            PackFault::LocalPack => Some(PackLevel::Structure),
            PackFault::Untrusted { passed, .. } => Some(*passed),
            _ => None,
        }
    }

    /// One-line reason.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            PackFault::Tampered(what) | PackFault::Corrupt(what) | PackFault::Unsupported(what) | PackFault::Input(what) => {
                what.clone()
            }
            PackFault::LocalPack => "VPK 1.0 local pack, not a formal release".to_owned(),
            PackFault::Untrusted { code, .. } => (*code).to_owned(),
        }
    }
}

/// Verifies `file` against `inputs` through all three layers.
///
/// # Errors
///
/// The first [`PackFault`]. The trusted inputs are read before the pack.
pub fn verify_pack(file: &[u8], inputs: &PackInputs<'_>) -> Result<PackReport, PackFault> {
    if inputs.trust_bundle.len() > MAX_TRUST_LEN {
        return Err(PackFault::Input(format!("trust bundle is over {MAX_TRUST_LEN} bytes")));
    }
    if inputs.profile.len() > MAX_PROFILE_LEN {
        return Err(PackFault::Input(format!("profile is over {MAX_PROFILE_LEN} bytes")));
    }
    let profile = ReleaseProfile::from_ce(inputs.profile).map_err(|err| PackFault::Input(format!("profile: {err}")))?;
    let trusted_profile = profile.profile_hash().map_err(|err| PackFault::Input(format!("profile: {err}")))?;
    let manifest = parse_manifest(inputs.manifest).map_err(PackFault::Input)?;
    let opened = frame(file)?;
    let floor = TrustFloor {
        anchor: Some(inputs.min_anchor),
        release: None,
    };
    let bundle = open_trust_bundle(inputs.trust_bundle, &inputs.genesis, &floor).map_err(|err| match err.fault {
        BundleFault::Version => PackFault::Unsupported(format!("trust bundle: {}", err.fault.code())),
        fault => untrusted(PackLevel::Structure, fault.code()),
    })?;
    let release_bytes = opened.candidate.release_seal();
    let listed = bundle.seals().iter().any(|seal| seal_bytes(seal).is_ok_and(|bytes| bytes == release_bytes));
    if !listed {
        return Err(untrusted(PackLevel::Structure, "pack-not-in-trust"));
    }
    let view = bundle.view();
    if view.is_withdrawn(opened.release.seq, &opened.release_id) || bundle.withdraws_body(&opened.release.root) {
        return Err(untrusted(PackLevel::Structure, "release-withdrawn"));
    }
    if !view.may_sign(Role::Release, opened.release.sig.key()) {
        return Err(untrusted(PackLevel::Structure, "release-endpoint-key"));
    }
    let role = match opened.snapshot.actor.as_str() {
        OWNER => Role::Owner,
        MAINTAINER => Role::Maintainer,
        _ => return Err(untrusted(PackLevel::Structure, "pack-snapshot-role")),
    };
    if !view.may_sign(role, opened.snapshot.sig.key()) {
        return Err(untrusted(PackLevel::Structure, "pack-snapshot-role"));
    }
    // Only now, on a body a current release key of the trusted chain signed,
    // are the self-test and the encoded sections decoded.
    signed_sections(file, &opened.candidate)?;
    if trusted_profile != opened.candidate.profile_hash() {
        return Err(untrusted(PackLevel::Chain, "policy-profile"));
    }
    bind_release(file, &opened.candidate, &profile).map_err(|err| match err {
        Error::Invalid { .. } => untrusted(PackLevel::Chain, "policy-delivery"),
        other => frame_fault(other),
    })?;
    let adopted = Adopted {
        seq: opened.release.seq,
        seal_id: opened.release_id,
        pack_hash: opened.candidate.pack_hash(),
    };
    // `verify_formal` ties the delivered tree to the profile and the slice
    // root to the Snapshot state, as on a device.
    verify_formal(file, &TrustedInputs { profile, manifest }, &adopted).map_err(policy_fault)?;
    let release_head = bundle.release_head().unwrap_or((opened.release.seq, opened.release_id));
    Ok(PackReport {
        level: PackLevel::Admitted,
        anchor_head: bundle.anchor_head(),
        release_seal_seq: opened.release.seq,
        release_seal_id: opened.release_id,
        pack_hash: opened.candidate.pack_hash(),
        genesis_only: inputs.min_anchor.0 == 0,
        release_head,
        superseded: release_head.0 > opened.release.seq,
    })
}

struct Opened {
    candidate: Candidate,
    release: Seal,
    release_id: Hash,
    snapshot: Seal,
}

fn untrusted(passed: PackLevel, code: &'static str) -> PackFault {
    PackFault::Untrusted { passed, code }
}

fn tampered(what: &str) -> PackFault {
    PackFault::Tampered(what.to_owned())
}

fn frame_fault(err: Error) -> PackFault {
    match err {
        Error::Unsupported { .. } => PackFault::Unsupported(err.to_string()),
        Error::Tampered { .. } => PackFault::Tampered(err.to_string()),
        _ => PackFault::Corrupt(err.to_string()),
    }
}

fn seal_fault(err: Error, what: &str) -> PackFault {
    match err {
        Error::Unsupported { .. } => PackFault::Unsupported(format!("{what}: {err}")),
        _ => PackFault::Tampered(format!("{what}: {err}")),
    }
}

/// The third layer's refusals: the profile and the list are policy; a
/// binding the first layer did not already reject is still a broken pack.
fn policy_fault(err: Error) -> PackFault {
    match err {
        Error::Tampered { what: "profile hash" } => untrusted(PackLevel::Chain, "policy-profile"),
        Error::Invalid { ref what } if what == "slice claim" || what == "delivery" => untrusted(PackLevel::Chain, "policy-delivery"),
        Error::Invalid { .. } => untrusted(PackLevel::Chain, "policy-manifest"),
        other => frame_fault(other),
    }
}

fn is_local(file: &[u8]) -> bool {
    file.len() >= 8 && &file[..4] == MAGIC && file[4..6] == MAJOR.to_le_bytes() && file[6..8] == MINOR.to_le_bytes()
}

/// The first layer. Needs no trust material, and decodes nothing whose size
/// the pack chooses past fixed caps: the frame, both seals and their
/// signatures, the Release root against the body hash, the Snapshot state
/// against `SRCS`, and the header root `SRCS` selects. The self-test and
/// `REQM`/`SLCW` wait for [`signed_sections`].
fn frame(file: &[u8]) -> Result<Opened, PackFault> {
    if is_local(file) {
        // The frame and the checksums only: a 1.0 pack is refused either
        // way, and a full open of bytes nobody signed is work for nothing.
        return match Frozen::from_bytes(file, OpenCheck::Crc) {
            Ok(_) => Err(PackFault::LocalPack),
            Err(err) => Err(frame_fault(err)),
        };
    }
    let candidate = Candidate::open(file).map_err(frame_fault)?;
    let release = seal_from_bytes(candidate.release_seal()).map_err(|err| seal_fault(err, "release seal"))?;
    let snapshot = seal_from_bytes(candidate.snapshot_seal()).map_err(|err| seal_fault(err, "snapshot seal"))?;
    if release.scope != Scope::Release || release.check().is_err() {
        return Err(tampered("release seal"));
    }
    if snapshot.scope != Scope::Snapshot || snapshot.check().is_err() {
        return Err(tampered("snapshot seal"));
    }
    release.verify_sig().map_err(|err| seal_fault(err, "release seal signature"))?;
    snapshot.verify_sig().map_err(|err| seal_fault(err, "snapshot seal signature"))?;
    if release.root != candidate.pack_hash() {
        return Err(tampered("release seal root"));
    }
    let state = snapshot.state.as_ref().ok_or_else(|| tampered("snapshot seal state"))?;
    if state.hash().map_err(|_| tampered("snapshot seal state"))? != snapshot.root {
        return Err(tampered("snapshot seal state"));
    }
    let source = Source::decode(section(file, &candidate, SEC_SRCS, "source section")?).map_err(frame_fault)?;
    if source.state().hash().map_err(|_| tampered("snapshot seal state"))? != snapshot.root {
        return Err(tampered("snapshot seal state"));
    }
    if source.selected_root().map_err(frame_fault)? != candidate.root() {
        return Err(tampered("tree root"));
    }
    let release_id = release.id().map_err(|err| seal_fault(err, "release seal"))?;
    Ok(Opened {
        candidate,
        release,
        release_id,
        snapshot,
    })
}

/// The rest of the first layer, run once the trust bundle vouches for the
/// Release seal: the self-test, then `REQM` and `SLCW`, each length checked
/// against its cap before it is decoded.
fn signed_sections(file: &[u8], candidate: &Candidate) -> Result<(), PackFault> {
    selftest_formal(file, candidate).map_err(frame_fault)?;
    let reqm = section(file, candidate, SEC_REQM, "manifest section")?;
    if reqm.len() as u64 > REQM_MAX {
        return Err(frame_fault(Error::Limit { what: "reqm", max: REQM_MAX }));
    }
    let reported = ReleaseProfile::from_ce(reqm).map_err(frame_fault)?;
    if reported.profile_hash().map_err(frame_fault)? != candidate.profile_hash() {
        return Err(tampered("profile hash"));
    }
    let slcw = section(file, candidate, SEC_SLCW, "witness section")?;
    if slcw.len() as u64 > SLCW_MAX {
        return Err(frame_fault(Error::Limit { what: "slcw", max: SLCW_MAX }));
    }
    Skeleton::decode(slcw).map_err(frame_fault)?;
    Ok(())
}

fn section<'a>(file: &'a [u8], candidate: &Candidate, kind: u16, what: &str) -> Result<&'a [u8], PackFault> {
    let missing = || PackFault::Corrupt(what.to_owned());
    let entry = candidate.sections().iter().find(|section| section.kind == kind).ok_or_else(missing)?;
    let start = usize::try_from(entry.offset).map_err(|_| missing())?;
    let len = usize::try_from(entry.length).map_err(|_| missing())?;
    let end = start.checked_add(len).ok_or_else(missing)?;
    file.get(start..end).ok_or_else(missing)
}

/// Reads a `cretula-manifest 1` required list.
///
/// # Errors
///
/// A message naming the first bad line.
pub fn parse_manifest(bytes: &[u8]) -> Result<RequiredManifest, String> {
    if bytes.len() > MAX_MANIFEST_LEN {
        return Err(format!("manifest is over {MAX_MANIFEST_LEN} bytes"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "manifest is not utf-8".to_owned())?;
    if text.contains('\r') {
        return Err("manifest has a carriage return".to_owned());
    }
    let body = text.strip_suffix('\n').ok_or_else(|| "manifest does not end with a line feed".to_owned())?;
    let mut lines = body.split('\n').enumerate().map(|(i, line)| (i + 1, line));
    if lines.next().map(|(_, line)| line) != Some(MANIFEST_MAGIC) {
        return Err(format!("manifest line 1 is not `{MANIFEST_MAGIC}`"));
    }
    let mut tables: Vec<TableNeed> = Vec::new();
    let mut open: Option<OpenTable> = None;
    let mut indexes = Vec::new();
    for (number, line) in lines {
        let bad = |why: &str| format!("manifest line {number}: {why}");
        let (word, rest) = line.split_once(' ').ok_or_else(|| bad("expected `<word> <value>`"))?;
        if rest.is_empty() {
            return Err(bad("empty value"));
        }
        match word {
            "table" => {
                if let Some(done) = open.take() {
                    tables.push(done.finish().map_err(|err| bad(&err))?);
                }
                let (min, rest) = rest.split_once(' ').ok_or_else(|| bad("expected `table <min> <max> <name>`"))?;
                let (max, name) = rest.split_once(' ').ok_or_else(|| bad("expected `table <min> <max> <name>`"))?;
                open = Some(OpenTable {
                    name: name.to_owned(),
                    schema_min: number_of(min).ok_or_else(|| bad("bad schema minimum"))?,
                    schema_max: number_of(max).ok_or_else(|| bad("bad schema maximum"))?,
                    ids: Vec::new(),
                    prefixes: Vec::new(),
                    columns: Vec::new(),
                });
            }
            "id" | "prefix" | "column" => {
                let table = open.as_mut().ok_or_else(|| bad("no table line before it"))?;
                match word {
                    "id" => table.ids.push(rest.to_owned()),
                    "column" => table.columns.push(rest.to_owned()),
                    _ => {
                        let (rows, prefix) = rest.split_once(' ').ok_or_else(|| bad("expected `prefix <min_rows> <prefix>`"))?;
                        let rows = number_of(rows).ok_or_else(|| bad("bad row count"))?;
                        table.prefixes.push(PrefixNeed::try_new(prefix, rows).map_err(|err| bad(&err.to_string()))?);
                    }
                }
            }
            "index" => indexes.push(IndexNeed::try_new(rest).map_err(|err| bad(&err.to_string()))?),
            _ => return Err(bad("unknown word")),
        }
    }
    if let Some(done) = open.take() {
        tables.push(done.finish().map_err(|err| format!("manifest: {err}"))?);
    }
    RequiredManifest::try_new(tables, indexes).map_err(|err| format!("manifest: {err}"))
}

struct OpenTable {
    name: String,
    schema_min: u64,
    schema_max: u64,
    ids: Vec<String>,
    prefixes: Vec<PrefixNeed>,
    columns: Vec<String>,
}

impl OpenTable {
    fn finish(self) -> Result<TableNeed, String> {
        TableNeed::try_new(self.name, self.schema_min, self.schema_max, self.ids, self.prefixes, self.columns).map_err(|err| err.to_string())
    }
}

/// Decimal digits, no sign, no leading zero.
fn number_of(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}
