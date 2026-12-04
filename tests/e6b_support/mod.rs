// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared fixtures of the E6b formal-publish tests (`e6b_source`,
//! `e6b_handoff`, `e6b_v10`): an anchored, signed Git history with a
//! release key, real graded notes for a non-empty and an empty level, and
//! the sealing and activation of a pack built from a fresh root replay.
//!
//! Include it after `ci_common`, `e4_common`, and `replay_common`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::Path;

use cretula::Hash;
use cretula::build::{ACCEL_PATH, FormalBody, FormalRequest, FormalSpec, FreezeProfile, Issue, PROFILE_PATH, accel_file, attach_seals, build_from_git};
use cretula::ce::Value;
use cretula::commit::State;
use cretula::error::Error;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, seal_bytes};
use cretula::evidence::{AnchorStatement, Claim, MAINTAINER, NAMESPACE, Scope, Seal, Sig, SignedClaim, Subject};
use cretula::frozen::handoff::{Signable, ready_to_sign, side_of};
use cretula::frozen::source::{GitId, OwnerPoint, PublishedRecord, Tree};
use cretula::frozen::trust;
use cretula::frozen::verified::{RequiredManifest, TrustedInputs};
use cretula::frozen_profile::{ProfileTree, ReleaseProfile, TableProfile};
use cretula::frozen_state::{Activation, Device, DeviceConfig, MemDir};
use cretula::gitsrc::Oid;
use cretula::replay::PublishTicket;
use cretula::rules::{Bound, ClaimCond, Cond, Level, Policy};
use cretula::systables::SystemRecord;

use super::ci_common::{ADA, Edit, MNT, OWN, Repo, anchor_edit, epk, genesis, genesis_statement, hdr, keys_of, notes, record, sig_over};
use super::e4_common::{public_key, seed, sshsig_sign};
use super::replay_common::{at, edit, file, header_file};

/// The release key of the fixtures.
pub const REL: u8 = 0x33;

/// Statement 0 (`genesis()`) and statement 1, which adds the release key.
pub fn s0() -> AnchorStatement {
    genesis_statement(OWN)
}

pub fn s1() -> AnchorStatement {
    let first = s0();
    let mut next = first.clone();
    next.seq = 1;
    next.prev = Some(first.id().expect("id"));
    next.release_keys = vec![epk(REL)];
    next.sigs.clear();
    let msg = next.signing_message().expect("msg");
    next.sigs = vec![sig_over(OWN, &msg)];
    next
}

/// The anchor file of a history that holds a release key from its root.
pub fn chain_edit() -> Edit {
    anchor_edit(&[s0(), s1()])
}

pub fn sign_seal(mut seal: Seal, signer: u8) -> Seal {
    seal.sig = Sig::ed25519(public_key(&seed(signer)), [0; 64]);
    let message = seal.signing_message().expect("seal message");
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &message));
    seal
}

pub fn release_seal(seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".to_owned(),
            prev,
            seq,
            actor: "release".to_owned(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(REL)), [0; 64]),
        },
        REL,
    )
}

pub fn snapshot_seal(state: &State, signer: u8) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root: state.hash().expect("state hash"),
            state: Some(state.clone()),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: MAINTAINER.to_owned(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

pub fn builtin_seal() -> Seal {
    release_seal(1, None, Hash([0xab; 32]))
}

pub fn sid(seal: &Seal) -> Hash {
    seal.id().expect("seal id")
}

pub fn oid(repo: &Repo, name: &str) -> Oid {
    Oid::from_hex(&repo.hex(name)).expect("oid")
}

pub fn text(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// A one-table (`notes`) profile of the database tree.
pub fn db_profile(columns: &[&str], cut_prefixes: &[&str], cut_fields: &[&str]) -> ReleaseProfile {
    ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![TableProfile {
            name: "notes".to_owned(),
            schema_version: 1,
            columns: text(columns),
            cut_prefixes: text(cut_prefixes),
            cut_fields: text(cut_fields),
        }],
    }
}

/// A one-table (`notes`) profile of grade level `level`.
pub fn level_profile(level: u8, columns: &[&str]) -> ReleaseProfile {
    ReleaseProfile {
        tree: ProfileTree::Level(level),
        tables: vec![TableProfile {
            name: "notes".to_owned(),
            schema_version: 1,
            columns: text(columns),
            cut_prefixes: Vec::new(),
            cut_fields: Vec::new(),
        }],
    }
}

fn signed_claim(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim { sig: Some(sig_over(by, &msg)), claim: c }
}

fn claims_edit(claims: &[SignedClaim]) -> Edit {
    let mut recs: Vec<_> = claims
        .iter()
        .map(|c| {
            let tag = c.claim.id().expect("id").to_hex();
            let mut i = 0u32;
            c.to_record(&mut || {
                i += 1;
                let mut n = [0u8; 16];
                n.copy_from_slice(&cretula::hash::sha256::sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
                Ok(n)
            })
            .expect("claim record")
        })
        .collect();
    recs.sort_by(|a, b| a.id.cmp(&b.id));
    let (scope, name) = cretula::systables::session_bucket(&claims[0].claim.session);
    edit((format!("db/_claims/{scope}/{name}.vtx"), file("_claims", &scope, &recs)))
}

/// A root step that brings `n` notes `m*` (value 1) and a policy whose D1 is
/// one content-bound `audit` claim; `audited` of the notes are audited by
/// ada, so exactly those are D1. With `audited == 0` level 1 is the
/// canonical empty level.
pub fn graded_edits(n: usize, audited: usize) -> Vec<Edit> {
    let m = notes("m", n, 1);
    let audits: Vec<SignedClaim> = m
        .iter()
        .take(audited)
        .enumerate()
        .map(|(i, r)| {
            signed_claim(
                Claim {
                    kind: "audit".to_owned(),
                    subject: Subject::Version {
                        table: r.table.clone(),
                        id: r.id.clone(),
                        content_hash: r.content_hash(&|_| true).expect("content"),
                    },
                    actor: "ada".to_owned(),
                    valid_ms: 1_000 + i as i64,
                    body: vec![("n".to_owned(), Value::Int(i as i64)), ("result".to_owned(), Value::Str("pass".into()))],
                    session: Hash(cretula::hash::sha256::sha256(b"audits")),
                    supersedes: None,
                },
                ADA,
            )
        })
        .collect();
    let level = |id: u8, require: Option<Cond>| Level { id, name: format!("D{id}"), require };
    let audit = Cond::Claim(ClaimCond {
        kind: "audit".to_owned(),
        bound: Bound::Content,
        eq: vec![],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    });
    let p = Policy::build(vec![level(0, None), level(1, Some(audit))], vec![], BTreeMap::new()).expect("policy");
    let policy = record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))]);
    let actor = record("_actors", "ada", vec![("family", Value::Str("ed".into())), ("keys", Value::List(vec![Value::Bytes(epk(ADA).bytes())]))]);
    let mut touched = keys_of(&m);
    touched.push(("_actors".to_owned(), "ada".to_owned()));
    touched.push(("_policy".to_owned(), "main".to_owned()));
    touched.extend(audits.iter().map(|c| ("_claims".to_owned(), c.claim.id().expect("id").to_hex())));
    let mut out = vec![
        edit(header_file(&hdr("root", "graded", &touched, &[], None))),
        edit(at("notes", "m", &m)),
        edit(at("_actors", "_", &[actor])),
        edit(at("_policy", "_", &[policy])),
    ];
    if !audits.is_empty() {
        out.push(claims_edit(&audits));
    }
    out
}

/// The signing device's configuration: the genesis of the fixtures and the
/// built-in seal.
pub fn device_cfg() -> DeviceConfig {
    DeviceConfig { genesis: s0().id().expect("id"), builtin: builtin_seal(), anchor_floor: None, release_floor: None }
}

/// The trust file of a first publish: the anchor chain and no release.
pub fn first_trust() -> Vec<u8> {
    trust_for(&[], &TrustFloor::default())
}

/// The trusted publish record of a first publish ([`first_trust`], no pack).
pub fn first_record() -> PublishedRecord {
    PublishedRecord::open(&device_cfg(), first_trust(), None, &inputs_of(&db_profile(&[], &[], &[]))).expect("first record")
}

/// One independent build on `record` (`None`: a first publish) and the
/// publish floor file `floor`: its own root replay, then the formal body,
/// both landed as the output directory `out`. The trusted `main` is the
/// commit `main` (the target itself unless a later commit is meant).
pub fn build_with(
    repo: &Repo,
    name: &str,
    main: &str,
    record: Option<&PublishedRecord>,
    floor: &Path,
    out: &Path,
    spec: &FormalSpec<'_>,
) -> Result<(PublishTicket, FormalBody), Error> {
    let target = oid(repo, name);
    let main = oid(repo, main);
    let first = first_record();
    let record = record.unwrap_or(&first);
    build_from_git(&FormalRequest { repo: &repo.dir, oid: &target, main: &main, record, floor, out, now_ms: 1 }, spec)
}

/// The pair of publish files a first publish leaves (the floor file at the anchor head of
/// [`first_trust`] and no release, and the line file beside it that it names; A2), planted
/// at `path` when nothing is there: the state of a publisher whose first release has not
/// been built on yet.
pub fn seed_first_floor(path: &Path) {
    if path.exists() {
        return;
    }
    cretula::build::plant_publish_pair(path, &first_record()).expect("plant the pair");
}

/// [`build_with`] on a floor of its own (beside `out`): the floor a first
/// publish left, so a record with a release finds the file.
pub fn build_on(repo: &Repo, name: &str, main: &str, record: Option<&PublishedRecord>, out: &Path, spec: &FormalSpec<'_>) -> Result<(PublishTicket, FormalBody), Error> {
    let floor = out.with_extension("floor");
    seed_first_floor(&floor);
    build_with(repo, name, main, record, &floor, out, spec)
}

/// [`build_on`] with the target as the trusted main.
pub fn build(repo: &Repo, name: &str, record: Option<&PublishedRecord>, out: &Path, spec: &FormalSpec<'_>) -> Result<(PublishTicket, FormalBody), Error> {
    build_on(repo, name, name, record, out, spec)
}

/// This process's own build of one Git id and an independent second build
/// whose data it compares with: the signable the two agree on.
pub fn agreed(repo: &Repo, name: &str, record: Option<&PublishedRecord>, dir: &Path, spec: &FormalSpec<'_>) -> Result<Signable, Error> {
    let floor = dir.join(format!("{name}.floor"));
    seed_first_floor(&floor);
    agreed_on(repo, name, record, &floor, dir, spec)
}

/// [`agreed`] with both builds on the publish floor `floor`.
pub fn agreed_on(repo: &Repo, name: &str, record: Option<&PublishedRecord>, floor: &Path, dir: &Path, spec: &FormalSpec<'_>) -> Result<Signable, Error> {
    let (ta, ba) = build_with(repo, name, name, record, floor, &dir.join(format!("{name}-one.vlog")), spec)?;
    let (tb, bb) = build_with(repo, name, name, record, floor, &dir.join(format!("{name}-two.vlog")), spec)?;
    let peer = side_of(&tb, &bb)?.peer();
    ready_to_sign(&side_of(&ta, &ba)?, &peer)
}

/// What the app trusts: the release profile the pack must deliver and an
/// empty required list.
pub fn inputs_of(profile: &ReleaseProfile) -> TrustedInputs {
    TrustedInputs { profile: profile.clone(), manifest: RequiredManifest::try_new(Vec::new(), Vec::new()).expect("empty list") }
}

/// The trust file to issue for `rel` after the release path of `dev`.
pub fn trust_of(dev: &Device, rel: &Seal) -> Vec<u8> {
    let head = dev.path().last().expect("path");
    let mut seals = dev.path().to_vec();
    seals.push(rel.clone());
    trust_for(&seals, &TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) })
}

/// The release seal after the head of `dev`'s path (`seq` and `prev` are the
/// engine's), built by the engine, signed by the release key, and the sealed
/// file: `attach_seals` verifies it with the trust file issued for it.
pub fn seal_pack(signed: &Signable, dev: &Device, inputs: &TrustedInputs) -> Result<(Seal, Vec<u8>), Error> {
    seal_pack_counted(signed, dev, inputs, &mut 0)
}

/// The fixtures' signer: the key's own signature over the message, through
/// the narrow signing step ([`Signable::sign_seals`]); `calls` counts what
/// it was asked to sign.
pub fn signer(calls: &mut usize) -> impl FnMut(&cretula::evidence::PublicKey, &[u8]) -> Result<Sig, Error> + '_ {
    move |key, message| {
        *calls += 1;
        let by = [REL, MNT, OWN].into_iter().find(|s| &epk(*s) == key).ok_or_else(|| Error::invalid("the signer holds no such key"))?;
        Ok(Sig::ed25519(public_key(&seed(by)), sshsig_sign(&seed(by), NAMESPACE, message)))
    }
}

/// [`seal_pack`], counting the signer's calls in `calls`.
pub fn seal_pack_counted(signed: &Signable, dev: &Device, inputs: &TrustedInputs, calls: &mut usize) -> Result<(Seal, Vec<u8>), Error> {
    let (rel, snap) = signed.sign_seals(dev, &epk(REL), &epk(MNT), 1, &mut signer(calls))?;
    let trust = trust_of(dev, &rel);
    let file = attach_seals(
        signed,
        &seal_bytes(&rel).expect("release"),
        &seal_bytes(&snap).expect("snapshot"),
        &Issue { device: dev, trust: &trust, inputs },
    )?;
    Ok((rel, file))
}

/// The signing process's device and what its app trusts: the releases are
/// installed into it one after the other, so that the next seal follows the
/// last.
pub struct Fleet {
    pub dev: Device,
    pub mem: MemDir,
    pub inputs: TrustedInputs,
    /// The publish floor file of this publisher.
    pub floor: std::path::PathBuf,
}

static FLEETS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn fleet(profile: &ReleaseProfile) -> Fleet {
    let n = FLEETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let floor = std::env::temp_dir().join(format!("e6b-fleet-{}-{n}.floor", std::process::id()));
    let _ = std::fs::remove_file(&floor);
    let _ = std::fs::remove_file(cretula::build::line_file(&floor).expect("line name"));
    Fleet { dev: device(), mem: MemDir::new(), inputs: inputs_of(profile), floor }
}

impl Drop for Fleet {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.floor);
        let _ = std::fs::remove_file(cretula::build::line_file(&self.floor).expect("line name"));
    }
}

/// Builds on `record` (on the fleet's floor), agrees on, seals, and installs
/// the pack of `name`: the release that follows the path of the fleet's
/// device. Returns the trusted publish record of that release (its trust
/// file and pack, opened and verified again), its seal, and the pack.
pub fn released(repo: &Repo, name: &str, record: Option<&PublishedRecord>, dir: &Path, spec: &FormalSpec<'_>, fleet: &mut Fleet) -> (PublishedRecord, Seal, Vec<u8>) {
    let floor = fleet.floor.clone();
    let signed = agreed_on(repo, name, record, &floor, dir, spec).expect("agreed");
    let (seal, file) = seal_pack(&signed, &fleet.dev, &fleet.inputs).expect("sealed");
    let trust = trust_of(&fleet.dev, &seal);
    fleet.dev.install_bytes(&mut fleet.mem, file.clone(), trust.clone(), &fleet.inputs).expect("installed");
    let record = PublishedRecord::open(&device_cfg(), trust, Some(file.clone()), &fleet.inputs).expect("published record");
    (record, seal, file)
}

/// `n` notes `<tag>NNNNN` with `w` 1 and a text field `lang` that starts
/// with `secret`, and their header.
pub fn tagged_step(actor: &str, tag: &str, n: usize, secret: &str) -> Vec<Edit> {
    let recs: Vec<_> = (0..n)
        .map(|i| record("notes", &format!("{tag}{i:05}"), vec![("w", Value::Int(1)), ("lang", Value::Str(format!("{secret}{i}")))]))
        .collect();
    vec![edit(header_file(&hdr(actor, tag, &keys_of(&recs), &[], None))), edit(at("notes", tag, &recs))]
}

/// The accelerator file of a commit.
pub fn accel_edit(freeze: &FreezeProfile) -> Edit {
    (ACCEL_PATH.to_owned(), Some(accel_file(freeze).expect("accel file")))
}

/// The owner's signed correspondence point `published` to `point`.
pub fn owner_point(published: &[u8], point: &[u8], signer: u8) -> OwnerPoint {
    let (published, point) = (GitId::from_oid(published).expect("oid"), GitId::from_oid(point).expect("oid"));
    let message = OwnerPoint::signing_message(&published, &point, &genesis());
    OwnerPoint::new(published, point, sig_over(signer, &message))
}
pub fn trust_for(seals: &[Seal], published: &TrustFloor) -> Vec<u8> {
    build_trust_bundle(&[s0(), s1()], seals, &s0().id().expect("id"), published).unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index))
}

/// A device that holds the built-in seal only.
pub fn device() -> Device {
    Device::boot(&MemDir::new(), device_cfg())
}

/// The pack admitted as the release that follows `path` (built-in first).
pub fn activate(path: &[Seal], rel: &Seal, file: Vec<u8>) -> Result<Activation, String> {
    let dev = device();
    let mut seals = path.to_vec();
    seals.push(rel.clone());
    let head = dev.path().last().expect("path");
    let floor = TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) };
    let bytes = trust_for(&seals, &floor);
    let builtin = sid(&dev.path()[0]);
    let judged = trust::judge(
        &bytes,
        &s0().id().expect("id"),
        &trust::Device { builtin_seal_id: &builtin, path: dev.path(), floor: &floor, backup: None },
    )
    .map_err(|e| e.code().to_owned())?;
    Activation::open(&judged, dev.path(), file, bytes, head.seq).map_err(|e| e.code().to_owned())
}

pub fn tree_of(profile: &ReleaseProfile) -> Tree {
    match profile.tree {
        ProfileTree::Db => Tree::Db,
        ProfileTree::Level(l) => Tree::Level(l),
    }
}

/// The spec of a build of the tree `profile` is of. The profile itself is not
/// here: the build reads it from the target commit (`profile_edit`).
pub fn spec(profile: &ReleaseProfile) -> FormalSpec<'static> {
    FormalSpec { tree: tree_of(profile), owner_point: None }
}

/// The approved release profile file of a commit (`PROFILE_PATH`).
pub fn profile_edit(profile: &ReleaseProfile) -> Edit {
    (PROFILE_PATH.to_owned(), Some(profile.to_ce().expect("profile bytes")))
}

/// The edits of the root commit `G`: the anchor chain and the approved
/// profile.
pub fn root_with(profile: &ReleaseProfile) -> Vec<Edit> {
    vec![chain_edit(), profile_edit(profile)]
}

/// The last byte of section `kind` of a sealed file flipped, the section
/// checksum and the hash copy repaired: a frame that still opens.
pub fn flip_section(file: &[u8], kind: u16) -> Vec<u8> {
    let mut out = file.to_vec();
    let body_len = u32::from_le_bytes(out[92..96].try_into().expect("body_len")) as usize;
    let count = u32::from_le_bytes(out[84..88].try_into().expect("count")) as usize;
    let at = (0..count)
        .map(|i| 96 + i * 32)
        .find(|at| u16::from_le_bytes(out[*at..*at + 2].try_into().expect("kind")) == kind)
        .expect("section");
    let off = u64::from_le_bytes(out[at + 8..at + 16].try_into().expect("off")) as usize;
    let len = u64::from_le_bytes(out[at + 16..at + 24].try_into().expect("len")) as usize;
    out[off + len - 1] ^= 1;
    let crc = cretula::crc32c::crc32c(&out[off..off + len]);
    out[at + 24..at + 28].copy_from_slice(&crc.to_le_bytes());
    let hash = cretula::hash::sha256::sha256(&out[..body_len]);
    out[body_len..body_len + 32].copy_from_slice(&hash);
    out
}
/// The `SELFTEST` digest of a sealed file with its last byte flipped.
pub fn flip_selftest(file: &[u8]) -> Vec<u8> {
    flip_section(file, 12)
}

/// A sealed file of `body` (any bytes of a formal body): the release seal
/// that follows `prev` signed over the body's hash, the given snapshot seal,
/// the trailer, and the hash copy. The engine's own checks are not run; this
/// is how a test makes a pack that the trust file admits.
pub fn reseal(body: &[u8], prev: &Seal, snapshot: &[u8]) -> (Seal, Vec<u8>) {
    reseal_by(REL, body, prev, snapshot)
}

/// [`reseal`] with the release seal signed by `signer`.
pub fn reseal_by(signer: u8, body: &[u8], prev: &Seal, snapshot: &[u8]) -> (Seal, Vec<u8>) {
    let hash = cretula::hash::sha256::sha256(body);
    let rel = sign_seal(release_seal(prev.seq + 1, Some(sid(prev)), Hash(hash)), signer);
    let release = seal_bytes(&rel).expect("release");
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut trailer = Vec::new();
    trailer.extend_from_slice(b"VTRL");
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&2u16.to_le_bytes());
    trailer.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    for (kind, bytes) in [(1u16, release.as_slice()), (2, snapshot)] {
        trailer.extend_from_slice(&kind.to_le_bytes());
        trailer.extend_from_slice(&u32::try_from(bytes.len()).expect("item").to_le_bytes());
        trailer.extend_from_slice(bytes);
    }
    let crc = cretula::crc32c::crc32c(&trailer);
    trailer.extend_from_slice(&crc.to_le_bytes());
    let mut file = body.to_vec();
    file.extend_from_slice(&hash);
    file.extend_from_slice(&trailer);
    (rel, file)
}