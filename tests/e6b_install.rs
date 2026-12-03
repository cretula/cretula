// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The production install entry takes bytes and verifies them in
//! full by itself. The pack here is a real one: replayed from Git, agreed by
//! two builds, sealed by the engine-built seals, and admitted by a trust
//! file. Every refusal below is a pack the trust file admits.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use std::fs;
use std::path::PathBuf;

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle};
use cretula::evidence::{Revocation, Revoked, Role, Seal};
use cretula::frozen::pack::Candidate;
use cretula::frozen::verified::{PrefixNeed, RequiredManifest, TableNeed, TrustedInputs};
use cretula::frozen_profile::ReleaseProfile;
use cretula::frozen_state::{HoldKind, MemDir, StateFault};
use e6b_support::*;
use ci_common::{Line, OWN, Repo, epk, insert_step, sig_over};
use replay_common::T0;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let dir = std::env::temp_dir().join(format!("e6b-install-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("tmp");
    Tmp(dir)
}

fn repo(profile: &ReleaseProfile) -> Repo {
    let mut line = Line::new(&root_with(profile));
    line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
    line.materialize()
}

fn manifest(ids: Vec<String>, columns: &[&str], prefix_rows: u64, indexes: Vec<cretula::frozen::verified::IndexNeed>) -> RequiredManifest {
    let prefixes = vec![PrefixNeed::try_new("b", prefix_rows).expect("prefix")];
    let need = TableNeed::try_new("notes", 1, 1, ids, prefixes, text(columns)).expect("table need");
    RequiredManifest::try_new(vec![need], indexes).expect("manifest")
}

fn inputs(profile: &ReleaseProfile) -> TrustedInputs {
    TrustedInputs { profile: profile.clone(), manifest: manifest(vec!["b00000".to_owned()], &["w"], 3, Vec::new()) }
}

struct Fixture {
    profile: ReleaseProfile,
    file: Vec<u8>,
    rel: Seal,
    _dir: Tmp,
}

fn fixture(tag: &str) -> Fixture {
    let profile = db_profile(&["w"], &[], &[]);
    let (repo, dir) = (repo(&profile), tmp(tag));
    let signed = agreed(&repo, "B", None, &dir.0, &spec(&profile)).expect("agreed");
    let (rel, file) = seal_pack(&signed, &device(), &inputs(&profile)).expect("sealed");
    Fixture { profile, file, rel, _dir: dir }
}

fn verify_code(err: StateFault) -> &'static str {
    match err {
        StateFault::Verify(code) => code,
        other => panic!("expected a verification refusal, got {}", other.code()),
    }
}

#[test]
fn a_verified_pack_installs_from_bytes() {
    let fx = fixture("ok");
    let mut dev = device();
    let mut dir = MemDir::new();
    let trust = trust_of(&dev, &fx.rel);
    let verified = dev.verify_candidate(fx.file.clone(), trust.clone(), &inputs(&fx.profile)).expect("the candidate verifies in full");
    assert_eq!(verified.profile_hash(), fx.profile.profile_hash().expect("hash"));
    assert_eq!(verified.get("notes", "b00001").map(|row| row.id()), Some("b00001"));
    assert!(dir.get("pack-state").is_none(), "a verification writes nothing");
    dev.install_bytes(&mut dir, fx.file.clone(), trust, &inputs(&fx.profile)).expect("installs");
    assert!(matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(&fx.rel)));
    assert!(dir.get("pack-state").is_some());
}

/// A pack whose self-test does not match, sealed again with the release key
/// so that the trust file admits it: the first layer takes it.
fn selftest_broken(fx: &Fixture) -> Vec<u8> {
    let flipped = flip_selftest(&fx.file);
    let body_len = u32::from_le_bytes(flipped[92..96].try_into().expect("body_len")) as usize;
    let candidate = Candidate::open(&fx.file).expect("opens");
    reseal(&flipped[..body_len], &builtin_seal(), candidate.snapshot_seal()).1
}

#[test]
fn a_pack_the_trust_file_admits_but_whose_selftest_fails_is_not_installed() {
    let fx = fixture("selftest");
    let bad = selftest_broken(&fx);
    let rel = {
        let candidate = Candidate::open(&bad).expect("the frame opens");
        cretula::evidence::trust_bundle::seal_from_bytes(candidate.release_seal()).expect("release seal")
    };
    activate(&[builtin_seal()], &rel, bad.clone()).expect("the first layer (trust, seals, frame) admits it");
    let mut dev = device();
    let mut dir = MemDir::new();
    let trust = trust_of(&dev, &rel);
    let err = dev.verify_candidate(bad.clone(), trust.clone(), &inputs(&fx.profile)).expect_err("the self-test is the last gate");
    assert_eq!(verify_code(err), "selftest");
    let err = dev.install_bytes(&mut dir, bad, trust, &inputs(&fx.profile)).expect_err("not installed");
    assert_eq!(verify_code(err), "selftest");
    assert!(dir.get("pack-state").is_none(), "nothing was written");
    assert!(matches!(dev.hold().kind, HoldKind::Builtin));
}

/// A pack whose skeleton (`SLCW`) was changed and sealed again: the trust
/// file admits it and its self-test still passes, only the slice does not
/// rebuild.
#[test]
fn a_pack_the_trust_file_admits_but_whose_slice_does_not_rebuild_is_not_installed() {
    let fx = fixture("slice");
    let flipped = flip_section(&fx.file, 14);
    let body_len = u32::from_le_bytes(flipped[92..96].try_into().expect("body_len")) as usize;
    let candidate = Candidate::open(&fx.file).expect("opens");
    let (rel, bad) = reseal(&flipped[..body_len], &builtin_seal(), candidate.snapshot_seal());
    activate(&[builtin_seal()], &rel, bad.clone()).expect("the first layer admits it");
    let mut dev = device();
    let mut dir = MemDir::new();
    let trust = trust_of(&dev, &rel);
    // An empty required list, so that only the slice gate can refuse.
    let nothing = TrustedInputs { profile: fx.profile.clone(), manifest: RequiredManifest::try_new(Vec::new(), Vec::new()).expect("empty list") };
    let err = dev.install_bytes(&mut dir, bad, trust, &nothing).expect_err("the source proof fails");
    assert_eq!(verify_code(err), "verify-invalid", "the slice claim, decided by the engine");
    assert!(dir.get("pack-state").is_none());
}

#[test]
fn the_engine_decides_the_slice_the_delivery_the_list_and_the_indexes_itself() {
    let fx = fixture("claims");
    let dev = device();
    let trust = trust_of(&dev, &fx.rel);
    let check = |inputs: &TrustedInputs| dev.verify_candidate(fx.file.clone(), trust.clone(), inputs);
    // The app trusts another profile: the pack does not deliver it.
    let other = db_profile(&["w"], &["b"], &[]);
    let code = verify_code(check(&TrustedInputs { profile: other.clone(), manifest: manifest(Vec::new(), &["w"], 1, Vec::new()) }).expect_err("another profile"));
    assert_eq!(code, "profile hash");
    // The same profile hash cannot be had with another claim, so the list is
    // what is left: an id, a column, a prefix count, an index the pack lacks.
    let missing_id = TrustedInputs { profile: fx.profile.clone(), manifest: manifest(vec!["zz".to_owned()], &["w"], 3, Vec::new()) };
    assert_eq!(verify_code(check(&missing_id).expect_err("a required id")), "verify-invalid");
    let missing_column = TrustedInputs { profile: fx.profile.clone(), manifest: manifest(vec!["b00000".to_owned()], &["w", "x"], 3, Vec::new()) };
    assert_eq!(verify_code(check(&missing_column).expect_err("a required column")), "verify-invalid");
    let few_rows = TrustedInputs { profile: fx.profile.clone(), manifest: manifest(vec!["b00000".to_owned()], &["w"], 4, Vec::new()) };
    assert_eq!(verify_code(check(&few_rows).expect_err("a prefix minimum")), "verify-invalid");
    let index = cretula::frozen::verified::IndexNeed::try_new("card").expect("index");
    let needs_index = TrustedInputs { profile: fx.profile.clone(), manifest: manifest(vec!["b00000".to_owned()], &["w"], 3, vec![index]) };
    assert_eq!(verify_code(check(&needs_index).expect_err("an index no section is wired to")), "verify-invalid");
    check(&inputs(&fx.profile)).expect("the right list");
    let _ = Hash::ZERO;
}

/// A second release key of the revocation case.
const REL2: u8 = 0x34;

/// The two-step recovery in one trust file: the
/// device holds `rA` (seq 2, `REL`); a new anchor statement revokes `REL` as
/// compromised after the built-in seal (`last_good` seq 1), adds `REL2`, and
/// the file carries `rB`, the next release after `last_good` with the seq of
/// the voided tail. `install_bytes` takes it: its floor is the kept path,
/// as under the lock, not the voided tail.
#[test]
fn a_release_after_last_good_installs_from_bytes_when_it_reuses_the_voided_seq() {
    let fx = fixture("revoked");
    let mut dev = device();
    let mut dir = MemDir::new();
    dev.install_bytes(&mut dir, fx.file.clone(), trust_of(&dev, &fx.rel), &inputs(&fx.profile)).expect("rA installs");
    assert_eq!(dev.path().len(), 2);
    assert_eq!(dev.path()[1].seq, 2);
    let builtin = builtin_seal();
    let s2 = {
        let prev = s1();
        let mut next = prev.clone();
        next.seq = 2;
        next.prev = Some(prev.id().expect("id"));
        next.release_keys = vec![epk(REL2)];
        next.revoked.push(Revoked { key: epk(REL), role: Role::Release, kind: Revocation::Compromised, cut: Some((1, sid(&builtin))) });
        next.sigs.clear();
        let msg = next.signing_message().expect("msg");
        next.sigs = vec![sig_over(OWN, &msg)];
        next
    };
    let body_len = u32::from_le_bytes(fx.file[92..96].try_into().expect("body_len")) as usize;
    let candidate = Candidate::open(&fx.file).expect("opens");
    let (rb, file_b) = reseal_by(REL2, &fx.file[..body_len], &builtin, candidate.snapshot_seal());
    assert_eq!(rb.seq, 2, "the seq of the voided tail");
    let published = TrustFloor { anchor: dev.anchor_floor(), release: Some((1, sid(&builtin))) };
    let trust = build_trust_bundle(&[s0(), s1(), s2], &[builtin.clone(), rb.clone()], &s0().id().expect("id"), &published)
        .unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index));
    dev.verify_candidate(file_b.clone(), trust.clone(), &inputs(&fx.profile)).expect("the candidate verifies after the revocation");
    dev.install_bytes(&mut dir, file_b, trust, &inputs(&fx.profile)).expect("rB installs after last_good");
    assert!(matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(&rb)));
    assert_eq!(dev.path().len(), 2);
    assert_eq!(sid(&dev.path()[1]), sid(&rb));
}

#[test]
fn a_trust_file_that_does_not_carry_the_pack_is_refused_before_any_verification() {
    let fx = fixture("trust");
    let mut dev = device();
    let mut dir = MemDir::new();
    let other = release_seal(2, Some(sid(&builtin_seal())), Hash([0x77; 32]));
    let trust = trust_of(&dev, &other);
    let err = dev.install_bytes(&mut dir, fx.file.clone(), trust, &inputs(&fx.profile)).expect_err("another release in the trust file");
    assert!(!matches!(err, StateFault::Verify(_)), "{}", err.code());
    assert!(dir.get("pack-state").is_none());
}

/// The body of `file` with its `SRCS` version set to `version` (the section
/// keeps its length; its checksum is made again).
fn body_with_srcs_version(file: &[u8], version: i64) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("u32")) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().expect("u64")) as usize;
    let mut body = file[..u32_at(92)].to_vec();
    let entry = (0..u32_at(84))
        .map(|i| 96 + i * 32)
        .find(|at| u16::from_le_bytes(file[*at..*at + 2].try_into().expect("kind")) == 13)
        .expect("the SRCS section");
    let (off, len) = (u64_at(entry + 8), u64_at(entry + 16));
    let Value::Map(mut pairs) = ce::decode(&body[off..off + len]).expect("srcs") else { panic!("srcs is a map") };
    pairs[0].1 = Value::Int(version);
    let bytes = ce::encode(&Value::Map(pairs)).expect("srcs again");
    assert_eq!(bytes.len(), len, "the version keeps the section's length");
    body[off..off + len].copy_from_slice(&bytes);
    let crc = cretula::crc32c::crc32c(&bytes);
    body[entry + 24..entry + 28].copy_from_slice(&crc.to_le_bytes());
    body
}

/// A pack the trust file admits whose `SRCS` has another version is
/// `Unsupported` (at the frame and on the device), not a bad frame; version 1
/// (the control) is admitted.
#[test]
fn a_pack_with_another_srcs_version_that_the_trust_file_admits_is_unsupported() {
    let fx = fixture("srcs-version");
    let snapshot = Candidate::open(&fx.file).expect("opens").snapshot_seal().to_vec();
    let (rel, same) = reseal(&body_with_srcs_version(&fx.file, 1), &builtin_seal(), &snapshot);
    activate(&[builtin_seal()], &rel, same).expect("the control: version 1 is admitted");
    let (rel, bad) = reseal(&body_with_srcs_version(&fx.file, 2), &builtin_seal(), &snapshot);
    assert!(matches!(Candidate::open(&bad), Err(cretula::Error::Unsupported { .. })));
    assert_eq!(activate(&[builtin_seal()], &rel, bad.clone()).expect_err("version 2"), "pack-unsupported");
    let mut dev = device();
    let mut dir = MemDir::new();
    let trust = trust_of(&dev, &rel);
    let err = dev.install_bytes(&mut dir, bad, trust, &inputs(&fx.profile)).expect_err("not installed");
    assert_eq!(err.code(), "pack-unsupported");
    assert!(dir.get("pack-state").is_none(), "nothing was written");
}
/// Off Unix the public pair planter
/// refuses before it reads or writes anything (not even the floor's lock).
#[cfg(not(unix))]
#[test]
fn planting_the_pair_is_refused_off_unix_before_anything_is_written() {
    let dir = tmp("plant-off-unix");
    let floor = dir.0.join("line.floor");
    let err = cretula::build::plant_publish_pair(&floor, &first_record()).expect_err("off Unix");
    assert!(matches!(&err, cretula::Error::Invalid { what } if what.starts_with("unsupported-platform")), "{err}");
    assert_eq!(fs::read_dir(&dir.0).expect("ls").count(), 0, "the directory is as it was");
}