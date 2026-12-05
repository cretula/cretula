// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Regressions of the Mythos 0.2 review, area A, on real sealed packs:
//!
//! - A-1: the tree a pack delivers is bound to the trusted profile and the
//!   slice root to the Snapshot state, on the device (`verify_candidate`)
//!   and offline (`verify_pack`). A holder of the release key alone cannot
//!   relabel a database pack as a level, or a level pack as the database.
//! - A-3: a twin of a withdrawn release (same body, same seq, signed again)
//!   and the same body signed again under the next seq are refused; an older
//!   release says it is superseded, and `--release` pins one seal.
//! - A-7: a FIFO given as a file does not hang the command.
//!
//! The allocation bounds of A-2 and A-6 are in `decode_reserve`, which
//! measures allocations.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use cretula::Hash;
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::evidence::trust_bundle::seal_bytes;
use cretula::evidence::{AnchorStatement, Seal};
use cretula::frozen::offline::{self, PackFault, PackInputs};
use cretula::frozen::pack::Candidate;
use cretula::frozen_profile::{ReleaseProfile, Skeleton};
use cretula::proof::{Anchor, Tree};
use ci_common::{Line, OWN, STRANGER, insert_step, sig_over};
use e6b_support::*;
use replay_common::T0;

const SEC_SLCW: u16 = 14;
const SEC_REQM: u16 = 15;
const MANIFEST: &[u8] = b"cretula-manifest 1\n";

/// One honestly sealed pack: the profile it was built for, its release
/// seal (seq 2, after the built-in seal), and the file.
struct Sealed {
    profile: ReleaseProfile,
    rel: Seal,
    file: Vec<u8>,
}

fn db_profile_w() -> ReleaseProfile {
    db_profile(&["w"], &[], &[])
}

fn level_profile_w() -> ReleaseProfile {
    level_profile(1, &["w"])
}

fn seal_history(profile: &ReleaseProfile, graded: bool, tag: &str) -> Sealed {
    let mut line = Line::new(&root_with(profile));
    if graded {
        line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
        // The graded root step is confirmed, so the replay issues a ticket.
        line.push_confirmed("L", "A", T0 + 20, &graded_edits(3, 2), 800);
    } else {
        line.push("L", "G", T0 + 10, &insert_step("ada", "b", 3));
    }
    let repo = line.materialize();
    let dir = std::env::temp_dir().join(format!("verify-pack-binding-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("fixture dir");
    let signed = agreed(&repo, "L", None, &dir, &spec(profile)).expect("two builds agree");
    let (rel, file) = seal_pack(&signed, &device(), &inputs_of(profile)).expect("sealed");
    let _ = fs::remove_dir_all(&dir);
    Sealed { profile: profile.clone(), rel, file }
}

/// The database pack: notes `b00000`..`b00002`, none graded.
fn db_pack() -> &'static Sealed {
    static FX: OnceLock<Sealed> = OnceLock::new();
    FX.get_or_init(|| seal_history(&db_profile_w(), false, "db"))
}

/// The level-1 pack of the graded fixture: `m00000` and `m00001` only.
fn level_pack() -> &'static Sealed {
    static FX: OnceLock<Sealed> = OnceLock::new();
    FX.get_or_init(|| seal_history(&level_profile_w(), true, "level"))
}

fn genesis_id() -> Hash {
    s0().id().expect("genesis id")
}

fn body_of(file: &[u8]) -> Vec<u8> {
    let body_len = u32::from_le_bytes(file[92..96].try_into().expect("body_len")) as usize;
    file[..body_len].to_vec()
}

/// `(entry offset, payload offset, payload length)` of section `kind`.
fn section_of(body: &[u8], kind: u16) -> (usize, usize, usize) {
    let u32_at = |at: usize| u32::from_le_bytes(body[at..at + 4].try_into().expect("u32")) as usize;
    let u64_at = |at: usize| u64::from_le_bytes(body[at..at + 8].try_into().expect("u64")) as usize;
    let entry = (0..u32_at(84))
        .map(|i| 96 + i * 32)
        .find(|at| u16::from_le_bytes(body[*at..*at + 2].try_into().expect("kind")) == kind)
        .expect("section");
    (entry, u64_at(entry + 8), u64_at(entry + 16))
}

fn section_bytes(body: &[u8], kind: u16) -> Vec<u8> {
    let (_, off, len) = section_of(body, kind);
    body[off..off + len].to_vec()
}

/// `body` with section `kind` replaced by `bytes`: later sections move, the
/// directory, the section checksum, and `body_len` follow.
fn with_section(body: &[u8], kind: u16, bytes: &[u8]) -> Vec<u8> {
    let (entry, off, len) = section_of(body, kind);
    let mut out = body[..off].to_vec();
    out.extend_from_slice(bytes);
    out.extend_from_slice(&body[off + len..]);
    let count = u32::from_le_bytes(out[84..88].try_into().expect("count")) as usize;
    for at in (0..count).map(|i| 96 + i * 32) {
        let start = u64::from_le_bytes(out[at + 8..at + 16].try_into().expect("off")) as usize;
        if start > off {
            out[at + 8..at + 16].copy_from_slice(&((start - len + bytes.len()) as u64).to_le_bytes());
        }
    }
    out[entry + 16..entry + 24].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
    out[entry + 24..entry + 28].copy_from_slice(&crc32c(bytes).to_le_bytes());
    let total = u32::try_from(out.len()).expect("body_len");
    out[92..96].copy_from_slice(&total.to_le_bytes());
    out
}

/// `body` with the header's profile hash set to `profile`'s, header CRC repaired.
fn with_profile_hash(mut body: Vec<u8>, profile: &ReleaseProfile) -> Vec<u8> {
    body[52..84].copy_from_slice(&profile.profile_hash().expect("profile hash").0);
    let crc = crc32c(&body[..88]);
    body[88..92].copy_from_slice(&crc.to_le_bytes());
    body
}

/// A sealed file: `body`, its hash, and a trailer of `release` and `snapshot`.
fn with_trailer(body: &[u8], release: &Seal, snapshot: &[u8]) -> Vec<u8> {
    let release = seal_bytes(release).expect("release bytes");
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut trailer = b"VTRL".to_vec();
    trailer.extend_from_slice(&1u16.to_le_bytes());
    trailer.extend_from_slice(&2u16.to_le_bytes());
    trailer.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    for (kind, bytes) in [(1u16, release.as_slice()), (2, snapshot)] {
        trailer.extend_from_slice(&kind.to_le_bytes());
        trailer.extend_from_slice(&u32::try_from(bytes.len()).expect("item").to_le_bytes());
        trailer.extend_from_slice(bytes);
    }
    let crc = crc32c(&trailer);
    trailer.extend_from_slice(&crc.to_le_bytes());
    let mut file = body.to_vec();
    file.extend_from_slice(&cretula::hash::sha256::sha256(body));
    file.extend_from_slice(&trailer);
    file
}

fn snapshot_of(file: &[u8]) -> Vec<u8> {
    Candidate::open(file).expect("opens").snapshot_seal().to_vec()
}

/// `body` sealed again by the release key as the release after the
/// built-in seal, with `of`'s Snapshot seal, and the trust bundle that
/// lists the new seal.
fn resealed(body: &[u8], of: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (rel, file) = reseal_by(REL, body, &builtin_seal(), &snapshot_of(of));
    (file, trust_of(&device(), &rel))
}

/// A VTB1 file framed by hand, so a test can hand in what the writer refuses.
fn frame(anchors: &[AnchorStatement], seals: &[Seal]) -> Vec<u8> {
    let mut out = b"VTB1".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(anchors.len()).expect("anchors").to_le_bytes());
    out.extend_from_slice(&u32::try_from(seals.len()).expect("seals").to_le_bytes());
    let items = anchors
        .iter()
        .map(|a| a.encode().expect("anchor bytes"))
        .chain(seals.iter().map(|s| seal_bytes(s).expect("seal bytes")));
    for item in items {
        out.extend_from_slice(&u32::try_from(item.len()).expect("item").to_le_bytes());
        out.extend_from_slice(&item);
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

/// The statement after `prev`, changed by `edit`, signed by the owner.
fn next_statement(prev: &AnchorStatement, edit: impl FnOnce(&mut AnchorStatement)) -> AnchorStatement {
    let mut next = prev.clone();
    next.seq = prev.seq + 1;
    next.prev = Some(prev.id().expect("id"));
    edit(&mut next);
    next.sigs.clear();
    let msg = next.signing_message().expect("msg");
    next.sigs = vec![sig_over(OWN, &msg)];
    next
}

fn verify_offline(file: &[u8], trust: &[u8], profile: &ReleaseProfile) -> Result<offline::PackReport, PackFault> {
    let profile = profile.to_ce().expect("profile bytes");
    offline::verify_pack(
        file,
        &PackInputs {
            trust_bundle: trust,
            genesis: genesis_id(),
            min_anchor: (1, s1().id().expect("id")),
            profile: &profile,
            manifest: MANIFEST,
        },
    )
}

fn on_device(file: &[u8], trust: &[u8], profile: &ReleaseProfile) -> Result<(), String> {
    device().verify_candidate(file.to_vec(), trust.to_vec(), &inputs_of(profile)).map(|_| ()).map_err(|fault| format!("{fault:?}"))
}

/// The honest packs pass both paths under their own profiles.
#[test]
fn the_honest_packs_pass_both_paths() {
    for fx in [db_pack(), level_pack()] {
        let trust = trust_of(&device(), &fx.rel);
        assert!(verify_offline(&fx.file, &trust, &fx.profile).is_ok(), "{:?}", verify_offline(&fx.file, &trust, &fx.profile).err());
        assert_eq!(on_device(&fx.file, &trust, &fx.profile), Ok(()));
    }
}

/// Mythos A-1, direction one. The database pack (`SRCS` names the database
/// tree, the header root is the database root, both bound to the Snapshot)
/// carries the level-1 profile in its header and `REQM`, and a witness
/// anchored at a state the release signer made up, in which the database
/// root is level 1. Signed again by the release key alone. A device that
/// trusts the level-1 profile must not take ungraded rows as graded.
#[test]
fn a_database_pack_relabelled_as_a_level_is_refused_on_both_paths() {
    let fx = db_pack();
    let level = level_profile_w();
    let body = body_of(&fx.file);
    let header = Candidate::open(&fx.file).expect("opens").root();
    let mut skeleton = Skeleton::decode(&section_bytes(&body, SEC_SLCW)).expect("slcw");
    skeleton.anchor = Anchor::State { tree: Tree::Level(1), db_root: Some(header), levels: Vec::new() };
    skeleton.root = State { db_root: header, level_roots: vec![(1, header)] }.hash().expect("made-up state");
    let body = with_section(&body, SEC_SLCW, &skeleton.encode().expect("slcw again"));
    let body = with_section(&body, SEC_REQM, &level.to_ce().expect("reqm"));
    let body = with_profile_hash(body, &level);
    let (file, trust) = resealed(&body, &fx.file);

    let device = on_device(&file, &trust, &level);
    assert!(device.is_err(), "the device took a database pack as level 1");
    let err = verify_offline(&file, &trust, &level).expect_err("offline took a database pack as level 1");
    assert!(matches!(err, PackFault::Tampered(_)), "{err:?}");
    assert_eq!(err.exit_code(), 2);
}

/// The slice root alone is off: `SRCS` names the database tree as the
/// profile does and the witness climbs to a state of that tree, but to a
/// state the Snapshot did not sign (another level root, the root climbed to
/// match). Refused on both paths, as the slice root.
#[test]
fn a_slice_root_alone_off_the_snapshot_state_is_refused_on_both_paths() {
    let fx = db_pack();
    let body = body_of(&fx.file);
    let header = Candidate::open(&fx.file).expect("opens").root();
    let mut skeleton = Skeleton::decode(&section_bytes(&body, SEC_SLCW)).expect("slcw");
    let Anchor::State { tree: Tree::Db, levels, .. } = &mut skeleton.anchor else { panic!("a database witness climbs to a state") };
    levels.clear();
    levels.push((7, Hash([0x66; 32])));
    let level_roots = levels.clone();
    skeleton.root = State { db_root: header, level_roots }.hash().expect("another state");
    let body = with_section(&body, SEC_SLCW, &skeleton.encode().expect("slcw again"));
    let (file, trust) = resealed(&body, &fx.file);

    let err = verify_offline(&file, &trust, &fx.profile).expect_err("offline took another state's slice");
    assert!(matches!(&err, PackFault::Tampered(why) if why.contains("slice root")), "{err:?}");
    let device = on_device(&file, &trust, &fx.profile);
    assert!(device.as_ref().is_err_and(|why| why.contains("slice root")), "{device:?}");
}

/// Mythos A-1, direction two. The level-1 pack carries the database
/// profile and a witness anchored at its own root (`Anchor::Db`). A
/// verifier that trusts the database profile must not take two graded rows
/// for the whole database.
#[test]
fn a_level_pack_relabelled_as_the_database_is_refused_on_both_paths() {
    let fx = level_pack();
    let db = db_profile_w();
    let body = body_of(&fx.file);
    let header = Candidate::open(&fx.file).expect("opens").root();
    let mut skeleton = Skeleton::decode(&section_bytes(&body, SEC_SLCW)).expect("slcw");
    skeleton.anchor = Anchor::Db;
    skeleton.root = header;
    let body = with_section(&body, SEC_SLCW, &skeleton.encode().expect("slcw again"));
    let body = with_section(&body, SEC_REQM, &db.to_ce().expect("reqm"));
    let body = with_profile_hash(body, &db);
    let (file, trust) = resealed(&body, &fx.file);

    let err = verify_offline(&file, &trust, &db).expect_err("offline took a level pack as the database");
    assert!(matches!(err, PackFault::Tampered(_)), "{err:?}");
    assert_eq!(err.exit_code(), 2);
    let device = on_device(&file, &trust, &db);
    assert!(device.is_err(), "the device took a level pack as the database");
}

/// The withdrawal of the fixture release (`seq` 2) by statement 2.
fn withdrawing(rel: &Seal) -> AnchorStatement {
    next_statement(&s1(), |s| s.withdrawn = vec![(rel.seq, sid(rel))])
}

fn untrusted_code(err: &PackFault) -> &'static str {
    match err {
        PackFault::Untrusted { code, .. } => code,
        other => panic!("not untrusted: {other:?}"),
    }
}

/// Mythos A-3: the owner withdraws `(2, A)`. The release key signs the same
/// body again as `(2, B)` (another time stamp, so another id) and ships a
/// bundle whose chain holds `B`. Listing `(2, A)` must pin seq 2 to `A`.
#[test]
fn a_twin_of_a_withdrawn_release_is_refused() {
    let fx = db_pack();
    let mut twin = fx.rel.clone();
    twin.time_ms += 1;
    let twin = sign_seal(twin, REL);
    assert_eq!((twin.seq, twin.prev, twin.root), (fx.rel.seq, fx.rel.prev, fx.rel.root));
    assert_ne!(sid(&twin), sid(&fx.rel));
    let anchors = [s0(), s1(), withdrawing(&fx.rel)];

    let original = frame(&anchors, &[builtin_seal(), fx.rel.clone()]);
    let err = verify_offline(&fx.file, &original, &fx.profile).expect_err("the withdrawn release passed");
    assert_eq!(untrusted_code(&err), "release-withdrawn");

    let file = with_trailer(&body_of(&fx.file), &twin, &snapshot_of(&fx.file));
    let forked = frame(&anchors, &[builtin_seal(), twin]);
    let err = verify_offline(&file, &forked, &fx.profile).expect_err("the twin passed offline");
    assert_eq!(untrusted_code(&err), "trust-withdrawn-mismatch");
    assert!(on_device(&file, &forked, &fx.profile).is_err(), "the twin passed on a device");
}

/// Mythos A-3: the same withdrawn body, signed again as the next release
/// (`seq` 3 after the withdrawn `seq` 2), is the same withdrawn release.
#[test]
fn a_withdrawn_body_signed_again_later_is_refused() {
    let fx = db_pack();
    let again = release_seal(fx.rel.seq + 1, Some(sid(&fx.rel)), fx.rel.root);
    let file = with_trailer(&body_of(&fx.file), &again, &snapshot_of(&fx.file));
    let trust = frame(&[s0(), s1(), withdrawing(&fx.rel)], &[builtin_seal(), fx.rel.clone(), again]);
    let err = verify_offline(&file, &trust, &fx.profile).expect_err("the body passed again");
    assert_eq!(untrusted_code(&err), "release-withdrawn");
    let device = on_device(&file, &trust, &fx.profile);
    assert!(device.as_ref().is_err_and(|why| why.contains("release-withdrawn")), "{device:?}");
}

/// Mythos final A, FA-1: the A-3 pin is skipped once the newest anchor holds
/// a cut below the withdrawn `seq`, and a routine rotation of the release
/// key (KEY_MANAGEMENT.md, retire the old key with its cut at the last seal
/// it signed) leaves such a cut. The new key signs B (`seq` 3), the owner
/// withdraws B; a twin of B, or B's body signed again at `seq` 4, then
/// passes offline and on a device. Someone who holds the current release
/// key can do this; the withdrawn seal itself is still refused. This test
/// pins today's behavior: it is a known gap, to be fixed in 0.3 by skipping
/// the pin only for a cut that came after the withdrawal was listed. When
/// that lands, the four accepted cases below turn into refusals.
mod withdrawn_after_a_rotation {
    use super::*;
    use super::ci_common::epk;
    use cretula::evidence::{PublicKey, Revocation, Revoked, Role};

    const K2: u8 = 0x77;

    fn keys(mut v: Vec<PublicKey>) -> Vec<PublicKey> {
        v.sort_by_key(PublicKey::bytes);
        v
    }

    fn verify_at(file: &[u8], trust: &[u8], profile: &ReleaseProfile, min: &AnchorStatement) -> Result<offline::PackReport, PackFault> {
        let profile = profile.to_ce().expect("profile bytes");
        offline::verify_pack(
            file,
            &PackInputs { trust_bundle: trust, genesis: genesis_id(), min_anchor: (min.seq, min.id().expect("id")), profile: &profile, manifest: MANIFEST },
        )
    }

    fn twin_of(seal: &Seal, signer: u8) -> Seal {
        let mut twin = seal.clone();
        twin.time_ms += 1;
        let twin = sign_seal(twin, signer);
        assert_eq!((twin.seq, twin.prev, twin.root), (seal.seq, seal.prev, seal.root));
        assert_ne!(sid(&twin), sid(seal));
        twin
    }

    #[test]
    fn a_cut_below_the_withdrawal_skips_the_pin() {
        let a = db_pack();
        let lv = level_pack();
        let body_b = body_of(&lv.file);
        let snap_b = snapshot_of(&lv.file);

        let s2 = next_statement(&s1(), |s| s.release_keys = keys(vec![epk(REL), epk(K2)]));
        let s3 = next_statement(&s2, |s| {
            s.release_keys = vec![epk(K2)];
            s.revoked = vec![Revoked { key: epk(REL), role: Role::Release, kind: Revocation::Retired, cut: Some((a.rel.seq, sid(&a.rel))) }];
        });
        let (rel_b, file_b) = reseal_by(K2, &body_b, &a.rel, &snap_b);
        assert_eq!(rel_b.seq, 3);
        let before = frame(&[s0(), s1(), s2.clone(), s3.clone()], &[builtin_seal(), a.rel.clone(), rel_b.clone()]);
        assert!(verify_at(&file_b, &before, &lv.profile, &s3).is_ok(), "B before its withdrawal");
        let s4 = next_statement(&s3, |s| s.withdrawn = vec![(rel_b.seq, sid(&rel_b))]);
        let anchors = [s0(), s1(), s2.clone(), s3, s4.clone()];

        // The withdrawn seal itself stays refused.
        let original = frame(&anchors, &[builtin_seal(), a.rel.clone(), rel_b.clone()]);
        let err = verify_at(&file_b, &original, &lv.profile, &s4).expect_err("the withdrawn seal passed");
        assert_eq!(untrusted_code(&err), "release-withdrawn");

        // Known gap (0.3): a twin of B passes.
        let twin = twin_of(&rel_b, K2);
        let file_twin = with_trailer(&body_b, &twin, &snap_b);
        let forked = frame(&anchors, &[builtin_seal(), a.rel.clone(), twin.clone()]);
        assert!(verify_at(&file_twin, &forked, &lv.profile, &s4).is_ok(), "the twin was refused offline: the 0.3 fix landed?");
        assert_eq!(on_device(&file_twin, &forked, &lv.profile), Ok(()), "the twin was refused on a device: the 0.3 fix landed?");

        // Known gap (0.3): B's body signed again at seq 4, seq 3 another seal.
        let other = sign_seal(Seal { root: Hash([0x5a; 32]), ..rel_b.clone() }, K2);
        let (again, file_again) = reseal_by(K2, &body_b, &other, &snap_b);
        assert_eq!(again.seq, 4);
        let later = frame(&anchors, &[builtin_seal(), a.rel.clone(), other.clone(), again.clone()]);
        assert!(verify_at(&file_again, &later, &lv.profile, &s4).is_ok(), "the body again was refused offline: the 0.3 fix landed?");
        assert_eq!(on_device(&file_again, &later, &lv.profile), Ok(()), "the body again was refused on a device: the 0.3 fix landed?");

        // The same history without the retirement (no cut): both refused.
        let c3 = next_statement(&s2, |s| s.withdrawn = vec![(rel_b.seq, sid(&rel_b))]);
        let canchors = [s0(), s1(), s2, c3.clone()];
        let cforked = frame(&canchors, &[builtin_seal(), a.rel.clone(), twin]);
        let err = verify_at(&file_twin, &cforked, &lv.profile, &c3).expect_err("the twin passed without a cut");
        assert_eq!(untrusted_code(&err), "trust-withdrawn-mismatch");
        assert!(on_device(&file_twin, &cforked, &lv.profile).is_err(), "the twin passed on a device without a cut");
        let clater = frame(&canchors, &[builtin_seal(), a.rel.clone(), other, again]);
        let err = verify_at(&file_again, &clater, &lv.profile, &c3).expect_err("the body again passed without a cut");
        assert_eq!(untrusted_code(&err), "trust-withdrawn-mismatch");
    }
}

/// Attack round 0.2 (pack), ATK-2: a trust file of the real public anchors
/// and release-shaped seals signed by a key the anchor chain never named,
/// handed in with an honest pack, is refused offline and on a device in a
/// small part of the time checking those seals' signatures takes: no
/// signature of such a seal is checked.
#[test]
fn a_trust_file_of_stranger_seals_costs_no_signature_check_each() {
    use std::time::{Duration, Instant};

    let fx = db_pack();
    let mut seals: Vec<Seal> = Vec::new();
    for seq in 1..=2000u64 {
        let mut root = [0xa5u8; 32];
        root[..8].copy_from_slice(&seq.to_le_bytes());
        let seal = Seal { root: Hash(root), seq, prev: seals.last().map(sid), ..builtin_seal() };
        seals.push(sign_seal(seal, STRANGER));
    }
    let trust = frame(&[s0(), s1()], &seals);
    let start = Instant::now();
    assert!(seals.iter().all(|seal| seal.verify_sig().is_ok()));
    let checks = start.elapsed();

    let start = Instant::now();
    let offline = verify_offline(&fx.file, &trust, &fx.profile);
    let offline_time = start.elapsed();
    let start = Instant::now();
    let device = on_device(&fx.file, &trust, &fx.profile);
    let device_time = start.elapsed();
    assert!(offline.is_err() && device.is_err(), "a stranger's trust file passed");
    let bound = checks / 4 + Duration::from_millis(5);
    assert!(offline_time < bound, "offline: {offline_time:?}, the signatures alone {checks:?}");
    assert!(device_time < bound, "device: {device_time:?}, the signatures alone {checks:?}");
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn work() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("verify-pack-binding-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("work dir");
    path
}

fn put(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write");
    path.to_str().expect("utf-8 path").to_owned()
}

fn pack_args(dir: &Path, trust: &[u8], profile: &ReleaseProfile) -> Vec<String> {
    vec![
        "pack".to_owned(),
        "--trust".to_owned(),
        put(dir, "trust.vtb", trust),
        "--genesis".to_owned(),
        genesis_id().to_hex(),
        "--min-anchor".to_owned(),
        format!("1:{}", s1().id().expect("id").to_hex()),
        "--profile".to_owned(),
        put(dir, "profile.ce", &profile.to_ce().expect("profile")),
        "--manifest".to_owned(),
        put(dir, "manifest.txt", MANIFEST),
    ]
}

fn run(args: &[String]) -> Out {
    let output = Command::new(env!("CARGO_BIN_EXE_cretula-verify")).args(args).output().expect("run cretula-verify");
    Out {
        code: output.status.code().expect("exit code"),
        stdout: String::from_utf8(output.stdout).expect("stdout"),
        stderr: String::from_utf8(output.stderr).expect("stderr"),
    }
}

/// Mythos A-3: release 3 is out and release 2 was not withdrawn. Release 2
/// is still acceptable under that bundle (exit 0), and the report says it
/// is not the newest. `--release` pins one exact seal: the seq alone does
/// not tell two seals apart.
#[test]
fn an_older_release_says_it_is_superseded_and_a_pin_tells_seals_apart() {
    let fx = db_pack();
    let newer = release_seal(fx.rel.seq + 1, Some(sid(&fx.rel)), Hash([0x55; 32]));
    let trust = frame(&[s0(), s1()], &[builtin_seal(), fx.rel.clone(), newer.clone()]);
    let dir = work();
    let mut args = pack_args(&dir, &trust, &fx.profile);
    let pack = put(&dir, "pack.vpk", &fx.file);

    let mut plain = args.clone();
    plain.push(pack.clone());
    let out = run(&plain);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("verdict: accepted\n"), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("release-head: {}:{}\n", newer.seq, sid(&newer).to_hex())), "{}", out.stdout);
    assert!(out.stdout.contains("superseded: yes\n"), "{}", out.stdout);

    let mut twin = fx.rel.clone();
    twin.time_ms += 1;
    let twin = sign_seal(twin, REL);
    let mut pinned = args.clone();
    pinned.extend(["--release".to_owned(), format!("{}:{}", fx.rel.seq, sid(&fx.rel).to_hex()), pack.clone()]);
    let out = run(&pinned);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    args.extend(["--release".to_owned(), format!("{}:{}", twin.seq, sid(&twin).to_hex()), pack]);
    let out = run(&args);
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("reason: release-pin\n"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

/// The newest release says nothing of being superseded.
#[test]
fn the_newest_release_is_not_superseded() {
    let fx = db_pack();
    let dir = work();
    let mut args = pack_args(&dir, &trust_of(&device(), &fx.rel), &fx.profile);
    args.push(put(&dir, "pack.vpk", &fx.file));
    let out = run(&args);
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains(&format!("release-head: {}:{}\n", fx.rel.seq, sid(&fx.rel).to_hex())), "{}", out.stdout);
    assert!(!out.stdout.contains("superseded"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

/// Mythos A-7: a FIFO given as the pack is refused at once as not a file;
/// opening it does not wait for a writer.
#[cfg(unix)]
#[test]
fn a_fifo_as_the_pack_is_refused_without_waiting() {
    let fx = db_pack();
    let dir = work();
    let fifo = dir.join("pack.fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success(), "mkfifo");
    let mut args = pack_args(&dir, &trust_of(&device(), &fx.rel), &fx.profile);
    args.push(fifo.to_str().expect("utf-8 path").to_owned());
    let mut child = Command::new(env!("CARGO_BIN_EXE_cretula-verify"))
        .args(&args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut status = None;
    for _ in 0..200 {
        if let Some(done) = child.try_wait().expect("wait") {
            status = Some(done);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let Some(status) = status else {
        let _ = child.kill();
        let _ = child.wait();
        panic!("cretula-verify waited on a FIFO");
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut stderr).expect("stderr");
    assert_eq!(status.code(), Some(4), "{stderr}");
    assert!(stderr.contains("not a file"), "{stderr}");
    let _ = fs::remove_dir_all(&dir);
}
