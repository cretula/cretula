// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The publish line's persistent state and the
//! narrow `admin` entries of the signing and receiving steps
//! (`SigningDevice`, `plan_release`, `sign_release`, `issue_release`,
//! `receive_release`, `record_delivery`).
//!
//! Unix only: formal builds and publishing write stores there.
//! Every key here is a test key and every history is synthetic.

#![cfg(unix)]
#![allow(dead_code)]

mod ci_common;
mod e4_common;
mod replay_common;
mod e6b_support;

use std::fs;
use std::path::PathBuf;

use ci_common::{ADA, Line, MNT, Repo, epk, insert_step};
use cretula::build::{Issue, SigningDevice, attach_seals, issue_release, line_file, plan_release, receive_release, record_delivery, sign_release, with_baseline};
use cretula::ce::{self, Value};
use cretula::evidence::trust_bundle::seal_bytes;
use cretula::frozen::source::PublishedRecord;
use cretula::frozen::verified::{RequiredManifest, TableNeed, TrustedInputs};
use cretula::frozen_profile::ReleaseProfile;
use cretula::{Error, Hash};
use e6b_support::*;
use replay_common::T0;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let dir = std::env::temp_dir().join(format!("cretula-release-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("tmp");
    Tmp(dir)
}

fn invalid(err: Error) -> String {
    match err {
        Error::Invalid { what } => what,
        other => panic!("expected invalid, got {other}"),
    }
}

fn tampered(err: Error) -> &'static str {
    match err {
        Error::Tampered { what } => what,
        other => panic!("expected tampered, got {other}"),
    }
}

fn profile() -> ReleaseProfile {
    db_profile(&["w"], &[], &[])
}

/// `G`, then `A`, `B`, `C`, each a step over the one before.
fn repo_for(p: &ReleaseProfile) -> Repo {
    let mut line = Line::new(&root_with(p));
    line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
    line.push("B", "A", T0 + 20, &insert_step("ada", "b", 3));
    line.push("C", "B", T0 + 30, &insert_step("ada", "c", 1));
    line.materialize()
}

// ------------------------------------------------------------------ A2

/// The floor file deleted after a first publish is no empty floor, and
/// the first-publish record (a valid input) does not start the line again.
/// The pair resets only with the owner's authorization, never by a build.
#[test]
fn a_deleted_floor_file_does_not_make_a_first_publish_again() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-del");
    let floor = dir.0.join("line.floor");
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first publish");
    assert!(floor.exists() && line_file(&floor).expect("line name").exists(), "the first publish left the pair");
    fs::remove_file(&floor).expect("delete the floor file");
    let err = build_with(&repo, "A", "A", None, &floor, &dir.0.join("two.out"), &spec(&p)).expect_err("a first publish on a line that began");
    assert!(invalid(err).contains("floor file is missing"));
    assert!(!dir.0.join("two.out").exists(), "nothing is built");
    assert!(!floor.exists(), "and no floor is made up");
}

/// One first publish may be replayed for comparison: the same target on
/// the same record gives the same encoded form and body bytes, any number of times.
#[test]
fn one_first_publish_replays_for_comparison() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-replay");
    let floor = dir.0.join("line.floor");
    let (t1, b1) = build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first run");
    let (t2, b2) = build_with(&repo, "A", "A", None, &floor, &dir.0.join("two.out"), &spec(&p)).expect("the replay");
    let (t3, b3) = build_with(&repo, "A", "A", None, &floor, &dir.0.join("three.out"), &spec(&p)).expect("the third run");
    assert_eq!(t1.encode(), t2.encode());
    assert_eq!(t1.encode(), t3.encode());
    assert_eq!(b1.body(), b2.body());
    assert_eq!(b1.body(), b3.body());
}

/// The first publish is bound to the target it began for: another target
/// on the same line and the same first-publish record is another flow.
#[test]
fn another_target_cannot_start_a_second_first_publish() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-other");
    let floor = dir.0.join("line.floor");
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first publish of A");
    let err = build_with(&repo, "B", "B", None, &floor, &dir.0.join("two.out"), &spec(&p)).expect_err("a first publish of B on A's line");
    assert!(invalid(err).contains("another target or record"));
    assert!(!dir.0.join("two.out").exists());
}

/// Only the line file deleted (the floor file left as the first publish
/// made it): another target, and the same one, are refused, and nothing is
/// filled in: no line file appears, and the floor file is not touched.
#[test]
fn only_the_line_deleted_is_refused_and_nothing_is_filled_in() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-noline");
    let floor = dir.0.join("line.floor");
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first publish of A");
    let line = line_file(&floor).expect("line name");
    fs::remove_file(&line).expect("delete the line");
    let kept = fs::read(&floor).expect("floor");
    for (name, out) in [("B", "two.out"), ("A", "three.out")] {
        let err = build_with(&repo, name, name, None, &floor, &dir.0.join(out), &spec(&p)).expect_err("a first publish with no line file");
        assert!(invalid(err).contains("no line file beside it"));
        assert!(!dir.0.join(out).exists(), "nothing is built");
    }
    assert!(!line.exists(), "no line file is made up");
    assert_eq!(fs::read(&floor).expect("floor"), kept, "the floor file is untouched");
}

/// A line file made again with valid framing but another target in it
/// (checksum right) is not the one the floor file names: refused, and not
/// rewritten.
#[test]
fn a_forged_line_that_names_another_target_does_not_match_the_floor() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-forged");
    let floor = dir.0.join("line.floor");
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first publish of A");
    let line = line_file(&floor).expect("line name");
    let mut forged = fs::read(&line).expect("line");
    let other = oid(&repo, "B");
    let len = usize::from(forged[39]);
    assert_eq!(other.as_bytes().len(), len);
    forged[40..40 + len].copy_from_slice(other.as_bytes());
    let end = forged.len() - 4;
    let crc = cretula::crc32c::crc32c(&forged[..end]);
    forged[end..].copy_from_slice(&crc.to_le_bytes());
    fs::write(&line, &forged).expect("forge the line");
    let err = build_with(&repo, "B", "B", None, &floor, &dir.0.join("two.out"), &spec(&p)).expect_err("a forged first target");
    assert_eq!(tampered(err), "publish line binding");
    assert!(!dir.0.join("two.out").exists());
    assert_eq!(fs::read(&line).expect("line"), forged, "not rewritten");
}

/// After a delivery, an empty-Release record stays behind it: with the
/// pair as it is, with the line deleted and the first publish's floor file
/// written back, and with the first publish's floor file written back beside
/// the line that records the delivery.
#[test]
fn after_a_delivery_the_first_publish_does_not_reopen() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-delivered");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let line = line_file(&fl.floor).expect("line name");
    let floor_first = fs::read(&fl.floor).expect("the first publish's floor file");
    record_delivery(&fl.floor, &rec_a).expect("the delivery is recorded");
    let again = |tag: &str| build_with(&repo, "A", "A", None, &fl.floor, &dir.0.join(tag), &spec(&p));
    assert!(invalid(again("one.out").expect_err("the pair as it is")).contains("trust-release-behind"), "the floor itself is past an empty record");
    fs::write(&fl.floor, &floor_first).expect("the first publish's floor file written back");
    assert_eq!(tampered(again("two.out").expect_err("an older floor beside the delivery's line")), "publish line binding");
    fs::remove_file(&line).expect("delete the line");
    assert!(invalid(again("three.out").expect_err("the line deleted too")).contains("no line file beside it"));
    assert!(!line.exists(), "no line file is made up");
    for out in ["one.out", "two.out", "three.out"] {
        assert!(!dir.0.join(out).exists(), "nothing is built: {out}");
    }
}

/// An older but valid floor file put in place of the floor does not let a
/// record behind the delivered head through: the floor file names the line
/// file it stood beside, and that is not this one.
#[test]
fn an_older_floor_file_is_caught_by_the_line() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-older");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
    let at_a = fs::read(&fl.floor).expect("the floor at A");
    build_with(&repo, "C", "C", Some(&rec_b), &fl.floor, &dir.0.join("c.out"), &spec(&p)).expect("a build on B");
    assert_ne!(fs::read(&fl.floor).expect("floor"), at_a, "the floor moved to B");
    fs::write(&fl.floor, &at_a).expect("an older, valid floor file");
    let err = build_with(&repo, "C", "C", Some(&rec_a), &fl.floor, &dir.0.join("c-old.out"), &spec(&p)).expect_err("a record behind the line's head");
    assert_eq!(tampered(err), "publish line binding");
    assert!(!dir.0.join("c-old.out").exists());
}

fn staged_line(floor: &std::path::Path) -> PathBuf {
    let mut name = floor.file_name().expect("name").to_os_string();
    name.push(".line.next");
    floor.with_file_name(name)
}

/// Mythos F-5: a commit that stopped after its floor and before its line
/// (power lost between the two) left the floor naming the line it staged
/// and the older line in place. The next build finishes the commit instead
/// of finding the line forever unbound; a staged line the floor does not
/// name is left alone and binds nothing.
#[test]
fn a_commit_stopped_between_its_floor_and_its_line_is_finished() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-torn");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let line = line_file(&fl.floor).expect("line name");
    let before = fs::read(&line).expect("the line before the delivery");
    record_delivery(&fl.floor, &rec_a).expect("the delivery is recorded");
    let after = fs::read(&line).expect("the line after the delivery");
    assert_ne!(before, after, "the delivery moved the line");
    assert!(!staged_line(&fl.floor).exists(), "a finished commit leaves no staged line");

    // The state a stop between the floor and the line leaves.
    fs::write(staged_line(&fl.floor), &after).expect("the staged line");
    fs::write(&line, &before).expect("the older line still in place");
    build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &dir.0.join("b.out"), &spec(&p)).expect("the build finishes the commit");
    assert_eq!(fs::read(&line).expect("line"), after, "the staged line is in place");
    assert!(!staged_line(&fl.floor).exists());

    // A staged line the floor does not name: ignored, and the pair stands.
    fs::write(staged_line(&fl.floor), b"not a line").expect("a stray staged line");
    build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &dir.0.join("b2.out"), &spec(&p)).expect("a build beside a stray staged line");
    assert_eq!(fs::read(&line).expect("line"), after);
    // The same older line with no staged one is still refused.
    fs::remove_file(staged_line(&fl.floor)).expect("remove the stray");
    fs::write(&line, &before).expect("the older line alone");
    let err = build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &dir.0.join("b3.out"), &spec(&p)).expect_err("an older line alone");
    assert_eq!(tampered(err), "publish line binding");
}

/// The floor names a line that is neither in place nor staged: the staged
/// file holds other bytes. It is not moved into place, the older line stays
/// as it was, and the build is refused as before.
#[test]
fn a_staged_line_the_floor_does_not_name_is_not_moved() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-stray");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let line = line_file(&fl.floor).expect("line name");
    let before = fs::read(&line).expect("the line before the delivery");
    record_delivery(&fl.floor, &rec_a).expect("the delivery is recorded");
    let after = fs::read(&line).expect("the line after the delivery");
    let mut stray = after.clone();
    stray[10] ^= 1;
    fs::write(&line, &before).expect("the older line in place");
    fs::write(staged_line(&fl.floor), &stray).expect("a staged line the floor does not name");
    let err = build_with(&repo, "B", "B", Some(&rec_a), &fl.floor, &dir.0.join("b.out"), &spec(&p)).expect_err("a line the floor does not name");
    assert_eq!(tampered(err), "publish line binding");
    assert_eq!(fs::read(&line).expect("line"), before, "the line in place was replaced");
    assert_eq!(fs::read(staged_line(&fl.floor)).expect("staged"), stray, "the staged line was moved or changed");
    assert!(!dir.0.join("b.out").exists(), "nothing is built");
}

/// A first publish replayed any number of times leaves the line file as
/// it was: the first target is written once and never again. A line file
/// that is lost is not made again (see the deleted-line test).
#[test]
fn the_first_target_is_written_once() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-once");
    let floor = dir.0.join("line.floor");
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("one.out"), &spec(&p)).expect("the first publish");
    let line = line_file(&floor).expect("line name");
    let (line_bytes, floor_bytes) = (fs::read(&line).expect("line"), fs::read(&floor).expect("floor"));
    build_with(&repo, "A", "A", None, &floor, &dir.0.join("two.out"), &spec(&p)).expect("the replay");
    assert_eq!((fs::read(&line).expect("line"), fs::read(&floor).expect("floor")), (line_bytes.clone(), floor_bytes.clone()), "the replay writes nothing");
    let mut damaged = line_bytes;
    damaged[10] ^= 1;
    fs::write(&line, damaged).expect("damage the line");
    let err = build_with(&repo, "A", "A", None, &floor, &dir.0.join("three.out"), &spec(&p)).expect_err("a damaged line");
    assert_eq!(tampered(err), "publish line binding", "the floor file names the line it stood beside");
    assert!(!dir.0.join("three.out").exists());
}

/// Only the confirmed delivery moves the line up to a release, under the
/// floor's lock, and never down; a record with no release delivers nothing.
#[test]
fn record_delivery_moves_the_pair_up_under_the_lock_and_never_down() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("floor-delivery");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let (rec_b, _, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fl);
    assert!(invalid(record_delivery(&fl.floor, &first_record()).expect_err("no release")).contains("delivers nothing"));
    let mut lock = fl.floor.file_name().expect("name").to_os_string();
    lock.push(".lock");
    let lock = fl.floor.with_file_name(lock);
    fs::write(&lock, b"pid 1\n").expect("a lock another build holds");
    assert!(matches!(record_delivery(&fl.floor, &rec_a), Err(Error::Busy { .. })));
    fs::remove_file(&lock).expect("free the lock");
    let line = line_file(&fl.floor).expect("line name");
    record_delivery(&fl.floor, &rec_b).expect("B delivered");
    let at_b = (fs::read(&fl.floor).expect("floor"), fs::read(&line).expect("line"));
    let err = record_delivery(&fl.floor, &rec_a).expect_err("A is behind B");
    assert!(invalid(err).contains("trust-release-behind"));
    assert_eq!((fs::read(&fl.floor).expect("floor"), fs::read(&line).expect("line")), at_b, "never down");
    record_delivery(&fl.floor, &rec_b).expect("the same delivery again changes nothing");
    assert!(!lock.exists(), "the lock goes");
    let err = build_with(&repo, "C", "C", Some(&rec_a), &fl.floor, &dir.0.join("old.out"), &spec(&p)).expect_err("behind the delivered head");
    assert!(invalid(err).contains("trust-release-behind"));
}

// ----------------------------------------------------- the signing entries

/// The first release, then the one after it: the device stands on the
/// issued pack, the Release seal follows its head, the receiving side's own
/// agreement reaches the same bytes, and a tail that is not for this body
/// stops.
#[test]
fn each_release_follows_the_record_and_the_receiver_derives_the_same_bytes() {
    let p = profile();
    let repo = repo_for(&p);
    let inputs = inputs_of(&p);
    let cfg = device_cfg();
    let first = first_record();
    let device = SigningDevice::of(&first, &cfg, &inputs).expect("device on the first record");
    assert_eq!(device.head(), (1, sid(&builtin_seal())), "the built-in seal alone");
    let dir = tmp("sign-1");
    let signable = agreed(&repo, "A", None, &dir.0, &spec(&p)).expect("agreed");
    let plan = plan_release(&signable, &device, &first).expect("the plan");
    assert_eq!((plan.seq, plan.prev), (2, device.head()));
    let mut calls = 0;
    let (release, snapshot) = sign_release(&signable, &device, &first, &inputs, (&epk(REL), &epk(MNT)), 1, &mut signer(&mut calls)).expect("signed");
    assert_eq!(calls, 2);
    let issued = issue_release(&signable, &device, &first, &inputs, &release, &snapshot).expect("issued after the full verification");
    assert_eq!(issued.seq(), 2);
    assert_eq!(issued.pack_hash(), signable.pack_hash());
    assert!(issued.pack().ends_with(issued.trailer()));

    // The receiving side: its own independent build, the tail and the trust file only.
    let dir2 = tmp("sign-1b");
    let own = agreed(&repo, "A", None, &dir2.0, &spec(&p)).expect("the receiver's own agreement");
    let received = receive_release(&own, &device, &first, &inputs, issued.trailer(), issued.trust()).expect("received");
    assert_eq!(received, issued, "the same bytes");
    let mut torn = issued.trailer().to_vec();
    let last = torn.len() - 1;
    torn[last] ^= 1;
    assert!(receive_release(&own, &device, &first, &inputs, &torn, issued.trust()).is_err(), "a damaged tail");
    let mut other_trust = issued.trust().to_vec();
    let last = other_trust.len() - 1;
    other_trust[last] ^= 1;
    assert!(receive_release(&own, &device, &first, &inputs, issued.trailer(), &other_trust).is_err(), "another trust file");

    // The second release: a device stood on the issued pack.
    let rec_a = PublishedRecord::open(&cfg, issued.trust().to_vec(), Some(issued.pack().to_vec()), &inputs).expect("the record of the first release");
    let device2 = SigningDevice::of(&rec_a, &cfg, &inputs).expect("device on the issued pack");
    assert_eq!(device2.head(), (2, issued.seal_id()));
    let dir3 = tmp("sign-2");
    let signable_b = agreed(&repo, "B", Some(&rec_a), &dir3.0, &spec(&p)).expect("B on A");
    let (r2, s2) = sign_release(&signable_b, &device2, &rec_a, &inputs, (&epk(REL), &epk(MNT)), 1, &mut signer(&mut calls)).expect("signed again");
    let issued2 = issue_release(&signable_b, &device2, &rec_a, &inputs, &r2, &s2).expect("the second release");
    assert_eq!(issued2.seq(), 3);
    assert_ne!(issued2.pack_hash(), issued.pack_hash());
    // The first release's tail on the second body, and the first device on
    // the second record, never go through.
    assert!(receive_release(&signable_b, &device2, &rec_a, &inputs, issued.trailer(), issued2.trust()).is_err(), "a swapped tail");
    assert!(plan_release(&signable_b, &device, &rec_a).is_err(), "a device that is not at the record's head");
}

/// The roles are checked before the signer is asked for anything: a wrong
/// Snapshot key (the second pre-check) and a wrong Release key leave the
/// signer at zero calls.
#[test]
fn a_wrong_key_fails_before_any_signer_call() {
    let p = profile();
    let repo = repo_for(&p);
    let inputs = inputs_of(&p);
    let first = first_record();
    let device = SigningDevice::of(&first, &device_cfg(), &inputs).expect("device");
    let dir = tmp("keys");
    let signable = agreed(&repo, "A", None, &dir.0, &spec(&p)).expect("agreed");
    let mut calls = 0;
    assert!(sign_release(&signable, &device, &first, &inputs, (&epk(REL), &epk(ADA)), 1, &mut signer(&mut calls)).is_err(), "an author key as the Snapshot key");
    assert!(sign_release(&signable, &device, &first, &inputs, (&epk(MNT), &epk(MNT)), 1, &mut signer(&mut calls)).is_err(), "a maintainer key as the Release key");
    assert_eq!(calls, 0, "no signer call after any refusal");
}

/// A valid pair of seals still has to pass the device's full verification
/// against what the app trusts: a required row the pack does not carry
/// stops it, and nothing is handed out.
#[test]
fn a_required_item_the_pack_lacks_stops_the_issue() {
    let p = profile();
    let repo = repo_for(&p);
    let inputs = inputs_of(&p);
    let first = first_record();
    let device = SigningDevice::of(&first, &device_cfg(), &inputs).expect("device");
    let dir = tmp("required");
    let signable = agreed(&repo, "A", None, &dir.0, &spec(&p)).expect("agreed");
    let (release, snapshot) = sign_release(&signable, &device, &first, &inputs, (&epk(REL), &epk(MNT)), 1, &mut signer(&mut 0)).expect("signed");
    issue_release(&signable, &device, &first, &inputs, &release, &snapshot).expect("the positive control");
    let need = TableNeed::try_new("notes", 1, 1, vec!["zz-missing".to_owned()], Vec::new(), Vec::new()).expect("need");
    let strict = TrustedInputs { profile: p.clone(), manifest: RequiredManifest::try_new(vec![need], Vec::new()).expect("manifest") };
    let err = issue_release(&signable, &device, &first, &strict, &release, &snapshot).expect_err("a required row is missing");
    assert!(matches!(err, Error::Tampered { .. }), "{err}");
}

/// The device model refuses another genesis than the record's.
#[test]
fn the_signing_device_is_the_records_genesis() {
    let p = profile();
    let inputs = inputs_of(&p);
    let mut cfg = device_cfg();
    cfg.genesis = Hash([0x77; 32]);
    let err = SigningDevice::of(&first_record(), &cfg, &inputs).err().expect("another genesis");
    assert_eq!(tampered(err), "signing device genesis");
}

/// What the device would refuse in
/// the file the seals will make (a required row the pack lacks, an index it
/// lacks) and a seal that cannot be valid (`time_ms` 0) stop the signing step
/// with the signer at zero calls. The positive control signs.
#[test]
fn what_can_be_judged_before_a_signature_is_judged_before_the_signer() {
    let p = profile();
    let repo = repo_for(&p);
    let inputs = inputs_of(&p);
    let first = first_record();
    let device = SigningDevice::of(&first, &device_cfg(), &inputs).expect("device");
    let dir = tmp("presign");
    let signable = agreed(&repo, "A", None, &dir.0, &spec(&p)).expect("agreed");
    let keys = (&epk(REL), &epk(MNT));
    let mut calls = 0;
    sign_release(&signable, &device, &first, &inputs, keys, 1, &mut signer(&mut calls)).expect("the positive control");
    assert_eq!(calls, 2);
    calls = 0;
    let need = TableNeed::try_new("notes", 1, 1, vec!["zz-missing".to_owned()], Vec::new(), Vec::new()).expect("need");
    let strict = TrustedInputs { profile: p.clone(), manifest: RequiredManifest::try_new(vec![need], Vec::new()).expect("manifest") };
    sign_release(&signable, &device, &first, &strict, keys, 1, &mut signer(&mut calls)).expect_err("a required row is missing");
    let indexed = TrustedInputs { profile: p.clone(), manifest: RequiredManifest::try_new(Vec::new(), vec![cretula::frozen::verified::IndexNeed::try_new("no-such-index").expect("index")]).expect("manifest") };
    sign_release(&signable, &device, &first, &indexed, keys, 1, &mut signer(&mut calls)).expect_err("a required index is missing");
    sign_release(&signable, &device, &first, &inputs, keys, 0, &mut signer(&mut calls)).expect_err("a seal whose time is 0");
    assert_eq!(calls, 0, "no signer call for anything that was knowable before it");
}

/// A flow built on a baseline that
/// another flow's confirmed delivery has since passed is refused under the
/// floor's lock, and what it would have done does not run.
#[test]
fn a_baseline_a_delivery_has_passed_is_refused_under_the_lock() {
    let p = profile();
    let repo = repo_for(&p);
    let dir = tmp("stale");
    let mut fl = fleet(&p);
    let (rec_a, _, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fl);
    let target = oid(&repo, "A");
    let first = first_record();
    let ran = std::cell::Cell::new(0);
    assert_eq!(with_baseline(&fl.floor, &first, &target, || { ran.set(ran.get() + 1); 7 }).expect("the baseline stands"), 7);
    let mut lock = fl.floor.file_name().expect("name").to_os_string();
    lock.push(".lock");
    let lock = fl.floor.with_file_name(lock);
    assert!(!lock.exists(), "the lock went");
    fs::write(&lock, b"pid 1\n").expect("a lock another flow holds");
    assert!(matches!(with_baseline(&fl.floor, &first, &target, || ran.set(99)), Err(Error::Busy { .. })));
    fs::remove_file(&lock).expect("free the lock");
    record_delivery(&fl.floor, &rec_a).expect("another flow confirms the delivery of A");
    let err = with_baseline(&fl.floor, &first, &target, || ran.set(100)).expect_err("a baseline the delivery has passed");
    assert!(matches!(err, Error::Invalid { .. } | Error::Tampered { .. }), "{err}");
    assert_eq!(ran.get(), 1, "what the stale flow would have done did not run");
    assert!(!lock.exists(), "the lock went");
    with_baseline(&fl.floor, &rec_a, &target, || ran.set(2)).expect("the delivered record's own baseline stands");
    assert_eq!(ran.get(), 2);
}

fn vtrl(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = b"VTRL".to_vec();
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(total).expect("total").to_le_bytes());
    for (kind, bytes) in [(1u16, release), (2u16, snapshot)] {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&u32::try_from(bytes.len()).expect("len").to_le_bytes());
        out.extend_from_slice(bytes);
    }
    let crc = cretula::crc32c::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn with_scope(seal: &[u8], scope: &str) -> Vec<u8> {
    let Value::Map(mut pairs) = ce::decode(seal).expect("a seal") else { panic!("a seal is a map") };
    assert_eq!(pairs[0].0, "scope");
    pairs[0].1 = Value::Str(scope.to_owned());
    ce::encode(&Value::Map(pairs)).expect("encodes")
}

/// A seal of a scope
/// outside the table is `Unsupported`, at the sealing step and at the
/// receiving step, while a known scope in the wrong place stays a tampered
/// seal.
#[test]
fn a_seal_scope_outside_the_table_is_unsupported() {
    let p = profile();
    let repo = repo_for(&p);
    let inputs = inputs_of(&p);
    let first = first_record();
    let device = SigningDevice::of(&first, &device_cfg(), &inputs).expect("device");
    let dir = tmp("scope");
    let signable = agreed(&repo, "A", None, &dir.0, &spec(&p)).expect("agreed");
    let (release, snapshot) = sign_release(&signable, &device, &first, &inputs, (&epk(REL), &epk(MNT)), 1, &mut signer(&mut 0)).expect("signed");
    let issued = issue_release(&signable, &device, &first, &inputs, &release, &snapshot).expect("issued");
    let (release_bytes, snapshot_bytes) = (seal_bytes(&release).expect("release"), seal_bytes(&snapshot).expect("snapshot"));
    assert_eq!(vtrl(&release_bytes, &snapshot_bytes), issued.trailer(), "the test's trailer is the engine's");
    let unsupported = |err: Error| assert!(matches!(err, Error::Unsupported { .. }), "{err}");
    // The receiving step: a trailer whose seal has a scope nobody knows.
    let dir2 = tmp("scope-b");
    let own = agreed(&repo, "A", None, &dir2.0, &spec(&p)).expect("the receiver's own agreement");
    for (label, rel, snap) in [
        ("release", with_scope(&release_bytes, "other"), snapshot_bytes.clone()),
        ("snapshot", release_bytes.clone(), with_scope(&snapshot_bytes, "other")),
    ] {
        let err = receive_release(&own, &device, &first, &inputs, &vtrl(&rel, &snap), issued.trust()).expect_err(label);
        unsupported(err);
    }
    // A known scope in the other place is a tampered seal, as before.
    let err = receive_release(&own, &device, &first, &inputs, &vtrl(&snapshot_bytes, &release_bytes), issued.trust()).expect_err("scopes swapped");
    assert!(matches!(err, Error::Tampered { .. }), "{err}");
    // The sealing step.
    let dev = e6b_support::device();
    let trust = trust_of(&dev, &release);
    let issue = Issue { device: &dev, trust: &trust, inputs: &inputs };
    attach_seals(&signable, &release_bytes, &snapshot_bytes, &issue).expect("the positive control");
    unsupported(attach_seals(&signable, &with_scope(&release_bytes, "other"), &snapshot_bytes, &issue).expect_err("release scope"));
    unsupported(attach_seals(&signable, &release_bytes, &with_scope(&snapshot_bytes, "other"), &issue).expect_err("snapshot scope"));
}
