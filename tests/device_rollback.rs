// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Mythos 0.2 F-2 and F-6 on a device that installed two real releases, A
//! (seq 2) and B (seq 3), under one anchor:
//!
//! - an older `pack-state` written back, or none at all, does not take the
//!   device back to A when the app kept the release it reached
//!   ([`Device::durable_release`]) beside the anchor;
//! - a `pack-state` that is there and does not read is not a new device;
//! - after a commit, pack files the state no longer names and partial
//!   writes are gone.
//!
//! Attack round 0.2 (pack), ATK-1: a newer anchor alone does not lift the
//! kept release. A `pack-state` written back with a later public trust
//! file, or A installed with one after the state was lost, is refused; the
//! device goes back to A only when that anchor voids B (a withdrawal, or a
//! cut that voids B on the device's own path).

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use std::path::PathBuf;

use ci_common::{Line, OWN, Repo, epk, insert_step, sig_over};
use cretula::Hash;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle};
use cretula::evidence::{AnchorStatement, Revocation, Revoked, Role, Seal};
use cretula::frozen_state::{Device, DeviceConfig, HoldKind, MemDir, PackId, PackState, STATE_NAME, StateFault, encode};
use e6b_support::*;
use replay_common::T0;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let dir = std::env::temp_dir().join(format!("cretula-rollback-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmp");
    Tmp(dir)
}

fn repo() -> Repo {
    let mut line = Line::new(&root_with(&db_profile(&["w"], &[], &[])));
    line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
    line.push("B", "A", T0 + 20, &insert_step("ada", "b", 3));
    line.materialize()
}

fn holds(dev: &Device, seal: &Seal) -> bool {
    matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(seal))
}

fn holds_builtin(dev: &Device) -> bool {
    matches!(dev.hold().kind, HoldKind::Builtin)
}

/// The two releases, as the fleet's device installed them, and what the
/// app keeps after B: the device and its directory, A's state file, A's
/// pack and trust file, and the two floors.
struct Two {
    fleet: Fleet,
    state_a: Vec<u8>,
    rel_a: Seal,
    file_a: Vec<u8>,
    trust_a: Vec<u8>,
    rel_b: Seal,
    kept: DeviceConfig,
    _dir: Tmp,
}

fn two(tag: &str) -> Two {
    let p = db_profile(&["w"], &[], &[]);
    let repo = repo();
    let dir = tmp(tag);
    let mut fleet = fleet(&p);
    let (rec_a, rel_a, file_a) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fleet);
    // The trust file issued with A: the path before it is the built-in seal.
    let trust_a = trust_of(&device(), &rel_a);
    let state_a = fleet.mem.get(STATE_NAME).expect("state after A").to_vec();
    let (_, rel_b, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fleet);
    assert!(holds(&fleet.dev, &rel_b));
    let kept = DeviceConfig { anchor_floor: fleet.dev.durable_anchor(), release_floor: fleet.dev.durable_release(), ..device_cfg() };
    assert_eq!(kept.release_floor, Some((rel_b.seq, sid(&rel_b))), "the release the app keeps is B");
    Two { fleet, state_a, rel_a, file_a, trust_a, rel_b, kept, _dir: dir }
}

/// The current state boots as it was, with both floors.
#[test]
fn the_current_state_boots_under_the_kept_floors() {
    let t = two("current");
    let booted = Device::boot(&t.fleet.mem, t.kept.clone());
    assert!(holds(&booted, &t.rel_b));
    assert!(!booted.resume_blocked());
}

/// A's `pack-state` written back after B, A's pack still on the disk: not
/// served, and the device says so.
#[test]
fn an_older_pack_state_written_back_is_not_served() {
    let t = two("older");
    let mut old = t.fleet.mem.clone();
    old.insert(STATE_NAME, t.state_a.clone(), 0);
    let booted = Device::boot(&old, t.kept.clone());
    assert!(!holds(&booted, &t.rel_a), "the device went back to A");
    assert!(holds_builtin(&booted));
    assert!(booted.resume_blocked() && booted.needs_refetch());
}

/// No `pack-state` at all while the app keeps B: served as built-in and
/// flagged, and A with its own trust file does not install.
#[test]
fn a_lost_pack_state_does_not_reopen_an_older_release() {
    let t = two("lost");
    let mut empty = MemDir::new();
    let mut booted = Device::boot(&empty, t.kept.clone());
    assert!(holds_builtin(&booted));
    assert!(booted.resume_blocked(), "a device that reached B and lost its state is not a new device");
    let inputs = inputs_of(&db_profile(&["w"], &[], &[]));
    let got = booted.install_bytes(&mut empty, t.file_a.clone(), t.trust_a.clone(), &inputs);
    assert_eq!(got.err(), Some(StateFault::Release("release-floor")));
    assert!(!holds(&booted, &t.rel_a));
}

/// A `pack-state` that is there and does not read is not a new device,
/// with or without a kept release.
#[test]
fn an_unreadable_pack_state_is_not_a_new_device() {
    let t = two("unreadable");
    let mut bad = t.fleet.mem.clone();
    bad.make_unreadable(STATE_NAME);
    for cfg in [t.kept.clone(), device_cfg()] {
        let booted = Device::boot(&bad, cfg);
        assert!(holds_builtin(&booted));
        assert!(booted.resume_blocked(), "an unreadable state booted as a new device");
    }
}

/// A device with no release kept past the built-in one is a new device
/// when there is no `pack-state`.
#[test]
fn a_new_device_is_not_flagged() {
    let builtin = builtin_seal();
    let cfg = DeviceConfig { release_floor: Some((builtin.seq, sid(&builtin))), ..device_cfg() };
    let booted = Device::boot(&MemDir::new(), cfg);
    assert!(holds_builtin(&booted));
    assert!(!booted.resume_blocked());
    assert!(!Device::boot(&MemDir::new(), device_cfg()).resume_blocked());
}

/// After B commits, the pack files the state names (B current, A backup)
/// stay; an orphan pack file and a partial write are gone.
#[test]
fn a_commit_sweeps_files_the_state_does_not_name() {
    let p = db_profile(&["w"], &[], &[]);
    let repo = repo();
    let dir = tmp("sweep");
    let mut fleet = fleet(&p);
    let (rec_a, rel_a, _) = released(&repo, "A", None, &dir.0, &spec(&p), &mut fleet);
    let orphan = format!("{}-{}", Hash([0x11; 32]).to_hex(), Hash([0x22; 32]).to_hex());
    let partial = format!("{orphan}.part");
    fleet.mem.insert(&orphan, b"an older pack".to_vec(), 0);
    fleet.mem.insert(&partial, b"half a pack".to_vec(), 0);
    let (_, rel_b, _) = released(&repo, "B", Some(&rec_a), &dir.0, &spec(&p), &mut fleet);
    assert!(fleet.mem.get(&orphan).is_none(), "the orphan pack file stayed");
    assert!(fleet.mem.get(&partial).is_none(), "the partial write stayed");
    for rel in [&rel_a, &rel_b] {
        let name = format!("{}-{}", rel.root.to_hex(), sid(rel).to_hex());
        assert!(fleet.mem.get(&name).is_some(), "a pack the state names was deleted");
    }
}

/// Anchor statement 2 after `s1`, changed by `edit` before the owner signs
/// it. Unchanged, it is a routine statement: nothing withdrawn, no key
/// changed. Public material: every later trust file carries it.
fn s2_with(edit: impl FnOnce(&mut AnchorStatement)) -> AnchorStatement {
    let prev = s1();
    let mut next = prev.clone();
    next.seq = 2;
    next.prev = Some(prev.id().expect("id"));
    edit(&mut next);
    next.sigs.clear();
    let msg = next.signing_message().expect("msg");
    next.sigs = vec![sig_over(OWN, &msg)];
    next
}

fn trust_under(s2: &AnchorStatement, seals: &[Seal]) -> Vec<u8> {
    build_trust_bundle(&[s0(), s1(), s2.clone()], seals, &s0().id().expect("id"), &TrustFloor::default())
        .unwrap_or_else(|e| panic!("bundle {} at {}", e.fault.code(), e.index))
}

/// A's `pack-state` (path `[built-in, A]`, A current) written back with
/// `trust`, a trust file under `s2`, on the directory of `t`.
fn a_state_under(t: &Two, s2: &AnchorStatement, trust: Vec<u8>) -> MemDir {
    let state = PackState {
        high_anchor: (2, s2.id().expect("id")),
        trust,
        path: vec![builtin_seal(), t.rel_a.clone()],
        current: Some(PackId { pack_hash: t.rel_a.root, byte_len: t.file_a.len() as u64, seq: t.rel_a.seq, seal_id: sid(&t.rel_a) }),
        backup: None,
    };
    let mut dir = t.fleet.mem.clone();
    dir.insert(STATE_NAME, encode(&state).expect("encode"), 0);
    dir
}

/// ATK-1, written back: A's state with a later routine anchor's public
/// trust file (one that holds B, and one that stops at A) is not served,
/// and the release the device hands back for the app to keep is not A.
#[test]
fn a_newer_anchor_does_not_lift_the_kept_release_on_a_written_back_state() {
    let t = two("newer-written");
    let s2 = s2_with(|_| {});
    for seals in [vec![builtin_seal(), t.rel_a.clone(), t.rel_b.clone()], vec![builtin_seal(), t.rel_a.clone()]] {
        let mut old = a_state_under(&t, &s2, trust_under(&s2, &seals));
        let mut booted = Device::boot(&old, t.kept.clone());
        assert!(!holds(&booted, &t.rel_a), "the device went back to A under the kept floors ({} seals)", seals.len());
        assert!(holds_builtin(&booted));
        assert!(booted.resume_blocked() && booted.needs_refetch());
        let _ = booted.confirm_durable(&mut old);
        assert_ne!(booted.durable_release(), Some((t.rel_a.seq, sid(&t.rel_a))), "the kept release was moved back to A");
    }
}

/// ATK-1, lost state: A with a later routine anchor's trust file does not
/// install while the app keeps B.
#[test]
fn a_newer_anchor_does_not_reopen_an_older_release_after_a_lost_state() {
    let t = two("newer-lost");
    let inputs = inputs_of(&db_profile(&["w"], &[], &[]));
    let s2 = s2_with(|_| {});
    for seals in [vec![builtin_seal(), t.rel_a.clone()], vec![builtin_seal(), t.rel_a.clone(), t.rel_b.clone()]] {
        let mut empty = MemDir::new();
        let mut booted = Device::boot(&empty, t.kept.clone());
        assert!(booted.resume_blocked());
        let got = booted.install_bytes(&mut empty, t.file_a.clone(), trust_under(&s2, &seals), &inputs);
        assert_eq!(got.err(), Some(StateFault::Release("release-floor")), "an older release installed past the kept floor ({} seals)", seals.len());
        assert!(!holds(&booted, &t.rel_a));
        assert_eq!(booted.durable_release(), None);
    }
}

/// The other side of ATK-1: a newer anchor that withdraws B takes the
/// device back to A, from a written-back state and by an install after the
/// state was lost, and the release handed back to keep is then A.
#[test]
fn a_newer_anchor_that_withdraws_the_kept_release_lets_the_device_back_to_a() {
    let t = two("withdrawn");
    let s2 = s2_with(|next| next.withdrawn = vec![(t.rel_b.seq, sid(&t.rel_b))]);
    let trust = trust_under(&s2, &[builtin_seal(), t.rel_a.clone(), t.rel_b.clone()]);
    let a = Some((t.rel_a.seq, sid(&t.rel_a)));

    let mut old = a_state_under(&t, &s2, trust.clone());
    let mut booted = Device::boot(&old, t.kept.clone());
    assert!(holds(&booted, &t.rel_a), "a device whose kept release is withdrawn does not go back to A");
    assert!(!booted.resume_blocked());
    assert!(booted.confirm_durable(&mut old).expect("confirm").is_some());
    assert_eq!(booted.durable_release(), a);

    let mut empty = MemDir::new();
    let mut lost = Device::boot(&empty, t.kept.clone());
    let inputs = inputs_of(&db_profile(&["w"], &[], &[]));
    let got = lost.install_bytes(&mut empty, t.file_a.clone(), trust, &inputs);
    assert_eq!(got, Ok(cretula::frozen_state::Service::Serving));
    assert!(holds(&lost, &t.rel_a));
    assert_eq!(lost.durable_release(), a);
}

/// The other side of ATK-1: a newer anchor that retires the release key
/// with a cut at A voids B on the device's own path; the device booted
/// with the kept floors moves back to A and hands A back to keep, and a
/// restart before the app kept the new floors still serves A.
#[test]
fn a_cut_that_voids_the_kept_release_on_the_device_path_moves_it_back_to_a() {
    let t = two("cut");
    let a = Some((t.rel_a.seq, sid(&t.rel_a)));
    let s2 = s2_with(|next| {
        next.release_keys = Vec::new();
        next.revoked = vec![Revoked { key: epk(REL), role: Role::Release, kind: Revocation::Retired, cut: a }];
    });
    let mut mem = t.fleet.mem.clone();
    let mut dev = Device::boot(&mem, t.kept.clone());
    assert!(holds(&dev, &t.rel_b));
    let notice = dev.apply_notice(&mut mem, trust_under(&s2, &[builtin_seal(), t.rel_a.clone()]));
    assert_eq!(notice, Ok(cretula::frozen_state::Service::Serving));
    assert!(holds(&dev, &t.rel_a), "the device did not fall back to A");
    assert!(!dev.resume_blocked());
    assert_eq!(dev.durable_release(), a);

    let restarted = Device::boot(&mem, t.kept.clone());
    assert!(holds(&restarted, &t.rel_a), "a restart under the old floors did not serve A");
    assert!(!restarted.resume_blocked());
    let kept = DeviceConfig { anchor_floor: dev.durable_anchor(), release_floor: dev.durable_release(), ..device_cfg() };
    assert!(holds(&Device::boot(&mem, kept), &t.rel_a));
}
