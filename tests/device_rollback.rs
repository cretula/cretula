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

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use std::path::PathBuf;

use ci_common::{Line, Repo, insert_step};
use cretula::Hash;
use cretula::evidence::Seal;
use cretula::frozen_state::{Device, DeviceConfig, HoldKind, MemDir, STATE_NAME, StateFault};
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
