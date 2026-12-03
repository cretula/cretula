// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The anchor an app may keep as its protected highest anchor. The device
//! serves the `pack-state` it reads (`high_anchor`), but only an anchor a
//! directory sync confirmed under the update lock is durable
//! (`durable_anchor`): a rename whose sync failed, a file a restart reads
//! before any sync, or a directory that cannot sync never yields one.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use ci_common::{OWN, sig_over};
use cretula::Hash;
use cretula::evidence::AnchorStatement;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle};
use cretula::frozen_state::{Cut, Device, DeviceConfig, MemDir, STATE_NAME, StateFault};
use e6b_support::*;

fn s2() -> AnchorStatement {
    let prev = s1();
    let mut next = prev.clone();
    next.seq = 2;
    next.prev = Some(prev.id().expect("id"));
    next.sigs.clear();
    let msg = next.signing_message().expect("msg");
    next.sigs = vec![sig_over(OWN, &msg)];
    next
}

fn floor(dev: &Device) -> TrustFloor {
    let head = dev.path().last().expect("path");
    TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) }
}

/// A notice on the built-in path whose anchor head is statement 1 (`A`).
fn notice_a(dev: &Device) -> Vec<u8> {
    trust_for(dev.path(), &floor(dev))
}

/// A notice on the built-in path whose anchor head is statement 2 (`B`).
fn notice_b(dev: &Device) -> Vec<u8> {
    build_trust_bundle(&[s0(), s1(), s2()], dev.path(), &s0().id().expect("id"), &floor(dev))
        .unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index))
}

fn anchor_a() -> (u64, Hash) {
    (1, s1().id().expect("id"))
}

fn anchor_b() -> (u64, Hash) {
    (2, s2().id().expect("id"))
}

#[test]
fn only_a_synced_anchor_is_handed_out_as_durable() {
    let mut dev = device();
    let mut dir = MemDir::new();
    assert_eq!(dev.durable_anchor(), None);
    dev.apply_notice(&mut dir, notice_a(&dev)).expect("A");
    assert_eq!(dev.durable_anchor(), Some(anchor_a()), "an update whose sync held");
    let state_a = dir.get(STATE_NAME).expect("pack-state").to_vec();

    // B is renamed in place, but the directory sync fails.
    dir.arm(Cut::DirSync);
    let err = dev.apply_notice(&mut dir, notice_b(&dev)).expect_err("the directory sync fails");
    assert_eq!(err, StateFault::Injected(Cut::DirSync));
    assert_eq!(dev.high_anchor(), Some(anchor_b()), "the device serves what a restart reads now");
    assert_eq!(dev.durable_anchor(), Some(anchor_a()), "the durable anchor stays A");

    // A restart in the same boot of the machine, the sync still failing:
    // B is visible, nothing is confirmed, the app keeps A.
    let mut reopened = Device::boot(&dir, device_cfg());
    assert_eq!(reopened.high_anchor(), Some(anchor_b()));
    assert_eq!(reopened.durable_anchor(), None, "a file a restart reads is not durable by itself");
    dir.arm(Cut::DirSync);
    assert_eq!(reopened.confirm_durable(&mut dir).expect_err("the sync fails again"), StateFault::Injected(Cut::DirSync));
    assert_eq!(reopened.durable_anchor(), None);

    // A power loss undid the rename: only A is on disk. The app boots with
    // its protected anchor A as the floor and confirms A.
    let mut lost = dir.clone();
    lost.insert(STATE_NAME, state_a, 0);
    let cfg_a = DeviceConfig { anchor_floor: Some(anchor_a()), ..device_cfg() };
    let mut after_loss = Device::boot(&lost, cfg_a);
    assert_eq!(after_loss.confirm_durable(&mut lost).expect("synced"), Some(anchor_a()));
    assert_eq!(after_loss.durable_anchor(), Some(anchor_a()));

    // The sync holds at last: a restart confirms B.
    let mut synced = Device::boot(&dir, device_cfg());
    assert_eq!(synced.confirm_durable(&mut dir).expect("synced"), Some(anchor_b()));
    assert_eq!(synced.durable_anchor(), Some(anchor_b()));

    // So does the device that saw the failure, once a sync holds.
    assert_eq!(dev.confirm_durable(&mut dir).expect("synced"), Some(anchor_b()));
}

#[test]
fn a_directory_that_cannot_sync_never_confirms_an_anchor() {
    let mut dev = device();
    let mut dir = MemDir::new();
    dir.without_dir_sync();
    dev.apply_notice(&mut dir, notice_a(&dev)).expect("the update itself succeeds");
    assert_eq!(dev.high_anchor(), Some(anchor_a()));
    assert_eq!(dev.durable_anchor(), None, "no sync, no durable anchor");
    assert_eq!(dev.confirm_durable(&mut dir).expect("nothing to confirm"), None);
    let mut reopened = Device::boot(&dir, device_cfg());
    assert_eq!(reopened.confirm_durable(&mut dir).expect("nothing to confirm"), None);
    assert_eq!(reopened.durable_anchor(), None);
}

#[test]
fn a_directory_with_no_state_confirms_nothing() {
    let mut dev = device();
    let mut dir = MemDir::new();
    assert_eq!(dev.confirm_durable(&mut dir).expect("no pack-state"), None);
    assert_eq!(dev.durable_anchor(), None);
}
