// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The production install entry `frozen::install::DeviceDir` on a real
//! directory. A real pack (replayed from Git, agreed by two builds, sealed
//! by the engine-built seals) is installed from bytes; a refused pack or
//! trust file leaves every file as it was; a withdrawal notice moves the
//! device off the pack; a reopen checks the stored pack's whole body again
//! and confirms the durable anchor under the lock; one update lock serves
//! every instance on the directory, and an instance holding an older state
//! cannot move the committed state back; a same-name file is kept only when
//! it is the very bytes.

#![cfg(feature = "install")]

mod ci_common;
mod e4_common;
mod e6b_support;
mod replay_common;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use ci_common::{Line, OWN, Repo, insert_step, sig_over};
use cretula::evidence::Seal;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle};
use cretula::frozen::install::{DeviceDir, LOCK_NAME};
use cretula::frozen::pack::Candidate;
use cretula::frozen::verified::{PrefixNeed, RequiredManifest, TableNeed, TrustedInputs};
use cretula::frozen_profile::ReleaseProfile;
use cretula::frozen_state::{Device, HoldKind, STATE_NAME, Service, StateFault};
use e6b_support::*;
use replay_common::T0;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let dir = std::env::temp_dir().join(format!("device-dir-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("tmp");
    Tmp(dir)
}

fn inputs(profile: &ReleaseProfile) -> TrustedInputs {
    let prefixes = vec![PrefixNeed::try_new("b", 3).expect("prefix")];
    let need = TableNeed::try_new("notes", 1, 1, vec!["b00000".to_owned()], prefixes, text(&["w"])).expect("table need");
    TrustedInputs { profile: profile.clone(), manifest: RequiredManifest::try_new(vec![need], Vec::new()).expect("manifest") }
}

struct Fixture {
    profile: ReleaseProfile,
    file: Vec<u8>,
    rel: Seal,
    _build: Tmp,
}

fn fixture(tag: &str) -> Fixture {
    let profile = db_profile(&["w"], &[], &[]);
    let mut line = Line::new(&root_with(&profile));
    line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
    let repo: Repo = line.materialize();
    let build = tmp(&format!("{tag}-build"));
    let signed = agreed(&repo, "B", None, &build.0, &spec(&profile)).expect("agreed");
    let (rel, file) = seal_pack(&signed, &device(), &inputs(&profile)).expect("sealed");
    Fixture { profile, file, rel, _build: build }
}

fn open(root: &Path, fx: &Fixture) -> DeviceDir {
    DeviceDir::open(root, device_cfg(), inputs(&fx.profile)).expect("opens")
}

/// Every file of the directory but the lock, by name.
fn files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(root)
        .expect("ls")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8 name"))
        .filter(|name| name != LOCK_NAME)
        .map(|name| {
            let bytes = fs::read(root.join(&name)).expect("read");
            (name, bytes)
        })
        .collect()
}

fn holds(dev: &Device, rel: &Seal) -> bool {
    matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(rel))
}

fn holds_builtin(dev: &Device) -> bool {
    matches!(dev.hold().kind, HoldKind::Builtin)
}

fn pack_name(fx: &Fixture) -> String {
    let pack_hash = Candidate::open(&fx.file).expect("opens").pack_hash();
    format!("{}-{}", pack_hash.to_hex(), sid(&fx.rel).to_hex())
}

#[test]
fn installs_from_bytes_and_a_reopen_checks_the_whole_body_again() {
    let fx = fixture("ok");
    let root = tmp("ok-dir");
    let mut dir = open(&root.0, &fx);
    assert!(holds_builtin(dir.device()));
    let trust = trust_of(dir.device(), &fx.rel);
    assert_eq!(dir.install_bytes(fx.file.clone(), trust).expect("installs"), Service::Serving);
    assert!(holds(dir.device(), &fx.rel));
    let high = dir.device().high_anchor().expect("a high anchor after Ok");
    if dir.syncs_dir() {
        assert_eq!(dir.device().durable_anchor(), Some(high), "an update whose sync held is durable");
    } else {
        assert_eq!(dir.device().durable_anchor(), None, "a platform that cannot sync confirms nothing");
    }
    let on_disk = files(&root.0);
    assert_eq!(on_disk.get(&pack_name(&fx)).map(Vec::as_slice), Some(fx.file.as_slice()), "the pack under its own name");
    assert!(on_disk.contains_key(STATE_NAME));
    assert_eq!(on_disk.len(), 2, "pack-state and the pack, nothing else: {:?}", on_disk.keys());

    // Reopen: the same pack, its body checked again.
    let again = open(&root.0, &fx);
    assert!(holds(again.device(), &fx.rel));
    assert!(again.device().damaged_slots().is_empty());
    assert_eq!(again.device().high_anchor(), Some(high));
    let confirmed = if again.syncs_dir() { Some(high) } else { None };
    assert_eq!(again.device().durable_anchor(), confirmed, "the open confirms under the lock");
    drop(again);

    // A body changed on disk, same length: the reopen does not serve it.
    let path = root.0.join(pack_name(&fx));
    let mut bytes = fs::read(&path).expect("pack");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    fs::write(&path, &bytes).expect("damage");
    let damaged = open(&root.0, &fx);
    assert!(!holds(damaged.device(), &fx.rel), "a damaged body is not served");
    assert!(holds_builtin(damaged.device()));
    assert!(!damaged.device().damaged_slots().is_empty());
    assert!(damaged.device().needs_refetch());
}

#[test]
fn refusals_leave_every_file_as_it_was() {
    let fx = fixture("refuse");
    let root = tmp("refuse-dir");
    let mut dir = open(&root.0, &fx);

    // Before anything is installed: a trust file that is not one.
    let err = dir.install_bytes(fx.file.clone(), b"not a trust file".to_vec()).expect_err("garbage trust");
    assert!(!matches!(err, StateFault::Verify(_)), "{}", err.code());
    assert!(files(&root.0).is_empty(), "nothing was written");

    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    let before = files(&root.0);

    // A pack the trust file admits whose self-test fails.
    let flipped = flip_selftest(&fx.file);
    let body_len = u32::from_le_bytes(flipped[92..96].try_into().expect("body_len")) as usize;
    let snapshot = Candidate::open(&fx.file).expect("opens").snapshot_seal().to_vec();
    let (bad_rel, bad) = reseal(&flipped[..body_len], &builtin_seal(), &snapshot);
    let fresh_root = tmp("refuse-fresh");
    let mut fresh = open(&fresh_root.0, &fx);
    let err = fresh.install_bytes(bad, trust_of(fresh.device(), &bad_rel)).expect_err("self-test");
    assert_eq!(err, StateFault::Verify("selftest"));
    assert!(files(&fresh_root.0).is_empty(), "a pack the engine refuses writes nothing");
    assert!(holds_builtin(fresh.device()));
    // The broken body as the next release of the installed directory.
    let (next_rel, next_bad) = reseal(&flipped[..body_len], &fx.rel, &snapshot);
    dir.install_bytes(next_bad, trust_of(dir.device(), &next_rel)).expect_err("refused on the installed device");
    assert_eq!(files(&root.0), before, "a refused pack changes no file");
    assert!(holds(dir.device(), &fx.rel));

    // A trust file that does not carry the pack.
    let other = release_seal(3, Some(sid(&fx.rel)), cretula::Hash([0x77; 32]));
    let err = dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &other)).expect_err("another release");
    assert!(!matches!(err, StateFault::Verify(_)), "{}", err.code());
    assert_eq!(files(&root.0), before, "a refused trust file changes no file");
    assert!(holds(dir.device(), &fx.rel));
    assert!(holds(open(&root.0, &fx).device(), &fx.rel), "a reopen still finds the installed pack");
}

#[test]
fn a_withdrawal_notice_moves_the_device_off_the_pack() {
    let fx = fixture("withdraw");
    let root = tmp("withdraw-dir");
    let mut dir = open(&root.0, &fx);
    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    let (notice, _) = next_anchor(dir.device(), vec![(fx.rel.seq, sid(&fx.rel))]);
    let before = files(&root.0);
    dir.apply_notice(notice).expect("the notice applies");
    assert!(!holds(dir.device(), &fx.rel), "a withdrawn pack is not served");
    assert!(holds_builtin(dir.device()));
    assert_eq!(dir.device().path().len(), 2, "a withdrawal does not shorten the path");
    assert_ne!(files(&root.0).get(STATE_NAME), before.get(STATE_NAME), "pack-state moved");
    let reopened = open(&root.0, &fx);
    assert!(holds_builtin(reopened.device()), "a reopen keeps the withdrawal");
    assert!(!holds(reopened.device(), &fx.rel));
}

#[test]
fn every_instance_on_the_directory_takes_the_one_update_lock() {
    let fx = fixture("lock");
    let root = tmp("lock-dir");
    let mut first = open(&root.0, &fx);
    let mut second = open(&root.0, &fx);
    // Another instance holds the update lock (its own handle on the lock file).
    let held = File::options().create(true).truncate(false).write(true).open(root.0.join(LOCK_NAME)).expect("lock file");
    held.try_lock().expect("the other instance takes the lock");
    let trust = trust_of(first.device(), &fx.rel);
    assert_eq!(first.install_bytes(fx.file.clone(), trust.clone()).expect_err("locked"), StateFault::Locked);
    assert_eq!(second.apply_notice(trust.clone()).expect_err("locked"), StateFault::Locked);
    assert!(files(&root.0).is_empty(), "a locked update writes nothing");
    assert!(holds_builtin(first.device()));
    held.unlock().expect("release");
    drop(held);

    // Both instances opened on the same old state (the built-in pack). The
    // second keeps the inputs made from that state.
    let stale_notice = trust_for(second.device().path(), &floor_of(second.device()));
    first.install_bytes(fx.file.clone(), trust.clone()).expect("installs once the lock is free");
    let (advance, anchor) = next_anchor(first.device(), Vec::new());
    first.apply_notice(advance).expect("the first instance moves the anchor on");
    assert_eq!(first.device().high_anchor(), Some(anchor));
    let committed = files(&root.0);

    // The second instance updates from its old state. Its update reads the
    // disk under the lock: a refusal changes no file, and whatever it
    // answers, the committed pack, anchor, and selection stay.
    let check = |what: &str, refused: bool, before: &BTreeMap<String, Vec<u8>>| {
        if refused {
            assert_eq!(&files(&root.0), before, "{what}: a refused stale update changes no file");
        }
        assert_eq!(files(&root.0).get(&pack_name(&fx)), committed.get(&pack_name(&fx)), "{what}");
        let reopened = open(&root.0, &fx);
        assert_eq!(reopened.device().high_anchor(), Some(anchor), "{what}: the anchor does not go back");
        assert!(holds(reopened.device(), &fx.rel), "{what}: the selected pack stays");
        if reopened.syncs_dir() {
            assert_eq!(reopened.device().durable_anchor(), Some(anchor), "{what}");
        }
    };
    let refused = second.apply_notice(stale_notice).is_err();
    check("notice", refused, &committed);
    let before = files(&root.0);
    let refused = second.install_bytes(fx.file.clone(), trust).is_err();
    check("install", refused, &before);
}

fn floor_of(dev: &Device) -> TrustFloor {
    let head = dev.path().last().expect("head");
    TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) }
}

/// A notice on `dev`'s path whose anchor head is statement 2, withdrawing
/// `withdrawn`, and that anchor.
fn next_anchor(dev: &Device, withdrawn: Vec<(u64, cretula::Hash)>) -> (Vec<u8>, (u64, cretula::Hash)) {
    let prev = s1();
    let mut next = prev.clone();
    next.seq = 2;
    next.prev = Some(prev.id().expect("id"));
    next.withdrawn = withdrawn;
    next.sigs.clear();
    let msg = next.signing_message().expect("msg");
    next.sigs = vec![sig_over(OWN, &msg)];
    let anchor = (2, next.id().expect("id"));
    let notice = build_trust_bundle(&[s0(), s1(), next], dev.path(), &s0().id().expect("id"), &floor_of(dev))
        .unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index));
    (notice, anchor)
}

#[cfg(unix)]
#[test]
fn a_same_name_file_is_kept_only_when_it_is_the_very_bytes() {
    use std::os::unix::fs::MetadataExt;

    let fx = fixture("same-name");
    let name = pack_name(&fx);

    // The very bytes already there (an earlier install cut before its
    // rename): kept, the same file.
    let root = tmp("same-name-dir");
    fs::write(root.0.join(&name), &fx.file).expect("plant");
    let ino = fs::metadata(root.0.join(&name)).expect("meta").ino();
    let mut dir = open(&root.0, &fx);
    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    assert!(holds(dir.device(), &fx.rel));
    assert_eq!(fs::metadata(root.0.join(&name)).expect("meta").ino(), ino, "the very bytes are kept in place");

    // Other bytes under the name (one byte off, same length): replaced.
    let other = tmp("same-name-other");
    let mut wrong = fx.file.clone();
    let mid = wrong.len() / 2;
    wrong[mid] ^= 0x01;
    fs::write(other.0.join(&name), &wrong).expect("plant");
    let mut dir = open(&other.0, &fx);
    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    assert_eq!(fs::read(other.0.join(&name)).expect("pack"), fx.file, "replaced by the verified bytes");
    assert!(holds(open(&other.0, &fx).device(), &fx.rel));
}

/// Attack round 0.2 (pack), ATK-3: a named pipe put at `pack-state` does
/// not hold the open (the app's boot), which returns at once with the
/// built-in pack and says the state did not read.
#[cfg(unix)]
#[test]
fn a_named_pipe_as_pack_state_does_not_hold_the_boot() {
    use std::sync::mpsc;
    use std::time::Duration;

    let root = tmp("fifo");
    let state = root.0.join(STATE_NAME);
    assert!(std::process::Command::new("mkfifo").arg(&state).status().expect("mkfifo").success());
    let (tx, rx) = mpsc::channel();
    let dir = root.0.clone();
    std::thread::spawn(move || {
        let got = DeviceDir::open(dir, device_cfg(), inputs(&db_profile(&["w"], &[], &[])));
        let _ = tx.send(got.map(|d| (holds_builtin(d.device()), d.device().resume_blocked())).map_err(|e| e.code()));
    });
    let first = rx.recv_timeout(Duration::from_secs(5));
    if first.is_err() {
        // Let the reader go so the test process can end.
        let _ = fs::OpenOptions::new().write(true).open(&state);
    }
    assert_eq!(first, Ok(Ok((true, true))), "the boot waited on a named pipe");
}

/// Attack round 0.2 (pack), ATK-3: `pack-state` as a symbolic link to a
/// state that verifies is not followed: the open serves the built-in pack
/// and says the state did not read.
#[cfg(unix)]
#[test]
fn a_symbolic_link_as_pack_state_is_not_followed() {
    let fx = fixture("link");
    let root = tmp("link-dir");
    let mut dir = open(&root.0, &fx);
    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    drop(dir);
    let away = tmp("link-away");
    let target = away.0.join("state");
    fs::rename(root.0.join(STATE_NAME), &target).expect("move the state");
    std::os::unix::fs::symlink(&target, root.0.join(STATE_NAME)).expect("link");
    let linked = open(&root.0, &fx);
    assert!(!holds(linked.device(), &fx.rel), "the link was followed");
    assert!(holds_builtin(linked.device()));
    assert!(linked.device().resume_blocked());
}

/// Attack round 0.2 (pack), the write side of ATK-3: a named pipe at
/// `pack-state.tmp` does not hold an install, and a symbolic link there is
/// not written through: the install replaces the entry and succeeds.
#[cfg(unix)]
#[test]
fn a_named_pipe_or_link_at_the_state_temp_does_not_hold_or_redirect_an_install() {
    use cretula::frozen_state::STATE_TEMP;
    use std::sync::mpsc;
    use std::time::Duration;

    let root = tmp("temp-fifo-dir");
    let temp = root.0.join(STATE_TEMP);
    assert!(std::process::Command::new("mkfifo").arg(&temp).status().expect("mkfifo").success());
    let (tx, rx) = mpsc::channel();
    let dir_path = root.0.clone();
    std::thread::spawn(move || {
        let fx = fixture("temp-fifo");
        let mut dir = open(&dir_path, &fx);
        let got = dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).map(|_| holds(dir.device(), &fx.rel)).map_err(|e| e.code().to_owned());
        let _ = tx.send(got);
    });
    let first = rx.recv_timeout(Duration::from_secs(60));
    if first.is_err() {
        // Let the writer go so the test process can end.
        let _ = fs::OpenOptions::new().read(true).open(&temp);
    }
    assert_eq!(first, Ok(Ok(true)), "the install waited on a named pipe at the state temp");

    let fx = fixture("temp-link");
    let away = tmp("temp-link-away");
    let target = away.0.join("elsewhere");
    fs::write(&target, b"someone's file").expect("plant");
    let other = tmp("temp-link-dir");
    std::os::unix::fs::symlink(&target, other.0.join(STATE_TEMP)).expect("link");
    let mut dir = open(&other.0, &fx);
    dir.install_bytes(fx.file.clone(), trust_of(dir.device(), &fx.rel)).expect("installs");
    assert!(holds(dir.device(), &fx.rel));
    assert_eq!(fs::read(&target).expect("target"), b"someone's file", "the install wrote through the link");
}

/// Runs `swap` on the directory after the app opened it, then one install,
/// and returns what the install said, or `None` when it did not return
/// within 20 s (`unblock` then lets it go).
#[cfg(unix)]
fn install_after_swap(tag: &str, swap: impl FnOnce(&Path) + Send + 'static, unblock: impl FnOnce(&Path)) -> Option<Result<bool, String>> {
    use std::sync::mpsc;
    use std::time::Duration;

    let root = tmp(&format!("{tag}-dir"));
    let (tx, rx) = mpsc::channel();
    let dir_path = root.0.clone();
    let tag = tag.to_owned();
    std::thread::spawn(move || {
        let fx = fixture(&tag);
        let mut dir = open(&dir_path, &fx);
        let trust = trust_of(dir.device(), &fx.rel);
        swap(&dir_path);
        let _ = tx.send(None);
        let got = dir.install_bytes(fx.file.clone(), trust).map(|_| holds(dir.device(), &fx.rel)).map_err(|e| e.code().to_owned());
        let _ = tx.send(Some(got));
    });
    let swapped = rx.recv_timeout(Duration::from_secs(120)).expect("the fixture builds and the directory opens");
    assert!(swapped.is_none());
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(got) => got,
        Err(_) => {
            unblock(&root.0);
            let _ = rx.recv_timeout(Duration::from_secs(20));
            None
        }
    }
}

/// Mythos final F, N-3: a named pipe put at `pack-state.lock` after the app
/// opened the directory does not hold the next install: the lock is not
/// opened, and the install fails with `io-lock` at once.
#[cfg(unix)]
#[test]
fn a_named_pipe_at_the_update_lock_does_not_hold_an_install() {
    let got = install_after_swap(
        "lock-fifo",
        |root| {
            let lock = root.join(LOCK_NAME);
            let _ = fs::remove_file(&lock);
            assert!(std::process::Command::new("mkfifo").arg(&lock).status().expect("mkfifo").success());
        },
        |root| {
            // A reader lets the writer's open return.
            let _ = fs::OpenOptions::new().read(true).open(root.join(LOCK_NAME));
        },
    );
    assert_eq!(got, Some(Err("io-lock".to_owned())), "the install waited on a named pipe at the update lock");
}

/// Mythos final F, N-3: a symbolic link put at `pack-state.lock` after the
/// app opened the directory is not followed: no file is made where it
/// points, and the install fails with `io-lock` instead of locking that file.
#[cfg(unix)]
#[test]
fn a_symbolic_link_at_the_update_lock_is_not_followed() {
    let away = tmp("lock-link-away");
    let target = away.0.join("made-by-install");
    let target_in = target.clone();
    let got = install_after_swap(
        "lock-link",
        move |root| {
            let lock = root.join(LOCK_NAME);
            let _ = fs::remove_file(&lock);
            std::os::unix::fs::symlink(&target_in, &lock).expect("link");
        },
        |_| {},
    );
    assert_eq!(got, Some(Err("io-lock".to_owned())));
    assert!(!target.exists(), "the install made a file where the link points");
}
