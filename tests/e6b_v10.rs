// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! synthetic integration. The formal write opens only under a
//! `PublishTicket` from a fresh root replay (the `formal` module); other
//! pack bytes here come from the E6a builder or from the same hand-built
//! VPK 1.1 frame the device tests already use. Nothing in this file is an
//! approved representative measurement.

#![cfg(feature = "build")]

#[cfg(feature = "store")]
mod ci_common;
mod e4_common;
#[cfg(feature = "store")]
mod replay_common;
#[cfg(feature = "store")]
mod e6b_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use cretula::Hash;
use cretula::build::{
    BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, build_pack, build_pack_report,
    write_formal_frame,
};
use cretula::ce::{self, Value};
use cretula::commit::State;
use cretula::crc32c::crc32c;
use cretula::error::Error;
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle, seal_bytes};
use cretula::evidence::{
    AnchorStatement, MAINTAINER, NAMESPACE, PublicKey, Revocation, Revoked, Role, Scope, Seal, Sig,
};
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck};
use cretula::frozen::trust;
use cretula::frozen_profile::{
    KeptRow, ProfileTree, ReleaseProfile, RowVis, TableProfile, same_release, screen_kept, under_cut,
};
use cretula::frozen_state::{
    Activation, Device, DeviceConfig, HoldKind, MemDir, PackId, Service, StateFault,
};
use cretula::hash::sha256::sha256;
use cretula::vtx;
use e4_common::{public_key, seed, sshsig_sign};

const LOAD: &str = include_str!("data/e6b_v10_load.vtx");
const NOTES: &str = include_str!("data/e6b_v10_notes.txt");

const LAYER1_PARTS: &[&str] = &[
    "body_hash",
    "anchor",
    "chain_seals",
    "trailer_seals",
    "structure",
    "crc",
    "utf8",
    "required",
    "selftest",
    "trust_verify_1",
    "trust_verify_2",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PairKind {
    TwoProcesses,
    TwoConstructions,
    SameProcessRerun,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReasonMode {
    Ci,
    Local,
}

fn layer1_complete(done: &[&str]) -> bool {
    // plant:layer1
    LAYER1_PARTS.iter().all(|part| done.contains(part))
}

fn may_enable(layer1: bool, layer2: bool) -> bool {
    // plant:layer2
    layer1 && layer2
}

fn report_records_size_measurement(lines: &[&str]) -> bool {
    // plant:size_measurement
    lines.iter().any(|line| line.contains("size-measurement"))
}

fn pair_is_two_builds(kind: PairKind) -> bool {
    // plant:rerun
    matches!(kind, PairKind::TwoProcesses | PairKind::TwoConstructions)
}

fn peak_covers_dual(packs: usize, witness: bool) -> bool {
    // plant:peak
    packs >= 2 && witness
}

fn may_treat_reasons_as_equivalent(left: ReasonMode, right: ReasonMode) -> bool {
    // plant:reason
    left == right
}

fn measurement_label(synthetic: bool, over_threshold: bool) -> &'static str {
    // plant:label
    if synthetic && over_threshold {
        "未過／合成／待驗"
    } else if synthetic {
        "合成／待驗"
    } else if over_threshold {
        "未過"
    } else {
        "達標"
    }
}

#[test]
fn crc_alone_is_not_layer1() {
    assert!(!layer1_complete(&["crc"]), "a CRC timer is not the first layer");
    assert!(layer1_complete(LAYER1_PARTS));
}

#[test]
fn missing_layer2_is_not_enabled() {
    assert!(!may_enable(true, false), "layer 1 without the source layer is not enabled");
    assert!(may_enable(true, true));
}

#[test]
fn a_report_without_the_size_measurement_is_incomplete() {
    assert!(!report_records_size_measurement(&["layer1 合成／待驗"]));
    assert!(report_records_size_measurement(&["size-measurement n=0 待驗"]));
}

#[test]
fn same_process_rerun_is_not_two_builds() {
    let once = canonical_pack().0;
    let cloned = once.clone();
    assert_eq!(once, cloned, "a clone matches and still is not a second build");
    assert!(!pair_is_two_builds(PairKind::SameProcessRerun));
    assert!(pair_is_two_builds(PairKind::TwoProcesses));
    assert!(pair_is_two_builds(PairKind::TwoConstructions));
}

#[test]
fn one_pack_is_not_a_dual_peak() {
    assert!(!peak_covers_dual(1, true));
    assert!(!peak_covers_dual(2, false));
    assert!(peak_covers_dual(2, true));
}

#[test]
fn ci_and_local_reasons_are_not_equivalent() {
    assert!(!may_treat_reasons_as_equivalent(ReasonMode::Ci, ReasonMode::Local));
    assert!(may_treat_reasons_as_equivalent(ReasonMode::Ci, ReasonMode::Ci));
}

#[test]
fn synthetic_timing_is_not_a_device_pass() {
    assert_eq!(measurement_label(true, false), "合成／待驗");
    assert_eq!(measurement_label(true, true), "未過／合成／待驗");
    assert_ne!(measurement_label(true, false), "達標");
    assert_ne!(measurement_label(true, true), "達標");
}

#[test]
fn fixture_is_marked_synthetic() {
    assert!(NOTES.contains("合成／待驗"));
    assert!(NOTES.contains("not an approved representative"));
    assert!(LOAD.contains("table=card"));
}

fn profile() -> FreezeProfile {
    let mut built = FreezeProfile::default();
    built.generation = 10;
    built.bundles = vec![BundleSpec {
        name: "card".to_owned(),
        keys: vec![BundleKey {
            key: "k".to_owned(),
            items: vec![BundlePick {
                table: "card".to_owned(),
                id: "k1".to_owned(),
                field: String::new(),
            }],
        }],
    }];
    built
}

fn pack_from_vtx_text(text: &str) -> (Vec<u8>, Hash) {
    let mut source = DumpSource::new();
    source.add_vtx("e6b_v10_load.vtx", text).expect("vtx");
    let (bytes, report) = build_pack_report(&source, &profile()).expect("build");
    assert_ne!(report.root, Hash::ZERO);
    (bytes, report.root)
}

fn pack_from_parsed_dump(text: &str) -> (Vec<u8>, Hash) {
    let dump = vtx::parse_loose(text).expect("parse");
    let mut source = DumpSource::new();
    source.add_dump(dump).expect("dump");
    let (bytes, report) = build_pack_report(&source, &profile()).expect("build");
    (bytes, report.root)
}

fn canonical_pack() -> (Vec<u8>, Hash) {
    pack_from_vtx_text(LOAD)
}

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn emit_side() {
    let Ok(path) = std::env::var("E6B_V10_EMIT") else {
        let (once, _) = canonical_pack();
        assert_eq!(once, once.clone());
        assert!(!pair_is_two_builds(PairKind::SameProcessRerun));
        return;
    };
    let (bytes, _) = canonical_pack();
    fs::write(&path, &bytes).expect("write body");
    fs::write(format!("{path}.pid"), std::process::id().to_string()).expect("write pid");
}

#[test]
fn two_independent_processes_write_the_same_bytes() {
    let exe = std::env::current_exe().expect("test binary");
    let dir = TmpDir(std::env::temp_dir().join(format!("e6b-v10-{}", std::process::id())));
    fs::create_dir_all(&dir.0).expect("tmpdir");
    let left = dir.0.join("a.bin");
    let right = dir.0.join("b.bin");
    for path in [&left, &right] {
        let out = Command::new(&exe)
            .arg("emit_side")
            .arg("--exact")
            .env("E6B_V10_EMIT", path)
            .output()
            .expect("spawn");
        assert!(
            out.status.success(),
            "child status {} stderr {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(path.is_file(), "child wrote nothing to {}", path.display());
    }
    let left_bytes = fs::read(&left).expect("read a");
    let right_bytes = fs::read(&right).expect("read b");
    assert_eq!(left_bytes, right_bytes);
    assert!(!left_bytes.is_empty());
    let left_pid = fs::read_to_string(format!("{}.pid", left.display())).expect("pid a");
    let right_pid = fs::read_to_string(format!("{}.pid", right.display())).expect("pid b");
    assert_ne!(left_pid.trim(), right_pid.trim(), "the two ends are one process");
    assert_ne!(left_pid.trim(), std::process::id().to_string());
    assert!(pair_is_two_builds(PairKind::TwoProcesses));
    let _ = &dir;
}

#[test]
fn two_independent_constructions_match() {
    let (via_vtx, root_a) = pack_from_vtx_text(LOAD);
    let (via_dump, root_b) = pack_from_parsed_dump(LOAD);
    assert_eq!(via_vtx, via_dump);
    assert_eq!(root_a, root_b);
    assert!(pair_is_two_builds(PairKind::TwoConstructions));
    assert!(
        !pair_is_two_builds(PairKind::SameProcessRerun),
        "a clone of one build is still not two builds"
    );
}

fn directory_entry(file: &[u8], kind: u16) -> Option<(usize, usize, usize)> {
    if file.len() < 96 {
        return None;
    }
    let count = u32::from_le_bytes(file[84..88].try_into().expect("count")) as usize;
    for index in 0..count {
        let at = 96 + index * 32;
        let found = u16::from_le_bytes(file[at..at + 2].try_into().expect("kind"));
        if found != kind {
            continue;
        }
        let off = u64::from_le_bytes(file[at + 8..at + 16].try_into().expect("off")) as usize;
        let len = u64::from_le_bytes(file[at + 16..at + 24].try_into().expect("len")) as usize;
        return Some((at, off, len));
    }
    None
}

fn flip_bundle_keep_crc_and_hash(file: &[u8]) -> Vec<u8> {
    let mut out = file.to_vec();
    let (at, off, len) = directory_entry(&out, 6).expect("bundle section");
    let payload = &out[off..off + len];
    assert!(payload.len() >= 16, "bundle header");
    let key_count = u32::from_le_bytes(payload[8..12].try_into().expect("keys")) as usize;
    let capacity = u32::from_le_bytes(payload[12..16].try_into().expect("slots")) as usize;
    assert!(key_count >= 1, "bundle has a key");
    let mut cursor = 16 + capacity * 4;
    let key_len = u32::from_le_bytes(payload[cursor..cursor + 4].try_into().expect("key len")) as usize;
    cursor += 4;
    assert!(key_len >= 1 && cursor < len, "bundle key");
    // Flip a key byte, not the count. The section still parses; the lookup changes.
    out[off + cursor] ^= 0x01;
    let crc = crc32c(&out[off..off + len]);
    out[at + 24..at + 28].copy_from_slice(&crc.to_le_bytes());
    let split = out.len() - 32;
    let digest = sha256(&out[..split]);
    out[split..].copy_from_slice(&digest);
    out
}

#[test]
fn flipped_accel_section_is_caught_after_crc_repair() {
    let (bytes, _) = canonical_pack();
    let opened = Frozen::from_bytes(&bytes, OpenCheck::Full).expect("open");
    opened.selftest().expect("selftest");
    let before = opened.bundle("card", "k").expect("bundle").expect("key").len();
    let flipped = flip_bundle_keep_crc_and_hash(&bytes);
    assert_ne!(flipped, bytes);
    let after = Frozen::from_bytes(&flipped, OpenCheck::Full).expect("repaired frame still opens");
    let selftest_failed = after.selftest().is_err();
    let answer_changed = after.bundle("card", "k").ok().and_then(|item| item.map(|bundle| bundle.len())) != Some(before);
    assert!(
        selftest_failed || answer_changed,
        "CRC and pack hash were repaired; the accelerator flip still passed"
    );
}

fn card_profile(cuts: &[&str]) -> ReleaseProfile {
    ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![TableProfile {
            name: "card".to_owned(),
            schema_version: 1,
            columns: vec!["label".to_owned()],
            cut_prefixes: cuts.iter().map(|item| (*item).to_owned()).collect(),
            cut_fields: Vec::new(),
        }],
    }
}

fn invalid_what(err: Error) -> String {
    match err {
        Error::Invalid { what } => what,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn flipped_cut_list_is_refused() {
    let trusted = card_profile(&["k2"]);
    let cut_flipped = card_profile(&["k1"]);
    assert!(under_cut(&trusted.tables[0].cut_prefixes, "k2"));
    assert!(!under_cut(&trusted.tables[0].cut_prefixes, "k1"));
    assert_eq!(
        invalid_what(same_release(&trusted, &cut_flipped).expect_err("cut")),
        "profile schema differs from the trusted profile"
    );
    let masked = KeptRow { table: "card".to_owned(), id: "k2".to_owned(), vis: RowVis::Masked };
    screen_kept(&trusted, std::slice::from_ref(&masked)).expect("a cut id may be masked");
    let flipped_away = card_profile(&["k1"]);
    let err = screen_kept(&flipped_away, &[masked]).expect_err("the flipped list keeps k2");
    assert!(invalid_what(err).contains("masked or held"), "the cut-list flip must hit the kept-range screen");
}

#[test]
fn formal_write_stays_closed() {
    let err = write_formal_frame().expect_err("closed");
    assert!(invalid_what(err).contains("publish ticket"));
}

#[cfg(feature = "store")]
fn bound_source() -> cretula::frozen::source::Bound {
    use cretula::frozen::source::{GitId, Source, Tree, bind};
    let state = State { db_root: Hash([0x11; 32]), level_roots: Vec::new() };
    let snapshot = state.hash().expect("hash");
    let source = Source::new(Tree::Db, state, GitId::from_oid(&[0x22; 20]).expect("oid"), [0x33; 32]).expect("source");
    let header = source.selected_root().expect("root");
    bind(&source, header, snapshot).expect("bind")
}

#[cfg(feature = "store")]
#[test]
fn source_entries_stay_closed_without_a_ticket() {
    use cretula::frozen::source::{HeldSet, check_build, check_release_message, check_snapshot_message};
    use cretula::replay::PublishTicket;
    let bound = bound_source();
    for err in [
        check_build::<PublishTicket>(None, &bound, HeldSet::none()).expect_err("build"),
        check_snapshot_message::<PublishTicket>(None, &bound, HeldSet::none()).expect_err("snapshot"),
        check_release_message::<PublishTicket>(None, &bound, HeldSet::none()).expect_err("release"),
    ] {
        assert!(invalid_what(err).contains("publish ticket"));
    }
}

/// a real `PublishTicket` from a fresh root replay of a
/// synthetic anchored Git history (`ci_common`), and the formal body built
/// from the store of that replay (`build_from_git`): every section comes
/// from the replayed rows and the trusted release profile, none is a
/// placeholder. The seals are built by the engine from the agreed handoff
/// and signed over the body's `pack_hash` and the ticket's state.
#[cfg(feature = "store")]
mod formal {
    use std::path::{Path, PathBuf};

    use super::ci_common::{Line, Repo, genesis, insert_step};
    use super::e6b_support::*;
    use super::replay_common::T0;
    use super::*;
    use cretula::build::{FormalBody, FormalRequest, FormalSpec, build_from_git};
    use cretula::frozen::source::{self, GitId, Tree};
    use cretula::gitsrc::Oid;
    use cretula::j1_ci::{self, PublishRequest};
    use cretula::replay::PublishTicket;

    pub fn repo() -> Repo {
        let mut line = Line::new(&root_with(&profile()));
        line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
        line.materialize()
    }

    pub fn profile() -> ReleaseProfile {
        db_profile(&["w"], &[], &[])
    }

    /// The ticket and the formal body of `b`, replayed from the Git root
    /// into a new store at `out` by this process.
    pub fn built_at(repo_dir: &Path, b: &str, out: &Path) -> (PublishTicket, FormalBody) {
        let target = Oid::from_hex(b).expect("oid");
        let floor = out.with_extension("floor");
        build_from_git(
            &FormalRequest { repo: repo_dir, oid: &target, main: &target, record: &first_record(), floor: &floor, out, now_ms: 1 },
            &FormalSpec { tree: Tree::Db, owner_point: None },
        )
        .expect("formal build")
    }

    pub fn ticket_at(repo_dir: &Path, b: &str, out: &Path) -> PublishTicket {
        let target = Oid::from_hex(b).expect("oid");
        j1_ci::publish(&PublishRequest {
            repo: repo_dir,
            oid: &target,
            main: &target,
            trust: &super::ci_common::trust_record(false),
            previous: None,
            out,
            now_ms: 1,
            genesis: genesis(),
        })
        .expect("publish")
        .ticket
    }

    pub fn source_of(t: &PublishTicket) -> source::Source {
        source::Source::new(Tree::Db, t.state().clone(), GitId::from_oid(t.git()).expect("git"), t.config().0).expect("source")
    }

    pub fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("e6b-v10-formal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).expect("scratch");
        d
    }
}

#[cfg(feature = "store")]
#[test]
fn formal_write_opens_with_publish_ticket() {
    use cretula::build::{Issue, attach_seals};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("open"));
    let profile = formal::profile();
    let (dev, inputs) = (e6b_support::device(), e6b_support::inputs_of(&profile));
    let signed = e6b_support::agreed(&repo, "B", None, &dir.0, &e6b_support::spec(&profile)).expect("two builds agree");
    let (rel, file) = e6b_support::seal_pack(&signed, &dev, &inputs).expect("sealed");
    let got = Candidate::open(&file).expect("formal candidate");
    assert_eq!(got.profile_hash(), profile.profile_hash().expect("profile hash"));
    assert_eq!(&file[..signed.body().len()], signed.body());
    assert_eq!(got.pack_hash(), signed.pack_hash());
    let bound = cretula::frozen::pack::bind_release(&file, &got, &profile).expect("the sections are real: the slice rebuilds from RECS and PROOF");
    let notes = bound.contents.tables.iter().find(|table| table.name == "notes").expect("notes");
    let ids: Vec<&str> = notes.records.iter().map(|row| row.id.as_str()).collect();
    assert_eq!(ids, ["b00000", "b00001", "b00002"]);
    assert!(bound.contents.tables.iter().any(|table| table.cut), "the other tables are cut whole");
    // A seal of another body or another state does not attach.
    let snap = seal_bytes(&e6b_support::snapshot_seal(&signed.list().state, ci_common::MNT)).expect("snapshot");
    let wrong = seal_bytes(&e6b_support::release_seal(2, Some(e6b_support::sid(&e6b_support::builtin_seal())), Hash([0x5a; 32]))).expect("wrong");
    let trust = e6b_support::trust_of(&dev, &rel);
    let issue = Issue { device: &dev, trust: &trust, inputs: &inputs };
    assert!(attach_seals(&signed, &wrong, &snap, &issue).is_err());
    let other_state = State { db_root: Hash([0x42; 32]), level_roots: Vec::new() };
    let other = seal_bytes(&e6b_support::snapshot_seal(&other_state, ci_common::MNT)).expect("other");
    assert!(attach_seals(&signed, &seal_bytes(&rel).expect("release"), &other, &issue).is_err());
}

/// Child side of the two-process formal publish: replays the repository in
/// `E6B_V10_FORMAL_REPO` at `E6B_V10_FORMAL_OID` from the root into its own
/// store and writes the ticket bytes and the formal body.
#[cfg(feature = "store")]
#[test]
fn emit_formal_side() {
    let (Ok(path), Ok(repo), Ok(oid)) = (std::env::var("E6B_V10_FORMAL"), std::env::var("E6B_V10_FORMAL_REPO"), std::env::var("E6B_V10_FORMAL_OID")) else {
        return;
    };
    let store = PathBuf::from(format!("{path}.out"));
    let (t, body) = formal::built_at(Path::new(&repo), &oid, &store);
    fs::write(format!("{path}.ticket"), t.encode()).expect("ticket");
    fs::write(format!("{path}.body"), body.body()).expect("body");
    fs::write(format!("{path}.pid"), std::process::id().to_string()).expect("pid");
}

#[cfg(feature = "store")]
#[test]
fn two_processes_formal_publish_the_same_git_root() {
    use cretula::frozen::handoff::side_of;
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("two"));
    let exe = std::env::current_exe().expect("test binary");
    let mut sides = Vec::new();
    for name in ["a", "b"] {
        let path = dir.0.join(name);
        let out = Command::new(&exe)
            .args(["emit_formal_side", "--exact"])
            .env("E6B_V10_FORMAL", &path)
            .env("E6B_V10_FORMAL_REPO", &repo.dir)
            .env("E6B_V10_FORMAL_OID", repo.hex("B"))
            .output()
            .expect("spawn");
        assert!(out.status.success(), "child: {}", String::from_utf8_lossy(&out.stderr));
        let read = |ext: &str| fs::read(format!("{}.{ext}", path.display())).expect("child output");
        sides.push((read("ticket"), read("body"), String::from_utf8(read("pid")).expect("pid")));
    }
    assert_ne!(sides[0].2, sides[1].2, "two processes");
    assert_ne!(sides[0].2, std::process::id().to_string());
    assert_eq!(sides[0].0, sides[1].0, "the same ticket bytes");
    assert_eq!(sides[0].1, sides[1].1, "the same body bytes");
    let (t, body) = formal::built_at(&repo.dir, &repo.hex("B"), &dir.0.join("parent.vlog"));
    assert_eq!(t.encode(), sides[0].0, "a third root replay agrees");
    assert_eq!(body.body(), sides[0].1.as_slice(), "and builds the same real body");
    assert_eq!(body.approved_profile(), &formal::profile(), "the profile is the one of the commit");
    assert!(side_of(&t, &body).is_ok());
    assert!(pair_is_two_builds(PairKind::TwoProcesses));
}

/// The names in a directory, sorted.
#[cfg(feature = "store")]
fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir).expect("dir").map(|e| e.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    out.sort();
    out
}

/// A formal build of `B` (first publish) into the output directory `out`.
#[cfg(feature = "store")]
fn land(repo: &ci_common::Repo, out: &Path) -> Result<(cretula::replay::PublishTicket, cretula::build::FormalBody), Error> {
    use cretula::build::{FormalRequest, FormalSpec, build_from_git};
    use cretula::frozen::source::Tree;
    use cretula::gitsrc::Oid;
    let target = Oid::from_hex(&repo.hex("B")).expect("oid");
    let floor = out.with_extension("floor");
    let record = e6b_support::first_record();
    build_from_git(&FormalRequest { repo: &repo.dir, oid: &target, main: &target, record: &record, floor: &floor, out, now_ms: 1 }, &FormalSpec { tree: Tree::Db, owner_point: None })
}

/// the store and the body land as one
/// directory, at one commit point: both files or none, never over an
/// existing output, and the body returned is the file's bytes read back.
#[cfg(feature = "store")]
#[test]
fn the_store_and_the_body_land_together_and_never_replace_an_output() {
    use cretula::j1_ci::BODY_FILE;
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("land"));
    let out = dir.0.join("one");
    let (_, body) = land(&repo, &out).expect("both land");
    assert_eq!(names(&out), [BODY_FILE.to_owned(), "mainline.vlog".to_owned()], "exactly the pair");
    assert_eq!(fs::read(out.join(BODY_FILE)).expect("body file"), body.body(), "the body returned is the file's");
    assert_eq!(body.pack_hash().0, cretula::hash::sha256::sha256(body.body()));
    cretula::storage::open_snapshot(cretula::storage::vfs::OsVfs, &out, "mainline", cretula::j1_ci::backend_config(ci_common::genesis()))
        .expect("the store opens in place");
    assert!(names(&dir.0).iter().all(|n| !n.starts_with(".ddpub-") && !n.starts_with(".j1ci-")), "no staging is left: {:?}", names(&dir.0));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&out), 0o700, "the output directory is the owner's alone");
        assert_eq!(mode(&out.join(BODY_FILE)), 0o600, "the body is the owner's alone");
        assert_eq!(mode(&out.join("mainline.vlog")), 0o600, "the store is the owner's alone");
        // The publish floor and line files the build writes beside the output.
        let beside: Vec<String> = names(&dir.0).into_iter().filter(|n| dir.0.join(n).is_file()).collect();
        assert!(!beside.is_empty(), "the floor is written beside the output");
        for n in &beside {
            assert_eq!(mode(&dir.0.join(n)), 0o600, "{n} is the owner's alone");
        }
    }
    let before = fs::read(out.join(BODY_FILE)).expect("body");
    let err = land(&repo, &out).expect_err("an existing output");
    assert!(matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists), "{err}");
    assert_eq!(fs::read(out.join(BODY_FILE)).expect("body"), before, "the output is not replaced");
    let file = dir.0.join("a-file");
    fs::write(&file, b"someone else's file").expect("file");
    assert!(land(&repo, &file).is_err(), "a file at the output path");
    assert_eq!(fs::read(&file).expect("kept"), b"someone else's file");
}

/// a run that stops after both files are complete and before the commit
/// point leaves no output (its staging directory is never an output), and
/// a retry lands the pair; a body that reads back as other bytes lands
/// nothing; an output whose parent does not sync is in place and complete,
/// the error says the result is undetermined, and a retry refuses it.
#[cfg(feature = "fault-injection")]
#[test]
fn an_interrupted_landing_leaves_no_half_output_and_a_retry_lands_the_pair() {
    use cretula::j1_ci::{BODY_FILE, LandFault, arm_land_fault};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("land-cut"));
    let out = dir.0.join("cut");
    arm_land_fault(LandFault::StopBeforeCommit);
    assert!(land(&repo, &out).is_err(), "stopped before the commit point");
    assert!(!out.exists(), "no output");
    let staged: Vec<String> = names(&dir.0).into_iter().filter(|n| n.starts_with(".ddpub-")).collect();
    assert_eq!(staged.len(), 1, "the stopped run's staging directory");
    assert_eq!(names(&dir.0.join(&staged[0])), [BODY_FILE.to_owned(), "mainline.vlog".to_owned()], "complete, and still not an output");
    let (_, body) = land(&repo, &out).expect("the retry lands");
    assert_eq!(names(&out), [BODY_FILE.to_owned(), "mainline.vlog".to_owned()]);
    assert_eq!(fs::read(out.join(BODY_FILE)).expect("body"), body.body());

    let differs = dir.0.join("differs");
    arm_land_fault(LandFault::ReadBackDiffers);
    let err = land(&repo, &differs).expect_err("the body read back is not the body built");
    assert!(matches!(err, Error::Tampered { .. }), "{err}");
    assert!(!differs.exists());

    let unsynced = dir.0.join("unsynced");
    arm_land_fault(LandFault::ParentSyncFails);
    let err = land(&repo, &unsynced).expect_err("the parent did not sync");
    assert!(err.to_string().contains("undetermined"), "{err}");
    assert_eq!(names(&unsynced), [BODY_FILE.to_owned(), "mainline.vlog".to_owned()], "in place and complete");
    assert!(!unsynced.with_extension("floor").exists(), "an undetermined output does not move the floor");
    assert!(land(&repo, &unsynced).is_err(), "a retry refuses the output it cannot judge");
}

/// the floor is written after the output is
/// published; when that write fails the result is undetermined, never a
/// success, and the floor file is as it was (here: not made).
#[cfg(feature = "fault-injection")]
#[test]
fn a_floor_that_does_not_advance_after_publishing_is_undetermined() {
    use cretula::j1_ci::{BODY_FILE, LandFault, arm_land_fault};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("floor-write"));
    let out = dir.0.join("published");
    arm_land_fault(LandFault::FloorWriteFails);
    let err = land(&repo, &out).expect_err("the floor did not advance");
    assert!(err.to_string().contains("undetermined"), "{err}");
    assert!(err.to_string().contains("publish floor did not advance"), "{err}");
    assert_eq!(names(&out), [BODY_FILE.to_owned(), "mainline.vlog".to_owned()], "the output is published");
    assert!(!out.with_extension("floor").exists(), "the floor is as it was");
    let ok = dir.0.join("again");
    land(&repo, &ok).expect("without the fault");
    assert!(ok.with_extension("floor").exists(), "a published first build makes the floor");
}

/// The temporary floor files beside `floor`.
#[cfg(feature = "store")]
fn floor_temps(floor: &Path) -> Vec<String> {
    let prefix = format!(".{}.tmp-", floor.file_name().expect("name").to_string_lossy());
    names(floor.parent().expect("dir")).into_iter().filter(|n| n.starts_with(&prefix)).collect()
}

/// A3: each floor write has a temporary name of its own, so a file
/// that is already at the name an earlier scheme used (another writer's) is
/// never taken or removed.
#[cfg(feature = "store")]
#[test]
fn a_floor_write_never_takes_another_writers_temporary_file() {
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("floor-tmp"));
    let out = dir.0.join("published");
    let floor = out.with_extension("floor");
    let theirs = dir.0.join(format!(".published.floor.tmp-{}", std::process::id()));
    fs::write(&theirs, b"another writer").expect("another writer's file");
    land(&repo, &out).expect("published, and the floor written");
    assert!(floor.exists());
    assert_eq!(fs::read(&theirs).expect("kept"), b"another writer", "not taken, not removed");
    assert_eq!(floor_temps(&floor), [theirs.file_name().expect("name").to_string_lossy().into_owned()], "no temporary file of ours is left");
}

/// A3: a temporary floor file that did not rename is removed by the
/// write that made it; when that removal fails too, the error keeps both
/// failures and the file's path. Either way the build is undetermined (the
/// output is published) and the lock goes.
#[cfg(feature = "fault-injection")]
#[test]
fn a_temporary_floor_file_that_does_not_go_is_in_the_error() {
    use cretula::j1_ci::{LandFault, arm_land_fault};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("floor-tmp-left"));
    let out = dir.0.join("renamed");
    arm_land_fault(LandFault::FloorRenameFails);
    let err = land(&repo, &out).expect_err("the floor did not rename");
    let text = err.to_string();
    assert!(text.contains("undetermined") && text.contains("injected floor rename failure"), "{text}");
    assert!(floor_temps(&out.with_extension("floor")).is_empty(), "its temporary file went");
    let left = dir.0.join("left");
    arm_land_fault(LandFault::FloorRenameFails);
    arm_land_fault(LandFault::FloorTmpCleanupFails);
    let err = land(&repo, &left).expect_err("the floor did not rename");
    let text = err.to_string();
    let temps = floor_temps(&left.with_extension("floor"));
    assert_eq!(temps.len(), 1, "the file the error names");
    assert!(text.contains("injected floor rename failure") && text.contains("did not go") && text.contains(&temps[0]), "{text}");
    assert!(!dir.0.join("left.floor.lock").exists(), "the lock went");
}

/// A1: a floor lock that does not go after the build is an error
/// (with what to do), although the output and the floor are in place; the
/// next build on that floor is busy until it is deleted by hand.
#[cfg(feature = "fault-injection")]
#[test]
fn a_floor_lock_that_does_not_go_is_an_error() {
    use cretula::j1_ci::{LandFault, arm_land_fault};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("floor-unlock"));
    let out = dir.0.join("locked");
    arm_land_fault(LandFault::FloorUnlockFails);
    let err = land(&repo, &out).expect_err("the lock did not go");
    assert!(err.to_string().contains("delete it by hand"), "{err}");
    assert!(out.exists() && out.with_extension("floor").exists(), "the output and the floor are in place");
    assert!(dir.0.join("locked.floor.lock").exists());
}

/// when a landing fails before the commit point and
/// its staging directory does not go, the error says so (the directory is
/// never an output).
#[cfg(feature = "fault-injection")]
#[test]
fn a_staging_directory_that_does_not_go_is_an_error() {
    use cretula::j1_ci::{LandFault, arm_land_fault};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("stage-left"));
    let out = dir.0.join("left");
    arm_land_fault(LandFault::ReadBackFails);
    arm_land_fault(LandFault::StageCleanupFails);
    let err = land(&repo, &out).expect_err("the read-back failed");
    assert!(err.to_string().contains("staging directory"), "{err}");
    assert!(!out.exists());
    assert_eq!(names(&dir.0).iter().filter(|n| n.starts_with(".ddpub-")).count(), 1, "the directory the error names");
    let gone = dir.0.join("gone");
    arm_land_fault(LandFault::ReadBackFails);
    let err = land(&repo, &gone).expect_err("the read-back failed");
    assert!(!err.to_string().contains("staging directory"), "{err}");
    assert_eq!(names(&dir.0).iter().filter(|n| n.starts_with(".ddpub-")).count(), 1, "the second one went");
}

#[cfg(feature = "store")]
#[test]
fn source_messages_open_for_a_publish_ticket() {
    use cretula::frozen::source::{GitId, HeldSet, Source, Tree, bind, check_build, check_release_message, check_snapshot_message};
    let repo = formal::repo();
    let dir = TmpDir(formal::scratch("msg"));
    let t = formal::ticket_at(&repo.dir, &repo.hex("B"), &dir.0.join("store.vlog"));
    let src = formal::source_of(&t);
    let bound = bind(&src, src.selected_root().expect("root"), t.state_hash()).expect("bind");
    check_build(Some(&t), &bound, HeldSet::none()).expect("build");
    check_snapshot_message(Some(&t), &bound, HeldSet::none()).expect("snapshot");
    check_release_message(Some(&t), &bound, HeldSet::none()).expect("release");
    assert!(matches!(check_build(Some(&t), &bound, HeldSet::from_count(1)), Err(Error::Pending { count: 1 })));
    let other_git = Source::new(Tree::Db, t.state().clone(), GitId::from_oid(&[0x22; 20]).expect("git"), t.config().0).expect("source");
    let b2 = bind(&other_git, other_git.selected_root().expect("root"), t.state_hash()).expect("bind");
    assert!(matches!(check_build(Some(&t), &b2, HeldSet::none()), Err(Error::Tampered { what: "ticket git" })));
    let other_policy = Source::new(Tree::Db, t.state().clone(), GitId::from_oid(t.git()).expect("git"), [0x44; 32]).expect("source");
    let b3 = bind(&other_policy, other_policy.selected_root().expect("root"), t.state_hash()).expect("bind");
    assert!(matches!(check_build(Some(&t), &b3, HeldSet::none()), Err(Error::Tampered { what: "ticket policy" })));
}

/// a level of the state, from a real Git replay, through the formal
/// build, the engine-built seals, the sealed file, the full verification
/// and two independent processes. The fixture is
/// `e6b_support::graded_edits`, its root step confirmed
/// (`Line::push_confirmed`), so the replay issues a ticket for it.
#[cfg(feature = "store")]
mod levels {
    use super::e6b_support::*;
    use super::e6b_support::builtin_seal;
    use super::*;
    use super::ci_common::{Line, insert_step};
    use super::replay_common::T0;

    fn history(audited: usize, p: &ReleaseProfile) -> ci_common::Repo {
        let mut line = Line::new(&root_with(p));
        line.push("A", "G", T0 + 10, &insert_step("ada", "a", 2));
        // The root step that brings the policy is confirmed (the E8 step asks
        // for it), so the graded head has a formal ticket.
        line.push_confirmed("L", "A", T0 + 20, &graded_edits(3, audited), 800);
        line.materialize()
    }

    fn run(audited: usize, expect_rows: &[&str]) {
        let p = level_profile(1, &["w"]);
        let repo = history(audited, &p);
        let dir = TmpDir(formal::scratch(&format!("level{audited}")));
        let signed = agreed(&repo, "L", None, &dir.0, &spec(&p)).expect("two builds of the level agree");
        let state = signed.list().state.clone();
        assert!(state.level(1).is_some(), "the state lists level 1");
        let (rel, file) = seal_pack(&signed, &device(), &inputs_of(&p)).expect("sealed");
        let candidate = Candidate::open(&file).expect("opens");
        assert_eq!(candidate.root(), state.level(1).expect("level root"), "the header root is the level's object, not the state hash");
        let bound = cretula::frozen::pack::bind_release(&file, &candidate, &p).expect("the level slice rebuilds");
        // The canonical empty level holds no table at all: no `notes` is
        // no row of it.
        let notes = bound.contents.tables.iter().find(|table| table.name == "notes");
        assert_eq!(notes.is_some(), !expect_rows.is_empty(), "{:?}", bound.contents.tables.iter().map(|t| t.name.as_str()).collect::<Vec<_>>());
        let ids: Vec<&str> = notes.map(|t| t.records.iter().map(|row| row.id.as_str()).collect()).unwrap_or_default();
        assert_eq!(ids, expect_rows);
        let act = activate(&[builtin_seal()], &rel, file.clone()).expect("admitted");
        assert_eq!(act.adopted().pack_hash, candidate.pack_hash());
    }

    #[test]
    fn a_non_empty_level_goes_from_git_to_a_sealed_admitted_pack() {
        run(2, &["m00000", "m00001"]);
    }

    #[test]
    fn the_canonical_empty_level_is_a_legal_pack() {
        run(0, &[]);
    }
}

const OWN: u8 = 0x22;
const REL: u8 = 0x33;
const MNT: u8 = 0x44;
const REL2: u8 = 0x55;
const AUTO: u8 = 0x77;

fn epk(byte: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(byte)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut out: Vec<PublicKey> = seeds.iter().copied().map(epk).collect();
    out.sort_by_key(PublicKey::bytes);
    out
}

fn sign_anchor(mut anchor: AnchorStatement) -> AnchorStatement {
    anchor.sigs.clear();
    let message = anchor.signing_message().expect("anchor message");
    anchor.sigs = vec![Sig::ed25519(public_key(&seed(OWN)), sshsig_sign(&seed(OWN), NAMESPACE, &message))];
    anchor
}

fn aid(anchor: &AnchorStatement) -> Hash {
    anchor.id().expect("anchor id")
}

fn a0() -> AnchorStatement {
    sign_anchor(AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: keys(&[OWN]),
        maintainer_keys: keys(&[MNT]),
        release_keys: keys(&[REL]),
        automation_keys: keys(&[AUTO]),
        revoked: Vec::new(),
        release_floor: 0,
        withdrawn: Vec::new(),
        sigs: Vec::new(),
    })
}

fn after(prev: &AnchorStatement, edit: impl Fn(&mut AnchorStatement)) -> AnchorStatement {
    let mut anchor = prev.clone();
    anchor.seq = prev.seq + 1;
    anchor.prev = Some(aid(prev));
    edit(&mut anchor);
    sign_anchor(anchor)
}

fn revoke(key: u8, role: Role, kind: Revocation, cut: Option<(u64, Hash)>) -> Revoked {
    Revoked { key: epk(key), role, kind, cut }
}

fn sign_seal(mut seal: Seal, signer: u8) -> Seal {
    let message = seal.signing_message().expect("seal message");
    seal.sig = Sig::ed25519(public_key(&seed(signer)), sshsig_sign(&seed(signer), NAMESPACE, &message));
    seal
}

fn release_seal_at(signer: u8, seq: u64, prev: Option<Hash>, root: Hash, time_ms: i64) -> Seal {
    sign_seal(
        Seal {
            scope: Scope::Release,
            root,
            state: None,
            chain: "release".to_owned(),
            prev,
            seq,
            actor: "release".to_owned(),
            time_ms,
            sig: Sig::ed25519(public_key(&seed(signer)), [0; 64]),
        },
        signer,
    )
}

fn release_seal(signer: u8, seq: u64, prev: Option<Hash>, root: Hash) -> Seal {
    release_seal_at(signer, seq, prev, root, 1)
}

fn snapshot_seal(root: [u8; 32]) -> Seal {
    let state = State { db_root: Hash(root), level_roots: Vec::new() };
    let hashed = state.hash().expect("state");
    sign_seal(
        Seal {
            scope: Scope::Snapshot,
            root: hashed,
            state: Some(state),
            chain: String::new(),
            prev: None,
            seq: 0,
            actor: MAINTAINER.to_owned(),
            time_ms: 1,
            sig: Sig::ed25519(public_key(&seed(MNT)), [0; 64]),
        },
        MNT,
    )
}

fn sid(seal: &Seal) -> Hash {
    seal.id().expect("seal id")
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn state_ce(state: &State) -> Value {
    Value::Map(vec![
        ("db_root".to_owned(), Value::Bytes(state.db_root.0.to_vec())),
        (
            "level_roots".to_owned(),
            Value::List(
                state
                    .level_roots
                    .iter()
                    .map(|(level, root)| Value::List(vec![Value::Int(i64::from(*level)), Value::Bytes(root.0.to_vec())]))
                    .collect(),
            ),
        ),
    ])
}

fn srcs(root: [u8; 32]) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), Value::List(vec![Value::Str("db".to_owned())])),
        ("state".to_owned(), state_ce(&State { db_root: Hash(root), level_roots: Vec::new() })),
        ("git".to_owned(), Value::Bytes(vec![0x33; 20])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn body(root: [u8; 32]) -> Vec<u8> {
    let parts = [
        (1u16, b"N-e6b10".to_vec()),
        (2, b"P".to_vec()),
        (3, b"S".to_vec()),
        (4, b"R".to_vec()),
        (5, b"H".to_vec()),
        (7, b"F".to_vec()),
        (12, b"T".to_vec()),
        (13, srcs(root)),
        (14, vec![0xff]),
        (15, vec![0xff]),
    ];
    let mut out = vec![0u8; 96 + parts.len() * 32];
    let mut cursor = out.len();
    for (index, (kind, bytes)) in parts.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut out, at, *kind);
        put_u16(&mut out, at + 2, 1);
        put_u64(&mut out, at + 8, u64::try_from(cursor).expect("cursor"));
        put_u64(&mut out, at + 16, u64::try_from(bytes.len()).expect("section"));
        put_u32(&mut out, at + 24, crc32c(bytes));
        cursor += bytes.len();
    }
    for (_, bytes) in &parts {
        out.extend_from_slice(bytes);
    }
    out[..4].copy_from_slice(b"VPK1");
    put_u16(&mut out, 4, 1);
    put_u16(&mut out, 6, 1);
    put_u32(&mut out, 8, 3);
    put_u64(&mut out, 12, 7);
    out[20..52].copy_from_slice(&root);
    out[52..84].copy_from_slice(&[0x51; 32]);
    put_u32(&mut out, 84, u32::try_from(parts.len()).expect("sections"));
    let sum = crc32c(&out[..88]);
    let body_len = u32::try_from(out.len()).expect("body");
    put_u32(&mut out, 88, sum);
    put_u32(&mut out, 92, body_len);
    out
}

fn trailer(release: &[u8], snapshot: &[u8]) -> Vec<u8> {
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(total).expect("trailer").to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(release.len()).expect("release").to_le_bytes());
    out.extend_from_slice(release);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&u32::try_from(snapshot.len()).expect("snapshot").to_le_bytes());
    out.extend_from_slice(snapshot);
    let sum = crc32c(&out);
    out.extend_from_slice(&sum.to_le_bytes());
    out
}

fn pack_file(root: [u8; 32], release: &Seal) -> Vec<u8> {
    let mut file = body(root);
    file.extend_from_slice(&sha256(&file));
    let snapshot = seal_bytes(&snapshot_seal(root)).expect("snapshot bytes");
    let release_bytes = seal_bytes(release).expect("release bytes");
    file.extend_from_slice(&trailer(&release_bytes, &snapshot));
    file
}

fn root_of(tag: u8) -> [u8; 32] {
    let mut root = [0x11; 32];
    root[0] = tag;
    root
}

fn release_pack(signer: u8, prev: &Seal, tag: u8, seq: u64) -> (Seal, Vec<u8>) {
    let root = root_of(tag);
    let hash = Hash(sha256(&body(root)));
    let seal = release_seal(signer, seq, Some(sid(prev)), hash);
    let file = pack_file(root, &seal);
    (seal, file)
}

fn builtin_seal() -> Seal {
    release_seal(REL, 1, None, Hash([0xab; 32]))
}

fn trust_for(anchors: &[AnchorStatement], seals: &[Seal], published: &TrustFloor) -> Vec<u8> {
    build_trust_bundle(anchors, seals, &aid(&anchors[0]), published)
        .unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index))
}

fn pin(dev: &Device) -> TrustFloor {
    let head = dev.path().last().expect("path");
    TrustFloor { anchor: dev.anchor_floor(), release: Some((head.seq, sid(head))) }
}

fn try_open(dev: &Device, trust_bytes: &[u8], file: Vec<u8>) -> Result<Activation, String> {
    let builtin = sid(&dev.path()[0]);
    let floor = pin(dev);
    let judged = trust::judge(
        trust_bytes,
        &aid(&a0()),
        &trust::Device { builtin_seal_id: &builtin, path: dev.path(), floor: &floor, backup: None },
    )
    .map_err(|err| err.code().to_owned())?;
    let after_seq = dev.path().last().expect("path").seq;
    Activation::open(&judged, dev.path(), file, trust_bytes.to_vec(), after_seq).map_err(|err| err.code().to_owned())
}

fn open_act(dev: &Device, trust_bytes: &[u8], file: Vec<u8>) -> Activation {
    try_open(dev, trust_bytes, file).unwrap_or_else(|code| panic!("adopt {code}"))
}

fn cfg(builtin: &Seal, floor: Option<(u64, Hash)>) -> DeviceConfig {
    DeviceConfig { genesis: aid(&a0()), builtin: builtin.clone(), anchor_floor: floor, release_floor: None }
}

struct World {
    dev: Device,
    dir: MemDir,
    anchor: AnchorStatement,
    r1: Seal,
    r2: Seal,
}

fn world() -> World {
    let anchor = a0();
    let r1 = builtin_seal();
    let (r2, file) = release_pack(REL, &r1, 0x21, 2);
    let mut dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let mut dir = MemDir::new();
    let trust_bytes = trust_for(std::slice::from_ref(&anchor), &[r1.clone(), r2.clone()], &pin(&dev));
    dev.install(&mut dir, open_act(&dev, &trust_bytes, file)).expect("install r2");
    World { dev, dir, anchor, r1, r2 }
}

fn install_pack(holder: &mut World, seal: &Seal, file: Vec<u8>) {
    let mut seals = holder.dev.path().to_vec();
    seals.push(seal.clone());
    let trust_bytes = trust_for(std::slice::from_ref(&holder.anchor), &seals, &pin(&holder.dev));
    holder.dev.install(&mut holder.dir, open_act(&holder.dev, &trust_bytes, file)).expect("install");
}

fn holds(dev: &Device, seal: &Seal) -> bool {
    matches!(&dev.hold().kind, HoldKind::Pack(id) if id.seal_id == sid(seal))
}

fn pack_of(dev: &Device) -> PackId {
    match &dev.hold().kind {
        HoldKind::Pack(id) => id.clone(),
        HoldKind::Builtin => panic!("expected a pack"),
    }
}

#[test]
fn bad_signature_is_refused() {
    let anchor = a0();
    let r1 = builtin_seal();
    let mut bad = r1.clone();
    bad.sig = Sig::ed25519(public_key(&seed(REL)), [0x11; 64]);
    let dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let floor = TrustFloor { anchor: None, release: None };
    let err = trust::judge(
        &trust_for(std::slice::from_ref(&anchor), std::slice::from_ref(&r1), &floor),
        &aid(&anchor),
        &trust::Device { builtin_seal_id: &sid(&r1), path: std::slice::from_ref(&bad), floor: &floor, backup: None },
    )
    .expect_err("bad signature");
    assert_eq!(err.code(), "pack-path-signature");
    let _ = dev;
}

/// Mythos final A, FA-4 (ATK-2 on the device path): a stored path seal by a
/// key the anchor chain never named as a release key voids the path from it
/// on whatever its signature says, so its signature is not checked. A bad
/// one is judged as a voided path that keeps the built-in seal, not refused
/// as `pack-path-signature`; a bad signature by a release key still is.
#[test]
fn a_stranger_seal_on_the_stored_path_is_voided_without_a_signature_check() {
    const STRANGER: u8 = 0x99;
    let anchor = a0();
    let r1 = builtin_seal();
    let floor = TrustFloor { anchor: None, release: None };
    let trust = trust_for(std::slice::from_ref(&anchor), std::slice::from_ref(&r1), &floor);
    let judge_path = |second: Seal| {
        let path = [r1.clone(), second];
        trust::judge(&trust, &aid(&anchor), &trust::Device { builtin_seal_id: &sid(&r1), path: &path, floor: &floor, backup: None })
    };
    let mut stranger = release_seal(STRANGER, 2, Some(sid(&r1)), Hash([0xcd; 32]));
    stranger.sig = Sig::ed25519(public_key(&seed(STRANGER)), [0x11; 64]);
    let got = judge_path(stranger).unwrap_or_else(|err| panic!("a stranger's seal was signature-checked: {}", err.code()));
    assert_eq!(got.kept(), 1, "the path is voided from the stranger's seal");
    let mut forged = release_seal(REL, 2, Some(sid(&r1)), Hash([0xcd; 32]));
    forged.sig = Sig::ed25519(public_key(&seed(REL)), [0x11; 64]);
    let err = judge_path(forged).err().map(|err| err.code());
    assert_eq!(err, Some("pack-path-signature"));
}

#[test]
fn truncated_formal_pack_and_trust_are_refused() {
    let anchor = a0();
    let r1 = builtin_seal();
    let (_seal, file) = release_pack(REL, &r1, 0x21, 2);
    Candidate::open(&file).expect("whole formal file");
    let mut short = file.clone();
    short.pop();
    match Candidate::open(&short) {
        Err(Error::Corrupt { .. }) => {}
        other => panic!("truncation must be corrupt, got {other:?}"),
    }
    let floor = TrustFloor { anchor: None, release: None };
    let trust_bytes = trust_for(std::slice::from_ref(&anchor), std::slice::from_ref(&r1), &floor);
    let mut cut = trust_bytes.clone();
    cut.pop();
    let dev = Device::boot(&MemDir::new(), cfg(&r1, None));
    let popped = trust::judge(
        &cut,
        &aid(&anchor),
        &trust::Device { builtin_seal_id: &sid(&r1), path: dev.path(), floor: &floor, backup: None },
    )
    .expect_err("a short tail is refused");
    assert_eq!(popped.code(), "trust-crc", "one byte off the tail fails the checksum before the length check");
    let err = trust::judge(
        &trust_bytes[..15],
        &aid(&anchor),
        &trust::Device { builtin_seal_id: &sid(&r1), path: dev.path(), floor: &floor, backup: None },
    )
    .expect_err("truncated trust");
    assert_eq!(err.code(), "trust-truncated");
}

#[test]
fn rollback_does_not_replace_the_current_pack() {
    let mut holder = world();
    let (r3, file) = release_pack(REL, &holder.r2, 0x31, 3);
    install_pack(&mut holder, &r3, file);
    let (old, old_file) = release_pack(REL, &holder.r1, 0x22, 2);
    let old_id = sid(&old);
    let trust_bytes = trust_for(
        std::slice::from_ref(&holder.anchor),
        &[holder.r1.clone(), old],
        &TrustFloor { anchor: holder.dev.anchor_floor(), release: Some((2, old_id)) },
    );
    let err = try_open(&holder.dev, &trust_bytes, old_file).expect_err("rollback");
    assert!(err.contains("behind"), "{err}");
    assert!(holds(&holder.dev, &r3));
}

#[test]
fn rotated_key_signs_the_next_pack_and_the_old_key_does_not() {
    let mut holder = world();
    let (r3, file) = release_pack(REL, &holder.r2, 0x35, 3);
    install_pack(&mut holder, &r3, file);
    let a1 = after(&holder.anchor, |item| {
        item.release_keys = keys(&[REL2]);
        item.revoked.push(revoke(REL, Role::Release, Revocation::Compromised, Some((2, sid(&holder.r2)))));
    });
    let (r4, file4) = release_pack(REL2, &holder.r2, 0x46, 3);
    let trust_bytes = trust_for(
        &[holder.anchor.clone(), a1.clone()],
        &[holder.r1.clone(), holder.r2.clone(), r4.clone()],
        &TrustFloor { anchor: holder.dev.anchor_floor(), release: Some((2, sid(&holder.r2))) },
    );
    assert!(try_open(&holder.dev, &trust_bytes, file4.clone()).is_err(), "the new key is not a shortcut past the cut");
    holder.dev.apply_notice(&mut holder.dir, trust_bytes.clone()).expect("retreat");
    let seqs: Vec<u64> = holder.dev.path().iter().map(|seal| seal.seq).collect();
    assert_eq!(seqs, [1, 2]);
    holder.dev.install(&mut holder.dir, open_act(&holder.dev, &trust_bytes, file4)).expect("new key");
    assert!(holds(&holder.dev, &r4));
    let old_key = release_pack(REL, &r4, 0x47, 4);
    let built = build_trust_bundle(
        &[holder.anchor.clone(), a1],
        &[holder.r1.clone(), holder.r2.clone(), r4, old_key.0],
        &aid(&a0()),
        &pin(&holder.dev),
    );
    match built {
        Err(err) => assert!(!err.fault.code().is_empty(), "{}", err.fault.code()),
        Ok(bytes) => {
            let err = try_open(&holder.dev, &bytes, old_key.1).expect_err("retired key");
            assert!(
                err.contains("endpoint") || err.contains("signature") || err.contains("key") || err.contains("behind"),
                "{err}"
            );
        }
    }
}

#[test]
fn withdrawal_leaves_the_old_call_on_its_pack() {
    let mut holder = world();
    let first = holder.dev.hold();
    let (r3, file) = release_pack(REL, &holder.r2, 0x3b, 3);
    install_pack(&mut holder, &r3, file);
    let second = holder.dev.hold();
    assert!(matches!(&first.kind, HoldKind::Pack(id) if id.seal_id == sid(&holder.r2)));
    assert!(holds(&holder.dev, &r3));
    let a1 = after(&holder.anchor, |item| item.withdrawn = vec![(3, sid(&r3))]);
    let trust_bytes = trust_for(
        &[holder.anchor.clone(), a1],
        &[holder.r1.clone(), holder.r2.clone(), r3.clone()],
        &pin(&holder.dev),
    );
    holder.dev.apply_notice(&mut holder.dir, trust_bytes).expect("withdraw");
    assert!(matches!(&first.kind, HoldKind::Pack(id) if id.seal_id == sid(&holder.r2)));
    assert!(matches!(&second.kind, HoldKind::Pack(id) if id.seal_id == sid(&r3)));
    assert!(!Arc::ptr_eq(&first, &holder.dev.hold()));
    assert!(holds(&holder.dev, &holder.r2), "a new call sees the backup");
    assert_ne!(holder.dev.service(), Service::BuiltinWithdrawn);
}

#[test]
fn a_pure_notice_does_not_advance_seq() {
    let mut holder = world();
    let before = holder.dev.path().len();
    let head = holder.dev.path().last().expect("head").seq;
    let r3 = release_seal(REL, 3, Some(sid(&holder.r2)), Hash([0xc3; 32]));
    let a1 = after(&holder.anchor, |_| {});
    let trust_bytes = trust_for(
        &[holder.anchor.clone(), a1],
        &[holder.r1.clone(), holder.r2.clone(), r3],
        &pin(&holder.dev),
    );
    holder.dev.apply_notice(&mut holder.dir, trust_bytes).expect("notice");
    assert_eq!(holder.dev.path().len(), before);
    assert_eq!(holder.dev.path().last().expect("head").seq, head);
    assert!(holds(&holder.dev, &holder.r2));
}

#[test]
fn startup_rehash_rejects_a_flipped_body() {
    let mut holder = world();
    let id = pack_of(&holder.dev);
    let name = id.file_name();
    let mut bytes = holder.dir.get(&name).expect("pack file").to_vec();
    let whole = bytes.clone();
    bytes[120] ^= 0x01;
    holder.dir.insert(&name, bytes, 1);
    let booted = Device::boot(&holder.dir, cfg(&holder.r1, holder.dev.anchor_floor()));
    assert!(booted.needs_refetch() || !holds(&booted, &holder.r2), "a flipped body must not stay current");
    holder.dir.insert(&name, whole, 1);
    let again = Device::boot(&holder.dir, cfg(&holder.r1, holder.dev.anchor_floor()));
    assert!(holds(&again, &holder.r2));
    assert!(!again.needs_refetch());
}

#[test]
fn sixteen_chain_seals_judge_twice_inside_one_admission() {
    let anchor = a0();
    let mut seals = Vec::new();
    let mut prev = None;
    for seq in 1u64..=16 {
        let mut root = [0x40; 32];
        root[0] = u8::try_from(seq).expect("seq");
        let seal = release_seal_at(REL, seq, prev, Hash(root), i64::from(u8::try_from(seq).expect("seq")));
        prev = Some(sid(&seal));
        seals.push(seal);
    }
    let head = sid(seals.last().expect("head"));
    let floor = TrustFloor { anchor: None, release: Some((16, head)) };
    let trust_bytes = trust_for(std::slice::from_ref(&anchor), &seals, &floor);
    let builtin = sid(&seals[0]);
    let judged = trust::judge(
        &trust_bytes,
        &aid(&anchor),
        &trust::Device { builtin_seal_id: &builtin, path: &seals, floor: &floor, backup: None },
    )
    .expect("sixteen seals");
    assert_eq!(judged.seals().len(), 16);
    assert_eq!(judged.kept(), 16);
}

#[allow(dead_code)]
fn _path_used(path: &Path) -> &Path {
    path
}

#[allow(dead_code)]
fn _fault_used(fault: StateFault) -> StateFault {
    fault
}

#[allow(dead_code)]
fn _build_pack_used(source: &DumpSource) -> Result<Vec<u8>, Error> {
    build_pack(source, &profile())
}
