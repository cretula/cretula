// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `cretula-verify pack` on a real formal pack: replayed from Git, agreed by
//! two builds, sealed by the engine-built seals, and checked by the process
//! against trust material handed in apart from the pack. Every run has `git`,
//! `ssh`, `curl`, and `nc` replaced by stubs that leave a marker, and the
//! marker must stay absent.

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
use cretula::evidence::trust_bundle::{TrustFloor, build_trust_bundle};
use cretula::evidence::{AnchorStatement, Seal};
use cretula::frozen_profile::ReleaseProfile;
use ci_common::{Line, OWN, epk, insert_step, sig_over};
use e6b_support::*;
use replay_common::T0;

/// The required list the fixture pack meets.
const MANIFEST: &str = "cretula-manifest 1\ntable 1 1 notes\nid b00000\nprefix 3 b\ncolumn w\n";

struct Fx {
    profile: ReleaseProfile,
    file: Vec<u8>,
    rel: Seal,
    trust: Vec<u8>,
}

/// One sealed pack (release seq 2 after the built-in seal) and the trust
/// bundle issued with it, built once for every case.
fn fx() -> &'static Fx {
    static FX: OnceLock<Fx> = OnceLock::new();
    FX.get_or_init(|| {
        let profile = db_profile(&["w"], &[], &[]);
        let mut line = Line::new(&root_with(&profile));
        line.push("B", "G", T0 + 10, &insert_step("ada", "b", 3));
        let repo = line.materialize();
        let dir = std::env::temp_dir().join(format!("verify-cli-pack-fx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("fixture dir");
        let signed = agreed(&repo, "B", None, &dir, &spec(&profile)).expect("agreed");
        let (rel, file) = seal_pack(&signed, &device(), &inputs_of(&profile)).expect("sealed");
        let _ = fs::remove_dir_all(&dir);
        let trust = trust_of(&device(), &rel);
        Fx { profile, file, rel, trust }
    })
}

fn genesis_id() -> Hash {
    s0().id().expect("genesis id")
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

/// Statement 2: withdraws the fixture's release.
fn s2_withdrawing(rel: &Seal) -> AnchorStatement {
    next_statement(&s1(), |s| s.withdrawn = vec![(rel.seq, sid(rel))])
}

fn bundle(anchors: &[AnchorStatement], seals: &[Seal]) -> Vec<u8> {
    build_trust_bundle(anchors, seals, &genesis_id(), &TrustFloor::default()).unwrap_or_else(|err| panic!("bundle {} at {}", err.fault.code(), err.index))
}

fn pin(seq: u64, id: &Hash) -> String {
    format!("{seq}:{}", id.to_hex())
}

struct Case {
    pack: Vec<u8>,
    trust: Option<Vec<u8>>,
    genesis: Hash,
    min_anchor: Option<String>,
    profile: Vec<u8>,
    manifest: Vec<u8>,
}

/// Every input right: the head anchor (statement 1) as the lowest anchor.
fn good() -> Case {
    let fx = fx();
    Case {
        pack: fx.file.clone(),
        trust: Some(fx.trust.clone()),
        genesis: genesis_id(),
        min_anchor: Some(pin(1, &s1().id().expect("id"))),
        profile: fx.profile.to_ce().expect("profile"),
        manifest: MANIFEST.as_bytes().to_vec(),
    }
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn work() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("verify-cli-pack-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("work dir");
    path
}

fn put(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write");
    path.to_str().expect("utf-8 path").to_owned()
}

/// Stub `git`, `ssh`, `curl`, and `nc` that append to `marker`.
#[cfg(unix)]
fn stub_tools(bin: &Path, marker: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(bin).expect("bin");
    for name in ["git", "ssh", "curl", "nc"] {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\necho {name} >> '{}'\nexit 99\n", marker.display())).expect("stub");
        let mut perms = fs::metadata(&path).expect("stub meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("stub mode");
    }
}

fn run(case: &Case) -> Out {
    let dir = work();
    let mut args = vec!["pack".to_owned()];
    if let Some(trust) = &case.trust {
        args.extend(["--trust".to_owned(), put(&dir, "trust.vtb", trust)]);
    }
    args.extend(["--genesis".to_owned(), case.genesis.to_hex()]);
    if let Some(min) = &case.min_anchor {
        args.extend(["--min-anchor".to_owned(), min.clone()]);
    }
    args.extend(["--profile".to_owned(), put(&dir, "profile.ce", &case.profile)]);
    args.extend(["--manifest".to_owned(), put(&dir, "manifest.txt", &case.manifest)]);
    args.push(put(&dir, "pack.vpk", &case.pack));
    let marker = dir.join("invoked");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cretula-verify"));
    cmd.args(&args).current_dir(&dir);
    #[cfg(unix)]
    {
        let bin = dir.join("bin");
        stub_tools(&bin, &marker);
        cmd.env("PATH", &bin).env("GIT_DIR", &dir).env("GIT_EXEC_PATH", &bin);
    }
    let output = cmd.output().expect("run cretula-verify");
    assert!(!marker.exists(), "tool invoked: {}", fs::read_to_string(&marker).unwrap_or_default());
    let names: Vec<String> = fs::read_dir(&dir).expect("ls").map(|ent| ent.expect("entry").file_name().to_string_lossy().into_owned()).collect();
    assert!(!names.iter().any(|n| n.ends_with(".db") || n.ends_with(".vlog") || n == "store"), "{names:?}");
    let _ = fs::remove_dir_all(&dir);
    Out {
        code: output.status.code().expect("exit code"),
        stdout: String::from_utf8(output.stdout).expect("stdout"),
        stderr: String::from_utf8(output.stderr).expect("stderr"),
    }
}

fn expect(out: &Out, code: i32, lines: &[&str]) {
    assert_eq!(out.code, code, "{}\n{}", out.stdout, out.stderr);
    for line in lines {
        assert!(out.stdout.contains(&format!("{line}\n")), "want `{line}`:\n{}", out.stdout);
    }
}

#[test]
fn a_formal_pack_with_its_trust_material_is_accepted() {
    let out = run(&good());
    expect(&out, 0, &["verdict: accepted", "level: admitted"]);
    assert!(!out.stdout.contains("pin:"), "{}", out.stdout);
}

#[test]
fn one_changed_byte_exits_two() {
    let mut case = good();
    let body_len = u32::from_le_bytes(case.pack[92..96].try_into().expect("body_len")) as usize;
    case.pack[body_len / 2] ^= 1;
    let out = run(&case);
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("verdict: tampered\n") || out.stdout.contains("verdict: corrupt\n"), "{}", out.stdout);
}

#[test]
fn a_trust_bundle_of_another_release_exits_three() {
    let other = release_seal(2, Some(sid(&builtin_seal())), Hash([0x77; 32]));
    let mut case = good();
    case.trust = Some(trust_of(&device(), &other));
    expect(&run(&case), 3, &["verdict: untrusted", "level: structure", "reason: pack-not-in-trust"]);
}

#[test]
fn another_genesis_exits_three() {
    let mut case = good();
    case.genesis = Hash([0x5a; 32]);
    expect(&run(&case), 3, &["verdict: untrusted", "reason: anchor-genesis"]);
}

#[test]
fn a_trust_bundle_below_the_lowest_anchor_exits_three() {
    let mut case = good();
    let s2 = s2_withdrawing(&fx().rel);
    case.min_anchor = Some(pin(2, &s2.id().expect("id")));
    expect(&run(&case), 3, &["verdict: untrusted", "reason: anchor-behind"]);
}

#[test]
fn a_withdrawn_release_exits_three() {
    let fx = fx();
    let s2 = s2_withdrawing(&fx.rel);
    let mut case = good();
    case.min_anchor = Some(pin(2, &s2.id().expect("id")));
    case.trust = Some(bundle(&[s0(), s1(), s2], &[builtin_seal(), fx.rel.clone()]));
    expect(&run(&case), 3, &["verdict: untrusted", "reason: release-withdrawn"]);
}

#[test]
fn another_profile_exits_three() {
    let mut case = good();
    case.profile = db_profile(&["w"], &["b"], &[]).to_ce().expect("profile");
    expect(&run(&case), 3, &["verdict: untrusted", "level: chain", "reason: policy-profile"]);
}

#[test]
fn a_required_list_the_pack_does_not_meet_exits_three() {
    let mut case = good();
    case.manifest = b"cretula-manifest 1\ntable 1 1 notes\nid zz\nprefix 3 b\ncolumn w\n".to_vec();
    expect(&run(&case), 3, &["verdict: untrusted", "level: chain", "reason: policy-manifest"]);
}

#[test]
fn missing_trust_exits_four() {
    let mut case = good();
    case.trust = None;
    let out = run(&case);
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert!(out.stderr.contains("missing --trust"), "{}", out.stderr);
}

#[test]
fn missing_min_anchor_exits_four() {
    let mut case = good();
    case.min_anchor = None;
    let out = run(&case);
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert!(out.stderr.contains("missing --min-anchor"), "{}", out.stderr);
}

#[test]
fn a_genesis_only_pin_is_accepted_and_says_so() {
    let mut case = good();
    case.min_anchor = Some(pin(0, &genesis_id()));
    expect(&run(&case), 0, &["verdict: accepted", "pin: genesis-only"]);
}

/// Mythos A2: a chain forked from the genesis, every statement a v1
/// statement signed by the genesis owner, that carries the pack's release.
/// Pinned at the genesis only it passes; the lowest anchor stops it.
#[test]
fn a_v1_fork_from_the_genesis_is_refused_at_the_lowest_anchor() {
    let fx = fx();
    let fork = next_statement(&s0(), |s| {
        s.release_keys = vec![epk(REL)];
        s.release_floor = 1;
    });
    assert_ne!(fork.id().expect("id"), s1().id().expect("id"));
    let mut case = good();
    case.trust = Some(bundle(&[s0(), fork], &[builtin_seal(), fx.rel.clone()]));
    expect(&run(&case), 3, &["verdict: untrusted", "reason: anchor-mismatch"]);
    case.min_anchor = Some(pin(0, &genesis_id()));
    expect(&run(&case), 0, &["verdict: accepted", "pin: genesis-only"]);
}

#[test]
fn anchor_head_and_release_seal_are_the_fixture_values() {
    let fx = fx();
    let out = run(&good());
    let head = format!("anchor-head: {}", pin(1, &s1().id().expect("id")));
    let seal = format!("release-seal: {}", fx.rel.seq);
    let seal_id = format!("release-seal-id: {}", sid(&fx.rel).to_hex());
    assert_eq!(fx.rel.seq, 2);
    expect(&out, 0, &[head.as_str(), seal.as_str(), seal_id.as_str()]);
}

#[test]
fn a_local_pack_exits_three() {
    use cretula::build::{DumpSource, FreezeProfile, build_pack};
    use cretula::ce::Value;
    use cretula::record::Field;
    use cretula::vtx::{self, Dump};

    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "notes".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "b00000".to_owned(),
            fields: vec![Field { name: "w".to_owned(), nonce: [1; 16], value: Value::Int(1) }],
        }],
    })
    .expect("dump");
    let mut case = good();
    case.pack = build_pack(&src, &FreezeProfile::default()).expect("1.0 pack");
    expect(&run(&case), 3, &["verdict: local-pack", "level: structure"]);
}

#[test]
fn minor_version_nine_exits_five() {
    let mut case = good();
    case.pack[6..8].copy_from_slice(&9u16.to_le_bytes());
    let crc = cretula::crc32c::crc32c(&case.pack[..88]);
    case.pack[88..92].copy_from_slice(&crc.to_le_bytes());
    expect(&run(&case), 5, &["verdict: unsupported"]);
}

#[test]
fn a_trailer_over_its_cap_exits_two() {
    const TRAILER_MAX: usize = 8 << 10;
    let mut case = good();
    let body_len = u32::from_le_bytes(case.pack[92..96].try_into().expect("body_len")) as usize;
    let at = body_len + 32;
    let over = TRAILER_MAX + 1;
    case.pack[at + 8..at + 12].copy_from_slice(&u32::try_from(over).expect("len").to_le_bytes());
    case.pack.resize(at + over, 0);
    let out = run(&case);
    expect(&out, 2, &["verdict: corrupt"]);
    assert!(out.stdout.contains("pack trailer exceeds 8192"), "{}", out.stdout);
}
