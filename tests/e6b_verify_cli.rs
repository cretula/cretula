// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Offline `cretula-verify` process. No database, Git, or network.
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use cretula::digest::Hash;
use cretula::frozen::member::Member;
use cretula::hash::sha256::Sha256;
use cretula::proof::{
    Anchor, Proof, RecordPart, Slice, SliceTable, Tree, MAX_PROOF_LEN,
};
use cretula::varint;

const TABLE: &str = "items";
const ID: &str = "r1";

struct Fix {
    root: Hash,
    version: Hash,
    bait: Hash,
    caller: Hash,
    view: Hash,
    member: Vec<u8>,
    text: String,
    slice: Vec<u8>,
}

fn digest(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Hash(hasher.finalize())
}

fn fill(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn leaf(id: &str, record: &Hash) -> Vec<u8> {
    let mut node = vec![0u8];
    varint::encode_u64(0, &mut node);
    varint::encode_u64(id.len() as u64, &mut node);
    node.extend_from_slice(id.as_bytes());
    node.extend_from_slice(&record.0);
    node
}

fn node_hash(bytes: &[u8]) -> Hash {
    digest(&[b"cretula/v1/node\0", bytes])
}

fn db_hash(name: &str, root: &Hash) -> Hash {
    let mut out = Vec::new();
    varint::encode_u64(name.len() as u64, &mut out);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&root.0);
    digest(&[b"cretula/v1/db\0", &out])
}

fn state_hash(db: &Hash, levels: &[(u8, Hash)]) -> Hash {
    let mut out = Vec::new();
    out.extend_from_slice(&db.0);
    varint::encode_u64(levels.len() as u64, &mut out);
    for (level, root) in levels {
        out.push(*level);
        out.extend_from_slice(&root.0);
    }
    digest(&[b"cretula/v1/state\0", &out])
}

fn fix() -> Fix {
    let version = fill(9);
    let bait = fill(7);
    let db = fill(8);
    let node = leaf(ID, &version);
    let table_root = node_hash(&node);
    let level_tree = db_hash(TABLE, &table_root);
    let root = state_hash(&db, &[(0, bait), (2, level_tree)]);
    let proof = Proof {
        root,
        anchor: Anchor::State {
            tree: Tree::Level(2),
            db_root: Some(db),
            levels: vec![(0, bait)],
        },
        table: TABLE.to_owned(),
        id: ID.to_owned(),
        tables: Vec::new(),
        nodes: vec![node],
        record: RecordPart::Hash(version),
    };
    let slice = Slice {
        root,
        anchor: proof.anchor.clone(),
        tables: vec![SliceTable::Cut {
            name: TABLE.to_owned(),
            root: table_root,
        }],
    }
    .encode()
    .unwrap();
    Fix {
        root,
        version,
        bait,
        caller: fill(3),
        view: fill(5),
        member: Member::new(proof.clone()).unwrap().encode().unwrap(),
        text: proof.to_text().unwrap(),
        slice,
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
    let path = std::env::temp_dir().join(format!("cretula-verify-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap();
    path
}

fn run(dir: &Path, args: &[&str]) -> Out {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cretula-verify"));
    cmd.args(args).current_dir(dir);
    let output = cmd.output().unwrap();
    Out {
        code: output.status.code().unwrap(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

fn base_args(fix: &Fix, file: &Path) -> Vec<String> {
    vec![
        "--root".to_owned(),
        fix.root.to_hex(),
        "--version".to_owned(),
        fix.version.to_hex(),
        "--level".to_owned(),
        "2".to_owned(),
        "--anchor".to_owned(),
        fix.caller.to_hex(),
        "--state".to_owned(),
        fix.root.to_hex(),
        "--scope".to_owned(),
        "snapshot".to_owned(),
        "--role".to_owned(),
        "maintainer".to_owned(),
        "--view".to_owned(),
        fix.view.to_hex(),
        "--table".to_owned(),
        TABLE.to_owned(),
        "--id".to_owned(),
        ID.to_owned(),
        file.to_str().unwrap().to_owned(),
    ]
}

fn member_args(fix: &Fix, file: &Path) -> Vec<String> {
    let mut args = vec!["member".to_owned()];
    args.extend(base_args(fix, file));
    args
}

fn owned(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
fn three_legal_inputs_exit_zero() {
    let dir = work();
    let fix = fix();
    let member = write_file(&dir, "one.member", &fix.member);
    let text = write_file(&dir, "one.proof", fix.text.as_bytes());
    let slice = write_file(&dir, "one.slice", &fix.slice);
    let member_out = run(&dir, &owned(&member_args(&fix, &member)));
    assert_eq!(member_out.code, 0, "{}\n{}", member_out.stdout, member_out.stderr);
    assert!(member_out.stdout.contains("threshold >=2\n"), "{}", member_out.stdout);
    assert!(member_out.stdout.contains(&format!("anchor {}\n", fix.caller.to_hex())));
    assert!(!member_out.stdout.contains("exact"), "{}", member_out.stdout);
    assert!(!member_out.stdout.contains("grade"), "{}", member_out.stdout);
    assert!(!member_out.stdout.contains(&fix.bait.to_hex()), "{}", member_out.stdout);

    let mut proof_args = member_args(&fix, &text);
    proof_args[0] = "proof".to_owned();
    let proof_out = run(&dir, &owned(&proof_args));
    assert_eq!(proof_out.code, 0, "{}\n{}", proof_out.stdout, proof_out.stderr);
    assert!(proof_out.stdout.contains("input proof\n"), "{}", proof_out.stdout);
    assert!(proof_out.stdout.contains("claim member\n"), "{}", proof_out.stdout);
    assert!(proof_out.stdout.contains("threshold >=2\n"), "{}", proof_out.stdout);

    let root_hex = fix.root.to_hex();
    let caller_hex = fix.caller.to_hex();
    let view_hex = fix.view.to_hex();
    let slice_path = slice.to_str().unwrap().to_owned();
    let slice_args = [
        "slice",
        "--root",
        root_hex.as_str(),
        "--anchor",
        caller_hex.as_str(),
        "--state",
        root_hex.as_str(),
        "--scope",
        "snapshot",
        "--role",
        "owner",
        "--view",
        view_hex.as_str(),
        "--tree",
        "level:2",
        slice_path.as_str(),
    ];
    let slice_out = run(&dir, &slice_args);
    assert_eq!(slice_out.code, 0, "{}\n{}", slice_out.stdout, slice_out.stderr);
    assert!(slice_out.stdout.contains("claim slice\n"), "{}", slice_out.stdout);
    assert!(slice_out.stdout.contains("tree level 2\n"), "{}", slice_out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn math_can_hold_while_trust_fails() {
    let dir = work();
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let mut args = member_args(&fix, &file);
    let state = args.iter().position(|s| s == "--state").unwrap();
    args[state + 1] = fill(1).to_hex();
    let out = run(&dir, &owned(&args));
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("math ok\n"), "{}", out.stdout);
    assert!(out.stdout.contains("trust_error state\n"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_anchor_is_refused_without_using_the_proof() {
    let dir = work();
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let args: Vec<String> = member_args(&fix, &file)
        .into_iter()
        .filter(|s| s != "--anchor" && s != &fix.caller.to_hex())
        .collect();
    let out = run(&dir, &owned(&args));
    assert_ne!(out.code, 0, "{}", out.stdout);
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("math ok\n"), "{}", out.stdout);
    assert!(out.stdout.contains("trust_error anchor\n"), "{}", out.stdout);
    assert!(!out.stdout.contains(&fix.bait.to_hex()), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_scope_exits_nonzero() {
    let dir = work();
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let mut args = member_args(&fix, &file);
    let scope = args.iter().position(|s| s == "--scope").unwrap();
    args[scope + 1] = "release".to_owned();
    let out = run(&dir, &owned(&args));
    assert_eq!(out.code, 3, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("math ok\n"), "{}", out.stdout);
    assert!(out.stdout.contains("trust_error scope\n"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_root_version_and_level_exit_nonzero() {
    let dir = work();
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let mut root_args = member_args(&fix, &file);
    let root = root_args.iter().position(|s| s == "--root").unwrap();
    root_args[root + 1] = fill(1).to_hex();
    let out = run(&dir, &owned(&root_args));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("another root"), "{}", out.stdout);

    let mut version_args = member_args(&fix, &file);
    let version = version_args.iter().position(|s| s == "--version").unwrap();
    version_args[version + 1] = fill(1).to_hex();
    let out = run(&dir, &owned(&version_args));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("another version"), "{}", out.stdout);

    let mut level_args = member_args(&fix, &file);
    let level = level_args.iter().position(|s| s == "--level").unwrap();
    level_args[level + 1] = "1".to_owned();
    let out = run(&dir, &owned(&level_args));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("another tree"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn truncated_and_overlong_exit_nonzero() {
    let dir = work();
    let fix = fix();
    let mut short = fix.member.clone();
    short.pop();
    let file = write_file(&dir, "short.member", &short);
    let out = run(&dir, &owned(&member_args(&fix, &file)));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("math fail\n"), "{}", out.stdout);

    let big = dir.join("big.member");
    let handle = fs::File::create(&big).unwrap();
    handle.set_len(MAX_PROOF_LEN as u64 + 1).unwrap();
    drop(handle);
    let out = run(&dir, &owned(&member_args(&fix, &big)));
    assert_eq!(out.code, 2, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("member length exceeds"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_member_of_another_version_exits_five() {
    let dir = work();
    let fix = fix();
    let mut bytes = fix.member.clone();
    let header = cretula::frozen::member::HEADER.len();
    assert_eq!(bytes[header - 2], b'1');
    bytes[header - 2] = b'2';
    let file = write_file(&dir, "two.member", &bytes);
    let out = run(&dir, &owned(&member_args(&fix, &file)));
    assert_eq!(out.code, 5, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.contains("math fail\n"), "{}", out.stdout);
    assert!(out.stdout.contains("not supported"), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn as_of_ms_is_a_usage_error() {
    let dir = work();
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let mut args = member_args(&fix, &file);
    args.insert(1, "--as-of-ms".to_owned());
    args.insert(2, "0".to_owned());
    let out = run(&dir, &owned(&args));
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pack_without_trust_material_is_a_usage_error() {
    let dir = work();
    let out = run(&dir, &["pack", "absent.vpk"]);
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert!(out.stderr.contains("missing --trust"), "{}", out.stderr);

    let genesis = fill(1).to_hex();
    let pin = format!("0:{genesis}");
    let flags = |extra: &[&str]| -> Vec<String> {
        let mut args: Vec<String> = ["pack", "--trust", "t.vtb", "--genesis", genesis.as_str(), "--profile", "p.ce", "--manifest", "m.txt"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args.push("absent.vpk".to_owned());
        args
    };
    let out = run(&dir, &owned(&flags(&[])));
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert!(out.stderr.contains("missing --min-anchor"), "{}", out.stderr);

    let upper = format!("1:{}", fill(0xab).to_hex().to_uppercase());
    for bad in ["1", ":", "01:00", "-1:x", upper.as_str()] {
        let out = run(&dir, &owned(&flags(&["--min-anchor", bad])));
        assert_eq!(out.code, 4, "{bad}: {}\n{}", out.stdout, out.stderr);
        assert!(out.stderr.contains("bad --min-anchor"), "{bad}: {}", out.stderr);
    }

    let out = run(&dir, &owned(&flags(&["--min-anchor", pin.as_str(), "--as-of-ms", "1"])));
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(out.stderr.contains("--as-of-ms"), "{}", out.stderr);

    let out = run(&dir, &owned(&flags(&["--min-anchor", pin.as_str(), "--root", genesis.as_str()])));
    assert_eq!(out.code, 4, "{}\n{}", out.stdout, out.stderr);
    assert!(!dir.join("absent.vpk").exists());
    let _ = fs::remove_dir_all(&dir);
}

/// A VPK 1.0 local pack and the trusted inputs `pack` reads before it.
#[cfg(unix)]
fn local_pack_files(dir: &Path) -> Vec<String> {
    use cretula::build::{DumpSource, FreezeProfile, build_pack};
    use cretula::ce::Value;
    use cretula::frozen_profile::{ProfileTree, ReleaseProfile, TableProfile};
    use cretula::record::Field;
    use cretula::vtx::{self, Dump};

    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "a1".to_owned(),
            fields: vec![Field { name: "title".to_owned(), nonce: [1; 16], value: Value::Str("hello".to_owned()) }],
        }],
    })
    .unwrap();
    let pack = write_file(dir, "local.vpk", &build_pack(&src, &FreezeProfile::default()).unwrap());
    let profile = ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![TableProfile {
            name: "cards".to_owned(),
            schema_version: 1,
            columns: vec!["title".to_owned()],
            cut_prefixes: Vec::new(),
            cut_fields: Vec::new(),
        }],
    };
    let profile = write_file(dir, "profile.ce", &profile.to_ce().unwrap());
    let manifest = write_file(dir, "manifest.txt", b"cretula-manifest 1\n");
    let trust = write_file(dir, "trust.vtb", b"not read for a local pack");
    let genesis = fill(1).to_hex();
    let path = |p: &Path| p.to_str().unwrap().to_owned();
    vec![
        "pack".to_owned(),
        "--trust".to_owned(),
        path(&trust),
        "--genesis".to_owned(),
        genesis.clone(),
        "--min-anchor".to_owned(),
        format!("0:{genesis}"),
        "--profile".to_owned(),
        path(&profile),
        "--manifest".to_owned(),
        path(&manifest),
        path(&pack),
    ]
}


#[test]
fn verifier_source_has_no_database_git_or_network() {
    let src = include_str!("../src/bin/cretula-verify.rs");
    for banned in [
        "std::net",
        "TcpStream",
        "Command::new",
        "gitsrc",
        "cretula::storage",
        "cretula::replay",
        "cretula::evidence",
    ] {
        assert!(!src.contains(banned), "{banned}");
    }
}

#[cfg(unix)]
#[test]
fn process_does_not_invoke_git_or_write_a_database() {
    let dir = work();
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let marker = dir.join("invoked");
    for name in ["git", "ssh", "curl", "nc"] {
        let path = bin.join(name);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\necho {name} >> '{}'\nexit 99\n",
                marker.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
    let fix = fix();
    let file = write_file(&dir, "one.member", &fix.member);
    let pack_args = local_pack_files(&dir);
    for (args, want) in [(member_args(&fix, &file), 0), (pack_args, 3)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cretula-verify"));
        cmd.args(owned(&args))
            .current_dir(&dir)
            .env("PATH", &bin)
            .env("GIT_DIR", &dir)
            .env("GIT_EXEC_PATH", &bin);
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(want), "{}", String::from_utf8_lossy(&output.stderr));
        if want == 3 {
            assert!(String::from_utf8_lossy(&output.stdout).contains("verdict: local-pack\n"));
        }
        assert!(!marker.exists(), "tool invoked {}", fs::read_to_string(&marker).unwrap_or_default());
    }
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|ent| ent.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"one.member".to_owned()), "{names:?}");
    assert!(names.contains(&"local.vpk".to_owned()), "{names:?}");
    assert!(names.contains(&"bin".to_owned()), "{names:?}");
    assert_eq!(names.len(), 6, "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with(".db") || n == "store"), "{names:?}");
    let _ = fs::remove_dir_all(&dir);
}
