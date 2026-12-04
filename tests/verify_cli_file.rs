// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `cretula-verify file --key <file> --namespace <ns> --sig <file.sig>
//! <file>` against the `ssh-keygen -Y sign` vectors in
//! `tests/data/verify_armored_key/` (namespace `cretula-file-test`).
//!
//! Exit codes: 0 accepted, 2 the signature or its framing is wrong, 3 not
//! that key or not that namespace, 4 usage, 5 unsupported key type or
//! allowed_signers option.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const NS: &str = "cretula-file-test";

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/verify_armored_key").join(name)
}

fn work() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cretula-verify-file-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("work dir");
    path
}

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Out {
    let output = Command::new(env!("CARGO_BIN_EXE_cretula-verify")).args(args).output().expect("run");
    Out {
        code: output.status.code().expect("exit code"),
        stdout: String::from_utf8(output.stdout).expect("stdout"),
        stderr: String::from_utf8(output.stderr).expect("stderr"),
    }
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// `file` with the given key, namespace, signature and message paths.
fn verify(key: &Path, ns: &str, sig: &Path, message: &Path) -> Out {
    run(&["file", "--key", s(key), "--namespace", ns, "--sig", s(sig), s(message)])
}

fn msg() -> PathBuf {
    data("message.txt")
}

/// `prefix` before the type and Base64 fields of a `.pub` file.
fn signer_line(prefix: &str, pub_file: &str) -> String {
    let text = fs::read_to_string(data(pub_file)).expect("pub");
    let mut it = text.split_whitespace();
    let (ty, b64) = (it.next().expect("type"), it.next().expect("base64"));
    format!("{prefix} {ty} {b64}\n")
}

fn assert_report(out: &Out, code: i32, verdict: &str) {
    assert_eq!(out.code, code, "stdout {} stderr {}", out.stdout, out.stderr);
    assert!(out.stdout.starts_with("cretula-verify 1\ninput file\n"), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("verdict: {verdict}\n")), "{}", out.stdout);
    assert!(out.stdout.contains(&format!("namespace: {NS}\n")) || code != 0, "{}", out.stdout);
}

fn assert_usage(out: &Out, needle: &str) {
    assert_eq!(out.code, 4, "stdout {} stderr {}", out.stdout, out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
    assert!(out.stderr.contains(needle), "want {needle:?} in {}", out.stderr);
}

#[test]
fn ed25519_accepted() {
    let out = verify(&data("ed25519.pub"), NS, &data("ed25519.sig"), &msg());
    assert_report(&out, 0, "accepted");
    assert_eq!(out.stdout, format!("cretula-verify 1\ninput file\nverdict: accepted\nkey: ed25519\nnamespace: {NS}\n"));
    eprintln!("{}", out.stdout);
}

#[test]
fn rsa4096_accepted() {
    let out = verify(&data("rsa4096.pub"), NS, &data("rsa4096.sig"), &msg());
    assert_eq!(out.stdout, format!("cretula-verify 1\ninput file\nverdict: accepted\nkey: rsa-4096\nnamespace: {NS}\n"));
    assert_eq!(out.code, 0);
    // Comment and blank lines around the one key line are skipped.
    let dir = work();
    let key = dir.join("release.pub");
    let line = fs::read_to_string(data("rsa4096.pub")).expect("pub");
    fs::write(&key, format!("# release key\r\n\r\n{line}\n# end\n")).expect("key");
    assert_eq!(verify(&key, NS, &data("rsa4096.sig"), &msg()).code, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_namespace_is_3() {
    for (key, sig) in [("ed25519.pub", "ed25519.sig"), ("rsa4096.pub", "rsa4096.sig")] {
        for ns in ["cretula-release", "cretula", "cretula-file-test2"] {
            let out = verify(&data(key), ns, &data(sig), &msg());
            assert_eq!(out.code, 3, "{key} {ns}: {}", out.stdout);
            assert!(out.stdout.contains("verdict: untrusted\n"), "{}", out.stdout);
            assert!(out.stdout.contains(&format!("namespace: {ns}\n")), "{}", out.stdout);
            assert!(out.stdout.contains("reason: SSH signature namespace does not match\n"), "{}", out.stdout);
        }
    }
}

#[test]
fn changed_file_is_2() {
    let dir = work();
    let changed = dir.join("message.txt");
    let mut bytes = fs::read(msg()).expect("message");
    bytes[0] ^= 0x20;
    fs::write(&changed, &bytes).expect("changed");
    for (key, sig) in [("ed25519.pub", "ed25519.sig"), ("rsa4096.pub", "rsa4096.sig")] {
        assert_report(&verify(&data(key), NS, &data(sig), &changed), 2, "bad-signature");
    }
    // A signature file that is not an armored SSH signature.
    let junk = dir.join("junk.sig");
    fs::write(&junk, b"-----BEGIN SSH SIGNATURE-----\nAAAA\n").expect("junk");
    assert_report(&verify(&data("ed25519.pub"), NS, &junk, &msg()), 2, "bad-signature");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn other_key_is_3() {
    for (key, sig) in [
        ("ed25519-other.pub", "ed25519.sig"),
        ("rsa4096.pub", "ed25519.sig"),
        ("ed25519.pub", "rsa4096.sig"),
    ] {
        let out = verify(&data(key), NS, &data(sig), &msg());
        assert_report(&out, 3, "untrusted");
        assert!(out.stdout.contains("reason: SSH signature was made by a different key\n"), "{}", out.stdout);
    }
}

#[test]
fn unsupported_key_is_5() {
    for (key, sig) in [("rsa2048.pub", "rsa2048.sig"), ("ecdsa.pub", "ecdsa.sig")] {
        assert_report(&verify(&data(key), NS, &data(sig), &msg()), 5, "unsupported");
    }
    let dir = work();
    let ca = dir.join("ca");
    fs::write(&ca, signer_line("release-1 cert-authority", "ed25519.pub")).expect("ca");
    assert_report(&verify(&ca, NS, &data("ed25519.sig"), &msg()), 5, "unsupported");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_or_bad_flags_are_4() {
    let (key, sig, m) = (data("ed25519.pub"), data("ed25519.sig"), msg());
    let (key, sig, m) = (s(&key), s(&sig), s(&m));
    assert_usage(&run(&["file", "--namespace", NS, "--sig", sig, m]), "missing --key");
    assert_usage(&run(&["file", "--key", key, "--sig", sig, m]), "missing --namespace");
    assert_usage(&run(&["file", "--key", key, "--namespace", NS, m]), "missing --sig");
    assert_usage(&run(&["file", "--key", key, "--namespace", NS, "--sig", sig]), "missing file");
    assert_usage(&run(&["file", "--key", key, "--namespace", NS, "--sig", sig, m, m]), "too many files");
    assert_usage(&run(&["file", "--key", key, "--key", key, "--namespace", NS, "--sig", sig, m]), "repeated flag --key");
    assert_usage(&run(&["file", "--key", key, "--namespace", NS, "--sig", sig, "--trust", key, m]), "file does not take --trust");
    assert_usage(&run(&["file", "--key", "absent.pub", "--namespace", NS, "--sig", sig, m]), "--key:");
    assert_usage(&run(&["file", "--key", key, "--namespace", NS, "--sig", sig, "absent.txt"]), "cannot stat file");
    // A --key file that is not exactly one key line.
    let dir = work();
    let two = dir.join("two");
    let line = fs::read_to_string(data("ed25519.pub")).expect("pub");
    fs::write(&two, format!("{line}{line}")).expect("two");
    assert_usage(&run(&["file", "--key", s(&two), "--namespace", NS, "--sig", sig, m]), "more than one key line");
    let none = dir.join("none");
    fs::write(&none, "# nothing\n\n").expect("none");
    assert_usage(&run(&["file", "--key", s(&none), "--namespace", NS, "--sig", sig, m]), "no key line");
    let junk = dir.join("junk");
    fs::write(&junk, "not a key\n").expect("junk");
    assert_usage(&run(&["file", "--key", s(&junk), "--namespace", NS, "--sig", sig, m]), "does not hold an OpenSSH");
    // pack and recomputed refuse the file flags.
    assert_usage(&run(&["recomputed", "--key", key]), "recomputed does not take --key");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn empty_namespace_is_4() {
    for (key, sig) in [("ed25519.pub", "ed25519.sig"), ("rsa4096.pub", "rsa4096.sig")] {
        let out = verify(&data(key), "", &data(sig), &msg());
        assert_usage(&out, "empty --namespace");
    }
}

#[test]
fn allowed_signers_lines() {
    let dir = work();
    let cases: [(&str, &str, &str, i32, &str); 7] = [
        ("release-1", "ed25519.pub", "ed25519.sig", 0, "accepted"),
        ("release-1,release-2 namespaces=\"cretula-file-test\"", "rsa4096.pub", "rsa4096.sig", 0, "accepted"),
        ("\"release 1\" namespaces=\"cretula-release,cretula-file-test\"", "ed25519.pub", "ed25519.sig", 0, "accepted"),
        ("release-1 namespaces=\"cretula-release\"", "ed25519.pub", "ed25519.sig", 3, "untrusted"),
        ("release-1", "ed25519-other.pub", "ed25519.sig", 3, "untrusted"),
        ("release-1 valid-before=\"20990101\"", "rsa4096.pub", "rsa4096.sig", 5, "unsupported"),
        ("release-1 namespaces=\"cretula-*\"", "ed25519.pub", "ed25519.sig", 5, "unsupported"),
    ];
    for (i, (prefix, key, sig, code, verdict)) in cases.iter().enumerate() {
        let path = dir.join(format!("allowed_signers_{i}"));
        fs::write(&path, signer_line(prefix, key)).expect("allowed_signers");
        let out = verify(&path, NS, &data(sig), &msg());
        assert_eq!(out.code, *code, "{prefix}: {} {}", out.stdout, out.stderr);
        assert!(out.stdout.contains(&format!("verdict: {verdict}\n")), "{prefix}: {}", out.stdout);
    }
    // Options where the principals belong are a malformed line, not skipped.
    for prefix in ["namespaces=\"cretula-release\"", "cert-authority", "\"release-1\"namespaces=\"cretula-release\""] {
        let path = dir.join("misplaced");
        fs::write(&path, signer_line(prefix, "ed25519.pub")).expect("misplaced");
        assert_usage(&verify(&path, NS, &data("ed25519.sig"), &msg()), "does not hold an OpenSSH");
    }
    let _ = fs::remove_dir_all(&dir);
}
