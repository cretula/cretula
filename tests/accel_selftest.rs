// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A failed start-up self-test of hardware SHA-256 falls back to the
//! portable code for the whole process, prints one line on stderr, and
//! still falls back when stderr is a pipe nobody reads. The failure is
//! forced with `CRETULA_OFF=T` (fault-injection builds) in a child process,
//! because the choice is made once per process.

#![cfg(all(feature = "accel", feature = "fault-injection", target_arch = "aarch64"))]
#![forbid(unsafe_code)]

use std::process::{Command, Stdio};

use cretula::hash::sha256::{Fallback, Implementation, implementation, sha256};

const CHILD: &str = "CRETULA_ACCEL_SELFTEST_CHILD";
const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const WARNING: &str = "hardware SHA-256 failed its start-up self-test";

fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Runs only inside the child started by the tests below.
#[test]
fn child_hashes_after_forced_failure() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let got = implementation();
    let want = if std::arch::is_aarch64_feature_detected!("sha2") {
        Implementation::Software(Fallback::SelfTestFailed)
    } else {
        Implementation::Software(Fallback::NotDetected)
    };
    assert_eq!(got, want);
    assert_eq!(hex(sha256(b"abc")), ABC);
    println!("child digest {}", hex(sha256(b"abc")));
}

fn child() -> Command {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "child_hashes_after_forced_failure", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .env("CRETULA_OFF", "T")
        .stdout(Stdio::piped());
    cmd
}

#[test]
fn forced_failure_warns_and_falls_back() {
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    let out = child().stderr(Stdio::piped()).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains(&format!("child digest {ABC}")), "stdout: {stdout}");
    if std::arch::is_aarch64_feature_detected!("sha2") {
        assert_eq!(stderr.matches(WARNING).count(), 1, "stderr: {stderr}");
    }
}

#[test]
fn forced_failure_falls_back_with_stderr_closed() {
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = child().stderr(writer).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "status {:?} stdout: {stdout}", out.status);
    assert!(stdout.contains(&format!("child digest {ABC}")), "stdout: {stdout}");
}
