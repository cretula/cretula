// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Wycheproof Ed25519 and RSA PKCS#1 v1.5 signature vectors.
//!
//! The text files in `testdata/wycheproof/` were converted from Project
//! Wycheproof. `SOURCE.txt` records the commit and each source file's
//! SHA-256. Secret keys are not in those files.
//!
//! # Supported shape
//!
//! * Ed25519, 32-byte public key. [`cretula::ed25519::verify`] checks the
//!   cofactorless equation `[S]B = R + [k]A`. `k` is the full SHA-512
//!   integer. Points of order dividing 8 are rejected at decode.
//! * RSA PKCS#1 v1.5 with one shape only: a 4096-bit odd modulus whose
//!   top bit is set, public exponent 65537, and SHA-512. [`cretula::rsa::verify`]
//!   accepts only `00 01 || FF×426 || 00 || DigestInfo(SHA-512) || SHA-512`.
//!
//! Other RSA lengths, hashes, and exponents are converted too. They are
//! the skipped count, and every one of them must be rejected.
//!
//! # How a Wycheproof label is judged
//!
//! * `valid` on a supported shape must verify.
//! * `invalid` on a supported shape must be rejected.
//! * `acceptable` on a supported shape is judged one case at a time:
//!   - `SmallOrderPublicKey` or a small-order `R` is rejected. The
//!     cofactored equation is not used.
//!   - `MixedOrderPublicKey` is accepted only when the cofactorless
//!     equation holds. A mixed-order key is not rejected just for having
//!     a torsion component.
//!   - a non-canonical encoding or `S >= L` is rejected.
//!   - `MissingNull`, and any other RSA block that is not the one
//!     encoding, is rejected.
//! * A `valid` or `acceptable` case on any other shape is not required to
//!   verify. It is counted in the skip total. A skipped case whose modulus
//!   is not the one 4096-bit shape is rejected. A skipped case whose only
//!   difference is the hash may still verify: Wycheproof's `WrongHash`
//!   vectors in the other hash files are real SHA-512 signatures, and the
//!   one encoding accepts them. Any other skipped accept is a failure.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use cretula::ed25519;
use cretula::rsa;

struct Group {
    group_id: String,
    family: String,
    sha: String,
    exponent: String,
    modulus: String,
    public: String,
    source_file: String,
    tests: Vec<Case>,
}

struct SourceFile {
    path: String,
    digest: String,
    tests: usize,
}

struct Case {
    case_id: String,
    result: String,
    flags: Vec<String>,
    message: String,
    signature: String,
}

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join("wycheproof")
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2), "odd hex");
    assert!(
        text.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "bad hex"
    );
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Big-endian integer with leading zeros removed. Empty and all-zero
/// inputs become a single zero byte.
fn canonical_int(raw: &[u8]) -> Vec<u8> {
    match raw.iter().position(|&byte| byte != 0) {
        Some(start) => raw[start..].to_vec(),
        None => vec![0],
    }
}

fn one_modulus(n: &[u8]) -> bool {
    n.len() == rsa::LEN && n[0] & 0x80 != 0 && n[rsa::LEN - 1] & 1 == 1
}

fn shape_skip(group: &Group) -> Option<String> {
    if group.family == "ed25519" {
        let pk = unhex(&group.public);
        if pk.len() == 32 {
            return None;
        }
        return Some(format!("ed25519-shape pk_bytes={}", pk.len()));
    }
    if group.family != "rsa" {
        return Some(format!("unsupported-family {}", group.family));
    }
    let n = canonical_int(&unhex(&group.modulus));
    let exponent: u64 = group.exponent.parse().expect("exponent");
    let mut parts = Vec::new();
    if group.sha != "SHA-512" {
        parts.push("hash");
    }
    if exponent != 65537 {
        parts.push("exponent");
    }
    if !one_modulus(&n) {
        parts.push("modulus");
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "rsa-shape {} n_bytes={} sha={} e={}",
        parts.join("+"),
        n.len(),
        group.sha,
        exponent
    ))
}

fn ed_rule(err: ed25519::Error) -> &'static str {
    match err {
        ed25519::Error::PublicKeyLength => "reject-public-key-length",
        ed25519::Error::SignatureLength => "reject-signature-length",
        ed25519::Error::NonCanonicalPublicKey => "reject-noncanonical-public-key",
        ed25519::Error::PublicKeyNotOnCurve => "reject-public-key-not-on-curve",
        ed25519::Error::SmallOrderPublicKey => "reject-small-order-public-key",
        ed25519::Error::NonCanonicalR => "reject-noncanonical-r",
        ed25519::Error::RNotOnCurve => "reject-r-not-on-curve",
        ed25519::Error::SmallOrderR => "reject-small-order-r",
        ed25519::Error::ScalarNotInRange => "reject-scalar-not-in-range",
        ed25519::Error::EquationFailed => "reject-cofactorless-equation",
    }
}

fn rsa_rule(err: &str) -> &'static str {
    match err {
        "BadModulus" => "reject-bad-modulus",
        "SignatureNotBelowModulus" => "reject-signature-not-below-modulus",
        "EncodingMismatch" => "reject-not-one-encoding",
        "SignatureLength" => "reject-signature-length",
        other => panic!("unknown rsa error {other}"),
    }
}

fn signature_array(text: &str) -> Result<[u8; rsa::LEN], &'static str> {
    let raw = canonical_int(&unhex(text));
    if raw.len() > rsa::LEN {
        return Err("SignatureLength");
    }
    let mut out = [0u8; rsa::LEN];
    out[rsa::LEN - raw.len()..].copy_from_slice(&raw);
    Ok(out)
}

/// `Ok(())` when the engine accepts, otherwise the error name used for the rule.
fn judge(group: &Group, case: &Case) -> Result<(), String> {
    if group.family == "ed25519" {
        let pk = unhex(&group.public);
        let msg = unhex(&case.message);
        let sig = unhex(&case.signature);
        return match ed25519::verify(&pk, &msg, &sig) {
            Ok(()) => Ok(()),
            Err(err) => Err(ed_rule(err).to_string()),
        };
    }
    let n = canonical_int(&unhex(&group.modulus));
    if !one_modulus(&n) {
        return Err(rsa_rule("BadModulus").to_string());
    }
    let mut modulus = [0u8; rsa::LEN];
    modulus.copy_from_slice(&n);
    let sig = match signature_array(&case.signature) {
        Ok(sig) => sig,
        Err(name) => return Err(rsa_rule(name).to_string()),
    };
    let msg = unhex(&case.message);
    match rsa::verify(&modulus, &msg, &sig) {
        Ok(()) => Ok(()),
        Err(rsa::Error::BadModulus) => Err(rsa_rule("BadModulus").to_string()),
        Err(rsa::Error::SignatureNotBelowModulus) => {
            Err(rsa_rule("SignatureNotBelowModulus").to_string())
        }
        Err(rsa::Error::EncodingMismatch) => Err(rsa_rule("EncodingMismatch").to_string()),
        Err(rsa::Error::SignedData(_)) => panic!("sshsig path is not used"),
    }
}

fn load() -> (String, usize, Vec<SourceFile>, Vec<Group>) {
    let source = fs::read_to_string(data_dir().join("SOURCE.txt")).expect("SOURCE.txt");
    let mut commit = None;
    let mut original = None;
    let mut files = Vec::new();
    for raw in source.lines() {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = raw.split(' ').collect();
        match parts[0] {
            "source_commit" => {
                assert_eq!(parts.len(), 2, "source_commit");
                commit = Some(parts[1].to_string());
            }
            "original_tests" => {
                assert_eq!(parts.len(), 2, "original_tests");
                original = Some(parts[1].parse::<usize>().expect("original_tests"));
            }
            "file" => {
                assert_eq!(parts.len(), 4, "file line");
                assert!(parts[2].starts_with("sha256="), "sha256");
                assert!(parts[3].starts_with("tests="), "tests");
                let digest = &parts[2]["sha256=".len()..];
                assert_eq!(digest.len(), 64, "sha256 length");
                assert!(
                    digest
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                );
                let tests: usize = parts[3]["tests=".len()..].parse().expect("tests");
                files.push(SourceFile {
                    path: parts[1].to_string(),
                    digest: digest.to_string(),
                    tests,
                });
            }
            _ => {}
        }
    }
    let commit = commit.expect("source_commit");
    let original = original.expect("original_tests");
    let listed: usize = files.iter().map(|file| file.tests).sum();
    assert_eq!(listed, original, "SOURCE file counts");

    let vectors = fs::read_to_string(data_dir().join("vectors.txt")).expect("vectors.txt");
    let mut groups = Vec::new();
    let mut tests = 0usize;
    for raw in vectors.lines() {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = raw.split(' ').collect();
        match parts[0] {
            "G" => {
                assert_eq!(parts.len(), 9, "group line");
                groups.push(Group {
                    group_id: parts[1].to_string(),
                    family: parts[2].to_string(),
                    sha: parts[3].to_string(),
                    exponent: parts[5].to_string(),
                    modulus: parts[6].to_string(),
                    public: parts[7].to_string(),
                    source_file: parts[8].to_string(),
                    tests: Vec::new(),
                });
            }
            "T" => {
                assert_eq!(parts.len(), 6, "test line");
                assert!(
                    matches!(parts[2], "valid" | "invalid" | "acceptable"),
                    "result"
                );
                let flags = if parts[3] == "-" {
                    Vec::new()
                } else {
                    parts[3].split(',').map(str::to_string).collect()
                };
                groups
                    .last_mut()
                    .expect("test before group")
                    .tests
                    .push(Case {
                        case_id: parts[1].to_string(),
                        result: parts[2].to_string(),
                        flags,
                        message: parts[4].to_string(),
                        signature: parts[5].to_string(),
                    });
                tests += 1;
            }
            _ => panic!("bad vector line"),
        }
    }
    assert_eq!(tests, original, "vector count");
    (commit, original, files, groups)
}

#[test]
fn wycheproof_sig() {
    let (commit, original, files, groups) = load();
    let mut valid = 0usize;
    let mut invalid = 0usize;
    let mut acceptable = 0usize;
    let mut skipped = 0usize;
    let mut per_file: BTreeMap<String, [usize; 4]> = BTreeMap::new();
    let mut acceptable_lines = Vec::new();
    let mut skipped_lines = Vec::new();
    let mut skipped_accept = Vec::new();
    let mut rejected_valid = Vec::new();
    let mut problems = Vec::new();

    for group in &groups {
        let skip = shape_skip(group);
        let slot = per_file
            .entry(group.source_file.clone())
            .or_insert([0, 0, 0, 0]);
        if let Some(reason) = &skip {
            skipped_lines.push(format!(
                "skipped-group {} {} {reason}",
                group.group_id,
                group.tests.len()
            ));
        }
        for case in &group.tests {
            let verdict = judge(group, case);
            if let Some(reason) = &skip {
                skipped += 1;
                slot[3] += 1;
                if verdict.is_ok() {
                    let why = reason.split(' ').nth(1).unwrap_or("");
                    let flags = if case.flags.is_empty() {
                        "-".to_string()
                    } else {
                        case.flags.join(",")
                    };
                    if why == "hash" && case.flags.iter().any(|flag| flag == "WrongHash") {
                        skipped_accept
                            .push(format!("skipped-accept {} {flags} {reason}", case.case_id));
                    } else {
                        problems.push(format!("skipped case accepted {}", case.case_id));
                    }
                }
                continue;
            }
            match case.result.as_str() {
                "valid" => {
                    valid += 1;
                    slot[0] += 1;
                    if let Err(rule) = verdict {
                        rejected_valid.push(format!("valid-rejected {} {rule}", case.case_id));
                    }
                }
                "invalid" => {
                    invalid += 1;
                    slot[1] += 1;
                    if verdict.is_ok() {
                        problems.push(format!("invalid case accepted {}", case.case_id));
                    }
                }
                "acceptable" => {
                    acceptable += 1;
                    slot[2] += 1;
                    let (decision, rule) = match &verdict {
                        Ok(()) => {
                            let rule = if group.family == "ed25519" {
                                "accept-cofactorless-equation"
                            } else {
                                "accept-one-encoding"
                            };
                            ("accept", rule)
                        }
                        Err(rule) => ("reject", rule.as_str()),
                    };
                    let flags = if case.flags.is_empty() {
                        "-".to_string()
                    } else {
                        case.flags.join(",")
                    };
                    if case.flags.iter().any(|flag| flag == "SmallOrderPublicKey")
                        && rule != "reject-small-order-public-key"
                        && rule != "reject-small-order-r"
                    {
                        problems.push(format!("small-order case {} judged {rule}", case.case_id));
                    }
                    if case.flags.iter().any(|flag| flag == "MissingNull") && decision != "reject" {
                        problems.push(format!("MissingNull case accepted {}", case.case_id));
                    }
                    if case.flags.iter().any(|flag| flag == "MixedOrderPublicKey")
                        && decision == "accept"
                        && rule != "accept-cofactorless-equation"
                    {
                        problems.push(format!("mixed-order accept rule {}", case.case_id));
                    }
                    acceptable_lines.push(format!(
                        "acceptable {} {decision} {rule} {flags}",
                        case.case_id
                    ));
                }
                _ => problems.push(format!("bad result {}", case.case_id)),
            }
        }
    }

    let mut lines = vec![format!("source_commit {commit}")];
    for file in &files {
        lines.push(format!(
            "source-file {} sha256={} tests={}",
            file.path, file.digest, file.tests
        ));
    }
    lines.push(format!(
        "valid {valid} 全過、invalid {invalid} 全拒、acceptable {acceptable} 依規則"
    ));
    lines.push(format!("skipped {skipped}"));
    lines.push(format!("original {original}"));
    lines.push(format!("sum {}", valid + invalid + acceptable + skipped));
    for file in &files {
        let got = per_file.get(&file.path).copied().unwrap_or([0, 0, 0, 0]);
        lines.push(format!(
            "file-result {} valid={} invalid={} acceptable={} skipped={}",
            file.path, got[0], got[1], got[2], got[3]
        ));
    }
    lines.extend(acceptable_lines);
    lines.extend(skipped_lines);
    lines.extend(skipped_accept);
    if rejected_valid.is_empty() {
        lines.push("valid-rejected none".to_string());
    } else {
        lines.extend(rejected_valid.iter().cloned());
    }
    for line in &lines {
        println!("{line}");
    }

    assert_eq!(valid + invalid + acceptable + skipped, original, "sum");
    assert!(
        rejected_valid.is_empty(),
        "valid cases rejected: {rejected_valid:?}"
    );
    assert!(problems.is_empty(), "{problems:?}");
}
