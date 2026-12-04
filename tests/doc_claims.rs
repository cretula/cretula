// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Banned public claims.
//!
//! The scanner reads `README.md`, `README.zh-TW.md`, `SECURITY.md`,
//! `VERIFYING.md`, `RELEASING.md`, and every file under `docs/`. A hit fails
//! the test unless the same line is
//! a denial, or (for the stored-data phrases only) a disk-encryption
//! suggestion. `docs/security/CLAIMS_CHECKLIST.md` may quote a banned
//! phrase on a line that contains `banned-example:`.
//!
//! Always banned, ASCII (matched without regard to case, with a space or
//! a hyphen before the status word):
//! `FIPS (compliant|certified|validated|compatible|approved)`,
//! `quantum-safe`, `quantum-resistant`, `quantum-proof`,
//! `post-quantum secure`, `CNSA 2.0 compliant`,
//! `NIST[- ](compliant|approved|certified)`,
//! `relies only on SHA-2` and the same sentence with `rely` / `solely`.
//!
//! Always banned, Chinese: 抗量子, 防量子破解, 後量子安全, FIPS 相容,
//! FIPS 認證, 符合 NIST, 符合 CNSA, 只依賴 SHA-2, 整條鏈只依賴 SHA-2.
//!
//! Banned until a Cargo.toml version, then still banned where noted:
//! - 支援後量子簽章 and `post-quantum signature support` before 0.5.
//! - 靜態加密 and `encryption at rest` before 0.7, and after 0.7 until
//!   stored-data encryption ships (`AT_REST_SHIPPED`). A denial, or a
//!   line that points at disk encryption, stays allowed.
//! - 經第三方稽核 and `third-party audited` until an outside audit is
//!   finished (`AUDIT_CLAIM_ALLOWED`).
//!
//! Allowed sentences. These are not exceptions inside the matcher. The
//! test `allowed_hash_sentence_is_not_banned` fails if a pattern starts
//! to catch them:
//! - 證明與資料結構只依賴雜湊
//! - Proofs and data structures rely only on hash functions.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

const FIPS_TAILS: &[&str] = &[
    "compliant",
    "certified",
    "validated",
    "compatible",
    "approved",
];

const NIST_TAILS: &[&str] = &["compliant", "approved", "certified"];

const ALWAYS: &[&str] = &[
    "quantum-safe",
    "quantum-resistant",
    "quantum-proof",
    "post-quantum secure",
    "cnsa 2.0 compliant",
    "relies only on sha-2",
    "rely only on sha-2",
    "relies solely on sha-2",
    "rely solely on sha-2",
    "only relies on sha-2",
    "only rely on sha-2",
    "抗量子",
    "防量子破解",
    "後量子安全",
    "fips 相容",
    "fips 認證",
    "符合 nist",
    "符合 cnsa",
    "只依賴 sha-2",
    "只依賴sha-2",
    "整條鏈只依賴 sha-2",
    "整條鏈只依賴sha-2",
];

const PQ_SUPPORT: &[&str] = &[
    "post-quantum signature support",
    "supports post-quantum signatures",
    "support post-quantum signatures",
    "支援後量子簽章",
];

/// First release that may use the post-quantum support phrase.
const PQ_SUPPORT_FROM: (u32, u32) = (0, 5);

const AT_REST: &[&str] = &["encryption at rest", "靜態加密"];

/// First release that could lift the stored-data phrase. It stays banned
/// while `AT_REST_SHIPPED` is false, including at and after this version.
const AT_REST_FROM: (u32, u32) = (0, 7);

const AT_REST_SHIPPED: bool = false;

const AUDIT: &[&str] = &["third-party audited", "經第三方稽核"];

/// Stays false until an outside audit is finished and a release points at it.
const AUDIT_CLAIM_ALLOWED: bool = false;

const ALLOWED_SENTENCES: &[&str] = &[
    "證明與資料結構只依賴雜湊",
    "Proofs and data structures rely only on hash functions.",
];

const NEGATIVES: &[&str] = &[
    "not", "no", "never", "without", "cannot", "can't", "isn't", "aren't", "doesn't", "don't",
    "won't", "沒有", "不是", "不寫", "不要", "禁止", "不可", "不能", "尚未", "不宣稱", "不做", "不說",
];

const DISK: &[&str] = &[
    "disk encryption",
    "filevault",
    "luks",
    "bitlocker",
    "磁碟加密",
    "請搭配",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn leading_number(text: &str) -> u32 {
    let digits: String = text.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or(0)
}

fn parse_version(text: &str) -> (u32, u32, u32) {
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("version") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim().trim_matches('"');
        let mut parts = rest.split('.');
        let major = leading_number(parts.next().unwrap_or("0"));
        let minor = leading_number(parts.next().unwrap_or("0"));
        let patch = leading_number(parts.next().unwrap_or("0"));
        return (major, minor, patch);
    }
    panic!("Cargo.toml has no version");
}

fn below(version: (u32, u32, u32), gate: (u32, u32)) -> bool {
    (version.0, version.1) < gate
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn has_word(hay: &str, word: &str) -> bool {
    let bytes = hay.as_bytes();
    let needle = word.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let mut index = 0;
    while index + needle.len() <= bytes.len() {
        if &bytes[index..index + needle.len()] == needle {
            let before = index == 0 || !word_byte(bytes[index - 1]);
            let after_at = index + needle.len();
            let after = after_at == bytes.len() || !word_byte(bytes[after_at]);
            if before && after {
                return true;
            }
        }
        index += 1;
    }
    false
}

fn has_negation(lower: &str, original: &str) -> bool {
    NEGATIVES.iter().any(|word| {
        if word.is_ascii() {
            has_word(lower, word)
        } else {
            original.contains(word)
        }
    })
}

fn has_disk_hint(lower: &str, original: &str) -> bool {
    DISK.iter().any(|word| {
        if word.is_ascii() {
            lower.contains(word)
        } else {
            original.contains(word)
        }
    })
}

fn separated_tail(lower: &str, head: &str, tails: &[&str]) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(head) {
        let at = from + rel;
        let after = at + head.len();
        from = after;
        if at > 0 && word_byte(bytes[at - 1]) {
            continue;
        }
        let rest = lower[after..].trim_start_matches([' ', '\t', '-']);
        if rest.len() == lower[after..].len() {
            continue;
        }
        for tail in tails {
            if rest.starts_with(tail) {
                let end = tail.len();
                let boundary = rest.len() == end || !word_byte(rest.as_bytes()[end]);
                if boundary {
                    return true;
                }
            }
        }
    }
    false
}

fn phrase_present(lower: &str, phrase: &str) -> bool {
    let Some(at) = lower.find(phrase) else {
        return false;
    };
    let bytes = lower.as_bytes();
    let end = at + phrase.len();
    let before = at == 0 || !word_byte(bytes[at - 1]);
    let after = end == bytes.len() || !word_byte(bytes[end]);
    before && after
}

fn violations(line: &str, version: (u32, u32, u32), checklist: bool) -> Vec<&'static str> {
    if checklist && line.contains("banned-example:") {
        return Vec::new();
    }
    let lower = line.to_lowercase();
    let neg = has_negation(&lower, line);
    let disk = has_disk_hint(&lower, line);
    let mut hits = Vec::new();
    if !neg && separated_tail(&lower, "fips", FIPS_TAILS) {
        hits.push("FIPS status word");
    }
    if !neg && separated_tail(&lower, "nist", NIST_TAILS) {
        hits.push("NIST status word");
    }
    for phrase in ALWAYS {
        if !neg && phrase_present(&lower, phrase) {
            hits.push(phrase);
        }
    }
    if below(version, PQ_SUPPORT_FROM) {
        for phrase in PQ_SUPPORT {
            if !neg && phrase_present(&lower, phrase) {
                hits.push(phrase);
            }
        }
    }
    let at_rest_banned = below(version, AT_REST_FROM) || !AT_REST_SHIPPED;
    if at_rest_banned && !neg && !disk {
        for phrase in AT_REST {
            if phrase_present(&lower, phrase) {
                hits.push(phrase);
            }
        }
    }
    if !AUDIT_CLAIM_ALLOWED && !neg {
        for phrase in AUDIT {
            if phrase_present(&lower, phrase) {
                hits.push(phrase);
            }
        }
    }
    hits
}

fn is_checklist(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some("CLAIMS_CHECKLIST.md")
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("read {}: {err}", dir.display()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn scanned_files() -> Vec<PathBuf> {
    let base = root();
    let mut files = vec![
        base.join("README.md"),
        base.join("README.zh-TW.md"),
        base.join("SECURITY.md"),
        base.join("VERIFYING.md"),
        base.join("RELEASING.md"),
    ];
    walk(&base.join("docs"), &mut files);
    files
}

fn cargo_version() -> (u32, u32, u32) {
    let text = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    parse_version(&text)
}

#[test]
fn public_docs_have_no_banned_claim() {
    let version = cargo_version();
    let mut hits = Vec::new();
    for path in scanned_files() {
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let checklist = is_checklist(&path);
        for (index, line) in text.lines().enumerate() {
            for hit in violations(line, version, checklist) {
                hits.push(format!("{}:{}: {hit}", path.display(), index + 1));
            }
        }
    }
    assert!(hits.is_empty(), "banned claims:\n{}", hits.join("\n"));
}

#[test]
fn allowed_hash_sentence_is_not_banned() {
    let version = (0, 2, 0);
    for sentence in ALLOWED_SENTENCES {
        let hits = violations(sentence, version, false);
        assert!(hits.is_empty(), "{sentence:?} -> {hits:?}");
    }
    let crypto = fs::read_to_string(root().join("docs/security/CRYPTO.md")).expect("CRYPTO.md");
    for sentence in ALLOWED_SENTENCES {
        assert!(crypto.contains(sentence), "CRYPTO.md missing {sentence}");
    }
    assert!(!violations("relies only on SHA-2", version, false).is_empty());
    assert!(!violations("整條鏈只依賴 SHA-2", version, false).is_empty());
}

#[test]
fn fips_validated_is_banned_and_a_denial_is_not() {
    let version = (0, 2, 0);
    assert!(!violations("FIPS validated", version, false).is_empty());
    assert!(!violations("This module is FIPS validated.", version, false).is_empty());
    assert!(violations("This project is not FIPS validated.", version, false).is_empty());
    assert!(violations("FIPS 180-4", version, false).is_empty());
    assert!(violations("no FIPS 140 validation", version, false).is_empty());
}

#[test]
fn chinese_quantum_phrase_is_banned() {
    let version = (0, 2, 0);
    assert!(!violations("抗量子", version, false).is_empty());
    assert!(!violations("本產品抗量子。", version, false).is_empty());
    assert!(violations("不是抗量子。", version, false).is_empty());
}

#[test]
fn post_quantum_support_phrase_is_banned_before_0_5() {
    assert!(!violations("支援後量子簽章", (0, 2, 0), false).is_empty());
    assert!(!violations("post-quantum signature support", (0, 1, 0), false).is_empty());
    assert!(!violations("支援後量子簽章", (0, 4, 9), false).is_empty());
    assert!(violations("支援後量子簽章", (0, 5, 0), false).is_empty());
    assert!(violations("post-quantum signature support", (0, 5, 0), false).is_empty());
}

#[test]
fn encryption_at_rest_stays_banned_until_it_ships() {
    assert!(!violations("encryption at rest", (0, 2, 0), false).is_empty());
    assert!(!violations("靜態加密", (0, 7, 0), false).is_empty());
    assert!(violations("沒有靜態加密，請搭配磁碟加密。", (0, 2, 0), false).is_empty());
    assert!(violations("Use disk encryption, not encryption at rest.", (0, 2, 0), false).is_empty());
}

#[test]
fn audit_phrase_is_banned_and_nearby_wording_is_not() {
    let version = (0, 2, 0);
    assert!(!violations("third-party audited", version, false).is_empty());
    assert!(!violations("經第三方稽核", version, false).is_empty());
    let english = "The cryptographic code is implemented in this crate and has not had a third-party security audit.";
    let chinese = "密碼學程式是自行實作，尚未經第三方安全稽核。";
    assert!(violations(english, version, false).is_empty(), "{english}");
    assert!(violations(chinese, version, false).is_empty(), "{chinese}");
}

#[test]
fn checklist_example_lines_do_not_count() {
    let version = (0, 2, 0);
    let line = "- banned-example: FIPS validated";
    assert!(violations(line, version, true).is_empty());
    assert!(!violations("FIPS validated", version, true).is_empty());
}

#[test]
fn package_version_parses() {
    assert_eq!(parse_version("version = \"0.1.0\"\n"), (0, 1, 0));
    assert_eq!(parse_version("version = \"0.2.0\"\n"), (0, 2, 0));
    assert!(cargo_version() >= (0, 1, 0));
}
