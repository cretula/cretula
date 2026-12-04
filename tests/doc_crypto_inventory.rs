// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The signature codes in three places must be the same list.
//!
//! - the registry table in `src/evidence/sig.rs`
//! - the registry table in `docs/security/CRYPTO.md`
//! - numeric `code` rows in `docs/security/crypto_assets.txt`
//!
//! A row added to only one of them fails this test. Hashes and the field
//! nonce are not signature codes; each of those names must still appear
//! in `CRYPTO.md`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Code {
    code: u8,
    name: String,
}

#[derive(Debug)]
struct Asset {
    code: Option<u8>,
    name: String,
    quantum_weak: bool,
    state: String,
    location: String,
}

fn cells(line: &str) -> Vec<String> {
    line.split('|')
        .map(|cell| cell.trim().to_string())
        .filter(|cell| !cell.is_empty())
        .collect()
}

fn is_rule(cell: &str) -> bool {
    !cell.is_empty() && cell.chars().all(|c| c == '-' || c == ':')
}

fn code_and_name(line: &str) -> Option<Code> {
    let fields = cells(line);
    if fields.len() < 2 || fields[0] == "code" || is_rule(&fields[0]) {
        return None;
    }
    let code: u8 = fields[0].parse().ok()?;
    Some(Code {
        code,
        name: fields[1].clone(),
    })
}

fn codes_in_sig(text: &str) -> Vec<Code> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("//!")?;
            code_and_name(rest)
        })
        .collect()
}

fn codes_in_crypto_md(text: &str) -> Vec<Code> {
    text.lines().filter_map(code_and_name).collect()
}

fn assets(text: &str) -> Vec<Asset> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim().trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<String> = line.split('|').map(|cell| cell.trim().to_string()).collect();
        assert!(
            fields.len() >= 11,
            "asset row needs 11 fields, got {}: {line}",
            fields.len()
        );
        let code = match fields[0].as_str() {
            "-" => None,
            other => Some(other.parse::<u8>().unwrap_or_else(|err| {
                panic!("bad code {other}: {err}");
            })),
        };
        let quantum_weak = match fields[9].as_str() {
            "yes" => true,
            "no" => false,
            other => panic!("quantum_weak must be yes or no, got {other}"),
        };
        rows.push(Asset {
            code,
            name: fields[1].clone(),
            quantum_weak,
            state: fields[10].clone(),
            location: fields[8].clone(),
        });
    }
    rows
}

fn code_set(rows: &[Code]) -> BTreeSet<Code> {
    rows.iter().cloned().collect()
}

#[test]
fn signature_codes_match_across_registry_assets_and_crypto_md() {
    let base = root();
    let sig = fs::read_to_string(base.join("src/evidence/sig.rs")).expect("sig.rs");
    let crypto = fs::read_to_string(base.join("docs/security/CRYPTO.md")).expect("CRYPTO.md");
    let asset_text =
        fs::read_to_string(base.join("docs/security/crypto_assets.txt")).expect("assets");
    assert!(
        sig.contains("| 1 | Ed25519 |"),
        "signature registry table was not found"
    );
    let from_sig = codes_in_sig(&sig);
    let from_md = codes_in_crypto_md(&crypto);
    let from_assets: Vec<Code> = assets(&asset_text)
        .into_iter()
        .filter_map(|row| {
            row.code.map(|code| Code {
                code,
                name: row.name,
            })
        })
        .collect();
    assert!(from_sig.len() >= 4, "expected the four registry rows");
    assert_eq!(
        code_set(&from_sig),
        code_set(&from_md),
        "sig.rs and CRYPTO.md list different signature codes"
    );
    assert_eq!(
        code_set(&from_sig),
        code_set(&from_assets),
        "sig.rs and crypto_assets.txt list different signature codes"
    );
    assert_eq!(from_sig.len(), code_set(&from_sig).len(), "duplicate code in sig.rs");
}

#[test]
fn quantum_weakness_only_on_ed25519_and_rsa_4096() {
    let text = fs::read_to_string(root().join("docs/security/crypto_assets.txt")).expect("assets");
    let rows = assets(&text);
    assert!(!rows.is_empty());
    for row in &rows {
        let expect = matches!(row.code, Some(1) | Some(2));
        assert_eq!(
            row.quantum_weak, expect,
            "{} quantum_weak",
            row.name
        );
        if matches!(row.code, Some(1) | Some(2)) {
            assert_eq!(row.state, "implemented", "{}", row.name);
        }
        if matches!(row.code, Some(3) | Some(4)) {
            assert_eq!(row.state, "reserved", "{}", row.name);
            assert!(!row.quantum_weak, "{}", row.name);
        }
    }
}

#[test]
fn every_asset_name_is_in_crypto_md_and_locations_exist() {
    let base = root();
    let crypto = fs::read_to_string(base.join("docs/security/CRYPTO.md")).expect("CRYPTO.md");
    let rows = assets(
        &fs::read_to_string(base.join("docs/security/crypto_assets.txt")).expect("assets"),
    );
    for row in &rows {
        assert!(
            crypto.contains(&row.name),
            "CRYPTO.md does not name {}",
            row.name
        );
        for loc in row.location.split_whitespace() {
            let path: &Path = Path::new(loc);
            assert!(
                base.join(path).is_file(),
                "missing location {loc} for {}",
                row.name
            );
        }
    }
}
