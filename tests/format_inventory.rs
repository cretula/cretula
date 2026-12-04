// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Verifies `docs/spec/FORMAT_INVENTORY.md` against the source tree.
//!
//! Checks four invariants:
//! 1. All 21 byte formats are present in Table 1 with complete columns and valid
//!    `file:line` source anchors.
//! 2. Every module-level `MAX_*`, `*_MAX`, `*_VERSION`, `*_MINOR`, `FORMAT`,
//!    and `IX_FORMAT` constant in the 23 serialization modules matches Table 2
//!    one-to-one (file, line, name, value, and cross-referenced format IDs).
//! 3. All 15 stored public-key and signature fields (including all D2 bare-key
//!    and signature fields) are present in Table 3 and anchored to real source
//!    lines, and every `src/` module decoding stored keys/signatures is covered.
//! 4. All 7 `PublicKey::is_rsa()` call sites across `src/` match Table 4
//!    one-to-one.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const INVENTORY_REL: &str = "docs/spec/FORMAT_INVENTORY.md";

/// Serialization-related modules scanned for `MAX_*`, `*_MAX`, `*_VERSION`,
/// `*_MINOR`, `FORMAT`, and `IX_FORMAT` constants. Non-serialization modules
/// (such as `src/gitsrc.rs` and `src/dump.rs`, which define internal runtime
/// constants like `MAX_STDERR` and `MAX_WORKERS`) are intentionally excluded.
const SERIALIZATION_MODULES: &[&str] = &[
    "src/ce.rs",
    "src/evidence/anchor.rs",
    "src/evidence/batch.rs",
    "src/evidence/claim.rs",
    "src/evidence/mod.rs",
    "src/evidence/seal.rs",
    "src/evidence/trust_bundle.rs",
    "src/frozen/format.rs",
    "src/frozen/member.rs",
    "src/frozen/recomputed.rs",
    "src/frozen_profile.rs",
    "src/frozen_state.rs",
    "src/j1_state.rs",
    "src/prolly.rs",
    "src/proof.rs",
    "src/rebuild_authorization.rs",
    "src/record.rs",
    "src/storage/local.rs",
    "src/storage/logfmt.rs",
    "src/storage/mod.rs",
    "src/systables.rs",
    "src/vlz.rs",
    "src/vtx.rs",
];

const REQUIRED_FORMAT_IDS: &[&str] = &[
    "proof-text",
    "proof-bin",
    "slice",
    "member",
    "recomputed",
    "vpk-1.0",
    "vpk-1.1",
    "vtb1",
    "vps1",
    "seal",
    "anchor",
    "claim",
    "batch",
    "maint-auth",
    "grants",
    "guard-freeze",
    "hold-leaf",
    "vlog",
    "vidx",
    "vtx",
    "vlz1",
];

/// Required public-key / signature field IDs and a token expected on each row's
/// primary `File:Line`.
const REQUIRED_KEY_SIG_FIELDS: &[(&str, &str)] = &[
    ("anchor.owner_keys", "owner_keys"),
    ("anchor.maintainer_keys", "maintainer_keys"),
    ("anchor.release_keys", "release_keys"),
    ("anchor.automation_keys", "automation_keys"),
    ("anchor.revoked.key", "r.key"),
    ("anchor.sigs", "self.sigs"),
    ("actors.keys", "keys"),
    ("actors.revoked", "revoked"),
    ("guard.freeze.sig", "pub sig:"),
    ("hold_leaf.signer", "pub signer:"),
    ("grants.sigs", "pub sigs:"),
    ("maint_auth.key_fingerprint", "pub key_fingerprint:"),
    ("maint_auth.sshsig", "sshsig:"),
    ("claims.sig", "pub sig:"),
    ("seals.sig", "\"alg\""),
];

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_text(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn read_lines(rel: &str) -> Vec<String> {
    read_text(rel).lines().map(str::to_owned).collect()
}

/// Splits one Markdown table row on unescaped `|`, trimming each cell.
fn split_md_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    assert!(
        trimmed.starts_with('|') && trimmed.ends_with('|'),
        "malformed markdown table row: {line}"
    );
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' && chars.peek() == Some(&'|') {
            chars.next();
            cur.push('|');
        } else if ch == '|' {
            cells.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    cells.push(cur.trim().to_owned());
    cells
}

fn is_separator_row(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':' || ch == ' '))
}

/// Extracts data rows (excluding header and separator) of the Markdown table
/// immediately under a `## ` section whose heading starts with `heading_prefix`.
fn parse_section_table(doc: &str, heading_prefix: &str) -> Vec<Vec<String>> {
    let mut in_section = false;
    let mut seen_header = false;
    let mut seen_sep = false;
    let mut rows = Vec::new();

    for line in doc.lines() {
        let t = line.trim();
        if t.starts_with("## ") {
            if in_section {
                break;
            }
            if t.starts_with(heading_prefix) {
                in_section = true;
            }
            continue;
        }
        if !in_section {
            continue;
        }
        if !t.starts_with('|') {
            if seen_sep {
                break;
            }
            continue;
        }
        let cells = split_md_row(t);
        if !seen_header {
            seen_header = true;
        } else if !seen_sep {
            assert!(
                is_separator_row(&cells),
                "expected separator row under {heading_prefix}, got: {t}"
            );
            seen_sep = true;
        } else {
            rows.push(cells);
        }
    }

    assert!(in_section, "section `{heading_prefix}` not found in {INVENTORY_REL}");
    assert!(seen_sep, "table under `{heading_prefix}` missing header/separator");
    rows
}

fn strip_code_ticks(s: &str) -> &str {
    s.trim().trim_matches('`')
}

/// Parses a `src/foo/bar.rs:123` reference.
fn parse_file_line(token: &str) -> Option<(String, usize)> {
    let clean = strip_code_ticks(token);
    let (file, line_str) = clean.rsplit_once(':')?;
    if !file.starts_with("src/") || !file.ends_with(".rs") {
        return None;
    }
    let line_no = line_str.parse::<usize>().ok()?;
    if line_no == 0 {
        return None;
    }
    Some((file.to_owned(), line_no))
}

/// Finds every `` `src/...:<line>` `` backtick-quoted location inside `text`.
fn extract_backtick_locations(text: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        let inside = &rest[..end];
        if let Some(loc) = parse_file_line(inside) {
            out.push(loc);
        }
        rest = &rest[end + 1..];
    }
    out
}

fn assert_valid_source_line(
    cache: &mut BTreeMap<String, Vec<String>>,
    file: &str,
    line_no: usize,
    context: &str,
) -> String {
    let lines = cache.entry(file.to_owned()).or_insert_with(|| read_lines(file));
    let line = lines
        .get(line_no - 1)
        .unwrap_or_else(|| panic!("{context}: `{file}:{line_no}` is past EOF ({} lines)", lines.len()));
    assert!(
        !line.trim().is_empty(),
        "{context}: `{file}:{line_no}` points to a blank line"
    );
    line.clone()
}

fn matches_const_name(name: &str) -> bool {
    name.starts_with("MAX_")
        || name.ends_with("_MAX")
        || name.ends_with("_VERSION")
        || name.ends_with("_MINOR")
        || name == "FORMAT"
        || name == "IX_FORMAT"
}

/// Parses a column-0 `const` declaration line and returns `(name, rhs_value)`.
fn parse_module_const(line: &str) -> Option<(String, String)> {
    if line.starts_with(' ') || line.starts_with('\t') {
        return None;
    }
    let rest = if let Some(after) = line.strip_prefix("pub const ") {
        after
    } else if let Some(after) = line.strip_prefix("pub(") {
        let (_, tail) = after.split_once(") const ")?;
        tail
    } else {
        line.strip_prefix("const ")?
    };

    let (name, tail) = rest.split_once(':')?;
    let name = name.trim();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return None;
    }
    let (_, rhs_raw) = tail.split_once('=')?;
    let rhs = rhs_raw.trim().trim_end_matches(';').trim();
    Some((name.to_owned(), rhs.to_owned()))
}

fn collect_rs_files(dir: &Path, root: &Path, out: &mut Vec<String>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, root, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let rel = path
                .strip_prefix(root)
                .expect("strip prefix")
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

#[test]
fn byte_formats_table_is_complete_and_anchored() {
    let doc = read_text(INVENTORY_REL);
    let rows = parse_section_table(&doc, "## 1. Byte Formats");
    let mut cache = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            13,
            "Table 1 row {} must have 13 columns, got {}",
            idx + 1,
            row.len()
        );
        for (col_idx, cell) in row.iter().enumerate() {
            assert!(
                !cell.trim().is_empty(),
                "Table 1 row {} col {} is empty",
                idx + 1,
                col_idx + 1
            );
        }

        let id = strip_code_ticks(&row[0]);
        assert!(
            seen_ids.insert(id.to_owned()),
            "duplicate format ID `{id}` in Table 1"
        );

        let class = row[2].as_str();
        assert!(
            class == "Verification" || class == "Storage",
            "Table 1 `{id}` has invalid Class `{class}` (expected Verification or Storage)"
        );

        let anchor = parse_file_line(&row[12]).unwrap_or_else(|| {
            panic!(
                "Table 1 `{id}` Source Anchor must be `src/...:<line>`, got `{}`",
                row[12]
            )
        });
        assert_valid_source_line(&mut cache, &anchor.0, anchor.1, &format!("Table 1 `{id}` anchor"));

        // Verify every `src/...:<line>` reference mentioned anywhere in the row.
        for cell in row {
            for (file, line_no) in extract_backtick_locations(cell) {
                assert_valid_source_line(&mut cache, &file, line_no, &format!("Table 1 `{id}` ref"));
            }
        }
    }

    let required: BTreeSet<String> = REQUIRED_FORMAT_IDS.iter().map(|s| (*s).to_owned()).collect();
    let missing: Vec<&String> = required.difference(&seen_ids).collect();
    let extra: Vec<&String> = seen_ids.difference(&required).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 1 format ID mismatch: missing={missing:?}, extra={extra:?}"
    );
    println!("Table 1 ok: {} byte formats verified against source anchors", rows.len());
}

#[test]
fn serialization_constants_match_source_exactly() {
    // Scoped scan guard: internal non-serialization modules stay out.
    assert!(
        !SERIALIZATION_MODULES.contains(&"src/gitsrc.rs"),
        "src/gitsrc.rs (MAX_STDERR) must not be in SERIALIZATION_MODULES"
    );
    assert!(
        !SERIALIZATION_MODULES.contains(&"src/dump.rs"),
        "src/dump.rs (MAX_WORKERS) must not be in SERIALIZATION_MODULES"
    );

    let doc = read_text(INVENTORY_REL);

    // Collect valid format IDs from Table 1 for cross-reference verification.
    let format_ids: BTreeSet<String> = parse_section_table(&doc, "## 1. Byte Formats")
        .into_iter()
        .map(|row| strip_code_ticks(&row[0]).to_owned())
        .collect();

    // Scan the 23 serialization modules.
    let mut scanned: BTreeMap<(String, usize, String), String> = BTreeMap::new();
    for &module in SERIALIZATION_MODULES {
        let lines = read_lines(module);
        for (idx, line) in lines.iter().enumerate() {
            if let Some((name, rhs)) = parse_module_const(line)
                && matches_const_name(&name)
            {
                scanned.insert((module.to_owned(), idx + 1, name), rhs);
            }
        }
    }

    // Parse Table 2.
    let rows = parse_section_table(&doc, "## 2. Serialization Constants");
    let mut documented: BTreeMap<(String, usize, String), String> = BTreeMap::new();

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            4,
            "Table 2 row {} must have 4 columns, got {}",
            idx + 1,
            row.len()
        );
        let (file, line_no) = parse_file_line(&row[0]).unwrap_or_else(|| {
            panic!(
                "Table 2 row {} File:Line must be `src/...:<line>`, got `{}`",
                idx + 1,
                row[0]
            )
        });
        let name = strip_code_ticks(&row[1]).to_owned();
        let value = strip_code_ticks(&row[3]).to_owned();

        // Cross-reference every listed format ID against Table 1.
        let mut ref_count = 0usize;
        for part in row[2].split(',') {
            let fid = strip_code_ticks(part);
            assert!(
                format_ids.contains(fid),
                "Table 2 `{file}:{line_no}` (`{name}`) references unknown format ID `{fid}`"
            );
            ref_count += 1;
        }
        assert!(ref_count > 0, "Table 2 `{file}:{line_no}` has no format IDs");

        let key = (file.clone(), line_no, name.clone());
        assert!(
            documented.insert(key, value).is_none(),
            "duplicate constant entry `{file}:{line_no}` (`{name}`) in Table 2"
        );
    }

    let scanned_keys: BTreeSet<&(String, usize, String)> = scanned.keys().collect();
    let doc_keys: BTreeSet<&(String, usize, String)> = documented.keys().collect();
    let missing: Vec<&&(String, usize, String)> = scanned_keys.difference(&doc_keys).collect();
    let extra: Vec<&&(String, usize, String)> = doc_keys.difference(&scanned_keys).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 2 serialization constant mismatch:\n  missing from doc: {missing:?}\n  stale/extra in doc: {extra:?}"
    );

    // Check constant RHS values match the source line.
    for (key, doc_val) in &documented {
        let src_val = &scanned[key];
        assert_eq!(
            doc_val, src_val,
            "Table 2 value mismatch for `{}:{}` (`{}`): doc=`{doc_val}`, src=`{src_val}`",
            key.0, key.1, key.2
        );
    }

    println!(
        "Table 2 ok: {} serialization constants across {} modules match source 1-to-1",
        documented.len(),
        SERIALIZATION_MODULES.len()
    );
}

#[test]
fn key_and_signature_fields_table_matches_source() {
    let doc = read_text(INVENTORY_REL);
    let rows = parse_section_table(&doc, "## 3. Public Key and Signature Fields");
    let mut cache = BTreeMap::new();
    let mut seen_fields: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let mut covered_files = BTreeSet::new();

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            6,
            "Table 3 row {} must have 6 columns, got {}",
            idx + 1,
            row.len()
        );
        for (col_idx, cell) in row.iter().enumerate() {
            assert!(
                !cell.trim().is_empty(),
                "Table 3 row {} col {} is empty",
                idx + 1,
                col_idx + 1
            );
        }

        let field_id = strip_code_ticks(&row[0]).to_owned();
        let (file, line_no) = parse_file_line(&row[5]).unwrap_or_else(|| {
            panic!(
                "Table 3 `{field_id}` File:Line must be `src/...:<line>`, got `{}`",
                row[5]
            )
        });
        assert_valid_source_line(&mut cache, &file, line_no, &format!("Table 3 `{field_id}`"));
        covered_files.insert(file.clone());

        for cell in row {
            for (ref_file, ref_line) in extract_backtick_locations(cell) {
                assert_valid_source_line(&mut cache, &ref_file, ref_line, &format!("Table 3 `{field_id}` ref"));
                covered_files.insert(ref_file);
            }
        }

        assert!(
            seen_fields.insert(field_id.clone(), (file, line_no)).is_none(),
            "duplicate Field ID `{field_id}` in Table 3"
        );
    }

    let required_map: BTreeMap<String, &str> = REQUIRED_KEY_SIG_FIELDS
        .iter()
        .map(|&(id, tok)| (id.to_owned(), tok))
        .collect();
    let required_ids: BTreeSet<&String> = required_map.keys().collect();
    let seen_ids: BTreeSet<&String> = seen_fields.keys().collect();
    let missing: Vec<&&String> = required_ids.difference(&seen_ids).collect();
    let extra: Vec<&&String> = seen_ids.difference(&required_ids).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 3 key/signature field mismatch: missing={missing:?}, extra={extra:?}"
    );

    for (field_id, expected_token) in &required_map {
        let (file, line_no) = &seen_fields[field_id];
        let src_line = assert_valid_source_line(&mut cache, file, *line_no, field_id);
        assert!(
            src_line.contains(expected_token),
            "Table 3 `{field_id}` points to `{file}:{line_no}` which does not contain `{expected_token}`: {src_line}"
        );
    }

    // Verify every production module that decodes stored keys/signatures is covered in Table 3.
    let root = repo_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("src"), &root, &mut rs_files);
    for rel in rs_files {
        if rel == "src/evidence/sig.rs" || rel.ends_with("_tests.rs") {
            continue;
        }
        let content = read_text(&rel);
        let decodes_stored_key_or_sig = content.lines().any(|line| {
            let trimmed = line.trim();
            !trimmed.starts_with("//")
                && (trimmed.contains("PublicKey::from_bytes(")
                    || trimmed.contains("Sig::from_value(")
                    || trimmed.contains("Sig::from_blob("))
        });
        if decodes_stored_key_or_sig {
            assert!(
                covered_files.contains(&rel),
                "`{rel}` decodes stored public keys or signatures but is not covered in Table 3"
            );
        }
    }

    println!(
        "Table 3 ok: {} key/signature fields verified across {} source files",
        rows.len(),
        covered_files.len()
    );
}

#[test]
fn is_rsa_call_sites_match_source_exactly() {
    let root = repo_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("src"), &root, &mut rs_files);

    let mut scanned = BTreeSet::new();
    for rel in rs_files {
        let lines = read_lines(&rel);
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("is_rsa") && !trimmed.contains("fn is_rsa") {
                scanned.insert((rel.clone(), idx + 1));
            }
        }
    }

    let doc = read_text(INVENTORY_REL);
    let rows = parse_section_table(&doc, "## 4. `PublicKey::is_rsa()` Call Sites");
    let mut documented = BTreeSet::new();

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            3,
            "Table 4 row {} must have 3 columns, got {}",
            idx + 1,
            row.len()
        );
        for (col_idx, cell) in row.iter().enumerate() {
            assert!(
                !cell.trim().is_empty(),
                "Table 4 row {} col {} is empty",
                idx + 1,
                col_idx + 1
            );
        }
        let loc = parse_file_line(&row[0]).unwrap_or_else(|| {
            panic!(
                "Table 4 row {} File:Line must be `src/...:<line>`, got `{}`",
                idx + 1,
                row[0]
            )
        });
        assert!(
            documented.insert(loc.clone()),
            "duplicate is_rsa call site `{}:{}` in Table 4",
            loc.0,
            loc.1
        );
    }

    assert_eq!(
        scanned.len(),
        7,
        "expected 7 is_rsa() call sites in src/, found {}: {scanned:?}",
        scanned.len()
    );
    let missing: Vec<&(String, usize)> = scanned.difference(&documented).collect();
    let extra: Vec<&(String, usize)> = documented.difference(&scanned).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 4 is_rsa() call site mismatch: missing={missing:?}, extra={extra:?}"
    );

    println!("Table 4 ok: all {} PublicKey::is_rsa() call sites match source 1-to-1", documented.len());
}
