// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Verifies `docs/spec/FORMAT_INVENTORY.md` against the source tree.
//!
//! Line numbers in the document are kept as human-readable references and are
//! not matched strictly, so unrelated edits elsewhere in `src/` do not cause
//! false failures. Checks four invariants:
//! 1. All 21 byte formats are present in Table 1 with complete columns,
//!    well-formed `file:line` references to existing files, and expected anchor
//!    tokens present in each format's source file.
//! 2. Every module-level `MAX_*`, `*_MAX`, `*_VERSION`, `*_MINOR`, `FORMAT`,
//!    and `IX_FORMAT` constant in the 23 serialization modules matches Table 2
//!    one-to-one by `(file, const_name)` and value, with valid Table 1 format
//!    IDs.
//! 3. All 15 stored public-key and signature fields (including all D2 bare-key
//!    and signature fields) are present in Table 3 with expected field tokens
//!    in their source files, and every `src/` module decoding stored keys or
//!    signatures is covered.
//! 4. Per-file counts of `PublicKey::is_rsa()` call sites across `src/` match
//!    Table 4 one-to-one (total 7 sites).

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

/// Required byte format IDs and an anchor token expected in each row's
/// `Source Anchor` file (independent of line number).
const REQUIRED_FORMAT_ANCHORS: &[(&str, &str)] = &[
    ("proof-text", "cretula-proof 1"),
    ("proof-bin", "pub const FORMAT: u8 = 1;"),
    ("slice", "const KIND_SLICE: u8 = 2;"),
    ("member", "cretula-member 1"),
    ("recomputed", "cretula/v1/recomputed"),
    ("vpk-1.0", "b\"VPK1\""),
    ("vpk-1.1", "b\"VTRL\""),
    ("vtb1", "b\"VTB1\""),
    ("vps1", "b\"VPS1\""),
    ("seal", "pub struct Seal"),
    ("anchor", "pub struct AnchorStatement"),
    ("claim", "pub struct Claim"),
    ("batch", "pub struct Batch"),
    ("maint-auth", "cretula/v1/maintenance-authorization"),
    ("grants", "pub struct SignedGrant"),
    ("guard-freeze", "pub struct FreezeRow"),
    ("hold-leaf", "pub struct HoldLeaf"),
    ("vlog", "b\"CRETLOG1\""),
    ("vidx", "b\"CRETIDX1\""),
    ("vtx", "cretula-text 1 table="),
    ("vlz1", "b\"VLZ1\""),
];

/// Required public-key / signature field IDs and a token expected in each
/// row's referenced source file (independent of line number).
const REQUIRED_KEY_SIG_FIELDS: &[(&str, &str)] = &[
    ("anchor.owner_keys", "owner_keys"),
    ("anchor.maintainer_keys", "maintainer_keys"),
    ("anchor.release_keys", "release_keys"),
    ("anchor.automation_keys", "automation_keys"),
    ("anchor.revoked.key", "r.key"),
    ("anchor.sigs", "self.sigs"),
    ("actors.keys", "\"keys\""),
    ("actors.revoked", "\"revoked\""),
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

fn read_cached<'a>(cache: &'a mut BTreeMap<String, String>, file: &str) -> &'a str {
    cache.entry(file.to_owned()).or_insert_with(|| read_text(file))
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

fn assert_source_file_exists(cache: &mut BTreeMap<String, String>, file: &str, context: &str) {
    let content = read_cached(cache, file);
    assert!(!content.is_empty(), "{context}: `{file}` is empty");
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
    let mut seen_anchors: BTreeMap<String, String> = BTreeMap::new();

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
        let class = row[2].as_str();
        assert!(
            class == "Verification" || class == "Storage",
            "Table 1 `{id}` has invalid Class `{class}` (expected Verification or Storage)"
        );

        let (anchor_file, _anchor_line) = parse_file_line(&row[12]).unwrap_or_else(|| {
            panic!(
                "Table 1 `{id}` Source Anchor must be `src/...:<line>`, got `{}`",
                row[12]
            )
        });
        assert_source_file_exists(&mut cache, &anchor_file, &format!("Table 1 `{id}` anchor"));
        assert!(
            seen_anchors.insert(id.to_owned(), anchor_file).is_none(),
            "duplicate format ID `{id}` in Table 1"
        );

        // Verify every `src/...:<line>` reference mentioned in the row points to an existing file.
        for cell in row {
            for (file, _line_no) in extract_backtick_locations(cell) {
                assert_source_file_exists(&mut cache, &file, &format!("Table 1 `{id}` ref"));
            }
        }
    }

    let required_map: BTreeMap<String, &str> = REQUIRED_FORMAT_ANCHORS
        .iter()
        .map(|&(id, tok)| (id.to_owned(), tok))
        .collect();
    let required_ids: BTreeSet<&String> = required_map.keys().collect();
    let seen_ids: BTreeSet<&String> = seen_anchors.keys().collect();
    let missing: Vec<&&String> = required_ids.difference(&seen_ids).collect();
    let extra: Vec<&&String> = seen_ids.difference(&required_ids).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 1 format ID mismatch: missing={missing:?}, extra={extra:?}"
    );

    for (id, expected_token) in &required_map {
        let file = &seen_anchors[id];
        let src = read_cached(&mut cache, file);
        assert!(
            src.contains(expected_token),
            "Table 1 `{id}` anchor file `{file}` does not contain `{expected_token}`"
        );
    }

    println!(
        "Table 1 ok: {} byte formats verified against source files and anchor tokens",
        rows.len()
    );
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

    // Scan the 23 serialization modules by (file, const_name) -> value.
    let mut scanned: BTreeMap<(String, String), String> = BTreeMap::new();
    for &module in SERIALIZATION_MODULES {
        let content = read_text(module);
        for line in content.lines() {
            if let Some((name, rhs)) = parse_module_const(line)
                && matches_const_name(&name)
            {
                assert!(
                    scanned.insert((module.to_owned(), name.clone()), rhs).is_none(),
                    "duplicate constant `{name}` in `{module}`"
                );
            }
        }
    }

    // Parse Table 2 by (file, const_name) -> value; line numbers are reference-only.
    let rows = parse_section_table(&doc, "## 2. Serialization Constants");
    let mut documented: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut cache = BTreeMap::new();

    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.len(),
            4,
            "Table 2 row {} must have 4 columns, got {}",
            idx + 1,
            row.len()
        );
        let (file, _line_no) = parse_file_line(&row[0]).unwrap_or_else(|| {
            panic!(
                "Table 2 row {} File:Line must be `src/...:<line>`, got `{}`",
                idx + 1,
                row[0]
            )
        });
        assert_source_file_exists(&mut cache, &file, &format!("Table 2 row {}", idx + 1));

        let name = strip_code_ticks(&row[1]).to_owned();
        let value = strip_code_ticks(&row[3]).to_owned();

        // Cross-reference every listed format ID against Table 1.
        let mut ref_count = 0usize;
        for part in row[2].split(',') {
            let fid = strip_code_ticks(part);
            assert!(
                format_ids.contains(fid),
                "Table 2 `{file}` (`{name}`) references unknown format ID `{fid}`"
            );
            ref_count += 1;
        }
        assert!(ref_count > 0, "Table 2 `{file}` (`{name}`) has no format IDs");

        let key = (file.clone(), name.clone());
        assert!(
            documented.insert(key, value).is_none(),
            "duplicate constant entry `{file}` (`{name}`) in Table 2"
        );
    }

    let scanned_keys: BTreeSet<&(String, String)> = scanned.keys().collect();
    let doc_keys: BTreeSet<&(String, String)> = documented.keys().collect();
    let missing: Vec<&&(String, String)> = scanned_keys.difference(&doc_keys).collect();
    let extra: Vec<&&(String, String)> = doc_keys.difference(&scanned_keys).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Table 2 serialization constant mismatch:\n  missing from doc: {missing:?}\n  stale/extra in doc: {extra:?}"
    );

    // Check constant values match the source declaration (independent of line number).
    for (key, doc_val) in &documented {
        let src_val = &scanned[key];
        assert_eq!(
            doc_val, src_val,
            "Table 2 value mismatch for `{}` (`{}`): doc=`{doc_val}`, src=`{src_val}`",
            key.0, key.1
        );
    }

    println!(
        "Table 2 ok: {} serialization constants across {} modules match source 1-to-1 by (file, name) and value",
        documented.len(),
        SERIALIZATION_MODULES.len()
    );
}

#[test]
fn key_and_signature_fields_table_matches_source() {
    let doc = read_text(INVENTORY_REL);
    let rows = parse_section_table(&doc, "## 3. Public Key and Signature Fields");
    let mut cache = BTreeMap::new();
    let mut seen_fields: BTreeMap<String, String> = BTreeMap::new();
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
        let (file, _line_no) = parse_file_line(&row[5]).unwrap_or_else(|| {
            panic!(
                "Table 3 `{field_id}` File:Line must be `src/...:<line>`, got `{}`",
                row[5]
            )
        });
        assert_source_file_exists(&mut cache, &file, &format!("Table 3 `{field_id}`"));
        covered_files.insert(file.clone());

        for cell in row {
            for (ref_file, _ref_line) in extract_backtick_locations(cell) {
                assert_source_file_exists(&mut cache, &ref_file, &format!("Table 3 `{field_id}` ref"));
                covered_files.insert(ref_file);
            }
        }

        assert!(
            seen_fields.insert(field_id.clone(), file).is_none(),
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
        let file = &seen_fields[field_id];
        let src = read_cached(&mut cache, file);
        assert!(
            src.contains(expected_token),
            "Table 3 `{field_id}` source file `{file}` does not contain `{expected_token}`"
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
        let content = read_cached(&mut cache, &rel);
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

    let mut scanned_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rel in rs_files {
        let content = read_text(&rel);
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("is_rsa") && !trimmed.contains("fn is_rsa") {
                *scanned_counts.entry(rel.clone()).or_insert(0) += 1;
            }
        }
    }

    let doc = read_text(INVENTORY_REL);
    let rows = parse_section_table(&doc, "## 4. `PublicKey::is_rsa()` Call Sites");
    let mut doc_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen_refs = BTreeSet::new();
    let mut cache = BTreeMap::new();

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
        assert_source_file_exists(&mut cache, &loc.0, &format!("Table 4 row {}", idx + 1));
        assert!(
            seen_refs.insert(loc.clone()),
            "duplicate is_rsa reference `{}:{}` in Table 4",
            loc.0,
            loc.1
        );
        *doc_counts.entry(loc.0).or_insert(0) += 1;
    }

    let total_scanned: usize = scanned_counts.values().sum();
    assert_eq!(
        total_scanned, 7,
        "expected 7 is_rsa() call sites in src/, found {total_scanned}: {scanned_counts:?}"
    );
    assert_eq!(
        scanned_counts, doc_counts,
        "Table 4 per-file is_rsa() call count mismatch:\n  scanned: {scanned_counts:?}\n  doc:     {doc_counts:?}"
    );

    println!(
        "Table 4 ok: all {total_scanned} PublicKey::is_rsa() call sites match per-file counts across {} files",
        doc_counts.len()
    );
}
