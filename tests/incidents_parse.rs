// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Expands incident scripts and parses every embedded vtx and vtp.

use std::fs;
use std::path::PathBuf;

// The SimHash these vectors are checked with is the text oracle's,
// written apart from the engine's `text` and `simhash` modules.
#[allow(dead_code)]
#[path = "v06/latin_data.rs"]
mod latin_data;
#[allow(dead_code)]
#[path = "v06/norm.rs"]
mod norm;
#[allow(dead_code)]
#[path = "v06/simhash_oracle.rs"]
mod oracle;
use cretula::vtp;
use cretula::vtx;

fn incidents_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata").join("incidents")
}

fn fill(template: &str, n: u64) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(rest);
            return out;
        };
        let token = &after[..end];
        if token == "n" {
            out.push_str(&n.to_string());
        } else if !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_digit()) {
            out.push_str(&format!("{:0width$}", n, width = token.len()));
        } else {
            out.push('{');
            out.push_str(token);
            out.push('}');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn attr<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("{key}=");
    let Some(at) = line.find(&needle) else {
        return "";
    };
    let value = &line[at + needle.len()..];
    value.split_whitespace().next().unwrap_or("")
}

fn range_of(line: &str) -> (u64, u64) {
    let from: u64 = attr(line, "from").parse().expect("from");
    let to: u64 = attr(line, "to").parse().expect("to");
    (from, to)
}

fn expand_vtx(section: &str) -> String {
    let mut header = String::new();
    let mut records: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = section.lines().collect();
    let mut index = 0;
    if let Some(first) = lines.first() {
        header.push_str(first);
        header.push('\n');
        index = 1;
    }
    while index < lines.len() {
        let line = lines[index];
        if line.starts_with("repeat ") {
            let (from, to) = range_of(line);
            let id_template = attr(line, "id");
            index += 1;
            let mut body = Vec::new();
            while index < lines.len() && lines[index] != "end" {
                body.push(lines[index]);
                index += 1;
            }
            index += 1;
            for n in from..=to {
                let id = fill(id_template, n);
                let mut record = format!("record {id}\n");
                for row in &body {
                    record.push_str(&fill(row, n));
                    record.push('\n');
                }
                record.push_str("end\n");
                records.push((id, record));
            }
            continue;
        }
        if let Some(id) = line.strip_prefix("record ") {
            let id = id.to_owned();
            let mut record = String::new();
            while index < lines.len() {
                record.push_str(lines[index]);
                record.push('\n');
                if lines[index] == "end" {
                    index += 1;
                    break;
                }
                index += 1;
            }
            records.push((id, record));
            continue;
        }
        index += 1;
    }
    records.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    let mut out = header;
    out.push('\n');
    for (_, record) in records {
        out.push_str(&record);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn expand_vtp(section: &str) -> String {
    let lines: Vec<&str> = section.lines().collect();
    let mut out = String::new();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        if line.starts_with("vtp_repeat ") {
            let action = attr(line, "action");
            let (from, to) = range_of(line);
            let id_template = attr(line, "id");
            if action == "delete" {
                let reason = attr(line, "reason");
                for (nth, n) in (from..=to).enumerate() {
                    if nth > 0 {
                        out.push('\n');
                    }
                    let id = fill(id_template, n);
                    out.push_str(&format!("delete {id} reason={reason}\nend\n"));
                }
                index += 1;
                continue;
            }
            index += 1;
            let mut body = Vec::new();
            while index < lines.len() && lines[index] != "end" {
                body.push(lines[index]);
                index += 1;
            }
            index += 1;
            for (nth, n) in (from..=to).enumerate() {
                if nth > 0 {
                    out.push('\n');
                }
                let id = fill(id_template, n);
                if action == "claim" {
                    for row in &body {
                        out.push_str(&fill(&row.replace("{id}", &id), n));
                        out.push('\n');
                    }
                } else {
                    out.push_str(&format!("{action} {id}\n"));
                    for row in &body {
                        out.push_str(&fill(row, n));
                        out.push('\n');
                    }
                }
                out.push_str("end\n");
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
        index += 1;
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn sections<'a>(text: &'a str, marker: &str) -> Vec<&'a str> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(marker) {
        rest = &rest[at..];
        let end = rest.find("\n---").unwrap_or(rest.len());
        found.push(&rest[..end]);
        rest = &rest[end..];
    }
    found
}

fn quoted_bodies(text: &str) -> Vec<String> {
    let mut bodies = Vec::new();
    for section in sections(text, "cretula-proposal 1") {
        let lines: Vec<&str> = section.lines().collect();
        let mut index = 0;
        while index + 1 < lines.len() {
            if lines[index] == "@ body.text" {
                let value = lines[index + 1];
                if let Some(inner) = value.strip_prefix("= \"").and_then(|s| s.strip_suffix('"')) {
                    bodies.push(inner.to_owned());
                }
            }
            index += 1;
        }
    }
    bodies
}

#[test]
fn incident_vtx_and_vtp_parse() {
    let dir = incidents_dir();
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("scn"))
        .collect();
    files.sort();
    assert!(files.len() >= 40, "expected the incident scripts");
    let mut vtx_count = 0u32;
    let mut vtp_count = 0u32;
    for path in &files {
        let text = fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(!text.contains("_salt"), "{} still has _salt", path.display());
        assert!(!text.contains('\r'), "{} has a carriage return", path.display());
        for section in sections(&text, "cretula-text 1") {
            let expanded = expand_vtx(section);
            vtx::parse_loose(&expanded).unwrap_or_else(|error| {
                panic!("{} vtx: {error}\n{expanded}", path.display())
            });
            let dump = vtx::parse_loose(&expanded).expect("loose");
            let canonical = vtx::write(&dump).unwrap_or_else(|error| panic!("{} write: {error}", path.display()));
            vtx::parse(&canonical).unwrap_or_else(|error| panic!("{} canonical: {error}", path.display()));
            vtx_count += 1;
        }
        for section in sections(&text, "cretula-proposal 1") {
            let expanded = expand_vtp(section);
            vtp::parse(&expanded).unwrap_or_else(|error| {
                panic!("{} vtp: {error}", path.display())
            });
            vtp_count += 1;
        }
    }
    assert!(vtx_count > 0 && vtp_count > 0, "vtx {vtx_count} vtp {vtp_count}");

    let a5 = fs::read_to_string(dir.join("a5_simhash_only.scn")).expect("a5");
    let flood = fs::read_to_string(dir.join("06_flood_duplicates.scn")).expect("06");
    for text in [&a5, &flood] {
        assert_pair(text, "Alpha opening.", "Bravo opening.", 0, 0x9839_5fc4_ddf8_2869, 0x9839_5fc4_ddf8_2869, 0);
        assert_pair(text, "Alpha opening.", "on the lake.", 3, 0x9839_5fc4_ddf8_2869, 0x9839_7fc4_ddd8_2a69, 3);
        assert_pair(text, "Alpha opening.", "on the lake.", 4, 0x9839_5fc4_ddf8_2869, 0x9839_7fc4_ddda_2a69, 4);
    }
}

fn lake_count(text: &str) -> usize {
    text.matches("lake").count()
}

/// The whole-record fingerprint A5 uses, by the text oracle
/// (`ref_py/text_ref.py`): the
/// inserted records' text fields `kind`, `zone`, `lang`, and `body.text`,
/// each normalized on its own.
fn record_fp(body: &str) -> u64 {
    let cols: Vec<String> = ["note", "east", "en", body].iter().map(|t| norm::normalize(t)).collect();
    oracle::fingerprint(&cols).expect("fp")
}

fn assert_pair(text: &str, left_mark: &str, right_mark: &str, lakes: usize, left_hex: u64, right_hex: u64, dist: u32) {
    let bodies = quoted_bodies(text);
    let left = bodies.iter().find(|body| body.contains(left_mark) && lake_count(body) == 0).expect("alpha body");
    let right = bodies.iter().find(|body| body.contains(right_mark) && lake_count(body) == lakes).expect("bravo body");
    let left_fp = record_fp(left);
    let right_fp = record_fp(right);
    assert_eq!(left_fp, left_hex, "left {left_fp:016x}");
    assert_eq!(right_fp, right_hex, "right {right_fp:016x}");
    assert_eq!(oracle::distance(left_fp, right_fp), dist);
}
