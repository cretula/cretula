// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! W2-0 (8): every place in `src` that creates a file or a directory goes
//! through `src/fsperm.rs` (owner-only on Unix), or is listed in
//! `tests/write_sites_allow.txt` with its reason. A new write site that does
//! neither fails here, and so does an entry no site uses any more.

use std::fs;
use std::path::{Path, PathBuf};

/// What creates a file or a directory with the standard library.
const PATTERNS: &[&str] = &["File::create", "OpenOptions", "fs::write", "create_dir", "DirBuilder", "fs::copy"];

/// The one module that may use them freely.
const PERMISSIONS: &str = "src/fsperm.rs";

struct Allowed {
    path: String,
    line: String,
    used: usize,
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).expect("src directory") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

fn allowed(root: &Path) -> Vec<Allowed> {
    let text = fs::read_to_string(root.join("tests").join("write_sites_allow.txt")).expect("allow list");
    let mut out = Vec::new();
    for (n, l) in text.lines().enumerate() {
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = l.split('\t').collect();
        assert!(
            parts.len() == 3 && parts.iter().all(|p| !p.trim().is_empty()),
            "write_sites_allow.txt:{}: want `path<TAB>source line<TAB>reason`",
            n + 1
        );
        out.push(Allowed { path: parts[0].to_owned(), line: parts[1].trim().to_owned(), used: 0 });
    }
    out
}

#[test]
fn write_sites_8_every_file_creation_goes_through_fsperm_or_is_listed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut allow = allowed(root);
    let mut files = Vec::new();
    rs_files(&root.join("src"), &mut files);
    files.sort();
    let mut unlisted = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(root).expect("under the crate").to_string_lossy().replace('\\', "/");
        if rel == PERMISSIONS {
            continue;
        }
        let text = fs::read_to_string(file).expect("source");
        for (n, l) in text.lines().enumerate() {
            let t = l.trim();
            if t.starts_with("//") || !PATTERNS.iter().any(|p| t.contains(p)) {
                continue;
            }
            match allow.iter_mut().find(|a| a.path == rel && a.line == t) {
                Some(a) => a.used += 1,
                None => unlisted.push(format!("{rel}:{}: {t}", n + 1)),
            }
        }
    }
    assert!(
        unlisted.is_empty(),
        "write sites that do not go through {PERMISSIONS} and are not in tests/write_sites_allow.txt:\n{}",
        unlisted.join("\n")
    );
    let stale: Vec<String> = allow.iter().filter(|a| a.used == 0).map(|a| format!("{}: {}", a.path, a.line)).collect();
    assert!(stale.is_empty(), "entries of tests/write_sites_allow.txt no source line uses:\n{}", stale.join("\n"));
    assert!(files.iter().any(|f| f.ends_with("fsperm.rs")), "the permission module is there");
}
