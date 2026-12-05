// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! W2-0 (8): every place in `src` that creates a file, a directory, or a
//! link goes through `src/fsperm.rs` (owner-only on Unix), or is listed in
//! `tests/write_sites_allow.txt` with its reason and the number of lines it
//! covers. A site is its whole statement, so a line added to a listed
//! chain makes it a new site. A new write site that does neither fails
//! here (also when its statement is word for word one already listed), and
//! so does an entry whose count no longer matches.

use std::fs;
use std::path::{Path, PathBuf};

/// Calls that create a file, a directory, or a link with the standard
/// library, in any spelling of the path (`OpenOptions` also covers
/// `OpenOptionsExt`).
const PATTERNS: &[&str] = &[
    "File::create",
    "File::options",
    "OpenOptions",
    "fs::write",
    "fs::copy",
    "create_dir",
    "DirBuilder",
    "hard_link",
    "soft_link",
    "fs::symlink(",
    "symlink_dir(",
    "symlink_file(",
];

/// Names a `use` of `std::fs` (or `std::os::*::fs`) may bring in under
/// which the calls above no longer show their path.
const IMPORTS: &[&str] =
    &["write", "copy", "create_dir", "create_dir_all", "hard_link", "soft_link", "symlink", "OpenOptions", "DirBuilder"];

/// The one module that may use them freely.
const PERMISSIONS: &str = "src/fsperm.rs";

struct Allowed {
    path: String,
    line: String,
    count: usize,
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
        let count = parts.get(2).and_then(|c| c.trim().parse::<usize>().ok()).filter(|c| *c >= 1);
        assert!(
            parts.len() == 4 && parts.iter().all(|p| !p.trim().is_empty()) && count.is_some(),
            "write_sites_allow.txt:{}: want `path<TAB>source line<TAB>count<TAB>reason`",
            n + 1
        );
        out.push(Allowed { path: parts[0].to_owned(), line: parts[1].trim().to_owned(), count: count.unwrap_or(0), used: 0 });
    }
    out
}

/// Whether `t`, a trimmed `use` line, brings in one of [`IMPORTS`] from a
/// `fs` module.
fn imports_a_writer(t: &str) -> bool {
    if !t.starts_with("use ") && !t.starts_with("pub use ") {
        return false;
    }
    let Some(at) = t.rfind("fs::") else { return false };
    let rest = t[at + 4..].trim_end_matches(';');
    let rest = rest.trim_start_matches('{').trim_end_matches('}');
    rest.split(',').map(|n| n.split(" as ").next().unwrap_or("").trim()).any(|n| IMPORTS.contains(&n))
}

/// Whether the trimmed line `t` is a write site.
fn write_site(t: &str) -> bool {
    !t.starts_with("//") && (PATTERNS.iter().any(|p| t.contains(p)) || imports_a_writer(t))
}

/// Most lines one statement may span.
const MAX_STATEMENT_LINES: usize = 40;

/// Each write site of `text`: its line number and its whole statement, the
/// trimmed lines from the site's line on through the first that ends with
/// `;`, `{`, or `}`, joined with one space. A line added to a chain the
/// list allows (a `.create(true)` under `OpenOptions::new()`) changes the
/// statement, so the entry no longer covers it.
fn sites(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let mut out = Vec::new();
    for (n, t) in lines.iter().enumerate() {
        if !write_site(t) {
            continue;
        }
        let mut statement = Vec::new();
        for l in lines.iter().skip(n).take(MAX_STATEMENT_LINES) {
            statement.push(*l);
            if l.ends_with(';') || l.ends_with('{') || l.ends_with('}') {
                break;
            }
        }
        out.push((n + 1, statement.join(" ")));
    }
    out
}

#[test]
fn write_sites_8_every_file_creation_goes_through_fsperm_or_is_listed() {
    // The scanner's own rules, on lines it must and must not take.
    for t in ["let f = File::options().write(true).create(true).open(p)?;", "use std::fs::{self, write};", "use std::fs::OpenOptions as O;", "std::os::unix::fs::symlink(a, b)?;"] {
        assert!(write_site(t), "{t}");
    }
    for t in ["use std::fs::{self, File};", "let m = fs::symlink_metadata(p)?;", "if m.file_type().is_symlink() {", "// fs::write(p, b)?;"] {
        assert!(!write_site(t), "{t}");
    }
    // D-7: a site is its whole statement, so a line added to a chain whose
    // first line is listed is not covered by that entry.
    let chain = "    fs::OpenOptions::new()\n        .write(true)\n        .create(true)\n        .open(p)?;\n    let x = 1;";
    assert_eq!(sites(chain), [(1, "fs::OpenOptions::new() .write(true) .create(true) .open(p)?;".to_owned())]);
    assert_ne!(sites(chain)[0].1, "fs::OpenOptions::new()");
    assert_eq!(sites("fs::create_dir_all(p)?;\nfs::write(a, b)?;"), [(1, "fs::create_dir_all(p)?;".to_owned()), (2, "fs::write(a, b)?;".to_owned())]);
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
        for (n, t) in sites(&text) {
            match allow.iter_mut().find(|a| a.path == rel && a.line == t) {
                Some(a) => a.used += 1,
                None => unlisted.push(format!("{rel}:{n}: {t}")),
            }
        }
    }
    assert!(
        unlisted.is_empty(),
        "write sites that do not go through {PERMISSIONS} and are not in tests/write_sites_allow.txt:\n{}",
        unlisted.join("\n")
    );
    let off: Vec<String> = allow
        .iter()
        .filter(|a| a.used != a.count)
        .map(|a| format!("{}: {} (listed {}, found {})", a.path, a.line, a.count, a.used))
        .collect();
    assert!(off.is_empty(), "entries of tests/write_sites_allow.txt whose count is not the source's:\n{}", off.join("\n"));
    assert!(files.iter().any(|f| f.ends_with("fsperm.rs")), "the permission module is there");
}
