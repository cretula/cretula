// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void

use std::fs;
use std::path::{Path, PathBuf};

const LINE1: &str = "// SPDX-License-Identifier: AGPL-3.0-only";
const LINE2: &str = "// Copyright (C) 2026 h4lo-void";

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read_dir");
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_rs_file_has_spdx_header() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for sub in ["src", "tests", "examples", "tools", "agent_check"] {
        let dir = root.join(sub);
        if dir.is_dir() {
            collect(&dir, &mut files);
        }
    }
    files.sort();
    let mut bad = Vec::new();
    for f in &files {
        let text = fs::read_to_string(f).expect("read file");
        let mut lines = text.lines();
        let l1 = lines.next().unwrap_or("").trim_start_matches('\u{feff}');
        let l2 = lines.next().unwrap_or("");
        if l1 != LINE1 || l2 != LINE2 {
            bad.push(f.strip_prefix(root).unwrap_or(f).display().to_string());
        }
    }
    assert!(
        bad.is_empty(),
        "missing or wrong SPDX header in:\n{}",
        bad.join("\n")
    );
}
