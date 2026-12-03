// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Git merge matrix harness. Measures git itself on synthetic `.vtx` fixtures.
//!
//! Ignored. Uses `std::process` to run git, and does not call engine merge code.
//! Every `~` nonce in the fixtures is a fixed 32-digit lowercase hex test value,
//! not an operating-system random nonce. Prefixes are `b0` base, `a1` ours,
//! `c2` theirs, and `d3` a shared control value.
//!
//! `expect.txt` is only `clean` or `conflict`: the expected git merge-ort result
//! for each nonce-matrix case. This test does not record an engine result.
//!
//! Case notes:
//! `24_same_value_diff_nonce` is conflict because git sees differing nonces.
//! `30_dup_both_delete_ie` gives each side a different new list nonce, so git conflicts.
//! `30b_dup_both_delete_ie_same_bytes` keeps that deletion byte-identical, so git is clean.
//! `25_indep_shared_nonce` is clean at the git layer; detecting unintended merges belongs to a later gate.
//! Multiline, reorder, same-gap insert, nested, and `60_k_insert_vs_neighbor` are
//! conflict because both sides replace the same top-level nonce line. Engine-side
//! multiline handling is separate and is not an `expect.txt` value.
//!
//! `expect.txt` is `clean` or `conflict`, plus an optional `allow-nonce-only` line.
//! That line marks a case whose point is a nonce change on an unchanged value
//! (`24_same_value_diff_nonce`, `25_indep_shared_nonce`). Every other field whose
//! value differs from base must carry a nonce that also differs from base.

#![forbid(unsafe_code)]

use cretula::vtx;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};

fn out_root() -> PathBuf {
    std::env::temp_dir().join("cretula-test").join("v11").join("stand")
}
const AUTHOR: &str = "Merge Fixture";
const EMAIL: &str = "merge-fixture@example.invalid";
const WHEN: &str = "2020-01-15T00:00:00+00:00";

const CASES: &[&str] = &[
    "01_edit_y_vs_z",
    "02_edit_y_vs_insert_after",
    "03_edit_y_vs_delete_z",
    "04_edit_y_vs_insert_before",
    "05_edit_y_vs_delete_x",
    "06_both_insert_same_spot",
    "07_list_edit_first_vs_second",
    "07k_map_edit_first_vs_second",
    "08_list_edit_first_vs_append",
    "08k_map_edit_first_vs_append",
    "09_list_both_append",
    "10_list_edit_last_vs_append",
    "10k_map_edit_last_vs_append",
    "11_edit_last_vs_add_record",
    "12_both_add_same_file",
    "12s_split_different_ids",
    "12s_split_same_id",
    "20_same_field_both_edit",
    "21_delete_field_vs_edit",
    "22_delete_record_vs_edit",
    "23_delete_k_vs_edit",
    "24_same_value_diff_nonce",
    "25_indep_shared_nonce",
    "30_dup_both_delete_ie",
    "30b_dup_both_delete_ie_same_bytes",
    "31_dup_delete_vs_edit",
    "32_dup_each_edit",
    "40_reorder_opposite",
    "41_same_insert_gap",
    "42_nested_unaligned",
    "50_ml_line1_vs_line3",
    "51_ml_line1_vs_append",
    "52_ml_same_line",
    "53_ml_dup_lines",
    "54_ml_escape",
    "55_ml_trailing_blank",
    "60_k_insert_vs_neighbor",
];

struct Stand {
    home: PathBuf,
    xdg: PathBuf,
    global: PathBuf,
    attributes: PathBuf,
    template: PathBuf,
    work: PathBuf,
}

struct Probe {
    class: String,
    tree: String,
}

struct Expect {
    class: String,
    allow_nonce_only: bool,
}

type FieldKey = (String, String, String);
type FieldSlot = (cretula::record::Nonce, cretula::ce::Value, String);

#[ignore = "measures local git merge behavior on synthetic fixtures"]
#[test]
fn v11_git_matrix() {
    let stand = Stand::open();
    let version = stand.git_version();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/v11");
    let found = case_names(&root);
    let expected: Vec<String> = CASES.iter().copied().map(str::to_string).collect();
    assert_eq!(found, expected, "testdata/v11 cases");

    let vtx_ok = audit_vtx(&root);
    println!("VTX_PARSE ok {vtx_ok}");

    let mut report = String::new();
    report.push_str(&format!("git-version\t{version}\n"));
    report.push_str(&format!("vtx-parse\tok\t{vtx_ok}\n"));
    let mut summaries = Vec::new();
    let mut mismatches = Vec::new();
    for name in CASES {
        let case_dir = root.join(name);
        let expect = read_expect(&case_dir);
        let summary = run_case(&stand, name, &case_dir, &expect.class, &mut report, &mut mismatches);
        summaries.push(summary);
    }
    let result = out_root().join("results.txt");
    fs::write(&result, &report).unwrap_or_else(|error| panic!("write {}: {error}", result.display()));
    println!("git-version {version}");
    println!("results {}", result.display());
    for line in &summaries {
        println!("{line}");
    }
    if mismatches.is_empty() {
        println!("MISMATCHES none");
    } else {
        println!("MISMATCHES {}", mismatches.len());
        for line in &mismatches {
            println!("MISMATCH {line}");
        }
    }
    assert!(mismatches.is_empty(), "git merge matrix expectations differed");
}

fn case_names(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut entries = read_dir(root);
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if entry.path().join("expect.txt").is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names
}

fn read_expect(dir: &Path) -> Expect {
    let path = dir.join("expect.txt");
    let text = fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    assert!(!text.contains('\r'), "CR in {}", path.display());
    assert!(text.ends_with('\n') && !text.ends_with("\n\n"), "expect newline {}", path.display());
    let lines: Vec<&str> = text.lines().collect();
    let class = lines.first().copied().unwrap_or("");
    assert!(class == "clean" || class == "conflict", "bad expect {}: {text:?}", path.display());
    let allow_nonce_only = match lines.len() {
        1 => false,
        2 => {
            assert_eq!(lines[1], "allow-nonce-only", "bad expect {}: {text:?}", path.display());
            true
        }
        _ => panic!("bad expect {}: {text:?}", path.display()),
    };
    Expect { class: class.to_string(), allow_nonce_only }
}

fn run_case(
    stand: &Stand,
    name: &str,
    case_dir: &Path,
    expect: &str,
    report: &mut String,
    mismatches: &mut Vec<String>,
) -> String {
    let (_, errors) = check_case_files(case_dir);
    assert!(errors.is_empty(), "merge fixture check failed:\n{}", errors.join("\n"));
    let repo = stand.work.join(name);
    let _ = fs::remove_dir_all(&repo);
    init_repo(stand, &repo);
    let base = fill_and_commit(stand, &repo, &case_dir.join("base"), "base");
    stand.must(&repo, &["checkout", "-b", "ours"]);
    let ours = fill_and_commit(stand, &repo, &case_dir.join("ours"), "ours");
    stand.must(&repo, &["checkout", "-b", "theirs", &base]);
    let theirs = fill_and_commit(stand, &repo, &case_dir.join("theirs"), "theirs");
    push_line(report, &format!("case\t{name}\texpect\t{expect}"));
    push_line(report, &format!("commit\t{name}\tbase\t{base}"));
    push_line(report, &format!("commit\t{name}\tours\t{ours}"));
    push_line(report, &format!("commit\t{name}\ttheirs\t{theirs}"));
    record_inputs(stand, name, case_dir, report);

    let mut cells = Vec::new();
    let mut clean_trees = Vec::new();
    for (direction, current, incoming) in [
        ("ours_merge_theirs", ours.as_str(), theirs.as_str()),
        ("theirs_merge_ours", theirs.as_str(), ours.as_str()),
    ] {
        let probes = {
            let mut rep = Rep { stand, name, direction, report };
            run_direction(&mut rep, case_dir, current, incoming, &repo)
        };
        for (probe, result) in &probes {
            cells.push(format!("{direction}/{probe}={}", result.class));
            if result.class != "absent" && result.class != expect {
                let line = format!("{name}\t{direction}\t{probe}\texpect\t{expect}\tactual\t{}", result.class);
                mismatches.push(line.clone());
                push_line(report, &format!("mismatch\t{line}"));
            }
            if probe == "git-merge" && result.class == "clean" && result.tree != "-" {
                clean_trees.push(result.tree.clone());
            }
        }
    }
    stand.remove_worktree_repo(&repo);
    let mut summary = format!("{name}\texpect={expect}\t{}", cells.join("\t"));
    if clean_trees.len() == 2 && clean_trees[0] != clean_trees[1] {
        summary.push_str("\ttrees-differ");
        push_line(report, &format!("note\t{name}\tclean-trees-differ"));
    }
    if mismatches.iter().any(|line| line.starts_with(&format!("{name}\t"))) {
        summary.push_str("\tMISMATCH");
    } else {
        summary.push_str("\tOK");
    }
    summary
}

fn record_inputs(stand: &Stand, name: &str, case_dir: &Path, report: &mut String) {
    for side in ["base", "ours", "theirs"] {
        let dir = case_dir.join(side);
        for rel in list_rel(&dir) {
            let bytes = fs::read(dir.join(&rel)).unwrap_or_else(|error| panic!("{side}/{rel}: {error}"));
            let oid = stand.hash_bytes(&bytes);
            push_line(report, &format!("input\t{name}\t{side}\t{rel}\t{oid}"));
        }
    }
}

struct Rep<'a> {
    stand: &'a Stand,
    name: &'a str,
    direction: &'a str,
    report: &'a mut String,
}

fn run_direction(
    rep: &mut Rep<'_>,
    case_dir: &Path,
    current_commit: &str,
    incoming_commit: &str,
    repo: &Path,
) -> BTreeMap<String, Probe> {
    let (current_side, incoming_side) = if rep.direction == "ours_merge_theirs" {
        ("ours", "theirs")
    } else {
        ("theirs", "ours")
    };
    let mut probes = BTreeMap::new();
    probes.insert(
        "merge-file".to_string(),
        probe_merge_file(rep, case_dir, current_side, incoming_side, repo),
    );
    for (probe, algo) in [
        ("merge-tree", "default"),
        ("merge-tree-histogram", "histogram"),
        ("merge-tree-myers", "myers"),
    ] {
        probes.insert(
            probe.to_string(),
            probe_merge_tree(rep, probe, algo, current_commit, incoming_commit, repo),
        );
    }
    probes.insert(
        "git-merge".to_string(),
        probe_git_merge(
            rep.stand,
            rep.name,
            rep.direction,
            current_commit,
            incoming_commit,
            repo,
            rep.report,
        ),
    );
    probes
}

fn probe_merge_file(
    rep: &mut Rep<'_>,
    case_dir: &Path,
    current_side: &str,
    incoming_side: &str,
    repo: &Path,
) -> Probe {
    let paths = union_paths(case_dir);
    let mut classes = Vec::new();
    for rel in paths {
        let base = case_dir.join("base").join(&rel);
        let current = case_dir.join(current_side).join(&rel);
        let incoming = case_dir.join(incoming_side).join(&rel);
        if !base.is_file() || !current.is_file() || !incoming.is_file() {
            classes.push("absent".to_string());
            push_line(rep.report, &format!("merge-file\t{}\t{}\t{rel}\tabsent", rep.name, rep.direction));
            continue;
        }
        let out = rep.stand.run(
            repo,
            &[
                "merge-file",
                "-p",
                path_str(&current),
                path_str(&base),
                path_str(&incoming),
            ],
        );
        let exit = exit_code(&out.status);
        let oid = rep.stand.hash_bytes(&out.stdout);
        let markers = has_marker(&out.stdout);
        let class = class_from_exit("merge-file", exit, markers);
        classes.push(class.clone());
        let note = note_for(&class, &out);
        push_line(
            rep.report,
            &format!(
                "probe\t{}\t{}\tmerge-file\t{rel}\texit\t{exit}\tclass\t{class}\tblob\t{oid}\tnote\t{note}",
                rep.name, rep.direction
            ),
        );
    }
    Probe { class: fold_classes(&classes), tree: "-".to_string() }
}

fn probe_merge_tree(
    rep: &mut Rep<'_>,
    probe: &str,
    algo: &str,
    current: &str,
    incoming: &str,
    repo: &Path,
) -> Probe {
    let mut args = vec!["merge-tree".to_string()];
    if algo != "default" {
        args.push("-X".to_string());
        args.push(format!("diff-algorithm={algo}"));
    }
    args.push("--write-tree".to_string());
    args.push(current.to_string());
    args.push(incoming.to_string());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = rep.stand.run(repo, &refs);
    let exit = exit_code(&out.status);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let tree = parse_tree_oid(&stdout);
    let (class, blobs, marker) = match &tree {
        Some(oid) => {
            let blobs = tree_blobs(rep.stand, repo, oid);
            let marker = blobs.iter().any(|(_, blob)| rep.stand.blob_has_marker(repo, blob));
            (class_from_exit("merge-tree", exit, marker), blobs, marker)
        }
        None => (class_from_exit("merge-tree", 128, false), Vec::new(), false),
    };
    let tree_text = tree.unwrap_or_else(|| "-".to_string());
    let mut note = note_for(&class, &out);
    if marker && exit == 0 {
        note = format!("{note} markers-on-exit-0").trim().to_string();
    }
    push_line(
        rep.report,
        &format!(
            "probe\t{}\t{}\t{probe}\texit\t{exit}\tclass\t{class}\ttree\t{tree_text}\tnote\t{note}",
            rep.name, rep.direction
        ),
    );
    for (path, oid) in blobs {
        push_line(rep.report, &format!("blob\t{}\t{}\t{probe}\t{path}\t{oid}", rep.name, rep.direction));
    }
    Probe { class, tree: tree_text }
}

fn probe_git_merge(
    stand: &Stand,
    name: &str,
    direction: &str,
    current: &str,
    incoming: &str,
    repo: &Path,
    report: &mut String,
) -> Probe {
    let wt = stand.work.join(format!("{name}-{direction}"));
    let _ = fs::remove_dir_all(&wt);
    stand.must(repo, &["worktree", "add", "--detach", path_str(&wt), current]);
    let out = stand.run(&wt, &["merge", "--no-edit", "--no-ff", incoming]);
    let exit = exit_code(&out.status);
    let (class, tree, marker) = if exit == 0 {
        let tree = stand.sha(&wt, "HEAD^{tree}");
        let blobs = tree_blobs(stand, repo, &tree);
        let marker = blobs.iter().any(|(_, blob)| stand.blob_has_marker(repo, blob));
        for (path, oid) in &blobs {
            push_line(report, &format!("blob\t{name}\t{direction}\tgit-merge\t{path}\t{oid}"));
        }
        (class_from_exit("git-merge", exit, marker), tree, marker)
    } else {
        record_stages(stand, name, direction, &wt, report);
        record_worktree_blobs(stand, name, direction, &wt, report);
        let marker = worktree_has_marker(&wt);
        (class_from_exit("git-merge", exit, marker), "-".to_string(), marker)
    };
    let mut note = note_for(&class, &out);
    if marker && exit == 0 {
        note = format!("{note} markers-on-exit-0").trim().to_string();
    }
    push_line(
        report,
        &format!("probe\t{name}\t{direction}\tgit-merge\texit\t{exit}\tclass\t{class}\ttree\t{tree}\tnote\t{note}"),
    );
    let remove = stand.run(repo, &["worktree", "remove", "--force", path_str(&wt)]);
    if !remove.status.success() {
        panic!("worktree remove {}: {}", wt.display(), String::from_utf8_lossy(&remove.stderr));
    }
    let _ = fs::remove_dir_all(&wt);
    Probe { class, tree }
}

fn record_stages(stand: &Stand, name: &str, direction: &str, wt: &Path, report: &mut String) {
    let out = stand.must(wt, &["ls-files", "-u"]);
    let text = String::from_utf8_lossy(&out.stdout);
    let mut count = 0;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((meta, path)) = split_tab(line) else {
            push_line(report, &format!("stage-raw\t{name}\t{direction}\t{}", squash(line.as_bytes())));
            continue;
        };
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("-");
        let oid = parts.next().unwrap_or("-");
        let stage = parts.next().unwrap_or("-");
        count += 1;
        push_line(report, &format!("stage\t{name}\t{direction}\t{stage}\t{mode}\t{oid}\t{path}"));
    }
    push_line(report, &format!("stages\t{name}\t{direction}\t{count}"));
}

fn record_worktree_blobs(stand: &Stand, name: &str, direction: &str, wt: &Path, report: &mut String) {
    for rel in list_rel(wt) {
        if rel == ".git" || rel.starts_with(".git/") {
            continue;
        }
        let bytes = fs::read(wt.join(&rel)).unwrap_or_else(|error| panic!("read {rel}: {error}"));
        let oid = stand.hash_bytes(&bytes);
        push_line(report, &format!("worktree-blob\t{name}\t{direction}\t{rel}\t{oid}"));
    }
}

fn worktree_has_marker(wt: &Path) -> bool {
    for rel in list_rel(wt) {
        if rel.starts_with(".git") {
            continue;
        }
        let bytes = fs::read(wt.join(&rel)).unwrap_or_else(|error| panic!("read {rel}: {error}"));
        if has_marker(&bytes) {
            return true;
        }
    }
    false
}

fn tree_blobs(stand: &Stand, repo: &Path, tree: &str) -> Vec<(String, String)> {
    let out = stand.must(repo, &["ls-tree", "-r", tree]);
    parse_ls_tree(&String::from_utf8_lossy(&out.stdout))
}

fn parse_ls_tree(text: &str) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((meta, path)) = split_tab(line) else {
            panic!("ls-tree line without tab: {line}");
        };
        let oid = meta.split_whitespace().nth(2).unwrap_or_else(|| panic!("ls-tree oid: {line}"));
        rows.push((path.to_string(), oid.to_string()));
    }
    rows
}

fn parse_tree_oid(stdout: &str) -> Option<String> {
    let line = stdout.lines().next()?.trim();
    if is_oid(line) { Some(line.to_string()) } else { None }
}

fn is_oid(text: &str) -> bool {
    (text.len() == 40 || text.len() == 64) && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn class_from_exit(probe: &str, exit: i32, markers: bool) -> String {
    if exit == 0 {
        return if markers { "conflict" } else { "clean" }.to_string();
    }
    let conflict = if probe == "merge-file" { (1..128).contains(&exit) } else { exit == 1 };
    if conflict { "conflict" } else { "error" }.to_string()
}

fn fold_classes(classes: &[String]) -> String {
    if classes.is_empty() || classes.iter().all(|class| class == "absent") {
        return "absent".to_string();
    }
    if classes.iter().any(|class| class == "error") {
        return "error".to_string();
    }
    if classes.iter().any(|class| class == "conflict") {
        return "conflict".to_string();
    }
    "clean".to_string()
}

fn note_for(class: &str, out: &Output) -> String {
    if class == "clean" && out.stderr.is_empty() {
        return "-".to_string();
    }
    let note = squash(&out.stderr);
    if note.is_empty() { "-".to_string() } else { note }
}

fn union_paths(case_dir: &Path) -> Vec<String> {
    let mut set = BTreeSet::new();
    for side in ["base", "ours", "theirs"] {
        for rel in list_rel(&case_dir.join(side)) {
            set.insert(rel);
        }
    }
    set.into_iter().collect()
}

fn audit_vtx(root: &Path) -> usize {
    let mut count = 0;
    let mut errors = Vec::new();
    for name in CASES {
        let (n, mut found) = check_case_files(&root.join(name));
        count += n;
        errors.append(&mut found);
    }
    assert!(errors.is_empty(), "merge fixture check failed:\n{}", errors.join("\n"));
    count
}

fn check_case_files(case_dir: &Path) -> (usize, Vec<String>) {
    let name = case_dir.file_name().and_then(|item| item.to_str()).unwrap_or("case");
    let allow_nonce_only = read_expect(case_dir).allow_nonce_only;
    let mut errors = Vec::new();
    let mut count = 0;
    let mut indexed = BTreeMap::new();
    for side in ["base", "ours", "theirs"] {
        let dir = case_dir.join(side);
        let files = list_rel(&dir);
        if files.is_empty() {
            errors.push(format!("no files in {name}/{side}"));
            continue;
        }
        let mut side_fields = BTreeMap::new();
        for rel in files {
            count += 1;
            let label = format!("{name}/{side}/{rel}");
            let path = dir.join(&rel);
            let bytes = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) => {
                    errors.push(format!("{label}: {error}"));
                    continue;
                }
            };
            let dump = match check_vtx(&label, &bytes) {
                Ok(dump) => dump,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            };
            let fields = match index_dump(&dump, &label) {
                Ok(fields) => fields,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            };
            if let Err(error) = insert_fields(&mut side_fields, fields) {
                errors.push(error);
            }
        }
        indexed.insert(side, side_fields);
    }
    if errors.is_empty() {
        let base = indexed.get("base").expect("base index");
        for side in ["ours", "theirs"] {
            let fields = indexed.get(side).expect("side index");
            errors.extend(nonce_faults(allow_nonce_only, base, fields));
        }
    }
    (count, errors)
}

fn check_vtx(label: &str, bytes: &[u8]) -> Result<vtx::Dump, String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(format!("BOM in {label}"));
    }
    if bytes.contains(&b'\r') {
        return Err(format!("CR in {label}"));
    }
    vtx::parse_bytes(bytes).map_err(|error| format!("{label}: {error}"))
}

fn index_dump(dump: &vtx::Dump, label: &str) -> Result<BTreeMap<FieldKey, FieldSlot>, String> {
    let mut map = BTreeMap::new();
    for record in &dump.records {
        let vtx::Record::Live { id, fields } = record else {
            return Err(format!("{label}: masked record {}", record.id()));
        };
        for field in fields {
            let key = (dump.table.clone(), id.clone(), field.name.clone());
            let slot = (field.nonce, field.value.clone(), label.to_string());
            if map.insert(key, slot).is_some() {
                let table = &dump.table;
                let field_name = &field.name;
                return Err(format!("{label}: duplicate ({table}, {id}, {field_name})"));
            }
        }
    }
    Ok(map)
}

fn insert_fields(into: &mut BTreeMap<FieldKey, FieldSlot>, extra: BTreeMap<FieldKey, FieldSlot>) -> Result<(), String> {
    for (key, slot) in extra {
        let label = slot.2.clone();
        let (table, id, field) = key.clone();
        if into.insert(key, slot).is_some() {
            return Err(format!("{label}: duplicate ({table}, {id}, {field})"));
        }
    }
    Ok(())
}

fn nonce_faults(allow_nonce_only: bool, base: &BTreeMap<FieldKey, FieldSlot>, side: &BTreeMap<FieldKey, FieldSlot>) -> Vec<String> {
    let mut errors = Vec::new();
    for (key, (nonce, value, label)) in side {
        let Some((base_nonce, base_value, _)) = base.get(key) else {
            continue;
        };
        let (table, id, field) = key;
        if value != base_value && nonce == base_nonce {
            errors.push(format!("{label}: ({table}, {id}, {field}) value changed but nonce unchanged"));
        } else if value == base_value && nonce != base_nonce && !allow_nonce_only {
            errors.push(format!("{label}: ({table}, {id}, {field}) value unchanged but nonce changed"));
        }
    }
    errors
}

fn list_rel(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if dir.is_dir() {
        walk_rel(dir, "", &mut out);
    }
    out
}

fn walk_rel(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    for entry in read_dir(dir) {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".git" {
            continue;
        }
        let rel = if prefix.is_empty() { name.to_string() } else { format!("{prefix}/{name}") };
        if entry.path().is_dir() {
            walk_rel(&entry.path(), &rel, out);
        } else {
            out.push(rel);
        }
    }
}

fn read_dir(dir: &Path) -> Vec<fs::DirEntry> {
    let mut entries = Vec::new();
    let read = fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in read {
        entries.push(entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display())));
    }
    entries.sort_by_key(|entry| entry.file_name());
    entries
}

fn init_repo(stand: &Stand, repo: &Path) {
    fs::create_dir_all(repo).unwrap_or_else(|error| panic!("{}: {error}", repo.display()));
    stand.must(repo, &["init", "-b", "main"]);
    let attr = path_str(&stand.attributes);
    for (key, value) in [
        ("user.name", AUTHOR),
        ("user.email", EMAIL),
        ("core.autocrlf", "false"),
        ("core.eol", "lf"),
        ("core.safecrlf", "false"),
        ("core.filemode", "false"),
        ("core.quotePath", "false"),
        ("core.attributesFile", attr),
        ("commit.gpgsign", "false"),
        ("advice.detachedHead", "false"),
        ("core.pager", "cat"),
    ] {
        stand.must(repo, &["config", key, value]);
    }
}

fn fill_and_commit(stand: &Stand, repo: &Path, side: &Path, message: &str) -> String {
    clear_worktree(repo);
    copy_tree(side, repo);
    stand.must(repo, &["add", "-A"]);
    let status = stand.must(repo, &["status", "--porcelain"]);
    if String::from_utf8_lossy(&status.stdout).trim().is_empty() {
        stand.must(repo, &["commit", "--allow-empty", "-m", message]);
    } else {
        stand.must(repo, &["commit", "-m", message]);
    }
    stand.sha(repo, "HEAD")
}

fn clear_worktree(repo: &Path) {
    for entry in read_dir(repo) {
        if entry.file_name() == std::ffi::OsStr::new(".git") {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            fs::remove_dir_all(&path).unwrap_or_else(|error| panic!("rm {}: {error}", path.display()));
        } else {
            fs::remove_file(&path).unwrap_or_else(|error| panic!("rm {}: {error}", path.display()));
        }
    }
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in read_dir(from) {
        let dest = to.join(entry.file_name());
        if entry.path().is_dir() {
            fs::create_dir_all(&dest).unwrap_or_else(|error| panic!("{}: {error}", dest.display()));
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), &dest).unwrap_or_else(|error| panic!("copy {}: {error}", dest.display()));
        }
    }
}

fn exit_code(status: &ExitStatus) -> i32 {
    status.code().unwrap_or(129)
}

fn split_tab(line: &str) -> Option<(&str, &str)> {
    line.split_once('\t')
}

fn has_marker(bytes: &[u8]) -> bool {
    bytes.windows(7).any(|window| window == b"<<<<<<<")
}

fn squash(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let flat: String = text.chars().map(|ch| if ch.is_whitespace() { ' ' } else { ch }).collect();
    let flat = flat.trim();
    if flat.chars().count() > 180 {
        let kept: String = flat.chars().take(180).collect();
        format!("{kept}...")
    } else {
        flat.to_string()
    }
}

fn push_line(report: &mut String, line: &str) {
    report.push_str(line);
    report.push('\n');
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap_or_else(|| panic!("utf-8 path {}", path.display()))
}

impl Stand {
    fn open() -> Self {
        let root = out_root();
        fs::create_dir_all(&root).unwrap_or_else(|error| panic!("{}: {error}", root.display()));
        let stand = Self {
            home: root.join("home"),
            xdg: root.join("xdg"),
            global: root.join("empty.gitconfig"),
            attributes: root.join("empty.gitattributes"),
            template: root.join("template"),
            work: root.join("work"),
        };
        for dir in [&stand.home, &stand.xdg, &stand.template, &stand.work] {
            fs::create_dir_all(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        }
        fs::write(&stand.global, b"# merge stand-in: no config\n").unwrap();
        fs::write(&stand.attributes, b"# merge stand-in: no attributes\n").unwrap();
        stand
    }

    fn command(&self, dir: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.args(args)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", &self.global)
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TEMPLATE_DIR", &self.template)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_EDITOR", "true")
            .env("GIT_MERGE_AUTOEDIT", "no")
            .env("GIT_PAGER", "cat")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg)
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", AUTHOR)
            .env("GIT_AUTHOR_EMAIL", EMAIL)
            .env("GIT_AUTHOR_DATE", WHEN)
            .env("GIT_COMMITTER_NAME", AUTHOR)
            .env("GIT_COMMITTER_EMAIL", EMAIL)
            .env("GIT_COMMITTER_DATE", WHEN)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_PREFIX");
        cmd
    }

    fn run(&self, dir: &Path, args: &[&str]) -> Output {
        self.command(dir, args)
            .output()
            .unwrap_or_else(|error| panic!("git {}: {error}", args.join(" ")))
    }

    fn must(&self, dir: &Path, args: &[&str]) -> Output {
        let out = self.run(dir, args);
        if !out.status.success() {
            panic!(
                "git {} exit {}\n{}",
                args.join(" "),
                exit_code(&out.status),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        out
    }

    fn sha(&self, dir: &Path, rev: &str) -> String {
        let out = self.must(dir, &["rev-parse", rev]);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn git_version(&self) -> String {
        let out = self.must(&self.home, &["--version"]);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn hash_bytes(&self, bytes: &[u8]) -> String {
        let mut child = self
            .command(&self.home, &["hash-object", "--stdin"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("hash-object: {error}"));
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(bytes).unwrap_or_else(|error| panic!("hash-object stdin: {error}"));
        }
        let out = child.wait_with_output().unwrap_or_else(|error| panic!("hash-object: {error}"));
        if !out.status.success() {
            panic!("hash-object: {}", String::from_utf8_lossy(&out.stderr));
        }
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn blob_has_marker(&self, repo: &Path, oid: &str) -> bool {
        let out = self.must(repo, &["cat-file", "blob", oid]);
        has_marker(&out.stdout)
    }

    fn remove_worktree_repo(&self, repo: &Path) {
        let _ = fs::remove_dir_all(repo);
    }
}
