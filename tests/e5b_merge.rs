// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Three-way merge: the matrix (#1 to #12 with 7k, 8k,
//! and 10k), both sides changing one field, delete against change,
//! repeated scalars, opposite reorders, the same value under different
//! nonces, masked versions, and the tree merge.
//!
//! Every expected file is written out by hand below; the merged nonce of a
//! combined value is computed here from its definition (section 3.3), not
//! by the engine. Every case also runs with the two sides swapped and must
//! give the same bytes.

use std::cell::Cell;
use std::collections::HashMap;

use cretula::ce::Value;
use cretula::commit::DbRoot;
use cretula::digest::Hash;
use cretula::hash::sha256::Sha256;
use cretula::merge::{self, Files, Finding, Merged, Options, Reason, Side, Template, Trees, Version};
use cretula::prolly::{self, MemNodes};
use cretula::record::{Field, Record};
use cretula::{Error, vtx};

const HEAD: &str = "cretula-text 1 table=stall scope=gb-ie\n";
const K1: &str = "aaaaaaaaaaaa-1";
const K2: &str = "aaaaaaaaaaaa-2";
const K3: &str = "bbbbbbbbbbbb-1";
const K4: &str = "cccccccccccc-1";

fn nonce(x: u8) -> [u8; 16] {
    let mut n = [0u8; 16];
    n[15] = x;
    n
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn nz(x: u8) -> String {
    hex(&nonce(x))
}

/// `SHA-256("cretula/v1/nonce-merge\0" || min || max)`, first 16 bytes.
fn mixed(a: u8, b: u8) -> String {
    let (lo, hi) = (a.min(b), a.max(b));
    let mut h = Sha256::new();
    h.update(b"cretula/v1/nonce-merge\0");
    h.update(&nonce(lo));
    h.update(&nonce(hi));
    hex(&h.finalize()[..16])
}

/// A scalar top-level field.
fn s(name: &str, n: u8, val: &str) -> String {
    format!("@ {name}\n~ {}\n= {val}\n/ {name}\n", nz(n))
}

/// A list of scalars; the first element carries the nonce.
fn list(name: &str, n: &str, items: &[&str]) -> String {
    let mut out = String::new();
    for (i, item) in items.iter().enumerate() {
        out.push_str(&format!("@ {name}[+]\n"));
        if i == 0 {
            out.push_str(&format!("~ {n}\n"));
        }
        out.push_str(&format!("= {item}\n/ {name}[+]\n"));
    }
    out
}

/// A list of keyed maps with one `url` each.
fn klist(name: &str, n: &str, elems: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, (key, url)) in elems.iter().enumerate() {
        let p = format!("{name}[k={key}]");
        out.push_str(&format!("@ {p}\n"));
        if i == 0 {
            out.push_str(&format!("~ {n}\n"));
        }
        out.push_str(&format!("= {{}}\n/ {p}\n@ {p}.url\n= \"{url}\"\n/ {p}.url\n"));
    }
    out
}

fn rec(id: &str, blocks: &[String]) -> String {
    format!("\nrecord {id}\n{}end\n", blocks.concat())
}

fn file(recs: &[String]) -> String {
    format!("{HEAD}{}", recs.concat())
}

fn xyz(x: (u8, &str), y: (u8, &str), z: (u8, &str)) -> String {
    file(&[rec("s001", &[s("x", x.0, x.1), s("y", y.0, y.1), s("z", z.0, z.1)])])
}

fn run(b: &str, o: &str, t: &str) -> Merged<Vec<u8>> {
    run_with(b, o, t, &Options::default())
}

fn run_with(b: &str, o: &str, t: &str, opts: &Options) -> Merged<Vec<u8>> {
    let one = merge::merge_file(b.as_bytes(), o.as_bytes(), t.as_bytes(), opts).expect("merge");
    let two = merge::merge_file(b.as_bytes(), t.as_bytes(), o.as_bytes(), opts).expect("swapped merge");
    assert_eq!(one, two, "swapping the sides changed the result");
    one
}

fn clean_with(b: &str, o: &str, t: &str, opts: &Options) -> String {
    match run_with(b, o, t, opts) {
        Merged::Clean(bytes) => String::from_utf8(bytes).expect("utf-8"),
        Merged::Conflicts(c) => panic!("unexpected conflicts {c:?}"),
    }
}

/// `merge_record` both ways round; the results must agree.
fn rec_merge(b: Option<&Version>, o: Option<&Version>, t: Option<&Version>) -> Merged<Option<Version>> {
    let opts = Options::default();
    let one = merge::merge_record(b, o, t, &opts).expect("merge");
    assert_eq!(one, merge::merge_record(b, t, o, &opts).expect("swapped merge"));
    one
}

fn clean(b: &str, o: &str, t: &str) -> String {
    match run(b, o, t) {
        Merged::Clean(bytes) => String::from_utf8(bytes).expect("utf-8"),
        Merged::Conflicts(c) => panic!("unexpected conflicts {c:?}"),
    }
}

fn conflicts(b: &str, o: &str, t: &str) -> Vec<(String, String, Reason)> {
    match run(b, o, t) {
        Merged::Clean(bytes) => panic!("expected a conflict, got\n{}", String::from_utf8_lossy(&bytes)),
        Merged::Conflicts(c) => c.into_iter().map(|c| (c.id, c.path, c.reason)).collect(),
    }
}

fn one(id: &str, path: &str, reason: Reason) -> Vec<(String, String, Reason)> {
    vec![(id.to_owned(), path.to_owned(), reason)]
}

// ---------------------------------------------------------------- 10.2 matrix

#[test]
fn a01_change_y_against_change_z() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = xyz((1, "1"), (2, "2"), (13, "30"));
    assert_eq!(clean(&b, &o, &t), xyz((1, "1"), (12, "20"), (13, "30")));
}

#[test]
fn a02_change_y_against_insert_after_y() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2"), s("w", 20, "\"w\""), s("z", 3, "3")])]);
    let want = file(&[rec("s001", &[s("x", 1, "1"), s("y", 12, "20"), s("w", 20, "\"w\""), s("z", 3, "3")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a03_change_y_against_delete_z() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2")])]);
    let want = file(&[rec("s001", &[s("x", 1, "1"), s("y", 12, "20")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a04_change_y_against_insert_before_y() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = file(&[rec("s001", &[s("x", 1, "1"), s("v", 20, "\"v\""), s("y", 2, "2"), s("z", 3, "3")])]);
    let want = file(&[rec("s001", &[s("x", 1, "1"), s("v", 20, "\"v\""), s("y", 12, "20"), s("z", 3, "3")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a05_change_y_against_delete_x() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = file(&[rec("s001", &[s("y", 2, "2"), s("z", 3, "3")])]);
    let want = file(&[rec("s001", &[s("y", 12, "20"), s("z", 3, "3")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a06_two_new_fields_at_one_place_need_a_template() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2"), s("w", 21, "\"w\""), s("z", 3, "3")])]);
    let t = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2"), s("v", 22, "\"v\""), s("z", 3, "3")])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "", Reason::SamePosition));
    // With the table template the template decides: x, y, w, v, z.
    let mut opts = Options::default();
    opts.templates.insert("stall".to_owned(), Template::fields(&["x", "y", "w", "v", "z"]));
    let want = file(&[rec(
        "s001",
        &[s("x", 1, "1"), s("y", 2, "2"), s("w", 21, "\"w\""), s("v", 22, "\"v\""), s("z", 3, "3")],
    )]);
    assert_eq!(clean_with(&b, &o, &t, &opts), want);
}

#[test]
fn a07_list_change_first_against_change_second() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"gb\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"fr\"", "\"gb\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"us\""])])]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"fr\"", "\"us\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a07k_keyed_list_change_first_against_change_second() {
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K1, "a1"), (K2, "a")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K2, "a2")])])]);
    let want = file(&[rec("s001", &[klist("src", &mixed(14, 15), &[(K1, "a1"), (K2, "a2")])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a08_list_change_first_against_append() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"gb\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"fr\"", "\"gb\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"gb\"", "\"us\""])])]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"fr\"", "\"gb\"", "\"us\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a08k_keyed_list_change_first_against_append() {
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K1, "a1"), (K2, "a")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K2, "a"), (K3, "a")])])]);
    let want = file(&[rec("s001", &[klist("src", &mixed(14, 15), &[(K1, "a1"), (K2, "a"), (K3, "a")])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a09_both_append_different_elements_is_a_conflict() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"gb\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"gb\"", "\"fr\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"gb\"", "\"us\""])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "cc", Reason::SamePosition));
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K1, "a"), (K3, "b")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K4, "c")])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "src", Reason::SamePosition));
}

#[test]
fn a09_both_append_the_same_scalar_gives_one() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"fr\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"fr\""])])]);
    let want = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"fr\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a10_list_change_last_against_append() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"gb\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"fr\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"gb\"", "\"us\""])])]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"ie\"", "\"fr\"", "\"us\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a10k_keyed_list_change_last_against_append() {
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K1, "a"), (K2, "a2")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K2, "a"), (K3, "a")])])]);
    let want = file(&[rec("s001", &[klist("src", &mixed(14, 15), &[(K1, "a"), (K2, "a2"), (K3, "a")])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a11_change_last_field_against_new_record_after() {
    let b = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2")])]);
    let o = file(&[rec("s001", &[s("x", 1, "1"), s("y", 12, "20")])]);
    let t = file(&[rec("s001", &[s("x", 1, "1"), s("y", 2, "2")]), rec("s002", &[s("x", 5, "5")])]);
    let want = file(&[rec("s001", &[s("x", 1, "1"), s("y", 12, "20")]), rec("s002", &[s("x", 5, "5")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a12_two_new_records_in_one_file_are_both_kept() {
    let b = file(&[rec("s001", &[s("x", 1, "1")])]);
    let o = file(&[rec("s001", &[s("x", 1, "1")]), rec("s002", &[s("x", 5, "5")])]);
    let t = file(&[rec("s001", &[s("x", 1, "1")]), rec("s003", &[s("x", 6, "6")])]);
    let want = file(&[rec("s001", &[s("x", 1, "1")]), rec("s002", &[s("x", 5, "5")]), rec("s003", &[s("x", 6, "6")])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn a12_same_id_added_with_different_origins_is_a_conflict() {
    let b = file(&[rec("s001", &[s("x", 1, "1")])]);
    let o = file(&[rec("s001", &[s("x", 1, "1")]), rec("s002", &[s("_origin", 7, "\"111111111111\""), s("x", 5, "5")])]);
    let t = file(&[rec("s001", &[s("x", 1, "1")]), rec("s002", &[s("_origin", 8, "\"222222222222\""), s("x", 5, "5")])]);
    assert_eq!(conflicts(&b, &o, &t), one("s002", "", Reason::BothAdded));
}

// ---------------------------------------------------------------- one field, both sides

#[test]
fn both_change_one_field_differently() {
    let b = xyz((1, "1"), (2, "0"), (3, "3"));
    let o = xyz((1, "1"), (12, "1"), (3, "3"));
    let t = xyz((1, "1"), (13, "2"), (3, "3"));
    assert_eq!(conflicts(&b, &o, &t), one("s001", "y", Reason::BothChanged));
    let b = xyz((1, "1"), (2, "\"a\""), (3, "3"));
    let o = xyz((1, "1"), (12, "\"b\""), (3, "3"));
    let t = xyz((1, "1"), (13, "\"c\""), (3, "3"));
    assert_eq!(conflicts(&b, &o, &t), one("s001", "y", Reason::TextBothChanged));
}

#[test]
fn multiline_text_changed_on_both_sides_is_a_conflict() {
    let text = |a: &str, c: &str| format!("@ body\n~ {}\n=|\n| {a}\n| middle\n| {c}\n/ body\n", nz(9));
    let b = file(&[rec("s001", &[text("one", "three")])]);
    let o = file(&[rec("s001", &[text("ONE", "three").replace(&nz(9), &nz(19))])]);
    let t = file(&[rec("s001", &[text("one", "THREE").replace(&nz(9), &nz(29))])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "body", Reason::TextBothChanged));
}

#[test]
fn same_value_with_different_nonces_takes_the_smaller() {
    let b = xyz((1, "1"), (2, "0"), (3, "3"));
    let o = xyz((1, "1"), (40, "1"), (3, "3"));
    let t = xyz((1, "1"), (30, "1"), (3, "3"));
    assert_eq!(clean(&b, &o, &t), xyz((1, "1"), (30, "1"), (3, "3")));
}

#[test]
fn nonce_only_change_on_one_side_is_kept() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (2, "2"), (13, "30"));
    let t = xyz((1, "1"), (9, "2"), (3, "3"));
    assert_eq!(clean(&b, &o, &t), xyz((1, "1"), (9, "2"), (13, "30")));
}

#[test]
fn nested_map_merges_key_by_key() {
    let meta = |n: &str, a: &str, extra: Option<&str>| {
        let mut s = format!("@ meta.a\n~ {n}\n= {a}\n/ meta.a\n@ meta.b\n= 2\n/ meta.b\n");
        if let Some(c) = extra {
            s.push_str(&format!("@ meta.c\n= {c}\n/ meta.c\n"));
        }
        s
    };
    let b = file(&[rec("s001", &[meta(&nz(4), "1", None)])]);
    let o = file(&[rec("s001", &[meta(&nz(14), "10", None)])]);
    let t = file(&[rec("s001", &[meta(&nz(15), "1", Some("3"))])]);
    let want = file(&[rec("s001", &[meta(&mixed(14, 15), "10", Some("3"))])]);
    assert_eq!(clean(&b, &o, &t), want);
}

// ---------------------------------------------------------------- delete against change

#[test]
fn delete_against_change() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = file(&[rec("s001", &[s("x", 1, "1"), s("z", 3, "3")])]);
    let t = xyz((1, "1"), (12, "20"), (3, "3"));
    assert_eq!(conflicts(&b, &o, &t), one("s001", "y", Reason::DeleteModify));

    let o = file(&[]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "", Reason::DeleteModify));

    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K2, "a")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a1"), (K2, "a")])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", &format!("src[k={K1}]"), Reason::DeleteModify));
}

#[test]
fn delete_against_no_change_deletes() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = file(&[rec("s001", &[s("x", 1, "1"), s("z", 3, "3")])]);
    let t = xyz((1, "1"), (2, "2"), (13, "30"));
    assert_eq!(clean(&b, &o, &t), file(&[rec("s001", &[s("x", 1, "1"), s("z", 13, "30")])]));
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "a")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K2, "a")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K2, "a2")])])]);
    let want = file(&[rec("s001", &[klist("src", &mixed(14, 15), &[(K2, "a2")])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

// ---------------------------------------------------------------- repeated scalars and order

#[test]
fn repeated_scalars_that_move_are_conflicts() {
    let base = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"ie\"", "\"us\""])])]);
    let with = |n: u8, items: &[&str]| file(&[rec("s001", &[list("cc", &nz(n), items)])]);
    // Each side drops one "ie" and ends with the same list: still a conflict
    // ( 30_dup_both_delete_ie), with different and with equal nonces; the
    // latter makes both files byte-identical.
    let o = with(14, &["\"ie\"", "\"us\""]);
    let t = with(15, &["\"ie\"", "\"us\""]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc[+]", Reason::DuplicateScalar));
    assert_eq!(conflicts(&base, &o, &o), one("s001", "cc[+]", Reason::DuplicateScalar));
    // A repeated value whose indices move because of an insert before it is
    // refused too (the conservative reading).
    let o = with(14, &["\"fr\"", "\"ie\"", "\"ie\"", "\"us\""]);
    let t = with(15, &["\"ie\"", "\"ie\"", "\"us\"", "\"de\""]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc[+]", Reason::DuplicateScalar));
    // Drop one "ie" against change another element.
    let o = with(14, &["\"ie\"", "\"us\""]);
    let t = with(15, &["\"ie\"", "\"ie\"", "\"fr\""]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc[+]", Reason::DuplicateScalar));
    // Change one "ie" on each side.
    let o = with(14, &["\"fr\"", "\"ie\"", "\"us\""]);
    let t = with(15, &["\"ie\"", "\"de\"", "\"us\""]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc[+]", Reason::DuplicateScalar));
    // One side alone changing the list is taken as is.
    let o = with(14, &["\"ie\"", "\"us\""]);
    let t = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"ie\"", "\"us\""]), s("z", 9, "9")])]);
    let want = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"us\""]), s("z", 9, "9")])]);
    assert_eq!(clean(&base, &o, &t), want);
}

#[test]
fn repeated_scalars_that_stay_put_merge() {
    let base = file(&[rec("s001", &[list("cc", &nz(4), &["\"ie\"", "\"ie\"", "\"us\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"ie\"", "\"ie\"", "\"fr\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"ie\"", "\"ie\"", "\"us\"", "\"de\""])])]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"ie\"", "\"ie\"", "\"fr\"", "\"de\""])])]);
    assert_eq!(clean(&base, &o, &t), want);
}

#[test]
fn opposite_reorders_are_a_conflict() {
    let base = file(&[rec("s001", &[list("cc", &nz(4), &["\"a\"", "\"b\"", "\"c\"", "\"d\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"b\"", "\"a\"", "\"c\"", "\"d\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"a\"", "\"b\"", "\"d\"", "\"c\""])])]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc", Reason::Order));
    // One side reorders, the other changes the sequence elsewhere: a move
    // and a change cannot be read apart, so it is refused.
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"a\"", "\"b\"", "\"c\"", "\"e\""])])]);
    assert_eq!(conflicts(&base, &o, &t), one("s001", "cc", Reason::Order));
    // One side reorders, the other only changes a keyed element's content.
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "b")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K2, "b"), (K1, "a")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a1"), (K2, "b")])])]);
    let want = file(&[rec("s001", &[klist("src", &mixed(14, 15), &[(K2, "b"), (K1, "a1")])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn opposite_field_reorders_are_a_conflict() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = file(&[rec("s001", &[s("y", 2, "2"), s("x", 1, "1"), s("z", 13, "30")])]);
    let t = file(&[rec("s001", &[s("x", 11, "10"), s("z", 3, "3"), s("y", 2, "2")])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "", Reason::Order));
}

#[test]
fn nested_lists_changed_on_both_sides_are_a_conflict() {
    let field = |n: u8, v: Value| Field {
        name: "grid".to_owned(),
        nonce: nonce(n),
        value: v,
    };
    let rec = |n: u8, v: Value| {
        Version::Full(Record {
            table: "stall".to_owned(),
            id: "s001".to_owned(),
            fields: vec![field(n, v)],
        })
    };
    let l = |xs: &[i64]| Value::List(xs.iter().map(|x| Value::Int(*x)).collect());
    let b = rec(4, Value::List(vec![l(&[1]), l(&[2])]));
    let o = rec(14, Value::List(vec![l(&[1, 9]), l(&[2])]));
    let t = rec(15, Value::List(vec![l(&[1]), l(&[2, 9])]));
    let Merged::Conflicts(c) = rec_merge(Some(&b), Some(&o), Some(&t)) else { panic!("expected a conflict") };
    assert_eq!(c.len(), 1);
    assert_eq!((c[0].path.as_str(), c[0].reason), ("grid", Reason::NestedList));
    // The same nested change on both sides, under different nonces and
    // under the same nonce (the same record hash).
    let t = rec(15, Value::List(vec![l(&[1, 9]), l(&[2])]));
    for t in [&t, &o] {
        let Merged::Conflicts(c) = rec_merge(Some(&b), Some(&o), Some(t)) else { panic!("expected a conflict") };
        assert_eq!((c[0].path.as_str(), c[0].reason), ("grid", Reason::NestedList));
    }
}

#[test]
fn masked_and_full_forms_of_one_change_merge_alike() {
    let one_field = |name: &str, n: u8, v: Value| Record {
        table: "stall".to_owned(),
        id: "s001".to_owned(),
        fields: vec![Field {
            name: name.to_owned(),
            nonce: nonce(n),
            value: v,
        }],
    };
    let strs = |xs: &[&str]| Value::List(xs.iter().map(|s| Value::Str((*s).to_owned())).collect());
    let forms = |r: &Record| (Version::Full(r.clone()), Version::Masked(r.mask().expect("mask")));
    let whole = |reason: Reason| {
        Merged::Conflicts(vec![merge::Conflict {
            table: "stall".to_owned(),
            id: "s001".to_owned(),
            path: String::new(),
            reason,
        }])
    };
    // Base full; both sides drop one "ie", one side masked: the full side
    // is checked, both ways round.
    let b = Version::Full(one_field("cc", 4, strs(&["ie", "ie", "us"])));
    let (f, m) = forms(&one_field("cc", 14, strs(&["ie", "us"])));
    let Merged::Conflicts(c) = rec_merge(Some(&b), Some(&m), Some(&f)) else { panic!("expected a conflict") };
    assert_eq!((c.len(), c[0].path.as_str(), c[0].reason), (1, "cc[+]", Reason::DuplicateScalar));
    // Both sides masked: the check needs values that are not there.
    assert_eq!(rec_merge(Some(&b), Some(&m), Some(&m)), whole(Reason::Masked));
    // The same for a nested list.
    let l = |xs: &[i64]| Value::List(xs.iter().map(|x| Value::Int(*x)).collect());
    let gb = Version::Full(one_field("grid", 4, Value::List(vec![l(&[1]), l(&[2])])));
    let (gf, gm) = forms(&one_field("grid", 14, Value::List(vec![l(&[1, 9]), l(&[2])])));
    let Merged::Conflicts(c) = rec_merge(Some(&gb), Some(&gm), Some(&gf)) else { panic!("expected a conflict") };
    assert_eq!((c[0].path.as_str(), c[0].reason), ("grid", Reason::NestedList));
    assert_eq!(rec_merge(Some(&gb), Some(&gm), Some(&gm)), whole(Reason::Masked));
    // A masked base and a list change on both sides: the base values are
    // needed.
    let bm = Version::Masked(one_field("cc", 4, strs(&["ie", "ie", "us"])).mask().expect("mask"));
    assert_eq!(rec_merge(Some(&bm), Some(&m), Some(&f)), whole(Reason::Masked));
    assert_eq!(rec_merge(Some(&bm), Some(&f), Some(&f)), whole(Reason::Masked));
    // A list kept as it is in base and the list rules do not fire: clean,
    // and the result is the masked form.
    let (uf, um) = forms(&one_field("cc", 14, strs(&["fr", "us"])));
    let ub = Version::Full(one_field("cc", 4, strs(&["ie", "us"])));
    assert_eq!(rec_merge(Some(&ub), Some(&um), Some(&uf)), Merged::Clean(Some(um.clone())));
    // A scalar change needs no values: clean and masked, with a masked base
    // too. With all three masked nothing tells it is a scalar.
    let (sbf, sbm) = forms(&one_field("y", 2, Value::Int(2)));
    let (sf, sm) = forms(&one_field("y", 12, Value::Int(5)));
    for base in [&sbf, &sbm] {
        assert_eq!(rec_merge(Some(base), Some(&sm), Some(&sf)), Merged::Clean(Some(sm.clone())));
    }
    assert_eq!(rec_merge(Some(&sbf), Some(&sm), Some(&sm)), Merged::Clean(Some(sm.clone())));
    assert_eq!(rec_merge(Some(&sbm), Some(&sm), Some(&sm)), whole(Reason::Masked));
}

// ---------------------------------------------------------------- masked versions and system tables

fn masked_block(id: &str, blocks: &[String]) -> String {
    let text = file(&[rec(id, blocks)]);
    let dump = vtx::parse(&text).expect("fixture parses");
    let full = dump.records[0].to_record("stall").expect("live");
    let m = full.mask().expect("mask");
    let mut out = format!("\nmasked {id} v1:{}\n", full.hash().expect("hash").to_hex());
    for (name, commit) in &m.fields {
        out.push_str(&format!("leaf {name} {}\n", commit.to_hex()));
    }
    out.push_str("end\n");
    out
}

#[test]
fn masked_versions_merge_only_whole() {
    let fields = [s("x", 1, "1"), s("y", 2, "2"), s("z", 3, "3")];
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let masked = file(&[masked_block("s001", &fields)]);
    // The same hash on both sides: the masked one wins.
    assert_eq!(clean(&b, &masked, &b), masked);
    // A masked base, the full form of the same hash on one side, the
    // base on the other: still masked.
    assert_eq!(clean(&masked, &b, &masked), masked);
    // The same inside a file where the other side changed another record.
    let second = |n: u8, v: &str| rec("s002", &[s("x", n, v)]);
    let b2 = format!("{b}{}", second(5, "5"));
    let o2 = format!("{masked}{}", second(5, "5"));
    let t2 = format!("{b}{}", second(15, "50"));
    assert_eq!(clean(&b2, &o2, &t2), format!("{masked}{}", second(15, "50")));
    // Masked on one side, changed on the other: the change is taken whole.
    let t = xyz((1, "1"), (12, "20"), (3, "3"));
    assert_eq!(clean(&b, &masked, &t), t);
    // A masked base when both sides change: the values are needed.
    let o = xyz((1, "1"), (2, "2"), (13, "30"));
    assert_eq!(conflicts(&masked, &o, &t), one("s001", "", Reason::Masked));
}

#[test]
fn system_tables_merge_only_whole_records() {
    let rec = |y: i64, n: u8| {
        Version::Full(Record {
            table: "_grants".to_owned(),
            id: "g1".to_owned(),
            fields: vec![
                Field {
                    name: "x".to_owned(),
                    nonce: nonce(1),
                    value: Value::Int(1),
                },
                Field {
                    name: "y".to_owned(),
                    nonce: nonce(n),
                    value: Value::Int(y),
                },
            ],
        })
    };
    let got = rec_merge(Some(&rec(0, 2)), Some(&rec(1, 12)), Some(&rec(2, 13)));
    let Merged::Conflicts(c) = got else { panic!("expected a conflict") };
    assert_eq!((c[0].path.as_str(), c[0].reason), ("", Reason::SystemTable));
    let got = rec_merge(Some(&rec(0, 2)), Some(&rec(1, 12)), Some(&rec(0, 2)));
    assert_eq!(got, Merged::Clean(Some(rec(1, 12))));
}

#[test]
fn file_level_refusals() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let other = b.replace("scope=gb-ie", "scope=gb-uk");
    assert_eq!(conflicts(&b, &b, &other), vec![(String::new(), String::new(), Reason::Header)]);
    let broken = b.replace("= 2\n", "= 2 \n");
    match merge::merge_file(b.as_bytes(), b.as_bytes(), broken.as_bytes(), &Options::default()) {
        Err(Error::Parse { file, .. }) => assert_eq!(file.as_deref(), Some("theirs")),
        other => panic!("expected a parse error, got {other:?}"),
    }
}

// ---------------------------------------------------------------- trees

struct Stored {
    db: DbRoot,
}

fn store(nodes: &mut MemNodes, objects: &mut HashMap<Hash, Version>, recs: &[Record]) -> Stored {
    let mut entries: Vec<(Vec<u8>, Hash)> = Vec::new();
    for r in recs {
        let h = r.hash().expect("hash");
        objects.insert(h, Version::Full(r.clone()));
        entries.push((r.id.as_bytes().to_vec(), h));
    }
    entries.sort();
    let up = prolly::build(&entries).expect("build");
    nodes.insert(&up);
    Stored {
        db: DbRoot::new(&[("stall", up.root)]).expect("db"),
    }
}

fn trees<'a>(b: &'a Stored, o: &'a Stored, t: &'a Stored) -> Trees<'a> {
    Trees {
        base: &b.db,
        ours: &o.db,
        theirs: &t.db,
    }
}

fn plain(id: usize, y: i64, n: u8) -> Record {
    Record {
        table: "stall".to_owned(),
        id: format!("s{id:05}"),
        fields: vec![
            Field {
                name: "x".to_owned(),
                nonce: nonce(1),
                value: Value::Int(id as i64),
            },
            Field {
                name: "y".to_owned(),
                nonce: nonce(n),
                value: Value::Int(y),
            },
        ],
    }
}

#[test]
fn tree_merge_skips_equal_subtrees_and_agrees_with_records() {
    let mut nodes = MemNodes::new();
    let mut objects = HashMap::new();
    let base: Vec<Record> = (0..3000).map(|i| plain(i, 0, 2)).collect();
    let mut ours = base.clone();
    let mut theirs = base.clone();
    ours[10] = plain(10, 1, 12);
    ours.remove(2000);
    theirs[10].fields[0].nonce = nonce(5);
    theirs[10].fields[0].value = Value::Int(-10);
    theirs[2500] = plain(2500, 7, 17);
    theirs.push(plain(3000, 0, 2));
    let (b, o, t) = (
        store(&mut nodes, &mut objects, &base),
        store(&mut nodes, &mut objects, &ours),
        store(&mut nodes, &mut objects, &theirs),
    );
    let mut clash = base.clone();
    clash[10] = plain(10, 9, 19);
    let c = store(&mut nodes, &mut objects, &clash);
    let loads = Cell::new(0);
    let load = |h: &Hash| -> cretula::Result<Version> {
        loads.set(loads.get() + 1);
        Ok(objects[h].clone())
    };
    let one = merge::merge_trees(&nodes, &load, trees(&b, &o, &t), &[], &Options::default()).expect("merge");
    assert_eq!(loads.get(), 3, "only the record both sides changed is read");
    let two = merge::merge_trees(&nodes, &load, trees(&b, &t, &o), &[], &Options::default()).expect("swapped merge");
    assert_eq!(one, two);
    let Merged::Clean(m) = one else { panic!("expected a clean merge") };
    // Expected by hand: record 10 takes x from theirs and y from ours,
    // 2000 is gone, 2500 is theirs, 3000 is new.
    let mut want: Vec<Record> = base.clone();
    want[10] = plain(10, 1, 12);
    want[10].fields[0].nonce = nonce(5);
    want[10].fields[0].value = Value::Int(-10);
    want[2500] = plain(2500, 7, 17);
    want.remove(2000);
    want.push(plain(3000, 0, 2));
    let mut expect_nodes = MemNodes::new();
    let mut expect_objects = HashMap::new();
    let w = store(&mut expect_nodes, &mut expect_objects, &want);
    assert_eq!(m.root, w.db);
    assert_eq!(m.records, vec![Version::Full(want[10].clone())]);
    // A conflict in the tree is reported with its key.
    let got = merge::merge_trees(&nodes, &load, trees(&b, &o, &c), &[], &Options::default()).expect("merge");
    let Merged::Conflicts(list) = got else { panic!("expected a conflict") };
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].id.as_str(), list[0].path.as_str(), list[0].reason), ("s00010", "y", Reason::BothChanged));
}

fn cc(id: usize, items: &[&str], n: u8) -> Record {
    let mut r = plain(id, 0, 2);
    r.fields.push(Field {
        name: "cc".to_owned(),
        nonce: nonce(n),
        value: Value::List(items.iter().map(|s| Value::Str((*s).to_owned())).collect()),
    });
    r
}

#[test]
fn tree_merge_runs_the_list_checks_on_equal_changes() {
    let mut nodes = MemNodes::new();
    let mut objects = HashMap::new();
    let base: Vec<Record> = (0..50).map(|i| cc(i, &["ie", "ie", "us"], 3)).collect();
    let mut changed = base.clone();
    changed[7] = cc(7, &["ie", "us"], 13);
    let (b, o) = (store(&mut nodes, &mut objects, &base), store(&mut nodes, &mut objects, &changed));
    let load = |h: &Hash| -> cretula::Result<Version> { Ok(objects[h].clone()) };
    // Both sides hold the same new tree: the table roots are equal, and the
    // change is still refused.
    let got = merge::merge_trees(&nodes, &load, trees(&b, &o, &o), &[], &Options::default()).expect("merge");
    let Merged::Conflicts(list) = got else { panic!("expected a conflict") };
    assert_eq!((list[0].id.as_str(), list[0].path.as_str(), list[0].reason), ("s00007", "cc[+]", Reason::DuplicateScalar));
    let (vb, vo) = (Version::Full(base[7].clone()), Version::Full(changed[7].clone()));
    assert!(matches!(rec_merge(Some(&vb), Some(&vo), Some(&vo)), Merged::Conflicts(_)));
}

#[test]
fn tree_merge_reports_masked_versions_it_keeps() {
    let mut nodes = MemNodes::new();
    let mut objects = HashMap::new();
    let base: Vec<Record> = (0..100).map(|i| plain(i, 0, 2)).collect();
    let mut theirs = base.clone();
    theirs[10] = plain(10, 1, 12);
    let (b, t) = (store(&mut nodes, &mut objects, &base), store(&mut nodes, &mut objects, &theirs));
    let load = |h: &Hash| -> cretula::Result<Version> { Ok(objects[h].clone()) };
    // Ours holds 5 and 10 masked (masking keeps the hash, so ours's tree is
    // the base tree); theirs changed 10.
    let hash = |r: &Record| r.hash().expect("hash");
    let masked = vec![
        ("stall".to_owned(), "s00005".to_owned(), hash(&base[5])),
        ("stall".to_owned(), "s00010".to_owned(), hash(&base[10])),
    ];
    for (o, t) in [(&b, &t), (&t, &b)] {
        let got = merge::merge_trees(&nodes, &load, trees(&b, o, t), &masked, &Options::default()).expect("merge");
        let Merged::Clean(m) = got else { panic!("expected a clean merge") };
        assert_eq!(m.masked, vec![masked[0].clone()]);
    }
}

// ---------------------------------------------------------------- order

#[test]
fn a_moved_anchor_deleted_by_the_other_side_is_refused() {
    let b = file(&[rec("s001", &[klist("src", &nz(4), &[(K1, "a"), (K2, "b"), (K3, "c")])])]);
    let o = file(&[rec("s001", &[klist("src", &nz(14), &[(K1, "a"), (K3, "c")])])]);
    let t = file(&[rec("s001", &[klist("src", &nz(15), &[(K1, "a"), (K3, "c"), (K2, "b"), (K4, "x")])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "src", Reason::Order));
    // The same with the keys of an ordered nested map.
    let map = |n: &str, pairs: &[(&str, &str)]| {
        let mut out = String::new();
        for (i, (k, v)) in pairs.iter().enumerate() {
            out.push_str(&format!("@ meta.{k}\n"));
            if i == 0 {
                out.push_str(&format!("~ {n}\n"));
            }
            out.push_str(&format!("= {v}\n/ meta.{k}\n"));
        }
        out
    };
    let b = file(&[rec("s001", &[map(&nz(4), &[("a", "1"), ("b", "2"), ("c", "3")])])]);
    let o = file(&[rec("s001", &[map(&nz(14), &[("a", "1"), ("c", "3")])])]);
    let t = file(&[rec("s001", &[map(&nz(15), &[("a", "1"), ("c", "3"), ("b", "2"), ("x", "9")])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "meta", Reason::Order));
}

#[test]
fn an_insert_between_replaced_elements_is_refused() {
    let b = file(&[rec("s001", &[list("cc", &nz(4), &["\"a\"", "\"b\"", "\"c\"", "\"d\""])])]);
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"a\"", "\"x\"", "\"z\"", "\"d\""])])]);
    let t = file(&[rec("s001", &[list("cc", &nz(15), &["\"a\"", "\"b\"", "\"y\"", "\"c\"", "\"d\""])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "cc", Reason::SamePosition));
    // An insert inside a run the other side only deleted has one place.
    let o = file(&[rec("s001", &[list("cc", &nz(14), &["\"a\"", "\"d\""])])]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"a\"", "\"y\"", "\"d\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
}

#[test]
fn inserts_whose_anchors_the_other_side_deleted_are_refused() {
    let l = |n: u8, items: &[&str]| {
        let quoted: Vec<String> = items.iter().map(|s| format!("\"{s}\"")).collect();
        let refs: Vec<&str> = quoted.iter().map(String::as_str).collect();
        file(&[rec("s001", &[list("cc", &nz(n), &refs)])])
    };
    // Ours inserts X at 2 and deletes c, d, e; theirs deletes a, b, c and
    // inserts Y at 5. Only L and R are left around X and Y.
    let b = l(4, &["L", "a", "b", "c", "d", "e", "R"]);
    let o = l(14, &["L", "a", "X", "b", "R"]);
    let t = l(15, &["L", "d", "Y", "e", "R"]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "cc", Reason::SamePosition));
    let b4 = l(4, &["a", "b", "c", "d"]);
    let o4 = l(14, &["a", "X", "b", "d"]);
    let t4 = l(15, &["a", "c", "Y", "d"]);
    assert_eq!(conflicts(&b4, &o4, &t4), one("s001", "cc", Reason::SamePosition));
    // The same with keyed elements.
    let key = |i: usize| format!("dddddddddddd-{i}");
    let keys: Vec<String> = (1..=9).map(key).collect();
    let kl = |n: u8, picks: &[usize]| {
        let elems: Vec<(&str, &str)> = picks.iter().map(|&i| (keys[i].as_str(), "u")).collect();
        file(&[rec("s001", &[klist("src", &nz(n), &elems)])])
    };
    // L a b c d e R = 0..=6, X = 7, Y = 8.
    let kb = kl(4, &[0, 1, 2, 3, 4, 5, 6]);
    let ko = kl(14, &[0, 1, 7, 2, 6]);
    let kt = kl(15, &[0, 4, 8, 5, 6]);
    assert_eq!(conflicts(&kb, &ko, &kt), one("s001", "src", Reason::SamePosition));
    // A kept entry between the two inserts orders them.
    let t = l(15, &["L", "a", "b", "Y", "c", "d", "e", "R"]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"L\"", "\"a\"", "\"X\"", "\"b\"", "\"Y\"", "\"R\""])])]);
    assert_eq!(clean(&b, &o, &t), want);
    // One side's inserts alone in a run the other side deleted keep their
    // order.
    let t = l(15, &["a", "y1", "b", "y2", "c", "d"]);
    let o = l(14, &["a", "d"]);
    let want = file(&[rec("s001", &[list("cc", &mixed(14, 15), &["\"a\"", "\"y1\"", "\"y2\"", "\"d\""])])]);
    assert_eq!(clean(&b4, &o, &t), want);
}

// ---------------------------------------------------------------- nonces

fn yz(y: (u8, &str), z: (u8, &str)) -> String {
    file(&[rec("s001", &[s("y", y.0, y.1), s("z", z.0, z.1)])])
}

fn content_of(text: &str) -> Hash {
    let d = vtx::parse(text).expect("parse");
    d.records[0].to_record("stall").expect("live").content_hash(&|n| n == "y").expect("content hash")
}

#[test]
fn nonce_choices_handed_to_replay() {
    let b = yz((2, "2"), (3, "3"));
    // (a) Ours changes meta z, theirs only replaces y's nonce: y keeps
    // theirs's nonce, so the content hash moves (replay: Reissued).
    let got = clean(&b, &yz((2, "2"), (13, "30")), &yz((9, "2"), (3, "3")));
    assert_eq!(got, yz((9, "2"), (13, "30")));
    assert_ne!(content_of(&got), content_of(&b));
    // Control: only the meta field changes; the content hash stays.
    let got = clean(&b, &yz((2, "2"), (13, "30")), &b);
    assert_eq!(content_of(&got), content_of(&b));
    // (b) Both replace only the nonce: the smaller one (replay: Reissued
    // when it came from the second parent).
    assert_eq!(clean(&b, &yz((9, "2"), (3, "3")), &yz((8, "2"), (3, "3"))), yz((8, "2"), (3, "3")));
    // (c) One nonce for two values: refused.
    assert_eq!(conflicts(&b, &yz((9, "2"), (3, "3")), &yz((9, "5"), (3, "3"))), one("s001", "y", Reason::NonceReused));
    // (d) Ours restores an older value with its own nonce: taken as is
    // (replay: a restore, no Reissued).
    assert_eq!(clean(&b, &yz((1, "1"), (3, "3")), &yz((2, "2"), (13, "30"))), yz((1, "1"), (13, "30")));
    // (e) Both change y to the same value under different nonces.
    assert_eq!(clean(&yz((2, "0"), (3, "3")), &yz((41, "1"), (3, "3")), &yz((31, "1"), (3, "3"))), yz((31, "1"), (3, "3")));
}

#[test]
fn a_change_on_one_side_under_the_base_nonce_is_taken() {
    // Theirs changes y to 5 and keeps base's nonce n02; ours is the base.
    // The merge takes theirs; refusing a value under a reused nonce is the
    // replay's NonceMismatch (Reused), not the merge's.
    let b = yz((2, "2"), (3, "3"));
    let t = yz((2, "5"), (3, "3"));
    assert_eq!(clean(&b, &b, &t), t);
    // The same inside a file whose other record ours changed.
    let other = |n: u8, v: &str| rec("s002", &[s("x", n, v)]);
    let (b2, o2) = (format!("{b}{}", other(1, "1")), format!("{b}{}", other(11, "10")));
    let t2 = format!("{t}{}", other(1, "1"));
    assert_eq!(clean(&b2, &o2, &t2), format!("{t}{}", other(11, "10")));
}

// ---------------------------------------------------------------- templates

#[test]
fn templates_order_fields_and_nested_maps() {
    let b = file(&[rec("s001", &[s("a", 1, "1"), s("d", 4, "4")])]);
    let o = file(&[rec("s001", &[s("a", 1, "1"), s("c", 3, "3"), s("d", 4, "4")])]);
    let t = file(&[rec("s001", &[s("a", 1, "1"), s("b", 2, "2"), s("d", 4, "4")])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "", Reason::SamePosition));
    let mut opts = Options::default();
    opts.templates.insert(
        "stall".to_owned(),
        Template::fields(&["a", "c", "b", "d", "meta"]).with_map(&["meta"], &["x", "c", "b"]),
    );
    let want = file(&[rec("s001", &[s("a", 1, "1"), s("c", 3, "3"), s("b", 2, "2"), s("d", 4, "4")])]);
    assert_eq!(clean_with(&b, &o, &t, &opts), want);
    // A nested map: the template orders the keys and the nonce follows the
    // final value (a combined value).
    let meta = |n: &str, pairs: &[(&str, &str)]| {
        let mut out = String::new();
        for (i, (k, v)) in pairs.iter().enumerate() {
            out.push_str(&format!("@ meta.{k}\n"));
            if i == 0 {
                out.push_str(&format!("~ {n}\n"));
            }
            out.push_str(&format!("= {v}\n/ meta.{k}\n"));
        }
        out
    };
    let b = file(&[rec("s001", &[meta(&nz(4), &[("x", "1")])])]);
    let o = file(&[rec("s001", &[meta(&nz(14), &[("x", "1"), ("c", "3")])])]);
    let t = file(&[rec("s001", &[meta(&nz(15), &[("x", "1"), ("b", "2")])])]);
    assert_eq!(conflicts(&b, &o, &t), one("s001", "meta", Reason::SamePosition));
    let want = file(&[rec("s001", &[meta(&mixed(14, 15), &[("x", "1"), ("c", "3"), ("b", "2")])])]);
    assert_eq!(clean_with(&b, &o, &t, &opts), want);
}

#[test]
fn templates_keep_the_element_key_first() {
    // The template names `url` for the elements of `src` and not `_k`;
    // `_k` still comes first in every element.
    let mut opts = Options::default();
    opts.templates.insert(
        "stall".to_owned(),
        Template::fields(&["a", "src"]).with_map(&["src"], &["url"]),
    );
    let b = file(&[rec("s001", &[s("a", 1, "1"), klist("src", &nz(4), &[(K1, "a")])])]);
    let o = file(&[rec("s001", &[s("a", 1, "1"), klist("src", &nz(14), &[(K1, "a"), (K2, "b")])])]);
    let t = file(&[rec("s001", &[s("a", 11, "10"), klist("src", &nz(4), &[(K1, "a")])])]);
    let want = file(&[rec("s001", &[s("a", 11, "10"), klist("src", &nz(14), &[(K1, "a"), (K2, "b")])])]);
    assert_eq!(clean_with(&b, &o, &t, &opts), want);
}

// ---------------------------------------------------------------- merge_check

const P: &str = "db/stall/gb-ie.vtx";
const Q1: &str = "db/stall/gb-ie/111111111111.vtx";
const Q2: &str = "db/stall/gb-ie/222222222222.vtx";

fn files(list: &[(&str, &str)]) -> Files {
    list.iter().map(|(p, t)| ((*p).to_owned(), t.as_bytes().to_vec())).collect()
}

fn check(b: &Files, o: &Files, t: &Files, a: &Files) -> Vec<Finding> {
    let one = merge::merge_check(b, o, t, a, &Options::default()).expect("check");
    assert_eq!(one, merge::merge_check(b, t, o, a, &Options::default()).expect("swapped check"));
    one
}

#[test]
fn merge_check_compares_the_whole_tree() {
    let b = xyz((1, "1"), (2, "2"), (3, "3"));
    let o = xyz((1, "1"), (12, "20"), (3, "3"));
    let t = xyz((1, "1"), (2, "2"), (13, "30"));
    let want = xyz((1, "1"), (12, "20"), (13, "30"));
    let (fb, fo, ft) = (files(&[(P, &b)]), files(&[(P, &o)]), files(&[(P, &t)]));
    assert_eq!(check(&fb, &fo, &ft, &files(&[(P, &want)])), vec![]);
    // One nonce edited in the actual result: the exact line.
    let edited = want.replace(&nz(13), &nz(77));
    assert_eq!(check(&fb, &fo, &ft, &files(&[(P, &edited)])), vec![Finding::Differs { path: P.to_owned(), line: 13 }]);
    // A lost file and a stray one.
    assert_eq!(
        check(&fb, &fo, &ft, &files(&[(Q1, &want)])),
        vec![Finding::Missing { path: P.to_owned() }, Finding::Extra { path: Q1.to_owned() }]
    );
}

#[test]
fn merge_check_finds_one_id_added_in_two_files() {
    let base = file(&[rec("s001", &[s("x", 1, "1")])]);
    let added = |origin: &str, n: u8, id: &str| file(&[rec(id, &[s("_origin", n, &format!("\"{origin}\"")), s("x", 5, "5")])]);
    let (a1, a2) = (added("111111111111", 7, "s002"), added("222222222222", 8, "s002"));
    let fb = files(&[(P, &base)]);
    let fo = files(&[(P, &base), (Q1, &a1)]);
    let ft = files(&[(P, &base), (Q2, &a2)]);
    let actual = files(&[(P, &base), (Q1, &a1), (Q2, &a2)]);
    let found = check(&fb, &fo, &ft, &actual);
    let paths = vec![Q1.to_owned(), Q2.to_owned()];
    assert!(found.contains(&Finding::Conflict {
        conflict: merge::Conflict {
            table: "stall".to_owned(),
            id: "s002".to_owned(),
            path: String::new(),
            reason: Reason::BothAdded,
        },
        paths: paths.clone(),
    }));
    assert!(found.contains(&Finding::Duplicate {
        side: Side::Actual,
        table: "stall".to_owned(),
        id: "s002".to_owned(),
        paths,
    }));
    // Different ids in the two files: the git result is the engine merge.
    let a3 = added("222222222222", 8, "s003");
    let ft = files(&[(P, &base), (Q2, &a3)]);
    let actual = files(&[(P, &base), (Q1, &a1), (Q2, &a3)]);
    assert_eq!(check(&fb, &fo, &ft, &actual), vec![]);
}

#[test]
fn merge_check_keeps_the_masked_form() {
    let fields = [s("x", 1, "1"), s("y", 2, "2"), s("z", 3, "3")];
    let second = |n: u8, v: &str| rec("s002", &[s("x", n, v)]);
    let full = format!("{}{}", xyz((1, "1"), (2, "2"), (3, "3")), second(5, "5"));
    let masked = format!("{}{}", file(&[masked_block("s001", &fields)]), second(5, "5"));
    let theirs = format!("{}{}", xyz((1, "1"), (2, "2"), (3, "3")), second(15, "50"));
    let want = format!("{}{}", file(&[masked_block("s001", &fields)]), second(15, "50"));
    let (fb, fo, ft) = (files(&[(P, &full)]), files(&[(P, &masked)]), files(&[(P, &theirs)]));
    assert_eq!(check(&fb, &fo, &ft, &files(&[(P, &want)])), vec![]);
    let unmasked = format!("{}{}", xyz((1, "1"), (2, "2"), (3, "3")), second(15, "50"));
    assert_eq!(check(&fb, &fo, &ft, &files(&[(P, &unmasked)])), vec![Finding::Differs { path: P.to_owned(), line: 3 }]);
}

#[test]
fn merge_check_refuses_a_move_against_a_delete() {
    // Ours deletes s001 and its file; theirs moves the same s001 into
    // another managed file of the same table and scope.
    let base = file(&[rec("s001", &[s("x", 1, "1")])]);
    let (fb, fo, ft) = (files(&[(P, &base)]), files(&[]), files(&[(Q1, &base)]));
    let conflict = Finding::Conflict {
        conflict: merge::Conflict {
            table: "stall".to_owned(),
            id: "s001".to_owned(),
            path: String::new(),
            reason: Reason::DeleteModify,
        },
        paths: vec![P.to_owned(), Q1.to_owned()],
    };
    for actual in [files(&[]), files(&[(Q1, &base)])] {
        let found = check(&fb, &fo, &ft, &actual);
        assert!(found.contains(&conflict), "{found:?}");
    }
    // Deleted on both sides, or deleted on one and left in place on the
    // other: no finding.
    assert_eq!(check(&fb, &fo, &fo, &files(&[])), vec![]);
    assert_eq!(check(&fb, &fo, &fb, &files(&[])), vec![]);
}
