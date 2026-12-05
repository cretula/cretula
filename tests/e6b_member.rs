// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Member container, proof text, and slice checks without a store.
#![forbid(unsafe_code)]

use cretula::digest::Hash;
use cretula::error::Error;
use cretula::frozen::member::{
    self, Columns, Expect, Member, Role, Scope, Trust, TrustColumn, TrustError,
};
use cretula::hash::sha256::Sha256;
use cretula::proof::{
    Anchor, Proof, RecordPart, Slice, SliceTable, Tree, MAX_PROOF_LEN,
};
use cretula::varint;

const TABLE: &str = "items";
const ID: &str = "r1";

struct Fix {
    root: Hash,
    version: Hash,
    bait: Hash,
    caller: Hash,
    view: Hash,
    member: Vec<u8>,
    text: String,
    slice: Vec<u8>,
    db_member: Vec<u8>,
    db_root: Hash,
}

fn digest(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    Hash(hasher.finalize())
}

fn fill(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn leaf(id: &str, record: &Hash) -> Vec<u8> {
    let mut node = vec![0u8];
    varint::encode_u64(0, &mut node);
    varint::encode_u64(id.len() as u64, &mut node);
    node.extend_from_slice(id.as_bytes());
    node.extend_from_slice(&record.0);
    node
}

fn node_hash(bytes: &[u8]) -> Hash {
    digest(&[b"cretula/v1/node\0", bytes])
}

fn db_hash(name: &str, root: &Hash) -> Hash {
    let mut out = Vec::new();
    varint::encode_u64(name.len() as u64, &mut out);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&root.0);
    digest(&[b"cretula/v1/db\0", &out])
}

fn state_hash(db: &Hash, levels: &[(u8, Hash)]) -> Hash {
    let mut out = Vec::new();
    out.extend_from_slice(&db.0);
    varint::encode_u64(levels.len() as u64, &mut out);
    for (level, root) in levels {
        out.push(*level);
        out.extend_from_slice(&root.0);
    }
    digest(&[b"cretula/v1/state\0", &out])
}

fn level_proof(version: &Hash, bait: &Hash, db: &Hash) -> (Proof, Hash) {
    let node = leaf(ID, version);
    let table_root = node_hash(&node);
    let level_tree = db_hash(TABLE, &table_root);
    let root = state_hash(db, &[(0, *bait), (2, level_tree)]);
    let proof = Proof {
        root,
        anchor: Anchor::State {
            tree: Tree::Level(2),
            db_root: Some(*db),
            levels: vec![(0, *bait)],
        },
        table: TABLE.to_owned(),
        id: ID.to_owned(),
        tables: Vec::new(),
        nodes: vec![node],
        record: RecordPart::Hash(*version),
    };
    (proof, table_root)
}

fn fix() -> Fix {
    let version = fill(9);
    let bait = fill(7);
    let db = fill(8);
    let (proof, table_root) = level_proof(&version, &bait, &db);
    let root = proof.root;
    assert_ne!(root, bait);
    assert_ne!(root, version);
    let member = Member::new(proof.clone()).unwrap().encode().unwrap();
    let text = proof.to_text().unwrap();
    let slice = Slice {
        root,
        anchor: proof.anchor.clone(),
        tables: vec![SliceTable::Cut {
            name: TABLE.to_owned(),
            root: table_root,
        }],
    }
    .encode()
    .unwrap();
    let db_node = leaf(ID, &version);
    let db_table = node_hash(&db_node);
    let db_root = db_hash(TABLE, &db_table);
    let db_proof = Proof {
        root: db_root,
        anchor: Anchor::Db,
        table: TABLE.to_owned(),
        id: ID.to_owned(),
        tables: Vec::new(),
        nodes: vec![db_node],
        record: RecordPart::Hash(version),
    };
    Fix {
        root,
        version,
        bait,
        caller: fill(3),
        view: fill(5),
        member,
        text,
        slice,
        db_member: Member::new(db_proof).unwrap().encode().unwrap(),
        db_root,
    }
}

fn expect(fix: &Fix) -> Expect {
    Expect {
        root: fix.root,
        table: TABLE.to_owned(),
        id: ID.to_owned(),
        version: fix.version,
        threshold: 2,
    }
}

fn caller_trust(fix: &Fix) -> Trust {
    Trust {
        anchor_id: Some(fix.caller),
        role: Role::Maintainer,
        scope: Scope::Snapshot,
        state: fix.root,
        view: fix.view,
    }
}

fn nine_tables() -> Vec<u8> {
    let mut out = b"\n".to_vec();
    for name in [
        "_policy",
        "_schema",
        "_actors",
        "_claims",
        "_batches",
        "_seals",
        "_sessions",
        "_reverts",
        "_adopts",
    ] {
        out.extend_from_slice(name.as_bytes());
        out.push(b'\n');
    }
    out
}

fn assert_math_ok(cols: &Columns) {
    assert!(cols.math.is_ok(), "{}", cols.render("member"));
}

fn assert_trust(cols: &Columns, err: TrustError) {
    assert_math_ok(cols);
    assert_eq!(cols.trust, TrustColumn::Fail(err));
    assert_eq!(cols.exit_code(), 3);
}

#[test]
fn member_slice_and_proof_text_accept_caller_trust() {
    let fix = fix();
    let expect = expect(&fix);
    let trust = caller_trust(&fix);
    let member = member::verify_member(&fix.member, &expect, &trust);
    let text = member.render("member");
    assert_eq!(member.exit_code(), 0, "{text}");
    assert!(text.contains("claim member\n"), "{text}");
    assert!(text.contains(&format!("root {}\n", fix.root.to_hex())), "{text}");
    assert!(text.contains(&format!("version {}\n", fix.version.to_hex())), "{text}");
    assert!(text.contains("threshold >=2\n"), "{text}");
    assert!(text.contains(&format!("anchor {}\n", fix.caller.to_hex())), "{text}");
    assert!(text.contains("role maintainer\n"), "{text}");
    assert!(text.contains("scope snapshot\n"), "{text}");
    assert!(text.contains(&format!("view {}\n", fix.view.to_hex())), "{text}");
    assert!(!text.contains(&fix.bait.to_hex()), "{text}");
    assert!(!text.contains("exact"), "{text}");
    assert!(!text.contains("grade"), "{text}");
    assert!(!text.contains("_claims"), "{text}");
    let again = Member::decode(&fix.member).unwrap().encode().unwrap();
    assert_eq!(again, fix.member);

    let proof = member::verify_proof_text(&fix.text, &expect, &trust);
    let shown = proof.render("proof");
    assert_eq!(proof.exit_code(), 0, "{shown}");
    assert!(shown.contains("input proof\n"), "{shown}");
    assert!(shown.contains("claim member\n"), "{shown}");
    assert!(shown.contains("threshold >=2\n"), "{shown}");

    let slice = member::verify_slice_bytes(&fix.slice, &fix.root, Tree::Level(2), &trust);
    let shown = slice.render("slice");
    assert_eq!(slice.exit_code(), 0, "{shown}");
    assert!(shown.contains("claim slice\n"), "{shown}");
    assert!(shown.contains("tree level 2\n"), "{shown}");
    assert!(!shown.contains("threshold"), "{shown}");
    assert!(!shown.contains("exact"), "{shown}");
    assert!(!shown.contains(&fix.bait.to_hex()), "{shown}");
}

#[test]
fn wrong_root_is_refused() {
    let fix = fix();
    let mut expect = expect(&fix);
    expect.root = fill(1);
    let cols = member::verify_member(&fix.member, &expect, &caller_trust(&fix));
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 2, "{shown}");
    assert!(shown.contains("math fail\n"), "{shown}");
    assert!(shown.contains("another root"), "{shown}");
    assert!(matches!(cols.trust, TrustColumn::Unchecked));
}

#[test]
fn wrong_version_is_refused() {
    let fix = fix();
    let mut expect = expect(&fix);
    expect.version = fill(1);
    let cols = member::verify_member(&fix.member, &expect, &caller_trust(&fix));
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 2, "{shown}");
    assert!(shown.contains("another version"), "{shown}");
}

#[test]
fn wrong_level_is_refused() {
    let fix = fix();
    let mut expect = expect(&fix);
    expect.threshold = 1;
    let cols = member::verify_member(&fix.member, &expect, &caller_trust(&fix));
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 2, "{shown}");
    assert!(shown.contains("another tree"), "{shown}");
}

#[test]
fn unspecified_anchor_is_not_the_embedded_hash() {
    let fix = fix();
    let mut trust = caller_trust(&fix);
    trust.anchor_id = None;
    let cols = member::verify_member(&fix.member, &expect(&fix), &trust);
    let shown = cols.render("member");
    assert_trust(&cols, TrustError::Anchor);
    assert!(shown.contains("math ok\n"), "{shown}");
    assert!(shown.contains("trust_error anchor\n"), "{shown}");
    assert!(!shown.contains(&fix.bait.to_hex()), "{shown}");
    assert!(!shown.contains("trust ok\n"), "{shown}");

    trust.anchor_id = Some(Hash::ZERO);
    let cols = member::verify_member(&fix.member, &expect(&fix), &trust);
    assert_trust(&cols, TrustError::Anchor);
}

#[test]
fn caller_anchor_is_printed_when_it_differs_from_the_proof() {
    let fix = fix();
    let cols = member::verify_member(&fix.member, &expect(&fix), &caller_trust(&fix));
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 0, "{shown}");
    assert!(shown.contains(&format!("anchor {}\n", fix.caller.to_hex())), "{shown}");
    assert_ne!(fix.caller, fix.bait);
}

/// Mythos A-5: the trust column checks the caller's own flags against the
/// rebuilt root and verifies no signature. The report must not read as a
/// signature check.
#[test]
fn an_accepted_trust_column_says_no_signature_was_checked() {
    let fix = fix();
    let cols = member::verify_member(&fix.member, &expect(&fix), &caller_trust(&fix));
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 0, "{shown}");
    assert!(shown.contains("trust claim-consistent\n"), "{shown}");
    assert!(shown.contains("signature unchecked\n"), "{shown}");
    assert!(!shown.lines().any(|line| line == "trust ok"), "{shown}");
}

/// Mythos A-8: a table or id with a line break cannot add a line of its
/// own to the report (here, a forged `trust ok`).
#[test]
fn table_and_id_lines_are_escaped() {
    let cols = Columns {
        math: Ok(member::MathReport {
            claim: "member",
            root: fill(1),
            version: Some(fill(2)),
            threshold: Some(1),
            tree: None,
            table: Some("t\ntrust ok".to_owned()),
            id: Some("r\nanchor 00\u{7}".to_owned()),
        }),
        trust: TrustColumn::Fail(TrustError::Anchor),
    };
    let shown = cols.render("member");
    let lines: Vec<&str> = shown.lines().collect();
    assert!(!lines.contains(&"trust ok"), "{shown}");
    assert!(!lines.contains(&"anchor 00\u{7}"), "{shown}");
    assert!(lines.contains(&"table t\\ntrust ok"), "{shown}");
    assert!(lines.contains(&"id r\\nanchor 00\\u{7}"), "{shown}");
}

#[test]
fn bad_scope_state_role_and_view_are_trust_failures() {
    let fix = fix();
    let expect = expect(&fix);
    let mut trust = caller_trust(&fix);
    trust.scope = Scope::Release;
    assert_trust(
        &member::verify_member(&fix.member, &expect, &trust),
        TrustError::Scope,
    );
    trust = caller_trust(&fix);
    trust.state = fill(1);
    let cols = member::verify_member(&fix.member, &expect, &trust);
    assert_trust(&cols, TrustError::State);
    assert!(cols.render("member").contains("math ok\n"));
    trust = caller_trust(&fix);
    trust.role = Role::Release;
    assert_trust(
        &member::verify_member(&fix.member, &expect, &trust),
        TrustError::Role,
    );
    trust = caller_trust(&fix);
    trust.view = Hash::ZERO;
    assert_trust(
        &member::verify_member(&fix.member, &expect, &trust),
        TrustError::View,
    );
    trust = caller_trust(&fix);
    trust.anchor_id = None;
    let slice = member::verify_slice_bytes(&fix.slice, &fix.root, Tree::Level(2), &trust);
    assert_trust(&slice, TrustError::Anchor);
}

#[test]
fn member_report_names_threshold_not_an_exact_grade() {
    let fix = fix();
    let shown = member::verify_member(&fix.member, &expect(&fix), &caller_trust(&fix)).render("member");
    assert!(shown.contains("threshold >=2\n"), "{shown}");
    assert!(!shown.contains("exact"), "{shown}");
    assert!(!shown.contains("grade"), "{shown}");
    assert!(!shown.contains("tree level"), "{shown}");
}

#[test]
fn member_rejects_trailing_garbage() {
    let fix = fix();
    let mut bytes = fix.member.clone();
    bytes.push(0);
    let err = Member::decode(&bytes).unwrap_err();
    assert_eq!(err.code(), "Tampered");
    assert!(err.to_string().contains("trailing"), "{err}");
}

#[test]
fn member_rejects_appended_nine_tables() {
    let fix = fix();
    let mut bytes = fix.member.clone();
    bytes.extend(nine_tables());
    let err = Member::decode(&bytes).unwrap_err();
    assert_eq!(err.code(), "Tampered");
    assert!(err.to_string().contains("trailing"), "{err}");
    let cols = member::verify_member(&bytes, &expect(&fix), &caller_trust(&fix));
    assert_eq!(cols.exit_code(), 2);
}

#[test]
fn member_rejects_truncated() {
    let fix = fix();
    let mut bytes = fix.member.clone();
    bytes.pop();
    let err = Member::decode(&bytes).unwrap_err();
    assert_eq!(err.code(), "Tampered", "{err}");
    assert!(err.to_string().contains("truncated"), "{err}");
}

#[test]
fn member_rejects_over_max_proof_len() {
    let err = Member::decode(&vec![0u8; MAX_PROOF_LEN + 1]).unwrap_err();
    assert_eq!(err.code(), "Limit", "{err}");
    assert!(err.to_string().contains("member length"), "{err}");
    let at_limit = Member::decode(&vec![0u8; MAX_PROOF_LEN]).unwrap_err();
    assert_ne!(at_limit.code(), "Limit", "{at_limit}");
}

#[test]
fn db_tree_is_not_a_member() {
    let fix = fix();
    let expect = Expect {
        root: fix.db_root,
        table: TABLE.to_owned(),
        id: ID.to_owned(),
        version: fix.version,
        threshold: 2,
    };
    let mut trust = caller_trust(&fix);
    trust.state = fix.db_root;
    let cols = member::verify_member(&fix.db_member, &expect, &trust);
    let shown = cols.render("member");
    assert_eq!(cols.exit_code(), 2, "{shown}");
    assert!(shown.contains("another tree"), "{shown}");
}

#[test]
fn slice_wrong_tree_is_refused() {
    let fix = fix();
    let cols = member::verify_slice_bytes(&fix.slice, &fix.root, Tree::Level(1), &caller_trust(&fix));
    let shown = cols.render("slice");
    assert_eq!(cols.exit_code(), 2, "{shown}");
    assert!(matches!(cols.math, Err(Error::Invalid { .. })), "{shown}");
}

#[test]
fn raw_proof_is_not_a_member_container() {
    let fix = fix();
    let proof = Member::decode(&fix.member).unwrap().proof().encode().unwrap();
    let err = Member::decode(&proof).unwrap_err();
    assert!(err.to_string().contains("header"), "{err}");
}

#[test]
fn slice_truncated_or_with_tail_is_a_math_failure() {
    let fix = fix();
    let mut short = fix.slice.clone();
    short.pop();
    let cols = member::verify_slice_bytes(&short, &fix.root, Tree::Level(2), &caller_trust(&fix));
    assert_eq!(cols.exit_code(), 2, "{}", cols.render("slice"));
    assert!(matches!(cols.trust, TrustColumn::Unchecked));
    let mut long = fix.slice.clone();
    long.push(0);
    let cols = member::verify_slice_bytes(&long, &fix.root, Tree::Level(2), &caller_trust(&fix));
    assert_eq!(cols.exit_code(), 2, "{}", cols.render("slice"));
}

#[test]
fn slice_for_another_root_is_refused() {
    let fix = fix();
    let cols = member::verify_slice_bytes(&fix.slice, &fill(1), Tree::Level(2), &caller_trust(&fix));
    assert_eq!(cols.exit_code(), 2, "{}", cols.render("slice"));
}

#[test]
fn member_length_that_overruns_the_file_is_truncated() {
    let fix = fix();
    let mut bytes = member::HEADER.as_bytes().to_vec();
    varint::encode_u64(MAX_PROOF_LEN as u64, &mut bytes);
    bytes.extend_from_slice(&[0u8; 8]);
    let err = Member::decode(&bytes).unwrap_err();
    assert!(err.to_string().contains("truncated"), "{err}");
    let mut bytes = member::HEADER.as_bytes().to_vec();
    varint::encode_u64(MAX_PROOF_LEN as u64 + 1, &mut bytes);
    let err = Member::decode(&bytes).unwrap_err();
    assert_eq!(err.code(), "Limit", "{err}");
    let cols = member::verify_member(&bytes, &expect(&fix), &caller_trust(&fix));
    assert_eq!(cols.exit_code(), 2);
}