// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! formal ReleaseProfile, empty level root, and the direct SLCW skeleton.
//!
//! `schema_version` is the publisher's declaration, not a source witness.

#![cfg(feature = "build")]

use cretula::ce::{self, Value};
use cretula::commit::{DbRoot, State};
use cretula::frozen_profile::{
    KeptRow, LevelList, PackedField, PackedRow, ProfileTree, ReleaseProfile, RowVis, SectionPolicy, Skeleton,
    SkelChild, SkelNode, SkelTable, TableProfile, accept_formal_minor, empty_level_root, formal_section, level_root,
    reconstruct, screen_kept, slice_spec, SLCW_MAX, DOMAIN_RELEASE_PROFILE, FORMAL_MINOR,
};
use cretula::hash::sha256::sha256;
use cretula::prolly::{self, MemNodes, Node};
use cretula::proof::{
    AnchorSpec, FieldPart, RecordSource, RecordVersion, Slice, SliceChild, SliceNode, SliceTable, Tree, verify_slice,
};
use cretula::record::{Field, Record};
use cretula::{Error, Hash, Result};

const VECTORS: &str = include_str!("data/e6b3_profile_vectors.json");
const PY_VECTORS: &str = include_str!("ref_py/profile_vectors.json");

struct Recs(std::collections::HashMap<Hash, RecordVersion>);

impl RecordSource for Recs {
    fn record(&self, hash: &Hash) -> Result<RecordVersion> {
        self.0.get(hash).cloned().ok_or(Error::NotFound)
    }
}

struct TreeBag {
    nodes: MemNodes,
    recs: Recs,
    roots: Vec<(String, Hash)>,
}

fn nonce(seed: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&sha256(seed.as_bytes())[..16]);
    out
}

fn record(table: &str, id: &str) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: vec![
            Field { name: "label".to_owned(), nonce: nonce(&format!("{table}/{id}/label")), value: Value::Str(id.to_owned()) },
            Field { name: "secret".to_owned(), nonce: nonce(&format!("{table}/{id}/secret")), value: Value::Int(7) },
        ],
    }
}

fn bag(rows: &[(&str, &str)]) -> TreeBag {
    let mut nodes = MemNodes::new();
    let mut recs = Recs(std::collections::HashMap::new());
    let mut by_table: std::collections::BTreeMap<&str, Vec<(Vec<u8>, Hash)>> = std::collections::BTreeMap::new();
    for (table, id) in rows {
        let rec = record(table, id);
        let hash = rec.hash().expect("hash");
        recs.0.insert(hash, RecordVersion::Full(rec));
        by_table.entry(table).or_default().push((id.as_bytes().to_vec(), hash));
    }
    let mut roots = Vec::new();
    for (table, mut entries) in by_table {
        entries.sort();
        let up = prolly::build(&entries).expect("tree");
        nodes.insert(&up);
        roots.push((table.to_owned(), up.root));
    }
    TreeBag { nodes, recs, roots }
}

fn db_of(bag: &TreeBag) -> DbRoot {
    let pairs: Vec<(&str, Hash)> = bag.roots.iter().map(|(name, root)| (name.as_str(), *root)).collect();
    DbRoot::new(&pairs).expect("db")
}

fn db_profile() -> ReleaseProfile {
    ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![
            TableProfile {
                name: "card".to_owned(),
                schema_version: 1,
                columns: vec!["label".to_owned()],
                cut_prefixes: Vec::new(),
                cut_fields: vec!["secret".to_owned()],
            },
            TableProfile {
                name: "item".to_owned(),
                schema_version: 1,
                columns: vec!["label".to_owned()],
                cut_prefixes: vec!["aa".to_owned(), "ab".to_owned()],
                cut_fields: vec!["secret".to_owned()],
            },
        ],
    }
}

fn source_rows() -> Vec<(&'static str, &'static str)> {
    vec![
        ("card", "k1"),
        ("item", "aa1"),
        ("item", "ab1"),
        ("item", "ba1"),
        ("item", "c1"),
        ("misc", "m1"),
    ]
}

fn rows_of(slice: &Slice) -> Vec<PackedRow> {
    let mut out = Vec::new();
    for table in &slice.tables {
        let SliceTable::Kept { name, tree, .. } = table else { continue };
        walk(name, tree, &mut out);
    }
    out
}

fn walk(table: &str, node: &SliceNode, out: &mut Vec<PackedRow>) {
    let decoded = prolly::Node::decode(&node.bytes).expect("node");
    for (index, child) in node.children.iter().enumerate() {
        match child {
            SliceChild::Node(inner) => walk(table, inner, out),
            SliceChild::Record(parts) => {
                let id = String::from_utf8(decoded.entries[index].0.clone()).expect("id");
                out.push(PackedRow {
                    table: table.to_owned(),
                    id,
                    masked: false,
                    held: false,
                    fields: parts.iter().map(packed_field).collect(),
                });
            }
            SliceChild::Cut => {}
        }
    }
}

fn packed_field(part: &FieldPart) -> PackedField {
    match part {
        FieldPart::Open { name, nonce, ce } => PackedField {
            name: name.clone(),
            nonce: *nonce,
            commitment: part.commit(),
            value_ce: Some(ce.clone()),
        },
        FieldPart::Sealed { name, commit } => PackedField {
            name: name.clone(),
            nonce: [0; 16],
            commitment: *commit,
            value_ce: None,
        },
    }
}

fn round_trip(profile: &ReleaseProfile, slice: &Slice, root: &Hash) -> (Skeleton, Vec<PackedRow>) {
    let direct = verify_slice(slice, root).expect("direct");
    profile.bind(&direct).expect("bind");
    let skel = Skeleton::from_slice(slice);
    let bytes = skel.encode().expect("encode");
    assert!(bytes.len() as u64 <= SLCW_MAX);
    assert_eq!(Skeleton::decode(&bytes).expect("decode"), skel);
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(matches!(Skeleton::decode(&extra), Err(Error::Tampered { what: "slcw has trailing bytes" })));
    let rows = rows_of(slice);
    let rebuilt = reconstruct(profile, &skel, &rows).expect("reconstruct");
    assert_eq!(rebuilt, *slice);
    let again = verify_slice(&rebuilt, root).expect("rebuilt");
    assert_eq!(again, direct);
    (skel, rows)
}

#[test]
fn vectors_pin_ce_order_domain_and_minor() {
    let profile = db_profile();
    let bytes = profile.to_ce().expect("ce");
    let value = ce::decode(&bytes).expect("decode");
    let Value::Map(top) = &value else { panic!("map") };
    assert_eq!(string_array("top_keys"), top.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>());
    let Value::List(tables) = &top[2].1 else { panic!("tables") };
    let Value::Map(table) = &tables[0] else { panic!("table") };
    assert_eq!(string_array("table_keys"), table.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>());
    assert_eq!(top.len(), 3, "version 1 has exactly three top keys");
    assert_eq!(DOMAIN_RELEASE_PROFILE, format!("{}\0", json_string("domain")).as_bytes());
    assert_eq!(profile.profile_hash().expect("hash"), Hash(sha256(&[DOMAIN_RELEASE_PROFILE, bytes.as_slice()].concat())));
    assert_eq!(ReleaseProfile::from_ce(&bytes).expect("back"), profile);
    assert_eq!(json_u64("formal_minor"), u64::from(FORMAL_MINOR));
    assert_eq!(json_u64("slcw_max"), SLCW_MAX);
    assert!(accept_formal_minor(1, FORMAL_MINOR).is_ok());
    for minor in [0u16, 2] {
        assert!(matches!(
            accept_formal_minor(1, minor),
            Err(Error::Unsupported { found: (1, got), supported: (1, 1) }) if got == minor
        ));
    }
    assert_eq!(formal_section(14, true).expect("known"), SectionPolicy::Known);
    assert!(matches!(formal_section(14, false), Err(Error::Corrupt { what: "section flag", .. })));
    let kind = json_u64("unknown_required_kind") as u16;
    assert!(matches!(formal_section(kind, true), Err(Error::Unsupported { found: (16, 0), .. })));
    assert_eq!(formal_section(kind, false).expect("skip"), SectionPolicy::Skip);
}

#[test]
fn db_slice_matches_make_slice_and_cuts_prefixes() {
    let bag = bag(&source_rows());
    let db = db_of(&bag);
    let root = db.hash().expect("root");
    let profile = db_profile();
    let slice = cretula::proof::make_slice(&bag.nodes, &bag.recs, &db, &AnchorSpec::Db, &slice_spec(&profile)).expect("slice");
    let (_skel, _rows) = round_trip(&profile, &slice, &root);
    let contents = verify_slice(&slice, &root).expect("verify");
    assert_eq!(contents.tree, Tree::Db);
    let ids: Vec<&str> = contents.tables.iter().flat_map(|t| t.records.iter().map(|r| r.id.as_str())).collect();
    assert!(ids.contains(&"ba1"), "kept id stays");
    assert!(ids.contains(&"c1"));
    assert!(ids.contains(&"k1"));
    assert!(!ids.iter().any(|id| id.starts_with("aa") || id.starts_with("ab")), "cut prefixes are not a keep list");
    assert!(contents.tables.iter().any(|t| t.name == "misc" && t.cut), "unnamed table is cut whole");
    let item = contents.tables.iter().find(|t| t.name == "item").expect("item");
    assert_eq!(item.cut_prefixes, vec!["aa".to_owned(), "ab".to_owned()]);
    assert!(item.records.iter().all(|r| r.fields.iter().any(|f| f.name() == "label" && f.value().is_some())));
    assert!(item.records.iter().all(|r| r.fields.iter().any(|f| f.name() == "secret" && f.value().is_none())));
}

#[test]
fn level_zero_is_not_db_and_reconstructs() {
    let rows = [("item", "ba1"), ("item", "c1")];
    let bag = bag(&rows);
    let db = db_of(&bag);
    let level_hash = db.hash().expect("level");
    let state = State { db_root: Hash(sha256(b"other-db")), level_roots: vec![(0, level_hash)] };
    let root = state.hash().expect("state");
    let mut profile = db_profile();
    profile.tree = ProfileTree::Level(0);
    profile.tables.retain(|t| t.name == "item");
    profile.tables[0].cut_prefixes.clear();
    let slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &db,
        &AnchorSpec::State { state: &state, tree: Tree::Level(0) },
        &slice_spec(&profile),
    )
    .expect("slice");
    round_trip(&profile, &slice, &root);
    let contents = verify_slice(&slice, &root).expect("verify");
    assert_eq!(contents.tree, Tree::Level(0));
    assert_eq!(profile.slice_claim().tree, Tree::Level(0));
    assert_ne!(profile.to_ce().expect("level ce"), db_profile().to_ce().expect("db ce"));
    let mut as_db = profile.clone();
    as_db.tree = ProfileTree::Db;
    assert!(as_db.bind(&contents).is_err(), "Level(0) is not Db");
    assert!(contents.tables.iter().all(|t| t.records.iter().all(|r| r.id != "zz-masked")));
}

#[test]
fn empty_level_uses_db_root_of_nothing_and_no_policy_invents_none() {
    let empty = empty_level_root().expect("empty");
    assert_eq!(empty.to_hex(), json_string("empty_level_root"));
    assert_ne!(empty, Hash::ZERO);
    assert_eq!(DbRoot::new(&[]).expect("none").hash().expect("hash"), empty);
    let state = State { db_root: Hash(sha256(b"db")), level_roots: vec![(1, empty)] };
    let root = state.hash().expect("state");
    let profile = ReleaseProfile { tree: ProfileTree::Level(1), tables: Vec::new() };
    let bag = bag(&[("item", "c1")]);
    let slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &DbRoot::new(&[]).expect("empty db"),
        &AnchorSpec::State { state: &state, tree: Tree::Level(1) },
        &slice_spec(&profile),
    )
    .expect("slice");
    round_trip(&profile, &slice, &root);
    assert!(slice.tables.is_empty());
    let listed = LevelList { db_root: state.db_root, levels: vec![(1, empty)] };
    assert_eq!(level_root(&listed, 1).expect("listed"), empty);
    let bare = LevelList { db_root: state.db_root, levels: Vec::new() };
    assert!(level_root(&bare, 0).is_err(), "no policy does not invent Level(0)");
    let zero = State { db_root: state.db_root, level_roots: vec![(1, Hash::ZERO)] };
    assert!(zero.hash().is_err(), "zero is not the empty level root");
    let no_policy = State { db_root: state.db_root, level_roots: Vec::new() };
    assert!(cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &DbRoot::new(&[]).expect("empty db"),
        &AnchorSpec::State { state: &no_policy, tree: Tree::Level(0) },
        &slice_spec(&profile),
    )
    .is_err());
}

#[test]
fn adjacent_prefixes_pass_and_a_covering_prefix_fails() {
    let mut profile = db_profile();
    profile.to_ce().expect("aa and ab are adjacent");
    profile.tables[1].cut_prefixes = vec!["b".to_owned(), "ba".to_owned()];
    assert!(profile.to_ce().is_err(), "a prefix must not cover the next");
}

#[test]
fn masked_and_held_in_a_kept_range_are_refused() {
    let profile = db_profile();
    let rows = vec![
        KeptRow { table: "item".to_owned(), id: "aa9".to_owned(), vis: RowVis::Masked },
        KeptRow { table: "item".to_owned(), id: "zz".to_owned(), vis: RowVis::Masked },
        KeptRow { table: "item".to_owned(), id: "yy".to_owned(), vis: RowVis::Held },
        KeptRow { table: "misc".to_owned(), id: "m1".to_owned(), vis: RowVis::Masked },
        KeptRow { table: "card".to_owned(), id: "k1".to_owned(), vis: RowVis::Open },
    ];
    let err = screen_kept(&profile, &rows).expect_err("masked");
    let Error::Invalid { what } = err else { panic!("invalid") };
    assert!(what.contains("item/zz"), "{what}");
    let held_only = [KeptRow { table: "item".to_owned(), id: "yy".to_owned(), vis: RowVis::Held }];
    let err = screen_kept(&profile, &held_only).expect_err("held");
    let Error::Invalid { what } = err else { panic!("invalid") };
    assert!(what.contains("item/yy"), "{what}");
    let hidden = [KeptRow { table: "item".to_owned(), id: "aa9".to_owned(), vis: RowVis::Masked }];
    screen_kept(&profile, &hidden).expect("a cut prefix is outside the kept range");
    let mut level = profile.clone();
    level.tree = ProfileTree::Level(0);
    assert!(screen_kept(&level, &held_only).is_err(), "a level kept range still refuses held");
}

#[test]
fn profile_rejects_a_relaxed_shape() {
    let profile = db_profile();
    let bytes = profile.to_ce().expect("ce");
    let mut value = ce::decode(&bytes).expect("value");
    let Value::Map(top) = &mut value else { panic!("map") };
    top[0].1 = Value::Int(2);
    assert!(ReleaseProfile::from_ce(&ce::encode(&value).expect("enc")).is_err());
    let mut value = ce::decode(&bytes).expect("value");
    let Value::Map(top) = &mut value else { panic!("map") };
    let Value::List(tables) = &mut top[2].1 else { panic!("tables") };
    let Value::Map(table) = &mut tables[1] else { panic!("item") };
    table[1].1 = Value::Int(0);
    assert!(ReleaseProfile::from_ce(&ce::encode(&value).expect("enc")).is_err(), "schema_version 0");
    let mut value = ce::decode(&bytes).expect("value");
    let Value::Map(top) = &mut value else { panic!("map") };
    top.swap(0, 1);
    assert!(ReleaseProfile::from_ce(&ce::encode(&value).expect("enc")).is_err(), "key order");
    let mut bad = profile.clone();
    bad.tables[1].columns = vec!["secret".to_owned()];
    assert!(bad.to_ce().is_err(), "a column that is also cut");
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(ReleaseProfile::from_ce(&extra).is_err());
}

fn top_with(edit: impl FnOnce(&mut Vec<(String, Value)>)) -> Vec<u8> {
    let mut value = ce::decode(&db_profile().to_ce().expect("ce")).expect("value");
    let Value::Map(top) = &mut value else { panic!("map") };
    edit(top);
    ce::encode(&value).expect("enc")
}

#[test]
fn top_level_is_exactly_version_tree_tables() {
    let good = db_profile().to_ce().expect("ce");
    assert!(ReleaseProfile::from_ce(&good).is_ok());
    let accel = Value::Map(
        ["bundles", "letters", "pools", "tries", "groups"]
            .iter()
            .map(|key| ((*key).to_owned(), Value::List(Vec::new())))
            .collect(),
    );
    let four = top_with(|top| top.push(("accel".to_owned(), accel)));
    assert!(ReleaseProfile::from_ce(&four).is_err(), "a fourth accel key");
    let other = top_with(|top| top.push(("extra".to_owned(), Value::Int(1))));
    assert!(ReleaseProfile::from_ce(&other).is_err(), "any fourth key");
    let first = top_with(|top| top.insert(0, ("accel".to_owned(), Value::List(Vec::new()))));
    assert!(ReleaseProfile::from_ce(&first).is_err(), "a fourth key in front");
    let two = top_with(|top| {
        top.pop();
    });
    assert!(ReleaseProfile::from_ce(&two).is_err(), "tables missing");
    let swapped = top_with(|top| top.swap(1, 2));
    assert!(ReleaseProfile::from_ce(&swapped).is_err(), "tree and tables swapped");
    let vector = hex(&json_string("rejected_four_key_ce"));
    assert!(ReleaseProfile::from_ce(&vector).is_err(), "the shared four-key vector");
    assert_eq!(vector, hex(&py_case("four_keys_with_accel")["ce"]), "same bytes as the Python reference vector");
}

#[test]
fn python_reference_vectors_agree() {
    let (mut profiles, mut decodes) = (0, 0);
    for case in py_cases() {
        let name = &case["name"];
        match case["kind"].as_str() {
            "profile" => {
                let ce = hex(&case["ce"]);
                let profile = ReleaseProfile::from_ce(&ce).unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(profile.to_ce().expect("ce"), ce, "{name}");
                assert_eq!(profile.profile_hash().expect("hash").to_hex(), case["profile_hash"], "{name}");
                profiles += 1;
            }
            "decode" => {
                let ok = ReleaseProfile::from_ce(&hex(&case["ce"])).is_ok();
                assert_eq!(ok, case["ok"] == "true", "{name}");
                decodes += 1;
            }
            _ => {}
        }
    }
    assert!(profiles >= 8 && decodes >= 9, "profiles {profiles}, decodes {decodes}");
}

#[test]
fn a_residual_root_does_not_replace_a_kept_table() {
    let bag = bag(&source_rows());
    let db = db_of(&bag);
    let root = db.hash().expect("root");
    let profile = db_profile();
    let slice = cretula::proof::make_slice(&bag.nodes, &bag.recs, &db, &AnchorSpec::Db, &slice_spec(&profile)).expect("slice");
    let contents = verify_slice(&slice, &root).expect("verify");
    let item = contents.tables.iter().find(|t| t.name == "item").expect("item");
    let mut bad = slice.clone();
    for table in &mut bad.tables {
        if let SliceTable::Kept { name, .. } = table
            && name == "item"
        {
            *table = SliceTable::Cut { name: name.clone(), root: item.root };
        }
    }
    let cut = verify_slice(&bad, &root).expect("a whole cut still rebuilds the root");
    assert!(profile.bind(&cut).is_err(), "the claim still keeps the table");
    let skel = Skeleton::from_slice(&bad);
    let err = reconstruct(&profile, &skel, &[]).expect_err("residual");
    let Error::Invalid { what } = err else { panic!("invalid") };
    assert!(what.contains("residual"), "{what}");
}

#[test]
fn a_changed_nonce_value_or_row_set_fails() {
    let bag = bag(&source_rows());
    let db = db_of(&bag);
    let root = db.hash().expect("root");
    let profile = db_profile();
    let slice = cretula::proof::make_slice(&bag.nodes, &bag.recs, &db, &AnchorSpec::Db, &slice_spec(&profile)).expect("slice");
    let skel = Skeleton::from_slice(&slice);
    let rows = rows_of(&slice);
    let mut nonce_rows = rows.clone();
    let field = nonce_rows.iter_mut().flat_map(|row| row.fields.iter_mut()).find(|f| f.value_ce.is_some()).expect("open");
    field.nonce[0] ^= 0x5a;
    let bad = reconstruct(&profile, &skel, &nonce_rows).expect("bytes still assemble");
    assert!(verify_slice(&bad, &root).is_err(), "nonce");
    let mut value_rows = rows.clone();
    let field = value_rows.iter_mut().flat_map(|row| row.fields.iter_mut()).find(|f| f.value_ce.is_some()).expect("open");
    field.value_ce = Some(ce::encode(&Value::Str("other".to_owned())).expect("ce"));
    let bad = reconstruct(&profile, &skel, &value_rows).expect("bytes still assemble");
    assert!(verify_slice(&bad, &root).is_err(), "value");
    let mut short = rows.clone();
    short.pop();
    assert!(reconstruct(&profile, &skel, &short).is_err(), "a missing RECS row");
    let mut extra = rows.clone();
    extra.push(PackedRow {
        table: "item".to_owned(),
        id: "zz".to_owned(),
        masked: false,
        held: false,
        fields: Vec::new(),
    });
    assert!(reconstruct(&profile, &skel, &extra).is_err(), "an extra RECS row");
    let mut widened = rows.clone();
    widened[0].fields.push(PackedField {
        name: "extra".to_owned(),
        nonce: [9; 16],
        commitment: Hash::ZERO,
        value_ce: Some(ce::encode(&Value::Int(1)).expect("ce")),
    });
    let err = reconstruct(&profile, &skel, &widened).expect_err("column");
    let Error::Invalid { what } = err else { panic!("invalid") };
    assert!(what.contains("columns"), "{what}");
}

#[test]
fn read_and_write_share_the_slcw_limit() {
    let over = vec![0u8; SLCW_MAX as usize + 1];
    assert!(matches!(Skeleton::decode(&over), Err(Error::Limit { what: "slcw", max }) if max == SLCW_MAX));
    let mut entries = Vec::new();
    for i in 0..512u16 {
        let mut key = vec![0x61u8; 200];
        key[0] = (i >> 8) as u8;
        key[1] = (i & 0xff) as u8;
        entries.push((key, Hash([3; 32])));
    }
    let bytes = Node { height: 0, entries }.encode().expect("node");
    let skel = Skeleton {
        root: Hash([4; 32]),
        anchor: cretula::proof::Anchor::Db,
        tables: vec![SkelTable::Kept {
            name: "item".to_owned(),
            cut_prefixes: Vec::new(),
            cut_fields: Vec::new(),
            tree: SkelNode { bytes, children: vec![SkelChild::Cut; 512] },
        }],
    };
    assert!(matches!(skel.encode(), Err(Error::Limit { what: "slcw", max }) if max == SLCW_MAX));
}

fn py_cases() -> Vec<std::collections::HashMap<String, String>> {
    let start = PY_VECTORS.find("\"cases\": [").expect("cases");
    let end = PY_VECTORS.find("\n  ],").expect("end of cases");
    PY_VECTORS[start..end]
        .split("\n    {\n")
        .skip(1)
        .map(|chunk| {
            chunk
                .lines()
                .filter_map(|line| {
                    let (key, value) = line.trim().trim_end_matches(',').split_once(": ")?;
                    Some((key.trim_matches('"').to_owned(), value.trim_matches('"').to_owned()))
                })
                .collect()
        })
        .collect()
}

fn py_case(name: &str) -> std::collections::HashMap<String, String> {
    py_cases().into_iter().find(|case| case["name"] == name).unwrap_or_else(|| panic!("python case {name}"))
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex length");
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex")).collect()
}

fn json_string(key: &str) -> String {
    let pat = format!("\"{key}\": \"");
    let at = VECTORS.find(&pat).unwrap_or_else(|| panic!("missing {key}"));
    let rest = &VECTORS[at + pat.len()..];
    let end = rest.find('"').unwrap_or_else(|| panic!("end {key}"));
    rest[..end].to_owned()
}

fn string_array(key: &str) -> Vec<String> {
    let pat = format!("\"{key}\": [");
    let at = VECTORS.find(&pat).unwrap_or_else(|| panic!("missing {key}"));
    let rest = &VECTORS[at + pat.len()..];
    let end = rest.find(']').unwrap_or_else(|| panic!("end {key}"));
    rest[..end]
        .split(',')
        .map(|part| part.trim().trim_matches('"').to_owned())
        .filter(|part| !part.is_empty())
        .collect()
}

fn json_u64(key: &str) -> u64 {
    let pat = format!("\"{key}\": ");
    let at = VECTORS.find(&pat).unwrap_or_else(|| panic!("missing {key}"));
    let rest = VECTORS[at + pat.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().unwrap_or_else(|_| panic!("number {key}"))
}
