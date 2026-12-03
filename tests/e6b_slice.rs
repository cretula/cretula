// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! profile and SLCW wired into a formal pack, and the slice source.
//!
//! The fixture cap is 合成／待驗. Representative limits are not approved.
//! `Level` stays a level. An empty level list does not invent one.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use cretula::build::{DumpSource, FreezeProfile, build_pack, prepare_release, write_formal_frame};
use cretula::ce::{self, Value};
use cretula::commit::{DbRoot, State};
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Candidate, Frozen, OpenCheck, ValueRef, bind_release};
use cretula::frozen_profile::{
    PackedRow, ProfileTree, ReleaseProfile, Skeleton, TableProfile, empty_level_root, reconstruct,
    SLCW_MAX, DOMAIN_RELEASE_PROFILE,
};
use cretula::grade::store::{SliceTree, screen_slice, slice_source};
use cretula::grade::{GradeState, LevelTree, RowGrade, Stamp, Status};
use cretula::hash::sha256::sha256;
use cretula::prolly::{self, MemNodes};
use cretula::proof::{
    AnchorSpec, FieldPart, RecordSource, RecordVersion, Slice, SliceChild, SliceNode, SliceTable, Tree, check_slice_claim,
    part_from_recs, verify_slice, RecsDelivery,
};
use cretula::record::{Field, Record};
use cretula::vtx::{self, Dump};
use cretula::{Error, Hash, Result};

const VECTORS: &str = include_str!("data/e6b_slice_vectors.json");

struct Recs(HashMap<Hash, RecordVersion>);

impl RecordSource for Recs {
    fn record(&self, hash: &Hash) -> Result<RecordVersion> {
        self.0.get(hash).cloned().ok_or(Error::NotFound)
    }
}

struct Bag {
    nodes: MemNodes,
    recs: Recs,
    roots: Vec<(String, Hash)>,
}

fn label_nonce() -> [u8; 16] {
    [0x11; 16]
}

fn secret_nonce() -> [u8; 16] {
    [0x22; 16]
}

fn live_record(table: &str, id: &str, extra: bool) -> Record {
    let mut fields = vec![
        Field { name: "label".to_owned(), nonce: label_nonce(), value: Value::Str(format!("v-{id}")) },
        Field { name: "secret".to_owned(), nonce: secret_nonce(), value: Value::Int(7) },
    ];
    if extra {
        fields.push(Field { name: "extra".to_owned(), nonce: [0x33; 16], value: Value::Str("x".to_owned()) });
    }
    Record { table: table.to_owned(), id: id.to_owned(), fields }
}

fn bag_of(rows: &[Record]) -> Bag {
    let mut nodes = MemNodes::new();
    let mut recs = Recs(HashMap::new());
    let mut by_table: BTreeMap<&str, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for rec in rows {
        let hash = rec.hash().expect("hash");
        by_table.entry(rec.table.as_str()).or_default().push((rec.id.as_bytes().to_vec(), hash));
        recs.0.insert(hash, RecordVersion::Full(rec.clone()));
    }
    let mut roots = Vec::new();
    for (table, mut entries) in by_table {
        entries.sort();
        let up = prolly::build(&entries).expect("tree");
        nodes.insert(&up);
        roots.push((table.to_owned(), up.root));
    }
    Bag { nodes, recs, roots }
}

fn db_of(bag: &Bag) -> DbRoot {
    let pairs: Vec<(&str, Hash)> = bag.roots.iter().map(|(name, root)| (name.as_str(), *root)).collect();
    DbRoot::new(&pairs).expect("db")
}

fn table_profile(name: &str, columns: &[&str], cuts: &[&str], fields: &[&str]) -> TableProfile {
    TableProfile {
        name: name.to_owned(),
        schema_version: 1,
        columns: columns.iter().map(|s| (*s).to_owned()).collect(),
        cut_prefixes: cuts.iter().map(|s| (*s).to_owned()).collect(),
        cut_fields: fields.iter().map(|s| (*s).to_owned()).collect(),
    }
}

fn main_profile() -> ReleaseProfile {
    ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![
            table_profile("card", &["label"], &[], &["secret"]),
            table_profile("item", &["label"], &["aa", "ab"], &["secret"]),
        ],
    }
}

fn main_rows() -> Vec<Record> {
    vec![
        live_record("card", "k1", false),
        live_record("item", "aa1", false),
        live_record("item", "ab1", false),
        live_record("item", "ba1", false),
        live_record("item", "c1", false),
        live_record("misc", "m1", false),
    ]
}

fn kept_profile() -> FreezeProfile {
    let mut profile = FreezeProfile::default();
    profile.generation = 7;
    profile.drop_tables = vec!["misc".to_owned()];
    profile.id_prefixes = vec![("item".to_owned(), vec!["ba".to_owned(), "c".to_owned()])];
    profile.drop_fields = vec![
        ("card".to_owned(), vec!["secret".to_owned()]),
        ("item".to_owned(), vec!["secret".to_owned()]),
    ];
    profile
}

fn dropping(table: &str, field: &str) -> FreezeProfile {
    let mut profile = FreezeProfile::default();
    profile.drop_fields = vec![(table.to_owned(), vec![field.to_owned()])];
    profile
}

fn add_live(src: &mut DumpSource, table: &str, scope: &str, rec: &Record) {
    src.add_dump(Dump {
        table: table.to_owned(),
        scope: scope.to_owned(),
        records: vec![vtx::Record::Live { id: rec.id.clone(), fields: rec.fields.clone() }],
    })
    .expect("dump");
}

fn kept_pack(rows: &[Record]) -> Vec<u8> {
    let mut src = DumpSource::new();
    for rec in rows {
        if rec.table == "misc" || rec.id.starts_with("aa") || rec.id.starts_with("ab") {
            continue;
        }
        let scope = if rec.id == "c1" { "bb" } else { "aa" };
        add_live(&mut src, &rec.table, scope, rec);
    }
    build_pack(&src, &kept_profile()).expect("pack")
}

#[derive(Clone)]
struct Sec {
    kind: u16,
    required: bool,
    bytes: Vec<u8>,
}

fn lift(pack: &[u8]) -> Vec<Sec> {
    let count = u32_at(pack, 84) as usize;
    let mut out = Vec::new();
    for index in 0..count {
        let at = 96 + index * 32;
        let kind = u16_at(pack, at);
        if ![1, 2, 3, 4, 5, 7, 12].contains(&kind) {
            continue;
        }
        let off = u64_at(pack, at + 8) as usize;
        let len = u64_at(pack, at + 16) as usize;
        out.push(Sec { kind, required: true, bytes: pack[off..off + len].to_vec() });
    }
    out
}

fn srcs(tree: Value, db: Hash, levels: &[(i64, Hash)]) -> Vec<u8> {
    let listed = Value::List(
        levels
            .iter()
            .map(|(level, hash)| Value::List(vec![Value::Int(*level), Value::Bytes(hash.0.to_vec())]))
            .collect(),
    );
    ce::encode(&Value::Map(vec![
        ("version".to_owned(), Value::Int(1)),
        ("tree".to_owned(), tree),
        (
            "state".to_owned(),
            Value::Map(vec![
                ("db_root".to_owned(), Value::Bytes(db.0.to_vec())),
                ("level_roots".to_owned(), listed),
            ]),
        ),
        ("git".to_owned(), Value::Bytes(vec![0x33; 20])),
        ("policy".to_owned(), Value::Bytes(vec![0x44; 32])),
    ]))
    .expect("srcs")
}

fn seal(scope: &str, sig: u8) -> Vec<u8> {
    ce::encode(&Value::Map(vec![
        ("scope".to_owned(), Value::Str(scope.to_owned())),
        ("root".to_owned(), Value::Bytes(vec![0x11; 32])),
        ("state".to_owned(), Value::Null),
        ("chain".to_owned(), Value::Str("cretula/v1/seal".to_owned())),
        ("prev".to_owned(), Value::Null),
        ("seq".to_owned(), Value::Int(1)),
        ("actor".to_owned(), Value::Str("owner".to_owned())),
        ("time_ms".to_owned(), Value::Int(1)),
        ("alg".to_owned(), Value::Str("ed25519".to_owned())),
        ("public_key".to_owned(), Value::Bytes(vec![0x22; 32])),
        ("signature".to_owned(), Value::Bytes(vec![sig; 64])),
    ]))
    .expect("seal")
}

fn assemble(root: Hash, profile: Hash, sections: &[Sec]) -> Vec<u8> {
    let dir_len = sections.len() * 32;
    let mut body = vec![0u8; 96 + dir_len];
    let mut cursor = body.len();
    for (index, section) in sections.iter().enumerate() {
        let at = 96 + index * 32;
        put_u16(&mut body, at, section.kind);
        put_u16(&mut body, at + 2, u16::from(section.required));
        put_u32(&mut body, at + 4, 0);
        put_u64(&mut body, at + 8, cursor as u64);
        put_u64(&mut body, at + 16, section.bytes.len() as u64);
        put_u32(&mut body, at + 24, crc32c(&section.bytes));
        put_u32(&mut body, at + 28, 0);
        cursor += section.bytes.len();
    }
    for section in sections {
        body.extend_from_slice(&section.bytes);
    }
    body[..4].copy_from_slice(b"VPK1");
    put_u16(&mut body, 4, 1);
    put_u16(&mut body, 6, 1);
    put_u32(&mut body, 8, 3);
    put_u64(&mut body, 12, 7);
    body[20..52].copy_from_slice(&root.0);
    body[52..84].copy_from_slice(&profile.0);
    put_u32(&mut body, 84, sections.len() as u32);
    let header_crc = crc32c(&body[..88]);
    put_u32(&mut body, 88, header_crc);
    let body_len = u32::try_from(body.len()).expect("body");
    put_u32(&mut body, 92, body_len);
    let digest = sha256(&body);
    let mut file = body;
    file.extend_from_slice(&digest);
    file.extend_from_slice(&trailer());
    file
}

fn trailer() -> Vec<u8> {
    let release = seal("release", 0x09);
    let snapshot = seal("snapshot", 0x0a);
    let total = 12 + 6 + release.len() + 6 + snapshot.len() + 4;
    let mut out = Vec::new();
    out.extend_from_slice(b"VTRL");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&(u32::try_from(total).expect("trailer")).to_le_bytes());
    push_item(&mut out, 1, &release);
    push_item(&mut out, 2, &snapshot);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn push_item(out: &mut Vec<u8>, kind: u16, bytes: &[u8]) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&(u32::try_from(bytes.len()).expect("item")).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn formal_db(profile: &ReleaseProfile, slice: &Slice, pack: &[u8], object: Hash) -> Vec<u8> {
    let mut sections = lift(pack);
    sections.push(Sec {
        kind: 13,
        required: true,
        bytes: srcs(Value::List(vec![Value::Str("db".to_owned())]), object, &[]),
    });
    sections.push(Sec {
        kind: 14,
        required: true,
        bytes: Skeleton::from_slice(slice).encode().expect("slcw"),
    });
    sections.push(Sec { kind: 15, required: true, bytes: profile.to_ce().expect("reqm") });
    assemble(object, profile.profile_hash().expect("hash"), &sections)
}

fn retouch(file: &mut [u8]) {
    let body_len = u32_at(file, 92) as usize;
    let digest = sha256(&file[..body_len]);
    file[body_len..body_len + 32].copy_from_slice(&digest);
}

fn section_range(file: &[u8], kind: u16) -> std::ops::Range<usize> {
    let count = u32_at(file, 84) as usize;
    for index in 0..count {
        let at = 96 + index * 32;
        if u16_at(file, at) == kind {
            let off = u64_at(file, at + 8) as usize;
            let len = u64_at(file, at + 16) as usize;
            return off..off + len;
        }
    }
    panic!("missing section {kind}");
}

fn rewrite_section(file: &mut [u8], kind: u16) {
    let count = u32_at(file, 84) as usize;
    for index in 0..count {
        let at = 96 + index * 32;
        if u16_at(file, at) == kind {
            let off = u64_at(file, at + 8) as usize;
            let len = u64_at(file, at + 16) as usize;
            let crc = crc32c(&file[off..off + len]);
            file[at + 24..at + 28].copy_from_slice(&crc.to_le_bytes());
            retouch(file);
            return;
        }
    }
    panic!("missing section {kind}");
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
                out.push(packed_row(table, &id, parts));
            }
            SliceChild::Cut => {}
        }
    }
}

fn packed_row(table: &str, id: &str, parts: &[FieldPart]) -> PackedRow {
    PackedRow {
        table: table.to_owned(),
        id: id.to_owned(),
        masked: false,
        held: false,
        fields: parts
            .iter()
            .map(|part| match part {
                FieldPart::Open { name, nonce, ce } => cretula::frozen_profile::PackedField {
                    name: name.clone(),
                    nonce: *nonce,
                    commitment: part.commit(),
                    value_ce: Some(ce.clone()),
                },
                FieldPart::Sealed { name, commit } => cretula::frozen_profile::PackedField {
                    name: name.clone(),
                    nonce: [0; 16],
                    commitment: *commit,
                    value_ce: None,
                },
            })
            .collect(),
    }
}

fn main_slice() -> (ReleaseProfile, Bag, DbRoot, Slice, Hash) {
    let profile = main_profile();
    let bag = bag_of(&main_rows());
    let db = db_of(&bag);
    let object = db.hash().expect("object");
    let slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &db,
        &AnchorSpec::Db,
        &cretula::frozen_profile::slice_spec(&profile),
    )
    .expect("slice");
    (profile, bag, db, slice, object)
}

fn stamp(status: Status, db_root: Hash, levels: Vec<(u8, Hash)>) -> Stamp {
    Stamp {
        db_root,
        view_id: Hash::ZERO,
        holds_digest: Hash::ZERO,
        seen_digest: Hash::ZERO,
        as_of_ms: 0,
        next_due_ms: 0,
        rule_version: 2,
        policy_spec_hash: Hash::ZERO,
        status,
        levels,
        state_hash: Hash::ZERO,
    }
}

fn grade(stamp: Stamp, rows: BTreeMap<(String, String), RowGrade>, levels: Vec<LevelTree>) -> GradeState {
    GradeState {
        stamp,
        rows,
        tags: BTreeMap::new(),
        cache: std::collections::BTreeSet::new(),
        levels,
        seen_missing: 0,
        timed: 0,
        verifications: 0,
        seen_used: BTreeMap::new(),
    }
}

fn invalid(err: &Error) -> &str {
    match err {
        Error::Invalid { what } => what.as_str(),
        other => panic!("expected invalid, got {other:?}"),
    }
}

fn u16_at(file: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(file[at..at + 2].try_into().expect("u16"))
}

fn u32_at(file: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(file[at..at + 4].try_into().expect("u32"))
}

fn u64_at(file: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(file[at..at + 8].try_into().expect("u64"))
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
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

#[test]
fn vectors_pin_domain_and_column_order() {
    let profile = main_profile();
    let bytes = profile.to_ce().expect("ce");
    let value = ce::decode(&bytes).expect("decode");
    let Value::Map(top) = &value else { panic!("map") };
    assert_eq!(string_array("top_keys"), top.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>());
    let Value::List(tables) = &top[2].1 else { panic!("tables") };
    let Value::Map(table) = &tables[0] else { panic!("table") };
    assert_eq!(string_array("table_keys"), table.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>());
    assert_eq!(top.len(), 3, "version 1 has exactly three top keys");
    assert_eq!(DOMAIN_RELEASE_PROFILE, format!("{}\0", json_string("domain")).as_bytes());
    assert_eq!(profile.profile_hash().expect("hash"), Hash(sha256(&[DOMAIN_RELEASE_PROFILE, bytes.as_slice()].concat())));
    assert_eq!(json_u64("slcw_max"), SLCW_MAX);
    assert_eq!(json_u64("formal_minor"), 1);
    assert_eq!(json_string("note"), "合成／待驗");
    assert_eq!(empty_level_root().expect("empty").to_hex(), json_string("empty_level_root"));
    assert_ne!(empty_level_root().expect("empty"), Hash::ZERO);
}

#[test]
fn direct_slice_matches_skeleton_and_the_formal_pack() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let direct = verify_slice(&slice, &object).expect("direct");
    let rebuilt = reconstruct(&profile, &Skeleton::from_slice(&slice), &rows_of(&slice)).expect("skeleton");
    assert_eq!(rebuilt, slice);
    let pack = kept_pack(&main_rows());
    let file = formal_db(&profile, &slice, &pack, object);
    let candidate = Candidate::open(&file).expect("open");
    let bound = bind_release(&file, &candidate, &profile).expect("bind");
    assert_eq!(bound.slice, slice);
    assert_eq!(bound.contents, direct);
    assert_eq!(candidate.root(), object);
    assert_eq!(bound.reported, profile);
    let ids: Vec<&str> = bound.contents.tables.iter().flat_map(|table| table.records.iter().map(|row| row.id.as_str())).collect();
    assert_eq!(ids, vec!["k1", "ba1", "c1"]);
    assert!(bound.contents.tables.iter().any(|table| table.name == "misc" && table.cut));
    let item = bound.contents.tables.iter().find(|table| table.name == "item").expect("item");
    assert_eq!(item.cut_prefixes, vec!["aa".to_owned(), "ab".to_owned()]);
    assert!(item.records.iter().all(|row| row.fields.iter().any(|field| field.name() == "secret" && field.value().is_none())));
}

#[test]
fn db_and_level_and_whole_table_and_adjacent() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let file = formal_db(&profile, &slice, &kept_pack(&main_rows()), object);
    let bound = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect("db");
    assert_eq!(bound.contents.tree, Tree::Db);
    let mut level_profile = profile.clone();
    level_profile.tree = ProfileTree::Level(1);
    level_profile.tables.retain(|table| table.name == "item");
    level_profile.tables[0].cut_prefixes.clear();
    let rows = vec![live_record("item", "ba1", false)];
    let bag = bag_of(&rows);
    let db = db_of(&bag);
    let level_object = db.hash().expect("level");
    let state = State { db_root: Hash([0x44; 32]), level_roots: vec![(1, level_object)] };
    let state_hash = state.hash().expect("state");
    let level_slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &db,
        &AnchorSpec::State { state: &state, tree: Tree::Level(1) },
        &cretula::frozen_profile::slice_spec(&level_profile),
    )
    .expect("level slice");
    assert_ne!(level_slice.root, level_object);
    assert_eq!(level_slice.root, state_hash);
    let mut src = DumpSource::new();
    add_live(&mut src, "item", "bb", &rows[0]);
    let pack = build_pack(&src, &dropping("item", "secret")).expect("level pack");
    let mut sections = lift(&pack);
    sections.push(Sec {
        kind: 13,
        required: true,
        bytes: srcs(
            Value::List(vec![Value::Str("level".to_owned()), Value::Int(1)]),
            Hash([0x44; 32]),
            &[(1, level_object)],
        ),
    });
    sections.push(Sec { kind: 14, required: true, bytes: Skeleton::from_slice(&level_slice).encode().expect("slcw") });
    sections.push(Sec { kind: 15, required: true, bytes: level_profile.to_ce().expect("reqm") });
    let file = assemble(level_object, level_profile.profile_hash().expect("hash"), &sections);
    let bound = bind_release(&file, &Candidate::open(&file).expect("open"), &level_profile).expect("level");
    assert_eq!(bound.contents.tree, Tree::Level(1));
    assert_eq!(bound.contents.root, state_hash);
    assert_ne!(bound.contents.root, level_object);
    profile.to_ce().expect("adjacent aa and ab");
    let mut covering = profile.clone();
    covering.tables[1].cut_prefixes = vec!["aa".to_owned(), "aaa".to_owned()];
    assert!(covering.to_ce().is_err(), "a prefix must not cover the next");
}

#[test]
fn empty_level_pack_opens() {
    let empty = empty_level_root().expect("empty");
    assert_ne!(empty, Hash::ZERO);
    let state = State { db_root: Hash([0x44; 32]), level_roots: vec![(1, empty)] };
    let state_hash = state.hash().expect("state");
    let profile = ReleaseProfile { tree: ProfileTree::Level(1), tables: Vec::new() };
    let bag = bag_of(&[live_record("item", "c1", false)]);
    let slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &DbRoot::new(&[]).expect("empty db"),
        &AnchorSpec::State { state: &state, tree: Tree::Level(1) },
        &cretula::frozen_profile::slice_spec(&profile),
    )
    .expect("empty slice");
    let pack = build_pack(&DumpSource::new(), &FreezeProfile::default()).expect("empty pack");
    let mut sections = lift(&pack);
    sections.push(Sec {
        kind: 13,
        required: true,
        bytes: srcs(Value::List(vec![Value::Str("level".to_owned()), Value::Int(1)]), Hash([0x44; 32]), &[(1, empty)]),
    });
    sections.push(Sec { kind: 14, required: true, bytes: Skeleton::from_slice(&slice).encode().expect("slcw") });
    sections.push(Sec { kind: 15, required: true, bytes: profile.to_ce().expect("reqm") });
    let file = assemble(empty, profile.profile_hash().expect("hash"), &sections);
    let candidate = Candidate::open(&file).expect("open");
    assert_eq!(candidate.root(), empty);
    assert_ne!(candidate.root(), Hash::ZERO);
    assert_ne!(candidate.root(), state_hash);
    let bound = bind_release(&file, &candidate, &profile).expect("bind");
    assert!(bound.contents.tables.is_empty());
    assert_eq!(bound.contents.tree, Tree::Level(1));
    assert_eq!(bound.slice, slice);
}

#[test]
fn level_zero_is_not_the_database() {
    let rows = vec![live_record("item", "ba1", false)];
    let bag = bag_of(&rows);
    let db = db_of(&bag);
    let level_hash = db.hash().expect("level");
    let up = prolly::build(&[(b"ba1".to_vec(), rows[0].hash().expect("row"))]).expect("tree");
    let g = grade(
        stamp(Status::Ready, Hash([0x44; 32]), vec![(0, level_hash)]),
        BTreeMap::new(),
        vec![LevelTree { level: 0, db: db.clone(), root: level_hash, nodes: up.nodes }],
    );
    let source = slice_source(&g, SliceTree::Level(0), None).expect("level 0");
    assert_eq!(source.tree, Tree::Level(0));
    assert_ne!(source.tree, Tree::Db);
    assert_eq!(source.db.hash().expect("hash"), level_hash);
}

#[test]
fn zero_digest_is_not_the_empty_level() {
    let g = grade(stamp(Status::Ready, Hash([0x44; 32]), vec![(1, Hash::ZERO)]), BTreeMap::new(), Vec::new());
    let err = slice_source(&g, SliceTree::Level(1), None).expect_err("zero");
    assert_eq!(invalid(&err), "level root must not be zero");
    let off = grade(stamp(Status::Off, Hash([0x44; 32]), Vec::new()), BTreeMap::new(), Vec::new());
    let err = slice_source(&off, SliceTree::Level(0), None).expect_err("no policy");
    assert_eq!(invalid(&err), "state has no level list; a level root is not invented");
    assert_ne!(empty_level_root().expect("empty"), Hash::ZERO);
}

#[test]
fn cut_prefixes_are_cuts() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let file = formal_db(&profile, &slice, &kept_pack(&main_rows()), object);
    let bound = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect("bind");
    let ids: Vec<&str> = bound.contents.tables.iter().flat_map(|table| table.records.iter().map(|row| row.id.as_str())).collect();
    assert!(!ids.iter().any(|id| id.starts_with("aa") || id.starts_with("ab")));
    assert!(ids.contains(&"ba1"));
    let mut claim = profile.slice_claim();
    claim.kept.iter_mut().find(|table| table.name == "item").expect("item").cut_prefixes = vec!["ba".to_owned()];
    assert!(check_slice_claim(&bound.contents, &claim).is_err(), "a keep-list is not the cut");
}

#[test]
fn extra_column_is_refused() {
    let mut profile = main_profile();
    profile.tables.retain(|table| table.name == "card");
    let rows = vec![live_record("card", "k1", true)];
    let bag = bag_of(&rows);
    let db = db_of(&bag);
    let object = db.hash().expect("object");
    let slice = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &db,
        &AnchorSpec::Db,
        &cretula::proof::SliceSpec {
            tables: vec![cretula::proof::TableSpec {
                name: "card".to_owned(),
                cut_prefixes: Vec::new(),
                cut_fields: vec!["secret".to_owned()],
            }],
        },
    )
    .expect("slice");
    let mut src = DumpSource::new();
    add_live(&mut src, "card", "aa", &rows[0]);
    let pack = build_pack(&src, &dropping("card", "secret")).expect("pack");
    let file = formal_db(&profile, &slice, &pack, object);
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("extra");
    assert!(invalid(&err).contains("RECS has a field that is not in columns"), "{err:?}");
}

#[test]
fn self_reported_profile_is_not_the_claim() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let mut reported = profile.clone();
    reported.tables[0].schema_version = 2;
    let pack = kept_pack(&main_rows());
    let mut sections = lift(&pack);
    sections.push(Sec {
        kind: 13,
        required: true,
        bytes: srcs(Value::List(vec![Value::Str("db".to_owned())]), object, &[]),
    });
    sections.push(Sec { kind: 14, required: true, bytes: Skeleton::from_slice(&slice).encode().expect("slcw") });
    sections.push(Sec { kind: 15, required: true, bytes: reported.to_ce().expect("reqm") });
    let file = assemble(object, reported.profile_hash().expect("hash"), &sections);
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("schema");
    assert!(invalid(&err).contains("profile schema"), "{err:?}");
}

#[test]
fn a_reqm_with_a_fourth_accel_key_is_refused() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let mut value = ce::decode(&profile.to_ce().expect("reqm")).expect("value");
    let Value::Map(top) = &mut value else { panic!("map") };
    let names: Vec<Value> = Vec::new();
    top.push((
        "accel".to_owned(),
        Value::Map(
            ["bundles", "letters", "pools", "tries", "groups"]
                .iter()
                .map(|key| ((*key).to_owned(), Value::List(names.clone())))
                .collect(),
        ),
    ));
    let four = ce::encode(&value).expect("four keys");
    let four_hash = Hash(sha256(&[DOMAIN_RELEASE_PROFILE, four.as_slice()].concat()));
    let pack = kept_pack(&main_rows());
    let src = srcs(Value::List(vec![Value::Str("db".to_owned())]), object, &[]);
    let slcw = Skeleton::from_slice(&slice).encode().expect("slcw");
    let file = assemble(object, four_hash, &with_slcw(&lift(&pack), &src, &slcw, &four));
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("four keys");
    assert!(invalid(&err).contains("profile keys"), "{err:?}");
}

#[test]
fn residual_root_does_not_replace_a_kept_table() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let contents = verify_slice(&slice, &object).expect("verify");
    let item = contents.tables.iter().find(|table| table.name == "item").expect("item");
    let mut bad = slice.clone();
    for table in &mut bad.tables {
        if let SliceTable::Kept { name, .. } = table
            && name == "item"
        {
            *table = SliceTable::Cut { name: name.clone(), root: item.root };
        }
    }
    let err = reconstruct(&profile, &Skeleton::from_slice(&bad), &[]).expect_err("residual");
    assert!(invalid(&err).contains("residual"), "{err:?}");
}

#[test]
fn swapped_nonce_is_refused() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let mut file = formal_db(&profile, &slice, &kept_pack(&main_rows()), object);
    let range = section_range(&file, 4);
    let at = file[range.clone()].windows(16).position(|window| window == [0x11; 16]).expect("nonce");
    file[range.start + at] = 0xac;
    rewrite_section(&mut file, 4);
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("nonce");
    match err {
        Error::Tampered { what } => assert_eq!(what, "nonce"),
        other => panic!("expected nonce, got {other:?}"),
    }
}

#[test]
fn recs_row_set_and_value() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let skel = Skeleton::from_slice(&slice);
    let rows = rows_of(&slice);
    let mut short = rows.clone();
    short.pop();
    assert!(reconstruct(&profile, &skel, &short).is_err(), "fewer");
    let mut extra = rows.clone();
    extra.push(PackedRow {
        table: "item".to_owned(),
        id: "zz".to_owned(),
        masked: false,
        held: false,
        fields: Vec::new(),
    });
    assert!(reconstruct(&profile, &skel, &extra).is_err(), "more");
    let mut changed = rows.clone();
    let field = changed.iter_mut().flat_map(|row| row.fields.iter_mut()).find(|field| field.value_ce.is_some()).expect("open");
    field.value_ce = Some(ce::encode(&Value::Str("other".to_owned())).expect("ce"));
    let bad = reconstruct(&profile, &skel, &changed).expect("assembles");
    assert!(verify_slice(&bad, &object).is_err(), "changed value");
}

#[test]
fn cross_partition_index() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let mut file = formal_db(&profile, &slice, &kept_pack(&main_rows()), object);
    let range = section_range(&file, 5);
    let start = range.start;
    let tables = u32_at(&file, start) as usize;
    let mut at = start + 4;
    let mut flipped = false;
    for _ in 0..tables {
        let cap = u32_at(&file, at) as usize;
        at += 4;
        let mut occupied = Vec::new();
        for index in 0..cap {
            if u32_at(&file, at + index * 4) != u32::MAX {
                occupied.push(index);
            }
        }
        if occupied.len() >= 2 {
            let first = u32_at(&file, at + occupied[0] * 4);
            file[at + occupied[1] * 4..at + occupied[1] * 4 + 4].copy_from_slice(&first.to_le_bytes());
            flipped = true;
            break;
        }
        at += cap * 4;
    }
    assert!(flipped, "two rows share a table");
    rewrite_section(&mut file, 5);
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("index");
    match err {
        Error::Tampered { what } => assert_eq!(what, "cross-partition index"),
        other => panic!("expected index, got {other:?}"),
    }
}

#[test]
fn slcw_truncated_trailing_and_limit() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let pack = kept_pack(&main_rows());
    let sections = lift(&pack);
    let slcw = Skeleton::from_slice(&slice).encode().expect("slcw");
    let reqm = profile.to_ce().expect("reqm");
    let hash = profile.profile_hash().expect("hash");
    let src = srcs(Value::List(vec![Value::Str("db".to_owned())]), object, &[]);
    let mut short = slcw.clone();
    short.pop();
    let file = assemble(object, hash, &with_slcw(&sections, &src, &short, &reqm));
    assert!(bind_release(&file, &Candidate::open(&file).expect("open"), &profile).is_err(), "truncated");
    let mut trailed = slcw.clone();
    trailed.push(0);
    let file = assemble(object, hash, &with_slcw(&sections, &src, &trailed, &reqm));
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("trailing");
    match err {
        Error::Tampered { what } => assert_eq!(what, "slcw has trailing bytes"),
        other => panic!("expected trailing, got {other:?}"),
    }
    let huge = vec![0u8; SLCW_MAX as usize + 1];
    let file = assemble(object, hash, &with_slcw(&sections, &src, &huge, &[0xff]));
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("limit");
    match err {
        Error::Limit { what, max } => {
            assert_eq!(what, "slcw");
            assert_eq!(max, SLCW_MAX);
        }
        other => panic!("expected limit, got {other:?}"),
    }
}

fn with_slcw(base: &[Sec], src: &[u8], slcw: &[u8], reqm: &[u8]) -> Vec<Sec> {
    let mut sections = base.to_vec();
    sections.push(Sec { kind: 13, required: true, bytes: src.to_vec() });
    sections.push(Sec { kind: 14, required: true, bytes: slcw.to_vec() });
    sections.push(Sec { kind: 15, required: true, bytes: reqm.to_vec() });
    sections
}

#[test]
fn minor_zero_one_and_two() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let file = formal_db(&profile, &slice, &kept_pack(&main_rows()), object);
    assert_eq!(Candidate::open(&file).expect("minor 1").minor(), 1);
    let raw = kept_pack(&main_rows());
    assert!(matches!(Candidate::open(&raw), Err(Error::Unsupported { .. })), "minor 0");
    let mut minor2 = file;
    put_u16(&mut minor2, 6, 2);
    let header_crc = crc32c(&minor2[..88]);
    put_u32(&mut minor2, 88, header_crc);
    retouch(&mut minor2);
    assert!(matches!(Candidate::open(&minor2), Err(Error::Unsupported { .. })), "minor 2");
}

#[test]
fn unknown_required_and_optional() {
    let (profile, _bag, _db, slice, object) = main_slice();
    let pack = kept_pack(&main_rows());
    let mut sections = lift(&pack);
    sections.push(Sec {
        kind: 13,
        required: true,
        bytes: srcs(Value::List(vec![Value::Str("db".to_owned())]), object, &[]),
    });
    sections.push(Sec { kind: 14, required: true, bytes: Skeleton::from_slice(&slice).encode().expect("slcw") });
    sections.push(Sec { kind: 15, required: true, bytes: profile.to_ce().expect("reqm") });
    sections.push(Sec { kind: 16, required: false, bytes: vec![1, 2, 3] });
    let file = assemble(object, profile.profile_hash().expect("hash"), &sections);
    let candidate = Candidate::open(&file).expect("optional");
    bind_release(&file, &candidate, &profile).expect("optional still binds");
    sections.last_mut().expect("kind 16").required = true;
    let file = assemble(object, profile.profile_hash().expect("hash"), &sections);
    assert!(matches!(Candidate::open(&file), Err(Error::Unsupported { .. })), "required unknown");
}

#[test]
fn masked_and_held_are_refused_in_a_kept_range() {
    let full = live_record("card", "k1", false);
    let masked = full.mask().expect("mask");
    let hash = masked.hash();
    let mut nodes = MemNodes::new();
    let up = prolly::build(&[(b"k1".to_vec(), hash)]).expect("tree");
    nodes.insert(&up);
    let mut recs = Recs(HashMap::new());
    recs.0.insert(hash, RecordVersion::Masked(masked.clone()));
    let db = DbRoot::new(&[("card", up.root)]).expect("db");
    let object = db.hash().expect("object");
    let profile = ReleaseProfile {
        tree: ProfileTree::Db,
        tables: vec![table_profile("card", &[], &[], &["label", "secret"])],
    };
    let slice = cretula::proof::make_slice(
        &nodes,
        &recs,
        &db,
        &AnchorSpec::Db,
        &cretula::frozen_profile::slice_spec(&profile),
    )
    .expect("sealed slice");
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "card".to_owned(),
        scope: "aa".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "k1".to_owned(),
            record_hash: hash.to_hex(),
            leaves: masked.fields.iter().map(|(name, commit)| vtx::Leaf { name: name.clone(), hash: commit.to_hex() }).collect(),
        }],
    })
    .expect("dump");
    let pack = build_pack(&src, &FreezeProfile::default()).expect("pack");
    let file = formal_db(&profile, &slice, &pack, object);
    let err = bind_release(&file, &Candidate::open(&file).expect("open"), &profile).expect_err("masked");
    assert!(invalid(&err).contains("masked or held"), "{err:?}");

    let (kept, bag, db, _slice, _object) = main_slice();
    let mut rows = BTreeMap::new();
    rows.insert(("item".to_owned(), "zz".to_owned()), RowGrade::Unreadable { hash: Hash::ZERO });
    rows.insert(("item".to_owned(), "aa9".to_owned()), RowGrade::Unreadable { hash: Hash::ZERO });
    let g = grade(stamp(Status::Off, db.hash().expect("db"), Vec::new()), rows, Vec::new());
    let source = slice_source(&g, SliceTree::Db, Some((&db, &bag.nodes))).expect("db source");
    assert_eq!(source.tree, Tree::Db);
    let err = screen_slice(&kept, &source).expect_err("held");
    assert!(invalid(&err).contains("item/zz"), "{err:?}");
    let mut only_cut = source.clone();
    only_cut.unreadable.retain(|(_, id)| id == "aa9");
    screen_slice(&kept, &only_cut).expect("a cut prefix is outside the kept range");
}

#[test]
fn pack_1_0_utf8_still_opens() {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "card".to_owned(),
        scope: "main".to_owned(),
        records: vec![vtx::Record::Live {
            id: "卡片".to_owned(),
            fields: vec![Field { name: "label".to_owned(), nonce: label_nonce(), value: Value::Str("你好".to_owned()) }],
        }],
    })
    .expect("dump");
    let pack = build_pack(&src, &FreezeProfile::default()).expect("1.0");
    let frozen = Frozen::open(Arc::from(pack.as_slice()), OpenCheck::Full).expect("1.0 open");
    let rec = frozen.get("card", "卡片").expect("get").expect("row");
    assert_eq!(rec.id().expect("id"), "卡片");
    match rec.field("label").expect("field").expect("label") {
        ValueRef::Str(text) => assert_eq!(text, "你好"),
        _ => panic!("label is not text"),
    }
    assert!(Candidate::open(&pack).is_err(), "1.0 is not a formal pack");
}

#[test]
fn builder_refuses_a_field_outside_columns_and_formal_write_stays_closed() {
    let (profile, _bag, _db, slice, _object) = main_slice();
    let parts = prepare_release(&profile, &slice, &[]).expect("prepare");
    assert_eq!(parts.profile_hash, profile.profile_hash().expect("hash"));
    assert_eq!(Skeleton::decode(&parts.slcw).expect("slcw"), Skeleton::from_slice(&slice));
    assert_eq!(parts.reqm, profile.to_ce().expect("reqm"));
    let rows = vec![live_record("card", "k1", true)];
    let bag = bag_of(&rows);
    let db = db_of(&bag);
    let wide = cretula::proof::make_slice(
        &bag.nodes,
        &bag.recs,
        &db,
        &AnchorSpec::Db,
        &cretula::proof::SliceSpec {
            tables: vec![cretula::proof::TableSpec {
                name: "card".to_owned(),
                cut_prefixes: Vec::new(),
                cut_fields: vec!["secret".to_owned()],
            }],
        },
    )
    .expect("wide");
    let mut narrow = profile.clone();
    narrow.tables.retain(|table| table.name == "card");
    let err = prepare_release(&narrow, &wide, &[]).expect_err("column");
    assert!(invalid(&err).contains("RECS has a field that is not in columns"), "{err:?}");
    let err = write_formal_frame().expect_err("closed");
    assert!(invalid(&err).contains("formal write is closed"), "{err:?}");
}

#[test]
fn opened_value_must_match_its_commitment() {
    let nonce = label_nonce();
    let ce = ce::encode(&Value::Str("v".to_owned())).expect("ce");
    let commitment = Hash(sha256(&[b"cretula/v1/vcommit\0".as_slice(), &nonce, &ce].concat()));
    part_from_recs(&RecsDelivery { name: "label", nonce: &nonce, commitment: &commitment, recs_ce: Some(&ce) }).expect("match");
    let err = part_from_recs(&RecsDelivery {
        name: "label",
        nonce: &nonce,
        commitment: &Hash::ZERO,
        recs_ce: Some(&ce),
    })
    .expect_err("mismatch");
    match err {
        Error::Tampered { what } => assert_eq!(what, "opened value does not match its commitment"),
        other => panic!("expected commitment, got {other:?}"),
    }
}
