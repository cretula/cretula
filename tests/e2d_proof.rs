// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! inclusion proofs, field proofs, the text form, and slices.
//!
//! Proofs are made from in-memory trees and checked with the pure
//! verifier: every reveal kind verifies and gives back the record's
//! values; flipping any bit of the proof bytes, renaming a field, dropping
//! a Merkle sibling, a node entry, or another table's root fails; the text
//! form round-trips exactly. Slices give back exactly the records of the
//! kept ranges with cut fields sealed, and fail when a kept record, a
//! declared prefix, or a cut field is tampered with.

#![cfg(feature = "build")]

use std::collections::{BTreeMap, HashMap};

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::commit::{DbRoot, State};
use cretula::hash::sha256::sha256;
use cretula::prolly::{self, MemNodes, Node};
use cretula::proof::{
    self, Anchor, AnchorSpec, Delivered, FieldPart, Proof, RecordPart, RecordSource, RecordVersion, Reveal, Slice,
    SliceChild, SliceClaim, SliceNode, SliceSpec, SliceTable, TableClaim, TableSpec, Tree, verify_proof,
    verify_proof_bytes, verify_slice,
};
use cretula::rand::SplitMix64;
use cretula::record::{Field, Record};
use cretula::Result;

#[derive(Default)]
struct Recs(HashMap<Hash, RecordVersion>);

impl RecordSource for Recs {
    fn record(&self, h: &Hash) -> Result<RecordVersion> {
        self.0.get(h).cloned().ok_or(cretula::Error::NotFound)
    }
}

struct World {
    nodes: MemNodes,
    recs: Recs,
    /// `(table, id)` → record.
    rows: BTreeMap<(String, String), Record>,
    roots: BTreeMap<String, Hash>,
}

fn nonce(seed: &str) -> [u8; 16] {
    let mut n = [0u8; 16];
    n.copy_from_slice(&sha256(seed.as_bytes())[..16]);
    n
}

fn record(table: &str, id: &str, n_fields: usize) -> Record {
    let mut fields = Vec::new();
    for i in 0..n_fields {
        let name = match i {
            0 => "secret".to_owned(),
            1 => "label".to_owned(),
            _ => format!("f{i}"),
        };
        let value = match i % 3 {
            0 => Value::Str(format!("{id}-{i}")),
            1 => Value::Int(i as i64 * 7),
            _ => Value::List(vec![Value::Str("x".into()), Value::Null]),
        };
        fields.push(Field {
            name,
            nonce: nonce(&format!("{table}/{id}/{i}")),
            value,
        });
    }
    Record {
        table: table.into(),
        id: id.into(),
        fields,
    }
}

/// `item`: 3,000 records under a few prefixes; `card`: 200; `misc`: 40.
fn world() -> World {
    let mut w = World {
        nodes: MemNodes::new(),
        recs: Recs::default(),
        rows: BTreeMap::new(),
        roots: BTreeMap::new(),
    };
    let mut rng = SplitMix64::new(77);
    let spec: [(&str, Vec<String>); 3] = [
        (
            "item",
            (0..3000)
                .map(|i| format!("{}-{i:05}", ["aa", "ab", "b", "ba", "c"][i % 5]))
                .collect(),
        ),
        ("card", (0..200).map(|i| format!("card {i}")).collect()),
        ("misc", (0..40).map(|i| format!("m{i}")).collect()),
    ];
    for (table, ids) in spec {
        let mut entries = Vec::new();
        for id in ids {
            let n = 1 + rng.next_below(7) as usize + if rng.next_below(10) == 0 { 7 } else { 0 };
            let r = record(table, &id, n);
            let h = r.hash().expect("hash");
            w.recs.0.insert(h, RecordVersion::Full(r.clone()));
            entries.push((id.clone().into_bytes(), h));
            w.rows.insert((table.to_owned(), id), r);
        }
        entries.sort();
        let up = prolly::build(&entries).expect("build");
        w.nodes.insert(&up);
        w.roots.insert(table.to_owned(), up.root);
    }
    w
}

fn db_of(w: &World) -> DbRoot {
    let pairs: Vec<(&str, Hash)> = w.roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    DbRoot::new(&pairs).expect("db")
}

fn prove(w: &World, db: &DbRoot, table: &str, id: &str, reveal: &Reveal) -> Proof {
    proof::prove(&w.nodes, &w.recs, db, &AnchorSpec::Db, table, id, reveal).expect("prove")
}

fn ce_of(v: &Value) -> Vec<u8> {
    ce::encode(v).expect("ce")
}

#[test]
fn frozen_rules_match_the_record_hash() {
    let w = world();
    for r in w.rows.values().take(300) {
        let open: Vec<FieldPart> = r
            .fields
            .iter()
            .map(|f| FieldPart::Open {
                name: f.name.clone(),
                nonce: f.nonce,
                ce: ce_of(&f.value),
            })
            .collect();
        let masked = r.mask().expect("mask");
        let sealed: Vec<FieldPart> = masked
            .fields
            .iter()
            .map(|(n, c)| FieldPart::Sealed {
                name: n.clone(),
                commit: *c,
            })
            .collect();
        let h = r.hash().expect("hash");
        assert_eq!(proof::record_hash_of(&r.table, &r.id, &open).expect("open"), h);
        assert_eq!(proof::record_hash_of(&r.table, &r.id, &sealed).expect("sealed"), h);
        assert_eq!(masked.hash(), h);
    }
    // The database root the verifier rebuilds equals the stored rule.
    let db = db_of(&w);
    let p = prove(&w, &db, "misc", "m3", &Reveal::Hash);
    assert_eq!(p.root, db.hash().expect("db hash"));
    verify_proof(&p, &db.hash().expect("db hash")).expect("verify");
}

#[test]
fn every_reveal_kind_verifies_and_opens_the_values() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let mut rng = SplitMix64::new(5);
    let keys: Vec<&(String, String)> = w.rows.keys().collect();
    for _ in 0..400 {
        let (table, id) = keys[rng.next_below(keys.len() as u64) as usize];
        let r = &w.rows[&(table.clone(), id.clone())];
        let h = r.hash().expect("hash");
        let pick = r.fields[rng.next_below(r.fields.len() as u64) as usize].name.clone();
        let two: Vec<String> = r.fields.iter().rev().take(2).map(|f| f.name.clone()).collect();
        for reveal in [
            Reveal::Hash,
            Reveal::All,
            Reveal::Fields(vec![pick.clone()]),
            Reveal::Paths(vec![pick.clone()]),
            Reveal::Paths(two.clone()),
        ] {
            let p = prove(&w, &db, table, id, &reveal);
            let v = verify_proof(&p, &root).expect("verify");
            assert_eq!(v.record_hash, h);
            assert_eq!((v.table.as_str(), v.id.as_str(), v.tree), (table.as_str(), id.as_str(), Tree::Db));
            let opened: Vec<&str> = match &reveal {
                Reveal::Hash => vec![],
                Reveal::All => r.fields.iter().map(|f| f.name.as_str()).collect(),
                Reveal::Fields(n) | Reveal::Paths(n) => n.iter().map(String::as_str).collect(),
            };
            for name in &opened {
                assert_eq!(v.value(name).as_ref(), r.field(name), "value of {name}");
            }
            if !matches!(reveal, Reveal::Hash) {
                assert_eq!(v.count, Some(r.fields.len() as u64));
            }
            let bytes = p.encode().expect("encode");
            assert_eq!(Proof::decode(&bytes).expect("decode"), p);
            let text = p.to_text().expect("text");
            assert_eq!(Proof::from_text(&text).expect("parse"), p);
            assert_eq!(proof::verify_proof_text(&text, &root).expect("verify text"), v);
            // Wrong root.
            assert!(verify_proof(&p, &Hash([9; 32])).is_err());
        }
        // A field proof hides the other field names.
        let p = prove(&w, &db, table, id, &Reveal::Paths(vec![pick.clone()]));
        let text = p.to_text().expect("text");
        for f in &r.fields {
            if f.name != pick && f.name.len() > 3 {
                assert!(!String::from_utf8_lossy(&p.encode().expect("enc")).contains(&f.name));
                assert!(!text.contains(&f.name));
            }
        }
    }
    // Absent ids and fields are not provable.
    assert!(proof::prove(&w.nodes, &w.recs, &db, &AnchorSpec::Db, "item", "zz", &Reveal::Hash).is_err());
    assert!(proof::prove(&w.nodes, &w.recs, &db, &AnchorSpec::Db, "item", "aa-00000", &Reveal::Paths(vec!["nope".into()])).is_err());
    assert!(proof::prove(&w.nodes, &w.recs, &db, &AnchorSpec::Db, "none", "x", &Reveal::Hash).is_err());
}

fn assert_every_flip_fails(p: &Proof, root: &Hash) {
    let bytes = p.encode().expect("encode");
    verify_proof_bytes(&bytes, root).expect("unchanged proof verifies");
    for i in 0..bytes.len() {
        for mask in [0x01u8, 0x80, 0xff] {
            let mut m = bytes.clone();
            m[i] ^= mask;
            assert!(
                verify_proof_bytes(&m, root).is_err(),
                "flipping byte {i} of {} with {mask:#x} still verifies",
                bytes.len()
            );
        }
    }
    // Truncated or extended.
    assert!(verify_proof_bytes(&bytes[..bytes.len() - 1], root).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(verify_proof_bytes(&longer, root).is_err());
}

#[test]
fn flipping_any_byte_fails() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let (id, r) = w
        .rows
        .iter()
        .find(|((t, _), r)| t == "item" && r.fields.len() >= 6)
        .map(|((_, id), r)| (id.clone(), r.clone()))
        .expect("a record with six fields");
    let names: Vec<String> = r.fields.iter().map(|f| f.name.clone()).collect();
    for reveal in [
        Reveal::Hash,
        Reveal::All,
        Reveal::Fields(vec![names[1].clone()]),
        Reveal::Paths(vec![names[2].clone()]),
        Reveal::Paths(vec![names[0].clone(), names[5].clone()]),
    ] {
        assert_every_flip_fails(&prove(&w, &db, "item", &id, &reveal), &root);
    }
    // And through a state anchor with a level tree.
    let (state, level_db) = state_with_level(&w);
    let p = proof::prove(
        &w.nodes,
        &w.recs,
        &level_db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Level(2),
        },
        "card",
        "card 7",
        &Reveal::Paths(vec!["label".into()]),
    )
    .expect("prove");
    assert_every_flip_fails(&p, &state.hash().expect("state"));
}

/// A state whose level 2 holds `card` and half of `misc`.
fn state_with_level(w: &World) -> (State, DbRoot) {
    let misc: Vec<(Vec<u8>, Hash)> = w
        .rows
        .iter()
        .filter(|((t, id), _)| t == "misc" && id.ends_with(['0', '2', '4', '6', '8']))
        .map(|((_, id), r)| (id.clone().into_bytes(), r.hash().expect("hash")))
        .collect();
    let mut sorted = misc;
    sorted.sort();
    let up = prolly::build(&sorted).expect("build");
    // Nodes of the level tree are added to a copy of the store in the test
    // that uses them; here they are only needed for the root.
    let level_db = DbRoot::new(&[("card", w.roots["card"]), ("misc", up.root)]).expect("level db");
    let level1 = DbRoot::new(&[("card", w.roots["card"])]).expect("level 1");
    let state = State {
        db_root: db_of(w).hash().expect("db"),
        level_roots: vec![(1, level1.hash().expect("l1")), (2, level_db.hash().expect("l2"))],
    };
    (state, level_db)
}

#[test]
fn renamed_fields_and_missing_siblings_fail() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let id = w
        .rows
        .iter()
        .find(|((t, _), r)| t == "item" && r.fields.len() >= 5)
        .map(|((_, id), _)| id.clone())
        .expect("record");
    // Merkle path: rename, drop a sibling, add one, swap two.
    let p = prove(&w, &db, "item", &id, &Reveal::Paths(vec!["label".into()]));
    let RecordPart::Paths { count, fields } = &p.record else { panic!("paths") };
    assert!(fields[0].siblings.len() >= 2);
    let with = |f: &dyn Fn(&mut Vec<cretula::proof::FieldPath>, &mut u64)| {
        let mut q = p.clone();
        let (mut fs, mut c) = (fields.clone(), *count);
        f(&mut fs, &mut c);
        q.record = RecordPart::Paths { count: c, fields: fs };
        verify_proof(&q, &root)
    };
    assert!(with(&|_, _| {}).is_ok());
    assert!(with(&|fs, _| fs[0].name = "labels".into()).is_err(), "renamed opened field");
    let e = with(&|fs, _| {
        fs[0].siblings.pop();
    })
    .expect_err("dropped last sibling");
    assert!(e.to_string().contains("number of siblings"), "{e}");
    assert!(with(&|fs, _| {
        fs[0].siblings.remove(0);
    })
    .is_err(), "dropped first sibling");
    assert!(with(&|fs, _| fs[0].siblings.push(Hash::ZERO)).is_err(), "extra sibling");
    assert!(with(&|fs, _| fs[0].siblings.swap(0, 1)).is_err(), "swapped siblings");
    assert!(with(&|fs, _| fs[0].index += 1).is_err(), "other index");
    assert!(with(&|_, c| *c += 1).is_err(), "other field count");
    // Field list: rename an open and a sealed field, drop a field, reorder.
    let p = prove(&w, &db, "item", &id, &Reveal::Fields(vec!["label".into()]));
    let RecordPart::Fields(parts) = &p.record else { panic!("fields") };
    let with = |f: &dyn Fn(&mut Vec<FieldPart>)| {
        let mut q = p.clone();
        let mut ps = parts.clone();
        f(&mut ps);
        q.record = RecordPart::Fields(ps);
        verify_proof(&q, &root)
    };
    assert!(with(&|_| {}).is_ok());
    assert!(with(&|ps| if let FieldPart::Open { name, .. } = &mut ps[1] { *name = "Label".into() }).is_err());
    assert!(with(&|ps| if let FieldPart::Sealed { name, .. } = &mut ps[0] { *name = "secrets".into() }).is_err());
    assert!(with(&|ps| {
        ps.pop();
    })
    .is_err());
    assert!(with(&|ps| ps.swap(0, 2)).is_err());
    // A sealed field cannot be swapped for another value.
    assert!(with(&|ps| if let FieldPart::Sealed { commit, .. } = &mut ps[0] { commit.0[0] ^= 1 }).is_err());
    // Other tables and node entries.
    let mut q = p.clone();
    q.tables.remove(0);
    assert!(verify_proof(&q, &root).is_err(), "dropped another table's root");
    let mut q = p.clone();
    q.tables.swap(0, 1);
    assert!(verify_proof(&q, &root).is_err(), "other tables out of order");
    let mut q = p.clone();
    let leaf = q.nodes.last_mut().expect("leaf");
    let mut node = Node::decode(leaf).expect("node");
    let at = node.entries.iter().position(|(k, _)| k.as_slice() != id.as_bytes()).expect("sibling entry");
    node.entries.remove(at);
    *leaf = node.encode().expect("encode");
    assert!(verify_proof(&q, &root).is_err(), "dropped a sibling entry of the leaf");
    let mut q = p.clone();
    q.nodes.remove(0);
    assert!(verify_proof(&q, &root).is_err(), "dropped the root node");
    // Another record's proof cannot be relabelled.
    let mut q = p.clone();
    q.id = format!("{id}x");
    assert!(verify_proof(&q, &root).is_err());
    let mut q = p.clone();
    q.table = "card".into();
    assert!(verify_proof(&q, &root).is_err());
}

#[test]
fn text_form_round_trips_and_is_exact() {
    let mut w = world();
    // An id with spaces, a backslash, a tab, and non-ASCII text.
    let id = "odd id\\\twith 字";
    let r = record("misc", id, 3);
    let h = r.hash().expect("hash");
    w.recs.0.insert(h, RecordVersion::Full(r.clone()));
    let mut entries: Vec<(Vec<u8>, Hash)> = w
        .rows
        .iter()
        .filter(|((t, _), _)| t == "misc")
        .map(|((_, i), r)| (i.clone().into_bytes(), r.hash().expect("hash")))
        .collect();
    entries.push((id.as_bytes().to_vec(), h));
    entries.sort();
    let up = prolly::build(&entries).expect("build");
    w.nodes.insert(&up);
    w.roots.insert("misc".into(), up.root);
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let p = prove(&w, &db, "misc", id, &Reveal::Paths(vec!["label".into(), "f2".into()]));
    let text = p.to_text().expect("text");
    assert!(text.starts_with("cretula-proof 1\nroot db v1:"));
    assert!(text.contains("\nid odd\\u{20}id\\\\\\u{9}with\\u{20}字\n"), "{text}");
    assert!(text.contains("\nopen 2 label f2\n"));
    assert!(text.ends_with("\nend\n"));
    assert!(text.lines().all(|l| l.chars().count() <= 80));
    assert_eq!(Proof::from_text(&text).expect("parse"), p);
    proof::verify_proof_text(&text, &root).expect("verify");
    // Any change to the summary lines, spacing, or body is rejected.
    for bad in [
        text.replace("open 2 label f2", "open 2 label"),
        text.replace("open 2 label f2", "open 1 label f2"),
        text.replace("root db", "root state"),
        text.replace("tree db", "tree level 1"),
        text.replacen("cretula-proof 1", "cretula-proof 2", 1),
        text.replace("\nend\n", "\nend\n\n"),
        text.replace('\n', "\r\n"),
        format!(" {text}"),
        text.trim_end().to_owned(),
    ] {
        assert!(Proof::from_text(&bad).is_err(), "accepted:\n{bad}");
    }
    let body_line = text.lines().position(|l| l == "begin").expect("begin") + 1;
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let first = lines[body_line].remove(0);
    lines[body_line].insert(0, if first == 'A' { 'B' } else { 'A' });
    let changed = lines.join("\n") + "\n";
    assert!(proof::verify_proof_text(&changed, &root).is_err());
    // Level anchors print their level.
    let (state, level_db) = state_with_level(&w);
    let lp = proof::prove(
        &w.nodes,
        &w.recs,
        &level_db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Level(2),
        },
        "card",
        "card 3",
        &Reveal::Hash,
    )
    .expect("prove");
    let lt = lp.to_text().expect("text");
    assert!(lt.contains("\ntree level 2\n") && lt.contains("\nopen 0\n") && lt.contains("\nroot state v1:"), "{lt}");
    assert_eq!(Proof::from_text(&lt).expect("parse"), lp);
}

#[test]
fn state_anchors_bind_the_tree() {
    let w = world();
    let (state, level_db) = state_with_level(&w);
    let state_hash = state.hash().expect("state");
    let db = db_of(&w);
    // Database root of the state.
    let p = proof::prove(
        &w.nodes,
        &w.recs,
        &db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Db,
        },
        "item",
        "b-00002",
        &Reveal::All,
    )
    .expect("prove");
    let v = verify_proof(&p, &state_hash).expect("verify");
    assert_eq!(v.tree, Tree::Db);
    assert!(verify_proof(&p, &db.hash().expect("db")).is_err(), "a state proof is not a database root proof");
    // Level 2.
    let p = proof::prove(
        &w.nodes,
        &w.recs,
        &level_db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Level(2),
        },
        "card",
        "card 11",
        &Reveal::Paths(vec!["secret".into()]),
    )
    .expect("prove");
    assert_eq!(verify_proof(&p, &state_hash).expect("verify").tree, Tree::Level(2));
    // Claiming another level, or the database root, fails.
    let mut q = p.clone();
    if let Anchor::State { tree, .. } = &mut q.anchor {
        *tree = Tree::Level(3);
    }
    assert!(verify_proof(&q, &state_hash).is_err());
    let mut q = p.clone();
    if let Anchor::State { tree, db_root, .. } = &mut q.anchor {
        *tree = Tree::Db;
        *db_root = None;
    }
    assert!(verify_proof(&q, &state_hash).is_err());
    // An object that is not the state's root is refused when proving.
    assert!(
        proof::prove(
            &w.nodes,
            &w.recs,
            &db,
            &AnchorSpec::State {
                state: &state,
                tree: Tree::Level(1)
            },
            "card",
            "card 1",
            &Reveal::Hash
        )
        .is_err()
    );
}

#[test]
fn masked_records_prove_sealed_only() {
    let mut w = world();
    let key = ("card".to_owned(), "card 5".to_owned());
    let r = w.rows[&key].clone();
    let h = r.hash().expect("hash");
    w.recs.0.insert(h, RecordVersion::Masked(r.mask().expect("mask")));
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let p = prove(&w, &db, "card", "card 5", &Reveal::Fields(vec![]));
    let v = verify_proof(&p, &root).expect("verify");
    assert!(v.fields.iter().all(|f| matches!(f, FieldPart::Sealed { .. })));
    assert_eq!(v.record_hash, h);
    for reveal in [Reveal::All, Reveal::Paths(vec!["label".into()]), Reveal::Fields(vec!["label".into()])] {
        let e = proof::prove(&w.nodes, &w.recs, &db, &AnchorSpec::Db, "card", "card 5", &reveal).expect_err("purged");
        assert_eq!(e.code(), "Purged");
    }
}

// ---------------------------------------------------------------- slices

fn slice_spec() -> SliceSpec {
    SliceSpec {
        tables: vec![
            TableSpec {
                name: "item".into(),
                cut_prefixes: vec!["b".into(), "ab-".into(), "ba-".into()],
                cut_fields: vec!["secret".into()],
            },
            TableSpec {
                name: "card".into(),
                ..TableSpec::default()
            },
        ],
    }
}

#[test]
fn slices_keep_exactly_the_declared_ranges() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let s = proof::make_slice(&w.nodes, &w.recs, &db, &AnchorSpec::Db, &slice_spec()).expect("slice");
    let bytes = s.encode().expect("encode");
    assert_eq!(Slice::decode(&bytes).expect("decode"), s);
    let full_size: usize = w.rows.values().map(|r| r.encode().expect("enc").len()).sum();
    assert!(bytes.len() < full_size, "slice {} bytes, records {full_size}", bytes.len());
    let c = verify_slice(&s, &root).expect("verify");
    let names: Vec<(&str, bool)> = c.tables.iter().map(|t| (t.name.as_str(), t.cut)).collect();
    assert_eq!(names, vec![("card", false), ("item", false), ("misc", true)]);
    let item = &c.tables[1];
    // "ba-" is covered by "b", so the normalized list is ["ab-", "b"].
    assert_eq!(item.cut_prefixes, vec!["ab-".to_owned(), "b".to_owned()]);
    let want: Vec<&String> = w
        .rows
        .keys()
        .filter(|(t, id)| t == "item" && !id.starts_with("ab-") && !id.starts_with('b'))
        .map(|(_, id)| id)
        .collect();
    let got: Vec<&String> = item.records.iter().map(|r| &r.id).collect();
    assert_eq!(got, want);
    for sr in &item.records {
        let r = &w.rows[&("item".to_owned(), sr.id.clone())];
        assert_eq!(sr.record_hash, r.hash().expect("hash"));
        for (p, f) in sr.fields.iter().zip(&r.fields) {
            assert_eq!(p.name(), f.name);
            match p {
                FieldPart::Sealed { .. } => assert_eq!(f.name, "secret"),
                FieldPart::Open { .. } => assert_eq!(p.value().as_ref(), Some(&f.value)),
            }
        }
    }
    assert_eq!(c.tables[0].records.len(), 200);
    // Against a state's level root.
    let (state, level_db) = state_with_level(&w);
    let mut nodes = w.nodes.clone();
    let misc: Vec<(Vec<u8>, Hash)> = {
        let mut v: Vec<(Vec<u8>, Hash)> = w
            .rows
            .iter()
            .filter(|((t, id), _)| t == "misc" && id.ends_with(['0', '2', '4', '6', '8']))
            .map(|((_, id), r)| (id.clone().into_bytes(), r.hash().expect("hash")))
            .collect();
        v.sort();
        v
    };
    nodes.insert(&prolly::build(&misc).expect("build"));
    let spec = SliceSpec {
        tables: vec![TableSpec {
            name: "misc".into(),
            ..TableSpec::default()
        }],
    };
    let ls = proof::make_slice(
        &nodes,
        &w.recs,
        &level_db,
        &AnchorSpec::State {
            state: &state,
            tree: Tree::Level(2),
        },
        &spec,
    )
    .expect("slice");
    let lc = verify_slice(&ls, &state.hash().expect("state")).expect("verify level slice");
    assert_eq!(lc.tree, Tree::Level(2));
    assert_eq!(lc.tables[1].records.len(), misc.len());
    assert!(verify_slice(&ls, &root).is_err());
}

/// Applies `f` to the first child for which it returns true, depth first.
fn edit_first(n: &mut SliceNode, f: &mut dyn FnMut(&[u8], &mut SliceChild) -> bool) -> bool {
    let node = Node::decode(&n.bytes).expect("node");
    for ((k, _), c) in node.entries.iter().zip(n.children.iter_mut()) {
        if f(k, c) {
            return true;
        }
        if let SliceChild::Node(inner) = c
            && edit_first(inner, f)
        {
            return true;
        }
    }
    false
}

fn item_tree(s: &mut Slice) -> &mut SliceNode {
    match &mut s.tables[1] {
        SliceTable::Kept { tree, .. } => tree,
        SliceTable::Cut { .. } => panic!("item is kept"),
    }
}

#[test]
fn tampered_slices_fail() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let s = proof::make_slice(&w.nodes, &w.recs, &db, &AnchorSpec::Db, &slice_spec()).expect("slice");
    verify_slice(&s, &root).expect("verify");
    let fails = |label: &str, f: &mut dyn FnMut(&mut Slice) -> bool| {
        let mut t = s.clone();
        assert!(f(&mut t), "{label}: nothing to edit");
        assert!(verify_slice(&t, &root).is_err(), "{label}: still verifies");
    };
    fails("drop a kept record", &mut |t| {
        edit_first(item_tree(t), &mut |_, c| {
            if matches!(c, SliceChild::Record(_)) {
                *c = SliceChild::Cut;
                true
            } else {
                false
            }
        })
    });
    fails("cut a subtree outside the prefixes", &mut |t| {
        edit_first(item_tree(t), &mut |k, c| {
            if matches!(c, SliceChild::Node(_)) && k.starts_with(b"c") {
                *c = SliceChild::Cut;
                true
            } else {
                false
            }
        })
    });
    fails("undeclare a prefix", &mut |t| match &mut t.tables[1] {
        SliceTable::Kept { cut_prefixes, .. } => {
            cut_prefixes.remove(0);
            true
        }
        SliceTable::Cut { .. } => false,
    });
    fails("undeclare a cut field", &mut |t| match &mut t.tables[1] {
        SliceTable::Kept { cut_fields, .. } => cut_fields.pop().is_some(),
        SliceTable::Cut { .. } => false,
    });
    fails("declare a field cut that is open", &mut |t| match &mut t.tables[1] {
        SliceTable::Kept { cut_fields, .. } => {
            cut_fields.push("zz".into());
            cut_fields.insert(0, "label".into());
            true
        }
        SliceTable::Cut { .. } => false,
    });
    fails("open a cut field", &mut |t| {
        edit_first(item_tree(t), &mut |k, c| {
            let SliceChild::Record(parts) = c else { return false };
            let r = &w.rows[&("item".to_owned(), String::from_utf8(k.to_vec()).expect("id"))];
            let f = &r.fields[0];
            parts[0] = FieldPart::Open {
                name: f.name.clone(),
                nonce: f.nonce,
                ce: ce_of(&f.value),
            };
            true
        })
    });
    fails("seal a kept field", &mut |t| {
        edit_first(item_tree(t), &mut |_, c| {
            let SliceChild::Record(parts) = c else { return false };
            let Some(p) = parts.get_mut(1) else { return false };
            *p = FieldPart::Sealed {
                name: p.name().to_owned(),
                commit: p.commit(),
            };
            true
        })
    });
    fails("cut a whole kept table", &mut |t| {
        t.tables.remove(0);
        true
    });
    fails("another root", &mut |t| {
        t.root = Hash([1; 32]);
        true
    });
    // A tree cut where the rule does not cut is refused even with right
    // hashes: six keys of level 0 split into two leaves.
    let ids: Vec<Vec<u8>> = (0..100)
        .map(|i| format!("x{i:02}").into_bytes())
        .filter(|k| cretula::hashing::level(k) == 0)
        .take(6)
        .collect();
    let leaf_hash = Hash([3; 32]);
    let left = Node {
        height: 0,
        entries: ids[..3].iter().map(|k| (k.clone(), leaf_hash)).collect(),
    };
    let right = Node {
        height: 0,
        entries: ids[3..6].iter().map(|k| (k.clone(), leaf_hash)).collect(),
    };
    let lb = left.encode().expect("l");
    let rb = right.encode().expect("r");
    let top = Node {
        height: 1,
        entries: vec![
            (ids[2].clone(), cretula::hashing::node_hash(&lb)),
            (ids[5].clone(), cretula::hashing::node_hash(&rb)),
        ],
    };
    let tb = top.encode().expect("t");
    let troot = cretula::hashing::node_hash(&tb);
    let bad_db = DbRoot::new(&[("t", troot)]).expect("db");
    let canonical = prolly::build(&ids[..6].iter().map(|k| (k.clone(), leaf_hash)).collect::<Vec<_>>()).expect("b");
    assert_ne!(canonical.root, troot, "the hand-made tree is not the canonical one");
    let s = Slice {
        root: bad_db.hash().expect("h"),
        anchor: Anchor::Db,
        tables: vec![SliceTable::Kept {
            name: "t".into(),
            cut_prefixes: vec!["x".into()],
            cut_fields: vec![],
            tree: SliceNode {
                bytes: tb,
                children: vec![
                    SliceChild::Node(SliceNode {
                        bytes: lb,
                        children: vec![SliceChild::Cut, SliceChild::Cut, SliceChild::Cut],
                    }),
                    SliceChild::Node(SliceNode {
                        bytes: rb,
                        children: vec![SliceChild::Cut, SliceChild::Cut, SliceChild::Cut],
                    }),
                ],
            },
        }],
    };
    let e = verify_slice(&s, &bad_db.hash().expect("h")).expect_err("non-canonical cut");
    assert!(e.to_string().contains("cut"), "{e}");
}

#[test]
fn huge_field_counts_fail_fast() {
    let w = world();
    let db = db_of(&w);
    let root = db.hash().expect("root");
    let id = w
        .rows
        .iter()
        .find(|((t, _), r)| t == "item" && r.fields.len() >= 3)
        .map(|((_, id), _)| id.clone())
        .expect("record");
    let p = prove(&w, &db, "item", &id, &Reveal::Paths(vec!["label".into()]));
    for big in [u64::MAX, (1 << 63) + 1, 1 << 63, proof::MAX_FIELDS + 1] {
        let mut q = p.clone();
        if let RecordPart::Paths { count, .. } = &mut q.record {
            *count = big;
        }
        let start = std::time::Instant::now();
        assert!(verify_proof(&q, &root).is_err(), "count {big}");
        assert!(Proof::decode(&q.encode().expect("encode")).is_err(), "count {big}");
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "count {big} took {:?}", start.elapsed());
    }
    let parts: Vec<FieldPart> = (0..=proof::MAX_FIELDS)
        .map(|i| FieldPart::Sealed {
            name: format!("f{i}"),
            commit: Hash::ZERO,
        })
        .collect();
    assert!(proof::record_hash_of("item", "x", &parts).is_err());
}

/// The tiny fixed store of the text vectors.
fn golden() -> (MemNodes, Recs, DbRoot, DbRoot, State) {
    let rec = |table: &str, id: &str, fields: Vec<(&str, u8, Value)>| Record {
        table: table.into(),
        id: id.into(),
        fields: fields
            .into_iter()
            .map(|(n, b, v)| Field {
                name: n.into(),
                nonce: [b; 16],
                value: v,
            })
            .collect(),
    };
    let rows = vec![
        rec("t", "a", vec![("-", 3, Value::Null)]),
        rec("t", "é 1", vec![("-", 1, Value::Str("x".into())), ("b", 2, Value::Int(3))]),
        rec("u", "z", vec![("k", 4, Value::Bool(true))]),
    ];
    let mut nodes = MemNodes::new();
    let mut recs = Recs::default();
    let mut roots: BTreeMap<String, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for r in rows {
        let h = r.hash().expect("hash");
        roots.entry(r.table.clone()).or_default().push((r.id.clone().into_bytes(), h));
        recs.0.insert(h, RecordVersion::Full(r));
    }
    let mut tables = Vec::new();
    for (t, mut entries) in roots {
        entries.sort();
        let up = prolly::build(&entries).expect("build");
        nodes.insert(&up);
        tables.push((t, up.root));
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    let db = DbRoot::new(&pairs).expect("db");
    let level = DbRoot::new(&pairs[..1]).expect("level");
    let state = State {
        db_root: db.hash().expect("db"),
        level_roots: vec![(1, level.hash().expect("level"))],
    };
    (nodes, recs, db, level, state)
}

const GOLDEN_DB: &str = r"cretula-proof 1
root db v1:ce4ee593cdeb51c345d5f15dc088c4175b8edcd5cd4827eb1642eae4a6ed2ed8
tree db
table t
id é\u{20}1
open 1 -
begin
AQHOTuWTzetRw0XV8V3AiMQXW47c1c1IJ+sWQurkpu0u2AABdATDqSAxAQF1yxNI
QJZzRKZ7QBE/pcQITuzgG4arNVkt6EHyJBdzEvsBSgAAAWFLkrb5uAfePhGvbOAk
XVCuZVKo3ohf3NVhdc99KsdlvgAEw6kgMRFeuU+h4WF9PVCye3M3VLWTek9bjSth
xsyZB1KL8xuRAgIBAAEtAQEBAQEBAQEBAQEBAQEBAQMFAXgBNepUrkldsTltejkQ
9JJuonwRffxn1O+M6b+sKMD26bw=
end
";
const GOLDEN_STATE: &str = r"cretula-proof 1
root state v1:6269f3cf40ae682e55231accb53f69e222a6521d549475e04f8e149ae6ef5758
tree level 1
table t
id a
open 0
begin
AQFiafPPQK5oLlUjGsy1P2niIqZSHVSUdeBPjhSa5u9XWAEBAc5O5ZPN61HDRdXx
XcCIxBdbjtzVzUgn6xZC6uSm7S7YAAF0AWEAAUoAAAFhS5K2+bgH3j4Rr2zgJF1Q
rmVSqN6IX9zVYXXPfSrHZb4ABMOpIDERXrlPoeFhfT1QsntzN1S1k3pPW40rYcbM
mQdSi/MbkQBLkrb5uAfePhGvbOAkXVCuZVKo3ohf3NVhdc99Ksdlvg==
end
";

/// Exact text of two proofs: a direct database root with an opened field
/// named `-` under a non-ASCII id with a space, and a state anchor on level
/// 1 that opens nothing. The bytes are fixed; an independent tool can
/// recompute the roots from them.
#[test]
fn text_vectors_are_exact() {
    let (nodes, recs, db, level, state) = golden();
    let p = proof::prove(&nodes, &recs, &db, &AnchorSpec::Db, "t", "é 1", &Reveal::Paths(vec!["-".into()]))
        .expect("prove");
    let text = p.to_text().expect("text");
    assert_eq!(text, GOLDEN_DB, "\n--- actual ---\n{text}--- end ---");
    let v = proof::verify_proof_text(&text, &db.hash().expect("db")).expect("verify");
    v.check(Tree::Db, "t", "é 1", None).expect("claim");
    assert_eq!(v.value("-"), Some(Value::Str("x".into())));
    let anchor = AnchorSpec::State {
        state: &state,
        tree: Tree::Level(1),
    };
    let p = proof::prove(&nodes, &recs, &level, &anchor, "t", "a", &Reveal::Hash).expect("prove");
    let text = p.to_text().expect("text");
    assert_eq!(text, GOLDEN_STATE, "\n--- actual ---\n{text}--- end ---");
    let v = proof::verify_proof_text(&text, &state.hash().expect("state")).expect("verify");
    v.check(Tree::Level(1), "t", "a", Some(&v.record_hash)).expect("claim");
    assert!(v.check(Tree::Db, "t", "a", None).is_err());
    assert!(v.check(Tree::Level(1), "t", "b", None).is_err());
    assert!(v.check(Tree::Level(1), "t", "a", Some(&Hash::ZERO)).is_err());
}

#[test]
fn slice_claims_and_delivered_records() {
    let w = world();
    let db = db_of(&w);
    let (state, _) = state_with_level(&w);
    let state_hash = state.hash().expect("state");
    let anchor = AnchorSpec::State {
        state: &state,
        tree: Tree::Db,
    };
    let s = proof::make_slice(&w.nodes, &w.recs, &db, &anchor, &slice_spec()).expect("slice");
    let c = verify_slice(&s, &state_hash).expect("verify");
    let claim = SliceClaim {
        tree: Tree::Db,
        kept: vec![
            TableClaim {
                name: "item".into(),
                // Any order, with a covered prefix: normalized like slices.
                cut_prefixes: vec!["ba-".into(), "b".into(), "ab-".into()],
                cut_fields: vec!["secret".into()],
            },
            TableClaim {
                name: "card".into(),
                ..TableClaim::default()
            },
        ],
    };
    proof::check_slice_claim(&c, &claim).expect("claim");
    let mut other = claim.clone();
    other.tree = Tree::Level(2);
    assert!(proof::check_slice_claim(&c, &other).is_err(), "another level of the same state");
    let mut other = claim.clone();
    other.kept[0].cut_prefixes = vec!["ab-".into()];
    assert!(proof::check_slice_claim(&c, &other).is_err(), "a wider cut than claimed");
    let mut other = claim.clone();
    other.kept[0].cut_fields.clear();
    assert!(proof::check_slice_claim(&c, &other).is_err(), "a cut field not claimed");
    let mut other = claim.clone();
    other.kept.push(TableClaim {
        name: "misc".into(),
        ..TableClaim::default()
    });
    assert!(proof::check_slice_claim(&c, &other).is_err(), "a claimed table is cut whole");
    // A kept table swapped for its cut root still verifies; the claim
    // refuses it.
    let mut swapped = s.clone();
    let root_of_card = c.tables[0].root;
    swapped.tables[0] = SliceTable::Cut {
        name: "card".into(),
        root: root_of_card,
    };
    let sc = verify_slice(&swapped, &state_hash).expect("swapped slice still verifies");
    assert!(proof::check_slice_claim(&sc, &claim).is_err());
    // Delivered records: exactly the slice's.
    let rows: Vec<Delivered<'_>> = c
        .tables
        .iter()
        .filter(|t| !t.cut)
        .flat_map(|t| {
            t.records.iter().map(move |r| Delivered {
                table: &t.name,
                id: &r.id,
                fields: &r.fields,
            })
        })
        .collect();
    proof::check_delivered(&c, &rows).expect("delivered");
    assert!(proof::check_delivered(&c, &rows[1..]).is_err(), "missing record");
    assert!(proof::check_delivered(&c, &rows[..rows.len() - 1]).is_err(), "missing last record");
    let mut extra = rows.clone();
    extra.push(rows[rows.len() - 1]);
    assert!(proof::check_delivered(&c, &extra).is_err(), "extra record");
    let mut swapped_rows = rows.clone();
    swapped_rows.swap(3, 4);
    assert!(proof::check_delivered(&c, &swapped_rows).is_err(), "out of order");
    let i = rows.iter().position(|r| r.fields.len() >= 3).expect("record with three fields");
    let mut changed: Vec<FieldPart> = rows[i].fields.to_vec();
    if let FieldPart::Open { ce, .. } = &mut changed[1] {
        *ce = ce_of(&Value::Int(-1));
    }
    let mut bad_rows = rows.clone();
    bad_rows[i].fields = &changed;
    assert!(proof::check_delivered(&c, &bad_rows).is_err(), "different value");
    let mut reordered: Vec<FieldPart> = rows[i].fields.to_vec();
    reordered.swap(1, 2);
    let mut bad_rows = rows.clone();
    bad_rows[i].fields = &reordered;
    assert!(proof::check_delivered(&c, &bad_rows).is_err(), "different field order");
    let mut nonce_changed: Vec<FieldPart> = rows[i].fields.to_vec();
    if let FieldPart::Open { nonce, .. } = &mut nonce_changed[1] {
        nonce[0] ^= 1;
    }
    let mut bad_rows = rows.clone();
    bad_rows[i].fields = &nonce_changed;
    assert!(proof::check_delivered(&c, &bad_rows).is_err(), "different nonce");
}

#[cfg(feature = "store")]
mod headers;

#[cfg(feature = "store")]
mod store {
    use cretula::Hash;
    use cretula::ce::Value;
    use cretula::commit::{self, Commit};
    use cretula::hashing::write_nodes;
    use cretula::history;
    use cretula::prolly;
    use cretula::proof::{self, Reveal, Tree, verify_proof};
    use cretula::record::{Field, Record};
    use cretula::storage::mem::MemBackend;
    use cretula::storage::{Backend, BackendTxn, ObjKind, Repr, SpaceBudget, WriteClass};

    fn put_table(txn: &mut dyn BackendTxn, recs: &[Record]) -> Hash {
        let mut entries = Vec::new();
        for r in recs {
            let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
            entries.push((r.id.clone().into_bytes(), h));
        }
        entries.sort();
        let up = prolly::build(&entries).expect("build");
        write_nodes(txn, &up.nodes).expect("nodes");
        up.root
    }

    #[test]
    fn store_proofs_climb_to_the_commit_state() {
        let mut b = MemBackend::new(history::engine_config([41; 16], Hash::ZERO)).expect("backend");
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 26)).expect("begin");
        let session = crate::headers::session_id("tester");
        let sess = crate::headers::header_record("tester");
        let rows: Vec<Record> = (0..500)
            .map(|i| Record {
                table: "t".into(),
                id: format!("r{i:04}"),
                fields: vec![
                    Field {
                        name: "a".into(),
                        nonce: [i as u8; 16],
                        value: Value::Int(i),
                    },
                    Field {
                        name: "b".into(),
                        nonce: [2; 16],
                        value: Value::Str(format!("b{i}")),
                    },
                ],
            })
            .collect();
        let sroot = put_table(&mut *txn, &[sess]);
        let troot = put_table(&mut *txn, &rows);
        let db = commit::write_db(&mut *txn, &[("_sessions", sroot), ("t", troot)]).expect("db");
        let lroot = put_table(&mut *txn, &rows[..100]);
        let level = commit::write_db(&mut *txn, &[("t", lroot)]).expect("level");
        let c = Commit {
            parents: vec![],
            db_root: db,
            level_roots: vec![(3, level)],
            time_ms: 10,
            session,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(&mut *txn, &c).expect("commit");
        let state = c.state().hash().expect("state");
        let p = proof::prove_in_state(&*txn, &head.commit, Tree::Level(3), "t", "r0042", &Reveal::Paths(vec!["b".into()]))
            .expect("prove");
        let v = verify_proof(&p, &state).expect("verify");
        assert_eq!(v.value("b"), Some(Value::Str("b42".into())));
        assert_eq!(v.tree, Tree::Level(3));
        assert!(proof::prove_in_state(&*txn, &head.commit, Tree::Level(3), "t", "r0420", &Reveal::Hash).is_err());
        let p = proof::prove_in_db(&*txn, &db, "t", "r0420", &Reveal::All).expect("prove");
        verify_proof(&p, &db).expect("verify");
        // A masked version still proves its hash and sealed fields.
        let h = rows[7].hash().expect("hash");
        let masked = rows[7].mask().expect("mask").encode().expect("enc");
        txn.mask_object(&h, &masked).expect("mask");
        let obj = txn.object(&h).expect("read").expect("present");
        assert_eq!(obj.repr, Repr::Masked);
        let p = proof::prove_in_db(&*txn, &db, "t", "r0007", &Reveal::Fields(vec![])).expect("prove masked");
        verify_proof(&p, &db).expect("verify masked");
        assert_eq!(
            proof::prove_in_db(&*txn, &db, "t", "r0007", &Reveal::All).map_err(|e| e.code()).err(),
            Some("Purged")
        );
    }
}
