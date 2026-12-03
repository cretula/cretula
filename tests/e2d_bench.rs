// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! E2d measurements (run with `--ignored --nocapture`): the difference of
//! 200 changed records in 100,000, and proof making and checking.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, DbRoot};
use cretula::diff;
use cretula::hashing::write_nodes;
use cretula::history;
use cretula::prolly::{self, MemNodes};
use cretula::proof::{self, AnchorSpec, RecordSource, RecordVersion, Reveal, verify_proof};
use cretula::rand::SplitMix64;
use cretula::record::{Field, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ObjKind, SpaceBudget, WriteClass};

const N: usize = 100_000;

struct Recs(HashMap<Hash, RecordVersion>);

impl RecordSource for Recs {
    fn record(&self, h: &Hash) -> cretula::Result<RecordVersion> {
        self.0.get(h).cloned().ok_or(cretula::Error::NotFound)
    }
}

fn rec(i: usize, ver: u64) -> Record {
    let id = format!("{}-{:06}", ["aa", "bb", "cc", "dd"][i % 4], i);
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&(i as u64).to_le_bytes());
    n[8..].copy_from_slice(&ver.to_le_bytes());
    Record {
        table: "t".into(),
        id: id.clone(),
        fields: vec![
            Field {
                name: "name".into(),
                nonce: n,
                value: Value::Str(format!("name of {id} v{ver}")),
            },
            Field {
                name: "kind".into(),
                nonce: [1; 16],
                value: Value::Str("k".into()),
            },
            Field {
                name: "weight".into(),
                nonce: [2; 16],
                value: Value::Int(i as i64),
            },
            Field {
                name: "tags".into(),
                nonce: [3; 16],
                value: Value::List(vec![Value::Str("x".into()), Value::Str("y".into())]),
            },
            Field {
                name: "note".into(),
                nonce: [4; 16],
                value: Value::Str("some text of moderate length for a record".into()),
            },
        ],
    }
}

fn pct(mut v: Vec<Duration>) -> String {
    v.sort();
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    format!("p50 {:?} p99 {:?} max {:?} (n={})", p(0.5), p(0.99), v[v.len() - 1], v.len())
}

fn sizes_pct(mut v: Vec<usize>) -> String {
    v.sort_unstable();
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    format!("p50 {} p99 {} max {}", p(0.5), p(0.99), v[v.len() - 1])
}

/// Five tables, 40-byte ids, a state anchor on a level tree; binary and
/// text checking measured apart.
#[test]
#[ignore = "measurement; run with --ignored --nocapture"]
fn measure_state_proofs_with_long_ids() {
    let mut recs = Recs(HashMap::new());
    let mut nodes = MemNodes::new();
    let mut tables: Vec<(String, prolly::Update)> = Vec::new();
    let mut ids = Vec::new();
    for (t, n) in [("long", N), ("a", 3000), ("b", 3000), ("c", 500), ("d", 50)] {
        let mut entries = Vec::with_capacity(n);
        for i in 0..n {
            let mut r = rec(i, 0);
            r.table = t.into();
            r.id = format!("{}-{i:07}-{}", ["north", "south", "east", "west"][i % 4], "x".repeat(26));
            let h = r.hash().expect("hash");
            entries.push((r.id.clone().into_bytes(), h));
            if t == "long" {
                ids.push(r.id.clone());
            }
            recs.0.insert(h, RecordVersion::Full(r));
        }
        entries.sort();
        let up = prolly::build(&entries).expect("build");
        nodes.insert(&up);
        tables.push((t.to_owned(), up));
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, u)| (n.as_str(), u.root)).collect();
    let db = DbRoot::new(&pairs).expect("db");
    let level = DbRoot::new(&[pairs[0], pairs[1]]).expect("level");
    let state = commit::State {
        db_root: db.hash().expect("db"),
        level_roots: vec![(1, level.hash().expect("l")), (2, DbRoot::new(&pairs[..1]).expect("l2").hash().expect("l2"))],
    };
    let sh = state.hash().expect("state");
    let anchor = AnchorSpec::State {
        state: &state,
        tree: proof::Tree::Level(1),
    };
    let mut rng = SplitMix64::new(9);
    let (mut bin_t, mut text_t, mut sizes, mut texts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for _ in 0..10_000 {
        let id = &ids[rng.next_below(ids.len() as u64) as usize];
        let p = proof::prove(&nodes, &recs, &level, &anchor, "long", id, &Reveal::Paths(vec!["weight".into()]))
            .expect("prove");
        let bytes = p.encode().expect("enc");
        let text = p.to_text().expect("text");
        sizes.push(bytes.len());
        texts.push(text.len());
        let s = Instant::now();
        proof::verify_proof_bytes(&bytes, &sh).expect("verify");
        bin_t.push(s.elapsed());
        let s = Instant::now();
        proof::verify_proof_text(&text, &sh).expect("verify text");
        text_t.push(s.elapsed());
    }
    println!("state/level proof, 5 tables, 40-byte ids: binary decode+verify {}", pct(bin_t));
    println!("state/level proof, 5 tables, 40-byte ids: text parse+verify {}", pct(text_t));
    println!("state/level proof sizes: bytes {}; text {}", sizes_pct(sizes), sizes_pct(texts));
}

#[test]
#[ignore = "measurement; run with --ignored --nocapture"]
fn measure_diff_and_proofs() {
    let t0 = Instant::now();
    let mut recs = Recs(HashMap::new());
    let mut entries = Vec::with_capacity(N);
    let mut rows = Vec::with_capacity(N);
    for i in 0..N {
        let r = rec(i, 0);
        let h = r.hash().expect("hash");
        entries.push((r.id.clone().into_bytes(), h));
        recs.0.insert(h, RecordVersion::Full(r.clone()));
        rows.push(r);
    }
    entries.sort();
    let up = prolly::build(&entries).expect("build");
    let mut nodes = MemNodes::new();
    nodes.insert(&up);
    let root = up.root;
    let db = DbRoot::new(&[("t", root)]).expect("db");
    println!("built {N} records in {:?}; {} nodes", t0.elapsed(), nodes.len());

    // Memory store with the same tree.
    let mut b = MemBackend::new(history::engine_config([91; 16], Hash::ZERO)).expect("backend");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(2 << 30)).expect("begin");
    for r in &rows {
        txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
    }
    write_nodes(&mut *txn, &up.nodes).expect("nodes");
    let db_hash = commit::write_db(&mut *txn, &[("t", root)]).expect("db");

    // 200 changed records out of 100,000.
    let mut rng = SplitMix64::new(2026);
    let (mut mem_t, mut store_t) = (Vec::new(), Vec::new());
    for round in 0..40u64 {
        let mut edits = BTreeMap::new();
        while edits.len() < 200 {
            let i = rng.next_below(N as u64) as usize;
            let r = rec(i, round + 1);
            let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("enc")).expect("put");
            edits.insert(r.id.clone().into_bytes(), Some(h));
        }
        let up2 = prolly::apply(&nodes, &root, &edits).expect("apply");
        let mut n2 = nodes.clone();
        n2.insert(&up2);
        write_nodes(&mut *txn, &up2.nodes).expect("nodes");
        let db2 = commit::write_db(&mut *txn, &[("t", up2.root)]).expect("db");
        let s = Instant::now();
        let d = diff::diff_tree(&n2, &root, &up2.root).expect("diff");
        mem_t.push(s.elapsed());
        assert_eq!(d.len(), 200);
        let s = Instant::now();
        let d = diff::diff_db(&*txn, &db_hash, &db2).expect("diff");
        store_t.push(s.elapsed());
        assert_eq!(d.len(), 200);
    }
    println!("diff 200 of {N}, memory nodes: {}", pct(mem_t));
    println!("diff 200 of {N}, memory store (hash-checked reads): {}", pct(store_t));

    // Proofs.
    let ids: Vec<String> = (0..10_000).map(|_| rows[rng.next_below(N as u64) as usize].id.clone()).collect();
    let db_root = db.hash().expect("root");
    for (label, reveal) in [
        ("hash only", Reveal::Hash),
        ("one field path", Reveal::Paths(vec!["weight".into()])),
        ("all fields", Reveal::All),
    ] {
        let (mut gen_t, mut ver_t, mut sizes, mut texts) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for id in &ids {
            let s = Instant::now();
            let p = proof::prove(&nodes, &recs, &db, &AnchorSpec::Db, "t", id, &reveal).expect("prove");
            gen_t.push(s.elapsed());
            let bytes = p.encode().expect("enc");
            sizes.push(bytes.len());
            texts.push(p.to_text().expect("text").len());
            let s = Instant::now();
            let p2 = proof::Proof::decode(&bytes).expect("decode");
            verify_proof(&p2, &db_root).expect("verify");
            ver_t.push(s.elapsed());
        }
        println!("proof ({label}) make, memory nodes: {}", pct(gen_t));
        println!("proof ({label}) decode+verify: {}", pct(ver_t));
        println!("proof ({label}) bytes: {}; text: {}", sizes_pct(sizes), sizes_pct(texts));
    }
    // The floor of checking: hashing the node bytes of each proof.
    let mut hash_t = Vec::new();
    for id in ids.iter().take(2000) {
        let p = proof::prove(&nodes, &recs, &db, &AnchorSpec::Db, "t", id, &Reveal::Hash).expect("prove");
        let s = Instant::now();
        for n in &p.nodes {
            std::hint::black_box(cretula::hashing::node_hash(n));
        }
        hash_t.push(s.elapsed());
    }
    println!("SHA-256 of the proof nodes alone: {}", pct(hash_t));
    let mut store_gen = Vec::new();
    for id in ids.iter().take(2000) {
        let s = Instant::now();
        let p = proof::prove_in_db(&*txn, &db_hash, "t", id, &Reveal::Paths(vec!["weight".into()])).expect("prove");
        store_gen.push(s.elapsed());
        assert_eq!(p.root, db_hash);
    }
    println!("proof (one field path) make, memory store: {}", pct(store_gen));
    // A slice: one id prefix of four cut, one field cut.
    let s = Instant::now();
    let slice = proof::make_slice(
        &nodes,
        &recs,
        &db,
        &AnchorSpec::Db,
        &proof::SliceSpec {
            tables: vec![proof::TableSpec {
                name: "t".into(),
                cut_prefixes: vec!["bb-".into()],
                cut_fields: vec!["note".into()],
            }],
        },
    )
    .expect("slice");
    let made = s.elapsed();
    let bytes = slice.encode().expect("enc");
    let s = Instant::now();
    let c = proof::verify_slice(&proof::Slice::decode(&bytes).expect("dec"), &db_root).expect("verify");
    println!(
        "slice of {N} (cut prefix 1/4, one field): make {made:?}, decode+verify {:?}, {} bytes, {} records kept",
        s.elapsed(),
        bytes.len(),
        c.tables[0].records.len()
    );
}
