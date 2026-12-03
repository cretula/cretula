// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Prolly tree properties: history independence, agreement with a
//! `BTreeMap`, O(log n) nodes per single edit, and an independent
//! reference builder.

#![cfg(feature = "build")]

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use cretula::ce::Value;
use cretula::hashing::{self, db_root, level, node_hash};
use cretula::prolly::{self, MAX_NODE_ENTRIES, MemNodes, Node, NodeSource};
use cretula::rand::SplitMix64;
use cretula::record::{Field, Record};
use cretula::{Hash, Result};

fn random_hash(rng: &mut SplitMix64) -> Hash {
    let mut h = [0u8; 32];
    for chunk in h.chunks_mut(8) {
        chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
    }
    Hash(h)
}

fn shuffle<T>(rng: &mut SplitMix64, v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let j = rng.next_below(i as u64 + 1) as usize;
        v.swap(i, j);
    }
}

/// Independent builder: chunk each height in one pass, straight from the
/// rule in the design, with no reuse.
fn reference_root(entries: &[(Vec<u8>, Hash)]) -> Hash {
    if entries.is_empty() {
        return prolly::empty_root();
    }
    let mut row: Vec<(Vec<u8>, Hash)> = entries.to_vec();
    let mut height: u8 = 0;
    loop {
        let mut chunks: Vec<Vec<(Vec<u8>, Hash)>> = Vec::new();
        let mut cur = Vec::new();
        for e in row {
            let natural = level(&e.0) > height;
            cur.push(e);
            if natural || cur.len() == MAX_NODE_ENTRIES {
                chunks.push(std::mem::take(&mut cur));
            }
        }
        if !cur.is_empty() {
            chunks.push(cur);
        }
        let next: Vec<(Vec<u8>, Hash)> = chunks
            .into_iter()
            .map(|c| {
                let key = c.last().expect("chunk").0.clone();
                let bytes = Node { height, entries: c }.encode().expect("encode");
                (key, node_hash(&bytes))
            })
            .collect();
        if next.len() == 1 {
            return next[0].1;
        }
        row = next;
        height += 1;
    }
}

fn apply(store: &mut MemNodes, root: &Hash, edits: &BTreeMap<Vec<u8>, Option<Hash>>) -> Hash {
    let up = prolly::apply(store, root, edits).expect("apply");
    store.insert(&up);
    up.root
}

fn all_entries(src: &dyn NodeSource, root: &Hash) -> Vec<(Vec<u8>, Hash)> {
    let mut out = Vec::new();
    prolly::scan(src, root, None, &mut |k, h| {
        out.push((k.to_vec(), *h));
        ControlFlow::Continue(())
    })
    .expect("scan");
    out
}

/// 3,000 record versions written in 50 random orders, in random batches,
/// with temporary keys and temporary values added and taken back on the
/// way: every order ends at the same root, equal to the reference.
#[test]
fn fifty_write_orders_same_root() {
    let mut rng = SplitMix64::new(0xE2A);
    let mut finals: Vec<(Vec<u8>, Hash)> = (0..3000)
        .map(|i| {
            let id = format!("stall.snag:x{:08x}", rng.next_u64() as u32);
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let mut r = Record::new("stall", &id);
            r.fields.push(Field {
                name: "weight".into(),
                nonce,
                value: Value::Int(i),
            });
            r.fields.push(Field {
                name: "body".into(),
                nonce,
                value: Value::Str(format!("text {i}")),
            });
            (id.into_bytes(), r.hash().expect("hash"))
        })
        .collect();
    finals.sort();
    finals.dedup_by(|a, b| a.0 == b.0);
    let expected = reference_root(&finals);

    let mut roots = BTreeSet::new();
    for seed in 0..50u64 {
        let mut rng = SplitMix64::new(seed);
        let mut order = finals.clone();
        shuffle(&mut rng, &mut order);
        let mut store = MemNodes::new();
        let mut root = prolly::empty_root();
        let mut temps: Vec<Vec<u8>> = Vec::new();
        let mut dirty: BTreeMap<Vec<u8>, Hash> = BTreeMap::new();
        let mut i = 0;
        while i < order.len() {
            let n = 1 + rng.next_below(200) as usize;
            let mut edits = BTreeMap::new();
            for (k, h) in &order[i..(i + n).min(order.len())] {
                if rng.next_below(10) == 0 {
                    edits.insert(k.clone(), Some(random_hash(&mut rng)));
                    dirty.insert(k.clone(), *h);
                } else {
                    edits.insert(k.clone(), Some(*h));
                }
            }
            i += n;
            for _ in 0..rng.next_below(5) {
                let t = format!("tmp:{}", rng.next_below(10_000)).into_bytes();
                edits.insert(t.clone(), Some(random_hash(&mut rng)));
                temps.push(t);
            }
            if rng.next_below(3) == 0 && !temps.is_empty() {
                let t = temps.swap_remove(rng.next_below(temps.len() as u64) as usize);
                if !temps.contains(&t) {
                    edits.insert(t, None);
                }
            }
            if rng.next_below(3) == 0
                && let Some((k, h)) = dirty.pop_first()
            {
                edits.insert(k, Some(h));
            }
            root = apply(&mut store, &root, &edits);
        }
        let mut edits: BTreeMap<Vec<u8>, Option<Hash>> = temps.into_iter().map(|t| (t, None)).collect();
        for (k, h) in dirty {
            edits.insert(k, Some(h));
        }
        root = apply(&mut store, &root, &edits);
        assert_eq!(all_entries(&store, &root), finals, "seed {seed}");
        assert_eq!(root, expected, "seed {seed}");
        roots.insert(root);
    }
    assert_eq!(roots.len(), 1);
    let built = prolly::build(&finals).expect("build");
    assert_eq!(built.root, expected);
}

/// 100,000 random puts and deletes in random batches against a `BTreeMap`.
#[test]
fn random_ops_match_btreemap() {
    let mut rng = SplitMix64::new(42);
    let mut model: BTreeMap<Vec<u8>, Hash> = BTreeMap::new();
    let mut store = MemNodes::new();
    let mut root = prolly::empty_root();
    let mut done = 0u32;
    let mut batch = 0u32;
    while done < 100_000 {
        let n = 1 + rng.next_below(2000) as u32;
        let mut edits = BTreeMap::new();
        for _ in 0..n {
            let key = format!("k{:06}", rng.next_below(60_000)).into_bytes();
            if rng.next_below(5) < 3 {
                let h = random_hash(&mut rng);
                edits.insert(key.clone(), Some(h));
                model.insert(key, h);
            } else {
                edits.insert(key.clone(), None);
                model.remove(&key);
            }
        }
        done += n;
        batch += 1;
        root = apply(&mut store, &root, &edits);
        let want: Vec<(Vec<u8>, Hash)> = model.iter().map(|(k, h)| (k.clone(), *h)).collect();
        assert_eq!(all_entries(&store, &root), want, "batch {batch}");
        for _ in 0..50 {
            let key = format!("k{:06}", rng.next_below(60_000)).into_bytes();
            assert_eq!(prolly::get(&store, &root, &key).expect("get"), model.get(&key).copied());
        }
        let start = format!("k{:06}", rng.next_below(60_000)).into_bytes();
        let mut got = Vec::new();
        prolly::scan(&store, &root, Some(&start), &mut |k, _| {
            got.push(k.to_vec());
            if got.len() == 25 { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
        })
        .expect("scan");
        let want_keys: Vec<Vec<u8>> = model.range(start..).take(25).map(|(k, _)| k.clone()).collect();
        assert_eq!(got, want_keys);
        if batch.is_multiple_of(10) {
            assert_eq!(root, reference_root(&want), "batch {batch}");
        }
    }
    let want: Vec<(Vec<u8>, Hash)> = model.iter().map(|(k, h)| (k.clone(), *h)).collect();
    assert_eq!(root, reference_root(&want));
    // Deleting everything gives the empty tree.
    let edits = model.keys().map(|k| (k.clone(), None)).collect();
    assert_eq!(apply(&mut store, &root, &edits), prolly::empty_root());
}

struct Counting<'a> {
    inner: &'a MemNodes,
    reads: Cell<usize>,
}

impl NodeSource for Counting<'_> {
    fn node(&self, h: &Hash) -> Result<Cow<'_, [u8]>> {
        self.reads.set(self.reads.get() + 1);
        self.inner.node(h)
    }
}

/// One put or delete in a 100,000-entry tree reads and creates O(height)
/// nodes.
#[test]
fn single_edit_touches_log_n_nodes() {
    let mut rng = SplitMix64::new(9);
    let entries: Vec<(Vec<u8>, Hash)> = (0..100_000)
        .map(|i| (format!("rec:{i:07}").into_bytes(), random_hash(&mut rng)))
        .collect();
    let t = std::time::Instant::now();
    let built = prolly::build(&entries).expect("build");
    println!("build of 100,000 entries: {:?}", t.elapsed());
    let mut store = MemNodes::new();
    store.insert(&built);
    let mut root = built.root;
    let height = usize::from(Node::decode(&store.node(&root).expect("root")).expect("decode").height);
    assert!((2..=5).contains(&height), "height {height}");
    let bound = 2 * (height + 1) + 2;
    let (mut total_new, mut total_reads, mut worst) = (0usize, 0usize, 0usize);
    let edits_n = 500;
    for i in 0..edits_n {
        let key = match i % 3 {
            0 => format!("rec:{:07}", rng.next_below(100_000)),
            1 => format!("rec:{:07}x", rng.next_below(100_000)),
            _ => format!("rec:{:07}", rng.next_below(100_000)),
        }
        .into_bytes();
        let value = if i % 3 == 2 { None } else { Some(random_hash(&mut rng)) };
        let edits = BTreeMap::from([(key, value)]);
        let counting = Counting {
            inner: &store,
            reads: Cell::new(0),
        };
        let up = prolly::apply(&counting, &root, &edits).expect("apply");
        let reads = counting.reads.get();
        let fresh: BTreeSet<Hash> = up.nodes.iter().map(|(h, _)| *h).filter(|h| !store.contains(h)).collect();
        assert!(fresh.len() <= bound, "edit {i}: {} new nodes, height {height}", fresh.len());
        assert!(reads <= bound + 2, "edit {i}: {reads} reads, height {height}");
        worst = worst.max(fresh.len());
        total_new += fresh.len();
        total_reads += reads;
        store.insert(&up);
        root = up.root;
    }
    let avg = total_new as f64 / f64::from(edits_n);
    let avg_reads = total_reads as f64 / f64::from(edits_n);
    println!("height {height}: new nodes per edit avg {avg:.2} worst {worst}; reads avg {avg_reads:.2}");
    assert!(avg <= (height + 2) as f64, "average {avg}");
    let final_entries = all_entries(&store, &root);
    assert_eq!(root, reference_root(&final_entries));
}

#[test]
fn small_trees_and_edges() {
    let mut store = MemNodes::new();
    let empty = prolly::empty_root();
    assert_eq!(prolly::get(&store, &empty, b"a").expect("get"), None);
    assert!(all_entries(&store, &empty).is_empty());
    assert_eq!(prolly::build(&[]).expect("build").root, empty);
    let h = Hash([7; 32]);
    let one = apply(&mut store, &empty, &BTreeMap::from([(b"a".to_vec(), Some(h))]));
    assert_eq!(prolly::get(&store, &one, b"a").expect("get"), Some(h));
    assert_eq!(one, reference_root(&[(b"a".to_vec(), h)]));
    let gone = apply(&mut store, &one, &BTreeMap::from([(b"a".to_vec(), None), (b"zz".to_vec(), None)]));
    assert_eq!(gone, empty);
    // Unsorted, empty, and oversized keys are refused.
    assert!(prolly::build(&[(b"b".to_vec(), h), (b"a".to_vec(), h)]).is_err());
    assert!(prolly::apply(&store, &empty, &BTreeMap::from([(Vec::new(), Some(h))])).is_err());
    assert!(prolly::apply(&store, &empty, &BTreeMap::from([(vec![1; 1025], Some(h))])).is_err());
    // Runs with no natural cut are cut at 512 entries.
    let mut rng = SplitMix64::new(3);
    let mut low: Vec<(Vec<u8>, Hash)> = Vec::new();
    let mut n = 0u32;
    while low.len() < 1500 {
        let k = format!("low{n:08}").into_bytes();
        n += 1;
        if level(&k) == 0 {
            low.push((k, random_hash(&mut rng)));
        }
    }
    let built = prolly::build(&low).expect("build");
    assert_eq!(built.root, reference_root(&low));
    let mut s2 = MemNodes::new();
    s2.insert(&built);
    let leaves: Vec<Node> = built
        .nodes
        .iter()
        .map(|(_, b)| Node::decode(b).expect("decode"))
        .filter(|n| n.height == 0)
        .collect();
    assert_eq!(leaves.iter().map(|n| n.entries.len()).max(), Some(MAX_NODE_ENTRIES));
    // Editing inside a forced run re-chunks to the reference.
    let mut edits = BTreeMap::new();
    edits.insert(low[3].0.clone(), None);
    edits.insert(low[700].0.clone(), None);
    let root = apply(&mut s2, &built.root, &edits);
    let mut rest = low.clone();
    rest.remove(700);
    rest.remove(3);
    assert_eq!(root, reference_root(&rest));
}

fn low_level_keys(n: usize, prefix: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u32;
    while out.len() < n {
        let k = format!("{prefix}{i:08}").into_bytes();
        i += 1;
        if level(&k) == 0 {
            out.push(k);
        }
    }
    out
}

/// A run of 6,000 keys with no natural cut: inserting or deleting at its
/// head shifts every forced boundary, so the edit rewrites about one leaf
/// per 512 entries of the run. Incremental and batch builds agree.
#[test]
fn long_run_head_edits_match_batch_build() {
    let mut rng = SplitMix64::new(31);
    let keys = low_level_keys(6001, "run");
    let entries: Vec<(Vec<u8>, Hash)> = keys[1..].iter().map(|k| (k.clone(), random_hash(&mut rng))).collect();
    let built = prolly::build(&entries).expect("build");
    assert_eq!(built.root, reference_root(&entries));
    let mut store = MemNodes::new();
    store.insert(&built);

    // Insert before the head of the run.
    let head = (keys[0].clone(), random_hash(&mut rng));
    let up = prolly::apply(&store, &built.root, &BTreeMap::from([(head.0.clone(), Some(head.1))])).expect("apply");
    let mut with_head = vec![head.clone()];
    with_head.extend(entries.iter().cloned());
    assert_eq!(up.root, prolly::build(&with_head).expect("build").root);
    assert_eq!(up.root, reference_root(&with_head));
    let fresh = up.nodes.iter().filter(|(h, _)| !store.contains(h)).count();
    let leaves_in_run = entries.len().div_ceil(MAX_NODE_ENTRIES);
    println!("head insert in a {}-entry run: {fresh} new nodes", entries.len());
    assert!(fresh >= leaves_in_run, "every forced leaf shifts: {fresh} < {leaves_in_run}");
    store.insert(&up);

    // Delete the head again: back to the first root.
    let back = prolly::apply(&store, &up.root, &BTreeMap::from([(head.0.clone(), None)])).expect("apply");
    assert_eq!(back.root, built.root);

    // Delete inside the run and in the middle of a forced leaf.
    let mut edits = BTreeMap::new();
    for i in [0usize, 700, 2500, 5998] {
        edits.insert(entries[i].0.clone(), None);
    }
    let up = prolly::apply(&store, &built.root, &edits).expect("apply");
    let rest: Vec<(Vec<u8>, Hash)> = entries.iter().filter(|e| !edits.contains_key(&e.0)).cloned().collect();
    assert_eq!(up.root, prolly::build(&rest).expect("build").root);
    assert_eq!(up.root, reference_root(&rest));
}

#[test]
fn node_decoding_is_strict() {
    let h0 = Hash([1; 32]);
    assert!(Node { height: 1, entries: vec![] }.encode().is_err(), "inner node with no entries");
    assert!(Node { height: 65, entries: vec![(b"a".to_vec(), h0)] }.encode().is_err());
    assert!(Node::decode(&[65, 0, 1, b'a']).is_err());
    assert_eq!(Node { height: 0, entries: vec![] }.encode().expect("empty leaf"), vec![0]);
    let h = Hash([1; 32]);
    let node = Node {
        height: 1,
        entries: vec![(b"abc".to_vec(), h), (b"abd".to_vec(), h), (b"b".to_vec(), h)],
    };
    let bytes = node.encode().expect("encode");
    assert_eq!(Node::decode(&bytes).expect("decode"), node);
    assert!(Node { height: 0, entries: vec![(b"b".to_vec(), h), (b"a".to_vec(), h)] }.encode().is_err());
    // A non-maximal shared prefix is not canonical.
    let mut bad = vec![0u8, 0, 2, b'a', b'b'];
    bad.extend_from_slice(&h.0);
    bad.extend_from_slice(&[0, 2, b'a', b'c']);
    bad.extend_from_slice(&h.0);
    assert!(Node::decode(&bad).is_err());
    assert!(Node::decode(&[1]).is_err(), "inner node with no entries");
    assert!(Node::decode(&[]).is_err());
    let mut rng = SplitMix64::new(5);
    for _ in 0..20_000 {
        let mut b = bytes.clone();
        let i = rng.next_below(b.len() as u64) as usize;
        b[i] ^= 1 << rng.next_below(8);
        if rng.next_below(4) == 0 {
            b.truncate(i);
        }
        if let Ok(n) = Node::decode(&b) {
            assert_eq!(n.encode().expect("re-encode"), b);
        }
    }
}

#[test]
fn db_root_ignores_order_and_empty_tables() {
    let a = Hash([1; 32]);
    let b = Hash([2; 32]);
    let empty = prolly::empty_root();
    let r1 = db_root(&[("a", a), ("b", b)]).expect("db");
    assert_eq!(db_root(&[("b", b), ("a", a)]).expect("db"), r1);
    assert_eq!(db_root(&[("b", b), ("gone", empty), ("a", a)]).expect("db"), r1);
    assert_ne!(db_root(&[("a", b), ("b", a)]).expect("db"), r1);
    assert!(db_root(&[("a", a), ("a", b)]).is_err());
    assert!(db_root(&[("", a)]).is_err());
    assert!(db_root(&[("a\0b", a)]).is_err());
    assert!(db_root(&[(&"t".repeat(129), a)]).is_err());
    assert!(db_root(&[(&"t".repeat(128), a)]).is_ok());
    assert_eq!(hashing::FORMAT_VERSION, 1);
}
