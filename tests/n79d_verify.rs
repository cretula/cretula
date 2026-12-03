// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The publish check reuses what the trusted main parent already
//! checked wherever the trees still line up (a new largest key, a taller or
//! shorter tree, an insert inside a leaf), so a step reads back about what
//! it changed; it still refuses every tree it refused before; and
//! `write_step` runs it once.

#![cfg(feature = "store")]

mod headers;

use std::cell::Cell;
use std::collections::BTreeMap;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, level, write_nodes};
use cretula::history;
use cretula::prolly::{self, Node};
use cretula::record::{Field, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, ReadStore, BackendRead, BackendTxn, Durability, Head, KeyRange, Kv, LocalState, Obj, ObjKind, ScanStep, SpaceBudget,
    StepId, StepRecord, WriteClass,
};

const TABLE: &str = "alpha";

fn backend() -> MemBackend {
    MemBackend::new(history::engine_config([7; 16], Hash::ZERO)).expect("backend")
}

fn begin(b: &mut MemBackend) -> Box<dyn BackendTxn + '_> {
    b.begin(WriteClass::Normal, SpaceBudget::new(256 << 20)).expect("begin")
}

fn code<T>(r: cretula::Result<T>) -> Result<(), &'static str> {
    r.map(|_| ()).map_err(|e| e.code())
}

fn rec(id: &str, text: &str) -> Record {
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&sha256(format!("{TABLE}/{id}/{text}").as_bytes())[..16]);
    Record {
        table: TABLE.into(),
        id: id.into(),
        fields: vec![Field {
            name: "text".into(),
            nonce,
            value: Value::Str(text.into()),
        }],
    }
}

fn put(txn: &mut dyn BackendTxn, r: &Record) -> Hash {
    txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put")
}

/// Counts the records and nodes read through it.
struct Counting<'a> {
    inner: &'a dyn BackendRead,
    records: Cell<usize>,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a dyn BackendRead) -> Self {
        Self {
            inner,
            records: Cell::new(0),
        }
    }
}

impl BackendRead for Counting<'_> {
    fn head(&self) -> Head {
        self.inner.head()
    }
    fn local(&self) -> &LocalState {
        self.inner.local()
    }
    fn local_hash(&self) -> cretula::Result<Hash> {
        self.inner.local_hash()
    }
    fn object(&self, h: &Hash) -> cretula::Result<Option<Obj<'_>>> {
        let o = self.inner.object(h)?;
        if o.as_ref().is_some_and(|o| o.kind == ObjKind::RECORD) {
            self.records.set(self.records.get() + 1);
        }
        Ok(o)
    }
    fn kv_get(&self, space: Kv, key: &[u8]) -> cretula::Result<Option<Vec<u8>>> {
        self.inner.kv_get(space, key)
    }
    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> cretula::Result<()> {
        self.inner.kv_scan(space, range, f)
    }
    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> cretula::Result<()> {
        self.inner.log_scan(from, f)
    }
}

/// A commit on the head whose `alpha` table has root `root`, with the
/// session header stored.
fn commit_of(txn: &mut dyn BackendTxn, root: Hash, time_ms: i64) -> Commit {
    let hdr = headers::header_record("s");
    let hh = put(txn, &hdr);
    let up = prolly::build(&[(hdr.id.as_bytes().to_vec(), hh)]).expect("sessions");
    write_nodes(txn, &up.nodes).expect("nodes");
    let db_root = commit::write_db(txn, &[(TABLE, root), (commit::SESSIONS_TABLE, up.root)]).expect("db");
    let head = txn.head();
    Commit {
        parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
        db_root,
        level_roots: Vec::new(),
        time_ms,
        session: headers::session_id("s"),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    }
}

/// A published parent holding `ids`; returns its `alpha` root.
fn parent(b: &mut MemBackend, ids: &[String]) -> Hash {
    let mut txn = begin(b);
    let mut entries: Vec<(Vec<u8>, Hash)> = ids.iter().map(|id| (id.clone().into_bytes(), put(&mut *txn, &rec(id, "p")))).collect();
    entries.sort();
    let up = prolly::build(&entries).expect("build");
    write_nodes(&mut *txn, &up.nodes).expect("nodes");
    let c = commit_of(&mut *txn, up.root, 1_000);
    history::write_step(&mut *txn, &c).expect("publish parent");
    let hd = txn.head();
    txn.commit(hd, Durability::Full).expect("commit");
    up.root
}

fn height(r: &dyn BackendRead, root: &Hash) -> u8 {
    Node::decode(&r.object(root).expect("read").expect("node").bytes).expect("node").height
}

/// Applies `edits` (`None` deletes) to the parent's tree in a new
/// transaction and returns the records the trusted check of the child
/// reads beyond what it reads for an unchanged tree (the session header),
/// and the child's tree height against the parent's.
fn child_reads(b: &mut MemBackend, root: Hash, edits: &[(&str, Option<&Record>)]) -> (usize, u8, u8) {
    let mut txn = begin(b);
    let same = commit_of(&mut *txn, root, 2_000);
    let floor = Counting::new(&*txn);
    commit::verify_commit(&floor, &same, true).expect("unchanged tree");
    let floor = floor.records.get();
    let mut e = BTreeMap::new();
    for (k, r) in edits {
        e.insert(k.as_bytes().to_vec(), r.map(|r| put(&mut *txn, r)));
    }
    let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
    write_nodes(&mut *txn, &up.nodes).expect("nodes");
    let c = commit_of(&mut *txn, up.root, 2_000);
    let cnt = Counting::new(&*txn);
    commit::verify_commit(&cnt, &c, true).expect("child checks");
    let reads = cnt.records.get() - floor;
    // The full check reads every record: the count above is not a miss.
    let full = Counting::new(&*txn);
    commit::verify_commit(&full, &c, false).expect("full check");
    assert!(full.records.get() >= edits.len(), "the full check reads the records");
    (reads, height(&*txn, &root), height(&*txn, &up.root))
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("k{i:05}")).collect()
}

/// The first key `prefix{j}` whose level passes `want`.
fn key_where(prefix: &str, want: impl Fn(u8) -> bool) -> String {
    (0..).map(|j| format!("{prefix}{j}")).find(|k| want(level(k.as_bytes()))).expect("key")
}

#[test]
fn a_new_largest_key_reads_only_itself() {
    let mut b = backend();
    let ids = ids(3000);
    let root = parent(&mut b, &ids);
    let last = key_where("z", |l| l == 0);
    let r = rec(&last, "new");
    let (reads, h0, h1) = child_reads(&mut b, root, &[(&last, Some(&r))]);
    assert!(h0 >= 2 && h1 == h0, "a tree of several levels: {h0} -> {h1}");
    assert_eq!(reads, 1, "only the new record is read back");
}

#[test]
fn an_insert_inside_a_leaf_reads_only_itself() {
    let mut b = backend();
    let ids = ids(3000);
    let root = parent(&mut b, &ids);
    // A level-0 key right after the first key of a leaf with many entries
    // after it, so every later entry of that leaf moves.
    let start = ids
        .windows(12)
        .position(|w| w[..11].iter().all(|k| level(k.as_bytes()) == 0))
        .expect("a long leaf");
    let k = key_where(&format!("{}-", ids[start]), |l| l == 0);
    let r = rec(&k, "new");
    let (reads, _, _) = child_reads(&mut b, root, &[(&k, Some(&r))]);
    assert_eq!(reads, 1, "neighbours that only moved are not read again");
}

#[test]
fn a_taller_tree_reads_only_what_changed() {
    let mut b = backend();
    let ids = ids(3000);
    let root = parent(&mut b, &ids);
    let h0 = height(&*b.snapshot().expect("snap"), &root);
    // A key above the root's height, early in the key order: the new root
    // is one level up and the old root's subtrees sit under it.
    let k = key_where(&format!("{}-", ids[5]), |l| l > h0);
    let r = rec(&k, "new");
    let (reads, h0, h1) = child_reads(&mut b, root, &[(&k, Some(&r))]);
    assert_eq!(h1, h0 + 1, "the tree grew");
    assert_eq!(reads, 1, "the old tree is still trusted under the new root");
}

#[test]
fn a_shorter_tree_reads_nothing_again() {
    let mut b = backend();
    let mut ids = ids(1200);
    let snap_root = parent(&mut b, &ids);
    let h0 = height(&*b.snapshot().expect("snap"), &snap_root);
    // Delete every key that cuts at the root's children: the tree loses a
    // level.
    let tall: Vec<String> = ids.iter().filter(|k| level(k.as_bytes()) >= h0).cloned().collect();
    assert!(!tall.is_empty());
    let edits: Vec<(&str, Option<&Record>)> = tall.iter().map(|k| (k.as_str(), None)).collect();
    let (reads, h0, h1) = child_reads(&mut b, snap_root, &edits);
    ids.retain(|k| !tall.contains(k));
    assert!(h1 < h0, "the tree shrank: {h0} -> {h1}");
    assert!(ids.len() > 1000);
    assert_eq!(reads, 0, "merged nodes still line up with the trusted ones");
}

/// Keys `(x, y, z)` ascending with levels 0, 1, 0: leaves `[x, y]`, `[z]`
/// under one root of height 1.
fn two_leaf_keys() -> (String, String, String) {
    let mut found: Vec<String> = Vec::new();
    let mut i = 0;
    while found.len() < 3 {
        let k = format!("r{i:05}");
        i += 1;
        let want = if found.len() == 1 { 1 } else { 0 };
        if level(k.as_bytes()) == want {
            found.push(k);
        }
    }
    (found[0].clone(), found[1].clone(), found[2].clone())
}

fn node(txn: &mut dyn BackendTxn, height: u8, entries: &[(&str, Hash)]) -> Hash {
    let n = Node {
        height,
        entries: entries.iter().map(|(k, h)| (k.as_bytes().to_vec(), *h)).collect(),
    };
    txn.put_object(ObjKind::NODE, &n.encode().expect("node")).expect("put node")
}

/// What trust may skip it still may not accept: a bad record past the old
/// end, a trusted leaf entry or a trusted old root moved below its lower
/// bound, and an old rightmost leaf that no longer ends at a cut.
#[test]
fn trusted_parts_in_a_wrong_place_are_still_refused() {
    let mut b = backend();
    let (x, y, z) = two_leaf_keys();
    let root = parent(&mut b, &[x.clone(), y.clone(), z.clone()]);
    let mut txn = begin(&mut b);
    let (rx, ry, rz) = (put(&mut *txn, &rec(&x, "p")), put(&mut *txn, &rec(&y, "p")), put(&mut *txn, &rec(&z, "p")));
    let leaf_xy = node(&mut *txn, 0, &[(&x, rx), (&y, ry)]);
    let leaf_z = node(&mut *txn, 0, &[(&z, rz)]);
    assert_eq!(node(&mut *txn, 1, &[(&y, leaf_xy), (&z, leaf_z)]), root, "hand-made parent tree");
    let try_tree = |txn: &mut dyn BackendTxn, root: Hash| {
        let c = commit_of(txn, root, 2_000);
        code(commit::verify_commit(&*txn, &c, true))
    };
    assert_eq!(try_tree(&mut *txn, root), Ok(()), "the parent's own tree");
    // A record of another id under a new largest key.
    let last = key_where("z", |l| l == 0);
    let wrong = put(&mut *txn, &rec("other", "p"));
    let leaf_z_last = node(&mut *txn, 0, &[(&z, rz), (&last, wrong)]);
    let bad_last = node(&mut *txn, 1, &[(&y, leaf_xy), (&last, leaf_z_last)]);
    assert_eq!(try_tree(&mut *txn, bad_last), Err("Invalid"), "new largest key names another id");
    // Trusted leaf entry x, now in a leaf whose lower bound is y.
    let leaf_xz = node(&mut *txn, 0, &[(&x, rx), (&z, rz)]);
    let x_below = node(&mut *txn, 1, &[(&y, leaf_xy), (&z, leaf_xz)]);
    assert_eq!(try_tree(&mut *txn, x_below), Err("Invalid"), "a trusted leaf entry below its lower bound");
    // The old root, whole, under a taller root: fine after a child that
    // ends below x, refused after one that ends above x.
    let taller = |txn: &mut dyn BackendTxn, w: &str| {
        let rw = put(txn, &rec(w, "p"));
        let leaf_w = node(txn, 0, &[(w, rw)]);
        let mid_w = node(txn, 1, &[(w, leaf_w)]);
        node(txn, 2, &[(w, mid_w), (&z, root)])
    };
    let w0 = key_where("q", |l| l == 2);
    let old_root_after = taller(&mut *txn, &w0);
    assert_eq!(try_tree(&mut *txn, old_root_after), Ok(()), "the trusted old root under a taller root");
    let w = key_where(&format!("{x}-"), |l| l == 2);
    let old_root_below = taller(&mut *txn, &w);
    assert_eq!(try_tree(&mut *txn, old_root_below), Err("Invalid"), "the trusted old root below its lower bound");
    // The old rightmost leaf [z] followed by another leaf: z does not cut.
    let v = key_where("zz", |l| l == 0);
    let rv = put(&mut *txn, &rec(&v, "p"));
    let leaf_v = node(&mut *txn, 0, &[(&v, rv)]);
    let z_not_cut = node(&mut *txn, 1, &[(&y, leaf_xy), (&z, leaf_z), (&v, leaf_v)]);
    assert_eq!(try_tree(&mut *txn, z_not_cut), Err("Invalid"), "the old rightmost leaf no longer ends at a cut");
    // The same trees without trust are refused too, and the parent's
    // passes.
    for (t, want) in [
        (root, Ok(())),
        (old_root_after, Ok(())),
        (bad_last, Err("Invalid")),
        (x_below, Err("Invalid")),
        (old_root_below, Err("Invalid")),
    ] {
        let c = commit_of(&mut *txn, t, 2_000);
        assert_eq!(code(commit::verify_commit(&*txn, &c, false)), want);
    }
}

/// `write_step` refuses what `write_commit` and `publish_step` refuse, and
/// publishes the same head.
#[test]
fn write_step_checks_once_and_steps() {
    let mut a = backend();
    let mut b = backend();
    let ids = ids(40);
    let ra = parent(&mut a, &ids);
    let rb = parent(&mut b, &ids);
    assert_eq!(ra, rb);
    // A bad tree: a leaf naming a record of another id.
    {
        let mut txn = begin(&mut a);
        let wrong = put(&mut *txn, &rec("other", "p"));
        let mut e = BTreeMap::new();
        e.insert(b"k00003".to_vec(), Some(wrong));
        let up = prolly::apply(&StoreNodes(&*txn), &ra, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        let c = commit_of(&mut *txn, up.root, 2_000);
        let before = txn.head();
        assert_eq!(code(history::write_step(&mut *txn, &c)), Err("Invalid"), "bad tree");
        assert!(txn.head().same_commit(&before), "nothing stepped");
        // A main parent that is not the head.
        let side = Commit {
            parents: vec![Hash([9; 32])],
            ..commit_of(&mut *txn, ra, 2_000)
        };
        let msg = history::write_step(&mut *txn, &side).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(msg.contains("main parent must be the current head"), "{msg}");
    }
    let step = |be: &mut MemBackend, one: bool| -> Head {
        let mut txn = begin(be);
        let r = put(&mut *txn, &rec("k00007", "new"));
        let mut e = BTreeMap::new();
        e.insert(b"k00007".to_vec(), Some(r));
        let up = prolly::apply(&StoreNodes(&*txn), &ra, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        let c = commit_of(&mut *txn, up.root, 2_000);
        let hd = if one {
            history::write_step(&mut *txn, &c).expect("write_step").0
        } else {
            let hd = commit::write_commit(&mut *txn, &c).expect("write");
            history::step(&mut *txn, hd).expect("step");
            hd
        };
        assert!(txn.head().same_commit(&hd), "stepped");
        let h = txn.head();
        txn.commit(h, Durability::Full).expect("commit").head
    };
    let ha = step(&mut a, true);
    let hb = step(&mut b, false);
    assert!(ha.same_commit(&hb), "the same head either way");
    let (sa, sb) = (a.snapshot().expect("a"), b.snapshot().expect("b"));
    let rows = |s: &dyn BackendRead| {
        let mut out = Vec::new();
        s.kv_scan(Kv::History, KeyRange::all(), &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
            ScanStep::Continue
        })
        .expect("scan");
        out
    };
    assert_eq!(rows(&*sa), rows(&*sb), "history rows synced the same");
    assert!(!rows(&*sa).is_empty());
}
