// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Off-chain acceptance on rebuild and index edge cases.
//!
//! Rebuild acceptance: `requires_accept` is `Some(not_moved.len())` when a
//! checkpoint or a tag sits off the old main chain, even though nothing was
//! erased. A missing or wrong acceptance is `Stale(Unaccepted)` and leaves the
//! file alone; the matching count publishes and still does not move them.
//!
//! Index edge cases: a short SimHash column is `Corrupt` (`column row count`);
//! a table with a root and no spec is an empty `BruteForce` answer; a range
//! that starts on the second block, on its first id or inside it, still
//! returns those rows.

#![cfg(feature = "store")]

mod replay_common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::error::{Error, Result};
use cretula::hashing::write_nodes;
use cretula::index::dups::{self, FpClass, Near, NearAnswer, NearDups};
use cretula::index::maint::{self as ix, Coverage, IndexConfig, SegInfo};
use cretula::index::plan::Path as QueryPath;
use cretula::index::{BLOCK_ROWS, Segment};
use cretula::query::exec::{self, Context, NoProviders, ReplayHolds};
use cretula::query::{Failure, FieldType, FixedSpecs, IndexSpec, fingerprint_record};
use cretula::rebuild::{
    self, Confirmation, Progress, RebuildOptions, RebuildOutcome, RefResolver, Rebuilt, StaleReason, Tracked,
};
use cretula::record::Record;
use cretula::replay::{self, Options};
use cretula::session::{Session, SessionKind};
use cretula::storage::log::LogBackend;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{Backend, ReadStore, BackendConfig, BackendRead, Durability, KeyRange, Kv, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::{history, prolly};

use replay_common::{Fake, T0, at, edit, edits, header, header_file, hex, rec};

const NAME: &str = "store";
const TABLE: &str = "docs";

fn cfg() -> BackendConfig {
    replay::engine_config([7; 16], Hash::ZERO)
}

fn dir() -> &'static Path {
    Path::new("/s")
}

fn vlog_path() -> PathBuf {
    dir().join(format!("{NAME}.vlog"))
}

fn note(id: &str, v: &str) -> Record {
    rec("note", id, &[("text", v)])
}

/// Four commits, each with its own session header.
fn history() -> (Fake, Vec<Vec<u8>>) {
    let mut g = Fake::new(20);
    let mut chain: Vec<Vec<u8>> = Vec::new();
    for i in 0..4i64 {
        let h = header(&format!("h{i}"), &[("note", "x")], &[]);
        let c = g.child(
            chain.last().map(Vec::as_slice),
            T0 + 10 * i,
            &edits(&[edit(at("note", "x", &[note("x", &i.to_string())])), edit(header_file(&h))]),
        );
        chain.push(c);
    }
    (g, chain)
}

fn old_store<V: Vfs + Clone>(vfs: &V, g: &mut Fake, upto: &[u8], o: &Options<'_>) {
    let mut b = LogBackend::create(vfs.clone(), dir(), NAME, cfg()).expect("create");
    replay::load_git(&mut b, g, &hex(upto), o).expect("old store");
}

fn main_of<V: Vfs + Clone>(vfs: &V) -> Option<Hash> {
    let b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open");
    b.snapshot().expect("snap").local().refs.get("main").copied()
}

fn preview(file: &[u8], g: &mut Fake, rev: &str, ro: &RebuildOptions<'_>) -> Box<Rebuilt> {
    let copy = MemVfs::new();
    let f = copy.open(&vlog_path(), OpenMode::CreateNew).expect("copy");
    f.write_at(file, 0).expect("write");
    drop(f);
    let t = rebuild::rebuild_tracked(&copy, dir(), NAME, &cfg(), g, rev, ro);
    match t.result {
        Ok(RebuildOutcome::Published(r)) if t.progress.published() => r,
        other => panic!("preview did not publish: {other:?} progress {:?}", t.progress),
    }
}

/// Git references as the apply reads them again.
#[derive(Clone, Default)]
struct Refs {
    map: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
}

impl Refs {
    fn with(name: &str, oid: &[u8]) -> Refs {
        let r = Refs::default();
        r.set(name, oid);
        r.set(&hex(oid), oid);
        r
    }

    fn set(&self, name: &str, oid: &[u8]) {
        self.map.borrow_mut().insert(name.to_owned(), oid.to_vec());
    }
}

impl RefResolver for Refs {
    fn names_now(&mut self, rev: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.map.borrow().get(rev).cloned())
    }
}

fn apply(vfs: &MemVfs, g: &mut Fake, oid: &[u8], ro: &RebuildOptions<'_>, base: Hash, plan: Hash, refs: &mut Refs) -> Tracked {
    let mut c = Confirmation { base, plan, refs };
    rebuild::rebuild_apply(vfs, dir(), NAME, &cfg(), g, &hex(oid), ro, &mut c)
}

fn kept(vfs: &MemVfs) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    vfs.paths()
        .into_iter()
        .filter(|p| !p.to_string_lossy().ends_with(".vidx"))
        .map(|p| (p.clone(), vfs.contents(&p)))
        .collect()
}

fn ro_main(o: Options<'static>) -> RebuildOptions<'static> {
    RebuildOptions {
        source_ref: Some("main"),
        unsealed: true,
        ..RebuildOptions::new(o)
    }
}

fn assert_stale(t: &Tracked, why: StaleReason) {
    assert!(matches!(t.result, Err(Error::Stale)), "not stale: {:?}", t.result);
    assert_eq!(
        t.progress,
        Progress {
            stale: Some(why),
            ..Progress::default()
        },
        "a stale apply did nothing else"
    );
}

/// Checkpoint the replayed tip, point `tag/side` at it, and park `main` on
/// its parent. The tip is then off the old main chain, so both the
/// checkpoint and the tag are `not_moved`.
fn park_tip_off_main(vfs: &MemVfs) -> (Hash, Hash) {
    let mut b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open");
    let tip = rebuild::record_checkpoint(&mut b).expect("checkpoint").commit;
    let parent = {
        let s = b.snapshot().expect("snap");
        commit::read_commit(&*s, &tip).expect("tip").parents.first().copied().expect("parent")
    };
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        let h = txn.head();
        assert_eq!(h.commit, tip, "the checkpoint keeps the tip commit");
        commit::set_ref(&mut *txn, "tag/side", tip).expect("tag");
        commit::set_ref(&mut *txn, "main", parent).expect("park main");
        txn.commit(h, Durability::Full).expect("commit");
    }
    let s = b.snapshot().expect("snap");
    let steps = rebuild::chain_steps(&*s).expect("chain");
    assert!(steps.iter().all(|c| c.commit != tip), "the tip left the main chain");
    assert!(rebuild::checkpoints(&*s).expect("cps").contains_key(&tip));
    assert_eq!(s.local().refs.get("main").copied(), Some(parent));
    assert_eq!(s.local().refs.get("tag/side").copied(), Some(tip));
    (tip, parent)
}

#[test]
fn not_moved_off_main_requires_acceptance() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[3], &Options::new(1));
    let (tip, parent) = park_tip_off_main(&vfs);
    let want = vec![
        format!("checkpoint {} (off the old main chain)", tip.to_hex()),
        "tag/side".to_owned(),
    ];
    let file = vfs.contents(&vlog_path()).expect("file");
    let p = preview(&file, &mut g, &hex(&chain[3]), &ro_main(Options::new(1)));
    assert_eq!(p.not_moved, want, "off-main checkpoint and tag/side");
    assert_eq!(p.requires_accept, Some(want.len()));
    assert_eq!(p.erased, 0, "acceptance comes from not_moved, not a rewrite");
    assert_eq!(p.checkpoints, 0, "an off-main checkpoint is not carried");
    for n in [None, Some(0usize), Some(1)] {
        let before = kept(&vfs);
        let asked = RebuildOptions {
            accept_not_moved: n,
            ..ro_main(Options::new(1))
        };
        let mut refs = Refs::with("main", &chain[3]);
        let t = apply(&vfs, &mut g, &chain[3], &asked, p.base, p.plan, &mut refs);
        assert_stale(&t, StaleReason::Unaccepted);
        assert_eq!(kept(&vfs), before, "accept {n:?} changed the store");
        assert_eq!(main_of(&vfs), Some(parent), "main stayed parked");
    }
    let asked = RebuildOptions {
        accept_not_moved: Some(want.len()),
        ..ro_main(Options::new(1))
    };
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &asked, p.base, p.plan, &mut refs);
    let Ok(RebuildOutcome::Published(r)) = t.result else {
        panic!("{:?}", t.result);
    };
    assert!(t.progress.published(), "{:?}", t.progress);
    assert!(!t.progress.rewrote_old, "nothing erased, so the old file is not rewritten");
    assert_eq!(r.not_moved, want);
    assert_eq!(r.requires_accept, Some(want.len()));
    assert_eq!(r.steps, chain.len(), "the whole Git chain was replayed");
    assert_eq!(main_of(&vfs), Some(tip), "the replayed tip is main again");
    let b = LogBackend::open(vfs, dir(), NAME, cfg()).expect("open");
    let s = b.snapshot().expect("snap");
    assert!(!s.local().refs.contains_key("tag/side"), "tag/side was not moved");
    assert!(rebuild::checkpoints(&*s).expect("cps").is_empty(), "the off-main checkpoint stayed behind");
}

fn row_id(i: usize) -> Vec<u8> {
    format!("r{i:06}").into_bytes()
}

fn doc(i: usize, nonce: &mut impl FnMut() -> cretula::Result<[u8; 16]>) -> Record {
    Record::from_values(TABLE, &format!("r{i:06}"), vec![("title".into(), Value::Str("alpha beta gamma".into()))], None, nonce)
        .expect("document")
}

fn indexed_store(rows: usize) -> (MemBackend, FixedSpecs, IndexConfig) {
    let spec = IndexSpec::new(&[("title", FieldType::Str)]).texts(&["title"]);
    let specs = FixedSpecs([(TABLE.to_owned(), spec)].into());
    let config = IndexConfig::new(Arc::new(specs.clone()), Arc::new(ReplayHolds));
    let mut backend = MemBackend::new(ix::with_index(history::engine_config([1; 16], Hash::ZERO), config.clone())).expect("backend");
    let mut txn = backend.begin(WriteClass::Normal, SpaceBudget::new(1 << 28)).expect("begin");
    let mut counter = 0u128;
    let mut nonce = || {
        counter += 1;
        Ok(counter.to_be_bytes())
    };
    let session = Session {
        actor: "tester".into(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "test:n57".into(),
        instruction_hash: Hash([2; 32]),
        tool: "test".into(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1,
    };
    let sid = session.id().expect("session id");
    let header = session.to_record(&mut nonce).expect("session header");
    let header = txn.put_object(ObjKind::RECORD, &header.encode().expect("encode header")).expect("put header");
    let sessions = prolly::build(&[(sid.to_hex().into_bytes(), header)]).expect("session tree");
    write_nodes(&mut *txn, &sessions.nodes).expect("write session tree");
    let entries: Vec<_> = (0..rows)
        .map(|i| {
            let bytes = doc(i, &mut nonce).encode().expect("encode document");
            let hash = txn.put_object(ObjKind::RECORD, &bytes).expect("put document");
            (row_id(i), hash)
        })
        .collect();
    let docs = prolly::build(&entries).expect("document tree");
    write_nodes(&mut *txn, &docs.nodes).expect("write document tree");
    let db_root = commit::write_db(&mut *txn, &[(commit::SESSIONS_TABLE, sessions.root), (TABLE, docs.root)]).expect("database root");
    let head = commit::write_commit(
        &mut *txn,
        &Commit {
            parents: Vec::new(),
            db_root,
            level_roots: Vec::new(),
            time_ms: 2,
            session: sid,
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        },
    )
    .expect("commit object");
    history::step(&mut *txn, head).expect("step");
    ix::finish(txn, head, Durability::Full, &config).expect("publish indexed commit");
    (backend, specs, config)
}

fn near(r: &dyn BackendRead, specs: &FixedSpecs, range: KeyRange<'_>) -> std::result::Result<NearAnswer, Failure> {
    let ctx = Context { specs, providers: &NoProviders };
    dups::near_dups(r, &ctx, TABLE, range, 3, 10)
}

#[test]
fn short_simhash_column_is_corrupt() {
    let (mut backend, specs, config) = indexed_store(2);
    {
        let snap = backend.snapshot().expect("snapshot");
        let answer = near(&*snap, &specs, KeyRange::all()).expect("intact SimHash column");
        assert_eq!(answer.path, QueryPath::Index);
        let Near::Dups(dups) = answer.near else {
            panic!("expected complete answer");
        };
        assert_eq!(dups.classes.len(), 1);
        assert_eq!(dups.classes[0].ids, [row_id(0), row_id(1)]);
    }
    let spec = &specs.0[TABLE];
    let (row, _) = ix::project(&doc(0, &mut || Ok([1; 16])), spec);
    let short = Segment::build(&[row], 0, 1).expect("one-row segment").encode().expect("encode segment");
    let blob = short.blobs.last().expect("SimHash blob");
    let mut txn = backend.begin(WriteClass::Normal, SpaceBudget::new(1 << 28)).expect("begin");
    ix::seal(&mut *txn, &config).expect("seal");
    // Directory and ids stay at two rows. Only the SimHash blob is the
    // one-row encoding, so the column-length check is what can see it.
    let mut key = vec![0x05];
    key.extend_from_slice(TABLE.as_bytes());
    key.push(0);
    key.extend_from_slice(&0u32.to_be_bytes());
    key.extend_from_slice(&2u32.to_be_bytes());
    let original = txn.kv_get(Kv::IndexMeta, &key).expect("read blob").expect("stored blob");
    assert_eq!(original[0], 4, "the stored blob is the SimHash column");
    txn.kv_put(Kv::IndexMeta, &key, blob).expect("replace blob");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("publish damaged column");
    let snap = backend.snapshot().expect("snapshot");
    let result = near(&*snap, &specs, KeyRange::all());
    assert!(
        matches!(result, Err(Failure::Store(Error::Corrupt { what: "column row count", .. }))),
        "{result:?}"
    );
}

#[test]
fn table_with_root_but_no_spec_returns_empty() {
    let (backend, _, _) = indexed_store(2);
    let snap = backend.snapshot().expect("snapshot");
    let root = exec::table_root(&*snap, &exec::head_snapshot(&*snap), TABLE).expect("read table root");
    assert!(root.is_some_and(|root| root != prolly::empty_root()));
    let no_specs = FixedSpecs::default();
    assert_eq!(
        near(&*snap, &no_specs, KeyRange::all()).expect("table with no spec"),
        NearAnswer {
            near: Near::Dups(NearDups::default()),
            path: QueryPath::BruteForce,
        }
    );
}

#[test]
fn range_starts_at_or_inside_the_second_block() {
    let rows = BLOCK_ROWS + 6;
    let (backend, specs, config) = indexed_store(rows);
    let snap = backend.snapshot().expect("snapshot");
    let Coverage::Covered(view) = ix::coverage(&*snap, &config, TABLE).expect("coverage") else {
        panic!("expected a covered index");
    };
    assert_eq!(view.manifest.expect("manifest").segs, [SegInfo { id: 0, rows: rows as u32, dead: 0 }]);
    let fp = fingerprint_record(&doc(0, &mut || Ok([1; 16])), &specs.0[TABLE]).expect("fingerprint");
    let end = BLOCK_ROWS + 4;
    let end_id = row_id(end);
    // `BLOCK_ROWS` is the first id of block 1. The next id is inside that
    // block: `blocks_before` then points past it, and the query has to step
    // back one block or those rows disappear.
    for start in [BLOCK_ROWS, BLOCK_ROWS + 1] {
        let start_id = row_id(start);
        let range = KeyRange::new(Some(&start_id), Some(&end_id));
        assert_eq!(
            near(&*snap, &specs, range).expect("ranged near_dups"),
            NearAnswer {
                near: Near::Dups(NearDups {
                    classes: vec![FpClass {
                        fingerprint: fp,
                        ids: (start..end).map(row_id).collect(),
                    }],
                    near: Vec::new(),
                }),
                path: QueryPath::Index,
            },
            "start row {start}"
        );
    }
}
