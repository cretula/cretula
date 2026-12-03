// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! regressions for near-duplicate queries.
#![cfg(feature = "store")]

use std::sync::Arc;

use cretula::ce::Value;
use cretula::commit::{self, Commit};
use cretula::hashing::write_nodes;
use cretula::index::dups::{self, FpClass, Near, NearAnswer, NearDups};
use cretula::index::maint::{self as ix, Coverage, IndexConfig, SegInfo};
use cretula::index::plan::Path;
use cretula::index::{BLOCK_ROWS, Segment};
use cretula::query::exec::{self, Context, NoProviders, ReplayHolds};
use cretula::query::{Failure, FieldType, FixedSpecs, IndexSpec, fingerprint_record};
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, Durability, KeyRange, Kv, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;
use cretula::{Error, Hash, history, prolly, record::Record};

const TABLE: &str = "docs";

fn row_id(i: usize) -> Vec<u8> {
    format!("r{i:06}").into_bytes()
}

fn doc(i: usize, nonce: &mut impl FnMut() -> cretula::Result<[u8; 16]>) -> Record {
    Record::from_values(
        TABLE,
        &format!("r{i:06}"),
        vec![("title".into(), Value::Str("alpha beta gamma".into()))],
        None,
        nonce,
    )
    .expect("document")
}

fn store(rows: usize) -> (MemBackend, FixedSpecs, IndexConfig) {
    let spec = IndexSpec::new(&[("title", FieldType::Str)]).texts(&["title"]);
    let specs = FixedSpecs([(TABLE.to_owned(), spec)].into());
    let config = IndexConfig::new(Arc::new(specs.clone()), Arc::new(ReplayHolds));
    let mut backend = MemBackend::new(ix::with_index(history::engine_config([1; 16], Hash::ZERO), config.clone()))
        .expect("backend");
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
    let db_root = commit::write_db(&mut *txn, &[(commit::SESSIONS_TABLE, sessions.root), (TABLE, docs.root)])
        .expect("database root");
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

fn query(r: &dyn BackendRead, specs: &FixedSpecs, range: KeyRange<'_>) -> Result<NearAnswer, Failure> {
    let ctx = Context { specs, providers: &NoProviders };
    dups::near_dups(r, &ctx, TABLE, range, 3, 10)
}

#[test]
fn short_simhash_column_is_corrupt() {
    let (mut backend, specs, config) = store(2);
    {
        let snap = backend.snapshot().expect("snapshot");
        let answer = query(&*snap, &specs, KeyRange::all()).expect("intact SimHash column");
        assert_eq!(answer.path, Path::Index);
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
    // Base segment, block 0, blob 2 (id, title, SimHash). Keep its directory
    // and ids at two rows and replace only the validly encoded SimHash blob.
    let mut key = vec![0x05];
    key.extend_from_slice(TABLE.as_bytes());
    key.push(0);
    key.extend_from_slice(&0u32.to_be_bytes());
    key.extend_from_slice(&2u32.to_be_bytes());
    let original = txn.kv_get(Kv::IndexMeta, &key).expect("read blob").expect("stored blob");
    assert_eq!(original[0], 4);
    txn.kv_put(Kv::IndexMeta, &key, blob).expect("replace blob");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("publish damaged column");

    let snap = backend.snapshot().expect("snapshot");
    let result = query(&*snap, &specs, KeyRange::all());
    assert!(
        matches!(result, Err(Failure::Store(Error::Corrupt { what: "column row count", .. }))),
        "{result:?}"
    );
}

#[test]
fn table_with_root_but_no_spec_returns_empty() {
    let (backend, _, _) = store(2);
    let snap = backend.snapshot().expect("snapshot");
    let root = exec::table_root(&*snap, &exec::head_snapshot(&*snap), TABLE).expect("read table root");
    assert!(root.is_some_and(|root| root != prolly::empty_root()));
    let no_specs = FixedSpecs::default();
    assert_eq!(
        query(&*snap, &no_specs, KeyRange::all()).expect("table with no spec"),
        NearAnswer { near: Near::Dups(NearDups::default()), path: Path::BruteForce }
    );
}

#[test]
fn range_starts_at_or_inside_the_second_block() {
    let rows = BLOCK_ROWS + 6;
    let (backend, specs, config) = store(rows);
    let snap = backend.snapshot().expect("snapshot");
    let Coverage::Covered(view) = ix::coverage(&*snap, &config, TABLE).expect("coverage") else {
        panic!("expected a covered index");
    };
    assert_eq!(view.manifest.expect("manifest").segs, [SegInfo { id: 0, rows: rows as u32, dead: 0 }]);
    let fp = fingerprint_record(&doc(0, &mut || Ok([1; 16])), &specs.0[TABLE]).expect("fingerprint");
    let end = BLOCK_ROWS + 4;
    let end_id = row_id(end);
    for start in [BLOCK_ROWS + 1, BLOCK_ROWS] {
        let start_id = row_id(start);
        let range = KeyRange::new(Some(&start_id), Some(&end_id));
        assert_eq!(
            query(&*snap, &specs, range).expect("ranged near_dups"),
            NearAnswer {
                near: Near::Dups(NearDups {
                    classes: vec![FpClass { fingerprint: fp, ids: (start..end).map(row_id).collect() }],
                    near: Vec::new(),
                }),
                path: Path::Index,
            },
            "start row {start}"
        );
    }
}
