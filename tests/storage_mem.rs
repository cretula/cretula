// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The shared storage suite run against the memory reference backend.

#![cfg(feature = "store")]

mod storage_suite;

use cretula::storage::mem::MemStore;
use cretula::storage::{
    Backend, BackendConfig, Hash, LocalState, Result, RewriteSource, RewriteState, SpaceBudget,
    SpaceLimits, WriteClass,
};

use storage_suite::Fixture;

#[derive(Default)]
struct MemFixture {
    stores: Vec<MemStore>,
}

impl Fixture for MemFixture {
    fn create(&mut self, cfg: BackendConfig) -> usize {
        self.stores.push(MemStore::new(cfg).expect("create store"));
        self.stores.len() - 1
    }

    fn open(&mut self, store: usize) -> Result<Box<dyn Backend>> {
        Ok(Box::new(self.stores[store].open()?))
    }

    fn raw_contains(&mut self, store: usize, needle: &[u8]) -> bool {
        self.stores[store].raw_contains(needle)
    }
}

#[test]
fn v07_normal_sequence() {
    let a = storage_suite::v07_normal(&mut MemFixture::default());
    let b = storage_suite::v07_normal(&mut MemFixture::default());
    assert_eq!(a, b, "transcripts are reproducible");
}

#[test]
fn v07_rejected_sequence() {
    let a = storage_suite::v07_rejected(&mut MemFixture::default());
    let b = storage_suite::v07_rejected(&mut MemFixture::default());
    assert_eq!(a, b, "transcripts are reproducible");
}

#[test]
fn head_switch_and_log() {
    storage_suite::head_switch_and_log(&mut MemFixture::default());
}

#[test]
fn commit_identity() {
    storage_suite::commit_identity(&mut MemFixture::default());
}

#[test]
fn commit_landed_tells_twin_transactions_apart() {
    storage_suite::commit_landed_tells_twin_transactions_apart(&mut MemFixture::default());
}

#[test]
fn maintenance_session() {
    storage_suite::maintenance_session(&mut MemFixture::default());
}

#[test]
fn derived_rebuild() {
    storage_suite::derived_rebuild(&mut MemFixture::default());
}

#[test]
fn snapshot_isolation() {
    storage_suite::snapshot_isolation(&mut MemFixture::default());
}

#[test]
fn atomicity() {
    storage_suite::atomicity(&mut MemFixture::default());
}

#[test]
fn mask_three_cases() {
    storage_suite::mask_three_cases(&mut MemFixture::default());
}

#[test]
fn read_own_writes() {
    storage_suite::read_own_writes(&mut MemFixture::default());
}

#[test]
fn scan_bounds() {
    storage_suite::scan_bounds(&mut MemFixture::default());
}

#[test]
fn space_budget() {
    storage_suite::space_budget(&mut MemFixture::default());
}

#[test]
fn random_10k_steps_against_model() {
    let mut fx = MemFixture::default();
    for seed in [0x5EED_0001_u64, 0x5EED_0002] {
        let took = storage_suite::random_vs_model(&mut fx, 10_000, seed);
        println!("memory backend, 10000 random steps, seed {seed:#x}: {took:?}");
    }
}

#[test]
fn admit_blocks_normal_writes_at_the_limit() {
    let l = SpaceLimits {
        max_file_bytes: 1000,
        warn_file_bytes: 500,
        reserve_percent: 10,
        emergency_bytes: 50,
    };
    let code = |r: Result<()>| r.err().map_or("ok", |e| e.code());
    assert_eq!(code(l.admit(999, 0, 0, WriteClass::Normal, SpaceBudget::new(1))), "ok");
    assert_eq!(code(l.admit(1000, 0, 0, WriteClass::Normal, SpaceBudget::new(0))), "Full/Growth");
    assert_eq!(code(l.admit(1000, 0, 0, WriteClass::Remedy, SpaceBudget::new(50))), "ok");
    assert_eq!(code(l.admit(1050, 0, 0, WriteClass::Remedy, SpaceBudget::new(0))), "Full/ReserveExhausted");
    assert_eq!(code(l.admit(1050, 0, 0, WriteClass::Remedy, SpaceBudget::emergency(50))), "ok");
    assert_eq!(code(l.admit(900, 200, 0, WriteClass::Normal, SpaceBudget::new(250))), "ok", "reusable space");
    let bad = SpaceLimits { emergency_bytes: 101, ..l };
    assert_eq!(code(bad.validate()), "Invalid");
}

#[test]
fn local_state_encoding_round_trips() {
    let mut s = LocalState::default();
    assert_eq!(LocalState::decode(&s.encode()).expect("decode"), s);
    s.refs.insert("main".into(), Hash([1; 32]));
    s.refs.insert("proposal/a".into(), Hash([2; 32]));
    s.replay_cursor = Some(b"git:0123".to_vec());
    s.pending = Some(Hash([3; 32]));
    s.rewrite = RewriteState::Rewriting {
        purge_id: Hash([5; 32]),
        pending_file: "store.rewrite-pending".into(),
        source: RewriteSource {
            store_uuid: [6; 16],
            generation: 7,
            txn: 300,
        },
    };
    s.upper.insert((2, b"k".to_vec()), b"v".to_vec());
    s.limits = Some(SpaceLimits::default());
    let bytes = s.encode();
    assert_eq!(LocalState::decode(&bytes).expect("decode"), s);
    assert_eq!(s.roots(), vec![Hash([1; 32]), Hash([2; 32]), Hash([3; 32])]);

    // Every truncation and every single-byte change either fails cleanly or
    // decodes to a state that encodes back to the same bytes.
    for cut in 0..bytes.len() {
        assert!(LocalState::decode(&bytes[..cut]).is_err(), "prefix {cut}");
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(LocalState::decode(&extra).is_err());
    for i in 0..bytes.len() {
        for x in [0x01u8, 0x80, 0xff] {
            let mut m = bytes.clone();
            m[i] ^= x;
            if let Ok(d) = LocalState::decode(&m) {
                assert_eq!(d.encode(), m, "byte {i} ^ {x:#x}");
            }
        }
    }
    assert!(LocalState::decode(&vec![0; (32 << 10) + 1]).is_err(), "over the size cap");
}

#[test]
fn local_state_decode_enforces_item_limits() {
    let over_value = LocalState {
        upper: [((2, b"k".to_vec()), vec![0; 4097])].into_iter().collect(),
        ..LocalState::default()
    };
    assert!(LocalState::decode(&over_value.encode()).is_err(), "upper value over 4 KiB");
    let over_key = LocalState {
        upper: [((2, vec![1; 1025]), b"v".to_vec())].into_iter().collect(),
        ..LocalState::default()
    };
    assert!(LocalState::decode(&over_key.encode()).is_err(), "upper key over 1 KiB");
    let over_cursor = LocalState {
        replay_cursor: Some(vec![b'c'; 1025]),
        ..LocalState::default()
    };
    assert!(LocalState::decode(&over_cursor.encode()).is_err(), "replay cursor over 1 KiB");
    let over_file = LocalState {
        rewrite: RewriteState::Rewriting {
            purge_id: Hash([5; 32]),
            pending_file: "p".repeat(4097),
            source: RewriteSource {
                store_uuid: [6; 16],
                generation: 1,
                txn: 1,
            },
        },
        ..LocalState::default()
    };
    assert!(LocalState::decode(&over_file.encode()).is_err(), "pending file name over 4 KiB");
}
