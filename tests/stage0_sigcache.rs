// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! W2-0 (3): a verification cache row another process wrote into the store
//! file is not trusted. A store holds a forged audit and, written into the
//! file, a cache row that says its signature verified; a new process opens
//! it and grades the head: the signatures are checked again, the forged
//! audit does not count, and the row is gone. Writing a store draws nonces
//! from the operating system: Unix only.

#![cfg(all(feature = "raw", feature = "admin"))]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod stage0_common;

use cretula::grade;
use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
use stage0_common as s0;

#[cfg(unix)]
#[test]
fn sigcache_3_a_cache_row_another_process_wrote_is_checked_again() {
    if let Some(dir) = s0::child_dir() {
        let mut b = s0::open(&dir);
        let key = s0::forged_cache_key();
        assert!(s0::holds_cache_row(&b, &key), "the file holds the planted cache row");
        {
            let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
            grade::maintain(&mut *txn).expect("maintain");
            let m = grade::last_maintained().expect("ran");
            assert!(m.full(), "a new process has no base to step from: {:?}", m.path);
            assert!(m.verifications >= 1, "the first grade after the open checks the signatures: {m:?}");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }
        assert_eq!(s0::stored_level(&b), Some(0), "the forged audit does not count");
        assert!(!s0::holds_cache_row(&b, &key), "the planted row is gone");
        return;
    }
    let dir = s0::scratch("3");
    s0::build(&dir, true);
    s0::plant(&dir, None, true);
    s0::in_new_process("sigcache_3_a_cache_row_another_process_wrote_is_checked_again", &dir);
    let _ = std::fs::remove_dir_all(&dir);
}
