// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Real session headers for tests that publish commits: the publish check
//! requires every session a commit names to have a valid header in the
//! commit's `_sessions` table.

#![allow(dead_code)]

use cretula::Hash;
use cretula::hash::sha256::sha256;
use cretula::record::Record;
use cretula::session::{Session, SessionKind};
use cretula::systables::SystemRecord;

/// A plain work session named `name` (not empty).
pub fn header(name: &str) -> Session {
    Session {
        actor: name.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: format!("test:{name}"),
        instruction_hash: Hash(sha256(name.as_bytes())),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1,
    }
}

/// The id of [`header`]`(name)`.
pub fn session_id(name: &str) -> Hash {
    header(name).id().expect("session id")
}

/// The header record of [`header`]`(name)`, with nonces derived from the
/// name so tests are repeatable.
pub fn header_record(name: &str) -> Record {
    let mut i = 0u32;
    header(name)
        .to_record(&mut || {
            i += 1;
            let d = sha256(format!("test-nonce/{name}/{i}").as_bytes());
            let mut n = [0u8; 16];
            n.copy_from_slice(&d[..16]);
            Ok(n)
        })
        .expect("header record")
}
