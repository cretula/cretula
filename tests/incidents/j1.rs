// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! J1's Git arm of the incident runner: a case's start state and its
//! actor-attributed history as a first-parent Git history, replayed under
//! E8's step rule (`replay::Options::e8`). A14 reads the window leaves
//! (`gate` `0x05`) that replay leaves, as judged then: the loader computes
//! no score of its own.

#[path = "../replay_common/mod.rs"]
mod replay_common;

use std::collections::BTreeMap;

use cretula::Hash;
use cretula::dump;
use cretula::j1_state::{self, GateKey, GateLeaf};
use cretula::record::Record;
use cretula::replay;
use cretula::storage::mem::MemBackend;
use cretula::storage::{ReadStore};

use replay_common::{Fake, file, header, header_file, hex};

/// One window leaf: actor, engine time, fifths.
pub type Leaf = (String, i64, i64);

/// Every user record at the head of `b`, by `(table, id)`.
pub fn user_records(b: &MemBackend) -> Result<BTreeMap<(String, String), Record>, String> {
    let s = b.snapshot().map_err(|e| e.to_string())?;
    let head = s.head();
    let mut out = BTreeMap::new();
    if head.commit == Hash::ZERO {
        return Ok(out);
    }
    for item in dump::snapshot_items(&*s, &head.db_root).map_err(|e| e.to_string())? {
        if item.table().starts_with('_') {
            continue;
        }
        let o = s.object(&item.hash).map_err(|e| e.to_string())?.ok_or("a record is missing")?;
        let rec = Record::decode(&o.bytes).map_err(|e| e.to_string())?;
        out.insert((rec.table.clone(), rec.id.clone()), rec);
    }
    Ok(out)
}

/// The dump files of `records`: one per table and scope, the scope being
/// the middle part of a `table:scope:name` id (`_` otherwise).
pub fn files_of(records: &BTreeMap<(String, String), Record>) -> Vec<(String, Option<Vec<u8>>)> {
    let mut by: BTreeMap<(String, String), Vec<Record>> = BTreeMap::new();
    for ((table, id), rec) in records {
        let mut parts = id.split(':');
        let scope = match (parts.next(), parts.next(), parts.next()) {
            (Some(t), Some(s), Some(_)) if t == table => s.to_owned(),
            _ => dump::SINGLE_SCOPE.to_owned(),
        };
        by.entry((table.clone(), scope)).or_default().push(rec.clone());
    }
    by.into_iter()
        .map(|((table, scope), recs)| (replay_common::path_of(&table, &scope), Some(file(&table, &scope, &recs))))
        .collect()
}

/// Dump-file edits that turn `before` into `after` (a missing path is a
/// deletion). Unchanged paths are left out.
pub fn file_diff(
    before: &BTreeMap<(String, String), Record>,
    after: &BTreeMap<(String, String), Record>,
) -> Vec<(String, Option<Vec<u8>>)> {
    let left: BTreeMap<String, Vec<u8>> = files_of(before).into_iter().filter_map(|(p, b)| b.map(|b| (p, b))).collect();
    let right: BTreeMap<String, Vec<u8>> = files_of(after).into_iter().filter_map(|(p, b)| b.map(|b| (p, b))).collect();
    let mut paths: BTreeMap<String, ()> = BTreeMap::new();
    for p in left.keys().chain(right.keys()) {
        paths.insert(p.clone(), ());
    }
    let mut out = Vec::new();
    for p in paths.into_keys() {
        match (left.get(&p), right.get(&p)) {
            (Some(a), Some(b)) if a == b => {}
            (_, Some(b)) => out.push((p, Some(b.clone()))),
            (Some(_), None) => out.push((p, None)),
            (None, None) => {}
        }
    }
    out
}

/// The session file of `session`, as replay writes a header.
pub fn session_file(session: &cretula::session::Session) -> (String, Vec<u8>) {
    header_file(session)
}

/// Records replay should carry, including `_canary`, `_guard`, and
/// `_actors`. `_sessions` is a header, not a row of the step.
pub fn replay_records(b: &MemBackend) -> Result<BTreeMap<(String, String), Record>, String> {
    let s = b.snapshot().map_err(|e| e.to_string())?;
    let head = s.head();
    let mut out = BTreeMap::new();
    if head.commit == Hash::ZERO {
        return Ok(out);
    }
    for item in dump::snapshot_items(&*s, &head.db_root).map_err(|e| e.to_string())? {
        if item.table() == "_sessions" {
            continue;
        }
        let o = s.object(&item.hash).map_err(|e| e.to_string())?.ok_or("a record is missing")?;
        let rec = Record::decode(&o.bytes).map_err(|e| e.to_string())?;
        out.insert((rec.table.clone(), rec.id.clone()), rec);
    }
    Ok(out)
}

/// The A14 window after replaying, under E8, the start state of `before`
/// (one commit, at `at_secs − 120`) and then `after`'s records with a header
/// of `actor` declaring what changed (one commit, at `at_secs − 60`).
///
/// # Errors
///
/// When a store cannot be read or the replay fails.
pub fn history_window(before: &MemBackend, after: &MemBackend, actor: &str, at_secs: i64) -> Result<Vec<Leaf>, String> {
    let start = user_records(before)?;
    let end = user_records(after)?;
    let mut touched = Vec::new();
    for (k, rec) in &end {
        if start.get(k) != Some(rec) {
            touched.push(k.clone());
        }
    }
    let keys: Vec<(&str, &str)> = touched.iter().map(|(t, i)| (t.as_str(), i.as_str())).collect();
    let hd = header(actor, &keys, &[]);
    let mut g = Fake::new(20);
    let first = files_of(&start);
    let c0 = g.child(None, at_secs - 120, &first.iter().map(|(p, v)| (p.as_str(), v.clone())).collect::<Vec<_>>());
    let mut second = files_of(&end);
    let (hp, hb) = header_file(&hd);
    second.push((hp, Some(hb)));
    let c1 = g.child(Some(&c0), at_secs - 60, &second.iter().map(|(p, v)| (p.as_str(), v.clone())).collect::<Vec<_>>());
    let mut b = MemBackend::new(replay::engine_config([0x6a; 16], Hash::ZERO)).map_err(|e| e.to_string())?;
    replay::load_git(&mut b, &mut g, &hex(&c1), &replay::Options::e8(1)).map_err(|e| format!("replay under E8: {e}"))?;
    let s = b.snapshot().map_err(|e| e.to_string())?;
    let gate = replay::state(&*s).map_err(|e| e.to_string())?.ok_or("no replay state")?.gate;
    let mut out = Vec::new();
    j1_state::scan_gate(&*s, &gate, &mut |k, leaf| {
        if let (GateKey::Window { event_ms, actor, .. }, GateLeaf::Window(w)) = (k, leaf) {
            out.push((actor, event_ms as i64, w.score as i64));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    Ok(out)
}
