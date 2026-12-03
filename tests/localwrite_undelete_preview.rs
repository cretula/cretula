// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The undelete preview of an OS store is read-only. It simulates its
//! report row with nonces seeded from its own report hash and never draws
//! an OS nonce; it admits the local gate's leaves the landing carries in
//! every build, with or without `admin`. Run it in both builds; each prints
//! one `undelete-preview` line to compare (the report itself takes the
//! engine clock, so its hash is not compared across runs).

#![cfg(feature = "fault-injection")]
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use cretula::replay;
use cretula::session::{Session, SessionKind};
use cretula::storage::vfs::OsVfs;
use cretula::storage::{
    Backend, Durability, LocalChange, LogBackend, ReadStore, SpaceBudget, SpaceLimits, StorePath, WriteClass, open_os,
};
use cretula::systables::SystemRecord;
use cretula::trash::{self, UndeleteRequest};
use cretula::{Error, Hash};

const UUID: [u8; 16] = [77; 16];

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("localwrite-undelete-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        Dir(dir)
    }

    fn path(&self) -> StorePath<'_> {
        StorePath { dir: &self.0, name: "s", store_uuid: UUID, genesis: ci_common::genesis() }
    }

    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(&self.0).expect("list").filter_map(|e| {
            let p = e.expect("entry").path();
            let name = p.file_name()?.to_str()?.to_owned();
            (name != "s.open").then(|| (name, fs::read(&p).expect("store file")))
        }).collect()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_ms() -> i64 {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock");
    i64::try_from(d.as_millis()).expect("ms")
}

/// `A` adds `notes/a`, `D` deletes it.
fn deleted_note() -> ci_common::Line {
    use replay_common::{edit, header_file};
    let note = [("notes".to_owned(), "a".to_owned())];
    let file = replay_common::at("notes", "a", &[ci_common::note("a", 1)]);
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[
        edit(header_file(&ci_common::hdr("writer", "A", &note, &[], None))), edit(file.clone()),
    ], 30);
    line.push_confirmed("D", "A", replay_common::T0 + 2, &[
        edit(header_file(&ci_common::hdr("writer", "D", &[], &note, None))), (file.0, None),
    ], 40);
    line
}

fn request(started_ms: i64) -> UndeleteRequest {
    let header = Session {
        actor: "restorer".to_owned(),
        parent: None,
        kind: SessionKind::Revert,
        grant: None,
        instruction_ref: "test:restore".to_owned(),
        instruction_hash: Hash([1; 32]),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: Some("not (never = sentinel)".to_owned()),
        touched: vec![("notes".to_owned(), "a".to_owned())],
        deletes: Vec::new(),
        started_ms,
    };
    let mut n = 0u8;
    let header = header.to_record(&mut || {
        n += 1;
        Ok([n; 16])
    }).expect("header");
    UndeleteRequest { table: "notes".to_owned(), id: "a".to_owned(), version: None, header }
}

#[cfg(unix)]
#[test]
fn the_undelete_preview_is_read_only_and_admits_its_gate_leaves() {
    let dir = Dir::new("preview");
    let mut line = deleted_note();
    {
        let mut b = LogBackend::create(OsVfs, &dir.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
        let oid = line.fake_hex("D");
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    }
    let path = dir.path();
    let req = request(now_ms() - 1_000);
    let files = dir.files();

    // No OS random source (as off Unix): the read-only preview needs none.
    trash::emulate_no_os_random(true);
    let first = trash::preview_undelete(&open_os(&path).expect("snapshot"), &req);
    let second = trash::preview_undelete(&open_os(&path).expect("snapshot"), &req);
    trash::emulate_no_os_random(false);
    let first = first.expect("a preview without an OS random source");
    let second = second.expect("the same preview again");
    assert_eq!((first.gate.parts, first.growth_bytes), (second.gate.parts, second.growth_bytes), "repeatable");
    assert_eq!(dir.files(), files, "no store file changed");

    // The growth admits the local gate's leaves beyond the rows' own parts.
    let snap = open_os(&path).expect("snapshot");
    let rows = snap.estimate(&first.gate.admission).expect("estimate").growth_bytes;
    let space = snap.space().expect("space");
    drop(snap);
    assert!(first.growth_bytes > rows + (32 << 10), "the gate leaves: {} over {rows}", first.growth_bytes);
    println!(
        "undelete-preview build={} growth={} rows={} parts={:?} remedy_left={}",
        if cfg!(feature = "admin") { "store,admin" } else { "store" },
        first.growth_bytes, rows, first.gate.parts, space.remedy_available - first.growth_bytes,
    );

    // Room for the rows only: the preview refuses as the landing would.
    {
        let mut b = LogBackend::open(OsVfs, &dir.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("open");
        let file = b.space().expect("space").file_bytes;
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 16)).expect("begin");
        txn.set_local(LocalChange::SetLimits(SpaceLimits {
            max_file_bytes: file + rows + (32 << 10), warn_file_bytes: 0, reserve_percent: 0, emergency_bytes: 0,
        })).expect("limits");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("write");
    }
    let got = trash::preview_undelete(&open_os(&path).expect("snapshot"), &req);
    assert!(matches!(got, Err(Error::Full { .. })), "rows only: {got:?}");
    #[cfg(feature = "admin")]
    {
        let files = dir.files();
        let intent = cretula::guard::gate::Intent {
            expected_base: first.gate.base, report_hash: first.gate.report_hash, report_body: &first.gate.body,
        };
        let got = trash::undelete_apply_os(&path, &req, &intent, &[]);
        assert!(matches!(got, Err(cretula::guard::gate::Refusal::Error(Error::Full { .. }))), "{got:?}");
        assert_eq!(dir.files(), files, "refused before anything is written");
    }
}
