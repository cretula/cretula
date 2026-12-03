// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! First-parent replay (`load_git`), persistent candidates,
//! the eight pending kinds, session attribution, the cursor, and local
//! drafts.
//!
//! Git is an in-memory source here (whole trees per commit, changes
//! computed by diffing them); `e5b_replay_git.rs` runs real repositories.
//! The reference model at the top scans the whole tree of every prefix and
//! never calls the replay code.

#![cfg(feature = "store")]

mod replay_common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path as FsPath;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, ARCHIVE_PREFIX, MAIN};
use cretula::dump::{self, DumpMarker};
use cretula::hash::sha256::sha256;
use cretula::history::{self, HistoryBuilder};
use cretula::rand::SplitMix64;
use cretula::record::{Field, Masked, Record};
use cretula::replay::{self, HoldAll, LoadReport, MaskDecision, MaskVerdict, Options, PendingKind};
use cretula::session::{self, Session};
use cretula::storage::crash::CrashVfs;
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    Backend, ReadStore, BackendRead, DerivedBuilder, Durability, KeyRange, LogBackend, Repr, RewritePlan,
    RewritePurpose, ScanStep, SpaceBudget, StoreIdentity, WriteClass, reachable,
};
use cretula::systables::{Adopt, AdoptKind, Revert, SystemRecord};
use cretula::vtx;

use replay_common::*;

const DAY_MS: i64 = 86_400_000;

// ---------------------------------------------------------------- reference model

mod model {
    use std::collections::{BTreeMap, BTreeSet};

    use cretula::Hash;
    use cretula::dump;
    use cretula::record::{Masked, Record};
    use cretula::systables;
    use cretula::vtx;

    use super::replay_common::FakeCommit;

    pub type Key = (String, String);

    /// What one prefix should give.
    #[derive(Debug)]
    pub struct Step {
        pub data: BTreeMap<Key, Hash>,
        pub time: i64,
        /// `(kind code, object, first_ms)`.
        pub open: BTreeSet<(u8, Vec<Vec<u8>>, i64)>,
        pub candidates: BTreeMap<Key, Vec<(String, Hash)>>,
    }

    fn records(path: &str, bytes: &[u8]) -> Option<Vec<(Key, Hash)>> {
        let f = dump::classify(path, bytes).ok()?;
        let mut out = Vec::new();
        for r in &f.dump.records {
            let h = match r {
                vtx::Record::Live { id, fields } => Record {
                    table: f.dump.table.clone(),
                    id: id.clone(),
                    fields: fields.clone(),
                }
                .hash()
                .ok()?,
                vtx::Record::Masked { id, leaves, .. } => Masked {
                    table: f.dump.table.clone(),
                    id: id.clone(),
                    fields: leaves
                        .iter()
                        .map(|l| (l.name.clone(), systables::parse_hex(&l.hash).expect("hex")))
                        .collect(),
                }
                .hash(),
            };
            out.push(((f.dump.table.clone(), r.id().to_owned()), h));
        }
        Some(out)
    }

    /// The records `path` held the last time it was usable without a gap
    /// in its presence, walking back from prefix `i`.
    fn last_usable(chain: &[FakeCommit], i: usize, path: &str) -> Option<Vec<(Key, Hash)>> {
        let mut j = i;
        loop {
            let bytes = chain[j].tree.get(path)?;
            if let Some(r) = records(path, bytes) {
                return Some(r);
            }
            if j == 0 {
                return None;
            }
            j -= 1;
        }
    }

    fn time(prev: Option<i64>, secs: i64) -> (i64, bool) {
        let git = secs.saturating_mul(1000);
        match prev {
            None => (git.max(1), git < 1),
            Some(p) => {
                let lo = p + 1;
                let hi = (p + 30 * 86_400_000).max(lo);
                (git.clamp(lo, hi), git > hi)
            }
        }
    }

    /// Runs the model over the first-parent chain (root first).
    pub fn run(chain: &[FakeCommit]) -> Vec<Step> {
        let mut out = Vec::new();
        let mut prev_time = None;
        let mut ever: BTreeSet<Key> = BTreeSet::new();
        let mut open: BTreeMap<(u8, Vec<Vec<u8>>), i64> = BTreeMap::new();
        let mut per_commit: BTreeSet<(u8, Vec<Vec<u8>>, i64)> = BTreeSet::new();
        let mut prev_data: BTreeMap<Key, Hash> = BTreeMap::new();
        for i in 0..chain.len() {
            let (t, clamped) = time(prev_time, chain[i].secs);
            let mut candidates: BTreeMap<Key, Vec<(String, Hash)>> = BTreeMap::new();
            let mut issues: BTreeSet<(u8, Vec<Vec<u8>>)> = BTreeSet::new();
            for (path, bytes) in &chain[i].tree {
                if !path.starts_with("db/") {
                    continue;
                }
                if dump::classify(path, bytes).is_err() {
                    issues.insert((5, vec![path.as_bytes().to_vec()]));
                }
                for (k, h) in last_usable(chain, i, path).unwrap_or_default() {
                    candidates.entry(k).or_default().push((path.clone(), h));
                }
            }
            let data: BTreeMap<Key, Hash> = candidates.iter().map(|(k, v)| (k.clone(), v[0].1)).collect();
            for (k, v) in &candidates {
                if v.len() >= 2 {
                    issues.insert((2, vec![k.0.as_bytes().to_vec(), k.1.as_bytes().to_vec()]));
                }
            }
            for k in &ever {
                if !data.contains_key(k) {
                    issues.insert((1, vec![k.0.as_bytes().to_vec(), k.1.as_bytes().to_vec()]));
                }
            }
            open.retain(|k, _| issues.contains(k));
            for k in issues {
                open.entry(k).or_insert(t);
            }
            if data != prev_data {
                per_commit.insert((3, Vec::new(), t));
            }
            if clamped {
                per_commit.insert((6, Vec::new(), t));
            }
            ever.extend(data.keys().cloned());
            let mut all: BTreeSet<(u8, Vec<Vec<u8>>, i64)> = per_commit.clone();
            all.extend(open.iter().map(|((c, o), f)| (*c, o.clone(), *f)));
            out.push(Step {
                data: data.clone(),
                time: t,
                open: all,
                candidates,
            });
            prev_time = Some(t);
            prev_data = data;
        }
        out
    }

    fn leb(mut n: u64, out: &mut Vec<u8>) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    /// `pending_id`, written from the decision text.
    pub fn pending_id(code: u8, first_ms: i64, object: &[Vec<u8>]) -> Hash {
        let mut obj = Vec::new();
        leb(object.len() as u64, &mut obj);
        for p in object {
            leb(p.len() as u64, &mut obj);
            obj.extend_from_slice(p);
        }
        let mut msg = b"cretula/v1/pending\0".to_vec();
        msg.push(code);
        msg.extend_from_slice(&first_ms.to_be_bytes());
        leb(obj.len() as u64, &mut msg);
        msg.extend_from_slice(&obj);
        Hash(cretula::hash::sha256::sha256(&msg))
    }
}

// ---------------------------------------------------------------- helpers

fn mem() -> MemBackend {
    MemBackend::new(replay::engine_config([7; 16], Hash::ZERO)).expect("backend")
}

fn load(b: &mut dyn Backend, src: &mut Fake, c: &[u8]) -> LoadReport {
    replay::load_git(b, src, &hex(c), &Options::new(T0 * 1000)).expect("load_git")
}

fn try_load(b: &mut dyn Backend, src: &mut Fake, c: &[u8]) -> cretula::Result<LoadReport> {
    replay::load_git(b, src, &hex(c), &Options::new(T0 * 1000))
}

type Snap = (Hash, Option<Vec<u8>>, Option<Hash>, Option<Hash>, BTreeMap<String, Hash>);

fn snap_state(b: &dyn Backend) -> Snap {
    let s = b.snapshot().expect("snapshot");
    let l = s.local();
    (s.head().commit, l.replay_cursor.clone(), l.pending, l.refs.get(MAIN).copied(), l.refs.clone())
}

fn chain_of(src: &Fake, tip: &[u8]) -> Vec<FakeCommit> {
    let mut out = Vec::new();
    let mut cur = Some(tip.to_vec());
    while let Some(c) = cur {
        let fc = src.commits[&c].clone();
        cur = fc.parents.first().cloned();
        out.push(fc);
    }
    out.reverse();
    out
}

const PATHS: [&str; 5] = ["db/note/a.vtx", "db/note/b.vtx", "db/note/c.vtx", "db/item.vtx", "db/note/d.vtx"];

fn random_file(rng: &mut SplitMix64, path: &str) -> Vec<u8> {
    let (table, scope) = match path {
        "db/item.vtx" => ("item", "_"),
        p => ("note", &p[8..9]),
    };
    let mut recs = Vec::new();
    for id in ["n1", "n2", "n3", "n4"] {
        if rng.next_below(2) == 0 {
            let v = format!("v{}", rng.next_below(3));
            recs.push(rec(table, id, &[("text", v.as_str())]));
        }
    }
    file(table, scope, &recs)
}

/// A random history with candidates, bad files, deletions, empty commits,
/// merges, odd times, and a path outside the grammar.
fn random_history(seed: u64, n: usize, id_len: usize) -> (Fake, Vec<u8>) {
    let mut rng = SplitMix64::new(seed);
    let mut src = Fake::new(id_len);
    let mut head: Option<Vec<u8>> = None;
    let mut secs = T0;
    for _ in 0..n {
        secs = match rng.next_below(12) {
            0 => 0,
            1 => secs - 1000,
            2 => secs + 30 * 86_400,
            3 => secs + 30 * 86_400 + 1,
            _ => secs + 60,
        }
        .max(0);
        let path = PATHS[rng.next_below(PATHS.len() as u64) as usize];
        let op = rng.next_below(10);
        let e: Vec<(&str, Option<Vec<u8>>)> = match op {
            0..=4 => vec![(path, Some(random_file(&mut rng, path)))],
            5 => vec![(path, None)],
            6 => vec![(path, Some(format!("garbage {}\n", rng.next_below(3)).into_bytes()))],
            7 => vec![],
            8 => vec![("db/Bad Name.vtx", Some(b"x\n".to_vec()))],
            _ => {
                let side = src.child(head.as_deref(), secs, &[(path, Some(random_file(&mut rng, path)))]);
                let tree = src.commits[&side].tree.clone();
                let parents: Vec<&[u8]> = head.iter().map(Vec::as_slice).chain([side.as_slice()]).collect();
                head = Some(src.commit(&parents, secs, tree));
                continue;
            }
        };
        head = Some(src.child(head.as_deref(), secs, &e));
    }
    let tip = head.expect("history");
    (src, tip)
}

fn check_against_model(seed: u64, n: usize, id_len: usize) -> Vec<Hash> {
    let (mut src, tip) = random_history(seed, n, id_len);
    let chain = chain_of(&src, &tip);
    let want = model::run(&chain);
    let mut b = mem();
    let mut ids = Vec::new();
    for (i, c) in chain.iter().enumerate() {
        let rep = load(&mut b, &mut src, &c.oid);
        assert_eq!(rep.steps.len(), 1, "seed {seed} step {i}: one engine commit per git commit");
        ids.push(rep.steps[0].replay_id);
        let s = b.snapshot().expect("snapshot");
        let ctx = format!("seed {seed} id_len {id_len} prefix {i}");
        assert_eq!(data_of(&*s), want[i].data, "{ctx}: records");
        let cm = commit::read_commit(&*s, &s.head().commit).expect("commit");
        assert_eq!(cm.time_ms, want[i].time, "{ctx}: time");
        let g = cm.git.as_ref().expect("git");
        assert_eq!(g.commit, c.oid, "{ctx}: git id");
        assert_eq!(g.parents, c.parents, "{ctx}: git parents in order");
        assert_eq!(cm.parents.len(), usize::from(i > 0), "{ctx}: one engine parent");
        let got: BTreeSet<(u8, Vec<Vec<u8>>, i64)> = replay::open_pending(&*s)
            .expect("open")
            .into_iter()
            .map(|p| {
                assert_eq!(p.id(), model::pending_id(p.kind.code(), p.first_ms, &p.object), "{ctx}: pending id");
                (p.kind.code(), p.object, p.first_ms)
            })
            .collect();
        assert_eq!(got, want[i].open, "{ctx}: open pending");
        for (k, v) in &want[i].candidates {
            assert_eq!(&replay::candidates(&*s, &k.0, &k.1).expect("cands"), v, "{ctx}: candidates of {k:?}");
        }
        assert_eq!(replay::state(&*s).expect("state").expect("some").id().expect("id"), ids[i], "{ctx}: replay id");
    }
    ids
}

// ---------------------------------------------------------------- the model

#[test]
fn every_prefix_matches_the_reference_model() {
    for seed in [1u64, 2, 3, 4] {
        for id_len in [20, 32] {
            check_against_model(seed, 40, id_len);
        }
    }
}

#[test]
fn full_batch_and_stepwise_replay_give_the_same_replay_ids() {
    let (mut src, tip) = random_history(11, 30, 20);
    let chain = chain_of(&src, &tip);
    let step_ids = check_against_model(11, 30, 20);
    for (i, c) in chain.iter().enumerate().step_by(7) {
        let mut b = mem();
        let rep = load(&mut b, &mut src, &c.oid);
        let got: Vec<Hash> = rep.steps.iter().map(|s| s.replay_id).collect();
        assert_eq!(got, step_ids[..=i].to_vec(), "batch to prefix {i}");
    }
}

#[test]
fn log_backend_with_vidx_loss_and_compaction_matches_full_replay() {
    let (mut src, tip) = random_history(21, 24, 20);
    let chain = chain_of(&src, &tip);
    let mut full = mem();
    let want: Vec<Hash> = load(&mut full, &mut src, &tip).steps.iter().map(|s| s.replay_id).collect();
    let vfs = MemVfs::new();
    let dir = FsPath::new("/r");
    let cfg = replay::engine_config([8; 16], Hash::ZERO);
    let mut b = LogBackend::create(vfs.clone(), dir, "r", cfg.clone()).expect("create");
    for (i, c) in chain.iter().enumerate() {
        let rep = load(&mut b, &mut src, &c.oid);
        assert_eq!(rep.steps[0].replay_id, want[i], "step {i}");
        drop(b);
        if i % 2 == 0 {
            vfs.remove(&dir.join("r.vidx")).expect("remove vidx");
        }
        b = LogBackend::open(vfs.clone(), dir, "r", cfg.clone()).expect("reopen");
    }
    // Candidates survive compaction: x in a and b, compact, delete a.
    let base = tip.clone();
    let c1 = src.child(
        Some(&base),
        T0 + 99_000,
        &[
            ("db/note/a.vtx", Some(file("note", "a", &[rec("note", "x", &[("text", "from-a")])]))),
            ("db/note/b.vtx", Some(file("note", "b", &[rec("note", "x", &[("text", "from-b")])]))),
        ],
    );
    load(&mut b, &mut src, &c1);
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &replay::WALKER).expect("reachable"),
        }
    };
    b.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("rewrite");
    let c2 = src.child(Some(&c1), T0 + 99_100, &[("db/note/a.vtx", None)]);
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("snapshot");
    assert_eq!(
        data_of(&*s).get(&("note".to_owned(), "x".to_owned())),
        Some(&rec("note", "x", &[("text", "from-b")]).hash().expect("hash")),
        "the loser kept through compaction is promoted"
    );
}

// ---------------------------------------------------------------- candidates and bad files

fn x_at(scope: &str, v: &str) -> Vec<u8> {
    file("note", scope, &[rec("note", "x", &[("text", v)])])
}

fn xh(v: &str) -> Hash {
    rec("note", "x", &[("text", v)]).hash().expect("hash")
}

#[test]
fn candidates_and_bad_files_interleave() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let x = ("note".to_owned(), "x".to_owned());
    let c1 = src.child(
        None,
        T0,
        &[
            ("db/note/a.vtx", Some(x_at("a", "a1"))),
            ("db/note/b.vtx", Some(x_at("b", "b1"))),
            ("db/note/c.vtx", Some(x_at("c", "c1"))),
        ],
    );
    load(&mut b, &mut src, &c1);
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s)[&x], xh("a1"), "first path in byte order wins");
    let dup = replay::open_pending(&*s).expect("open").into_iter().find(|p| p.kind == PendingKind::DuplicateId).expect("dup");
    let dup_id = dup.id();
    drop(s);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/b.vtx", Some(x_at("b", "b2")))]);
    load(&mut b, &mut src, &c2);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/note/a.vtx", Some(b"<<<<<<< ours\n".to_vec()))]);
    load(&mut b, &mut src, &c3);
    let c4 = src.child(Some(&c3), T0 + 3, &[("db/note/a.vtx", Some(b"still broken\n".to_vec()))]);
    load(&mut b, &mut src, &c4);
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s)[&x], xh("a1"), "a bad file keeps its last usable version");
    let unp: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().filter(|p| p.kind == PendingKind::Unparseable).collect();
    assert_eq!(unp.len(), 1, "two bad blobs in a row are one entry");
    assert_eq!(unp[0].first_ms, T0 * 1000 + 2000, "the entry keeps its first time");
    let unp_id = unp[0].id();
    drop(s);
    let c5 = src.child(Some(&c4), T0 + 4, &[("db/note/a.vtx", None)]);
    let rep = load(&mut b, &mut src, &c5);
    assert!(rep.steps[0].closed.contains(&unp_id), "deleting the bad path closes Unparseable");
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s)[&x], xh("b2"), "deleting the winner promotes b's newest version");
    let d = replay::open_pending(&*s).expect("o").into_iter().find(|p| p.kind == PendingKind::DuplicateId).expect("dup");
    assert_eq!(d.id(), dup_id, "the same DuplicateId stays open");
    assert_eq!(d.detail, vec![b"db/note/b.vtx".to_vec(), b"db/note/c.vtx".to_vec()]);
    drop(s);
    let c6 = src.child(Some(&c5), T0 + 5, &[("db/note/c.vtx", None)]);
    let rep = load(&mut b, &mut src, &c6);
    assert!(rep.steps[0].closed.contains(&dup_id), "one candidate left closes DuplicateId");
    let s = b.snapshot().expect("s");
    assert!(history::history(&*s, "note", "x").expect("h").iter().all(|v| v.version.is_some()), "no tombstone while a valid key stays");
    drop(s);
    // Fixed file holding one record fewer; a new bad file; a rename.
    let c7 = src.child(
        Some(&c6),
        T0 + 6,
        &[(
            "db/note/b.vtx",
            Some(file("note", "b", &[rec("note", "x", &[("text", "b2")]), rec("note", "y", &[("text", "y")])])),
        )],
    );
    load(&mut b, &mut src, &c7);
    let c8 = src.child(Some(&c7), T0 + 7, &[("db/note/b.vtx", Some(b"broken\n".to_vec())), ("db/note/e.vtx", Some(b"new and broken\n".to_vec()))]);
    load(&mut b, &mut src, &c8);
    let c9 = src.child(Some(&c8), T0 + 8, &[("db/note/b.vtx", Some(file("note", "b", &[rec("note", "y", &[("text", "y")])])))]);
    load(&mut b, &mut src, &c9);
    let s = b.snapshot().expect("s");
    assert!(!data_of(&*s).contains_key(&x), "the fixed file without x deletes x");
    assert!(open_kind(&*s, "UndeclaredDelete").contains(&vec!["note".to_owned(), "x".to_owned()]));
    assert!(open_kind(&*s, "Unparseable").contains(&vec!["db/note/e.vtx".to_owned()]), "a new bad file with no old value");
    assert_eq!(history::history(&*s, "note", "x").expect("h").last().map(|v| v.version), Some(None), "a real deletion leaves a tombstone");
    let y_before = data_of(&*s)[&("note".to_owned(), "y".to_owned())];
    let open_before = open_of(&*s);
    drop(s);
    let bytes = src.commits[&c9].tree["db/note/b.vtx"].clone();
    let renamed = String::from_utf8(bytes).expect("utf8").replace("scope=b", "scope=f").into_bytes();
    let c10 = src.child(Some(&c9), T0 + 9, &[("db/note/b.vtx", None), ("db/note/f.vtx", Some(renamed))]);
    load(&mut b, &mut src, &c10);
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s)[&("note".to_owned(), "y".to_owned())], y_before, "a rename moves the candidate only");
    let new_open: BTreeSet<_> = open_of(&*s).difference(&open_before).cloned().collect();
    assert!(new_open.iter().all(|(k, _, _)| k == "Unattributed"), "a rename opens no deletion: {new_open:?}");
    assert_eq!(replay::path_of(&*s, "note", "y").expect("p").as_deref(), Some("db/note/f.vtx"));
}

#[test]
fn same_hash_in_two_files_is_a_duplicate() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "same"))), ("db/note/b.vtx", Some(x_at("b", "same")))]);
    load(&mut b, &mut src, &c1);
    let s = b.snapshot().expect("s");
    assert_eq!(open_kind(&*s, "DuplicateId"), vec![vec!["note".to_owned(), "x".to_owned()]]);
}

// ---------------------------------------------------------------- sessions and adoptions

fn sid(s: &Session) -> Hash {
    s.id().expect("id")
}

#[test]
fn sessions_attribution_and_adoptions() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let s1 = header("s1", &[("note", "n1")], &[]);
    let list = [edit(header_file(&s1)), edit(at("note", "a", &[rec("note", "n1", &[("text", "1")])]))];
    let c1 = src.child(None, T0, &edits(&list));
    load(&mut b, &mut src, &c1);
    let hc = head_commit(&b);
    assert_eq!(hc.session, sid(&s1), "a declared change belongs to the header");
    assert_eq!(hc.attribution, None);
    assert!(open_of(&*b.snapshot().expect("s")).is_empty());

    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", Some(file("note", "a", &[rec("note", "n1", &[("text", "1")]), rec("note", "n2", &[("text", "2")])])))]);
    load(&mut b, &mut src, &c2);
    let syn2 = head_commit(&b).session;
    {
        let s = b.snapshot().expect("s");
        let h = session::read_header(&*s, &s.head().commit, &syn2).expect("h").expect("some");
        assert!(h.is_unattributed());
        assert_eq!(h.touched, vec![("note".to_owned(), "n2".to_owned())]);
        assert_eq!(open_kind(&*s, "Unattributed").len(), 1);
    }

    let s2 = header("s2", &[("note", "n3")], &[]);
    let s3 = header("s3", &[("note", "n3")], &[]);
    let list = [edit(header_file(&s2)), edit(header_file(&s3)), edit(at("note", "b", &[rec("note", "n3", &[("text", "3")])]))];
    let c3 = src.child(Some(&c2), T0 + 2, &edits(&list));
    load(&mut b, &mut src, &c3);
    let (lo, hi) = if sid(&s2) < sid(&s3) { (sid(&s2), sid(&s3)) } else { (sid(&s3), sid(&s2)) };
    let hc = head_commit(&b);
    assert_eq!(hc.session, lo, "the smallest new header id is the commit session");
    {
        let s = b.snapshot().expect("s");
        let a = commit::read_attribution(&*s, &hc.attribution.expect("attribution")).expect("a");
        assert_eq!(a.session_of(&hc.session, "_sessions", &hi.to_hex(), ""), hi, "the other header is its own");
        assert_eq!(a.session_of(&hc.session, "note", "n3", ""), lo, "ambiguous: provisionally the smallest");
        assert_eq!(open_kind(&*s, "AmbiguousAttribution"), vec![vec!["note".to_owned(), "n3".to_owned(), String::new()]]);
    }

    let c4 = src.child(Some(&c3), T0 + 3, &[("db/note/a.vtx", Some(file("note", "a", &[rec("note", "n2", &[("text", "2")])])))]);
    load(&mut b, &mut src, &c4);
    let syn4 = head_commit(&b).session;
    assert_eq!(open_kind(&*b.snapshot().expect("s"), "UndeclaredDelete"), vec![vec!["note".to_owned(), "n1".to_owned()]]);

    // One header adopts all three at once; adoption records belong to their
    // `by` session, so they open nothing new.
    let s4 = header("s4", &[], &[]);
    let me = sid(&s4);
    let a1 = Adopt { from: syn2, kind: AdoptKind::Write, table: "note".into(), id: "n2".into(), field: None, to: me, by: me, reason: None, supersedes: None };
    let a2 = Adopt { from: lo, kind: AdoptKind::Write, table: "note".into(), id: "n3".into(), field: None, to: hi, by: me, reason: None, supersedes: None };
    let a3 = Adopt {
        from: syn4,
        kind: AdoptKind::Delete,
        table: "note".into(),
        id: "n1".into(),
        field: None,
        to: me,
        by: me,
        reason: Some("cleanup".into()),
        supersedes: None,
    };
    let list = [edit(header_file(&s4)), edit(system_file(&a1, "a1")), edit(system_file(&a2, "a2")), edit(system_file(&a3, "a3"))];
    let c5 = src.child(Some(&c4), T0 + 4, &edits(&list));
    let rep = load(&mut b, &mut src, &c5);
    assert_eq!(head_commit(&b).session, me);
    let s = b.snapshot().expect("s");
    assert!(open_of(&*s).is_empty(), "adoptions close Unattributed, UndeclaredDelete, and AmbiguousAttribution: {:?}", open_of(&*s));
    assert_eq!(rep.steps[0].closed.len(), 4);
    assert!(rep.steps[0].opened.is_empty());
    let closed = replay::closed_pending(&*s).expect("closed");
    assert!(closed.iter().all(|(_, t)| *t == T0 * 1000 + 4000));
    assert_eq!(closed.len(), 4);
}

#[test]
fn conflicting_adoptions_count_as_none_until_superseded() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(file("note", "a", &[rec("note", "n1", &[("text", "1")])])))]);
    load(&mut b, &mut src, &c1);
    let syn1 = head_commit(&b).session;
    let (h1, h2) = (header("k1", &[], &[]), header("k2", &[], &[]));
    let (k1, k2) = (sid(&h1), sid(&h2));
    let base = Adopt { from: syn1, kind: AdoptKind::Write, table: "note".into(), id: "n1".into(), field: None, to: k1, by: k1, reason: None, supersedes: None };
    let other = Adopt { to: k2, ..base.clone() };
    let list = [edit(header_file(&h1)), edit(header_file(&h2)), edit(system_file(&base, "x1")), edit(system_file(&other, "x2"))];
    let c2 = src.child(Some(&c1), T0 + 1, &edits(&list));
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("s");
    let open_un: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().filter(|p| p.kind == PendingKind::Unattributed && p.detail[0] == syn1.0.to_vec()).collect();
    assert_eq!(open_un.len(), 1, "two valid adoptions with different `to` are no adoption");
    drop(s);
    let fix = Adopt { supersedes: Some(other.id().expect("id")), ..base.clone() };
    let list = [edit(system_file(&fix, "x3"))];
    let c3 = src.child(Some(&c2), T0 + 2, &edits(&list));
    load(&mut b, &mut src, &c3);
    let s = b.snapshot().expect("s");
    let open_un: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().filter(|p| p.kind == PendingKind::Unattributed && p.detail[0] == syn1.0.to_vec()).collect();
    assert!(open_un.is_empty(), "superseding the wrong adoption closes it");
}

#[test]
fn append_only_deletion_takes_no_adoption_and_closes_on_return() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let s1 = header("s1", &[("note", "n1")], &[]);
    let hf = header_file(&s1);
    let list = [edit(hf.clone()), edit(at("note", "a", &[rec("note", "n1", &[("text", "1")])]))];
    let c1 = src.child(None, T0, &edits(&list));
    load(&mut b, &mut src, &c1);
    let c2 = src.child(Some(&c1), T0 + 1, &[(hf.0.as_str(), None)]);
    load(&mut b, &mut src, &c2);
    let syn2 = head_commit(&b).session;
    let key = vec!["_sessions".to_owned(), sid(&s1).to_hex()];
    assert!(open_kind(&*b.snapshot().expect("s"), "UndeclaredDelete").contains(&key));
    let h = header("fixer", &[], &[]);
    let a = Adopt { from: syn2, kind: AdoptKind::Delete, table: "_sessions".into(), id: sid(&s1).to_hex(), field: None, to: sid(&h), by: sid(&h), reason: Some("x".into()), supersedes: None };
    let list = [edit(header_file(&h)), edit(system_file(&a, "a"))];
    let c3 = src.child(Some(&c2), T0 + 2, &edits(&list));
    load(&mut b, &mut src, &c3);
    assert!(open_kind(&*b.snapshot().expect("s"), "UndeclaredDelete").contains(&key), "append-only deletions take no adoption");
    let c4 = src.child(Some(&c3), T0 + 3, &[(hf.0.as_str(), Some(hf.1.clone()))]);
    load(&mut b, &mut src, &c4);
    assert!(!open_kind(&*b.snapshot().expect("s"), "UndeclaredDelete").contains(&key), "putting it back closes it");
}

#[test]
fn a_revert_of_the_synthetic_session_closes_unattributed() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    load(&mut b, &mut src, &c1);
    let syn1 = head_commit(&b).session;
    let h = header("reverter", &[], &[]);
    let r = Revert { session: syn1, by_session: sid(&h), reason: "undo".into() };
    let list = [edit(header_file(&h)), edit(system_file(&r, "r"))];
    let c2 = src.child(Some(&c1), T0 + 1, &edits(&list));
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("s");
    assert!(replay::open_pending(&*s).expect("o").iter().all(|p| p.kind != PendingKind::Unattributed));
}

// ---------------------------------------------------------------- synthetic header files

fn syn_header_file(r: &dyn BackendRead, id: &Hash) -> (String, Vec<u8>) {
    let h = session::read_header(r, &r.head().commit, id).expect("read").expect("header");
    let rec = h.unattributed_record().expect("record");
    let scope = cretula::systables::month_scope(h.started_ms);
    (format!("db/_sessions/{scope}/{}.vtx", &rec.id[..12]), file("_sessions", &scope, &[rec]))
}

#[test]
fn dumped_synthetic_headers_change_nothing_and_forged_ones_are_unparseable() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    load(&mut b, &mut src, &c1);
    let syn1 = head_commit(&b).session;
    let (hp, hb) = syn_header_file(&*b.snapshot().expect("s"), &syn1);
    let (data0, open0, db0) = {
        let s = b.snapshot().expect("s");
        (data_of(&*s), open_of(&*s), db_of(&*s))
    };
    let c2 = src.child(Some(&c1), T0 + 1, &[(hp.as_str(), Some(hb.clone()))]);
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s), data0, "data unchanged");
    assert_eq!(open_of(&*s), open0, "no new pending entry");
    let db1 = db_of(&*s);
    let added: Vec<_> = db1.keys().filter(|k| !db0.contains_key(*k)).collect();
    assert_eq!(added.len(), 1, "only this commit's own empty header is added");
    assert_eq!(db1[&("_sessions".to_owned(), syn1.to_hex())], db0[&("_sessions".to_owned(), syn1.to_hex())]);
    let own = head_commit(&b).session;
    assert_ne!(own, syn1, "the dumped header is not this commit's declaration");
    drop(s);
    // Forged: a well-formed synthetic header the state does not hold, and
    // one with other nonces.
    let fake = Session::unattributed(vec![("note".into(), "x".into())], Vec::new(), 5).expect("s");
    let frec = fake.unattributed_record().expect("r");
    let fscope = cretula::systables::month_scope(5);
    let fpath = format!("db/_sessions/{fscope}/{}.vtx", &frec.id[..12]);
    let mut bad = frec.clone();
    bad.fields[0].nonce = [9; 16];
    let bpath = format!("db/_sessions/{fscope}/{}.vtx", "aaaaaaaaaaaa");
    let c3 = src.child(
        Some(&c2),
        T0 + 2,
        &[
            (fpath.as_str(), Some(file("_sessions", &fscope, &[frec]))),
            (bpath.as_str(), Some(file("_sessions", &fscope, &[bad]))),
            ("db/note/a.vtx", Some(x_at("a", "2"))),
        ],
    );
    load(&mut b, &mut src, &c3);
    let s = b.snapshot().expect("s");
    let unp: BTreeSet<String> = replay::open_pending(&*s)
        .expect("o")
        .into_iter()
        .filter(|p| p.kind == PendingKind::Unparseable)
        .map(|p| format!("{} {}", p.part(0), String::from_utf8_lossy(&p.detail[1])))
        .collect();
    assert_eq!(unp, [format!("{fpath} forged-header"), format!("{bpath} forged-header")].into_iter().collect());
    let hc = head_commit(&b);
    let h = session::read_header(&*s, &s.head().commit, &hc.session).expect("r").expect("h");
    assert!(h.is_unattributed() && h.touched == vec![("note".to_owned(), "x".to_owned())], "the change stays unattributed");
    drop(s);
    let c4 = src.child(Some(&c3), T0 + 3, &[(hp.as_str(), None)]);
    load(&mut b, &mut src, &c4);
    let s = b.snapshot().expect("s");
    assert!(db_of(&*s).contains_key(&("_sessions".to_owned(), syn1.to_hex())), "replay-made headers stay without their file");
    assert!(open_kind(&*s, "UndeclaredDelete").is_empty());
}

// ---------------------------------------------------------------- time

#[test]
fn time_rules_and_time_clamped() {
    let mut src = Fake::new(32);
    let mut b = mem();
    let c1 = src.child(None, T0, &[]);
    let c2 = src.child(Some(&c1), T0 - 100, &[]);
    let c3 = src.child(Some(&c2), T0 + 2_592_000, &[]);
    let c4 = src.child(Some(&c3), T0 + 2 * 2_592_000 + 1, &[]);
    let rep = load(&mut b, &mut src, &c4);
    let times: Vec<i64> = rep.steps.iter().map(|s| s.time_ms).collect();
    let t1 = T0 * 1000;
    assert_eq!(times, vec![t1, t1 + 1, t1 + 30 * DAY_MS, t1 + 60 * DAY_MS]);
    let s = b.snapshot().expect("s");
    let tc: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().filter(|p| p.kind == PendingKind::TimeClamped).collect();
    assert_eq!(tc.len(), 1, "only the step past +30 days is clamped");
    assert_eq!(tc[0].first_ms, t1 + 60 * DAY_MS);
    assert_eq!(rep.exit_code(), 0, "empty commits open nothing else, and TimeClamped alone does not block");
    drop(s);
    // Exit code and the publish gate with TimeClamped only.
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, 0, &[]);
    let rep = load(&mut b, &mut src, &c1);
    assert_eq!(rep.steps[0].time_ms, 1, "Git time 0 becomes 1 ms");
    let s = b.snapshot().expect("s");
    assert_eq!(open_kind(&*s, "TimeClamped").len(), 1, "the first step below 1 ms is clamped");
    assert_eq!(rep.exit_code(), 0, "TimeClamped warns only");
    replay::check_publish(&*s).expect("TimeClamped does not block");
    assert!(matches!(commit::replay_time(Some(i64::MAX), 0), Err(cretula::Error::Limit { .. })));
}

#[test]
fn blocking_entries_fail_the_publish_gate() {
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(b"broken\n".to_vec()))]);
    let rep = load(&mut b, &mut src, &c1);
    assert_eq!(rep.exit_code(), 6);
    let s = b.snapshot().expect("s");
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { count: 1 })));
}

// ---------------------------------------------------------------- nonces

fn t_file(fields: &[(&str, i64, u8)]) -> Vec<u8> {
    file("t", "_", &[rec_n("t", "r", fields)])
}

fn nonce_open(b: &dyn Backend) -> Vec<(u8, String)> {
    let s = b.snapshot().expect("s");
    replay::open_pending(&*s)
        .expect("o")
        .into_iter()
        .filter(|p| p.kind == PendingKind::NonceMismatch)
        .map(|p| (p.object[0][0], p.part(3)))
        .collect()
}

#[test]
fn nonce_mismatch_reissued_reused_and_restores() {
    // One side only swaps y's nonce; the merge takes it (single-side Reissued).
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02), ("z", 3, 0x03)])))]);
    let side = src.child(Some(&c1), T0 + 1, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x09), ("z", 3, 0x03)])))]);
    let main = src.child(Some(&c1), T0 + 2, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02), ("z", 30, 0x13)])))]);
    let tree = src.tree_after(Some(&main), &[("db/t.vtx", Some(t_file(&[("y", 2, 0x09), ("z", 30, 0x13)])))]);
    let m = src.commit(&[&main, &side], T0 + 3, tree);
    load(&mut b, &mut src, &m);
    assert_eq!(nonce_open(&b), vec![(replay::REISSUED, "y".to_owned())]);
    assert!(replay::check_publish(&*b.snapshot().expect("s")).is_err(), "Reissued blocks");

    // Both sides swap; the smaller nonce comes from the second parent.
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02)])))]);
    let first = src.child(Some(&c1), T0 + 1, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x09)])))]);
    let second = src.child(Some(&c1), T0 + 2, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x08)])))]);
    let tree = src.tree_after(Some(&first), &[("db/t.vtx", Some(t_file(&[("y", 2, 0x08)])))]);
    let m = src.commit(&[&first, &second], T0 + 3, tree);
    let rep = load(&mut b, &mut src, &m);
    assert_eq!(nonce_open(&b), vec![(replay::REISSUED, "y".to_owned())], "still Reissued after the merge");
    let s = b.snapshot().expect("s");
    let nm = replay::open_pending(&*s).expect("o").into_iter().find(|p| p.kind == PendingKind::NonceMismatch).expect("nm");
    assert_eq!(nm.first_ms, rep.steps[1].time_ms, "the entry opened on the first parent stays the same one");
    assert_eq!(data_of(&*s)[&("t".to_owned(), "r".to_owned())], rec_n("t", "r", &[("y", 2, 0x08)]).hash().expect("h"), "replay keeps the file's nonce");
    drop(s);

    // Same nonce for a different value: Reused; then a new nonce closes it
    // without opening Reissued.
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x09)])))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/t.vtx", Some(t_file(&[("y", 5, 0x09)])))]);
    load(&mut b, &mut src, &c2);
    assert_eq!(nonce_open(&b), vec![(replay::REUSED, "y".to_owned())]);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/t.vtx", Some(t_file(&[("y", 5, 0x0a)])))]);
    load(&mut b, &mut src, &c3);
    assert!(nonce_open(&b).is_empty(), "changing the nonce closes Reused");

    // Restores: a commitment the field had before is no Reissued, and it
    // closes an open one; normal writes back and forth are fine.
    let mut src = Fake::new(20);
    let mut b = mem();
    let c1 = src.child(None, T0, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02)])))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/t.vtx", Some(t_file(&[("y", 5, 0x05)])))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02)])))]);
    load(&mut b, &mut src, &c3);
    assert!(nonce_open(&b).is_empty(), "value restores are normal writes");
    let c4 = src.child(Some(&c3), T0 + 3, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x03)])))]);
    load(&mut b, &mut src, &c4);
    assert_eq!(nonce_open(&b), vec![(replay::REISSUED, "y".to_owned())]);
    let c5 = src.child(Some(&c4), T0 + 4, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x02)])))]);
    let rep = load(&mut b, &mut src, &c5);
    assert!(nonce_open(&b).is_empty(), "restoring the first-parent commitment opens nothing and closes Reissued");
    assert_eq!(rep.steps[0].closed.len(), 1);
    // Deleting the record closes what is open.
    let c6 = src.child(Some(&c5), T0 + 5, &[("db/t.vtx", Some(t_file(&[("y", 2, 0x04)])))]);
    load(&mut b, &mut src, &c6);
    assert_eq!(nonce_open(&b).len(), 1);
    let c7 = src.child(Some(&c6), T0 + 6, &[("db/t.vtx", None)]);
    load(&mut b, &mut src, &c7);
    assert!(nonce_open(&b).is_empty(), "deleting the record closes NonceMismatch");
}

// ---------------------------------------------------------------- cursor and drafts

#[test]
fn cursor_must_be_a_first_parent_ancestor() {
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", Some(x_at("a", "2")))]);
    let s1 = src.child(Some(&c1), T0 + 2, &[("db/note/b.vtx", Some(x_at("b", "s")))]);
    let tree = src.tree_after(Some(&c2), &[("db/note/b.vtx", Some(x_at("b", "s")))]);
    let m = src.commit(&[&c2, &s1], T0 + 3, tree);
    let mut b = mem();
    load(&mut b, &mut src, &c2);
    let before = snap_state(&b);
    assert!(matches!(try_load(&mut b, &mut src, &c1), Err(cretula::Error::Diverged)), "rewind");
    assert!(matches!(try_load(&mut b, &mut src, &s1), Err(cretula::Error::Diverged)), "other branch");
    assert_eq!(snap_state(&b), before, "a refused replay changes nothing");
    let rep = load(&mut b, &mut src, &m);
    assert_eq!(rep.steps.len(), 1);
    let after = snap_state(&b);
    let rep = load(&mut b, &mut src, &m);
    assert!(rep.steps.is_empty(), "the same target again does nothing");
    assert_eq!(snap_state(&b), after);
    // A cursor on the second-parent side cannot continue to the merge.
    let mut b2 = mem();
    load(&mut b2, &mut src, &s1);
    assert!(matches!(try_load(&mut b2, &mut src, &m), Err(cretula::Error::Diverged)));
}

fn draft(b: &mut dyn Backend, name: &str) -> Hash {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
    let s = header(name, &[], &[]);
    let mut i = 0u8;
    let (_, head) = session::open_session(&mut *txn, &s, (T0 + 10_000_000) * 1000, &mut || {
        i += 1;
        Ok([i; 16])
    })
    .expect("open session");
    txn.commit(head, Durability::Full).expect("commit");
    head.commit
}

fn mark_dumped(b: &mut dyn Backend, commit: Hash) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    dump::set_dumped(&mut *txn, &DumpMarker { commit, digest: Hash::ZERO }).expect("mark");
    let h = txn.head();
    txn.commit(h, Durability::Full).expect("commit");
}

fn archives(b: &dyn Backend) -> Vec<(String, Hash)> {
    snap_state(b).4.into_iter().filter(|(n, _)| n.starts_with(ARCHIVE_PREFIX)).collect()
}

#[test]
fn local_drafts_dirty_dumped_and_set_aside() {
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", Some(x_at("a", "2")))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/note/a.vtx", Some(x_at("a", "3")))]);
    let mut b = mem();
    load(&mut b, &mut src, &c1);
    let d1 = draft(&mut b, "draft1");
    let before = snap_state(&b);
    assert!(matches!(try_load(&mut b, &mut src, &c2), Err(cretula::Error::Dirty)), "undumped draft");
    assert_eq!(snap_state(&b), before);
    mark_dumped(&mut b, d1);
    let rep = load(&mut b, &mut src, &c2);
    let name = rep.archived.clone().expect("archived");
    assert_eq!(archives(&b), vec![(name, d1)], "the dumped draft is archived without asking");
    assert_eq!(rep.draft_same_root, Some(false));
    let st = snap_state(&b);
    assert_eq!(Some(st.0), st.3, "head and main are the replayed commit");
    load(&mut b, &mut src, &c2);
    assert_eq!(archives(&b).len(), 1, "the same target again adds no archive");
    let d2 = draft(&mut b, "draft2");
    let mut opts = Options::new(T0 * 1000 + 5);
    opts.set_aside_local = true;
    let rep = replay::load_git(&mut b, &mut src, &hex(&c3), &opts).expect("set aside");
    assert!(rep.archived.is_some());
    assert!(archives(&b).iter().any(|(_, h)| *h == d2));
    // A draft on a store that was never replayed.
    let mut b = mem();
    let d = draft(&mut b, "early");
    mark_dumped(&mut b, d);
    let rep = load(&mut b, &mut src, &c2);
    assert_eq!(archives(&b), vec![(rep.archived.expect("archived"), d)]);
    assert_eq!(rep.steps.len(), 2);
}

#[test]
fn a_source_failure_changes_nothing() {
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", Some(x_at("a", "2")))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/note/a.vtx", Some(x_at("a", "3")))]);
    let mut b = mem();
    load(&mut b, &mut src, &c1);
    let before = snap_state(&b);
    src.fail_at = Some(c2.clone());
    assert!(try_load(&mut b, &mut src, &c3).is_err());
    assert_eq!(snap_state(&b), before, "cursor, head, pending, and main stay");
    src.fail_at = None;
    assert_eq!(load(&mut b, &mut src, &c3).steps.len(), 2);
}

#[test]
fn only_changed_paths_are_read() {
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1"))), ("db/note/b.vtx", Some(x_at("b", "1")))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/b.vtx", Some(x_at("b", "2")))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[]);
    let mut b = mem();
    load(&mut b, &mut src, &c3);
    assert_eq!(src.reads, vec![vec![b"db/note/a.vtx".to_vec(), b"db/note/b.vtx".to_vec()], vec![b"db/note/b.vtx".to_vec()], vec![]]);
}

// ---------------------------------------------------------------- purges

fn purge_record(id: &str, target: &Hash) -> Record {
    Record {
        table: "purge".into(),
        id: id.into(),
        fields: vec![Field { name: "target".into(), nonce: [5; 16], value: Value::Bytes(target.0.to_vec()) }],
    }
}

fn recognize(r: &Record) -> Option<Vec<Hash>> {
    if r.table != "purge" {
        return None;
    }
    match r.field("target") {
        Some(Value::Bytes(b)) => Some(vec![Hash(b.as_slice().try_into().ok()?)]),
        _ => None,
    }
}

struct MaskAll;

impl MaskDecision for MaskAll {
    fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
        MaskVerdict::Mask
    }
}

fn history_tables(r: &dyn BackendRead) -> BTreeSet<(String, Vec<u8>, Vec<u8>)> {
    let mut out = BTreeSet::new();
    for kv in history::TABLES {
        r.kv_scan(kv, KeyRange::all(), &mut |k, v| {
            out.insert((format!("{kv:?}"), k.to_vec(), v.to_vec()));
            ScanStep::Continue
        })
        .expect("scan");
    }
    out
}

#[test]
fn purges_are_held_by_default_and_masked_only_by_the_decision() {
    let secret = rec("note", "n1", &[("text", "secret")]);
    let v = secret.hash().expect("h");
    for masking in [false, true] {
        let mut src = Fake::new(20);
        let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(file("note", "a", std::slice::from_ref(&secret))))]);
        let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", Some(x_at("a", "public")))]);
        let c3 = src.child(Some(&c2), T0 + 2, &[("db/purge.vtx", Some(file("purge", "_", &[purge_record("p1", &v)])))]);
        let mut b = mem();
        let mask_all = MaskAll;
        let opts = Options {
            purge: Some(&recognize),
            decide: if masking { &mask_all } else { &HoldAll },
            policy: Hash(sha256(if masking { b"test/mask" } else { b"test/hold" })),
            ..Options::new(1)
        };
        let rep = replay::load_git(&mut b, &mut src, &hex(&c3), &opts).expect("load");
        let s = b.snapshot().expect("s");
        let repr = s.object(&v).expect("obj").expect("stored").repr;
        if masking {
            assert_eq!(repr, Repr::Masked, "an authorised purge masks");
            assert_eq!(rep.steps[2].masked, vec![v]);
            assert!(open_kind(&*s, "PurgeHeld").is_empty());
            let mut rebuilt = BTreeSet::new();
            HistoryBuilder
                .rebuild(&*s, &mut |kv, k, val| {
                    if history::TABLES.contains(&kv) {
                        rebuilt.insert((format!("{kv:?}"), k.to_vec(), val.to_vec()));
                    }
                    Ok(())
                })
                .expect("rebuild");
            assert_eq!(history_tables(&*s), rebuilt, "derived tables equal a rebuild after masking");
        } else {
            assert_eq!(repr, Repr::Full, "an unverified purge masks nothing");
            assert_eq!(open_kind(&*s, "PurgeHeld"), vec![vec!["purge".to_owned(), "p1".to_owned()]]);
            assert_eq!(replay::held_versions(&*s).expect("held"), [v].into_iter().collect(), "held versions show masked");
            assert!(replay::check_publish(&*s).is_err());
        }
    }
}

#[test]
fn replay_masks_in_one_place_only() {
    let src = include_str!("../src/replay.rs");
    assert_eq!(src.matches(".mask_object(").count(), 1, "mask_object is called from mask_version only");
    assert_eq!(src.matches("mask_version(").count(), 2, "mask_version is called from the decision branch only");
}

#[test]
fn masked_blocks_do_not_mask_a_stored_full_version() {
    let mut src = Fake::new(20);
    let r = rec("note", "x", &[("text", "kept")]);
    let m: Masked = r.mask().expect("mask");
    let masked_text = vtx::write(&vtx::Dump {
        table: "note".into(),
        scope: "b".into(),
        records: vec![vtx::Record::Masked {
            id: "x".into(),
            record_hash: m.hash().to_hex(),
            leaves: m.fields.iter().map(|(n, h)| vtx::Leaf { name: n.clone(), hash: h.to_hex() }).collect(),
        }],
    })
    .expect("write")
    .into_bytes();
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(file("note", "a", std::slice::from_ref(&r))))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/a.vtx", None), ("db/note/b.vtx", Some(masked_text))]);
    let mut b = mem();
    load(&mut b, &mut src, &c2);
    let s = b.snapshot().expect("s");
    assert_eq!(data_of(&*s)[&("note".to_owned(), "x".to_owned())], r.hash().expect("h"));
    assert_eq!(s.object(&r.hash().expect("h")).expect("o").expect("stored").repr, Repr::Full);
}

// ---------------------------------------------------------------- crash cuts

fn crash_state(b: &dyn Backend) -> (Hash, Option<Vec<u8>>, Option<Hash>, Option<Hash>) {
    let st = snap_state(b);
    (st.0, st.1, st.2, st.3)
}

#[test]
fn crash_cuts_keep_head_cursor_pending_and_main_together() {
    let mut src = Fake::new(20);
    let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(x_at("a", "1")))]);
    let c2 = src.child(Some(&c1), T0 + 1, &[("db/note/b.vtx", Some(x_at("b", "2")))]);
    let c3 = src.child(Some(&c2), T0 + 2, &[("db/note/a.vtx", Some(b"bad\n".to_vec()))]);
    let dir = FsPath::new("/crash");
    let cfg = replay::engine_config([9; 16], Hash::ZERO);
    let vfs = CrashVfs::new(dir);
    let mut b = LogBackend::create(vfs.clone(), dir, "r", cfg.clone()).expect("create");
    load(&mut b, &mut src, &c1);
    let a = crash_state(&b);
    let from = vfs.boundaries();
    load(&mut b, &mut src, &c3);
    let z = crash_state(&b);
    drop(b);
    let to = vfs.boundaries();
    let (mut olds, mut news) = (0, 0);
    for at in from..to {
        let cp = vfs.crash_at(at);
        for plan in [cp.keep_all(), cp.lose_all()] {
            let rv = cp.recover(&plan).expect("recover");
            let mut b = LogBackend::open(rv, dir, "r", cfg.clone()).expect("reopen");
            let got = crash_state(&b);
            if got == a {
                olds += 1;
                let rep = load(&mut b, &mut src, &c3);
                assert_eq!(rep.steps.len(), 2, "boundary {at}: the retry replays the batch once");
                assert_eq!(crash_state(&b), z, "boundary {at}: the retry ends where the first run did");
            } else {
                assert_eq!(got, z, "boundary {at}: head, cursor, pending, and main move together");
                news += 1;
                assert!(load(&mut b, &mut src, &c3).steps.is_empty());
            }
        }
    }
    assert!(olds > 0 && news > 0, "both outcomes reached ({olds} old, {news} new)");
}

#[test]
fn pending_ids_hold_no_git_id() {
    // Same content under different Git ids: same engine roots, same ids.
    let ids: Vec<(Hash, BTreeSet<Hash>)> = [1usize, 2]
        .iter()
        .map(|salt| {
            let mut src = Fake::new(20);
            src.order = vec![Vec::new(); *salt];
            let c1 = src.child(None, T0, &[("db/note/a.vtx", Some(b"bad\n".to_vec()))]);
            let mut b = mem();
            load(&mut b, &mut src, &c1);
            let s = b.snapshot().expect("s");
            (s.head().db_root, replay::open_pending(&*s).expect("o").iter().map(|p| p.id()).collect())
        })
        .collect();
    assert_eq!(ids[0], ids[1]);
}
