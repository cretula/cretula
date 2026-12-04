// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Checkpoints and resuming (four ways of replaying give the same steps),
//! the memory replay entry and step comparison, strict snapshots and
//! imports of Git revisions, and `rebuild --from-git`.

#![cfg(feature = "store")]

mod replay_common;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cretula::Hash;
use cretula::blame;
use cretula::ce::Value;
use cretula::commit;
use cretula::dump;
use cretula::error::{Error, Result};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::rebuild::{
    self, Adoption, ChainStep, CheckSource, RebuildOptions, RebuildOutcome, SnapRecord, SnapshotProblem, TreeFiles,
    TreeSource,
};
use cretula::record::{self, Masked, Record};
use cretula::replay::{self, MaskDecision, MaskVerdict, Options, ReplayState};
use cretula::storage::crash::CrashVfs;
use cretula::storage::log::{LogBackend, VerifyLevel};
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{FaultOp, MemVfs, OpenMode, OsVfs, Vfs, VfsFile};
use cretula::storage::{
    self, Backend, ReadStore, BackendConfig, BackendRead, Durability, LocalChange, ObjKind, ObjectWalker, Repr, SpaceBudget, WriteClass,
};
use cretula::systables::{self, SystemRecord};
use cretula::vtx;

use replay_common::{Fake, T0, at, edit, edits, header, header_file, hex, rec};

const NAME: &str = "store";

fn cfg() -> BackendConfig {
    replay::engine_config([7; 16], Hash::ZERO)
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn dir() -> &'static Path {
    Path::new("/s")
}

fn log_create<V: Vfs + Clone>(vfs: &V) -> LogBackend<V> {
    LogBackend::create(vfs.clone(), dir(), NAME, cfg()).expect("create")
}

fn log_open<V: Vfs + Clone>(vfs: &V) -> LogBackend<V> {
    LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open")
}

fn opts() -> Options<'static> {
    Options::new(1)
}

fn note(id: &str, v: &str) -> Record {
    rec("note", id, &[("text", v)])
}

/// The history: root, non-data commit, bad file then fixed, a
/// duplicate id whose winner is removed, an undeclared change, two headers
/// in one commit, a two-parent merge with a clock going back, a far-future
/// clock, a bad file kept, and a duplicate whose winner removal changes
/// the record. `t` is the index of the tag point: no blocking entry open,
/// closed history behind it.
struct Fx {
    g: Fake,
    chain: Vec<Vec<u8>>,
    t: usize,
    blocked: usize,
}

fn fixture() -> Fx {
    let mut g = Fake::new(20);
    let mut chain = Vec::new();
    let h0 = header("h0", &[("note", "x"), ("note", "y")], &[]);
    let c0 = g.child(
        None,
        T0,
        &edits(&[edit(at("note", "a", &[note("x", "1"), note("y", "1")])), edit(header_file(&h0))]),
    );
    chain.push(c0.clone());
    let c1 = g.child(Some(&c0), T0 + 10, &[]);
    chain.push(c1.clone());
    let c2 = g.child(Some(&c1), T0 + 20, &[("db/note/b.vtx", Some(b"garbage\n".to_vec()))]);
    chain.push(c2.clone());
    let blocked = 2;
    let h3 = header("h3", &[("note", "z")], &[]);
    let c3 = g.child(
        Some(&c2),
        T0 + 15,
        &edits(&[
            edit(at("note", "b", &[note("z", "1")])),
            edit(at("note", "c", &[note("x", "1")])),
            edit(header_file(&h3)),
        ]),
    );
    chain.push(c3.clone());
    let c4 = g.child(Some(&c3), T0 + 40, &edits(&[edit(at("note", "a", &[note("y", "1")]))]));
    chain.push(c4.clone());
    let t = 4;
    let c5 = g.child(Some(&c4), T0 + 50, &edits(&[edit(at("note", "a", &[note("y", "2")]))]));
    chain.push(c5.clone());
    let h6a = header("h6a", &[("note", "w")], &[]);
    let h6b = header("h6b", &[("note", "v")], &[]);
    let c6 = g.child(
        Some(&c5),
        T0 + 60,
        &edits(&[
            edit(at("note", "d", &[note("v", "1"), note("w", "1")])),
            edit(header_file(&h6a)),
            edit(header_file(&h6b)),
        ]),
    );
    chain.push(c6.clone());
    let hs = header("hs", &[("note", "u")], &[]);
    let side_list = [edit(at("note", "e", &[note("u", "1")])), edit(header_file(&hs))];
    let side_edits = edits(&side_list);
    let side = g.child(Some(&c6), T0 + 65, &side_edits);
    let merged = g.tree_after(Some(&c6), &side_edits);
    let c7 = g.commit(&[&c6, &side], T0 + 30, merged);
    chain.push(c7.clone());
    let c8 = g.child(Some(&c7), T0 + 100_000_000, &edits(&[edit(at("note", "a", &[note("y", "3")]))]));
    chain.push(c8.clone());
    let c9 = g.child(Some(&c8), T0 + 100_000_100, &[("db/note/d.vtx", Some(b"broken\n".to_vec()))]);
    chain.push(c9.clone());
    let c10 = g.child(Some(&c9), T0 + 100_000_200, &edits(&[edit(at("note", "f", &[note("y", "9")]))]));
    chain.push(c10.clone());
    let c11 = g.child(Some(&c10), T0 + 100_000_300, &[("db/note/a.vtx", None)]);
    chain.push(c11);
    Fx { g, chain, t, blocked }
}

fn tip(fx: &Fx) -> String {
    hex(fx.chain.last().expect("tip"))
}

/// Everything the four replay paths compare about a replayed store.
#[derive(Debug, PartialEq, Eq)]
struct Look {
    steps: Vec<ChainStep>,
    state: ReplayState,
    data: BTreeMap<(String, String), Hash>,
    open: BTreeSet<(String, Vec<String>, i64)>,
    closed: Vec<(Hash, i64)>,
    cands: Vec<Vec<(String, Hash)>>,
    hist: Vec<String>,
    blame: Vec<String>,
}

fn look(r: &dyn BackendRead) -> Look {
    let keys = ["x", "y", "z", "v", "w", "u"];
    let mut closed: Vec<(Hash, i64)> = replay::closed_pending(r).expect("closed").into_iter().map(|(p, t)| (p.id(), t)).collect();
    closed.sort();
    Look {
        steps: rebuild::chain_steps(r).expect("steps"),
        state: replay::state(r).expect("state").expect("replayed"),
        data: replay_common::db_of(r),
        open: replay_common::open_of(r),
        closed,
        cands: keys.iter().map(|k| replay::candidates(r, "note", k).expect("cands")).collect(),
        hist: keys.iter().map(|k| format!("{:?}", history::history(r, "note", k).expect("hist"))).collect(),
        blame: keys.iter().map(|k| format!("{:?}", blame::blame(r, "note", k).expect("blame"))).collect(),
    }
}

fn ids(rep: &replay::LoadReport) -> Vec<Hash> {
    rep.steps.iter().map(|s| s.replay_id).collect()
}

fn full_replay(fx: &mut Fx) -> (MemBackend, Vec<Hash>) {
    let mut b = mem();
    let tip = tip(fx);
    let rep = replay::load_git(&mut b, &mut fx.g, &tip, &opts()).expect("load");
    assert_eq!(rep.steps.len(), fx.chain.len());
    (b, ids(&rep))
}

fn want(fx: &mut Fx) -> Look {
    let (a, _) = full_replay(fx);
    look(&*a.snapshot().expect("a"))
}

// ---------------------------------------------------------------- four replay paths

#[test]
fn four_replay_paths_give_the_same_steps() {
    let mut fx = fixture();
    let tip = tip(&fx);
    // A: one batch from an empty store.
    let (a, a_ids) = full_replay(&mut fx);
    let want = look(&*a.snapshot().expect("s"));
    assert!(want.open.iter().any(|(k, _, _)| k == "TimeClamped"), "far-future clock");
    assert!(want.open.iter().any(|(k, _, _)| k == "Unparseable"), "bad file kept");
    assert!(want.open.iter().any(|(k, _, _)| k == "Unattributed"), "undeclared change");
    assert!(!want.closed.is_empty(), "closed history");

    // B: one commit per load, reopening the log store every time.
    let vfs = MemVfs::new();
    drop(log_create(&vfs));
    let mut b_ids = Vec::new();
    for c in &fx.chain {
        let mut b = log_open(&vfs);
        b_ids.extend(ids(&replay::load_git(&mut b, &mut fx.g, &hex(c), &opts()).expect("step")));
    }
    assert_eq!(b_ids, a_ids, "B: every prefix has the same replay_id");
    let b = log_open(&vfs);
    assert_eq!(look(&*b.snapshot().expect("s")), want, "B");
    assert_eq!(b.verify(VerifyLevel::Full).expect("verify").derived_matches, Some(true));
    drop(b);

    // C: half, delete `.vidx`, reopen, the rest.
    let vfs = MemVfs::new();
    let mut c = log_create(&vfs);
    let mid = fx.chain.len() / 2;
    let mut c_ids = ids(&replay::load_git(&mut c, &mut fx.g, &hex(&fx.chain[mid]), &opts()).expect("half"));
    drop(c);
    vfs.remove(&dir().join(format!("{NAME}.vidx"))).expect("rm vidx");
    let mut c = log_open(&vfs);
    c_ids.extend(ids(&replay::load_git(&mut c, &mut fx.g, &tip, &opts()).expect("rest")));
    assert_eq!(c_ids, a_ids, "C");
    assert_eq!(look(&*c.snapshot().expect("s")), want, "C");
    drop(c);

    // D: a published tag at T, then from its checkpoint into an isolated
    // store, with the trusted replay_id of the consumed state.
    let mut d = mem();
    let first = ids(&replay::load_git(&mut d, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("to T"));
    assert_eq!(first[..], a_ids[..=fx.t], "D: prefix");
    let cp = rebuild::publish_tag(&mut d, "tag/t1", None).expect("tag");
    assert_eq!(cp.replay_id, a_ids[fx.t], "the checkpoint is the state at T");
    replay::load_git(&mut d, &mut fx.g, &tip, &opts()).expect("rest");
    let mut e = mem();
    let resumed = {
        let s = d.snapshot().expect("s");
        rebuild::resume_from_checkpoint(&mut e, &*s, &cp.commit, Some(&cp.replay_id), &mut fx.g, &tip, &opts()).expect("resume")
    };
    assert_eq!(ids(&resumed)[..], a_ids[fx.t + 1..], "D: suffix from the checkpoint");
    assert_eq!(look(&*e.snapshot().expect("s")), want, "D");
    assert_eq!(look(&*d.snapshot().expect("s")), want, "the source store is not touched");
}

#[test]
fn a_checkpoint_with_blocking_entries_restores_its_state() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let (_, a_ids) = full_replay(&mut fx);
    let mut b = mem();
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.blocked]), &opts()).expect("to bad");
    assert!(matches!(rebuild::publish_tag(&mut b, "tag/bad", None), Err(Error::Pending { .. })), "the gate holds");
    let cp = rebuild::record_checkpoint(&mut b).expect("test checkpoint");
    replay::load_git(&mut b, &mut fx.g, &tip, &opts()).expect("rest");
    let mut e = mem();
    let s = b.snapshot().expect("s");
    let rep = rebuild::resume_from_checkpoint(&mut e, &*s, &cp.commit, None, &mut fx.g, &tip, &opts()).expect("resume");
    assert_eq!(ids(&rep)[..], a_ids[fx.blocked + 1..]);
}

#[test]
fn checkpoints_stay_out_of_replay_id_and_keep_their_commits() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let mut b = mem();
    let rep = replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("to T");
    let before = b.snapshot().expect("s").local().pending;
    let cp = rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
    {
        let s = b.snapshot().expect("s");
        assert_ne!(s.local().pending, before, "pending is now a pointer");
        assert_eq!(replay::state(&*s).expect("st").expect("some").id().expect("id"), rep.steps.last().expect("last").replay_id, "replay_id unchanged");
        assert_eq!(rebuild::checkpoints(&*s).expect("cps").get(&cp.commit), Some(&cp.state));
    }
    assert_eq!(rebuild::publish_tag(&mut b, "tag/t1", None).expect("again"), cp, "same tag, same commit");
    let more = replay::load_git(&mut b, &mut fx.g, &tip, &opts()).expect("rest");
    let s = b.snapshot().expect("s");
    let reach = storage::reachable(&*s, &replay::WALKER).expect("reachable");
    assert!(reach.contains(&cp.state), "the checkpoint state is walked");
    for root in replay::read_state(&*s, &cp.state).expect("cp state").roots() {
        assert!(reach.contains(&root), "the checkpoint's trees are walked");
    }
    // The entry keeps its commit.
    let entry = replay::encode_checkpoint(&cp.state, &cp.commit);
    assert_eq!(replay::WALKER.children(ObjKind::PENDING, Repr::Full, &entry).expect("edges"), vec![cp.state, cp.commit]);
    assert_eq!(rebuild::checkpoints(&*s).expect("cps").len(), 1, "load_git carries the checkpoints");
    assert_eq!(replay::state(&*s).expect("st").expect("some").id().expect("id"), more.steps.last().expect("last").replay_id);
    let (a, _) = full_replay(&mut fx);
    assert_eq!(replay::state(&*a.snapshot().expect("a")).expect("st"), replay::state(&*s).expect("st"));
    drop(s);
    assert!(matches!(rebuild::publish_tag(&mut b, "proposal/x", None), Err(Error::Invalid { .. })));
}

/// Points the checkpoint of `commit` at `state` (a forged entry).
fn forge_checkpoint(b: &mut dyn Backend, commit: &Hash, state: &Hash) {
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("txn");
    let (sh, mut l) = rebuild::local_roots(&*txn).expect("roots");
    let entry = txn.put_object(ObjKind::PENDING, &replay::encode_checkpoint(state, commit)).expect("entry");
    let mut e = BTreeMap::new();
    e.insert(commit.0.to_vec(), Some(entry));
    let up = prolly::apply(&StoreNodes(&*txn), &l.checkpoints, &e).expect("apply");
    write_nodes(&mut *txn, &up.nodes).expect("nodes");
    l.checkpoints = up.root;
    let ptr = replay::pending_object(&mut *txn, sh, &l).expect("ptr");
    txn.set_local(LocalChange::SetPending(ptr)).expect("set");
    let h = txn.head();
    txn.commit(h, Durability::Full).expect("commit");
}

#[test]
fn stored_checkpoints_are_checked_and_trust_binds_the_consumed_state() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let mut b = mem();
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t - 1]), &opts()).expect("to T-1");
    let early = rebuild::record_checkpoint(&mut b).expect("early");
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("to T");
    let cp = rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
    // The wrong trusted value is refused for the consumed state.
    let mut e = mem();
    assert!(matches!(
        rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &cp.commit, Some(&early.replay_id), &mut fx.g, &tip, &opts()),
        Err(Error::Tampered { .. })
    ));
    // A forged entry (another commit's state under T) is caught when read,
    // when the tag is published again, and when resuming.
    forge_checkpoint(&mut b, &cp.commit, &early.state);
    assert!(rebuild::checkpoints(&*b.snapshot().expect("s")).is_err());
    assert!(rebuild::publish_tag(&mut b, "tag/t1", None).is_err(), "republish checks the stored entry");
    let mut e = mem();
    assert!(rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &cp.commit, None, &mut fx.g, &tip, &opts()).is_err());
}

#[test]
fn resuming_never_writes_a_published_store() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let mut b = mem();
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("to T");
    let cp = rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
    replay::load_git(&mut b, &mut fx.g, &tip, &opts()).expect("rest");
    let before = b.snapshot().expect("s").local_hash().expect("h");
    // Into a non-empty store: refused.
    let mut used = mem();
    replay::load_git(&mut used, &mut fx.g, &hex(&fx.chain[0]), &opts()).expect("used");
    assert!(matches!(
        rebuild::resume_from_checkpoint(&mut used, &*b.snapshot().expect("s"), &cp.commit, None, &mut fx.g, &tip, &opts()),
        Err(Error::Invalid { .. })
    ));
    // A suffix failure: the published store is untouched.
    fx.g.fail_at = Some(fx.chain[fx.t + 2].clone());
    let mut e = mem();
    assert!(rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &cp.commit, None, &mut fx.g, &tip, &opts()).is_err());
    fx.g.fail_at = None;
    assert_eq!(b.snapshot().expect("s").local_hash().expect("h"), before);
    // Rules and ancestry.
    let mut other = opts();
    other.policy = Hash([1; 32]);
    let mut e = mem();
    assert!(matches!(
        rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &cp.commit, None, &mut fx.g, &tip, &other),
        Err(Error::Invalid { .. })
    ));
    let off = fx.g.child(Some(&fx.chain[1]), T0 + 500, &edits(&[edit(at("note", "q", &[note("q", "1")]))]));
    let mut e = mem();
    assert!(matches!(
        rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &cp.commit, None, &mut fx.g, &hex(&off), &opts()),
        Err(Error::Diverged)
    ));
    assert!(matches!(
        rebuild::resume_from_checkpoint(&mut e, &*b.snapshot().expect("s"), &Hash([9; 32]), None, &mut fx.g, &tip, &opts()),
        Err(Error::NotFound)
    ));
}

// ---------------------------------------------------------------- memory replay and comparison

fn step(t: i64, open: &[u8]) -> ChainStep {
    ChainStep {
        git: Vec::new(),
        commit: Hash::ZERO,
        time_ms: t,
        db_root: Hash([1; 32]),
        level_roots: Vec::new(),
        state_hash: Hash([2; 32]),
        session: Hash([3; 32]),
        attribution: None,
        open: open.iter().map(|b| Hash([*b; 32])).collect(),
        opened: BTreeSet::new(),
        closed: BTreeSet::new(),
    }
}

#[test]
fn memory_replay_and_step_comparison() {
    let mut fx = fixture();
    let (a, _) = full_replay(&mut fx);
    let t1 = tip(&fx);
    let (m, rep) = rebuild::replay_in_memory(&mut fx.g, &t1, &opts()).expect("mem");
    let left = rebuild::chain_steps(&*a.snapshot().expect("a")).expect("l");
    let right = rebuild::chain_steps(&*m.snapshot().expect("m")).expect("r");
    assert_eq!(rep.steps.len(), right.len());
    assert_eq!(rebuild::first_difference(&left, &right), None);
    let mut alt = fixture();
    let c5 = alt.chain[5].clone();
    let tree = alt.g.tree_after(Some(&alt.chain[4]), &edits(&[edit(at("note", "a", &[note("y", "other")]))]));
    alt.g.commits.get_mut(&c5).expect("c5").tree = tree;
    let t2 = tip(&alt);
    let (o, _) = rebuild::replay_in_memory(&mut alt.g, &t2, &opts()).expect("alt");
    let other = rebuild::chain_steps(&*o.snapshot().expect("o")).expect("o");
    let d = rebuild::first_difference(&left, &other).expect("differs");
    assert_eq!(d.step, 5);
    assert!(d.hard && d.fields.contains(&"db_root") && d.fields.contains(&"state_hash"), "{:?}", d.fields);
    let d = rebuild::first_difference(&left, &left[..3]).expect("shorter");
    assert_eq!((d.step, d.fields.clone(), d.hard), (3, vec!["length"], true));
}

#[test]
fn only_the_pending_history_may_differ() {
    // Open set differs at a middle step only: history, not hard.
    let a = vec![step(1, &[]), step(2, &[7]), step(3, &[])];
    let b = vec![step(1, &[]), step(2, &[]), step(3, &[])];
    let d = rebuild::first_difference(&a, &b).expect("differs");
    assert_eq!((d.step, d.hard, d.fields.clone()), (1, false, vec!["pending"]));
    // The current (last) pending set is hard.
    let c = vec![step(1, &[]), step(2, &[7]), step(3, &[7])];
    assert!(rebuild::first_difference(&a, &c).expect("d").hard);
    // An entry opened and closed in one step is still compared.
    let mut x = step(2, &[]);
    x.opened.insert(Hash([5; 32]));
    x.closed.insert(Hash([5; 32]));
    let d = rebuild::first_difference(&[step(1, &[]), x, step(3, &[])], &b).expect("same-step entry");
    assert_eq!(d.fields, vec!["opened", "closed"]);
    assert!(!d.hard);
    // A history difference before a hard one is still hard overall.
    let mut h = b.clone();
    h[2].db_root = Hash([9; 32]);
    let d = rebuild::first_difference(&a, &h).expect("d");
    assert_eq!((d.step, d.hard, d.first_hard), (1, true, Some(2)));
    // chain_steps records same-step open/close events from a real store.
    let mut fx = fixture();
    let (s, _) = full_replay(&mut fx);
    let steps = rebuild::chain_steps(&*s.snapshot().expect("s")).expect("steps");
    assert!(steps.iter().any(|s| !s.closed.is_empty()), "close events are kept per step");
}

// ---------------------------------------------------------------- at_git and import

/// Whole trees of the fake repository by the strict rules.
struct FakeTrees<'a>(&'a Fake);

impl TreeSource for FakeTrees<'_> {
    fn tree(&mut self, rev: &str) -> Result<TreeFiles> {
        let c = self.0.commits.values().find(|c| hex(&c.oid) == rev).ok_or(Error::NotFound)?;
        Ok(TreeFiles {
            oid: c.oid.clone(),
            parents: c.parents.clone(),
            committer_secs: c.secs,
            files: c
                .tree
                .iter()
                .map(|(p, b)| (p.as_bytes().to_vec(), dump::classify(p, b).map_err(|r| r.code().to_owned())))
                .collect(),
        })
    }
}

impl CheckSource for Fake {
    fn tree_entries(&mut self, commit: &[u8]) -> Result<Vec<(Vec<u8>, u32, Vec<u8>)>> {
        let c = self.commits.get(commit).ok_or(Error::NotFound)?;
        Ok(c.tree.iter().map(|(p, b)| (p.as_bytes().to_vec(), 0o100_644, sha256(b)[..self.id_len].to_vec())).collect())
    }
}

fn files_of(vfs: &MemVfs) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    vfs.paths().into_iter().map(|p| (p.clone(), vfs.contents(&p))).collect()
}

#[test]
fn at_git_is_strict_and_writes_nothing() {
    let mut fx = fixture();
    let vfs = MemVfs::new();
    let mut b = log_create(&vfs);
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[0]), &opts()).expect("load");
    let before = files_of(&vfs);
    let s = b.snapshot().expect("s");
    let snap = rebuild::at_git(&*s, &mut FakeTrees(&fx.g), &hex(&fx.chain[0])).expect("source").expect("strict");
    assert_eq!(snap.db_root, s.head().db_root, "a clean revision: same root as the replay");
    assert_eq!(snap.records, 3);
    assert_eq!(snap.record("note", "x").expect("x"), Some(SnapRecord::Full(note("x", "1"))));
    let bad = rebuild::at_git(&*s, &mut FakeTrees(&fx.g), &hex(&fx.chain[3])).expect("source").expect_err("duplicate");
    assert_eq!(
        bad.problems,
        vec![SnapshotProblem::Duplicate {
            table: "note".to_owned(),
            id: "x".to_owned(),
            paths: vec!["db/note/a.vtx".to_owned(), "db/note/c.vtx".to_owned()],
        }]
    );
    let bad = rebuild::at_git(&*s, &mut FakeTrees(&fx.g), &hex(&fx.chain[9])).expect("source").expect_err("bad");
    assert!(bad.problems.iter().any(|p| matches!(p, SnapshotProblem::Bad { path, .. } if path == b"db/note/d.vtx")));
    let two = fx.g.child(
        Some(&fx.chain[0]),
        T0 + 1,
        &[("db/note/p.vtx", Some(b"x\n".to_vec())), ("db/note/q.vtx", Some(b"y\n".to_vec()))],
    );
    let bad = rebuild::at_git(&*s, &mut FakeTrees(&fx.g), &hex(&two)).expect("source").expect_err("two");
    assert_eq!(bad.problems.len(), 2);
    let later = rebuild::at_git(&*s, &mut FakeTrees(&fx.g), &hex(&fx.chain[5])).expect("source").expect("ok");
    assert_eq!(later.record("note", "y").expect("y"), Some(SnapRecord::Full(note("y", "2"))));
    drop(s);
    assert!(matches!(rebuild::at_git(&*b.snapshot().expect("s"), &mut FakeTrees(&fx.g), "0000"), Err(Error::NotFound)));
    assert_eq!(files_of(&vfs), before, "no byte of the store changed");
}

#[test]
fn import_writes_one_parentless_reference_once() {
    let mut fx = fixture();
    let vfs = MemVfs::new();
    let mut b = log_create(&vfs);
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[1]), &opts()).expect("load");
    let (head, main, cursor) = {
        let s = b.snapshot().expect("s");
        (s.head().commit, s.local().refs.get("main").copied(), s.local().replay_cursor.clone())
    };
    let merge = fx.chain[7].clone();
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&merge)).expect("source").expect("ok");
    assert!(rep.created);
    assert_eq!(rep.reference, format!("proposal/git/{}", hex(&merge)));
    assert_eq!(rep.reference.len(), "proposal/git/".len() + 40, "the full id");
    let s = b.snapshot().expect("s");
    assert_eq!((s.head().commit, s.local().refs.get("main").copied(), s.local().replay_cursor.clone()), (head, main, cursor));
    let c = commit::read_commit(&*s, &rep.commit).expect("commit");
    let fc = &fx.g.commits[&merge];
    assert!(c.parents.is_empty() && c.attribution.is_none() && c.proposal.is_none() && c.impact.is_none());
    assert_eq!(c.time_ms, fc.secs * 1000);
    let git = c.git.clone().expect("git");
    assert_eq!((git.commit, git.parents.clone()), (merge.clone(), fc.parents.clone()), "git parents in order");
    let sess = cretula::session::Session::unattributed(Vec::new(), Vec::new(), c.time_ms).expect("s");
    assert_eq!(c.session, sess.id().expect("id"));
    commit::verify_commit(&*s, &c, false).expect("commit checks");
    let local = s.local_hash().expect("h");
    drop(s);
    let again = rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&merge)).expect("source").expect("ok");
    assert_eq!((again.created, again.commit), (false, rep.commit));
    drop(b);
    let mut b = log_open(&vfs);
    let before = files_of(&vfs);
    let again = rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&merge)).expect("source").expect("ok");
    assert_eq!((again.created, again.commit), (false, rep.commit));
    assert_eq!(b.snapshot().expect("s").local_hash().expect("h"), local);
    assert_eq!(files_of(&vfs), before, "a second import writes nothing");
    let bad = rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&fx.chain[9])).expect("source");
    assert!(bad.is_err());
    assert_eq!(files_of(&vfs), before, "an invalid snapshot writes nothing");
    let zero = fx.g.child(None, 0, &edits(&[edit(at("note", "a", &[note("x", "0")]))]));
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&zero)).expect("source").expect("ok");
    assert_eq!(commit::read_commit(&*b.snapshot().expect("s"), &rep.commit).expect("c").time_ms, 1);
}

// ---------------------------------------------------------------- purges

/// Recognises `claim` records naming one version in `target`.
fn recognize(r: &Record) -> Option<Vec<Hash>> {
    if r.table != "claim" {
        return None;
    }
    match r.field("target") {
        Some(Value::Str(s)) => systables::parse_hex(s).map(|h| vec![h]),
        _ => None,
    }
}

struct MaskAll;

impl MaskDecision for MaskAll {
    fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
        MaskVerdict::Mask
    }
}

const SECRET: &str = "SECRET-7f3a91c2-plaintext-value";

fn version(r: &Record) -> Hash {
    record::hash_full(&r.encode().expect("encode")).expect("hash")
}

/// c0 holds a secret value; c1 changes another record; c2 claims the
/// secret version. `checkpoint` records a checkpoint at c1, so a rebuild
/// replays in segments (the case where full text would reach the file).
fn secret_fixture() -> (Fake, Vec<Vec<u8>>, Hash) {
    let mut g = Fake::new(20);
    let h0 = header("s0", &[("note", "x"), ("note", "y")], &[]);
    let x = note("x", SECRET);
    let c0 = g.child(None, T0, &edits(&[edit(at("note", "a", &[x.clone(), note("y", "1")])), edit(header_file(&h0))]));
    let h1 = header("s1", &[("note", "y")], &[]);
    let c1 = g.child(Some(&c0), T0 + 10, &edits(&[edit(at("note", "a", &[x.clone(), note("y", "2")])), edit(header_file(&h1))]));
    let claim = rec("claim", "k1", &[("target", &version(&x).to_hex())]);
    let c2 = g.child(Some(&c1), T0 + 20, &edits(&[edit(at("claim", "a", &[claim]))]));
    (g, vec![c0, c1, c2], version(&x))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn with_secret(vfs: &MemVfs, pick: &dyn Fn(&str) -> bool) -> Vec<String> {
    vfs.paths()
        .into_iter()
        .filter(|p| pick(&p.to_string_lossy()))
        .filter(|p| vfs.contents(p).is_some_and(|b| contains(&b, SECRET.as_bytes())))
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn an_erased_version_never_reaches_the_rebuilt_file() {
    let (mut g, chain, xv) = secret_fixture();
    let recog = |r: &Record| recognize(r);
    let mut o = Options::new(1);
    o.purge = Some(&recog);
    o.decide = &MaskAll;
    o.policy = Hash([0x77; 32]);
    let vfs = MemVfs::new();
    {
        let mut b = log_create(&vfs);
        replay::load_git(&mut b, &mut g, &hex(&chain[1]), &o).expect("to c1");
        rebuild::record_checkpoint(&mut b).expect("checkpoint");
        replay::load_git(&mut b, &mut g, &hex(&chain[2]), &o).expect("to c2");
        let s = b.snapshot().expect("s");
        assert_eq!(s.object(&xv).expect("o").expect("x").repr, Repr::Masked, "erased in the old store");
    }
    // Kept path (a different history): the temporary file holds no full text.
    let mut alt = g.clone();
    let c1 = chain[1].clone();
    let t = alt.tree_after(Some(&chain[0]), &edits(&[edit(at("note", "a", &[note("x", SECRET), note("y", "other")]))]));
    alt.commits.get_mut(&c1).expect("c1").tree = t;
    let ro = RebuildOptions::new(Options { purge: Some(&recog), decide: &MaskAll, policy: Hash([0x77; 32]), ..Options::new(1) });
    let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut alt, &hex(&chain[2]), &ro).expect("runs");
    assert!(matches!(out, RebuildOutcome::Different { .. }));
    assert!(with_secret(&vfs, &|p| p.contains("-rebuild-")).is_empty(), "kept temporary store");
    // Interrupted path: nothing left with the text.
    g.fail_at = Some(chain[2].clone());
    assert!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[2]), &ro).is_err());
    g.fail_at = None;
    assert!(with_secret(&vfs, &|p| p.contains("-rebuild-")).is_empty(), "interrupted");
    // Published path.
    let seen = RefCell::new(Vec::new());
    let hook = |t: &str| seen.borrow_mut().extend(with_secret(&vfs, &|p| p.contains(t)));
    let ro = RebuildOptions {
        before_lock: Some(&hook),
        ..RebuildOptions::new(Options { purge: Some(&recog), decide: &MaskAll, policy: Hash([0x77; 32]), ..Options::new(1) })
    };
    let RebuildOutcome::Published(r) = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[2]), &ro).expect("rebuild") else {
        panic!("not published")
    };
    assert!(seen.borrow().is_empty(), "the verified temporary file holds no full text");
    assert_eq!(r.erased, 1);
    assert!(with_secret(&vfs, &|p| p.ends_with(&format!("/{NAME}.vlog"))).is_empty(), "the active file holds no full text");
    let b = log_open(&vfs);
    let s = b.snapshot().expect("s");
    assert_eq!(s.object(&xv).expect("o").expect("x").repr, Repr::Masked);
    assert!(rebuild::erased_versions(&*s).expect("erased").contains(&xv), "the erasure is carried");
    assert!(storage::reachable(&*s, &replay::WALKER).expect("reach").contains(&xv), "and kept reachable");
    let snap = rebuild::at_git(&*s, &mut FakeTrees(&g), &hex(&chain[0])).expect("src").expect("ok");
    assert!(matches!(snap.record("note", "x").expect("x"), Some(SnapRecord::Masked(_))));
    drop(s);
    // A later load of the full text keeps it masked; a seeded store too.
    let mut e = mem();
    let s = b.snapshot().expect("s");
    let at = *rebuild::checkpoints(&*s).expect("cps").keys().next().expect("one");
    rebuild::seed_from_checkpoint(&mut e, &*s, &at, None).expect("seed");
    assert!(rebuild::erased_versions(&*e.snapshot().expect("e")).expect("erased").contains(&xv), "seed carries current erasures");
}

#[test]
fn import_views_keep_holds_source_masks_and_strict_identity() {
    let (mut g, chain, xv) = secret_fixture();
    let recog = |r: &Record| recognize(r);
    let mut o = Options::new(1);
    o.purge = Some(&recog);
    o.policy = Hash([0x78; 32]);
    let vfs = MemVfs::new();
    let mut b = log_create(&vfs);
    replay::load_git(&mut b, &mut g, &hex(&chain[2]), &o).expect("held");
    assert!(replay::held_versions(&*b.snapshot().expect("s")).expect("held").contains(&xv));
    // Held version, stored full: the import view shows it masked.
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&chain[0])).expect("src").expect("ok");
    let s = b.snapshot().expect("s");
    assert_eq!(s.object(&xv).expect("o").expect("x").repr, Repr::Full, "the local original stays");
    let view = rebuild::import_snapshot(&*s, &rep.reference).expect("view");
    assert!(matches!(view.record("note", "x").expect("x"), Some(SnapRecord::Masked(_))), "held: masked in the import view");
    drop(s);
    // Source masked block over a stored full version.
    let y2 = note("y", "2");
    let masked_file = vtx::write(&vtx::Dump {
        table: "note".to_owned(),
        scope: "a".to_owned(),
        records: vec![live(&note("x", SECRET)), masked_block(&y2)],
    })
    .expect("write")
    .into_bytes();
    let mc = g.child(Some(&chain[1]), T0 + 30, &[("db/note/a.vtx", Some(masked_file))]);
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("accepted");
    drop(b);
    let b = log_open(&vfs);
    let s = b.snapshot().expect("s");
    assert_eq!(s.object(&version(&y2)).expect("o").expect("y").repr, Repr::Full);
    let view = rebuild::import_snapshot(&*s, &rep.reference).expect("view");
    assert!(matches!(view.record("note", "y").expect("y"), Some(SnapRecord::Masked(_))), "the source's mask survives a reopen");
    drop(s);
    drop(b);
    // A reference naming another parentless commit is not taken as the import.
    let mut b = log_open(&vfs);
    let other = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&chain[1])).expect("src").expect("ok");
    {
        // A parentless commit with mc's Git id and parents but another root.
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("txn");
        let mut c = commit::read_commit(&*txn, &other.commit).expect("c");
        let fc = &g.commits[&mc];
        c.git = Some(commit::GitSource {
            commit: mc.clone(),
            parents: fc.parents.clone(),
        });
        let forged = commit::write_commit(&mut *txn, &c).expect("forged");
        commit::set_ref(&mut *txn, &rebuild::import_ref(&mc), forged.commit).expect("ref");
        let h = txn.head();
        txn.commit(h, Durability::Full).expect("commit");
    }
    assert!(rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).is_err(), "identity is checked, not just the Git id");
}

fn live(r: &Record) -> vtx::Record {
    vtx::Record::Live {
        id: r.id.clone(),
        fields: r.fields.clone(),
    }
}

fn masked_block(r: &Record) -> vtx::Record {
    let m = Masked::decode(&record::mask_bytes(&r.encode().expect("e")).expect("m")).expect("d");
    vtx::Record::Masked {
        id: r.id.clone(),
        record_hash: m.hash().to_hex(),
        leaves: m
            .fields
            .iter()
            .map(|(n, h)| vtx::Leaf {
                name: n.clone(),
                hash: h.to_hex(),
            })
            .collect(),
    }
}

// ---------------------------------------------------------------- foreign checkpoints

#[test]
fn a_foreign_checkpoint_needs_trust_and_matching_files() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let want = want(&mut fx);
    let mut foreign = mem();
    replay::load_git(&mut foreign, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("foreign");
    let cp = rebuild::record_checkpoint(&mut foreign).expect("cp");
    let fs = foreign.snapshot().expect("f");
    // Hit.
    let mut e = mem();
    let (a, rep) = rebuild::adopt_foreign_checkpoint(&mut e, &*fs, &cp.commit, &cp.replay_id, &mut fx.g, &tip, &opts()).expect("adopt");
    assert_eq!(a, Adoption::Hit);
    assert_eq!(rep.steps.len(), fx.chain.len() - fx.t - 1);
    assert_eq!(look(&*e.snapshot().expect("e")), want);
    // Untrusted value: miss, full replay, same result.
    let mut e = mem();
    let (a, rep) = rebuild::adopt_foreign_checkpoint(&mut e, &*fs, &cp.commit, &Hash([1; 32]), &mut fx.g, &tip, &opts()).expect("adopt");
    assert!(matches!(a, Adoption::Miss(ref w) if w.contains("trusted")), "{a:?}");
    assert_eq!(rep.steps.len(), fx.chain.len());
    assert_eq!(look(&*e.snapshot().expect("e")), want);
    // A store of another history at the same Git ids, trusted by mistake:
    // its files differ from Git.
    let mut alt = fixture();
    for i in [3, fx.t] {
        let c = alt.chain[i].clone();
        let tree = alt.g.tree_after(Some(&c), &edits(&[edit(at("note", "b", &[note("z", "other")]))]));
        alt.g.commits.get_mut(&c).expect("c").tree = tree;
    }
    let mut af = mem();
    replay::load_git(&mut af, &mut alt.g, &hex(&alt.chain[fx.t]), &opts()).expect("alt");
    let acp = rebuild::record_checkpoint(&mut af).expect("cp");
    let mut e = mem();
    let (a, _) =
        rebuild::adopt_foreign_checkpoint(&mut e, &*af.snapshot().expect("a"), &acp.commit, &acp.replay_id, &mut fx.g, &tip, &opts()).expect("adopt");
    assert!(matches!(a, Adoption::Miss(ref w) if w.contains("blob")), "{a:?}");
    assert_eq!(look(&*e.snapshot().expect("e")), want);
    // A foreign closure holding a masked version: miss.
    let (mut g, chain, _) = secret_fixture();
    let recog = |r: &Record| recognize(r);
    let o = Options { purge: Some(&recog), decide: &MaskAll, policy: Hash([0x77; 32]), ..Options::new(1) };
    let mut mf = mem();
    replay::load_git(&mut mf, &mut g, &hex(&chain[2]), &o).expect("masked");
    let mcp = rebuild::record_checkpoint(&mut mf).expect("cp");
    let mut e = mem();
    let (a, _) = rebuild::adopt_foreign_checkpoint(&mut e, &*mf.snapshot().expect("m"), &mcp.commit, &mcp.replay_id, &mut g, &hex(&chain[2]), &o)
        .expect("adopt");
    assert!(matches!(a, Adoption::Miss(ref w) if w.contains("masked")), "{a:?}");
}

// ---------------------------------------------------------------- rebuild

fn old_store<V: Vfs + Clone>(fx: &mut Fx, vfs: &V, upto: usize) {
    let mut b = log_create(vfs);
    replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[upto]), &opts()).expect("old");
}

fn active_main<V: Vfs + Clone>(vfs: &V) -> Option<Hash> {
    log_open(vfs).snapshot().expect("s").local().refs.get("main").copied()
}

fn published(out: Result<RebuildOutcome>) -> Box<rebuild::Rebuilt> {
    match out.expect("rebuild") {
        RebuildOutcome::Published(r) => r,
        other => panic!("not published: {other:?}"),
    }
}

#[test]
fn rebuild_publishes_only_a_checked_equal_store() {
    let mut fx = fixture();
    let want = want(&mut fx);
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    let old_main;
    {
        let mut b = log_open(&vfs);
        rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
        rebuild::import_git_rev(&mut b, &mut FakeTrees(&fx.g), &hex(&fx.chain[7])).expect("s").expect("import");
        old_main = b.snapshot().expect("s").local().refs.get("main").copied();
    }
    let tip = tip(&fx);
    let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
    assert_eq!(r.steps, fx.chain.len());
    assert_eq!(r.checkpoints, 1, "the checkpoint moved by sequence number");
    assert!(r.not_moved.is_empty(), "{:?}", r.not_moved);
    let b = log_open(&vfs);
    let s = b.snapshot().expect("s");
    assert_eq!(look(&*s), want, "the rebuilt store equals a full replay");
    assert_eq!(s.local().refs.get("tag/t1"), Some(&want.steps[fx.t].commit), "tag moved");
    assert!(s.local().refs.contains_key(&rebuild::import_ref(&fx.chain[7])), "proposal kept");
    assert_eq!(b.verify(VerifyLevel::Full).expect("verify").derived_matches, Some(true));
    drop(s);
    drop(b);
    let old = LogBackend::open(vfs.clone(), dir(), &r.backup, cfg()).expect("backup opens");
    assert_eq!(old.snapshot().expect("s").local().refs.get("main").copied(), old_main);
    assert!(!vfs.paths().iter().any(|p| p.to_string_lossy().contains("-rebuild-")), "temporary store gone");
}

#[test]
fn from_tag_carries_every_checkpoint_and_checks_a_bare_tag() {
    let mut fx = fixture();
    let want = want(&mut fx);
    let tip = tip(&fx);
    // Checkpoints at step 2 and at the tag (step t + 1).
    let vfs = MemVfs::new();
    old_store(&mut fx, &vfs, 1);
    {
        let mut b = log_open(&vfs);
        rebuild::record_checkpoint(&mut b).expect("early");
        replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("to T");
        rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
    }
    let ro = RebuildOptions {
        from_tag: Some("tag/t1".to_owned()),
        ..RebuildOptions::new(opts())
    };
    let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro));
    assert!(r.from_checkpoint);
    assert_eq!(r.steps, fx.chain.len() - fx.t - 1, "only the suffix");
    assert_eq!(r.checkpoints, 2, "the seeded and the earlier checkpoint");
    assert_eq!(rebuild::checkpoints(&*log_open(&vfs).snapshot().expect("s")).expect("cps").len(), 2);
    assert_eq!(look(&*log_open(&vfs).snapshot().expect("s")), want);
    // A tag without a checkpoint: replayed to and checked.
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    {
        let mut b = log_open(&vfs);
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("txn");
        let h = txn.head();
        commit::set_ref(&mut *txn, "tag/bare", h.commit).expect("ref");
        txn.commit(h, Durability::Full).expect("commit");
    }
    let ro = RebuildOptions {
        from_tag: Some("tag/bare".to_owned()),
        ..RebuildOptions::new(opts())
    };
    let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro));
    assert!(!r.from_checkpoint);
    assert_eq!(r.steps, fx.chain.len());
    assert_eq!(look(&*log_open(&vfs).snapshot().expect("s")), want);
}

#[test]
fn the_published_file_is_the_one_that_was_checked() {
    let mut fx = fixture();
    let want = want(&mut fx);
    let tip = tip(&fx);
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    let mut alt = fixture();
    let c3 = alt.chain[3].clone();
    let tree = alt.g.tree_after(Some(&alt.chain[2]), &edits(&[edit(at("note", "b", &[note("z", "other")]))]));
    alt.g.commits.get_mut(&c3).expect("c3").tree = tree;
    let alt = RefCell::new(alt.g);
    // A second rebuild runs meanwhile and keeps its own store: no effect.
    let other = |vfs: &MemVfs| -> String {
        match rebuild::rebuild_from_git(vfs, dir(), NAME, &cfg(), &mut *alt.borrow_mut(), &tip, &RebuildOptions::new(opts())).expect("b") {
            RebuildOutcome::Different { temp, .. } => temp,
            RebuildOutcome::Published(_) => panic!("B published"),
        }
    };
    let hook = |mine: &str| assert_ne!(other(&vfs), mine, "own temporary names");
    let ro = RebuildOptions {
        before_lock: Some(&hook),
        ..RebuildOptions::new(opts())
    };
    published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro));
    assert_eq!(look(&*log_open(&vfs).snapshot().expect("s")), want, "A's own checked store");
    // The checked file is replaced before the lock: refused.
    let vfs2 = MemVfs::new();
    old_store(&mut fx, &vfs2, t);
    let main0 = active_main(&vfs2);
    assert_ne!(main0, None);
    let swap = |mine: &str| {
        let theirs = other(&vfs2);
        vfs2.rename(&dir().join(format!("{theirs}.vlog")), &dir().join(format!("{mine}.vlog"))).expect("swap");
    };
    let ro = RebuildOptions {
        before_lock: Some(&swap),
        ..RebuildOptions::new(opts())
    };
    assert!(rebuild::rebuild_from_git(&vfs2, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro).is_err());
    assert_eq!(active_main(&vfs2), main0, "the old store stays active");
}

#[test]
fn rebuild_keeps_the_old_store_on_failure_or_difference() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    let main = active_main(&vfs);
    let ro = RebuildOptions::new(opts());

    fx.g.fail_at = Some(fx.chain[6].clone());
    assert!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro).is_err());
    fx.g.fail_at = None;
    assert_eq!(active_main(&vfs), main, "old store unchanged");
    assert!(!vfs.paths().iter().any(|p| p.to_string_lossy().contains("-rebuild-")), "temporary store removed");

    // Another history: reported, nothing published, even when history-only
    // differences are allowed (these are hard).
    let mut alt = fixture();
    let c3 = alt.chain[3].clone();
    let tree = alt.g.tree_after(Some(&alt.chain[2]), &edits(&[edit(at("note", "b", &[note("z", "other")]))]));
    alt.g.commits.get_mut(&c3).expect("c3").tree = tree;
    let lenient = RebuildOptions {
        allow_history_only: true,
        ..RebuildOptions::new(opts())
    };
    let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut alt.g, &tip, &lenient).expect("runs");
    let RebuildOutcome::Different { temp, diff } = out else { panic!("published a different store") };
    assert_eq!(diff.step, 3);
    assert!(diff.hard);
    assert_eq!(active_main(&vfs), main);
    assert!(LogBackend::open(vfs.clone(), dir(), &temp, cfg()).is_ok(), "the new store is kept for the caller");

    // The old store moves before the lock: Stale.
    let hook = |_: &str| {
        let mut b = log_open(&vfs);
        rebuild::record_checkpoint(&mut b).expect("move the old store");
    };
    let ro2 = RebuildOptions {
        before_lock: Some(&hook),
        ..RebuildOptions::new(opts())
    };
    assert!(matches!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro2), Err(Error::Stale)));
    assert_eq!(active_main(&vfs), main);
    // Another handle holds the old store open: Busy, nothing changes.
    let holder = RefCell::new(None);
    let hold = |_: &str| *holder.borrow_mut() = Some(log_open(&vfs));
    let ro3 = RebuildOptions {
        before_lock: Some(&hold),
        ..RebuildOptions::new(opts())
    };
    assert!(matches!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro3), Err(Error::Busy { .. })));
    drop(holder.borrow_mut().take());
    assert_eq!(active_main(&vfs), main);
}

#[test]
fn failed_publishes_retry_on_the_same_old_store() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let (a, _) = full_replay(&mut fx);
    let new_main = a.snapshot().expect("a").local().refs.get("main").copied();
    for (label, inject) in [
        ("backup write cut short", 0u8),
        ("backup rename fails", 1),
        ("main rename fails", 2),
    ] {
        let vfs = MemVfs::new();
        let t = fx.t;
        old_store(&mut fx, &vfs, t);
        let main = active_main(&vfs);
        let fail = |_: &str| match inject {
            0 => vfs.fail_write_partial(0, 100, io::ErrorKind::Other),
            1 => vfs.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other),
            _ => vfs.fail_op(FaultOp::Rename, 1, io::ErrorKind::Other),
        };
        let ro = RebuildOptions {
            before_lock: Some(&fail),
            ..RebuildOptions::new(opts())
        };
        assert!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro).is_err(), "{label}");
        assert_eq!(active_main(&vfs), main, "{label}: the old store is active");
        let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
        assert_eq!(active_main(&vfs), new_main, "{label}: the same command succeeds on retry");
        let backup = LogBackend::open(vfs.clone(), dir(), &r.backup, cfg()).expect("backup");
        assert_eq!(backup.snapshot().expect("b").local().refs.get("main").copied(), main, "{label}: complete backup");
    }
    // The directory sync after the rename fails: not confirmed; the store
    // that opens is the complete new one.
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    let fail_sync = |_: &str| vfs.fail_op(FaultOp::SyncDir, 1, io::ErrorKind::Other);
    let ro = RebuildOptions {
        before_lock: Some(&fail_sync),
        ..RebuildOptions::new(opts())
    };
    let err = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro).expect_err("not confirmed");
    assert!(err.to_string().contains("not confirmed"), "{err}");
    assert_eq!(active_main(&vfs), new_main, "complete new store");
}

#[test]
fn crash_at_every_publish_event_leaves_a_complete_store() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let (a, _) = full_replay(&mut fx);
    let new_main = a.snapshot().expect("a").local().refs.get("main").copied();
    let cdir = Path::new("/crash");
    let vfs = CrashVfs::new(cdir);
    {
        let mut b = LogBackend::create(vfs.clone(), cdir, NAME, cfg()).expect("create");
        replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("old");
    }
    let old_main = LogBackend::open(vfs.clone(), cdir, NAME, cfg()).expect("o").snapshot().expect("s").local().refs.get("main").copied();
    let from = Cell::new(0);
    let mark = |_: &str| from.set(vfs.boundaries());
    let ro = RebuildOptions {
        before_lock: Some(&mark),
        ..RebuildOptions::new(opts())
    };
    published(rebuild::rebuild_from_git(&vfs, cdir, NAME, &cfg(), &mut fx.g, &tip, &ro));
    let to = vfs.boundaries();
    let (mut olds, mut news) = (0, 0);
    for at in from.get()..to {
        let cp = vfs.crash_at(at);
        for plan in [cp.keep_all(), cp.lose_all()] {
            let rv = cp.recover(&plan).expect("recover");
            let b = LogBackend::open(rv.clone(), cdir, NAME, cfg()).expect("reopen");
            b.verify(VerifyLevel::Full).expect("verify");
            let main = b.snapshot().expect("s").local().refs.get("main").copied();
            drop(b);
            if main == old_main {
                olds += 1;
                for p in rv.paths() {
                    let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if let Some(name) = n.strip_suffix(".vlog")
                        && name.contains("-backup-")
                    {
                        let bk = LogBackend::open(rv.clone(), cdir, name, cfg()).expect("backup");
                        assert_eq!(bk.snapshot().expect("s").local().refs.get("main").copied(), old_main, "boundary {at}");
                    }
                }
                let mut g = fx.g.clone();
                published(rebuild::rebuild_from_git(&rv, cdir, NAME, &cfg(), &mut g, &tip, &RebuildOptions::new(opts())));
                assert_eq!(
                    LogBackend::open(rv, cdir, NAME, cfg()).expect("o").snapshot().expect("s").local().refs.get("main").copied(),
                    new_main,
                    "boundary {at}: retry"
                );
            } else {
                assert_eq!(main, new_main, "boundary {at}: complete old or complete new");
                news += 1;
            }
        }
    }
    assert!(olds > 0 && news > 0, "both outcomes reached ({olds} old, {news} new)");
}

#[test]
fn rebuild_checks_seals_before_publishing() {
    let mut fx = fixture();
    let tip = tip(&fx);
    let vfs = MemVfs::new();
    old_store(&mut fx, &vfs, 1);
    let seal = |steps: &[ChainStep]| -> Result<()> {
        if steps.len() > 3 { Err(Error::Tampered { what: "seal root" }) } else { Ok(()) }
    };
    let mut ro = RebuildOptions::new(opts());
    ro.seal_check = Some(&seal);
    assert!(matches!(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro), Err(Error::Tampered { .. })));
    let main = active_main(&vfs);
    ro.seal_check = None;
    published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro));
    assert_ne!(active_main(&vfs), main);
}

// ---------------------------------------------------------------- masked history groups

/// The fixture with records of `note` files masked where `pick(commit
/// index, id)` says.
fn masked_history(pick: &dyn Fn(usize, &str) -> bool) -> Fx {
    let mut fx = fixture();
    let chain = fx.chain.clone();
    for (i, c) in chain.iter().enumerate() {
        let tree = fx.g.commits[c].tree.clone();
        for (p, bytes) in tree {
            let Ok(f) = dump::classify(&p, &bytes) else { continue };
            if f.dump.table != "note" && f.dump.table != "_sessions" {
                continue;
            }
            let records: Vec<vtx::Record> = f
                .dump
                .records
                .iter()
                .map(|r| match r.to_record(&f.dump.table) {
                    Some(full) if pick(i, &full.id) => masked_block(&full),
                    _ => r.clone(),
                })
                .collect();
            let out = vtx::write(&vtx::Dump {
                table: f.dump.table.clone(),
                scope: f.dump.scope.clone(),
                records,
            })
            .expect("write")
            .into_bytes();
            fx.g.commits.get_mut(c).expect("c").tree.insert(p, out);
        }
    }
    fx
}

fn masked_rebuild(src: &mut Fx, lenient: bool) -> RebuildOutcome {
    let mut fx = fixture();
    let vfs = MemVfs::new();
    let last = fx.chain.len() - 1;
    old_store(&mut fx, &vfs, last);
    let ro = RebuildOptions {
        allow_history_only: lenient,
        ..RebuildOptions::new(opts())
    };
    let t = tip(src);
    rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut src.g, &t, &ro).expect("rebuild")
}

#[test]
fn masked_in_scope_out_of_scope_and_random_masks() {
    // In scope: a data record version masked in Git keeps every promise.
    let mut fx = masked_history(&|i, id| i == 0 && id == "x");
    assert!(matches!(masked_rebuild(&mut fx, false), RebuildOutcome::Published(_)));
    // Out of scope: a declaring header masked changes roots; never published.
    let h0 = header("h0", &[("note", "x"), ("note", "y")], &[]).id().expect("id").to_hex();
    let mut fx = masked_history(&|i, id| i == 0 && id == h0);
    match masked_rebuild(&mut fx, true) {
        RebuildOutcome::Different { diff, .. } => assert!(diff.hard && diff.step == 0, "{diff:?}"),
        RebuildOutcome::Published(_) => panic!("a broken root was published"),
    }
    // Random in-scope masks of data records.
    for seed in 0..4u64 {
        let rng = RefCell::new(SplitMix64::new(0xE5B3_0900 + seed));
        let mut fx = masked_history(&|_, id| id.len() == 1 && rng.borrow_mut().next_below(3) == 0);
        assert!(matches!(masked_rebuild(&mut fx, false), RebuildOutcome::Published(_)), "seed {seed}");
    }
}

// ---------------------------------------------------------------- rename while a handle is open

/// A memory file system that refuses to rename or remove a file while any
/// handle on it is open.
#[derive(Clone, Default)]
struct WinVfs {
    inner: MemVfs,
    open: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
}

struct WinFile {
    f: <MemVfs as Vfs>::File,
    path: PathBuf,
    open: Arc<Mutex<BTreeMap<PathBuf, usize>>>,
}

impl Drop for WinFile {
    fn drop(&mut self) {
        let mut m = self.open.lock().expect("lock");
        if let Some(n) = m.get_mut(&self.path) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.path);
            }
        }
    }
}

impl VfsFile for WinFile {
    fn read_at(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        self.f.read_at(buf, off)
    }
    fn write_at(&self, buf: &[u8], off: u64) -> io::Result<()> {
        self.f.write_at(buf, off)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.f.set_len(len)
    }
    fn sync(&self) -> io::Result<()> {
        self.f.sync()
    }
    fn len(&self) -> io::Result<u64> {
        self.f.len()
    }
    fn try_lock(&self) -> io::Result<bool> {
        self.f.try_lock()
    }
    fn try_lock_shared(&self) -> io::Result<bool> {
        self.f.try_lock_shared()
    }
    fn unlock(&self) -> io::Result<()> {
        self.f.unlock()
    }
}

impl WinVfs {
    fn busy(&self, p: &Path) -> bool {
        self.open.lock().expect("lock").contains_key(p)
    }
}

impl Vfs for WinVfs {
    type File = WinFile;
    fn open(&self, path: &Path, mode: OpenMode) -> io::Result<WinFile> {
        let f = self.inner.open(path, mode)?;
        *self.open.lock().expect("lock").entry(path.to_path_buf()).or_insert(0) += 1;
        Ok(WinFile {
            f,
            path: path.to_path_buf(),
            open: self.open.clone(),
        })
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if self.busy(from) || self.busy(to) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file is open"));
        }
        self.inner.rename(from, to)
    }
    fn remove(&self, path: &Path) -> io::Result<()> {
        if self.busy(path) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "file is open"));
        }
        self.inner.remove(path)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.inner.sync_dir(dir)
    }
}

#[test]
fn no_data_file_handle_is_open_at_the_rename() {
    let mut fx = fixture();
    let want = want(&mut fx);
    let tip = tip(&fx);
    let vfs = WinVfs::default();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
    assert_eq!(look(&*log_open(&vfs).snapshot().expect("s")), want);
    assert!(LogBackend::open(vfs.clone(), dir(), &r.backup, cfg()).is_ok());
}

#[test]
fn rebuild_on_the_real_file_system() {
    let mut fx = fixture();
    let want = want(&mut fx);
    let tip = tip(&fx);
    let d = std::env::temp_dir().join(format!("e5b-rebuild-os-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    {
        let mut b = LogBackend::create(OsVfs, &d, NAME, cfg()).expect("create");
        replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("old");
    }
    let r = published(rebuild::rebuild_from_git(&OsVfs, &d, NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
    let b = LogBackend::open(OsVfs, &d, NAME, cfg()).expect("open");
    assert_eq!(look(&*b.snapshot().expect("s")), want);
    assert_eq!(b.verify(VerifyLevel::Full).expect("verify").derived_matches, Some(true));
    drop(b);
    assert!(LogBackend::open(OsVfs, &d, &r.backup, cfg()).is_ok(), "backup opens");
    let names: Vec<String> = std::fs::read_dir(&d).expect("ls").map(|e| e.expect("e").file_name().to_string_lossy().into_owned()).collect();
    assert!(!names.iter().any(|n| n.contains("-rebuild-")), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "{names:?}");
    let _ = std::fs::remove_dir_all(&d);
}

// ================================================================ publish follow-up
//
// Counterexamples for a writer between the last check and the rename,
// rewritten history, owner confirmation, crash boundaries, erased text,
// and masked import views.

mod publish_follow_up {
    use super::*;
    use cretula::storage::{RewritePlan, RewritePurpose, StoreIdentity};

    fn compact<V: Vfs + Clone>(b: &mut LogBackend<V>) {
        let plan = {
            let s = b.snapshot().expect("s");
            let m = b.meta();
            RewritePlan {
                purpose: RewritePurpose::Compact,
                base: StoreIdentity {
                    store_uuid: m.store_uuid,
                    generation: m.generation,
                    txn: s.head().txn,
                },
                base_head: s.head(),
                base_local: s.local_hash().expect("h"),
                keep: storage::reachable(&*s, &replay::WALKER).expect("reach"),
            }
        };
        let mut m = b.maintain().expect("maintain");
        m.rewrite(&plan, &replay::WALKER).expect("rewrite");
    }

    fn outcome(out: &Result<RebuildOutcome>) -> String {
        match out {
            Ok(RebuildOutcome::Published(_)) => "Published".to_owned(),
            Ok(RebuildOutcome::Different { diff, .. }) => format!("Different(step {}, hard {}, {:?})", diff.step, diff.hard, diff.fields),
            Err(e) => format!("Err({e})"),
        }
    }

    // ------------------------------------------------------------ writer before the rename

    /// Runs a writer on the temporary store at the first removal of
    /// `<name>.vidx` after it is armed: in `publish` that is after the last
    /// check of the temporary file and before the rename.
    #[derive(Clone)]
    struct HookVfs {
        inner: MemVfs,
        armed: Arc<Mutex<Option<String>>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    fn write_tag(vfs: &MemVfs, store: &str) -> Result<()> {
        let mut b = LogBackend::open(vfs.clone(), dir(), store, cfg())?;
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30))?;
        let h = txn.head();
        commit::set_ref(&mut *txn, "tag/unverified", h.commit)?;
        txn.commit(h, Durability::Full)?;
        Ok(())
    }

    impl Vfs for HookVfs {
        type File = <MemVfs as Vfs>::File;
        fn open(&self, path: &Path, mode: OpenMode) -> io::Result<Self::File> {
            self.inner.open(path, mode)
        }
        fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.inner.rename(from, to)
        }
        fn remove(&self, path: &Path) -> io::Result<()> {
            if path == dir().join(format!("{NAME}.vidx")) {
                let temp = self.armed.lock().expect("lock").take();
                if let Some(temp) = temp {
                    let got = write_tag(&self.inner, &temp);
                    self.log.lock().expect("lock").push(format!("{got:?}"));
                }
            }
            self.inner.remove(path)
        }
        fn sync_dir(&self, d: &Path) -> io::Result<()> {
            self.inner.sync_dir(d)
        }
    }

    #[test]
    fn no_writer_changes_the_checked_file_before_the_rename() {
        let mut fx = fixture();
        let tip = tip(&fx);
        let vfs = HookVfs {
            inner: MemVfs::new(),
            armed: Arc::default(),
            log: Arc::default(),
        };
        let t = fx.t;
        old_store(&mut fx, &vfs, t);
        let old_main = active_main(&vfs);
        let armed = vfs.armed.clone();
        let arm = |mine: &str| *armed.lock().expect("lock") = Some(mine.to_owned());
        let ro = RebuildOptions {
            before_lock: Some(&arm),
            ..RebuildOptions::new(opts())
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro);
        let wrote = vfs.log.lock().expect("lock").clone();
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        let active_is_old = s.local().refs.get("main").copied() == old_main;
        let unverified = s.local().refs.contains_key("tag/unverified");
        eprintln!(
            "writer on the temporary store {wrote:?}; rebuild {}; active store is the old one: {active_is_old}; unverified transaction in the active store: {unverified}",
            outcome(&out)
        );
        assert!(!unverified, "a transaction written after the last check is in the active store");
    }

    // ------------------------------------------------------------ rewritten history

    /// The same repository under other Git ids (a rewrite that changes no
    /// tree, parent order, or time).
    fn rewritten(g: &Fake) -> (Fake, BTreeMap<Vec<u8>, Vec<u8>>) {
        let mut out = Fake::new(g.id_len);
        out.commit(&[], 1, BTreeMap::new());
        let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for oid in &g.order {
            let c = &g.commits[oid];
            let parents: Vec<Vec<u8>> = c.parents.iter().map(|p: &Vec<u8>| map[p].clone()).collect::<Vec<Vec<u8>>>();
            let refs: Vec<&[u8]> = parents.iter().map(Vec::as_slice).collect();
            let new = out.commit(&refs, c.secs, c.tree.clone());
            map.insert(oid.clone(), new);
        }
        (out, map)
    }

    #[test]
    fn a_rewritten_history_moves_tag_and_checkpoint_alike() {
        let mut fx = fixture();
        let tip = tip(&fx);
        let vfs = MemVfs::new();
        let t = fx.t;
        old_store(&mut fx, &vfs, t);
        {
            let mut b = log_open(&vfs);
            rebuild::publish_tag(&mut b, "tag/t1", None).expect("tag");
            replay::load_git(&mut b, &mut fx.g, &tip, &opts()).expect("rest");
        }
        let (mut g2, map) = rewritten(&fx.g);
        let tip2 = hex(&map[fx.chain.last().expect("tip")]);
        assert_ne!(tip2, tip, "other Git ids");
        let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g2, &tip2, &RebuildOptions::new(opts())));
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        let tag = s.local().refs.get("tag/t1").copied();
        let cps = rebuild::checkpoints(&*s).expect("cps");
        eprintln!(
            "tag moved: {}; checkpoints in the new store: {}; Rebuilt.checkpoints {}; not_moved {:?}",
            tag.is_some(),
            cps.len(),
            r.checkpoints,
            r.not_moved
        );
        let tag = tag.expect("the tag moved (same step, same state hash)");
        assert!(cps.contains_key(&tag), "the tag moved without its checkpoint");
    }

    // ------------------------------------------------------------ history-only difference

    #[test]
    fn a_history_only_difference_needs_the_owner_flag_end_to_end() {
        let mut g = Fake::new(20);
        let h0 = header("h0", &[("note", "x")], &[]);
        let c0 = g.child(None, T0, &edits(&[edit(at("note", "a", &[note("x", "1")])), edit(header_file(&h0))]));
        let c1 = g.child(Some(&c0), T0 + 10, &[("db/note/b.vtx", Some(b"garbage\n".to_vec()))]);
        let c2 = g.child(Some(&c1), T0 + 20, &[("db/note/b.vtx", None)]);
        let h3 = header("h3", &[("note", "y")], &[]);
        let c3 = g.child(Some(&c2), T0 + 30, &edits(&[edit(at("note", "c", &[note("y", "1")])), edit(header_file(&h3))]));
        // The same history without the bad file ever being there.
        let mut alt = g.clone();
        alt.commits.get_mut(&c1).expect("c1").tree.remove("db/note/b.vtx");
        let vfs = MemVfs::new();
        {
            let mut b = log_create(&vfs);
            replay::load_git(&mut b, &mut g, &hex(&c3), &opts()).expect("old");
        }
        let main = active_main(&vfs);
        let strict = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut alt, &hex(&c3), &RebuildOptions::new(opts()));
        eprintln!("strict: {}", outcome(&strict));
        match strict.expect("runs") {
            RebuildOutcome::Different { diff, .. } => assert!(!diff.hard, "history only: {diff:?}"),
            RebuildOutcome::Published(_) => panic!("a history difference was published without the owner flag"),
        }
        assert_eq!(active_main(&vfs), main, "nothing published");
        let lenient = RebuildOptions {
            allow_history_only: true,
            ..RebuildOptions::new(opts())
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut alt, &hex(&c3), &lenient);
        eprintln!("lenient: {}", outcome(&out));
        assert!(matches!(out, Ok(RebuildOutcome::Published(_))), "the owner flag publishes a history-only difference");
        let closed = replay::closed_pending(&*log_open(&vfs).snapshot().expect("s")).expect("closed");
        assert!(closed.is_empty(), "the active store is the new history: {closed:?}");
    }

    // ------------------------------------------------------------ crash boundaries

    #[test]
    fn crash_matrix_with_directory_prefixes_and_a_backup_behind_every_new_store() {
        let mut fx = fixture();
        let tip = tip(&fx);
        let (a, _) = full_replay(&mut fx);
        let new_main = a.snapshot().expect("a").local().refs.get("main").copied();
        let cdir = Path::new("/crash");
        let vfs = CrashVfs::new(cdir);
        {
            let mut b = LogBackend::create(vfs.clone(), cdir, NAME, cfg()).expect("create");
            replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[fx.t]), &opts()).expect("old");
        }
        let old_main = LogBackend::open(vfs.clone(), cdir, NAME, cfg()).expect("o").snapshot().expect("s").local().refs.get("main").copied();
        let from = Cell::new(0);
        let mark = |_: &str| from.set(vfs.boundaries());
        let ro = RebuildOptions {
            before_lock: Some(&mark),
            ..RebuildOptions::new(opts())
        };
        published(rebuild::rebuild_from_git(&vfs, cdir, NAME, &cfg(), &mut fx.g, &tip, &ro));
        let to = vfs.boundaries();
        let (mut olds, mut news, mut plans) = (0, 0, 0);
        for at in from.get()..to {
            let cp = vfs.crash_at(at);
            let dirs = cp.pending_dir_ops().len();
            for (label, base) in [("keep", cp.keep_all()), ("lose", cp.lose_all())] {
                for kept in 0..=dirs {
                    let mut plan = base.clone();
                    plan.dir_ops_kept = kept;
                    plans += 1;
                    let what = format!("boundary {at}, writes {label}, {kept}/{dirs} directory entries");
                    let rv = cp.recover(&plan).expect("recover");
                    let b = match LogBackend::open(rv.clone(), cdir, NAME, cfg()) {
                        Ok(b) => b,
                        Err(e) => panic!("{what}: the active store does not open: {e}"),
                    };
                    let rep = b.verify(VerifyLevel::Full).unwrap_or_else(|e| panic!("{what}: verify: {e}"));
                    assert_eq!(rep.derived_matches, Some(true), "{what}: derived tables");
                    let main = b.snapshot().expect("s").local().refs.get("main").copied();
                    drop(b);
                    let mut backups = 0;
                    for p in rv.paths() {
                        let n = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        if let Some(name) = n.strip_suffix(".vlog")
                            && name.contains("-backup-")
                        {
                            let bk = LogBackend::open(rv.clone(), cdir, name, cfg()).unwrap_or_else(|e| panic!("{what}: backup {name}: {e}"));
                            assert_eq!(bk.snapshot().expect("s").local().refs.get("main").copied(), old_main, "{what}: backup");
                            backups += 1;
                        }
                    }
                    if main == new_main {
                        assert!(backups > 0, "{what}: the new store is active and no backup of the old one exists");
                        news += 1;
                    } else {
                        assert_eq!(main, old_main, "{what}: complete old or complete new");
                        olds += 1;
                        let mut g = fx.g.clone();
                        let again = rebuild::rebuild_from_git(&rv, cdir, NAME, &cfg(), &mut g, &tip, &RebuildOptions::new(opts()));
                        assert!(matches!(again, Ok(RebuildOutcome::Published(_))), "{what}: retry: {}", outcome(&again));
                    }
                }
            }
        }
        eprintln!("matrix: boundaries {}..{to}, plans {plans}, old {olds}, new {news}", from.get());
        assert!(olds > 0 && news > 0);
    }

    #[test]
    fn a_rewrite_left_for_the_old_store_does_not_replace_the_new_one() {
        let mut fx = fixture();
        let tip = tip(&fx);
        let (a, _) = full_replay(&mut fx);
        let new_main = a.snapshot().expect("a").local().refs.get("main").copied();
        // How many transactions a rebuilt store has (no checkpoints, no
        // other references).
        let new_txn = {
            let vfs = MemVfs::new();
            old_store(&mut fx, &vfs, 0);
            published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
            log_open(&vfs).snapshot().expect("s").head().txn
        };
        // An old store that happens to be at the same transaction number.
        let vfs = MemVfs::new();
        {
            let mut b = log_create(&vfs);
            for i in 0..usize::try_from(new_txn).expect("n") {
                replay::load_git(&mut b, &mut fx.g, &hex(&fx.chain[i]), &opts()).expect("old");
            }
        }
        let old_main = active_main(&vfs);
        let old_txn = log_open(&vfs).snapshot().expect("s").head().txn;
        // After the rebuild closed the old store and before it takes the
        // publish locks, another process compacts the old store and dies
        // with `<name>.rewrite-pending` complete and not yet renamed.
        let crash_rewrite = |_: &str| {
            let bytes = vfs.contents(&dir().join(format!("{NAME}.vlog"))).expect("old file");
            let f = vfs.open(&dir().join("x.vlog"), OpenMode::CreateNew).expect("copy");
            f.write_at(&bytes, 0).expect("write");
            f.sync().expect("sync");
            drop(f);
            let mut x = LogBackend::open(vfs.clone(), dir(), "x", cfg()).expect("x");
            compact(&mut x);
            drop(x);
            vfs.rename(&dir().join("x.vlog"), &dir().join(format!("{NAME}.rewrite-pending"))).expect("pending");
        };
        let ro = RebuildOptions {
            before_lock: Some(&crash_rewrite),
            ..RebuildOptions::new(opts())
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro);
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        let main = s.local().refs.get("main").copied();
        eprintln!(
            "pending: rebuild {}; old txn {old_txn}, rebuilt txn {new_txn}; reopened store: txn {}, generation {}, main is new {}, main is old {}",
            outcome(&out),
            s.head().txn,
            b.meta().generation,
            main == new_main,
            main == old_main
        );
        assert!(matches!(out, Ok(RebuildOutcome::Published(_))));
        assert_eq!(main, new_main, "the store reported as published is not the active one after a reopen");
    }

    // ------------------------------------------------------------ erased text

    #[test]
    fn where_the_erased_text_is_after_a_published_rebuild() {
        let (mut g, chain, xv) = secret_fixture();
        let recog = |r: &Record| recognize(r);
        let o = Options {
            purge: Some(&recog),
            decide: &MaskAll,
            policy: Hash([0x77; 32]),
            ..Options::new(1)
        };
        let vfs = MemVfs::new();
        {
            let mut b = log_create(&vfs);
            replay::load_git(&mut b, &mut g, &hex(&chain[1]), &o).expect("to c1");
            rebuild::record_checkpoint(&mut b).expect("checkpoint");
            // Another handle keeps the store open, so the load cannot
            // rewrite the file after it masks the version the first load
            // stored in full.
            let other = log_open(&vfs);
            let rep = replay::load_git(&mut b, &mut g, &hex(&chain[2]), &o).expect("to c2");
            drop(other);
            assert_eq!(rep.masked_in_file, vec![xv]);
            assert!(matches!(rep.rewrite, Some(Err(_))), "{rep:?}");
        }
        let active = |p: &str| p.ends_with(&format!("/{NAME}.vlog"));
        // Control: the scan does see the text in an append-only file that
        // stored the version before masking it.
        assert!(!with_secret(&vfs, &active).is_empty(), "control: the old file still holds the frame");
        let ro = RebuildOptions::new(Options {
            purge: Some(&recog),
            decide: &MaskAll,
            policy: Hash([0x77; 32]),
            ..Options::new(1)
        });
        let r = published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[2]), &ro));
        assert!(with_secret(&vfs, &active).is_empty(), "active file");
        // Later arrivals of the full text: an import, and a load of a
        // commit that holds the same version in a second file.
        let mut b = log_open(&vfs);
        let imp = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&chain[0])).expect("src").expect("import");
        let c3 = g.child(Some(&chain[2]), T0 + 30, &edits(&[edit(at("note", "b", &[note("x", SECRET)]))]));
        replay::load_git(&mut b, &mut g, &hex(&c3), &o).expect("later load");
        let check = |b: &LogBackend<MemVfs>, when: &str| {
            let s = b.snapshot().expect("s");
            assert_eq!(s.object(&xv).expect("o").expect("x").repr, Repr::Masked, "{when}");
            assert!(rebuild::erased_versions(&*s).expect("erased").contains(&xv), "{when}");
            let view = rebuild::import_snapshot(&*s, &imp.reference).expect("view");
            assert!(matches!(view.record("note", "x").expect("x"), Some(SnapRecord::Masked(_))), "{when}");
        };
        check(&b, "after import and load");
        assert!(with_secret(&vfs, &active).is_empty(), "active file after import and load");
        compact(&mut b);
        check(&b, "after a whole-file rewrite");
        drop(b);
        let b = log_open(&vfs);
        check(&b, "after a reopen");
        assert!(with_secret(&vfs, &active).is_empty(), "active file after the rewrite");
        // Observation: the backup is a byte copy of the old file.
        let in_backup = with_secret(&vfs, &|p| p.contains(&r.backup));
        eprintln!("files still holding the erased text after the publish: {in_backup:?}");
        assert!(in_backup.is_empty(), "the backup holds no erased text (the old store was rewritten first)");
    }

    /// The old store has a checkpoint before the purge and no erasure yet,
    /// so the new store loads the version in full and then the purge: that
    /// load rewrites the new store, the published file holds no erased
    /// text, and its generation is not the old store's (the old store was
    /// rewritten once). With one rename failing anywhere after the old
    /// store's view, a rebuild that publishes still publishes no erased
    /// text, and the failure that hits the load's rewrite fails the
    /// rebuild with the old store in force.
    #[test]
    fn a_rebuild_through_a_purge_after_a_checkpoint_rewrites_the_new_store() {
        let mut rewrite_failures = 0;
        for fail in [None, Some(0u64), Some(1), Some(2), Some(3), Some(4), Some(5), Some(6), Some(7)] {
            let (mut g, chain, xv) = secret_fixture();
            let recog = |r: &Record| recognize(r);
            let o = || Options {
                purge: Some(&recog),
                decide: &MaskAll,
                policy: Hash([0x77; 32]),
                ..Options::new(1)
            };
            let vfs = MemVfs::new();
            {
                let mut b = log_create(&vfs);
                replay::load_git(&mut b, &mut g, &hex(&chain[1]), &o()).expect("to c1");
                rebuild::record_checkpoint(&mut b).expect("checkpoint");
                compact(&mut b);
            }
            let old_generation = log_open(&vfs).meta().generation;
            assert_eq!(old_generation, 1);
            let arm = |_: &mut dyn Backend| {
                if let Some(skip) = fail {
                    vfs.fail_op(FaultOp::Rename, skip, io::ErrorKind::Other);
                }
            };
            let ro = RebuildOptions {
                before_view: Some(&arm),
                ..RebuildOptions::new(o())
            };
            let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[2]), &ro);
            let active = |p: &str| p.ends_with(&format!("/{NAME}.vlog"));
            if fail.is_some() {
                match &out {
                    Ok(RebuildOutcome::Published(_)) => {
                        assert!(with_secret(&vfs, &active).is_empty(), "{fail:?}: a published store holds the erased text");
                    }
                    Err(Error::Invalid { what }) if what.contains("rewrite after a replayed purge did not run") => {
                        rewrite_failures += 1;
                        let b = log_open(&vfs);
                        assert_eq!(b.meta().generation, old_generation, "the old store stays");
                        assert_eq!(b.snapshot().expect("s").object(&xv).expect("o").map(|o| o.repr), Some(Repr::Full));
                    }
                    _ => {}
                }
                continue;
            }
            let r = published(out);
            assert!(matches!(r.report.rewrite, Some(Ok(_))), "{:?}", r.report);
            assert_eq!(r.report.masked_in_file, vec![xv]);
            assert!(with_secret(&vfs, &active).is_empty(), "active file");
            let b = log_open(&vfs);
            assert_ne!(b.meta().generation, old_generation, "the published store has a generation of its own");
            assert_eq!(b.snapshot().expect("s").object(&xv).expect("o").map(|o| o.repr), Some(Repr::Masked));
        }
        assert!(rewrite_failures > 0, "no rename failure reached the load's rewrite");
    }

    // ------------------------------------------------------------ masked import views

    #[test]
    fn a_rebuild_and_a_rewrite_keep_the_import_view_masked() {
        let (mut g, chain, _) = secret_fixture();
        let vfs = MemVfs::new();
        let mut b = log_create(&vfs);
        replay::load_git(&mut b, &mut g, &hex(&chain[1]), &opts()).expect("load");
        let y2 = note("y", "2");
        let masked_file = vtx::write(&vtx::Dump {
            table: "note".to_owned(),
            scope: "a".to_owned(),
            records: vec![live(&note("x", SECRET)), masked_block(&y2)],
        })
        .expect("write")
        .into_bytes();
        let mc = g.child(Some(&chain[1]), T0 + 30, &[("db/note/a.vtx", Some(masked_file))]);
        let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("accepted");
        drop(b);
        let check = |b: &LogBackend<MemVfs>, when: &str| {
            let s = b.snapshot().expect("s");
            assert_eq!(s.object(&version(&y2)).expect("o").expect("y").repr, Repr::Full, "{when}: main keeps the full version");
            let view = rebuild::import_snapshot(&*s, &rep.reference).expect("view");
            assert!(matches!(view.record("note", "y").expect("y"), Some(SnapRecord::Masked(_))), "{when}: the import shows it masked");
        };
        check(&log_open(&vfs), "before");
        published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[1]), &RebuildOptions::new(opts())));
        let mut b = log_open(&vfs);
        check(&b, "after the rebuild");
        compact(&mut b);
        check(&b, "after a whole-file rewrite");
        // Running the import again is still the same import.
        let again = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("ok");
        assert_eq!((again.created, again.commit), (false, rep.commit));
    }

    #[test]
    fn importing_twice_into_a_store_without_replay_state() {
        let (mut g, chain, _) = secret_fixture();
        let y9 = note("y", "9");
        let masked_file = vtx::write(&vtx::Dump {
            table: "note".to_owned(),
            scope: "a".to_owned(),
            records: vec![live(&note("x", "plain")), masked_block(&y9)],
        })
        .expect("write")
        .into_bytes();
        let mc = g.child(Some(&chain[1]), T0 + 30, &[("db/note/a.vtx", Some(masked_file))]);
        // A store that was never replayed (no `pending`).
        let mut b = mem();
        let first = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("ok");
        assert!(first.created);
        let again = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc));
        eprintln!(
            "no replay state: second import of the same revision: {}",
            match &again {
                Ok(Ok(r)) => format!("Ok(created {})", r.created),
                Ok(Err(inv)) => format!("SnapshotInvalid({:?})", inv.problems),
                Err(e) => format!("Err({e})"),
            }
        );
        let again = again.expect("the same import again").expect("ok");
        assert_eq!((again.created, again.commit), (false, first.commit));
    }
}

// ================================================================ real Git
//
// `adopt_foreign_checkpoint` over real repositories (`impl CheckSource for Git`).

mod real_git {

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cretula::Hash;
use cretula::gitsrc::Git;
use cretula::rebuild::{self, Adoption};
use cretula::replay::{self, Options};
use cretula::storage::{ReadStore};
use cretula::storage::mem::MemBackend;

use super::replay_common::{T0, file, header, header_file, rec};

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("e5b-followup-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("tmp");
    p
}

fn git_in(dir: &Path, args: &[&str], secs: i64) -> String {
    let date = format!("{secs} +0000");
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_DATE", &date)
        .stdin(Stdio::null())
        .output()
        .expect("git");
    assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf8").trim().to_owned()
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let p = dir.join(rel);
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, bytes).expect("write");
}

fn commit_all(dir: &Path, msg: &str, secs: i64) -> String {
    git_in(dir, &["add", "-A"], secs);
    git_in(dir, &["commit", "-q", "--allow-empty", "-m", msg], secs);
    git_in(dir, &["rev-parse", "HEAD"], secs)
}

fn mem(n: u8) -> MemBackend {
    MemBackend::new(replay::engine_config([n; 16], Hash::ZERO)).expect("backend")
}

fn run(fmt: &str) {
    let dir = tmp(fmt);
    git_in(&dir, &["init", "-q", &format!("--object-format={fmt}"), "-b", "main"], T0);
    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "x", &[("text", "1")])]));
    write(&dir, "README", b"not data\n");
    commit_all(&dir, "c1", T0);
    let s1 = header("s1", &[("note", "x"), ("note", "y")], &[]);
    let (hp, hb) = header_file(&s1);
    write(&dir, &hp, &hb);
    write(&dir, "db/note/a.vtx", &file("note", "a", &[rec("note", "x", &[("text", "2")]), rec("note", "y", &[("text", "y")])]));
    write(&dir, "db/note/bad.vtx", b"garbage\n");
    let c2 = commit_all(&dir, "c2", T0 + 10);
    write(&dir, "db/note/b.vtx", &file("note", "b", &[rec("note", "z", &[("text", "z")])]));
    commit_all(&dir, "c3", T0 + 20);

    let mut git = Git::open(&dir).expect("open");
    let mut full = mem(1);
    let all = replay::load_git(&mut full, &mut git, "main", &Options::new(1)).expect("full");
    let mut foreign = mem(2);
    replay::load_git(&mut foreign, &mut git, &c2, &Options::new(1)).expect("foreign");
    let cp = rebuild::record_checkpoint(&mut foreign).expect("cp");
    let mut e = mem(3);
    let (a, rep) = {
        let fs = foreign.snapshot().expect("f");
        rebuild::adopt_foreign_checkpoint(&mut e, &*fs, &cp.commit, &cp.replay_id, &mut git, "main", &Options::new(1)).expect("adopt")
    };
    eprintln!("real git ({fmt}): {a:?}, {} step(s) replayed", rep.steps.len());
    assert_eq!(a, Adoption::Hit, "{fmt}");
    assert_eq!(rep.steps.len(), 1, "{fmt}: only the suffix");
    assert_eq!(rep.steps[0].replay_id, all.steps.last().expect("last").replay_id, "{fmt}: same state as a full replay");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adopt_hits_on_a_real_sha1_repository() {
    run("sha1");
}

#[test]
fn adopt_hits_on_a_real_sha256_repository() {
    run("sha256");
}
}

// ================================================================ generation, pending form, import leaf

#[test]
fn the_new_store_has_a_generation_of_its_own() {
    let mut fx = fixture();
    let tip = tip(&fx);
    for compact_old in [false, true] {
        let vfs = MemVfs::new();
        let t = fx.t;
        old_store(&mut fx, &vfs, t);
        if compact_old {
            let mut b = log_open(&vfs);
            let plan = {
                let s = b.snapshot().expect("s");
                let m = b.meta();
                storage::RewritePlan {
                    purpose: storage::RewritePurpose::Compact,
                    base: storage::StoreIdentity {
                        store_uuid: m.store_uuid,
                        generation: m.generation,
                        txn: s.head().txn,
                    },
                    base_head: s.head(),
                    base_local: s.local_hash().expect("h"),
                    keep: storage::reachable(&*s, &replay::WALKER).expect("reach"),
                }
            };
            let mut m = b.maintain().expect("m");
            storage::Maintenance::rewrite(&mut *m, &plan, &replay::WALKER).expect("rewrite");
        }
        let old_gen = log_open(&vfs).meta().generation;
        published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
        assert_ne!(log_open(&vfs).meta().generation, old_gen, "old generation {old_gen}");
    }
}

#[test]
fn pending_has_one_form_and_local_roots_need_no_replay_state() {
    let mut fx = fixture();
    let tip = tip(&fx);
    // No local roots: the rebuilt store and a direct replay name the same
    // state, so their local state hashes agree.
    let (a, _) = full_replay(&mut fx);
    let vfs = MemVfs::new();
    let t = fx.t;
    old_store(&mut fx, &vfs, t);
    published(rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &RebuildOptions::new(opts())));
    let direct = a.snapshot().expect("a").local().pending;
    assert_eq!(log_open(&vfs).snapshot().expect("s").local().pending, direct, "one form: the bare state");
    assert_eq!(a.snapshot().expect("a").local().pending.map(|p| replay::state_ref(&*a.snapshot().expect("a"), &p).expect("r").1), Some(None));
    // A pointer with every root empty, another version, or other flags is refused.
    let e = replay::LocalRoots::empty();
    assert!(replay::decode_pointer(&replay::encode_pointer(None, &e)).is_err());
    let mut l = e;
    l.imports = Hash([5; 32]);
    let mut bytes = replay::encode_pointer(None, &l);
    assert!(replay::decode_pointer(&bytes).is_ok());
    bytes[1] = 2;
    assert!(replay::decode_pointer(&bytes).is_err(), "version");
    let mut bytes = replay::encode_pointer(None, &l);
    bytes[2] = 3;
    assert!(replay::decode_pointer(&bytes).is_err(), "flags");
    // A store never replayed keeps an import's masked set, and replaying
    // into it later keeps the root without changing replay_id.
    let (mut g, chain, _) = secret_fixture();
    let y1 = note("y", "1");
    let masked_file = vtx::write(&vtx::Dump {
        table: "note".to_owned(),
        scope: "a".to_owned(),
        records: vec![live(&note("x", SECRET)), masked_block(&y1)],
    })
    .expect("write")
    .into_bytes();
    let mc = g.child(Some(&chain[0]), T0 + 5, &[("db/note/a.vtx", Some(masked_file))]);
    let mut b = mem();
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("ok");
    let (st, roots) = rebuild::local_roots(&*b.snapshot().expect("s")).expect("roots");
    assert!(st.is_none() && roots.imports != prolly::empty_root(), "imports root without a replay state");
    let again = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("idempotent");
    assert_eq!((again.created, again.commit), (false, rep.commit));
    let loaded = replay::load_git(&mut b, &mut g, &hex(&chain[1]), &opts()).expect("replay later");
    let mut plain = mem();
    let direct = replay::load_git(&mut plain, &mut g, &hex(&chain[1]), &opts()).expect("plain");
    assert_eq!(loaded.steps.last().expect("l").replay_id, direct.steps.last().expect("d").replay_id, "replay_id unchanged");
    let s = b.snapshot().expect("s");
    assert_eq!(rebuild::local_roots(&*s).expect("roots").1.imports, roots.imports, "load_git keeps the roots");
    let view = rebuild::import_snapshot(&*s, &rep.reference).expect("view");
    assert!(matches!(view.record("note", "y").expect("y"), Some(SnapRecord::Masked(_))));
}
#[test]
fn an_import_leaf_needs_its_format_byte() {
    let (mut g, chain, _) = secret_fixture();
    let y1 = note("y", "1");
    let masked_file = vtx::write(&vtx::Dump {
        table: "note".to_owned(),
        scope: "a".to_owned(),
        records: vec![live(&note("x", "plain")), masked_block(&y1)],
    })
    .expect("write")
    .into_bytes();
    let mc = g.child(Some(&chain[0]), T0 + 5, &[("db/note/a.vtx", Some(masked_file))]);
    let mut b = mem();
    let rep = rebuild::import_git_rev(&mut b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("ok");
    assert!(rebuild::import_snapshot(&*b.snapshot().expect("s"), &rep.reference).is_ok());
    // The same set under another format byte.
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("txn");
    let (sh, mut l) = rebuild::local_roots(&*txn).expect("roots");
    let mut bytes = vec![0x07];
    bytes.extend_from_slice(&version(&y1).0);
    let raw = txn.put_object(ObjKind::BLOB, &bytes).expect("raw");
    let mut e = BTreeMap::new();
    e.insert(rep.commit.0.to_vec(), Some(raw));
    let up = prolly::apply(&StoreNodes(&*txn), &l.imports, &e).expect("apply");
    write_nodes(&mut *txn, &up.nodes).expect("nodes");
    l.imports = up.root;
    let p = replay::pending_object(&mut *txn, sh, &l).expect("p");
    txn.set_local(LocalChange::SetPending(p)).expect("set");
    let h = txn.head();
    txn.commit(h, Durability::Full).expect("commit");
    assert!(rebuild::import_snapshot(&*b.snapshot().expect("s"), &rep.reference).is_err());
}
// ================================================================ check before the lock
// A writer that runs after the new store is checked and before the rebuild locks it.
mod check_before_lock {
    use super::*;
    


    fn outcome(out: &Result<RebuildOutcome>) -> String {
        match out {
            Ok(RebuildOutcome::Published(_)) => "Published".to_owned(),
            Ok(RebuildOutcome::Different { diff, .. }) => format!("Different(step {}, hard {}, {:?})", diff.step, diff.hard, diff.fields),
            Err(e) => format!("Err({e})"),
        }
    }

    fn write_tag(vfs: &MemVfs, store: &str) -> Result<()> {
        let mut b = LogBackend::open(vfs.clone(), dir(), store, cfg())?;
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30))?;
        let h = txn.head();
        commit::set_ref(&mut *txn, "tag/unverified", h.commit)?;
        txn.commit(h, Durability::Full)?;
        Ok(())
    }

    fn temp_stores(vfs: &MemVfs) -> Vec<String> {
        vfs.paths()
            .into_iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .filter_map(|n| n.strip_suffix(".vlog").map(str::to_owned))
            .filter(|n| n.contains("-rebuild-"))
            .collect()
    }

    // ------------------------------------------------------------ writer between check and lock

    /// A writer that takes the temporary store's own locks after the new
    /// store was checked (`check_new`) and before the rebuild locks it.
    /// `seal_check` runs exactly there, so it is used as the clock.
    #[test]
    fn a_writer_between_the_check_and_the_lock() {
        let mut fx = fixture();
        let tip = tip(&fx);
        let vfs = MemVfs::new();
        let t = fx.t;
        old_store(&mut fx, &vfs, t);
        let old_main = active_main(&vfs);
        let log = RefCell::new(Vec::new());
        let seal = |_: &[ChainStep]| -> Result<()> {
            for name in temp_stores(&vfs) {
                let got = write_tag(&vfs, &name);
                log.borrow_mut().push(format!("{got:?}"));
            }
            Ok(())
        };
        let ro = RebuildOptions {
            seal_check: Some(&seal),
            ..RebuildOptions::new(opts())
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut fx.g, &tip, &ro);
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        let active_is_old = s.local().refs.get("main").copied() == old_main;
        let unverified = s.local().refs.contains_key("tag/unverified");
        eprintln!(
            "writer on the temporary store {:?}; rebuild {}; active store is the old one: {active_is_old}; unverified transaction in the active store: {unverified}",
            log.borrow(),
            outcome(&out)
        );
        assert!(!unverified, "a transaction written after the check is in the active store");
    }
}

// ================================================================ local roots
//
// The storage rule that keeps the local roots, and the rebuild refusal
// while a purge is in progress.

mod local_roots {
    use super::*;
    use cretula::replay::LocalRoots;
    use cretula::storage::RewriteState;

    fn budget() -> SpaceBudget {
        SpaceBudget::new(1 << 30)
    }

    /// Sets the pending set to `state` with roots `l` (the one canonical
    /// form), in one transaction.
    fn try_roots(b: &mut dyn Backend, state: Option<Hash>, l: &LocalRoots) -> Result<()> {
        let mut txn = b.begin(WriteClass::Normal, budget())?;
        let p = replay::pending_object(&mut *txn, state, l)?;
        txn.set_local(LocalChange::SetPending(p))?;
        let h = txn.head();
        txn.commit(h, Durability::Full)?;
        Ok(())
    }

    fn keep_state(b: &mut dyn Backend, state: Hash) -> Result<()> {
        let mut txn = b.begin(WriteClass::Normal, budget())?;
        replay::set_state_keeping_roots(&mut *txn, state)?;
        let h = txn.head();
        txn.commit(h, Durability::Full)?;
        Ok(())
    }

    fn roots(b: &dyn Backend) -> (Option<Hash>, LocalRoots) {
        rebuild::local_roots(&*b.snapshot().expect("s")).expect("roots")
    }

    fn invalid(r: Result<()>, what: &str) {
        assert!(matches!(r, Err(Error::Invalid { .. })), "{what}: {r:?}");
    }

    /// A replayed store with a checkpoint and an import whose source held
    /// `y` masked (so `imports` and `checkpoints` are not empty).
    fn imported(b: &mut dyn Backend, g: &mut Fake, chain: &[Vec<u8>]) -> (String, Vec<u8>) {
        replay::load_git(b, g, &hex(&chain[1]), &opts()).expect("load");
        rebuild::record_checkpoint(b).expect("checkpoint");
        let masked_file = vtx::write(&vtx::Dump {
            table: "note".to_owned(),
            scope: "a".to_owned(),
            records: vec![live(&note("x", SECRET)), masked_block(&note("y", "2"))],
        })
        .expect("write")
        .into_bytes();
        let mc = g.child(Some(&chain[1]), T0 + 30, &[("db/note/a.vtx", Some(masked_file))]);
        let rep = rebuild::import_git_rev(b, &mut FakeTrees(g), &hex(&mc)).expect("src").expect("ok");
        (rep.reference, mc)
    }

    fn y_masked(b: &dyn Backend, reference: &str) -> bool {
        let s = b.snapshot().expect("s");
        matches!(rebuild::import_snapshot(&*s, reference).expect("view").record("note", "y").expect("y"), Some(SnapRecord::Masked(_)))
    }

    /// On both backends: a direct `SetPending` of the bare state, of nothing,
    /// or of a pointer that empties one root is refused; keeping the roots
    /// is not.
    #[test]
    fn a_direct_set_pending_cannot_drop_imports_or_checkpoints() {
        let vfs = MemVfs::new();
        let mut backends: Vec<(&str, Box<dyn Backend>)> = vec![("mem", Box::new(mem())), ("log", Box::new(log_create(&vfs)))];
        for (name, b) in &mut backends {
            let (mut g, chain, _) = secret_fixture();
            let (reference, mc) = imported(&mut **b, &mut g, &chain);
            let (state, l) = roots(&**b);
            let state = state.expect("state");
            let empty = prolly::empty_root();
            assert!(l.imports != empty && l.checkpoints != empty && l.erased == empty, "{name}");
            assert!(y_masked(&**b, &reference), "{name}");
            invalid(try_roots(&mut **b, Some(state), &LocalRoots::empty()), &format!("{name}: bare state"));
            invalid(try_roots(&mut **b, None, &LocalRoots::empty()), &format!("{name}: nothing"));
            invalid(try_roots(&mut **b, Some(state), &LocalRoots { imports: empty, ..l }), &format!("{name}: imports emptied"));
            invalid(try_roots(&mut **b, None, &LocalRoots { checkpoints: empty, ..l }), &format!("{name}: checkpoints emptied"));
            assert_eq!(roots(&**b), (Some(state), l), "{name}: nothing changed");
            try_roots(&mut **b, Some(state), &l).unwrap_or_else(|e| panic!("{name}: the same roots again: {e}"));
            keep_state(&mut **b, state).unwrap_or_else(|e| panic!("{name}: set_state_keeping_roots: {e}"));
            assert_eq!(roots(&**b), (Some(state), l), "{name}");
            assert!(y_masked(&**b, &reference), "{name}: the import view stays masked");
            let again = rebuild::import_git_rev(&mut **b, &mut FakeTrees(&g), &hex(&mc)).expect("src").expect("ok");
            assert!(!again.created, "{name}: the same import is still idempotent");
        }
    }

    /// The erased root (carried by a seed): a bare state or a pointer
    /// without it is refused, and the erasure stays.
    #[test]
    fn a_direct_set_pending_cannot_drop_the_erasures() {
        let (mut g, chain, xv) = secret_fixture();
        let recog = |r: &Record| recognize(r);
        let o = Options { purge: Some(&recog), decide: &MaskAll, policy: Hash([0x77; 32]), ..Options::new(1) };
        let mut src = mem();
        replay::load_git(&mut src, &mut g, &hex(&chain[1]), &o).expect("to c1");
        rebuild::record_checkpoint(&mut src).expect("checkpoint");
        replay::load_git(&mut src, &mut g, &hex(&chain[2]), &o).expect("to c2");
        let mut e = mem();
        {
            let s = src.snapshot().expect("s");
            let at = *rebuild::checkpoints(&*s).expect("cps").keys().next().expect("one");
            rebuild::seed_from_checkpoint(&mut e, &*s, &at, None).expect("seed");
        }
        let (state, l) = roots(&e);
        let state = state.expect("state");
        assert_ne!(l.erased, prolly::empty_root(), "the seed carries the erasure");
        invalid(try_roots(&mut e, Some(state), &LocalRoots::empty()), "bare state");
        invalid(try_roots(&mut e, None, &LocalRoots::empty()), "nothing");
        invalid(try_roots(&mut e, Some(state), &LocalRoots { erased: prolly::empty_root(), ..l }), "erased emptied");
        assert_eq!(roots(&e), (Some(state), l));
        keep_state(&mut e, state).expect("keeping the roots");
        let s = e.snapshot().expect("e");
        assert!(rebuild::erased_versions(&*s).expect("erased").contains(&xv));
        assert_eq!(s.object(&xv).expect("o").map(|o| o.repr), Some(Repr::Masked));
    }

    /// `LocalChange::SetPending` is written in `src/` (outside `storage/`)
    /// only by `replay::set_state_keeping_roots` and `rebuild::set_roots`.
    #[test]
    fn set_pending_is_written_in_two_places_only() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = Vec::new();
        let mut stack = vec![src.clone()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("dir") {
                let p = entry.expect("entry").path();
                if p.is_dir() {
                    if p != src.join("storage") {
                        stack.push(p);
                    }
                    continue;
                }
                if p.extension().and_then(|x| x.to_str()) != Some("rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).expect("read");
                for (at, _) in text.match_indices("LocalChange::SetPending(") {
                    let before = &text[..at];
                    let start = before.rfind("\nfn ").into_iter().chain(before.rfind("\npub fn ")).max().expect("in a function");
                    let head = text[start + 1..].trim_start_matches("pub ").trim_start_matches("fn ");
                    let name: String = head.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                    let file = p.strip_prefix(&src).expect("under src").to_string_lossy().replace('\\', "/");
                    found.push(format!("{file}:{name}"));
                }
            }
        }
        found.sort();
        assert_eq!(found, ["rebuild.rs:set_roots", "replay.rs:set_state_keeping_roots"]);
    }

    /// After the storage purge's first step (version masked, rewrite state
    /// `Masked`) a rebuild used to publish the full text again. It is
    /// refused now, and nothing is written.
    #[test]
    fn rebuild_refuses_a_store_with_a_purge_in_progress() {
        let (mut g, chain, xv) = secret_fixture();
        let vfs = MemVfs::new();
        let state = RewriteState::Masked {
            purge_id: Hash([1; 32]),
            plan_hash: Hash([2; 32]),
        };
        {
            let mut b = log_create(&vfs);
            replay::load_git(&mut b, &mut g, &hex(&chain[1]), &opts()).expect("old");
            let full = b.snapshot().expect("s").object(&xv).expect("o").expect("x").bytes.into_owned();
            let masked = record::mask_bytes(&full).expect("mask");
            let mut m = b.maintain().expect("m");
            let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
            txn.mask_object(&xv, &masked).expect("mask");
            txn.set_local(LocalChange::SetRewrite(state.clone())).expect("state");
            let h = txn.head();
            txn.commit(h, Durability::Full).expect("commit");
        }
        let vlog = dir().join(format!("{NAME}.vlog"));
        let vlogs = |vfs: &MemVfs| -> Vec<PathBuf> { vfs.paths().into_iter().filter(|p| p.extension().is_some_and(|x| x == "vlog")).collect() };
        let (files, bytes) = (vlogs(&vfs), vfs.contents(&vlog));
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[1]), &RebuildOptions::new(opts()));
        // A purge in progress is `PurgePending`.
        assert!(matches!(out, Err(Error::PurgePending)), "not refused as PurgePending: {out:?}");
        assert_eq!(vlogs(&vfs), files, "no backup and no temporary store");
        assert_eq!(vfs.contents(&vlog), bytes, "the old file is untouched");
        assert!(with_secret(&vfs, &|p| !p.ends_with(&format!("/{NAME}.vlog"))).is_empty());
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        assert_eq!(s.object(&xv).expect("o").map(|o| o.repr), Some(Repr::Masked));
        assert_eq!(s.local().rewrite, state);
    }

    /// The storage rule holds in a maintenance transaction too (the path
    /// an E8 erasure takes), on both backends.
    #[test]
    fn a_maintenance_transaction_cannot_drop_the_local_roots() {
        let vfs = MemVfs::new();
        let mut backends: Vec<(&str, Box<dyn Backend>)> = vec![("mem", Box::new(mem())), ("log", Box::new(log_create(&vfs)))];
        for (name, b) in &mut backends {
            let (mut g, chain, _) = secret_fixture();
            imported(&mut **b, &mut g, &chain);
            let (state, l) = roots(&**b);
            let state = state.expect("state");
            let empty = prolly::empty_root();
            let tries: [(&str, Option<Hash>, LocalRoots); 3] = [
                ("bare state", Some(state), LocalRoots::empty()),
                ("nothing", None, LocalRoots::empty()),
                ("imports emptied", Some(state), LocalRoots { imports: empty, ..l }),
            ];
            for (what, st, roots_to) in tries {
                let mut m = b.maintain().expect("maintain");
                let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
                let r = match (st, roots_to == LocalRoots::empty()) {
                    (Some(s), true) => txn.set_local(LocalChange::SetPending(Some(s))),
                    _ => replay::pending_object(&mut *txn, st, &roots_to).and_then(|p| txn.set_local(LocalChange::SetPending(p))),
                };
                invalid(r, &format!("{name}: maintenance, {what}"));
            }
            assert_eq!(roots(&**b), (Some(state), l), "{name}: nothing changed");
            let mut m = b.maintain().expect("maintain");
            let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
            let p = replay::pending_object(&mut *txn, Some(state), &l).expect("same roots");
            txn.set_local(LocalChange::SetPending(p)).unwrap_or_else(|e| panic!("{name}: the same roots in maintenance: {e}"));
        }
    }

    /// The second purge check, inside the maintenance session that takes
    /// the old store's view: a purge that starts after the first check is
    /// refused there, and nothing is written.
    #[test]
    fn rebuild_checks_for_a_purge_again_under_the_maintenance_lock() {
        let (mut g, chain, xv) = secret_fixture();
        let vfs = MemVfs::new();
        let state = RewriteState::Masked {
            purge_id: Hash([1; 32]),
            plan_hash: Hash([2; 32]),
        };
        {
            let mut b = log_create(&vfs);
            replay::load_git(&mut b, &mut g, &hex(&chain[1]), &opts()).expect("old");
        }
        let vlogs = |vfs: &MemVfs| -> Vec<PathBuf> { vfs.paths().into_iter().filter(|p| p.extension().is_some_and(|x| x == "vlog")).collect() };
        let files = vlogs(&vfs);
        let start_purge = |b: &mut dyn Backend| {
            let full = b.snapshot().expect("s").object(&xv).expect("o").expect("x").bytes.into_owned();
            let masked = record::mask_bytes(&full).expect("mask");
            let mut m = b.maintain().expect("m");
            let mut txn = m.begin(WriteClass::Remedy, budget()).expect("txn");
            txn.mask_object(&xv, &masked).expect("mask");
            txn.set_local(LocalChange::SetRewrite(state.clone())).expect("state");
            let h = txn.head();
            txn.commit(h, Durability::Full).expect("commit");
        };
        let ro = RebuildOptions {
            before_view: Some(&start_purge),
            ..RebuildOptions::new(opts())
        };
        let out = rebuild::rebuild_from_git(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[1]), &ro);
        assert!(matches!(out, Err(Error::PurgePending)), "not refused as PurgePending: {out:?}");
        assert_eq!(vlogs(&vfs), files, "no backup and no temporary store");
        let b = log_open(&vfs);
        let s = b.snapshot().expect("s");
        assert_eq!(s.object(&xv).expect("o").map(|o| o.repr), Some(Repr::Masked));
        assert_eq!(s.local().rewrite, state);
    }
}
