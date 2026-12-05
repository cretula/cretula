// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `rebuild_apply`: a confirmed plan publishes only when the
//! source revision, the old store, and the plan recomputed under the old
//! store's locks are what the preview saw; every refusal is `Stale` with
//! its reason and writes nothing. `rebuild_tracked` reports each publish
//! step it got done, also after a failure, and a crash right after any step
//! leaves a complete store.

#![cfg(feature = "store")]

mod replay_common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use cretula::Hash;
use cretula::ce::Value;
use cretula::error::{Error, Result};
use cretula::rebuild::{
    self, Confirmation, Progress, RebuildOptions, RebuildOutcome, RefResolver, Rebuilt, StaleReason, Step, Tracked,
};
use cretula::record::{self, Record};
use cretula::replay::{self, MaskDecision, MaskVerdict, Options};
use cretula::storage::crash::CrashVfs;
use cretula::storage::log::LogBackend;
use cretula::storage::vfs::{FaultOp, MemVfs, OpenMode, Vfs, VfsFile};
use cretula::storage::{ReadStore, BackendConfig, Repr};
use cretula::systables;

use replay_common::{Fake, T0, at, edit, edits, header, header_file, hex, rec};

const NAME: &str = "store";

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
            &edits(&[edit(at("note", "a", &[note("x", &i.to_string())])), edit(header_file(&h))]),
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
    let s = b.snapshot().expect("snap");
    s.local().refs.get("main").copied()
}

/// A preview: the same rebuild on a copy of the store file in memory.
fn preview(file: &[u8], g: &mut Fake, rev: &str, ro: &RebuildOptions<'_>) -> Box<Rebuilt> {
    let copy = MemVfs::new();
    let f = copy.open(&vlog_path(), OpenMode::CreateNew).expect("copy");
    f.write_at(file, 0).expect("write");
    drop(f);
    let t = rebuild::rebuild_tracked(&copy, dir(), NAME, &cfg(), g, rev, ro);
    assert!(t.progress.published(), "{:?}", t.progress);
    match t.result {
        Ok(RebuildOutcome::Published(r)) => r,
        other => panic!("preview did not publish: {other:?}"),
    }
}

/// Git references as the apply reads them again.
#[derive(Clone, Default)]
struct Refs {
    map: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
    broken: Rc<Cell<bool>>,
}

impl Refs {
    fn with(name: &str, oid: &[u8]) -> Refs {
        let r = Refs::default();
        r.set(name, Some(oid));
        r.set(&hex(oid), Some(oid));
        r
    }

    fn set(&self, name: &str, oid: Option<&[u8]>) {
        match oid {
            Some(o) => self.map.borrow_mut().insert(name.to_owned(), o.to_vec()),
            None => self.map.borrow_mut().remove(name),
        };
    }
}

impl RefResolver for Refs {
    fn names_now(&mut self, rev: &str) -> Result<Option<Vec<u8>>> {
        if self.broken.get() {
            return Err(Error::Io(io::Error::other("git failed")));
        }
        Ok(self.map.borrow().get(rev).cloned())
    }
}

#[allow(clippy::too_many_arguments)]
fn apply<V: Vfs + Clone>(vfs: &V, g: &mut Fake, oid: &[u8], ro: &RebuildOptions<'_>, base: Hash, plan: Hash, refs: &mut Refs) -> Tracked {
    let mut c = Confirmation { base, plan, refs };
    rebuild::rebuild_apply(vfs, dir(), NAME, &cfg(), g, &hex(oid), ro, &mut c)
}

fn flip(h: Hash) -> Hash {
    let mut b = h.0;
    b[31] ^= 1;
    Hash(b)
}

/// Names and bytes of every file but the `.vidx` cache.
fn kept(vfs: &MemVfs) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    vfs.paths()
        .into_iter()
        .filter(|p| !p.to_string_lossy().ends_with(".vidx"))
        .map(|p| {
            let c = vfs.contents(&p);
            (p, c)
        })
        .collect()
}

fn ro_main(o: Options<'static>) -> RebuildOptions<'static> {
    RebuildOptions {
        source_ref: Some("main"),
        unsealed: true,
        ..RebuildOptions::new(o)
    }
}

/// [`ro_main`] accepting what the preview asks for.
fn ro_accept(o: Options<'static>, p: &Rebuilt) -> RebuildOptions<'static> {
    RebuildOptions {
        accept_not_moved: p.requires_accept,
        ..ro_main(o)
    }
}

fn assert_stale(t: &Tracked, why: StaleReason) {
    assert!(matches!(t.result, Err(Error::Stale)), "not stale: {:?}", t.result);
    let want = Progress {
        stale: Some(why),
        ..Progress::default()
    };
    assert_eq!(t.progress, want, "a stale apply did nothing else");
}

#[test]
fn a_confirmed_plan_publishes_and_reports_every_step() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[2], &Options::new(1));
    let old_main = main_of(&vfs);
    let ro = ro_main(Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    let steps = RefCell::new(Vec::new());
    let had_index = Cell::new(false);
    let at_lock = |_: &str| had_index.set(vfs.contents(&dir().join(format!("{NAME}.vidx"))).is_some());
    let record = |s: Step| steps.borrow_mut().push(s);
    let ro2 = RebuildOptions {
        before_lock: Some(&at_lock),
        after_step: Some(&record),
        ..ro_main(Options::new(1))
    };
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro2, p.base, p.plan, &mut refs);
    let Ok(RebuildOutcome::Published(r)) = &t.result else { panic!("{:?}", t.result) };
    assert_eq!((r.base, r.plan), (p.base, p.plan), "the preview's plan is the one applied");
    assert!(t.progress.published() && t.progress.stale.is_none());
    assert_eq!(t.progress.backup.as_deref(), Some(r.backup.as_str()));
    assert_eq!(t.progress.index_removed, had_index.get());
    assert!(!t.progress.pending_removed && !t.progress.rewrote_old);
    let mut want = vec![Step::Backup, Step::BackupSynced];
    if had_index.get() {
        want.push(Step::IndexRemoved);
    }
    want.extend([Step::Renamed, Step::DirSynced, Step::HashChecked]);
    assert_eq!(*steps.borrow(), want);
    let new_main = main_of(&vfs);
    assert!(new_main.is_some() && new_main != old_main, "the store caught up");
    // The backup is the old store.
    let b = LogBackend::open(vfs.clone(), dir(), &r.backup, cfg()).expect("backup");
    assert_eq!(b.snapshot().expect("s").local().refs.get("main").copied(), old_main);
    drop(b);
    // Applying the same confirmation again: the store it was made for is
    // gone.
    let before = kept(&vfs);
    let mut refs = Refs::with("main", &chain[3]);
    let again = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert_stale(&again, StaleReason::Base);
    assert_eq!(kept(&vfs), before);
}

#[test]
fn every_mismatch_is_stale_and_writes_nothing() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[2], &Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro_main(Options::new(1)));
    let before = kept(&vfs);
    let main = main_of(&vfs);
    let cases: Vec<(&str, RebuildOptions<'static>, Hash, Hash, StaleReason)> = vec![
        ("plan", ro_main(Options::new(1)), p.base, flip(p.plan), StaleReason::Plan),
        ("base", ro_main(Options::new(1)), flip(p.base), p.plan, StaleReason::Base),
        ("now_ms", ro_main(Options::new(2)), p.base, p.plan, StaleReason::Plan),
        (
            "allow_history_only",
            RebuildOptions {
                allow_history_only: true,
                ..ro_main(Options::new(1))
            },
            p.base,
            p.plan,
            StaleReason::Plan,
        ),
        (
            "from_tag",
            RebuildOptions {
                from_tag: Some("tag/none".into()),
                ..ro_main(Options::new(1))
            },
            p.base,
            p.plan,
            StaleReason::Plan,
        ),
    ];
    for (what, ro, base, plan, why) in cases {
        let mut refs = Refs::with("main", &chain[3]);
        let t = apply(&vfs, &mut g, &chain[3], &ro, base, plan, &mut refs);
        assert_stale(&t, why);
        assert_eq!(kept(&vfs), before, "{what}: nothing written");
        assert_eq!(main_of(&vfs), main, "{what}");
    }
    // Another revision text naming the same commit is another plan.
    let mut refs = Refs::with("other", &chain[3]);
    let ro = RebuildOptions {
        source_ref: Some("other"),
        unsealed: true,
        ..RebuildOptions::new(Options::new(1))
    };
    assert_stale(&apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs), StaleReason::Plan);
    assert_eq!(kept(&vfs), before);
    // The id to replay must be the full commit id the preview resolved.
    let mut refs = Refs::with("main", &chain[3]);
    refs.set("main", Some(&chain[3]));
    let mut c = Confirmation {
        base: p.base,
        plan: p.plan,
        refs: &mut refs,
    };
    let t = rebuild::rebuild_apply(&vfs, dir(), NAME, &cfg(), &mut g, &hex(&chain[3]).to_uppercase(), &ro_main(Options::new(1)), &mut c);
    assert!(t.result.is_err() && !t.progress.renamed);
    assert_eq!(kept(&vfs), before);
}

#[test]
fn the_source_is_read_before_any_write_and_again_under_the_locks() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[2], &Options::new(1));
    let ro = ro_main(Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    let before = kept(&vfs);
    // Before anything: moved, gone.
    let mut refs = Refs::with("main", &chain[2]);
    assert_stale(&apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs), StaleReason::RefMoved);
    let mut refs = Refs::default();
    assert_stale(&apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs), StaleReason::RefGone);
    assert_eq!(kept(&vfs), before);
    // Under the locks: the reference moves or goes after the replay.
    for (what, to, why) in [("moved", Some(chain[2].clone()), StaleReason::RefMoved), ("gone", None, StaleReason::RefGone)] {
        let refs = Refs::with("main", &chain[3]);
        let r2 = refs.clone();
        let hook = move |_: &str| r2.set("main", to.as_deref());
        let ro2 = RebuildOptions {
            before_lock: Some(&hook),
            ..ro_main(Options::new(1))
        };
        let mut refs = refs;
        let t = apply(&vfs, &mut g, &chain[3], &ro2, p.base, p.plan, &mut refs);
        assert_stale(&t, why);
        assert_eq!(kept(&vfs), before, "{what}: no backup, no temporary store, the old file");
    }
    // A failing source is a failure, never a verdict.
    let mut refs = Refs::with("main", &chain[3]);
    refs.broken.set(true);
    let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert!(matches!(t.result, Err(Error::Io(_))), "{:?}", t.result);
    assert_eq!(t.progress, Progress::default());
    // Only the published path commits: the same confirmation still holds.
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert!(matches!(t.result, Ok(RebuildOutcome::Published(_))), "{:?}", t.result);
}

#[test]
fn a_store_changed_after_the_preview_is_stale_before_any_write() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[1], &Options::new(1));
    let ro = ro_main(Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    {
        let mut b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open");
        replay::load_git(&mut b, &mut g, &hex(&chain[2]), &Options::new(1)).expect("one more step");
    }
    let before = kept(&vfs);
    let mut refs = Refs::with("main", &chain[3]);
    assert_stale(&apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs), StaleReason::Base);
    assert_eq!(kept(&vfs), before);
}

/// FC-3 of the final review: the old store's lock files are removed while
/// the publish holds them (after its backup), and another writer opens the
/// store through new lock files and commits. The publish used to rename
/// the rebuilt store over that commit; now it checks its locks before the
/// first change to the old store, is `Busy`, and the commit stays.
#[test]
fn a_lock_file_removed_during_the_publish_keeps_the_old_store() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[1], &Options::new(1));
    let ro = ro_main(Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[2]), &ro);
    let intruder = RefCell::new(g.clone());
    let committed = RefCell::new(None);
    let intrude = |s: Step| {
        if s != Step::BackupSynced {
            return;
        }
        for ext in ["lock", "open"] {
            vfs.remove(&dir().join(format!("{NAME}.{ext}"))).expect("remove the lock file");
        }
        let mut b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("a second writer gets in");
        replay::load_git(&mut b, &mut *intruder.borrow_mut(), &hex(&chain[3]), &Options::new(1)).expect("and commits");
        drop(b);
        *committed.borrow_mut() = vfs.contents(&vlog_path());
    };
    let ro2 = RebuildOptions {
        after_step: Some(&intrude),
        ..ro_main(Options::new(1))
    };
    let mut refs = Refs::with("main", &chain[2]);
    let t = apply(&vfs, &mut g, &chain[2], &ro2, p.base, p.plan, &mut refs);
    assert!(matches!(t.result, Err(Error::Busy { .. })), "{:?}", t.result);
    assert!(t.progress.backup.is_some() && !t.progress.index_removed && !t.progress.renamed, "{:?}", t.progress);
    let committed = committed.borrow().clone().expect("the second writer committed");
    assert_eq!(vfs.contents(&vlog_path()), Some(committed), "the second writer's commit is the active store");
}

#[test]
fn without_a_seal_check_only_an_unsealed_run_publishes_and_acceptances_must_match() {
    let (mut g, chain) = history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[2], &Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro_main(Options::new(1)));
    assert_eq!(p.requires_accept, None, "nothing unmoved, nothing to rewrite");
    let before = kept(&vfs);
    // Not unsealed: refused before anything.
    let sealed = RebuildOptions {
        unsealed: false,
        ..ro_main(Options::new(1))
    };
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &sealed, p.base, p.plan, &mut refs);
    assert!(matches!(&t.result, Err(Error::Invalid { what }) if what.contains("seal")), "{:?}", t.result);
    assert_eq!(t.progress, Progress::default());
    assert_eq!(kept(&vfs), before);
    // The seal mode is in the plan: a preview without `unsealed` is another
    // plan.
    let other = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &sealed);
    assert_ne!(other.plan, p.plan);
    let mut refs = Refs::with("main", &chain[3]);
    assert_stale(&apply(&vfs, &mut g, &chain[3], &ro_main(Options::new(1)), other.base, other.plan, &mut refs), StaleReason::Plan);
    // An acceptance the plan does not ask for.
    for n in [0, 1] {
        let ro = RebuildOptions {
            accept_not_moved: Some(n),
            ..ro_main(Options::new(1))
        };
        let mut refs = Refs::with("main", &chain[3]);
        assert_stale(&apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs), StaleReason::Unaccepted);
    }
    assert_eq!(kept(&vfs), before);
}

#[test]
fn a_rewrite_of_the_old_store_that_fails_after_its_rename_is_reported() {
    // The old store's rewrite renames its new file into
    // place, then the directory sync fails. Whatever sync fails, a changed
    // old file is reported as rewritten.
    let mut seen_failed_after_change = false;
    for k in 0..6u64 {
        let (mut g, chain, _) = secret_history();
        let vfs = MemVfs::new();
        old_store(&vfs, &mut g, &chain[2], &erasing());
        let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro_main(erasing()));
        let ro = ro_accept(erasing(), &p);
        let before = vfs.contents(&vlog_path());
        vfs.fail_op(FaultOp::SyncDir, k, io::ErrorKind::Other);
        let mut refs = Refs::with("main", &chain[3]);
        let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
        let changed = vfs.contents(&vlog_path()) != before;
        if changed {
            assert!(t.progress.rewrote_old, "sync {k}: the old file changed but no rewrite is reported: {:?}", t.result);
        }
        if t.result.is_err() && changed && !t.progress.renamed && t.progress.backup.is_none() {
            seen_failed_after_change = true;
        }
    }
    assert!(seen_failed_after_change, "no failure right after the rewrite's rename was hit");
}

// ---------------------------------------------------------------- erasures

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

const SECRET: &str = "SECRET-5be0d1-plaintext";

/// c0 holds a secret, c1 changes another record, c2 claims the secret
/// version (erased when replayed with [`erasing`]), c3 adds a record.
fn secret_history() -> (Fake, Vec<Vec<u8>>, Hash) {
    let mut g = Fake::new(20);
    let x = note("x", SECRET);
    let xv = record::hash_full(&x.encode().expect("encode")).expect("hash");
    let h0 = header("s0", &[("note", "x"), ("note", "y")], &[]);
    let c0 = g.child(None, T0, &edits(&[edit(at("note", "a", &[x.clone(), note("y", "1")])), edit(header_file(&h0))]));
    let h1 = header("s1", &[("note", "y")], &[]);
    let c1 = g.child(Some(&c0), T0 + 10, &edits(&[edit(at("note", "a", &[x.clone(), note("y", "2")])), edit(header_file(&h1))]));
    let claim = rec("claim", "k1", &[("target", &xv.to_hex())]);
    let c2 = g.child(Some(&c1), T0 + 20, &edits(&[edit(at("claim", "a", &[claim]))]));
    let h3 = header("s3", &[("note", "z")], &[]);
    let c3 = g.child(Some(&c2), T0 + 30, &edits(&[edit(at("note", "b", &[note("z", "1")])), edit(header_file(&h3))]));
    (g, vec![c0, c1, c2, c3], xv)
}

static RECOGNIZE: fn(&Record) -> Option<Vec<Hash>> = recognize;

fn erasing() -> Options<'static> {
    Options {
        purge: Some(&RECOGNIZE),
        decide: &MaskAll,
        policy: Hash([0x77; 32]),
        ..Options::new(1)
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_missing_seal_check_never_rewrites_an_erased_store() {
    let (mut git, chain, _) = secret_history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut git, &chain[2], &erasing());
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut git, &hex(&chain[3]), &ro_main(erasing()));
    assert_eq!(p.requires_accept, Some(0));
    let files = || vfs.paths().into_iter().map(|path| (vfs.contents(&path), path)).collect::<Vec<_>>();
    let before = files();
    let opts = RebuildOptions { unsealed: false, ..ro_accept(erasing(), &p) };
    let mut refs = Refs::with("main", &chain[3]);
    let applied = apply(&vfs, &mut git, &chain[3], &opts, p.base, p.plan, &mut refs);
    assert!(matches!(&applied.result, Err(Error::Invalid { what }) if what.contains("seal")), "{:?}", applied.result);
    assert_eq!(applied.progress, Progress::default());
    assert_eq!(files(), before);
}

#[test]
fn a_confirmation_without_a_rewrite_never_rewrites() {
    let (mut g, chain, xv) = secret_history();
    let vfs = MemVfs::new();
    old_store(&vfs, &mut g, &chain[1], &erasing());
    let ro = ro_main(erasing());
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    // The store erases after the preview: the confirmation was for a store
    // without erasures and must not rewrite this one.
    {
        let mut b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open");
        replay::load_git(&mut b, &mut g, &hex(&chain[2]), &erasing()).expect("erase");
        let s = b.snapshot().expect("s");
        assert!(rebuild::erased_versions(&*s).expect("erased").contains(&xv));
    }
    let before = kept(&vfs);
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert_stale(&t, StaleReason::Base);
    assert_eq!(kept(&vfs), before, "not rewritten");
    // A preview of the store as it is now rewrites, and says so: it asks
    // for an acceptance. Without one nothing is rewritten; with the wrong
    // count nothing is published.
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    assert_eq!(p.requires_accept, Some(0));
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert_stale(&t, StaleReason::Unaccepted);
    assert_eq!(kept(&vfs), before, "not rewritten without an acceptance");
    let wrong = RebuildOptions {
        accept_not_moved: Some(1),
        ..ro_main(erasing())
    };
    let old_main = main_of(&vfs);
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &wrong, p.base, p.plan, &mut refs);
    assert!(matches!(t.result, Err(Error::Stale)), "{:?}", t.result);
    assert_eq!(t.progress.stale, Some(StaleReason::Unaccepted));
    assert!(t.progress.rewrote_old && t.progress.backup.is_none() && !t.progress.renamed);
    assert_eq!(main_of(&vfs), old_main, "the old store is still active");
    let ro = ro_accept(erasing(), &p);
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro, p.base, p.plan, &mut refs);
    assert!(matches!(t.result, Ok(RebuildOutcome::Published(_))), "{:?}", t.result);
    assert!(t.progress.rewrote_old && t.progress.published());
    for path in vfs.paths() {
        assert!(!vfs.contents(&path).is_some_and(|b| contains(&b, SECRET.as_bytes())), "{} holds the erased text", path.display());
    }
    let b = LogBackend::open(vfs.clone(), dir(), NAME, cfg()).expect("open");
    assert_eq!(b.snapshot().expect("s").object(&xv).expect("o").map(|o| o.repr), Some(Repr::Masked));
}

// ---------------------------------------------------------------- failures at each step

/// Runs an apply where `arm` runs after each step (to inject the next
/// fault) and returns the result.
fn apply_with(vfs: &MemVfs, arm: &dyn Fn(Step), at_lock: &dyn Fn(&str)) -> (Tracked, Option<Hash>, Option<Hash>) {
    let (mut g, chain) = history();
    old_store(vfs, &mut g, &chain[2], &Options::new(1));
    let old_main = main_of(vfs);
    let ro = ro_main(Options::new(1));
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro);
    let new_main = {
        let copy = MemVfs::new();
        let f = copy.open(&vlog_path(), OpenMode::CreateNew).expect("copy");
        f.write_at(&vfs.contents(&vlog_path()).expect("file"), 0).expect("write");
        drop(f);
        rebuild::rebuild_from_git(&copy, dir(), NAME, &cfg(), &mut g, &hex(&chain[3]), &ro).expect("copy rebuild");
        main_of(&copy)
    };
    let ro2 = RebuildOptions {
        after_step: Some(arm),
        before_lock: Some(at_lock),
        ..ro_main(Options::new(1))
    };
    let mut refs = Refs::with("main", &chain[3]);
    (apply(vfs, &mut g, &chain[3], &ro2, p.base, p.plan, &mut refs), old_main, new_main)
}

fn active<V: Vfs + Clone>(vfs: &V) -> Option<Hash> {
    main_of(vfs)
}

#[test]
fn a_failure_at_each_step_is_reported_with_what_was_done() {
    let none = |_: &str| {};
    // The backup cannot be renamed into place: nothing is done.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let at_lock = move |_: &str| v2.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other);
    let (t, old, _) = apply_with(&vfs, &|_| {}, &at_lock);
    assert!(matches!(t.result, Err(Error::Io(_))), "{:?}", t.result);
    assert_eq!(t.progress, Progress::default());
    assert_eq!(active(&vfs), old);
    // The directory sync after the backup fails.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::Backup {
            v2.fail_op(FaultOp::SyncDir, 0, io::ErrorKind::Other);
        }
    };
    let (t, old, _) = apply_with(&vfs, &arm, &none);
    assert!(t.result.is_err());
    assert!(t.progress.backup.is_some() && !t.progress.backup_synced && !t.progress.index_removed && !t.progress.renamed);
    assert_eq!(active(&vfs), old);
    // The old index cannot be removed.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::BackupSynced {
            v2.fail_op(FaultOp::Remove, 0, io::ErrorKind::Other);
        }
    };
    let (t, old, _) = apply_with(&vfs, &arm, &none);
    assert!(t.result.is_err());
    assert!(t.progress.backup_synced && !t.progress.index_removed && !t.progress.renamed);
    assert_eq!(active(&vfs), old);
    // A rewrite left for the old store is removed and reported; then the
    // rename over the old file fails: the old store is active.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::BackupSynced {
            let f = v2.open(&dir().join(format!("{NAME}.rewrite-pending")), OpenMode::CreateNew).expect("pending");
            f.write_at(b"left over", 0).expect("w");
        }
        if s == Step::PendingRemoved {
            v2.fail_op(FaultOp::Rename, 0, io::ErrorKind::Other);
        }
    };
    let (t, old, _) = apply_with(&vfs, &arm, &none);
    assert!(matches!(t.result, Err(Error::Io(_))), "{:?}", t.result);
    assert!(t.progress.pending_removed && !t.progress.renamed && !t.progress.published());
    assert!(t.progress.backup.is_some());
    assert_eq!(active(&vfs), old);
    // Renamed, then the directory sync fails: the new store is active but
    // the publish is not confirmed.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::Renamed {
            v2.fail_op(FaultOp::SyncDir, 0, io::ErrorKind::Other);
        }
    };
    let (t, _, new) = apply_with(&vfs, &arm, &none);
    let err = t.result.as_ref().expect_err("not confirmed");
    assert!(err.to_string().contains("not confirmed"), "{err}");
    assert!(t.progress.renamed && !t.progress.dir_synced && !t.progress.hash_checked && !t.progress.published());
    assert_eq!(active(&vfs), new);
    // Renamed and synced, then the active file is not the checked one.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::DirSynced {
            let f = v2.open(&vlog_path(), OpenMode::ReadWrite).expect("open");
            let len = f.len().expect("len");
            f.write_at(b"x", len).expect("append");
        }
    };
    let (t, _, _) = apply_with(&vfs, &arm, &none);
    assert!(matches!(t.result, Err(Error::Corrupt { .. })), "{:?}", t.result);
    assert!(t.progress.renamed && t.progress.dir_synced && !t.progress.hash_checked && !t.progress.published());
    // Renamed and synced, then the active file cannot be read back.
    let vfs = MemVfs::new();
    let v2 = vfs.clone();
    let arm = move |s: Step| {
        if s == Step::DirSynced {
            v2.remove(&vlog_path()).expect("remove");
        }
    };
    let (t, _, _) = apply_with(&vfs, &arm, &none);
    assert!(matches!(t.result, Err(Error::Io(_))), "{:?}", t.result);
    assert!(t.progress.dir_synced && !t.progress.hash_checked && !t.progress.published());
}

// ---------------------------------------------------------------- crashes at each step

#[test]
fn a_crash_right_after_each_step_leaves_a_complete_store() {
    let (g0, chain, _) = secret_history();
    let cdir = dir();
    let vfs = CrashVfs::new(cdir);
    let mut g = g0.clone();
    {
        let mut b = LogBackend::create(vfs.clone(), cdir, NAME, cfg()).expect("create");
        replay::load_git(&mut b, &mut g, &hex(&chain[2]), &erasing()).expect("old");
    }
    let old_main = main_of(&vfs);
    let p = preview(&vfs.contents(&vlog_path()).expect("file"), &mut g, &hex(&chain[3]), &ro_main(erasing()));
    let ro = ro_accept(erasing(), &p);
    let points = RefCell::new(Vec::new());
    let record = |s: Step| points.borrow_mut().push((s, vfs.boundaries()));
    let ro2 = RebuildOptions {
        after_step: Some(&record),
        ..ro_accept(erasing(), &p)
    };
    let mut refs = Refs::with("main", &chain[3]);
    let t = apply(&vfs, &mut g, &chain[3], &ro2, p.base, p.plan, &mut refs);
    assert!(t.progress.published(), "{:?}", t.result);
    let new_main = main_of(&vfs);
    let points = points.into_inner();
    let seen: Vec<Step> = points.iter().map(|(s, _)| *s).collect();
    assert_eq!(seen[0], Step::RewroteOld);
    for s in [Step::Backup, Step::BackupSynced, Step::Renamed, Step::DirSynced, Step::HashChecked] {
        assert!(seen.contains(&s), "{s:?} in {seen:?}");
    }
    let (mut olds, mut news) = (0, 0);
    for (step, at) in points {
        let cp = vfs.crash_at(at);
        let dirs = cp.pending_dir_ops().len();
        for (label, base) in [("keep", cp.keep_all()), ("lose", cp.lose_all())] {
            for kept_ops in 0..=dirs {
                let mut plan = base.clone();
                plan.dir_ops_kept = kept_ops;
                let what = format!("after {step:?}, writes {label}, {kept_ops}/{dirs} directory entries");
                let rv = cp.recover(&plan).expect("recover");
                let main = main_of(&rv);
                let mut g2 = g0.clone();
                let mut refs = Refs::with("main", &chain[3]);
                let again = apply(&rv, &mut g2, &chain[3], &ro, p.base, p.plan, &mut refs);
                if main == new_main {
                    news += 1;
                    let backups: Vec<String> = rv
                        .paths()
                        .iter()
                        .filter_map(|p| p.file_name()?.to_str()?.strip_suffix(".vlog").map(str::to_owned))
                        .filter(|n| n.contains("-backup-"))
                        .collect();
                    assert!(!backups.is_empty(), "{what}: the new store is active without a backup");
                    for b in backups {
                        let bk = LogBackend::open(rv.clone(), cdir, &b, cfg()).unwrap_or_else(|e| panic!("{what}: backup {b}: {e}"));
                        assert_eq!(bk.snapshot().expect("s").local().refs.get("main").copied(), old_main, "{what}");
                    }
                    assert!(matches!(again.result, Err(Error::Stale)), "{what}: retry on the new store: {:?}", again.result);
                    assert_eq!(again.progress.stale, Some(StaleReason::Base), "{what}");
                } else {
                    olds += 1;
                    assert_eq!(main, old_main, "{what}: complete old or complete new");
                    assert!(again.progress.published(), "{what}: the confirmation still holds: {:?}", again.result);
                }
            }
        }
    }
    eprintln!("crash points: old {olds}, new {news}");
    assert!(olds > 0 && news > 0);
}
