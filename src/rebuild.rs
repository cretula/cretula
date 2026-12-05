// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Rebuilding a store from Git, replay checkpoints, and strict snapshots of
//! Git revisions.
//!
//! # Local roots
//!
//! [`LocalState::pending`] names either a replay state (format
//! `0x04`, see [`crate::replay`] and [`crate::j1_state`]) or a pointer
//! `0x02 | state | checkpoints | erased | imports`
//! ([`replay::LocalRoots`]); [`replay::load_git`] carries the roots along
//! and none of them is part of `replay_id`. Every copy, closure check, and
//! rewrite walks with [`replay::WALKER`], so the `gate` tree (anchor leaf,
//! effective control versions) moves with the state.
//!
//! - **checkpoints**: engine commit → entry `0x03 | state | commit`. The
//!   entry's walker edges keep both the state and the commit (and so its
//!   whole closure). [`checkpoints`] checks every entry: it names its key
//!   commit, the state is a `0x04` state of that commit, and its cursor is
//!   that commit's Git id. A checkpoint of a state replayed before the current state format
//!   (`0x01`) is refused ([`crate::j1_state::REBUILD_FROM_GIT`]); a
//!   rebuild of such an old store reads its erasures and pending history,
//!   and reports its old checkpoints as not moved.
//! - **erased**: every version the store erased (its `purged` tree and the
//!   erasures carried from an older store), kept reachable in masked form,
//!   so later loads, imports, rebuilds, and whole-file rewrites keep it
//!   masked: `put_object` of its full text only deduplicates.
//! - **imports**: import commit → blob of the versions its source tree held
//!   masked ([`import_snapshot`] shows them masked even when the store holds
//!   the full version).
//!
//! No path here empties a local root. Every write of them goes through one
//! function that refuses losing an entry, and the storage rule
//! [`replay::RootsRule`] (installed by [`replay::engine_config`]) refuses a
//! direct `SetPending` that would turn a root that is not empty empty.
//!
//! # Checkpoints and resuming
//!
//! [`publish_tag`] checks the publish gate and in one transaction points
//! `tag/<name>` at `main` and adds the checkpoint; publishing it again
//! checks the stored entry. Resuming never touches the store it reads:
//! [`resume_from_checkpoint`] seeds an **empty, unpublished** store from the
//! caller's own store (trusted local data) and replays the suffix; the
//! caller publishes it the way [`rebuild_from_git`] does. The seed carries
//! the source store's current erasures, not the checkpoint's older ones.
//! [`adopt_foreign_checkpoint`] is the separate entry for a store from
//! elsewhere: it needs a trusted `replay_id` of the very state it consumes,
//! checks the first-parent ancestry, the `files` tree against the Git tree
//! (path bytes, blob id, mode), and that the foreign closure holds no masked
//! version; any miss replays from the root instead and says why.
//!
//! # Rebuild
//!
//! [`rebuild_from_git`] refuses a configuration without a pending rule
//! ([`Error::Invalid`]) and an old store whose rewrite state is not `None`
//! (a purge in progress, [`Error::PurgePending`]) before it rewrites the
//! old store or makes a temporary one. It works in a
//! temporary store with a name of its own
//! (`<name>-rebuild-<pid>-<nanos>-<n>`). Before any replayed byte is
//! written there, the old store's erasures are put in masked form, so the
//! full text of an erased version never reaches the new file. It replays
//! from the root (or from the old store's checkpoint at `from_tag`; a tag
//! without a checkpoint is replayed to from an earlier checkpoint or the
//! root and must give the tagged commit, else [`Error::Diverged`]),
//! carries checkpoints, tags, proposals, archives, a draft head, erasures,
//! and import views, checks the result (`verify(Full)` with derived tables
//! equal to a rebuild, the typed closure, cursor/`main`/state agreement,
//! typed checkpoints, erased versions stored masked, the seal hook), and
//! compares every first-parent step with the old store ([`first_difference`]:
//! roots, structure, attribution, and the current pending set are hard;
//! only the pending history may differ, and only with
//! [`RebuildOptions::allow_history_only`]). Then it closes the temporary
//! store and takes the SHA-256 of its file.
//!
//! Publishing holds the old store's open lock exclusively and its writer
//! lock (the same locks maintenance takes) with **no handle open on
//! `<name>.vlog` or `<name>.vidx`**, so the rename also works where an open
//! file cannot be replaced. Under the locks it hashes the old
//! file while copying it to `<backup>.vlog.tmp` (the old file must be the
//! one the view was taken from, else [`Error::Stale`]), syncs and renames
//! the copy to `<name>-backup-<txn>[-k].vlog` (an existing complete copy of
//! the same bytes is reused), syncs the directory, checks the temporary
//! file still has the verified hash, removes the old `.vidx` (a cache),
//! renames the new file over `<name>.vlog` (the commit point), syncs the
//! directory, and checks the active file has the verified hash, all before
//! the locks go. A failure before the rename leaves the old store active; a
//! failed directory sync after it is reported as not confirmed.
//! [`rebuild_tracked`] returns, with the result, which of these steps were
//! done ([`Progress`]).
//!
//! # Confirmed plans
//!
//! A published rebuild reports two digests: `base` (the old store before
//! anything was written: identity, transaction, head, local state, whether
//! it needs a rewrite) and `plan` (base, the view under maintenance, the
//! target commit and the revision text, the options, and what the checked
//! temporary store holds: head, local state, steps, pending counts, moved
//! and unmoved references). A preview runs [`rebuild_tracked`] on a copy;
//! [`rebuild_apply`] takes both digests back and publishes only when the
//! source revision still names the previewed commit, the base is the same
//! before any write, and the plan is the same under the old store's locks.
//! The plan also binds the seal mode (no check, no check and the caller
//! said so, a check ran) and whether the caller must accept unmoved
//! references or a rewrite of the old store. No seal check is wired yet;
//! wiring one must bind the hash of its specification into the plan.
//!
//! # Snapshots of Git revisions
//!
//! [`at_git`] reads every file under `db/` of a revision by the strict
//! rules into a memory overlay ([`GitSnapshot`]). A bad file or an id in
//! two files is a [`SnapshotProblem`], all of them listed. A version the
//! store holds masked, that an open `PurgeHeld` names, or that the store
//! erased is shown masked. Nothing is written to the store.
//! [`import_git_rev`] writes the same tree as a parentless commit under
//! `proposal/git/<full lower-case id>`; [`import_snapshot`] reads it back
//! with the source's masked versions and the current holds and erasures.
//!
//! # Memory replay and step comparison
//!
//! [`replay_in_memory`] replays a [`Source`] into a fresh memory store;
//! [`chain_steps`] lists, along `main`'s first parents, what a step promises
//! (time, data root, level roots, state hash, session, attribution, the
//! pending ids open after the step and those opened or closed in it);
//! [`first_difference`] compares two such lists.
//!
//! [`LocalState::pending`]: crate::storage::LocalState

#![cfg_attr(not(feature = "admin"), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::commit::{self, Commit, GitSource, MAIN, RefKind};
use crate::digest::Hash;
use crate::dump::{self, ParsedFile};
use crate::error::{Error, Result};
use crate::gitsrc::{BlobRead, Git};
use crate::hash::sha256::Sha256;
use crate::hashing::{StoreNodes, write_made_nodes};
use crate::history;
use crate::prolly;
use crate::record::{self, Masked, Record};
#[cfg(feature = "admin")]
use crate::rebuild_authorization::{self, AuthRole, Counts, rebuild_loss::Retained};
use crate::replay::{self, LoadReport, LocalRoots, Options, ReplayState, Source};
use crate::session::Session;
use crate::storage::log::{LogBackend, VerifyLevel};
use crate::storage::mem::MemBackend;
use crate::storage::vfs::{MemVfs, OpenMode, Vfs, VfsFile};
use crate::storage::{
    self, Backend, BackendConfig, BackendRead, BackendSnap, BackendTxn, ChangeSize, Durability, Head, LocalChange,
    ObjKind, ObjectWalker, OpenSnap, ReadStore, Repr, RewritePlan, RewritePurpose, RewriteState, SpaceBudget, StoreIdentity, WriteClass,
};
use crate::systables::SystemRecord;
use crate::varint;
use crate::vtx;

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn big_budget(b: &dyn Backend) -> Result<SpaceBudget> {
    b.estimate(&ChangeSize {
        objects: 1 << 20,
        object_bytes: 1 << 30,
        kv_entries: 1 << 20,
        kv_bytes: 1 << 28,
        steps: 1,
        local_changes: true,
    })
}

fn put_tree(txn: &mut dyn BackendTxn, root: &Hash, edits: &BTreeMap<Vec<u8>, Option<Hash>>) -> Result<Hash> {
    let up = prolly::apply(&StoreNodes(&*txn), root, edits)?;
    write_made_nodes(txn, &up.nodes)?;
    Ok(up.root)
}

fn tree_entries(r: &dyn BackendRead, root: &Hash) -> Result<Vec<(Vec<u8>, Hash)>> {
    let mut out = Vec::new();
    if *root == prolly::empty_root() {
        return Ok(out);
    }
    prolly::scan(&StoreNodes(r), root, None, &mut |k, v| {
        out.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    Ok(out)
}

fn hash_key(k: &[u8]) -> Result<Hash> {
    <[u8; 32]>::try_from(k).map(Hash).map_err(|_| corrupt("tree key is not a hash"))
}

fn head_of(r: &dyn BackendRead, h: &Hash) -> Result<Head> {
    let c = commit::read_commit(r, h)?;
    Ok(Head {
        txn: 0,
        commit: *h,
        db_root: c.db_root,
        time_ms: c.time_ms,
    })
}

/// Whole-file rewrite of a store, keeping everything reachable
/// ([`replay::WALKER`]); masked versions are copied masked, so no full
/// frame of an erased version is left, and the generation goes up by one.
fn compact<V: Vfs>(b: &mut LogBackend<V>) -> Result<()> {
    let plan = {
        let s = b.snapshot()?;
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash()?,
            keep: storage::reachable(&*s, &replay::WALKER)?,
        }
    };
    let mut m = b.maintain()?;
    m.rewrite(&plan, &replay::WALKER)?;
    Ok(())
}

/// A load of a rebuild whose whole-file rewrite after a replayed purge did
/// not run ([`LoadReport::rewrite`]) fails the rebuild: the temporary store
/// would keep the full text of the masked versions.
fn rewritten(r: LoadReport) -> Result<LoadReport> {
    match &r.rewrite {
        Some(Err(e)) => Err(Error::invalid(&format!(
            "rebuild: the whole-file rewrite after a replayed purge did not run ({e}); the temporary store would keep the erased text"
        ))),
        _ => Ok(r),
    }
}

// ---------------------------------------------------------------- local roots

/// `(replay state hash, local roots)` of a view: the state `None` when the
/// store was never replayed, the roots empty when it has none. A store
/// never replayed can hold local roots too.
pub fn local_roots(r: &dyn BackendRead) -> Result<(Option<Hash>, LocalRoots)> {
    let Some(p) = r.local().pending else { return Ok((None, LocalRoots::empty())) };
    let (s, l) = replay::state_ref(r, &p)?;
    Ok((s, l.unwrap_or_else(LocalRoots::empty)))
}

/// Sets the replay state and local roots of `txn`. Every entry of the
/// current local roots must still be in `l` (same key, same value): the
/// roots only grow here. [`replay::RootsRule`] keeps them from being
/// dropped below this function.
fn set_roots(txn: &mut dyn BackendTxn, state: Option<Hash>, l: &LocalRoots) -> Result<()> {
    let (_, old) = local_roots(&*txn)?;
    for (a, b) in [(&old.checkpoints, &l.checkpoints), (&old.erased, &l.erased), (&old.imports, &l.imports)] {
        if a == b {
            continue;
        }
        let kept: BTreeSet<(Vec<u8>, Hash)> = tree_entries(&*txn, b)?.into_iter().collect();
        if tree_entries(&*txn, a)?.iter().any(|e| !kept.contains(e)) {
            return Err(Error::invalid("a local root would lose entries"));
        }
    }
    // A local gate on the same replay state stays with the roots (only the
    // engine's line switch may create, move, or drop it).
    let local = match txn.local().pending {
        Some(p) => replay::local_gate_state(&*txn, &p)?.filter(|g| state == Some(g.replay_state)),
        None => None,
    };
    let p = match local {
        Some(g) => {
            let bytes = replay::encode_local_pointer(&g, l)?;
            txn.put_object(ObjKind::NODE, &[0])?;
            Some(txn.put_object(ObjKind::PENDING, &bytes)?)
        }
        None => replay::pending_object(txn, state, l)?,
    };
    txn.set_local(LocalChange::SetPending(p))
}

fn hash_set(r: &dyn BackendRead, root: &Hash) -> Result<BTreeSet<Hash>> {
    tree_entries(r, root)?.iter().map(|(k, _)| hash_key(k)).collect()
}

/// Every version the store erased: the `purged` tree of its replay state
/// and its `erased` local root.
pub fn erased_versions(r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
    let (sh, l) = local_roots(r)?;
    let mut out = hash_set(r, &l.erased)?;
    if let Some(sh) = sh {
        // A store replayed before the current state format keeps its erasures too.
        out.extend(hash_set(r, &replay::trees_of(r, &sh)?.purged)?);
    }
    Ok(out)
}

raw_pub! {
/// Adds `versions`, every one stored masked in `txn`, to the `erased`
/// local root, keeping the replay state and the other roots: a rebuild
/// then seeds them masked before any replayed byte. Public
/// with `raw` only.
pub fn record_erased(txn: &mut dyn BackendTxn, versions: &BTreeSet<Hash>) -> Result<()> {
    let (sh, mut l) = local_roots(&*txn)?;
    l.erased = erased_tree(txn, &l.erased, versions)?;
    set_roots(txn, sh, &l)
}
}

/// Puts every version of `erased` that `from` holds masked into `txn` in
/// masked form (before any full text of it can arrive). Returns those.
fn seed_erased(from: &dyn BackendRead, txn: &mut dyn BackendTxn, erased: &BTreeSet<Hash>) -> Result<BTreeSet<Hash>> {
    let mut out = BTreeSet::new();
    for h in erased {
        if let Some(o) = from.object(h)?
            && o.repr == Repr::Masked
        {
            if txn.object(h)?.is_none() {
                txn.put_masked(o.kind, &o.bytes, h)?;
            }
            out.insert(*h);
        }
    }
    Ok(out)
}

fn erased_tree(txn: &mut dyn BackendTxn, base: &Hash, add: &BTreeSet<Hash>) -> Result<Hash> {
    let mut e = BTreeMap::new();
    for h in add {
        match txn.object(h)? {
            Some(o) if o.repr == Repr::Masked => {
                e.insert(h.0.to_vec(), Some(*h));
            }
            Some(_) => return Err(Error::invalid("an erased version is stored in full")),
            None => {}
        }
    }
    put_tree(txn, base, &e)
}

// ---------------------------------------------------------------- checkpoints

/// A current replay state, refusing pointers and checkpoint entries; a state
/// replayed before the current state format is [`crate::j1_state::REBUILD_FROM_GIT`].
fn state_direct(r: &dyn BackendRead, h: &Hash) -> Result<ReplayState> {
    match r.object(h)? {
        Some(o)
            if o.kind == ObjKind::PENDING
                && o.repr == Repr::Full
                && matches!(o.bytes.first(), Some(&replay::STATE_FORMAT | &replay::LEGACY_STATE_FORMAT)) =>
        {
            ReplayState::decode(&o.bytes)
        }
        Some(_) => Err(corrupt("checkpoint value is not a replay state")),
        None => Err(Error::NotFound),
    }
}

/// Checks that `state_h` is a replay state of `commit` whose cursor is the
/// commit's Git id.
fn check_checkpoint(r: &dyn BackendRead, commit: &Hash, state_h: &Hash) -> Result<ReplayState> {
    let st = state_direct(r, state_h)?;
    let c = commit::read_commit(r, commit)?;
    if st.commit != *commit || c.git.as_ref().map(|g| g.commit.as_slice()) != Some(st.cursor.as_slice()) {
        return Err(corrupt("a checkpoint does not name its own commit"));
    }
    Ok(st)
}

/// The checkpoints of a view: engine commit → replay state hash, every
/// entry checked (module docs).
pub fn checkpoints(r: &dyn BackendRead) -> Result<BTreeMap<Hash, Hash>> {
    Ok(checkpoint_entries(r, false)?.0)
}

/// [`checkpoints`]; with `old_rules`, the entries whose state was replayed
/// before the current state format are left out and returned apart (by commit) instead of
/// refusing the store: a rebuild of an old store cannot move them.
fn checkpoint_entries(r: &dyn BackendRead, old_rules: bool) -> Result<(BTreeMap<Hash, Hash>, Vec<Hash>)> {
    let (_, l) = local_roots(r)?;
    let mut out = BTreeMap::new();
    let mut old = Vec::new();
    for (k, v) in tree_entries(r, &l.checkpoints)? {
        let commit = hash_key(&k)?;
        let entry = match r.object(&v)? {
            Some(o) if o.kind == ObjKind::PENDING && o.repr == Repr::Full => replay::decode_checkpoint(&o.bytes)?,
            _ => return Err(corrupt("checkpoint entry is missing or not an entry")),
        };
        if entry.1 != commit {
            return Err(corrupt("checkpoint entry is under another commit"));
        }
        match check_checkpoint(r, &commit, &entry.0) {
            Ok(_) => {
                out.insert(commit, entry.0);
            }
            Err(e) if old_rules && crate::j1_state::is_rebuild_from_git(&e) => old.push(commit),
            Err(e) => return Err(e),
        }
    }
    Ok((out, old))
}

fn add_entries(txn: &mut dyn BackendTxn, l: &mut LocalRoots, add: &BTreeMap<Hash, Hash>) -> Result<()> {
    let mut e = BTreeMap::new();
    for (commit, state) in add {
        let entry = txn.put_object(ObjKind::PENDING, &replay::encode_checkpoint(state, commit))?;
        e.insert(commit.0.to_vec(), Some(entry));
    }
    l.checkpoints = put_tree(txn, &l.checkpoints, &e)?;
    Ok(())
}

/// A checkpoint as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// `tag/<name>`, when published with a tag.
    pub tag: Option<String>,
    /// Engine commit.
    pub commit: Hash,
    /// Replay state object hash (the state the checkpoint restores).
    pub state: Hash,
    /// `replay_id` of that state.
    pub replay_id: Hash,
    /// Git commit of the cursor.
    pub cursor: Vec<u8>,
}

fn checkpoint_txn(b: &mut dyn Backend, tag: Option<&str>, gate: bool, trusted: Option<&Hash>) -> Result<Checkpoint> {
    if let Some(t) = tag
        && commit::ref_kind(t)? != RefKind::Tag
    {
        return Err(Error::invalid("a release tag is tag/<name>"));
    }
    let budget = big_budget(b)?;
    let mut txn = b.begin(WriteClass::Normal, budget)?;
    if gate {
        replay::check_publish(&*txn)?;
    }
    let head = txn.head();
    if txn.local().refs.get(MAIN) != Some(&head.commit) {
        return Err(Error::invalid("the head is not the replayed main"));
    }
    let (state_h, mut l) = local_roots(&*txn)?;
    let state_h = state_h.ok_or_else(|| Error::invalid("the store has no replay state"))?;
    let st = check_checkpoint(&*txn, &head.commit, &state_h)?;
    if txn.local().replay_cursor.as_deref() != Some(st.cursor.as_slice()) || head.time_ms != commit::read_commit(&*txn, &head.commit)?.time_ms {
        return Err(corrupt("replay cursor, main, and replay state disagree"));
    }
    if let Some(t) = trusted
        && st.id()? != *t
    {
        return Err(Error::Tampered {
            what: "replay_id differs from the trusted value",
        });
    }
    let stored = checkpoints(&*txn)?.get(&head.commit).copied();
    if let Some(s) = stored
        && s != state_h
    {
        return Err(Error::invalid("the stored checkpoint of this commit differs from the current replay state"));
    }
    let existing = tag.and_then(|t| txn.local().refs.get(t).copied());
    if existing.is_some_and(|c| c != head.commit) {
        return Err(Error::invalid("the tag already names another commit"));
    }
    let out = Checkpoint {
        tag: tag.map(str::to_owned),
        commit: head.commit,
        state: state_h,
        replay_id: st.id()?,
        cursor: st.cursor.clone(),
    };
    if stored.is_some() && (tag.is_none() || existing.is_some()) {
        return Ok(out);
    }
    if let (Some(t), None) = (tag, existing) {
        commit::set_ref(&mut *txn, t, head.commit)?;
    }
    if stored.is_none() {
        let mut add = BTreeMap::new();
        add.insert(head.commit, state_h);
        add_entries(&mut *txn, &mut l, &add)?;
    }
    set_roots(&mut *txn, Some(state_h), &l)?;
    txn.commit(head, Durability::Full)?;
    Ok(out)
}

raw_pub! {
/// Publishes release tag `tag` (`tag/<name>`) at the replayed `main` with
/// its checkpoint, in one transaction, after the publish gate
/// ([`replay::check_publish`]). With `trusted`, the current `replay_id`
/// must equal it (the hook for a signed value). Publishing the same tag
/// at the same commit again checks the stored checkpoint against the
/// current state and returns it. Public with `raw` only.
pub fn publish_tag(b: &mut dyn Backend, tag: &str, trusted: Option<&Hash>) -> Result<Checkpoint> {
    checkpoint_txn(b, Some(tag), true, trusted)
}
}

raw_pub! {
/// Records a checkpoint of the replayed `main` without a tag and without
/// the publish gate (rebuild uses it to carry checkpoints; tests use it to
/// checkpoint a state that still has blocking entries). Public with `raw`
/// only.
pub fn record_checkpoint(b: &mut dyn Backend) -> Result<Checkpoint> {
    checkpoint_txn(b, None, false, None)
}
}

/// Puts head, `main`, cursor, and replay state of an empty store to the
/// checkpoint `(at, state)` with local roots `l`.
fn restore_in(txn: &mut dyn BackendTxn, at: &Hash, state_h: &Hash, l: &LocalRoots) -> Result<()> {
    let st = check_checkpoint(&*txn, at, state_h)?;
    let head = head_of(&*txn, at)?;
    history::switch(txn, head, None)?;
    commit::set_ref(txn, MAIN, *at)?;
    txn.set_local(LocalChange::SetReplayCursor(Some(st.cursor.clone())))?;
    set_roots(txn, Some(*state_h), l)?;
    replay::rebuild_candidate_index(txn)?;
    crate::grade::maintain(txn)
}

fn check_rules(st: &ReplayState, src_id_len: usize, opts: &Options<'_>) -> Result<()> {
    if st.rule_version != replay::RULE_VERSION || st.config != opts.config_digest() {
        return Err(Error::invalid("the checkpoint was replayed under other rules or policies"));
    }
    if usize::from(st.id_len) != src_id_len {
        return Err(Error::invalid("the repository's object format differs from the checkpoint's"));
    }
    Ok(())
}

raw_pub! {
/// Copies every object reachable from `roots` ([`replay::WALKER`]) that
/// `txn` does not hold yet, in its stored form. Returns how many, and
/// whether a masked record was among the objects reached. Public with
/// `raw` only.
pub fn copy_closure(src: &dyn BackendRead, txn: &mut dyn BackendTxn, roots: &[Hash]) -> Result<(u64, bool)> {
    let mut seen = BTreeSet::new();
    let mut stack = roots.to_vec();
    let mut n = 0u64;
    let mut masked = false;
    while let Some(h) = stack.pop() {
        if !seen.insert(h) {
            continue;
        }
        let o = src.object(&h)?.ok_or_else(|| corrupt("an object of the closure is missing"))?;
        masked |= o.repr == Repr::Masked;
        if txn.object(&h)?.is_some() {
            continue;
        }
        let kids = replay::WALKER.children(o.kind, o.repr, &o.bytes)?;
        match o.repr {
            Repr::Full => {
                if txn.put_object(o.kind, &o.bytes)? != h {
                    return Err(corrupt("copied object hash differs"));
                }
            }
            Repr::Masked => txn.put_masked(o.kind, &o.bytes, &h)?,
        }
        n += 1;
        stack.extend(kids);
    }
    Ok((n, masked))
}
}

fn ensure_empty(r: &dyn BackendRead) -> Result<()> {
    if r.head().commit != Hash::ZERO || r.local().pending.is_some() || !r.local().refs.is_empty() {
        return Err(Error::invalid("this needs an empty, unpublished store"));
    }
    Ok(())
}

/// Seeds an empty store from `from`'s checkpoints at `at` (restored) and
/// `carry` (kept as checkpoints), with the erasures `erased` put first.
/// `Ok(None)` when `reject_masked` and the closure holds a masked version.
fn seed(
    dst: &mut dyn Backend,
    from: &dyn BackendRead,
    at: &Hash,
    carry: &BTreeMap<Hash, Hash>,
    erased: &BTreeSet<Hash>,
    reject_masked: bool,
) -> Result<Option<Checkpoint>> {
    let cps = checkpoints(from)?;
    let state_h = *cps.get(at).ok_or(Error::NotFound)?;
    let budget = big_budget(dst)?;
    let mut txn = dst.begin(WriteClass::Normal, budget)?;
    ensure_empty(&*txn)?;
    let kept = seed_erased(from, &mut *txn, erased)?;
    let mut roots = vec![*at, state_h];
    for (c, s) in carry {
        roots.push(*c);
        roots.push(*s);
    }
    let (_, masked) = copy_closure(from, &mut *txn, &roots)?;
    if masked && reject_masked {
        return Ok(None);
    }
    let mut l = LocalRoots::empty();
    txn.put_object(ObjKind::NODE, &[0])?;
    let mut all = carry.clone();
    all.insert(*at, state_h);
    add_entries(&mut *txn, &mut l, &all)?;
    l.erased = erased_tree(&mut *txn, &l.erased, &kept)?;
    restore_in(&mut *txn, at, &state_h, &l)?;
    let st = state_direct(&*txn, &state_h)?;
    let h = txn.head();
    txn.commit(h, Durability::Batch)?;
    Ok(Some(Checkpoint {
        tag: None,
        commit: *at,
        state: state_h,
        replay_id: st.id()?,
        cursor: st.cursor,
    }))
}

raw_pub! {
/// Seeds an empty, unpublished store with `from`'s checkpoint at engine
/// commit `at` (its closure, `main`, head, cursor, state) and `from`'s
/// current erasures. `from` is the caller's own store (trusted local
/// data); with `trusted`, the checkpoint's `replay_id` must equal it. Use
/// [`adopt_foreign_checkpoint`] for a store from elsewhere. Public with
/// `raw` only.
pub fn seed_from_checkpoint(dst: &mut dyn Backend, from: &dyn BackendRead, at: &Hash, trusted: Option<&Hash>) -> Result<Checkpoint> {
    let state_h = *checkpoints(from)?.get(at).ok_or(Error::NotFound)?;
    if let Some(t) = trusted
        && check_checkpoint(from, at, &state_h)?.id()? != *t
    {
        return Err(Error::Tampered {
            what: "replay_id differs from the trusted value",
        });
    }
    // The checkpoint's anchor chain must verify from this store's genesis:
    // grading inside a transaction trusts the chain already stored.
    let st = state_direct(from, &state_h)?;
    crate::j1_anchor::TrustRoot::of(&*dst).check_state(from, &st)?;
    seed(dst, from, at, &BTreeMap::new(), &erased_versions(from)?, false)?.ok_or_else(|| corrupt("seed refused"))
}
}

raw_pub! {
/// Resumes from the caller's own checkpoint into an empty, unpublished
/// store: [`seed_from_checkpoint`], then [`replay::load_git`] of `rev`.
/// The checkpoint must match the rules and policy of `opts` and its cursor
/// must be a first-parent ancestor of `rev` ([`Error::Diverged`]). `from`
/// is never written; publishing the result is the caller's (as
/// [`rebuild_from_git`] does), so a failed suffix leaves every published
/// store as it was. Public with `raw` only.
pub fn resume_from_checkpoint(
    dst: &mut dyn Backend,
    from: &dyn BackendRead,
    at: &Hash,
    trusted: Option<&Hash>,
    src: &mut dyn Source,
    rev: &str,
    opts: &Options<'_>,
) -> Result<LoadReport> {
    let target = src.resolve_rev(rev)?;
    let state_h = *checkpoints(from)?.get(at).ok_or(Error::NotFound)?;
    let st = check_checkpoint(from, at, &state_h)?;
    check_rules(&st, src.id_len(), opts)?;
    if st.cursor != target && src.first_parents(&target, Some(&st.cursor))?.is_none() {
        return Err(Error::Diverged);
    }
    seed_from_checkpoint(dst, from, at, trusted)?;
    replay::load_git(dst, src, &hex(&target), opts)
}
}

/// `(path bytes, mode, object id)` of one tree entry (mode 0 when it is not
/// a blob).
pub type TreeEntryRow = (Vec<u8>, u32, Vec<u8>);

/// A [`Source`] that can also list a revision's `db/` tree.
pub trait CheckSource: Source {
    /// Every entry under `db/` of `commit`.
    fn tree_entries(&mut self, commit: &[u8]) -> Result<Vec<TreeEntryRow>>;
}

impl CheckSource for Git {
    fn tree_entries(&mut self, commit: &[u8]) -> Result<Vec<TreeEntryRow>> {
        let oid = crate::gitsrc::Oid::from_bytes(commit).ok_or_else(|| Error::invalid("git id must be 20 or 32 bytes"))?;
        Ok(self
            .list_db(&oid)?
            .into_iter()
            .map(|e| {
                let mode = if e.kind == "blob" { e.mode } else { 0 };
                (e.path, mode, e.oid.as_bytes().to_vec())
            })
            .collect())
    }
}

/// What [`adopt_foreign_checkpoint`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Adoption {
    /// The foreign checkpoint was used; only the suffix was replayed.
    Hit,
    /// It was not; the store was replayed from the root. Why.
    Miss(String),
}

/// `(usable, blob id)` of a `files` leaf blob (format in [`crate::replay`]).
fn file_entry(b: &[u8]) -> Result<(bool, Vec<u8>)> {
    let bad = || corrupt("files entry");
    let (tag, rest) = b.split_first().ok_or_else(bad)?;
    let (status, rest) = rest.split_first().ok_or_else(bad)?;
    if *tag != 0x01 || *status > 1 {
        return Err(bad());
    }
    let (len, used) = varint::decode_u64(rest).map_err(|_| bad())?;
    let len = usize::try_from(len).map_err(|_| bad())?;
    let blob = rest.get(used..used + len).ok_or_else(bad)?;
    Ok((*status == 0, blob.to_vec()))
}

fn file_key(path: &[u8]) -> Vec<u8> {
    if path.len() <= 1000 && !path.is_empty() {
        return path.to_vec();
    }
    let mut h = Sha256::new();
    h.update(path);
    let mut k = vec![0xff];
    k.extend_from_slice(&h.finalize());
    k
}

/// Whether the `files` tree of `st` lists exactly the Git tree `entries`.
fn files_match(r: &dyn BackendRead, st: &ReplayState, entries: &[TreeEntryRow]) -> Result<std::result::Result<(), String>> {
    let mut files = BTreeMap::new();
    for (k, v) in tree_entries(r, &st.files)? {
        let o = r.object(&v)?.ok_or_else(|| corrupt("files leaf is missing"))?;
        files.insert(k, file_entry(&o.bytes)?);
    }
    for (path, mode, oid) in entries {
        let Some((usable, blob)) = files.remove(&file_key(path)) else {
            return Ok(Err(format!("path {} is not in files", String::from_utf8_lossy(path))));
        };
        if blob != *oid {
            return Ok(Err(format!("path {} has another blob", String::from_utf8_lossy(path))));
        }
        if usable && *mode != 0o100_644 && *mode != 0o100_755 {
            return Ok(Err(format!("path {} is usable with mode {mode:o}", String::from_utf8_lossy(path))));
        }
    }
    if files.is_empty() { Ok(Ok(())) } else { Ok(Err("files lists paths Git does not have".to_owned())) }
}

raw_pub! {
/// Uses a checkpoint of a store from elsewhere as a replay cache for an
/// empty store (public with `raw` only), when every check passes: the
/// checkpoint is well formed, its
/// `replay_id` equals the caller's `trusted` value (a file's own digests
/// prove nothing), rules and policy match `opts`, its cursor is a
/// first-parent ancestor of `rev`, its `files` tree equals the Git tree at
/// the cursor (path bytes, blob id, a usable entry only for a regular file
/// mode), and its closure is complete and holds no masked version. Derived
/// tables are rebuilt, not taken. Otherwise it replays from the root and
/// says why ([`Adoption::Miss`]).
#[allow(clippy::too_many_arguments)]
pub fn adopt_foreign_checkpoint(
    dst: &mut dyn Backend,
    foreign: &dyn BackendRead,
    at: &Hash,
    trusted: &Hash,
    src: &mut dyn CheckSource,
    rev: &str,
    opts: &Options<'_>,
) -> Result<(Adoption, LoadReport)> {
    ensure_empty(&*dst.snapshot()?)?;
    let target = src.resolve_rev(rev)?;
    let root = crate::j1_anchor::TrustRoot::of(&*dst);
    let miss = match check_foreign(foreign, at, trusted, src, &target, opts, &root)? {
        Ok(()) => match seed(dst, foreign, at, &BTreeMap::new(), &BTreeSet::new(), true) {
            Ok(Some(_)) => None,
            Ok(None) => Some("the foreign store holds masked versions".to_owned()),
            Err(Error::Corrupt { what, .. }) => Some(format!("foreign store: {what}")),
            Err(e) => return Err(e),
        },
        Err(why) => Some(why),
    };
    let rep = replay::load_git(dst, src, &hex(&target), opts)?;
    Ok((miss.map_or(Adoption::Hit, Adoption::Miss), rep))
}
}

#[allow(clippy::too_many_arguments)]
fn check_foreign(
    foreign: &dyn BackendRead,
    at: &Hash,
    trusted: &Hash,
    src: &mut dyn CheckSource,
    target: &[u8],
    opts: &Options<'_>,
    root: &crate::j1_anchor::TrustRoot,
) -> Result<std::result::Result<(), String>> {
    let cps = match checkpoints(foreign) {
        Ok(c) => c,
        Err(Error::Corrupt { what, .. }) => return Ok(Err(format!("foreign checkpoints: {what}"))),
        Err(e) if crate::j1_state::is_rebuild_from_git(&e) => {
            return Ok(Err("the foreign store was replayed under other rules".to_owned()));
        }
        Err(e) => return Err(e),
    };
    let Some(state_h) = cps.get(at) else { return Ok(Err("no checkpoint at that commit".to_owned())) };
    let st = state_direct(foreign, state_h)?;
    if st.id()? != *trusted {
        return Ok(Err("replay_id differs from the trusted value".to_owned()));
    }
    if check_rules(&st, src.id_len(), opts).is_err() {
        return Ok(Err("rules, policy, or object format differ".to_owned()));
    }
    // Its anchor chain must be this store's: verified from its genesis.
    match root.check_state(foreign, &st) {
        Ok(()) => {}
        Err(Error::Corrupt { .. } | Error::Tampered { .. }) => {
            return Ok(Err("the foreign anchor chain does not verify from this store's genesis".to_owned()));
        }
        Err(e) => return Err(e),
    }
    if st.cursor != target && src.first_parents(target, Some(&st.cursor))?.is_none() {
        return Ok(Err("the cursor is not a first-parent ancestor of the target".to_owned()));
    }
    let entries = src.tree_entries(&st.cursor)?;
    files_match(foreign, &st, &entries)
}

// ---------------------------------------------------------------- steps

/// What one step of `main`'s first-parent chain commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStep {
    /// Git commit (not compared).
    pub git: Vec<u8>,
    /// Engine commit (not compared).
    pub commit: Hash,
    /// Engine time.
    pub time_ms: i64,
    /// Data root.
    pub db_root: Hash,
    /// Level roots.
    pub level_roots: Vec<(u8, Hash)>,
    /// State hash (what a seal signs).
    pub state_hash: Hash,
    /// The commit's session.
    pub session: Hash,
    /// Attribution object (content-addressed).
    pub attribution: Option<Hash>,
    /// Pending ids open after this step.
    pub open: BTreeSet<Hash>,
    /// Pending ids this step opened (also those it opened and closed).
    pub opened: BTreeSet<Hash>,
    /// Pending ids this step closed.
    pub closed: BTreeSet<Hash>,
}

/// The steps of `main`'s first-parent chain (of the head when there is no
/// `main`), oldest first. Pending ids per step come from the open and
/// closed trees: an entry is open from its first time until it closed
/// (closed entries are never deleted and a reopened entry has a new id).
pub fn chain_steps(r: &dyn BackendRead) -> Result<Vec<ChainStep>> {
    let tip = r.local().refs.get(MAIN).copied().unwrap_or(r.head().commit);
    if tip == Hash::ZERO {
        return Ok(Vec::new());
    }
    let mut steps = Vec::new();
    let mut failed = None;
    commit::first_parents(r, &tip, &mut |h, c| match c.state().hash() {
        Ok(state_hash) => {
            steps.push(ChainStep {
                git: c.git.as_ref().map(|g| g.commit.clone()).unwrap_or_default(),
                commit: *h,
                time_ms: c.time_ms,
                db_root: c.db_root,
                level_roots: c.level_roots.clone(),
                state_hash,
                session: c.session,
                attribution: c.attribution,
                open: BTreeSet::new(),
                opened: BTreeSet::new(),
                closed: BTreeSet::new(),
            });
            storage::ScanStep::Continue
        }
        Err(e) => {
            failed = Some(e);
            storage::ScanStep::Stop
        }
    })?;
    if let Some(e) = failed {
        return Err(e);
    }
    steps.reverse();
    // The pending history of a store replayed before the current state format reads too: a
    // rebuild compares the old store with the new one.
    let (open, closed) = replay::pending_any(r)?;
    let mut spans: Vec<(Hash, i64, i64)> = open.into_iter().map(|p| (p.id(), p.first_ms, i64::MAX)).collect();
    spans.extend(closed.into_iter().map(|(p, t)| (p.id(), p.first_ms, t)));
    for s in &mut steps {
        for (id, a, b) in &spans {
            if *a <= s.time_ms && s.time_ms < *b {
                s.open.insert(*id);
            }
            if *a == s.time_ms {
                s.opened.insert(*id);
            }
            if *b == s.time_ms {
                s.closed.insert(*id);
            }
        }
    }
    Ok(steps)
}

/// How two chains differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepDiff {
    /// 0-based step of the first difference (first-parent sequence number
    /// − 1).
    pub step: usize,
    /// What differs there: `length`, `time`, `db_root`, `level_roots`,
    /// `state_hash`, `session`, `attribution`, `current_pending` (hard);
    /// `pending`, `opened`, `closed` (pending history).
    pub fields: Vec<&'static str>,
    /// Whether any step differs in a hard field (anything but the pending
    /// history, the pending set after the last step included).
    pub hard: bool,
    /// First step with a hard difference.
    pub first_hard: Option<usize>,
    /// The left step, if any.
    pub left: Option<ChainStep>,
    /// The right step, if any.
    pub right: Option<ChainStep>,
}

/// Compares two chains step by step ([`chain_steps`]); commit hashes, Git
/// ids, `replay_id`, the `files` tree, and diagnostics are not compared.
/// Roots, structure, session, attribution, length, and the pending set
/// after the last step are hard; the pending set of earlier steps and the
/// entries opened and closed in each step are the pending history.
#[must_use]
pub fn first_difference(a: &[ChainStep], b: &[ChainStep]) -> Option<StepDiff> {
    let n = a.len().min(b.len());
    let mut first: Option<(usize, Vec<&'static str>)> = None;
    let mut first_hard = None;
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        let mut hard = Vec::new();
        let mut soft = Vec::new();
        for (differs, name) in [
            (x.time_ms != y.time_ms, "time"),
            (x.db_root != y.db_root, "db_root"),
            (x.level_roots != y.level_roots, "level_roots"),
            (x.state_hash != y.state_hash, "state_hash"),
            (x.session != y.session, "session"),
            (x.attribution != y.attribution, "attribution"),
        ] {
            if differs {
                hard.push(name);
            }
        }
        if x.open != y.open {
            if i + 1 == n {
                hard.push("current_pending");
            } else {
                soft.push("pending");
            }
        }
        if x.opened != y.opened {
            soft.push("opened");
        }
        if x.closed != y.closed {
            soft.push("closed");
        }
        if !hard.is_empty() && first_hard.is_none() {
            first_hard = Some(i);
        }
        if first.is_none() && (!hard.is_empty() || !soft.is_empty()) {
            let mut f = hard.clone();
            f.extend(soft);
            first = Some((i, f));
        }
    }
    if a.len() != b.len() {
        first_hard.get_or_insert(n);
        first.get_or_insert((n, vec!["length"]));
    }
    let (step, fields) = first?;
    Some(StepDiff {
        step,
        fields,
        hard: first_hard.is_some(),
        first_hard,
        left: a.get(step).cloned(),
        right: b.get(step).cloned(),
    })
}

raw_pub! {
/// Replays `rev` of `src` into a fresh memory store, touching no other
/// store (a dry run of a rewritten history). Public with `raw` only:
/// it hands out the writable memory backend; [`replay_view`] is the
/// read-only form.
pub fn replay_in_memory(src: &mut dyn Source, rev: &str, opts: &Options<'_>) -> Result<(MemBackend, LoadReport)> {
    let mut b = MemBackend::new(replay::engine_config([0x5a; 16], Hash::ZERO))?;
    let rep = replay::load_git(&mut b, src, rev, opts)?;
    Ok((b, rep))
}
}

/// A store replayed in memory by [`replay_view`]: its report and
/// read-only views of it, never a writable handle.
pub struct Replayed {
    be: MemBackend,
    report: LoadReport,
}

impl std::fmt::Debug for Replayed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replayed").field("report", &self.report).finish_non_exhaustive()
    }
}

impl Replayed {
    /// The replay's report.
    #[must_use]
    pub fn report(&self) -> &LoadReport {
        &self.report
    }

    /// The replay's report, by value.
    #[must_use]
    pub fn into_report(self) -> LoadReport {
        self.report
    }

    /// A read-only view of the replayed store.
    ///
    /// # Errors
    ///
    /// Storage errors.
    pub fn view(&self) -> Result<Box<dyn BackendSnap + '_>> {
        self.be.snapshot()
    }
}

/// Replays `rev` of `src` into a fresh memory store under the formal
/// options ([`replay::formal_options`] at `now_ms`: each step is judged),
/// touching no other store: the dry run of a rewritten history, and the
/// `rebuild preview` without a store. Zero genesis, no erased versions,
/// no seal check.
///
/// # Errors
///
/// As [`replay::load_git`].
pub fn replay_view(src: &mut dyn Source, rev: &str, now_ms: i64) -> Result<Replayed> {
    let (be, report) = replay_in_memory(src, rev, &replay::formal_options(now_ms))?;
    Ok(Replayed { be, report })
}

// ---------------------------------------------------------------- strict trees

/// One file of a revision's `db/` tree: parsed, or the reason code it is
/// not usable.
pub type TreeFile = (Vec<u8>, std::result::Result<ParsedFile, String>);

/// A revision's `db/` tree read by the strict rules.
#[derive(Clone, Debug)]
pub struct TreeFiles {
    /// Full Git commit id.
    pub oid: Vec<u8>,
    /// Git parents in their original order.
    pub parents: Vec<Vec<u8>>,
    /// Committer time, seconds.
    pub committer_secs: i64,
    /// Every file under `db/`, by path bytes.
    pub files: Vec<TreeFile>,
}

/// Where whole trees come from. [`Git`] is the real one.
pub trait TreeSource {
    /// Resolves `rev` once and reads its `db/` tree.
    fn tree(&mut self, rev: &str) -> Result<TreeFiles>;
}

impl TreeSource for Git {
    fn tree(&mut self, rev: &str) -> Result<TreeFiles> {
        let oid = self.resolve(rev)?;
        let c = self.read_commit(&oid)?;
        let mut files = Vec::new();
        for e in self.list_db(&oid)? {
            let got = match std::str::from_utf8(&e.path) {
                Err(_) => Err("path".to_owned()),
                Ok(p) if dump::parse_path(p).is_none() => Err("path".to_owned()),
                Ok(_) if e.kind != "blob" => Err("not-blob".to_owned()),
                Ok(p) => match self.read_blob(e.mode, &e.oid)? {
                    BlobRead::Bad(r) => Err(r.code().to_owned()),
                    BlobRead::Bytes(b) => dump::classify(p, &b).map_err(|r| r.code().to_owned()),
                },
            };
            files.push((e.path, got));
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(TreeFiles {
            oid: oid.as_bytes().to_vec(),
            parents: c.parents.iter().map(|p| p.as_bytes().to_vec()).collect(),
            committer_secs: c.committer_secs,
            files,
        })
    }
}

/// One reason a revision has no strict snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotProblem {
    /// A file that is not usable.
    Bad {
        /// Path bytes.
        path: Vec<u8>,
        /// Reason code ([`dump::BadReason::code`]).
        reason: String,
    },
    /// One `(table, id)` in more than one file.
    Duplicate {
        /// Table.
        table: String,
        /// Id.
        id: String,
        /// Every path holding it, ascending.
        paths: Vec<String>,
    },
    /// Import only: the store holds another header under the synthetic
    /// header's id.
    HeaderConflict {
        /// Header id.
        id: String,
    },
}

/// `SnapshotInvalid`: every problem of the revision, nothing partial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInvalid {
    /// Git commit.
    pub oid: Vec<u8>,
    /// Every problem, bad files first, by path.
    pub problems: Vec<SnapshotProblem>,
}

type Winners = BTreeMap<(String, String), vtx::Record>;

fn collect(tree: &TreeFiles) -> std::result::Result<Winners, Vec<SnapshotProblem>> {
    let mut problems = Vec::new();
    let mut cands: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut out = Winners::new();
    for (path, got) in &tree.files {
        match got {
            Err(reason) => problems.push(SnapshotProblem::Bad {
                path: path.clone(),
                reason: reason.clone(),
            }),
            Ok(f) => {
                let p = String::from_utf8_lossy(path).into_owned();
                for rec in &f.dump.records {
                    let key = (f.dump.table.clone(), rec.id().to_owned());
                    let paths = cands.entry(key.clone()).or_default();
                    paths.push(p.clone());
                    if paths.len() == 1 {
                        out.insert(key, rec.clone());
                    }
                }
            }
        }
    }
    for ((table, id), paths) in cands {
        if paths.len() > 1 {
            problems.push(SnapshotProblem::Duplicate { table, id, paths });
        }
    }
    if problems.is_empty() { Ok(out) } else { Err(problems) }
}

/// Which versions the store shows masked: stored masked, held by an open
/// `PurgeHeld`, or erased.
struct Visibility {
    held: BTreeSet<Hash>,
    erased: BTreeSet<Hash>,
}

impl Visibility {
    fn of(r: &dyn BackendRead) -> Result<Visibility> {
        Ok(Visibility {
            held: replay::held_versions(r)?,
            erased: erased_versions(r)?,
        })
    }

    fn hides(&self, h: &Hash) -> bool {
        self.held.contains(h) || self.erased.contains(h)
    }
}

struct Prepared {
    table: String,
    id: String,
    hash: Hash,
    /// Full bytes, for a live record.
    full: Option<Vec<u8>>,
    /// Masked bytes, for a masked block or a version shown masked.
    masked: Option<Vec<u8>>,
    /// Form the store holds.
    stored: Option<Repr>,
}

fn prepare(r: &dyn BackendRead, vis: &Visibility, winners: &Winners) -> Result<Vec<Prepared>> {
    let mut out = Vec::with_capacity(winners.len());
    for ((table, _), rec) in winners {
        let p = match rec {
            vtx::Record::Live { id, fields } => {
                let bytes = Record {
                    table: table.clone(),
                    id: id.clone(),
                    fields: fields.clone(),
                }
                .encode()?;
                let hash = record::hash_full(&bytes)?;
                let stored = r.object(&hash)?.map(|o| o.repr);
                let shown_masked = stored == Some(Repr::Masked) || vis.hides(&hash);
                Prepared {
                    table: table.clone(),
                    id: id.clone(),
                    hash,
                    masked: if shown_masked { Some(record::mask_bytes(&bytes)?) } else { None },
                    full: Some(bytes),
                    stored,
                }
            }
            vtx::Record::Masked { id, leaves, .. } => {
                let mut fields = Vec::with_capacity(leaves.len());
                for l in leaves {
                    fields.push((
                        l.name.clone(),
                        crate::systables::parse_hex(&l.hash).ok_or_else(|| Error::invalid("masked leaf hash"))?,
                    ));
                }
                let m = Masked {
                    table: table.clone(),
                    id: id.clone(),
                    fields,
                };
                let hash = m.hash();
                Prepared {
                    table: table.clone(),
                    id: id.clone(),
                    hash,
                    full: None,
                    masked: Some(m.encode()?),
                    stored: r.object(&hash)?.map(|o| o.repr),
                }
            }
        };
        out.push(p);
    }
    Ok(out)
}

fn write_tables(txn: &mut dyn BackendTxn, rows: &BTreeMap<String, Vec<(Vec<u8>, Hash)>>) -> Result<(Hash, Vec<(String, Hash)>)> {
    let mut tables = Vec::with_capacity(rows.len());
    for (t, entries) in rows {
        let up = prolly::build(entries)?;
        write_made_nodes(txn, &up.nodes)?;
        tables.push((t.clone(), up.root));
    }
    let refs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    let db_root = commit::write_db(txn, &refs)?;
    Ok((db_root, tables))
}

/// A record as a snapshot shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapRecord {
    /// Full.
    Full(Record),
    /// Masked.
    Masked(Masked),
}

/// A strict, read-only snapshot in a memory overlay.
pub struct GitSnapshot {
    /// Git commit.
    pub oid: Vec<u8>,
    /// Data root.
    pub db_root: Hash,
    /// Table roots.
    pub tables: Vec<(String, Hash)>,
    /// Records.
    pub records: usize,
    /// Versions shown masked.
    pub masked: usize,
    mem: MemBackend,
}

impl std::fmt::Debug for GitSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitSnapshot")
            .field("oid", &hex(&self.oid))
            .field("db_root", &self.db_root)
            .field("tables", &self.tables)
            .field("records", &self.records)
            .field("masked", &self.masked)
            .finish_non_exhaustive()
    }
}

impl GitSnapshot {
    /// A read view of the overlay (objects and tree nodes).
    pub fn view(&self) -> Result<Box<dyn BackendSnap + '_>> {
        self.mem.snapshot()
    }

    /// One record.
    pub fn record(&self, table: &str, id: &str) -> Result<Option<SnapRecord>> {
        let s = self.mem.snapshot()?;
        let Some(root) = self.tables.iter().find(|(t, _)| t == table).map(|(_, h)| *h) else {
            return Ok(None);
        };
        let Some(h) = prolly::get(&StoreNodes(&*s), &root, id.as_bytes())? else {
            return Ok(None);
        };
        let o = s.object(&h)?.ok_or_else(|| corrupt("snapshot record is missing"))?;
        Ok(Some(match o.repr {
            Repr::Full => SnapRecord::Full(Record::decode(&o.bytes)?),
            Repr::Masked => SnapRecord::Masked(Masked::decode(&o.bytes)?),
        }))
    }
}

/// `(table, id, hash, full bytes, masked bytes)` rows into a fresh overlay.
/// `(table, id, hash, full bytes, masked bytes)`.
type OverlayRow = (String, String, Hash, Option<Vec<u8>>, Option<Vec<u8>>);

fn overlay(oid: Vec<u8>, rows_in: Vec<OverlayRow>) -> Result<GitSnapshot> {
    let mut mem = MemBackend::new(replay::engine_config([0x5b; 16], Hash::ZERO))?;
    let budget = big_budget(&mem)?;
    let mut txn = mem.begin(WriteClass::Normal, budget)?;
    let mut rows: BTreeMap<String, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    let (mut masked, records) = (0, rows_in.len());
    for (table, id, hash, full, m) in rows_in {
        match (m, full) {
            (Some(m), _) => {
                txn.put_masked(ObjKind::RECORD, &m, &hash)?;
                masked += 1;
            }
            (None, Some(f)) => {
                txn.put_object(ObjKind::RECORD, &f)?;
            }
            (None, None) => return Err(corrupt("overlay record has no bytes")),
        }
        rows.entry(table).or_default().push((id.into_bytes(), hash));
    }
    let (db_root, tables) = write_tables(&mut *txn, &rows)?;
    let h = txn.head();
    txn.commit(h, Durability::Batch)?;
    Ok(GitSnapshot {
        oid,
        db_root,
        tables,
        records,
        masked,
        mem,
    })
}

/// `Store::snapshot_at(At::Git(rev))`: the strict raw tree of
/// `rev` as a read-only memory snapshot over the store's visibility.
/// Source failures (missing objects, time-outs) are errors; bad files and
/// ids in two files are `Ok(Err(SnapshotInvalid))`. Writes nothing.
pub fn at_git(store: &dyn BackendRead, src: &mut dyn TreeSource, rev: &str) -> Result<std::result::Result<GitSnapshot, SnapshotInvalid>> {
    let tree = src.tree(rev)?;
    let winners = match collect(&tree) {
        Ok(w) => w,
        Err(problems) => return Ok(Err(SnapshotInvalid { oid: tree.oid, problems })),
    };
    let vis = Visibility::of(store)?;
    let rows = prepare(store, &vis, &winners)?
        .into_iter()
        .map(|p| (p.table, p.id, p.hash, p.full, p.masked))
        .collect();
    overlay(tree.oid, rows).map(Ok)
}

/// What [`import_git_rev`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReport {
    /// `proposal/git/<full id>`.
    pub reference: String,
    /// The import commit.
    pub commit: Hash,
    /// `false` when the reference already named this revision's import.
    pub created: bool,
}

/// Reference name of an imported revision.
#[must_use]
pub fn import_ref(oid: &[u8]) -> String {
    format!("{}git/{}", commit::PROPOSAL_PREFIX, hex(oid))
}

/// First byte of an imports leaf: `0x01 | versions[32] ...`, ascending,
/// without repeats.
pub const IMPORT_SET_FORMAT: u8 = 0x01;

fn masked_set_bytes(set: &BTreeSet<Hash>) -> Vec<u8> {
    let mut out = vec![IMPORT_SET_FORMAT];
    out.extend(set.iter().flat_map(|h| h.0));
    out
}

/// The versions an import commit's source tree held masked.
fn import_masked(r: &dyn BackendRead, commit: &Hash) -> Result<BTreeSet<Hash>> {
    let (_, l) = local_roots(r)?;
    if l.imports == prolly::empty_root() {
        return Ok(BTreeSet::new());
    }
    let Some(h) = prolly::get(&StoreNodes(r), &l.imports, &commit.0)? else { return Ok(BTreeSet::new()) };
    let o = r.object(&h)?.ok_or_else(|| corrupt("import masked set is missing"))?;
    let body = match o.bytes.split_first() {
        Some((&IMPORT_SET_FORMAT, rest)) if rest.len() % 32 == 0 => rest,
        _ => return Err(corrupt("import masked set format")),
    };
    let list: Vec<Hash> = body.chunks(32).map(hash_key).collect::<Result<_>>()?;
    if list.windows(2).any(|w| w.first() >= w.get(1)) {
        return Err(corrupt("import masked set is not ascending"));
    }
    Ok(list.into_iter().collect())
}

raw_pub! {
/// `Store::import_git_rev` (public with `raw` only): writes the
/// strict snapshot of `rev` as
/// a parentless commit under `proposal/git/<full id>` (time = committer
/// seconds × 1000, at least 1; session = the synthetic header with no
/// targets, added to `_sessions`; `git` = id and parents in order; no
/// attribution, proposal, or impact) and the set of versions the source
/// held masked (the `imports` local root, also in a store never replayed). Head,
/// `main`, cursor, replay state, and history do not move. Running it again
/// rebuilds the import in the transaction and returns the reference when
/// commit and masked set are the same, writing nothing; a reference naming
/// anything else is an error. An invalid snapshot writes nothing. While a
/// purge waits for its rewrite (`Masked` or `Rewriting`) it is
/// [`Error::PurgePending`], as `load_git` is: the import would store full
/// versions the purge gate never judged.
#[allow(clippy::too_many_lines)]
pub fn import_git_rev(b: &mut dyn Backend, src: &mut dyn TreeSource, rev: &str) -> Result<std::result::Result<ImportReport, SnapshotInvalid>> {
    let tree = src.tree(rev)?;
    let reference = import_ref(&tree.oid);
    let budget = big_budget(b)?;
    let mut txn = b.begin(WriteClass::Normal, budget)?;
    no_purge_in_progress(&*txn)?;
    let existing = txn.local().refs.get(&reference).copied();
    let winners = match collect(&tree) {
        Ok(w) => w,
        Err(problems) => return Ok(Err(SnapshotInvalid { oid: tree.oid, problems })),
    };
    let vis = Visibility::of(&*txn)?;
    let prepared = prepare(&*txn, &vis, &winners)?;
    let (roots_state, mut roots) = local_roots(&*txn)?;
    let source_masked: BTreeSet<Hash> = prepared.iter().filter(|p| p.full.is_none()).map(|p| p.hash).collect();
    let mut problems = Vec::new();
    let time_ms = tree.committer_secs.saturating_mul(1000).max(1);
    let s = Session::unattributed(Vec::new(), Vec::new(), time_ms)?;
    let srec = s.unattributed_record()?;
    let sid = s.id()?;
    let sbytes = srec.encode()?;
    let shash = record::hash_full(&sbytes)?;
    let skey = (commit::SESSIONS_TABLE.to_owned(), sid.to_hex());
    if let Some(other) = winners.get(&skey) {
        let same = match other {
            vtx::Record::Live { fields, .. } => {
                record::hash_full(
                    &Record {
                        table: skey.0.clone(),
                        id: skey.1.clone(),
                        fields: fields.clone(),
                    }
                    .encode()?,
                )? == shash
            }
            vtx::Record::Masked { .. } => false,
        };
        if !same {
            problems.push(SnapshotProblem::HeaderConflict { id: skey.1.clone() });
        }
    }
    if !problems.is_empty() {
        return Ok(Err(SnapshotInvalid { oid: tree.oid, problems }));
    }
    let mut rows: BTreeMap<String, Vec<(Vec<u8>, Hash)>> = BTreeMap::new();
    for p in &prepared {
        if p.stored.is_none() {
            match (&p.masked, &p.full) {
                (Some(m), _) => txn.put_masked(ObjKind::RECORD, m, &p.hash)?,
                (None, Some(f)) => {
                    txn.put_object(ObjKind::RECORD, f)?;
                }
                (None, None) => return Err(corrupt("prepared record has no bytes")),
            }
        }
        rows.entry(p.table.clone()).or_default().push((p.id.as_bytes().to_vec(), p.hash));
    }
    if !winners.contains_key(&skey) {
        txn.put_object(ObjKind::RECORD, &sbytes)?;
        let list = rows.entry(skey.0.clone()).or_default();
        let at = list.partition_point(|(k, _)| k.as_slice() < skey.1.as_bytes());
        list.insert(at, (skey.1.as_bytes().to_vec(), shash));
    }
    let (db_root, _) = write_tables(&mut *txn, &rows)?;
    let c = Commit {
        parents: Vec::new(),
        db_root,
        level_roots: Vec::new(),
        time_ms,
        session: sid,
        attribution: None,
        proposal: None,
        impact: None,
        git: Some(GitSource {
            commit: tree.oid.clone(),
            parents: tree.parents.clone(),
        }),
    };
    let want = c.hash()?;
    if let Some(old) = existing {
        if old == want && import_masked(&*txn, &old)? == source_masked {
            return Ok(Ok(ImportReport {
                reference,
                commit: old,
                created: false,
            }));
        }
        return Err(Error::invalid("the import reference names another commit or masked view"));
    }
    let head = commit::write_commit(&mut *txn, &c)?;
    commit::set_ref(&mut *txn, &reference, head.commit)?;
    if !source_masked.is_empty() {
        let blob = txn.put_object(ObjKind::BLOB, &masked_set_bytes(&source_masked))?;
        let mut e = BTreeMap::new();
        e.insert(head.commit.0.to_vec(), Some(blob));
        txn.put_object(ObjKind::NODE, &[0])?;
        roots.imports = put_tree(&mut *txn, &roots.imports, &e)?;
        set_roots(&mut *txn, roots_state, &roots)?;
    }
    let h = txn.head();
    txn.commit(h, Durability::Full)?;
    Ok(Ok(ImportReport {
        reference,
        commit: head.commit,
        created: true,
    }))
}
}

/// Reads an imported revision (`proposal/git/<id>`) the way it may be shown
/// or exported: versions its source held masked, versions an open
/// `PurgeHeld` names, versions the store erased, and versions stored masked
/// are masked in the overlay; a released hold shows the full version again.
pub fn import_snapshot(r: &dyn BackendRead, reference: &str) -> Result<GitSnapshot> {
    let commit_h = *r.local().refs.get(reference).ok_or(Error::NotFound)?;
    let c = commit::read_commit(r, &commit_h)?;
    let vis = Visibility::of(r)?;
    let own = import_masked(r, &commit_h)?;
    let mut rows = Vec::new();
    for item in dump::snapshot_items(r, &c.db_root)? {
        let (table, id, h) = (item.table().to_owned(), item.id().to_owned(), item.hash);
        let o = r.object(&h)?.ok_or_else(|| corrupt("import record is missing"))?;
        match o.repr {
            Repr::Masked => rows.push((table, id, h, None, Some(o.bytes.into_owned()))),
            Repr::Full if vis.hides(&h) || own.contains(&h) => {
                rows.push((table, id, h, None, Some(record::mask_bytes(&o.bytes)?)));
            }
            Repr::Full => rows.push((table, id, h, Some(o.bytes.into_owned()), None)),
        }
    }
    overlay(c.git.map(|g| g.commit).unwrap_or_default(), rows)
}

// ---------------------------------------------------------------- rebuild

/// The structured seal-root check of a rebuilt chain.
pub type SealCheck<'a> = dyn Fn(&[ChainStep]) -> Result<()> + 'a;

raw_pub! {
/// How [`rebuild_from_git`] runs. Public with `raw` only: the narrow
/// entries take [`OsRebuild`] and fix the rest.
pub struct RebuildOptions<'a> {
    /// Replay options.
    pub replay: Options<'a>,
    /// Start from the old store's checkpoint at this tag (`tag/<name>`);
    /// a tag without one is replayed to and checked (module docs).
    pub from_tag: Option<String>,
    /// Publish when the only differences from the old store are in the
    /// pending history (the owner confirmed it); hard differences
    /// never publish.
    pub allow_history_only: bool,
    /// Structured check of the new chain (seal roots): an error
    /// stops the rebuild before anything is published. The plan records
    /// only that a check ran, not what it checked: whoever wires one must
    /// also bind the hash of its specification (trusted material) into
    /// the plan.
    pub seal_check: Option<&'a SealCheck<'a>>,
    /// Test hook: runs with the temporary store name after the new store
    /// is checked and closed, before the old store is locked.
    #[doc(hidden)]
    pub before_lock: Option<&'a dyn Fn(&str)>,
    /// Test hook: runs with the old store after its first purge check,
    /// before its maintenance session takes the view of it.
    #[doc(hidden)]
    pub before_view: Option<&'a ViewHook<'a>>,
    /// The revision text the caller resolved to the target (recorded in
    /// the plan); `None` records the `rev` argument itself.
    pub source_ref: Option<&'a str>,
    /// Test hook: runs after each step of [`Progress`] is done.
    #[doc(hidden)]
    pub after_step: Option<&'a dyn Fn(Step)>,
    /// The caller publishes without a seal check, knowingly (part of the
    /// plan). [`rebuild_apply`] refuses a run with neither a seal check nor
    /// this.
    pub unsealed: bool,
    /// For [`rebuild_apply`]: the caller accepts that this many references
    /// and checkpoints are not moved ([`Rebuilt::not_moved`]) and that an
    /// old store with erasures is rewritten first. It must equal
    /// [`Rebuilt::requires_accept`] of the preview (`None` when that is
    /// `None`), else [`StaleReason::Unaccepted`].
    pub accept_not_moved: Option<usize>,
}
}

raw_pub! {
/// The [`RebuildOptions::before_view`] test hook. Public with `raw` only.
#[doc(hidden)]
pub type ViewHook<'a> = dyn Fn(&mut dyn Backend) + 'a;
}

impl<'a> RebuildOptions<'a> {
    /// Replay options only; from the root, any difference stops the
    /// rebuild.
    #[must_use]
    pub fn new(replay: Options<'a>) -> Self {
        Self {
            replay,
            from_tag: None,
            allow_history_only: false,
            seal_check: None,
            before_lock: None,
            before_view: None,
            source_ref: None,
            after_step: None,
            unsealed: false,
            accept_not_moved: None,
        }
    }
}

/// A published rebuild.
#[derive(Debug)]
pub struct Rebuilt {
    /// Replay of the last segment.
    pub report: LoadReport,
    /// Steps replayed in all segments.
    pub steps: usize,
    /// Whether the replay started from a checkpoint.
    pub from_checkpoint: bool,
    /// Store name of the backup of the old store (opens on its own).
    pub backup: String,
    /// References moved, with their new targets.
    pub moved: Vec<(String, Hash)>,
    /// References and checkpoints not moved (their step differs or is off
    /// the new chain).
    pub not_moved: Vec<String>,
    /// Checkpoints in the new store.
    pub checkpoints: usize,
    /// Erased versions carried into the new store.
    pub erased: usize,
    /// Digest of the old store as the rebuild found it, before anything
    /// was written ([`rebuild_apply`] checks it first).
    pub base: Hash,
    /// Digest of the plan this rebuild published ([`rebuild_apply`] checks
    /// it under the old store's locks).
    pub plan: Hash,
    /// What [`RebuildOptions::accept_not_moved`] must be for
    /// [`rebuild_apply`]: the number of unmoved references and checkpoints
    /// when any is unmoved or the old store had to be rewritten first,
    /// else `None`. Part of the plan.
    pub requires_accept: Option<usize>,
}

/// One step of publishing, in order ([`Progress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The old store was rewritten whole (it has erasures) before the
    /// verdict.
    RewroteOld,
    /// The backup of the old file is in place under its final name.
    Backup,
    /// The directory sync after the backup succeeded.
    BackupSynced,
    /// The old `.vidx` was removed.
    IndexRemoved,
    /// A `.rewrite-pending` left for the old store was removed.
    PendingRemoved,
    /// The new file was renamed over `<name>.vlog` (the commit point).
    Renamed,
    /// The directory sync after that rename succeeded.
    DirSynced,
    /// The active file read back has the verified hash.
    HashChecked,
}

/// Why a rebuild stopped with [`Error::Stale`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleReason {
    /// The old store is not in the state the confirmed plan was made from
    /// (checked before anything is written).
    Base,
    /// The plan recomputed under the old store's locks is not the
    /// confirmed one.
    Plan,
    /// The source revision names another commit now.
    RefMoved,
    /// The source revision names nothing now.
    RefGone,
    /// The old store's file changed after the view was taken.
    StoreChanged,
    /// The checked temporary store changed before it was published.
    TempChanged,
    /// [`RebuildOptions::accept_not_moved`] is not what the run requires
    /// ([`Rebuilt::requires_accept`]); an old store that needs a rewrite is
    /// refused before it is rewritten.
    Unaccepted,
}

impl StaleReason {
    /// Stable code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            StaleReason::Base => "base-moved",
            StaleReason::Plan => "plan-differs",
            StaleReason::RefMoved => "ref-moved",
            StaleReason::RefGone => "ref-gone",
            StaleReason::StoreChanged => "store-changed",
            StaleReason::TempChanged => "temp-changed",
            StaleReason::Unaccepted => "accept-not-moved",
        }
    }
}

/// What a rebuild got done, whatever its result: each flag is set only
/// after its step succeeded ([`Step`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// [`Step::RewroteOld`].
    pub rewrote_old: bool,
    /// Store name of the backup, once [`Step::Backup`] is done.
    pub backup: Option<String>,
    /// [`Step::BackupSynced`].
    pub backup_synced: bool,
    /// [`Step::IndexRemoved`] (false when there was no `.vidx`).
    pub index_removed: bool,
    /// [`Step::PendingRemoved`] (false when there was none).
    pub pending_removed: bool,
    /// [`Step::Renamed`].
    pub renamed: bool,
    /// [`Step::DirSynced`].
    pub dir_synced: bool,
    /// [`Step::HashChecked`].
    pub hash_checked: bool,
    /// Why the result is [`Error::Stale`].
    pub stale: Option<StaleReason>,
}

impl Progress {
    /// The publish contract finished: renamed, durable, and the active
    /// file is the verified one.
    #[must_use]
    pub fn published(&self) -> bool {
        self.renamed && self.dir_synced && self.hash_checked
    }
}

/// A rebuild's result and what it got done on the way.
#[derive(Debug)]
pub struct Tracked {
    /// The result.
    pub result: Result<RebuildOutcome>,
    /// The steps done, also after a failure.
    pub progress: Progress,
}

/// Where a confirmed rebuild reads the source revision again.
pub trait RefResolver {
    /// The commit `rev` names now; `None` when it names nothing (the
    /// reference or the commit is gone). A failure of the source itself is
    /// an error, never `None`.
    ///
    /// # Errors
    ///
    /// The source failed.
    fn names_now(&mut self, rev: &str) -> Result<Option<Vec<u8>>>;
}

impl RefResolver for Git {
    fn names_now(&mut self, rev: &str) -> Result<Option<Vec<u8>>> {
        match self.resolve(rev) {
            Ok(o) => Ok(Some(o.as_bytes().to_vec())),
            Err(e) if !e.is_fault() => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// The plan a caller confirmed: the `base` and `plan` digests a preview
/// returned ([`Rebuilt::base`], [`Rebuilt::plan`]), and where the source
/// revision ([`RebuildOptions::source_ref`]) is read again.
pub struct Confirmation<'a> {
    /// [`Rebuilt::base`] of the preview.
    pub base: Hash,
    /// [`Rebuilt::plan`] of the preview.
    pub plan: Hash,
    /// Reads the source revision again.
    pub refs: &'a mut dyn RefResolver,
}

/// What [`rebuild_from_git`] did.
#[derive(Debug)]
pub enum RebuildOutcome {
    /// The new store is active.
    Published(Box<Rebuilt>),
    /// The new chain differs from the old store beyond what the options
    /// allow; both stores are kept (the new one under `temp`) and nothing is
    /// published.
    Different {
        /// Store name of the new store.
        temp: String,
        /// The difference.
        diff: Box<StepDiff>,
    },
}

fn path_of(dir: &Path, name: &str, ext: &str) -> PathBuf {
    dir.join(format!("{name}.{ext}"))
}

fn remove_quiet<V: Vfs>(vfs: &V, p: &Path) -> io::Result<()> {
    match vfs.remove(p) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn exists<V: Vfs>(vfs: &V, p: &Path) -> io::Result<bool> {
    match vfs.open(p, OpenMode::ReadOnly) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// SHA-256 of a file, and, with `to`, a synced copy of it.
fn hash_copy<V: Vfs>(vfs: &V, from: &Path, to: Option<&Path>) -> io::Result<Hash> {
    let src = vfs.open(from, OpenMode::ReadOnly)?;
    let dst = match to {
        Some(t) => Some(vfs.open(t, OpenMode::CreateNew)?),
        None => None,
    };
    let len = src.len()?;
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0u64;
    let mut h = Sha256::new();
    while off < len {
        let n = usize::try_from((len - off).min(buf.len() as u64)).unwrap_or(buf.len());
        let chunk = buf.get_mut(..n).unwrap_or_default();
        src.read_exact_at(chunk, off)?;
        h.update(chunk);
        if let Some(d) = &dst {
            d.write_at(chunk, off)?;
        }
        off += n as u64;
    }
    if let Some(d) = &dst {
        d.sync()?;
    }
    Ok(Hash(h.finalize()))
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_name(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{name}-rebuild-{}-{nanos}-{}", std::process::id(), TEMP_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// Removes `p`; whether it was there.
fn remove_existing<V: Vfs>(vfs: &V, p: &Path) -> io::Result<bool> {
    match vfs.remove(p) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Domain of [`Rebuilt::base`].
const BASE_DOMAIN: &[u8] = b"cretula/v1/rebuild-base\0";
/// Domain of [`Rebuilt::plan`].
const PLAN_DOMAIN: &[u8] = b"cretula/v1/rebuild-plan\0";
/// Version of the base and plan encodings.
pub const PLAN_VERSION: u8 = 1;

/// The canonical bytes of a digest: domain, then fields in a fixed order
/// (integers LEB128, byte strings length-prefixed, hashes raw).
struct Enc(Sha256);

impl Enc {
    fn new(domain: &[u8]) -> Enc {
        let mut h = Sha256::new();
        h.update(domain);
        h.update(&[PLAN_VERSION]);
        Enc(h)
    }

    fn flag(&mut self, b: bool) {
        self.0.update(&[u8::from(b)]);
    }

    fn u64(&mut self, v: u64) {
        let mut out = Vec::new();
        varint::encode_u64(v, &mut out);
        self.0.update(&out);
    }

    fn count(&mut self, n: usize) {
        self.u64(n as u64);
    }

    fn i64(&mut self, v: i64) {
        let mut out = Vec::new();
        varint::encode_i64(v, &mut out);
        self.0.update(&out);
    }

    fn bytes(&mut self, b: &[u8]) {
        self.count(b.len());
        self.0.update(b);
    }

    fn opt(&mut self, b: Option<&str>) {
        self.flag(b.is_some());
        if let Some(b) = b {
            self.bytes(b.as_bytes());
        }
    }

    fn hash(&mut self, h: &Hash) {
        self.0.update(&h.0);
    }

    fn done(self) -> Hash {
        Hash(self.0.finalize())
    }
}

/// [`Rebuilt::base`]: the old store's identity, transaction, head, local
/// state, and whether it must be rewritten before the verdict.
fn base_digest(r: &dyn BackendRead, meta: &storage::StoreMeta, rewrite: bool) -> Result<Hash> {
    let head = r.head();
    let mut e = Enc::new(BASE_DOMAIN);
    e.bytes(&meta.store_uuid);
    e.hash(&meta.genesis_anchor);
    e.u64(head.txn);
    e.hash(&head.commit);
    e.hash(&r.local_hash()?);
    e.flag(rewrite);
    Ok(e.done())
}

/// Progress of one run.
struct Track<'h> {
    p: Progress,
    hook: Option<&'h dyn Fn(Step)>,
}

impl Track<'_> {
    fn did(&mut self, s: Step) {
        let p = &mut self.p;
        match s {
            Step::RewroteOld => p.rewrote_old = true,
            Step::Backup => {}
            Step::BackupSynced => p.backup_synced = true,
            Step::IndexRemoved => p.index_removed = true,
            Step::PendingRemoved => p.pending_removed = true,
            Step::Renamed => p.renamed = true,
            Step::DirSynced => p.dir_synced = true,
            Step::HashChecked => p.hash_checked = true,
        }
        if let Some(f) = self.hook {
            f(s);
        }
    }

    fn stale<T>(&mut self, why: StaleReason) -> Result<T> {
        self.p.stale = Some(why);
        Err(Error::Stale)
    }
}

/// Reads the source revision again: it must still name `target`.
fn check_source(c: &mut Confirmation<'_>, source_ref: &str, target: &[u8], t: &mut Track<'_>) -> Result<()> {
    match c.refs.names_now(source_ref)? {
        None => t.stale(StaleReason::RefGone),
        Some(now) if now != target => t.stale(StaleReason::RefMoved),
        Some(_) => Ok(()),
    }
}

/// The confirmation checks under the old store's locks.
struct Gate<'c, 'a> {
    confirm: &'c mut Confirmation<'a>,
    plan: Hash,
    source_ref: &'c str,
    target: &'c [u8],
}

/// What the old store looked like when the rebuild started.
struct OldView {
    txn: u64,
    head: Hash,
    local: Hash,
    vlog: Hash,
    steps: Vec<ChainStep>,
    /// Commit → 1-based first-parent sequence number on old `main`.
    seq: BTreeMap<Hash, usize>,
    tags: Vec<(String, Hash)>,
    keep: Vec<(String, Hash)>,
    draft: Option<Hash>,
    checkpoints: BTreeMap<Hash, Hash>,
    /// Commits of checkpoints replayed before the current state format: never moved.
    old_checkpoints: Vec<Hash>,
    erased: BTreeSet<Hash>,
}

fn old_view(r: &dyn BackendRead, vlog: Hash) -> Result<OldView> {
    let steps = chain_steps(r)?;
    let seq = steps.iter().enumerate().map(|(i, s)| (s.commit, i + 1)).collect();
    let mut tags = Vec::new();
    let mut keep = Vec::new();
    for (name, h) in &r.local().refs {
        match commit::ref_kind(name)? {
            RefKind::Tag => tags.push((name.clone(), *h)),
            RefKind::Proposal | RefKind::Archive => keep.push((name.clone(), *h)),
            RefKind::Main => {}
        }
    }
    let head = r.head();
    let main = r.local().refs.get(MAIN).copied();
    let draft = (head.commit != Hash::ZERO && Some(head.commit) != main && !keep.iter().any(|(_, h)| *h == head.commit))
        .then_some(head.commit);
    let (checkpoints, old_checkpoints) = checkpoint_entries(r, true)?;
    Ok(OldView {
        txn: head.txn,
        head: head.commit,
        local: r.local_hash()?,
        vlog,
        steps,
        seq,
        tags,
        keep,
        draft,
        checkpoints,
        old_checkpoints,
        erased: erased_versions(r)?,
    })
}

/// Refuses a store whose [`RewriteState`] is not `None`
/// ([`Error::PurgePending`]).
fn no_purge_in_progress(r: &dyn BackendRead) -> Result<()> {
    if r.local().rewrite == RewriteState::None {
        return Ok(());
    }
    Err(Error::PurgePending)
}

/// Checks a rebuilt store before it may be published.
fn check_new<V: Vfs>(be: &LogBackend<V>, erased: &BTreeSet<Hash>) -> Result<Vec<ChainStep>> {
    let rep = be.verify(VerifyLevel::Full)?;
    if rep.derived_matches != Some(true) {
        return Err(corrupt("derived tables of the rebuilt store differ from a rebuild"));
    }
    let s = be.snapshot()?;
    storage::reachable(&*s, &replay::WALKER)?;
    let (sh, l) = local_roots(&*s)?;
    let st = state_direct(&*s, &sh.ok_or_else(|| corrupt("the rebuilt store has no replay state"))?)?;
    let local = s.local();
    let c = commit::read_commit(&*s, &st.commit)?;
    if local.refs.get(MAIN) != Some(&st.commit)
        || s.head().commit != st.commit
        || local.replay_cursor.as_deref() != Some(st.cursor.as_slice())
        || c.git.as_ref().map(|g| g.commit.as_slice()) != Some(st.cursor.as_slice())
    {
        return Err(corrupt("replay cursor, main, and replay state disagree"));
    }
    checkpoints(&*s)?;
    let carried = hash_set(&*s, &l.erased)?;
    for h in erased {
        if s.object(h)?.is_some_and(|o| o.repr == Repr::Full) {
            return Err(Error::invalid("the rebuild holds the full text of an erased version"));
        }
        if s.object(h)?.is_some() && !carried.contains(h) {
            return Err(corrupt("an erased version is not in the erased root"));
        }
    }
    chain_steps(&*s)
}

#[cfg(feature = "admin")]
raw_pub! {
/// `rebuild --from-git` (module docs): replays `rev` into a new
/// store of its own beside `<dir>/<name>`, checks it, compares it with the
/// old store step by step, and atomically replaces the old `.vlog`,
/// keeping a backup. The old store stays active after any failure before
/// the rename. A `cfg` without a pending rule is [`Error::Invalid`] and an
/// old store with a purge in progress ([`RewriteState`] not `None`) is
/// [`Error::PurgePending`], both before the old store is rewritten or a
/// temporary store is made. Not in an `agent` build; public with `admin`
/// and `raw` (otherwise [`preview_os`] and [`apply_os`]).
pub fn rebuild_from_git<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    rev: &str,
    opts: &RebuildOptions<'_>,
) -> Result<RebuildOutcome> {
    rebuild_tracked(vfs, dir, name, cfg, src, rev, opts).result
}
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`rebuild_from_git`] with what it got done ([`Progress`]), also after a
/// failure: a backup made, the old `.vidx` or `.rewrite-pending` removed,
/// the rename done, the directory synced, the active file checked. A
/// published result has [`Progress::published`]. [`Rebuilt::base`] and
/// [`Rebuilt::plan`] are what [`rebuild_apply`] takes back. Not in an
/// `agent` build; public with `admin` and `raw`.
pub fn rebuild_tracked<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    rev: &str,
    opts: &RebuildOptions<'_>,
) -> Tracked {
    run(vfs, dir, name, cfg, src, rev, opts, None)
}
}

/// What the narrow rebuild entries ([`preview_os`], [`apply_os`]) take.
/// The replay is the formal one ([`replay::formal_options`] at `now_ms`),
/// the run is unsealed (no seal check is wired) and has no hook; the
/// revision is read from the caller's Git work tree.
#[derive(Clone, Debug, Default)]
pub struct OsRebuild<'a> {
    /// Time of the replay (names an archive only) and of the formal options.
    pub now_ms: i64,
    /// [`RebuildOptions::from_tag`].
    pub from_tag: Option<String>,
    /// [`RebuildOptions::allow_history_only`].
    pub allow_history_only: bool,
    /// [`RebuildOptions::source_ref`].
    pub source_ref: Option<&'a str>,
    /// [`RebuildOptions::accept_not_moved`] (for [`apply_os`]).
    pub accept_not_moved: Option<usize>,
}

impl<'a> OsRebuild<'a> {
    fn options(&self) -> RebuildOptions<'a> {
        let mut o = RebuildOptions::new(replay::formal_options(self.now_ms));
        o.from_tag.clone_from(&self.from_tag);
        o.allow_history_only = self.allow_history_only;
        o.source_ref = self.source_ref;
        o.unsealed = true;
        o.accept_not_moved = self.accept_not_moved;
        o
    }
}

/// What [`preview_os`] found on its copy of the store.
#[derive(Debug)]
pub struct StorePreview {
    /// The rebuild on the copy: [`RebuildOutcome::Published`] (in the
    /// copy only) carries the `base` and `plan` an [`apply_os`] takes back.
    pub outcome: RebuildOutcome,
    /// The first-parent chain of the store as it was copied.
    pub old_steps: Vec<ChainStep>,
    /// The chain the copy holds after a rebuild that would publish.
    pub new_steps: Option<Vec<ChainStep>>,
    /// Whether the store holds erased versions (a rebuild rewrites it
    /// before the verdict).
    pub erased: bool,
}

/// Loss measurements of the rebuild counting rules. The
/// underlying preview is the same unsealed preview as [`preview_os`].
#[cfg(feature = "admin")]
#[derive(Debug)]
pub struct RebuildLossPreview {
    /// The candidate and its reference movement, or the chain difference.
    pub preview: StorePreview,
    /// Loss counts and the role they would require, when the candidate
    /// passed the chain comparison.
    pub loss: Option<(Counts, AuthRole)>,
}

/// Why [`preview_os`] gave no preview. Nothing on disk was changed.
#[derive(Debug)]
pub enum PreviewFault {
    /// The store did not open read-only.
    Open(OpenSnap),
    /// The store has a purge in progress.
    PurgeInProgress,
    /// The store file is larger than a preview copies into memory.
    TooLarge,
    /// The store kept changing while it was copied.
    Busy,
    /// Reading the store file or writing the copy failed.
    Io(Error),
    /// Reading the store's chain or erasures failed.
    Store(Error),
    /// The rebuild on the copy failed; `erased` as [`StorePreview::erased`].
    Rebuild {
        /// The error.
        error: Error,
        /// The store holds erased versions.
        erased: bool,
    },
    /// Reading the copy's new chain failed.
    NewChain(Error),
}

/// Largest store file [`preview_os`] copies into memory.
pub const MAX_PREVIEW_COPY: u64 = 4 << 30;

const PREVIEW_DIR: &str = "/preview";

/// Copies the store while a snapshot holds its shared open lock and checks
/// the copy opens at the snapshot's transaction; `Ok(None)` when a commit
/// landed during the copy.
#[cfg(feature = "admin")]
fn copy_store(at: &storage::StorePath<'_>) -> std::result::Result<Option<(MemVfs, Vec<ChainStep>, bool)>, PreviewFault> {
    let snap = storage::open_os(at).map_err(PreviewFault::Open)?;
    if snap.local().rewrite != RewriteState::None {
        return Err(PreviewFault::PurgeInProgress);
    }
    let want = (snap.identity(), snap.head());
    let path = at.dir.join(format!("{}.vlog", at.name));
    let file = crate::storage::vfs::open_store_file(&path).map_err(|e| PreviewFault::Io(Error::Io(e)))?;
    let len = file.metadata().map_err(|e| PreviewFault::Io(Error::Io(e)))?.len();
    if len > MAX_PREVIEW_COPY {
        return Err(PreviewFault::TooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    std::io::Read::read_to_end(&mut std::io::Read::take(file, MAX_PREVIEW_COPY + 1), &mut bytes)
        .map_err(|e| PreviewFault::Io(Error::Io(e)))?;
    if bytes.len() as u64 > MAX_PREVIEW_COPY {
        return Err(PreviewFault::TooLarge);
    }
    let old_steps = chain_steps(&snap).map_err(PreviewFault::Store)?;
    let erased = !erased_versions(&snap).map_err(PreviewFault::Store)?.is_empty();
    drop(snap);
    let vfs = MemVfs::new();
    let copy = Path::new(PREVIEW_DIR).join(format!("{}.vlog", at.name));
    let f = vfs.open(&copy, OpenMode::CreateNew).map_err(|e| PreviewFault::Io(Error::Io(e)))?;
    f.write_at(&bytes, 0).map_err(|e| PreviewFault::Io(Error::Io(e)))?;
    drop(f);
    let cfg = replay::engine_config(at.store_uuid, at.genesis);
    let got = storage::open_snapshot(vfs.clone(), Path::new(PREVIEW_DIR), at.name, cfg).map_err(PreviewFault::Open)?;
    let same = (got.identity(), got.head()) == want;
    drop(got);
    Ok(same.then_some((vfs, old_steps, erased)))
}

/// `rebuild preview` with a store (`--dir --name --uuid --genesis`): copies
/// the store's file under its snapshot's shared lock (up to three tries
/// while commits land), and runs the engine's own rebuild of `git_oid` on
/// the copy in a memory file system: the judgement a publish would make,
/// with nothing written to disk. Not in an `agent` build.
///
/// # Errors
///
/// [`PreviewFault`].
#[cfg(feature = "admin")]
pub fn preview_os(
    at: &storage::StorePath<'_>,
    git: &mut Git,
    git_oid: &str,
    opts: &OsRebuild<'_>,
) -> std::result::Result<StorePreview, PreviewFault> {
    preview_on_copy(at, git, git_oid, opts, false).map(|result| result.preview)
}

/// Runs the unsealed preview and measures retained commits and record
/// versions on its actual old and new closure. Changes only the memory
/// copy. The formal write path stays closed: its entry currently refuses
/// every request. A formal plan binds these loss counts and the trusted seal
/// specification, and until the counts are frozen this in-memory measurement
/// is the only way to obtain them.
///
/// # Errors
///
/// [`PreviewFault`], including errors walking either store's retained objects.
#[cfg(feature = "admin")]
pub fn preview_losses_os(
    at: &storage::StorePath<'_>,
    git: &mut Git,
    git_oid: &str,
    opts: &OsRebuild<'_>,
) -> std::result::Result<RebuildLossPreview, PreviewFault> {
    preview_on_copy(at, git, git_oid, opts, true)
}

#[cfg(feature = "admin")]
fn preview_on_copy(
    at: &storage::StorePath<'_>,
    git: &mut Git,
    git_oid: &str,
    opts: &OsRebuild<'_>,
    measure_loss: bool,
) -> std::result::Result<RebuildLossPreview, PreviewFault> {
    let mut copied = None;
    for _ in 0..3 {
        if let Some(c) = copy_store(at)? {
            copied = Some(c);
            break;
        }
    }
    let (vfs, old_steps, erased) = copied.ok_or(PreviewFault::Busy)?;
    let dir = Path::new(PREVIEW_DIR);
    let cfg = replay::engine_config(at.store_uuid, at.genesis);
    let old_retained = if measure_loss {
        let snap = storage::open_snapshot(vfs.clone(), dir, at.name, cfg.clone()).map_err(PreviewFault::Open)?;
        let has_main = snap.local().refs.contains_key(MAIN);
        Some((Retained::read(&snap).map_err(PreviewFault::Store)?, has_main))
    } else {
        None
    };
    let outcome = rebuild_from_git(&vfs, dir, at.name, &cfg, git, git_oid, &opts.options())
        .map_err(|error| PreviewFault::Rebuild { error, erased })?;
    let mut loss = None;
    let new_steps = match &outcome {
        RebuildOutcome::Published(rebuilt) => {
            let snap = storage::open_snapshot(vfs.clone(), dir, at.name, cfg).map_err(|e| {
                PreviewFault::NewChain(match e {
                    OpenSnap::Invalid(e) | OpenSnap::Corrupt(e) | OpenSnap::Io(e) => e,
                    other => Error::invalid(&other.to_string()),
                })
            })?;
            let steps = chain_steps(&snap).map_err(PreviewFault::NewChain)?;
            if let Some((retained, has_main)) = old_retained {
                let new_retained = Retained::read(&snap).map_err(PreviewFault::NewChain)?;
                let old_main = if has_main { &old_steps[..] } else { &[] };
                let counts = retained.losses_to(&new_retained, old_main, &steps, rebuilt.not_moved.len());
                loss = Some((counts, rebuild_authorization::required_role(counts, opts.allow_history_only)));
            }
            Some(steps)
        }
        RebuildOutcome::Different { .. } => None,
    };
    Ok(RebuildLossPreview {
        preview: StorePreview { outcome, old_steps, new_steps, erased },
        loss,
    })
}

/// `rebuild apply`: [`rebuild_apply`] on the store at `at` through the OS
/// file layer under the engine's settings ([`preview_os`]'s, with no open
/// hook), with the formal options of `opts`, unsealed, and `git` for the
/// replay and `refs` to read the revision again under the store's locks.
/// `base` and `plan` are the preview's. The old store is opened without
/// recovery: one that needs it is refused before anything is changed
/// ([`crate::storage::is_needs_recovery`]), as its preview was; a limits
/// retry comes from the rebuilt store's own replay and takes effect only
/// with the published file. Unix only; not in an `agent` build.
#[cfg(feature = "admin")]
pub fn apply_os(
    at: &storage::StorePath<'_>,
    git: &mut Git,
    refs: &mut Git,
    git_oid: &str,
    opts: &OsRebuild<'_>,
    base: Hash,
    plan: Hash,
) -> Tracked {
    if !crate::j1_ci::WRITES_STORES {
        return Tracked {
            result: Err(Error::invalid("unsupported-platform: stores are written on Unix only")),
            progress: Progress::default(),
        };
    }
    let cfg = replay::engine_config(at.store_uuid, at.genesis);
    let mut confirm = Confirmation { base, plan, refs };
    run_opened(&crate::storage::vfs::OsVfs, at.dir, at.name, &cfg, git, git_oid, &opts.options(), Some(&mut confirm), true)
}

#[cfg(feature = "admin")]
raw_pub! {
/// Publishes exactly a plan a preview showed and the caller confirmed.
///
/// `git_oid` is the full lower-case commit id the preview resolved; the
/// replay uses it, never the revision's current tip.
/// [`RebuildOptions::source_ref`] is the revision text (`None`: `git_oid`
/// itself). Before anything is written the revision must still name
/// `git_oid` (else [`StaleReason::RefMoved`], or [`StaleReason::RefGone`]
/// when it names nothing) and the old store must be in the state the
/// preview saw (else [`StaleReason::Base`]; an old store that now needs a
/// whole-file rewrite is not in that state, so a confirmation without one
/// never rewrites). Under the old store's open and writer locks, held to
/// the end, the plan of this run (made from a view of the old store that
/// the locked file is checked to still be, the replayed temporary store,
/// and the options) must equal `confirm.plan` (else [`StaleReason::Plan`])
/// and the revision is read again (the Git side is sampled there; nothing
/// locks the Git references). Every refusal is [`Error::Stale`] with
/// [`Progress::stale`] set, and the old store stays active and unchanged
/// apart from a rewrite counted in [`Progress::rewrote_old`].
///
/// Without a seal check the run needs [`RebuildOptions::unsealed`] (else
/// [`Error::Invalid`] before anything); it is part of the plan, so a
/// preview sets it too. [`RebuildOptions::accept_not_moved`] must equal
/// the plan's [`Rebuilt::requires_accept`] (else
/// [`StaleReason::Unaccepted`]); an old store that needs a rewrite without
/// any acceptance is refused before it is rewritten. Not in an `agent`
/// build; public with `admin` and `raw` (otherwise [`apply_os`]).
#[allow(clippy::too_many_arguments)]
pub fn rebuild_apply<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    git_oid: &str,
    opts: &RebuildOptions<'_>,
    confirm: &mut Confirmation<'_>,
) -> Tracked {
    run(vfs, dir, name, cfg, src, git_oid, opts, Some(confirm))
}
}

#[allow(clippy::too_many_arguments)]
fn run<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    rev: &str,
    opts: &RebuildOptions<'_>,
    confirm: Option<&mut Confirmation<'_>>,
) -> Tracked {
    run_opened(vfs, dir, name, cfg, src, rev, opts, confirm, false)
}

/// [`run`]; with `controlled` the old store is opened as an existing store
/// without recovery or an open hook.
#[allow(clippy::too_many_arguments)]
fn run_opened<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    rev: &str,
    opts: &RebuildOptions<'_>,
    confirm: Option<&mut Confirmation<'_>>,
    controlled: bool,
) -> Tracked {
    let temp = temp_name(name);
    let mut t = Track {
        p: Progress::default(),
        hook: opts.after_step,
    };
    let got = build_and_publish(vfs, dir, name, &temp, cfg, src, rev, opts, confirm, controlled, &mut t);
    let keep_temp = matches!(got, Ok(RebuildOutcome::Different { .. }));
    if !keep_temp {
        for ext in ["vlog", "vidx", "lock", "open", "rewrite-pending"] {
            let _ = remove_quiet(vfs, &path_of(dir, &temp, ext));
        }
    }
    Tracked { result: got, progress: t.p }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_and_publish<V: Vfs + Clone>(
    vfs: &V,
    dir: &Path,
    name: &str,
    temp: &str,
    cfg: &BackendConfig,
    src: &mut dyn Source,
    rev: &str,
    opts: &RebuildOptions<'_>,
    mut confirm: Option<&mut Confirmation<'_>>,
    controlled: bool,
    t: &mut Track<'_>,
) -> Result<RebuildOutcome> {
    let source_ref = opts.source_ref.unwrap_or(rev);
    // A configuration without the pending rule only serves to put a good
    // pointer back; it never rebuilds. Checked before any file.
    if cfg.pending.is_none() {
        return Err(Error::invalid("rebuild needs a configuration with the pending rule (replay::engine_config)"));
    }
    if confirm.is_some() && opts.seal_check.is_none() && !opts.unsealed {
        return Err(Error::invalid(
            "no seal check is wired: a confirmed rebuild publishes without one only when the caller says so (unsealed)",
        ));
    }
    if let Some(c) = confirm.as_deref_mut() {
        // The revision is read first: a gone commit is stale, not a fault.
        match c.refs.names_now(source_ref)? {
            None => return t.stale(StaleReason::RefGone),
            Some(now) if hex(&now) != rev => return t.stale(StaleReason::RefMoved),
            Some(_) => {}
        }
    }
    let target = src.resolve_rev(rev)?;
    if confirm.is_some() && hex(&target) != rev {
        return Err(Error::invalid("a confirmed rebuild replays a full lower-case commit id"));
    }
    let chain = src.first_parents(&target, None)?.ok_or(Error::Diverged)?;
    let on_chain = |oid: &[u8]| chain.iter().position(|c| c.oid == oid);
    let mut old = if controlled {
        LogBackend::open_existing(vfs.clone(), dir, name, cfg.clone())?
    } else {
        LogBackend::open(vfs.clone(), dir, name, cfg.clone())?
    };
    // A purge in progress (storage masking done, rewrite not finished) is
    // refused before anything is written: its masked versions are not in
    // the erased root, so a rebuild would bring their full text back.
    no_purge_in_progress(&*old.snapshot()?)?;
    let rewrite = !erased_versions(&*old.snapshot()?)?.is_empty();
    let old_base = base_digest(&*old.snapshot()?, &old.meta(), rewrite)?;
    if let Some(c) = confirm.as_deref_mut()
        && c.base != old_base
    {
        return t.stale(StaleReason::Base);
    }
    // A rewrite needs the caller's acceptance before it happens (the count
    // itself is checked against the plan's below).
    if confirm.is_some() && rewrite && opts.accept_not_moved.is_none() {
        return t.stale(StaleReason::Unaccepted);
    }
    // The backup must not keep erased full text: an old store with
    // erasures is rewritten first (masked versions are copied masked).
    if rewrite {
        let vlog = path_of(dir, name, "vlog");
        let before = hash_copy(vfs, &vlog, None)?;
        if let Err(e) = compact(&mut old) {
            // The rewrite renames the new file into place before it syncs
            // the directory and reopens; a failure after that rename has
            // still replaced the old file. Unreadable counts as replaced.
            if !hash_copy(vfs, &vlog, None).is_ok_and(|h| h == before) {
                t.did(Step::RewroteOld);
            }
            return Err(e);
        }
        t.did(Step::RewroteOld);
    }
    if let Some(f) = opts.before_view {
        f(&mut old);
    }
    let view = {
        let m = old.maintain()?;
        let vlog = hash_copy(vfs, &path_of(dir, name, "vlog"), None)?;
        let s = m.snapshot()?;
        no_purge_in_progress(&*s)?;
        old_view(&*s, vlog)?
    };
    // Erasures that arrived after the rewrite decision would reach the
    // backup in full text.
    if !view.erased.is_empty() && !rewrite {
        return t.stale(StaleReason::StoreChanged);
    }
    let old_generation = old.meta().generation;
    let mut new = LogBackend::create(vfs.clone(), dir, temp, cfg.clone())?;
    let s_old = old.snapshot()?;
    // The old store's erasures go in before any replayed byte.
    let erased = {
        let budget = big_budget(&new)?;
        let mut txn = new.begin(WriteClass::Normal, budget)?;
        let kept = seed_erased(&*s_old, &mut *txn, &view.erased)?;
        let h = txn.head();
        txn.commit(h, Durability::Full)?;
        kept
    };
    let mut steps = 0usize;
    let mut from_checkpoint = false;
    let mut not_moved = Vec::new();
    // Old checkpoints on the new chain: (sequence, commit, state).
    let cps_on: Vec<(usize, Hash, Hash)> = view
        .checkpoints
        .iter()
        .filter_map(|(c, s)| {
            let q = *view.seq.get(c)?;
            let st = state_direct(&*s_old, s).ok()?;
            (on_chain(&st.cursor) == Some(q - 1)).then_some((q, *c, *s))
        })
        .collect();
    for c in view.checkpoints.keys() {
        if !view.seq.contains_key(c) {
            not_moved.push(format!("checkpoint {} (off the old main chain)", c.to_hex()));
        }
    }
    for c in &view.old_checkpoints {
        not_moved.push(format!("checkpoint {} (replayed under other rules)", c.to_hex()));
    }
    let mut carried: BTreeSet<usize> = BTreeSet::new();
    let mut start_seq = 0usize;
    if let Some(tag) = &opts.from_tag
        && let Some(t) = s_old.local().refs.get(tag).copied()
        && let Some(q) = view.seq.get(&t).copied()
        && view.steps.get(q - 1).is_some_and(|s| on_chain(&s.git) == Some(q - 1))
    {
        let base = cps_on.iter().filter(|(p, _, _)| *p <= q).max_by_key(|(p, _, _)| *p).copied();
        if let Some((p, c, _)) = base {
            let st = state_direct(&*s_old, &view.checkpoints[&c])?;
            check_rules(&st, src.id_len(), &opts.replay)?;
            let carry: BTreeMap<Hash, Hash> = cps_on.iter().filter(|(x, _, _)| *x < p).map(|(_, c, s)| (*c, *s)).collect();
            seed(&mut new, &*s_old, &c, &carry, &erased, false)?.ok_or_else(|| corrupt("seed refused"))?;
            carried.extend(cps_on.iter().filter(|(x, _, _)| *x <= p).map(|(x, _, _)| *x));
            from_checkpoint = true;
            start_seq = p;
        }
        if start_seq < q {
            let git = &view.steps[q - 1].git;
            steps += rewritten(replay::load_git(&mut new, src, &hex(git), &opts.replay)?)?.steps.len();
            if new.snapshot()?.head().commit != t {
                return Err(Error::Diverged);
            }
            start_seq = q;
        }
    }
    // Every other checkpoint moves like a tag: same first-parent sequence
    // number and the same state hash at that step. The new store records
    // it itself, so its cursor is the new chain's Git commit there.
    let mut later: Vec<usize> = view.checkpoints.keys().filter_map(|c| view.seq.get(c).copied()).collect();
    later.sort_unstable();
    for q in &later {
        if *q <= start_seq && !carried.contains(q) {
            not_moved.push(format!("checkpoint at step {q} (before the seeded one, other Git ids)"));
        }
        if *q > chain.len() {
            not_moved.push(format!("checkpoint at step {q} (past the new chain)"));
        }
    }
    for q in later.iter().filter(|q| **q > start_seq && **q <= chain.len()) {
        let Some(gc) = chain.get(q - 1) else { continue };
        steps += rewritten(replay::load_git(&mut new, src, &hex(&gc.oid), &opts.replay)?)?.steps.len();
        let same = {
            let s = new.snapshot()?;
            chain_steps(&*s)?.get(q - 1).map(|x| x.state_hash) == view.steps.get(q - 1).map(|x| x.state_hash)
        };
        if same {
            record_checkpoint(&mut new)?;
        } else {
            not_moved.push(format!("checkpoint at step {q}"));
        }
    }
    let report = rewritten(replay::load_git(&mut new, src, &hex(&target), &opts.replay)?)?;
    steps += report.steps.len();
    // Local references, erasures, and import views.
    let mut moved = Vec::new();
    {
        let new_steps = chain_steps(&*new.snapshot()?)?;
        let (_, old_roots) = local_roots(&*s_old)?;
        let budget = big_budget(&new)?;
        let mut txn = new.begin(WriteClass::Normal, budget)?;
        let (sh, mut l) = local_roots(&*txn)?;
        let mut imports = BTreeMap::new();
        for (n, h) in &view.keep {
            copy_closure(&*s_old, &mut *txn, &[*h])?;
            commit::set_ref(&mut *txn, n, *h)?;
            moved.push((n.clone(), *h));
            if old_roots.imports != prolly::empty_root()
                && let Some(v) = prolly::get(&StoreNodes(&*s_old), &old_roots.imports, &h.0)?
            {
                copy_closure(&*s_old, &mut *txn, &[v])?;
                imports.insert(h.0.to_vec(), Some(v));
            }
        }
        if let Some(d) = view.draft {
            copy_closure(&*s_old, &mut *txn, &[d])?;
            let n = {
                let refs = &txn.local().refs;
                commit::archive_name(opts.replay.now_ms, &|x| refs.contains_key(x))?
            };
            commit::set_ref(&mut *txn, &n, d)?;
            moved.push((n, d));
        }
        for (n, h) in &view.tags {
            let to = view
                .seq
                .get(h)
                .and_then(|q| Some((new_steps.get(q - 1)?, view.steps.get(q - 1)?)))
                .filter(|(a, b)| a.state_hash == b.state_hash)
                .map(|(a, _)| a.commit);
            match to {
                Some(c) => {
                    commit::set_ref(&mut *txn, n, c)?;
                    moved.push((n.clone(), c));
                }
                None => not_moved.push(n.clone()),
            }
        }
        txn.put_object(ObjKind::NODE, &[0])?;
        l.imports = put_tree(&mut *txn, &l.imports, &imports)?;
        l.erased = erased_tree(&mut *txn, &l.erased, &erased)?;
        set_roots(&mut *txn, sh, &l)?;
        let h = txn.head();
        txn.commit(h, Durability::Full)?;
    }
    // A generation of its own: never the old store's (a whole-file rewrite
    // gives the new store generation 1 when the old one is at 0). A load
    // above may have rewritten the new store already
    // ([`LoadReport::rewrite`]).
    if new.meta().generation == old_generation {
        compact(&mut new)?;
    }
    // What was checked: the temporary store's transaction and generation.
    let checked = (new.snapshot()?.head().txn, new.meta().generation);
    let new_steps = check_new(&new, &view.erased)?;
    let checkpoints_n = checkpoints(&*new.snapshot()?)?.len();
    if let Some(f) = opts.seal_check {
        f(&new_steps)?;
    }
    // The old chain must be a prefix of the new one (a longer new chain is
    // the old store catching up).
    let common = new_steps.get(..view.steps.len()).unwrap_or(&new_steps);
    let history_step = match (!view.steps.is_empty()).then(|| first_difference(&view.steps, common)).flatten() {
        Some(diff) if diff.hard || !opts.allow_history_only => {
            return Ok(RebuildOutcome::Different {
                temp: temp.to_owned(),
                diff: Box::new(diff),
            });
        }
        other => other.map(|d| d.step),
    };
    // Hash the checked file under the temporary store's own maintenance lock,
    // after making sure nobody wrote it since the check; the lock below covers
    // the rest of the way to the rename (a write in between is caught there).
    let verified = {
        let m = new.maintain()?;
        if m.snapshot()?.head().txn != checked.0 {
            return t.stale(StaleReason::TempChanged);
        }
        hash_copy(vfs, &path_of(dir, temp, "vlog"), None)?
    };
    // `maintain` refreshed the handle; a whole-file rewrite does not move the
    // transaction number, so compare the generation too.
    if new.meta().generation != checked.1 {
        return t.stale(StaleReason::TempChanged);
    }
    // The plan: what the old store was (base and view), what was asked
    // (source, options), and what the checked temporary store holds. The
    // view is the locked file's state (its hash is checked under the
    // locks), so this is the plan of the locked store.
    let requires_accept = (rewrite || !not_moved.is_empty()).then_some(not_moved.len());
    let plan = {
        let s = new.snapshot()?;
        let h = s.head();
        let mut e = Enc::new(PLAN_DOMAIN);
        e.hash(&old_base);
        e.u64(view.txn);
        e.hash(&view.head);
        e.hash(&view.local);
        e.count(view.erased.len());
        e.flag(rewrite);
        e.bytes(&target);
        e.bytes(source_ref.as_bytes());
        e.i64(opts.replay.now_ms);
        e.flag(opts.replay.set_aside_local);
        e.hash(&opts.replay.policy);
        e.opt(opts.from_tag.as_deref());
        e.flag(opts.allow_history_only);
        // Seal mode: 0 none, 1 none and the caller said so (unsealed), 2 a
        // seal check ran. The check's own specification is not bound here:
        // whoever wires a seal check must bind the hash of what it checks
        // (its trusted material) into the plan, next to this byte.
        e.u64(match (opts.seal_check.is_some(), opts.unsealed) {
            (true, _) => 2,
            (false, true) => 1,
            (false, false) => 0,
        });
        e.flag(requires_accept.is_some());
        e.count(steps);
        e.flag(from_checkpoint);
        e.count(report.steps.len());
        e.count(report.open);
        e.count(report.blocking);
        e.u64(history_step.map_or(0, |q| q as u64 + 1));
        e.u64(h.txn);
        e.hash(&h.commit);
        e.hash(&h.db_root);
        e.hash(&s.local_hash()?);
        e.count(checkpoints_n);
        e.count(erased.len());
        e.count(moved.len());
        for (n, h) in &moved {
            e.bytes(n.as_bytes());
            e.hash(h);
        }
        e.count(not_moved.len());
        for n in &not_moved {
            e.bytes(n.as_bytes());
        }
        e.done()
    };
    if confirm.is_some() && opts.accept_not_moved != requires_accept {
        return t.stale(StaleReason::Unaccepted);
    }
    drop(s_old);
    drop(new);
    drop(old);
    // From here to the rename nobody may write the checked store.
    let temp_locks = lock_store(vfs, dir, temp)?;
    if let Some(f) = opts.before_lock {
        f(temp);
    }
    let mut gate = confirm.map(|c| Gate {
        confirm: c,
        plan,
        source_ref,
        target: &target,
    });
    publish(vfs, dir, name, (temp, &temp_locks), &view, &verified, gate.as_mut(), t)?;
    drop(temp_locks);
    for ext in ["vidx", "lock", "open"] {
        let _ = remove_quiet(vfs, &path_of(dir, temp, ext));
    }
    let _ = vfs.sync_dir(dir);
    Ok(RebuildOutcome::Published(Box::new(Rebuilt {
        report,
        steps,
        from_checkpoint,
        backup: t.p.backup.clone().unwrap_or_default(),
        moved,
        not_moved,
        checkpoints: checkpoints_n,
        erased: erased.len(),
        base: old_base,
        plan,
        requires_accept,
    })))
}

/// The old store's maintenance locks, held without opening its data files.
struct StoreLocks<F: VfsFile> {
    open: F,
    writer: F,
}

impl<F: VfsFile> Drop for StoreLocks<F> {
    fn drop(&mut self) {
        let _ = self.writer.unlock();
        let _ = self.open.unlock();
    }
}

fn lock_store<V: Vfs>(vfs: &V, dir: &Path, name: &str) -> Result<StoreLocks<V::File>> {
    let open = vfs.open(&path_of(dir, name, "open"), OpenMode::Create)?;
    if !open.try_lock()? {
        return Err(Error::Busy {
            what: "open by another process",
        });
    }
    let writer = vfs.open(&path_of(dir, name, "lock"), OpenMode::Create)?;
    if !writer.try_lock()? {
        let _ = open.unlock();
        return Err(Error::Locked);
    }
    Ok(StoreLocks { open, writer })
}

/// The two lock files `locks` holds are still the files at the names of
/// store `name`: a lock file removed while held (a writable directory is
/// enough) is a new file at the next open, locked beside this one, as in
/// `LogBackend`'s check before a rewrite or a swap.
fn check_held<V: Vfs>(vfs: &V, dir: &Path, name: &str, locks: &StoreLocks<V::File>) -> Result<()> {
    if vfs.still_names(&path_of(dir, name, "lock"), &locks.writer)? && vfs.still_names(&path_of(dir, name, "open"), &locks.open)? {
        Ok(())
    } else {
        Err(Error::Busy {
            what: "a lock file of the store was removed or replaced while the rebuild held it; the old store is kept",
        })
    }
}

/// Publishes the verified temporary store (module docs); each step done is
/// recorded in `t`, the backup store name included. With a confirmation,
/// the plan and the source revision are checked first under the locks.
/// Before the first change to the old store, both stores' lock files must
/// still be the ones locked (`Busy` otherwise, the old store kept).
#[allow(clippy::too_many_arguments)]
fn publish<V: Vfs>(
    vfs: &V,
    dir: &Path,
    name: &str,
    (temp, temp_locks): (&str, &StoreLocks<V::File>),
    view: &OldView,
    verified: &Hash,
    gate: Option<&mut Gate<'_, '_>>,
    t: &mut Track<'_>,
) -> Result<()> {
    let locks = lock_store(vfs, dir, name)?;
    if let Some(g) = gate {
        if g.plan != g.confirm.plan {
            return t.stale(StaleReason::Plan);
        }
        check_source(g.confirm, g.source_ref, g.target, t)?;
    }
    let base = format!("{name}-backup-{}", view.txn);
    let tmp = path_of(dir, &base, "vlog.tmp");
    remove_quiet(vfs, &tmp)?;
    let old_hash = hash_copy(vfs, &path_of(dir, name, "vlog"), Some(&tmp))?;
    if old_hash != view.vlog {
        remove_quiet(vfs, &tmp)?;
        return t.stale(StaleReason::StoreChanged);
    }
    let mut backup = base.clone();
    let mut k = 1u32;
    loop {
        let p = path_of(dir, &backup, "vlog");
        if !exists(vfs, &p)? {
            vfs.rename(&tmp, &p)?;
            break;
        }
        if hash_copy(vfs, &p, None)? == old_hash {
            remove_quiet(vfs, &tmp)?;
            break;
        }
        k += 1;
        if k > 1000 {
            return Err(Error::Limit {
                what: "backup names",
                max: 1000,
            });
        }
        backup = format!("{base}-{k}");
    }
    t.p.backup = Some(backup.clone());
    t.did(Step::Backup);
    vfs.sync_dir(dir)?;
    t.did(Step::BackupSynced);
    check_held(vfs, dir, name, &locks)?;
    check_held(vfs, dir, temp, temp_locks)?;
    if hash_copy(vfs, &path_of(dir, temp, "vlog"), None)? != *verified {
        return Err(Error::invalid("the verified rebuild store changed before publishing"));
    }
    if remove_existing(vfs, &path_of(dir, name, "vidx"))? {
        t.did(Step::IndexRemoved);
    }
    // A whole-file rewrite left for the old store (its hash was checked
    // above, so the pending file can only be the old store's) must not
    // replace the new one at the next open.
    if remove_existing(vfs, &path_of(dir, name, "rewrite-pending"))? {
        t.did(Step::PendingRemoved);
    }
    vfs.rename(&path_of(dir, temp, "vlog"), &path_of(dir, name, "vlog"))?;
    t.did(Step::Renamed);
    if let Err(e) = vfs.sync_dir(dir) {
        return Err(Error::invalid(&format!(
            "rebuild renamed into place but the directory sync failed ({e}); publish not confirmed: reopen and check which store is active (backup {backup})"
        )));
    }
    t.did(Step::DirSynced);
    if hash_copy(vfs, &path_of(dir, name, "vlog"), None)? != *verified {
        return Err(corrupt("the active store is not the verified rebuild"));
    }
    t.did(Step::HashChecked);
    Ok(())
}

// ---------------------------------------------------------------- formal rebuild
//
// The formal rebuild takes a maintenance authorization (tag 2) instead of
// `--unsealed` and `--accept-not-moved`. Its entries are wired and stay
// closed until the formal genesis anchor, the trust floor, and the loss
// counts are frozen: each answers
// [`FormalRefusal::NotYetAvailable`] after the refusals that need no
// material. A frozen store refuses a formal rebuild; the first formal
// version replays the whole chain, so `from_tag` is refused.

/// Domain prefix of a formal rebuild plan.
pub const DOMAIN_FORMAL_PLAN: &[u8] = b"cretula/v1/rebuild-formal-plan\0";
/// The only formal plan version.
pub const FORMAL_PLAN_VERSION: i64 = 1;

/// What a formal rebuild preview fixes and a tag 2 authorization signs:
///
/// ```text
/// formal_plan = "cretula/v1/rebuild-formal-plan\0" || CE(List[
///     Int(1)                  version
///     Bytes(store_uuid)       the file the plan starts from: id,
///     Int(generation)         generation,
///     Int(txn)                and transaction
///     Bytes(base)             the logical base digest
///     Bytes(git_oid)          the pinned commit
///     Bytes(plan)             the rebuild plan digest (candidate, references)
///     Int(refs) Int(commits) Int(versions)
///     Bool(allow_history_only)
///     Bytes(seal_spec_hash)   the trusted seal specification checked
/// ])
/// ```
///
/// The counts and the two options are fields of the plan, so the
/// [`Expected`](crate::rebuild_authorization::Expected) of a formal rebuild
/// comes from this one object ([`FormalPlan::expected`]); nobody sets them
/// afterwards:
///
/// ```compile_fail,E0616
/// # use cretula::rebuild::FormalPlan;
/// fn widen(mut p: FormalPlan) -> FormalPlan {
///     p.allow_history_only = false;
///     p
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormalPlan {
    base: StoreIdentity,
    base_digest: Hash,
    git_oid: Vec<u8>,
    plan: Hash,
    counts: crate::rebuild_authorization::Counts,
    allow_history_only: bool,
    seal_spec_hash: Hash,
}

impl FormalPlan {
    raw_pub! {
    /// The plan of a rebuild of the file `base` (logical digest
    /// `base_digest`) to `git_oid`, whose rebuild plan digest is `plan`.
    /// Public with `raw` only: the formal preview computes the counts.
    #[must_use]
    pub fn new(
        base: StoreIdentity,
        base_digest: Hash,
        git_oid: &[u8],
        plan: Hash,
        counts: crate::rebuild_authorization::Counts,
        allow_history_only: bool,
        seal_spec_hash: Hash,
    ) -> FormalPlan {
        FormalPlan {
            base,
            base_digest,
            git_oid: git_oid.to_vec(),
            plan,
            counts,
            allow_history_only,
            seal_spec_hash,
        }
    }
    }

    /// The file the plan starts from.
    #[must_use]
    pub fn base(&self) -> StoreIdentity {
        self.base
    }

    /// The three loss counts.
    #[must_use]
    pub fn counts(&self) -> crate::rebuild_authorization::Counts {
        self.counts
    }

    /// Whether pending-history differences are accepted.
    #[must_use]
    pub fn allow_history_only(&self) -> bool {
        self.allow_history_only
    }

    /// The hash of the seal specification checked.
    #[must_use]
    pub fn seal_spec_hash(&self) -> Hash {
        self.seal_spec_hash
    }

    /// The plan bytes (type docs).
    ///
    /// # Errors
    ///
    /// [`Error::Limit`] when a number does not fit in `i64`.
    pub fn preimage(&self) -> Result<Vec<u8>> {
        use crate::ce::{self, Value};
        let int = |n: u64| {
            i64::try_from(n).map_err(|_| Error::Limit {
                what: "formal rebuild plan number",
                max: i64::MAX as u64,
            })
        };
        let value = Value::List(vec![
            Value::Int(FORMAL_PLAN_VERSION),
            Value::Bytes(self.base.store_uuid.to_vec()),
            Value::Int(int(self.base.generation)?),
            Value::Int(int(self.base.txn)?),
            Value::Bytes(self.base_digest.0.to_vec()),
            Value::Bytes(self.git_oid.clone()),
            Value::Bytes(self.plan.0.to_vec()),
            Value::Int(int(self.counts.refs)?),
            Value::Int(int(self.counts.commits)?),
            Value::Int(int(self.counts.versions)?),
            Value::Bool(self.allow_history_only),
            Value::Bytes(self.seal_spec_hash.0.to_vec()),
        ]);
        let body = ce::encode(&value).map_err(|e| Error::invalid(&format!("formal rebuild plan: {e}")))?;
        Ok([DOMAIN_FORMAL_PLAN, &body].concat())
    }

    /// `SHA256` of [`FormalPlan::preimage`].
    ///
    /// # Errors
    ///
    /// As [`FormalPlan::preimage`].
    pub fn hash(&self) -> Result<Hash> {
        Ok(Hash(crate::hash::sha256::sha256(&self.preimage()?)))
    }

    /// What the authorization of this plan must say: tag 2, the store, the
    /// plan hash, the counts, and `allow_history_only` for the role.
    ///
    /// # Errors
    ///
    /// As [`FormalPlan::preimage`].
    pub fn expected(&self) -> Result<crate::rebuild_authorization::Expected> {
        Ok(crate::rebuild_authorization::Expected::rebuild(
            self.base.store_uuid,
            self.hash()?,
            self.counts,
            self.allow_history_only,
        ))
    }
}

/// Why a formal rebuild entry refused (no file was written).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormalRefusal {
    /// The formal entries stay closed until the formal genesis anchor, the
    /// trust floor, and the loss counts are frozen.
    NotYetAvailable,
    /// `_guard.freeze` is in force in the store's gate, or the gate's
    /// freeze state cannot be read.
    Frozen,
    /// `from_tag` without trusted evidence of the prefix: the first formal
    /// version replays the whole chain.
    FromTagUntrusted,
}

impl FormalRefusal {
    /// The command exit: a policy refusal, 4.
    #[must_use]
    pub fn exit_code(self) -> u8 {
        4
    }

    /// Short stable name.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            FormalRefusal::NotYetAvailable => "not-yet-available",
            FormalRefusal::Frozen => "store-frozen",
            FormalRefusal::FromTagUntrusted => "from-tag-untrusted",
        }
    }
}

impl std::fmt::Display for FormalRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FormalRefusal::NotYetAvailable => {
                "the formal rebuild is not available yet: the formal genesis anchor, the trust floor, and the loss counts are not frozen"
            }
            FormalRefusal::Frozen => "the store is frozen (or its freeze state cannot be read); a formal rebuild waits for the unfreeze",
            FormalRefusal::FromTagUntrusted => {
                "a formal rebuild replays the whole chain; from_tag has no trusted evidence of its prefix"
            }
        })
    }
}

/// Why a formal rebuild entry gave no result.
#[derive(Debug)]
pub enum FormalFault {
    /// A refusal ([`FormalRefusal`]).
    Refused(FormalRefusal),
    /// The store did not open read-only.
    Open(OpenSnap),
    /// Reading the store failed, or stores are not written here.
    Store(Error),
}

/// The policy of a formal rebuild before any material is read: `from_tag`
/// is refused, and so is a store whose freeze state is not `Some(false)`
/// ([`frozen_in_force`]).
///
/// # Errors
///
/// [`FormalRefusal::FromTagUntrusted`], then [`FormalRefusal::Frozen`].
pub fn formal_policy(from_tag: bool, frozen: Option<bool>) -> std::result::Result<(), FormalRefusal> {
    if from_tag {
        return Err(FormalRefusal::FromTagUntrusted);
    }
    if frozen != Some(false) {
        return Err(FormalRefusal::Frozen);
    }
    Ok(())
}

/// Whether `_guard.freeze` is in force in the gate tree in force at `r`'s
/// head (the local gate, else the replay state's): the effective rows a
/// step is judged on, never a raw row of the head. `None` when the store
/// has no gate (never replayed).
///
/// # Errors
///
/// Storage errors; [`Error::Corrupt`] for a gate that does not decode.
pub fn frozen_in_force(r: &dyn BackendRead) -> Result<Option<bool>> {
    let Some(gate) = replay::retry_gate(r)? else { return Ok(None) };
    let genesis = r.genesis_anchor().unwrap_or(Hash::ZERO);
    let view = crate::j1_step::GateView::load(r, &gate, &genesis, None)?;
    let row = crate::guard::emergency::effective_freeze(view.controls())?;
    Ok(Some(crate::guard::emergency::is_frozen(row.as_ref())))
}

/// What the formal entries take besides the store and the pinned commit.
#[derive(Clone, Copy, Debug)]
pub struct FormalRequest<'a> {
    /// The revision text resolved to the commit.
    pub source_ref: &'a str,
    /// `from_tag`; refused in the first formal version.
    pub from_tag: Option<&'a str>,
    /// Accept pending-history differences (owner only).
    pub allow_history_only: bool,
    /// The seal material file's bytes (evidence; the trusted set and the
    /// source come from the deployment).
    pub seal_material: &'a [u8],
}

/// Whether the formal entries are open: every
/// formal entry, and the CLI before it reads a file, runs Git, or opens a
/// store, asks this first. In this version they are closed:
/// [`FormalRefusal::FromTagUntrusted`] for `from_tag`, else
/// [`FormalRefusal::NotYetAvailable`]. Nothing is read.
///
/// # Errors
///
/// In this version: [`FormalRefusal`].
pub fn formal_gate(from_tag: bool) -> std::result::Result<(), FormalRefusal> {
    if from_tag {
        return Err(FormalRefusal::FromTagUntrusted);
    }
    Err(FormalRefusal::NotYetAvailable)
}

/// `rebuild preview --formal`: [`formal_gate`] before anything is read;
/// once open, the policy on the store's read-only snapshot (the freeze
/// state of its gate, [`formal_policy`]). Not in an `agent` build.
///
/// # Errors
///
/// In this version: [`FormalFault::Refused`].
#[cfg(feature = "admin")]
pub fn formal_preview_os(at: &storage::StorePath<'_>, git_oid: &str, req: &FormalRequest<'_>) -> std::result::Result<FormalPlan, FormalFault> {
    formal_gate(req.from_tag.is_some()).map_err(FormalFault::Refused)?;
    let _ = (git_oid, req.source_ref, req.allow_history_only, req.seal_material);
    let frozen = {
        let snap = storage::open_os(at).map_err(FormalFault::Open)?;
        frozen_in_force(&snap).map_err(FormalFault::Store)?
    };
    formal_policy(false, frozen).map_err(FormalFault::Refused)?;
    Err(FormalFault::Refused(FormalRefusal::NotYetAvailable))
}

/// `rebuild authorize --formal`: [`formal_gate`]; nothing is read or
/// signed. Not in an `agent` build.
///
/// # Errors
///
/// In this version: [`FormalFault::Refused`].
#[cfg(feature = "admin")]
pub fn formal_authorize_os(
    at: &storage::StorePath<'_>,
    git_oid: &str,
    req: &FormalRequest<'_>,
    plan: &Hash,
) -> std::result::Result<Vec<u8>, FormalFault> {
    formal_gate(req.from_tag.is_some()).map_err(FormalFault::Refused)?;
    let _ = (at, git_oid, plan, req.source_ref, req.allow_history_only, req.seal_material);
    Err(FormalFault::Refused(FormalRefusal::NotYetAvailable))
}

/// `rebuild apply --formal`: off Unix [`FormalFault::Store`]
/// (`unsupported-platform`), then [`formal_gate`], all before the store is
/// opened or locked. Not in an `agent` build.
///
/// # Errors
///
/// In this version: [`FormalFault`].
#[cfg(feature = "admin")]
pub fn formal_apply_os(
    at: &storage::StorePath<'_>,
    git_oid: &str,
    req: &FormalRequest<'_>,
    base: Hash,
    plan: Hash,
    authorization: &[u8],
) -> std::result::Result<RebuildOutcome, FormalFault> {
    if !crate::j1_ci::WRITES_STORES {
        return Err(FormalFault::Store(Error::invalid("unsupported-platform: stores are written on Unix only")));
    }
    formal_gate(req.from_tag.is_some()).map_err(FormalFault::Refused)?;
    let _ = (at, git_oid, base, plan, authorization, req.source_ref, req.allow_history_only, req.seal_material);
    Err(FormalFault::Refused(FormalRefusal::NotYetAvailable))
}

raw_pub! {
/// The rebuild [`Progress`] the steps of one locked formal run stand for:
/// `RewriteRenamed` of the rewrite before the verdict is
/// [`Step::RewroteOld`] from the moment it is recorded (whatever failed
/// after it); `RewriteWritten`, `RewriteDropped`, `RewriteDirSynced`,
/// `RewriteReopened`, and `PendingDiscarded` (a cleanup) set nothing; the
/// swap's steps map one to one, the backup under `backup`, the name it
/// took when it was made (`LockedStore::backup_name`). Public with `raw`
/// only.
#[must_use]
pub fn progress_of(steps: &[crate::storage::log::LockStep], backup: Option<&str>) -> Progress {
    use crate::storage::log::LockStep;
    let mut p = Progress::default();
    for s in steps {
        match s {
            LockStep::RewriteRenamed => p.rewrote_old = true,
            LockStep::Backup => p.backup = Some(backup.unwrap_or_default().to_owned()),
            LockStep::BackupSynced => p.backup_synced = true,
            LockStep::IndexRemoved => p.index_removed = true,
            LockStep::PendingRemoved => p.pending_removed = true,
            LockStep::Renamed => p.renamed = true,
            LockStep::DirSynced => p.dir_synced = true,
            LockStep::HashChecked => p.hash_checked = true,
            LockStep::PendingDiscarded
            | LockStep::RewriteWritten
            | LockStep::RewriteDropped
            | LockStep::RewriteDirSynced
            | LockStep::RewriteReopened => {}
        }
    }
    p
}
}
