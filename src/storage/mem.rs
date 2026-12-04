// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Memory reference backend.
//!
//! Deliberately simple so it can serve as the reference for the other
//! backends: objects keep every version tagged with the transaction that
//! wrote it, every key keeps a list of `(txn, value)`, the commit log is a
//! vector, a snapshot reads the last entry at or before its transaction,
//! and a transaction keeps its writes in an overlay that its own reads look
//! at first. Nothing is persisted; [`Durability`] has no effect and commits
//! never end in [`Error::CommitUncertain`].
//!
//! [`MemStore`] plays the part of the file on disk and [`MemBackend`] the
//! part of one process that opened it. Several handles model several
//! processes: one writer at a time, snapshots isolated from later commits,
//! maintenance refused while another handle is open, and no new handle while
//! a maintenance session holds the exclusive open lock.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{
    Backend, BackendConfig, BackendKind, BackendRead, BackendSnap, BackendTxn, ChangeSize,
    CommitReceipt, DerivedState, Durability, Error, Hash, Head, KeyRange, Kv, LocalChange,
    LocalState, MAX_LOCAL_STATE_LEN, Maintenance, Obj, ObjKind, ObjectWalker, ReadStore, Repr, Result,
    RewritePlan, RewritePurpose, RewriteReport, RewriteState, ScanStep, SpaceBudget, SpaceLimits,
    SpaceReport, StepId, StepKind, StepRecord, StoreIdentity, StoreMeta, TxnDigest, WriteClass,
    check_known, check_kv_read, check_kv_write, check_object, check_pending_rule, check_public_object,
    check_rewrite_plan, check_rewrite_transition, check_step, check_switch, reachable,
    verify_object,
};
use crate::record;

type Bytes = Arc<[u8]>;

#[derive(Clone)]
struct ObjVersion {
    txn: u64,
    kind: ObjKind,
    repr: Repr,
    bytes: Bytes,
}

type KvVersions = Vec<(u64, Option<Bytes>)>;
type KvSpace = BTreeMap<Vec<u8>, KvVersions>;
type Overlay = BTreeMap<Kv, BTreeMap<Vec<u8>, Option<Bytes>>>;

struct State {
    meta: StoreMeta,
    txn: u64,
    head: Head,
    local: Arc<LocalState>,
    local_hash: Hash,
    last_purge: Option<(Hash, (u64, u64))>,
    objects: BTreeMap<Hash, Vec<ObjVersion>>,
    kv: BTreeMap<Kv, KvSpace>,
    log: Vec<StepRecord>,
    writer: bool,
    exclusive: bool,
    handles: usize,
    snapshots: usize,
    used: u64,
}

impl State {
    fn object_at(&self, h: &Hash, txn: u64) -> Option<&ObjVersion> {
        self.objects.get(h)?.iter().rev().find(|v| v.txn <= txn)
    }

    fn kv_at(&self, space: Kv, key: &[u8], txn: u64) -> Option<Bytes> {
        let versions = self.kv.get(&space)?.get(key)?;
        versions.iter().rev().find(|(t, _)| *t <= txn)?.1.clone()
    }

    fn kv_range_at(&self, space: Kv, range: &KeyRange<'_>, txn: u64) -> BTreeMap<Vec<u8>, Bytes> {
        let mut out = BTreeMap::new();
        if let Some(map) = self.kv.get(&space) {
            for (k, versions) in map.range::<[u8], _>(range.bounds()) {
                if let Some((_, Some(v))) = versions.iter().rev().find(|(t, _)| *t <= txn) {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        out
    }

    fn log_from(&self, from: StepId, txn: u64) -> Vec<StepRecord> {
        let start = self.log.partition_point(|r| r.id < from);
        self.log
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|r| r.id.txn <= txn)
            .copied()
            .collect()
    }

    fn identity(&self) -> StoreIdentity {
        StoreIdentity {
            store_uuid: self.meta.store_uuid,
            generation: self.meta.generation,
            txn: self.txn,
        }
    }
}

struct Shared {
    cfg: BackendConfig,
    state: Mutex<State>,
    /// This store, unique in the process ([`super::ViewOrigin::open`]).
    open: u64,
    /// The commits made on it ([`super::ViewOrigin::committed_by`]).
    committed: super::Committed,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn checked(&self, h: &Hash, v: &ObjVersion) -> Result<Obj<'static>> {
        verify_object(&*self.cfg.hasher, h, v.kind, v.repr, &v.bytes)?;
        Ok(Obj {
            repr: v.repr,
            kind: v.kind,
            bytes: Cow::Owned(v.bytes.to_vec()),
        })
    }

    fn limits(&self, local: &LocalState) -> SpaceLimits {
        local.limits.unwrap_or(self.cfg.limits)
    }

    fn snap(self: &Arc<Self>) -> MemSnap {
        let mut st = self.lock();
        st.snapshots += 1;
        MemSnap {
            shared: self.clone(),
            txn: st.txn,
            head: st.head,
            local: st.local.clone(),
            local_hash: st.local_hash,
        }
    }

    /// Starts a transaction. The caller holds or takes the writer lock.
    fn start<'a>(self: &Arc<Self>, class: WriteClass, budget: SpaceBudget, maintenance: bool) -> Result<MemTxn<'a>> {
        let mut st = self.lock();
        if !maintenance && st.writer {
            return Err(Error::Locked);
        }
        // Generation check: memory has no per-handle caches, so the shared
        // state is always the current file.
        self.limits(&st.local).admit(st.used, 0, 0, class, budget)?;
        st.writer = true;
        Ok(MemTxn {
            shared: self.clone(),
            _borrow: PhantomData,
            identity: st.identity(),
            head: st.head,
            local: (*st.local).clone(),
            base_local_hash: st.local_hash,
            local_dirty: false,
            objects: BTreeMap::new(),
            kv: BTreeMap::new(),
            steps: Vec::new(),
            budget,
            spent: 0,
            used: st.used,
            open: true,
            maintenance,
            serial: super::next_origin(),
        })
    }
}

fn run_scan(entries: BTreeMap<Vec<u8>, Bytes>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) {
    for (k, v) in &entries {
        if f(k, v) == ScanStep::Stop {
            break;
        }
    }
}

fn run_log(records: &[StepRecord], f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> bool {
    for r in records {
        if f(r) == ScanStep::Stop {
            return false;
        }
    }
    true
}

/// The in-memory "file" several [`MemBackend`] handles can open.
#[derive(Clone)]
pub struct MemStore {
    shared: Arc<Shared>,
}

impl MemStore {
    /// Creates an empty store. Its head is [`Head::EMPTY`], its commit log
    /// is empty, and its local state object is already stored.
    pub fn new(cfg: BackendConfig) -> Result<MemStore> {
        cfg.validate()?;
        let local = LocalState::default();
        let bytes: Bytes = local.encode().into();
        let local_hash = cfg.hasher.full(ObjKind::LOCAL_STATE, &bytes)?;
        let mut objects = BTreeMap::new();
        objects.insert(
            local_hash,
            vec![ObjVersion {
                txn: 0,
                kind: ObjKind::LOCAL_STATE,
                repr: Repr::Full,
                bytes: bytes.clone(),
            }],
        );
        let state = State {
            meta: StoreMeta {
                store_uuid: cfg.store_uuid,
                generation: 0,
                genesis_anchor: cfg.genesis_anchor,
                kind: BackendKind::Mem,
                format: (2, 0),
            },
            txn: 0,
            head: Head::EMPTY,
            local: Arc::new(local),
            local_hash,
            last_purge: None,
            objects,
            kv: BTreeMap::new(),
            log: Vec::new(),
            writer: false,
            exclusive: false,
            handles: 0,
            snapshots: 0,
            used: bytes.len() as u64,
        };
        Ok(MemStore {
            shared: Arc::new(Shared {
                cfg,
                state: Mutex::new(state),
                open: super::next_origin(),
                committed: super::Committed::default(),
            }),
        })
    }

    /// Opens a handle, as one process opening the file. [`Error::Busy`]
    /// while a maintenance session holds the exclusive open lock.
    pub fn open(&self) -> Result<MemBackend> {
        let mut st = self.shared.lock();
        if st.exclusive {
            return Err(Error::Busy {
                what: "store is being rewritten",
            });
        }
        st.handles += 1;
        Ok(MemBackend {
            shared: self.shared.clone(),
        })
    }

    /// Whether `needle` appears anywhere in stored object bytes or key-value
    /// data, including versions no snapshot can see any more. Purge tests
    /// use it to show that a rewrite removed the original bytes.
    #[must_use]
    pub fn raw_contains(&self, needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        let hit = |b: &[u8]| b.windows(needle.len()).any(|w| w == needle);
        let st = self.shared.lock();
        st.objects.values().flatten().any(|v| hit(&v.bytes))
            || st
                .kv
                .values()
                .flat_map(|m| m.iter())
                .any(|(k, vs)| hit(k) || vs.iter().any(|(_, v)| v.as_deref().is_some_and(hit)))
    }

    /// Test hook: replaces the stored bytes of every version of `h`, as a
    /// damaged file would hold them. `false` when the store has no `h`.
    #[doc(hidden)]
    pub fn damage_object(&self, h: &Hash, bytes: &[u8]) -> bool {
        let mut st = self.shared.lock();
        let Some(versions) = st.objects.get_mut(h) else {
            return false;
        };
        for v in versions {
            v.bytes = bytes.into();
        }
        true
    }
}

/// One handle on a [`MemStore`].
pub struct MemBackend {
    shared: Arc<Shared>,
}

impl MemBackend {
    /// Creates a store and opens one handle on it.
    pub fn new(cfg: BackendConfig) -> Result<MemBackend> {
        MemStore::new(cfg)?.open()
    }

    /// The store this handle belongs to.
    #[must_use]
    pub fn store(&self) -> MemStore {
        MemStore {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for MemBackend {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.handles = st.handles.saturating_sub(1);
    }
}

impl ReadStore for MemBackend {
    fn meta(&self) -> StoreMeta {
        self.shared.lock().meta
    }

    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        Ok(Box::new(self.shared.snap()))
    }

    fn space(&self) -> Result<SpaceReport> {
        let st = self.shared.lock();
        Ok(self.shared.limits(&st.local).report(st.used, 0))
    }

    fn estimate(&self, change: &ChangeSize) -> Result<SpaceBudget> {
        let local = if change.local_changes {
            MAX_LOCAL_STATE_LEN as u64
        } else {
            0
        };
        let total = change
            .object_bytes
            .saturating_add(change.kv_bytes)
            .saturating_add(local);
        Ok(SpaceBudget {
            write_bytes: total,
            growth_bytes: total,
            rewrite_bytes: self.shared.lock().used,
            emergency: false,
        })
    }

    fn configured_limits(&self) -> SpaceLimits {
        self.shared.cfg.limits
    }
}

impl Backend for MemBackend {
    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>> {
        Ok(Box::new(self.shared.start(class, budget, false)?))
    }

    fn maintain(&mut self) -> Result<Box<dyn Maintenance + '_>> {
        let mut st = self.shared.lock();
        if st.handles > 1 || st.snapshots > 0 {
            return Err(Error::Busy {
                what: "open by another process",
            });
        }
        if st.writer {
            return Err(Error::Locked);
        }
        st.writer = true;
        st.exclusive = true;
        Ok(Box::new(MemMaint {
            shared: self.shared.clone(),
            _borrow: PhantomData,
        }))
    }
}

struct MemMaint<'a> {
    shared: Arc<Shared>,
    _borrow: PhantomData<&'a mut MemBackend>,
}

impl Drop for MemMaint<'_> {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.writer = false;
        st.exclusive = false;
    }
}

impl Maintenance for MemMaint<'_> {
    fn snapshot(&self) -> Result<Box<dyn BackendSnap + '_>> {
        Ok(Box::new(self.shared.snap()))
    }

    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> Result<Box<dyn BackendTxn + '_>> {
        Ok(Box::new(self.shared.start(class, budget, true)?))
    }

    fn rewrite(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker) -> Result<RewriteReport> {
        self.rewrite_gated(plan, walker, None)
    }

    fn rewrite_bound(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker, gate: &mut super::BoundGate<'_>) -> Result<RewriteReport> {
        self.rewrite_gated(plan, walker, Some(&mut || gate.check()))
    }

    fn rewrite_kept_candidate(&self) -> bool {
        false
    }

    fn last_recovered(&self) -> Option<super::log::Recovered> {
        None
    }
}

impl MemMaint<'_> {
    fn rewrite_gated(&mut self, plan: &RewritePlan, walker: &dyn ObjectWalker, gate: Option<&mut dyn FnMut() -> Result<()>>) -> Result<RewriteReport> {
        let snap = self.shared.snap();
        let closure = reachable(&snap, walker)?;
        // A Git-bound purge is renamed only behind its Git check.
        let bound = matches!(plan.purpose, RewritePurpose::Purge { .. }) && super::purge_bound(&snap, false)?;
        drop(snap);
        let mut st = self.shared.lock();
        let identity = st.identity();
        let (head, local, local_hash) = (st.head, st.local.clone(), st.local_hash);
        check_rewrite_plan(plan, &identity, &head, &local, &local_hash, &closure)?;
        if matches!(plan.purpose, RewritePurpose::Purge { .. }) {
            super::check_mark_table(&self.shared.cfg, &local, st.last_purge)?;
        }
        if bound {
            match gate {
                Some(gate) => gate()?,
                None => return Err(super::git_resume_required()),
            }
        }
        let txn = st.txn;
        let before_count = st.objects.len() as u64;
        let bytes_before = st.used;
        let mut objects = BTreeMap::new();
        let mut used = 0u64;
        for h in closure.iter().chain([&local_hash]) {
            if let Some(v) = st.object_at(h, txn) {
                used += v.bytes.len() as u64;
                objects.insert(*h, vec![v.clone()]);
            }
        }
        if let RewritePurpose::Purge { purge_id } = plan.purpose {
            // The new file starts with the purge finished, and names it.
            let mut cleared = (*local).clone();
            cleared.rewrite = RewriteState::None;
            super::log::mark_purge_done(&mut cleared, &purge_id, identity.generation, txn);
            let bytes: Bytes = cleared.encode().into();
            let h = self.shared.cfg.hasher.full(ObjKind::LOCAL_STATE, &bytes)?;
            objects.remove(&local_hash);
            used = used.saturating_sub(local_hash_len(&st, &local_hash, txn)) + bytes.len() as u64;
            let new_txn = txn + 1;
            objects.insert(
                h,
                vec![ObjVersion {
                    txn: new_txn,
                    kind: ObjKind::LOCAL_STATE,
                    repr: Repr::Full,
                    bytes,
                }],
            );
            let published = Head { txn: new_txn, ..head };
            st.local = Arc::new(cleared);
            st.last_purge = Some((purge_id, (identity.generation, txn)));
            st.local_hash = h;
            st.txn = new_txn;
            st.head = published;
            st.log.push(StepRecord {
                id: StepId {
                    txn: new_txn,
                    index: 0,
                },
                kind: StepKind::Publish,
                head: published,
                local_hash: h,
                digest: TxnDigest::new(new_txn).finish(&published, &h),
            });
        }
        let mut kv = BTreeMap::new();
        for (space, map) in &st.kv {
            let mut out = KvSpace::new();
            for (k, versions) in map {
                if let Some((t, Some(v))) = versions.last() {
                    used += (k.len() + v.len()) as u64;
                    out.insert(k.clone(), vec![(*t, Some(v.clone()))]);
                }
            }
            if !out.is_empty() {
                kv.insert(*space, out);
            }
        }
        let kept = objects.len() as u64;
        st.objects = objects;
        st.kv = kv;
        st.used = used;
        st.meta.generation += 1;
        let generation = st.meta.generation;
        let published_head = st.head;
        drop(st);
        if let Some(builder) = self.shared.cfg.derived.clone() {
            self.rebuild_derived(&*builder)?;
        }
        let bytes_after = self.shared.lock().used;
        Ok(RewriteReport {
            generation,
            objects_kept: kept,
            objects_dropped: before_count.saturating_sub(kept),
            bytes_before,
            bytes_after,
            head: published_head,
        })
    }
}

fn local_hash_len(st: &State, h: &Hash, txn: u64) -> u64 {
    st.object_at(h, txn).map_or(0, |v| v.bytes.len() as u64)
}

impl MemMaint<'_> {
    /// Replaces every derived table with what `builder` emits.
    fn rebuild_derived(&self, builder: &dyn super::DerivedBuilder) -> Result<()> {
        let mut fresh: BTreeMap<Kv, KvSpace> = BTreeMap::new();
        let snap = self.shared.snap();
        let txn = snap.txn;
        builder.rebuild(&snap, &mut |space, k, v| {
            check_kv_write(space, k, Some(v), &self.shared.cfg.upper)?;
            fresh
                .entry(space)
                .or_default()
                .insert(k.to_vec(), vec![(txn, Some(v.into()))]);
            Ok(())
        })?;
        drop(snap);
        let mut st = self.shared.lock();
        let old: u64 = st
            .kv
            .values()
            .flat_map(|m| m.iter())
            .filter_map(|(k, vs)| vs.last().and_then(|(_, v)| v.as_ref()).map(|v| (k.len() + v.len()) as u64))
            .sum();
        let new: u64 = fresh
            .values()
            .flat_map(|m| m.iter())
            .filter_map(|(k, vs)| vs.last().and_then(|(_, v)| v.as_ref()).map(|v| (k.len() + v.len()) as u64))
            .sum();
        st.used = st.used.saturating_sub(old).saturating_add(new);
        st.kv = fresh;
        Ok(())
    }
}

struct MemSnap {
    shared: Arc<Shared>,
    txn: u64,
    head: Head,
    local: Arc<LocalState>,
    local_hash: Hash,
}

impl Drop for MemSnap {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        st.snapshots = st.snapshots.saturating_sub(1);
    }
}

impl BackendRead for MemSnap {
    fn head(&self) -> Head {
        self.head
    }

    fn local(&self) -> &LocalState {
        &self.local
    }

    fn local_hash(&self) -> Result<Hash> {
        Ok(self.local_hash)
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        let found = self.shared.lock().object_at(h, self.txn).cloned();
        found.map(|v| self.shared.checked(h, &v)).transpose()
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        Ok(self.shared.lock().kv_at(space, key, self.txn).map(|v| v.to_vec()))
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        range.validate()?;
        let entries = self.shared.lock().kv_range_at(space, &range, self.txn);
        run_scan(entries, f);
        Ok(())
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        let records = self.shared.lock().log_from(from, self.txn);
        run_log(&records, f);
        Ok(())
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.shared.cfg.genesis_anchor)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        Some(self.shared.cfg.store_uuid)
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        let generation = self.shared.lock().meta.generation;
        Some(super::ViewOrigin {
            open: self.shared.open,
            txn: None,
            committed_by: self.shared.committed.by((generation, self.txn)),
        })
    }
}

impl BackendSnap for MemSnap {}

struct MemTxn<'a> {
    shared: Arc<Shared>,
    _borrow: PhantomData<&'a mut ()>,
    identity: StoreIdentity,
    head: Head,
    local: LocalState,
    base_local_hash: Hash,
    local_dirty: bool,
    objects: BTreeMap<Hash, ObjVersion>,
    kv: Overlay,
    steps: Vec<(StepKind, Head)>,
    budget: SpaceBudget,
    spent: u64,
    used: u64,
    open: bool,
    maintenance: bool,
    /// This transaction ([`super::ViewOrigin::txn`]).
    serial: u64,
}

fn view_in(objects: &BTreeMap<Hash, ObjVersion>, shared: &Shared, base_txn: u64, h: &Hash) -> Option<ObjVersion> {
    if let Some(v) = objects.get(h) {
        return Some(v.clone());
    }
    shared.lock().object_at(h, base_txn).cloned()
}

impl MemTxn<'_> {
    fn base_txn(&self) -> u64 {
        self.identity.txn
    }

    fn view(&self, h: &Hash) -> Option<ObjVersion> {
        view_in(&self.objects, &self.shared, self.base_txn(), h)
    }

    fn view_obj(&self, h: &Hash) -> Result<Option<Obj<'static>>> {
        // An object this transaction put was hashed or checked then; the
        // precomputed-hash fast path does not check it again.
        if !record::speed_off('E')
            && let Some(v) = self.objects.get(h)
        {
            return Ok(Some(Obj {
                repr: v.repr,
                kind: v.kind,
                bytes: Cow::Owned(v.bytes.to_vec()),
            }));
        }
        self.view(h).map(|v| self.shared.checked(h, &v)).transpose()
    }

    /// Puts a full object under its hash `h`; an existing hash is left as
    /// is.
    fn put_full(&mut self, kind: ObjKind, bytes: &[u8], h: Hash) -> Result<Hash> {
        if let Some(v) = self.view(&h) {
            if v.kind != kind {
                return Err(Error::invalid("hash already names an object of another kind"));
            }
            return Ok(h);
        }
        self.charge(bytes.len())?;
        self.objects.insert(
            h,
            ObjVersion {
                txn: 0,
                kind,
                repr: Repr::Full,
                bytes: bytes.into(),
            },
        );
        Ok(h)
    }

    fn charge(&mut self, n: usize) -> Result<()> {
        let total = self.spent.saturating_add(n as u64);
        if total > self.budget.write_bytes {
            return Err(Error::Limit {
                what: "space budget",
                max: self.budget.write_bytes,
            });
        }
        self.spent = total;
        Ok(())
    }

    fn apply_local(&mut self, change: LocalChange) -> Result<()> {
        let (objects, shared, base) = (&self.objects, &self.shared, self.identity.txn);
        let lookup = |h: &Hash| view_in(objects, shared, base, h).map(|v| v.kind);
        self.local.apply(change, &lookup, &shared.cfg.upper)?;
        self.local_dirty = true;
        Ok(())
    }

    fn decoder(&self) -> Option<&dyn super::CommitDecoder> {
        self.shared.cfg.commits.as_deref()
    }
}

impl Drop for MemTxn<'_> {
    fn drop(&mut self) {
        if self.open && !self.maintenance {
            self.shared.lock().writer = false;
        }
    }
}

impl BackendRead for MemTxn<'_> {
    fn head(&self) -> Head {
        self.head
    }

    fn local(&self) -> &LocalState {
        &self.local
    }

    fn local_hash(&self) -> Result<Hash> {
        if self.local_dirty {
            self.shared.cfg.hasher.full(ObjKind::LOCAL_STATE, &self.local.encode())
        } else {
            Ok(self.base_local_hash)
        }
    }

    fn object(&self, h: &Hash) -> Result<Option<Obj<'_>>> {
        self.view_obj(h)
    }

    fn kv_get(&self, space: Kv, key: &[u8]) -> Result<Option<Vec<u8>>> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        if let Some(v) = self.kv.get(&space).and_then(|m| m.get(key)) {
            return Ok(v.as_ref().map(|b| b.to_vec()));
        }
        Ok(self.shared.lock().kv_at(space, key, self.base_txn()).map(|v| v.to_vec()))
    }

    fn kv_scan(&self, space: Kv, range: KeyRange<'_>, f: &mut dyn FnMut(&[u8], &[u8]) -> ScanStep) -> Result<()> {
        check_kv_read(space, &self.shared.cfg.upper)?;
        range.validate()?;
        let mut entries = self.shared.lock().kv_range_at(space, &range, self.base_txn());
        if let Some(over) = self.kv.get(&space) {
            for (k, v) in over.range::<[u8], _>(range.bounds()) {
                match v {
                    Some(v) => entries.insert(k.clone(), v.clone()),
                    None => entries.remove(k),
                };
            }
        }
        run_scan(entries, f);
        Ok(())
    }

    fn log_scan(&self, from: StepId, f: &mut dyn FnMut(&StepRecord) -> ScanStep) -> Result<()> {
        let base = self.shared.lock().log_from(from, self.base_txn());
        if !run_log(&base, f) {
            return Ok(());
        }
        let local_hash = self.local_hash()?;
        let txn = self.base_txn() + 1;
        let pending: Vec<StepRecord> = self
            .steps
            .iter()
            .enumerate()
            .map(|(i, (kind, head))| StepRecord {
                id: StepId {
                    txn,
                    index: u32::try_from(i).unwrap_or(u32::MAX),
                },
                kind: *kind,
                head: *head,
                local_hash,
                digest: Hash::ZERO,
            })
            .filter(|r| r.id >= from)
            .collect();
        run_log(&pending, f);
        Ok(())
    }

    fn genesis_anchor(&self) -> Option<Hash> {
        Some(self.shared.cfg.genesis_anchor)
    }

    fn store_uuid(&self) -> Option<[u8; 16]> {
        Some(self.shared.cfg.store_uuid)
    }

    fn origin(&self) -> Option<super::ViewOrigin> {
        Some(super::ViewOrigin {
            open: self.shared.open,
            txn: Some(self.serial),
            committed_by: self.shared.committed.by((self.identity.generation, self.identity.txn)),
        })
    }
}

impl BackendTxn for MemTxn<'_> {
    fn put_object(&mut self, kind: ObjKind, bytes: &[u8]) -> Result<Hash> {
        check_public_object(kind, Repr::Full, bytes.len())?;
        let h = self.shared.cfg.hasher.full(kind, bytes)?;
        self.put_full(kind, bytes, h)
    }

    fn put_known(&mut self, kind: ObjKind, bytes: &[u8], hash: &Hash) -> Result<Hash> {
        check_public_object(kind, Repr::Full, bytes.len())?;
        check_known(&*self.shared.cfg.hasher, kind, bytes, hash)?;
        self.put_full(kind, bytes, *hash)
    }

    fn put_masked(&mut self, kind: ObjKind, masked: &[u8], expected: &Hash) -> Result<()> {
        check_public_object(kind, Repr::Masked, masked.len())?;
        if self.shared.cfg.hasher.masked(kind, masked)? != *expected {
            return Err(Error::invalid("masked form does not hash to the expected hash"));
        }
        if let Some(v) = self.view(expected) {
            if v.kind != kind {
                return Err(Error::invalid("hash already names an object of another kind"));
            }
            return match v.repr {
                Repr::Masked if *v.bytes == *masked => Ok(()),
                Repr::Masked => Err(Error::invalid("object is already masked")),
                Repr::Full => Err(Error::invalid("object is stored in full; use mask_object")),
            };
        }
        self.charge(masked.len())?;
        self.objects.insert(
            *expected,
            ObjVersion {
                txn: 0,
                kind,
                repr: Repr::Masked,
                bytes: masked.into(),
            },
        );
        Ok(())
    }

    fn mask_object(&mut self, h: &Hash, masked: &[u8]) -> Result<()> {
        let v = self.view(h).ok_or(Error::NotFound)?;
        if v.repr == Repr::Masked {
            if *v.bytes == *masked {
                return Ok(());
            }
            return Err(Error::invalid("object is already masked"));
        }
        check_object(v.kind, Repr::Masked, masked.len())?;
        if self.shared.cfg.hasher.masked(v.kind, masked)? != *h {
            return Err(Error::invalid("masked form does not hash to the object"));
        }
        self.charge(masked.len())?;
        self.objects.insert(
            *h,
            ObjVersion {
                txn: 0,
                kind: v.kind,
                repr: Repr::Masked,
                bytes: masked.into(),
            },
        );
        Ok(())
    }

    fn masked(&self) -> Vec<Hash> {
        self.objects
            .iter()
            .filter(|(_, v)| v.repr == Repr::Masked)
            .map(|(h, _)| *h)
            .collect()
    }

    fn kv_put(&mut self, space: Kv, key: &[u8], val: &[u8]) -> Result<()> {
        check_kv_write(space, key, Some(val), &self.shared.cfg.upper)?;
        self.charge(key.len() + val.len())?;
        self.kv.entry(space).or_default().insert(key.to_vec(), Some(val.into()));
        Ok(())
    }

    fn kv_del(&mut self, space: Kv, key: &[u8]) -> Result<()> {
        check_kv_write(space, key, None, &self.shared.cfg.upper)?;
        if self.kv_get(space, key)?.is_none() {
            return Ok(());
        }
        self.charge(key.len())?;
        self.kv.entry(space).or_default().insert(key.to_vec(), None);
        Ok(())
    }

    fn set_local(&mut self, change: LocalChange) -> Result<()> {
        if let LocalChange::SetRewrite(to) = &change {
            if !self.maintenance {
                return Err(Error::invalid("only a maintenance session changes the rewrite state"));
            }
            check_rewrite_transition(&self.local.rewrite, to, &self.identity)?;
        }
        check_pending_rule(self.shared.cfg.pending.as_deref(), &change, self.local.pending.as_ref(), &|h| self.view_obj(h))?;
        self.apply_local(change)
    }

    fn file_bytes(&self) -> u64 {
        self.used
    }

    fn projected_file_bytes(&self) -> u64 {
        self.used.saturating_add(self.spent).saturating_add(MAX_LOCAL_STATE_LEN as u64)
    }

    fn commit_file_bytes(&self) -> Result<u64> {
        let local = if self.local_dirty { self.local.encode().len() as u64 } else { 0 };
        Ok(self.used + self.spent + local)
    }

    fn commit_file_bytes_with(&self, limits: SpaceLimits) -> Result<u64> {
        let mut local = self.local.clone();
        let dirty = self.local_dirty || local.limits != Some(limits);
        local.limits = Some(limits);
        let n = if dirty { local.encode().len() as u64 } else { 0 };
        Ok(self.used + self.spent + n)
    }

    fn space_limits(&self) -> SpaceLimits {
        self.shared.limits(&self.local)
    }

    fn step(&mut self, head: Head) -> Result<()> {
        let obj = self.view_obj(&head.commit)?;
        check_step(&self.head, &head, obj.as_ref(), self.decoder())?;
        self.head = Head {
            txn: self.base_txn() + 1,
            ..head
        };
        self.steps.push((StepKind::Extend, self.head));
        Ok(())
    }

    fn switch_head(&mut self, head: Head, archive: Option<&str>) -> Result<()> {
        let obj = self.view_obj(&head.commit)?;
        check_switch(&head, obj.as_ref(), self.decoder(), archive)?;
        if let Some(name) = archive
            && self.head.commit != Hash::ZERO
        {
            self.apply_local(LocalChange::SetRef {
                name: name.to_owned(),
                target: self.head.commit,
            })?;
        }
        self.head = Head {
            txn: self.base_txn() + 1,
            ..head
        };
        self.steps.push((StepKind::Switch, self.head));
        Ok(())
    }

    fn commit(mut self: Box<Self>, head: Head, _d: Durability) -> Result<CommitReceipt> {
        if !head.same_commit(&self.head) {
            self.step(head)?;
        }
        let local_obj = if self.local_dirty {
            let bytes: Bytes = self.local.encode().into();
            let h = self.shared.cfg.hasher.full(ObjKind::LOCAL_STATE, &bytes)?;
            self.charge(bytes.len())?;
            Some((h, bytes))
        } else {
            None
        };
        let local_hash = local_obj.as_ref().map_or(self.base_local_hash, |(h, _)| *h);
        let objects = std::mem::take(&mut self.objects);
        let kv = std::mem::take(&mut self.kv);
        let local = std::mem::take(&mut self.local);
        let steps = std::mem::take(&mut self.steps);
        let shared = self.shared.clone();
        let mut st = shared.lock();
        let txn = st.txn + 1;
        let published = Head { txn, ..self.head };
        let mut d = TxnDigest::new(txn);
        for (h, v) in &objects {
            d.object(h, v.kind, v.repr);
        }
        for (space, map) in &kv {
            for (k, v) in map {
                d.kv(*space, k, v.as_deref());
            }
        }
        for (kind, h) in &steps {
            d.step(*kind, h);
        }
        let digest = d.finish(&published, &local_hash);
        for (h, v) in objects {
            st.objects.entry(h).or_default().push(ObjVersion { txn, ..v });
        }
        if let Some((h, bytes)) = local_obj {
            let versions = st.objects.entry(h).or_default();
            if versions.is_empty() {
                versions.push(ObjVersion {
                    txn,
                    kind: ObjKind::LOCAL_STATE,
                    repr: Repr::Full,
                    bytes,
                });
            }
            st.local = Arc::new(local);
            st.local_hash = h;
        }
        for (space, map) in kv {
            let target = st.kv.entry(space).or_default();
            for (k, v) in map {
                target.entry(k).or_default().push((txn, v));
            }
        }
        let mut index = 0u32;
        for (kind, h) in steps {
            st.log.push(StepRecord {
                id: StepId { txn, index },
                kind,
                head: h,
                local_hash,
                digest,
            });
            index += 1;
        }
        st.log.push(StepRecord {
            id: StepId { txn, index },
            kind: StepKind::Publish,
            head: published,
            local_hash,
            digest,
        });
        st.head = published;
        st.txn = txn;
        st.used += self.spent;
        shared.committed.note((st.meta.generation, txn), self.serial);
        if !self.maintenance {
            st.writer = false;
        }
        self.open = false;
        Ok(CommitReceipt {
            txn,
            head: published,
            derived: DerivedState::Current,
            digest,
        })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::ce::Value;
    use crate::record::{Field, Limits, Record};
    use crate::storage::log::LogBackend;
    use crate::storage::vfs::MemVfs;

    fn record_bytes() -> (Vec<u8>, Hash) {
        let r = Record {
            table: "note".to_owned(),
            id: "x".to_owned(),
            fields: vec![Field {
                name: "text".to_owned(),
                nonce: Default::default(),
                value: Value::Str("a".to_owned()),
            }],
        };
        r.encode_with(&Limits::default()).expect("encode")
    }

    fn known(b: &mut dyn Backend, name: &str) {
        let (bytes, h) = record_bytes();
        let wrong = Hash([9; 32]);
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("txn");
        let r = txn.put_known(ObjKind::RECORD, &bytes, &wrong);
        assert!(matches!(r, Err(Error::Corrupt { .. })), "{name}: a wrong hash in a test build: {r:?}");
        assert!(txn.object(&wrong).expect("read").is_none(), "{name}: nothing stored");
        for kind in [ObjKind::BLOB, ObjKind::PENDING, ObjKind::LOCAL_STATE] {
            let r = txn.put_known(kind, b"x", &wrong);
            assert!(matches!(r, Err(Error::Invalid { .. })), "{name}: kind {kind:?}: {r:?}");
        }
        assert_eq!(txn.put_known(ObjKind::RECORD, &bytes, &h).expect("known"), h, "{name}");
        assert_eq!(txn.put_object(ObjKind::RECORD, &bytes).expect("again"), h, "{name}");
        assert_eq!(txn.object(&h).expect("read").map(|o| o.bytes.into_owned()), Some(bytes.clone()), "{name}");
        assert!(txn.put_known(ObjKind::NODE, &bytes, &h).is_err(), "{name}: another kind");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        let s = b.snapshot().expect("snapshot");
        assert_eq!(s.object(&h).expect("read").map(|o| o.bytes.into_owned()), Some(bytes), "{name}: committed");
    }

    #[test]
    fn put_known_hashes_again_in_test_builds_and_takes_three_kinds() {
        let cfg = || crate::replay::engine_config([3; 16], Hash::ZERO);
        known(&mut MemBackend::new(cfg()).expect("mem"), "mem");
        known(&mut LogBackend::create(MemVfs::new(), Path::new("/k"), "k", cfg()).expect("log"), "log");
    }
}
