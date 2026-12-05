// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! J1 replay step: first stamps and effective control rows. `load_git` runs
//! [`run_step`] on every replayed step; under E8's step rule
//! (`replay::StepRule::e8`, `guard::gate::E8Step`) a control candidate is
//! released only for a key the step itself changed and only when E8's
//! judgement of that step passes.
//!
//! # One step
//!
//! 1. [`GateView::load`] reads the step-before view from the `gate` tree of
//!    the previous state: the effective anchor chain (`0x01`) and the
//!    effective control rows (`0x02`). Its trust view judges every stamp of
//!    the step; [`GateView::step_view`] is what E8 judges the step on. A key
//!    added or a rule loosened in this step is in neither.
//! 2. [`run_step`] stamps each object that arrives in full for the first
//!    time (`0x03`): `confirm`, `purge`, `void`, `retract` claims; grants;
//!    adoptions and reverts (E8's verdict through [`StepPolicy`]); snapshot
//!    and carry seals. A masked or held version takes no stamp: the full
//!    version is stamped when it comes, with the view before that step. A
//!    stamp is written once; a later signature, a late batch seal, or a key
//!    added later never judges it again. The one change allowed after is
//!    the carry field, filled once by the first owner Carry seal that counts
//!    in its own step and names the object
//!    ([`CarryStanding::of_stamp`] of the stored stamp, never a new verdict).
//! 3. Control rows: a raw control row that differs from the effective one
//!    takes effect only when [`StepPolicy::release`] says so (no open item
//!    points at it). Without a policy nothing takes effect and a step that
//!    changes a control row opens `GuardUnconfirmed` (17) for its event:
//!    two-step self approval stays blocked.
//! 4. [`StepEvidence`] holds what the step judged. The masking decision
//!    ([`StepEvidence::purge_facts`], a [`crate::replay::PurgeFacts`]) and the
//!    adoption policy ([`StepEvidence::adopt_policy`], a
//!    [`crate::replay::AdoptPolicy`]) read the same value. [`mask_target`] masks a
//!    version only when it is a record of the target's own table and id.
//! 5. [`StepOutcome::edits`] go into the tree with [`GateEdits::write`],
//!    and [`stage`] stores them with the state object; the caller sets the
//!    pending set and the replay cursor through the replay's own writer in
//!    the same transaction. Diagnostics stay in the outcome, outside the
//!    tree.
//!
//! # Two views
//!
//! The effective view ([`effective_trust`]: the gate's anchor and effective
//! `_actors` rows; a masked row counts for no one) judges whether a step
//! passed. The raw view ([`raw_trust`]: a snapshot's own `_actors` and
//! anchor file, as grading reads them) is for grading and offline
//! recomputation. They differ exactly while a control change is retained.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{
    AnchorStatement, Batch, CarryObject, CarryStanding, GateStamp, Judge, OpenHold, Reason, RetractFact, Scope, Seal,
    SignedClaim, Table, TrustView, VerifiedSeal, carry_targets, grant_verdict, seal_stamp,
};
use crate::grade::{self, AnchorInput, Body, Snap};
use crate::guard::gate::StepView;
use crate::guard::{ACTORS_TABLE, GATED_TABLES, Key, Row, Snapshot, Version, release_controls};
use crate::hashing::{StoreNodes, write_made_nodes};
use crate::j1_state::{AnchorLeaf, Carry, GateKey, GrantUsage, HoldLeaf, J1State, KEY_ANCHOR, KEY_CONTROL, ObjectCode, Stamp, WindowEvent};
use crate::prolly;
use crate::record::{self, Masked, Record};
use crate::replay::{AdoptPolicy, Pending, PurgeFacts};
use crate::storage::{BackendRead, BackendTxn, ObjKind, Repr};
use crate::systables::{self, Adopt, Revert, SignedGrant, SystemRecord};

/// Reason of a first stamp taken when the step-before trust view cannot be
/// built (no anchor, or an effective `_actors` row does not read): nothing
/// counts then, and the stamp is still taken at its first appearance.
pub const TRUST_UNAVAILABLE: &str = "trust-unavailable";
/// Reason of an adoption or revert stamped without E8's policy.
pub const NO_POLICY: &str = "no-policy";
/// Reason of an adoption or revert stamped under E8's step rule while E8
/// has no confirmation material for it (an adoption case is not carried
/// by replay yet): it does not count (fail closed). A stamp reason
/// is a code of `a-z` words (`^[a-z]+(-[a-z]+)*$`), so it holds no digit:
/// the earlier `e8-undecided` could not be stored.
pub const E8_UNDECIDED: &str = "rule-undecided";
/// Pending kind `GuardUnconfirmed`.
pub const GUARD_UNCONFIRMED: u8 = 17;
/// Claim kinds that take a stamp.
pub const STAMPED_KINDS: [&str; 4] = ["confirm", "purge", "void", "retract"];

/// Reason codes a stored stamp may hold besides the claim reasons.
const OTHER_CODES: [&str; 7] =
    ["grant-unsigned", "grant-bad-signature", "grant-role", "bad-scope", TRUST_UNAVAILABLE, NO_POLICY, E8_UNDECIDED];
/// A stored reason this build does not know, as [`GateStamp`] carries it.
/// It is never carried ([`CarryStanding::NotCarried`]).
const UNKNOWN_REASON: &str = "unknown-reason";

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

/// The object code of a table that takes stamps.
#[must_use]
pub fn object_of_table(table: &str) -> Option<ObjectCode> {
    match table {
        systables::CLAIMS_TABLE => Some(ObjectCode::Claim),
        systables::GRANTS_TABLE => Some(ObjectCode::Grant),
        systables::ADOPTS_TABLE => Some(ObjectCode::Adopt),
        systables::REVERTS_TABLE => Some(ObjectCode::Revert),
        systables::SEALS_TABLE => Some(ObjectCode::Seal),
        _ => None,
    }
}

fn gated(table: &str) -> bool {
    GATED_TABLES.contains(&table)
}

/// Tables whose rows the gate keeps in force as it keeps control rows:
/// `_reverts` markers and `_suspends` rows, under `0x02`
/// keys of their own table. A row of a step takes effect only when the
/// policy releases its key; a marker, new or seen before, only when the
/// policy's [`StepPolicy::first_verdict`] in this step counts it (the own
/// marker of a revert the step proves) and its stamp counts too; a
/// new side that cannot be read or decoded never takes effect (the old leaf
/// stays). Testimony, standing, and suspensions read these leaves, never
/// the raw rows. A `_suspends` leaf only grows: an effective row is
/// never replaced or removed, and a `Lift` takes effect only on a
/// suspension in force before the step.
pub const MARK_TABLES: [&str; 2] = [systables::REVERTS_TABLE, systables::SUSPENDS_TABLE];

fn marked(table: &str) -> bool {
    MARK_TABLES.contains(&table)
}

/// The effective rows of the mark table `table` at the gate root `root`
/// ([`MARK_TABLES`]); a version in `held` reads as held (not readable).
///
/// # Errors
///
/// Storage errors; [`Error::Corrupt`] for a leaf that does not decode or
/// names another record.
pub fn effective_marks(r: &dyn BackendRead, root: &Hash, table: &str, held: &BTreeSet<Hash>) -> Result<Snapshot> {
    let mut start = vec![KEY_CONTROL];
    start.extend_from_slice(table.as_bytes());
    start.push(0);
    let mut leaves = Vec::new();
    prolly::scan(&StoreNodes(r), root, Some(&start), &mut |k, v| {
        if !k.starts_with(&start) {
            return ControlFlow::Break(());
        }
        leaves.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    let mut out = Snapshot::new();
    for (k, v) in leaves {
        let GateKey::Control { table: t, id } = GateKey::decode(&k)? else {
            return Err(corrupt("a control key is out of its space"));
        };
        let version = match control_version(r, &v, &t, &id)? {
            Version::Full(rec) if held.contains(&v) => Version::Held(rec),
            other => other,
        };
        out.insert((t, id), version);
    }
    Ok(out)
}

/// The sessions the effective `_reverts` rows `marks` name, and whether
/// one of them cannot be read or decoded (any session may be reverted
/// then: the caller fails closed).
#[must_use]
pub fn reverted_by(marks: &Snapshot) -> (BTreeSet<Hash>, bool) {
    let mut out = BTreeSet::new();
    let mut unknown = false;
    for ((t, _), v) in marks {
        if t != systables::REVERTS_TABLE {
            continue;
        }
        match v.readable().map(Revert::from_record) {
            Some(Ok(rv)) => {
                out.insert(rv.session);
            }
            _ => unknown = true,
        }
    }
    (out, unknown)
}

fn hash_of(v: Option<&Version>) -> Result<Option<Hash>> {
    v.map(Version::hash).transpose()
}

fn blob(r: &dyn BackendRead, v: &Hash) -> Result<Vec<u8>> {
    match r.object(v)? {
        Some(o) if o.kind == ObjKind::BLOB && o.repr == Repr::Full => Ok(o.bytes.into_owned()),
        Some(_) => Err(corrupt("this gate leaf value is a blob")),
        None => Err(corrupt("a gate leaf value is missing")),
    }
}

fn control_version(r: &dyn BackendRead, v: &Hash, table: &str, id: &str) -> Result<Version> {
    let o = r.object(v)?.ok_or(corrupt("a gate leaf value is missing"))?;
    if o.kind != ObjKind::RECORD {
        return Err(corrupt("a control leaf names a record version"));
    }
    match o.repr {
        Repr::Full => {
            let rec = Record::decode(&o.bytes).map_err(|_| corrupt("control leaf record"))?;
            if rec.table != table || rec.id != id {
                return Err(corrupt("a control leaf names another record"));
            }
            Ok(Version::Full(rec))
        }
        Repr::Masked => {
            let m = Masked::decode(&o.bytes).map_err(|_| corrupt("control leaf record"))?;
            if m.table != table || m.id != id {
                return Err(corrupt("a control leaf names another record"));
            }
            Ok(Version::Masked(*v))
        }
    }
}

fn record_at(r: &dyn BackendRead, h: &Hash) -> Result<Option<Record>> {
    match r.object(h)? {
        Some(o) if o.kind == ObjKind::RECORD && o.repr == Repr::Full => Ok(Some(Record::decode(&o.bytes)?)),
        _ => Ok(None),
    }
}

/// The stored stamp of an object at `root`, checked as the walker checks it.
///
/// # Errors
///
/// Storage errors; [`Error::Corrupt`] for a stamp that does not decode.
pub fn stored_stamp(r: &dyn BackendRead, root: &Hash, object: ObjectCode, id: &Hash) -> Result<Option<Stamp>> {
    let key = GateKey::Stamp { object, id: *id }.encode()?;
    let Some(v) = prolly::get(&StoreNodes(r), root, &key)? else {
        return Ok(None);
    };
    let s = Stamp::decode(&blob(r, &v)?)?;
    if s.carry.is_some() && !matches!(object, ObjectCode::Claim | ObjectCode::Grant) {
        return Err(corrupt("only claims and grants carry"));
    }
    Ok(Some(s))
}

/// A stored stamp as a gate stamp: `counts` is the first verdict (a carry
/// is not read), the reason one of the codes this build knows.
#[must_use]
pub fn gate_stamp_of(s: &Stamp) -> GateStamp {
    let reason = (!s.verdict).then(|| {
        Reason::ALL
            .into_iter()
            .map(Reason::code)
            .chain(OTHER_CODES)
            .find(|c| *c == s.reason)
            .unwrap_or(UNKNOWN_REASON)
    });
    GateStamp {
        counts: s.verdict,
        reason,
        event_ms: s.event_ms,
    }
}

fn stamp_of(g: &GateStamp, event_ms: i64) -> Stamp {
    let verdict = g.counts && g.reason.is_none();
    Stamp {
        verdict,
        event_ms,
        reason: if verdict { String::new() } else { g.reason.unwrap_or(UNKNOWN_REASON).to_owned() },
        carry: None,
    }
}

fn failed(reason: &'static str, event_ms: i64) -> GateStamp {
    GateStamp {
        counts: false,
        reason: Some(reason),
        event_ms,
    }
}

// ---------------------------------------------------------------- the two views

fn trust_of(controls: &Snapshot, anchor: Option<&AnchorInput>, effective: bool) -> Option<TrustView> {
    let mut rows = Vec::new();
    let mut all = Vec::new();
    for ((t, id), v) in controls {
        if t != ACTORS_TABLE {
            continue;
        }
        let hash = v.hash().ok()?;
        all.push((id.as_bytes().to_vec(), hash));
        let body = match v.readable() {
            Some(rec) => Body::Full(Arc::new(rec.clone())),
            None if effective => continue,
            None => Body::Masked,
        };
        rows.push((t.clone(), id.clone(), grade::Row { hash, body }));
    }
    let mut snap = Snap::from_rows(rows).ok()?;
    if all.is_empty() {
        snap.roots.remove(ACTORS_TABLE);
    } else {
        snap.roots.insert(ACTORS_TABLE.to_owned(), prolly::build(&all).ok()?.root);
    }
    grade::trust_view(&snap, anchor)
}

/// The effective trust view: `anchor` (the gate's chain, or the candidate's
/// statement 0 while the chain is empty) and the effective `_actors` rows.
/// A masked or held row counts for no one; the view's `_actors` root still
/// covers it. `None` when the anchor is missing or does not verify, or a
/// readable row does not parse.
#[must_use]
pub fn effective_trust(controls: &Snapshot, anchor: Option<&AnchorInput>) -> Option<TrustView> {
    trust_of(controls, anchor, true)
}

/// The raw trust view of a snapshot, as grading reads it
/// ([`grade::trust_view`]): its own `_actors` rows and anchor file; a
/// masked row makes it unavailable.
#[must_use]
pub fn raw_trust(controls: &Snapshot, anchor: Option<&AnchorInput>) -> Option<TrustView> {
    trust_of(controls, anchor, false)
}

/// The step-before view, read from the `gate` tree of the previous state.
#[derive(Clone, Debug)]
pub struct GateView {
    root: Hash,
    controls: Snapshot,
    marks: Snapshot,
    anchor: Option<AnchorInput>,
    trust: Option<TrustView>,
}

impl GateView {
    /// Reads the effective anchor chain and control rows of the `gate`
    /// tree at `root`. `genesis` is the policy's genesis `anchor_id`;
    /// `first` the candidate's statement 0, used only while the tree has no
    /// anchor leaf.
    ///
    /// # Errors
    ///
    /// Storage errors; [`Error::Corrupt`] for a leaf that does not decode or
    /// a control leaf naming another record.
    pub fn load(r: &dyn BackendRead, root: &Hash, genesis: &Hash, first: Option<&[u8]>) -> Result<GateView> {
        let mut leaves = Vec::new();
        prolly::scan(&StoreNodes(r), root, None, &mut |k, v| {
            if k.first().is_some_and(|b| *b > KEY_CONTROL) {
                return ControlFlow::Break(());
            }
            leaves.push((k.to_vec(), *v));
            ControlFlow::Continue(())
        })?;
        let mut leaf = None;
        let mut controls = Snapshot::new();
        for (k, v) in leaves {
            match GateKey::decode(&k)? {
                GateKey::Anchor => leaf = Some(AnchorLeaf::decode(&blob(r, &v)?)?),
                GateKey::Control { table, id } => {
                    let version = control_version(r, &v, &table, &id)?;
                    controls.insert((table, id), version);
                }
                _ => return Err(corrupt("gate keys are out of order")),
            }
        }
        let anchor = match leaf {
            Some(l) => Some(AnchorInput {
                genesis: *genesis,
                statements: l.statements().iter().map(AnchorStatement::encode).collect::<Result<_>>()?,
            }),
            None => first.map(|b| AnchorInput {
                genesis: *genesis,
                statements: vec![b.to_vec()],
            }),
        };
        Ok(GateView::from_parts(*root, controls, anchor))
    }

    /// A view of given parts (an isolated CI step, a fixture).
    #[must_use]
    pub fn from_parts(root: Hash, controls: Snapshot, anchor: Option<AnchorInput>) -> GateView {
        let (controls, rest): (Snapshot, Snapshot) = controls.into_iter().partition(|((t, _), _)| gated(t));
        let marks: Snapshot = rest.into_iter().filter(|((t, _), _)| marked(t)).collect();
        let trust = effective_trust(&controls, anchor.as_ref());
        GateView {
            root,
            controls,
            marks,
            anchor,
            trust,
        }
    }

    /// The effective `_reverts` and `_suspends` rows ([`MARK_TABLES`]).
    #[must_use]
    pub fn marks(&self) -> &Snapshot {
        &self.marks
    }

    /// The `gate` root it was read from.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root
    }

    /// The effective control rows.
    #[must_use]
    pub fn controls(&self) -> &Snapshot {
        &self.controls
    }

    /// The anchor the trust view was built from.
    #[must_use]
    pub fn anchor(&self) -> Option<&AnchorInput> {
        self.anchor.as_ref()
    }

    /// The step-before trust view; `None` when it cannot be built.
    #[must_use]
    pub fn trust(&self) -> Option<&TrustView> {
        self.trust.as_ref()
    }

    /// The view E8 judges the step on.
    #[must_use]
    pub fn step_view(&self) -> StepView {
        StepView {
            controls: self.controls.clone(),
            trust: self.trust.clone(),
        }
    }
}

// ---------------------------------------------------------------- policy hooks

/// A raw control row that differs from the effective one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlChange {
    /// Table.
    pub table: String,
    /// Record id.
    pub id: String,
    /// The effective version; `None` when the row is not in force.
    pub effective: Option<Version>,
    /// The raw version after the step: the exact candidate; `None` deleted.
    pub raw: Option<Version>,
}

/// E8's answers a step asks for. Without one ([`StepInput::policy`] is
/// `None`) every answer fails closed.
pub trait StepPolicy {
    /// The first verdict of an adoption or a revert (`AdoptPolicy`'s
    /// authorization): `None` counts, else the reason code. Without a
    /// policy: [`NO_POLICY`].
    fn first_verdict(&self, view: Option<&TrustView>, object: ObjectCode, id: &Hash, record: &Record) -> Option<&'static str>;
    /// Whether a grant needs a second signer (worst A1 score over 20,000).
    /// Without a policy: `true`.
    fn need_second(&self, grant: &SignedGrant) -> bool;
    /// Whether the candidate takes effect at the end of this step: no open
    /// item points at it. Without a policy: `false`.
    fn release(&self, change: &ControlChange) -> bool;
}

/// What one step brings.
pub struct StepInput<'a> {
    /// Engine time of the step, at least 1.
    pub event_ms: i64,
    /// The nominal session of the step.
    pub session: Hash,
    /// `change_digest` of the step.
    pub change_digest: Hash,
    /// The step-before view.
    pub view: &'a GateView,
    /// This step's raw change list. A row whose `after` is a full version
    /// is an arrival; give one for a version that turned readable this step
    /// too (masked before, full now), even with an unchanged hash.
    pub rows: &'a [Row],
    /// The raw rows of the four control tables after the step.
    pub raw_controls: &'a Snapshot,
    /// Batches readable after the step (a carry seal's batch; coverage).
    pub batches: &'a [Batch],
    /// Claims already in the store whose stamps the step's evidence needs:
    /// open `purge` holds and their retractions.
    pub context: &'a [Record],
    /// Other stored stamps the evidence needs (adoptions and reverts in use).
    pub consult: &'a [(ObjectCode, Hash)],
    /// Sessions reverted besides the gate's effective markers after the
    /// step ([`MARK_TABLES`]), which the step reads itself: the formal
    /// callers give none (a raw `_reverts` row has no force of its own).
    pub reverted: &'a BTreeSet<Hash>,
    /// E8's answers; `None` fails closed.
    pub policy: Option<&'a dyn StepPolicy>,
}

/// The `GuardUnconfirmed` event a step without a policy opens when it
/// changes a control row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardUnconfirmed {
    /// The nominal session.
    pub session: Hash,
    /// `change_digest` of the step.
    pub change_digest: Hash,
}

impl GuardUnconfirmed {
    /// The pending object parts: session id, `change_digest`.
    #[must_use]
    pub fn parts(&self) -> Vec<Vec<u8>> {
        vec![self.session.0.to_vec(), self.change_digest.0.to_vec()]
    }
}

/// A step diagnostic: derived data, never a gate leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Diagnostic {
    /// A masked or held version of a stamped table took no stamp.
    MaskedArrival {
        /// Table.
        table: String,
        /// Record id.
        id: String,
    },
    /// A full version of a stamped table does not decode as its object.
    Undecodable {
        /// Table.
        table: String,
        /// Record id.
        id: String,
    },
    /// Released, but the new side cannot be read or decoded: the old leaf
    /// stays.
    UnreadableControl {
        /// Table.
        table: String,
        /// Record id.
        id: String,
    },
}

// ---------------------------------------------------------------- edits

#[derive(Clone, Debug, PartialEq, Eq)]
enum Leaf {
    Blob(Vec<u8>),
    Value(Hash),
    Delete,
}

/// Leaves a step puts into the `gate` tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GateEdits {
    leaves: BTreeMap<Vec<u8>, Leaf>,
}

impl GateEdits {
    /// No edit.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Keys edited, ascending.
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.leaves.keys().map(Vec::as_slice)
    }

    /// Sets the effective anchor chain, so it lands in
    /// the same write as the stamps and control rows.
    pub fn set_anchor(&mut self, leaf: &AnchorLeaf) {
        self.leaves.insert(vec![KEY_ANCHOR], Leaf::Blob(leaf.encode()));
    }

    /// Sets the usage leaf (`0x04`) of `grant`, in the same write as the
    /// step's stamps.
    ///
    /// # Errors
    ///
    /// As [`GateKey::encode`].
    pub fn set_usage(&mut self, grant: &Hash, usage: &GrantUsage) -> Result<()> {
        let key = GateKey::Grant { grant_id: *grant }.encode()?;
        self.leaves.insert(key, Leaf::Blob(usage.encode()));
        Ok(())
    }

    /// Sets an A14 window leaf (`0x05`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key that is not a window key, or that does
    /// not encode.
    pub fn set_window(&mut self, key: &GateKey, event: &WindowEvent) -> Result<()> {
        if !matches!(key, GateKey::Window { .. }) {
            return Err(Error::invalid("a window leaf takes a window key"));
        }
        self.leaves.insert(key.encode()?, Leaf::Blob(event.encode()));
        Ok(())
    }

    /// Keeps a mark row no gate judged in force ([`MARK_TABLES`]; a row a
    /// commit outside the formal entry wrote): a local gate that
    /// moves past its commit holds it as it is. A leaf the step sets
    /// already stays.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a table that is not a mark table; as
    /// [`GateKey::encode`].
    pub fn keep_mark(&mut self, table: &str, id: &str, version: &Hash) -> Result<()> {
        if !marked(table) {
            return Err(Error::invalid("only a mark table's row is kept"));
        }
        let key = GateKey::Control {
            table: table.to_owned(),
            id: id.to_owned(),
        }
        .encode()?;
        self.leaves.entry(key).or_insert(Leaf::Value(*version));
        Ok(())
    }

    /// Sets the `PurgeHeld` hold leaf (`0x06`) of the `purge` `claim_id`
    /// (`e8-step-10`: the formal replay keeps every hold it judged here).
    ///
    /// # Errors
    ///
    /// As [`HoldLeaf::encode`].
    pub fn set_hold(&mut self, claim_id: &Hash, leaf: &HoldLeaf) -> Result<()> {
        let key = GateKey::Hold { claim_id: *claim_id }.encode()?;
        self.leaves.insert(key, Leaf::Blob(leaf.encode()?));
        Ok(())
    }

    /// Removes an A14 window leaf (`0x05`): the window drops what fell out.
    ///
    /// # Errors
    ///
    /// As [`GateEdits::set_window`].
    pub fn drop_window(&mut self, key: &GateKey) -> Result<()> {
        if !matches!(key, GateKey::Window { .. }) {
            return Err(Error::invalid("a window leaf takes a window key"));
        }
        self.leaves.insert(key.encode()?, Leaf::Delete);
        Ok(())
    }

    raw_pub! {
    /// Writes the blobs and the tree nodes into `txn` and returns the new
    /// root of the tree at `root`. Public with `raw` only.
    ///
    /// # Errors
    ///
    /// Storage errors; [`Error::Invalid`] when a control leaf names a
    /// version the store does not hold.
    pub fn write(&self, txn: &mut dyn BackendTxn, root: &Hash) -> Result<Hash> {
        txn.put_object(ObjKind::NODE, &[0])?;
        let mut kv = BTreeMap::new();
        for (k, leaf) in &self.leaves {
            let v = match leaf {
                Leaf::Blob(b) => Some(txn.put_object(ObjKind::BLOB, b)?),
                Leaf::Value(h) => {
                    if txn.object(h)?.is_none() {
                        return Err(Error::invalid("a control leaf names a version the store does not hold"));
                    }
                    Some(*h)
                }
                Leaf::Delete => None,
            };
            kv.insert(k.clone(), v);
        }
        let up = prolly::apply(&StoreNodes(&*txn), root, &kv)?;
        write_made_nodes(txn, &up.nodes)?;
        Ok(up.root)
    }
    }
}

/// What a step leaves for the replay's one writer of the local state: the
/// objects are in the transaction already, the local changes are not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    /// The new `gate` root.
    pub gate: Hash,
    /// The stored J1 state object: what the pending set names next
    /// (`replay::set_state_keeping_roots`, keeping any local roots).
    pub state: Hash,
    /// The replay cursor to set (`LocalChange::SetReplayCursor`).
    pub cursor: Vec<u8>,
}

raw_pub! {
/// Writes `edits` into the tree at `state.gate`, sets `state.gate` to the
/// new root, and stores the state object, all in `txn`. It sets no local
/// state: the caller points the pending set and the replay cursor at
/// [`Staged`] in the same transaction, through the replay's own writer
/// (`LocalChange::SetPending` has two writers only), so the gate
/// leaves never land without their cursor, nor the cursor without them.
/// Public with `raw` only.
///
/// # Errors
///
/// As [`GateEdits::write`] and [`J1State::encode`]; storage errors.
pub fn stage(txn: &mut dyn BackendTxn, edits: &GateEdits, state: &mut J1State) -> Result<Staged> {
    state.gate = edits.write(txn, &state.gate)?;
    let sh = txn.put_object(ObjKind::PENDING, &state.encode()?)?;
    Ok(Staged {
        gate: state.gate,
        state: sh,
        cursor: state.cursor.clone(),
    })
}
}

// ---------------------------------------------------------------- evidence

/// What one step judged: the step-before trust view and every stamp it
/// read or wrote. Masking and adoption read this one value.
#[derive(Clone, Debug)]
pub struct StepEvidence {
    event_ms: i64,
    trust: Option<TrustView>,
    stamps: BTreeMap<(ObjectCode, Hash), Stamp>,
    holds: BTreeMap<Hash, OpenHold>,
    retracts: Vec<RetractFact>,
    reverted: BTreeSet<Hash>,
    /// When a `_reverts` mark in force cannot be read: the sessions the
    /// readable marks revert (and the caller's).
    reverts_unknown: Option<BTreeSet<Hash>>,
}

impl StepEvidence {
    /// `Some` when a `_reverts` mark in force after the step cannot be read
    /// (every retraction's session is then among the reverted ones):
    /// the sessions the readable marks revert. A retraction that would
    /// count but for that doubt ([`crate::evidence::retract_in_doubt`])
    /// keeps its `purge` open rather than masked.
    #[must_use]
    pub fn reverts_unknown(&self) -> Option<&BTreeSet<Hash>> {
        self.reverts_unknown.as_ref()
    }

    /// Engine time of the step.
    #[must_use]
    pub fn event_ms(&self) -> i64 {
        self.event_ms
    }

    /// The step-before trust view.
    #[must_use]
    pub fn trust(&self) -> Option<&TrustView> {
        self.trust.as_ref()
    }

    /// The stamp of an object, as it stands after the step.
    #[must_use]
    pub fn stamp(&self, object: ObjectCode, id: &Hash) -> Option<&Stamp> {
        self.stamps.get(&(object, *id))
    }

    /// Whether the object counts at the gate (its first verdict, or a carry).
    #[must_use]
    pub fn counts(&self, object: ObjectCode, id: &Hash) -> bool {
        self.stamp(object, id).is_some_and(Stamp::counts)
    }

    /// The `purge` holds the step knows, by `claim_id`, with their stamps.
    #[must_use]
    pub fn holds(&self) -> &BTreeMap<Hash, OpenHold> {
        &self.holds
    }

    /// The masking decision's input; `None` without a trust view (hold).
    #[must_use]
    pub fn purge_facts(&self) -> Option<EvidenceFacts<'_>> {
        self.trust.as_ref().map(|view| EvidenceFacts { evidence: self, view })
    }

    /// The adoption policy over the same evidence.
    #[must_use]
    pub fn adopt_policy(&self) -> EvidenceAdopt<'_> {
        EvidenceAdopt { evidence: self }
    }
}

/// [`crate::replay::PurgeFacts`] over a step's evidence.
#[derive(Clone, Copy, Debug)]
pub struct EvidenceFacts<'e> {
    evidence: &'e StepEvidence,
    view: &'e TrustView,
}

impl EvidenceFacts<'_> {
    /// The evidence it reads.
    #[must_use]
    pub fn evidence(&self) -> &StepEvidence {
        self.evidence
    }
}

impl PurgeFacts for EvidenceFacts<'_> {
    fn hold(&self, claim: &Record) -> Option<OpenHold> {
        let c = SignedClaim::from_record(claim).ok()?;
        self.evidence.holds.get(&c.claim.id().ok()?).cloned()
    }

    fn retracts(&self, _: &dyn BackendRead, purge: &Hash) -> Vec<RetractFact> {
        self.evidence.retracts.iter().filter(|r| r.target == *purge).cloned().collect()
    }

    fn reverted(&self, _: &dyn BackendRead) -> BTreeSet<Hash> {
        self.evidence.reverted.clone()
    }

    fn reverts_unknown(&self, _: &dyn BackendRead) -> Option<BTreeSet<Hash>> {
        self.evidence.reverts_unknown.clone()
    }

    fn view(&self) -> &TrustView {
        self.view
    }
}

/// [`crate::replay::AdoptPolicy`] over a step's evidence: an adoption or revert
/// may resolve an event when its stamp counts.
#[derive(Clone, Copy, Debug)]
pub struct EvidenceAdopt<'e> {
    evidence: &'e StepEvidence,
}

impl EvidenceAdopt<'_> {
    /// The evidence it reads.
    #[must_use]
    pub fn evidence(&self) -> &StepEvidence {
        self.evidence
    }
}

impl AdoptPolicy for EvidenceAdopt<'_> {
    fn allows(&self, adopt: &Adopt, _: &Pending) -> bool {
        adopt.id().is_ok_and(|id| self.evidence.counts(ObjectCode::Adopt, &id))
    }

    fn allows_revert(&self, revert: &Revert, _: &Pending) -> bool {
        revert.id().is_ok_and(|id| self.evidence.counts(ObjectCode::Revert, &id))
    }
}

// ---------------------------------------------------------------- masking

/// What [`mask_target`] did with one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskTarget {
    /// Masked now.
    Masked,
    /// Masked before, as a version of the target's own key.
    AlreadyMasked,
    /// The store does not hold the version.
    NotStored,
    /// The hash names a record of another table or id, or another object:
    /// nothing is masked (`target-mismatch`).
    TargetMismatch,
}

raw_pub! {
/// Masks the version `h` of `(table, id)` in `txn`, only when the store
/// holds it as a record of that table and id. The caller adds a masked or
/// already masked version to the `purged` index. Public with `raw` only.
///
/// # Errors
///
/// Storage errors; a stored record that does not decode.
pub fn mask_target(txn: &mut dyn BackendTxn, table: &str, id: &str, h: &Hash) -> Result<MaskTarget> {
    let (kind, repr, bytes) = match txn.object(h)? {
        None => return Ok(MaskTarget::NotStored),
        Some(o) => (o.kind, o.repr, o.bytes.into_owned()),
    };
    if kind != ObjKind::RECORD {
        return Ok(MaskTarget::TargetMismatch);
    }
    match repr {
        Repr::Full => {
            let rec = Record::decode(&bytes)?;
            if rec.table != table || rec.id != id {
                return Ok(MaskTarget::TargetMismatch);
            }
            let masked = record::mask_bytes(&bytes)?;
            txn.mask_object(h, &masked)?;
            Ok(MaskTarget::Masked)
        }
        Repr::Masked => {
            let m = Masked::decode(&bytes)?;
            Ok(if m.table == table && m.id == id { MaskTarget::AlreadyMasked } else { MaskTarget::TargetMismatch })
        }
    }
}
}

// ---------------------------------------------------------------- the step

/// The result of [`run_step`].
#[derive(Clone, Debug)]
pub struct StepOutcome {
    /// Gate leaves to write ([`GateEdits::write`], [`stage`]).
    pub edits: GateEdits,
    /// What the step judged.
    pub evidence: StepEvidence,
    /// Objects stamped for the first time.
    pub stamped: Vec<(ObjectCode, Hash)>,
    /// Stamps whose carry was filled.
    pub carried: Vec<(ObjectCode, Hash)>,
    /// Control rows whose candidate took effect.
    pub released: Vec<Key>,
    /// Control candidates kept out of force.
    pub retained: Vec<ControlChange>,
    /// `GuardUnconfirmed` to open (no policy, a control row changed).
    pub unconfirmed: Option<GuardUnconfirmed>,
    /// The effective control rows after the step.
    pub effective_after: Snapshot,
    /// The effective `_reverts` and `_suspends` rows after the step
    /// ([`MARK_TABLES`]).
    pub marks_after: Snapshot,
    /// Diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

/// Stamps read and written in one step.
struct Stamps<'r> {
    r: &'r dyn BackendRead,
    root: Hash,
    known: BTreeMap<(ObjectCode, Hash), Option<Stamp>>,
    changed: BTreeSet<(ObjectCode, Hash)>,
}

impl<'r> Stamps<'r> {
    fn new(r: &'r dyn BackendRead, root: Hash) -> Self {
        Self {
            r,
            root,
            known: BTreeMap::new(),
            changed: BTreeSet::new(),
        }
    }

    fn get(&mut self, object: ObjectCode, id: &Hash) -> Result<Option<Stamp>> {
        if let Some(s) = self.known.get(&(object, *id)) {
            return Ok(s.clone());
        }
        let s = stored_stamp(self.r, &self.root, object, id)?;
        self.known.insert((object, *id), s.clone());
        Ok(s)
    }

    /// The first stamp of an object: written once.
    fn first(&mut self, object: ObjectCode, id: Hash, s: Stamp) -> Result<()> {
        if self.get(object, &id)?.is_some() {
            return Err(Error::invalid("a stamp is written once"));
        }
        s.encode()?;
        self.known.insert((object, id), Some(s));
        self.changed.insert((object, id));
        Ok(())
    }

    /// The one later change: a missing carry filled in.
    fn fill(&mut self, object: ObjectCode, id: Hash, new: Stamp) -> Result<()> {
        let old = self.get(object, &id)?.ok_or_else(|| Error::invalid("a carry fills a stamp that exists"))?;
        if !Stamp::may_replace(&old, &new) || new.carry.is_none() {
            return Err(Error::invalid("after its first write a stamp only gains a carry"));
        }
        self.known.insert((object, id), Some(new));
        self.changed.insert((object, id));
        Ok(())
    }
}

/// The objects arriving in full this step.
#[derive(Default)]
struct Arrivals {
    claims: Vec<(SignedClaim, Hash)>,
    grants: Vec<SignedGrant>,
    systems: Vec<(ObjectCode, Hash, Record)>,
    seals: Vec<Seal>,
    batches: Vec<Batch>,
}

fn arrivals(rows: &[Row], diagnostics: &mut Vec<Diagnostic>) -> Result<Arrivals> {
    let mut a = Arrivals::default();
    for row in rows {
        let Some(after) = &row.after else { continue };
        let stamped = object_of_table(&row.table).is_some();
        let rec = match after {
            Version::Full(rec) => rec,
            Version::Masked(_) | Version::Held(_) => {
                if stamped {
                    diagnostics.push(Diagnostic::MaskedArrival {
                        table: row.table.clone(),
                        id: row.id.clone(),
                    });
                }
                continue;
            }
        };
        let ok = match row.table.as_str() {
            systables::CLAIMS_TABLE => match SignedClaim::from_record(rec) {
                Ok(c) => {
                    a.claims.push((c, rec.hash()?));
                    true
                }
                Err(_) => false,
            },
            systables::GRANTS_TABLE => SignedGrant::from_record(rec).map(|g| a.grants.push(g)).is_ok(),
            systables::ADOPTS_TABLE => Adopt::from_record(rec)
                .and_then(|x| x.id())
                .map(|id| a.systems.push((ObjectCode::Adopt, id, rec.clone())))
                .is_ok(),
            systables::REVERTS_TABLE => Revert::from_record(rec)
                .and_then(|x| x.id())
                .map(|id| a.systems.push((ObjectCode::Revert, id, rec.clone())))
                .is_ok(),
            systables::SEALS_TABLE => Seal::from_record(rec).map(|s| a.seals.push(s)).is_ok(),
            systables::BATCHES_TABLE => {
                if let Ok(b) = Batch::from_record(rec) {
                    a.batches.push(b);
                }
                true
            }
            _ => true,
        };
        if !ok {
            diagnostics.push(Diagnostic::Undecodable {
                table: row.table.clone(),
                id: row.id.clone(),
            });
        }
    }
    Ok(a)
}

/// One step (module docs): the first stamps, carries, and control rows of
/// `input`, read through `r` (the replay transaction, before anything of
/// this step's gate is written). Nothing is written: the caller writes
/// [`StepOutcome::edits`].
///
/// # Errors
///
/// [`Error::Invalid`] when the event time is below 1; storage errors;
/// [`Error::Corrupt`] for a stored stamp that does not decode.
#[allow(clippy::too_many_lines)]
pub fn run_step(r: &dyn BackendRead, input: &StepInput<'_>) -> Result<StepOutcome> {
    let t = input.event_ms;
    if t < 1 {
        return Err(Error::invalid("step event time is below 1"));
    }
    let view = input.view;
    let trust = view.trust();
    let mut diagnostics = Vec::new();
    let arrived = arrivals(input.rows, &mut diagnostics)?;

    let mut context: Vec<(SignedClaim, Hash)> = Vec::new();
    for rec in input.context {
        if rec.table == systables::CLAIMS_TABLE
            && let Ok(c) = SignedClaim::from_record(rec)
        {
            context.push((c, rec.hash()?));
        }
    }
    let mut batches: BTreeMap<Hash, &Batch> = BTreeMap::new();
    for b in input.batches.iter().chain(&arrived.batches) {
        if let Ok(root) = b.root() {
            batches.entry(root).or_insert(b);
        }
    }
    // Coverage comes only from seals arriving with the step (a batch seal
    // comes with the claims it covers; a late one never judges again).
    let verified: Vec<VerifiedSeal> = arrived.seals.iter().filter_map(|s| s.verified().ok()).collect();
    let mut table = Table::new();
    for (c, rh) in context.iter().chain(&arrived.claims) {
        table.claim(c, *rh)?;
    }
    for (c, _) in &arrived.claims {
        table.first_seen(c.claim.id()?, t);
    }
    for b in batches.values() {
        table.batch(b)?;
    }
    for v in &verified {
        table.seal(v);
    }
    let judge = trust.map(|v| Judge::new(v, &table));
    let mut stamps = Stamps::new(r, view.root());
    let mut stamped = Vec::new();

    // First stamps: the view before the step, the first full version only.
    for (c, _) in &arrived.claims {
        if !STAMPED_KINDS.contains(&c.claim.kind.as_str()) {
            continue;
        }
        let id = c.claim.id()?;
        if stamps.get(ObjectCode::Claim, &id)?.is_some() {
            continue;
        }
        let g = match &judge {
            Some(j) => j.gate_stamp(c, t)?,
            None => failed(TRUST_UNAVAILABLE, t),
        };
        stamps.first(ObjectCode::Claim, id, stamp_of(&g, t))?;
        stamped.push((ObjectCode::Claim, id));
    }
    for g in &arrived.grants {
        let id = g.id()?;
        if stamps.get(ObjectCode::Grant, &id)?.is_some() {
            continue;
        }
        let need_second = input.policy.is_none_or(|p| p.need_second(g));
        let mut v = match trust {
            Some(v) => grant_verdict(v, g, need_second, t)?,
            None => failed(TRUST_UNAVAILABLE, t),
        };
        // The first acceptance also asks whether the issuer may issue
        // a grant of this size (`guard::grant::first_acceptance`).
        if v.counts && !crate::guard::grant::issuer_fits(&g.grant) {
            v = GateStamp {
                counts: false,
                reason: Some(crate::guard::grant::GRANT_ROLE),
                event_ms: t,
            };
        }
        stamps.first(ObjectCode::Grant, id, stamp_of(&v, t))?;
        stamped.push((ObjectCode::Grant, id));
    }
    for (object, id, rec) in &arrived.systems {
        if stamps.get(*object, id)?.is_some() {
            continue;
        }
        let reason = match input.policy {
            Some(p) => p.first_verdict(trust, *object, id, rec),
            None => Some(NO_POLICY),
        };
        let g = GateStamp {
            counts: reason.is_none(),
            reason,
            event_ms: t,
        };
        stamps.first(*object, *id, stamp_of(&g, t))?;
        stamped.push((*object, *id));
    }
    for s in &arrived.seals {
        if !matches!(s.scope, Scope::Snapshot | Scope::Carry) {
            continue;
        }
        let id = s.id()?;
        if stamps.get(ObjectCode::Seal, &id)?.is_some() {
            continue;
        }
        let batch = batches.get(&s.root).copied();
        let g = match trust {
            Some(v) => seal_stamp(v, s, batch, |id| table.get(id).map(|c| &c.claim), t)?,
            None => failed(TRUST_UNAVAILABLE, t),
        };
        stamps.first(ObjectCode::Seal, id, stamp_of(&g, t))?;
        stamped.push((ObjectCode::Seal, id));
    }

    // Carries: an owner Carry seal stamped this step that counts fills the
    // carry of what it names, from the stored standing only.
    let mut carried = Vec::new();
    if let Some(v) = trust {
        let mut carriers: Vec<VerifiedSeal> = Vec::new();
        for s in arrived.seals.iter().filter(|s| s.scope == Scope::Carry) {
            if let Ok(vs) = s.verified()
                && stamps.changed.contains(&(ObjectCode::Seal, vs.id()))
                && stamps.get(ObjectCode::Seal, &vs.id())?.is_some_and(|x| x.verdict)
            {
                carriers.push(vs);
            }
        }
        carriers.sort_by_key(VerifiedSeal::id);
        for vs in carriers {
            let Some(batch) = batches.get(&vs.seal().root).copied() else { continue };
            let mut named_claims: BTreeMap<(String, String), (SignedClaim, Hash, CarryStanding)> = BTreeMap::new();
            let mut named_grants: BTreeMap<(String, String), (SignedGrant, Hash, CarryStanding)> = BTreeMap::new();
            for (tb, i, h) in &batch.items {
                let Some(rec) = record_at(r, h)? else { continue };
                if rec.table != *tb || rec.id != *i {
                    continue;
                }
                if *tb == systables::CLAIMS_TABLE
                    && let Ok(c) = SignedClaim::from_record(&rec)
                {
                    let st = stamps.get(ObjectCode::Claim, &c.claim.id()?)?;
                    let standing = st.map_or(CarryStanding::NotCarried, |s| CarryStanding::of_stamp(&gate_stamp_of(&s)));
                    named_claims.insert((tb.clone(), i.clone()), (c, *h, standing));
                } else if *tb == systables::GRANTS_TABLE
                    && let Ok(g) = SignedGrant::from_record(&rec)
                {
                    let st = stamps.get(ObjectCode::Grant, &g.id()?)?;
                    let standing = st.map_or(CarryStanding::NotCarried, |s| CarryStanding::of_stamp(&gate_stamp_of(&s)));
                    named_grants.insert((tb.clone(), i.clone()), (g, *h, standing));
                }
            }
            let lookup = |tb: &str, i: &str| {
                let k = (tb.to_owned(), i.to_owned());
                if let Some((claim, record_hash, standing)) = named_claims.get(&k) {
                    return Some(CarryObject::Claim {
                        claim,
                        record_hash: *record_hash,
                        standing: *standing,
                    });
                }
                named_grants.get(&k).map(|(grant, record_hash, standing)| CarryObject::Grant {
                    grant,
                    record_hash: *record_hash,
                    standing: *standing,
                })
            };
            for (code, id) in carry_targets(v, &vs, batch, lookup) {
                let Some(object) = ObjectCode::from_code(code) else { continue };
                let Some(old) = stamps.get(object, &id)? else { continue };
                if old.verdict || old.carry.is_some() {
                    continue;
                }
                let new = Stamp {
                    carry: Some(Carry {
                        seal_id: vs.id(),
                        carry_ms: t,
                    }),
                    ..old
                };
                stamps.fill(object, id, new)?;
                carried.push((object, id));
            }
        }
    }

    // Control rows: a candidate takes effect only when the policy releases
    // it; without a policy nothing does.
    let mut edits = GateEdits::default();
    let mut effective_after = view.controls().clone();
    let mut released = Vec::new();
    let mut retained = Vec::new();
    let raw: BTreeMap<&Key, &Version> = input.raw_controls.iter().filter(|((tb, _), _)| gated(tb)).collect();
    let keys: BTreeSet<Key> = view.controls().keys().cloned().chain(raw.keys().map(|k| (*k).clone())).collect();
    for k in keys {
        let eff = view.controls().get(&k);
        let new = raw.get(&k).copied();
        if hash_of(eff)? == hash_of(new)? {
            continue;
        }
        let change = ControlChange {
            table: k.0.clone(),
            id: k.1.clone(),
            effective: eff.cloned(),
            raw: new.cloned(),
        };
        if !input.policy.is_some_and(|p| p.release(&change)) {
            retained.push(change);
            continue;
        }
        let one: Snapshot = eff.map(|v| (k.clone(), v.clone())).into_iter().collect();
        let row = Row {
            table: k.0.clone(),
            id: k.1.clone(),
            before: eff.cloned(),
            after: new.cloned(),
        };
        let out = release_controls(&one, std::slice::from_ref(&row), true)?;
        let landed = out.get(&k);
        if hash_of(landed)? == hash_of(eff)? {
            diagnostics.push(Diagnostic::UnreadableControl {
                table: k.0.clone(),
                id: k.1.clone(),
            });
            retained.push(change);
            continue;
        }
        let key = GateKey::Control {
            table: k.0.clone(),
            id: k.1.clone(),
        }
        .encode()?;
        match landed {
            Some(v) => {
                edits.leaves.insert(key, Leaf::Value(v.hash()?));
                effective_after.insert(k.clone(), v.clone());
            }
            None => {
                edits.leaves.insert(key, Leaf::Delete);
                effective_after.remove(&k);
            }
        }
        released.push(k);
    }
    // Marks: a `_reverts` or `_suspends` row of this step takes effect
    // only when the policy releases its key, and a marker only as the own
    // marker of a revert the step proves (below). An effective row the step
    // deletes or replaces stays unless released.
    let mut marks_after = view.marks().clone();
    for row in input.rows.iter().filter(|row| marked(&row.table)) {
        let k: Key = (row.table.clone(), row.id.clone());
        let eff = view.marks().get(&k);
        if hash_of(eff)? == hash_of(row.after.as_ref())? {
            continue;
        }
        let change = ControlChange {
            table: k.0.clone(),
            id: k.1.clone(),
            effective: eff.cloned(),
            raw: row.after.clone(),
        };
        if !input.policy.is_some_and(|p| p.release(&change)) {
            continue;
        }
        // `_suspends` only grows: an effective row is never replaced
        // or removed, whatever releases the step's key.
        if row.table == systables::SUSPENDS_TABLE && (eff.is_some() || row.after.is_none()) {
            continue;
        }
        let key = GateKey::Control {
            table: k.0.clone(),
            id: k.1.clone(),
        }
        .encode()?;
        let Some(v) = &row.after else {
            edits.leaves.insert(key, Leaf::Delete);
            marks_after.remove(&k);
            continue;
        };
        let decoded = match v.readable().filter(|rec| rec.id == row.id) {
            None => None,
            Some(rec) if row.table == systables::REVERTS_TABLE => Revert::from_record(rec)
                .and_then(|m| m.id())
                .ok()
                .filter(|id| id.to_hex() == row.id)
                .map(|id| Some((id, rec))),
            // A lift takes effect only on a suspension in force before the
            // step: not one of this step, a lifted one, or one that
            // cannot be read.
            Some(rec) => systables::Suspension::from_record(rec)
                .and_then(|s| s.id().map(|id| (id, s)))
                .ok()
                .filter(|(id, _)| id.to_hex() == row.id)
                .filter(|(_, s)| match s {
                    systables::Suspension::Lift { suspend, .. } => crate::guard::emergency::lift_target_ok(view.marks(), suspend),
                    systables::Suspension::Suspend { .. } => true,
                })
                .map(|_| None),
        };
        let Some(marker) = decoded else {
            diagnostics.push(Diagnostic::UnreadableControl {
                table: k.0.clone(),
                id: k.1.clone(),
            });
            continue;
        };
        // A marker comes into force only as the own marker of a revert this
        // step proves and releases: the policy's verdict on it now, never an
        // earlier stamp alone (a marker taken out of force does not ride
        // back on another released step). Its stamp must count too.
        if let Some((id, rec)) = marker
            && (input.policy.is_none_or(|p| p.first_verdict(trust, ObjectCode::Revert, &id, rec).is_some())
                || !stamps.get(ObjectCode::Revert, &id)?.is_some_and(|s| s.counts()))
        {
            continue;
        }
        edits.leaves.insert(key, Leaf::Value(v.hash()?));
        marks_after.insert(k, v.clone());
    }
    let mut touched = false;
    for row in input.rows.iter().filter(|row| gated(&row.table)) {
        touched |= hash_of(row.before.as_ref())? != hash_of(row.after.as_ref())?;
    }
    let unconfirmed = (input.policy.is_none() && touched).then_some(GuardUnconfirmed {
        session: input.session,
        change_digest: input.change_digest,
    });

    // The evidence masking and adoption read.
    for (o, id) in input.consult {
        stamps.get(*o, id)?;
    }
    // A claim's stamp is shared by every stored version of it, and a stored
    // signature is not checked by reading it: a signer counts here only
    // when its signature verifies over the claim. Versions that verify for
    // two different keys leave the signer unknown.
    let mut holds: BTreeMap<Hash, OpenHold> = BTreeMap::new();
    let mut retract_map: BTreeMap<Hash, RetractFact> = BTreeMap::new();
    let mut signers: BTreeMap<Hash, Vec<crate::evidence::PublicKey>> = BTreeMap::new();
    for (c, _) in context.iter().chain(&arrived.claims) {
        let id = c.claim.id()?;
        let stamp = stamps.get(ObjectCode::Claim, &id)?;
        if matches!(c.verify_sig(), Ok(true))
            && let Some(g) = &c.sig
        {
            let keys = signers.entry(id).or_default();
            if !keys.contains(g.key()) {
                keys.push(g.key().clone());
            }
        }
        match c.claim.kind.as_str() {
            "purge" => {
                if let (Some(s), Some(targets)) = (&stamp, c.claim.purge_targets()) {
                    holds.entry(id).or_insert(OpenHold {
                        purge: id,
                        targets,
                        signer: None,
                        stamp: gate_stamp_of(s),
                    });
                }
            }
            "retract" => {
                if let Some(target) = c.claim.retract_target() {
                    retract_map.entry(id).or_insert(RetractFact {
                        id,
                        target,
                        actor: c.claim.actor.clone(),
                        signer: None,
                        session: c.claim.session,
                        stamp: stamp.as_ref().map(gate_stamp_of),
                    });
                }
            }
            _ => {}
        }
    }
    let one_signer = |id: &Hash| match signers.get(id).map(Vec::as_slice) {
        Some([k]) => Some(k.clone()),
        _ => None,
    };
    for (id, h) in &mut holds {
        h.signer = one_signer(id);
    }
    for (id, r) in &mut retract_map {
        r.signer = one_signer(id);
    }
    let retracts: Vec<RetractFact> = retract_map.into_values().collect();
    for k in &stamps.changed {
        if let Some(Some(s)) = stamps.known.get(k) {
            let key = GateKey::Stamp { object: k.0, id: k.1 }.encode()?;
            edits.leaves.insert(key, Leaf::Blob(s.encode()?));
        }
    }
    // The sessions reverted after the step: the effective markers (a
    // marker that cannot be read leaves every retraction's session in
    // doubt, so none releases a hold), and whatever the caller adds.
    let (mut reverted, unknown) = reverted_by(&marks_after);
    reverted.extend(input.reverted.iter().copied());
    let reverts_unknown = unknown.then(|| reverted.clone());
    if unknown {
        reverted.extend(retracts.iter().map(|r| r.session));
    }
    let evidence = StepEvidence {
        event_ms: t,
        trust: trust.cloned(),
        stamps: stamps.known.into_iter().filter_map(|(k, s)| s.map(|s| (k, s))).collect(),
        holds,
        retracts,
        reverted,
        reverts_unknown,
    };
    Ok(StepOutcome {
        edits,
        evidence,
        stamped,
        carried,
        released,
        retained,
        unconfirmed,
        effective_after,
        marks_after,
        diagnostics,
    })
}
