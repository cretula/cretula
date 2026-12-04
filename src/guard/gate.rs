// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The in-lock gate and the local write entry.
//!
//! # Order inside the writer lock
//!
//! 1. `expected_base` is the head;
//! 2. suspension and freeze;
//! 3. the operation root again;
//! 4. the report again: a hash other than the caller's is
//!    [`Refusal::Stale`] with the first differing field of the caller's
//!    own body (`17[3]`: key 17, list position 3);
//! 5. every presented confirmation `ok`, and the verdict covered;
//! 6. hard invariants and every other reject (verdict `reject`);
//! 7. the purge gate and space, and for a step that lowers
//!    `max_file_bytes`, room for the store after it plus
//!    [`LIMITS_HEADROOM`] under the new limit;
//! 8. the report, the confirmations, and the commit.
//!
//! A failing step writes nothing. The caller's report body is checked
//! against its `report_hash` before anything else; a body that does not
//! hash to it is refused and nothing is derived from the hash alone.
//!
//! # Roots
//!
//! The local commit's `impact` is the `report_hash`; `Commit.level_roots`
//! stays empty. The report carries the operation root (the step without
//! the report row and the confirmation rows); the receipt carries the
//! landing root as well, and the landing root without those rows is the
//! operation root.
//!
//! # One view, three paths
//!
//! The local entry ([`apply`]), a CI candidate ([`ci_judge`]), and a replay
//! from the root ([`replay_judge`]) judge a step on the same step-before
//! effective view ([`StepView`]).
//!
//! A local write and a fixture pass that view in. [`HeadView`] reads a
//! local store, whose control rows are released in the transaction that
//! writes them. [`FixedView`] holds a fixture's step-before effective rows.
//! A local write that lands releases its candidates in the same
//! transaction. [`released_view`] applies that release: a candidate takes
//! effect only when it is released, and otherwise stays out of force.
//!
//! Replay does not take a [`ViewSource`]. It loads the step-before view
//! from the `gate` tree and passes that view to the step handler. The
//! replay path is described under [Replay](#replay).
//!
//! # Replay
//!
//! Under E8's step rule ([`E8Step`], `replay::StepRule::e8`) every replayed
//! step is judged by [`replay_step`] on the step-before view of the `gate`
//! tree and the step's raw changes: the same judgement, plus the grant the
//! nominal header cites (its decision, its usage that only rises), A14 over
//! the stored window (the step's own score, nominal header included, joins
//! the window after the judgement), A15 against the baseline an earlier
//! step bound, and the step's own confirmations at the step's time (the
//! one-hour margins in a CI run). The step's control candidates take
//! effect only on [`ReplayVerdict::releases`]; [`replay_invariants`]
//! judges 16 on the rules in force after the release.
//!
//! # Space
//!
//! The admission of step 7 is reserved when the writer lock is taken,
//! before step 1: a store too full for the write fails with `Full`
//! before the errors of steps 1 to 6 (nothing is written either way). In
//! the lock, step 7 checks that the write still fits what was admitted.
//! A step that lowers `max_file_bytes` is refused with `Full` by
//! [`preview`], before the lock, and in the lock at step 7 when the store
//! the backend reports plus the step's admitted growth plus
//! [`LIMITS_HEADROOM`] is over the new limit; no confirmation lands it.
//! The same holds for a step whose new limit is under the store's actual
//! `max_file_bytes` (which may be above the effective leaf),
//! whatever the leaf's direction: the actual limit is read with the store
//! size, before the lock and again in it, and never enters the report.
//! [`capacity_diagnostic`] returns that file size, the admitted growth
//! (confirmation rows included), the minimum limit that still fits, and
//! the new limit, from the same calculation. Those numbers are not part of
//! the report or its hash. [`Options::on_capacity`] observes the pre-lock
//! check and step 7, which reads the transaction's file size.
//! [`apply`] writes as [`WriteClass::Normal`]; [`apply_capacity`] lands a
//! step that only raises the limits as [`WriteClass::Remedy`],
//! and not one whose new limit is under the store's actual limit.
//!
//! # Entry line
//!
//! [`apply`] and [`apply_capacity`] exist only with the `admin` feature; an
//! `agent` build can preview and judge but has no write entry (checked by
//! the separate `agent_check` crate's `compile_fail` tests). The entries
//! closed this way are the store-level ones (`gate::apply`,
//! `gate::apply_capacity`, `undelete_apply`,
//! `purge_apply`, `purge_resume`, `maint::finish`, `open_session`,
//! `rebuild_from_git`, `rebuild_tracked`, `rebuild_apply`, and the local
//! emergency stop, `tighten_apply_os` and
//! `emergency_release_apply_os`). Lower layers
//! that take a `Backend` or a `Vfs` directly (`load_git`, `publish_tag`,
//! `import_git_rev`, and the storage traits) are still built; closing
//! them is the job of the `raw` layer.

#![cfg_attr(not(feature = "admin"), allow(dead_code, unused_imports))]

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use super::authorization::{self, AdoptionInput, Approval, Arrival, Event, StepSigners};
use super::codes::{GroupKey, ReasonInstance, Severity};
use super::control::{
    ControlRow, Direction, GATED_TABLES, GuardConfig, GuardRow, LimitsRow, builtin_check, compare_control, release_controls,
};
use super::detect::{
    DetectInput, DriftInput, Levels, Missing, RateInput, Review, Scope, ScopeQuery, ScriptBaseline, TrustInputs, detect,
};
use super::emergency::{
    self, FreezeOutcome, ReleaseAction, ReleaseRequest, Standing, SuspendOutcome, Suspensions, Tighten, TightenAction,
    TightenRequest,
};
use super::hard_reject::{self, HardClass};
use super::invariant::{self, Materials};
use super::local_write::{self, LocalRead};
pub use super::local_write::{LocalBase, LocalInput, LocalIntent, LocalOperation};
use super::materialize::{Committer, Key, Materialized, Snapshot, Version, WriteOp, apply_ops, group_of, materialize};
use super::report::{
    Entry, Hit, InvariantStatus, Op, OpArgs, Report, UnverifiedRow, decode_report, encode_report, projected_policy,
    projected_trust_view, report_hash,
};
use super::ConfirmStatus;
use crate::ce::{self, Value};
use crate::commit::{self, Commit, DbRoot, REPORTS_TABLE, SESSIONS_TABLE};
use crate::digest::Hash;
use crate::error::{Error, FullCause, Result};
use crate::evidence::{OWNER, PublicKey, Role, Sig, SignedClaim, Table, TrustView};
use crate::hashing::{StoreNodes, write_made_nodes};
use crate::history;
use crate::index::maint::{self, IndexConfig};
use crate::j1_events;
use crate::j1_state::{GrantUsage, ObjectCode};
use crate::j1_step::{ControlChange, E8_UNDECIDED, GateView, StepPolicy, TRUST_UNAVAILABLE};
use crate::prolly;
use crate::record::{self, Record};
use crate::replay::{self, AdoptPolicy, Pending};
use crate::session::{Session, UNATTRIBUTED_ACTOR};
use crate::storage::{
    Backend, BackendRead, BackendTxn, ChangeSize, CommitReceipt, Durability, LocalChange, ObjKind, ReadStore, Repr,
    SpaceLimits, WriteClass,
};
use crate::systables::{self, Adopt, CLAIMS_TABLE, Revert, SUSPENDS_TABLE, SignedGrant, SystemRecord};
use crate::trash::{self, P1Judged, P1Step, PurgeJudge, exceeds};

/// Extra bytes every admission keeps for the index and the backend's own
/// bookkeeping beyond the counted objects and entries.
pub const ADMISSION_SLACK: u64 = 64 << 10;

/// Room a step that lowers `max_file_bytes` must leave under the new limit
/// after it lands, so the limit can still be raised.
pub const LIMITS_HEADROOM: u64 = 16 << 20;

// ---------------------------------------------------------------- the view

/// The step-before effective view every path judges a step on.
#[derive(Clone, Debug, Default)]
pub struct StepView {
    /// Effective `0x02` leaves of `_actors`, `_guard`, `_policy`, `_schema`.
    pub controls: Snapshot,
    /// The trust view before the step; `None` when it cannot be built (no
    /// confirmation counts then, and no key has a role).
    pub trust: Option<TrustView>,
}

/// Where a step-before view comes from.
pub trait ViewSource {
    /// The view for a step on `r`'s head.
    ///
    /// # Errors
    ///
    /// Storage errors.
    fn view(&self, r: &dyn BackendRead) -> Result<StepView>;
}

/// The head's own control rows as the effective view: right for a local
/// store, whose local writes release their control rows in the same
/// transaction.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeadView<'t> {
    /// The trust view before the step.
    pub trust: Option<&'t TrustView>,
}

impl ViewSource for HeadView<'_> {
    fn view(&self, r: &dyn BackendRead) -> Result<StepView> {
        let db = head_db(r)?;
        let held = replay::held_versions(r)?;
        let mut controls = Snapshot::new();
        for t in GATED_TABLES {
            read_table(r, &db, t, &held, &mut controls)?;
        }
        Ok(StepView {
            controls,
            trust: self.trust.cloned(),
        })
    }
}

/// A fixed step-before view (a fixture's effective rows before J1).
#[derive(Clone, Debug, Default)]
pub struct FixedView(pub StepView);

impl ViewSource for FixedView {
    fn view(&self, _: &dyn BackendRead) -> Result<StepView> {
        Ok(self.0.clone())
    }
}

/// The effective `0x02` leaves after a step: a
/// candidate takes effect only when `released`; a new key is not in the
/// view before that, a replaced row is read as the old one, a deleted row
/// stays in force. This is the decision J1's callback asks for; without
/// the callback nothing is released.
///
/// # Errors
///
/// As [`release_controls`].
pub fn released_view(before: &StepView, rows: &[super::Row], released: bool) -> Result<Snapshot> {
    release_controls(&before.controls, rows, released)
}

/// Detector inputs the engine cannot compute yet (levels need the grade
/// stage, A14 J1's event leaves, A15 a release): the caller supplies them.
#[derive(Clone, Debug)]
pub struct Extras {
    /// Levels above D0; `None` when unknown (A1 and A7 unverified).
    pub levels: Option<Levels>,
    /// A14 history `(event_ms, a1 score)`; `None` when unknown.
    pub rate: Option<Vec<(i64, i64)>>,
    /// A15.
    pub drift: DriftInput,
    /// Key 11 inputs.
    pub trust: TrustInputs,
    /// A4 script baseline.
    pub scripts: Option<ScriptBaseline>,
    /// A7: the suggested reviews of the batch; `None` when
    /// the step suggests none.
    pub reviews: Option<Vec<Review>>,
    /// Inputs the caller could not get.
    pub missing: Vec<Missing>,
    /// Invariant materials.
    pub materials: Materials,
}

impl Default for Extras {
    /// Nothing known: levels and A14 unverified, never released, scans of
    /// any size.
    fn default() -> Self {
        Self {
            levels: None,
            rate: None,
            drift: DriftInput::NeverReleased,
            trust: TrustInputs::default(),
            scripts: None,
            reviews: None,
            missing: Vec::new(),
            materials: Materials::scan_all(),
        }
    }
}

// The replay cursor must be on the current first-parent line. Local
// descendants keep the replay's effective policy until Git releases a new one.
pub(crate) fn trusted_view(r: &dyn BackendRead) -> Result<(Hash, StepView)> {
    let unavailable = || Error::invalid("no verified effective policy for this store head");
    let state = replay::state(r)?.ok_or_else(unavailable)?;
    let genesis = r.genesis_anchor().ok_or_else(unavailable)?;
    // A local gate is the effective state of its own head only: a head that
    // moved past it outside the formal entry has no verified state.
    let local = match r.local().pending {
        Some(p) => replay::local_gate_state(r, &p)?,
        None => None,
    };
    if local.is_some_and(|l| l.head != r.head().commit || l.main != state.commit) {
        return Err(unavailable());
    }
    let mut cursor = r.head().commit;
    loop {
        if cursor == Hash::ZERO {
            return Err(unavailable());
        }
        let c = commit::read_commit(r, &cursor)?;
        if cursor == state.commit {
            if c.git.as_ref().is_none_or(|git| git.commit != state.cursor) {
                return Err(unavailable());
            }
            break;
        }
        if c.git.is_some() {
            return Err(unavailable());
        }
        cursor = c.parents.first().copied().unwrap_or(Hash::ZERO);
    }
    let gate = local.map_or(state.gate, |l| l.gate);
    let view = GateView::load(r, &gate, &genesis, None)?.step_view();
    let held = replay::held_versions(r)?;
    if view.trust.is_none() || view.controls.values().any(|v| {
        !matches!(v, Version::Full(_)) || v.hash().is_ok_and(|h| held.contains(&h))
    }) {
        return Err(unavailable());
    }
    Ok((gate, view))
}

pub(crate) fn local_clock() -> Result<i64> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::invalid("the store clock is before the Unix epoch"))?;
    i64::try_from(now.as_millis()).map_err(|_| Error::Limit {
        what: "store clock",
        max: i64::MAX as u64,
    })
}

fn trusted_extras(
    r: &dyn BackendRead,
    gate: &Hash,
    actor: &str,
    step: &Materialized,
) -> Result<Extras> {
    use crate::grade::{self, RowGrade, Status};
    use crate::j1_state::{GateKey, KEY_STAMP, KEY_WINDOW, WindowEvent};
    let mut leaves = Vec::new();
    prolly::scan(&StoreNodes(r), gate, Some(&[KEY_WINDOW]), &mut |k, v| {
        if !k.starts_with(&[KEY_WINDOW]) {
            return ControlFlow::Break(());
        }
        leaves.push((k.to_vec(), *v));
        ControlFlow::Continue(())
    })?;
    let mut rate = Vec::new();
    for (k, h) in leaves {
        let GateKey::Window { event_ms, actor: writer, .. } = GateKey::decode(&k)? else {
            return Err(corrupt("an event window key is invalid"));
        };
        let obj = r.object(&h)?.filter(|o| o.kind == ObjKind::BLOB && o.repr == Repr::Full)
            .ok_or(corrupt("an event window leaf is missing or unreadable"))?;
        let event = WindowEvent::decode(&obj.bytes)?;
        if writer == actor {
            rate.push((to_i64(event_ms, "window time")?, to_i64(event.score, "window score")?));
        }
    }
    let existing = step.rows.iter().filter(|row| user_table(&row.table) && row.before.is_some());
    let mut levels = Some(Levels::new());
    if existing.clone().next().is_some() {
        let head = r.head();
        let fresh = |s: &grade::Stamp| s.db_root == head.db_root && s.as_of_ms == head.time_ms;
        // A stamp the file holds is taken only as checked in this process
        // (`check_stamp`): a regrade replaces a table that differs.
        let checked = match grade::read_stamp(r)? {
            Some(stamp) if fresh(&stamp) => Some(grade::store::check_stamp(r, stamp)?),
            _ => None,
        };
        match checked {
            Some(g) if fresh(g.stamp()) => {
                match g.stamp().status {
                    Status::Off => {}
                    Status::Ready => {
                        for row in existing {
                            let old = row.before.as_ref().map(Version::hash).transpose()?;
                            let before = match g.row(r, &row.table, &row.id)? {
                                Some(RowGrade::Graded { hash, level, .. }) if Some(hash) == old => level,
                                Some(RowGrade::Unreadable { hash }) if Some(hash) == old => 0,
                                _ => {
                                    levels = None;
                                    break;
                                }
                            };
                            let values = |version: &Version| version.readable().map(|record| {
                                record.fields.iter().map(|field| (field.name.clone(), field.value.clone())).collect::<Vec<_>>()
                            });
                            let same = row.before.as_ref().and_then(values)
                                .is_some_and(|before| Some(before) == row.after.as_ref().and_then(values));
                            if let Some(levels) = &mut levels {
                                levels.insert((row.table.clone(), row.id.clone()), (before, if same { before } else { 0 }));
                            }
                        }
                    }
                    _ => levels = None,
                }
            }
            _ => levels = None,
        }
    }
    let mut has_seal = false;
    let start = [KEY_STAMP, ObjectCode::Seal.code()];
    prolly::scan(&StoreNodes(r), gate, Some(&start), &mut |k, _| {
        has_seal = k.starts_with(&start);
        ControlFlow::Break(())
    })?;
    Ok(Extras {
        levels,
        rate: Some(rate),
        drift: if has_seal { DriftInput::Missing } else { DriftInput::NeverReleased },
        trust: TrustInputs::default(),
        scripts: None,
        reviews: None,
        missing: Vec::new(),
        materials: Materials { scan_limit: super::invariant::SCAN_LIMIT, ..Materials::default() },
    })
}

// ---------------------------------------------------------------- requests and results

/// A local write: its new session header and its operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The entry.
    pub entry: Entry,
    /// Its arguments.
    pub args: OpArgs,
    /// The new session header record (`_sessions`, id = session id); the
    /// commit's session.
    pub header: Record,
    /// The operations, without the header. They may not write `_reports`,
    /// `_claims`, or `_sessions`: the gate writes those.
    pub ops: Vec<WriteOp>,
}

/// What [`apply`] binds to.
#[derive(Clone, Copy, Debug)]
pub struct Intent<'a> {
    /// The head the preview read.
    pub expected_base: Hash,
    /// The preview's `report_hash`.
    pub report_hash: Hash,
    /// The preview's report body: the caller's own canonical bytes.
    pub report_body: &'a [u8],
}

raw_pub! {
/// Test hook of [`Options::before_lock`]. Public with `raw` only.
pub type BeforeLock<'a> = &'a dyn Fn(&mut dyn Backend) -> Result<()>;
}

/// Local numbers for a step that lowers `max_file_bytes`.
///
/// `minimum` is the smallest limit that still fits: `file_bytes` plus the
/// admitted growth plus [`LIMITS_HEADROOM`]. Equal to `new_limit` fits; one
/// byte over does not. The admitted growth counts the step's confirmation
/// rows. These numbers differ per machine and are not part of the report
/// or its hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityDiagnostic {
    /// Store size the check read.
    pub file_bytes: u64,
    /// Admitted growth, confirmation rows included.
    pub admitted_growth: u64,
    /// Smallest `max_file_bytes` that still fits.
    pub minimum: u64,
    /// The step's new `max_file_bytes`.
    pub new_limit: u64,
}

impl CapacityDiagnostic {
    /// The new limit is too small. `minimum == new_limit` still fits.
    #[must_use]
    pub fn refuses(self) -> bool {
        self.minimum > self.new_limit
    }
}

/// What [`capacity_diagnostic`] found, from the same calculation as [`preview`].
#[derive(Debug)]
pub enum CapacityFinding {
    /// The step does not lower `max_file_bytes`. No capacity diagnostic.
    NotLowering,
    /// The step lowers it. `full` is the [`Error::Full`] [`preview`] returns
    /// when [`CapacityDiagnostic::refuses`], and `None` when the new limit fits.
    Lowering {
        /// The four numbers.
        diagnostic: CapacityDiagnostic,
        /// The same `Full` as [`preview`], or `None` when it fits.
        full: Option<Error>,
    },
}

/// Observes a lowered-limit diagnostic inside [`apply`].
///
/// Called for the check before the lock and again at step 7. A generic
/// [`Error::Full`] does not call it.
pub type CapacitySink<'a> = &'a dyn Fn(CapacityDiagnostic);

/// How a write runs.
#[derive(Clone, Copy)]
pub struct Options<'a> {
    /// Local time of the commit.
    pub now_ms: i64,
    /// Publish through [`maint::finish`] with this index configuration.
    pub index: Option<&'a IndexConfig>,
    /// Test sync point: runs after the admission estimate, before the
    /// writer lock is taken (another writer may land here). `raw` only.
    #[cfg(feature = "raw")]
    pub before_lock: Option<BeforeLock<'a>>,
    #[cfg(not(feature = "raw"))]
    pub(crate) before_lock: Option<BeforeLock<'a>>,
    /// Receives each lowered-limit diagnostic. The pre-lock check runs
    /// first; step 7 then replaces it with the transaction's file size.
    /// A generic [`Error::Full`] does not call it. [`preview`] reports the
    /// same numbers through [`capacity_diagnostic`] and does not use this.
    /// The numbers stay out of the report and its hash.
    pub on_capacity: Option<CapacitySink<'a>>,
    /// Test fault: changes the size computed in the lock before it is
    /// compared with the size admitted before the lock. `raw` only.
    #[cfg(feature = "raw")]
    pub size_in_lock: Option<fn(&mut ChangeSize)>,
    #[cfg(not(feature = "raw"))]
    pub(crate) size_in_lock: Option<fn(&mut ChangeSize)>,
}

impl Options<'static> {
    /// At `now_ms`, no index, no hook.
    #[must_use]
    pub fn new(now_ms: i64) -> Self {
        Self {
            now_ms,
            index: None,
            before_lock: None,
            on_capacity: None,
            size_in_lock: None,
        }
    }
}

/// A preview: the report and what the write would ask of the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preview {
    /// The head it read.
    pub base: Hash,
    /// The report.
    pub report: Report,
    /// Its canonical body.
    pub body: Vec<u8>,
    /// `report_hash`.
    pub report_hash: Hash,
    /// Logical size admission counts: the records, the report, the
    /// presented confirmations, the tree nodes, the derived entries, and
    /// room for the index.
    pub admission: ChangeSize,
    /// The same, part by part.
    pub parts: Admission,
}

/// A write that landed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Landed {
    /// The durable commit.
    pub receipt: CommitReceipt,
    /// The new head commit.
    pub commit: Hash,
    /// The report written.
    pub report: Report,
    /// Its hash (the commit's `impact`).
    pub report_hash: Hash,
    /// Root of the step without the report and the confirmations (report
    /// key 20).
    pub operation_root: Hash,
    /// Root of the commit.
    pub landing_root: Hash,
    /// The rows the landing root adds: the report and each confirmation.
    pub added: Vec<Key>,
    /// Each confirmation by `claim_id` ascending, with its state.
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
}

/// Why a local write did not land. Nothing was written.
#[derive(Debug)]
pub enum Refusal {
    /// A storage, input, or state error.
    Error(Error),
    /// The base moved (`at` is `None`), or the report computed in the lock
    /// differs from the caller's body at `at`.
    Stale {
        /// First differing field of the caller's body: key number, then
        /// the list position when the key is a list.
        at: Option<String>,
    },
    /// A presented confirmation is not `ok`: every one, by `claim_id`
    /// ascending, with its state.
    Confirmations(Vec<(Option<Hash>, &'static str)>),
    /// The verdict is `reject`.
    Rejected {
        /// The report computed in the lock.
        report: Box<Report>,
        /// Kinds that rejected.
        classes: Vec<HardClass>,
    },
    /// The verdict asks for confirmation the confirmations do not give.
    Unconfirmed {
        /// The report computed in the lock.
        report: Box<Report>,
        /// The action result.
        approval: Approval,
    },
}

impl Refusal {
    /// The error code: an error's own, `Stale`, or `Invalid`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Error(e) => e.code(),
            Refusal::Stale { .. } => "Stale",
            _ => "Invalid",
        }
    }
}

impl From<Error> for Refusal {
    fn from(e: Error) -> Self {
        Refusal::Error(e)
    }
}

// ---------------------------------------------------------------- store reads

pub(super) fn head_db(r: &dyn BackendRead) -> Result<DbRoot> {
    let head = r.head();
    if head.commit == Hash::ZERO {
        return Ok(DbRoot::default());
    }
    commit::read_db(r, &commit::read_commit(r, &head.commit)?.db_root)
}

fn corrupt(what: &'static str) -> Error {
    Error::Corrupt { page: None, what }
}

pub(super) fn version_of(r: &dyn BackendRead, held: &BTreeSet<Hash>, h: &Hash) -> Result<Version> {
    let o = r.object(h)?.ok_or(corrupt("record version is missing"))?;
    if o.repr == Repr::Masked {
        return Ok(Version::Masked(*h));
    }
    let rec = Record::decode(&o.bytes)?;
    Ok(if held.contains(h) { Version::Held(rec) } else { Version::Full(rec) })
}

pub(super) fn read_table(r: &dyn BackendRead, db: &DbRoot, table: &str, held: &BTreeSet<Hash>, out: &mut Snapshot) -> Result<()> {
    let Some(root) = db.get(table) else { return Ok(()) };
    let mut entries = Vec::new();
    prolly::scan(&StoreNodes(r), &root, None, &mut |k, v| {
        entries.push((k.to_vec(), *v));
        std::ops::ControlFlow::Continue(())
    })?;
    for (k, v) in entries {
        let id = String::from_utf8(k).map_err(|_| corrupt("record key is not utf-8"))?;
        out.insert((table.to_owned(), id), version_of(r, held, &v)?);
    }
    Ok(())
}

fn read_key(r: &dyn BackendRead, db: &DbRoot, key: &Key, held: &BTreeSet<Hash>, out: &mut Snapshot) -> Result<()> {
    if let Some(root) = db.get(&key.0)
        && let Some(v) = prolly::get(&StoreNodes(r), &root, key.1.as_bytes())?
    {
        out.insert(key.clone(), version_of(r, held, &v)?);
    }
    Ok(())
}

fn op_key(op: &WriteOp) -> &Key {
    match op {
        WriteOp::Insert(k, _) | WriteOp::Replace(k, _) | WriteOp::Delete(k) | WriteOp::Patch { key: k, .. } => k,
    }
}

fn user_table(t: &str) -> bool {
    !t.starts_with('_')
}

/// The base snapshot of a step: every row of each user table it writes and
/// of each table an invariant rule guards, and the keys it writes in
/// system tables.
fn rule_tables(cfg: &GuardConfig) -> BTreeSet<String> {
    let mut tables = BTreeSet::new();
    for rule in cfg.rules.values() {
        tables.insert(rule.table.clone());
        if let invariant::RuleKind::RefExists { target, .. } = &rule.kind {
            tables.insert(target.clone());
        }
    }
    tables
}

fn base_of(r: &dyn BackendRead, ops: &[WriteOp], cfg: &GuardConfig) -> Result<Snapshot> {
    let db = head_db(r)?;
    let held = replay::held_versions(r)?;
    let mut whole = rule_tables(cfg);
    let mut keys: BTreeSet<Key> = BTreeSet::new();
    for op in ops {
        let k = op_key(op);
        if user_table(&k.0) {
            whole.insert(k.0.clone());
        } else {
            keys.insert(k.clone());
        }
        if let WriteOp::Insert(_, Version::Full(rec)) | WriteOp::Replace(_, Version::Full(rec)) = op
            && let Ok(super::ControlRow::Guard(super::GuardRow::Invariant { rule, .. })) = super::decode_control(rec)
        {
            whole.insert(rule.table.clone());
            if let invariant::RuleKind::RefExists { target, .. } = &rule.kind {
                whole.insert(target.clone());
            }
        }
    }
    let mut out = Snapshot::new();
    for t in &whole {
        read_table(r, &db, t, &held, &mut out)?;
    }
    for k in keys.iter().filter(|k| !whole.contains(&k.0)) {
        read_key(r, &db, k, &held, &mut out)?;
    }
    Ok(out)
}

/// `_suspends` read from the head as it is: a fixture's step, which has no
/// trusted gate.
fn suspends_of(r: &dyn BackendRead) -> Result<Suspensions> {
    let db = head_db(r)?;
    let held = replay::held_versions(r)?;
    let mut s = Snapshot::new();
    read_table(r, &db, SUSPENDS_TABLE, &held, &mut s)?;
    Ok(Suspensions::from_view(&s))
}

/// Whether session `id` has a header at the head of `r` that reads and
/// parses (not held).
fn parent_readable(r: &dyn BackendRead, held: &BTreeSet<Hash>, id: &Hash) -> Result<bool> {
    let db = head_db(r)?;
    let Some(h) = trash::tree_version(r, &db, SESSIONS_TABLE, &id.to_hex())? else {
        return Ok(false);
    };
    Ok(version_of(r, held, &h)?.readable().is_some_and(|rec| Session::from_record(rec).is_ok()))
}

/// The commit whose rows the trusted gate judged: the local gate's head,
/// or else the replay state's commit; `None` without a replay state.
fn judged_commit(r: &dyn BackendRead) -> Result<Option<Hash>> {
    let Some(state) = replay::state(r)? else { return Ok(None) };
    let local = match r.local().pending {
        Some(p) => replay::local_gate_state(r, &p)?,
        None => None,
    };
    Ok(Some(local.map_or(state.commit, |l| l.head)))
}

/// Rows of the mark table `table` at the head that no gate judged: a commit
/// after the judged one wrote them outside the formal entry.
/// They are read as they are, failing closed: a suspension or a marker
/// stands, a lift does not ([`rows_in_force`]).
fn unjudged_rows(r: &dyn BackendRead, table: &str, held: &BTreeSet<Hash>) -> Result<Snapshot> {
    let mut out = Snapshot::new();
    let Some(judged) = judged_commit(r)? else { return Ok(out) };
    if judged == r.head().commit {
        return Ok(out);
    }
    let head = head_db(r)?;
    let then = if judged == Hash::ZERO { DbRoot::default() } else { commit::read_db(r, &commit::read_commit(r, &judged)?.db_root)? };
    if head.get(table) == then.get(table) {
        return Ok(out);
    }
    let (mut now_rows, mut then_rows) = (Snapshot::new(), Snapshot::new());
    read_table(r, &head, table, held, &mut now_rows)?;
    read_table(r, &then, table, held, &mut then_rows)?;
    for (k, v) in now_rows {
        if then_rows.get(&k).map(Version::hash).transpose()? != Some(v.hash()?) {
            out.insert(k, v);
        }
    }
    Ok(out)
}

/// Whether an unjudged mark row stands: anything but a readable lift.
fn unjudged_stands(v: &Version) -> bool {
    !v.readable().is_some_and(|rec| matches!(systables::Suspension::from_record(rec), Ok(systables::Suspension::Lift { .. })))
}

/// The rows of the mark table `table` in force at the trusted gate root
/// `gate`: the gate's effective rows (a row of an
/// unreleased step is not one), and for `_reverts` every unjudged row that
/// stands ([`unjudged_rows`]). `_suspends` is the effective leaves only:
/// a raw row never suspends or lifts anything here, and
/// the local emergency entries write the effective leaf in the transaction
/// that lands them. A `_suspends` row no gate judged at the head (a commit
/// outside the formal entry wrote it) is not merged in: the read fails
/// closed, and the store needs a trusted rebuild. A version in `held`
/// reads as held.
pub(super) fn rows_in_force(r: &dyn BackendRead, gate: &Hash, table: &str, held: &BTreeSet<Hash>) -> Result<Snapshot> {
    let mut out = crate::j1_step::effective_marks(r, gate, table, held)?;
    if table == SUSPENDS_TABLE {
        if !unjudged_rows(r, table, held)?.is_empty() {
            return Err(Error::invalid(
                "suspends-unjudged: a _suspends row at the head was written outside the formal entry; \
                 the store needs a trusted rebuild",
            ));
        }
        return Ok(out);
    }
    for (k, v) in unjudged_rows(r, table, held)? {
        if unjudged_stands(&v) {
            out.entry(k).or_insert(v);
        }
    }
    Ok(out)
}

/// Whether a raw `_reverts` row at the head is not the one in force at the
/// trusted gate root `gate`, either side absent included: the
/// grade reads the raw rows, so its levels are not the gate's then.
pub(super) fn markers_diverge(r: &dyn BackendRead, gate: &Hash, held: &BTreeSet<Hash>) -> Result<bool> {
    let mut raw = Snapshot::new();
    read_table(r, &head_db(r)?, systables::REVERTS_TABLE, held, &mut raw)?;
    let in_force = rows_in_force(r, gate, systables::REVERTS_TABLE, held)?;
    if raw.len() != in_force.len() {
        return Ok(true);
    }
    for (k, v) in &raw {
        if in_force.get(k).map(Version::hash).transpose()? != Some(v.hash()?) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The suspensions in force at the trusted gate root `gate`:
/// [`rows_in_force`] of `_suspends`, the effective leaves, so a
/// suspension or a lift whose step was not released changes no standing; a
/// row in force that cannot be read (held or masked) leaves every standing
/// unknown.
fn suspends_at(r: &dyn BackendRead, gate: &Hash) -> Result<Suspensions> {
    let held = replay::held_versions(r)?;
    Ok(Suspensions::from_view(&rows_in_force(r, gate, SUSPENDS_TABLE, &held)?))
}

// ---------------------------------------------------------------- the judgement

/// The step signers, derived from the step: every new readable
/// session header of the change list (not the synthetic one), and every
/// key the view holds for those actors.
#[must_use]
pub fn step_signers(step: &Materialized, view: Option<&TrustView>) -> StepSigners {
    let mut out = StepSigners::default();
    for r in step.rows.iter().filter(|r| r.table == SESSIONS_TABLE && r.before.is_none()) {
        let Some(s) = r.after.as_ref().and_then(Version::readable).and_then(|rec| Session::from_record(rec).ok()) else {
            continue;
        };
        if s.actor == UNATTRIBUTED_ACTOR {
            continue;
        }
        if let Some(v) = view {
            out.keys.extend(v.keys_of(&s.actor));
        }
        out.actors.insert(s.actor);
    }
    out
}

/// Whether every new session header of the step can be read and parsed.
/// When one cannot, the step's signers are unknown and no confirmation of
/// it counts (unverified gives no right): `confirm-self` cannot be ruled
/// out.
#[must_use]
pub fn signers_known(step: &Materialized) -> bool {
    step.rows.iter().filter(|r| r.table == SESSIONS_TABLE && r.before.is_none()).all(|r| {
        r.after.as_ref().and_then(Version::readable).is_some_and(|rec| Session::from_record(rec).is_ok())
    })
}

/// One step judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// The materialized step.
    pub step: Materialized,
    /// The report (verdict without confirmations).
    pub report: Report,
    /// The gate decision without confirmations.
    pub decision: hard_reject::Decision,
    /// The confirmation event of the step.
    pub event: Event,
    /// The group of the nominal header when it is new in the step.
    pub own: Option<GroupKey>,
    /// [`signers_known`] of the step.
    pub signers_known: bool,
}

fn hit(code: &str, table: Option<&str>, target: Option<&str>, unit: &str) -> Result<Hit> {
    Ok(Hit {
        instance: ReasonInstance::new(code, table, None, target)?,
        raw: Severity::Reject,
        unit: Value::Str(unit.to_owned()),
        sample: None,
    })
}

/// Whether the step is a legal unfreeze and nothing else:
/// the `_guard/freeze` transition, the nominal session's own new header,
/// and the rows the change list leaves out (new reports, readable confirm
/// claims). Any other change in the same step is judged under the freeze
/// in force before it, a change of the effective anchor chain included
/// (`anchor_changed`): no combined transition is allowed.
fn unfreeze_only(step: &Materialized, edit: Option<emergency::FreezeEdit>, anchor_changed: bool) -> bool {
    let own = step.nominal.session.to_hex();
    edit == Some(emergency::FreezeEdit::Unfreeze)
        && !anchor_changed
        && step.rows.iter().all(|r| {
            (r.table == super::GUARD_TABLE && r.id == emergency::FREEZE_ROW)
                || (r.table == SESSIONS_TABLE && r.id == own && r.before.is_none())
                || super::excluded(&r.table, r.before.as_ref(), r.after.as_ref())
        })
}

/// Hits of the emergency state (kind 6): a frozen store unless the step is
/// a legal unfreeze and nothing else ([`unfreeze_only`]); a suspended
/// session, or one whose standing is unknown (unverified evidence gives no
/// right to write). A local step never moves the anchor chain.
fn state_hits(view: &StepView, suspensions: &Suspensions, step: &Materialized, sessions: &[Hash]) -> Result<Vec<Hit>> {
    state_hits_with(view, suspensions, step, sessions, false)
}

/// [`state_hits`] of a step that may also move the effective anchor chain
/// (`anchor_changed`: a Git step's `trust/anchor.vtx` extends it).
fn state_hits_with(
    view: &StepView, suspensions: &Suspensions, step: &Materialized, sessions: &[Hash], anchor_changed: bool,
) -> Result<Vec<Hit>> {
    let mut out = Vec::new();
    let none = |_: &PublicKey| -> Option<Role> { None };
    let rf;
    let roles: emergency::Roles<'_> = match &view.trust {
        Some(t) => {
            rf = emergency::view_roles(t);
            &rf
        }
        None => &none,
    };
    if emergency::is_frozen(emergency::effective_freeze(&view.controls)?.as_ref())
        && !unfreeze_only(step, emergency::step_freeze(&view.controls, &step.rows, roles)?, anchor_changed)
    {
        out.push(hit("store-frozen", None, None, "store-frozen")?);
    }
    for s in sessions {
        if matches!(suspensions.standing(s), Standing::Suspended | Standing::Unknown) {
            let id = s.to_hex();
            out.push(hit("session-suspended", Some(SESSIONS_TABLE), Some(&id), &id)?);
        }
    }
    Ok(out)
}

/// The A10 reasons of the emergency rows that `off = ["a10"]` kept out of
/// the detection: an inserted `Suspend` is `a10-rule-tightened`
/// high, a `_suspends` or `_guard/freeze` row that cannot be read is
/// `a10-unverified`, as the detectors give them with A10 on.
fn silenced_emergency(
    controls: &Snapshot, step: &Materialized, roles: emergency::Roles<'_>, det: &mut super::Detection,
) -> Result<()> {
    let unverified = |det: &mut super::Detection, table: &str, id: &str| -> Result<()> {
        det.hits.push(Hit {
            instance: ReasonInstance::new("a10-unverified", Some(table), None, Some(id))?,
            raw: Severity::Low,
            unit: Value::List(vec![Value::Str(table.to_owned()), Value::Str(id.to_owned())]),
            sample: Some(super::Sample::new(table, id, None)),
        });
        det.unverified.push(UnverifiedRow { name: "a10".to_owned(), cause: super::UnverifiedCause::MaskedInput });
        Ok(())
    };
    for r in step.rows.iter().filter(|r| r.table == SUSPENDS_TABLE) {
        match emergency::classify_suspends_row(r)? {
            emergency::SuspendEdit::Suspend(_) => det.hits.push(Hit {
                instance: ReasonInstance::new("a10-rule-tightened", Some(&r.table), None, Some(&r.id))?,
                raw: Severity::High,
                unit: Value::Null,
                sample: Some(super::Sample::new(&r.table, &r.id, None)),
            }),
            emergency::SuspendEdit::Unverified => unverified(det, &r.table, &r.id)?,
            _ => {}
        }
    }
    if emergency::step_freeze(controls, &step.rows, roles)? == Some(emergency::FreezeEdit::Unverified) {
        unverified(det, super::GUARD_TABLE, emergency::FREEZE_ROW)?;
    }
    Ok(())
}

/// The `_suspends` findings of a step against the effective rows `marks`
/// before it ([`emergency::mark_findings`]), as reject hits: a row
/// that would replace an effective one, a lift of what is not in force.
fn mark_hits(marks: &Snapshot, rows: &[super::Row]) -> Result<Vec<Hit>> {
    let mut out = Vec::new();
    for (code, id) in emergency::mark_findings(marks, rows)? {
        out.push(if code == "append-only" {
            Hit {
                instance: ReasonInstance::new(code, Some(SUSPENDS_TABLE), None, None)?,
                raw: Severity::Reject,
                unit: Value::List(vec![Value::Str(SUSPENDS_TABLE.to_owned()), Value::Str(id.clone())]),
                sample: Some(super::Sample::new(SUSPENDS_TABLE, &id, None)),
            }
        } else {
            hit(code, Some(SUSPENDS_TABLE), Some(&id), &id)?
        });
    }
    Ok(out)
}

/// Hits of a local step's declarations (the normal entry refuses
/// what its header does not declare): a write outside `touched` is
/// `declaration-mismatch`, a deletion without a `deletes` entry
/// `undeclared-delete`. The step's own new headers are not changes to
/// declare.
fn declaration_hits(header: &Session, step: &Materialized) -> Result<Vec<Hit>> {
    let mut out = Vec::new();
    for r in &step.rows {
        if r.table == SESSIONS_TABLE && r.before.is_none() {
            continue;
        }
        // A revert's own marker names the session whose header would have
        // to declare it; like the replay's author rule, it is not a change
        // to declare. Only the revert entry writes `_reverts`.
        if own_marker(step, r) {
            continue;
        }
        let key = (r.table.clone(), r.id.clone());
        let code = if r.after.is_none() {
            if header.reason_for(&r.table, &r.id).is_some() {
                continue;
            }
            "undeclared-delete"
        } else {
            if header.touched.contains(&key) {
                continue;
            }
            "declaration-mismatch"
        };
        out.push(Hit {
            instance: ReasonInstance::new(code, Some(&r.table), None, None)?,
            raw: Severity::Reject,
            unit: Value::List(vec![Value::Str(r.table.clone()), Value::Str(r.id.clone())]),
            sample: Some(super::Sample::new(&r.table, &r.id, None)),
        });
    }
    Ok(out)
}

/// A new readable `_reverts` row whose `by_session` is the step's nominal
/// session, in a step whose nominal kind is `revert`.
fn own_marker(step: &Materialized, r: &super::Row) -> bool {
    step.nominal.kind == super::OpKind::Revert
        && r.table == systables::REVERTS_TABLE
        && r.before.is_none()
        && r.after.as_ref().and_then(Version::readable).and_then(|rec| Revert::from_record(rec).ok())
            .is_some_and(|rv| rv.by_session == step.nominal.session)
}

/// What a step's `_reverts` changes do to testimony: the
/// claims of the sessions whose marker it adds lose their force, those of
/// the sessions whose marker it removes regain it (key 11), and the grades
/// that rest on them may move on rows the step does not write; the step's
/// levels are then not known in full, so A1 and A7 are unverified rather
/// than judged on levels that miss those drops.
fn marker_effects(r: &dyn BackendRead, rows: &[super::Row], marks: &Snapshot, extras: &mut Extras) -> Result<()> {
    // The difference of the reverted sessions the markers in force name,
    // before and after the step: a second marker of a session that
    // is already reverted takes nothing more, and removing one of two
    // markers of a session gives nothing back.
    let mut after = marks.clone();
    for row in rows.iter().filter(|row| row.table == systables::REVERTS_TABLE) {
        let k = (row.table.clone(), row.id.clone());
        match &row.after {
            Some(v) => after.insert(k, v.clone()),
            None => after.remove(&k),
        };
    }
    // A marker in force that cannot be read (masked, held) names no session
    // here, so the difference is never below what the step does: at worst
    // it counts a session that marker already reverts.
    let (was, _) = crate::j1_step::reverted_by(marks);
    let (now, _) = crate::j1_step::reverted_by(&after);
    let lost: BTreeSet<Hash> = now.difference(&was).copied().collect();
    let gained: BTreeSet<Hash> = was.difference(&now).copied().collect();
    if lost.is_empty() && gained.is_empty() {
        return Ok(());
    }
    // A marker takes the force from the claims made in the session it names
    // (the claim's own `session`, as the evidence table reads a revert).
    let mut rows = Snapshot::new();
    read_table(r, &head_db(r)?, CLAIMS_TABLE, &replay::held_versions(r)?, &mut rows)?;
    let (mut n_lost, mut n_gained, mut unknown) = (0i64, 0i64, 0i64);
    for v in rows.values() {
        match v.readable().map(SignedClaim::from_record) {
            Some(Ok(c)) => {
                n_lost += i64::from(lost.contains(&c.claim.session));
                n_gained += i64::from(gained.contains(&c.claim.session));
            }
            _ => unknown += 1,
        }
    }
    // Each claim that cannot be read may be one of them: every one counts
    // on each side that names a session (one per claim, not
    // one for all), so the numbers are never below what the step does.
    let (lost, gained) = (
        n_lost + if lost.is_empty() { 0 } else { unknown },
        n_gained + if gained.is_empty() { 0 } else { unknown },
    );
    extras.trust = TrustInputs { audits_invalidated: lost, claims_gained: gained, claims_lost: lost };
    extras.levels = None;
    Ok(())
}

/// The A12 scope the step declares (A12): the `scope` of the
/// nominal session's header when that header is new in the step, can be
/// read, and names no grant. `None` (undeclared, `low`) when there is no
/// such header, it has no scope, or the scope has no condition. A header
/// with a grant stays undeclared until the grant's own scope is read
/// (T3b); its session scope is not used in its place.
fn declared_scope(step: &Materialized) -> Option<ScopeQuery> {
    let own_id = step.nominal.session.to_hex();
    let rec = step
        .rows
        .iter()
        .find(|r| r.table == SESSIONS_TABLE && r.id == own_id && r.before.is_none())
        .and_then(|r| r.after.as_ref())
        .and_then(Version::readable)?;
    let s = Session::from_record(rec).ok()?;
    if s.grant.is_some() {
        return None;
    }
    match ScopeQuery::parse(s.scope.as_deref()?) {
        ScopeQuery::Empty => None,
        q => Some(q),
    }
}

/// Every input of one judgement.
pub struct StepInput<'a> {
    /// The view before the step.
    pub view: &'a StepView,
    /// The base snapshot.
    pub base: &'a Snapshot,
    /// The operations, the headers included.
    pub ops: &'a [WriteOp],
    /// Who commits.
    pub committer: Committer,
    /// The entry and its arguments.
    pub entry: Entry,
    /// Its arguments.
    pub args: OpArgs,
    /// The operation root (report key 20).
    pub op_root: Hash,
    /// Decision time.
    pub t_ms: i64,
    /// Detector inputs.
    pub extras: &'a Extras,
    /// Hits found by the caller: the emergency state (kind 6) and a local
    /// step's declarations (kind 5).
    pub state: Vec<Hit>,
}

/// Judges one step: materialization, detectors with the roles of the view,
/// invariants of the rules in force after the step (new or changed rules
/// on their whole table), the built-in rules, the emergency hits, and the
/// gate without confirmations.
///
/// # Errors
///
/// As the stages.
pub fn judge(input: StepInput<'_>) -> Result<Judgement> {
    judge_with(input, None, None, None)
}

/// What the grant a replayed step's nominal header cites adds to its
/// judgement: A12 reads the grant's scope, its reasons join
/// the gate at `reject`, and an allowed grant covers A1.
struct GrantPart {
    scope: Option<ScopeQuery>,
    hits: Vec<Hit>,
    covers_a1: bool,
}

/// `exempt`: the one row the local Tighten entry writes besides its header:
/// the detectors do not see it, so it gives no reason of
/// its own; everything else of the step is judged as usual.
fn judge_with(
    input: StepInput<'_>, grant: Option<&GrantPart>, reverted: Option<&Snapshot>, exempt: Option<&Key>,
) -> Result<Judgement> {
    let view = input.view;
    let step = materialize(input.base, input.ops, input.committer)?;
    let det_step;
    let det_rows: &Materialized = match exempt {
        Some(k) => {
            det_step = Materialized {
                nominal: step.nominal.clone(),
                rows: step.rows.iter().filter(|r| (&r.table, &r.id) != (&k.0, &k.1)).cloned().collect(),
                revert_sessions: step.revert_sessions.clone(),
                revert_semantics: step.revert_semantics,
            };
            &det_step
        }
        None => &step,
    };
    let cfg = GuardConfig::from_effective(&view.controls)?;
    let groups = step.groups(input.base, &cfg.groups)?;
    let none = |_: &PublicKey| -> Option<Role> { None };
    let rf;
    let roles: emergency::Roles<'_> = match &view.trust {
        Some(t) => {
            rf = emergency::view_roles(t);
            &rf
        }
        None => &none,
    };
    let declared = declared_scope(&step);
    let allows = |_: &str, rec: &Record| declared.as_ref().is_some_and(|q| q.allows(rec));
    let grant_scope = grant.and_then(|g| g.scope.as_ref());
    let allows_grant = |_: &str, rec: &Record| grant_scope.is_some_and(|q| q.allows(rec));
    let scope = match (grant, declared.is_some()) {
        (Some(_), _) => Scope::Grant(&allows_grant),
        (None, true) => Scope::Session(&allows),
        (None, false) => Scope::Undeclared,
    };
    let det_input = DetectInput {
        base: input.base,
        step: det_rows,
        groups: &groups,
        config: &cfg,
        controls: &view.controls,
        levels: input.extras.levels.as_ref(),
        trust: input.extras.trust,
        scripts: input.extras.scripts.as_ref(),
        reviews: input.extras.reviews.as_deref(),
        anchor_extended: false,
        scope,
        rate: input.extras.rate.as_ref().map(|h| RateInput {
            t_ms: input.t_ms,
            history: h.clone(),
        }),
        drift: input.extras.drift.clone(),
        missing: &input.extras.missing,
        roles,
    };
    let mut det = detect(&det_input)?;
    // `_guard.detectors.off` silences no reason of an emergency row
    // in a judgement (the release reasons are on in the detectors already):
    // a suspension or a row that cannot be read never takes effect
    // reasonless because A10 is off.
    if cfg.detectors.off.iter().any(|d| d == "a10") {
        silenced_emergency(&view.controls, det_rows, roles, &mut det)?;
    }
    // Invariants: the rules in force after the step; a new or changed rule
    // is judged on its whole table.
    let after = release_controls(&view.controls, &step.rows, true)?;
    let cfg_after = GuardConfig::from_effective(&after)?;
    let new_rules: BTreeSet<String> =
        cfg_after.rules.iter().filter(|(id, r)| cfg.rules.get(*id) != Some(*r)).map(|(id, _)| id.clone()).collect();
    let overlay = apply_ops(input.base, input.ops)?;
    let inv_step = invariant::Step {
        base: input.base,
        overlay: &overlay,
        materials: &input.extras.materials,
        new_rules: &new_rules,
    };
    let mut inv_rows = Vec::new();
    let mut unverified: Vec<UnverifiedRow> = det.unverified.clone();
    for rule in cfg_after.rules.values() {
        let o = invariant::evaluate_step(rule, &inv_step)?;
        if let Some(baseline) = reverted {
            let current = invariant::revert_basis(rule, invariant::Root::of(input.base), &o, &input.extras.materials)?;
            let prior = invariant::revert_basis(rule, invariant::Root::of(baseline), &o, &input.extras.materials)?;
            let check = invariant::revert_check(&o, &current, &prior)?;
            det.hits.extend(o.revert_hits(&check)?);
        } else {
            det.hits.extend(o.hits()?);
        }
        inv_rows.push(o.report_row());
        unverified.extend(o.unverified_rows());
    }
    // Built-in rules: refused when the step writes what
    // they read.
    let anchor = view.trust.as_ref().map(TrustView::anchor);
    for (rule, status) in builtin_check(&view.controls, &step.rows, anchor)? {
        let code = if status == InvariantStatus::Violated { "inv-violated" } else { "inv-unverified" };
        det.hits.push(hit(code, Some(super::GUARD_TABLE), Some(rule), rule)?);
    }
    det.hits.extend(input.state);
    if let Some(g) = grant {
        det.hits.extend(g.hits.iter().cloned());
    }
    let gate = hard_reject::Gate {
        reasons: det.reasons()?,
        failures: Vec::new(),
        exceptions: hard_reject::Exceptions {
            grant_covers_a1: grant.is_some_and(|g| g.covers_a1),
            revert_proven: reverted.is_some(),
        },
        confirmed: None,
    };
    let decision = hard_reject::decide(&gate)?;
    let leaves = |t: &str| -> Result<Vec<(String, Hash)>> {
        let mut out = Vec::new();
        for ((table, id), v) in &view.controls {
            if table == t {
                out.push((id.clone(), v.hash()?));
            }
        }
        Ok(out)
    };
    let policy = projected_policy(&leaves(super::GUARD_TABLE)?, &leaves(super::POLICY_TABLE)?, &leaves(super::SCHEMA_TABLE)?)?;
    let anchor_id = view.trust.as_ref().map_or(Hash::ZERO, |t| t.anchor().anchor_id());
    let trust_view = projected_trust_view(&anchor_id, &leaves(super::ACTORS_TABLE)?)?;
    let n = &step.nominal;
    let mut report = Report::new(
        Op {
            kind: n.kind,
            params: step.revert_sessions.clone(),
            entry: input.entry,
            args: input.args,
        },
        n.session,
        &n.actor,
        &n.instruction_ref,
        policy,
        trust_view,
        step.change_digest()?,
        input.op_root,
    );
    report.groups = groups;
    report.fields = det.fields.clone();
    report.trust = det.trust.clone();
    report.drift = det.drift.clone();
    report.rate = det.rate.clone();
    report.invariants = inv_rows;
    report.reasons = decision.reasons.clone();
    report.unverified = unverified;
    report.disabled = det.disabled.clone();
    report.budget = step.budget()?;
    report.verdict = decision.verdict;
    let own_id = n.session.to_hex();
    let own = step
        .rows
        .iter()
        .find(|r| r.table == SESSIONS_TABLE && r.id == own_id && r.before.is_none())
        .and_then(|r| r.after.as_ref())
        .map(|a| group_of(SESSIONS_TABLE, a, &cfg.groups));
    let signers = step_signers(&step, view.trust.as_ref());
    let event = Event::from_report(&report, step.change_digest()?, own.as_ref(), signers, false)?;
    let known = signers_known(&step);
    Ok(Judgement {
        step,
        report,
        decision,
        event,
        own,
        signers_known: known,
    })
}

/// Every confirmation in one state, by `claim_id` ascending, and the
/// action with none of them counted.
fn none_count(event: &Event, claims: &[(SignedClaim, Hash)], state: &'static str) -> (States, Approval) {
    let mut states: States = claims.iter().map(|(c, _)| (c.claim.id().ok(), state)).collect();
    states.sort_by_key(|s| s.0);
    (states, authorization::approval(event, &[]))
}

/// The confirmations of a judged step: each judged, by `claim_id`
/// ascending, and the action. Without a trust view no confirmation counts
/// (`unknown-actor`); when the step's signers are unknown
/// ([`signers_known`]) none counts either (`confirm-self`).
fn confirmations_of(
    judged: &Judgement,
    view: &StepView,
    candidate: Option<&TrustView>,
    claims: &[(SignedClaim, Hash)],
    event_ms: i64,
    ci: bool,
) -> Result<(States, Approval)> {
    let mut table = Table::new();
    for (c, h) in claims {
        table.claim(c, *h)?;
    }
    confirmations_with_table(judged, view, candidate, claims, event_ms, ci, &table)
}

fn confirmations_with_table(
    judged: &Judgement,
    view: &StepView,
    candidate: Option<&TrustView>,
    claims: &[(SignedClaim, Hash)],
    event_ms: i64,
    ci: bool,
    table: &Table<'_>,
) -> Result<(States, Approval)> {
    let event = &judged.event;
    let Some(gate) = &view.trust else {
        return Ok(none_count(event, claims, "unknown-actor"));
    };
    if !judged.signers_known {
        return Ok(none_count(event, claims, ConfirmStatus::SelfSigned.code()));
    }
    let at = Arrival {
        gate,
        candidate,
        table,
        event_ms,
        t_ms: event_ms,
        ci,
    };
    let refs: Vec<&SignedClaim> = claims.iter().map(|(c, _)| c).collect();
    let d = authorization::decide(event, &at, &refs)?;
    let states = d.confirmations.iter().map(|j| (j.id, j.standing.code())).collect();
    Ok((states, d.approval))
}

fn trusted_confirmations(
    r: &dyn BackendRead,
    gate: &Hash,
    judged: &Judgement,
    view: &StepView,
    presented: &[(SignedClaim, Hash)],
    event_ms: i64,
) -> Result<(States, Approval)> {
    if presented.is_empty() {
        return confirmations_of(judged, view, None, presented, event_ms, false);
    }
    let db = head_db(r)?;
    let held = replay::held_versions(r)?;
    let mut rows = Snapshot::new();
    read_table(r, &db, CLAIMS_TABLE, &held, &mut rows)?;
    let mut stored = BTreeMap::new();
    for ((_, id), version) in rows {
        let hash = version.hash()?;
        let record = version.readable().ok_or_else(|| Error::invalid("claim standing is unreadable"))?;
        let claim = SignedClaim::from_record(record)?;
        let claim_id = claim.claim.id()?;
        if id != claim_id.to_hex() {
            return Err(corrupt("claim is stored under another id"));
        }
        stored.insert(claim_id, (claim, hash));
    }
    let mut table = Table::new();
    for (id, (claim, hash)) in &stored {
        table.claim(claim, *hash)?;
        if let Some(stamp) = crate::j1_step::stored_stamp(r, gate, ObjectCode::Claim, id)? {
            table.first_seen(*id, stamp.event_ms);
        } else if let Some(seq) = history::history(r, CLAIMS_TABLE, &id.to_hex())?.iter().find(|v| v.version == Some(*hash)) {
            let first = history::commit_at(r, seq.seq)?.ok_or(corrupt("claim first appearance is not indexed"))?;
            table.first_seen(*id, first.time_ms);
        }
    }
    // The markers in force: a marker of an unreleased step voids
    // no testimony; one in force that cannot be read fails closed.
    for version in rows_in_force(r, gate, systables::REVERTS_TABLE, &held)?.values() {
        let record = version.readable().ok_or_else(|| Error::invalid("claim session standing is unreadable"))?;
        table.revert(Revert::from_record(record)?.session);
    }
    let mut ids = BTreeSet::new();
    for (claim, hash) in presented {
        let id = claim.claim.id()?;
        if !ids.insert(id) {
            return Err(Error::invalid("a confirmation was supplied more than once"));
        }
        if let Some((old, _)) = stored.get(&id) {
            if old != claim {
                return Ok(none_count(&judged.event, presented, "stored-claim-mismatch"));
            }
            // A claim with no first stamp (one P1 of a purge wrote: P1
            // stamps nothing) is judged again at this
            // event's time here; the formal local write refuses it as
            // `stored-claim-unverified`. Neither accepts what the judge
            // refuses.
            if let Some(stamp) = crate::j1_step::stored_stamp(r, gate, ObjectCode::Claim, &id)?
                && !stamp.counts() {
                return Ok(none_count(&judged.event, presented, "stored-claim-unverified"));
            }
        } else {
            table.claim(claim, *hash)?;
        }
    }
    confirmations_with_table(judged, view, None, presented, event_ms, false, &table)
}

fn ok_code() -> &'static str {
    ConfirmStatus::Ok.code()
}

// ---------------------------------------------------------------- plan

type TableEdits = BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>>;

/// Each confirmation by `claim_id` ascending, with its state.
pub(super) type States = Vec<(Option<Hash>, &'static str)>;

/// The tables, the new tree nodes, and the root of a planned commit.
type Rooted = (Vec<(String, Hash)>, Vec<(Hash, Vec<u8>)>, Hash);

/// The tables, the new tree nodes, and the root after `edits` on `db`.
fn rooted(r: &dyn BackendRead, db: &DbRoot, edits: &TableEdits) -> Result<Rooted> {
    let src = StoreNodes(r);
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    let mut nodes = Vec::new();
    for (t, e) in edits {
        let root = tables.get(t).copied().unwrap_or_else(prolly::empty_root);
        let up = prolly::apply(&src, &root, e)?;
        nodes.extend(up.nodes);
        if up.root == prolly::empty_root() {
            tables.remove(t);
        } else {
            tables.insert(t.clone(), up.root);
        }
    }
    let tables: Vec<(String, Hash)> = tables.into_iter().collect();
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    let root = DbRoot::new(&pairs)?.hash()?;
    Ok((tables, nodes, root))
}

struct Planned {
    base: Hash,
    time_ms: i64,
    view: StepView,
    judged: Judgement,
    body: Vec<u8>,
    hash: Hash,
    header_id: Hash,
    /// Every full record the step stores (the header and the operations).
    records: Vec<Record>,
    op_root: Hash,
    trusted_gate: Option<Hash>,
    undelete: Option<trash::UndeleteSelection>,
    local_delta: Option<LocalDelta>,
    /// A local revert the independent check proved.
    proven_revert: bool,
}

#[derive(Clone, Copy)]
enum LocalStep<'a> {
    Fixture(&'a Request, &'a dyn ViewSource, &'a Extras, WriteClass),
    Formal(&'a Request, &'a LocalRead, &'a [SignedClaim]),
    Undelete(&'a trash::UndeleteRequest, Option<(&'a dyn ViewSource, &'a Extras)>),
    /// A local revert: the request the engine generated from its
    /// plan, judged like a formal write, proven by the independent check.
    Revert(&'a Request, &'a LocalRead, &'a [SignedClaim], &'a super::revert::LocalRevert),
    /// A local Tighten: the engine's request of one header and one
    /// emergency row, judged like a formal write except that the action row
    /// gives no reason and a frozen store does not stop it.
    Tighten(&'a Request, &'a LocalRead),
}

impl LocalStep<'_> {
    fn class(self) -> WriteClass {
        match self {
            Self::Fixture(_, _, _, class) => class,
            Self::Undelete(..) | Self::Revert(..) | Self::Tighten(..) => WriteClass::Remedy,
            Self::Formal(..) => WriteClass::Normal,
        }
    }

    fn capacity(self) -> bool {
        matches!(self, Self::Fixture(_, _, _, WriteClass::Remedy))
    }

    fn time(self, fixture_time: i64) -> Result<i64> {
        match self {
            Self::Fixture(..) | Self::Undelete(_, Some(_)) | Self::Formal(..) | Self::Revert(..) | Self::Tighten(..) => {
                Ok(fixture_time)
            }
            _ => local_clock(),
        }
    }
}

fn check_request(req: &Request) -> Result<Hash> {
    if req.header.table != SESSIONS_TABLE {
        return Err(Error::invalid("the header is not a _sessions record"));
    }
    let s = Session::from_record(&req.header)?;
    if s.actor == UNATTRIBUTED_ACTOR {
        return Err(Error::invalid("a local write needs an ordinary header"));
    }
    let id = s.id()?;
    if req.header.id != id.to_hex() {
        return Err(Error::invalid("the header record id is not its session id"));
    }
    for op in &req.ops {
        let k = op_key(op);
        if [REPORTS_TABLE, CLAIMS_TABLE, SESSIONS_TABLE].contains(&k.0.as_str()) {
            return Err(Error::invalid("a local write's operations do not write _reports, _claims, or _sessions"));
        }
        if let WriteOp::Insert(_, v) | WriteOp::Replace(_, v) = op
            && !matches!(v, Version::Full(_))
        {
            return Err(Error::invalid("a local write stores full versions only"));
        }
    }
    Ok(id)
}

fn plan(r: &dyn BackendRead, action: LocalStep<'_>, now_ms: i64) -> Result<Planned> {
    let generated;
    let mut undelete = None;
    let req = match action {
        LocalStep::Fixture(req, ..) | LocalStep::Formal(req, ..) => {
            if req.entry == Entry::Undelete || matches!(req.args, OpArgs::Undelete(_)) {
                return Err(Error::invalid("undelete requires its own gate entry"));
            }
            req
        }
        LocalStep::Tighten(req, _) => {
            if !matches!(req.entry, Entry::Suspend | Entry::Freeze) {
                return Err(Error::invalid("a local tighten comes through suspend or freeze"));
            }
            req
        }
        LocalStep::Revert(req, ..) => {
            if !matches!(req.entry, Entry::RevertSessions | Entry::RestoreAt) {
                return Err(Error::invalid("a local revert comes through revert-sessions or restore-at"));
            }
            req
        }
        LocalStep::Undelete(request, _) => {
            let s = Session::from_record(&request.header)?;
            let key = (request.table.clone(), request.id.clone());
            if s.kind != crate::session::SessionKind::Revert || s.grant.is_some() || s.proposal_hash.is_some()
                || !s.deletes.is_empty() || s.touched.as_slice() != std::slice::from_ref(&key) {
                return Err(Error::invalid("undelete needs a new revert header declaring this record only"));
            }
            let selected = trash::select_undelete(r, &request.table, &request.id, request.version)?;
            generated = Request {
                entry: Entry::Undelete,
                args: OpArgs::Undelete(vec![(key.0.clone(), key.1.clone(), selected.version)]),
                header: request.header.clone(),
                ops: vec![WriteOp::Insert(key, Version::Full(selected.record.clone()))],
            };
            undelete = Some(selected);
            &generated
        }
    };
    let header_id = check_request(req)?;
    let head = r.head();
    let (trusted_gate, view) = match action {
        LocalStep::Fixture(_, views, _, _) | LocalStep::Undelete(_, Some((views, _))) => (None, views.view(r)?),
        LocalStep::Formal(_, read, _) | LocalStep::Revert(_, read, _, _) | LocalStep::Tighten(_, read) => {
            (Some(read.base.gate), read.view.clone())
        }
        _ => {
            let (gate, view) = trusted_view(r)?;
            (Some(gate), view)
        }
    };
    let cfg = GuardConfig::from_effective(&view.controls)?;
    let mut ops = vec![WriteOp::Insert(
        (SESSIONS_TABLE.to_owned(), req.header.id.clone()),
        Version::Full(req.header.clone()),
    )];
    ops.extend(req.ops.iter().cloned());
    let base = base_of(r, &ops, &cfg)?;
    let overlay = apply_ops(&base, &ops)?;
    let mut edits = TableEdits::new();
    let mut records = Vec::new();
    for (k, v) in &overlay {
        let h = match v {
            None => None,
            Some(Version::Full(rec)) => {
                records.push(rec.clone());
                Some(rec.hash()?)
            }
            Some(_) => return Err(Error::invalid("a local write stores full versions only")),
        };
        edits.entry(k.0.clone()).or_default().insert(k.1.as_bytes().to_vec(), h);
    }
    let db = head_db(r)?;
    let (_, _, op_root) = rooted(r, &db, &edits)?;
    let time_ms = commit::local_time(&[head.time_ms], action.time(now_ms)?)?;
    let s = Session::from_record(&req.header)?;
    if trusted_gate.is_some() && let Some(parent) = s.parent {
        let held = replay::held_versions(r)?;
        let parent = trash::tree_version(r, &db, SESSIONS_TABLE, &parent.to_hex())?
            .ok_or_else(|| Error::invalid("the parent session has no header"))?;
        if version_of(r, &held, &parent)?.readable().map(Session::from_record).transpose()?.is_none() {
            return Err(Error::invalid("the parent session header is unreadable"));
        }
    }
    let mut sessions = vec![header_id];
    sessions.extend(s.parent);
    let probe = materialize(&base, &ops, Committer::Local(header_id))?;
    let suspensions = match &trusted_gate {
        Some(g) => suspends_at(r, g)?,
        None => suspends_of(r)?,
    };
    let mut state = state_hits(&view, &suspensions, &probe, &sessions)?;
    // A legal Tighten is not stopped by the freeze itself; the suspension
    // of its header or parent, its declarations, and every other reject
    // still are.
    if matches!(action, LocalStep::Tighten(..)) {
        state.retain(|h| h.instance.code() != "store-frozen");
    }
    // The step's `_suspends` rows against the effective rows.
    if let Some(g) = &trusted_gate {
        let held = replay::held_versions(r)?;
        state.extend(mark_hits(&rows_in_force(r, g, SUSPENDS_TABLE, &held)?, &probe.rows)?);
    }
    state.extend(declaration_hits(&s, &probe)?);
    if let LocalStep::Revert(.., lr) = action {
        state.extend(lr.hits.iter().cloned());
    }
    if let LocalStep::Formal(_, _, confirmations) | LocalStep::Revert(_, _, confirmations, _) = action {
        let horizon = replay::claim_future_horizon(time_ms)?;
        for c in confirmations.iter().filter(|c| c.claim.valid_ms > horizon) {
            let id = c.claim.id()?.to_hex();
            state.push(hit("claim-future", Some(CLAIMS_TABLE), Some(&id), &id)?);
        }
    }
    let computed_extras;
    let mut window = None;
    let mut grant = None;
    let extras = match action {
        LocalStep::Formal(_, read, _) | LocalStep::Revert(_, read, _, _) | LocalStep::Tighten(_, read) => {
            let events = replay::window_leaves(r, &read.base.gate)?;
            let mut e = local_write::extras(r, read, &db, &probe, time_ms, &events)?;
            if matches!(action, LocalStep::Revert(..)) {
                let marks = rows_in_force(r, &read.base.gate, systables::REVERTS_TABLE, &read.held)?;
                marker_effects(r, &probe.rows, &marks, &mut e)?;
            }
            computed_extras = e;
            window = Some(events);
            grant = s.grant.map(|id| local_write::grant(r, read, &db, id, time_ms)).transpose()?;
            &computed_extras
        }
        LocalStep::Fixture(_, _, extras, _) | LocalStep::Undelete(_, Some((_, extras))) => extras,
        _ => {
            computed_extras = trusted_extras(r, &trusted_gate.expect("trusted operation"), &s.actor, &probe)?;
            &computed_extras
        }
    };
    let baseline = match action {
        LocalStep::Undelete(request, _) => {
            let root = super::revert::prove_local_undelete(r, &probe, request)?;
            let old_db = commit::read_db(r, &root)?;
            let held = replay::held_versions(r)?;
            let mut baseline = Snapshot::new();
            for t in rule_tables(&cfg) {
                read_table(r, &old_db, &t, &held, &mut baseline)?;
            }
            Some(baseline)
        }
        // Only the engine's own plan, proven by the independent check, is
        // judged against the comparison base and may be lowered; a check
        // that disagrees aborts with its diagnostic.
        LocalStep::Revert(_, read, _, lr) => {
            lr.prove(r, &read.held, &probe)?;
            let old_db = match &lr.baseline {
                Some(root) => commit::read_db(r, root)?,
                None => DbRoot::default(),
            };
            // The rules judged are those in force after the step (a revert
            // may bring a rule back): the comparison base holds every table
            // they read, reference targets included.
            let after = GuardConfig::from_effective(&release_controls(&view.controls, &probe.rows, true)?)?;
            let mut tables = rule_tables(&cfg);
            tables.extend(rule_tables(&after));
            let mut baseline = Snapshot::new();
            for t in tables {
                read_table(r, &old_db, &t, &read.held, &mut baseline)?;
            }
            Some(baseline)
        }
        _ => None,
    };
    let (grant_part, grant, grant_summary) = if let Some(grant) = &grant {
        let mut cited = grant.cited();
        if extras.levels.is_none() {
            cited.found = super::grant::Found::Unreadable;
        }
        let (part, mut outcome, summary) = grant_parts(cited, &probe, extras.levels.as_ref(), time_ms, false)?;
        if outcome.decision != super::grant::Decision::Allowed {
            outcome.usage = None;
        }
        (Some(part), Some(outcome), Some(summary))
    } else {
        (None, None, None)
    };
    // The one emergency row a local Tighten writes gives no reason of its
    // own; a freeze row is a legal transition already.
    let exempt = match (action, req.entry) {
        (LocalStep::Tighten(..), Entry::Suspend) => req.ops.first().map(op_key),
        _ => None,
    };
    let mut judged = judge_with(StepInput {
        view: &view,
        base: &base,
        ops: &ops,
        committer: Committer::Local(header_id),
        entry: req.entry,
        args: req.args.clone(),
        op_root,
        t_ms: time_ms,
        extras,
        state,
    }, grant_part.as_ref(), baseline.as_ref(), exempt)?;
    judged.report.grant = grant_summary;
    let local_delta = window.map(|events| -> Result<LocalDelta> {
        let score = u64::try_from(judged.report.trust.a1_score).map_err(|_| Error::invalid("an A1 score is negative"))?;
        Ok(LocalDelta {
            window: j1_events::advance_scored(time_ms, &s.actor, judged.step.change_digest()?, score, Vec::new(), &events)?,
            grant,
        })
    }).transpose()?;
    let body = encode_report(&judged.report)?;
    let hash = report_hash(&body);
    let p = Planned {
        base: head.commit,
        time_ms,
        view,
        judged,
        body,
        hash,
        header_id,
        records,
        op_root,
        trusted_gate,
        undelete,
        local_delta,
        proven_revert: matches!(action, LocalStep::Revert(..)),
    };
    if action.capacity() {
        capacity_only(req, &p)?;
    }
    Ok(p)
}

/// The `_reports` row and the confirmation rows of a landing, with OS
/// nonces. A preview simulates its rows with [`trash::preview_nonces`].
fn landing_rows(p: &Planned, claims: &[SignedClaim]) -> Result<(Record, Vec<Record>)> {
    landing_rows_with(p, claims, &mut trash::os_nonce)
}

fn landing_rows_with(
    p: &Planned, claims: &[SignedClaim], nonce: &mut dyn FnMut() -> Result<record::Nonce>,
) -> Result<(Record, Vec<Record>)> {
    let report = systables::Report {
        hash: p.hash,
        body: p.body.clone(),
    }
    .to_record(nonce)?;
    let mut rows = Vec::with_capacity(claims.len());
    for c in claims {
        rows.push(c.to_record(nonce)?);
    }
    Ok((report, rows))
}

/// The step's own edits: its records and deletions, without the report and
/// the confirmations (the operation root's edits).
fn operation_edits(p: &Planned) -> Result<TableEdits> {
    let mut edits = TableEdits::new();
    for rec in &p.records {
        edits.entry(rec.table.clone()).or_default().insert(rec.id.as_bytes().to_vec(), Some(rec.hash()?));
    }
    for row in &p.judged.step.rows {
        if row.after.is_none() {
            edits.entry(row.table.clone()).or_default().insert(row.id.as_bytes().to_vec(), None);
        }
    }
    Ok(edits)
}

fn landing_edits(r: &dyn BackendRead, p: &Planned, report: &Record, claims: &[Record]) -> Result<TableEdits> {
    let mut edits = operation_edits(p)?;
    edits.entry(REPORTS_TABLE.to_owned()).or_default().insert(report.id.as_bytes().to_vec(), Some(report.hash()?));
    let db = head_db(r)?;
    for c in claims {
        let present = match db.get(CLAIMS_TABLE) {
            Some(root) => prolly::get(&StoreNodes(r), &root, c.id.as_bytes())?.is_some(),
            None => false,
        };
        if !present {
            edits.entry(CLAIMS_TABLE.to_owned()).or_default().insert(c.id.as_bytes().to_vec(), Some(c.hash()?));
        }
    }
    Ok(edits)
}

/// What admission counts, part by part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    /// Encoded bytes of every record written: the header, the operations'
    /// versions, the report row, and each new confirmation row.
    pub records: u64,
    /// Bytes of the new tree nodes of the landing root.
    pub nodes: u64,
    /// The data root and the commit object, worst case.
    pub fixed: u64,
    /// Derived entries of the written records (history, attribution).
    pub kv_records: u64,
    /// The size handed to the backend: `object_bytes` is records, nodes,
    /// fixed, and [`ADMISSION_SLACK`]; `kv_bytes` is `kv_records` and
    /// [`ADMISSION_SLACK`] (room for the index).
    pub size: ChangeSize,
}

/// The logical size admission counts (module docs).
fn size_of(records: &[&Record], nodes: &[(Hash, Vec<u8>)], tables: usize, limits: bool) -> Result<Admission> {
    let node_bytes: u64 = nodes.iter().map(|(_, b)| b.len() as u64).sum();
    let mut record_bytes = 0u64;
    let mut kv_entries = 16u64;
    let mut kv_records = 0u64;
    for rec in records {
        record_bytes += rec.encode()?.len() as u64;
        let paths = rec.fields.len() as u64 + 8;
        kv_entries += paths;
        kv_records += paths * (rec.table.len() as u64 + rec.id.len() as u64 + 160);
    }
    let fixed = 64 + 40 * tables as u64 + 1024;
    Ok(Admission {
        records: record_bytes,
        nodes: node_bytes,
        fixed,
        kv_records,
        size: ChangeSize {
            objects: (records.len() + nodes.len() + 2) as u64,
            object_bytes: record_bytes + node_bytes + fixed + ADMISSION_SLACK,
            kv_entries,
            kv_bytes: kv_records + ADMISSION_SLACK,
            steps: 1,
            local_changes: limits,
        },
    })
}

/// The one landing of limits: when the step releases the limits row, the
/// released value is written in this transaction (`true`); otherwise
/// nothing (`false`). Both local landings come through here.
/// `actual_max` is the store's `max_file_bytes` when the transaction began:
/// a step that lowers it (or the effective leaf) is checked once more on
/// the bytes this transaction has assembled, measured as if the new row
/// were written, before the row is set; `Full` at the target drops the
/// whole transaction.
fn land_limits(txn: &mut dyn BackendTxn, p: &Planned, actual_max: u64) -> Result<bool> {
    if !writes_limits(&p.judged.step) {
        return Ok(false);
    }
    let after = released_view(&p.view, &p.judged.step.rows, true)?;
    let limits = GuardConfig::from_effective(&after)?.space_limits()?;
    if lowered_target(p, actual_max)?.is_some() {
        let file_bytes = txn.file_bytes();
        let size = txn.commit_file_bytes_with(limits)?;
        let d = CapacityDiagnostic {
            file_bytes,
            admitted_growth: size.saturating_sub(file_bytes),
            minimum: size.saturating_add(LIMITS_HEADROOM),
            new_limit: limits.max_file_bytes,
        };
        if d.refuses() {
            return Err(growth_full(d));
        }
    }
    set_limits(&mut *txn, limits)?;
    Ok(true)
}

fn writes_limits(step: &Materialized) -> bool {
    step.rows.iter().any(|r| r.table == super::GUARD_TABLE && r.id == "limits")
}

/// The `limits` leaf before the step and after it as if released (absent
/// reads as the default; a new row that does not decode keeps the old).
fn limits_pair(p: &Planned) -> Result<(LimitsRow, LimitsRow)> {
    let old = GuardConfig::from_effective(&p.view.controls)?.limits;
    let new = GuardConfig::from_effective(&released_view(&p.view, &p.judged.step.rows, true)?)?.limits;
    Ok((old, new))
}

/// The `max_file_bytes` a limits step lands, when it lowers a limit: the
/// effective leaf's (the logical direction), or the store's
/// actual `actual_max`, which may be above the leaf and which
/// the landing would replace. `None` when the step writes no limits
/// row or lowers neither. The actual limit stays out of the report, the
/// replay, and the material's base.
fn lowered_target(p: &Planned, actual_max: u64) -> Result<Option<u64>> {
    if !writes_limits(&p.judged.step) {
        return Ok(None);
    }
    let (old, new) = limits_pair(p)?;
    let target = new.space_limits()?.max_file_bytes;
    Ok((new.max_file_bytes < old.max_file_bytes || target < actual_max).then_some(target))
}

/// The lowered-limit numbers, or `None` when this step lowers neither the
/// effective `max_file_bytes` nor the store's actual one (`actual_max`).
/// `growth` is the step's admitted growth, confirmation rows included. The
/// minimum is the same sum the admission check uses.
fn capacity_of(p: &Planned, file_bytes: u64, growth: u64, actual_max: u64) -> Result<Option<CapacityDiagnostic>> {
    let Some(new_limit) = lowered_target(p, actual_max)? else {
        return Ok(None);
    };
    let minimum = file_bytes.saturating_add(growth).saturating_add(LIMITS_HEADROOM);
    Ok(Some(CapacityDiagnostic {
        file_bytes,
        admitted_growth: growth,
        minimum,
        new_limit,
    }))
}

/// The `Full` a lowered limit that does not fit returns. The same value
/// [`preview`] and [`apply`] already return; the diagnostic is not inside it.
fn growth_full(d: CapacityDiagnostic) -> Error {
    Error::Full {
        cause: FullCause::Growth {
            history_bytes: d.file_bytes,
            unreferenced_bytes: 0,
        },
        file_bytes: d.file_bytes,
        limit: d.new_limit,
    }
}

/// A step that lowers `max_file_bytes` lands only when the store
/// after it, plus [`LIMITS_HEADROOM`], fits the new limit. `file_bytes` is
/// the size the backend reports, `growth` the step's admitted growth.
/// Otherwise `Full` with the new limit; no confirmation changes that.
/// `sink` sees the diagnostic when the step does lower the limit, including
/// when the new limit fits. A generic `Full` never reaches here. A target
/// under the store's actual limit `actual_max` lowers it too, whatever
/// the effective leaf's direction; `file_bytes` and `actual_max` come from
/// the same read.
fn lowered_limit_fits(
    p: &Planned, file_bytes: u64, growth: u64, actual_max: u64, sink: Option<CapacitySink<'_>>,
) -> Result<()> {
    let Some(d) = capacity_of(p, file_bytes, growth, actual_max)? else {
        return Ok(());
    };
    if let Some(sink) = sink {
        sink(d);
    }
    if d.refuses() {
        return Err(growth_full(d));
    }
    Ok(())
}

/// The step changes the `limits` row and nothing else besides its
/// own header, the row compares as `a10-capacity`, and `max_file_bytes`
/// does not go down.
fn capacity_only(req: &Request, p: &Planned) -> Result<()> {
    let only = p.judged.step.rows.iter().all(|r| {
        (r.table == SESSIONS_TABLE && r.id == req.header.id) || (r.table == super::GUARD_TABLE && r.id == "limits")
    });
    if !only || !writes_limits(&p.judged.step) {
        return Err(Error::invalid("a capacity step changes the _guard limits row and nothing else"));
    }
    let (old, new) = limits_pair(p)?;
    let dir = compare_control(Some(&ControlRow::Guard(GuardRow::Limits(old))), Some(&ControlRow::Guard(GuardRow::Limits(new))));
    if dir != Direction::Capacity || new.max_file_bytes < old.max_file_bytes {
        return Err(Error::invalid("a capacity step only raises max_file_bytes or moves warn_file_bytes (a10-capacity)"));
    }
    Ok(())
}

/// The remedy class raises the store's actual limit only: a capacity
/// step whose target is under `actual_max` (the effective leaf may be
/// below the file's limit) lowers it. Before anything is
/// written: `Full` at the target when the store after it does not fit,
/// else Stale; the same request is not landed as another class here.
fn remedy_raises(
    p: &Planned, file_bytes: u64, growth: u64, actual_max: u64, sink: Option<CapacitySink<'_>>,
) -> std::result::Result<(), Refusal> {
    let target = limits_pair(p)?.1.space_limits()?.max_file_bytes;
    if target >= actual_max {
        return Ok(());
    }
    lowered_limit_fits(p, file_bytes, growth, actual_max, sink)?;
    Err(Refusal::Stale { at: None })
}

/// The one `LocalChange::SetLimits` write point,
/// shared by the local landing (the limits of the effective `limits` leaf
/// after a released step) and replay (the row `j1_limits` chose for the
/// batch, in the batch's transaction, through [`replay_limits`]).
fn set_limits(txn: &mut dyn BackendTxn, limits: SpaceLimits) -> Result<()> {
    txn.set_local(LocalChange::SetLimits(limits))
}

/// Replay's way to the one write point [`set_limits`].
pub(crate) fn replay_limits(txn: &mut dyn BackendTxn, limits: SpaceLimits) -> Result<()> {
    set_limits(txn, limits)
}

fn admission(r: &dyn BackendRead, p: &Planned, report: &Record, claims: &[Record]) -> Result<Admission> {
    let edits = landing_edits(r, p, report, claims)?;
    let (tables, nodes, _) = rooted(r, &head_db(r)?, &edits)?;
    let fresh: BTreeSet<&[u8]> = edits.get(CLAIMS_TABLE).map(|e| e.keys().map(Vec::as_slice).collect()).unwrap_or_default();
    let mut recs: Vec<&Record> = p.records.iter().collect();
    recs.push(report);
    recs.extend(claims.iter().filter(|c| fresh.contains(c.id.as_bytes())));
    let mut parts = size_of(&recs, &nodes, tables.len(), p.trusted_gate.is_some() || writes_limits(&p.judged.step))?;
    if p.proven_revert {
        let (entries, bytes) = derived_of(&p.judged.step.rows);
        parts.kv_records = parts.kv_records.saturating_add(bytes);
        parts.size.kv_entries = parts.size.kv_entries.saturating_add(entries);
        parts.size.kv_bytes = parts.size.kv_bytes.saturating_add(bytes);
    }
    Ok(parts)
}

/// The derived entries a revert's changes add beyond its new records':
/// for every changed row, both sides' fields and the elements
/// of their lists (history, `FieldWrites` per path and element, the session
/// index), the tombstone of a deletion, and the grade of a business row.
fn derived_of(rows: &[super::Row]) -> (u64, u64) {
    let (mut entries, mut bytes) = (0u64, 0u64);
    for row in rows {
        let mut paths = 8u64;
        for v in [&row.before, &row.after].into_iter().flatten() {
            match v.readable() {
                Some(rec) => {
                    for f in &rec.fields {
                        let elements = match &f.value {
                            Value::List(items) => items.len() as u64,
                            _ => 0,
                        };
                        paths = paths.saturating_add(1 + elements);
                    }
                }
                None => paths += 1,
            }
        }
        if crate::grade::is_business(&row.table) {
            paths += 2;
        }
        entries = entries.saturating_add(paths);
        bytes = bytes.saturating_add(paths.saturating_mul(row.table.len() as u64 + row.id.len() as u64 + 160));
    }
    (entries, bytes)
}

/// The planned step, its admission, the store size and actual
/// `max_file_bytes` [`Backend::space`] reports (one read), and the
/// admitted growth [`Backend::estimate`] returns. [`preview`] and
/// [`capacity_diagnostic`] both start here.
fn preview_calc(
    b: &dyn ReadStore,
    req: &Request,
    confirmations: &[SignedClaim],
    views: &dyn ViewSource,
    extras: &Extras,
    now_ms: i64,
) -> Result<(Planned, Admission, crate::storage::SpaceReport, u64)> {
    for _ in 0..PRE_LOCK_TRIES {
        let s = b.snapshot()?;
        let r: &dyn BackendRead = &*s;
        let p = plan(r, LocalStep::Fixture(req, views, extras, WriteClass::Normal), now_ms)?;
        let (rep, claims) = landing_rows(&p, confirmations)?;
        let parts = admission(r, &p, &rep, &claims)?;
        let Some(space) = view_space(b, r)? else { continue };
        let growth = b.estimate(&parts.size)?.growth_bytes;
        return Ok((p, parts, space, growth));
    }
    Err(Error::Stale)
}

/// How often a read before the lock is made again when the store moved
/// between its plan and its space report.
const PRE_LOCK_TRIES: usize = 3;

/// The space report of the state `view` reads: the plan, the store
/// size, and the actual limit of one decision come from one state. Read on
/// the handle and kept only when the handle's head (whose `txn` counts
/// every commit) is still the view's; `None` when a commit landed between.
pub(crate) fn view_space(store: &dyn ReadStore, view: &dyn BackendRead) -> Result<Option<crate::storage::SpaceReport>> {
    if let Some(space) = view.snap_space() {
        return Ok(Some(space));
    }
    let space = store.space()?;
    let now = store.snapshot()?;
    let same = now.head() == view.head()
        && now.store_uuid() == view.store_uuid()
        && now.genesis_anchor() == view.genesis_anchor()
        && now.local_hash()? == view.local_hash()?;
    Ok(same.then_some(space))
}

/// Previews a local write on one snapshot; nothing is written. The report
/// does not depend on `confirmations`; the admission counts them.
///
/// # Errors
///
/// [`Error::Invalid`] for a request that breaks a rule; [`Error::Full`]
/// for a step that lowers `max_file_bytes` below the store after it plus
/// [`LIMITS_HEADROOM`]; the stages' errors.
pub fn preview(b: &dyn ReadStore, req: &Request, confirmations: &[SignedClaim], views: &dyn ViewSource, extras: &Extras, now_ms: i64) -> Result<Preview> {
    let (p, parts, space, growth) = preview_calc(b, req, confirmations, views, extras, now_ms)?;
    lowered_limit_fits(&p, space.file_bytes, growth, space.limit, None)?;
    Ok(Preview {
        base: p.base,
        report: p.judged.report.clone(),
        body: p.body.clone(),
        report_hash: p.hash,
        admission: parts.size,
        parts,
    })
}

pub(crate) fn preview_undelete(b: &dyn ReadStore, req: &trash::UndeleteRequest) -> Result<trash::UndeletePreview> {
    preview_undelete_step(b, LocalStep::Undelete(req, None), 0)
}

fn preview_undelete_step(b: &dyn ReadStore, action: LocalStep<'_>, now_ms: i64) -> Result<trash::UndeletePreview> {
    let s = b.snapshot()?;
    let p = plan(&*s, action, now_ms)?;
    // The rows are simulated for the admission only, their nonces seeded
    // with this report's hash: a read-only preview draws no OS nonce.
    let (report, claims) = landing_rows_with(&p, &[], &mut trash::preview_nonces(&p.hash))?;
    // The same size the landing admits, with the local
    // gate leaves it carries, in every build: `parts` keeps the rows' own
    // parts, the growth and the reserve check take the gate's too.
    let parts = admission(&*s, &p, &report, &claims)?;
    let local_move = undelete_gate_move(&*s, &p, &claims)?;
    let size = landing_size(&*s, &p, &report, &claims, local_move.as_ref())?;
    let growth_bytes = b.estimate(&size)?.growth_bytes;
    let space = view_space(b, &*s)?.ok_or(Error::Stale)?;
    if growth_bytes > space.remedy_available {
        let cause = if space.remedy_available == 0 {
            FullCause::ReserveExhausted
        } else {
            FullCause::ReserveInsufficient { need: growth_bytes, have: space.remedy_available }
        };
        return Err(Error::Full { cause, file_bytes: space.file_bytes, limit: space.limit });
    }
    let selected = p.undelete.ok_or(corrupt("missing undelete selection"))?;
    Ok(trash::UndeletePreview {
        gate: Preview {
            base: p.base,
            report: p.judged.report,
            body: p.body,
            report_hash: p.hash,
            admission: parts.size,
            parts,
        },
        version: selected.version,
        baseline_seq: selected.deletion.seq - 1,
        deletion: selected.deletion,
        growth_bytes,
    })
}

#[cfg(all(feature = "admin", feature = "raw"))]
/// Previews an undelete for a raw fixture with an explicit policy and clock.
///
/// # Errors
///
/// As the formal undelete preview.
pub fn preview_undelete_fixture(
    b: &dyn ReadStore,
    req: &trash::UndeleteRequest,
    views: &dyn ViewSource,
    extras: &Extras,
    now_ms: i64,
) -> Result<trash::UndeletePreview> {
    preview_undelete_step(b, LocalStep::Undelete(req, Some((views, extras))), now_ms)
}

#[cfg(feature = "admin")]
pub(crate) fn apply_undelete_fixture(
    b: &mut dyn Backend,
    req: &trash::UndeleteRequest,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    views: &dyn ViewSource,
    extras: &Extras,
    opts: &Options<'_>,
) -> std::result::Result<Landed, Refusal> {
    land(b, LocalStep::Undelete(req, Some((views, extras))), intent, confirmations, opts)
}

/// Prospective changes to the local gate tree, used only on successful apply.
#[derive(Clone, Debug)]
pub struct LocalDelta {
    /// The proposed A14 window if this step lands.
    pub window: j1_events::WindowPlan,
    /// The cited grant's judgement and prospective successful use.
    pub grant: Option<GrantOutcome>,
}

/// Formal local analysis computed entirely from one immutable snapshot.
#[derive(Clone, Debug)]
pub struct LocalPreview {
    /// Relevant state pinned by the preview.
    pub base: LocalBase,
    /// The report used for confirmation.
    pub report: Report,
    /// Its canonical CE.
    pub body: Vec<u8>,
    /// Its domain-separated digest.
    pub report_hash: Hash,
    /// Database root with the candidate changes and its ordinary header.
    pub operation_root: Hash,
    /// Actual before and after rows used to compute the report.
    pub rows: Vec<super::Row>,
    /// Claim ids and their current confirmation standing.
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
    /// Result of the confirmation quorum check.
    pub approval: Approval,
    /// Logical sizes for the previewed landing.
    pub parts: Admission,
    /// Estimated file growth, recomputed at admission.
    pub growth_bytes: u64,
    /// Step time shared by the report and the candidate delta.
    pub time_ms: i64,
    /// Prospective changes to the effective gate state.
    pub delta: LocalDelta,
}

impl LocalPreview {
    /// Borrows the exact report and basis to present to a writer.
    #[must_use]
    pub fn intent(&self) -> LocalIntent<'_> {
        LocalIntent { base: &self.base, report_body: &self.body, report_hash: self.report_hash }
    }
}

/// Previews a fixed ordinary write. The step clock and effective state are
/// obtained by the engine. The caller cannot choose a write class or view.
pub fn preview_local(
    snapshot: &crate::storage::OsSnapshot, input: &LocalInput, confirmations: &[SignedClaim],
) -> Result<LocalPreview> {
    match preview_formal(snapshot, snapshot, input, confirmations, None, local_clock()?) {
        Ok(p) => Ok(p),
        Err(StagedPreviewError::Error(e)) => Err(e),
        Err(StagedPreviewError::NeedsRebase(_)) => unreachable!("direct request has no merge"),
    }
}

/// What a capacity step does to the effective `limits`.
#[cfg(feature = "admin")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsAction {
    /// `a10-capacity` (`max_file_bytes` up or unchanged, `warn_file_bytes`
    /// moved), and the target not under the store's actual
    /// `max_file_bytes`: lands in the remedy reserve
    /// ([`apply_capacity_os`]).
    RaiseOrWarn,
    /// Lands as a normal write ([`apply_os`]): the effective
    /// `max_file_bytes` down (`warn_file_bytes` possibly moved, the reserve
    /// and emergency numbers unchanged), or an `a10-capacity` step whose
    /// target is under the store's actual limit (the effective leaf may
    /// be below the file's limit), which the landing lowers.
    Lower,
}

/// The class of a step that changes the `limits` row and nothing else
/// besides its own session header.
#[cfg(feature = "admin")]
fn limits_action(header_id: &str, p: &Planned) -> Result<LimitsAction> {
    let rows = &p.judged.step.rows;
    let limits = rows.iter().filter(|r| r.table == super::GUARD_TABLE && r.id == "limits").count();
    let only = rows
        .iter()
        .all(|r| (r.table == SESSIONS_TABLE && r.id == header_id) || (r.table == super::GUARD_TABLE && r.id == "limits"));
    if !only || limits != 1 || !rows.iter().any(|r| r.table == super::GUARD_TABLE && r.id == "limits" && r.after.is_some()) {
        return Err(Error::invalid("a limits step writes the _guard limits row and nothing else"));
    }
    let (old, new) = limits_pair(p)?;
    if new.max_file_bytes < old.max_file_bytes {
        if new.reserve_percent != old.reserve_percent || new.emergency_bytes != old.emergency_bytes {
            return Err(Error::invalid("lowering max_file_bytes leaves reserve_percent and emergency_bytes as they are"));
        }
        return Ok(LimitsAction::Lower);
    }
    let dir = compare_control(Some(&ControlRow::Guard(GuardRow::Limits(old))), Some(&ControlRow::Guard(GuardRow::Limits(new))));
    if dir != Direction::Capacity {
        return Err(Error::invalid("a limits step raises max_file_bytes or moves warn_file_bytes (a10-capacity)"));
    }
    Ok(LimitsAction::RaiseOrWarn)
}

/// [`preview_local`] for the dedicated limits command: the same plan
/// and admission, the step classified as [`LimitsAction`] before anything
/// is estimated, and `opts.on_capacity` given the lowered-limit numbers of
/// that admission. The class is the landing route: it reads the store's
/// actual `max_file_bytes` from the same snapshot.
///
/// # Errors
///
/// [`preview_local`]'s errors; [`Error::Invalid`] for a step that is not one
/// [`LimitsAction`].
#[cfg(feature = "admin")]
pub fn preview_limits_local(
    snapshot: &crate::storage::OsSnapshot, input: &LocalInput, confirmations: &[SignedClaim], opts: &OsOptions<'_>,
) -> Result<(LocalPreview, LimitsAction)> {
    let mut action = None;
    let header_id = input.header.id.clone();
    let actual_max = snapshot.space()?.limit;
    let mut check = |p: &Planned| {
        action = Some(match limits_action(&header_id, p)? {
            LimitsAction::RaiseOrWarn if limits_pair(p)?.1.space_limits()?.max_file_bytes < actual_max => LimitsAction::Lower,
            a => a,
        });
        Ok(())
    };
    match preview_formal_with(snapshot, snapshot, input, confirmations, None, local_clock()?, opts.on_capacity, &mut check) {
        Ok(p) => Ok((p, action.expect("classified before the estimate"))),
        Err(StagedPreviewError::Error(e)) => Err(e),
        Err(StagedPreviewError::NeedsRebase(_)) => unreachable!("direct request has no merge"),
    }
}

/// Outcome when a staged preview cannot be computed.
#[derive(Debug)]
pub enum StagedPreviewError {
    /// Material, store, or report validation failed.
    Error(Error),
    /// The staged edits conflict with changes already on the working head.
    NeedsRebase(Vec<crate::merge::Conflict>),
}

impl From<Error> for StagedPreviewError {
    fn from(error: Error) -> Self {
        Self::Error(error)
    }
}

/// Previews a named staged candidate, pinned by its full commit id.
pub fn preview_staged_local(
    snapshot: &crate::storage::OsSnapshot, input: &LocalInput, candidate: Hash, confirmations: &[SignedClaim],
) -> std::result::Result<LocalPreview, StagedPreviewError> {
    preview_formal(snapshot, snapshot, input, confirmations, Some(candidate), local_clock()?)
}

/// Previews a local revert: the engine selects the
/// set (a filter only on the pinned first-parent chain), plans it, fills
/// the header's `touched` and `deletes`, fixes the header and value nonces
/// in the material, proves its own plan with the independent check, and
/// judges it against the set's comparison base. Read-only. `None`: the
/// target selects no session, nothing to do.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad request, an unrevert target that is not a
/// revert with a marker in force, or a plan the check does not prove; the
/// errors of the formal read and plan.
pub fn preview_revert(
    snapshot: &crate::storage::OsSnapshot, req: &super::revert::RevertRequest, confirmations: &[SignedClaim],
) -> Result<Option<super::revert::RevertPreview>> {
    outcome_as_option(preview_revert_on(snapshot, snapshot, req, confirmations, local_clock()?)?)
}

/// [`preview_revert`] with every result kept apart: nothing to do, a step,
/// or the read-only [`super::revert::RevertOutcome::Unverified`] when
/// nothing can be written yet records cannot be brought back.
///
/// # Errors
///
/// As [`preview_revert`], without its `revert-unprovable` error.
pub fn preview_revert_outcome(
    snapshot: &crate::storage::OsSnapshot, req: &super::revert::RevertRequest, confirmations: &[SignedClaim],
) -> Result<super::revert::RevertOutcome> {
    preview_revert_on(snapshot, snapshot, req, confirmations, local_clock()?)
}

/// `Unverified` is the `revert-unprovable` error of the `Option` entries,
/// naming the records.
fn outcome_as_option(o: super::revert::RevertOutcome) -> Result<Option<super::revert::RevertPreview>> {
    use super::revert::RevertOutcome;
    match o {
        RevertOutcome::Nothing => Ok(None),
        RevertOutcome::Preview(p) => Ok(Some(*p)),
        RevertOutcome::Unverified(d) => {
            let keys: Vec<String> = d.unprovable.iter().map(|((t, id), _)| format!("{t}/{id}")).collect();
            Err(Error::invalid(&format!("revert-unprovable: {} records cannot be restored ({})", keys.len(), keys.join(", "))))
        }
    }
}

raw_pub! {
/// [`preview_revert`] on a caller's store with a fixed clock. Public only
/// with `raw`.
///
/// # Errors
///
/// As [`preview_revert`].
pub fn preview_revert_fixture(
    store: &dyn ReadStore, req: &super::revert::RevertRequest, confirmations: &[SignedClaim], now: i64,
) -> Result<Option<super::revert::RevertPreview>> {
    outcome_as_option(preview_revert_on(&*store.snapshot()?, store, req, confirmations, now)?)
}
}

raw_pub! {
/// [`preview_revert_outcome`] on a caller's store with a fixed clock.
/// Public only with `raw`.
///
/// # Errors
///
/// As [`preview_revert_outcome`].
pub fn preview_revert_outcome_fixture(
    store: &dyn ReadStore, req: &super::revert::RevertRequest, confirmations: &[SignedClaim], now: i64,
) -> Result<super::revert::RevertOutcome> {
    preview_revert_on(&*store.snapshot()?, store, req, confirmations, now)
}
}

/// [`preview_revert`] again from its material: the same header,
/// set, and nonces, so the report a confirmation names is the same. A
/// material read on another head is [`Error::Stale`]: preview the request
/// again.
///
/// # Errors
///
/// [`Error::Stale`]; [`Error::Invalid`] when the engine's plan differs from
/// the material; as [`preview_revert`].
pub fn preview_revert_material(
    snapshot: &crate::storage::OsSnapshot, material: &super::revert::RevertMaterial, confirmations: &[SignedClaim],
) -> Result<super::revert::RevertPreview> {
    preview_revert_material_on(snapshot, snapshot, material, confirmations, local_clock()?)
}

raw_pub! {
/// [`preview_revert_material`] on a caller's store with a fixed clock.
/// Public only with `raw`.
///
/// # Errors
///
/// As [`preview_revert_material`].
pub fn preview_revert_material_fixture(
    store: &dyn ReadStore, material: &super::revert::RevertMaterial, confirmations: &[SignedClaim], now: i64,
) -> Result<super::revert::RevertPreview> {
    preview_revert_material_on(&*store.snapshot()?, store, material, confirmations, now)
}
}

fn preview_revert_material_on(
    snapshot: &dyn BackendRead, store: &dyn ReadStore, m: &super::revert::RevertMaterial,
    confirmations: &[SignedClaim], now: i64,
) -> Result<super::revert::RevertPreview> {
    let read = local_write::read(snapshot, local_write::proposal_ref(m.session_id))?;
    if m.source_base != read.base.head {
        return Err(Error::Stale);
    }
    let lr = replan_revert(snapshot, m, &read.held, &read.base.gate)?;
    let details = lr.details.clone();
    let f = revert_formal_on(snapshot, read, &lr, confirmations, now)?;
    let gate = formal_preview(snapshot, store, f, confirmations, None)?;
    remedy_fits(store, snapshot, gate.growth_bytes)?;
    Ok(super::revert::RevertPreview { gate, material: m.clone(), details })
}

/// A revert lands in the remedy reserve without the emergency allowance:
/// its preview refuses as the landing would (as the undelete).
fn remedy_fits(store: &dyn ReadStore, view: &dyn BackendRead, growth_bytes: u64) -> Result<()> {
    let space = view_space(store, view)?.ok_or(Error::Stale)?;
    if growth_bytes > space.remedy_available {
        let cause = if space.remedy_available == 0 {
            FullCause::ReserveExhausted
        } else {
            FullCause::ReserveInsufficient { need: growth_bytes, have: space.remedy_available }
        };
        return Err(Error::Full { cause, file_bytes: space.file_bytes, limit: space.limit });
    }
    Ok(())
}

fn preview_revert_on(
    snapshot: &dyn BackendRead, store: &dyn ReadStore, req: &super::revert::RevertRequest,
    confirmations: &[SignedClaim], now: i64,
) -> Result<super::revert::RevertOutcome> {
    use super::revert::{self, RevertOutcome};
    // The trusted read first: the selection proves markers against its
    // gate root; its proposal reference is named once the header is known.
    let mut read = local_write::read(snapshot, local_write::proposal_ref(Hash::ZERO))?;
    let held = read.held.clone();
    let sel = revert::select(snapshot, &req.target, &held, &read.base.gate)?;
    if sel.is_empty() {
        return Ok(RevertOutcome::Nothing);
    }
    let basis = match &sel.restore {
        Some(_) if req.scope != revert::Scope::Whole => {
            return Err(Error::invalid("a restore-at is one step: it has no batches"));
        }
        Some((at_ms, keys)) => revert::Basis::RestoreAt { at_ms: *at_ms, keys },
        None => revert::Basis::Sessions { sessions: &sel.sessions, scope: &req.scope },
    };
    let lr = revert::plan_local(
        snapshot, revert::HeaderSource::Template(&req.header), &basis, &req.reason, sel.unreadable.clone(), &held,
        &mut record::os_nonce, None,
    )?;
    if lr.ops.is_empty() {
        // Nothing to write is not "nothing to do" when some record cannot
        // be brought back: no landable material, the
        // records named.
        if !lr.details.unprovable.is_empty() {
            return Ok(RevertOutcome::Unverified(lr.details));
        }
        return Ok(RevertOutcome::Nothing);
    }
    read.base.refs = local_write::relevant_refs(snapshot, &local_write::proposal_ref(lr.session_id));
    let source_base = read.base.head;
    let f = revert_formal_on(snapshot, read, &lr, confirmations, now)?;
    let gate = formal_preview(snapshot, store, f, confirmations, None)?;
    remedy_fits(store, snapshot, gate.growth_bytes)?;
    Ok(RevertOutcome::Preview(Box::new(revert::RevertPreview {
        gate,
        material: lr.material(&req.reason, &req.target, source_base),
        details: lr.details,
    })))
}

raw_pub! {
/// Fixed-clock fixture for the formal read path. Public only with `raw`.
pub fn preview_local_fixture(
    store: &dyn ReadStore, input: &LocalInput, candidate: Option<Hash>, confirmations: &[SignedClaim], now: i64,
) -> std::result::Result<LocalPreview, StagedPreviewError> {
    preview_formal(&*store.snapshot()?, store, input, confirmations, candidate, now)
}
}

fn staged_source(
    r: &dyn BackendRead, read: &LocalRead, input: &LocalInput, candidate: Hash, name: &str,
) -> std::result::Result<Vec<WriteOp>, StagedPreviewError> {
    if read.base.refs.get(name) != Some(&Some(candidate)) {
        return Err(Error::Stale.into());
    }
    let c = commit::read_commit(r, &candidate)?;
    if c.parents != [input.source_base] || c.git.is_some() || c.impact.is_some()
        || c.attribution.is_some() || !c.level_roots.is_empty()
        || c.session != input.session_id || c.proposal != input.proposal_hash
    {
        return Err(Error::invalid("staged commit does not match its fixed source").into());
    }
    let db = commit::read_db(r, &commit::read_commit(r, &input.source_base)?.db_root)?;
    let original_ops = local_write::operations(r, input, &db, &read.held)?;
    let mut edits = TableEdits::new();
    for row in &input.operations {
        edits.entry(row.key.0.clone()).or_default()
            .insert(row.key.1.as_bytes().to_vec(), row.after.as_ref().map(Record::hash).transpose()?);
    }
    edits.entry(SESSIONS_TABLE.to_owned()).or_default()
        .insert(input.header.id.as_bytes().to_vec(), Some(input.header.hash()?));
    if rooted(r, &db, &edits)?.2 != c.db_root {
        return Err(Error::invalid("staged commit does not match its fixed operation root").into());
    }
    for record in std::iter::once(&input.header).chain(input.operations.iter().filter_map(|row| row.after.as_ref())) {
        if version_of(r, &read.held, &record.hash()?)?.readable() != Some(record) {
            return Err(Error::Purged.into());
        }
    }
    if read.base.head == input.source_base {
        return Ok(original_ops);
    }
    let mut ancestor = false;
    commit::first_parents(r, &read.base.head, &mut |hash, _| {
        ancestor = *hash == input.source_base;
        if ancestor { crate::storage::ScanStep::Stop } else { crate::storage::ScanStep::Continue }
    })?;
    if !ancestor {
        return Err(Error::Diverged.into());
    }
    merge_local_rows(r, read, input)
}

// The verified candidate differs from its parent only on these keys and
// the fresh header. Other working-head edits remain intact.
fn merge_local_rows(
    r: &dyn BackendRead, read: &LocalRead, input: &LocalInput,
) -> std::result::Result<Vec<WriteOp>, StagedPreviewError> {
    use crate::merge::{Merged, Options, Version as MergeVersion};
    let db = head_db(r)?;
    let mut ops = Vec::new();
    let mut conflicts = Vec::new();
    for row in &input.operations {
        let ours = trash::tree_version(r, &db, &row.key.0, &row.key.1)?
            .map(|hash| version_of(r, &read.held, &hash)).transpose()?;
        let ours = match ours {
            Some(Version::Full(record)) => Some(MergeVersion::Full(record)),
            Some(_) => return Err(Error::Purged.into()),
            None => None,
        };
        let base = row.before.clone().map(MergeVersion::Full);
        let theirs = row.after.clone().map(MergeVersion::Full);
        match crate::merge::merge_record(base.as_ref(), ours.as_ref(), theirs.as_ref(), &Options::default())? {
            Merged::Clean(after) if after == ours => {}
            Merged::Clean(Some(MergeVersion::Full(record))) => {
                let version = Version::Full(record);
                ops.push(if ours.is_some() { WriteOp::Replace(row.key.clone(), version) }
                    else { WriteOp::Insert(row.key.clone(), version) });
            }
            Merged::Clean(None) => ops.push(WriteOp::Delete(row.key.clone())),
            Merged::Clean(Some(MergeVersion::Masked(_))) => return Err(Error::Purged.into()),
            Merged::Conflicts(found) => conflicts.extend(found),
        }
    }
    if conflicts.is_empty() { Ok(ops) } else { Err(StagedPreviewError::NeedsRebase(conflicts)) }
}

/// One formal plan: the trusted read, the request the source gives, the
/// judgement, and the confirmations' standing, all from one view.
struct Formal {
    read: LocalRead,
    req: Request,
    p: Planned,
    states: States,
    approval: Approval,
    /// The staged candidate and its commit, for a staged source.
    staged: Option<(Hash, Commit)>,
    /// The commit's `proposal`.
    proposal: Option<Hash>,
    /// The commit's attribution entries (a revert of a revert).
    attribution: Vec<commit::AttribEntry>,
    /// Why the confirmations could not be judged. A landing reports it only
    /// after the base, the material, and the report bytes and hash are
    /// checked, so Stale comes first.
    conf_error: Option<Error>,
}

/// The confirmations' standing, or the error kept for later.
fn standing(
    r: &dyn BackendRead, read: &LocalRead, p: &Planned, confirmations: &[SignedClaim],
) -> (States, Approval, Option<Error>) {
    match local_write::confirmations(r, read, &p.judged, confirmations, p.time_ms) {
        Ok((states, approval)) => (states, approval, None),
        Err(e) => (Vec::new(), authorization::approval(&p.judged.event, &[]), Some(e)),
    }
}

fn formal(
    r: &dyn BackendRead, input: &LocalInput,
    confirmations: &[SignedClaim], candidate: Option<Hash>, now: i64,
) -> std::result::Result<Formal, StagedPreviewError> {
    let read = local_write::read(r, local_write::proposal_ref(input.session_id))?;
    formal_on(r, read, input, confirmations, candidate, now)
}

/// [`formal`] on a trusted read already made.
fn formal_on(
    r: &dyn BackendRead, read: LocalRead, input: &LocalInput,
    confirmations: &[SignedClaim], candidate: Option<Hash>, now: i64,
) -> std::result::Result<Formal, StagedPreviewError> {
    let name = local_write::proposal_ref(input.session_id);
    let (entry, ops, staged) = match candidate {
        Some(candidate) => {
            let ops = staged_source(r, &read, input, candidate, &name)?;
            let entry = if input.source_base == read.base.head { Entry::Promote } else { Entry::Merge };
            (entry, ops, Some((candidate, commit::read_commit(r, &candidate)?)))
        }
        None if input.source_base == read.base.head => (
            Entry::Commit,
            local_write::operations(r, input, &head_db(r)?, &read.held)?,
            None,
        ),
        None => return Err(Error::Stale.into()),
    };
    // A merge commit is later than both of its parents.
    let now = match &staged {
        Some((_, c)) if entry == Entry::Merge => now.max(c.time_ms.saturating_add(1)),
        _ => now,
    };
    let req = Request { entry, args: OpArgs::None, header: input.header.clone(), ops };
    let p = plan(r, LocalStep::Formal(&req, &read, confirmations), now)?;
    let (states, approval, conf_error) = standing(r, &read, &p, confirmations);
    Ok(Formal { read, req, p, states, approval, staged, proposal: input.proposal_hash, attribution: Vec::new(), conf_error })
}

/// The formal plan of a local revert on a trusted read: the engine's
/// request, judged and proven.
fn revert_formal_on(
    r: &dyn BackendRead, read: LocalRead, lr: &super::revert::LocalRevert,
    confirmations: &[SignedClaim], now: i64,
) -> Result<Formal> {
    let (entry, args) = lr.op();
    let req = Request { entry, args, header: lr.header.clone(), ops: lr.ops.clone() };
    let p = plan(r, LocalStep::Revert(&req, &read, confirmations, lr), now)?;
    // A revert's confirmation must name this step's report: one
    // that names another report does not count, whatever else holds; it is
    // left out before the quorum, so preview and landing agree.
    let (good, bad): (Vec<SignedClaim>, Vec<SignedClaim>) = confirmations
        .iter()
        .cloned()
        .partition(|c| super::ConfirmBody::read(&c.claim.body).is_some_and(|b| b.report_hash_seen == p.hash));
    let (mut states, approval, conf_error) = standing(r, &read, &p, &good);
    for c in &bad {
        states.push((c.claim.id().ok(), REPORT_MISMATCH));
    }
    states.sort_by_key(|s| s.0);
    Ok(Formal { read, req, p, states, approval, staged: None, proposal: None, attribution: lr.attribution.clone(), conf_error })
}

/// [`revert_formal_on`] for a write: the material's base, set, header, and
/// nonces, planned again on what the lock sees; a moved base is Stale at
/// its first field, and a plan that differs from the material is refused.
fn revert_formal_for(
    r: &dyn BackendRead, m: &super::revert::RevertMaterial,
    confirmations: &[SignedClaim], now: i64, want: &LocalBase,
) -> std::result::Result<Formal, LocalRefusal> {
    let read = read_against(r, want, &local_write::proposal_ref(m.session_id), None)?;
    if m.source_base != read.base.head {
        return Err(Refusal::Stale { at: None }.into());
    }
    let lr = replan_revert(r, m, &read.held, &read.base.gate)?;
    Ok(revert_formal_on(r, read, &lr, confirmations, now)?)
}

/// The engine's plan of a material's set, header, and nonces on the head
/// of `r`; refused when it differs from the material (the same
/// material is previewed, signed, and planned again).
fn replan_revert(
    r: &dyn BackendRead, m: &super::revert::RevertMaterial, held: &BTreeSet<Hash>, gate: &Hash,
) -> Result<super::revert::LocalRevert> {
    use super::revert::{Basis, RevertTarget, select};
    if m.restore.is_none() {
        super::revert::on_chain(r, &m.sessions.iter().copied().collect())?;
    }
    if m.unrevert {
        let [target] = m.sessions.as_slice() else {
            return Err(Error::invalid("an unrevert names one session"));
        };
        select(r, &RevertTarget::Unrevert(*target), held, gate)?;
    }
    if let Some(f) = &m.filter
        && (m.unrevert || select(r, &RevertTarget::Filter(f.clone()), held, gate)?.sessions != m.sessions)
    {
        return Err(Error::invalid("the material's filter selects another set"));
    }
    let basis = match &m.restore {
        Some((at_ms, keys)) if m.sessions.is_empty() && !m.unrevert && m.scope == super::revert::Scope::Whole => {
            Basis::RestoreAt { at_ms: *at_ms, keys }
        }
        Some(_) => return Err(Error::invalid("a restore-at material names no session and no batch")),
        None => Basis::Sessions { sessions: &m.sessions, scope: &m.scope },
    };
    let mut no_draw = || -> Result<record::Nonce> { Err(Error::invalid("a fixed revert material draws no nonce")) };
    let lr = super::revert::plan_local(
        r, super::revert::HeaderSource::Fixed(&m.header), &basis, &m.reason, Vec::new(), held,
        &mut no_draw, Some(&m.nonces),
    )?;
    if lr.session_id != m.session_id || lr.operations != m.operations {
        return Err(Error::invalid("the revert material differs from the engine's plan"));
    }
    Ok(lr)
}

fn preview_formal(
    snapshot: &dyn BackendRead, store: &dyn ReadStore, input: &LocalInput,
    confirmations: &[SignedClaim], candidate: Option<Hash>, now: i64,
) -> std::result::Result<LocalPreview, StagedPreviewError> {
    preview_formal_with(snapshot, store, input, confirmations, candidate, now, None, &mut |_| Ok(()))
}

/// [`preview_formal`] with a lowered-limit sink and a check of the plan
/// before anything is estimated.
#[allow(clippy::too_many_arguments)]
fn preview_formal_with(
    snapshot: &dyn BackendRead, store: &dyn ReadStore, input: &LocalInput,
    confirmations: &[SignedClaim], candidate: Option<Hash>, now: i64,
    sink: Option<CapacitySink<'_>>, check: &mut dyn FnMut(&Planned) -> Result<()>,
) -> std::result::Result<LocalPreview, StagedPreviewError> {
    let f = formal(snapshot, input, confirmations, candidate, now)?;
    check(&f.p)?;
    Ok(formal_preview(snapshot, store, f, confirmations, sink)?)
}

/// The preview of a formal plan: the erasure scan over what a landing
/// writes, and the admission and estimate a landing makes.
fn formal_preview(
    snapshot: &dyn BackendRead, store: &dyn ReadStore, f: Formal, confirmations: &[SignedClaim],
    sink: Option<CapacitySink<'_>>,
) -> Result<LocalPreview> {
    let mut f = f;
    if let Some(e) = f.conf_error.take() {
        return Err(e);
    }
    // Synthetic nonces are only for the byte count. The real landing root
    // includes the actual evidence versions chosen under the writer lock.
    let (report, claims) = landing_rows_with(&f.p, confirmations, &mut || Ok([0; 16]))?;
    let mut written = f.p.records.clone();
    written.push(report.clone());
    written.extend(claims.iter().cloned());
    trash::erase_gate(snapshot, &written, Some(&f.p.judged.report))?;
    // The same admission a landing estimates, the local gate's leaves included.
    let leaves = local_gate_edits(snapshot, &f, &arrival_rows(snapshot, &claims)?)?.keys().count();
    let mut parts = admission(snapshot, &f.p, &report, &claims)?;
    parts.size = with_attribution(with_gate(parts.size, leaves), &f.attribution)?;
    let p = f.p;
    let growth_bytes = store.estimate(&parts.size)?.growth_bytes;
    // The view's own size and actual limit (an OS snapshot is one view); a
    // caller's store that moved since the view is Stale.
    let space = view_space(store, snapshot)?.ok_or(Error::Stale)?;
    lowered_limit_fits(&p, space.file_bytes, growth_bytes, space.limit, sink)?;
    Ok(LocalPreview {
        base: f.read.base, report: p.judged.report, body: p.body, report_hash: p.hash,
        operation_root: p.op_root, rows: p.judged.step.rows, confirmations: f.states, approval: f.approval,
        parts, growth_bytes, time_ms: p.time_ms, delta: p.local_delta.expect("formal plan has its gate delta"),
    })
}

/// The capacity diagnostic for one preview. `file_bytes` is [`Backend::space`],
/// and the admitted growth is the same estimate [`preview`] uses, confirmation
/// rows included. `minimum` is the smallest `max_file_bytes` that still fits.
///
/// A step that does not lower `max_file_bytes` is [`CapacityFinding::NotLowering`],
/// including when [`apply`] would later return a generic [`Error::Full`].
/// That generic `Full` is not given a diagnostic. When the step does lower
/// the limit and the new limit does not fit, `full` is the same [`Error::Full`]
/// [`preview`] returns. The report and its hash do not include these numbers.
///
/// # Errors
///
/// [`preview`]'s errors other than the lowered-limit `Full`, which is carried
/// on [`CapacityFinding::Lowering`].
pub fn capacity_diagnostic(
    b: &dyn ReadStore,
    req: &Request,
    confirmations: &[SignedClaim],
    views: &dyn ViewSource,
    extras: &Extras,
    now_ms: i64,
) -> Result<CapacityFinding> {
    let (p, _, space, growth) = preview_calc(b, req, confirmations, views, extras, now_ms)?;
    Ok(match capacity_of(&p, space.file_bytes, growth, space.limit)? {
        None => CapacityFinding::NotLowering,
        Some(d) => CapacityFinding::Lowering {
            full: d.refuses().then(|| growth_full(d)),
            diagnostic: d,
        },
    })
}

/// The first field where two report bodies differ: the key number (1 to
/// 22), then `[position]` when both values are lists. `None` when they are
/// equal or one does not decode.
#[must_use]
pub fn first_difference(old: &[u8], new: &[u8]) -> Option<String> {
    let (Ok(Value::Map(a)), Ok(Value::Map(b))) = (ce::decode(old), ce::decode(new)) else {
        return None;
    };
    for (i, (x, y)) in a.iter().zip(b.iter()).enumerate() {
        if x == y {
            continue;
        }
        return Some(match (&x.1, &y.1) {
            (Value::List(l), Value::List(m)) => {
                let j = l.iter().zip(m.iter()).position(|(p, q)| p != q).unwrap_or(l.len().min(m.len()));
                format!("{}[{j}]", i + 1)
            }
            _ => format!("{}", i + 1),
        });
    }
    (a.len() != b.len()).then(|| format!("{}", a.len().min(b.len()) + 1))
}

#[cfg(feature = "admin")]
raw_pub! {
/// Lands a previewed local write (module docs) on a caller's backend. Not
/// in an `agent` build; public with `admin` and `raw` (an `admin` build
/// without `raw` lands through [`apply_os`]).
///
/// # Errors
///
/// A [`Refusal`]; nothing is written on any of them.
pub fn apply(
    b: &mut dyn Backend,
    req: &Request,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    views: &dyn ViewSource,
    extras: &Extras,
    opts: &Options<'_>,
) -> std::result::Result<Landed, Refusal> {
    land(b, LocalStep::Fixture(req, views, extras, WriteClass::Normal), intent, confirmations, opts)
}
}

/// Options for diagnostics emitted by an OS landing.
#[cfg(feature = "admin")]
#[derive(Clone, Copy, Default)]
pub struct OsOptions<'a> {
    /// Receives each lowered-limit diagnostic.
    pub on_capacity: Option<CapacitySink<'a>>,
}

#[cfg(feature = "admin")]
fn land_os(
    at: &crate::storage::StorePath<'_>,
    action: LocalStep<'_>,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    o: &OsOptions<'_>,
) -> std::result::Result<Landed, Refusal> {
    validate_intent(intent)?;
    let mut b = crate::storage::open_controlled_writer(at)?;
    let opts = Options {
        now_ms: 0,
        index: None,
        before_lock: None,
        on_capacity: o.on_capacity,
        size_in_lock: None,
    };
    land(&mut b, action, intent, confirmations, &opts)
}

// ---------------------------------------------------------------- formal local writes

/// Where a formal local write takes its operations from (a closed dispatch).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalSource {
    /// The fixed request, on the head it was expanded on.
    Direct,
    /// The candidate kept under `proposal/<12 hex>`, by its full commit id:
    /// promoted on its own parent, or merged three ways onto a later head.
    Staged(Hash),
}

/// A candidate kept apart from the working line ([`stage_os`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageReceipt {
    /// The durable transaction; `None` when this candidate was already staged.
    pub receipt: Option<CommitReceipt>,
    /// `proposal/<first 12 hex of the session id>`.
    pub reference: String,
    /// The candidate commit the reference names.
    pub candidate: Hash,
    /// The working head, which a stage never moves.
    pub head: Hash,
    /// The report checked under the writer lock.
    pub report_hash: Hash,
    /// Root of the candidate: the header and the operations (report key 20).
    pub operation_root: Hash,
}

impl StageReceipt {
    /// The same candidate was already under its reference: nothing was written.
    #[must_use]
    pub fn already_staged(&self) -> bool {
        self.receipt.is_none()
    }
}

/// A formal local write that landed ([`apply_os`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalLanded {
    /// The commit, its report, and its roots.
    pub landed: Landed,
    /// The local gate association the same transaction set.
    pub gate: replay::LocalGateState,
    /// The proposal reference the step consumed.
    pub consumed: Option<String>,
}

/// Why a formal local stage or write did not land. Nothing was written,
/// except that [`Error::CommitUncertain`] in [`Refusal::Error`] leaves the
/// outcome unknown: open the store again to see it; nothing retries.
/// [`crate::storage::is_needs_recovery`] picks out a store that needs a
/// recovering open first.
#[derive(Debug)]
pub enum LocalRefusal {
    /// A refusal of the shared landing order (format, Stale, confirmations,
    /// hard reject, policy, space, I/O).
    Gate(Refusal),
    /// The staged edits conflict with the working head.
    NeedsRebase(Vec<crate::merge::Conflict>),
}

impl LocalRefusal {
    /// The error code: [`Refusal::code`], or `NeedsRebase`.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Gate(r) => r.code(),
            Self::NeedsRebase(_) => "NeedsRebase",
        }
    }
}

impl From<Refusal> for LocalRefusal {
    fn from(r: Refusal) -> Self {
        Self::Gate(r)
    }
}

impl From<Error> for LocalRefusal {
    fn from(e: Error) -> Self {
        Self::Gate(Refusal::Error(e))
    }
}

impl From<StagedPreviewError> for LocalRefusal {
    fn from(e: StagedPreviewError) -> Self {
        match e {
            StagedPreviewError::Error(Error::Stale) => Self::Gate(Refusal::Stale { at: None }),
            StagedPreviewError::Error(e) => Self::Gate(Refusal::Error(e)),
            StagedPreviewError::NeedsRebase(c) => Self::NeedsRebase(c),
        }
    }
}

raw_pub! {
/// Test controls of the formal local writes: a fixed clock, a sync point
/// before the writer lock, the capacity sink, and one deliberate fault
/// (the hash computed in the lock taken from the preview, so only the CE
/// byte comparison guards the report). The OS entries use the default.
/// Public with `raw` only.
#[derive(Clone, Copy, Default)]
pub struct LocalHooks<'a> {
    /// The engine clock when `None`.
    pub now_ms: Option<i64>,
    /// Runs after the admission estimate, before the writer lock.
    pub before_lock: Option<BeforeLock<'a>>,
    /// Receives each lowered-limit diagnostic.
    pub on_capacity: Option<CapacitySink<'a>>,
    /// Fault: the hash computed in the lock is the preview's.
    pub trust_preview_hash: bool,
    /// Fault: changes the size computed in the lock before it is
    /// compared with the size admitted before the lock.
    pub size_in_lock: Option<fn(&mut ChangeSize)>,
    /// Runs under the writer lock of a local Tighten, after its
    /// decision and before its admission: the lock is still held there.
    pub in_lock: Option<&'a dyn Fn()>,
    /// The record nonces of a local Tighten in place of the
    /// operating system's, so two landings of one action append the same
    /// bytes.
    pub nonces: Option<&'a dyn Fn() -> Result<record::Nonce>>,
    /// Runs after a local Tighten's commit returned, the writer lock
    /// released, before its result is made: another writer may land
    /// here.
    pub after_commit: Option<&'a dyn Fn()>,
    /// Runs in a local Tighten's one look after an uncertain commit, once
    /// the commit is found by its identity and before the action in force
    /// and the receipt's head are read: another writer may try
    /// to land here.
    pub after_look: Option<&'a dyn Fn()>,
}
}

impl LocalHooks<'_> {
    fn clock(&self) -> Result<i64> {
        self.now_ms.map_or_else(local_clock, Ok)
    }
}

/// Design 5.1: stores are written on Unix only. Every OS write entry calls
/// this first, before it opens or reads anything.
#[cfg(feature = "admin")]
pub(crate) fn writes_here() -> Result<()> {
    if crate::j1_ci::WRITES_STORES {
        Ok(())
    } else {
        Err(Error::invalid("unsupported-platform: stores are written on Unix only"))
    }
}

/// The caller's CE before any lock: its hash, its decoding, and its
/// canonical re-encoding.
fn check_local_intent(intent: &LocalIntent<'_>) -> Result<()> {
    check_report_material(intent.report_body, intent.report_hash)
}

/// The first field of the preview's base that differs from the one read
/// now (`base.<field>`, `base.refs.<name>`); `stage` names a stage's own
/// reference, which may only go from absent to a candidate
/// (`local_write::ref_difference`).
fn base_difference(want: &LocalBase, got: &LocalBase, stage: Option<&str>) -> Option<String> {
    let same = [
        ("store_uuid", want.store_uuid == got.store_uuid),
        ("genesis_anchor", want.genesis_anchor == got.genesis_anchor),
        ("head", want.head == got.head),
        ("main", want.main == got.main),
        ("replay_state", want.replay_state == got.replay_state),
        ("gate", want.gate == got.gate),
        ("held_digest", want.held_digest == got.held_digest),
        ("rewrite", want.rewrite == got.rewrite),
    ];
    if let Some((name, _)) = same.iter().find(|(_, s)| !s) {
        return Some(format!("base.{name}"));
    }
    local_write::ref_difference(&want.refs, &got.refs, stage)
}

/// The material's base against one view: the field-by-field probe
/// first, so a base that moved is Stale at its first field even where the
/// full trusted read would fail; then the full read and the whole base.
fn read_against(
    r: &dyn BackendRead, want: &LocalBase, name: &str, stage: Option<&str>,
) -> std::result::Result<LocalRead, LocalRefusal> {
    if let Some(at) = local_write::base_drift(r, want, name, stage)? {
        return Err(Refusal::Stale { at: Some(at) }.into());
    }
    let read = local_write::read(r, name.to_owned())?;
    if let Some(at) = base_difference(want, &read.base, stage) {
        return Err(Refusal::Stale { at: Some(at) }.into());
    }
    Ok(read)
}

/// [`formal`] for a write: a source on another head is [`Refusal::Stale`]
/// at the first base field that moved.
fn formal_for(
    r: &dyn BackendRead, input: &LocalInput, confirmations: &[SignedClaim],
    candidate: Option<Hash>, now: i64, want: &LocalBase, stage: Option<&str>,
) -> std::result::Result<Formal, LocalRefusal> {
    // The base is compared before anything is planned on it, so a moved
    // base is Stale and not whatever the plan would fail with.
    let read = read_against(r, want, &local_write::proposal_ref(input.session_id), stage)?;
    match formal_on(r, read, input, confirmations, candidate, now) {
        Err(StagedPreviewError::Error(Error::Stale)) => Err(Refusal::Stale { at: None }.into()),
        other => other.map_err(Into::into),
    }
}

/// A stage's base: everything as the preview saw it except its own
/// reference, which may since name a candidate (the stage's idempotence
/// exception, nowhere else). Returns what it names now. The preview lists
/// the reference, absent or not.
fn stage_base(want: &LocalBase, got: &LocalBase, name: &str) -> std::result::Result<Option<Hash>, LocalRefusal> {
    if let Some(at) = base_difference(want, got, Some(name)) {
        return Err(Refusal::Stale { at: Some(at) }.into());
    }
    match (want.refs.get(name), got.refs.get(name)) {
        (Some(None), Some(None)) => Ok(None),
        (Some(None), Some(Some(now))) => Ok(Some(*now)),
        (Some(Some(seen)), Some(Some(now))) if seen == now => Ok(Some(*now)),
        _ => Err(Refusal::Stale { at: Some(format!("base.refs.{name}")) }.into()),
    }
}

/// The formal entry a material's base is checked for ([`check_local_base`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaseEntry {
    /// An ordinary apply of the fixed request.
    Direct,
    /// An apply of the candidate kept under the session's proposal name,
    /// by its full commit id; the base names it there.
    Staged(Hash),
    /// A limits step (either landing class).
    Limits,
    /// A stage: the session's own proposal name may since name a
    /// candidate; whether it is this one is decided under the writer lock.
    Stage,
    /// A local revert or restore-at (the material's session).
    Revert,
}

/// The read-only base check of a material, for an early diagnosis
/// before a preview or a signature is made again: the material's `base`
/// against the snapshot, field by field in the order of the writers'
/// check, then the full trusted read and the whole base. The relevant
/// reference is the session's proposal name, listed in `base.refs` present
/// or absent; only [`BaseEntry::Stage`] lets it have come to name a
/// candidate. Nothing is planned or written; a writer checks everything
/// again under its lock from the same material.
///
/// # Errors
///
/// [`Refusal::Stale`] at the first field that differs (`base.<field>`,
/// `base.refs.<name>`); [`Error::Invalid`] for a staged entry whose base
/// does not name its candidate, or when the store has no verified formal
/// line; read errors as they are.
pub fn check_local_base(
    snapshot: &crate::storage::OsSnapshot, base: &LocalBase, entry: BaseEntry, session_id: Hash,
) -> std::result::Result<(), LocalRefusal> {
    let name = local_write::proposal_ref(session_id);
    if let BaseEntry::Staged(candidate) = entry
        && base.refs.get(&name) != Some(&Some(candidate))
    {
        return Err(Error::invalid("the base does not name the staged candidate under the session's proposal name").into());
    }
    let stage = (entry == BaseEntry::Stage).then_some(name.as_str());
    let read = read_against(snapshot, base, &name, stage)?;
    if stage.is_some() {
        stage_base(base, &read.base, &name)?;
    }
    Ok(())
}

/// The whole local base a purge rests on, read on the one view `r`
/// as a formal write reads its own: the identity, the head, `main`, the
/// replay state, the gate in force, the held versions, the rewrite state,
/// and every reference of the store (a purge plans on the whole store).
///
/// # Errors
///
/// [`Error::Invalid`] when the store has no verified formal line; read
/// errors as they are.
pub(crate) fn purge_base(r: &dyn BackendRead) -> Result<LocalBase> {
    Ok(local_write::read_refs(r, local_write::all_refs(r))?.base)
}

/// A purge material's `want` against the one view `r`: the
/// field-by-field probe first, then the full read and the whole base. The
/// first field that differs (`base.<field>`, `base.refs.<name>`), or
/// `None` when the store is still the material's.
///
/// # Errors
///
/// As [`purge_base`].
pub(crate) fn purge_base_drift(r: &dyn BackendRead, want: &LocalBase) -> Result<Option<String>> {
    let refs = local_write::all_refs(r);
    if let Some(at) = local_write::base_drift_refs(r, want, &refs, None)? {
        return Ok(Some(at));
    }
    let got = local_write::read_refs(r, refs)?.base;
    Ok(base_difference(want, &got, None))
}

/// The CE value of a base the purge plan's version 2 preimage
/// commits to.
pub(crate) fn base_value(base: &LocalBase) -> Value {
    local_write::base_value(base)
}

/// A material's report CE on its own, before any lock: its hash,
/// its decoding, and its canonical re-encoding.
///
/// # Errors
///
/// [`Error::Invalid`] naming what does not hold.
pub(crate) fn check_report_material(body: &[u8], hash: Hash) -> Result<()> {
    if report_hash(body) != hash {
        return Err(Error::invalid("the report body does not hash to report_hash; preview again"));
    }
    if encode_report(&decode_report(body)?)? != body {
        return Err(Error::invalid("the report body is not canonical"));
    }
    Ok(())
}

/// A report that already carries a freeze or a suspension: the policy
/// refuses the write.
fn policy_state(p: &Planned) -> Result<()> {
    let state: Vec<&str> = p.judged.report.reasons.iter()
        .map(|r| r.instance.code())
        .filter(|c| matches!(*c, "store-frozen" | "session-suspended"))
        .collect();
    if state.is_empty() {
        Ok(())
    } else {
        Err(Error::invalid(&format!("{}: the step may not write", state.join(", "))))
    }
}

/// The `_claims` rows a landing adds (those not stored yet), as arrivals.
fn arrival_rows(r: &dyn BackendRead, claims: &[Record]) -> Result<Vec<super::Row>> {
    let db = head_db(r)?;
    let mut out = Vec::new();
    for c in claims {
        let present = match db.get(CLAIMS_TABLE) {
            Some(root) => prolly::get(&StoreNodes(r), &root, c.id.as_bytes())?.is_some(),
            None => false,
        };
        if !present {
            out.push(super::Row { table: CLAIMS_TABLE.to_owned(), id: c.id.clone(), before: None, after: Some(Version::Full(c.clone())) });
        }
    }
    Ok(out)
}

/// A landed local step releases the control candidates it wrote itself.
struct LocalRelease<'k> {
    keys: &'k BTreeSet<Key>,
    /// The landed step's session.
    session: Hash,
    /// Whether the step is a proven local revert.
    revert: bool,
}

impl StepPolicy for LocalRelease<'_> {
    fn first_verdict(&self, view: Option<&TrustView>, object: ObjectCode, id: &Hash, record: &Record) -> Option<&'static str> {
        // A proven local revert's own markers count from the step that
        // lands them: testimony of the reverted sessions loses its force
        // in the same transaction.
        if self.revert
            && view.is_some()
            && matches!(object, ObjectCode::Revert)
            && Revert::from_record(record).is_ok_and(|rv| rv.by_session == self.session)
        {
            return None;
        }
        E8_STEP.first_verdict(view, object, id, record)
    }

    fn need_second(&self, grant: &SignedGrant) -> bool {
        E8_STEP.need_second(grant)
    }

    fn release(&self, change: &ControlChange) -> bool {
        self.keys.contains(&(change.table.clone(), change.id.clone()))
    }
}

/// The local gate leaves a landed step writes, from the step-before gate:
/// the J1 step (first stamps of the arriving confirmations, the released
/// control rows), the A14 window with this step, and the grant's usage.
fn local_gate_edits(r: &dyn BackendRead, f: &Formal, arrivals: &[super::Row]) -> Result<crate::j1_step::GateEdits> {
    let delta = f.p.local_delta.as_ref().ok_or(corrupt("a formal plan has its gate delta"))?;
    let base = &f.read.base;
    step_gate_edits(r, &base.gate, &base.genesis_anchor, &f.read.held, &f.p, arrivals, &delta.window, delta.grant.as_ref())
}

/// [`local_gate_edits`] of a planned step on the gate tree `gate`, with its
/// A14 window and the grant's outcome.
#[allow(clippy::too_many_arguments)]
fn step_gate_edits(
    r: &dyn BackendRead, gate: &Hash, genesis: &Hash, held: &BTreeSet<Hash>, p: &Planned, arrivals: &[super::Row],
    window: &j1_events::WindowPlan, grant: Option<&GrantOutcome>,
) -> Result<crate::j1_step::GateEdits> {
    use crate::j1_state::WindowEvent;
    let view = GateView::load(r, gate, genesis, None)?;
    let db = head_db(r)?;
    let mut raw = Snapshot::new();
    for t in GATED_TABLES {
        read_table(r, &db, t, held, &mut raw)?;
    }
    let mut touched = BTreeSet::new();
    for row in &p.judged.step.rows {
        if GATED_TABLES.contains(&row.table.as_str()) {
            let key = (row.table.clone(), row.id.clone());
            match &row.after {
                Some(v) => raw.insert(key.clone(), v.clone()),
                None => raw.remove(&key),
            };
            touched.insert(key);
        }
    }
    // The step's own mark rows land with it.
    for row in p.judged.step.rows.iter().filter(|row| crate::j1_step::MARK_TABLES.contains(&row.table.as_str())) {
        touched.insert((row.table.clone(), row.id.clone()));
    }
    let mut rows = p.judged.step.rows.clone();
    rows.extend(arrivals.iter().cloned());
    // `_reverts` rows no gate judged (a commit outside the formal entry)
    // stay in force as they are: this gate moves past their commit, so it
    // keeps them. A raw `_suspends` row never comes into force this way.
    let mut unjudged = Snapshot::new();
    for (k, v) in unjudged_rows(r, systables::REVERTS_TABLE, held)? {
        if unjudged_stands(&v) && !touched.contains(&k) {
            unjudged.insert(k, v);
        }
    }
    let (reverted, _) = crate::j1_step::reverted_by(&unjudged);
    let consult = replay::stamped_in_use(r, gate)?;
    let policy = LocalRelease { keys: &touched, session: p.header_id, revert: p.proven_revert };
    let outcome = crate::j1_step::run_step(r, &crate::j1_step::StepInput {
        event_ms: p.time_ms,
        session: p.header_id,
        change_digest: p.judged.step.change_digest()?,
        view: &view,
        rows: &rows,
        raw_controls: &raw,
        batches: &[],
        context: &[],
        consult: &consult,
        reverted: &reverted,
        policy: Some(&policy),
    })?;
    let mut edits = outcome.edits;
    for ((t, id), v) in &unjudged {
        if !view.marks().contains_key(&(t.clone(), id.clone())) {
            edits.keep_mark(t, id, &v.hash()?)?;
        }
    }
    let before = replay::window_leaves(r, gate)?;
    let keys = |events: &[j1_events::StoredEvent]| -> Result<BTreeSet<Vec<u8>>> {
        events.iter().map(|e| e.key()?.encode()).collect()
    };
    let (was, now) = (keys(&before)?, keys(&window.leaves)?);
    for e in &before {
        let k = e.key()?;
        if !now.contains(&k.encode()?) {
            edits.drop_window(&k)?;
        }
    }
    for e in &window.leaves {
        let k = e.key()?;
        if !was.contains(&k.encode()?) {
            edits.set_window(&k, &WindowEvent { score: e.score })?;
        }
    }
    if let Some(g) = grant
        && let Some(after) = &g.usage
    {
        if !GrantUsage::may_replace(&replay::grant_usage(r, gate, &g.id)?, after) {
            return Err(corrupt("grant usage would fall"));
        }
        edits.set_usage(&g.id, after)?;
    }
    Ok(edits)
}

/// Bytes admitted per gate leaf a step edits: the leaf's blob and the
/// rewritten tree path (typical nodes are under 2 KB).
const GATE_LEAF_BYTES: u64 = 32 << 10;

/// The attribution object a step writes, when it has entries.
fn with_attribution(mut size: ChangeSize, entries: &[commit::AttribEntry]) -> Result<ChangeSize> {
    if entries.is_empty() {
        return Ok(size);
    }
    let bytes = commit::Attribution::new(entries.to_vec())?.encode()?.len() as u64;
    size.objects = size.objects.saturating_add(1);
    size.object_bytes = size.object_bytes.saturating_add(bytes);
    Ok(size)
}

fn with_gate(mut size: ChangeSize, leaves: usize) -> ChangeSize {
    let leaves = leaves as u64 + 2;
    size.objects = size.objects.saturating_add(leaves.saturating_mul(4));
    size.object_bytes = size.object_bytes.saturating_add(leaves.saturating_mul(GATE_LEAF_BYTES));
    size.local_changes = true;
    size
}

/// The candidate's tables, new nodes, and root: the step's own edits on
/// the head it was expanded on.
fn candidate_tree(r: &dyn BackendRead, p: &Planned) -> Result<Rooted> {
    rooted(r, &head_db(r)?, &operation_edits(p)?)
}

#[cfg(feature = "admin")]
fn stage_core(
    b: &mut dyn Backend, input: &LocalInput, intent: &LocalIntent<'_>, hooks: &LocalHooks<'_>,
) -> std::result::Result<StageReceipt, LocalRefusal> {
    check_local_intent(intent)?;
    let name = local_write::proposal_ref(input.session_id);
    let budget = {
        let s = b.snapshot()?;
        let f = formal_for(&*s, input, &[], None, hooks.clock()?, intent.base, Some(&name))?;
        stage_base(intent.base, &f.read.base, &name)?;
        let (tables, nodes, _) = candidate_tree(&*s, &f.p)?;
        let recs: Vec<&Record> = f.p.records.iter().collect();
        b.estimate(&size_of(&recs, &nodes, tables.len(), false)?.size)?
    };
    if let Some(hook) = hooks.before_lock {
        hook(&mut *b)?;
    }
    let mut txn = begin_formal(b, WriteClass::Normal, budget)?;
    let f = formal_for(&*txn, input, &[], None, hooks.clock()?, intent.base, Some(&name))?;
    let existing = stage_base(intent.base, &f.read.base, &name)?;
    if f.p.body != intent.report_body {
        return Err(Refusal::Stale { at: first_difference(intent.report_body, &f.p.body) }.into());
    }
    if f.p.hash != intent.report_hash {
        return Err(Refusal::Stale { at: None }.into());
    }
    policy_state(&f.p)?;
    let (tables, nodes, root) = candidate_tree(&*txn, &f.p)?;
    if root != f.p.op_root {
        return Err(corrupt("candidate root differs from its plan").into());
    }
    trash::erase_gate(&*txn, &f.p.records, Some(&f.p.judged.report))?;
    if let Some(current) = existing {
        return match staged_source(&*txn, &f.read, input, current, &name) {
            Ok(_) => Ok(StageReceipt {
                receipt: None, reference: name, candidate: current, head: f.read.base.head,
                report_hash: f.p.hash, operation_root: root,
            }),
            Err(StagedPreviewError::Error(e)) if !matches!(e, Error::Invalid { .. } | Error::Stale | Error::Purged) => Err(e.into()),
            Err(_) => Err(Error::invalid("the proposal name already names another candidate").into()),
        };
    }
    for rec in &f.p.records {
        txn.put_object(ObjKind::RECORD, &rec.encode()?)?;
    }
    write_made_nodes(&mut *txn, &nodes)?;
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    if commit::write_db(&mut *txn, &pairs)? != root {
        return Err(corrupt("candidate root differs from its plan").into());
    }
    let head = txn.head();
    let staged = commit::write_commit(&mut *txn, &Commit {
        parents: vec![head.commit],
        db_root: root,
        level_roots: Vec::new(),
        time_ms: f.p.time_ms,
        session: f.p.header_id,
        attribution: None,
        proposal: input.proposal_hash,
        impact: None,
        git: None,
    })?;
    commit::set_ref(&mut *txn, &name, staged.commit)?;
    // The working head stays where it was: only the candidate's closure and
    // its reference are new.
    let receipt = txn.commit(head, Durability::Full)?;
    Ok(StageReceipt {
        receipt: Some(receipt), reference: name, candidate: staged.commit, head: head.commit,
        report_hash: f.p.hash, operation_root: root,
    })
}

#[cfg(feature = "admin")]
#[allow(clippy::too_many_lines)]
fn land_local(
    b: &mut dyn Backend, source: LocalSource, input: &LocalInput, intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim], class: WriteClass, hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    check_local_intent(intent)?;
    let candidate = match source {
        LocalSource::Direct => None,
        LocalSource::Staged(c) => Some(c),
    };
    let capacity = class == WriteClass::Remedy;
    let make = |r: &dyn BackendRead, now: i64| formal_for(r, input, confirmations, candidate, now, intent.base, None);
    land_formal(b, &make, intent, confirmations, class, capacity, hooks)
}

/// A formal plan made again on what one read sees (the snapshot before
/// the lock, then the transaction).
#[cfg(feature = "admin")]
type MakeFormal<'a> = &'a dyn Fn(&dyn BackendRead, i64) -> std::result::Result<Formal, LocalRefusal>;

/// The writer lock of a formal write. A store the path now names that is
/// not the one the handle verified is Stale at the identity field, and
/// nothing was written.
#[cfg(feature = "admin")]
fn open_formal(
    at: &crate::storage::StorePath<'_>, base: &LocalBase,
) -> std::result::Result<crate::storage::LogBackend<crate::storage::vfs::OsVfs>, LocalRefusal> {
    crate::storage::open_controlled_writer(at).map_err(|e| identity_drift(e, at, base))
}

/// An identity refusal of the store under `at` when `at` names the
/// material's own store: the path drifted, Stale at that field. Any
/// other error, and a path that names another store than the material's,
/// keep their own refusal.
fn identity_drift(e: Error, at: &crate::storage::StorePath<'_>, base: &LocalBase) -> LocalRefusal {
    match crate::storage::identity_changed(&e) {
        Some(field) if at.store_uuid == base.store_uuid && at.genesis == base.genesis_anchor => {
            Refusal::Stale { at: Some(format!("base.{field}")) }.into()
        }
        _ => e.into(),
    }
}

/// Why [`open_for_base`] gave no snapshot.
#[derive(Debug)]
pub enum BaseOpen {
    /// The path names the material's store, but the store there now has
    /// another id or genesis anchor: `base.store_uuid`, then
    /// `base.genesis_anchor`.
    Stale {
        /// The first identity field that differs.
        at: String,
    },
    /// Every other refusal of [`crate::storage::open_os`], as it is
    /// (`InvalidId` too when `at` itself names another store than the
    /// material's).
    Open(crate::storage::OpenSnap),
}

/// [`crate::storage::open_os`] for a material whose `base` names the
/// store: when `at` names the material's store and the store under
/// the path has another id or genesis anchor, the field it differs in,
/// read on the store found there. Nothing is written.
///
/// # Errors
///
/// [`BaseOpen`].
pub fn open_for_base(
    at: &crate::storage::StorePath<'_>, base: &LocalBase,
) -> std::result::Result<crate::storage::OsSnapshot, BaseOpen> {
    use crate::storage::{OpenSnap, OsOpenResult};
    match crate::storage::open_os_checked(at) {
        OsOpenResult::Ok(s) => Ok(s),
        OsOpenResult::WrongIdentity { store_uuid, genesis }
            if at.store_uuid == base.store_uuid && at.genesis == base.genesis_anchor =>
        {
            if store_uuid != base.store_uuid {
                Err(BaseOpen::Stale { at: "base.store_uuid".to_owned() })
            } else if genesis != base.genesis_anchor {
                Err(BaseOpen::Stale { at: "base.genesis_anchor".to_owned() })
            } else {
                Err(BaseOpen::Open(OpenSnap::InvalidId))
            }
        }
        OsOpenResult::WrongIdentity { .. } => Err(BaseOpen::Open(OpenSnap::InvalidId)),
        OsOpenResult::Err(e) => Err(BaseOpen::Open(e)),
    }
}

#[cfg(feature = "admin")]
fn begin_formal(
    b: &mut dyn Backend, class: WriteClass, budget: crate::storage::SpaceBudget,
) -> std::result::Result<Box<dyn BackendTxn + '_>, LocalRefusal> {
    b.begin(class, budget).map_err(|e| match crate::storage::identity_changed(&e) {
        Some(field) => Refusal::Stale { at: Some(format!("base.{field}")) }.into(),
        None => e.into(),
    })
}

/// The landing order every formal local write shares: the plan before the
/// lock for admission, then under the lock the whole base, the report bytes
/// and hash, the state, the confirmations, the verdict, the erasure scan,
/// space, and one durable transaction with the local gate.
#[cfg(feature = "admin")]
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn land_formal(
    b: &mut dyn Backend, make: MakeFormal<'_>, intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim], class: WriteClass, capacity: bool, hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    // Admission is estimated before the lock; the rows it counted are the
    // rows written.
    let (report_rec, claim_recs, admitted, budget) = 'pre: {
        for _ in 0..PRE_LOCK_TRIES {
            let s = b.snapshot()?;
            let f = make(&*s, hooks.clock()?)?;
            if let Some(at) = base_difference(intent.base, &f.read.base, None) {
                return Err(Refusal::Stale { at: Some(at) }.into());
            }
            if capacity {
                capacity_only(&f.req, &f.p)?;
            }
            let (rep, claims) = landing_rows(&f.p, confirmations)?;
            let leaves = local_gate_edits(&*s, &f, &arrival_rows(&*s, &claims)?)?.keys().count();
            let size = with_attribution(with_gate(admission(&*s, &f.p, &rep, &claims)?.size, leaves), &f.attribution)?;
            let budget = b.estimate(&size)?;
            // The size and the actual limit of the view the plan was made on.
            let Some(space) = view_space(&*b, &*s)? else { continue };
            if capacity {
                remedy_raises(&f.p, space.file_bytes, budget.growth_bytes, space.limit, hooks.on_capacity)?;
            }
            lowered_limit_fits(&f.p, space.file_bytes, budget.growth_bytes, space.limit, hooks.on_capacity)?;
            break 'pre (rep, claims, size, budget);
        }
        return Err(Refusal::Stale { at: None }.into());
    };
    if let Some(hook) = hooks.before_lock {
        hook(&mut *b)?;
    }
    let txn = begin_formal(b, class, budget)?;
    // The store's actual limit the transaction was admitted on.
    let actual_max = txn.space_limits().max_file_bytes;
    let mut f = make(&*txn, hooks.clock()?)?;
    // 1. The whole base read under the lock, the store's identity included.
    if let Some(at) = base_difference(intent.base, &f.read.base, None) {
        return Err(Refusal::Stale { at: Some(at) }.into());
    }
    // 2. The report: its bytes, then its hash.
    if f.p.body != intent.report_body {
        return Err(Refusal::Stale { at: first_difference(intent.report_body, &f.p.body) }.into());
    }
    let computed = if cfg!(feature = "raw") && hooks.trust_preview_hash { intent.report_hash } else { f.p.hash };
    if computed != intent.report_hash {
        return Err(Refusal::Stale { at: None }.into());
    }
    if let Some(e) = f.conf_error.take() {
        return Err(e.into());
    }
    // 3. Suspension and freeze the report itself carries.
    policy_state(&f.p)?;
    // 4. Confirmations, at the step's own time.
    if f.states.iter().any(|(_, s)| *s != ok_code()) {
        return Err(Refusal::Confirmations(f.states).into());
    }
    // 5. Hard invariants and every other reject.
    if f.p.judged.decision.verdict == super::Verdict::Reject {
        return Err(Refusal::Rejected { report: Box::new(f.p.judged.report.clone()), classes: f.p.judged.decision.classes.clone() }.into());
    }
    if !f.approval.passes() {
        return Err(Refusal::Unconfirmed { report: Box::new(f.p.judged.report.clone()), approval: f.approval }.into());
    }
    if capacity {
        capacity_only(&f.req, &f.p)?;
        remedy_raises(&f.p, txn.file_bytes(), budget.growth_bytes, actual_max, hooks.on_capacity)?;
    }
    // 6. The purge gate over everything written, and space.
    let mut written: Vec<Record> = f.p.records.clone();
    written.push(report_rec.clone());
    written.extend(claim_recs.iter().cloned());
    trash::erase_gate(&*txn, &written, Some(&f.p.judged.report))?;
    let gate_edits = local_gate_edits(&*txn, &f, &arrival_rows(&*txn, &claim_recs)?)?;
    let mut size = with_attribution(
        with_gate(admission(&*txn, &f.p, &report_rec, &claim_recs)?.size, gate_edits.keys().count()), &f.attribution,
    )?;
    if cfg!(feature = "raw") && let Some(fault) = hooks.size_in_lock {
        fault(&mut size);
    }
    if exceeds(&size, &admitted) {
        return Err(Refusal::Stale { at: None }.into());
    }
    lowered_limit_fits(&f.p, txn.file_bytes(), budget.growth_bytes, actual_max, hooks.on_capacity)?;
    write_formal(txn, f, &report_rec, &claim_recs, &gate_edits, actual_max)
}

/// Steps 7 to 9 of a formal landing, in the admitted transaction `txn`: the
/// records, the report, the confirmations, and the step, a staged source's
/// reference, the attribution, the history, the local gate, and the limits,
/// then one durable commit.
#[cfg(feature = "admin")]
fn write_formal(
    txn: Box<dyn BackendTxn + '_>, f: Formal, report_rec: &Record, claim_recs: &[Record],
    gate_edits: &crate::j1_step::GateEdits, actual_max: u64,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    write_formal_spaced(txn, f, report_rec, claim_recs, gate_edits, actual_max).map(|(landed, _)| landed)
}

/// [`write_formal`], and the space of the store as this commit leaves it,
/// computed under the lock from the exact length the commit is about to
/// append and the limits it lands with: never a read after the lock
/// is released, which may already see the next writer's commit.
#[cfg(feature = "admin")]
fn write_formal_spaced(
    mut txn: Box<dyn BackendTxn + '_>, f: Formal, report_rec: &Record, claim_recs: &[Record],
    gate_edits: &crate::j1_step::GateEdits, actual_max: u64,
) -> std::result::Result<(LocalLanded, crate::storage::SpaceReport), LocalRefusal> {
    let mut written: Vec<Record> = f.p.records.clone();
    written.push(report_rec.clone());
    written.extend(claim_recs.iter().cloned());
    // 7. One commit: the records, the report, the confirmations, and the
    // step; a staged source's reference goes in the same transaction.
    let edits = landing_edits(&*txn, &f.p, report_rec, claim_recs)?;
    let db = head_db(&*txn)?;
    let (tables, nodes, landing_root) = rooted(&*txn, &db, &edits)?;
    for rec in &written {
        txn.put_object(ObjKind::RECORD, &rec.encode()?)?;
    }
    write_made_nodes(&mut *txn, &nodes)?;
    let tpairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    if commit::write_db(&mut *txn, &tpairs)? != landing_root {
        return Err(corrupt("landing root differs from its plan").into());
    }
    let parent = txn.head();
    let mut parents = vec![parent.commit];
    let mut consumed = None;
    if let Some((staged, _)) = &f.staged {
        if f.req.entry == Entry::Merge {
            parents.push(*staged);
        }
        let name = local_write::proposal_ref(f.p.header_id);
        crate::refs::delete_ref(&mut *txn, &name)?;
        consumed = Some(name);
    }
    // The owners of restored writes (a revert of a revert) are the commit's
    // attribution, so the history indexes them with the step.
    let attribution = if f.attribution.is_empty() {
        None
    } else {
        Some(commit::write_attribution(&mut *txn, &commit::Attribution::new(f.attribution.clone())?)?)
    };
    history::write_step(&mut *txn, &Commit {
        parents,
        db_root: landing_root,
        level_roots: Vec::new(),
        time_ms: f.p.time_ms,
        session: f.p.header_id,
        attribution,
        proposal: f.proposal,
        impact: Some(f.p.hash),
        git: None,
    })?;
    let published = txn.head();
    // 8. The local gate moves with the head: events, usage, first stamps,
    // and released controls take effect together.
    let association = replay::LocalGateState {
        replay_state: f.read.base.replay_state,
        main: f.read.base.main,
        head: published.commit,
        gate: gate_edits.write(&mut *txn, &f.read.base.gate)?,
    };
    replay::set_local_gate(&mut *txn, &association)?;
    // 9. The limits: the row this step released, or the retry of
    // the leaf in force, in this transaction only.
    if !land_limits(&mut *txn, &f.p, actual_max)? {
        replay::retry_for_write(&mut *txn)?;
    }
    let space_after = txn.space_limits().report(txn.commit_file_bytes()?, 0);
    let receipt = txn.commit(published, Durability::Full)?;
    let mut added = vec![(REPORTS_TABLE.to_owned(), report_rec.id.clone())];
    if let Some(e) = edits.get(CLAIMS_TABLE) {
        added.extend(claim_recs.iter().filter(|c| e.contains_key(c.id.as_bytes())).map(|c| (CLAIMS_TABLE.to_owned(), c.id.clone())));
    }
    Ok((LocalLanded {
        landed: Landed {
            receipt,
            commit: published.commit,
            report: f.p.judged.report,
            report_hash: f.p.hash,
            operation_root: f.p.op_root,
            landing_root,
            added,
            confirmations: f.states,
        },
        gate: association,
        consumed,
    }, space_after))
}

/// Stages a previewed ordinary write as a candidate under
/// `proposal/<12 hex>`: one transaction with the candidate's closure and
/// its reference; the working head, `main`, the history, the gate, and
/// the usage do not move. A candidate whose verdict asks for confirmation
/// or is `reject` (a policy or a hard invariant: the apply judges it again
/// on the head of that time) may be staged; a freeze or a suspension may
/// not, nor anything the erasure scan finds.
/// The same candidate already there is [`StageReceipt::already_staged`];
/// another one under the name is refused. Unix only.
///
/// # Errors
///
/// [`LocalRefusal`]; nothing is written on any of them.
#[cfg(feature = "admin")]
pub fn stage_os(
    at: &crate::storage::StorePath<'_>,
    input: &LocalInput,
    intent: &LocalIntent<'_>,
) -> std::result::Result<StageReceipt, LocalRefusal> {
    writes_here()?;
    check_local_intent(intent)?;
    let mut b = open_formal(at, intent.base)?;
    stage_core(&mut b, input, intent, &LocalHooks::default())
}

/// Lands a previewed ordinary write (module docs), as [`WriteClass::Normal`],
/// from its fixed request or from its staged candidate. The store is opened
/// without recovery or an open hook; the whole base, the report bytes and
/// hash, the confirmations, and space are checked again under the writer
/// lock, and the step, its report and confirmations, the local gate, and
/// any limits retry land in one durable transaction. Unix only.
///
/// # Errors
///
/// [`LocalRefusal`]; nothing is written on any of them except a
/// [`Error::CommitUncertain`], whose outcome is unknown.
#[cfg(feature = "admin")]
pub fn apply_os(
    at: &crate::storage::StorePath<'_>,
    source: LocalSource,
    input: &LocalInput,
    intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim],
    opts: &OsOptions<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    writes_here()?;
    check_local_intent(intent)?;
    let mut b = open_formal(at, intent.base)?;
    let hooks = LocalHooks { on_capacity: opts.on_capacity, ..LocalHooks::default() };
    land_local(&mut b, source, input, intent, confirmations, WriteClass::Normal, &hooks)
}

/// [`apply_os`] for a fixed request that only raises the storage limits
/// (`capacity_only`: the `_guard` `limits` row and its header, an
/// `a10-capacity` change that does not lower `max_file_bytes`), landed in
/// the remedy reserve. The shape is checked before the lock and in it, and
/// so is the store's actual limit: a new limit under it would lower the
/// file's limit, which the remedy class does not do
/// ([`LimitsAction::Lower`] lands it through [`apply_os`]).
///
/// # Errors
///
/// As [`apply_os`]; [`Error::Invalid`] for another shape; for a new limit
/// under the actual one, [`Error::Full`] at the new limit when the store
/// after the step does not fit under it, else [`Refusal::Stale`] (`at`
/// `None`); nothing is written.
#[cfg(feature = "admin")]
pub fn apply_capacity_os(
    at: &crate::storage::StorePath<'_>,
    input: &LocalInput,
    intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim],
    opts: &OsOptions<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    writes_here()?;
    check_local_intent(intent)?;
    let mut b = open_formal(at, intent.base)?;
    let hooks = LocalHooks { on_capacity: opts.on_capacity, ..LocalHooks::default() };
    land_local(&mut b, LocalSource::Direct, input, intent, confirmations, WriteClass::Remedy, &hooks)
}

/// Lands a previewed local revert from its material, as
/// [`WriteClass::Remedy`] without the emergency allowance. Under the writer
/// lock the whole base is compared first (Stale at its first field, and
/// nothing else is judged), then the engine plans the material's set again
/// with its header and value nonces and refuses any difference from the
/// material's operations, proves the plan with the independent check,
/// checks the report bytes and hash, the state, the confirmations, the
/// verdict, the erasure scan, and space, and lands the data, the markers,
/// the report, the confirmations, the attribution of restored writes, the
/// history, and the local gate in one durable transaction, `impact` the
/// report hash. Unix only.
///
/// # Errors
///
/// [`LocalRefusal`]; nothing is written on any of them except a
/// [`Error::CommitUncertain`], whose outcome is unknown.
#[cfg(feature = "admin")]
pub fn revert_apply_os(
    at: &crate::storage::StorePath<'_>,
    material: &super::revert::RevertMaterial,
    intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim],
    opts: &OsOptions<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    writes_here()?;
    check_local_intent(intent)?;
    let mut b = open_formal(at, intent.base)?;
    let hooks = LocalHooks { on_capacity: opts.on_capacity, ..LocalHooks::default() };
    land_revert(&mut b, material, intent, confirmations, &hooks)
}

#[cfg(feature = "admin")]
fn land_revert(
    b: &mut dyn Backend, material: &super::revert::RevertMaterial, intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim], hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    check_local_intent(intent)?;
    let make = |r: &dyn BackendRead, now: i64| revert_formal_for(r, material, confirmations, now, intent.base);
    land_formal(b, &make, intent, confirmations, WriteClass::Remedy, false, hooks)
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`revert_apply_os`] on a caller's backend with [`LocalHooks`]: the same
/// planning and landing. Public with `admin` and `raw`.
///
/// # Errors
///
/// As [`revert_apply_os`].
pub fn revert_apply_fixture(
    b: &mut dyn Backend, material: &super::revert::RevertMaterial, intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim], hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    land_revert(b, material, intent, confirmations, hooks)
}
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`stage_os`] on a caller's backend with [`LocalHooks`]: the same
/// planning and landing. Public with `admin` and `raw`.
///
/// # Errors
///
/// As [`stage_os`].
pub fn stage_local_fixture(
    b: &mut dyn Backend, input: &LocalInput, intent: &LocalIntent<'_>, hooks: &LocalHooks<'_>,
) -> std::result::Result<StageReceipt, LocalRefusal> {
    stage_core(b, input, intent, hooks)
}
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`apply_os`] (or with `capacity` [`apply_capacity_os`]) on a caller's
/// backend with [`LocalHooks`]: the same planning and landing. Public with
/// `admin` and `raw`.
///
/// # Errors
///
/// As [`apply_os`].
#[allow(clippy::too_many_arguments)]
pub fn apply_local_fixture(
    b: &mut dyn Backend, source: LocalSource, input: &LocalInput, intent: &LocalIntent<'_>,
    confirmations: &[SignedClaim], capacity: bool, hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    let class = if capacity { WriteClass::Remedy } else { WriteClass::Normal };
    land_local(b, source, input, intent, confirmations, class, hooks)
}
}

// ---------------------------------------------------------------- emergency stop

/// The key the emergency row of a step writes: `_suspends/<id>` or
/// `_guard/freeze`.
fn freeze_key() -> Key {
    (super::GUARD_TABLE.to_owned(), emergency::FREEZE_ROW.to_owned())
}

/// The nominal header of a local emergency step: a `maintenance`
/// header of an ordinary actor, its record id its content id, no grant or
/// proposal, nothing deleted, and the one emergency row all it declares.
/// A Tighten's header (`scoped`) declares a scope too, so it gives no
/// reason of its own. Whether it is new is
/// [`emergency_header_unused`]'s, asked only of a step to write: the same
/// action sent again with its used header is `Unchanged`.
fn emergency_header(header: &Record, key: &Key, scoped: bool) -> Result<Session> {
    if header.table != SESSIONS_TABLE {
        return Err(Error::invalid("emergency-header: the header is not a _sessions record"));
    }
    let s = Session::from_record(header)?;
    let scope_ok = s.scope.as_deref().is_some_and(|q| !matches!(ScopeQuery::parse(q), ScopeQuery::Empty));
    if s.actor == UNATTRIBUTED_ACTOR
        || s.kind != crate::session::SessionKind::Maintenance
        || s.grant.is_some()
        || s.proposal_hash.is_some()
        || !s.deletes.is_empty()
        || s.touched.as_slice() != std::slice::from_ref(key)
        || (scoped && !scope_ok)
        || header.id != s.id()?.to_hex()
    {
        return Err(Error::invalid(
            "emergency-header: a new maintenance header of an ordinary actor that declares the one emergency row, \
             no grant, proposal, or deletion (a tighten's header also declares a scope)",
        ));
    }
    Ok(s)
}

/// A step to write takes a header no commit used before.
fn emergency_header_unused(r: &dyn BackendRead, header: &Record) -> Result<()> {
    if !history::history(r, SESSIONS_TABLE, &header.id)?.is_empty() {
        return Err(Error::invalid("emergency-header: the session header was already used"));
    }
    Ok(())
}

/// The encoded nominal header of a local Tighten is at most
/// [`emergency::MAX_TIGHTEN_HEADER`] bytes.
fn tighten_header_fits(header: &Record) -> Result<()> {
    if header.encode()?.len() > emergency::MAX_TIGHTEN_HEADER {
        return Err(Error::Limit {
            what: "tighten header",
            max: emergency::MAX_TIGHTEN_HEADER as u64,
        });
    }
    Ok(())
}

/// A control row as a record: a field whose value is the one of `before`
/// keeps its nonce, any other field takes a fresh one (nonce continuity).
fn control_record(
    key: &Key, fields: Vec<(String, Value)>, before: Option<&Record>, fresh: &mut dyn FnMut() -> Result<record::Nonce>,
) -> Result<Record> {
    let mut out = Record::new(&key.0, &key.1);
    for (name, value) in fields {
        let kept = match before.and_then(|b| b.fields.iter().find(|f| f.name == name)) {
            Some(old) if super::ce_bytes(&old.value)? == super::ce_bytes(&value)? => Some(old.nonce),
            _ => None,
        };
        let nonce = match kept {
            Some(n) => n,
            None => fresh()?,
        };
        out.fields.push(record::Field { name, nonce, value });
    }
    Ok(out)
}

/// The raw `_guard/freeze` record at the head of `r`, which must be the
/// effective leaf (a local store writes both in one transaction; a Git
/// candidate kept out of force is not one to write over).
fn raw_freeze(r: &dyn BackendRead, read: &LocalRead) -> Result<Option<Record>> {
    let key = freeze_key();
    let raw = trash::tree_version(r, &head_db(r)?, &key.0, &key.1)?;
    let effective = read.view.controls.get(&key).map(Version::hash).transpose()?;
    if raw != effective {
        return Err(Error::invalid("emergency-freeze-row: the raw freeze row is not the one in force"));
    }
    match raw {
        None => Ok(None),
        Some(h) => Ok(Some(version_of(r, &read.held, &h)?.readable().cloned().ok_or_else(|| {
            Error::invalid("emergency-freeze-row: the freeze row in force cannot be read")
        })?)),
    }
}

/// The commit whose step wrote version `version` of `key`, as the history
/// names it.
fn landed_at(r: &dyn BackendRead, key: &Key, version: Option<Hash>) -> Result<Option<Hash>> {
    let Some(v) = version else { return Ok(None) };
    let Some(seen) = history::history(r, &key.0, &key.1)?.into_iter().rev().find(|e| e.version == Some(v)) else {
        return Ok(None);
    };
    Ok(history::commit_at(r, seen.seq)?.map(|e| e.commit))
}

/// What a local Tighten found in force: nothing was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TightenUnchanged {
    /// The suspension id in force.
    pub suspend_id: Option<Hash>,
    /// The freeze row in force.
    pub freeze: Option<super::FreezeRow>,
    /// The commit that landed the version in force, when the history names
    /// it (the original receipt's commit).
    pub landed_at: Option<Hash>,
    /// The head read under the writer lock.
    pub head: Hash,
    /// Found by the one look after an uncertain commit of this same
    /// action: it did land.
    pub after_uncertain: bool,
}

/// A local Tighten that landed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TightenLanded {
    /// The commit, its report and roots, and the local gate that moved with
    /// it.
    pub landed: LocalLanded,
    /// The suspension id written.
    pub suspend_id: Option<Hash>,
    /// The freeze row written.
    pub freeze: Option<super::FreezeRow>,
    /// The space of the pinned base before the step.
    pub space_before: crate::storage::SpaceReport,
    /// The space this commit leaves, computed under the writer lock from
    /// the exact length it appends and the limits it lands with:
    /// another writer's later commit is never in it. The limits show any
    /// retry of the same transaction.
    pub space_after: crate::storage::SpaceReport,
    /// Bytes this commit appended to the main file: what the step took of
    /// the emergency allowance.
    pub appended: u64,
}

impl TightenLanded {
    /// Bytes the commit appended to the main file ([`Self::appended`]).
    #[must_use]
    pub fn appended_bytes(&self) -> u64 {
        self.appended
    }
}

/// What a local Tighten did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TightenOutcome {
    /// One transaction landed the header, the emergency row, the report, the
    /// history, and the effective leaf.
    Landed(Box<TightenLanded>),
    /// The action was in force already: nothing was written.
    Unchanged(TightenUnchanged),
}

impl TightenOutcome {
    /// `wrote.store`: whether this call wrote the store.
    #[must_use]
    pub fn wrote_store(&self) -> bool {
        matches!(self, TightenOutcome::Landed(_))
    }
}

/// Why a local Tighten did not land; nothing was written, except that
/// [`Error::CommitUncertain`] leaves the outcome unknown (the same action
/// sent again then lands once or finds it [`TightenOutcome::Unchanged`]).
#[derive(Debug)]
pub enum TightenRefusal {
    /// The action signature or its signer: a bad signature, a role that may
    /// not sign, `by` not the signing role, a lifted suspension id.
    Action(emergency::Refusal),
    /// A freeze signed for another epoch than the current one.
    Stale {
        /// The current epoch: sign the request again for it.
        current_epoch: i64,
    },
    /// The suspension id is taken by a row in force that cannot be read:
    /// whether it is in force is unknown.
    Unverified(Hash),
    /// The raw tree holds this suspension id, but the suspension is not yet
    /// in force; sign a new legal content id (another reason or role).
    Taken(Hash),
    /// Everything else (format, target, header, standing, hard reject,
    /// erasure, space, lock, recovery, I/O, an uncertain commit).
    Gate(LocalRefusal),
}

impl TightenRefusal {
    /// A short code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            TightenRefusal::Action(r) => r.code(),
            TightenRefusal::Stale { .. } => "Stale",
            TightenRefusal::Unverified(_) => "unverified",
            TightenRefusal::Taken(_) => "id-taken",
            TightenRefusal::Gate(g) => g.code(),
        }
    }
}

impl From<Error> for TightenRefusal {
    fn from(e: Error) -> Self {
        TightenRefusal::Gate(e.into())
    }
}

impl From<LocalRefusal> for TightenRefusal {
    fn from(e: LocalRefusal) -> Self {
        TightenRefusal::Gate(e)
    }
}

impl From<Refusal> for TightenRefusal {
    fn from(e: Refusal) -> Self {
        TightenRefusal::Gate(e.into())
    }
}

/// The state a Tighten preview finds, before any signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TightenState {
    /// Signed, it would write.
    Write,
    /// In force already: signed, it is [`TightenOutcome::Unchanged`].
    Unchanged,
    /// The suspension id was lifted; it never takes effect again.
    Lifted,
    /// The id is taken by a row in force that cannot be read.
    Unverified,
    /// The raw tree holds the id, but the suspension is not yet in force.
    Taken,
}

/// The capacity diagnostic of a Tighten preview: only a
/// diagnostic. The landing admits on the bytes it really appends, under the
/// writer lock; a preview that does not fit still gives the material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TightenCapacity {
    /// About how many bytes the step appends on the previewed base: its
    /// records and data tree nodes, and a fixed allowance per gate leaf and
    /// for the commit. `None` when nothing would be written.
    pub approx_bytes: Option<u64>,
    /// The store size the preview read.
    pub file_bytes: u64,
    /// The emergency room left ([`crate::storage::SpaceReport::emergency_available`]).
    pub emergency_available: u64,
}

/// A Tighten preview: what to sign and how the store stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TightenPreview {
    /// The request with the engine's epoch for a freeze.
    pub request: TightenRequest,
    /// The intent the landing takes.
    pub tighten: Tighten,
    /// `suspend` or `freeze`.
    pub action: Entry,
    /// The target for a person: `session <hex>`, or `store (reason <code>)`.
    pub target: String,
    /// The suspension id.
    pub suspend_id: Option<Hash>,
    /// The epoch the freeze signature is over.
    pub epoch: Option<i64>,
    /// The bytes the action signature is over.
    pub message: Vec<u8>,
    /// What the store holds now.
    pub state: TightenState,
    /// The head read.
    pub base: Hash,
    /// Capacity, a diagnostic only.
    pub capacity: TightenCapacity,
}

/// The Tighten's engine request and the key of its row.
fn tighten_request(req: &TightenRequest, row: Record, op_insert: bool) -> Result<(Request, Key)> {
    let key = (row.table.clone(), row.id.clone());
    let (entry, args) = match &req.action {
        TightenAction::Suspend { .. } => {
            let id = req.suspension().ok_or_else(|| Error::invalid("a suspension request has its record"))?.id()?;
            (Entry::Suspend, OpArgs::Suspend(id))
        }
        TightenAction::Freeze { reason, epoch } => (Entry::Freeze, OpArgs::Freeze { reason: reason.clone(), epoch: *epoch }),
    };
    let op = if op_insert { WriteOp::Insert(key.clone(), Version::Full(row)) } else { WriteOp::Replace(key.clone(), Version::Full(row)) };
    Ok((Request { entry, args, header: req.header.clone(), ops: vec![op] }, key))
}

/// The formal plan of a Tighten's engine request on a trusted read.
fn tighten_formal(r: &dyn BackendRead, read: LocalRead, req: &Request, now: i64) -> Result<Formal> {
    let p = plan(r, LocalStep::Tighten(req, &read), now)?;
    let approval = authorization::approval(&p.judged.event, &[]);
    Ok(Formal {
        read, req: req.clone(), p, states: Vec::new(), approval, staged: None, proposal: None,
        attribution: Vec::new(), conf_error: None,
    })
}

/// The Tighten's exact write set and verdict: the header and the one
/// emergency row; no suspension of its header or parent; no reject. Its
/// confirmable reasons are the entry's to waive.
fn tighten_landable(f: &Formal, key: &Key) -> std::result::Result<(), TightenRefusal> {
    let keys: BTreeSet<Key> = f.p.judged.step.rows.iter().map(|r| (r.table.clone(), r.id.clone())).collect();
    let want: BTreeSet<Key> = [(SESSIONS_TABLE.to_owned(), f.req.header.id.clone()), key.clone()].into_iter().collect();
    if keys != want {
        return Err(Error::invalid("tighten-write-set: a tighten writes its header and its one emergency row only").into());
    }
    policy_state(&f.p)?;
    if f.p.judged.decision.verdict == super::Verdict::Reject {
        return Err(Refusal::Rejected { report: Box::new(f.p.judged.report.clone()), classes: f.p.judged.decision.classes.clone() }.into());
    }
    Ok(())
}

/// What the lock decided.
enum Decided {
    Unchanged(TightenUnchanged),
    Write { f: Box<Formal>, report: Record, gate: crate::j1_step::GateEdits, suspend_id: Option<Hash>, freeze: Option<super::FreezeRow> },
}

/// The standing of a Tighten's nominal header, before its branch,
/// so that a resend in force and a new write are held to the same rule:
/// the parent's header reads before the step (as a formal plan asks), and
/// neither the header's session nor its parent stands suspended (a
/// suspension in force that cannot be read leaves it unknown: refused). A
/// frozen store does not stop a Tighten.
fn tighten_standing(r: &dyn BackendRead, read: &LocalRead, header: &Session, header_id: Hash) -> Result<()> {
    let mut sessions = vec![header_id];
    if let Some(parent) = header.parent {
        if !parent_readable(r, &read.held, &parent)? {
            return Err(Error::invalid("emergency-header: the parent session has no header that reads before the step"));
        }
        sessions.push(parent);
    }
    let current = Suspensions::from_view(&rows_in_force(r, &read.base.gate, SUSPENDS_TABLE, &read.held)?);
    if sessions.iter().any(|s| matches!(current.standing(s), Standing::Suspended | Standing::Unknown)) {
        return Err(Error::invalid("session-suspended: the step may not write"));
    }
    Ok(())
}

/// Under the writer lock, on the pinned base `r`: the target, the
/// action signature and the signer's role before the step, the header, a
/// freeze's epoch (`Stale`), the standing, then the branch: in
/// force (`Unchanged`), a refusal, or the
/// exact step judged, the erasure scan, and the gate edits. Nothing here
/// writes or admits.
#[allow(clippy::too_many_lines)]
fn tighten_decide(
    r: &dyn BackendRead, req: &TightenRequest, tighten: &Tighten, sig: &Sig, now: i64,
    fresh: &mut dyn FnMut() -> Result<record::Nonce>,
) -> std::result::Result<Decided, TightenRefusal> {
    tighten_header_fits(&req.header)?;
    if req.tighten() != *tighten {
        return Err(Error::invalid("tighten-target: the intent's target is not the request's").into());
    }
    let header_id = Session::from_record(&req.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    let trust = read.view.trust.clone().ok_or_else(|| Error::invalid("no verified effective trust view"))?;
    let roles_of = emergency::view_roles(&trust);
    let roles: emergency::Roles<'_> = &roles_of;
    let head = r.head().commit;
    let (row, insert, suspend_id, freeze) = match &req.action {
        TightenAction::Suspend { session, .. } => {
            let record = req.suspension().ok_or_else(|| Error::invalid("a suspension request has its record"))?;
            let id = record.id()?;
            let key = (SUSPENDS_TABLE.to_owned(), id.to_hex());
            let marks = rows_in_force(r, &read.base.gate, SUSPENDS_TABLE, &read.held)?;
            let outcome = emergency::suspend(&Suspensions::from_view(&marks), &record, sig, roles)?;
            if let SuspendOutcome::Refused(x) = outcome {
                return Err(TightenRefusal::Action(x));
            }
            if !parent_readable(r, &read.held, session)? {
                return Err(Error::invalid("tighten-target: the suspended session has no header that reads before the step").into());
            }
            let nominal = emergency_header(&req.header, &key, true)?;
            tighten_standing(r, &read, &nominal, header_id)?;
            match outcome {
                SuspendOutcome::Unchanged(id) => {
                    let version = marks.get(&key).map(Version::hash).transpose()?;
                    return Ok(Decided::Unchanged(TightenUnchanged {
                        suspend_id: Some(id), freeze: None, landed_at: landed_at(r, &key, version)?, head, after_uncertain: false,
                    }));
                }
                SuspendOutcome::Unverified(id) => return Err(TightenRefusal::Unverified(id)),
                SuspendOutcome::Write(_) | SuspendOutcome::Refused(_) => {}
            }
            if trash::tree_version(r, &head_db(r)?, &key.0, &key.1)?.is_some() {
                return Err(TightenRefusal::Taken(id));
            }
            emergency_header_unused(r, &req.header)?;
            (record.to_record(fresh)?, true, Some(id), None)
        }
        TightenAction::Freeze { reason, epoch } => {
            let key = freeze_key();
            let current = emergency::effective_freeze(&read.view.controls)?;
            let outcome = emergency::freeze(current.as_ref(), reason, *epoch, sig, roles)?;
            if let FreezeOutcome::Refused(x) = outcome {
                return Err(TightenRefusal::Action(x));
            }
            let nominal = emergency_header(&req.header, &key, true)?;
            // A signature for another epoch is Stale as soon as
            // the action and its signer pass, before the standing (the
            // material void), as the CLI's own epoch check answers.
            if let FreezeOutcome::Stale { current_epoch } = outcome {
                return Err(TightenRefusal::Stale { current_epoch });
            }
            tighten_standing(r, &read, &nominal, header_id)?;
            let row = match outcome {
                FreezeOutcome::Unchanged(row) => {
                    let version = read.view.controls.get(&key).map(Version::hash).transpose()?;
                    return Ok(Decided::Unchanged(TightenUnchanged {
                        suspend_id: None, freeze: Some(row), landed_at: landed_at(r, &key, version)?, head, after_uncertain: false,
                    }));
                }
                FreezeOutcome::Stale { current_epoch } => return Err(TightenRefusal::Stale { current_epoch }),
                FreezeOutcome::Write(row) => row,
                FreezeOutcome::Refused(x) => return Err(TightenRefusal::Action(x)),
            };
            emergency_header_unused(r, &req.header)?;
            let before = raw_freeze(r, &read)?;
            let fields = super::GuardRow::Freeze(row.clone()).fields()?;
            let rec = control_record(&key, fields, before.as_ref(), fresh)?;
            (rec, before.is_none(), None, Some(row))
        }
    };
    let (engine_req, key) = tighten_request(req, row, insert)?;
    let f = tighten_formal(r, read, &engine_req, now)?;
    tighten_landable(&f, &key)?;
    let (report, _) = landing_rows_with(&f.p, &[], fresh)?;
    let mut written = f.p.records.clone();
    written.push(report.clone());
    trash::erase_gate(r, &written, Some(&f.p.judged.report))?;
    let gate = local_gate_edits(r, &f, &[])?;
    Ok(Decided::Write { f: Box::new(f), report, gate, suspend_id, freeze })
}

/// Whether the action of `req` is in force on the head of `r`: the one look
/// after an uncertain commit.
fn tighten_in_force(r: &dyn BackendRead, req: &TightenRequest) -> Result<Option<TightenUnchanged>> {
    let header_id = Session::from_record(&req.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    let head = r.head().commit;
    match &req.action {
        TightenAction::Suspend { .. } => {
            let id = req.suspension().ok_or_else(|| Error::invalid("a suspension request has its record"))?.id()?;
            let key = (SUSPENDS_TABLE.to_owned(), id.to_hex());
            let marks = rows_in_force(r, &read.base.gate, SUSPENDS_TABLE, &read.held)?;
            if !Suspensions::from_view(&marks).is_active(&id) {
                return Ok(None);
            }
            let version = marks.get(&key).map(Version::hash).transpose()?;
            Ok(Some(TightenUnchanged { suspend_id: Some(id), freeze: None, landed_at: landed_at(r, &key, version)?, head, after_uncertain: true }))
        }
        TightenAction::Freeze { epoch, .. } => {
            let key = freeze_key();
            let current = emergency::freeze_state(emergency::effective_freeze(&read.view.controls)?.as_ref());
            if !(current.frozen && current.epoch == *epoch) {
                return Ok(None);
            }
            let version = read.view.controls.get(&key).map(Version::hash).transpose()?;
            Ok(Some(TightenUnchanged { suspend_id: None, freeze: Some(current), landed_at: landed_at(r, &key, version)?, head, after_uncertain: true }))
        }
    }
}

/// Previews a local Tighten on one snapshot: the exact target, the
/// suspension id or the current freeze epoch (filled into the returned
/// request), the bytes to sign, what the store holds now, and a capacity
/// diagnostic. The header is checked as the landing checks it, its size
/// first ([`emergency::MAX_TIGHTEN_HEADER`], [`Error::Limit`] before any
/// material). A store too full for the step still gets its material: the
/// landing decides on the bytes it really appends. Read-only.
///
/// # Errors
///
/// [`Error::Limit`] for a header over 4 KiB; [`Error::Invalid`] for a bad
/// request, header, or target, or a store with no verified formal line.
pub fn preview_tighten(store: &dyn ReadStore, req: &TightenRequest) -> Result<TightenPreview> {
    preview_tighten_on(store, req, local_clock()?)
}

raw_pub! {
/// [`preview_tighten`] with a fixed clock. Public only with `raw`.
///
/// # Errors
///
/// As [`preview_tighten`].
pub fn preview_tighten_fixture(store: &dyn ReadStore, req: &TightenRequest, now: i64) -> Result<TightenPreview> {
    preview_tighten_on(store, req, now)
}
}

fn preview_tighten_on(store: &dyn ReadStore, req: &TightenRequest, now: i64) -> Result<TightenPreview> {
    tighten_header_fits(&req.header)?;
    let s = store.snapshot()?;
    let r: &dyn BackendRead = &*s;
    let header_id = Session::from_record(&req.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    let mut request = req.clone();
    let mut zero = || -> Result<record::Nonce> { Ok([0u8; 16]) };
    let (state, suspend_id, epoch, target, row, insert) = match &mut request.action {
        TightenAction::Suspend { session, .. } => {
            let session = *session;
            let record = req.suspension().ok_or_else(|| Error::invalid("a suspension request has its record"))?;
            let id = record.id()?;
            let key = (SUSPENDS_TABLE.to_owned(), id.to_hex());
            if !parent_readable(r, &read.held, &session)? {
                return Err(Error::invalid("tighten-target: the suspended session has no header that reads before the step"));
            }
            emergency_header(&req.header, &key, true)?;
            let current = Suspensions::from_view(&rows_in_force(r, &read.base.gate, SUSPENDS_TABLE, &read.held)?);
            let state = if current.is_lifted(&id) {
                TightenState::Lifted
            } else if current.is_unreadable(&id) {
                TightenState::Unverified
            } else if current.is_active(&id) {
                TightenState::Unchanged
            } else if trash::tree_version(r, &head_db(r)?, &key.0, &key.1)?.is_some() {
                TightenState::Taken
            } else {
                TightenState::Write
            };
            (state, Some(id), None, format!("session {}", session.to_hex()), record.to_record(&mut zero)?, true)
        }
        TightenAction::Freeze { reason, epoch } => {
            let key = freeze_key();
            emergency_header(&req.header, &key, true)?;
            let current = emergency::freeze_state(emergency::effective_freeze(&read.view.controls)?.as_ref());
            *epoch = current.epoch;
            let state = if current.frozen { TightenState::Unchanged } else { TightenState::Write };
            let row = super::FreezeRow { frozen: true, epoch: current.epoch, reason: Some(reason.clone()), sig: None };
            let before = if state == TightenState::Write { raw_freeze(r, &read)? } else { None };
            // The signature is not known yet: the row is counted with an
            // Ed25519 signature's size.
            let sized = super::FreezeRow { sig: Some((vec![0; 32], vec![0; 64])), ..row };
            let fields = super::GuardRow::Freeze(sized).fields()?;
            let rec = control_record(&key, fields, before.as_ref(), &mut zero)?;
            (state, None, Some(current.epoch), format!("store (reason {reason})"), rec, before.is_none())
        }
    };
    if state == TightenState::Write {
        emergency_header_unused(r, &req.header)?;
    }
    let message = request.signing_message()?;
    let space = view_space(store, r)?.ok_or(Error::Stale)?;
    let approx_bytes = if state == TightenState::Write {
        let (engine_req, _) = tighten_request(&request, row, insert)?;
        let f = tighten_formal(r, read, &engine_req, now)?;
        let (report, _) = landing_rows_with(&f.p, &[], &mut zero)?;
        let parts = admission(r, &f.p, &report, &[])?;
        let leaves = local_gate_edits(r, &f, &[])?.keys().count() as u64;
        Some(parts.records + parts.nodes + parts.fixed + (leaves + 2) * TIGHTEN_GATE_LEAF_APPROX)
    } else {
        None
    };
    Ok(TightenPreview {
        tighten: request.tighten(),
        action: if suspend_id.is_some() { Entry::Suspend } else { Entry::Freeze },
        target,
        suspend_id,
        epoch,
        message,
        state,
        base: r.head().commit,
        capacity: TightenCapacity { approx_bytes, file_bytes: space.file_bytes, emergency_available: space.emergency_available },
        request,
    })
}

/// The freeze epoch a Tighten request is judged against now,
/// read from the same trusted effective state as [`preview_tighten`] and
/// with its checks in its order (the header's size first, its shape before
/// the epoch), but never whether the header was used: a caller compares a
/// material's epoch before it asks anything of the material's own header.
/// `None` for a suspension. Read-only.
///
/// # Errors
///
/// As [`preview_tighten`].
pub fn tighten_epoch(store: &dyn ReadStore, req: &TightenRequest) -> Result<Option<i64>> {
    tighten_header_fits(&req.header)?;
    if !matches!(req.action, TightenAction::Freeze { .. }) {
        return Ok(None);
    }
    let s = store.snapshot()?;
    let r: &dyn BackendRead = &*s;
    let header_id = Session::from_record(&req.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    emergency_header(&req.header, &freeze_key(), true)?;
    Ok(Some(emergency::freeze_state(emergency::effective_freeze(&read.view.controls)?.as_ref()).epoch))
}

/// The allowance per gate leaf in [`TightenCapacity::approx_bytes`]: the
/// leaf's blob and its share of the rewritten gate path (a diagnostic,
/// never an admission).
const TIGHTEN_GATE_LEAF_APPROX: u64 = 2 << 10;

/// Lands a local Tighten: `suspend` or
/// `freeze` with its action signature, no base bound. Under one writer lock
/// on the pinned base: the target, the signature and the signer's role
/// before the step (owner, maintainer, automation), `Suspend.by`, the header,
/// the standing of the header and its parent; then [`TightenOutcome::Unchanged`]
/// for an action in force and every refusal release the lock before any
/// admission. Only a step to write is admitted, as the remedy class with the
/// emergency allowance: the open checks only that the emergency line is not
/// reached, and the commit admits the bytes it really appends
/// (`start + actual <= emergency line`, else `Full { ReserveInsufficient }`
/// with the actual need, nothing written). The header, the row, the report,
/// the history, and the effective leaf land in one durable transaction.
/// Unix only.
///
/// # Errors
///
/// [`TightenRefusal`].
#[cfg(feature = "admin")]
pub fn tighten_apply_os(
    at: &crate::storage::StorePath<'_>, request: &TightenRequest, tighten: &Tighten, sig: &Sig,
) -> std::result::Result<TightenOutcome, TightenRefusal> {
    writes_here()?;
    let mut b = crate::storage::open_controlled_writer(at)?;
    land_tighten(&mut b, request, tighten, sig, &LocalHooks::default())
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`tighten_apply_os`] on a caller's log backend with [`LocalHooks`] (the
/// clock and the sync point before the writer lock). Public with `admin`
/// and `raw`.
///
/// # Errors
///
/// As [`tighten_apply_os`].
pub fn tighten_apply_fixture<V: crate::storage::vfs::Vfs + 'static>(
    b: &mut crate::storage::LogBackend<V>, request: &TightenRequest, tighten: &Tighten, sig: &Sig, hooks: &LocalHooks<'_>,
) -> std::result::Result<TightenOutcome, TightenRefusal> {
    land_tighten(b, request, tighten, sig, hooks)
}
}

#[cfg(feature = "admin")]
fn land_tighten<V: crate::storage::vfs::Vfs + 'static>(
    b: &mut crate::storage::LogBackend<V>, request: &TightenRequest, tighten: &Tighten, sig: &Sig, hooks: &LocalHooks<'_>,
) -> std::result::Result<TightenOutcome, TightenRefusal> {
    tighten_header_fits(&request.header)?;
    if let Some(hook) = hooks.before_lock {
        hook(&mut *b)?;
    }
    let now = hooks.clock()?;
    let planned = b.begin_planned()?;
    let space_before = planned.space();
    // Branch first: an action in force and every refusal drop the plan,
    // which releases the lock, before any allowance is looked at.
    let mut fresh = || hooks.nonces.map_or_else(trash::os_nonce, |f| f());
    let (f, report, gate, suspend_id, freeze) = match tighten_decide(planned.read(), request, tighten, sig, now, &mut fresh)? {
        Decided::Unchanged(u) => return Ok(TightenOutcome::Unchanged(u)),
        Decided::Write { f, report, gate, suspend_id, freeze } => (f, report, gate, suspend_id, freeze),
    };
    if let Some(hook) = hooks.in_lock {
        hook();
    }
    // Admission on the same base under the same lock: only whether the
    // emergency line is reached; the commit admits the actual bytes.
    let budget = crate::storage::SpaceBudget { write_bytes: u64::MAX, growth_bytes: 0, rewrite_bytes: 0, emergency: true };
    let txn = planned.admit(WriteClass::Remedy, budget)?;
    let actual_max = txn.space_limits().max_file_bytes;
    match write_formal_spaced(txn, *f, &report, &[], &gate, actual_max) {
        Ok((landed, space_after)) => {
            if let Some(hook) = hooks.after_commit {
                hook();
            }
            let appended = space_after.file_bytes.saturating_sub(space_before.file_bytes);
            Ok(TightenOutcome::Landed(Box::new(TightenLanded { landed, suspend_id, freeze, space_before, space_after, appended })))
        }
        Err(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { id }))) => {
            // One bounded look: the store under the writer lock, its
            // newest state synced again, the commit sought by its whole
            // identity; only a durable commit of this very transaction is
            // the action in force, and the rows in force and the receipt's
            // head are read on that same synced base before the lock is
            // released (fix 2): no other writer's commit comes in between.
            // Any step that cannot tell keeps the uncertain result (and the
            // caller's material).
            let uncertain = || TightenRefusal::from(Error::CommitUncertain { id: id.clone() });
            let looked = b.confirm_commit(&id, |r| {
                if let Some(hook) = hooks.after_look {
                    hook();
                }
                tighten_in_force(r, request)
            });
            match looked {
                Ok(Some(Some(found))) => Ok(TightenOutcome::Unchanged(found)),
                _ => Err(uncertain()),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// A local release's material: the request, the row the engine
/// expanded with its fixed nonces, the row it replaces, and the head it was
/// expanded on. The preview's [`LocalPreview::base`] and report bind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseMaterial {
    /// The request.
    pub request: ReleaseRequest,
    /// The `Lift` or the unfrozen `_guard/freeze` row.
    pub row: Record,
    /// The frozen row an unfreeze replaces.
    pub before: Option<Record>,
    /// The head the preview expanded the row on.
    pub source_base: Hash,
}

/// A local release preview: the formal preview of the engine's step and
/// its material.
#[derive(Clone, Debug)]
pub struct ReleasePreview {
    /// The formal preview (report, base, confirmations, approval).
    pub gate: LocalPreview,
    /// The material a landing takes.
    pub material: ReleaseMaterial,
}

/// The engine's release step on a trusted read: the executor is
/// owner or maintainer; a lift names a suspension in force before the step
/// and readable, an unfreeze a frozen store (`{false, epoch + 1, Null,
/// Null}`, [`Error::Limit`] past `i64::MAX`); the material's row is exactly
/// that row and the header is checked. At a landing the executing role
/// must have a confirmation that counts among them (kept as the
/// confirmation error, so Stale comes first).
#[allow(clippy::too_many_lines)]
fn release_formal_on(
    r: &dyn BackendRead, read: LocalRead, m: &ReleaseMaterial, confirmations: &[SignedClaim], now: i64, landing: bool,
) -> Result<Formal> {
    let by = m.request.action.by();
    if !matches!(by, Role::Owner | Role::Maintainer) {
        return Err(Error::invalid("emergency-role: only owner or maintainer lifts or unfreezes"));
    }
    let (entry, op, key) = match m.request.action {
        ReleaseAction::Lift { suspend, by } => {
            let lift = systables::Suspension::Lift { suspend, by: by.as_str().to_owned() };
            let key = (SUSPENDS_TABLE.to_owned(), lift.id()?.to_hex());
            let current = Suspensions::from_view(&rows_in_force(r, &read.base.gate, SUSPENDS_TABLE, &read.held)?);
            if current.is_lifted(&suspend) {
                return Err(Error::invalid("lifted: the suspension was lifted already"));
            }
            if current.is_unreadable(&suspend) {
                return Err(Error::invalid("unverified: the suspension in force cannot be read"));
            }
            if !current.is_active(&suspend) {
                return Err(Error::invalid("not-in-force: no suspension in force has this id"));
            }
            if m.before.is_some() || (m.row.table.as_str(), m.row.id.as_str()) != (key.0.as_str(), key.1.as_str())
                || systables::Suspension::from_record(&m.row).ok() != Some(lift)
            {
                return Err(Error::invalid("emergency-material: the row is not the engine's lift"));
            }
            (Entry::Lift, WriteOp::Insert(key.clone(), Version::Full(m.row.clone())), key)
        }
        ReleaseAction::Unfreeze { by } => {
            let key = freeze_key();
            let current = emergency::effective_freeze(&read.view.controls)?;
            let row = match emergency::unfreeze(current.as_ref(), Some(by))? {
                FreezeOutcome::Write(row) => row,
                FreezeOutcome::Refused(x) => return Err(Error::invalid(&format!("{}: unfreeze is refused", x.code()))),
                _ => return Err(Error::invalid("not-frozen: unfreeze is refused")),
            };
            let before = raw_freeze(r, &read)?;
            if before != m.before || (m.row.table.as_str(), m.row.id.as_str()) != (key.0.as_str(), key.1.as_str())
                || emergency::decode_freeze(&m.row).ok() != Some(row)
            {
                return Err(Error::invalid("emergency-material: the row is not the engine's unfreeze"));
            }
            if let Some(b) = &before {
                for field in &m.row.fields {
                    if let Some(old) = b.fields.iter().find(|o| o.name == field.name)
                        && (super::ce_bytes(&old.value)? == super::ce_bytes(&field.value)?) != (old.nonce == field.nonce)
                    {
                        return Err(Error::invalid("emergency-material: the unfreeze row breaks field nonce continuity"));
                    }
                }
            }
            let op = if before.is_some() { WriteOp::Replace(key.clone(), Version::Full(m.row.clone())) } else { WriteOp::Insert(key.clone(), Version::Full(m.row.clone())) };
            (Entry::Unfreeze, op, key)
        }
    };
    emergency_header(&m.request.header, &key, false)?;
    emergency_header_unused(r, &m.request.header)?;
    let req = Request { entry, args: OpArgs::None, header: m.request.header.clone(), ops: vec![op] };
    let p = plan(r, LocalStep::Formal(&req, &read, confirmations), now)?;
    let (states, approval, mut conf_error) = standing(r, &read, &p, confirmations);
    if landing && conf_error.is_none() && approval.passes() && states.iter().all(|(_, s)| *s == ok_code()) {
        let roles = read.view.trust.as_ref().map(emergency::view_roles);
        let executed = confirmations.iter().any(|c| {
            c.claim.actor == by.as_str()
                && c.sig.as_ref().is_some_and(|s| roles.as_ref().is_some_and(|f| f(s.key()) == Some(by)))
                && c.claim.id().is_ok_and(|id| states.iter().any(|(i, st)| *i == Some(id) && *st == ok_code()))
        });
        if !executed {
            conf_error = Some(Error::invalid("emergency-executor: no confirmation of the executing role counts"));
        }
    }
    Ok(Formal { read, req, p, states, approval, staged: None, proposal: None, attribution: Vec::new(), conf_error })
}

/// Previews a local release: `Lift` of one suspension in force or
/// `Unfreeze`, the engine's row expanded with fixed OS nonces, judged as a
/// formal write (the release reason even with A10 off, the confirmations,
/// the erasure scan, the admission as [`WriteClass::Normal`]). Read-only.
///
/// # Errors
///
/// [`Error::Invalid`] for a refused release (role, lifted, not in force,
/// not frozen) or a bad header; [`Error::Limit`] for an epoch overflow; as
/// [`preview_local`].
pub fn preview_emergency_release(store: &dyn ReadStore, req: &ReleaseRequest, confirmations: &[SignedClaim]) -> Result<ReleasePreview> {
    preview_release_on(store, req, confirmations, local_clock()?)
}

/// [`preview_emergency_release`] again from its material: the same row and
/// nonces, so the report a confirmation names is the same. A material read
/// on another head is [`Error::Stale`].
///
/// # Errors
///
/// [`Error::Stale`]; as [`preview_emergency_release`].
pub fn preview_emergency_release_material(
    store: &dyn ReadStore, m: &ReleaseMaterial, confirmations: &[SignedClaim],
) -> Result<ReleasePreview> {
    preview_release_material_on(store, m, confirmations, local_clock()?)
}

raw_pub! {
/// [`preview_emergency_release`] with a fixed clock. Public only with `raw`.
///
/// # Errors
///
/// As [`preview_emergency_release`].
pub fn preview_emergency_release_fixture(
    store: &dyn ReadStore, req: &ReleaseRequest, confirmations: &[SignedClaim], now: i64,
) -> Result<ReleasePreview> {
    preview_release_on(store, req, confirmations, now)
}
}

raw_pub! {
/// [`preview_emergency_release_material`] with a fixed clock. Public only
/// with `raw`.
///
/// # Errors
///
/// As [`preview_emergency_release_material`].
pub fn preview_emergency_release_material_fixture(
    store: &dyn ReadStore, m: &ReleaseMaterial, confirmations: &[SignedClaim], now: i64,
) -> Result<ReleasePreview> {
    preview_release_material_on(store, m, confirmations, now)
}
}

fn preview_release_on(store: &dyn ReadStore, req: &ReleaseRequest, confirmations: &[SignedClaim], now: i64) -> Result<ReleasePreview> {
    let s = store.snapshot()?;
    let r: &dyn BackendRead = &*s;
    let header_id = Session::from_record(&req.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    let (row, before) = match req.action {
        ReleaseAction::Lift { suspend, by } => {
            (systables::Suspension::Lift { suspend, by: by.as_str().to_owned() }.to_record(&mut trash::os_nonce)?, None)
        }
        ReleaseAction::Unfreeze { by } => {
            let current = emergency::effective_freeze(&read.view.controls)?;
            let row = match emergency::unfreeze(current.as_ref(), Some(by))? {
                FreezeOutcome::Write(row) => row,
                FreezeOutcome::Refused(x) => return Err(Error::invalid(&format!("{}: unfreeze is refused", x.code()))),
                _ => return Err(Error::invalid("not-frozen: unfreeze is refused")),
            };
            let before = raw_freeze(r, &read)?;
            let rec = control_record(&freeze_key(), super::GuardRow::Freeze(row).fields()?, before.as_ref(), &mut trash::os_nonce)?;
            (rec, before)
        }
    };
    let m = ReleaseMaterial { request: req.clone(), row, before, source_base: read.base.head };
    let f = release_formal_on(r, read, &m, confirmations, now, false)?;
    let gate = formal_preview(r, store, f, confirmations, None)?;
    Ok(ReleasePreview { gate, material: m })
}

fn preview_release_material_on(
    store: &dyn ReadStore, m: &ReleaseMaterial, confirmations: &[SignedClaim], now: i64,
) -> Result<ReleasePreview> {
    let s = store.snapshot()?;
    let r: &dyn BackendRead = &*s;
    let header_id = Session::from_record(&m.request.header)?.id()?;
    let read = local_write::read(r, local_write::proposal_ref(header_id))?;
    if read.base.head != m.source_base {
        return Err(Error::Stale);
    }
    let f = release_formal_on(r, read, m, confirmations, now, false)?;
    let gate = formal_preview(r, store, f, confirmations, None)?;
    Ok(ReleasePreview { gate, material: m.clone() })
}

/// [`release_formal_on`] for a landing: the material's base read under the
/// lock first (Stale at its first field), then the material's head.
fn release_formal_for(
    r: &dyn BackendRead, m: &ReleaseMaterial, confirmations: &[SignedClaim], now: i64, want: &LocalBase,
) -> std::result::Result<Formal, LocalRefusal> {
    let header_id = Session::from_record(&m.request.header)?.id()?;
    let read = read_against(r, want, &local_write::proposal_ref(header_id), None)?;
    if m.source_base != read.base.head {
        return Err(Refusal::Stale { at: None }.into());
    }
    Ok(release_formal_on(r, read, m, confirmations, now, true)?)
}

/// Lands a previewed local release from its material, as
/// [`WriteClass::Normal`] (no emergency allowance): under the writer lock
/// the whole base first, the engine's row again, the report bytes and hash
/// in the formal write's first-difference order, the confirmations (`Lift`
/// `a10-suspend-lift` high; `Unfreeze` `a10-unfreeze` critical: owner and a
/// maintainer of another key over the same body), the executing role's own
/// counting confirmation, the verdict, the erasure scan, and space; then the
/// row, the header, the report, the confirmations, the history, and the
/// effective leaf in one durable transaction. Unix only.
///
/// # Errors
///
/// [`LocalRefusal`]; nothing is written on any of them except a
/// [`Error::CommitUncertain`], whose outcome is unknown.
#[cfg(feature = "admin")]
pub fn emergency_release_apply_os(
    at: &crate::storage::StorePath<'_>, material: &ReleaseMaterial, intent: &LocalIntent<'_>, confirmations: &[SignedClaim],
    opts: &OsOptions<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    writes_here()?;
    check_local_intent(intent)?;
    let mut b = open_formal(at, intent.base)?;
    let hooks = LocalHooks { on_capacity: opts.on_capacity, ..LocalHooks::default() };
    land_release(&mut b, material, intent, confirmations, &hooks)
}

#[cfg(feature = "admin")]
fn land_release(
    b: &mut dyn Backend, material: &ReleaseMaterial, intent: &LocalIntent<'_>, confirmations: &[SignedClaim],
    hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    check_local_intent(intent)?;
    let make = |r: &dyn BackendRead, now: i64| release_formal_for(r, material, confirmations, now, intent.base);
    land_formal(b, &make, intent, confirmations, WriteClass::Normal, false, hooks)
}

#[cfg(feature = "admin")]
raw_pub! {
/// [`emergency_release_apply_os`] on a caller's backend with
/// [`LocalHooks`]. Public with `admin` and `raw`.
///
/// # Errors
///
/// As [`emergency_release_apply_os`].
pub fn emergency_release_apply_fixture(
    b: &mut dyn Backend, material: &ReleaseMaterial, intent: &LocalIntent<'_>, confirmations: &[SignedClaim],
    hooks: &LocalHooks<'_>,
) -> std::result::Result<LocalLanded, LocalRefusal> {
    land_release(b, material, intent, confirmations, hooks)
}
}

#[cfg(feature = "admin")]
pub(crate) fn undelete_apply_os(
    at: &crate::storage::StorePath<'_>,
    req: &trash::UndeleteRequest,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
) -> std::result::Result<Landed, Refusal> {
    writes_here()?;
    land_os(at, LocalStep::Undelete(req, None), intent, confirmations, &OsOptions::default())
}

#[cfg(feature = "admin")]
raw_pub! {
/// Lands a previewed step that only raises the storage limits, as a remedy
/// write: a store at its normal write limit can still use the
/// remedy reserve (not the emergency allowance) to raise
/// `max_file_bytes`. The step changes the `_guard` `limits` row and nothing
/// else besides its own header, the row compares as `a10-capacity`, and
/// `max_file_bytes` does not go down, nor under the store's actual limit
/// (Full at the new limit, or Stale); this is checked before the lock and
/// again in it. Everything else is as [`apply`]. Not in an `agent` build;
/// public with `admin` and `raw`.
///
/// # Errors
///
/// [`Error::Invalid`] for another shape; otherwise as [`apply`].
pub fn apply_capacity(
    b: &mut dyn Backend,
    req: &Request,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    views: &dyn ViewSource,
    extras: &Extras,
    opts: &Options<'_>,
) -> std::result::Result<Landed, Refusal> {
    land(b, LocalStep::Fixture(req, views, extras, WriteClass::Remedy), intent, confirmations, opts)
}
}

#[cfg(feature = "admin")]
fn validate_intent(intent: &Intent<'_>) -> Result<()> {
    if report_hash(intent.report_body) != intent.report_hash {
        return Err(Error::invalid("the report body does not hash to report_hash; preview again"));
    }
    decode_report(intent.report_body)?;
    Ok(())
}

/// The local gate an undelete on the verified line carries from its
/// step-before head ([`replay::gate_on`]: the association there, or a new
/// one on a clean `main`): its J1 step and its A14 event, as edits of the
/// step-before tree. `None` for a fixture landing or a head the gate is
/// not on. The preview counts the same edits.
fn undelete_gate_move(r: &dyn BackendRead, p: &Planned, claims: &[Record]) -> Result<Option<(Hash, crate::j1_step::GateEdits)>> {
    let Some(gate) = p.trusted_gate else { return Ok(None) };
    if replay::gate_on(r, &r.head().commit)?.is_none() {
        return Ok(None);
    }
    let digest = p.judged.step.change_digest()?;
    let score = u64::try_from(p.judged.report.trust.a1_score).map_err(|_| Error::invalid("an A1 score is negative"))?;
    let window = j1_events::advance_scored(
        p.time_ms, &p.judged.step.nominal.actor, digest, score, Vec::new(), &replay::window_leaves(r, &gate)?,
    )?;
    let genesis = r.genesis_anchor().ok_or(corrupt("trusted transaction has no genesis anchor"))?;
    let held = replay::held_versions(r)?;
    let arrivals = arrival_rows(r, claims)?;
    Ok(Some((gate, step_gate_edits(r, &gate, &genesis, &held, p, &arrivals, &window, None)?)))
}

/// What a landing admits: its rows, and the gate leaves of the local gate
/// it carries (as a formal local landing counts them).
fn landing_size(
    r: &dyn BackendRead, p: &Planned, report: &Record, claims: &[Record], local_move: Option<&(Hash, crate::j1_step::GateEdits)>,
) -> Result<ChangeSize> {
    let size = admission(r, p, report, claims)?.size;
    Ok(match local_move {
        Some((_, edits)) => with_gate(size, edits.keys().count()),
        None => size,
    })
}

#[cfg(feature = "admin")]
fn land(
    b: &mut dyn Backend,
    action: LocalStep<'_>,
    intent: &Intent<'_>,
    confirmations: &[SignedClaim],
    opts: &Options<'_>,
) -> std::result::Result<Landed, Refusal> {
    validate_intent(intent)?;
    // Admission is estimated before the lock; the rows it counted are the
    // rows written.
    let (pre_hash, report_rec, claim_recs, admitted, budget) = 'pre: {
        for _ in 0..PRE_LOCK_TRIES {
            let s = b.snapshot()?;
            if s.head().commit != intent.expected_base {
                return Err(Refusal::Stale { at: None });
            }
            let p = plan(&*s, action, opts.now_ms)?;
            let (rep, claims) = landing_rows(&p, confirmations)?;
            let size = landing_size(&*s, &p, &rep, &claims, undelete_gate_move(&*s, &p, &claims)?.as_ref())?;
            let budget = b.estimate(&size)?;
            let Some(space) = view_space(&*b, &*s)? else { continue };
            if action.capacity() {
                remedy_raises(&p, space.file_bytes, budget.growth_bytes, space.limit, opts.on_capacity)?;
            }
            lowered_limit_fits(&p, space.file_bytes, budget.growth_bytes, space.limit, opts.on_capacity)?;
            break 'pre (p.hash, rep, claims, size, budget);
        }
        return Err(Refusal::Stale { at: None });
    };
    if let Some(hook) = opts.before_lock {
        hook(&mut *b)?;
    }
    let mut txn = b.begin(action.class(), budget)?;
    let actual_max = txn.space_limits().max_file_bytes;
    // 1. The base.
    if txn.head().commit != intent.expected_base {
        return Err(Refusal::Stale { at: None });
    }
    // 2. Suspension and freeze.
    let p = plan(&*txn, action, opts.now_ms)?;
    let state: Vec<&str> = p
        .judged
        .report
        .reasons
        .iter()
        .map(|r| r.instance.code())
        .filter(|c| matches!(*c, "store-frozen" | "session-suspended"))
        .collect();
    if !state.is_empty() {
        return Err(Error::invalid(&format!("{}: the step may not write", state.join(", "))).into());
    }
    // 3 and 4. The operation root and the report, recomputed here.
    if p.hash != intent.report_hash {
        return Err(Refusal::Stale {
            at: first_difference(intent.report_body, &p.body),
        });
    }
    if p.hash != pre_hash {
        return Err(Refusal::Stale { at: None });
    }
    // 5. Confirmations.
    let pairs: Vec<(SignedClaim, Hash)> =
        confirmations.iter().cloned().zip(claim_recs.iter().map(|c| c.hash()).collect::<Result<Vec<_>>>()?).collect();
    if p.trusted_gate.is_some() || p.undelete.is_some() {
        let horizon = trash::claim_future_horizon(p.time_ms)?;
        if pairs.iter().any(|(c, _)| c.claim.valid_ms > horizon) {
            return Err(Error::invalid("claim-future: a confirmation's valid_ms is more than an hour after the commit").into());
        }
    }
    let (states, approval) = if let Some(gate) = p.trusted_gate {
        trusted_confirmations(&*txn, &gate, &p.judged, &p.view, &pairs, p.time_ms)?
    } else {
        confirmations_of(&p.judged, &p.view, None, &pairs, p.time_ms, false)?
    };
    if states.iter().any(|(_, s)| *s != ok_code()) {
        return Err(Refusal::Confirmations(states));
    }
    // 6. Hard invariants and every other reject.
    if p.judged.decision.verdict == super::Verdict::Reject {
        return Err(Refusal::Rejected {
            report: Box::new(p.judged.report.clone()),
            classes: p.judged.decision.classes.clone(),
        });
    }
    if !approval.passes() {
        return Err(Refusal::Unconfirmed {
            report: Box::new(p.judged.report.clone()),
            approval,
        });
    }
    // 7. The purge gate and space.
    let mut written: Vec<Record> = p.records.clone();
    written.push(report_rec.clone());
    written.extend(claim_recs.iter().cloned());
    trash::erase_gate(&*txn, &written, Some(&p.judged.report))?;
    let local_move = undelete_gate_move(&*txn, &p, &claim_recs)?;
    let mut size = landing_size(&*txn, &p, &report_rec, &claim_recs, local_move.as_ref())?;
    if cfg!(feature = "raw") && let Some(fault) = opts.size_in_lock {
        fault(&mut size);
    }
    if exceeds(&size, &admitted) {
        return Err(Refusal::Stale { at: None });
    }
    if action.capacity() {
        remedy_raises(&p, txn.file_bytes(), budget.growth_bytes, actual_max, opts.on_capacity)?;
    }
    lowered_limit_fits(&p, txn.file_bytes(), budget.growth_bytes, actual_max, opts.on_capacity)?;
    // 8. Write.
    let edits = landing_edits(&*txn, &p, &report_rec, &claim_recs)?;
    let db = head_db(&*txn)?;
    let (tables, nodes, landing_root) = rooted(&*txn, &db, &edits)?;
    for rec in &written {
        txn.put_object(ObjKind::RECORD, &rec.encode()?)?;
    }
    write_made_nodes(&mut *txn, &nodes)?;
    let tpairs: Vec<(&str, Hash)> = tables.iter().map(|(n, h)| (n.as_str(), *h)).collect();
    if commit::write_db(&mut *txn, &tpairs)? != landing_root {
        return Err(corrupt("landing root differs from its plan").into());
    }
    let parent = txn.head();
    let c = Commit {
        parents: if parent.commit == Hash::ZERO { Vec::new() } else { vec![parent.commit] },
        db_root: landing_root,
        level_roots: Vec::new(),
        time_ms: p.time_ms,
        session: p.header_id,
        attribution: None,
        proposal: None,
        impact: Some(p.hash),
        git: None,
    };
    history::write_step(&mut *txn, &c)?;
    if let Some(selected) = &p.undelete
        && (trash::tree_version(&*txn, &commit::read_db(&*txn, &landing_root)?, &selected.record.table, &selected.record.id)?
            != Some(selected.version) || trash::tombstone(&*txn, &selected.record.table, &selected.record.id)?.is_some()) {
        return Err(corrupt("undelete did not restore the planned version").into());
    }
    if let Some((gate, gate_edits)) = local_move {
        let root = gate_edits.write(&mut *txn, &gate)?;
        replay::advance_local_gate(&mut *txn, &parent.commit, Some(root))?;
    }
    if p.trusted_gate.is_some() && !writes_limits(&p.judged.step) {
        replay::retry_for_write(&mut *txn)?;
    }
    // A landed local write releases its control rows in this transaction.
    land_limits(&mut *txn, &p, actual_max)?;
    let published = txn.head();
    let receipt = match opts.index {
        Some(cfg) => maint::finish(txn, published, Durability::Full, cfg)?,
        None => txn.commit(published, Durability::Full)?,
    };
    // Only rows the landing root adds: a confirmation already in `_claims`
    // is not written again.
    let mut added = vec![(REPORTS_TABLE.to_owned(), report_rec.id.clone())];
    if let Some(e) = edits.get(CLAIMS_TABLE) {
        added.extend(claim_recs.iter().filter(|c| e.contains_key(c.id.as_bytes())).map(|c| (CLAIMS_TABLE.to_owned(), c.id.clone())));
    }
    Ok(Landed {
        receipt,
        commit: published.commit,
        report: p.judged.report,
        report_hash: p.hash,
        operation_root: p.op_root,
        landing_root,
        added,
        confirmations: states,
    })
}

// ---------------------------------------------------------------- CI and replay

/// What a CI run of a candidate step decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CiOutcome {
    /// The judgement.
    pub judged: Judgement,
    /// Each confirmation by `claim_id` ascending, with its state.
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
    /// The action result.
    pub approval: Approval,
    /// Whether the candidate's control rows would be released.
    pub released: bool,
}

/// Judges a candidate step in CI on the base's view. The candidate's own
/// trust view (`candidate`) only names keys that are new: a confirmation
/// signed by such a key is `confirm-new-key`, never `ok`, so the
/// candidate's new keys never approve it.
///
/// # Errors
///
/// As [`judge`].
pub fn ci_judge(
    input: StepInput<'_>,
    candidate: Option<&TrustView>,
    confirmations: &[(SignedClaim, Hash)],
) -> Result<CiOutcome> {
    let view = input.view;
    let t = input.t_ms;
    let judged = judge(input)?;
    let (confirmations, approval) = confirmations_of(&judged, view, candidate, confirmations, t, true)?;
    let released =
        judged.decision.verdict != super::Verdict::Reject && approval.passes() && confirmations.iter().all(|(_, s)| *s == ok_code());
    Ok(CiOutcome {
        judged,
        confirmations,
        approval,
        released,
    })
}

/// Judges a replayed step on its step-before view: the diagnostic report
/// of the step. It never becomes the replayed commit's `impact`; replay writes `impact` empty.
///
/// # Errors
///
/// As [`judge`].
pub fn replay_judge(input: StepInput<'_>) -> Result<Judgement> {
    judge(input)
}

// ---------------------------------------------------------------- replay: E8 on every step

/// E8's step rule for replay (`replay::StepRule::e8`). Replay judges
/// each step with [`replay_step`] before the step core asks this policy;
/// [`StepPolicy::release`] answers yes, and the replay lets a candidate
/// take effect only when it is a key the step itself changed and
/// [`ReplayVerdict::releases`] holds. An adoption or a revert does not
/// count under it ([`crate::j1_step::E8_UNDECIDED`]): an adoption's confirmation
/// material for one is not carried by replay yet (fail closed). A grant
/// needs its second signer by [`super::grant::needs_second`].
#[derive(Clone, Copy, Debug, Default)]
pub struct E8Step;

/// The one [`E8Step`].
pub static E8_STEP: E8Step = E8Step;

impl StepPolicy for E8Step {
    fn first_verdict(&self, view: Option<&TrustView>, _: ObjectCode, _: &Hash, _: &Record) -> Option<&'static str> {
        Some(if view.is_none() { TRUST_UNAVAILABLE } else { E8_UNDECIDED })
    }

    fn need_second(&self, grant: &SignedGrant) -> bool {
        super::grant::needs_second(&grant.grant)
    }

    fn release(&self, _: &ControlChange) -> bool {
        true
    }
}

/// The grant a replayed step's nominal header cites, as the step-before
/// view holds it.
#[derive(Clone, Copy, Debug)]
pub struct CitedGrant<'a> {
    /// `grant_id`.
    pub id: Hash,
    /// The record and its first-acceptance stamp.
    pub found: super::grant::Found<'a>,
    /// A counting owner `void` names it, or a `GrantExceeded` of it was
    /// opened on main (voided for good).
    pub voided: bool,
    /// Its usage before the step (gate `0x04`; zero when none).
    pub before: GrantUsage,
}

/// Every input of E8's judgement of one replayed step. All of
/// it is the step-before state: the effective view, the stored window and
/// usage, the A15 baseline found from earlier steps only.
pub struct ReplayInput<'a> {
    /// The step-before effective view (the `gate` tree's).
    pub view: &'a StepView,
    /// Step-before raw rows: every row of each user table the step writes
    /// and of each table an invariant rule guards (in force before, or
    /// written by the step), and the system keys it writes.
    pub base: &'a Snapshot,
    /// The step's raw changes as operations (the synthetic header left
    /// out: materialization makes it).
    pub ops: &'a [WriteOp],
    /// `_sessions` ids already on the chain before the step.
    pub on_chain: BTreeSet<String>,
    /// The step's data root (report key 20).
    pub op_root: Hash,
    /// Engine time of the step (after the step-before clamp).
    pub t_ms: i64,
    /// A CI candidate run: the one-hour margin on confirmations and grants.
    pub ci: bool,
    /// Every A14 window leaf (`0x05`) before the step, every actor.
    pub window: &'a [j1_events::StoredEvent],
    /// A15 against the baseline an earlier step bound.
    pub drift: DriftInput,
    /// Levels of the records the step writes, from the step-before grade;
    /// `None` when they cannot be known: A1 and A7 are
    /// then unverified, and the grant's `level` and `loss` count nothing.
    pub levels: Option<&'a Levels>,
    /// `confirm` claims that arrive in full with the step, with their
    /// record hashes.
    pub claims: &'a [(SignedClaim, Hash)],
    /// The grant the nominal header cites.
    pub grant: Option<CitedGrant<'a>>,
    /// Ids of the claims arriving with the step whose `valid_ms` is more
    /// than an hour after the step's time (`claim-future`):
    /// each is a `reject` no confirmation lifts.
    pub future_claims: &'a [Hash],
    /// The step's `trust/anchor.vtx` moves the effective anchor chain (a
    /// verified extension, [`crate::j1_anchor::AnchorStep::changed`]): such
    /// a step is no legal unfreeze alone (`e8-step-9`).
    pub anchor_changed: bool,
    /// The step-before store a step that calls itself a revert is proven
    /// on; `None`: never lowered.
    pub proof: Option<ReplayProof<'a>>,
}

/// What a replayed revert is proven on: the step-before store, its
/// held versions, and the step's attribution entries.
#[derive(Clone, Copy)]
pub struct ReplayProof<'a> {
    /// The store before the step (history and objects).
    pub r: &'a dyn BackendRead,
    /// Versions held by an open purge: unreadable.
    pub held: &'a BTreeSet<Hash>,
    /// The step's attribution entries.
    pub attribution: &'a [commit::AttribEntry],
    /// The step-before effective `_reverts` and `_suspends` rows of the
    /// gate ([`crate::j1_step::MARK_TABLES`]).
    pub marks: &'a Snapshot,
}

/// The grant side of a replayed step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantOutcome {
    /// `grant_id`.
    pub id: Hash,
    /// The whole-grant decision.
    pub decision: super::grant::Decision,
    /// Usage after the step when the grant applied (allowed or exceeded):
    /// the step's counts are added and nothing is given back. `None` when
    /// nothing is charged.
    pub usage: Option<GrantUsage>,
}

/// E8's judgement of one replayed step.
#[derive(Clone, Debug)]
pub struct ReplayVerdict {
    /// The judgement (report, gate decision, event).
    pub judged: Judgement,
    /// The step's own confirmations by `claim_id`, with their states.
    pub confirmations: Vec<(Option<Hash>, &'static str)>,
    /// The action result.
    pub approval: Approval,
    /// The A14 window after the step: what stays, and this step's event,
    /// written after the judgement.
    pub window: j1_events::WindowPlan,
    /// The grant side.
    pub grant: Option<GrantOutcome>,
    /// The step's own control candidates may take effect: not `reject`, and
    /// the approval passes with every presented confirmation `ok`.
    pub releases: bool,
    /// The event needs a confirmation it does not have (17).
    pub unconfirmed: bool,
    /// `reject` reasons no confirmation lifts (20): neither a declared
    /// invariant (16) nor a grant quota (18).
    pub rejected: Vec<ReasonInstance>,
    /// A step that calls itself a revert: its proof against the hint its
    /// confirmations name (empty reasons: proven and judged against its
    /// comparison base). `None` for any other step, or without
    /// [`ReplayInput::proof`].
    pub revert: Option<super::revert::Proof>,
}

impl ReplayVerdict {
    /// The bounds a confirmation of the step must cover: each impact's
    /// bound key and value.
    ///
    /// # Errors
    ///
    /// When a bound key does not encode.
    pub fn bounds(&self) -> Result<Vec<(Hash, i64)>> {
        self.judged
            .event
            .impacts
            .iter()
            .map(|i| Ok((super::codes::bound_key(i.group.as_ref(), i.metric)?, i.value)))
            .collect()
    }
}

fn to_i64(n: u64, what: &'static str) -> Result<i64> {
    i64::try_from(n).map_err(|_| Error::Limit { what, max: i64::MAX as u64 })
}

fn add_usage(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Limit {
        what: "grant usage",
        max: u64::MAX,
    })
}

fn grant_parts(
    g: CitedGrant<'_>, probe: &Materialized, levels: Option<&Levels>, t_ms: i64, ci: bool,
) -> Result<(GrantPart, GrantOutcome, super::GrantSummary)> {
    let query = match g.found {
        super::grant::Found::Present { grant, .. } => Some(ScopeQuery::parse(&grant.scope)),
        _ => None,
    };
    let mut tables: BTreeSet<&str> = BTreeSet::new();
    let (mut ins, mut modi, mut del, mut level) = (0u64, 0u64, 0u64, 0u8);
    let mut in_scope = true;
    for r in probe.rows.iter().filter(|r| user_table(&r.table)) {
        tables.insert(&r.table);
        match r.kind() {
            super::RowKind::Insert => ins += 1,
            super::RowKind::Modify => modi += 1,
            super::RowKind::Delete => del += 1,
        }
        for v in [&r.before, &r.after].into_iter().flatten() {
            in_scope &= v.readable().is_some_and(|rec| query.as_ref().is_some_and(|q| q.allows(rec)));
        }
        if let Some((b, a)) = levels.and_then(|l| l.get(&(r.table.clone(), r.id.clone()))) {
            level = level.max(*b).max(*a);
        }
    }
    let loss: u64 = levels
        .map_or(0, |l| l.values().filter(|(b, a)| b > a).map(|(b, a)| u64::from(b - a)).sum());
    let after = GrantUsage {
        insert: add_usage(g.before.insert, ins)?,
        modify: add_usage(g.before.modify, modi)?,
        delete: add_usage(g.before.delete, del)?,
        level: g.before.level.max(level),
        loss: add_usage(g.before.loss, loss)?,
    };
    let tables: Vec<&str> = tables.into_iter().collect();
    let signed_limits = match g.found {
        super::grant::Found::Present { grant, .. } => super::grant::limits_five(grant),
        _ => [0; 5],
    };
    let amounts = |usage: GrantUsage| -> Result<[i64; 5]> {
        Ok([
            to_i64(usage.insert, "grant usage")?, to_i64(usage.modify, "grant usage")?,
            to_i64(usage.delete, "grant usage")?, i64::from(usage.level), to_i64(usage.loss, "grant usage")?,
        ])
    };
    let decision = super::grant::decide(Some(&super::grant::Use {
        found: g.found,
        voided: g.voided,
        actor: &probe.nominal.actor,
        tables: &tables,
        in_scope,
        event_ms: t_ms,
        ci,
        used: super::grant::Usage {
            insert: to_i64(after.insert, "grant usage")?,
            modify: to_i64(after.modify, "grant usage")?,
            delete: to_i64(after.delete, "grant usage")?,
            level: i64::from(after.level),
            loss: to_i64(after.loss, "grant usage")?,
        },
    }))?;
    let charged = matches!(decision, super::grant::Decision::Allowed | super::grant::Decision::Exceeded(_));
    let unit = Value::Str(g.id.to_hex());
    let hits = decision
        .reasons(&g.id)?
        .into_iter()
        .map(|instance| Hit {
            instance,
            raw: Severity::Reject,
            unit: unit.clone(),
            sample: None,
        })
        .collect();
    let status = match decision {
        super::grant::Decision::Allowed | super::grant::Decision::Exceeded(_) => super::GrantStatus::Ok,
        super::grant::Decision::Rejected(super::grant::GRANT_EXPIRED | super::grant::GRANT_EXPIRING) => super::GrantStatus::Expired,
        super::grant::Decision::Rejected(super::grant::GRANT_VOIDED) => super::GrantStatus::Voided,
        _ => super::GrantStatus::Invalid,
    };
    Ok((
        GrantPart { scope: query, hits, covers_a1: decision == super::grant::Decision::Allowed },
        GrantOutcome { id: g.id, decision, usage: charged.then_some(after) },
        super::GrantSummary { id: g.id, status, used_before: amounts(g.before)?, used_after: amounts(after)?, limits: signed_limits },
    ))
}

/// E8's judgement of one replayed step: the shared judgement on
/// the step-before view and the step's raw changes, the grant it cites,
/// A14 over the stored window (this step's own score, nominal header
/// included, joins the window only after the judgement), A15 against the
/// baseline, and the step's own confirmations at the step's time.
///
/// # Errors
///
/// As [`judge`]; [`Error::Limit`] when a usage or a score does not fit.
pub fn replay_step(input: ReplayInput<'_>) -> Result<ReplayVerdict> {
    let committer = Committer::Replay {
        time_ms: input.t_ms,
        on_chain: input.on_chain.clone(),
    };
    let probe = materialize(input.base, input.ops, committer.clone())?;
    let (grant_part, grant_out) = match input.grant {
        Some(grant) => {
            let (part, outcome, _) = grant_parts(grant, &probe, input.levels, input.t_ms, input.ci)?;
            (Some(part), Some(outcome))
        }
        None => (None, None),
    };
    let actor = probe.nominal.actor.clone();
    let mut rate = Vec::new();
    for e in input.window.iter().filter(|e| e.actor == actor) {
        rate.push((to_i64(e.event_ms, "window time")?, to_i64(e.score, "window score")?));
    }
    let mut extras = Extras {
        levels: input.levels.cloned(),
        rate: Some(rate),
        drift: input.drift.clone(),
        ..Extras::default()
    };
    let mut state = Vec::with_capacity(input.future_claims.len());
    for id in input.future_claims {
        let hex = id.to_hex();
        state.push(hit("claim-future", Some(CLAIMS_TABLE), Some(&hex), &hex)?);
    }
    // Every step is judged with the step-before emergency state the local
    // entry judges it with (`e8-step-7`): a
    // frozen store unless the step is a legal unfreeze and nothing else, its
    // effective anchor chain unchanged (`e8-step-9`), a suspended nominal
    // or parent session, a parent header that does not read before the
    // step; and its `_suspends` rows against the effective rows (only
    // added, a lift of a suspension in force). A revert, lowered or not,
    // the same as any other step.
    if let Some(pr) = &input.proof {
        state.extend(mark_hits(pr.marks, &probe.rows)?);
        let own = probe.nominal.session.to_hex();
        let parent = probe
            .rows
            .iter()
            .find(|r| r.table == SESSIONS_TABLE && r.id == own && r.before.is_none())
            .and_then(|r| r.after.as_ref())
            .and_then(Version::readable)
            .and_then(|rec| Session::from_record(rec).ok())
            .and_then(|s| s.parent);
        let mut sessions = vec![probe.nominal.session];
        sessions.extend(parent);
        // The step-before effective rows only: a suspension or
        // lift of an unreleased step stands for nothing.
        state.extend(state_hits_with(input.view, &Suspensions::from_view(pr.marks), &probe, &sessions, input.anchor_changed)?);
        // As the local entry: a parent names a header readable before the
        // step.
        if let Some(p) = parent
            && !parent_readable(pr.r, pr.held, &p)?
        {
            let id = p.to_hex();
            state.push(hit("session-suspended", Some(SESSIONS_TABLE), Some(&id), &id)?);
        }
    }
    // The testimony effects of the markers count only for a revert proven
    // and accepted; the ordinary judgement keeps the inputs as they are.
    let plain_extras = extras.clone();
    if let Some(pr) = &input.proof
        && probe.nominal.kind == super::OpKind::Revert
    {
        marker_effects(pr.r, &probe.rows, pr.marks, &mut extras)?;
    }
    // A step that calls itself a revert is lowered only on a proof of
    // the one hint its counting-eligible confirmations name; the
    // confirmations are judged afterwards on the judgement that proof gives.
    let plain_state = state.clone();
    let (revert, baseline) = match &input.proof {
        Some(pr) if probe.nominal.kind == super::OpKind::Revert => {
            let (proof, proven) = replay_revert(&input, pr, &probe)?;
            match proven {
                Some((snapshot, hits, seen)) => {
                    state.extend(hits);
                    (Some(proof), Some((snapshot, seen)))
                }
                None => (Some(proof), None),
            }
        }
        _ => (None, None),
    };
    let judge_once = |state: Vec<Hit>, baseline: Option<&Snapshot>, extras: &Extras| {
        judge_with(
            StepInput {
                view: input.view,
                base: input.base,
                ops: input.ops,
                committer: committer.clone(),
                entry: Entry::Replay,
                args: OpArgs::None,
                op_root: input.op_root,
                t_ms: input.t_ms,
                extras,
                state,
            },
            grant_part.as_ref(),
            baseline,
            None,
        )
    };
    let mut judged = match &baseline {
        Some((b, _)) => judge_once(state, Some(b), &extras)?,
        None => judge_once(plain_state.clone(), None, &plain_extras)?,
    };
    let digest = judged.step.change_digest()?;
    let own: Vec<(SignedClaim, Hash)> = input
        .claims
        .iter()
        .filter(|(c, _)| c.claim.kind == "confirm" && c.claim.subject == crate::evidence::Subject::Change(digest))
        .cloned()
        .collect();
    let stands = |judged: &Judgement| -> Result<(States, Approval, bool)> {
        let (confirmations, approval) = confirmations_of(judged, input.view, None, &own, input.t_ms, input.ci)?;
        let releases = judged.decision.verdict != super::Verdict::Reject
            && approval.passes()
            && confirmations.iter().all(|(_, s)| *s == ok_code());
        Ok((confirmations, approval, releases))
    };
    let (confirmations, approval, mut releases) = stands(&judged)?;
    // Every confirmation of a lowered revert must name a report that
    // derives the proven operation.
    if let Some((_, seen)) = &baseline
        && own.iter().any(|(c, _)| super::ConfirmBody::read(&c.claim.body).is_none_or(|b| !seen.contains(&b.report_hash_seen)))
    {
        releases = false;
    }
    // A proven revert whose confirmations do not stand is booked under the
    // ordinary judgement (as a local landing would not happen):
    // its rejects stay rejects, 20 opens, and no later confirmation of the
    // lowered event can count.
    // The confirmations were judged once, on the lowered event: the
    // fallback only replaces the judgement booked (its rejects, 17 and 20);
    // nothing it says releases the step (a second judgement
    // without the revert's own reasons could pass bounds the first did not).
    if baseline.is_some() && !releases {
        // Only the judgement booked changes: the confirmations keep their
        // standing on the lowered event, the failure that refused it.
        judged = judge_once(plain_state, None, &plain_extras)?;
        releases = false;
    }
    let score = u64::try_from(judged.report.trust.a1_score).map_err(|_| Error::invalid("an A1 score is negative"))?;
    let window = j1_events::advance_scored(input.t_ms, &actor, digest, score, Vec::new(), input.window)?;
    let verdict = judged.decision.verdict;
    let unconfirmed = matches!(verdict, super::Verdict::Confirm(_)) && !releases;
    let after = release_controls(&input.view.controls, &judged.step.rows, true)?;
    let declared: BTreeSet<String> = GuardConfig::from_effective(&after)?
        .rules
        .keys()
        .chain(GuardConfig::from_effective(&input.view.controls)?.rules.keys())
        .cloned()
        .collect();
    let rejected = judged
        .decision
        .reasons
        .iter()
        .filter(|r| r.effective == Severity::Reject)
        .map(|r| r.instance.clone())
        .filter(|i| {
            let code = i.code();
            let invariant = code.starts_with("inv-") && i.target().is_some_and(|t| declared.contains(t));
            !invariant && !code.starts_with("grant-exceeded-")
        })
        .collect();
    Ok(ReplayVerdict {
        judged,
        confirmations,
        approval,
        window,
        grant: grant_out,
        releases,
        unconfirmed,
        rejected,
        revert,
    })
}

/// The standing of a revert's confirmation that names another report than
/// the step's.
pub const REPORT_MISMATCH: &str = "report-mismatch";

/// A proven replayed revert's comparison base snapshot, added reasons, and
/// the reports (by hash) that derive the proven operation.
type ProvenSide = (Snapshot, Vec<Hit>, BTreeSet<Hash>);

/// The hint of a replayed revert: every confirmation
/// arriving with the step whose subject is its change, signed by a key
/// that may sign for its actor before the step and valid by the step's
/// time, names a `_reports` row (`report_hash_seen`) arriving with the step
/// or stored before it; the report must be of this change and this nominal
/// session. No such report: `hint-missing`; reports that derive different
/// operations: `hint-conflict`; a hint the step does not fit: as
/// [`super::revert::replay_lowering`]. When proven, the comparison base
/// snapshot (the tables of the rules before and after the step) and the
/// reasons the local entry adds.
fn replay_revert(
    input: &ReplayInput<'_>, pr: &ReplayProof<'_>, probe: &Materialized,
) -> Result<(super::revert::Proof, Option<ProvenSide>)> {
    use super::revert::{NotProven, Proof};
    let refused = |r: NotProven| Proof { reasons: vec![r], unprovable: Vec::new() };
    let digest = probe.change_digest()?;
    // The rows the change list leaves out (new reports, readable confirm
    // claims) are not outside the proof: a report must be
    // a canonical report of this change and nominal session, a confirmation
    // one of this change; anything else refuses the lowering.
    for op in input.ops {
        let WriteOp::Insert(k, v) = op else { continue };
        let ok = if k.0 == REPORTS_TABLE {
            v.readable()
                .and_then(|rec| systables::Report::from_record(rec).ok())
                .filter(|row| report_hash(&row.body) == row.hash)
                .and_then(|row| decode_report(&row.body).ok())
                .is_some_and(|rep| rep.change_digest == digest && rep.session == probe.nominal.session)
        } else if k.0 == CLAIMS_TABLE && super::materialize::excluded(&k.0, None, Some(v)) {
            v.readable()
                .and_then(|rec| SignedClaim::from_record(rec).ok())
                .is_some_and(|c| c.claim.subject == crate::evidence::Subject::Change(digest))
        } else {
            true
        };
        if !ok {
            return Ok((refused(NotProven::OutOfScope(k.clone())), None));
        }
    }
    let trust = input.view.trust.as_ref();
    let mut hints: BTreeMap<Vec<u8>, (Op, BTreeSet<Hash>)> = BTreeMap::new();
    for (c, _) in input.claims {
        if c.claim.kind != "confirm" || c.claim.subject != crate::evidence::Subject::Change(digest) || c.claim.valid_ms > input.t_ms {
            continue;
        }
        let signed = match (&c.sig, trust) {
            (Some(sig), Some(t)) => t.may_sign(&c.claim.actor, sig.key()) && sig.verify(&c.claim.signing_message()?).is_ok(),
            _ => false,
        };
        let Some(body) = super::ConfirmBody::read(&c.claim.body) else { continue };
        if !signed {
            continue;
        }
        let Some(report) = hint_report(input, pr, &body.report_hash_seen)? else { continue };
        if report.change_digest != digest || report.session != probe.nominal.session || report.op.kind != super::OpKind::Revert {
            continue;
        }
        let key = ce::encode(&report.op.to_value()?).map_err(|e| Error::invalid(&format!("op: {e}")))?;
        hints.entry(key).or_insert_with(|| (report.op.clone(), BTreeSet::new())).1.insert(body.report_hash_seen);
    }
    if hints.is_empty() {
        return Ok((refused(NotProven::HintMissing), None));
    }
    // Each hint is proven on its own; only two different operations that
    // both hold conflict. A hint that does not hold is
    // said when no other does.
    let mut holding = Vec::new();
    let mut failed = None;
    for (op, seen) in hints.into_values() {
        let (proof, proven) = super::revert::replay_lowering(pr.r, probe, pr.attribution, &op, pr.held)?;
        match proven {
            Some(p) => holding.push((proof, p, seen)),
            None => failed = failed.or(Some(proof)),
        }
    }
    let (proof, proven, seen) = match holding.len() {
        0 => return Ok((failed.unwrap_or_else(|| refused(NotProven::HintMismatch)), None)),
        1 => holding.pop().expect("one proof"),
        _ => return Ok((refused(NotProven::HintConflict), None)),
    };
    let cfg = GuardConfig::from_effective(&input.view.controls)?;
    let after = GuardConfig::from_effective(&release_controls(&input.view.controls, &probe.rows, true)?)?;
    let mut tables = rule_tables(&cfg);
    tables.extend(rule_tables(&after));
    let db = match &proven.baseline {
        Some(root) => commit::read_db(pr.r, root)?,
        None => DbRoot::default(),
    };
    let mut snapshot = Snapshot::new();
    for t in tables {
        read_table(pr.r, &db, &t, pr.held, &mut snapshot)?;
    }
    Ok((proof, Some((snapshot, proven.hits, seen))))
}

/// The canonical report stored under `seen`: a `_reports` row arriving with
/// the step, or one the store holds before it; `None` when neither reads.
fn hint_report(input: &ReplayInput<'_>, pr: &ReplayProof<'_>, seen: &Hash) -> Result<Option<Report>> {
    let key = (REPORTS_TABLE.to_owned(), seen.to_hex());
    let arriving = input.ops.iter().find_map(|op| match op {
        WriteOp::Insert(k, v) if *k == key => v.readable().cloned(),
        _ => None,
    });
    let rec = match arriving {
        Some(rec) => Some(rec),
        None => match trash::tree_version(pr.r, &head_db(pr.r)?, REPORTS_TABLE, &key.1)? {
            Some(h) => version_of(pr.r, pr.held, &h)?.readable().cloned(),
            None => None,
        },
    };
    let Some(rec) = rec else { return Ok(None) };
    let Ok(row) = systables::Report::from_record(&rec) else { return Ok(None) };
    if row.hash != *seen || report_hash(&row.body) != *seen {
        return Ok(None);
    }
    let Ok(report) = decode_report(&row.body) else { return Ok(None) };
    if encode_report(&report)? != row.body {
        return Ok(None);
    }
    Ok(Some(report))
}

/// What [`replay_invariants`] returns: every hard rule id in force after the
/// step, and the violated instance keys of each rule it judged.
pub type InvariantsInForce = (BTreeSet<String>, BTreeMap<String, BTreeSet<Hash>>);

/// The hard invariant rules in force after a replayed step judged in full
/// on the step's root: `effective` is the released view after the
/// step, `before` the one before it. A rule is judged when the step writes
/// its table or its definition differs from `before`. Returns every hard
/// rule id in force after, and for each judged rule its violated instance
/// keys. An open 16 of a judged rule whose key is not among them, or of a
/// rule no longer in force, holds under the rules in force.
///
/// # Errors
///
/// As [`GuardConfig::from_effective`], [`apply_ops`], and
/// [`invariant::evaluate_full`].
pub fn replay_invariants(
    before: &Snapshot,
    effective: &Snapshot,
    base: &Snapshot,
    ops: &[WriteOp],
) -> Result<InvariantsInForce> {
    let old = GuardConfig::from_effective(before)?;
    let new = GuardConfig::from_effective(effective)?;
    let written: BTreeSet<&str> = ops.iter().map(|op| op_key(op).0.as_str()).collect();
    let overlay = apply_ops(base, ops)?;
    let mut in_force = BTreeSet::new();
    let mut judged = BTreeMap::new();
    for (id, rule) in &new.rules {
        if rule.strength != invariant::Strength::Hard {
            continue;
        }
        in_force.insert(id.clone());
        if !written.contains(rule.table.as_str()) && old.rules.get(id) == Some(rule) {
            continue;
        }
        let o = invariant::evaluate_full(rule, invariant::Root::with(base, &overlay))?;
        judged.insert(id.clone(), o.violations().into_iter().map(|v| v.key).collect());
    }
    Ok((in_force, judged))
}

// ---------------------------------------------------------------- purge and adoption wiring

/// The E8 judge of P1 ([`PurgeJudge`]) on the gate's view: the
/// same judgement as a local write (detectors, invariants, built-in rules,
/// the emergency state of the P1 session and its parent) and the same
/// confirmation rules ([`apply`] steps 2, 5, and 6).
pub struct GateJudge<'a> {
    /// The view source.
    pub views: &'a dyn ViewSource,
    /// Detector inputs.
    pub extras: &'a Extras,
    /// Decision time.
    pub t_ms: i64,
}

impl PurgeJudge for GateJudge<'_> {
    fn dims(&self, r: &dyn BackendRead) -> Result<super::Dims> {
        Ok(GuardConfig::from_effective(&self.views.view(r)?.controls)?.groups)
    }

    fn active_controls(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        self.views.view(r)?.controls.values().map(Version::hash).collect()
    }

    fn guarded_tables(&self, r: &dyn BackendRead) -> Result<BTreeSet<String>> {
        let cfg = GuardConfig::from_effective(&self.views.view(r)?.controls)?;
        Ok(cfg.rules.values().map(|rule| rule.table.clone()).collect())
    }

    fn judge(&self, r: &dyn BackendRead, st: &P1Step<'_>, confirmations: &[(SignedClaim, Hash)]) -> Result<P1Judged> {
        judge_purge(r, st, confirmations, self.views.view(r)?, self.extras, None, self.t_ms)
    }

    fn owner_may_sign(&self, r: &dyn BackendRead, key: &PublicKey) -> bool {
        self.views.view(r).ok().and_then(|v| v.trust).is_some_and(|t| t.may_sign(OWNER, key))
    }
}

pub(crate) struct TrustedPurge;

impl PurgeJudge for TrustedPurge {
    fn dims(&self, r: &dyn BackendRead) -> Result<super::Dims> {
        Ok(GuardConfig::from_effective(&trusted_view(r)?.1.controls)?.groups)
    }

    fn active_controls(&self, r: &dyn BackendRead) -> Result<BTreeSet<Hash>> {
        trusted_view(r)?.1.controls.values().map(Version::hash).collect()
    }

    fn guarded_tables(&self, r: &dyn BackendRead) -> Result<BTreeSet<String>> {
        let cfg = GuardConfig::from_effective(&trusted_view(r)?.1.controls)?;
        Ok(cfg.rules.values().map(|rule| rule.table.clone()).collect())
    }

    fn judge(&self, r: &dyn BackendRead, st: &P1Step<'_>, confirmations: &[(SignedClaim, Hash)]) -> Result<P1Judged> {
        let (gate, view) = trusted_view(r)?;
        let extras = trusted_extras(r, &gate, &st.step.nominal.actor, st.step)?;
        judge_purge(r, st, confirmations, view, &extras, Some(gate), st.event_ms)
    }

    fn owner_may_sign(&self, r: &dyn BackendRead, key: &PublicKey) -> bool {
        trusted_view(r).ok().and_then(|(_, v)| v.trust).is_some_and(|t| t.may_sign(OWNER, key))
    }
}

fn judge_purge(
    r: &dyn BackendRead,
    st: &P1Step<'_>,
    confirmations: &[(SignedClaim, Hash)],
    view: StepView,
    extras: &Extras,
    gate: Option<Hash>,
    t_ms: i64,
) -> Result<P1Judged> {
        let mut ops = Vec::new();
        for row in &st.step.rows {
            let k = (row.table.clone(), row.id.clone());
            ops.push(match (&row.before, &row.after) {
                (None, Some(a)) => WriteOp::Insert(k, a.clone()),
                (Some(_), Some(a)) => WriteOp::Replace(k, a.clone()),
                (Some(_), None) => WriteOp::Delete(k),
                (None, None) => continue,
            });
        }
        let mut base = st.base.clone();
        for row in &st.step.rows {
            if let Some(b) = &row.before {
                base.insert((row.table.clone(), row.id.clone()), b.clone());
            }
        }
        // The emergency state as a local write sees it: a frozen store, the
        // P1 session and its parent suspended or of unknown standing.
        let session = st.step.nominal.session;
        let own_id = session.to_hex();
        let header = st
            .step
            .rows
            .iter()
            .find(|row| row.table == SESSIONS_TABLE && row.id == own_id && row.before.is_none())
            .and_then(|row| row.after.as_ref())
            .and_then(Version::readable)
            .ok_or_else(|| Error::invalid("the P1 step has no readable header of its own session"))?;
        let mut sessions = vec![session];
        sessions.extend(Session::from_record(header)?.parent);
        let suspensions = match &gate {
            Some(g) => suspends_at(r, g)?,
            None => suspends_of(r)?,
        };
        let state = state_hits(&view, &suspensions, st.step, &sessions)?;
        let j = judge(StepInput {
            view: &view,
            base: &base,
            ops: &ops,
            committer: Committer::Local(session),
            entry: Entry::Purge,
            args: OpArgs::Purge(st.plan_hash),
            op_root: st.db_root,
            t_ms,
            extras,
            state,
        })?;
        let (states, approval) = if let Some(gate) = gate {
            trusted_confirmations(r, &gate, &j, &view, confirmations, st.event_ms)?
        } else {
            confirmations_of(&j, &view, None, confirmations, st.event_ms, false)?
        };
        Ok(P1Judged {
            report: j.report,
            confirmations: states,
            approval,
        })

}

/// One adoption with the material to authorize it.
#[derive(Clone, Debug)]
pub struct AdoptionCase {
    /// The adoption's event: the adopted change judged again as `to`,
    /// subject the adoption's content id.
    pub event: Event,
    /// Its confirmations with their `_claims` record hashes.
    pub confirmations: Vec<(SignedClaim, Hash)>,
    /// The gate view of the step it arrives in.
    pub gate: TrustView,
    /// Engine time of that step.
    pub event_ms: i64,
}

/// Where replay's adoption policy finds its material.
pub trait AdoptionSource {
    /// The case of `adopt` for `event`; `None` when it cannot be built.
    fn adoption(&self, adopt: &Adopt, event: &Pending) -> Option<AdoptionCase>;
}

/// Replay's [`AdoptPolicy`] on E8's confirmation decision
/// ([`authorization::adoption_decision`]): an adoption counts only when its
/// confirmations approve it; no material, a claim that does not encode, or
/// a confirmation that is not `ok` gives no right. Replays under it use
/// [`guard_adopt_policy`] as their policy id.
pub struct GuardAdopt<'s>(pub &'s dyn AdoptionSource);

impl AdoptPolicy for GuardAdopt<'_> {
    fn allows(&self, adopt: &Adopt, event: &Pending) -> bool {
        let (Ok(id), Some(case)) = (adopt.id(), self.0.adoption(adopt, event)) else {
            return false;
        };
        let mut table = Table::new();
        for (c, h) in &case.confirmations {
            if table.claim(c, *h).is_err() {
                return false;
            }
        }
        let input = AdoptionInput {
            adopt_id: id,
            event: case.event.clone(),
            confirmations: case.confirmations.iter().map(|(c, _)| c).collect(),
        };
        let at = Arrival {
            gate: &case.gate,
            candidate: None,
            table: &table,
            event_ms: case.event_ms,
            t_ms: case.event_ms,
            ci: false,
        };
        authorization::adoption_decision(&input, &at)
            .is_ok_and(|d| d.approval.passes() && d.confirmations.iter().all(|j| j.standing.is_ok()))
    }

    /// Who may revert is not decided by E8 yet: no revert resolves an event
    /// under this policy (fail closed).
    fn allows_revert(&self, _: &Revert, _: &Pending) -> bool {
        false
    }
}

/// Policy id of a replay under [`GuardAdopt`]: a different rule set than
/// [`replay::default_policy`], so a store replayed under one refuses to
/// continue under the other (rebuild it from Git).
#[must_use]
pub fn guard_adopt_policy() -> Hash {
    super::sha(&[replay::DOMAIN_REPLAY_POLICY, b"e8-guard-adopt-1"])
}
