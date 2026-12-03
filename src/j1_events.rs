// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The A14 window, the A15 baseline, and one-step judgement
//! (gate key space `0x05`). Replay reaches the window
//! through `guard::gate::replay_step` ([`advance_scored`] with the step's
//! score) and the baseline through [`choose_baseline`].
//!
//! Each step drops every window leaf with `event_ms <= t − 24h`, judges,
//! then writes this step. A stored score stays the fifths judged at that
//! event; a later weight table does not rescore it. This step's score adds
//! the nominal session header.
//!
//! A15 reads a Snapshot seal bound to an earlier first-parent step. A seal
//! introduced by this step, or reached only through the second parent, is
//! not a baseline. `seal-unbound` is a diagnosis and does not block
//! publication. No baseline stops A15 only.
//!
//! Replay and candidate CI share the event time. CI also applies the
//! one-hour margin to a confirmation and to a grant, and keeps
//! `confirmation-expired` distinct from `confirmation-expiring`.
//!
//! The caller has already checked
//! the seal signature; this module only places it. Two baseline seals on
//! the same earlier step resolve to the greater seal id. `t + 1h` uses
//! checked addition and returns [`Error::Limit`] instead of saturating.

use std::collections::{BTreeMap, BTreeSet};

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::guard::A14_LIMIT;
use crate::guard::A14_WINDOW_MS;
use crate::guard::authorization::EXPIRING_MS as CONFIRM_MARGIN_MS;
use crate::guard::grant::EXPIRING_MS as GRANT_MARGIN_MS;
use crate::j1_state::{GateKey, WindowEvent};

const GROUP_MIN: u64 = 20;
const LOW_PCT: u64 = 3;
const HIGH_PCT: u64 = 10;

/// Diagnosis for a signed Snapshot seal whose `db_root` matches no earlier
/// first-parent step.
pub const SEAL_UNBOUND: &str = "seal-unbound";

fn limit(what: &'static str) -> Error {
    Error::Limit { what, max: u64::MAX }
}

fn margin_limit() -> Error {
    Error::Limit {
        what: "event time plus the CI margin",
        max: i64::MAX as u64,
    }
}

// ---------------------------------------------------------------- score

/// Insert, modify, or delete, for an A1 fifths product.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// A new record.
    Insert,
    /// A changed record.
    Modify,
    /// A removed record.
    Delete,
}

/// One counted band of changes at one level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// What happened.
    pub op: Op,
    /// Level before the change, or after it for an insert. Above 4 weighs as 4.
    pub level: u8,
    /// How many records.
    pub n: u64,
}

/// Weights in fifths. [`Weights::A1`] is the table A1 uses today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Weights {
    /// Insert multiplier.
    pub insert: u64,
    /// Modify multiplier.
    pub modify: u64,
    /// Delete multiplier.
    pub delete: u64,
    /// Level weights D0 through D4.
    pub level: [u64; 5],
}

impl Weights {
    /// Delete 15, modify 5, insert 1, levels 1, 2, 4, 8, 16.
    pub const A1: Self = Self {
        insert: 1,
        modify: 5,
        delete: 15,
        level: [1, 2, 4, 8, 16],
    };
}

fn score_one(op: Op, level: u8, n: u64, weights: &Weights) -> Result<u64> {
    if n == 0 {
        return Ok(0);
    }
    let level_w = weights.level[usize::from(level.min(4))];
    let op_w = match op {
        Op::Insert => weights.insert,
        Op::Modify => weights.modify,
        Op::Delete => weights.delete,
    };
    level_w.checked_mul(op_w).and_then(|u| u.checked_mul(n)).ok_or_else(|| limit("a1 score"))
}

/// Fifths of `changes` under `weights`, without the session header.
///
/// # Errors
///
/// [`Error::Limit`] when the product does not fit in `u64`.
pub fn score_changes(changes: &[Change], weights: &Weights) -> Result<u64> {
    let mut sum = 0u64;
    for c in changes {
        sum = sum.checked_add(score_one(c.op, c.level, c.n, weights)?).ok_or_else(|| limit("a1 score"))?;
    }
    Ok(sum)
}

/// Fifths of this step: `changes` plus one insert at `header_level`.
///
/// The header is the nominal `_sessions` row. It is not optional.
///
/// # Errors
///
/// [`Error::Limit`] when the product does not fit in `u64`.
pub fn own_score(changes: &[Change], header_level: u8, weights: &Weights) -> Result<u64> {
    let body = score_changes(changes, weights)?;
    let header = score_one(Op::Insert, header_level, 1, weights)?;
    body.checked_add(header).ok_or_else(|| limit("a1 score"))
}

/// `fifths` as a point string: 5501 is `1100.2`.
#[must_use]
pub fn format_fifths(fifths: u64) -> String {
    let whole = fifths / 5;
    let frac = (fifths % 5) * 2;
    if frac == 0 {
        whole.to_string()
    } else {
        format!("{whole}.{frac}")
    }
}

// ---------------------------------------------------------------- window

/// A window leaf. `score` is the fifths frozen at `event_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEvent {
    /// Engine time, at least 1.
    pub event_ms: u64,
    /// Nominal actor.
    pub actor: String,
    /// `change_digest` of that step.
    pub change: Hash,
    /// Fifths judged then, including that step's own header.
    pub score: u64,
    /// The changes behind `score`, kept so a caller can show the frozen
    /// number. The window sum does not read this.
    pub judged_then: Vec<Change>,
}

impl StoredEvent {
    /// The `0x05` key, or [`Error::Invalid`] when the actor or the time is unfit.
    ///
    /// # Errors
    ///
    /// As [`GateKey::encode`], and when `event_ms` is 0.
    pub fn key(&self) -> Result<GateKey> {
        check_key(self.event_ms, &self.actor, self.change)?;
        Ok(GateKey::Window {
            event_ms: self.event_ms,
            actor: self.actor.clone(),
            change: self.change,
        })
    }

    /// The `0x07` blob of the frozen score.
    #[must_use]
    pub fn blob(&self) -> Vec<u8> {
        WindowEvent { score: self.score }.encode()
    }
}

fn check_key(event_ms: u64, actor: &str, change: Hash) -> Result<()> {
    if event_ms < 1 {
        return Err(Error::invalid("event time is below 1"));
    }
    GateKey::Window {
        event_ms,
        actor: actor.to_owned(),
        change,
    }
    .encode()?;
    Ok(())
}

fn event_time(t_ms: i64) -> Result<u64> {
    u64::try_from(t_ms).ok().filter(|t| *t >= 1).ok_or_else(|| Error::invalid("event time is below 1"))
}

/// `true` when `event_ms` is at or before `t − 24h`.
fn expired(event_ms: u64, t_ms: u64) -> Result<bool> {
    let window = u64::try_from(A14_WINDOW_MS).map_err(|_| Error::invalid("the A14 window does not fit"))?;
    Ok(t_ms.checked_sub(window).is_some_and(|cut| event_ms <= cut))
}

/// Fifths the leaf still contributes. This is the stored score.
fn history_fifths(event: &StoredEvent) -> u64 {
    event.score
}

/// One step's window inputs. `t_ms` is the event time of this step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advance {
    /// Event time, at least 1.
    pub t_ms: i64,
    /// Nominal actor.
    pub actor: String,
    /// This step's `change_digest`.
    pub change: Hash,
    /// Changes other than the nominal session header.
    pub changes: Vec<Change>,
    /// Level of the nominal session header.
    pub header_level: u8,
    /// Weights in force for this step only.
    pub weights: Weights,
    /// Leaves already in the gate tree, every actor.
    pub history: Vec<StoredEvent>,
}

/// The window after prune, judge, and write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowPlan {
    /// This step's fifths, header included.
    pub own_fifths: u64,
    /// Same-actor fifths inside the open window, plus [`Self::own_fifths`].
    pub window_sum: u64,
    /// `window_sum` is strictly above 10,000 fifths.
    pub rate_high: bool,
    /// Event times on the hit, this step last, and only when [`Self::rate_high`].
    pub hit_times: Vec<u64>,
    /// Leaves to store: the survivors and this step.
    pub leaves: Vec<StoredEvent>,
}

/// Prune, judge this actor, then append this step.
///
/// # Errors
///
/// [`Error::Invalid`] for a bad actor, a time below 1, a history event at
/// or after `t`, or two kept events of one actor at one time.
/// [`Error::Limit`] when a score does not fit.
pub fn advance_window(step: &Advance) -> Result<WindowPlan> {
    let own = own_score(&step.changes, step.header_level, &step.weights)?;
    advance_scored(step.t_ms, &step.actor, step.change, own, step.changes.clone(), &step.history)
}

/// [`advance_window`] with this step's fifths already judged (the step's
/// score: the nominal header and every complete change included).
/// `judged_then` is kept on the new leaf only for display.
///
/// # Errors
///
/// As [`advance_window`].
pub fn advance_scored(t_ms: i64, actor: &str, change: Hash, own: u64, judged_then: Vec<Change>, history: &[StoredEvent]) -> Result<WindowPlan> {
    let step = Advance {
        t_ms,
        actor: actor.to_owned(),
        change,
        changes: judged_then,
        header_level: 0,
        weights: Weights::A1,
        history: Vec::new(),
    };
    let t = event_time(step.t_ms)?;
    check_key(t, &step.actor, step.change)?;
    let mut kept = Vec::new();
    for ev in history {
        ev.key()?;
        if ev.event_ms >= t {
            return Err(Error::invalid("a rate event is at or after the decision time"));
        }
        if expired(ev.event_ms, t)? {
            continue;
        }
        kept.push(ev.clone());
    }
    let mut seen = BTreeSet::new();
    for ev in &kept {
        if !seen.insert((ev.actor.as_str(), ev.event_ms)) {
            return Err(Error::invalid("two rate events share a time"));
        }
    }
    let mut sum = own;
    let mut times = Vec::new();
    for ev in &kept {
        if ev.actor != step.actor {
            continue;
        }
        sum = sum.checked_add(history_fifths(ev)).ok_or_else(|| limit("a14 window"))?;
        times.push(ev.event_ms);
    }
    let cap = u64::try_from(A14_LIMIT).map_err(|_| Error::invalid("the A14 limit does not fit"))?;
    let rate_high = sum > cap;
    let hit_times = if rate_high {
        times.push(t);
        times.sort_unstable();
        times
    } else {
        Vec::new()
    };
    let mut leaves = kept;
    leaves.push(StoredEvent {
        event_ms: t,
        actor: step.actor.clone(),
        change: step.change,
        score: own,
        judged_then: step.changes.clone(),
    });
    leaves.sort_by(|a, b| (a.event_ms, a.actor.as_str(), a.change).cmp(&(b.event_ms, b.actor.as_str(), b.change)));
    Ok(WindowPlan {
        own_fifths: own,
        window_sum: sum,
        rate_high,
        hit_times,
        leaves,
    })
}

// ---------------------------------------------------------------- db_root index

/// One committed first-parent step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainStep {
    /// Position on the first-parent chain.
    pub index: u64,
    /// `db_root` after that step.
    pub db_root: Hash,
}

/// `db_root → step`, rebuilt from the first-parent list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootIndex {
    steps: Vec<(u64, Hash)>,
}

impl RootIndex {
    /// Rebuild from `steps`. Input order does not matter. A repeated index
    /// is [`Error::Invalid`]. The latest step that wrote a root wins.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when two steps share an index.
    pub fn rebuild(steps: &[ChainStep]) -> Result<Self> {
        let mut by_index = BTreeMap::new();
        for s in steps {
            if by_index.insert(s.index, s.db_root).is_some() {
                return Err(Error::invalid("a first-parent step index is repeated"));
            }
        }
        Ok(Self {
            steps: by_index.into_iter().collect(),
        })
    }

    /// Latest step with `root` whose index is strictly below `current`.
    #[must_use]
    pub fn latest(&self, root: &Hash, current: u64) -> Option<u64> {
        self.steps.iter().rev().find(|(i, r)| *i < current && r == root).map(|(i, _)| *i)
    }
}

// ---------------------------------------------------------------- seals and A15

/// Where a Snapshot seal was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealPlace {
    /// Already on the first-parent chain, introduced at `at`.
    FirstParent {
        /// The step that introduced the seal.
        at: u64,
    },
    /// Introduced by the step being judged.
    ThisStep,
    /// Reached only through the second parent.
    SecondParent,
}

/// A signature-checked Snapshot seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealIn {
    /// Seal id.
    pub id: Hash,
    /// `State.db_root`.
    pub db_root: Hash,
    /// Where it sits relative to this step.
    pub place: SealPlace,
}

/// The earlier step a baseline seal is bound to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaselineHit {
    /// The seal.
    pub seal: Hash,
    /// The latest earlier step with the seal's `db_root`.
    pub step: u64,
    /// That `db_root`.
    pub db_root: Hash,
}

/// What the seals of one step are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineChoice {
    /// The most recent usable baseline, if there is one.
    pub baseline: Option<BaselineHit>,
    /// Signed seals, wherever they sit, whose `db_root` matches no earlier
    /// first-parent step. Diagnosis only.
    pub unbound: Vec<Hash>,
    /// Seals introduced by this step. Not baselines.
    pub this_step: Vec<Hash>,
    /// Seals reached only through the second parent. Not baselines.
    pub second_parent: Vec<Hash>,
}

impl BaselineChoice {
    /// `seal-unbound` once, when any seal failed to bind.
    #[must_use]
    pub fn diagnostics(&self) -> Vec<&'static str> {
        if self.unbound.is_empty() { Vec::new() } else { vec![SEAL_UNBOUND] }
    }
}

/// Place every seal. This step and the second parent never become a baseline,
/// even when their `db_root` matches an earlier step.
///
/// # Errors
///
/// [`Error::Invalid`] when a first-parent seal's `at` is not strictly below
/// `current`.
pub fn choose_baseline(index: &RootIndex, seals: &[SealIn], current: u64) -> Result<BaselineChoice> {
    let mut baseline: Option<BaselineHit> = None;
    let mut unbound = Vec::new();
    let mut this_step = Vec::new();
    let mut second_parent = Vec::new();
    for s in seals {
        match s.place {
            SealPlace::ThisStep => {
                this_step.push(s.id);
                if index.latest(&s.db_root, current).is_none() {
                    unbound.push(s.id);
                }
            }
            SealPlace::SecondParent => {
                second_parent.push(s.id);
                if index.latest(&s.db_root, current).is_none() {
                    unbound.push(s.id);
                }
            }
            SealPlace::FirstParent { at } => {
                if at >= current {
                    return Err(Error::invalid("a first-parent seal is not earlier than this step"));
                }
                match index.latest(&s.db_root, current) {
                    None => unbound.push(s.id),
                    Some(step) => {
                        let hit = BaselineHit { seal: s.id, step, db_root: s.db_root };
                        let replace = match &baseline {
                            None => true,
                            Some(b) => hit.step > b.step || (hit.step == b.step && hit.seal > b.seal),
                        };
                        if replace {
                            baseline = Some(hit);
                        }
                    }
                }
            }
        }
    }
    unbound.sort();
    this_step.sort();
    second_parent.sort();
    Ok(BaselineChoice {
        baseline,
        unbound,
        this_step,
        second_parent,
    })
}

/// One A15 group and this step's writes over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupNet {
    /// Group table.
    pub table: String,
    /// Records in the group at the release.
    pub base_count: u64,
    /// The group has dimensions. A group without them is reported and does not hit.
    pub grouped: bool,
    /// Record hash at the release.
    pub release: BTreeMap<String, Hash>,
    /// Ids already different from the release, before this step.
    pub drifted: BTreeSet<String>,
    /// This step: id to the hash after the write, or `None` when deleted.
    pub writes: BTreeMap<String, Option<Hash>>,
}

/// How far a group has drifted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftLevel {
    /// Not over 3 percent, or the group is too small or has no dimensions.
    None,
    /// Strictly over 3 percent and not over 10.
    Low,
    /// Strictly over 10 percent.
    High,
}

/// One group's net after this step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftHit {
    /// Group table.
    pub table: String,
    /// [`GroupNet::base_count`].
    pub base_count: u64,
    /// Ids still different from the release.
    pub cumulative: u64,
    /// The threshold result.
    pub level: DriftLevel,
}

fn over(cum: u64, base: u64, pct: u64) -> Result<bool> {
    let left = u128::from(cum).checked_mul(100).ok_or_else(|| limit("a15 ratio"))?;
    let right = u128::from(base).checked_mul(u128::from(pct)).ok_or_else(|| limit("a15 ratio"))?;
    Ok(left > right)
}

/// Net of each group: a write that restores the release hash leaves the drifted
/// set, and any other write of a released id joins it. An id the release does
/// not hold is ignored.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty table name or a NUL in it.
/// [`Error::Limit`] when a count does not fit.
pub fn net_drift(groups: &[GroupNet]) -> Result<Vec<DriftHit>> {
    let mut out = Vec::with_capacity(groups.len());
    for g in groups {
        if g.table.is_empty() || g.table.contains('\0') {
            return Err(Error::invalid("a group table name is empty or has NUL"));
        }
        let mut drifted = g.drifted.clone();
        for (id, after) in &g.writes {
            let Some(released) = g.release.get(id) else { continue };
            if after.as_ref() == Some(released) {
                drifted.remove(id);
            } else {
                drifted.insert(id.clone());
            }
        }
        let cumulative = u64::try_from(drifted.len()).map_err(|_| limit("a15 drifted ids"))?;
        let level = if g.grouped && g.base_count >= GROUP_MIN {
            if over(cumulative, g.base_count, HIGH_PCT)? {
                DriftLevel::High
            } else if over(cumulative, g.base_count, LOW_PCT)? {
                DriftLevel::Low
            } else {
                DriftLevel::None
            }
        } else {
            DriftLevel::None
        };
        out.push(DriftHit {
            table: g.table.clone(),
            base_count: g.base_count,
            cumulative,
            level,
        });
    }
    Ok(out)
}

/// A15 either has a baseline or it stops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriftOutcome {
    /// No usable Snapshot. A15 does not run and does not block publication.
    NoBaseline,
    /// Net of the groups against the baseline.
    Measured(Vec<DriftHit>),
}

// ---------------------------------------------------------------- one step

/// Replay, or the candidate step judged for CI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Expiry is `t >= expires_ms` only.
    Replay,
    /// The same `t`, plus the one-hour margin.
    CandidateCi,
}

/// Who would have to confirm. The outer file maps this; the nine-line writer
/// stays in `j1_git`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmRole {
    /// `low`.
    Maintainer,
    /// `high`.
    Owner,
    /// `critical`.
    Both,
}

/// The two confirmation codes, plus a confirmation that still counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmAt {
    /// Not expired at this mode's horizon.
    Counts,
    /// `t >= expires_ms`. Code `confirmation-expired`.
    Expired,
    /// CI only: `t + 1h >= expires_ms` while `t < expires_ms`.
    /// Code `confirmation-expiring`.
    Expiring,
}

impl ConfirmAt {
    /// The stable code, or `ok` when the confirmation still counts.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ConfirmAt::Counts => "ok",
            ConfirmAt::Expired => "confirmation-expired",
            ConfirmAt::Expiring => "confirmation-expiring",
        }
    }
}

/// A confirmation's state at this step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmFinding {
    /// Expired, expiring, or still counting.
    pub at: ConfirmAt,
    /// The role the outer mapping attaches.
    pub role: ConfirmRole,
}

/// Grant expiry at this step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantAt {
    /// Not expired at this mode's horizon.
    Open,
    /// `t >= expires_ms`. Code `grant-expired`.
    Expired,
    /// CI only: inside the one-hour margin. Code `grant-expiring`.
    Expiring,
}

impl GrantAt {
    /// The stable code, or `ok` when the grant is still open.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            GrantAt::Open => "ok",
            GrantAt::Expired => "grant-expired",
            GrantAt::Expiring => "grant-expiring",
        }
    }
}

fn lapse(mode: Mode, t_ms: i64, expires_ms: i64, margin: i64) -> Result<Option<bool>> {
    if t_ms < 1 {
        return Err(Error::invalid("event time is below 1"));
    }
    if t_ms >= expires_ms {
        return Ok(Some(true));
    }
    if mode == Mode::CandidateCi {
        let horizon = t_ms.checked_add(margin).ok_or_else(margin_limit)?;
        if horizon >= expires_ms {
            return Ok(Some(false));
        }
    }
    Ok(None)
}

/// Confirmation state at `t_ms`. `Some(true)` from the inner check is expired;
/// the margin alone is expiring. Expired wins when both would apply.
///
/// # Errors
///
/// [`Error::Invalid`] when `t_ms` is below 1.
/// [`Error::Limit`] when `t_ms` plus the CI margin overflows.
pub fn confirm_at(mode: Mode, t_ms: i64, expires_ms: i64) -> Result<ConfirmAt> {
    Ok(match lapse(mode, t_ms, expires_ms, CONFIRM_MARGIN_MS)? {
        Some(true) => ConfirmAt::Expired,
        Some(false) => ConfirmAt::Expiring,
        None => ConfirmAt::Counts,
    })
}

/// Grant state at `t_ms`. Same horizon as [`confirm_at`], with the grant margin.
///
/// # Errors
///
/// As [`confirm_at`].
pub fn grant_at(mode: Mode, t_ms: i64, expires_ms: i64) -> Result<GrantAt> {
    Ok(match lapse(mode, t_ms, expires_ms, GRANT_MARGIN_MS)? {
        Some(true) => GrantAt::Expired,
        Some(false) => GrantAt::Expiring,
        None => GrantAt::Open,
    })
}

/// Everything one step needs. Times are the one event time `advance.t_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeInput {
    /// Replay or candidate CI.
    pub mode: Mode,
    /// The window step.
    pub advance: Advance,
    /// Index this step will occupy. Chain steps and seal arrivals are below it.
    pub current: u64,
    /// First-parent steps already committed.
    pub chain: Vec<ChainStep>,
    /// Signature-checked Snapshot seals.
    pub seals: Vec<SealIn>,
    /// Groups, read only when a baseline exists.
    pub groups: Vec<GroupNet>,
    /// Confirmation `expires_ms`, when this step has one that otherwise counts.
    pub confirm_expires_ms: Option<i64>,
    /// Role attached to that confirmation.
    pub confirm_role: ConfirmRole,
    /// Grant `expires_ms`, when this step cites one.
    pub grant_expires_ms: Option<i64>,
}

/// One step, judged and not yet written by replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judgement {
    /// The window plan.
    pub window: WindowPlan,
    /// Seal placement.
    pub baseline: BaselineChoice,
    /// A15. [`DriftOutcome::NoBaseline`] when nothing bound.
    pub drift: DriftOutcome,
    /// The confirmation, when the step has one.
    pub confirm: Option<ConfirmFinding>,
    /// The grant, when the step cites one.
    pub grant: Option<GrantAt>,
    /// Grant expiry or the CI grant margin. Seal-unbound, a missing baseline,
    /// A14, A15, and a lapsed confirmation do not set this.
    pub blocks_publish: bool,
}

/// Judge one step: window, baseline, A15 net, confirmation, grant.
///
/// # Errors
///
/// As [`advance_window`], [`choose_baseline`], [`net_drift`], [`confirm_at`],
/// and [`grant_at`].
pub fn judge_step(input: &JudgeInput) -> Result<Judgement> {
    let window = advance_window(&input.advance)?;
    let index = RootIndex::rebuild(&input.chain)?;
    let baseline = choose_baseline(&index, &input.seals, input.current)?;
    let drift = if baseline.baseline.is_some() {
        DriftOutcome::Measured(net_drift(&input.groups)?)
    } else {
        DriftOutcome::NoBaseline
    };
    let confirm = match input.confirm_expires_ms {
        Some(exp) => Some(ConfirmFinding {
            at: confirm_at(input.mode, input.advance.t_ms, exp)?,
            role: input.confirm_role,
        }),
        None => None,
    };
    let grant = match input.grant_expires_ms {
        Some(exp) => Some(grant_at(input.mode, input.advance.t_ms, exp)?),
        None => None,
    };
    let blocks_publish = matches!(grant, Some(GrantAt::Expired | GrantAt::Expiring));
    Ok(Judgement {
        window,
        baseline,
        drift,
        confirm,
        grant,
        blocks_publish,
    })
}
