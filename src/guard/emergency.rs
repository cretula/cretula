// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Emergency stop as pure state: the `_guard.freeze` row and `_suspends`.
//!
//! Every function here reads typed inputs and returns what should happen;
//! nothing is written. The lock, the transaction, and the one charge to the
//! emergency allowance belong to the write entry. An outcome that does not need a write
//! ([`FreezeOutcome::Unchanged`], [`SuspendOutcome::Unchanged`]) is the
//! original result returned again.
//!
//! # Freeze row
//!
//! No row reads as unfrozen at epoch 0 ([`freeze_state`]). A frozen row
//! carries its reason and `{key, sig}`; the signature is over
//! `freeze_signing_message(reason, epoch)` and its key and bytes must have an
//! E4 [`Sig`] shape, or the row does not decode ([`decode_freeze`]).
//!
//! | entry | rule |
//! |---|---|
//! | local `freeze(reason, epoch, sig)` | signature, then the signer's role before the step (owner, maintainer, automation); then already frozen at `epoch` → [`FreezeOutcome::Unchanged`]; another epoch → [`FreezeOutcome::Stale`] with the current epoch; else write `{true, epoch, reason, sig}` |
//! | `unfreeze` | owner or maintainer only; must be frozen; writes `{false, epoch + 1, Null, Null}`, [`crate::Error::Limit`] past `i64::MAX`; the write is judged as an ordinary critical step |
//! | a step edits the row ([`classify_freeze_edit`]) | the old side is the effective leaf before the step; no change or a legal freeze (same epoch, signed by an allowed role) → no reason; a legal unfreeze → `a10-unfreeze` (critical); any other decoded transition, an epoch going down, or a deleted row → `guard-freeze-direct`; a new side that does not decode → `control-row-invalid` |
//!
//! Only the legal freeze row itself is free of reasons
//! ([`exempt_rows`]); every other row of the same step is judged by the
//! policy before the step.
//!
//! # Suspensions
//!
//! A `_suspends` row is judged by its content, not by whether it was
//! inserted ([`classify_suspends_row`]): an inserted `Suspend` is
//! `a10-rule-tightened`, an inserted `Lift` is `a10-suspend-lift` (both
//! high); a changed or deleted row breaks the append-only rule. A lifted
//! suspension id never takes effect again ([`Suspensions`]). A local
//! `suspend` whose id is already taken by a row that cannot be read never
//! asks for a write ([`SuspendOutcome::Unverified`]).
//!
//! The effective freeze leaf before a step is read with the same checks as
//! a new row; when it does not decode the view is corrupt and the step
//! fails ([`effective_freeze`]).
//!
//! `_suspends` only grows in the effective view too: an effective
//! row is never replaced or removed, and a `Lift` takes effect only when
//! its target is a suspension in force before the step
//! ([`lift_target_ok`], [`mark_findings`]).
//!
//! # Local entries
//!
//! [`TightenRequest`] and [`ReleaseRequest`] are what the local emergency
//! entries of `gate` take: the action and its nominal header, nothing else.

use std::collections::{BTreeMap, BTreeSet};

use super::bad;
use super::codes::Severity;
use super::control::{ControlRow, FreezeRow, GUARD_TABLE, GuardRow, decode_control};
use super::materialize::{Key, Row, Snapshot, Version};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{PublicKey, Role, Sig, Signer, TrustView, freeze_signing_message, suspend_signing_message};
use crate::record::Record;
use crate::systables::{SUSPENDS_TABLE, Suspension, SystemRecord};

/// Id of the freeze row in `_guard`.
pub const FREEZE_ROW: &str = "freeze";

/// Who a key signs for in the trust view before the step, as an anchor
/// role. `None` for any other key.
pub type Roles<'a> = &'a dyn Fn(&PublicKey) -> Option<Role>;

/// [`Roles`] read from a trust view: the anchor role a key currently signs
/// for; `_actors` keys have none.
pub fn view_roles(view: &TrustView) -> impl Fn(&PublicKey) -> Option<Role> + '_ {
    move |key: &PublicKey| match view.signer_of(key) {
        Some(Signer::Role(r)) => Some(r),
        _ => None,
    }
}

/// Whether `role` may sign `freeze` and `suspend`: owner, maintainer, or
/// automation.
#[must_use]
pub fn may_sign_emergency(role: Option<Role>) -> bool {
    matches!(role, Some(Role::Owner | Role::Maintainer | Role::Automation))
}

/// Why an emergency entry refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The signature does not verify over its signing message.
    BadSignature,
    /// The signer's role before the step may not do this.
    Role,
    /// `Suspend.by` is not the role that signed it.
    Actor,
    /// `unfreeze` on a store that is not frozen.
    NotFrozen,
    /// `suspend` of an id that was lifted: it never takes effect again.
    Lifted,
    /// `suspend` was given a `Lift` record.
    NotSuspend,
}

impl Refusal {
    /// A short code for the caller's error.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Refusal::BadSignature => "bad-signature",
            Refusal::Role => "role",
            Refusal::Actor => "actor",
            Refusal::NotFrozen => "not-frozen",
            Refusal::Lifted => "lifted",
            Refusal::NotSuspend => "not-suspend",
        }
    }
}

/// Result of a local `freeze` or `unfreeze`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FreezeOutcome {
    /// Write this row.
    Write(FreezeRow),
    /// Already frozen at this epoch: the current row, nothing to write.
    Unchanged(FreezeRow),
    /// The signed epoch is not the current one (for example an epoch from
    /// before an unfreeze).
    Stale {
        /// The current epoch.
        current_epoch: i64,
    },
    /// Refused.
    Refused(Refusal),
}

impl FreezeOutcome {
    /// Whether the outcome needs a write.
    #[must_use]
    pub fn needs_write(&self) -> bool {
        matches!(self, FreezeOutcome::Write(_))
    }
}

/// The freeze state: the row, or unfrozen at epoch 0 when there is none.
#[must_use]
pub fn freeze_state(row: Option<&FreezeRow>) -> FreezeRow {
    row.cloned().unwrap_or(FreezeRow {
        frozen: false,
        epoch: 0,
        reason: None,
        sig: None,
    })
}

/// Whether the store is frozen.
#[must_use]
pub fn is_frozen(row: Option<&FreezeRow>) -> bool {
    row.is_some_and(|r| r.frozen)
}

/// The stored `{key, sig}` of a row as an E4 [`Sig`]. `None` when unfrozen.
///
/// # Errors
///
/// [`Error::Invalid`] when the key is not 32 bytes (Ed25519) or the 535-byte
/// RSA-4096 form, or the signature length does not match the key.
pub fn freeze_sig(row: &FreezeRow) -> Result<Option<Sig>> {
    let Some((key, sig)) = &row.sig else { return Ok(None) };
    Ok(Some(Sig::new(PublicKey::from_bytes(key)?, sig)?))
}

/// The row as its CE map, after the same checks as
/// [`decode_freeze`].
///
/// # Errors
///
/// [`Error::Invalid`] when the row would not decode.
pub fn freeze_row_value(row: &FreezeRow) -> Result<Value> {
    freeze_sig(row)?;
    Ok(Value::Map(GuardRow::Freeze(row.clone()).fields()?))
}

/// Reads `_guard/freeze`: the control row format plus the E4 [`Sig`] shape
/// of a frozen row's `{key, sig}`.
///
/// # Errors
///
/// [`Error::Invalid`] (`control-row-invalid`) for another key, or a row
/// outside the format.
pub fn decode_freeze(rec: &Record) -> Result<FreezeRow> {
    if rec.table != GUARD_TABLE || rec.id != FREEZE_ROW {
        return Err(bad("not the _guard freeze row"));
    }
    let ControlRow::Guard(GuardRow::Freeze(row)) = decode_control(rec)? else {
        return Err(bad("_guard/freeze did not decode as a freeze row"));
    };
    freeze_sig(&row)?;
    Ok(row)
}

fn epoch_u64(epoch: i64) -> Result<u64> {
    u64::try_from(epoch).map_err(|_| bad("freeze epoch is negative"))
}

/// Whether a frozen row's signature verifies over its reason and epoch and
/// its key signs for an allowed role before the step.
fn freeze_signed(row: &FreezeRow, roles: Roles<'_>) -> bool {
    let (Some(reason), Ok(Some(sig)), Ok(epoch)) = (row.reason.as_deref(), freeze_sig(row), epoch_u64(row.epoch))
    else {
        return false;
    };
    let Ok(msg) = freeze_signing_message(reason, epoch) else { return false };
    sig.verify(&msg).is_ok() && may_sign_emergency(roles(sig.key()))
}

/// Local `freeze(reason)` signed for `epoch`. The signature and
/// the signer's role are checked first, also when the store is already
/// frozen at `epoch`.
///
/// # Errors
///
/// [`Error::Invalid`] when `epoch` is negative or `reason` is not a reason
/// code.
pub fn freeze(current: Option<&FreezeRow>, reason: &str, epoch: i64, sig: &Sig, roles: Roles<'_>) -> Result<FreezeOutcome> {
    let msg = freeze_signing_message(reason, epoch_u64(epoch)?)?;
    if sig.verify(&msg).is_err() {
        return Ok(FreezeOutcome::Refused(Refusal::BadSignature));
    }
    if !may_sign_emergency(roles(sig.key())) {
        return Ok(FreezeOutcome::Refused(Refusal::Role));
    }
    let cur = freeze_state(current);
    if cur.frozen && cur.epoch == epoch {
        return Ok(FreezeOutcome::Unchanged(cur));
    }
    if cur.frozen || cur.epoch != epoch {
        return Ok(FreezeOutcome::Stale { current_epoch: cur.epoch });
    }
    Ok(FreezeOutcome::Write(FreezeRow {
        frozen: true,
        epoch,
        reason: Some(reason.to_owned()),
        sig: Some((sig.key().bytes(), sig.sig().to_vec())),
    }))
}

/// `unfreeze` by `by` (the actor's role; automation may not): writes
/// `{false, epoch + 1, Null, Null}`. The step is judged as usual and its
/// row is `a10-unfreeze` (critical).
///
/// # Errors
///
/// [`Error::Limit`] when the epoch is `i64::MAX`.
pub fn unfreeze(current: Option<&FreezeRow>, by: Option<Role>) -> Result<FreezeOutcome> {
    if !matches!(by, Some(Role::Owner | Role::Maintainer)) {
        return Ok(FreezeOutcome::Refused(Refusal::Role));
    }
    let cur = freeze_state(current);
    if !cur.frozen {
        return Ok(FreezeOutcome::Refused(Refusal::NotFrozen));
    }
    let epoch = cur.epoch.checked_add(1).ok_or(Error::Limit {
        what: "freeze_epoch",
        max: i64::MAX.unsigned_abs(),
    })?;
    Ok(FreezeOutcome::Write(FreezeRow {
        frozen: false,
        epoch,
        reason: None,
        sig: None,
    }))
}

/// How a step's change to `_guard/freeze` is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreezeEdit {
    /// The state did not change: no reason.
    Same,
    /// A legal freeze transition: no reason for this row.
    Freeze,
    /// A legal unfreeze: `a10-unfreeze`, critical.
    Unfreeze,
    /// Any other transition: `guard-freeze-direct`, refused.
    Direct,
    /// The new side does not decode: `control-row-invalid`, refused; the
    /// old leaf stays.
    Invalid,
    /// The new side cannot be read: `a10-unverified`; it never takes
    /// effect.
    Unverified,
}

impl FreezeEdit {
    /// The reason code; `None` when the row gives no reason.
    #[must_use]
    pub fn code(self) -> Option<&'static str> {
        match self {
            FreezeEdit::Same | FreezeEdit::Freeze => None,
            FreezeEdit::Unfreeze => Some("a10-unfreeze"),
            FreezeEdit::Direct => Some("guard-freeze-direct"),
            FreezeEdit::Invalid => Some("control-row-invalid"),
            FreezeEdit::Unverified => Some("a10-unverified"),
        }
    }

    /// The raw severity of the reason.
    #[must_use]
    pub fn severity(self) -> Severity {
        match self {
            FreezeEdit::Same | FreezeEdit::Freeze => Severity::None,
            FreezeEdit::Unfreeze => Severity::Critical,
            FreezeEdit::Direct | FreezeEdit::Invalid => Severity::Reject,
            FreezeEdit::Unverified => Severity::Low,
        }
    }
}

/// Judges one step's change to `_guard/freeze`: `old` is the effective
/// row before the step (`None`: no row), `new` the version after it
/// (`None`: deleted or still absent).
#[must_use]
pub fn classify_freeze_edit(old: Option<&FreezeRow>, new: Option<&Version>, roles: Roles<'_>) -> FreezeEdit {
    let cur = freeze_state(old);
    let next = match new {
        None if !cur.frozen && cur.epoch == 0 => return FreezeEdit::Same,
        None => return FreezeEdit::Direct,
        Some(v) => match v.readable() {
            None => return FreezeEdit::Unverified,
            Some(rec) => match decode_freeze(rec) {
                Ok(row) => row,
                Err(_) => return FreezeEdit::Invalid,
            },
        },
    };
    if next == cur {
        return FreezeEdit::Same;
    }
    if next.epoch < cur.epoch {
        return FreezeEdit::Direct;
    }
    if !cur.frozen && next.frozen && next.epoch == cur.epoch && freeze_signed(&next, roles) {
        return FreezeEdit::Freeze;
    }
    if cur.frozen && !next.frozen && cur.epoch.checked_add(1) == Some(next.epoch) {
        return FreezeEdit::Unfreeze;
    }
    FreezeEdit::Direct
}

fn freeze_key() -> Key {
    (GUARD_TABLE.to_owned(), FREEZE_ROW.to_owned())
}

/// The effective freeze row before a step, from the effective `0x02`
/// leaves, read with the same checks as a new row ([`decode_freeze`],
/// E4 [`Sig`] shape included).
///
/// # Errors
///
/// [`Error::Invalid`] when the effective leaf cannot be read or does not
/// decode as a full freeze row: the effective view is corrupt and the whole
/// step fails closed, as an effective `_guard` leaf that cannot be read does
/// in [`super::GuardConfig::from_effective`].
pub fn effective_freeze(controls: &Snapshot) -> Result<Option<FreezeRow>> {
    let Some(v) = controls.get(&freeze_key()) else { return Ok(None) };
    let rec = v.readable().ok_or_else(|| bad("effective _guard/freeze leaf cannot be read"))?;
    decode_freeze(rec).map(Some).map_err(|_| bad("effective _guard/freeze leaf is not a full freeze row"))
}

/// The judgement of the step's `_guard/freeze` row against the effective
/// leaf before the step (never the row's own old side); `None` when the
/// change list has no such row.
///
/// # Errors
///
/// As [`effective_freeze`].
pub fn step_freeze(controls: &Snapshot, rows: &[Row], roles: Roles<'_>) -> Result<Option<FreezeEdit>> {
    let Some(row) = rows.iter().find(|r| r.table == GUARD_TABLE && r.id == FREEZE_ROW) else {
        return Ok(None);
    };
    let old = effective_freeze(controls)?;
    Ok(Some(classify_freeze_edit(old.as_ref(), row.after.as_ref(), roles)))
}

/// Keys of the change list that give no reason of their own: at most the
/// `_guard/freeze` row, when its change is a legal freeze or no change.
/// Every other row of the step is judged by the policy before the step.
///
/// # Errors
///
/// As [`effective_freeze`].
pub fn exempt_rows(controls: &Snapshot, rows: &[Row], roles: Roles<'_>) -> Result<BTreeSet<Key>> {
    let mut out = BTreeSet::new();
    if matches!(step_freeze(controls, rows, roles)?, Some(FreezeEdit::Same | FreezeEdit::Freeze)) {
        out.insert(freeze_key());
    }
    Ok(out)
}

// ---------------------------------------------------------------- _suspends

/// How a step's `_suspends` row is judged, by its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendEdit {
    /// An inserted `Suspend` with this id: `a10-rule-tightened`, high.
    Suspend(Hash),
    /// An inserted `Lift` of this suspension id: `a10-suspend-lift`, high.
    Lift(Hash),
    /// An inserted row that does not decode: `control-row-invalid`.
    Invalid,
    /// An inserted row that cannot be read: `a10-unverified`.
    Unverified,
    /// A changed or deleted row: `_suspends` is append-only, refused.
    AppendOnly,
}

impl SuspendEdit {
    /// The reason code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            SuspendEdit::Suspend(_) => "a10-rule-tightened",
            SuspendEdit::Lift(_) => "a10-suspend-lift",
            SuspendEdit::Invalid => "control-row-invalid",
            SuspendEdit::Unverified => "a10-unverified",
            SuspendEdit::AppendOnly => "append-only",
        }
    }

    /// The raw severity of the reason.
    #[must_use]
    pub fn severity(self) -> Severity {
        match self {
            SuspendEdit::Suspend(_) | SuspendEdit::Lift(_) => Severity::High,
            SuspendEdit::Invalid | SuspendEdit::AppendOnly => Severity::Reject,
            SuspendEdit::Unverified => Severity::Low,
        }
    }
}

/// Judges one change list row of `_suspends`.
///
/// # Errors
///
/// [`Error::Invalid`] for a row of another table.
pub fn classify_suspends_row(row: &Row) -> Result<SuspendEdit> {
    if row.table != SUSPENDS_TABLE {
        return Err(bad("not a _suspends row"));
    }
    let (None, Some(v)) = (&row.before, &row.after) else {
        return Ok(SuspendEdit::AppendOnly);
    };
    let Some(rec) = v.readable() else { return Ok(SuspendEdit::Unverified) };
    if rec.id != row.id {
        return Ok(SuspendEdit::Invalid);
    }
    Ok(match Suspension::from_record(rec) {
        Ok(s @ Suspension::Suspend { .. }) => match s.id() {
            Ok(id) => SuspendEdit::Suspend(id),
            Err(_) => SuspendEdit::Invalid,
        },
        Ok(Suspension::Lift { suspend, .. }) => SuspendEdit::Lift(suspend),
        Err(_) => SuspendEdit::Invalid,
    })
}

/// Whether a session stands suspended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// No suspension in effect.
    Clear,
    /// A suspension that was not lifted names the session.
    Suspended,
    /// None of the readable rows suspends it, but some `_suspends` rows
    /// cannot be read or decoded: the caller fails closed.
    Unknown,
}

/// The suspensions of one view of `_suspends`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Suspensions {
    /// Suspension id to suspended session.
    suspends: BTreeMap<Hash, Hash>,
    /// Lifted suspension ids.
    lifted: BTreeSet<Hash>,
    /// Row ids whose row cannot be read or decoded (masked, held, garbled,
    /// or not at its content id). The key stays taken.
    unreadable: BTreeSet<String>,
}

impl Suspensions {
    /// Reads the `_suspends` rows of `view`; rows of other tables are
    /// ignored.
    #[must_use]
    pub fn from_view(view: &Snapshot) -> Suspensions {
        let mut out = Suspensions::default();
        for ((table, id), v) in view {
            if table != SUSPENDS_TABLE {
                continue;
            }
            let parsed =
                v.readable().filter(|r| r.id == *id).map(|r| Suspension::from_record(r).and_then(|s| s.id().map(|sid| (sid, s))));
            match parsed {
                Some(Ok((sid, Suspension::Suspend { session, .. }))) => {
                    out.suspends.insert(sid, session);
                }
                Some(Ok((_, Suspension::Lift { suspend, .. }))) => {
                    out.lifted.insert(suspend);
                }
                _ => {
                    out.unreadable.insert(id.clone());
                }
            }
        }
        out
    }

    /// Whether `suspend_id` was lifted.
    #[must_use]
    pub fn is_lifted(&self, suspend_id: &Hash) -> bool {
        self.lifted.contains(suspend_id)
    }

    /// Whether `suspend_id` is a suspension in effect.
    #[must_use]
    pub fn is_active(&self, suspend_id: &Hash) -> bool {
        self.suspends.contains_key(suspend_id) && !self.is_lifted(suspend_id)
    }

    /// The suspension ids in effect.
    #[must_use]
    pub fn active(&self) -> BTreeSet<Hash> {
        self.suspends.keys().filter(|id| !self.is_lifted(id)).copied().collect()
    }

    /// Rows that cannot be read or decoded.
    #[must_use]
    pub fn unknown(&self) -> usize {
        self.unreadable.len()
    }

    /// Whether the row at `suspend_id` exists but cannot be read or
    /// decoded: the key is taken, its content is not known.
    #[must_use]
    pub fn is_unreadable(&self, suspend_id: &Hash) -> bool {
        self.unreadable.contains(&suspend_id.to_hex())
    }

    /// Whether `session` stands suspended.
    #[must_use]
    pub fn standing(&self, session: &Hash) -> Standing {
        if self.suspends.iter().any(|(id, s)| s == session && !self.is_lifted(id)) {
            Standing::Suspended
        } else if !self.unreadable.is_empty() {
            Standing::Unknown
        } else {
            Standing::Clear
        }
    }
}

/// Result of a local `suspend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendOutcome {
    /// Write the `Suspend` record with this id.
    Write(Hash),
    /// The suspension is already in effect: nothing to write.
    Unchanged(Hash),
    /// The append-only key of this id is taken by a row that cannot be read
    /// or decoded: nothing to write, and whether the suspension is in effect
    /// is unknown ([`Standing::Unknown`]); the caller fails closed.
    Unverified(Hash),
    /// Refused.
    Refused(Refusal),
}

impl SuspendOutcome {
    /// Whether the outcome needs a write.
    #[must_use]
    pub fn needs_write(&self) -> bool {
        matches!(self, SuspendOutcome::Write(_))
    }
}

/// Whether `suspend_id` names a suspension in force among the effective
/// `_suspends` rows `marks` before a step: a readable `Suspend` at its
/// content id that no effective `Lift` names. Only such a suspension may be
/// lifted; a row of the same step, a lifted one, or one that cannot be read
/// may not.
#[must_use]
pub fn lift_target_ok(marks: &Snapshot, suspend_id: &Hash) -> bool {
    Suspensions::from_view(marks).is_active(suspend_id)
}

/// The codes a step's new `_suspends` rows give against the effective rows
/// `marks` before the step: `append-only` for a row whose id already
/// has an effective leaf of another version (only an identical row may come
/// back to the raw tree), and `control-row-invalid` for a `Lift` whose target
/// is not a suspension in force before the step ([`lift_target_ok`]).
/// Changed and deleted rows are refused by the detectors already
/// ([`classify_suspends_row`]). Each finding is `(code, row id)`.
///
/// # Errors
///
/// As [`Version::hash`].
pub fn mark_findings(marks: &Snapshot, rows: &[Row]) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    for row in rows.iter().filter(|r| r.table == SUSPENDS_TABLE) {
        let (None, Some(after)) = (&row.before, &row.after) else { continue };
        let key = (row.table.clone(), row.id.clone());
        if let Some(eff) = marks.get(&key) {
            if eff.hash()? != after.hash()? {
                out.push(("append-only", row.id.clone()));
            }
            continue;
        }
        let lift = after.readable().filter(|rec| rec.id == row.id).and_then(|rec| match Suspension::from_record(rec) {
            Ok(Suspension::Lift { suspend, .. }) => Some(suspend),
            _ => None,
        });
        if let Some(target) = lift
            && !lift_target_ok(marks, &target)
        {
            out.push(("control-row-invalid", row.id.clone()));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- local entries

/// Most bytes the encoded nominal header of a local Tighten may have: the preview and the landing both refuse a larger one with
/// [`Error::Limit`]. An input limit of the local entry only: the row
/// encoding, the content ids, and the signing messages do not change.
pub const MAX_TIGHTEN_HEADER: usize = 4096;

/// What a local Tighten asks for: a closed choice of the two
/// actions; the write set, the exceptions, and the budget are the engine's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TightenAction {
    /// Suspend `session` for `reason` (a reason code), signed by `role`
    /// (`Suspend.by` is the role's name).
    Suspend {
        /// The suspended session.
        session: Hash,
        /// Reason code.
        reason: String,
        /// The anchor role that signs.
        role: Role,
    },
    /// Freeze the store for `reason` (a reason code) at `epoch`, the epoch
    /// the action signature is over.
    Freeze {
        /// Reason code.
        reason: String,
        /// The epoch signed for; a preview fills in the current one.
        epoch: i64,
    },
}

/// A local Tighten: the action and its nominal header (`_sessions`
/// record with its fixed nonces, id = session id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TightenRequest {
    /// The action.
    pub action: TightenAction,
    /// The nominal header.
    pub header: Record,
}

/// `CommitIntent::Tighten { target }`: the suspended session, or
/// `SHA256(reason)` of a freeze. No base is bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tighten {
    /// The target.
    pub target: Hash,
}

impl TightenRequest {
    /// The [`Tighten`] the request is for.
    #[must_use]
    pub fn tighten(&self) -> Tighten {
        match &self.action {
            TightenAction::Suspend { session, .. } => Tighten { target: *session },
            TightenAction::Freeze { reason, .. } => Tighten { target: Hash(crate::hash::sha256::sha256(reason.as_bytes())) },
        }
    }

    /// The `Suspend` record of a suspension; `None` for a freeze.
    #[must_use]
    pub fn suspension(&self) -> Option<Suspension> {
        match &self.action {
            TightenAction::Suspend { session, reason, role } => Some(Suspension::Suspend {
                session: *session,
                by: role.as_str().to_owned(),
                reason: reason.clone(),
            }),
            TightenAction::Freeze { .. } => None,
        }
    }

    /// The bytes the action signature is over:
    /// `suspend_signing_message(suspend_id)` or
    /// `freeze_signing_message(reason, epoch)`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a reason that is not a reason code, a negative
    /// epoch, or a suspension outside the `_suspends` format.
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        match &self.action {
            TightenAction::Suspend { .. } => {
                let s = self.suspension().ok_or_else(|| bad("a suspension request has its record"))?;
                Ok(suspend_signing_message(&s.id()?))
            }
            TightenAction::Freeze { reason, epoch } => freeze_signing_message(reason, epoch_u64(*epoch)?),
        }
    }
}

/// What a local release asks for: lift one suspension in force, or
/// unfreeze; `by` is the executing anchor role, owner or maintainer, whose
/// own confirmation the landing asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseAction {
    /// Lift the suspension `suspend` (its content id).
    Lift {
        /// The suspension id.
        suspend: Hash,
        /// The executing role (`Lift.by` is its name).
        by: Role,
    },
    /// Unfreeze: `{false, epoch + 1, Null, Null}`.
    Unfreeze {
        /// The executing role.
        by: Role,
    },
}

impl ReleaseAction {
    /// The executing role.
    #[must_use]
    pub fn by(self) -> Role {
        match self {
            ReleaseAction::Lift { by, .. } | ReleaseAction::Unfreeze { by } => by,
        }
    }
}

/// A local release: the action and its nominal header (`_sessions` record
/// with its fixed nonces).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseRequest {
    /// The action.
    pub action: ReleaseAction,
    /// The nominal header.
    pub header: Record,
}

/// Local `suspend(session)` with `record`, signed over
/// `suspend_signing_message(suspend_id)`. The signature, the signer's role
/// before the step, and `by` (the signing role's name) are checked first,
/// also when the suspension is already in effect.
///
/// # Errors
///
/// [`Error::Invalid`] when `record` breaks the `_suspends` format.
pub fn suspend(current: &Suspensions, record: &Suspension, sig: &Sig, roles: Roles<'_>) -> Result<SuspendOutcome> {
    let Suspension::Suspend { by, .. } = record else {
        return Ok(SuspendOutcome::Refused(Refusal::NotSuspend));
    };
    let id = record.id()?;
    if sig.verify(&suspend_signing_message(&id)).is_err() {
        return Ok(SuspendOutcome::Refused(Refusal::BadSignature));
    }
    let role = roles(sig.key());
    if !may_sign_emergency(role) {
        return Ok(SuspendOutcome::Refused(Refusal::Role));
    }
    if role.map(Role::as_str) != Some(by.as_str()) {
        return Ok(SuspendOutcome::Refused(Refusal::Actor));
    }
    if current.is_lifted(&id) {
        return Ok(SuspendOutcome::Refused(Refusal::Lifted));
    }
    if current.is_unreadable(&id) {
        return Ok(SuspendOutcome::Unverified(id));
    }
    if current.is_active(&id) {
        return Ok(SuspendOutcome::Unchanged(id));
    }
    Ok(SuspendOutcome::Write(id))
}
