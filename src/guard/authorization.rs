// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Confirmation decisions: each `confirm` claim alone, then the action.
//!
//! # Two layers
//!
//! [`judge_confirmation`] and [`decide`] judge a claim in two layers, E4
//! first; a claim that fails E4 keeps its E4 reason and never gets one of
//! the twelve E8 states:
//!
//! 1. E4: the gate stamp ([`crate::evidence::Judge::gate_stamp`]: `malformed`,
//!    `unknown-actor`, `bad-signature`, `unsigned`, `key-revoked`) with
//!    the gate view of the step the claim arrives in, then, when it is
//!    used, `session-reverted`, `retracted`, `superseded`. E4's own
//!    `confirmation-expired` is left to E8, which tests the expiry in its
//!    place in the order. One case moves to E8: a key the gate view never
//!    held for the actor, whose signature verifies and which the candidate
//!    view lets sign, is `confirm-new-key` (state 5), not E4's
//!    `unknown-actor` or `bad-signature`.
//! 2. E8: the twelve states of [`ConfirmStatus`] in priority order
//!    ([`confirm_failures`]); the first failing one is the state.
//!
//! # The action
//!
//! [`approval`]: a `reject` verdict takes no confirmation; severity `none`
//! needs none; `low` and `high` need one `ok`; `critical` needs, inside
//! one group of byte-identical `(CE(subject), CE(body))`, a base owner and
//! a base maintainer `ok` with different keys, or else
//! [`super::CONFIRM_PAIR_MISSING`]. When the anchor chain extends lawfully
//! and `a10-trust-anchor` is the only critical reason, the previous
//! owner's anchor signature is the owner half.
//!
//! # Late confirmations
//!
//! The [`Event`] is always the original event (its subject, verdict,
//! reasons, impacts, and new session headers); the [`Arrival`] is the step
//! the confirmation arrives in (its gate view, its engine time for the
//! gate stamp and the automation window, and the time the expiry is tested at).
//! An adoption is confirmed one by one, its subject being its content id
//! ([`AdoptionInput`]).

use std::collections::{BTreeMap, BTreeSet};

use super::codes::{GroupKey, Metric, ReasonInstance, Severity, bound_key};
use super::confirm::{ConfirmBody, ConfirmStatus, Impact, without_own_session_header};
use super::materialize::group_impacts;
use super::report::{Report, Verdict};
use super::{bad, ce_bytes, nn};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{
    AUTOMATION, Judge, MAINTAINER, OWNER, Reason, SignedClaim, Subject, Table, TrustView, automation_expiry_ok,
    within_ceiling,
};

/// CI calls a confirmation expiring this long before `expires_ms`.
pub const EXPIRING_MS: i64 = 3_600_000;
/// The reason whose owner half the anchor statement may supply.
pub const ANCHOR_REASON: &str = "a10-trust-anchor";

/// The new session headers of the event's step: every actor, and every key
/// the gate view holds for those actors (resolved by the caller from the
/// same verified header set; not only the nominal header).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StepSigners {
    /// Header actors.
    pub actors: BTreeSet<String>,
    /// Their keys in the gate view, as [`crate::evidence::PublicKey::bytes`].
    pub keys: BTreeSet<Vec<u8>>,
}

impl StepSigners {
    /// Whether a signer with `actor` and `key` is one of them.
    #[must_use]
    pub fn includes(&self, actor: &str, key: Option<&[u8]>) -> bool {
        self.actors.contains(actor) || key.is_some_and(|k| self.keys.contains(k))
    }
}

/// The event a confirmation is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    /// `change_digest`, or the content id of one adoption.
    pub subject: Hash,
    /// The verdict (report key 21).
    pub verdict: Verdict,
    /// Every reason instance with its effective severity (report key 17).
    pub reasons: Vec<(ReasonInstance, Severity)>,
    /// Values compared with the bounds: the nominal header already taken off
    /// ([`report_impacts`], `Materialized::bound_impacts`).
    pub impacts: Vec<Impact>,
    /// The step's new session headers.
    pub signers: StepSigners,
    /// The anchor chain extends lawfully in this step (checked by the caller).
    pub anchor_extension: bool,
}

impl Event {
    /// An event from a report recomputed for it: verdict and reasons from
    /// keys 21 and 17, impacts from [`report_impacts`].
    ///
    /// # Errors
    ///
    /// As [`report_impacts`] and [`Event::check`].
    pub fn from_report(
        report: &Report,
        subject: Hash,
        own: Option<&GroupKey>,
        signers: StepSigners,
        anchor_extension: bool,
    ) -> Result<Event> {
        let event = Event {
            subject,
            verdict: report.verdict,
            reasons: report.reasons.iter().map(|r| (r.instance.clone(), r.effective)).collect(),
            impacts: report_impacts(report, own)?,
            signers,
            anchor_extension,
        };
        event.check()?;
        Ok(event)
    }

    /// S: the highest effective severity other than `reject`.
    #[must_use]
    pub fn severity(&self) -> Severity {
        self.reasons
            .iter()
            .map(|(_, s)| *s)
            .filter(|s| *s != Severity::Reject)
            .max()
            .unwrap_or(Severity::None)
    }

    /// Whether the anchor statement supplies the owner half: a lawful
    /// extension, and every critical reason is `a10-trust-anchor`.
    #[must_use]
    pub fn anchor_owner_half(&self) -> bool {
        let mut critical = self.reasons.iter().filter(|(_, s)| *s == Severity::Critical).peekable();
        self.anchor_extension && critical.peek().is_some() && critical.all(|(r, _)| r.code() == ANCHOR_REASON)
    }

    /// The event as one value, kept with a pending entry so that a later
    /// confirmation is judged against the event as it was (the level, every reason instance, and
    /// the impact numbers of the event's own time):
    /// `Map{actors: List[Str], anchor: Bool, impacts: List[List[group or
    /// Null, Str metric, Int]], keys: List[Bytes], reasons: List[List[
    /// instance, Str effective]], subject: Bytes, verdict: Str}`, keys in
    /// byte order; the verdict is `allow`, `reject`, or the confirm
    /// severity.
    ///
    /// # Errors
    ///
    /// As [`Event::check`] and [`GroupKey::to_value`].
    pub fn to_value(&self) -> Result<Value> {
        self.check()?;
        let verdict = match self.verdict {
            Verdict::Allow => "allow",
            Verdict::Reject => "reject",
            Verdict::Confirm(s) => s.code(),
        };
        let mut impacts = Vec::with_capacity(self.impacts.len());
        for i in &self.impacts {
            let group = match &i.group {
                Some(g) => g.to_value()?,
                None => Value::Null,
            };
            impacts.push(Value::List(vec![group, Value::Str(i.metric.code().to_owned()), Value::Int(i.value)]));
        }
        Ok(Value::Map(vec![
            ("actors".to_owned(), Value::List(self.signers.actors.iter().map(|a| Value::Str(a.clone())).collect())),
            ("anchor".to_owned(), Value::Bool(self.anchor_extension)),
            ("impacts".to_owned(), Value::List(impacts)),
            ("keys".to_owned(), Value::List(self.signers.keys.iter().map(|k| Value::Bytes(k.clone())).collect())),
            (
                "reasons".to_owned(),
                Value::List(
                    self.reasons
                        .iter()
                        .map(|(r, s)| Value::List(vec![r.to_value(), Value::Str(s.code().to_owned())]))
                        .collect(),
                ),
            ),
            ("subject".to_owned(), Value::Bytes(self.subject.0.to_vec())),
            ("verdict".to_owned(), Value::Str(verdict.to_owned())),
        ]))
    }

    /// Reads [`Event::to_value`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other shape, and as [`Event::check`].
    pub fn from_value(v: &Value) -> Result<Event> {
        let shape = || bad("a stored event is not the event shape");
        let Value::Map(m) = v else { return Err(shape()) };
        let names: Vec<&str> = m.iter().map(|(n, _)| n.as_str()).collect();
        if names != ["actors", "anchor", "impacts", "keys", "reasons", "subject", "verdict"] {
            return Err(shape());
        }
        let list = |i: usize| match &m[i].1 {
            Value::List(l) => Ok(l.as_slice()),
            _ => Err(shape()),
        };
        let text = |v: &Value| match v {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(shape()),
        };
        let actors = list(0)?.iter().map(text).collect::<Result<BTreeSet<String>>>()?;
        let Value::Bool(anchor_extension) = m[1].1 else { return Err(shape()) };
        let mut impacts = Vec::new();
        for i in list(2)? {
            let Value::List(parts) = i else { return Err(shape()) };
            let [group, Value::Str(metric), Value::Int(value)] = parts.as_slice() else { return Err(shape()) };
            let group = match group {
                Value::Null => None,
                Value::List(g) => match g.as_slice() {
                    [Value::Str(table), Value::Null] => Some(GroupKey::new(table, None)),
                    [Value::Str(table), Value::List(dims)] => Some(GroupKey::new(table, Some(dims.clone()))),
                    _ => return Err(shape()),
                },
                _ => return Err(shape()),
            };
            if let Some(g) = &group {
                g.check()?;
            }
            let metric = Metric::ALL.into_iter().find(|x| x.code() == metric).ok_or_else(shape)?;
            impacts.push(Impact { group, metric, value: *value });
        }
        let keys = list(3)?
            .iter()
            .map(|k| match k {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(shape()),
            })
            .collect::<Result<BTreeSet<Vec<u8>>>>()?;
        let mut reasons = Vec::new();
        for r in list(4)? {
            let Value::List(parts) = r else { return Err(shape()) };
            let [instance, Value::Str(eff)] = parts.as_slice() else { return Err(shape()) };
            reasons.push((ReasonInstance::from_value(instance)?, Severity::of_code(eff).ok_or_else(shape)?));
        }
        let Value::Bytes(subject) = &m[5].1 else { return Err(shape()) };
        let subject = Hash(subject.as_slice().try_into().map_err(|_| shape())?);
        let Value::Str(verdict) = &m[6].1 else { return Err(shape()) };
        let verdict = match verdict.as_str() {
            "allow" => Verdict::Allow,
            "reject" => Verdict::Reject,
            s => match Severity::of_code(s).filter(|s| s.confirmable()) {
                Some(s) => Verdict::Confirm(s),
                None => return Err(shape()),
            },
        };
        let event = Event {
            subject,
            verdict,
            reasons,
            impacts,
            signers: StepSigners { actors, keys },
            anchor_extension,
        };
        event.check()?;
        Ok(event)
    }

    /// Checks what does not depend on a claim: every reason key encodes,
    /// every impact is at least 0 with a group matching its metric.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] otherwise.
    pub fn check(&self) -> Result<()> {
        for (r, _) in &self.reasons {
            r.key()?;
        }
        for i in &self.impacts {
            nn(i.value, "impact")?;
            bound_key(i.group.as_ref(), i.metric)?;
        }
        Ok(())
    }
}

fn limit(what: &'static str) -> Error {
    Error::Limit {
        what,
        max: i64::MAX as u64,
    }
}

/// The eight metrics of a report: the four
/// per-group cells of key 9 above 0, with 1 taken off `inserted` of `own`
/// (the nominal header's group, when that header is new in the step);
/// `loss_weight`, `records_dropped` (the counts summed), and
/// `audits_invalidated` of key 11; `export_bytes` of key 12 (the absolute
/// differences summed). Global metrics at 0 are left out.
///
/// # Errors
///
/// As [`without_own_session_header`]; [`Error::Limit`] when a sum
/// overflows.
pub fn report_impacts(report: &Report, own: Option<&GroupKey>) -> Result<Vec<Impact>> {
    let mut out = group_impacts(&report.groups);
    if let Some(g) = own {
        out = without_own_session_header(&out, g)?;
    }
    let mut dropped = 0i64;
    for (_, _, n) in &report.trust.records_dropped {
        dropped = dropped.checked_add(nn(*n, "records dropped")?).ok_or_else(|| limit("records_dropped"))?;
    }
    let mut export = 0i64;
    for r in &report.export {
        let d = r.after.checked_sub(r.before).and_then(i64::checked_abs).ok_or_else(|| limit("export_bytes"))?;
        export = export.checked_add(d).ok_or_else(|| limit("export_bytes"))?;
    }
    for (metric, value) in [
        (Metric::LossWeight, report.trust.loss_weight),
        (Metric::RecordsDropped, dropped),
        (Metric::AuditsInvalidated, report.trust.audits_invalidated),
        (Metric::ExportBytes, export),
    ] {
        if nn(value, "impact")? > 0 {
            out.push(Impact {
                group: None,
                metric,
                value,
            });
        }
    }
    Ok(out)
}

/// What E8 reads of one confirmation that passed E4.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The claim body.
    pub body: &'a [(String, Value)],
    /// The claim subject.
    pub subject: &'a Subject,
    /// The claim actor: `owner`, `maintainer`, `automation`, or another.
    pub actor: &'a str,
    /// The signing key, [`crate::evidence::PublicKey::bytes`]; `None` when
    /// only a batch seal covers the claim.
    pub key: Option<&'a [u8]>,
    /// The key is only in the candidate view, not in the gate view.
    pub new_key: bool,
    /// Engine time of the step the claim first appears in.
    pub first_seen_ms: Option<i64>,
    /// The time the expiry is tested at.
    pub t_ms: i64,
    /// A CI run: `confirmation-expiring` applies.
    pub ci: bool,
}

/// May `actor` put `max` in `max_severity`?
fn may_claim(actor: &str, max: Severity) -> bool {
    match actor {
        OWNER => max.confirmable(),
        MAINTAINER => matches!(max, Severity::Low | Severity::Critical),
        AUTOMATION => max == Severity::Low,
        _ => false,
    }
}

/// May `actor` approve an event of effective severity `s` (state 6 (b))?
/// `low` and `high` are E4's ceilings; critical takes owner or maintainer,
/// each as one half.
fn approves(actor: &str, s: Severity) -> bool {
    match s {
        Severity::None => matches!(actor, OWNER | MAINTAINER | AUTOMATION),
        Severity::Low | Severity::High => within_ceiling(actor, s.code()),
        Severity::Critical => actor == OWNER || actor == MAINTAINER,
        Severity::Reject => false,
    }
}

/// Every E8 state that fails for this confirmation, in priority order; the
/// first is its state ([`confirm_status`]). The rest is diagnostics only.
/// When the body is not the E8 shape, the checks that read it are skipped.
///
/// # Errors
///
/// As [`Event::check`]. [`Error::Limit`] when a deadline sum does not fit
/// in `i64`: the automation 30-day window, or CI's hour.
pub fn confirm_failures(event: &Event, f: &Facts<'_>) -> Result<Vec<ConfirmStatus>> {
    event.check()?;
    let mut out = Vec::new();
    let body = ConfirmBody::read(f.body);
    if body.is_none() {
        out.push(ConfirmStatus::Shape);
    }
    if *f.subject != Subject::Change(event.subject) {
        out.push(ConfirmStatus::Subject);
    }
    if event.verdict == Verdict::Reject {
        out.push(ConfirmStatus::Unconfirmable);
    }
    if event.signers.includes(f.actor, f.key) {
        out.push(ConfirmStatus::SelfSigned);
    }
    if f.new_key {
        out.push(ConfirmStatus::NewKey);
    }
    let s = event.severity();
    if !approves(f.actor, s) || body.as_ref().is_some_and(|b| !may_claim(f.actor, b.max_severity)) {
        out.push(ConfirmStatus::Role);
    }
    let Some(b) = body else { return Ok(out) };
    if f.actor == AUTOMATION {
        let ok = match f.first_seen_ms {
            Some(ev) => automation_expiry_ok(ev, b.expires_ms)?,
            None => false,
        };
        if !ok {
            out.push(ConfirmStatus::AutomationWindow);
        }
    }
    if let Some(e) = b.expires_ms {
        if f.t_ms >= e {
            out.push(ConfirmStatus::Expired);
        }
        if f.ci {
            let horizon = f.t_ms.checked_add(EXPIRING_MS).ok_or_else(|| limit("confirmation window"))?;
            if horizon >= e {
                out.push(ConfirmStatus::Expiring);
            }
        }
    }
    let acked: BTreeSet<Hash> = b.reasons_acked.iter().copied().collect();
    for (r, eff) in &event.reasons {
        if eff.confirmable() && !acked.contains(&r.key()?) {
            out.push(ConfirmStatus::Reasons);
            break;
        }
    }
    if s.confirmable() && s > b.max_severity {
        out.push(ConfirmStatus::Severity);
    }
    let bounds: BTreeMap<Hash, i64> = b.bounds.iter().copied().collect();
    for i in &event.impacts {
        let cap = bounds.get(&bound_key(i.group.as_ref(), i.metric)?).copied().unwrap_or(0);
        if i.value > 0 && i.value > cap {
            out.push(ConfirmStatus::Bounds);
            break;
        }
    }
    Ok(out)
}

/// The E8 state of one confirmation that passed E4.
///
/// # Errors
///
/// As [`Event::check`].
pub fn confirm_status(event: &Event, f: &Facts<'_>) -> Result<ConfirmStatus> {
    Ok(ConfirmStatus::first(confirm_failures(event, f)?))
}

/// An `ok` confirmation as the critical pairing sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The claim actor.
    pub actor: String,
    /// The signing key; a candidate without one never makes half a pair.
    pub key: Option<Vec<u8>>,
    /// `CE(subject)`.
    pub subject: Vec<u8>,
    /// `CE(body)`.
    pub body: Vec<u8>,
}

impl Candidate {
    /// A candidate from the claim's fields.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the subject or the body does not encode.
    pub fn new(actor: &str, key: Option<Vec<u8>>, subject: &Subject, body: &[(String, Value)]) -> Result<Candidate> {
        Ok(Candidate {
            actor: actor.to_owned(),
            key,
            subject: ce_bytes(&subject.to_value())?,
            body: ce_bytes(&Value::Map(body.to_vec()))?,
        })
    }
}

/// Whether `ok` confirmations reach the quorum of `severity`:
/// `none` needs nothing; `low` and `high` one; `critical` a group of equal
/// `(subject, body)` bytes holding an owner and a maintainer with different
/// keys, or with `anchor_owner_half` a maintainer alone. `reject` never.
#[must_use]
pub fn quorum_met(severity: Severity, ok: &[Candidate], anchor_owner_half: bool) -> bool {
    match severity {
        Severity::None => true,
        Severity::Low | Severity::High => !ok.is_empty(),
        Severity::Reject => false,
        Severity::Critical => {
            type Halves<'c> = (BTreeSet<&'c [u8]>, BTreeSet<&'c [u8]>);
            let mut groups: BTreeMap<(&[u8], &[u8]), Halves<'_>> = BTreeMap::new();
            for c in ok {
                let Some(k) = c.key.as_deref() else { continue };
                let g = groups.entry((c.subject.as_slice(), c.body.as_slice())).or_default();
                match c.actor.as_str() {
                    OWNER => {
                        g.0.insert(k);
                    }
                    MAINTAINER => {
                        g.1.insert(k);
                    }
                    _ => {}
                }
            }
            groups
                .values()
                .any(|(owners, maints)| owners.iter().any(|o| maints.iter().any(|m| o != m)) || (anchor_owner_half && !maints.is_empty()))
        }
    }
}

/// The action result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Severity `none`: nothing to confirm.
    NotNeeded,
    /// Confirmed.
    Approved,
    /// The verdict is `reject`: no confirmation helps.
    Unconfirmable,
    /// `low` or `high` without an `ok` confirmation.
    Unconfirmed,
    /// `critical` without a pair: [`super::CONFIRM_PAIR_MISSING`].
    PairMissing,
}

impl Approval {
    /// Whether the action may go ahead.
    #[must_use]
    pub fn passes(self) -> bool {
        matches!(self, Approval::NotNeeded | Approval::Approved)
    }
}

/// The action result of `event` with its `ok` confirmations.
#[must_use]
pub fn approval(event: &Event, ok: &[Candidate]) -> Approval {
    if event.verdict == Verdict::Reject {
        return Approval::Unconfirmable;
    }
    let s = event.severity();
    if s == Severity::None {
        Approval::NotNeeded
    } else if quorum_met(s, ok, event.anchor_owner_half()) {
        Approval::Approved
    } else if s == Severity::Critical {
        Approval::PairMissing
    } else {
        Approval::Unconfirmed
    }
}

/// The step a confirmation arrives in.
#[derive(Clone, Copy, Debug)]
pub struct Arrival<'t, 'a> {
    /// Gate view of the step (the anchor chain and `_actors` before it).
    pub gate: &'t TrustView,
    /// The step's own candidate view, when it changes keys.
    pub candidate: Option<&'t TrustView>,
    /// What the step holds: claims, batches, seals, `_reverts`.
    pub table: &'t Table<'a>,
    /// Engine time of the step, at least 1 (gate stamp, automation window).
    pub event_ms: i64,
    /// The time the expiry is tested at.
    pub t_ms: i64,
    /// A CI run.
    pub ci: bool,
}

/// Where a confirmation stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// E4 does not count it.
    Evidence(Reason),
    /// It passed E4; the E8 state.
    Guard(ConfirmStatus),
}

impl Standing {
    /// The code: E4's reason or E8's state.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Standing::Evidence(r) => r.code(),
            Standing::Guard(s) => s.code(),
        }
    }

    /// Whether it is `ok`.
    #[must_use]
    pub fn is_ok(self) -> bool {
        self == Standing::Guard(ConfirmStatus::Ok)
    }
}

/// One confirmation judged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    /// `claim_id`; `None` when the claim does not encode (`malformed`).
    pub id: Option<Hash>,
    /// The result.
    pub standing: Standing,
    /// Every failing E8 state (diagnostics; empty after an E4 failure).
    pub failing: Vec<ConfirmStatus>,
    /// The candidate when `ok`.
    pub candidate: Option<Candidate>,
}

/// The key of `claim` is only the candidate view's: the gate view never
/// held it for the actor, it verifies, and the candidate view lets it sign.
fn candidate_key_only(at: &Arrival<'_, '_>, claim: &SignedClaim, r: Reason) -> bool {
    let (Some(sig), Some(candidate)) = (&claim.sig, at.candidate) else {
        return false;
    };
    matches!(r, Reason::UnknownActor | Reason::BadSignature)
        && !at.gate.was_key_of(&claim.claim.actor, sig.key())
        && candidate.may_sign(&claim.claim.actor, sig.key())
        && claim.verify_sig().unwrap_or(false)
}

fn judge_with(judge: &Judge<'_, '_>, event: &Event, at: &Arrival<'_, '_>, claim: &SignedClaim) -> Result<Judged> {
    if claim.claim.kind != "confirm" {
        return Err(bad("a confirmation is a confirm claim"));
    }
    let id = claim.claim.id().ok();
    let stamp = judge.gate_stamp(claim, at.event_ms)?;
    let evidence = |r: Reason| Judged {
        id,
        standing: Standing::Evidence(r),
        failing: Vec::new(),
        candidate: None,
    };
    let mut new_key = false;
    if let Some(code) = stamp.reason {
        let r = Reason::of_code(code).unwrap_or(Reason::Malformed);
        if !candidate_key_only(at, claim, r) {
            return Ok(evidence(r));
        }
        new_key = true;
    } else if let Some(r) = judge
        .reason_of(claim, Some(at.event_ms), at.t_ms)
        .filter(|r| *r != Reason::ConfirmationExpired)
    {
        return Ok(evidence(r));
    }
    let key = claim.sig.as_ref().map(|s| s.key().bytes());
    let facts = Facts {
        body: &claim.claim.body,
        subject: &claim.claim.subject,
        actor: &claim.claim.actor,
        key: key.as_deref(),
        new_key,
        first_seen_ms: Some(at.event_ms),
        t_ms: at.t_ms,
        ci: at.ci,
    };
    let failing = confirm_failures(event, &facts)?;
    let status = ConfirmStatus::first(failing.iter().copied());
    let candidate = if status == ConfirmStatus::Ok {
        Some(Candidate::new(&claim.claim.actor, key, &claim.claim.subject, &claim.claim.body)?)
    } else {
        None
    };
    Ok(Judged {
        id,
        standing: Standing::Guard(status),
        failing,
        candidate,
    })
}

/// Judges one `confirm` claim arriving at `at` for `event`, E4 then E8.
///
/// # Errors
///
/// [`Error::Invalid`] when the claim is not of kind `confirm`, `event_ms`
/// is below 1, or as [`Event::check`].
pub fn judge_confirmation(event: &Event, at: &Arrival<'_, '_>, claim: &SignedClaim) -> Result<Judged> {
    event.check()?;
    judge_with(&Judge::new(at.gate, at.table), event, at, claim)
}

/// Every confirmation of an event, and the action result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Each confirmation, by `claim_id` ascending.
    pub confirmations: Vec<Judged>,
    /// The action.
    pub approval: Approval,
}

/// Judges every confirmation presented for `event` and the action.
///
/// # Errors
///
/// As [`judge_confirmation`].
pub fn decide(event: &Event, at: &Arrival<'_, '_>, claims: &[&SignedClaim]) -> Result<Decision> {
    event.check()?;
    let judge = Judge::new(at.gate, at.table);
    let mut confirmations = claims
        .iter()
        .map(|c| judge_with(&judge, event, at, c))
        .collect::<Result<Vec<Judged>>>()?;
    confirmations.sort_by_key(|j| j.id);
    let ok: Vec<Candidate> = confirmations.iter().filter_map(|j| j.candidate.clone()).collect();
    Ok(Decision {
        approval: approval(event, &ok),
        confirmations,
    })
}

/// One adoption to authorize: its own event (the adopted
/// change judged again as `to`, subject the adoption's content id) and its
/// own confirmations. Replay hands these to the adoption policy at
/// integration; nothing here reads `_adopts`.
#[derive(Clone, Debug)]
pub struct AdoptionInput<'c> {
    /// The adoption's content id.
    pub adopt_id: Hash,
    /// The event of this adoption.
    pub event: Event,
    /// The confirmations presented for it.
    pub confirmations: Vec<&'c SignedClaim>,
}

/// The decision on one adoption.
///
/// # Errors
///
/// [`Error::Invalid`] when the event's subject is not the adoption's
/// content id; as [`decide`].
pub fn adoption_decision(input: &AdoptionInput<'_>, at: &Arrival<'_, '_>) -> Result<Decision> {
    if input.event.subject != input.adopt_id {
        return Err(bad("an adoption's confirmations are about its content id"));
    }
    decide(&input.event, at, &input.confirmations)
}
