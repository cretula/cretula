// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Claim status, gate stamps, grant signatures, seal verdicts, and the
//! purge hold step.
//!
//! Every function here is pure: no clock, no store, no `_suspends`.
//!
//! # The nine reasons
//!
//! [`claim_status`] returns the first that holds, or `None` (the claim
//! counts):
//!
//! | # | code | condition |
//! |---|---|---|
//! | 1 | `malformed` | [`SignedClaim::malformed`]; an automation `confirm` without an expiry inside 30 days of its first event time; a correction or retraction whose present target it may not end |
//! | 2 | `unknown-actor` | [`TrustView::knows_actor`] is false |
//! | 3 | `bad-signature` | its signature does not verify, or the key was never the actor's |
//! | 4 | `unsigned` | no signature and no batch seal of the same actor covers it |
//! | 5 | `key-revoked` | the key may not sign now and no batch or carry covers it |
//! | 6 | `session-reverted` | its session is in `_reverts` |
//! | 7 | `retracted` / `superseded` | a claim passing 1 to 6 ends it (a retraction wins) |
//! | 8 | `confirmation-expired` | a `confirm` with `as_of_ms >= expires_ms` |
//!
//! A gate stamp ([`GateStamp`], [`gate_verdict`]) freezes 1 to 5 the first
//! time a claim appears; 6 to 8 are computed when the claim is used
//! ([`live_reason`]).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use super::{
    AUTOMATION, Batch, Ceiling, Claim, MAINTAINER, OWNER, PublicKey, Scope, Seal, SignedClaim, Subject, TrustView,
    VerifiedSeal, automation_expiry_ok, confirm_ceiling, digest, grant_signing_message,
};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::rules;
use crate::systables::{CLAIMS_TABLE, GRANTS_TABLE, SignedGrant, SystemRecord, parse_hex};

/// Object kind code of a `_claims` claim.
pub const OBJECT_CLAIM: u8 = 1;
/// Object kind code of a `_grants` grant.
pub const OBJECT_GRANT: u8 = 2;
/// Object kind code of an `_adopts` adoption.
pub const OBJECT_ADOPT: u8 = 3;
/// Object kind code of a `_reverts` revert.
pub const OBJECT_REVERT: u8 = 4;
/// Object kind code of a `_seals` seal.
pub const OBJECT_SEAL: u8 = 5;

/// The object kind code of a `void` subject's kind name:
/// `claim` 1, `grant` 2, `adopt` 3, `revert` 4, `seal` 5. Any other name is
/// well formed and names nothing.
#[must_use]
pub fn object_kind(name: &str) -> Option<u8> {
    match name {
        "claim" => Some(OBJECT_CLAIM),
        "grant" => Some(OBJECT_GRANT),
        "adopt" => Some(OBJECT_ADOPT),
        "revert" => Some(OBJECT_REVERT),
        "seal" => Some(OBJECT_SEAL),
        _ => None,
    }
}

/// The object a well-formed `void` claim names, as `(object kind code, id)`.
/// `None` for anything else, including a kind name outside the table.
/// Whether the claim counts is [`claim_status`]'s question.
#[must_use]
pub fn void_object(claim: &Claim) -> Option<(u8, Hash)> {
    let (name, id) = claim.void_target()?;
    Some((object_kind(&name)?, id))
}

/// Why a claim does not count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// 1.
    Malformed,
    /// 2.
    UnknownActor,
    /// 3.
    BadSignature,
    /// 4.
    Unsigned,
    /// 5.
    KeyRevoked,
    /// 6.
    SessionReverted,
    /// 7, a retraction ends it.
    Retracted,
    /// 7, a correction ends it.
    Superseded,
    /// 8.
    ConfirmationExpired,
}

impl Reason {
    /// All nine, in order.
    pub const ALL: [Reason; 9] = [
        Reason::Malformed,
        Reason::UnknownActor,
        Reason::BadSignature,
        Reason::Unsigned,
        Reason::KeyRevoked,
        Reason::SessionReverted,
        Reason::Retracted,
        Reason::Superseded,
        Reason::ConfirmationExpired,
    ];

    /// Stable reason code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Reason::Malformed => "malformed",
            Reason::UnknownActor => "unknown-actor",
            Reason::BadSignature => "bad-signature",
            Reason::Unsigned => "unsigned",
            Reason::KeyRevoked => "key-revoked",
            Reason::SessionReverted => "session-reverted",
            Reason::Retracted => "retracted",
            Reason::Superseded => "superseded",
            Reason::ConfirmationExpired => "confirmation-expired",
        }
    }

    /// The reason of a code, as a gate stamp stores it.
    #[must_use]
    pub fn of_code(code: &str) -> Option<Reason> {
        Reason::ALL.into_iter().find(|r| r.code() == code)
    }

    /// Whether a gate stamp freezes it (1 to 5).
    #[must_use]
    pub fn frozen(self) -> bool {
        self <= Reason::KeyRevoked
    }
}

/// The first verdict on an object, taken once with the gate view of the
/// step it first appears in. J1 keeps it in the
/// `gate` tree: `counts` to `verdict`, `reason` (`None` is length 0), and
/// `event_ms` as is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateStamp {
    /// It counted.
    pub counts: bool,
    /// The first reason it did not; `None` when it counted.
    pub reason: Option<&'static str>,
    /// Engine time of that step, at least 1.
    pub event_ms: i64,
}

impl GateStamp {
    fn of(reason: Option<&'static str>, event_ms: i64) -> GateStamp {
        GateStamp {
            counts: reason.is_none(),
            reason,
            event_ms,
        }
    }
}

fn event_time(event_ms: i64) -> Result<()> {
    if event_ms < 1 {
        return Err(Error::invalid("gate event time is below 1"));
    }
    Ok(())
}

/// Whether the actor of a `confirm` may close an event of this
/// severity. `severity` is the one E8
/// recomputed; a body field the signer filled is never read. Fails closed:
/// a severity other than `low` or `high`, `critical`, or an actor without
/// a ceiling is `false` (`over-ceiling`).
#[must_use]
pub fn within_ceiling(actor: &str, severity: &str) -> bool {
    let need = match severity {
        "low" => Ceiling::Low,
        "high" => Ceiling::High,
        _ => return false,
    };
    confirm_ceiling(actor).is_some_and(|c| need <= c)
}

// ---------------------------------------------------------------- the table

/// The records one judgement reads: claims with their record hashes,
/// batches, verified seals, the sessions `_reverts` names, and each claim's
/// first event time (only an automation `confirm` needs one).
#[derive(Clone, Debug, Default)]
pub struct Table<'a> {
    claims: BTreeMap<Hash, (&'a SignedClaim, Hash)>,
    batches: BTreeMap<Hash, &'a Batch>,
    seals: Vec<&'a VerifiedSeal>,
    reverted: BTreeSet<Hash>,
    first_seen: BTreeMap<Hash, i64>,
    terms: BTreeMap<Hash, Vec<Hash>>,
}

impl<'a> Table<'a> {
    /// An empty table.
    #[must_use]
    pub fn new() -> Table<'a> {
        Table::default()
    }

    /// Adds a claim and the record hash of its `_claims` version; returns
    /// its id.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the claim has no id (a body name repeats).
    pub fn claim(&mut self, claim: &'a SignedClaim, record_hash: Hash) -> Result<Hash> {
        let id = claim.claim.id()?;
        if self.claims.insert(id, (claim, record_hash)).is_none()
            && let Some(t) = claim.claim.supersedes
        {
            self.terms.entry(t).or_default().push(id);
        }
        Ok(id)
    }

    /// Adds a batch; returns its root.
    ///
    /// # Errors
    ///
    /// As [`Batch::root`].
    pub fn batch(&mut self, batch: &'a Batch) -> Result<Hash> {
        let root = batch.root()?;
        self.batches.insert(root, batch);
        Ok(root)
    }

    /// Adds a seal.
    pub fn seal(&mut self, seal: &'a VerifiedSeal) {
        self.seals.push(seal);
    }

    /// Adds a session that `_reverts` names.
    pub fn revert(&mut self, session: Hash) {
        self.reverted.insert(session);
    }

    /// Sets the first event time of a claim. A value below 1 is the same as
    /// none.
    pub fn first_seen(&mut self, id: Hash, event_ms: i64) {
        if event_ms >= 1 {
            self.first_seen.insert(id, event_ms);
        } else {
            self.first_seen.remove(&id);
        }
    }

    /// A claim by id.
    #[must_use]
    pub fn get(&self, id: &Hash) -> Option<&'a SignedClaim> {
        self.claims.get(id).map(|(c, _)| *c)
    }

    /// The sessions `_reverts` names.
    #[must_use]
    pub fn reverted(&self) -> &BTreeSet<Hash> {
        &self.reverted
    }

    /// Claim ids, ascending.
    pub fn ids(&self) -> impl Iterator<Item = &Hash> + '_ {
        self.claims.keys()
    }

    fn claim_of(&self) -> impl Fn(&Hash) -> Option<&'a Claim> + '_ {
        |id| self.get(id).map(|c| &c.claim)
    }
}

/// Whether `c` may end `target` when both are present:
/// nothing ends a retraction; a retraction of a purge is by the owner; any
/// other retraction is by the target's actor or the owner; a correction has
/// the target's kind, subject, and actor.
fn may_end(c: &Claim, target: &Claim) -> bool {
    if target.kind == "retract" {
        return false;
    }
    if c.kind == "retract" {
        return if target.kind == "purge" {
            c.actor == OWNER
        } else {
            c.actor == target.actor || c.actor == OWNER
        };
    }
    c.kind == target.kind && c.subject == target.subject && c.actor == target.actor
}

/// Reasons 6 to 8 of a claim that passed 1 to 5, computed when it is used.
/// `ends` are the claims pointing at it whose own 1 to 5
/// pass (by stamp, carry, or snapshot); each is checked again here against
/// `claim`: its session is not in `reverted`, and it may end this target.
#[must_use]
pub fn live_reason(claim: &Claim, id: &Hash, reverted: &BTreeSet<Hash>, ends: &[&Claim], as_of_ms: i64) -> Option<Reason> {
    if reverted.contains(&claim.session) {
        return Some(Reason::SessionReverted);
    }
    let mut superseded = false;
    for e in ends {
        if e.supersedes != Some(*id) || reverted.contains(&e.session) || !may_end(e, claim) {
            continue;
        }
        if e.kind == "retract" {
            if e.retract_target() == Some(*id) {
                return Some(Reason::Retracted);
            }
        } else {
            superseded = true;
        }
    }
    if superseded {
        return Some(Reason::Superseded);
    }
    match claim.confirm_expiry() {
        Some(Some(expires)) if as_of_ms >= expires => Some(Reason::ConfirmationExpired),
        _ => None,
    }
}

// ---------------------------------------------------------------- judging claims

/// The key of one stored version of a claim: its id and its signature
/// (`claim_id` does not cover the signature, so two versions can share an
/// id). Signature caches and carry coverage are keyed by it.
fn version_key(id: &Hash, c: &SignedClaim) -> Hash {
    match &c.sig {
        None => digest(&[&id.0, &[0]]),
        Some(s) => {
            let key = s.key().bytes();
            let len = u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes();
            digest(&[&id.0, &[1], &len, &key, s.sig()])
        }
    }
}

/// One trust view over one table: coverage computed once, each claim
/// version's signature verified at most once.
#[derive(Debug)]
pub struct Judge<'t, 'a> {
    view: &'t TrustView,
    table: &'t Table<'a>,
    batch_cover: BTreeSet<Hash>,
    carry_cover: BTreeSet<Hash>,
    carried: BTreeSet<Hash>,
    sigs: RefCell<BTreeMap<Hash, bool>>,
    verifications: Cell<usize>,
}

impl<'t, 'a> Judge<'t, 'a> {
    /// Judges `table` with `view`: the snapshot's own view for grading, the
    /// gate view (the step before) for a stamp.
    ///
    /// A batch seal covers by `claim_id` (the batch signs the id, so every
    /// version of that content; a version's own bad signature still comes
    /// first). An owner carry seal carries one stored version: the table's,
    /// whose record hash the carry names, and only when its reasons 1 to 5
    /// without carry are none or `key-revoked` ([`carry_targets`]).
    #[must_use]
    pub fn new(view: &'t TrustView, table: &'t Table<'a>) -> Judge<'t, 'a> {
        let mut batch_cover = BTreeSet::new();
        for v in &table.seals {
            let seal = v.seal();
            let Some(batch) = table.batches.get(&seal.root) else {
                continue;
            };
            if seal.scope != Scope::Batch
                || seal.check_batch(batch, table.claim_of()).is_err()
                || seal.actor == OWNER
                || !view.may_sign(&seal.actor, seal.sig.key())
            {
                continue;
            }
            for id in &batch.claims {
                if table.get(id).is_some_and(|c| c.claim.actor == seal.actor) {
                    batch_cover.insert(*id);
                }
            }
        }
        let mut judge = Judge {
            view,
            table,
            batch_cover,
            carry_cover: BTreeSet::new(),
            carried: BTreeSet::new(),
            sigs: RefCell::new(BTreeMap::new()),
            verifications: Cell::new(0),
        };
        let mut carried = Vec::new();
        for v in &table.seals {
            let seal = v.seal();
            if seal.scope != Scope::Carry {
                continue;
            }
            let Some(batch) = table.batches.get(&seal.root) else {
                continue;
            };
            let lookup = |t: &str, i: &str| {
                if t != CLAIMS_TABLE {
                    return None;
                }
                let id = parse_hex(i)?;
                let (claim, record_hash) = *table.claims.get(&id)?;
                let reason = judge.frozen_inner(&id, claim, table.first_seen.get(&id).copied(), false);
                Some(CarryObject::Claim {
                    claim,
                    record_hash,
                    standing: CarryStanding::of_reason(reason),
                })
            };
            for (kind, id) in carry_targets(view, v, batch, lookup) {
                if kind == OBJECT_CLAIM {
                    carried.push(id);
                }
            }
        }
        for id in carried {
            if let Some(c) = table.get(&id) {
                judge.carry_cover.insert(version_key(&id, c));
                judge.carried.insert(id);
            }
        }
        judge
    }

    /// Claims a batch seal of their own actor covers.
    #[must_use]
    pub fn batch_covered(&self) -> &BTreeSet<Hash> {
        &self.batch_cover
    }

    /// Claims whose stored version an owner carry seal carries.
    #[must_use]
    pub fn carried(&self) -> &BTreeSet<Hash> {
        &self.carried
    }

    /// How many claim signatures this judge verified.
    #[must_use]
    pub fn verifications(&self) -> usize {
        self.verifications.get()
    }

    fn sig_ok(&self, version: &Hash, c: &SignedClaim) -> bool {
        if let Some(ok) = self.sigs.borrow().get(version) {
            return *ok;
        }
        self.verifications.set(self.verifications.get() + 1);
        let ok = c.verify_sig().unwrap_or(false);
        self.sigs.borrow_mut().insert(*version, ok);
        ok
    }

    fn malformed(&self, c: &SignedClaim, first_seen_ms: Option<i64>) -> bool {
        if c.malformed().is_some() {
            return true;
        }
        let claim = &c.claim;
        if claim.actor == AUTOMATION && claim.kind == "confirm" {
            let ok = match (first_seen_ms.filter(|ms| *ms >= 1), claim.confirm_expiry()) {
                (Some(first), Some(expires)) => automation_expiry_ok(first, expires).unwrap_or(false),
                _ => false,
            };
            if !ok {
                return true;
            }
        }
        claim
            .supersedes
            .and_then(|t| self.table.get(&t))
            .is_some_and(|target| !may_end(claim, &target.claim))
    }

    /// Reasons 1 to 5 of `claim` (id `id`); a carry counts only when
    /// `with_carry`.
    fn frozen_inner(&self, id: &Hash, claim: &SignedClaim, first_seen_ms: Option<i64>, with_carry: bool) -> Option<Reason> {
        if self.malformed(claim, first_seen_ms) {
            return Some(Reason::Malformed);
        }
        let actor = &claim.claim.actor;
        if !self.view.knows_actor(actor) {
            return Some(Reason::UnknownActor);
        }
        match &claim.sig {
            Some(sig) => {
                let version = version_key(id, claim);
                if !self.sig_ok(&version, claim) || !self.view.was_key_of(actor, sig.key()) {
                    Some(Reason::BadSignature)
                } else if self.view.may_sign(actor, sig.key())
                    || self.batch_cover.contains(id)
                    || (with_carry && self.carry_cover.contains(&version))
                {
                    None
                } else {
                    Some(Reason::KeyRevoked)
                }
            }
            None if self.batch_cover.contains(id) => None,
            None => Some(Reason::Unsigned),
        }
    }

    /// Reasons 1 to 5 of `claim` in a snapshot (a carry of this version
    /// counts).
    #[must_use]
    pub fn frozen_reason(&self, claim: &SignedClaim, first_seen_ms: Option<i64>) -> Option<Reason> {
        let Ok(id) = claim.claim.id() else {
            return Some(Reason::Malformed);
        };
        self.frozen_inner(&id, claim, first_seen_ms, true)
    }

    /// The status of the table's claim `id` at `as_of_ms`, with the first
    /// event times the table holds. `None` when the claim counts, and when
    /// it is not in the table ([`Judge::reason_of`] takes any claim).
    #[must_use]
    pub fn status(&self, id: &Hash, as_of_ms: i64) -> Option<Reason> {
        let claim = self.table.get(id)?;
        self.reason_with(id, claim, self.table.first_seen.get(id).copied(), as_of_ms)
    }

    /// The status of `claim`, any version, with `first_seen_ms` for it and
    /// the table's first event times for the claims that point at it.
    #[must_use]
    pub fn reason_of(&self, claim: &SignedClaim, first_seen_ms: Option<i64>, as_of_ms: i64) -> Option<Reason> {
        let Ok(id) = claim.claim.id() else {
            return Some(Reason::Malformed);
        };
        self.reason_with(&id, claim, first_seen_ms, as_of_ms)
    }

    fn reason_with(&self, id: &Hash, claim: &SignedClaim, first_seen_ms: Option<i64>, as_of_ms: i64) -> Option<Reason> {
        if let Some(r) = self.frozen_inner(id, claim, first_seen_ms, true) {
            return Some(r);
        }
        let ends: Vec<&Claim> = self
            .table
            .terms
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|e| {
                let c = self.table.get(e)?;
                self.frozen_inner(e, c, self.table.first_seen.get(e).copied(), true)
                    .is_none()
                    .then_some(&c.claim)
            })
            .collect();
        live_reason(&claim.claim, id, &self.table.reverted, &ends, as_of_ms)
    }

    /// The gate stamp of `claim` first appearing at `event_ms`: reasons 1
    /// to 5 with this judge's view and table, `event_ms` as its first event
    /// time. A carry never enters a stamp, not even one in the same step
    /// (J1 records it in its own field).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `event_ms` is below 1. [`Error::Limit`] when
    /// an automation confirmation's 30-day window does not fit in `i64`.
    pub fn gate_stamp(&self, claim: &SignedClaim, event_ms: i64) -> Result<GateStamp> {
        event_time(event_ms)?;
        if claim.claim.actor == AUTOMATION
            && let Some(expires) = claim.claim.confirm_expiry()
        {
            automation_expiry_ok(event_ms, expires)?;
        }
        let reason = match claim.claim.id() {
            Ok(id) => self.frozen_inner(&id, claim, Some(event_ms), false),
            Err(_) => Some(Reason::Malformed),
        };
        Ok(GateStamp::of(reason.map(Reason::code), event_ms))
    }

    /// The claim as the rule evaluator sees it ([`rules::ClaimsView`]):
    /// `counts` from [`Judge::status`], readable, its kind known, and the
    /// batches of the table that list it. `None` when it is not in the
    /// table.
    #[must_use]
    pub fn fact(&self, id: &Hash, as_of_ms: i64) -> Option<rules::ClaimFact> {
        let c = &self.table.get(id)?.claim;
        let subject = match &c.subject {
            Subject::Version { table, id, content_hash } => rules::Subject::Version {
                table: table.clone(),
                id: id.clone(),
                content_hash: *content_hash,
            },
            Subject::Key { ns, key } => rules::Subject::Key {
                ns: ns.clone(),
                key: key.clone(),
            },
            Subject::Claim(h) => rules::Subject::Claim(*h),
            Subject::Batch(h) => rules::Subject::Batch(*h),
            Subject::Change(h) => rules::Subject::Change(*h),
        };
        let spec = c.body.iter().find_map(|(n, v)| match v {
            Value::Bytes(b) if n == "spec" => Some(b.clone()),
            _ => None,
        });
        Some(rules::ClaimFact {
            id: *id,
            kind: Some(c.kind.clone()),
            actor: c.actor.clone(),
            valid_ms: c.valid_ms,
            subject,
            body: c.body.clone(),
            spec,
            counts: self.status(id, as_of_ms).is_none(),
            readable: true,
            batches: self
                .table
                .batches
                .iter()
                .filter(|(_, b)| b.claims.contains(id))
                .map(|(root, _)| *root)
                .collect(),
        })
    }
}

/// The status of `claim` in a snapshot: `view` is the snapshot's own
/// trust view, `table` its records; `first_seen_ms` is the claim's first
/// event time (a missing or non-positive one only matters to an automation
/// `confirm`, which is then `malformed`). `None` means it counts.
#[must_use]
pub fn claim_status(
    view: &TrustView,
    table: &Table<'_>,
    claim: &SignedClaim,
    first_seen_ms: Option<i64>,
    as_of_ms: i64,
) -> Option<Reason> {
    Judge::new(view, table).reason_of(claim, first_seen_ms, as_of_ms)
}

/// The gate stamp of a claim (`confirm`, `purge`, `void`, `retract`) first
/// appearing in full on the first parent at `event_ms`: `view` is the gate
/// view of that step (the anchor chain and control rows before it), `table`
/// what that step holds (the batches and seals that came with it).
///
/// # Errors
///
/// [`Error::Invalid`] when `event_ms` is below 1.
pub fn gate_verdict(view: &TrustView, table: &Table<'_>, claim: &SignedClaim, event_ms: i64) -> Result<GateStamp> {
    event_time(event_ms)?;
    Judge::new(view, table).gate_stamp(claim, event_ms)
}

// ---------------------------------------------------------------- grants

/// Signers that count for a grant: `role` and the key pass `standing`
/// (current for the gate, ever for a carry), counted by distinct key.
fn grant_threshold(
    issued_by: &str,
    sigs: &[super::Sig],
    need_second: bool,
    standing: &dyn Fn(&str, &PublicKey) -> bool,
) -> bool {
    let keys = |role: &str| {
        sigs.iter()
            .map(super::Sig::key)
            .filter(|k| standing(role, k))
            .map(PublicKey::bytes)
            .collect::<BTreeSet<_>>()
    };
    match issued_by {
        // A grant that needs a second signer
        // must be issued by the owner; two maintainer keys never suffice.
        MAINTAINER => !need_second && !keys(MAINTAINER).is_empty(),
        OWNER => {
            let owners = keys(OWNER);
            if !need_second {
                return !owners.is_empty();
            }
            // An owner key plus a different maintainer key.
            let maintainers = keys(MAINTAINER);
            owners.iter().any(|o| maintainers.iter().any(|m| m != o))
        }
        _ => false,
    }
}

/// The signature layer of a grant over `message`, first failure: `grant-unsigned` (no signature), `grant-bad-signature`
/// (any signature fails on `message`), `grant-role` (the signatures by
/// distinct keys the view lets sign now for the role do not reach the
/// threshold: one key of `issued_by`; with `need_second` only an owner
/// grant can pass, with an owner key and a different maintainer key — a
/// maintainer grant that needs a second signer is `grant-role` whatever
/// signs it). Keys of another role, automation keys, and
/// `_actors` keys add nothing and fail nothing.
#[must_use]
pub fn grant_sigs_verdict(
    view: &TrustView,
    message: &[u8],
    issued_by: &str,
    sigs: &[super::Sig],
    need_second: bool,
) -> Option<&'static str> {
    if sigs.is_empty() {
        return Some("grant-unsigned");
    }
    if sigs.iter().any(|s| s.verify(message).is_err()) {
        return Some("grant-bad-signature");
    }
    let current = |role: &str, k: &PublicKey| view.may_sign(role, k);
    (!grant_threshold(issued_by, sigs, need_second, &current)).then_some("grant-role")
}

/// The gate stamp of a `_grants` grant first appearing at `event_ms`
/// ([`grant_sigs_verdict`] over [`grant_signing_message`]). Signatures
/// that do not parse are `grant-bad-signature`. `need_second` is E8's
/// (worst A1 score over 20,000).
///
/// # Errors
///
/// [`Error::Invalid`] when `event_ms` is below 1 or the grant has no id.
pub fn grant_verdict(view: &TrustView, grant: &SignedGrant, need_second: bool, event_ms: i64) -> Result<GateStamp> {
    event_time(event_ms)?;
    let id = grant.id()?;
    let reason = match grant.signatures() {
        Err(_) => Some("grant-bad-signature"),
        Ok(sigs) => grant_sigs_verdict(view, &grant_signing_message(&id), &grant.grant.issued_by, &sigs, need_second),
    };
    Ok(GateStamp::of(reason, event_ms))
}

// ---------------------------------------------------------------- seals

/// The gate verdict of a verified seal (J1 stamps snapshot and carry
/// seals): `bad-scope` when it does not sign `batch` (batch and carry
/// scopes; [`Seal::check_batch`]); `bad-signature` when its key was
/// never its actor's; `key-revoked` when the key may not sign now.
///
/// # Errors
///
/// [`Error::Invalid`] when `event_ms` is below 1.
pub fn seal_gate_verdict<'c>(
    view: &TrustView,
    seal: &VerifiedSeal,
    batch: Option<&Batch>,
    claim_of: impl Fn(&Hash) -> Option<&'c Claim>,
    event_ms: i64,
) -> Result<GateStamp> {
    event_time(event_ms)?;
    let s = seal.seal();
    let reason = if matches!(s.scope, Scope::Batch | Scope::Carry)
        && batch.is_none_or(|b| s.check_batch(b, claim_of).is_err())
    {
        Some("bad-scope")
    } else if !view.was_key_of(&s.actor, s.sig.key()) {
        Some("bad-signature")
    } else if !view.may_sign(&s.actor, s.sig.key()) {
        Some("key-revoked")
    } else {
        None
    };
    Ok(GateStamp::of(reason, event_ms))
}

/// [`Seal::verified`] then [`seal_gate_verdict`]: `malformed`,
/// `bad-scope`, and `bad-signature` come from the first, the rest from the
/// second.
///
/// # Errors
///
/// [`Error::Invalid`] when `event_ms` is below 1.
pub fn seal_stamp<'c>(
    view: &TrustView,
    seal: &Seal,
    batch: Option<&Batch>,
    claim_of: impl Fn(&Hash) -> Option<&'c Claim>,
    event_ms: i64,
) -> Result<GateStamp> {
    event_time(event_ms)?;
    match seal.verified() {
        Ok(v) => seal_gate_verdict(view, &v, batch, claim_of, event_ms),
        Err(r) => Ok(GateStamp::of(Some(r.code()), event_ms)),
    }
}

/// How an object stood at its first verdict, as far as a carry cares.
/// Anything not recognised is [`CarryStanding::NotCarried`] (fails closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarryStanding {
    /// It counted.
    Counted,
    /// It failed only because its key was revoked (`key-revoked`).
    KeyRevoked,
    /// Anything else, including a reason code this build does not know.
    NotCarried,
}

impl CarryStanding {
    /// From a stored gate stamp: J1 calls this, never [`Reason::of_code`].
    #[must_use]
    pub fn of_stamp(stamp: &GateStamp) -> CarryStanding {
        match (stamp.counts, stamp.reason) {
            (true, None) => CarryStanding::Counted,
            (false, Some(code)) if code == Reason::KeyRevoked.code() => CarryStanding::KeyRevoked,
            _ => CarryStanding::NotCarried,
        }
    }

    fn of_reason(reason: Option<Reason>) -> CarryStanding {
        match reason {
            None => CarryStanding::Counted,
            Some(Reason::KeyRevoked) => CarryStanding::KeyRevoked,
            Some(_) => CarryStanding::NotCarried,
        }
    }
}

/// A record an owner carry seal may name, with what the carry needs to
/// know about it.
#[derive(Clone, Copy, Debug)]
pub enum CarryObject<'a> {
    /// A `_claims` claim.
    Claim {
        /// The claim, the stored version the carry names.
        claim: &'a SignedClaim,
        /// Record hash of that version.
        record_hash: Hash,
        /// Its standing without any carry: J1 passes
        /// [`CarryStanding::of_stamp`] of its gate stamp; a snapshot judge
        /// computes it. Only `Counted` and `KeyRevoked` can be carried.
        standing: CarryStanding,
    },
    /// A `_grants` grant.
    Grant {
        /// The grant.
        grant: &'a SignedGrant,
        /// Record hash of its version.
        record_hash: Hash,
        /// [`CarryStanding::of_stamp`] of its gate stamp. Only `Counted` is
        /// carried: the grant met its full threshold (including any second
        /// signer) with role keys when it first appeared, so a carry only
        /// stands in for a key revoked since. No `need_second` is passed in.
        standing: CarryStanding,
    },
}

/// What an owner carry seal carries, as `(object kind code, id)`. A carry only stands in for
/// a key revoked after it signed; it never mends anything else.
///
/// Empty unless the scope is carry, it signs `batch` ([`Seal::check_batch`]),
/// and its key may sign for the owner in `view` now; empty too when any
/// item is outside `_claims` and `_grants`, or names a `purge` claim. Each
/// item is then carried when `lookup` finds that record with that record
/// hash and:
///
/// - a claim: its standing is `Counted` or `KeyRevoked`; not a `purge`;
///   its single signature verifies; the key was ever the actor's
///   ([`TrustView::was_key_of`]);
/// - a grant: its standing is `Counted` (its first verdict met the full
///   threshold, so a key that was not a role key when it signed is never
///   mended), it has signatures, and every one verifies.
pub fn carry_targets<'a>(
    view: &TrustView,
    seal: &VerifiedSeal,
    batch: &Batch,
    lookup: impl Fn(&str, &str) -> Option<CarryObject<'a>>,
) -> Vec<(u8, Hash)> {
    let s = seal.seal();
    let no_claims = |_: &Hash| -> Option<&'a Claim> { None };
    if s.scope != Scope::Carry || s.check_batch(batch, no_claims).is_err() || !view.may_sign(OWNER, s.sig.key()) {
        return Vec::new();
    }
    for (table, id, _) in &batch.items {
        if table != CLAIMS_TABLE && table != GRANTS_TABLE {
            return Vec::new();
        }
        if let Some(CarryObject::Claim { claim, .. }) = lookup(table, id)
            && claim.claim.kind == "purge"
        {
            return Vec::new();
        }
    }
    let mut out = Vec::new();
    for (table, id, record_hash) in &batch.items {
        let Some(h) = parse_hex(id) else {
            continue;
        };
        match lookup(table, id) {
            Some(CarryObject::Claim {
                claim,
                record_hash: rh,
                standing,
            }) if table == CLAIMS_TABLE
                && rh == *record_hash
                && matches!(standing, CarryStanding::Counted | CarryStanding::KeyRevoked)
                && claim.claim.id().ok() == Some(h)
                && claim.claim.kind != "purge"
                && claim.verify_sig().unwrap_or(false)
                && claim.sig.as_ref().is_some_and(|g| view.was_key_of(&claim.claim.actor, g.key())) =>
            {
                out.push((OBJECT_CLAIM, h));
            }
            Some(CarryObject::Grant {
                grant,
                record_hash: rh,
                standing,
            }) if table == GRANTS_TABLE
                && rh == *record_hash
                && standing == CarryStanding::Counted
                && grant.id().ok() == Some(h) =>
            {
                let msg = grant_signing_message(&h);
                if let Ok(sigs) = grant.signatures()
                    && !sigs.is_empty()
                    && sigs.iter().all(|g| g.verify(&msg).is_ok())
                {
                    out.push((OBJECT_GRANT, h));
                }
            }
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------- PurgeHeld

/// An open `PurgeHeld` hold, or a `purge` arriving this step.
/// J1 keeps everything here in the hold entry, so it still judges after the
/// `purge` claim is deleted or masked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHold {
    /// `claim_id` of the `purge`.
    pub purge: Hash,
    /// Its targets `(table, id, record_hash)`.
    pub targets: Vec<(String, String, Hash)>,
    /// Key of its single signature, if any.
    pub signer: Option<PublicKey>,
    /// Its gate stamp.
    pub stamp: GateStamp,
}

/// A retraction in the store, in full, pointing at a `purge`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetractFact {
    /// Its `claim_id`.
    pub id: Hash,
    /// The `purge` it retracts.
    pub target: Hash,
    /// Its actor.
    pub actor: String,
    /// Key of its single signature, if any.
    pub signer: Option<PublicKey>,
    /// Its session.
    pub session: Hash,
    /// Its gate stamp (`counts`, `reason`, `event_ms` only; a carry J1 added
    /// is not read). `None` never releases.
    pub stamp: Option<GateStamp>,
}

/// What a record hash names in the store now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetState {
    /// Already in the `purged` index.
    Masked,
    /// A record version of `(table, id)`.
    Record {
        /// Table.
        table: String,
        /// Record id.
        id: String,
    },
    /// Not in the store (yet).
    Absent,
    /// Another kind of object.
    Other,
}

/// Why a hold neither masks nor releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldWhy {
    /// Its stamp does not count, or it has no single signature.
    Unauthorized,
    /// The owner key that signed it may not sign in this step's view.
    SignerRevoked,
}

impl HoldWhy {
    /// Step report code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            HoldWhy::Unauthorized => "unauthorized",
            HoldWhy::SignerRevoked => "signer-revoked",
        }
    }
}

/// One target of an authorized `purge` this step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetEffect {
    /// Already masked; done.
    AlreadyMasked,
    /// Mask it this step.
    Mask,
    /// The hash names another record or another object; not masked.
    TargetMismatch,
    /// Not in the store yet.
    Waiting,
}

impl TargetEffect {
    /// Step report code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            TargetEffect::AlreadyMasked => "already-masked",
            TargetEffect::Mask => "mask",
            TargetEffect::TargetMismatch => "target-mismatch",
            TargetEffect::Waiting => "waiting",
        }
    }
}

/// Where one target of a released `purge` goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseEffect {
    /// Masked for good; never restored.
    StayMasked,
    /// Another open hold names it.
    StillHeld,
    /// Visible again.
    Visible,
    /// Not in the store; no longer waited for by this hold.
    Dropped,
}

impl ReleaseEffect {
    /// Step report code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ReleaseEffect::StayMasked => "stay-masked",
            ReleaseEffect::StillHeld => "still-held",
            ReleaseEffect::Visible => "visible",
            ReleaseEffect::Dropped => "dropped",
        }
    }
}

/// What one `purge` does this step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeAction {
    /// An owner retraction ends the hold.
    Release {
        /// The retraction.
        by: Hash,
        /// Each target hash and where it goes.
        targets: Vec<(Hash, ReleaseEffect)>,
    },
    /// Held, nothing masked.
    Hold(HoldWhy),
    /// Authorized: each target hash and what happens to it.
    Mask(Vec<(Hash, TargetEffect)>),
}

/// One `purge` after the step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeOutcome {
    /// `claim_id` of the `purge`.
    pub purge: Hash,
    /// What it does.
    pub action: PurgeAction,
    /// Its hold is closed after this step: released, or every target masked.
    pub closed: bool,
}

/// The result of [`purge_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeStep {
    /// One per `purge`, ascending by `claim_id`.
    pub outcomes: Vec<PurgeOutcome>,
    /// Holds still open after the step.
    pub open: Vec<OpenHold>,
    /// Record hashes hidden after the step: every target of every open hold
    /// (masked versions are kept by the `purged` index besides).
    pub hidden: BTreeSet<Hash>,
    /// `purge` ids found both in `open` and in `closed`. They were judged
    /// as open (fail closed); J1 opens a pending item for each.
    pub conflicts: BTreeSet<Hash>,
}

fn releaser<'r>(p: &OpenHold, retracts: &'r [RetractFact], reverted: &BTreeSet<Hash>, view: &TrustView) -> Option<&'r RetractFact> {
    retracts
        .iter()
        .filter(|r| {
            r.target == p.purge
                && r.actor == OWNER
                && r.stamp.is_some_and(|s| s.counts)
                && !reverted.contains(&r.session)
                && r.signer.as_ref().is_some_and(|k| view.may_sign(OWNER, k))
        })
        .min_by_key(|r| r.id)
}

/// Whether a retraction may release `p` once the sessions the marks revert
/// are known, when a `_reverts` mark in force cannot be read: by the owner,
/// a single signature by a key that may sign for the owner in `view`, a
/// stamp that counts, and a session not among `known` (the sessions the
/// readable marks revert). A caller that would mask `p` then keeps it
/// open instead: a retraction whose session cannot be settled never lets
/// a target be masked for good.
#[must_use]
pub fn retract_in_doubt(p: &OpenHold, retracts: &[RetractFact], known: &BTreeSet<Hash>, view: &TrustView) -> bool {
    retracts.iter().any(|r| {
        r.target == p.purge
            && r.actor == OWNER
            && r.stamp.is_some_and(|s| s.counts)
            && !known.contains(&r.session)
            && r.signer.as_ref().is_some_and(|k| view.may_sign(OWNER, k))
    })
}

/// One step of `PurgeHeld`. `open` are the
/// holds open before the step, `arrived` the `purge` claims first seen in
/// full this step (stamped already), `retracts` every retraction in the
/// store in full that points at one of them, `reverted` the sessions
/// `_reverts` names at the end of the step, `view` this step's gate view,
/// `state_of` what a record hash names now.
///
/// A hold is released by the retraction with the smallest id that is by
/// the owner, has a single signature by a key that may sign for the owner
/// in `view`, has a stamp that counts, and whose session is not reverted;
/// whether the `purge` itself counts is not read. Otherwise an
/// unauthorized hold (stamp does not count, or no single signature) or one
/// whose signer may not sign now is held; an authorized one masks each
/// target that is a record of its table and id and closes when every
/// target is masked.
///
/// `closed` holds the `claim_id` of every `purge` whose hold closed before
/// this step (released or fully masked); J1 keeps it with the replay state.
/// A `purge` in `closed` that arrives again is skipped: a released hold
/// never reopens and never masks, whatever happened to its
/// retraction since. An entry in `open` is always judged, even if its id
/// is also in `closed` (a J1 error): it fails closed and is listed in
/// [`PurgeStep::conflicts`]. An entry in `open` wins over the same `purge`
/// in `arrived`: its stamp was taken once, at its first appearance.
#[allow(clippy::too_many_arguments)]
pub fn purge_step(
    open: &[OpenHold],
    arrived: &[OpenHold],
    closed: &BTreeSet<Hash>,
    retracts: &[RetractFact],
    reverted: &BTreeSet<Hash>,
    view: &TrustView,
    state_of: impl Fn(&Hash) -> TargetState,
) -> PurgeStep {
    let mut all: BTreeMap<Hash, &OpenHold> = BTreeMap::new();
    let mut conflicts: BTreeSet<Hash> = BTreeSet::new();
    for p in open {
        // An open hold whose id is also in `closed` is a J1 error. Fail
        // closed: keep holding and report it, never let it go quietly.
        if closed.contains(&p.purge) {
            conflicts.insert(p.purge);
        }
        all.entry(p.purge).or_insert(p);
    }
    for p in arrived {
        if !closed.contains(&p.purge) {
            all.entry(p.purge).or_insert(p);
        }
    }
    let mut outcomes = Vec::with_capacity(all.len());
    let mut still_open: Vec<OpenHold> = Vec::new();
    let mut masked_now: BTreeSet<Hash> = BTreeSet::new();
    let mut released: Vec<(usize, &OpenHold)> = Vec::new();
    for p in all.values() {
        if let Some(r) = releaser(p, retracts, reverted, view) {
            released.push((outcomes.len(), *p));
            outcomes.push(PurgeOutcome {
                purge: p.purge,
                action: PurgeAction::Release {
                    by: r.id,
                    targets: Vec::new(),
                },
                closed: true,
            });
            continue;
        }
        let action = match &p.signer {
            Some(k) if p.stamp.counts => {
                if view.may_sign(OWNER, k) {
                    let effects: Vec<(Hash, TargetEffect)> = p
                        .targets
                        .iter()
                        .map(|(table, id, h)| {
                            let e = match state_of(h) {
                                TargetState::Masked => TargetEffect::AlreadyMasked,
                                TargetState::Record { table: t, id: i } if t == *table && i == *id => TargetEffect::Mask,
                                TargetState::Record { .. } | TargetState::Other => TargetEffect::TargetMismatch,
                                TargetState::Absent => TargetEffect::Waiting,
                            };
                            (*h, e)
                        })
                        .collect();
                    PurgeAction::Mask(effects)
                } else {
                    PurgeAction::Hold(HoldWhy::SignerRevoked)
                }
            }
            _ => PurgeAction::Hold(HoldWhy::Unauthorized),
        };
        let closed = match &action {
            PurgeAction::Mask(effects) => {
                masked_now.extend(effects.iter().filter(|(_, e)| *e == TargetEffect::Mask).map(|(h, _)| *h));
                effects
                    .iter()
                    .all(|(_, e)| matches!(e, TargetEffect::AlreadyMasked | TargetEffect::Mask))
            }
            _ => false,
        };
        if !closed {
            still_open.push((*p).clone());
        }
        outcomes.push(PurgeOutcome {
            purge: p.purge,
            action,
            closed,
        });
    }
    let hidden: BTreeSet<Hash> = still_open.iter().flat_map(|p| p.targets.iter().map(|(_, _, h)| *h)).collect();
    for (at, p) in released {
        let targets = p
            .targets
            .iter()
            .map(|(_, _, h)| {
                let state = state_of(h);
                let e = if state == TargetState::Masked || masked_now.contains(h) {
                    ReleaseEffect::StayMasked
                } else if hidden.contains(h) {
                    ReleaseEffect::StillHeld
                } else if state == TargetState::Absent {
                    ReleaseEffect::Dropped
                } else {
                    ReleaseEffect::Visible
                };
                (*h, e)
            })
            .collect();
        if let PurgeAction::Release { targets: t, .. } = &mut outcomes[at].action {
            *t = targets;
        }
    }
    PurgeStep {
        outcomes,
        open: still_open,
        hidden,
        conflicts,
    }
}
