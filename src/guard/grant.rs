// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Whole-grant decisions.
//!
//! ```text
//! W     = (delete × 15 + modify × 5 + insert) × weight(max_level_touched)
//!         over the limits the grant signs, never over what was used;
//!         weights 1/2/4/8/16, a level above 4 weighs 16 (as A1)
//! small = W ≤ 10,000 and (max_level_touched < 4 or limits.delete = 0)
//!         and max_loss_weight ≤ 50
//! ```
//!
//! A small grant may be issued by `owner` or `maintainer`; any other grant
//! (W over 10,000, or D4 deletes, or loss over 50) only by `owner`. W over
//! 20,000 also needs a baseline maintainer key other than the issuer's.
//! Signers count by distinct public key: two frames of one key are one
//! signer. A signature that fails its math rejects the whole grant before
//! any role is looked at.
//!
//! The rejection codes return the first that holds, in this order:
//! `grant-missing`, `grant-masked`, `grant-same-step`, `grant-unsigned`,
//! `grant-bad-signature`, `grant-role`, `grant-voided`, `grant-mismatch`,
//! `grant-expired`, `grant-expiring` (CI only). Only when none holds are the
//! five `grant-exceeded-*` checked, and every one that holds is listed.
//!
//! The signature layer is judged once, when the grant first appears on the
//! first parent ([`first_acceptance`], the stamp J1 keeps); later uses read
//! that stamp. A carry only ever stands in for a key revoked since a stamp
//! that counted ([`carry_object`]); it never mends a stamp that did not.

use std::collections::BTreeMap;

use super::{LEVEL_WEIGHT, ReasonInstance, bad};
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{
    CarryObject, CarryStanding, GateStamp, MAINTAINER, OBJECT_GRANT, OWNER, TrustView, grant_signing_message,
    grant_verdict,
};
use crate::systables::{GRANTS_TABLE, Grant, GrantLimits, SignedGrant, SystemRecord};

/// Highest W of a small grant.
pub const SMALL_W: i64 = 10_000;
/// W above this needs a second, maintainer signer.
pub const SECOND_SIGNER_W: i64 = 20_000;
/// Highest `max_loss_weight` of a small grant.
pub const SMALL_LOSS: u32 = 50;
/// The level whose deletes a small grant may not allow.
pub const D4: u8 = 4;
/// CI margin of `grant-expiring`: one hour.
pub const EXPIRING_MS: i64 = 3_600_000;

/// `grant-missing`.
pub const GRANT_MISSING: &str = "grant-missing";
/// `grant-masked`.
pub const GRANT_MASKED: &str = "grant-masked";
/// `grant-same-step`.
pub const GRANT_SAME_STEP: &str = "grant-same-step";
/// `grant-unsigned`.
pub const GRANT_UNSIGNED: &str = "grant-unsigned";
/// `grant-bad-signature`.
pub const GRANT_BAD_SIGNATURE: &str = "grant-bad-signature";
/// `grant-role`.
pub const GRANT_ROLE: &str = "grant-role";
/// `grant-voided`.
pub const GRANT_VOIDED: &str = "grant-voided";
/// `grant-mismatch`.
pub const GRANT_MISMATCH: &str = "grant-mismatch";
/// `grant-expired`.
pub const GRANT_EXPIRED: &str = "grant-expired";
/// `grant-expiring`.
pub const GRANT_EXPIRING: &str = "grant-expiring";

/// The rejection codes in their fixed order.
pub const REJECT_ORDER: [&str; 10] = [
    GRANT_MISSING,
    GRANT_MASKED,
    GRANT_SAME_STEP,
    GRANT_UNSIGNED,
    GRANT_BAD_SIGNATURE,
    GRANT_ROLE,
    GRANT_VOIDED,
    GRANT_MISMATCH,
    GRANT_EXPIRED,
    GRANT_EXPIRING,
];

/// The five quota dimensions, in the order of report key 13 and of
/// `GrantExceeded` (pending kind 18).
pub const DIMENSIONS: [&str; 5] = ["insert", "modify", "delete", "level", "loss"];

/// `grant-exceeded-*`, one per entry of [`DIMENSIONS`].
pub const EXCEEDED: [&str; 5] = [
    "grant-exceeded-insert",
    "grant-exceeded-modify",
    "grant-exceeded-delete",
    "grant-exceeded-level",
    "grant-exceeded-loss",
];

/// W of signed `limits` at `max_level_touched` (fifths of a point).
#[must_use]
pub fn grant_w(limits: &GrantLimits, max_level_touched: u8) -> i64 {
    let units = i64::from(limits.delete) * 15 + i64::from(limits.modify) * 5 + i64::from(limits.insert);
    units * LEVEL_WEIGHT[usize::from(max_level_touched.min(D4))]
}

/// W of the grant ([`grant_w`] over what it signs).
#[must_use]
pub fn w_of(grant: &Grant) -> i64 {
    grant_w(&grant.limits, grant.max_level_touched)
}

/// The three conditions of a small grant.
#[must_use]
pub fn is_small(grant: &Grant) -> bool {
    w_of(grant) <= SMALL_W
        && (grant.max_level_touched < D4 || grant.limits.delete == 0)
        && grant.max_loss_weight <= SMALL_LOSS
}

/// Whether the grant needs a second, maintainer signer.
#[must_use]
pub fn needs_second(grant: &Grant) -> bool {
    w_of(grant) > SECOND_SIGNER_W
}

/// Whether `issued_by` may issue this grant: `owner` or `maintainer` for a
/// small grant, only `owner` otherwise.
#[must_use]
pub fn issuer_fits(grant: &Grant) -> bool {
    match grant.issued_by.as_str() {
        OWNER => true,
        MAINTAINER => is_small(grant),
        _ => false,
    }
}

/// The anchor role a grant signer's key had in the gate view of the
/// grant's first acceptance. Other keys count for nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRole {
    /// A current owner key.
    Owner,
    /// A current maintainer key.
    Maintainer,
}

impl SignerRole {
    fn actor(self) -> &'static str {
        match self {
            SignerRole::Owner => OWNER,
            SignerRole::Maintainer => MAINTAINER,
        }
    }
}

/// One signature of a grant as the gate view of its first acceptance
/// resolved it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// Public key bytes ([`crate::evidence::PublicKey::bytes`]).
    pub key: Vec<u8>,
    /// Its role in that view, if any.
    pub role: Option<SignerRole>,
    /// The signature verifies over the grant's signing message.
    pub verifies: bool,
}

/// The signers of `grant` in `view`, in stored order.
///
/// # Errors
///
/// [`crate::Error::Invalid`] when a signature frame does not parse or the
/// grant has no id.
pub fn signers_of(view: &TrustView, grant: &SignedGrant) -> Result<Vec<Signer>> {
    let msg = grant_signing_message(&grant.id()?);
    Ok(grant
        .signatures()?
        .iter()
        .map(|s| {
            let k = s.key();
            let role = if view.may_sign(OWNER, k) {
                Some(SignerRole::Owner)
            } else if view.may_sign(MAINTAINER, k) {
                Some(SignerRole::Maintainer)
            } else {
                None
            };
            Signer {
                key: k.bytes(),
                role,
                verifies: s.verify(&msg).is_ok(),
            }
        })
        .collect())
}

/// The signature layer over resolved signers: `grant-unsigned`, then
/// `grant-bad-signature`, then `grant-role`; `None` when it passes.
#[must_use]
pub fn signature_layer(grant: &Grant, signers: &[Signer]) -> Option<&'static str> {
    if signers.is_empty() {
        return Some(GRANT_UNSIGNED);
    }
    if signers.iter().any(|s| !s.verifies) {
        return Some(GRANT_BAD_SIGNATURE);
    }
    // One role per key, the first frame's (a key has one role in a view).
    let mut distinct: BTreeMap<&[u8], SignerRole> = BTreeMap::new();
    for s in signers {
        if let Some(r) = s.role {
            distinct.entry(s.key.as_slice()).or_insert(r);
        }
    }
    if !issuer_fits(grant) {
        return Some(GRANT_ROLE);
    }
    let primary: Vec<&[u8]> =
        distinct.iter().filter(|(_, r)| r.actor() == grant.issued_by).map(|(k, _)| *k).collect();
    if primary.is_empty() {
        return Some(GRANT_ROLE);
    }
    if needs_second(grant)
        && !distinct.iter().any(|(k, r)| *r == SignerRole::Maintainer && !primary.contains(k))
    {
        return Some(GRANT_ROLE);
    }
    None
}

/// The first-acceptance stamp of a grant appearing on the first parent at
/// `event_ms`, judged in the gate view of that step: E4's signature layer
/// ([`grant_verdict`]) with the second signer required exactly when
/// [`needs_second`], then `grant-role` when the issuer does not fit the
/// grant's size ([`issuer_fits`]). J1 keeps this stamp and passes
/// [`CarryStanding::of_stamp`] of it to a carry ([`carry_object`]).
///
/// # Errors
///
/// [`crate::Error::Invalid`] when `event_ms` is below 1 or the grant has no
/// id.
pub fn first_acceptance(view: &TrustView, grant: &SignedGrant, event_ms: i64) -> Result<GateStamp> {
    let stamp = grant_verdict(view, grant, needs_second(&grant.grant), event_ms)?;
    if stamp.counts && !issuer_fits(&grant.grant) {
        return Ok(GateStamp {
            counts: false,
            reason: Some(GRANT_ROLE),
            event_ms,
        });
    }
    Ok(stamp)
}

/// What a carry lookup returns for a stored grant version: the standing is
/// that of its real first-acceptance stamp, so only a grant that met its
/// full threshold when it arrived can be carried. [`crate::evidence::carry_targets`]
/// then checks the version (`record_hash`) and every signature's math.
#[must_use]
pub fn carry_object<'a>(grant: &'a SignedGrant, record_hash: Hash, stamp: &GateStamp) -> CarryObject<'a> {
    CarryObject::Grant {
        grant,
        record_hash,
        standing: CarryStanding::of_stamp(stamp),
    }
}

/// Whether `carry_targets` output names the grant `id`.
#[must_use]
pub fn carried(targets: &[(u8, Hash)], id: &Hash) -> bool {
    targets.iter().any(|(kind, h)| *kind == OBJECT_GRANT && h == id)
}

/// How the grant's signatures stand at use.
#[derive(Clone, Copy, Debug)]
pub enum Trust<'a> {
    /// The first-acceptance stamp J1 keeps ([`first_acceptance`]).
    Stamp(&'a GateStamp),
    /// Signers resolved in the gate view of the first acceptance
    /// ([`signers_of`]), judged here by [`signature_layer`].
    Signers(&'a [Signer]),
}

/// The cited grant as the step-before view holds it.
#[derive(Clone, Copy, Debug)]
pub enum Found<'a> {
    /// No record with the cited id (`grant-missing`).
    Missing,
    /// The record is there but cannot be read: masked, held by a
    /// `PurgeHeld`, or it does not decode (`grant-masked`).
    Unreadable,
    /// The record first appears in the step that cites it
    /// (`grant-same-step`): a grant must be merged on its own first.
    SameStep,
    /// The record, readable, from an earlier step.
    Present {
        /// The grant.
        grant: &'a Grant,
        /// Its signatures.
        trust: Trust<'a>,
    },
}

/// Use counted against the grant after this operation (`used_after`), one
/// entry per [`DIMENSIONS`]: cumulative inserts, modifications, deletions
/// since the grant (each event as replayed, nothing given back), the
/// highest level touched, and the trust loss.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Inserts.
    pub insert: i64,
    /// Modifications.
    pub modify: i64,
    /// Deletions.
    pub delete: i64,
    /// Highest level touched.
    pub level: i64,
    /// Trust loss.
    pub loss: i64,
}

impl Usage {
    /// The five amounts in [`DIMENSIONS`] order.
    #[must_use]
    pub fn five(&self) -> [i64; 5] {
        [self.insert, self.modify, self.delete, self.level, self.loss]
    }
}

/// The signed limits of a grant in [`DIMENSIONS`] order.
#[must_use]
pub fn limits_five(grant: &Grant) -> [i64; 5] {
    [
        i64::from(grant.limits.insert),
        i64::from(grant.limits.modify),
        i64::from(grant.limits.delete),
        i64::from(grant.max_level_touched),
        i64::from(grant.max_loss_weight),
    ]
}

/// One cited grant at one operation.
#[derive(Clone, Copy, Debug)]
pub struct Use<'a> {
    /// The grant record.
    pub found: Found<'a>,
    /// A counting owner `void` names it, or a `GrantExceeded` of it reached
    /// main (voided from that event on, for good).
    pub voided: bool,
    /// Actor of the nominal session header.
    pub actor: &'a str,
    /// Business tables the operation writes (the nominal header and the
    /// excluded `_reports` and `confirm` rows are not among them).
    pub tables: &'a [&'a str],
    /// Every written record is inside the grant's `scope` query (evaluated
    /// by the caller).
    pub in_scope: bool,
    /// Engine time of the event.
    pub event_ms: i64,
    /// Judged in CI (the one-hour margin applies).
    pub ci: bool,
    /// Use after this operation.
    pub used: Usage,
}

/// The decision for one operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The session header cites no grant: the default A1 to A15 thresholds
    /// apply, nothing here is reported.
    NotCited,
    /// The grant covers the operation.
    Allowed,
    /// The first rejection code that holds.
    Rejected(&'static str),
    /// Every `grant-exceeded-*` that holds, in [`EXCEEDED`] order.
    Exceeded(Vec<&'static str>),
}

fn stamp_reason(stamp: &GateStamp) -> Result<Option<&'static str>> {
    match (stamp.counts, stamp.reason) {
        (true, None) => Ok(None),
        (false, Some(code)) if [GRANT_UNSIGNED, GRANT_BAD_SIGNATURE, GRANT_ROLE].contains(&code) => Ok(Some(code)),
        _ => Err(bad("grant stamp is not a grant signature verdict")),
    }
}

/// The whole-grant decision: `None` is a session header without a grant.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for a negative use, an event time below 1, or a
/// stamp that is not a grant signature verdict; [`Error::Limit`] when CI's
/// hour past the event time does not fit in `i64`.
pub fn decide(cited: Option<&Use<'_>>) -> Result<Decision> {
    let Some(u) = cited else {
        return Ok(Decision::NotCited);
    };
    if u.event_ms < 1 {
        return Err(bad("grant event time is below 1"));
    }
    let used = u.used.five();
    if used.iter().any(|n| *n < 0) {
        return Err(bad("grant use is negative"));
    }
    let (grant, trust) = match u.found {
        Found::Missing => return Ok(Decision::Rejected(GRANT_MISSING)),
        Found::Unreadable => return Ok(Decision::Rejected(GRANT_MASKED)),
        Found::SameStep => return Ok(Decision::Rejected(GRANT_SAME_STEP)),
        Found::Present { grant, trust } => (grant, trust),
    };
    let sig = match trust {
        Trust::Stamp(stamp) => stamp_reason(stamp)?,
        Trust::Signers(signers) => signature_layer(grant, signers),
    };
    if let Some(code) = sig {
        return Ok(Decision::Rejected(code));
    }
    if u.voided {
        return Ok(Decision::Rejected(GRANT_VOIDED));
    }
    if u.actor != grant.actor || !u.in_scope || !u.tables.iter().all(|t| grant.tables.iter().any(|g| g.as_str() == *t)) {
        return Ok(Decision::Rejected(GRANT_MISMATCH));
    }
    if u.event_ms >= grant.expires_ms {
        return Ok(Decision::Rejected(GRANT_EXPIRED));
    }
    if u.ci {
        let horizon = u.event_ms.checked_add(EXPIRING_MS).ok_or(Error::Limit {
            what: "grant window",
            max: i64::MAX as u64,
        })?;
        if horizon >= grant.expires_ms {
            return Ok(Decision::Rejected(GRANT_EXPIRING));
        }
    }
    let caps = limits_five(grant);
    let over: Vec<&'static str> = (0..5).filter(|&i| used[i] > caps[i]).map(|i| EXCEEDED[i]).collect();
    Ok(if over.is_empty() { Decision::Allowed } else { Decision::Exceeded(over) })
}

impl Decision {
    /// The codes, in report order.
    #[must_use]
    pub fn codes(&self) -> Vec<&'static str> {
        match self {
            Decision::NotCited | Decision::Allowed => Vec::new(),
            Decision::Rejected(c) => vec![c],
            Decision::Exceeded(cs) => cs.clone(),
        }
    }

    /// The reason instances, object `["_grants", Null, 64 hex grant id]`,
    /// one per code.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when an object does not fit the closed
    /// table (not reached for these codes).
    pub fn reasons(&self, grant_id: &Hash) -> Result<Vec<ReasonInstance>> {
        let id = grant_id.to_hex();
        self.codes()
            .into_iter()
            .map(|c| ReasonInstance::new(c, Some(GRANTS_TABLE), None, Some(&id)))
            .collect()
    }

    /// The pending issues J1 opens when this decision is replayed on main
    /// (`session` is the nominal session id): one `GrantExceeded` per
    /// exceeded dimension, or one `GuardRejected` for any other rejection
    /// (the same event never gets both). Nothing for `NotCited` and
    /// `Allowed`.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Invalid`] when a reason key does not encode.
    pub fn pending(&self, grant_id: &Hash, session: &Hash) -> Result<Vec<Pending>> {
        match self {
            Decision::NotCited | Decision::Allowed => Ok(Vec::new()),
            Decision::Rejected(_) => self
                .reasons(grant_id)?
                .iter()
                .map(|r| {
                    Ok(Pending::GuardRejected {
                        session: *session,
                        reason_key: r.key()?,
                    })
                })
                .collect(),
            Decision::Exceeded(cs) => Ok(cs
                .iter()
                .filter_map(|c| EXCEEDED.iter().position(|e| e == c))
                .map(|i| Pending::GrantExceeded {
                    grant: *grant_id,
                    session: *session,
                    dimension: DIMENSIONS[i],
                })
                .collect()),
        }
    }
}

/// Pending kinds 17, 18, and 20 with their object parts. The
/// leaves are J1's; this is only the classification and the part bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pending {
    /// 17 `GuardUnconfirmed`: an event that needed a confirmation and has
    /// none that passes (the confirmation path opens it, never a grant).
    Unconfirmed {
        /// Session id.
        session: Hash,
        /// That step's `change_digest`.
        change_digest: Hash,
    },
    /// 18 `GrantExceeded`: one per exceeded dimension.
    GrantExceeded {
        /// `grant_id`.
        grant: Hash,
        /// Session id.
        session: Hash,
        /// One of [`DIMENSIONS`].
        dimension: &'static str,
    },
    /// 20 `GuardRejected`: a rejection no confirmation lifts, here a grant
    /// problem other than quota.
    GuardRejected {
        /// Session id.
        session: Hash,
        /// Reason key of the rejection.
        reason_key: Hash,
    },
}

impl Pending {
    /// The pending kind number.
    #[must_use]
    pub fn kind(&self) -> u8 {
        match self {
            Pending::Unconfirmed { .. } => 17,
            Pending::GrantExceeded { .. } => 18,
            Pending::GuardRejected { .. } => 20,
        }
    }

    /// The object parts: 17 `[session[32], change_digest[32]]`, 18
    /// `[grant_id[32], session[32], dimension]`, 20 `[session[32], reason
    /// key[32]]`.
    #[must_use]
    pub fn parts(&self) -> Vec<Vec<u8>> {
        match self {
            Pending::Unconfirmed { session, change_digest } => vec![session.0.to_vec(), change_digest.0.to_vec()],
            Pending::GrantExceeded {
                grant,
                session,
                dimension,
            } => vec![grant.0.to_vec(), session.0.to_vec(), dimension.as_bytes().to_vec()],
            Pending::GuardRejected { session, reason_key } => vec![session.0.to_vec(), reason_key.0.to_vec()],
        }
    }
}
