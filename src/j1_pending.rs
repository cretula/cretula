// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Pending kinds 16–22, grant usage that only rises, and the formal
//! publish-ticket gate.
//!
//! [`crate::replay`] opens and closes 16 to 21 through [`Case`] and
//! [`Ledger::relieve`]: it passes the re-judgment (remaining impact,
//! the rules in force, a standing void, retract, or carry) and this module
//! decides open, close, and recurrence. It also checks the preconditions
//! of a formal publish.
//!
//! The only formal ticket is [`crate::replay::PublishTicket`]. Only
//! `replay::check_publish` builds one. This module does not.
//! [`formal_preconditions`] checks the four bindings (trusted genesis,
//! first-parent cursor, formal policy, grade key) and an empty blocking
//! set, and returns `()`. `PublishTicket` carries that check and the
//! object id, the genesis anchor, the policy, `replay_id`, and `view_id`.
//!
//! `unique` instance keys follow [`crate::guard::unique_instance_key`]
//! (the table and the smallest id). The older value-hash is not used.
//! The object part is still the 32-byte key.

use std::collections::{BTreeMap, BTreeSet};

use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{
    HoldWhy, OpenHold, PurgeAction, PurgeStep, RetractFact, TargetEffect, TargetState, TrustView, purge_step,
};
use crate::guard::grant::DIMENSIONS;
use crate::hash::sha256::Sha256;
use crate::j1_state::{GrantUsage, ObjectCode};
use crate::replay::{self, DOMAIN_PENDING};
use crate::varint;

/// `Invariant`.
pub const INVARIANT: u8 = 16;
/// `GuardUnconfirmed`.
pub const GUARD_UNCONFIRMED: u8 = 17;
/// `GrantExceeded`.
pub const GRANT_EXCEEDED: u8 = 18;
/// `BadSignature`.
pub const BAD_SIGNATURE: u8 = 19;
/// `GuardRejected`.
pub const GUARD_REJECTED: u8 = 20;
/// `TrustBroken`.
pub const TRUST_BROKEN: u8 = 21;

/// `MarkerDiverged`.
pub const MARKER_DIVERGED: u8 = 22;

/// The single object part of `TrustBroken`.
pub const ANCHOR_PART: &[u8] = b"anchor";

const RULE_ID_MAX: usize = 128;

fn invalid(what: &str) -> Error {
    Error::invalid(what)
}

fn sha(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Hash(h.finalize())
}

fn put_len(out: &mut Vec<u8>, n: usize) {
    varint::encode_u64(n as u64, out);
}

fn rule_id_ok(s: &str) -> bool {
    let detector = s.len() > 1 && s.starts_with('a') && s.bytes().skip(1).all(|b| b.is_ascii_digit());
    !s.is_empty() && s.len() <= RULE_ID_MAX && !s.contains('\0') && !detector
}

/// Pending kind 16–21.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// 16. One instance, found again by its object while open.
    Invariant,
    /// 17. One event. Not found again by its object.
    GuardUnconfirmed,
    /// 18. One event, one dimension. Not found again by its object.
    GrantExceeded,
    /// 19. One object, found again while open.
    BadSignature,
    /// 20. One event, one reason. Not found again by its object.
    GuardRejected,
    /// 21. The anchor. One open entry.
    TrustBroken,
    /// 22. One `_reverts` key off its effective leaf; found
    ///     again while open, closed only when the two agree.
    MarkerDiverged,
}

impl Kind {
    /// Every kind, by code.
    pub const ALL: [Kind; 7] = [
        Self::Invariant,
        Self::GuardUnconfirmed,
        Self::GrantExceeded,
        Self::BadSignature,
        Self::GuardRejected,
        Self::TrustBroken,
        Self::MarkerDiverged,
    ];

    /// Code byte.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Invariant => INVARIANT,
            Self::GuardUnconfirmed => GUARD_UNCONFIRMED,
            Self::GrantExceeded => GRANT_EXCEEDED,
            Self::BadSignature => BAD_SIGNATURE,
            Self::GuardRejected => GUARD_REJECTED,
            Self::TrustBroken => TRUST_BROKEN,
            Self::MarkerDiverged => MARKER_DIVERGED,
        }
    }

    /// The kind of a code byte.
    #[must_use]
    pub fn from_code(c: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == c)
    }

    /// Stable name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Invariant => "Invariant",
            Self::GuardUnconfirmed => "GuardUnconfirmed",
            Self::GrantExceeded => "GrantExceeded",
            Self::BadSignature => "BadSignature",
            Self::GuardRejected => "GuardRejected",
            Self::TrustBroken => "TrustBroken",
            Self::MarkerDiverged => "MarkerDiverged",
        }
    }

    /// Whether an open entry blocks a formal ticket. Every kind here does.
    #[must_use]
    pub fn blocks(self) -> bool {
        matches!(
            self,
            Self::Invariant
                | Self::GuardUnconfirmed
                | Self::GrantExceeded
                | Self::BadSignature
                | Self::GuardRejected
                | Self::TrustBroken
                | Self::MarkerDiverged
        )
    }

    /// Found again by object while open.
    #[must_use]
    pub fn persistent(self) -> bool {
        matches!(self, Self::Invariant | Self::BadSignature | Self::TrustBroken | Self::MarkerDiverged)
    }
}

/// Quota dimension of a `GrantExceeded` part. Names are [`DIMENSIONS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dimension {
    /// `insert`.
    Insert,
    /// `modify`.
    Modify,
    /// `delete`.
    Delete,
    /// `level`.
    Level,
    /// `loss`.
    Loss,
}

impl Dimension {
    /// Every dimension, in [`DIMENSIONS`] order.
    pub const ALL: [Dimension; 5] = [Self::Insert, Self::Modify, Self::Delete, Self::Level, Self::Loss];

    /// The part bytes: `insert`, `modify`, `delete`, `level`, `loss`.
    #[must_use]
    pub fn name(self) -> &'static str {
        DIMENSIONS[self as usize]
    }

    /// The dimension of an exact name.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.name() == s)
    }
}

/// Object parts of one pending entry. The bytes are what enter `pending_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    /// 16: rule id, instance key.
    Invariant {
        /// Rule id, UTF-8, 1 to 128 bytes, no NUL, not a detector id.
        rule_id: String,
        /// Instance key, 32 bytes.
        instance: Hash,
    },
    /// 17: session, that step's `change_digest`.
    GuardUnconfirmed {
        /// Session id.
        session: Hash,
        /// `change_digest` of the step that opened it.
        change_digest: Hash,
    },
    /// 18: grant, session, dimension name.
    GrantExceeded {
        /// `grant_id`.
        grant: Hash,
        /// Session id.
        session: Hash,
        /// One of the five quota names.
        dimension: Dimension,
    },
    /// 19: object code byte, object id.
    BadSignature {
        /// Claim, grant, adopt, revert, or seal.
        code: ObjectCode,
        /// That object's id.
        id: Hash,
    },
    /// 20: session, reason key.
    GuardRejected {
        /// Session id.
        session: Hash,
        /// Reason key.
        reason_key: Hash,
    },
    /// 21: the part `anchor`.
    TrustBroken,
    /// 22: table, record id.
    MarkerDiverged {
        /// Table: `_reverts`.
        table: String,
        /// Record id.
        id: String,
    },
}

impl Object {
    /// Kind of these parts.
    #[must_use]
    pub fn kind(&self) -> Kind {
        match self {
            Self::Invariant { .. } => Kind::Invariant,
            Self::GuardUnconfirmed { .. } => Kind::GuardUnconfirmed,
            Self::GrantExceeded { .. } => Kind::GrantExceeded,
            Self::BadSignature { .. } => Kind::BadSignature,
            Self::GuardRejected { .. } => Kind::GuardRejected,
            Self::TrustBroken => Kind::TrustBroken,
            Self::MarkerDiverged { .. } => Kind::MarkerDiverged,
        }
    }

    /// 16 from a rule id and an instance key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the rule id is empty, longer than 128, has a
    /// NUL, or is a detector id (`a` and digits).
    pub fn invariant(rule_id: &str, instance: Hash) -> Result<Self> {
        if !rule_id_ok(rule_id) {
            return Err(invalid("invariant rule id is empty, too long, has NUL, or is a detector id"));
        }
        Ok(Self::Invariant {
            rule_id: rule_id.to_owned(),
            instance,
        })
    }

    /// 16 from [`crate::guard::unique_instance_key`] (table, smallest id).
    ///
    /// # Errors
    ///
    /// As [`Object::invariant`] and [`crate::guard::unique_instance_key`].
    pub fn invariant_unique(rule_id: &str, table: &str, min_id: &str) -> Result<Self> {
        Self::invariant(rule_id, crate::guard::unique_instance_key(table, min_id)?)
    }

    /// Canonical parts, in order.
    #[must_use]
    pub fn parts(&self) -> Vec<Vec<u8>> {
        match self {
            Self::Invariant { rule_id, instance } => vec![rule_id.as_bytes().to_vec(), instance.0.to_vec()],
            Self::GuardUnconfirmed { session, change_digest } => {
                vec![session.0.to_vec(), change_digest.0.to_vec()]
            }
            Self::GrantExceeded { grant, session, dimension } => {
                vec![grant.0.to_vec(), session.0.to_vec(), dimension.name().as_bytes().to_vec()]
            }
            Self::BadSignature { code, id } => vec![vec![code.code()], id.0.to_vec()],
            Self::GuardRejected { session, reason_key } => vec![session.0.to_vec(), reason_key.0.to_vec()],
            Self::TrustBroken => vec![ANCHOR_PART.to_vec()],
            Self::MarkerDiverged { table, id } => vec![table.as_bytes().to_vec(), id.as_bytes().to_vec()],
        }
    }

    /// Decodes parts for `kind`. One shape per kind.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other length or content.
    pub fn parse(kind: Kind, parts: &[Vec<u8>]) -> Result<Self> {
        let hash = |b: &[u8]| -> Result<Hash> {
            let a: [u8; 32] = b.try_into().map_err(|_| invalid("pending part is not 32 bytes"))?;
            Ok(Hash(a))
        };
        let obj = match kind {
            Kind::Invariant => {
                let (rule, key) = two(parts)?;
                let rule_id = std::str::from_utf8(rule).map_err(|_| invalid("invariant rule id is not utf-8"))?;
                Self::invariant(rule_id, hash(key)?)?
            }
            Kind::GuardUnconfirmed => {
                let (session, change) = two(parts)?;
                Self::GuardUnconfirmed {
                    session: hash(session)?,
                    change_digest: hash(change)?,
                }
            }
            Kind::GrantExceeded => {
                let (grant, session, name) = three(parts)?;
                let name = std::str::from_utf8(name).map_err(|_| invalid("grant dimension is not utf-8"))?;
                let dimension = Dimension::from_name(name).ok_or_else(|| invalid("grant dimension is not one of the five"))?;
                Self::GrantExceeded {
                    grant: hash(grant)?,
                    session: hash(session)?,
                    dimension,
                }
            }
            Kind::BadSignature => {
                let (code, id) = two(parts)?;
                if code.len() != 1 {
                    return Err(invalid("bad-signature object code is one byte"));
                }
                let code = ObjectCode::from_code(code[0]).ok_or_else(|| invalid("bad-signature object code is not 1 to 5"))?;
                Self::BadSignature { code, id: hash(id)? }
            }
            Kind::GuardRejected => {
                let (session, reason) = two(parts)?;
                Self::GuardRejected {
                    session: hash(session)?,
                    reason_key: hash(reason)?,
                }
            }
            Kind::TrustBroken => {
                if parts != [ANCHOR_PART.to_vec()] {
                    return Err(invalid("trust-broken object is the part anchor"));
                }
                Self::TrustBroken
            }
            Kind::MarkerDiverged => {
                let (table, id) = two(parts)?;
                let text = |b: &[u8]| -> Result<String> {
                    let s = std::str::from_utf8(b).map_err(|_| invalid("diverged marker key is not utf-8"))?;
                    if s.is_empty() || s.contains('\0') {
                        return Err(invalid("diverged marker key part is empty or has NUL"));
                    }
                    Ok(s.to_owned())
                };
                Self::MarkerDiverged { table: text(table)?, id: text(id)? }
            }
        };
        if obj.parts() != parts {
            return Err(invalid("pending parts are not canonical"));
        }
        Ok(obj)
    }
}

fn two(parts: &[Vec<u8>]) -> Result<(&[u8], &[u8])> {
    match parts {
        [a, b] => Ok((a.as_slice(), b.as_slice())),
        _ => Err(invalid("pending object has the wrong number of parts")),
    }
}

fn three(parts: &[Vec<u8>]) -> Result<(&[u8], &[u8], &[u8])> {
    match parts {
        [a, b, c] => Ok((a.as_slice(), b.as_slice(), c.as_slice())),
        _ => Err(invalid("pending object has the wrong number of parts")),
    }
}

fn object_bytes(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut obj = Vec::new();
    put_len(&mut obj, parts.len());
    for p in parts {
        put_len(&mut obj, p.len());
        obj.extend_from_slice(p);
    }
    obj
}

/// `pending_id`, the same bytes as [`crate::replay::Pending::id`].
#[must_use]
pub fn pending_id(kind: u8, first_ms: i64, origin_ms: i64, parts: &[Vec<u8>]) -> Hash {
    let obj = object_bytes(parts);
    let mut len = Vec::new();
    put_len(&mut len, obj.len());
    let first = first_ms.to_be_bytes();
    if origin_ms == first_ms {
        sha(&[DOMAIN_PENDING, &[kind], &first, &len, &obj])
    } else {
        let origin = origin_ms.to_be_bytes();
        sha(&[DOMAIN_PENDING, &[kind], &first, &len, &obj, &origin])
    }
}

/// One open or closed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// Kind.
    pub kind: Kind,
    /// Engine time of the commit that opened this id.
    pub first_ms: i64,
    /// Engine time of the original event. A recurrence keeps this.
    pub origin_ms: i64,
    /// Object parts.
    pub object: Object,
}

impl Case {
    /// An entry. `origin_ms` is `first_ms` for a first opening.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a time is below 1, `origin_ms` is after
    /// `first_ms`, or the object is another kind.
    pub fn new(kind: Kind, first_ms: i64, origin_ms: i64, object: Object) -> Result<Self> {
        if first_ms < 1 || origin_ms < 1 || origin_ms > first_ms {
            return Err(invalid("pending time is below 1 or origin is after it opened"));
        }
        if object.kind() != kind {
            return Err(invalid("pending object does not match its kind"));
        }
        Ok(Self {
            kind,
            first_ms,
            origin_ms,
            object,
        })
    }

    /// `pending_id`.
    #[must_use]
    pub fn id(&self) -> Hash {
        pending_id(self.kind.code(), self.first_ms, self.origin_ms, &self.object.parts())
    }
}

/// What would close a `GrantExceeded`. Only [`GrantRelief::ImpactEmpty`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantRelief {
    /// The event's remaining impact is empty.
    ImpactEmpty,
    /// A later signature on the same event.
    Resigned,
    /// A new or larger grant signed afterwards.
    ReplacedGrant,
    /// The grant row was masked or deleted.
    GrantMasked,
    /// One `_reverts` row, and the written values are still there.
    OneRevert,
}

/// Whether `relief` closes 18. A signature, a new grant, or one `_reverts`
/// row does not. Usage is not refunded either way.
#[must_use]
pub fn grant_exceeded_clears(relief: GrantRelief) -> bool {
    matches!(relief, GrantRelief::ImpactEmpty)
}

/// A later-step fact that may close an open entry. Same-step facts do not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relief {
    /// 16. The instance holds under the rules that are effective now.
    Invariant {
        /// Holds under the effective rules.
        holds_under_effective: bool,
    },
    /// 17: a confirmation that first appears on this later step, or remaining impact re-judged as allow.
    Unconfirmed {
        /// Such a confirmation is present.
        later_confirmation: bool,
        /// Re-judged `allow`.
        rejudged_allow: bool,
    },
    /// 18.
    Grant(GrantRelief),
    /// 19. An effective retract, an owner `void` that counts, or a Carry.
    BadSignature {
        /// Actor or owner retract, effective.
        retract: bool,
        /// Owner `void` that counts on first appearance.
        owner_void: bool,
        /// Owner Carry of a claim or grant whose key was once listed.
        carry: bool,
    },
    /// 20: no longer reject under the effective policy; a confirmation if the new judgment needs one.
    Rejected {
        /// Still `reject`.
        still_reject: bool,
        /// The new judgment needs a confirmation.
        needs_confirm: bool,
        /// That confirmation is valid.
        confirmed: bool,
    },
    /// 21. The anchor file verifies and extends the effective chain.
    Trust {
        /// The file verifies as a whole.
        verifies: bool,
        /// It extends the effective chain.
        extends: bool,
    },
    /// 22. The raw version of the key is the effective leaf again;
    ///     nothing else closes it (no confirmation, judgement again, impact
    ///     gone, adoption, or revert).
    Marker {
        /// Raw and effective agree.
        same: bool,
    },
}

fn relief_kind(relief: &Relief) -> Kind {
    match relief {
        Relief::Invariant { .. } => Kind::Invariant,
        Relief::Unconfirmed { .. } => Kind::GuardUnconfirmed,
        Relief::Grant(_) => Kind::GrantExceeded,
        Relief::BadSignature { .. } => Kind::BadSignature,
        Relief::Rejected { .. } => Kind::GuardRejected,
        Relief::Trust { .. } => Kind::TrustBroken,
        Relief::Marker { .. } => Kind::MarkerDiverged,
    }
}

fn clears(relief: &Relief) -> bool {
    match *relief {
        Relief::Invariant { holds_under_effective } => holds_under_effective,
        Relief::Unconfirmed {
            later_confirmation,
            rejudged_allow,
        } => later_confirmation || rejudged_allow,
        Relief::Grant(g) => grant_exceeded_clears(g),
        Relief::BadSignature { retract, owner_void, carry } => retract || owner_void || carry,
        Relief::Rejected {
            still_reject,
            needs_confirm,
            confirmed,
        } => !still_reject && (!needs_confirm || confirmed),
        Relief::Trust { verifies, extends } => verifies && extends,
        Relief::Marker { same } => same,
    }
}

/// Amounts added to a grant. Nothing here subtracts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charge {
    /// Inserts this event.
    pub insert: u64,
    /// Modifications this event.
    pub modify: u64,
    /// Deletions this event.
    pub delete: u64,
    /// Level touched by this event. The account keeps the max.
    pub level: u8,
    /// Loss weight this event.
    pub loss: u64,
}

#[derive(Clone, Debug)]
struct Closed {
    case: Case,
    at: i64,
    revivable: bool,
}

/// A control-row version that is not effective yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRow {
    /// The offered version.
    pub version: Hash,
    /// The step that offered it.
    pub arrived_ms: i64,
    /// Blocking ids that point at this candidate. Kinds 16–21 all count.
    /// The version stays held while any of them is open.
    pub blocking: BTreeSet<Hash>,
    /// Reason key of the `GuardUnconfirmed` opened for an unaccepted offer.
    pub reason_key: Option<Hash>,
}

#[derive(Clone, Debug)]
struct LiveRow {
    version: Hash,
    accepted_ms: i64,
}

/// Open and closed entries, grant usage, and control versions.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    open: BTreeMap<Hash, Case>,
    by_object: BTreeMap<(u8, Vec<Vec<u8>>), Hash>,
    closed: BTreeMap<Hash, Closed>,
    usage: BTreeMap<Hash, GrantUsage>,
    /// Grants a `GrantExceeded` has named. Closing the entry does not clear this.
    voided: BTreeSet<Hash>,
    held: BTreeMap<(String, String), HeldRow>,
    /// Effective versions, oldest first. A later step sees the newest one
    /// accepted strictly before it, so the step that accepts a replacement
    /// still reads the previous version.
    effective: BTreeMap<(String, String), Vec<LiveRow>>,
}

impl Ledger {
    /// Empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens `case`, or returns the id already open for a persistent object.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when this id is already closed.
    pub fn open(&mut self, case: Case) -> Result<Hash> {
        if case.kind.persistent()
            && let Some(id) = self.by_object.get(&(case.kind.code(), case.object.parts()))
        {
            return Ok(*id);
        }
        let id = case.id();
        if self.closed.contains_key(&id) {
            return Err(invalid("this pending id is already closed"));
        }
        if self.open.contains_key(&id) {
            return Ok(id);
        }
        if case.kind == Kind::GrantExceeded
            && let Object::GrantExceeded { grant, .. } = &case.object
        {
            self.voided.insert(*grant);
        }
        if case.kind.persistent() {
            self.by_object.insert((case.kind.code(), case.object.parts()), id);
        }
        self.open.insert(id, case);
        Ok(id)
    }

    /// Whether `id` is open.
    #[must_use]
    pub fn is_open(&self, id: &Hash) -> bool {
        self.open.contains_key(id)
    }

    /// The open entry.
    #[must_use]
    pub fn get(&self, id: &Hash) -> Option<&Case> {
        self.open.get(id)
    }

    /// Ids of open entries. Kinds 16–21 all block. This is the set, not its length.
    #[must_use]
    pub fn blocking(&self) -> BTreeSet<Hash> {
        self.open.iter().filter(|(_, c)| c.kind.blocks()).map(|(id, _)| *id).collect()
    }

    /// Closes `id` when `relief` matches its kind, `now` is a later step,
    /// and [`clears`] is true. A same-step relief leaves it open.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `id` is not open, `now` is below 1, or
    /// `relief` is for another kind.
    pub fn relieve(&mut self, id: Hash, relief: &Relief, now: i64) -> Result<bool> {
        if now < 1 {
            return Err(invalid("pending close time is below 1"));
        }
        let Some(case) = self.open.get(&id) else {
            return Err(invalid("pending id is not open"));
        };
        if relief_kind(relief) != case.kind {
            return Err(invalid("pending relief is for another kind"));
        }
        if now <= case.first_ms || !clears(relief) {
            return Ok(false);
        }
        let case = self.open.remove(&id).expect("open");
        if case.kind.persistent() {
            self.by_object.remove(&(case.kind.code(), case.object.parts()));
        }
        self.closed.insert(
            id,
            Closed {
                case,
                at: now,
                revivable: true,
            },
        );
        Ok(true)
    }

    /// The basis of a close went away. The old id stays closed. The same
    /// event opens under a new id that keeps `origin_ms`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `id` is not a revivable close, or `now` is
    /// not after that close.
    pub fn recur(&mut self, id: Hash, now: i64) -> Result<Hash> {
        let Some(old) = self.closed.get(&id) else {
            return Err(invalid("pending id is not a closed entry"));
        };
        if !old.revivable || now <= old.at {
            return Err(invalid("pending entry does not recur"));
        }
        let again = Case::new(old.case.kind, now, old.case.origin_ms, old.case.object.clone())?;
        self.closed.get_mut(&id).expect("closed").revivable = false;
        self.open(again)
    }

    /// Adds `charge` onto `grant`. Counts only rise; level keeps the max.
    /// A change that is later undone is still counted.
    #[must_use]
    pub fn charge(&mut self, grant: Hash, charge: Charge) -> GrantUsage {
        let u = self.usage.entry(grant).or_default();
        u.insert = u.insert.saturating_add(charge.insert);
        u.modify = u.modify.saturating_add(charge.modify);
        u.delete = u.delete.saturating_add(charge.delete);
        u.level = u.level.max(charge.level);
        u.loss = u.loss.saturating_add(charge.loss);
        *u
    }

    /// Usage so far. Missing grants are zero.
    #[must_use]
    pub fn usage(&self, grant: &Hash) -> GrantUsage {
        self.usage.get(grant).copied().unwrap_or_default()
    }

    /// Replaces the stored usage only when no field falls
    /// ([`GrantUsage::may_replace`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a field would fall.
    pub fn set_usage(&mut self, grant: Hash, next: GrantUsage) -> Result<()> {
        let old = self.usage(&grant);
        if !GrantUsage::may_replace(&old, &next) {
            return Err(invalid("grant usage only rises"));
        }
        self.usage.insert(grant, next);
        Ok(())
    }

    /// Whether a `GrantExceeded` has named `grant`. Stays set after the entry closes.
    #[must_use]
    pub fn grant_voided(&self, grant: &Hash) -> bool {
        self.voided.contains(grant)
    }

    /// Offers a control-row version at `now`. It does not authorize `now`.
    /// Without `accepted`, a `GuardUnconfirmed` (`a10-unverified`) is bound
    /// to the candidate. Any other open blocker bound with
    /// [`Ledger::bind_blocking`] holds it too. It takes effect at
    /// [`Ledger::finish_step`] only when every bound id is closed and the
    /// source row is still this version.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a table outside the control list, a bad id, a
    /// zero version, or a time below 1.
    #[allow(clippy::too_many_arguments)]
    pub fn offer_control(
        &mut self,
        table: &str,
        id: &str,
        version: Hash,
        session: Hash,
        change_digest: Hash,
        accepted: bool,
        now: i64,
    ) -> Result<Option<Hash>> {
        if !crate::guard::CONTROL_TABLES.contains(&table) {
            return Err(invalid("control table is not in the closed list"));
        }
        if id.is_empty() || id.len() > 512 || id.contains('\0') || now < 1 || version == Hash::ZERO {
            return Err(invalid("control offer is missing a version, a time, or a usable id"));
        }
        let key = (table.to_owned(), id.to_owned());
        // Offering the version already held again keeps every blocker bound
        // to it (and its first arrival): a resubmission never releases it.
        let (mut blocking, arrived_ms, mut reason_key) = match self.held.get(&key) {
            Some(row) if row.version == version => (row.blocking.clone(), row.arrived_ms, row.reason_key),
            _ => (BTreeSet::new(), now, None),
        };
        let mut opened = None;
        if !accepted {
            let object = Object::GuardUnconfirmed { session, change_digest };
            let case = Case::new(Kind::GuardUnconfirmed, now, now, object)?;
            let pending = self.open(case)?;
            let reason = crate::guard::ReasonInstance::new("a10-unverified", Some(table), None, Some(id))?;
            blocking.insert(pending);
            reason_key = Some(reason.key()?);
            opened = Some(pending);
        }
        self.held.insert(
            key,
            HeldRow {
                version,
                arrived_ms,
                blocking,
                reason_key,
            },
        );
        Ok(opened)
    }

    /// Binds an open blocking id to the held candidate `(table, id)`.
    /// Closing one bound id does not release the others.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when that row is not held, or `pending` is not open.
    pub fn bind_blocking(&mut self, table: &str, id: &str, pending: Hash) -> Result<()> {
        let Some(row) = self.held.get_mut(&(table.to_owned(), id.to_owned())) else {
            return Err(invalid("control row is not held"));
        };
        if !self.open.contains_key(&pending) {
            return Err(invalid("blocking id is not open"));
        }
        row.blocking.insert(pending);
        Ok(())
    }

    /// The held version, if it is not effective yet.
    #[must_use]
    pub fn held_control(&self, table: &str, id: &str) -> Option<&HeldRow> {
        self.held.get(&(table.to_owned(), id.to_owned()))
    }

    /// Ends `now`. A held version becomes the one later steps may use when
    /// every blocking id bound to it is closed and `raw` still names that
    /// version for the same table and id. One closed `GuardUnconfirmed`
    /// does not release an open `GuardRejected`. A source row that has
    /// moved off the candidate leaves the previous effective version in
    /// place. The new version does not authorize `now`.
    pub fn finish_step(&mut self, now: i64, raw: &[(&str, &str, Hash)]) {
        let keys: Vec<(String, String)> = self.held.keys().cloned().collect();
        for key in keys {
            let Some(held) = self.held.get(&key) else { continue };
            let still_blocked = held.blocking.iter().any(|id| self.open.contains_key(id));
            if still_blocked {
                continue;
            }
            let raw_is_candidate = raw.iter().any(|(table, id, version)| *table == key.0 && *id == key.1 && *version == held.version);
            if !raw_is_candidate {
                continue;
            }
            let held = self.held.remove(&key).expect("held");
            self.effective.entry(key).or_default().push(LiveRow {
                version: held.version,
                accepted_ms: now,
            });
        }
    }

    /// Version in force at the start of `step_ms`: the newest one accepted
    /// at an earlier step. The step that accepts a replacement still sees
    /// the previous version.
    #[must_use]
    pub fn in_force(&self, table: &str, id: &str, step_ms: i64) -> Option<Hash> {
        self.effective.get(&(table.to_owned(), id.to_owned())).and_then(|rows| {
            rows.iter()
                .filter(|row| row.accepted_ms < step_ms)
                .max_by_key(|row| row.accepted_ms)
                .map(|row| row.version)
        })
    }
}

/// CI passes when every blocking id still open was already open.
/// Equal counts with a different id do not pass.
#[must_use]
pub fn no_new_blocking(before: &BTreeSet<Hash>, after: &BTreeSet<Hash>) -> bool {
    after.iter().all(|id| before.contains(id))
}

/// How a replay policy stands for a formal ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyClass {
    /// No policy id.
    Empty,
    /// [`replay::default_policy`]: structural checks, no formal policy.
    Trial,
    /// Some other policy id. The check still requires the fixed id.
    Formal,
}

/// Class of `policy`. Zero is empty. [`replay::default_policy`] is trial.
#[must_use]
pub fn policy_class(policy: &Hash) -> PolicyClass {
    if *policy == Hash::ZERO {
        PolicyClass::Empty
    } else if *policy == replay::default_policy() {
        PolicyClass::Trial
    } else {
        PolicyClass::Formal
    }
}

/// Why [`formal_preconditions`] refuses. Not a ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketRefuse {
    /// Trusted genesis and the replay's genesis differ, or either is zero.
    Genesis,
    /// The cursor is not the target OID on the first-parent chain.
    Cursor,
    /// Empty, trial, or not the fixed formal policy.
    Policy,
    /// Grade key is zero or is not the fixed key.
    GradeKey,
    /// The blocking set is not empty.
    Blocking,
}

/// Inputs to [`formal_preconditions`]. Not a ticket and not signable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketInput {
    /// Genesis the trusted chain starts from.
    pub trusted_genesis: Hash,
    /// Genesis the replay bound.
    pub replay_genesis: Hash,
    /// First-parent cursor, 20 or 32 bytes.
    pub cursor: Vec<u8>,
    /// OID asked for.
    pub target: Vec<u8>,
    /// `target` is on the first-parent chain.
    pub on_first_parent: bool,
    /// Policy the replay ran.
    pub policy: Hash,
    /// Formal policy this publish may carry.
    pub formal_policy: Hash,
    /// Grade key just recomputed.
    pub grade_key: Hash,
    /// Grade key the ticket must carry.
    pub fixed_grade_key: Hash,
    /// Open blocking ids. `TimeClamped` is not included.
    pub blocking: BTreeSet<Hash>,
}

fn oid_ok(b: &[u8]) -> bool {
    b.len() == 20 || b.len() == 32
}

/// Formal-publish precondition check. Returns [`Ok`] `(())` or the first
/// refusal. Does not build [`crate::replay::PublishTicket`] or any other
/// value a pack signer could carry. The blocking check is emptiness of the
/// id set.
pub fn formal_preconditions(input: &TicketInput) -> std::result::Result<(), TicketRefuse> {
    if input.trusted_genesis != input.replay_genesis || input.trusted_genesis == Hash::ZERO {
        return Err(TicketRefuse::Genesis);
    }
    if !input.on_first_parent || input.cursor != input.target || !oid_ok(&input.cursor) {
        return Err(TicketRefuse::Cursor);
    }
    if policy_class(&input.policy) != PolicyClass::Formal || input.policy != input.formal_policy {
        return Err(TicketRefuse::Policy);
    }
    if input.grade_key == Hash::ZERO || input.grade_key != input.fixed_grade_key {
        return Err(TicketRefuse::GradeKey);
    }
    if !input.blocking.is_empty() {
        return Err(TicketRefuse::Blocking);
    }
    Ok(())
}

/// Whether a `PurgeHeld` action closes the hold. Release closes. An
/// authorized mask closes only when every target is `already-masked` or
/// `mask`. `unauthorized` and `signer-revoked` stay open.
#[must_use]
pub fn purge_closes(action: &PurgeAction) -> bool {
    match action {
        PurgeAction::Release { .. } => true,
        PurgeAction::Hold(HoldWhy::Unauthorized | HoldWhy::SignerRevoked) => false,
        PurgeAction::Mask(effects) => {
            effects.iter().all(|(_, e)| matches!(e, TargetEffect::AlreadyMasked | TargetEffect::Mask))
        }
    }
}

/// Claim ids whose `PurgeHeld` hold has closed. A closed id is not opened again.
#[derive(Clone, Debug, Default)]
pub struct PurgeBook {
    closed: BTreeSet<Hash>,
}

impl PurgeBook {
    /// Empty book.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `claim` already closed.
    #[must_use]
    pub fn is_closed(&self, claim: &Hash) -> bool {
        self.closed.contains(claim)
    }

    /// Whether an arriving `purge` may open. A closed id may not.
    #[must_use]
    pub fn admit(&self, claim: &Hash) -> bool {
        !self.closed.contains(claim)
    }

    /// Records a close when [`purge_closes`] is true. A second call does not open it again.
    #[must_use]
    pub fn record(&mut self, claim: Hash, action: &PurgeAction) -> bool {
        if self.closed.contains(&claim) {
            return false;
        }
        if purge_closes(action) {
            self.closed.insert(claim);
            true
        } else {
            false
        }
    }

    /// Runs [`purge_step`] with this book's closed set, then records closes.
    #[allow(clippy::too_many_arguments)]
    pub fn judge(
        &mut self,
        open: &[OpenHold],
        arrived: &[OpenHold],
        retracts: &[RetractFact],
        reverted: &BTreeSet<Hash>,
        view: &TrustView,
        state_of: impl Fn(&Hash) -> TargetState,
    ) -> PurgeStep {
        let step = purge_step(open, arrived, &self.closed, retracts, reverted, view, state_of);
        for outcome in &step.outcomes {
            if outcome.closed {
                self.closed.insert(outcome.purge);
            }
        }
        step
    }
}
