// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Confirmation bodies and the twelve confirmation
//! states.
//!
//! A confirmation is an E4 `confirm` claim about `Change(change_digest)`.
//! E4 judges its structure first ([`crate::evidence::Claim::malformed`]:
//! body names in byte order, lists of at most 256, the whole claim at most
//! 4 KiB). [`ConfirmBody::read`] is the E8 shape check on a body that
//! passed E4; it fails with `confirm-shape`. The signing side
//! ([`ConfirmBody::to_entries`], [`confirm_claim`]) returns
//! [`Error::Limit`] instead of cutting anything.

use super::codes::{GroupKey, Metric, Severity};
use super::{bad, ce_bytes, hash_value, nn, str_value, strict_sort};
use crate::ce::Value;
use crate::digest::Hash;
use crate::error::{Error, Result};
use crate::evidence::{Claim, MAX_CLAIM_LEN, Subject};

/// Most `(bound key, limit)` pairs in `impact_bounds_seen`.
pub const MAX_BOUND_PAIRS: usize = 128;
/// Most reason keys in `reasons_acked`.
pub const MAX_REASONS_ACKED: usize = 256;
/// Largest `CE(body)` the signing side writes, in bytes.
pub const CONFIRM_BODY_MAX: usize = 4 << 10;
/// Body keys in byte order; `expires_ms` may be left out.
pub const CONFIRM_KEYS: [&str; 5] = [
    "expires_ms",
    "impact_bounds_seen",
    "max_severity",
    "reasons_acked",
    "report_hash_seen",
];
/// Action result when a critical event lacks an owner and maintainer pair
/// on the same `(subject, CE(body))`.
pub const CONFIRM_PAIR_MISSING: &str = "confirm-pair-missing";

/// The body of a confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfirmBody {
    /// Expiry, UTC Unix milliseconds, at least 1; `None` leaves it out.
    pub expires_ms: Option<i64>,
    /// `(bound key, limit)`; a metric not listed has limit 0.
    pub bounds: Vec<(Hash, i64)>,
    /// `low`, `high`, or `critical`.
    pub max_severity: Severity,
    /// Reason keys signed for.
    pub reasons_acked: Vec<Hash>,
    /// The report the signer saw. Never compared with the current report.
    pub report_hash_seen: Hash,
}

fn limit(what: &'static str, max: usize) -> Error {
    Error::Limit { what, max: max as u64 }
}

impl ConfirmBody {
    /// The body entries in byte order, as the signing tool writes them.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a severity that cannot be confirmed, an
    /// expiry below 1, a negative limit, or a repeated key;
    /// [`Error::Limit`] for more than 128 pairs, more than 256 reason keys,
    /// or a body over 4 KiB.
    pub fn to_entries(&self) -> Result<Vec<(String, Value)>> {
        if !self.max_severity.confirmable() {
            return Err(bad("max_severity must be low, high, or critical"));
        }
        let mut out = Vec::with_capacity(5);
        if let Some(ms) = self.expires_ms {
            if ms < 1 {
                return Err(bad("expires_ms is below 1"));
            }
            out.push(("expires_ms".to_owned(), Value::Int(ms)));
        }
        for (_, n) in &self.bounds {
            nn(*n, "bound limit")?;
        }
        if self.bounds.len() > MAX_BOUND_PAIRS {
            return Err(limit("impact_bounds_seen pairs", MAX_BOUND_PAIRS));
        }
        let bounds = strict_sort(self.bounds.clone(), |(k, _)| *k)?;
        let flat = bounds.iter().flat_map(|(k, n)| [hash_value(k), Value::Int(*n)]).collect();
        out.push(("impact_bounds_seen".to_owned(), Value::List(flat)));
        out.push(("max_severity".to_owned(), str_value(self.max_severity.code())));
        if self.reasons_acked.len() > MAX_REASONS_ACKED {
            return Err(limit("reasons_acked", MAX_REASONS_ACKED));
        }
        let acked = strict_sort(self.reasons_acked.clone(), |k| *k)?;
        out.push(("reasons_acked".to_owned(), Value::List(acked.iter().map(hash_value).collect())));
        out.push(("report_hash_seen".to_owned(), hash_value(&self.report_hash_seen)));
        if ce_bytes(&Value::Map(out.clone()))?.len() > CONFIRM_BODY_MAX {
            return Err(limit("confirm body", CONFIRM_BODY_MAX));
        }
        Ok(out)
    }

    /// The body as a map.
    ///
    /// # Errors
    ///
    /// As [`ConfirmBody::to_entries`].
    pub fn to_value(&self) -> Result<Value> {
        Ok(Value::Map(self.to_entries()?))
    }

    /// Reads a body that passed E4. `None` is `confirm-shape`: a key
    /// missing, unknown, repeated, or out of byte order; a wrong type or
    /// range; an odd `impact_bounds_seen`; bound or reason keys not
    /// strictly ascending; more than 128 pairs or 256 reason keys; a body
    /// over 4 KiB.
    #[must_use]
    pub fn read(entries: &[(String, Value)]) -> Option<ConfirmBody> {
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        if !names.iter().all(|n| CONFIRM_KEYS.contains(n))
            || !CONFIRM_KEYS[1..].iter().all(|k| names.contains(k))
            || names.windows(2).any(|w| w[0].as_bytes() >= w[1].as_bytes())
        {
            return None;
        }
        if ce_bytes(&Value::Map(entries.to_vec())).ok()?.len() > CONFIRM_BODY_MAX {
            return None;
        }
        let get = |k: &str| entries.iter().find(|(n, _)| n == k).map(|(_, v)| v);
        let expires_ms = match get("expires_ms") {
            None => None,
            Some(Value::Int(ms)) if *ms >= 1 => Some(*ms),
            Some(_) => return None,
        };
        let Some(Value::List(flat)) = get("impact_bounds_seen") else { return None };
        if flat.len() % 2 != 0 || flat.len() / 2 > MAX_BOUND_PAIRS {
            return None;
        }
        let mut bounds = Vec::with_capacity(flat.len() / 2);
        for pair in flat.chunks(2) {
            let [Value::Bytes(k), Value::Int(n)] = pair else { return None };
            if *n < 0 {
                return None;
            }
            bounds.push((Hash(k.as_slice().try_into().ok()?), *n));
        }
        if bounds.windows(2).any(|w| w[0].0 >= w[1].0) {
            return None;
        }
        let Some(Value::Str(sev)) = get("max_severity") else { return None };
        let max_severity = Severity::of_code(sev).filter(|s| s.confirmable())?;
        let Some(Value::List(keys)) = get("reasons_acked") else { return None };
        if keys.len() > MAX_REASONS_ACKED {
            return None;
        }
        let mut reasons_acked = Vec::with_capacity(keys.len());
        for k in keys {
            let Value::Bytes(k) = k else { return None };
            reasons_acked.push(Hash(k.as_slice().try_into().ok()?));
        }
        if reasons_acked.windows(2).any(|w| w[0] >= w[1]) {
            return None;
        }
        let Some(Value::Bytes(seen)) = get("report_hash_seen") else { return None };
        Some(ConfirmBody {
            expires_ms,
            bounds,
            max_severity,
            reasons_acked,
            report_hash_seen: Hash(seen.as_slice().try_into().ok()?),
        })
    }
}

/// The `confirm` claim the signing tool writes: kind `confirm`, no
/// `supersedes`.
///
/// # Errors
///
/// As [`ConfirmBody::to_entries`]; [`Error::Limit`] when `CE(claim)` is
/// over E4's 4 KiB; [`Error::Invalid`] when E4 would call the claim
/// malformed for another reason.
pub fn confirm_claim(subject: Subject, actor: &str, valid_ms: i64, session: Hash, body: &ConfirmBody) -> Result<Claim> {
    let claim = Claim {
        kind: "confirm".to_owned(),
        subject,
        actor: actor.to_owned(),
        valid_ms,
        body: body.to_entries()?,
        session,
        supersedes: None,
    };
    if claim.canonical()?.len() > MAX_CLAIM_LEN {
        return Err(limit("confirm claim", MAX_CLAIM_LEN));
    }
    if let Some(why) = claim.malformed() {
        return Err(bad(why));
    }
    Ok(claim)
}

/// State of one confirmation that passed E4, in priority order: when
/// several fail, the first is the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConfirmStatus {
    /// The body is not the E8 shape.
    Shape,
    /// The subject is not this event's `change_digest` (or claimed content id).
    Subject,
    /// The event's verdict is `reject`.
    Unconfirmable,
    /// The signer is a new session header's actor or key.
    SelfSigned,
    /// The key is only a candidate, not in the gate view.
    NewKey,
    /// The role may not claim `max_severity` or approve the event.
    Role,
    /// An automation confirmation outside `event_ms < expires_ms <= event_ms + 30 days`.
    AutomationWindow,
    /// `t >= expires_ms`.
    Expired,
    /// CI only: `t + 3,600,000 >= expires_ms`.
    Expiring,
    /// A reason of effective severity low, high, or critical is not acked.
    Reasons,
    /// The event's severity is above `max_severity`.
    Severity,
    /// An impact is above its bound.
    Bounds,
    /// The confirmation counts.
    Ok,
}

impl ConfirmStatus {
    /// The twelve failing states, in priority order.
    pub const FAILURES: [ConfirmStatus; 12] = [
        ConfirmStatus::Shape,
        ConfirmStatus::Subject,
        ConfirmStatus::Unconfirmable,
        ConfirmStatus::SelfSigned,
        ConfirmStatus::NewKey,
        ConfirmStatus::Role,
        ConfirmStatus::AutomationWindow,
        ConfirmStatus::Expired,
        ConfirmStatus::Expiring,
        ConfirmStatus::Reasons,
        ConfirmStatus::Severity,
        ConfirmStatus::Bounds,
    ];

    /// The code.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ConfirmStatus::Shape => "confirm-shape",
            ConfirmStatus::Subject => "confirm-subject",
            ConfirmStatus::Unconfirmable => "confirm-unconfirmable",
            ConfirmStatus::SelfSigned => "confirm-self",
            ConfirmStatus::NewKey => "confirm-new-key",
            ConfirmStatus::Role => "confirm-role",
            ConfirmStatus::AutomationWindow => "confirm-automation-window",
            ConfirmStatus::Expired => "confirmation-expired",
            ConfirmStatus::Expiring => "confirmation-expiring",
            ConfirmStatus::Reasons => "confirm-reasons",
            ConfirmStatus::Severity => "confirm-severity",
            ConfirmStatus::Bounds => "confirm-bounds",
            ConfirmStatus::Ok => "ok",
        }
    }

    /// The state of `code`.
    #[must_use]
    pub fn of_code(code: &str) -> Option<ConfirmStatus> {
        Self::FAILURES.into_iter().chain([ConfirmStatus::Ok]).find(|s| s.code() == code)
    }

    /// The state when every status in `failing` fails: the first in
    /// priority order, or [`ConfirmStatus::Ok`] when none does.
    #[must_use]
    pub fn first(failing: impl IntoIterator<Item = ConfirmStatus>) -> ConfirmStatus {
        failing.into_iter().min().unwrap_or(ConfirmStatus::Ok)
    }
}

/// One impact value compared with a bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Impact {
    /// The group; `None` for a global metric.
    pub group: Option<GroupKey>,
    /// The metric.
    pub metric: Metric,
    /// The value, at least 0.
    pub value: i64,
}

/// The nominal session header does not count against the
/// bounds. Takes 1 from `inserted` of `own` (normally `["_sessions",
/// []]`); drops the item when that leaves 0. Only one header is taken.
///
/// # Errors
///
/// [`Error::Invalid`] when `own` has no `inserted` item, has two, its value
/// is below 1, or any value is negative.
pub fn without_own_session_header(impacts: &[Impact], own: &GroupKey) -> Result<Vec<Impact>> {
    let mut found = false;
    let mut out = Vec::with_capacity(impacts.len());
    for i in impacts {
        nn(i.value, "impact")?;
        let mut i = i.clone();
        if i.metric == Metric::Inserted && i.group.as_ref() == Some(own) {
            if found || i.value < 1 {
                return Err(bad("own session header is not exactly one inserted item of at least 1"));
            }
            found = true;
            i.value -= 1;
            if i.value == 0 {
                continue;
            }
        }
        out.push(i);
    }
    if !found {
        return Err(bad("own session header has no inserted item"));
    }
    Ok(out)
}
