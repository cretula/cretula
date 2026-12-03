// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The nine kinds of reject no confirmation releases, the layer that really decides each, and the gate that turns reason
//! rows and the signals of other stages into a verdict.
//!
//! | # | kind | decided in | codes |
//! |---|---|---|---|
//! | 1 | hard invariant violated or unverified; `host` unverified | [`super::invariant`]; the upper-layer host hook | `inv-violated`, `inv-unverified`, `host-unverified` |
//! | 2 | A3 protected field, A4 garble in prose, A11 model residue | `guard::detect` | `a3-protected-field`, `a4-replacement-char`, `a4-mojibake`, `a11-model-residue` at raw `reject` |
//! | 3 | A1 over the reject line without a prior grant covering it | `guard::detect` (score), grant judgment (cover) | `a1-blast-radius` at raw `reject` |
//! | 4 | grant: out of scope, over quota, expired, missing, masked, mismatched, badly signed, same step | grant judgment; A12 in `guard::detect` | `grant-*`, `a12-scope-violation` at raw `reject` |
//! | 5 | structure and entry | materialization and the normal entry, replay, `guard::control`, `guard::detect` (dimension values; `append-only` for a changed or deleted `_suspends` row, decided only there) | `no-intent`, `stale`, `declaration-mismatch`, `undeclared-delete`, `replace-missing-required`, `duplicate-id`, `nonce-reissue`, `append-only`, `dimension-value`, `control-row-invalid`, `claim-future` |
//! | 6 | suspended session; frozen store | emergency state | `session-suspended`, `store-frozen`, `guard-freeze-direct` |
//! | 7 | space and visibility: `Full`, `Busy`, reading `Purged` | storage inside the writer lock | none: [`Failure`] |
//! | 8 | purge gate | purge | `purge-pending`, `purge-closes-pending`, `purge-output-hit`, `purge-active-control`, `purge-target-reintroduced` |
//! | 9 | a confirmation that does not count | confirmation judgment | none: such a confirmation is simply absent from [`Gate::confirmed`] |
//!
//! Only two rules lower a hard reject, both decided before this gate and
//! passed in as [`Exceptions`]; neither is a confirmation: a grant already
//! in the base that covers A1 (kind 3), and a revert whose semantics were
//! proven in the lock: kinds 2 and 3 become `high`, A9 stays
//! `critical`, and kind 1 uses the revert comparison
//! ([`super::invariant::revert_check`]) before its hits reach this gate.
//! Kinds 4 to 9 have no exception. A final `reject` has no override. When
//! both exceptions hold, the grant applies first: a covered A1 is gone
//! (`none`), not lowered to `high`.

use super::codes::{Severity, is_confirmable, raw_severities};
use super::report::{ReasonRow, Verdict};
use super::bad;
use crate::error::Result;

/// The nine kinds, in the order of item 4.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardClass {
    /// 1: hard invariants and the `host` check.
    Invariant,
    /// 2: A3 protected fields, A4 garble, A11 model residue.
    Content,
    /// 3: A1 over the reject line.
    BlastRadius,
    /// 4: grants.
    Grant,
    /// 5: structure and entry.
    Entry,
    /// 6: suspension and freeze.
    State,
    /// 7: space and visibility.
    Space,
    /// 8: purge.
    Purge,
    /// 9: confirmations that do not count.
    Confirmation,
}

/// Where a kind of reject is really decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// `guard::invariant`.
    Invariant,
    /// The upper-layer `host` hook.
    Host,
    /// `guard::detect`.
    Detect,
    /// `guard::control` decoding.
    Control,
    /// Grant judgment.
    Grant,
    /// Materialization and its declaration checks.
    Materialize,
    /// Replay of git steps.
    Replay,
    /// The normal write entry inside the writer lock.
    Entry,
    /// Emergency state: suspend and freeze.
    Emergency,
    /// Storage inside the writer lock.
    Storage,
    /// The purge gate.
    Purge,
    /// Confirmation judgment.
    Authorization,
}

/// Kind 7: the operation fails with a storage error, not a reason row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Failure {
    /// The store is full (every cause).
    Full,
    /// The writer lock is held.
    Busy,
    /// A version the operation needs reads as `Purged`.
    Purged,
}

impl HardClass {
    /// All nine, in order.
    pub const ALL: [HardClass; 9] = [
        HardClass::Invariant,
        HardClass::Content,
        HardClass::BlastRadius,
        HardClass::Grant,
        HardClass::Entry,
        HardClass::State,
        HardClass::Space,
        HardClass::Purge,
        HardClass::Confirmation,
    ];

    /// The number in item 4.6, 1 to 9.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            HardClass::Invariant => 1,
            HardClass::Content => 2,
            HardClass::BlastRadius => 3,
            HardClass::Grant => 4,
            HardClass::Entry => 5,
            HardClass::State => 6,
            HardClass::Space => 7,
            HardClass::Purge => 8,
            HardClass::Confirmation => 9,
        }
    }

    /// The reason codes of this kind, in table order. Kinds 7 and 9 have
    /// none.
    #[must_use]
    pub fn codes(self) -> Vec<&'static str> {
        CODES.iter().filter(|(_, c, _)| *c == self).map(|(code, _, _)| *code).collect()
    }

    /// The layers that decide this kind.
    #[must_use]
    pub fn layers(self) -> Vec<Layer> {
        let mut out: Vec<Layer> = match self {
            HardClass::Space => vec![Layer::Storage],
            HardClass::Confirmation => vec![Layer::Authorization],
            HardClass::BlastRadius => vec![Layer::Detect, Layer::Grant],
            _ => CODES.iter().filter(|(_, c, _)| *c == self).map(|(_, _, l)| *l).collect(),
        };
        out.sort();
        out.dedup();
        out
    }

    /// Whether an exception may lower this kind (kinds 1 to 3 only; see
    /// the module docs).
    #[must_use]
    pub fn has_exception(self) -> bool {
        matches!(self, HardClass::Invariant | HardClass::Content | HardClass::BlastRadius)
    }
}

/// Every code that can reject, with its kind and deciding layer: all 37
/// unconfirmable codes, and the confirmable codes whose raw severity may be
/// `reject`.
const CODES: [(&str, HardClass, Layer); 43] = [
    ("inv-violated", HardClass::Invariant, Layer::Invariant),
    ("inv-unverified", HardClass::Invariant, Layer::Invariant),
    ("host-unverified", HardClass::Invariant, Layer::Host),
    ("a3-protected-field", HardClass::Content, Layer::Detect),
    ("a4-replacement-char", HardClass::Content, Layer::Detect),
    ("a4-mojibake", HardClass::Content, Layer::Detect),
    ("a11-model-residue", HardClass::Content, Layer::Detect),
    ("a1-blast-radius", HardClass::BlastRadius, Layer::Detect),
    ("a12-scope-violation", HardClass::Grant, Layer::Detect),
    ("grant-missing", HardClass::Grant, Layer::Grant),
    ("grant-masked", HardClass::Grant, Layer::Grant),
    ("grant-mismatch", HardClass::Grant, Layer::Grant),
    ("grant-unsigned", HardClass::Grant, Layer::Grant),
    ("grant-bad-signature", HardClass::Grant, Layer::Grant),
    ("grant-role", HardClass::Grant, Layer::Grant),
    ("grant-same-step", HardClass::Grant, Layer::Grant),
    ("grant-expired", HardClass::Grant, Layer::Grant),
    ("grant-expiring", HardClass::Grant, Layer::Grant),
    ("grant-voided", HardClass::Grant, Layer::Grant),
    ("grant-exceeded-insert", HardClass::Grant, Layer::Grant),
    ("grant-exceeded-modify", HardClass::Grant, Layer::Grant),
    ("grant-exceeded-delete", HardClass::Grant, Layer::Grant),
    ("grant-exceeded-level", HardClass::Grant, Layer::Grant),
    ("grant-exceeded-loss", HardClass::Grant, Layer::Grant),
    ("no-intent", HardClass::Entry, Layer::Entry),
    ("stale", HardClass::Entry, Layer::Entry),
    ("declaration-mismatch", HardClass::Entry, Layer::Materialize),
    ("undeclared-delete", HardClass::Entry, Layer::Materialize),
    ("replace-missing-required", HardClass::Entry, Layer::Materialize),
    ("duplicate-id", HardClass::Entry, Layer::Replay),
    ("nonce-reissue", HardClass::Entry, Layer::Replay),
    ("append-only", HardClass::Entry, Layer::Detect),
    ("dimension-value", HardClass::Entry, Layer::Detect),
    ("control-row-invalid", HardClass::Entry, Layer::Control),
    ("claim-future", HardClass::Entry, Layer::Replay),
    ("session-suspended", HardClass::State, Layer::Emergency),
    ("store-frozen", HardClass::State, Layer::Emergency),
    ("guard-freeze-direct", HardClass::State, Layer::Emergency),
    ("purge-pending", HardClass::Purge, Layer::Purge),
    ("purge-closes-pending", HardClass::Purge, Layer::Purge),
    ("purge-output-hit", HardClass::Purge, Layer::Purge),
    ("purge-active-control", HardClass::Purge, Layer::Purge),
    ("purge-target-reintroduced", HardClass::Purge, Layer::Purge),
];

/// The kind of a code that can reject; `None` for any other code.
#[must_use]
pub fn hard_class(code: &str) -> Option<HardClass> {
    CODES.iter().find(|(c, _, _)| *c == code).map(|(_, k, _)| *k)
}

/// The layer that decides a code that can reject.
#[must_use]
pub fn code_layer(code: &str) -> Option<Layer> {
    CODES.iter().find(|(c, _, _)| *c == code).map(|(_, _, l)| *l)
}

/// The two rules that may lower a hard reject, each decided by its own
/// layer before the gate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exceptions {
    /// A valid grant already in the base covers this A1 score.
    pub grant_covers_a1: bool,
    /// The lock proved the whole candidate difference is a revert.
    pub revert_proven: bool,
}

/// What the gate reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gate {
    /// Reason rows of every stage. `raw` is the detector's; `waived` and
    /// `effective` carry the lowerings of other layers for confirmable,
    /// non-reject rows and are recomputed here for every row that can
    /// reject.
    pub reasons: Vec<ReasonRow>,
    /// Kind 7 failures.
    pub failures: Vec<Failure>,
    /// The two exceptions.
    pub exceptions: Exceptions,
    /// The highest severity the counted confirmations cover (critical needs
    /// its pair), as confirmation judgment decides; kind 9 confirmations are not here.
    pub confirmed: Option<Severity>,
}

/// What the gate decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// Report key 21.
    pub verdict: Verdict,
    /// The rows with their final severities.
    pub reasons: Vec<ReasonRow>,
    /// Kinds that rejected, ascending.
    pub classes: Vec<HardClass>,
    /// Kind 7 failures, ascending.
    pub failures: Vec<Failure>,
    /// Whether the operation may land: `allow`, or `confirm` covered by
    /// [`Gate::confirmed`]. Never after a reject.
    pub released: bool,
}

const REJECT3: (Severity, Severity, Severity) = (Severity::Reject, Severity::Reject, Severity::Reject);

fn settle(row: &ReasonRow, ex: Exceptions) -> Result<(Severity, Severity, Severity)> {
    let code = row.instance.code();
    let Some(confirmable) = is_confirmable(code) else {
        return Err(bad(&format!("reason code {code} is not in the closed table")));
    };
    if !raw_severities(code).is_some_and(|s| s.contains(&row.raw)) {
        return Err(bad(&format!("raw severity {} is not allowed for {code}", row.raw.code())));
    }
    if !confirmable {
        return Ok(REJECT3);
    }
    if row.raw != Severity::Reject {
        let effective = if code == "a9-canary" {
            row.raw
        } else if ex.revert_proven {
            row.effective.min(Severity::High)
        } else {
            row.effective
        };
        if effective == Severity::Reject || row.waived == Severity::Reject {
            return Err(bad(&format!("{code} rejects only at raw reject")));
        }
        return Ok((row.raw, row.waived, effective));
    }
    // Fixed order: a prior grant first, then a proven revert.
    match hard_class(code) {
        Some(HardClass::BlastRadius) if ex.grant_covers_a1 => Ok((Severity::Reject, Severity::None, Severity::None)),
        Some(HardClass::BlastRadius | HardClass::Content) if ex.revert_proven => {
            Ok((Severity::Reject, Severity::Reject, Severity::High))
        }
        Some(_) => Ok(REJECT3),
        None => Err(bad(&format!("{code} may reject but has no hard kind"))),
    }
}

/// Settles every row and decides. Any failure or any row still at
/// `reject` gives `reject`, and nothing releases it; otherwise the largest
/// effective severity asks for confirmation, and the operation lands when
/// [`Gate::confirmed`] covers it.
///
/// # Errors
///
/// [`crate::Error::Invalid`] for a code outside the closed table, a raw
/// severity the code does not allow, or a non-reject row lowered or raised
/// to `reject` by another layer.
pub fn decide(gate: &Gate) -> Result<Decision> {
    let mut reasons = Vec::with_capacity(gate.reasons.len());
    let mut classes = Vec::new();
    for row in &gate.reasons {
        let (raw, waived, effective) = settle(row, gate.exceptions)?;
        if effective == Severity::Reject
            && let Some(k) = hard_class(row.instance.code())
        {
            classes.push(k);
        }
        reasons.push(ReasonRow {
            raw,
            waived,
            effective,
            ..row.clone()
        });
    }
    let mut failures = gate.failures.clone();
    failures.sort();
    failures.dedup();
    if !failures.is_empty() {
        classes.push(HardClass::Space);
    }
    classes.sort();
    classes.dedup();
    let top = reasons.iter().map(|r| r.effective).max().unwrap_or(Severity::None);
    let verdict = if !classes.is_empty() {
        Verdict::Reject
    } else if top.confirmable() {
        Verdict::Confirm(top)
    } else {
        Verdict::Allow
    };
    let released = match verdict {
        Verdict::Allow => true,
        Verdict::Confirm(s) => gate.confirmed.is_some_and(|c| c >= s),
        Verdict::Reject => false,
    };
    Ok(Decision {
        verdict,
        reasons,
        classes,
        failures,
        released,
    })
}
