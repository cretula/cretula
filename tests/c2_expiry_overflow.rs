// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! A deadline sum that does not fit in `i64` is [`cretula::Error::Limit`].
//! The 30-day automation window and CI's one-hour margin, of a confirmation
//! and of a grant, are not saturated.

#![cfg(feature = "build")]

mod e4_common;

use cretula::Hash;
use cretula::ce::Value;
use cretula::error::Error;
use cretula::evidence::{
    AUTOMATION, AUTOMATION_CONFIRM_MAX_MS, AnchorStatement, Claim, GateStamp, Judge, NAMESPACE, PublicKey, Reason, Sig,
    SignedClaim, Subject, Table, TrustView, automation_expiry_ok, verify_anchor_chain,
};
use e4_common::{public_key, seed, sshsig_sign};
use cretula::guard::authorization::{EXPIRING_MS, Event, Facts, StepSigners, confirm_failures};
use cretula::guard::grant::{
    Decision, EXPIRING_MS as GRANT_EXPIRING_MS, Found, GRANT_EXPIRED, GRANT_EXPIRING, Trust, Usage, Use, decide,
};
use cretula::guard::{ConfirmBody, ConfirmStatus, GroupKey, Impact, Metric, ReasonInstance, Severity, Verdict, bound_key};
use cretula::systables::{Grant, GrantLimits};

fn limit_is(err: &Error, what: &str) -> bool {
    matches!(err, Error::Limit { what: got, max } if *got == what && *max == i64::MAX as u64)
}

fn reason() -> ReasonInstance {
    ReasonInstance::new("a13-unattributed", Some("places"), None, None).expect("reason")
}

fn group() -> GroupKey {
    GroupKey::new("places", Some(vec![Value::Str("east".into())]))
}

fn event() -> Event {
    Event {
        subject: Hash([0xcd; 32]),
        verdict: Verdict::Confirm(Severity::Low),
        reasons: vec![(reason(), Severity::Low)],
        impacts: vec![Impact {
            group: Some(group()),
            metric: Metric::Removed,
            value: 3,
        }],
        signers: StepSigners::default(),
        anchor_extension: false,
    }
}

fn body(exp: i64) -> Vec<(String, Value)> {
    let body = ConfirmBody {
        expires_ms: Some(exp),
        bounds: vec![(bound_key(Some(&group()), Metric::Removed).expect("bound"), 3)],
        max_severity: Severity::Low,
        reasons_acked: vec![reason().key().expect("key")],
        report_hash_seen: Hash([0x5e; 32]),
    };
    body.to_entries().expect("entries")
}

fn owner_ci(t_ms: i64, exp: i64) -> Result<Vec<ConfirmStatus>, Error> {
    let entries = body(exp);
    let subject = Subject::Change(Hash([0xcd; 32]));
    let facts = Facts {
        body: &entries,
        subject: &subject,
        actor: "owner",
        key: None,
        new_key: false,
        first_seen_ms: Some(1),
        t_ms,
        ci: true,
    };
    confirm_failures(&event(), &facts)
}

#[test]
fn automation_window_at_i64_max_is_limit() {
    let day = 24 * 60 * 60 * 1000;
    let event = 1_800_000_000_000_i64;
    assert!(automation_expiry_ok(event, Some(event + 30 * day)).expect("in range"));
    assert!(!automation_expiry_ok(event, Some(event + 30 * day + 1)).expect("in range"));
    assert!(!automation_expiry_ok(event, None).expect("absent"));

    let edge = i64::MAX - AUTOMATION_CONFIRM_MAX_MS;
    assert!(automation_expiry_ok(edge, Some(i64::MAX)).expect("exact 30 days"));
    let over = automation_expiry_ok(edge + 1, Some(i64::MAX)).expect_err("one past the window");
    assert!(limit_is(&over, "automation window"), "{over:?}");
    // Saturating would accept this: expires is above the event and at most i64::MAX.
    let saturated = automation_expiry_ok(i64::MAX - 1_000, Some(i64::MAX)).expect_err("would saturate");
    assert!(limit_is(&saturated, "automation window"), "{saturated:?}");
}

#[test]
fn ci_hour_at_i64_max_is_limit() {
    let fit = i64::MAX - EXPIRING_MS;
    assert_eq!(owner_ci(fit, i64::MAX).expect("fits"), vec![ConfirmStatus::Expiring]);
    let over = owner_ci(fit + 1, i64::MAX).expect_err("hour overflows");
    assert!(limit_is(&over, "confirmation window"), "{over:?}");
    let expired = owner_ci(i64::MAX, i64::MAX).expect_err("hour overflows past expiry too");
    assert!(limit_is(&expired, "confirmation window"), "{expired:?}");
}

fn grant_use(grant: &Grant, event_ms: i64, ci: bool) -> Result<Decision, Error> {
    let stamp = GateStamp {
        counts: true,
        reason: None,
        event_ms: 1,
    };
    decide(Some(&Use {
        found: Found::Present {
            grant,
            trust: Trust::Stamp(&stamp),
        },
        voided: false,
        actor: "ada",
        tables: &["notes"],
        in_scope: true,
        event_ms,
        ci,
        used: Usage::default(),
    }))
}

#[test]
fn grant_ci_hour_at_i64_max_is_limit() {
    assert_eq!(GRANT_EXPIRING_MS, EXPIRING_MS);
    let grant = Grant {
        actor: "ada".into(),
        scope: "notes".into(),
        tables: vec!["notes".into()],
        limits: GrantLimits {
            insert: 3,
            modify: 2,
            delete: 1,
        },
        max_level_touched: 2,
        max_loss_weight: 7,
        expires_ms: i64::MAX,
        instruction_ref: "ref-1".into(),
        instruction_hash: Hash([0x0f; 32]),
        issued_by: "owner".into(),
    };
    let fit = i64::MAX - GRANT_EXPIRING_MS;
    assert_eq!(grant_use(&grant, fit - 1, true).expect("fits"), Decision::Allowed);
    assert_eq!(grant_use(&grant, fit, true).expect("fits"), Decision::Rejected(GRANT_EXPIRING));
    // Saturating would call this `grant-expiring`: the hour lands past i64::MAX.
    let over = grant_use(&grant, fit + 1, true).expect_err("hour overflows");
    assert!(limit_is(&over, "grant window"), "{over:?}");
    let last = grant_use(&grant, i64::MAX - 1, true).expect_err("hour overflows");
    assert!(limit_is(&last, "grant window"), "{last:?}");
    // Outside CI no hour is added; expiry is checked before the hour.
    assert_eq!(grant_use(&grant, fit + 1, false).expect("no hour"), Decision::Allowed);
    assert_eq!(grant_use(&grant, i64::MAX, true).expect("expired first"), Decision::Rejected(GRANT_EXPIRED));
}

fn gate_view() -> TrustView {
    let key = public_key(&seed(1));
    let mut statement = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![PublicKey::Ed25519(key)],
        maintainer_keys: vec![],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    let msg = statement.signing_message().expect("anchor message");
    statement.sigs = vec![Sig::ed25519(key, sshsig_sign(&seed(1), NAMESPACE, &msg))];
    let genesis = statement.id().expect("anchor id");
    let chain = verify_anchor_chain(std::slice::from_ref(&statement), &genesis, None).expect("anchor");
    TrustView::new(chain.latest(), &[], Hash([0x11; 32]))
}

fn auto_claim(expires: i64) -> SignedClaim {
    SignedClaim {
        claim: Claim {
            kind: "confirm".into(),
            subject: Subject::Change(Hash([0xcd; 32])),
            actor: AUTOMATION.into(),
            valid_ms: 1,
            body: body(expires),
            session: Hash([0x5e; 32]),
            supersedes: None,
        },
        sig: None,
    }
}

fn automation_confirm(first_seen: i64, t_ms: i64, exp: i64) -> Result<Vec<ConfirmStatus>, Error> {
    let entries = body(exp);
    let subject = Subject::Change(Hash([0xcd; 32]));
    let facts = Facts {
        body: &entries,
        subject: &subject,
        actor: AUTOMATION,
        key: None,
        new_key: false,
        first_seen_ms: Some(first_seen),
        t_ms,
        ci: false,
    };
    confirm_failures(&event(), &facts)
}

#[test]
fn automation_confirm_overflow_is_limit() {
    let edge = i64::MAX - AUTOMATION_CONFIRM_MAX_MS;
    assert_eq!(automation_confirm(edge, edge, i64::MAX).expect("exact 30 days"), Vec::<ConfirmStatus>::new());
    // Turning the `?` into unwrap_or(false) would return AutomationWindow here.
    let over = automation_confirm(edge + 1, edge, i64::MAX).expect_err("automation window overflows");
    assert!(limit_is(&over, "automation window"), "{over:?}");
}

#[test]
fn gate_stamp_automation_overflow_is_limit() {
    let view = gate_view();
    let table = Table::new();
    let judge = Judge::new(&view, &table);
    let edge = i64::MAX - AUTOMATION_CONFIRM_MAX_MS;
    let fit = auto_claim(1 + AUTOMATION_CONFIRM_MAX_MS);
    assert!(fit.malformed().is_none(), "{:?}", fit.malformed());
    let stamped = judge.gate_stamp(&fit, 1).expect("thirty days fits");
    assert_eq!(stamped.reason, Some("unsigned"));
    // Swallowing the precheck would stamp this instead of returning Limit.
    let over = auto_claim(i64::MAX);
    let err = judge.gate_stamp(&over, edge + 1).expect_err("automation window overflows");
    assert!(limit_is(&err, "automation window"), "{err:?}");
}

#[test]
fn reason_of_automation_overflow_is_malformed() {
    let view = gate_view();
    let table = Table::new();
    let judge = Judge::new(&view, &table);
    let edge = i64::MAX - AUTOMATION_CONFIRM_MAX_MS;
    let fit = auto_claim(1 + AUTOMATION_CONFIRM_MAX_MS);
    assert!(fit.malformed().is_none(), "{:?}", fit.malformed());
    // In range the claim is only unsigned. Overflow must not count: Malformed.
    // unwrap_or(true) would report it unsigned.
    assert_eq!(judge.reason_of(&fit, Some(1), 1), Some(Reason::Unsigned));
    let over = auto_claim(i64::MAX);
    assert_eq!(judge.reason_of(&over, Some(edge + 1), edge + 1), Some(Reason::Malformed));
}
