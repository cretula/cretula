// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Pending ledger: kinds 16–21, closes and recurrence, grant usage that
//! only rises, control versions that wait until a later step, and the
//! formal publish preconditions (`PublishTicket` stays in replay).

#![cfg(feature = "store")]

use std::collections::BTreeSet;

use cretula::Hash;
use cretula::evidence::{HoldWhy, PurgeAction, ReleaseEffect, TargetEffect};
use cretula::guard::unique_instance_key;
use cretula::hash::sha256::Sha256;
use cretula::j1_pending::{
    ANCHOR_PART, Case, Charge, Dimension, GrantRelief, Kind, Ledger, Object, PolicyClass, PurgeBook, Relief,
    TicketInput, TicketRefuse, formal_preconditions, grant_exceeded_clears, no_new_blocking, pending_id, policy_class, purge_closes,
};
use cretula::j1_state::{GrantUsage, ObjectCode};
use cretula::replay::{self, DOMAIN_PENDING};
use cretula::varint;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn oid() -> Vec<u8> {
    vec![0x11; 20]
}

fn parts_of(kind: u8, first: i64, origin: i64, parts: &[Vec<u8>]) -> Hash {
    let mut obj = Vec::new();
    varint::encode_u64(parts.len() as u64, &mut obj);
    for p in parts {
        varint::encode_u64(p.len() as u64, &mut obj);
        obj.extend_from_slice(p);
    }
    let mut len = Vec::new();
    varint::encode_u64(obj.len() as u64, &mut len);
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PENDING);
    hasher.update(&[kind]);
    hasher.update(&first.to_be_bytes());
    hasher.update(&len);
    hasher.update(&obj);
    if origin != first {
        hasher.update(&origin.to_be_bytes());
    }
    Hash(hasher.finalize())
}

fn open_case(kind: Kind, object: Object, at: i64) -> Case {
    Case::new(kind, at, at, object).expect("case")
}

fn ticket(blocking: BTreeSet<Hash>) -> TicketInput {
    let policy = h(0x50);
    TicketInput {
        trusted_genesis: h(0x61),
        replay_genesis: h(0x61),
        cursor: oid(),
        target: oid(),
        on_first_parent: true,
        policy,
        formal_policy: policy,
        grade_key: h(0x67),
        fixed_grade_key: h(0x67),
        blocking,
    }
}

#[test]
fn object_parts_of_16_through_21_are_exact() {
    let key = h(0xab);
    let session = h(0x11);
    let change = h(0x22);
    let grant = h(0x33);
    let reason = h(0x44);
    let id = h(0x55);

    let inv = Object::invariant("uniq", key).expect("rule");
    assert_eq!(inv.parts(), vec![b"uniq".to_vec(), key.0.to_vec()]);

    let un = Object::GuardUnconfirmed {
        session,
        change_digest: change,
    };
    assert_eq!(un.parts(), vec![session.0.to_vec(), change.0.to_vec()]);

    let ge = Object::GrantExceeded {
        grant,
        session,
        dimension: Dimension::Insert,
    };
    assert_eq!(ge.parts(), vec![grant.0.to_vec(), session.0.to_vec(), b"insert".to_vec()]);
    for (dim, name) in [
        (Dimension::Modify, "modify"),
        (Dimension::Delete, "delete"),
        (Dimension::Level, "level"),
        (Dimension::Loss, "loss"),
    ] {
        let o = Object::GrantExceeded { grant, session, dimension: dim };
        assert_eq!(o.parts()[2], name.as_bytes());
    }

    let bad = Object::BadSignature { code: ObjectCode::Claim, id };
    assert_eq!(bad.parts(), vec![vec![1], id.0.to_vec()]);
    assert_eq!(Object::BadSignature { code: ObjectCode::Seal, id }.parts()[0], vec![5]);

    let rej = Object::GuardRejected { session, reason_key: reason };
    assert_eq!(rej.parts(), vec![session.0.to_vec(), reason.0.to_vec()]);

    assert_eq!(Object::TrustBroken.parts(), vec![ANCHOR_PART.to_vec()]);
    assert_eq!(ANCHOR_PART, b"anchor");

    for (kind, object) in [
        (Kind::Invariant, inv),
        (Kind::GuardUnconfirmed, un),
        (Kind::GrantExceeded, ge),
        (Kind::BadSignature, bad),
        (Kind::GuardRejected, rej),
        (Kind::TrustBroken, Object::TrustBroken),
    ] {
        assert_eq!(Object::parse(kind, &object.parts()).expect("parse"), object);
    }

    assert!(Object::parse(Kind::GrantExceeded, &[grant.0.to_vec(), session.0.to_vec(), b"Insert".to_vec()]).is_err());
    assert!(Object::parse(Kind::TrustBroken, &[b"trust/anchor.vtx".to_vec()]).is_err());
    assert!(Object::parse(Kind::BadSignature, &[b"1".to_vec(), id.0.to_vec()]).is_err());
    assert!(Object::parse(Kind::GuardUnconfirmed, &[change.0.to_vec()]).is_err());
    assert!(Object::invariant("a10", key).is_err());
}

#[test]
fn pending_ids_follow_the_replay_domain() {
    let object = Object::invariant("uniq", h(0xab)).expect("rule");
    let case = open_case(Kind::Invariant, object.clone(), 10);
    assert_eq!(case.id(), parts_of(16, 10, 10, &object.parts()));
    assert_eq!(case.id(), pending_id(16, 10, 10, &object.parts()));

    let again = Case::new(Kind::Invariant, 30, 10, object.clone()).expect("reopen");
    assert_ne!(again.id(), case.id());
    assert_eq!(again.id(), parts_of(16, 30, 10, &object.parts()));

    let key = unique_instance_key("places", "a").expect("key");
    let built = Object::invariant_unique("uniq", "places", "a").expect("built");
    assert_eq!(built.parts()[1], key.0.to_vec());
}

#[test]
fn equal_count_with_a_new_blocking_id_is_refused() {
    let before: BTreeSet<Hash> = [h(1), h(2)].into_iter().collect();
    let swapped: BTreeSet<Hash> = [h(1), h(3)].into_iter().collect();
    let subset: BTreeSet<Hash> = [h(1)].into_iter().collect();
    assert_eq!(before.len(), swapped.len());
    assert!(!no_new_blocking(&before, &swapped));
    assert!(no_new_blocking(&before, &subset));
    assert!(!no_new_blocking(&subset, &before));

    let mut input = ticket(swapped);
    assert_eq!(formal_preconditions(&input), Err(TicketRefuse::Blocking));
    input.blocking = BTreeSet::new();
    assert!(formal_preconditions(&input).is_ok());
}

#[test]
fn resign_or_one_revert_does_not_close_grant_exceeded() {
    assert!(!grant_exceeded_clears(GrantRelief::Resigned));
    assert!(!grant_exceeded_clears(GrantRelief::OneRevert));
    assert!(!grant_exceeded_clears(GrantRelief::ReplacedGrant));
    assert!(!grant_exceeded_clears(GrantRelief::GrantMasked));
    assert!(grant_exceeded_clears(GrantRelief::ImpactEmpty));

    let grant = h(0x33);
    let session = h(0x11);
    let object = Object::GrantExceeded {
        grant,
        session,
        dimension: Dimension::Delete,
    };
    let mut ledger = Ledger::new();
    let id = ledger.open(open_case(Kind::GrantExceeded, object, 10)).expect("open");
    assert!(ledger.grant_voided(&grant));
    for relief in [GrantRelief::Resigned, GrantRelief::OneRevert, GrantRelief::ReplacedGrant] {
        assert!(!ledger.relieve(id, &Relief::Grant(relief), 20).expect("stay"));
        assert!(ledger.is_open(&id));
    }
    assert!(!ledger.relieve(id, &Relief::Grant(GrantRelief::ImpactEmpty), 10).expect("same step"));
    assert!(ledger.is_open(&id));
    assert!(ledger.relieve(id, &Relief::Grant(GrantRelief::ImpactEmpty), 20).expect("close"));
    assert!(!ledger.is_open(&id));
    assert!(ledger.grant_voided(&grant));
}

#[test]
fn usage_does_not_fall_when_a_case_closes() {
    let grant = h(0x33);
    let mut ledger = Ledger::new();
    let _ = ledger.charge(grant, Charge { insert: 1, level: 4, loss: 2, ..Charge::default() });
    let _ = ledger.charge(grant, Charge { insert: 1, level: 1, ..Charge::default() });
    let usage = ledger.usage(&grant);
    assert_eq!(usage.insert, 2);
    assert_eq!(usage.level, 4);
    assert_eq!(usage.loss, 2);

    let object = Object::GrantExceeded {
        grant,
        session: h(0x11),
        dimension: Dimension::Insert,
    };
    let id = ledger.open(open_case(Kind::GrantExceeded, object, 10)).expect("open");
    assert!(ledger.relieve(id, &Relief::Grant(GrantRelief::ImpactEmpty), 20).expect("close"));
    assert_eq!(ledger.usage(&grant).insert, 2);
    assert_eq!(ledger.usage(&grant).level, 4);

    let lower = GrantUsage { insert: 1, level: 4, loss: 2, ..GrantUsage::default() };
    assert!(ledger.set_usage(grant, lower).is_err());
    assert_eq!(ledger.usage(&grant).insert, 2);
    let higher = GrantUsage { insert: 3, level: 4, loss: 2, ..GrantUsage::default() };
    ledger.set_usage(grant, higher).expect("rise");
    assert_eq!(ledger.usage(&grant).insert, 3);
}

#[test]
fn trial_or_empty_policy_gets_no_formal_ticket() {
    assert_eq!(policy_class(&Hash::ZERO), PolicyClass::Empty);
    assert_eq!(policy_class(&replay::default_policy()), PolicyClass::Trial);
    assert_eq!(policy_class(&h(0x50)), PolicyClass::Formal);

    let mut empty = ticket(BTreeSet::new());
    empty.policy = Hash::ZERO;
    empty.formal_policy = Hash::ZERO;
    assert_eq!(formal_preconditions(&empty), Err(TicketRefuse::Policy));

    let mut trial = ticket(BTreeSet::new());
    let d = replay::default_policy();
    trial.policy = d;
    trial.formal_policy = d;
    assert_eq!(formal_preconditions(&trial), Err(TicketRefuse::Policy));

    let mut other = ticket(BTreeSet::new());
    other.formal_policy = h(0x51);
    assert_eq!(formal_preconditions(&other), Err(TicketRefuse::Policy));

    assert_eq!(formal_preconditions(&ticket(BTreeSet::new())), Ok(()));

    let mut genesis = ticket(BTreeSet::new());
    genesis.replay_genesis = h(0x62);
    assert_eq!(formal_preconditions(&genesis), Err(TicketRefuse::Genesis));

    let mut cursor = ticket(BTreeSet::new());
    cursor.target = vec![0x22; 20];
    assert_eq!(formal_preconditions(&cursor), Err(TicketRefuse::Cursor));
    cursor.target = oid();
    cursor.on_first_parent = false;
    assert_eq!(formal_preconditions(&cursor), Err(TicketRefuse::Cursor));

    let mut grade = ticket(BTreeSet::new());
    grade.grade_key = Hash::ZERO;
    grade.fixed_grade_key = Hash::ZERO;
    assert_eq!(formal_preconditions(&grade), Err(TicketRefuse::GradeKey));
    grade.grade_key = h(0x68);
    grade.fixed_grade_key = h(0x67);
    assert_eq!(formal_preconditions(&grade), Err(TicketRefuse::GradeKey));

    let mut blocking = ticket([h(9)].into_iter().collect());
    assert_eq!(formal_preconditions(&blocking), Err(TicketRefuse::Blocking));
    blocking.blocking.clear();
    assert!(formal_preconditions(&blocking).is_ok());
}

#[test]
fn each_kind_closes_on_a_later_step_and_can_recur() {
    let samples = [
        (
            Kind::Invariant,
            Object::invariant("uniq", h(0xab)).expect("rule"),
            Relief::Invariant { holds_under_effective: true },
            Relief::Invariant { holds_under_effective: false },
        ),
        (
            Kind::GuardUnconfirmed,
            Object::GuardUnconfirmed { session: h(1), change_digest: h(2) },
            Relief::Unconfirmed { later_confirmation: true, rejudged_allow: false },
            Relief::Unconfirmed { later_confirmation: false, rejudged_allow: false },
        ),
        (
            Kind::BadSignature,
            Object::BadSignature { code: ObjectCode::Grant, id: h(3) },
            Relief::BadSignature { retract: false, owner_void: true, carry: false },
            Relief::BadSignature { retract: false, owner_void: false, carry: false },
        ),
        (
            Kind::GuardRejected,
            Object::GuardRejected { session: h(4), reason_key: h(5) },
            Relief::Rejected { still_reject: false, needs_confirm: true, confirmed: true },
            Relief::Rejected { still_reject: true, needs_confirm: false, confirmed: true },
        ),
        (
            Kind::TrustBroken,
            Object::TrustBroken,
            Relief::Trust { verifies: true, extends: true },
            Relief::Trust { verifies: true, extends: false },
        ),
    ];
    for (kind, object, yes, no) in samples {
        let mut ledger = Ledger::new();
        let id = ledger.open(open_case(kind, object.clone(), 10)).expect("open");
        assert!(kind.blocks());
        assert_eq!(ledger.blocking(), BTreeSet::from([id]));
        assert!(!ledger.relieve(id, &no, 20).expect("no"));
        assert!(!ledger.relieve(id, &yes, 10).expect("same"));
        assert!(ledger.is_open(&id));
        assert!(ledger.relieve(id, &yes, 20).expect("close"));
        assert!(ledger.blocking().is_empty());
        let new_id = ledger.recur(id, 30).expect("recur");
        assert_ne!(new_id, id);
        let again = ledger.get(&new_id).expect("open again");
        assert_eq!(again.origin_ms, 10);
        assert_eq!(again.first_ms, 30);
        assert_eq!(again.object, object);
        assert!(ledger.recur(id, 40).is_err());
    }

    let mut ledger = Ledger::new();
    let object = Object::TrustBroken;
    let id = ledger.open(open_case(Kind::TrustBroken, object.clone(), 10)).expect("open");
    let again = ledger.open(open_case(Kind::TrustBroken, object, 99)).expect("same");
    assert_eq!(again, id);

    let rejected = Object::GuardRejected { session: h(4), reason_key: h(5) };
    let mut ledger = Ledger::new();
    let id = ledger.open(open_case(Kind::GuardRejected, rejected, 10)).expect("open");
    let needs = Relief::Rejected { still_reject: false, needs_confirm: true, confirmed: false };
    assert!(!ledger.relieve(id, &needs, 20).expect("needs a confirmation"));
}

#[test]
fn authorization_waits_until_a_later_step() {
    let mut ledger = Ledger::new();
    let version = h(0x70);
    let pending = ledger
        .offer_control("_policy", "main", version, h(0x11), h(0x22), false, 100)
        .expect("hold")
        .expect("pending");
    assert!(ledger.is_open(&pending));
    assert!(ledger.held_control("_policy", "main").expect("held").reason_key.is_some());
    ledger.finish_step(100, &[("_policy", "main", version)]);
    assert!(ledger.in_force("_policy", "main", 100).is_none());
    assert!(ledger.in_force("_policy", "main", 500).is_none());
    let yes = Relief::Unconfirmed { later_confirmation: true, rejudged_allow: false };
    assert!(ledger.relieve(pending, &yes, 200).expect("close"));
    ledger.finish_step(200, &[("_policy", "main", version)]);
    assert!(ledger.in_force("_policy", "main", 200).is_none());
    assert_eq!(ledger.in_force("_policy", "main", 201), Some(version));

    let mut ledger = Ledger::new();
    assert!(ledger.offer_control("_policy", "main", version, h(1), h(2), true, 100).expect("accept").is_none());
    assert!(ledger.in_force("_policy", "main", 100).is_none());
    ledger.finish_step(100, &[("_policy", "main", version)]);
    assert!(ledger.in_force("_policy", "main", 100).is_none());
    assert_eq!(ledger.in_force("_policy", "main", 101), Some(version));
}

#[test]
fn open_rejection_keeps_the_previous_control_row() {
    let mut ledger = Ledger::new();
    let old = h(0x61);
    let next = h(0x70);
    assert!(ledger.offer_control("_policy", "main", old, h(1), h(2), true, 10).expect("old").is_none());
    ledger.finish_step(10, &[("_policy", "main", old)]);
    assert_eq!(ledger.in_force("_policy", "main", 11), Some(old));

    let pending17 = ledger
        .offer_control("_policy", "main", next, h(0x11), h(0x22), false, 100)
        .expect("hold")
        .expect("17");
    let pending20 = ledger
        .open(open_case(Kind::GuardRejected, Object::GuardRejected { session: h(0x11), reason_key: h(0x44) }, 100))
        .expect("20");
    ledger.bind_blocking("_policy", "main", pending20).expect("bind");
    let held = ledger.held_control("_policy", "main").expect("held");
    assert!(held.blocking.contains(&pending17));
    assert!(held.blocking.contains(&pending20));

    let yes = Relief::Unconfirmed { later_confirmation: true, rejudged_allow: false };
    assert!(ledger.relieve(pending17, &yes, 200).expect("close 17"));
    assert!(ledger.is_open(&pending20));
    ledger.finish_step(200, &[("_policy", "main", next)]);
    assert_eq!(ledger.in_force("_policy", "main", 201), Some(old));
    assert_eq!(ledger.held_control("_policy", "main").expect("still held").version, next);
}

/// Offering the held version again (accepted this time) must
/// not drop the blockers already bound to it.
#[test]
fn resubmitting_the_held_version_keeps_its_blockers() {
    let mut ledger = Ledger::new();
    let old = h(0x61);
    let next = h(0x70);
    assert!(ledger.offer_control("_policy", "main", old, h(1), h(2), true, 10).expect("old").is_none());
    ledger.finish_step(10, &[("_policy", "main", old)]);

    let pending17 = ledger
        .offer_control("_policy", "main", next, h(0x11), h(0x22), false, 100)
        .expect("hold")
        .expect("17");
    let pending20 = ledger
        .open(open_case(Kind::GuardRejected, Object::GuardRejected { session: h(0x11), reason_key: h(0x44) }, 100))
        .expect("20");
    ledger.bind_blocking("_policy", "main", pending20).expect("bind");

    assert!(ledger.offer_control("_policy", "main", next, h(0x12), h(0x23), true, 150).expect("again").is_none());
    let held = ledger.held_control("_policy", "main").expect("held");
    assert!(held.blocking.contains(&pending17));
    assert!(held.blocking.contains(&pending20));
    assert_eq!(held.arrived_ms, 100);

    let yes = Relief::Unconfirmed { later_confirmation: true, rejudged_allow: false };
    assert!(ledger.relieve(pending17, &yes, 200).expect("close 17"));
    ledger.finish_step(200, &[("_policy", "main", next)]);
    assert_eq!(ledger.in_force("_policy", "main", 201), Some(old), "20 is still open");

    // A different version starts clean.
    let other = h(0x71);
    assert!(ledger.offer_control("_policy", "main", other, h(0x13), h(0x24), true, 250).expect("other").is_none());
    assert!(ledger.held_control("_policy", "main").expect("held").blocking.is_empty());
}

#[test]
fn source_row_must_still_hold_the_candidate() {
    let mut ledger = Ledger::new();
    let old = h(0x61);
    let next = h(0x70);
    assert!(ledger.offer_control("_policy", "main", old, h(1), h(2), true, 10).expect("old").is_none());
    ledger.finish_step(10, &[("_policy", "main", old)]);

    let pending17 = ledger
        .offer_control("_policy", "main", next, h(0x11), h(0x22), false, 100)
        .expect("hold")
        .expect("17");
    let yes = Relief::Unconfirmed { later_confirmation: true, rejudged_allow: false };
    assert!(ledger.relieve(pending17, &yes, 200).expect("close 17"));
    ledger.finish_step(200, &[("_policy", "main", old)]);
    assert_eq!(ledger.in_force("_policy", "main", 201), Some(old));
    assert!(ledger.held_control("_policy", "main").is_some());

    ledger.finish_step(300, &[("_policy", "main", next)]);
    assert_eq!(ledger.in_force("_policy", "main", 300), Some(old));
    assert_eq!(ledger.in_force("_policy", "main", 301), Some(next));
}

#[test]
fn purge_closes_only_two_ways_and_does_not_reopen() {
    let claim = h(0x90);
    let target = h(0x91);
    let release = PurgeAction::Release {
        by: h(0x92),
        targets: vec![(target, ReleaseEffect::Visible)],
    };
    let waiting = PurgeAction::Mask(vec![(target, TargetEffect::Mask), (h(0x93), TargetEffect::Waiting)]);
    let done = PurgeAction::Mask(vec![(target, TargetEffect::AlreadyMasked), (h(0x93), TargetEffect::Mask)]);
    assert!(purge_closes(&release));
    assert!(purge_closes(&done));
    assert!(!purge_closes(&waiting));
    assert!(!purge_closes(&PurgeAction::Hold(HoldWhy::Unauthorized)));
    assert!(!purge_closes(&PurgeAction::Hold(HoldWhy::SignerRevoked)));

    let mut book = PurgeBook::new();
    assert!(book.record(claim, &release));
    assert!(book.is_closed(&claim));
    assert!(!book.admit(&claim));
    assert!(!book.record(claim, &done));
    assert!(book.is_closed(&claim));

    let mut book = PurgeBook::new();
    assert!(!book.record(claim, &waiting));
    assert!(book.admit(&claim));
    assert!(book.record(claim, &done));
    assert!(!book.admit(&claim));
}
