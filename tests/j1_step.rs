// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! One replay step's first stamps and effective control rows: the
//! step-before view, the first full version, the carry as the only later
//! change, failing closed without a step policy (`GuardUnconfirmed`), the raw and
//! effective views, one evidence for masking and adoption, `target-mismatch`
//! when masking, and the gate leaves landing with the replay cursor in one
//! transaction. Every key is made here from a fixed test seed and is test
//! only.

#![cfg(feature = "store")]

mod e4_common;

use std::collections::BTreeSet;

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{
    AnchorStatement, Batch, Claim, NAMESPACE, PublicKey, Scope, Seal, Sig, SignedClaim, Subject, TrustView,
};
use cretula::grade::AnchorInput;
use cretula::guard::{Row, Snapshot, Version};
use cretula::history;
use cretula::j1_state::{self, AnchorLeaf, GateKey, GateLeaf, J1State, ObjectCode, Stamp};
use cretula::j1_step::{
    self, ControlChange, Diagnostic, GateView, MaskTarget, NO_POLICY, StepInput, StepOutcome, StepPolicy,
    Staged, TRUST_UNAVAILABLE, mask_target, run_step, stage,
};
use cretula::prolly;
use cretula::record::{Nonce, Record};
use cretula::replay::{self, AdoptPolicy, MaskDecision, MaskVerdict, Pending, PendingKind, PurgeFacts, StepDecision};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendTxn, Durability, LocalChange, ObjKind, Repr, SpaceBudget, WriteClass};
use cretula::systables::{Adopt, AdoptKind, Grant, GrantLimits, Revert, SignedGrant, SystemRecord};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only key seeds.
const OWN: u8 = 1;
const ADA: u8 = 2;
const MNT: u8 = 4;
const ADA_OLD: u8 = 7;
const STRANGER: u8 = 8;
const AUTO: u8 = 9;
const NEWK: u8 = 20;

const DAY: i64 = 24 * 60 * 60 * 1000;
const START: i64 = 1_000_000;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn key(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

fn nonces(n: u64) -> impl FnMut() -> cretula::Result<Nonce> {
    let mut i = n << 32;
    move || {
        i += 1;
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&i.to_be_bytes());
        out[8..].copy_from_slice(&n.to_le_bytes());
        Ok(out)
    }
}

// ---------------------------------------------------------------- anchor and actors

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| key(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sign_anchor(mut a: AnchorStatement, signers: &[u8]) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    let mut sigs: Vec<Sig> = signers.iter().map(|s| sig_over(*s, &msg)).collect();
    sigs.sort_by_key(|g| g.key().bytes());
    a.sigs = sigs;
    a
}

fn genesis() -> AnchorStatement {
    sign_anchor(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[OWN]),
            maintainer_keys: keys(&[MNT]),
            release_keys: vec![],
            automation_keys: keys(&[AUTO]),
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        &[OWN],
    )
}

fn next_statement(prev: &AnchorStatement) -> AnchorStatement {
    let mut s = prev.clone();
    s.seq = prev.seq + 1;
    s.prev = Some(prev.id().expect("id"));
    s.release_floor = 1;
    sign_anchor(s, &[OWN])
}

fn anchor_input() -> AnchorInput {
    let g = genesis();
    AnchorInput {
        genesis: g.id().expect("id"),
        statements: vec![g.encode().expect("encode")],
    }
}

fn actors(name: &str, live: &[u8], revoked: &[u8], n: u64) -> Record {
    let list = |s: &[u8]| Value::List(s.iter().map(|k| Value::Bytes(key(*k).bytes())).collect());
    Record::from_values(
        "_actors",
        name,
        vec![("keys".to_owned(), list(live)), ("revoked".to_owned(), list(revoked))],
        None,
        &mut nonces(n),
    )
    .expect("actors")
}

fn plain(table: &str, id: &str, note: &str, n: u64) -> Record {
    Record::from_values(table, id, vec![("note".to_owned(), Value::Str(note.to_owned()))], None, &mut nonces(n))
        .expect("record")
}

// ---------------------------------------------------------------- claims, batches, seals

fn kv(k: &str, v: Value) -> (String, Value) {
    (k.to_owned(), v)
}

fn claim(kind: &str, subject: Subject, actor: &str, body: Vec<(String, Value)>) -> Claim {
    Claim {
        kind: kind.to_owned(),
        subject,
        actor: actor.to_owned(),
        valid_ms: 1_000,
        body,
        session: h(0xa3),
        supersedes: None,
    }
}

fn confirm(actor: &str, expires: Option<i64>, n: i64) -> Claim {
    let mut body = vec![kv("n", Value::Int(n))];
    if let Some(e) = expires {
        body.insert(0, kv("expires_ms", Value::Int(e)));
    }
    claim("confirm", Subject::Change(h(0xcd)), actor, body)
}

fn purge(targets: &[(&str, &str, Hash)]) -> Claim {
    let list = targets
        .iter()
        .map(|(t, i, x)| Value::List(vec![Value::Str((*t).into()), Value::Str((*i).into()), Value::Bytes(x.0.to_vec())]))
        .collect();
    claim(
        "purge",
        Subject::Change(h(0x5e)),
        "owner",
        vec![kv("reason", Value::Str("personal-data".into())), kv("targets", Value::List(list))],
    )
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

fn bare(c: Claim) -> SignedClaim {
    SignedClaim { claim: c, sig: None }
}

fn cid(c: &SignedClaim) -> Hash {
    c.claim.id().expect("id")
}

fn rec_of<T: SystemRecord>(x: &T, n: u64) -> Record {
    x.to_record(&mut nonces(n)).expect("record")
}

fn seal(by: u8, scope: Scope, root: Hash, actor: &str) -> Seal {
    let mut x = Seal {
        scope,
        root,
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: actor.into(),
        time_ms: 1_000,
        sig: Sig::ed25519(public_key(&seed(by)), [0; 64]),
    };
    x.sig = sig_over(by, &x.signing_message().expect("msg"));
    x
}

fn carry(items: &[(Hash, Hash)]) -> (Batch, Seal) {
    let b = Batch::sorted(
        "owner",
        items.iter().map(|(id, r)| ("_claims".to_owned(), id.to_hex(), *r)).collect(),
        vec![],
        vec![],
    );
    let s = seal(OWN, Scope::Carry, b.root().expect("root"), "owner");
    (b, s)
}

// ---------------------------------------------------------------- policies

/// Stub step policy for tests: adoptions count, reverts do not, every control
/// candidate is released.
struct Approve;

impl StepPolicy for Approve {
    fn first_verdict(&self, _: Option<&TrustView>, object: ObjectCode, _: &Hash, _: &Record) -> Option<&'static str> {
        (object == ObjectCode::Revert).then_some("revert-unconfirmed")
    }

    fn need_second(&self, _: &SignedGrant) -> bool {
        false
    }

    fn release(&self, _: &ControlChange) -> bool {
        true
    }
}

// ---------------------------------------------------------------- the store

fn budget() -> SpaceBudget {
    SpaceBudget::new(1 << 30)
}

fn row(rec: &Record) -> Row {
    Row {
        table: rec.table.clone(),
        id: rec.id.clone(),
        before: None,
        after: Some(Version::Full(rec.clone())),
    }
}

fn key_of(table: &str, id: &str) -> (String, String) {
    (table.to_owned(), id.to_owned())
}

/// A store whose gate holds the genesis anchor and `_actors/ada` (key ADA,
/// ADA_OLD revoked); `raw` mirrors the raw control tables.
struct Store {
    b: MemBackend,
    gate: Hash,
    genesis: Hash,
    time: i64,
    raw: Snapshot,
    ada: Record,
}

fn store() -> Store {
    let mut b = MemBackend::new(history::engine_config([0x3A; 16], Hash::ZERO)).expect("mem");
    let ada = actors("ada", &[ADA], &[ADA_OLD], 1);
    let g = genesis();
    let gate = {
        let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
        txn.put_object(ObjKind::NODE, &[0]).expect("empty");
        let v = txn.put_object(ObjKind::RECORD, &ada.encode().expect("encode")).expect("put");
        let leaf = txn
            .put_object(ObjKind::BLOB, &AnchorLeaf::new(vec![g.clone()]).expect("leaf").encode())
            .expect("put");
        let up = j1_state::build_gate(&[
            (GateKey::Anchor, leaf),
            (
                GateKey::Control {
                    table: "_actors".into(),
                    id: "ada".into(),
                },
                v,
            ),
        ])
        .expect("gate");
        cretula::hashing::write_nodes(&mut *txn, &up.nodes).expect("nodes");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        up.root
    };
    let mut raw = Snapshot::new();
    raw.insert(key_of("_actors", "ada"), Version::Full(ada.clone()));
    Store {
        b,
        gate,
        genesis: g.id().expect("id"),
        time: START,
        raw,
        ada,
    }
}

/// One step's inputs beyond the store.
#[derive(Default)]
struct Step<'p> {
    rows: Vec<Row>,
    batches: Vec<Batch>,
    context: Vec<Record>,
    consult: Vec<(ObjectCode, Hash)>,
    policy: Option<&'p dyn StepPolicy>,
}

impl Store {
    fn next_time(&self) -> i64 {
        self.time + 1_000
    }

    /// Changes a raw control row; returns the change list row.
    fn set_raw(&mut self, table: &str, id: &str, after: Option<Record>) -> Row {
        let k = key_of(table, id);
        let before = self.raw.get(&k).cloned();
        let after = after.map(Version::Full);
        match &after {
            Some(v) => self.raw.insert(k, v.clone()),
            None => self.raw.remove(&k),
        };
        Row {
            table: table.into(),
            id: id.into(),
            before,
            after,
        }
    }

    /// Runs and commits one step, as replay does: the step's records are in
    /// the transaction before the gate is judged.
    fn run(&mut self, step: &Step<'_>) -> StepOutcome {
        self.time = self.next_time();
        let mut txn = self.b.begin(WriteClass::Normal, budget()).expect("begin");
        store_rows(&mut *txn, &step.rows);
        for r in step.context.iter() {
            txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
        }
        let view = GateView::load(&*txn, &self.gate, &self.genesis, None).expect("view");
        let reverted = BTreeSet::new();
        let input = StepInput {
            event_ms: self.time,
            session: h(0x51),
            change_digest: h(0x52),
            view: &view,
            rows: &step.rows,
            raw_controls: &self.raw,
            batches: &step.batches,
            context: &step.context,
            consult: &step.consult,
            reverted: &reverted,
            policy: step.policy,
        };
        let out = run_step(&*txn, &input).expect("step");
        self.gate = out.edits.write(&mut *txn, &self.gate).expect("write");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        out
    }

    fn stamp(&self, object: ObjectCode, id: &Hash) -> Option<Stamp> {
        let snap = self.b.snapshot().expect("snapshot");
        j1_step::stored_stamp(&*snap, &self.gate, object, id).expect("stamp")
    }

    fn view(&self) -> GateView {
        let snap = self.b.snapshot().expect("snapshot");
        GateView::load(&*snap, &self.gate, &self.genesis, None).expect("view")
    }

    fn control(&self, table: &str, id: &str) -> Option<Hash> {
        self.view().controls().get(&key_of(table, id)).map(|v| v.hash().expect("hash"))
    }
}

fn store_rows(txn: &mut dyn BackendTxn, rows: &[Row]) {
    for r in rows {
        match &r.after {
            Some(Version::Full(rec)) => {
                if txn.object(&rec.hash().expect("hash")).expect("object").is_none() {
                    txn.put_object(ObjKind::RECORD, &rec.encode().expect("encode")).expect("put");
                }
            }
            Some(Version::Masked(full)) => {
                assert!(txn.object(full).expect("object").is_some(), "the test stores the masked form first");
            }
            _ => {}
        }
    }
}

fn claim_row(c: &SignedClaim, n: u64) -> (Record, Row) {
    let rec = rec_of(c, n);
    let r = row(&rec);
    (rec, r)
}

fn stamp(verdict: bool, event_ms: i64, reason: &str) -> Stamp {
    Stamp {
        verdict,
        event_ms,
        reason: reason.to_owned(),
        carry: None,
    }
}

// ---------------------------------------------------------------- the step-before view

#[test]
fn step_before_view_reads_the_gate_and_the_two_views_differ() {
    let mut s = store();
    let view = s.view();
    assert_eq!(view.root(), s.gate);
    assert_eq!(view.anchor(), Some(&anchor_input()));
    let trust = view.trust().expect("trust");
    assert!(trust.may_sign("ada", &key(ADA)));
    assert!(!trust.may_sign("ada", &key(ADA_OLD)), "revoked");
    assert!(trust.was_key_of("ada", &key(ADA_OLD)));
    assert_eq!(view.step_view().controls, *view.controls());
    assert!(view.step_view().trust.is_some());

    let changed = s.set_raw("_actors", "ada", Some(actors("ada", &[ADA, NEWK], &[ADA_OLD], 2)));
    let out = s.run(&Step {
        rows: vec![changed],
        ..Step::default()
    });
    assert_eq!(out.retained.len(), 1);
    assert!(out.released.is_empty());
    assert_eq!(s.control("_actors", "ada"), Some(s.ada.hash().expect("hash")), "the effective row stays");
    // The effective view leaves the new key out; the raw view has it.
    let after = s.view();
    let eff = after.trust().expect("effective");
    assert!(!eff.may_sign("ada", &key(NEWK)));
    let raw = j1_step::raw_trust(&s.raw, Some(&anchor_input())).expect("raw");
    assert!(raw.may_sign("ada", &key(NEWK)));
    assert_ne!(raw.view_id(), eff.view_id());
    // Without an anchor neither view exists.
    assert!(j1_step::effective_trust(after.controls(), None).is_none());
    assert!(j1_step::raw_trust(&s.raw, None).is_none());
    // A masked row counts for no one in the effective view and makes the
    // raw view unavailable.
    let mut masked = Snapshot::new();
    masked.insert(key_of("_actors", "ada"), Version::Masked(s.ada.hash().expect("hash")));
    let eff = j1_step::effective_trust(&masked, Some(&anchor_input())).expect("effective");
    assert!(!eff.knows_actor("ada"));
    assert!(j1_step::raw_trust(&masked, Some(&anchor_input())).is_none());
}

// ---------------------------------------------------------------- first stamps

#[test]
fn two_step_self_approval_counts_in_neither_step() {
    let mut s = store();
    let c1 = signed(confirm("ada", None, 1), NEWK);
    let (_, r1) = claim_row(&c1, 11);
    let changed = s.set_raw("_actors", "ada", Some(actors("ada", &[ADA, NEWK], &[ADA_OLD], 2)));
    let out = s.run(&Step {
        rows: vec![changed, r1],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(out.stamped, vec![(ObjectCode::Claim, cid(&c1))]);
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c1)), Some(stamp(false, t1, "bad-signature")));
    assert!(out.unconfirmed.is_some());

    // Step 2 uses the key again: still not in the view.
    let c2 = signed(confirm("ada", None, 2), NEWK);
    let (_, r2) = claim_row(&c2, 12);
    let out = s.run(&Step {
        rows: vec![r2],
        ..Step::default()
    });
    let t2 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c2)), Some(stamp(false, t2, "bad-signature")));
    assert_eq!(out.retained.len(), 1, "the candidate is still kept out");
    assert!(out.unconfirmed.is_none(), "this step changed no control row");

    // Released at the end of step 3: step 3 still judges on the view before.
    let c3 = signed(confirm("ada", None, 3), NEWK);
    let (_, r3) = claim_row(&c3, 13);
    let out = s.run(&Step {
        rows: vec![r3],
        policy: Some(&Approve),
        ..Step::default()
    });
    let t3 = s.time;
    assert_eq!(out.released, vec![key_of("_actors", "ada")]);
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c3)), Some(stamp(false, t3, "bad-signature")));

    // Step 4: the key is in the view now.
    let c4 = signed(confirm("ada", None, 4), NEWK);
    let (_, r4) = claim_row(&c4, 14);
    s.run(&Step {
        rows: vec![r4],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c4)), Some(stamp(true, s.time, "")));
    for (c, t) in [(&c1, t1), (&c2, t2), (&c3, t3)] {
        assert_eq!(s.stamp(ObjectCode::Claim, &cid(c)), Some(stamp(false, t, "bad-signature")), "never judged again");
    }
}

#[test]
fn late_signature_and_late_batch_never_judge_again() {
    let mut s = store();
    // An unsigned claim, then its signed version (same claim_id).
    let u = bare(confirm("ada", None, 1));
    let (old, r1) = claim_row(&u, 21);
    s.run(&Step {
        rows: vec![r1],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&u)), Some(stamp(false, t1, "unsigned")));
    let sgn = signed(u.claim.clone(), ADA);
    assert_eq!(cid(&sgn), cid(&u));
    let new = rec_of(&sgn, 22);
    let out = s.run(&Step {
        rows: vec![Row {
            table: new.table.clone(),
            id: new.id.clone(),
            before: Some(Version::Full(old)),
            after: Some(Version::Full(new)),
        }],
        ..Step::default()
    });
    assert!(out.stamped.is_empty());
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&u)), Some(stamp(false, t1, "unsigned")));

    // An automation claim, then its batch seal one step late.
    let a = bare(confirm("automation", Some(s.next_time() + DAY), 2));
    let (a_rec, ra) = claim_row(&a, 23);
    s.run(&Step {
        rows: vec![ra],
        ..Step::default()
    });
    let ta = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&a)), Some(stamp(false, ta, "unsigned")));
    let b = Batch::sorted("automation", vec![], vec![cid(&a)], vec![]);
    let x = seal(AUTO, Scope::Batch, b.root().expect("root"), "automation");
    s.run(&Step {
        rows: vec![row(&rec_of(&b, 24)), row(&rec_of(&x, 25))],
        context: vec![a_rec],
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&a)), Some(stamp(false, ta, "unsigned")));

    // The same batch seal arriving with its claim covers it.
    let a2 = bare(confirm("automation", Some(s.next_time() + DAY), 3));
    let b2 = Batch::sorted("automation", vec![], vec![cid(&a2)], vec![]);
    let x2 = seal(AUTO, Scope::Batch, b2.root().expect("root"), "automation");
    s.run(&Step {
        rows: vec![claim_row(&a2, 26).1, row(&rec_of(&b2, 27)), row(&rec_of(&x2, 28))],
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&a2)), Some(stamp(true, s.time, "")));
}

#[test]
fn masked_version_takes_no_stamp() {
    let mut s = store();
    let c = signed(confirm("ada", None, 1), ADA);
    let rec = rec_of(&c, 31);
    let full = rec.hash().expect("hash");
    {
        let mut txn = s.b.begin(WriteClass::Normal, budget()).expect("begin");
        txn.put_masked(ObjKind::RECORD, &rec.mask().expect("mask").encode().expect("masked"), &full)
            .expect("put masked");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let out = s.run(&Step {
        rows: vec![Row {
            table: rec.table.clone(),
            id: rec.id.clone(),
            before: None,
            after: Some(Version::Masked(full)),
        }],
        ..Step::default()
    });
    assert!(out.stamped.is_empty());
    assert_eq!(
        out.diagnostics,
        vec![Diagnostic::MaskedArrival {
            table: rec.table.clone(),
            id: rec.id.clone(),
        }]
    );
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), None);
    // The full version, readable now (same record hash).
    let out = s.run(&Step {
        rows: vec![Row {
            table: rec.table.clone(),
            id: rec.id.clone(),
            before: Some(Version::Masked(full)),
            after: Some(Version::Full(rec.clone())),
        }],
        ..Step::default()
    });
    assert_eq!(out.stamped, vec![(ObjectCode::Claim, cid(&c))]);
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(true, s.time, "")));
}

// ---------------------------------------------------------------- control rows

#[test]
fn without_a_policy_every_control_change_is_kept_and_17_opens() {
    let mut s = store();
    let ada0 = s.ada.hash().expect("hash");
    let a = s.set_raw("_actors", "ada", Some(actors("ada", &[ADA, NEWK], &[ADA_OLD], 2)));
    let p = s.set_raw("_policy", "main", Some(plain("_policy", "main", "v1", 3)));
    let out = s.run(&Step {
        rows: vec![a, p],
        ..Step::default()
    });
    assert_eq!(out.retained.len(), 2);
    assert!(out.released.is_empty());
    let g = out.unconfirmed.expect("17");
    assert_eq!(g.parts(), vec![h(0x51).0.to_vec(), h(0x52).0.to_vec()]);
    assert_eq!(j1_step::GUARD_UNCONFIRMED, 17);
    assert_eq!(s.control("_actors", "ada"), Some(ada0));
    assert_eq!(s.control("_policy", "main"), None);
    assert_eq!(out.effective_after, *s.view().controls());

    // With the step policy releasing both, they take effect; no 17.
    let out = s.run(&Step {
        policy: Some(&Approve),
        ..Step::default()
    });
    assert_eq!(out.released, vec![key_of("_actors", "ada"), key_of("_policy", "main")]);
    assert!(out.unconfirmed.is_none());
    assert_eq!(s.control("_actors", "ada"), Some(actors("ada", &[ADA, NEWK], &[ADA_OLD], 2).hash().expect("hash")));
    assert_eq!(s.control("_policy", "main"), Some(plain("_policy", "main", "v1", 3).hash().expect("hash")));

    // A released deletion drops the leaf.
    let d = s.set_raw("_policy", "main", None);
    let out = s.run(&Step {
        rows: vec![d],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert_eq!(out.released, vec![key_of("_policy", "main")]);
    assert_eq!(s.control("_policy", "main"), None);

    // A row that does not decode never takes effect, released or not.
    let bad = s.set_raw("_guard", "garbage", Some(plain("_guard", "garbage", "x", 4)));
    let out = s.run(&Step {
        rows: vec![bad],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert!(out.released.is_empty());
    assert_eq!(out.retained.len(), 1);
    assert_eq!(
        out.diagnostics,
        vec![Diagnostic::UnreadableControl {
            table: "_guard".into(),
            id: "garbage".into(),
        }]
    );
    assert_eq!(s.control("_guard", "garbage"), None);
}

// ---------------------------------------------------------------- carry

#[test]
fn carry_fills_once_and_only_its_field() {
    let mut s = store();
    let revoked = signed(confirm("ada", None, 1), ADA_OLD);
    let forged = signed(confirm("ada", None, 2), STRANGER);
    let (rr, r1) = claim_row(&revoked, 41);
    let (fr, r2) = claim_row(&forged, 42);
    s.run(&Step {
        rows: vec![r1, r2],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&revoked)), Some(stamp(false, t1, "key-revoked")));
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&forged)), Some(stamp(false, t1, "bad-signature")));

    let (b, x) = carry(&[(cid(&revoked), rr.hash().expect("hash")), (cid(&forged), fr.hash().expect("hash"))]);
    let out = s.run(&Step {
        rows: vec![row(&rec_of(&b, 43)), row(&rec_of(&x, 44))],
        ..Step::default()
    });
    let t2 = s.time;
    let sid = x.id().expect("seal id");
    assert_eq!(s.stamp(ObjectCode::Seal, &sid), Some(stamp(true, t2, "")));
    assert_eq!(out.carried, vec![(ObjectCode::Claim, cid(&revoked))]);
    let mut want = stamp(false, t1, "key-revoked");
    want.carry = Some(j1_state::Carry {
        seal_id: sid,
        carry_ms: t2,
    });
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&revoked)), Some(want.clone()));
    assert!(out.evidence.counts(ObjectCode::Claim, &cid(&revoked)));
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&forged)), Some(stamp(false, t1, "bad-signature")), "only a revoked key is carried");

    // A second carry seal changes nothing.
    let (b2, x2) = carry(&[(cid(&revoked), rr.hash().expect("hash"))]);
    let out = s.run(&Step {
        rows: vec![row(&rec_of(&b2, 45)), row(&rec_of(&x2, 46))],
        ..Step::default()
    });
    assert!(out.carried.is_empty());
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&revoked)), Some(want));
}

#[test]
fn a_later_key_never_mends_an_earlier_stamp() {
    let mut s = store();
    let c = signed(confirm("ada", None, 1), NEWK);
    let (cr, r1) = claim_row(&c, 51);
    s.run(&Step {
        rows: vec![r1],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(false, t1, "bad-signature")));
    // The key becomes ada's, approved.
    let changed = s.set_raw("_actors", "ada", Some(actors("ada", &[ADA, NEWK], &[ADA_OLD], 2)));
    let out = s.run(&Step {
        rows: vec![changed],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert_eq!(out.released, vec![key_of("_actors", "ada")]);
    assert!(s.view().trust().expect("trust").may_sign("ada", &key(NEWK)));
    // An owner carry naming it, and the claim arriving again.
    let (b, x) = carry(&[(cid(&c), cr.hash().expect("hash"))]);
    let out = s.run(&Step {
        rows: vec![row(&rec_of(&b, 52)), row(&rec_of(&x, 53)), row(&cr)],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert!(out.carried.is_empty());
    assert!(out.stamped.iter().all(|(o, _)| *o == ObjectCode::Seal));
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(false, t1, "bad-signature")));
}

#[test]
fn a_counted_stamp_takes_no_carry() {
    let mut s = store();
    let c = signed(confirm("ada", None, 1), ADA);
    let (cr, r1) = claim_row(&c, 54);
    s.run(&Step {
        rows: vec![r1],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(true, t1, "")));
    // The carry seal names it (its standing is `Counted`): nothing to fill.
    let (b, x) = carry(&[(cid(&c), cr.hash().expect("hash"))]);
    let out = s.run(&Step {
        rows: vec![row(&rec_of(&b, 55)), row(&rec_of(&x, 56))],
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Seal, &x.id().expect("seal id")), Some(stamp(true, s.time, "")));
    assert!(out.carried.is_empty());
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(true, t1, "")));
}

#[test]
fn only_a_carry_seal_stamped_in_this_step_carries() {
    let mut s = store();
    let c = signed(confirm("ada", None, 1), ADA_OLD);
    let cr = rec_of(&c, 57);
    // The carry seal comes first, naming a claim the store does not hold.
    let (b, x) = carry(&[(cid(&c), cr.hash().expect("hash"))]);
    let (br, xr) = (rec_of(&b, 58), rec_of(&x, 59));
    let out = s.run(&Step {
        rows: vec![row(&br), row(&xr)],
        ..Step::default()
    });
    let t1 = s.time;
    assert_eq!(s.stamp(ObjectCode::Seal, &x.id().expect("seal id")), Some(stamp(true, t1, "")));
    assert!(out.carried.is_empty());
    // The claim arrives: key revoked, carryable.
    s.run(&Step {
        rows: vec![row(&cr)],
        ..Step::default()
    });
    let t2 = s.time;
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(false, t2, "key-revoked")));
    // The same seal arriving again was stamped before: it carries nothing.
    let out = s.run(&Step {
        rows: vec![row(&br), row(&xr)],
        ..Step::default()
    });
    assert!(out.stamped.is_empty());
    assert!(out.carried.is_empty());
    assert_eq!(s.stamp(ObjectCode::Claim, &cid(&c)), Some(stamp(false, t2, "key-revoked")));
}

// ---------------------------------------------------------------- grants

fn grant(issued_by: &str, signers: &[u8]) -> SignedGrant {
    let g = Grant {
        actor: "ada".into(),
        scope: "notes".into(),
        tables: vec!["notes".into()],
        limits: GrantLimits {
            insert: 1,
            modify: 2,
            delete: 0,
        },
        max_level_touched: 1,
        max_loss_weight: 10,
        expires_ms: 9_000_000_000_000,
        instruction_ref: "ref-1".into(),
        instruction_hash: h(0x0f),
        issued_by: issued_by.into(),
    };
    let mut out = SignedGrant { grant: g, sigs: vec![] };
    let msg = cretula::evidence::grant_signing_message(&out.id().expect("id"));
    let mut blobs: Vec<Vec<u8>> = signers.iter().map(|s| sig_over(*s, &msg).blob()).collect();
    blobs.sort();
    out.sigs = blobs;
    out
}

#[test]
fn without_a_policy_a_grant_needs_its_second_signer() {
    let single = grant("maintainer", &[MNT]);
    let double = grant("owner", &[OWN, MNT]);
    let id = |g: &SignedGrant| g.id().expect("id");
    // Without a step policy: every grant is judged as one that needs a second signer.
    let mut s = store();
    s.run(&Step {
        rows: vec![row(&rec_of(&single, 101)), row(&rec_of(&double, 102))],
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Grant, &id(&single)), Some(stamp(false, s.time, "grant-role")));
    assert_eq!(s.stamp(ObjectCode::Grant, &id(&double)), Some(stamp(true, s.time, "")));
    // When the step policy says no second signer is needed, the single signature counts.
    let mut s = store();
    s.run(&Step {
        rows: vec![row(&rec_of(&single, 101))],
        policy: Some(&Approve),
        ..Step::default()
    });
    assert_eq!(s.stamp(ObjectCode::Grant, &id(&single)), Some(stamp(true, s.time, "")));
}

// ---------------------------------------------------------------- one evidence

#[test]
fn masking_and_adoption_read_one_evidence() {
    let mut s = store();
    let target = plain("notes", "n1", "secret", 61);
    let th = target.hash().expect("hash");
    let p = signed(purge(&[("notes", "n1", th)]), OWN);
    let (prec, pr) = claim_row(&p, 62);
    let adopt = Adopt {
        from: h(0x61),
        kind: AdoptKind::Write,
        table: "notes".into(),
        id: "n1".into(),
        field: None,
        to: h(0x62),
        by: h(0x63),
        reason: None,
        supersedes: None,
    };
    let revert = Revert {
        session: h(0x64),
        by_session: h(0x65),
        reason: "mistake".into(),
    };
    let out = s.run(&Step {
        rows: vec![row(&target), pr, row(&rec_of(&adopt, 63)), row(&rec_of(&revert, 64))],
        policy: Some(&Approve),
        ..Step::default()
    });
    let ev = &out.evidence;
    let facts = ev.purge_facts().expect("trust");
    let adopts = ev.adopt_policy();
    assert!(std::ptr::eq(facts.evidence(), adopts.evidence()));
    assert!(std::ptr::eq(facts.evidence(), ev));
    let hold = facts.hold(&prec).expect("hold");
    assert!(hold.stamp.counts);
    assert_eq!(hold.signer, Some(key(OWN)));
    assert_eq!(hold.targets, vec![("notes".to_owned(), "n1".to_owned(), th)]);
    assert_eq!(ev.stamp(ObjectCode::Claim, &cid(&p)), s.stamp(ObjectCode::Claim, &cid(&p)).as_ref());
    let pending = Pending {
        kind: PendingKind::Unattributed,
        first_ms: 1,
        origin_ms: 1,
        object: vec![],
        detail: vec![],
    };
    assert!(adopts.allows(&adopt, &pending));
    assert!(!adopts.allows_revert(&revert, &pending));
    assert_eq!(
        s.stamp(ObjectCode::Revert, &revert.id().expect("id")),
        Some(stamp(false, s.time, "revert-unconfirmed"))
    );
    let snap = s.b.snapshot().expect("snapshot");
    let decision = StepDecision::new(&facts);
    match decision.decide_in(&*snap, &prec, &[th]) {
        MaskVerdict::Partial { mask, waiting, .. } => {
            assert_eq!(mask, vec![th]);
            assert!(waiting.is_empty());
        }
        v => panic!("an authorized purge masks its stored target: {v:?}"),
    }

    // Without a step policy, adoptions are stamped `no-policy` and resolve nothing.
    let mut s2 = store();
    let out = s2.run(&Step {
        rows: vec![row(&rec_of(&adopt, 63))],
        ..Step::default()
    });
    let id = adopt.id().expect("id");
    assert_eq!(s2.stamp(ObjectCode::Adopt, &id), Some(stamp(false, s2.time, NO_POLICY)));
    assert!(!out.evidence.adopt_policy().allows(&adopt, &pending));
    // A later step consulting it reads the same stored stamp.
    let out = s2.run(&Step {
        consult: vec![(ObjectCode::Adopt, id)],
        ..Step::default()
    });
    assert_eq!(out.evidence.stamp(ObjectCode::Adopt, &id), s2.stamp(ObjectCode::Adopt, &id).as_ref());
}

/// The owner's purge of a stored target and its retraction arrive in one
/// step. With every `_reverts` mark readable the retraction releases the
/// purge. With a mark in force that is masked (its sessions unknown), the
/// step's evidence says so and the decision keeps the purge open: it
/// neither releases nor masks.
#[test]
fn an_unreadable_revert_mark_keeps_a_retracted_purge_open() {
    let target = plain("notes", "n1", "secret", 81);
    let th = target.hash().expect("hash");
    let p = signed(purge(&[("notes", "n1", th)]), OWN);
    let (prec, pr) = claim_row(&p, 82);
    let mut c = claim("retract", Subject::Claim(cid(&p)), "owner", vec![kv("reason", Value::Str("wrong".into()))]);
    c.supersedes = Some(cid(&p));
    let (_, rr) = claim_row(&signed(c, OWN), 83);
    let marker = rec_of(
        &Revert {
            session: h(0x91),
            by_session: h(0x92),
            reason: "mistake".into(),
        },
        84,
    );
    for masked_mark in [false, true] {
        let mut s = store();
        if masked_mark {
            let mh = marker.hash().expect("hash");
            let mut txn = s.b.begin(WriteClass::Normal, budget()).expect("begin");
            let full = marker.encode().expect("encode");
            txn.put_object(ObjKind::RECORD, &full).expect("put");
            txn.mask_object(&mh, &cretula::record::mask_bytes(&full).expect("mask")).expect("masked");
            let mut edits = j1_step::GateEdits::default();
            edits.keep_mark("_reverts", &marker.id, &mh).expect("mark");
            s.gate = edits.write(&mut *txn, &s.gate).expect("write");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
            assert!(matches!(s.view().marks().values().next(), Some(Version::Masked(_))), "the mark in force reads as masked");
        }
        let out = s.run(&Step {
            rows: vec![row(&target), pr.clone(), rr.clone()],
            policy: Some(&Approve),
            ..Step::default()
        });
        let facts = out.evidence.purge_facts().expect("trust");
        let snap = s.b.snapshot().expect("snapshot");
        match (masked_mark, StepDecision::new(&facts).decide_in(&*snap, &prec, &[th])) {
            (false, MaskVerdict::Release { .. }) => {}
            (true, MaskVerdict::Hold { reason }) => assert_eq!(reason, "retract-in-doubt"),
            (m, v) => panic!("masked mark {m}: {v:?}"),
        }
    }
}

#[test]
fn without_a_trust_view_nothing_counts_and_purges_hold() {
    let mut s = store();
    let c = signed(confirm("ada", None, 1), ADA);
    let (_, r) = claim_row(&c, 71);
    let mut txn = s.b.begin(WriteClass::Normal, budget()).expect("begin");
    store_rows(&mut *txn, std::slice::from_ref(&r));
    let view = GateView::from_parts(s.gate, s.raw.clone(), None);
    assert!(view.trust().is_none());
    let reverted = BTreeSet::new();
    let rows = vec![r];
    let input = StepInput {
        event_ms: START,
        session: h(0x51),
        change_digest: h(0x52),
        view: &view,
        rows: &rows,
        raw_controls: &s.raw,
        batches: &[],
        context: &[],
        consult: &[],
        reverted: &reverted,
        policy: Some(&Approve),
    };
    let out = run_step(&*txn, &input).expect("step");
    assert!(out.evidence.purge_facts().is_none());
    assert_eq!(out.evidence.stamp(ObjectCode::Claim, &cid(&c)), Some(&stamp(false, START, TRUST_UNAVAILABLE)));
    let bad_time = StepInput { event_ms: 0, ..input };
    assert!(run_step(&*txn, &bad_time).is_err());
    assert_eq!(out.edits.keys().count(), 1);
    out.edits.write(&mut *txn, &s.gate).expect("write");
}

// ---------------------------------------------------------------- masking

#[test]
fn mask_target_refuses_another_key() {
    let mut b = MemBackend::new(history::engine_config([0x3A; 16], Hash::ZERO)).expect("mem");
    let mut txn = b.begin(WriteClass::Normal, budget()).expect("begin");
    let n1 = plain("notes", "n1", "secret", 81);
    let h1 = txn.put_object(ObjKind::RECORD, &n1.encode().expect("encode")).expect("put");
    let blob = txn.put_object(ObjKind::BLOB, b"not a record").expect("put");
    let repr = |t: &dyn BackendTxn| t.object(&h1).expect("object").expect("stored").repr;
    assert_eq!(mask_target(&mut *txn, "notes", "n2", &h1).expect("mask"), MaskTarget::TargetMismatch);
    assert_eq!(mask_target(&mut *txn, "other", "n1", &h1).expect("mask"), MaskTarget::TargetMismatch);
    assert_eq!(repr(&*txn), Repr::Full, "a version of another key is never masked");
    assert_eq!(mask_target(&mut *txn, "notes", "n1", &blob).expect("mask"), MaskTarget::TargetMismatch);
    assert_eq!(mask_target(&mut *txn, "notes", "n1", &h(0x99)).expect("mask"), MaskTarget::NotStored);
    assert_eq!(mask_target(&mut *txn, "notes", "n1", &h1).expect("mask"), MaskTarget::Masked);
    assert_eq!(repr(&*txn), Repr::Masked);
    assert_eq!(mask_target(&mut *txn, "notes", "n1", &h1).expect("mask"), MaskTarget::AlreadyMasked);
    assert_eq!(mask_target(&mut *txn, "notes", "n2", &h1).expect("mask"), MaskTarget::TargetMismatch);
}

// ---------------------------------------------------------------- one transaction

fn empty_state(gate: Hash, cursor: u8) -> J1State {
    let e = prolly::empty_root();
    J1State {
        id_len: 20,
        cursor: vec![cursor; 20],
        commit: h(0xC2),
        rule_version: j1_state::RULE_VERSION,
        config: h(0xC3),
        files: e,
        paths: e,
        open: e,
        closed: e,
        purged: e,
        gate,
    }
}

/// Test-only writer of the local state for a step whose pending set already
/// names a six-root replay state (`0x04`).
fn land_for_test(txn: &mut dyn BackendTxn, st: &Staged) {
    txn.set_local(LocalChange::SetPending(Some(st.state))).expect("pending");
    txn.set_local(LocalChange::SetReplayCursor(Some(st.cursor.clone()))).expect("cursor");
}

#[test]
fn anchor_controls_and_stamps_land_with_the_cursor_in_one_transaction() {
    let mut s = store();
    let c = signed(confirm("maintainer", None, 1), MNT);
    let (_, r) = claim_row(&c, 91);
    let changed = s.set_raw("_policy", "main", Some(plain("_policy", "main", "v1", 3)));
    let rows = vec![r, changed];
    let g = genesis();
    let leaf = AnchorLeaf::new(vec![g.clone(), next_statement(&g)]).expect("leaf");
    let mut state = empty_state(s.gate, 0xC1);
    {
        let mut txn = s.b.begin(WriteClass::Normal, budget()).expect("begin");
        store_rows(&mut *txn, &rows);
        let view = GateView::load(&*txn, &s.gate, &s.genesis, None).expect("view");
        let reverted = BTreeSet::new();
        let input = StepInput {
            event_ms: START,
            session: h(0x51),
            change_digest: h(0x52),
            view: &view,
            rows: &rows,
            raw_controls: &s.raw,
            batches: &[],
            context: &[],
            consult: &[],
            reverted: &reverted,
            policy: Some(&Approve),
        };
        let mut out = run_step(&*txn, &input).expect("step");
        out.edits.set_anchor(&leaf);
        let st = stage(&mut *txn, &out.edits, &mut state).expect("stage");
        assert_eq!(st.gate, state.gate);
        // Replay is the single writer of the pending set, in the same transaction.
        replay::set_state_keeping_roots(&mut *txn, st.state).expect("pending");
        txn.set_local(LocalChange::SetReplayCursor(Some(st.cursor))).expect("cursor");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let snap = s.b.snapshot().expect("snapshot");
    assert_eq!(j1_state::read_state(&*snap).expect("read"), Some(state.clone()));
    assert_eq!(snap.local().replay_cursor, Some(vec![0xC1; 20]));
    let mut seen = Vec::new();
    j1_state::scan_gate(&*snap, &state.gate, &mut |k, v| {
        seen.push((k, v));
        Ok(())
    })
    .expect("scan");
    let policy_hash = plain("_policy", "main", "v1", 3).hash().expect("hash");
    assert!(seen.iter().any(|(k, v)| *k == GateKey::Anchor && matches!(v, GateLeaf::Anchor(l) if *l == leaf)));
    assert!(seen.iter().any(|(k, v)| matches!(k, GateKey::Control { table, .. } if table == "_policy")
        && *v == GateLeaf::Control { version: policy_hash, masked: false }));
    assert!(seen.iter().any(|(k, v)| *k == GateKey::Stamp { object: ObjectCode::Claim, id: cid(&c) }
        && *v == GateLeaf::Stamp(stamp(true, START, ""))));
    assert!(j1_state::gate_objects(&*snap, &state.gate).expect("objects").contains(&policy_hash));
    drop(snap);

    // A transaction that never commits leaves gate, state, and cursor as
    // they were.
    let before = state.clone();
    {
        let mut txn = s.b.begin(WriteClass::Normal, budget()).expect("begin");
        let c2 = signed(confirm("maintainer", None, 2), MNT);
        let (_, r2) = claim_row(&c2, 92);
        let rows = vec![r2];
        store_rows(&mut *txn, &rows);
        let view = GateView::load(&*txn, &state.gate, &s.genesis, None).expect("view");
        let reverted = BTreeSet::new();
        let input = StepInput {
            event_ms: START + 1,
            session: h(0x51),
            change_digest: h(0x52),
            view: &view,
            rows: &rows,
            raw_controls: &s.raw,
            batches: &[],
            context: &[],
            consult: &[],
            reverted: &reverted,
            policy: Some(&Approve),
        };
        let out = run_step(&*txn, &input).expect("step");
        let mut next = empty_state(state.gate, 0xC9);
        let st = stage(&mut *txn, &out.edits, &mut next).expect("stage");
        land_for_test(&mut *txn, &st);
        assert_ne!(next.gate, before.gate);
    }
    let snap = s.b.snapshot().expect("snapshot");
    assert_eq!(j1_state::read_state(&*snap).expect("read"), Some(before));
    assert_eq!(snap.local().replay_cursor, Some(vec![0xC1; 20]));
}
