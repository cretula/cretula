// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Shared replay step core in `load_git`.
//!
//! - View time: a step's first stamps and its control rows
//!   are judged on the step-before view; a key the step's own anchor file
//!   adds does not count in that step, and counts in the next one.
//! - 19 (`BadSignature`): opens on a first stamp whose signature does not
//!   verify, keeps its stamp (written once, never judged again), and closes
//!   at a later step through an owner `void` that counts.
//! - 17 (`GuardUnconfirmed`): without a step policy a control change stays
//!   out of force and opens 17 for its event; the next step cannot approve
//!   it; it closes once the raw row returns to the effective one; a new
//!   change is a new event with a new id. With a policy that releases, the
//!   row is in force and nothing opens.
//! - One batch: a source failure after steps that stamped, released, and
//!   opened entries lands nothing.
//! - Guard step rule on every step (`Options::e8`): the A14 window at its
//!   edge (±1 ms, 10,000 and 10,001 fifths, the own score with its
//!   header, 1100.2), A15's baseline from earlier steps only, 16 on the
//!   rules in force (a raw loosening does not close it), 17 for an event
//!   that needs a confirmation (closed once nothing of it remains), 18 and
//!   grant usage (only rises, a new grant does not close 18), 20, and the
//!   same usage however the history is cut into batches.
//! - Step-before levels and pending lifecycle: A1, A7, and grant limits read
//!   the step-before levels (unverified without a grade); a later confirmation
//!   and re-judgment under the effective policy close 17 and 20; 16, 17, and
//!   20 recur with the event's time; `claim-future` enforcement; an `allow`
//!   step with a confirmation that does not count reports a diagnostic.
//!
//! Every key here is made from a fixed test seed and is test only.

#![cfg(feature = "store")]

mod e4_common;
mod replay_common;

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{AnchorStatement, Claim, NAMESPACE, PublicKey, Sig, SignedClaim, Subject, TrustView, VOID_NS};
use cretula::hash::sha256::sha256;
use cretula::j1_state::{GateKey, ObjectCode};
use cretula::j1_step::{self, ControlChange, GateView, StepPolicy};
use cretula::prolly;
use cretula::hashing::StoreNodes;
use cretula::record::{Field, Record};
use cretula::replay::{self, Options, PendingKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendConfig, BackendRead};
use cretula::systables::{self, SignedGrant, SystemRecord};
use cretula::commit::State;
use cretula::evidence::{Scope as SealScope, Seal, grant_signing_message};
use cretula::guard::invariant::{Rule, RuleKind, Strength};
use cretula::guard::{ConfirmBody, DetectorsRow, GuardRow, Severity, Verdict};
use cretula::rules::{Bound, ClaimCond, Cond, Level, Policy};
use cretula::j1_events::format_fifths;
use cretula::j1_state::GrantUsage;
use cretula::session::{Session, SessionKind};
use cretula::systables::{Grant, GrantLimits};
use e4_common::{public_key, seed, sshsig_sign};
use replay_common::{Fake, T0, anchor_file, at, edit, edits, file, header, header_file, hex, system_file};

// Test-only seeds.
const OWN: u8 = 0x22;
const MNT: u8 = 0x44;
const MNT2: u8 = 0x45;
const ADA: u8 = 0x51;

type Edit = (String, Option<Vec<u8>>);

fn epk(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn keys(seeds: &[u8]) -> Vec<PublicKey> {
    let mut k: Vec<PublicKey> = seeds.iter().map(|s| epk(*s)).collect();
    k.sort_by_key(PublicKey::bytes);
    k
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

fn signed_statement(mut a: AnchorStatement, signer: u8) -> AnchorStatement {
    a.sigs.clear();
    let msg = a.signing_message().expect("msg");
    a.sigs = vec![sig_over(signer, &msg)];
    a
}

fn a0() -> AnchorStatement {
    signed_statement(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&[OWN]),
            maintainer_keys: keys(&[MNT]),
            release_keys: vec![],
            automation_keys: vec![],
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        OWN,
    )
}

/// `a0` and `a1`, which adds `MNT2` as a maintainer key.
fn chain2() -> Vec<AnchorStatement> {
    let s0 = a0();
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = keys(&[MNT, MNT2]);
    vec![s0, signed_statement(s1, OWN)]
}

fn anchor_edit(s: &[AnchorStatement]) -> Edit {
    let ce: Vec<Vec<u8>> = s.iter().map(|x| x.encode().expect("encode")).collect();
    edit(anchor_file(&ce))
}

fn cfg() -> BackendConfig {
    replay::engine_config([0x72; 16], a0().id().expect("genesis"))
}

fn mem() -> MemBackend {
    MemBackend::new(cfg()).expect("mem")
}

fn record(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .map(|(n, v)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("{table}/{id}/{n}/{v:?}").as_bytes())[..16]);
                Field { name: n.to_owned(), nonce, value: v }
            })
            .collect(),
    }
}

fn actor_rec(name: &str, k: u8) -> Record {
    record("_actors", name, vec![("family", Value::Str("ed".into())), ("keys", Value::List(vec![Value::Bytes(epk(k).bytes())]))])
}

/// An owner `void` naming the claim `target`.
fn void(target: &Hash, n: i64) -> Claim {
    Claim {
        kind: "void".to_owned(),
        subject: Subject::Key {
            ns: VOID_NS.to_owned(),
            key: format!("claim:{}", target.to_hex()),
        },
        actor: "owner".to_owned(),
        valid_ms: 1_000 + n,
        body: vec![("n".to_owned(), Value::Int(n))],
        session: Hash(sha256(format!("session/{n}").as_bytes())),
        supersedes: None,
    }
}

/// A maintainer's retraction of the claim `target`.
fn retract(target: &Hash, n: i64) -> Claim {
    Claim {
        kind: "retract".to_owned(),
        subject: Subject::Claim(*target),
        actor: "maintainer".to_owned(),
        valid_ms: 1_000 + n,
        body: vec![("reason".to_owned(), Value::Str("wrong".into()))],
        session: Hash(sha256(format!("session/{n}").as_bytes())),
        supersedes: Some(*target),
    }
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim { sig: Some(sig_over(by, &msg)), claim: c }
}

/// Signed by `by`, then changed: the signature no longer verifies.
fn tampered(c: Claim, by: u8) -> SignedClaim {
    let mut s = signed(c, by);
    s.claim.valid_ms += 1;
    s
}

/// The file of `c`'s session (one claim per session here).
fn claim_file(c: &SignedClaim) -> Edit {
    let tag = c.claim.id().expect("id").to_hex();
    let mut i = 0u32;
    let r = c
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("claim record");
    let (scope, name) = systables::session_bucket(&c.claim.session);
    edit((format!("db/_claims/{scope}/{name}.vtx"), file("_claims", &scope, &[r])))
}

fn opts() -> Options<'static> {
    Options::new(1)
}

/// A step policy that answers yes to everything.
struct ReleaseAll;

impl StepPolicy for ReleaseAll {
    fn first_verdict(&self, _: Option<&TrustView>, _: ObjectCode, _: &Hash, _: &Record) -> Option<&'static str> {
        None
    }

    fn need_second(&self, _: &SignedGrant) -> bool {
        false
    }

    fn release(&self, _: &ControlChange) -> bool {
        true
    }
}

static RELEASE_ALL: ReleaseAll = ReleaseAll;

fn released_opts() -> Options<'static> {
    Options {
        step: Some(cretula::replay::StepRule::custom(&RELEASE_ALL)),
        policy: Hash([0x5a; 32]),
        ..Options::new(1)
    }
}

/// A Git line: `(name, commit)` oldest first.
struct Line {
    g: Fake,
    tips: Vec<(&'static str, Vec<u8>)>,
}

impl Line {
    fn new(first: &[Edit]) -> Line {
        let mut g = Fake::new(20);
        let hd = header("ada", &[("notes", "n1")], &[]);
        let mut e = vec![edit(header_file(&hd)), edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("one".into()))])]))];
        e.extend(first.iter().cloned());
        let c = g.child(None, T0, &edits(&e));
        Line { g, tips: vec![("G", c)] }
    }

    fn push(&mut self, name: &'static str, e: &[Edit]) {
        let tip = self.tips.last().expect("tip").1.clone();
        let secs = T0 + 10 * self.tips.len() as i64;
        let c = self.g.child(Some(&tip), secs, &edits(e));
        self.tips.push((name, c));
    }

    fn rev(&self, name: &str) -> String {
        hex(&self.tips.iter().find(|(n, _)| *n == name).expect("step").1)
    }

    fn load(&mut self, b: &mut dyn Backend, name: &str, o: &Options<'_>) -> cretula::Result<replay::LoadReport> {
        let rev = self.rev(name);
        replay::load_git(b, &mut self.g, &rev, o)
    }
}

fn open_ids(r: &dyn BackendRead, kind: PendingKind) -> Vec<(Hash, i64, Vec<Vec<u8>>)> {
    replay::open_pending(r)
        .expect("open")
        .into_iter()
        .filter(|p| p.kind == kind)
        .map(|p| (p.id(), p.first_ms, p.object.clone()))
        .collect()
}

fn closed_ids(r: &dyn BackendRead, kind: PendingKind) -> Vec<(Hash, i64)> {
    replay::closed_pending(r)
        .expect("closed")
        .into_iter()
        .filter(|(p, _)| p.kind == kind)
        .map(|(p, t)| (p.id(), t))
        .collect()
}

fn gate_of(b: &dyn Backend) -> Hash {
    let s = b.snapshot().expect("snap");
    replay::state(&*s).expect("state").expect("replayed").gate
}

fn stamp_of(b: &dyn Backend, id: &Hash) -> Option<cretula::j1_state::Stamp> {
    let s = b.snapshot().expect("snap");
    let gate = replay::state(&*s).expect("state").expect("replayed").gate;
    j1_step::stored_stamp(&*s, &gate, ObjectCode::Claim, id).expect("stamp")
}

fn effective_controls(b: &dyn Backend) -> Vec<(String, String)> {
    let s = b.snapshot().expect("snap");
    let gate = gate_of(b);
    let v = GateView::load(&*s, &gate, &a0().id().expect("genesis"), None).expect("view");
    v.controls().keys().cloned().collect()
}

// ---------------------------------------------------------------- view time and 19

#[test]
fn a_key_the_step_adds_does_not_count_in_that_step_and_19_closes_by_an_owner_void() {
    let c = chain2();
    let early = signed(retract(&Hash([0x77; 32]), 1), MNT2);
    let early_id = early.claim.id().expect("id");
    let mut line = Line::new(&[anchor_edit(&c[..1])]);
    // The step that adds MNT2 brings a retraction signed by MNT2.
    line.push("adds-key", &[anchor_edit(&c), claim_file(&early)]);
    // The next step: MNT2 is in force; the owner voids the early one.
    let late = signed(retract(&Hash([0x76; 32]), 2), MNT2);
    let late_id = late.claim.id().expect("id");
    let fix = signed(void(&early_id, 3), OWN);
    line.push("void", &[claim_file(&late), claim_file(&fix)]);
    // The early claim's file goes and comes back: no second judgement.
    line.push("gone", &[(claim_file(&early).0, None)]);
    line.push("back", &[claim_file(&early)]);

    let mut b = mem();
    line.load(&mut b, "adds-key", &opts()).expect("load");
    let st = stamp_of(&b, &early_id).expect("stamped");
    assert!(!st.verdict, "a key the step's own anchor file adds does not count in that step: {st:?}");
    assert_eq!(st.reason, "bad-signature");
    let s = b.snapshot().expect("snap");
    let open19 = open_ids(&*s, PendingKind::BadSignature);
    assert_eq!(open19.len(), 1, "{open19:?}");
    assert_eq!(open19[0].2, vec![vec![ObjectCode::Claim.code()], early_id.0.to_vec()]);
    let first19 = open19[0].clone();
    drop(s);

    line.load(&mut b, "void", &opts()).expect("load");
    let st2 = stamp_of(&b, &late_id).expect("stamped");
    assert!(st2.verdict, "in the next step the key counts: {st2:?}");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::BadSignature).is_empty(), "an owner void that counts closes 19");
    let closed = closed_ids(&*s, PendingKind::BadSignature);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].0, first19.0, "the same id closes");
    assert!(closed[0].1 > first19.1, "closed at a later step");
    drop(s);

    line.load(&mut b, "back", &opts()).expect("load");
    assert_eq!(stamp_of(&b, &early_id), Some(st), "a stamp is written once");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::BadSignature).is_empty(), "the old object does not open again");
}

#[test]
fn a_bad_signature_voided_in_its_own_step_closes_at_the_next_step() {
    let bad = tampered(void(&Hash([0x78; 32]), 3), OWN);
    let bad_id = bad.claim.id().expect("id");
    let fix = signed(void(&bad_id, 4), OWN);
    let mut line = Line::new(&[anchor_edit(&chain2()[..1])]);
    line.push("both", &[claim_file(&bad), claim_file(&fix)]);
    line.push("quiet", &[edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("two".into()))])]))]);
    let mut b = mem();
    line.load(&mut b, "both", &opts()).expect("load");
    assert_eq!(stamp_of(&b, &bad_id).expect("stamp").reason, "bad-signature");
    let s = b.snapshot().expect("snap");
    let first = open_ids(&*s, PendingKind::BadSignature);
    assert_eq!(first.len(), 1, "a same-step relief leaves 19 open");
    drop(s);
    line.load(&mut b, "quiet", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::BadSignature).is_empty(), "the owner void still stands at the next step: 19 closes");
    assert!(closed_ids(&*s, PendingKind::BadSignature).iter().any(|(id, _)| *id == first[0].0));
}

#[test]
fn a_void_that_came_first_closes_a_bad_object_that_comes_later() {
    let bad = tampered(void(&Hash([0x7a; 32]), 6), OWN);
    let bad_id = bad.claim.id().expect("id");
    let fix = signed(void(&bad_id, 7), OWN);
    let mut line = Line::new(&[anchor_edit(&chain2()[..1])]);
    line.push("void", &[claim_file(&fix)]);
    line.push("bad", &[claim_file(&bad)]);
    line.push("quiet", &[edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("three".into()))])]))]);
    let mut b = mem();
    line.load(&mut b, "bad", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let first = open_ids(&*s, PendingKind::BadSignature);
    assert_eq!(first.len(), 1, "the bad object opens 19 when it comes");
    drop(s);
    line.load(&mut b, "quiet", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::BadSignature).is_empty(), "the earlier void stands: 19 closes");
    assert!(closed_ids(&*s, PendingKind::BadSignature).iter().any(|(id, _)| *id == first[0].0));
}

#[test]
fn without_a_policy_a_control_step_that_keeps_no_candidate_opens_no_17() {
    // The raw row goes back to the effective one (none): the step touches a
    // control row but keeps nothing out of force, so nothing of it blocks.
    let row = at("_actors", "_", &[actor_rec("ada", ADA)]);
    let mut line = Line::new(&[anchor_edit(&chain2()[..1]), edit(row.clone())]);
    line.push("back", &[(row.0.clone(), None)]);
    let mut b = mem();
    line.load(&mut b, "back", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardUnconfirmed).is_empty(), "no empty 17");
    assert_eq!(closed_ids(&*s, PendingKind::GuardUnconfirmed).len(), 1, "only the first event's, closed");
}

// ---------------------------------------------------------------- 17

#[test]
fn pending_17_holds_a_control_change_and_closes_when_the_raw_row_returns() {
    let row = at("_actors", "_", &[actor_rec("ada", ADA)]);
    let mut line = Line::new(&[anchor_edit(&chain2()[..1]), edit(row.clone())]);
    line.push("next", &[edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("two".into()))])]))]);
    line.push("back", &[(row.0.clone(), None)]);
    line.push("again", &[edit(row.clone())]);

    let mut b = mem();
    line.load(&mut b, "G", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let first = open_ids(&*s, PendingKind::GuardUnconfirmed);
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(first[0].2.len(), 2, "session and change_digest");
    drop(s);
    assert!(effective_controls(&b).is_empty(), "without a policy no control row takes effect");

    // The next step changes no control row: it cannot approve the first.
    line.load(&mut b, "next", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::GuardUnconfirmed), first, "still open, same id");
    drop(s);
    assert!(effective_controls(&b).is_empty());

    // The raw row goes: nothing of the event is kept any more.
    line.load(&mut b, "back", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let closed = closed_ids(&*s, PendingKind::GuardUnconfirmed);
    assert!(closed.iter().any(|(id, _)| *id == first[0].0), "{closed:?}");
    let back_open = open_ids(&*s, PendingKind::GuardUnconfirmed);
    drop(s);

    // The same row again is a new event: a new id; the old one stays closed.
    line.load(&mut b, "again", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let again = open_ids(&*s, PendingKind::GuardUnconfirmed);
    let new: Vec<_> = again.iter().filter(|e| !back_open.contains(e)).collect();
    assert_eq!(new.len(), 1, "{again:?}");
    assert_ne!(new[0].0, first[0].0, "a recurrence takes a new id");
    assert!(closed_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, _)| *id == first[0].0));
}

#[test]
fn with_a_policy_that_releases_the_row_is_in_force_and_nothing_opens() {
    let mut line = Line::new(&[anchor_edit(&chain2()[..1]), edit(at("_actors", "_", &[actor_rec("ada", ADA)]))]);
    let mut b = mem();
    line.load(&mut b, "G", &released_opts()).expect("load");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardUnconfirmed).is_empty());
    drop(s);
    assert_eq!(effective_controls(&b), vec![("_actors".to_owned(), "ada".to_owned())]);
    // The leaf names the exact raw version.
    let s = b.snapshot().expect("snap");
    let key = GateKey::Control { table: "_actors".into(), id: "ada".into() }.encode().expect("key");
    let leaf = prolly::get(&StoreNodes(&*s), &gate_of(&b), &key).expect("get").expect("leaf");
    assert_eq!(leaf, actor_rec("ada", ADA).hash().expect("hash"));
}

#[test]
fn with_a_policy_a_declared_control_step_leaves_nothing_blocking() {
    let p = cretula::rules::Policy::build(
        vec![cretula::rules::Level {
            id: 0,
            name: "D0".into(),
            require: None,
        }],
        vec![],
        std::collections::BTreeMap::new(),
    )
    .expect("policy");
    let mut g = Fake::new(20);
    let hd = header("ada", &[("_actors", "ada"), ("_policy", "main"), ("notes", "n1")], &[]);
    let e = vec![
        edit(header_file(&hd)),
        edit(at("_actors", "_", &[actor_rec("ada", ADA)])),
        edit(at("_policy", "_", &[record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])])),
        edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("one".into()))])])),
        anchor_edit(&chain2()[..1]),
    ];
    let c = g.child(None, T0, &edits(&e));
    let c = g.child(Some(&c), T0 + 10, &edits(&[anchor_edit(&chain2())]));
    let mut b = mem();
    replay::load_git(&mut b, &mut g, &hex(&c), &released_opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let open: Vec<(String, Vec<String>)> = replay::open_pending(&*s)
        .expect("open")
        .into_iter()
        .map(|p| (p.kind.name().to_owned(), p.object.iter().map(|o| hex(o)).collect()))
        .collect();
    assert!(open.is_empty(), "{open:?}");
    drop(s);
    assert_eq!(effective_controls(&b).len(), 2);
}

#[test]
fn without_a_policy_the_same_history_differs_only_in_the_gate_and_the_ledger() {
    let mut line = Line::new(&[anchor_edit(&chain2()[..1]), edit(at("_actors", "_", &[actor_rec("ada", ADA)]))]);
    let mut a = mem();
    let mut b = mem();
    let ra = line.load(&mut a, "G", &opts()).expect("load");
    let rb = line.load(&mut b, "G", &released_opts()).expect("load");
    assert_eq!(ra.steps[0].commit, rb.steps[0].commit, "the engine commit does not depend on the policy");
    assert_ne!(ra.steps[0].replay_id, rb.steps[0].replay_id);
    assert_eq!(ra.blocking, rb.blocking + 1, "only 17 differs");
}

// ---------------------------------------------------------------- one batch

#[test]
fn a_source_failure_after_judged_steps_lands_nothing() {
    let bad = tampered(void(&Hash([0x79; 32]), 5), OWN);
    let mut line = Line::new(&[anchor_edit(&chain2()[..1])]);
    line.push("one", &[claim_file(&bad), edit(at("_actors", "_", &[actor_rec("ada", ADA)]))]);
    line.push("two", &[edit(at("notes", "_", &[record("notes", "n1", vec![("t", Value::Str("x".into()))])]))]);
    let mut b = mem();
    line.load(&mut b, "G", &opts()).expect("load");
    let before = b.snapshot().expect("snap").local().clone();
    let head = b.snapshot().expect("snap").head();
    line.g.fail_at = Some(line.tips[2].1.clone());
    assert!(line.load(&mut b, "two", &opts()).is_err());
    let s = b.snapshot().expect("snap");
    assert_eq!(s.head(), head, "the head did not move");
    assert_eq!(*s.local(), before, "pending set, cursor, and limits are the batch's start");
    assert!(open_ids(&*s, PendingKind::BadSignature).is_empty());
    drop(s);
    line.g.fail_at = None;
    line.load(&mut b, "two", &opts()).expect("retry");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::BadSignature).len(), 1);
    assert_eq!(open_ids(&*s, PendingKind::GuardUnconfirmed).len(), 1);
}

#[test]
fn a_pending_entry_of_kinds_16_to_21_must_have_its_kinds_shape() {
    // The decoder reads j1_pending's shapes: 17 with one part is damage.
    let mut line = Line::new(&[anchor_edit(&chain2()[..1]), edit(at("_actors", "_", &[actor_rec("ada", ADA)]))]);
    let mut b = mem();
    line.load(&mut b, "G", &opts()).expect("load");
    let s = b.snapshot().expect("snap");
    let p = replay::open_pending(&*s).expect("open").into_iter().find(|p| p.kind == PendingKind::GuardUnconfirmed).expect("17");
    assert!(cretula::j1_pending::Object::parse(cretula::j1_pending::Kind::GuardUnconfirmed, &p.object).is_ok());
    assert_eq!(p.id(), cretula::j1_pending::pending_id(17, p.first_ms, p.origin_ms, &p.object));
    assert!(PendingKind::GuardUnconfirmed.blocks() && PendingKind::BadSignature.blocks());
    assert_eq!(PendingKind::from_code(19), Some(PendingKind::BadSignature));
}

// ---------------------------------------------------------------- guard step rule on every step

/// Every record here has `w` 1, 2, or 3: the scope every header declares, so A12
/// stays quiet and a step without another finding is `allow`.
const SCOPE: &str = "w in (1, 2, 3)";

/// A real header of `actor` (`tag` makes it a new session) declaring
/// `touched` and `deletes`, with [`SCOPE`].
fn hdr(actor: &str, tag: &str, touched: &[(String, String)], deletes: &[(String, String)], grant: Option<Hash>) -> Session {
    let mut t = touched.to_vec();
    t.sort();
    let mut d = deletes.to_vec();
    d.sort();
    Session {
        actor: actor.to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant,
        instruction_ref: format!("test:{tag}"),
        instruction_hash: Hash(sha256(tag.as_bytes())),
        tool: "test".to_owned(),
        proposal_hash: None,
        scope: Some(SCOPE.to_owned()),
        touched: t,
        deletes: d
            .into_iter()
            .map(|(table, id)| cretula::session::Deletion {
                table,
                id,
                reason: "cleanup".to_owned(),
            })
            .collect(),
        started_ms: T0 * 1000,
    }
}

fn note(id: &str, w: i64) -> Record {
    record("notes", id, vec![("w", Value::Int(w))])
}

fn keys_of(recs: &[Record]) -> Vec<(String, String)> {
    recs.iter().map(|r| (r.table.clone(), r.id.clone())).collect()
}

/// `n` notes `<scope>NNNNN` of value `w`, in their own file.
fn notes(scope: &str, n: usize, w: i64) -> Vec<Record> {
    (0..n).map(|i| note(&format!("{scope}{i:05}"), w)).collect()
}

/// One step of `actor`: `n` new notes (`n` fifths) and its header (one).
fn insert_step(actor: &str, tag: &str, n: usize) -> Vec<Edit> {
    let recs = notes(tag, n, 1);
    vec![edit(header_file(&hdr(actor, tag, &keys_of(&recs), &[], None))), edit(at("notes", tag, &recs))]
}

/// A Git line judged by the guard step rule, its first commit carrying the anchor.
struct E8Line {
    g: Fake,
    tips: Vec<(&'static str, Vec<u8>)>,
}

impl E8Line {
    fn new(secs: i64, first: &[Edit]) -> E8Line {
        let mut g = Fake::new(20);
        let mut e = vec![anchor_edit(&chain2()[..1])];
        e.extend(first.iter().cloned());
        let c = g.child(None, secs, &edits(&e));
        E8Line { g, tips: vec![("G", c)] }
    }

    fn root(secs: i64) -> E8Line {
        E8Line::new(secs, &[edit(header_file(&hdr("root", "g", &[], &[], None)))])
    }

    fn push(&mut self, name: &'static str, secs: i64, e: &[Edit]) {
        let tip = self.tips.last().expect("tip").1.clone();
        let c = self.g.child(Some(&tip), secs, &edits(e));
        self.tips.push((name, c));
    }

    fn load(&mut self, b: &mut dyn Backend, name: &str) -> replay::LoadReport {
        let rev = hex(&self.tips.iter().find(|(n, _)| *n == name).expect("step").1);
        replay::load_git(b, &mut self.g, &rev, &Options::e8(1)).expect("load")
    }
}

fn judged(st: &replay::StepReport) -> &replay::E8Summary {
    st.e8.as_ref().expect("judged by guard step rule")
}

fn codes(e: &replay::E8Summary) -> Vec<&str> {
    e.reasons.iter().map(|(c, _, _)| c.as_str()).collect()
}

fn blocking(b: &dyn Backend) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let s = b.snapshot().expect("snap");
    replay::open_pending(&*s).expect("open").into_iter().filter(|p| p.kind.blocks()).map(|p| (p.kind.name(), p.object)).collect()
}

/// W (the event at the window's edge), a, b, c of 2,000 fifths each, the
/// header-only step d of one fifth, and F of 2,000, 24 h after W's second.
/// With `w_first`, W is the first commit (`t − 24h` exactly); otherwise W
/// follows a commit of the same second and lands 1 ms later.
fn window_line(w_first: bool, with_d: bool) -> E8Line {
    let s = T0 + 1_000;
    let mut line = if w_first {
        E8Line::new(s, &insert_step("ada", "w", 1999))
    } else {
        let mut l = E8Line::root(s);
        l.push("W", s, &insert_step("ada", "w", 1999));
        l
    };
    for (i, tag) in ["a", "b", "c"].into_iter().enumerate() {
        line.push("x", s + 10 + i as i64, &insert_step("ada", tag, 1999));
    }
    if with_d {
        line.push("d", s + 20, &[edit(header_file(&hdr("ada", "d", &[], &[], None)))]);
    }
    line.push("F", s + 86_400, &insert_step("ada", "f", 1999));
    line
}

#[test]
fn the_a14_window_at_its_edge_and_10000_against_10001_fifths() {
    for (w_first, with_d, sum, hit) in [(false, true, 10_001, true), (false, false, 10_000, false), (true, true, 8_001, false)] {
        let what = format!("w_first {w_first}, d {with_d}");
        let mut line = window_line(w_first, with_d);
        let mut b = mem();
        let r = line.load(&mut b, "F");
        for st in &r.steps[..r.steps.len() - 1] {
            let e = judged(st);
            assert_eq!(e.verdict, Verdict::Allow, "{what}: {:?}", codes(e));
        }
        let e = judged(r.steps.last().expect("F"));
        assert_eq!(e.own_fifths, 2_000, "{what}: 1,999 inserts and the nominal header");
        assert_eq!(e.window_sum, sum, "{what}");
        assert_eq!(codes(e).contains(&"a14-rate"), hit, "{what}: {:?}", codes(e));
        let open = blocking(&b);
        if hit {
            assert_eq!(e.verdict, Verdict::Confirm(Severity::High), "{what}");
            assert_eq!(open.len(), 1, "{what}: {open:?}");
            assert_eq!(open[0].0, "GuardUnconfirmed");
            assert_eq!(open[0].1[1], e.change_digest.0.to_vec(), "{what}: F's event");
        } else {
            assert_eq!(e.verdict, Verdict::Allow, "{what}: {:?}", codes(e));
            assert!(open.is_empty(), "{what}: {open:?}");
        }
    }
}

#[test]
fn the_own_score_counts_the_nominal_header_1100_2_and_17_closes_once_nothing_of_the_event_remains() {
    let first = notes("m", 1100, 1);
    let mut line = E8Line::new(T0, &[edit(header_file(&hdr("root", "g", &keys_of(&first), &[], None))), edit(at("notes", "m", &first))]);
    let x = notes("m", 1100, 2);
    line.push("X", T0 + 10, &[edit(header_file(&hdr("ada", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))]);
    let y = notes("m", 1100, 3);
    line.push("Y", T0 + 20, &[edit(header_file(&hdr("bob", "y", &keys_of(&y), &[], None))), edit(at("notes", "m", &y))]);
    let mut b = mem();
    let r = line.load(&mut b, "X");
    let e = judged(r.steps.last().expect("X"));
    assert_eq!(e.own_fifths, 5_501, "1,100 modifies and the header");
    assert_eq!(format_fifths(e.own_fifths), "1100.2");
    assert_eq!(e.window_sum, 5_501);
    assert_eq!(e.verdict, Verdict::Confirm(Severity::Low), "{:?}", codes(e));
    assert!(codes(e).contains(&"a1-blast-radius"), "{:?}", codes(e));
    let s = b.snapshot().expect("snap");
    let x17 = open_ids(&*s, PendingKind::GuardUnconfirmed);
    assert_eq!(x17.len(), 1, "{x17:?}");
    drop(s);
    line.load(&mut b, "Y");
    let s = b.snapshot().expect("snap");
    assert!(closed_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, _)| *id == x17[0].0), "X's values are all gone");
    let now = open_ids(&*s, PendingKind::GuardUnconfirmed);
    assert_eq!(now.len(), 1, "Y's own");
    assert_ne!(now[0].0, x17[0].0);
}

fn snapshot_seal(db_root: Hash) -> Seal {
    let state = State {
        db_root,
        level_roots: Vec::new(),
    };
    let mut s = Seal {
        scope: SealScope::Snapshot,
        root: state.hash().expect("state hash"),
        state: Some(state),
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "owner".to_owned(),
        time_ms: 1,
        sig: sig_over(OWN, b"placeholder"),
    };
    let msg = s.signing_message().expect("msg");
    s.sig = sig_over(OWN, &msg);
    s
}

#[test]
fn a15_takes_a_snapshot_seal_of_an_earlier_step_never_the_step_that_brings_it() {
    let mut line = E8Line::root(T0);
    line.push("K", T0 + 10, &insert_step("ada", "k", 3));
    let mut b = mem();
    line.load(&mut b, "K");
    let root_k = b.snapshot().expect("snap").head().db_root;
    let seal = snapshot_seal(root_k);
    let sid = seal.id().expect("id");
    line.push("S", T0 + 20, &[
        edit(header_file(&hdr("root", "s", &[("_seals".to_owned(), sid.to_hex())], &[], None))),
        edit(system_file(&seal, "seal")),
    ]);
    line.push("T", T0 + 30, &insert_step("ada", "t", 1));
    let stray = snapshot_seal(Hash([0x5e; 32]));
    line.push("U", T0 + 40, &[
        edit(header_file(&hdr("root", "u", &[("_seals".to_owned(), stray.id().expect("id").to_hex())], &[], None))),
        edit(system_file(&stray, "stray")),
    ]);
    let r = line.load(&mut b, "U");
    let (s, t, u) = (judged(&r.steps[0]), judged(&r.steps[1]), judged(&r.steps[2]));
    assert!(!s.drift_measured, "the step that brings the seal is not its own baseline");
    assert!(s.diagnostics.is_empty(), "it binds to K");
    assert!(t.drift_measured, "the next step measures A15 against K");
    assert!(u.drift_measured, "the earlier seal stays the baseline");
    assert_eq!(u.diagnostics, vec!["seal-unbound"], "a seal of no earlier root is a diagnosis only");
    assert!(blocking(&b).is_empty(), "{:?}", blocking(&b));
}

#[test]
fn twenty_opens_on_a_reject_no_confirmation_lifts_and_closes_once_its_impact_is_gone() {
    let mut line = E8Line::root(T0);
    let r1 = notes("r", 3, 1);
    line.push("R", T0 + 10, &[edit(header_file(&hdr("ada", "r", &keys_of(&r1), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r1))]);
    let r2 = notes("r", 3, 2);
    line.push("Q", T0 + 20, &[edit(header_file(&hdr("bob", "q", &keys_of(&r2), &[], None))), edit(at("notes", "r", &r2))]);
    let mut b = mem();
    let r = line.load(&mut b, "R");
    let e = judged(r.steps.last().expect("R"));
    assert_eq!(e.verdict, Verdict::Reject, "{:?}", codes(e));
    let missing = e.reasons.iter().find(|(c, _, _)| c == "grant-missing").expect("grant-missing").1;
    let s = b.snapshot().expect("snap");
    let twenty = open_ids(&*s, PendingKind::GuardRejected);
    assert!(twenty.iter().any(|(_, _, o)| o[1] == missing.0.to_vec()), "{twenty:?}");
    assert!(open_ids(&*s, PendingKind::GrantExceeded).is_empty());
    assert!(open_ids(&*s, PendingKind::GuardUnconfirmed).is_empty(), "a reject is 20's, not 17's");
    drop(s);
    let r = line.load(&mut b, "Q");
    assert_eq!(judged(&r.steps[0]).verdict, Verdict::Allow);
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardRejected).is_empty(), "nothing R wrote remains");
    let closed = closed_ids(&*s, PendingKind::GuardRejected);
    assert!(twenty.iter().all(|(id, _, _)| closed.iter().any(|(c, _)| c == id)));
}

/// A P1 judge that finds nothing: the purge scan alone is under test.
struct QuietJudge;

impl cretula::trash::PurgeJudge for QuietJudge {
    fn dims(&self, _: &dyn BackendRead) -> cretula::Result<cretula::guard::Dims> {
        Ok(cretula::guard::Dims::new())
    }

    fn active_controls(&self, _: &dyn BackendRead) -> cretula::Result<std::collections::BTreeSet<Hash>> {
        Ok(std::collections::BTreeSet::new())
    }

    fn guarded_tables(&self, _: &dyn BackendRead) -> cretula::Result<std::collections::BTreeSet<String>> {
        Ok(std::collections::BTreeSet::new())
    }

    fn judge(&self, _: &dyn BackendRead, st: &cretula::trash::P1Step<'_>, _: &[(SignedClaim, Hash)]) -> cretula::Result<cretula::trash::P1Judged> {
        use cretula::guard::{Entry, Op, PolicyRoots, Report};
        let n = &st.step.nominal;
        let report = Report::new(Op::plain(n.kind, Entry::Purge), n.session, &n.actor, &n.instruction_ref, PolicyRoots::default(), Hash([0x32; 32]), st.step.change_digest()?, st.db_root);
        Ok(cretula::trash::P1Judged { report, confirmations: Vec::new(), approval: cretula::guard::authorization::Approval::NotNeeded })
    }

    fn owner_may_sign(&self, _: &dyn BackendRead, _: &PublicKey) -> bool {
        false
    }
}

/// Mythos C-1: a 20 keeps its event record (`0x00 ‖ 0x01 ‖ CE`), and the
/// record keeps the actors of the step's new headers in the clear. A purge
/// of a value equal to such an actor cannot erase the entry (P1 does not
/// change it and the rewrite copies it): the preview lists it.
#[test]
fn mythos_c1_a_20_holding_a_target_actor_is_listed_as_unerasable() {
    let mut line = E8Line::root(T0);
    let mut r1 = notes("r", 3, 1);
    let who = record("notes", "who", vec![("w", Value::Int(1)), ("by", Value::Str("ada".into()))]);
    r1.push(who.clone());
    line.push("R", T0 + 10, &[edit(header_file(&hdr("ada", "r", &keys_of(&r1), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r1))]);
    let mut b = mem();
    let r = line.load(&mut b, "R");
    assert_eq!(judged(r.steps.last().expect("R")).verdict, Verdict::Reject);
    let s = b.snapshot().expect("snap");
    let twenty: Vec<_> = replay::open_pending(&*s).expect("open").into_iter().filter(|p| p.kind == PendingKind::GuardRejected).collect();
    assert!(!twenty.is_empty());
    assert!(
        twenty.iter().any(|p| p.detail.first().is_some_and(|d| d.starts_with(&[0, 1]) && d.windows(3).any(|w| w == b"ada"))),
        "the event record holds the actor in the clear"
    );
    let targets = vec![cretula::trash::PurgeTarget { table: "notes".into(), id: "who".into(), version: who.hash().expect("hash") }];
    let deletes = cretula::trash::purge_deletes(&*s, &targets).expect("deletes");
    drop(s);
    let mut header = hdr("purger", "p", &[], &deletes, None);
    header.kind = SessionKind::Maintenance;
    let mut i = 0u32;
    let header = header
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&sha256(format!("p1/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("header");
    let req = cretula::trash::PurgeRequest {
        targets,
        fields: vec!["by".to_owned()],
        reason: "cleanup".to_owned(),
        option: cretula::trash::PurgeOption::Delete,
        keep: Default::default(),
        header,
    };
    let pv = cretula::trash::preview_purge(&b, &req, &QuietJudge).expect("preview");
    assert!(
        pv.unerasable.iter().any(|u| matches!(u, cretula::trash::Unerasable::Pending { kind: PendingKind::GuardRejected, .. })),
        "{:?}",
        pv.unerasable
    );
}

/// FC-1 of the final review: the value to erase is the actor of a step
/// (unregistered: the step is still `allow`). Every A14 window leaf keys the
/// step's actor in the clear (`0x05 ‖ event_ms ‖ actor ‖ 0x00 ‖ change`).
/// With the data row and the step's session header as targets, the preview
/// had no hit and nothing unerasable, and the purge was `Done` with the
/// actor still in the gate tree. The preview now lists the leaf.
const FC1_ACTOR: &str = "zq-actor-77";
/// Event time of the step `Q` of [`fc1_line`].
const FC1_EVENT_MS: u64 = (T0 as u64 + 10) * 1000;

/// A step of [`FC1_ACTOR`] that writes `notes/who` with the actor as data.
fn fc1_line() -> (E8Line, Record) {
    let mut line = E8Line::root(T0);
    let mut r1 = notes("r", 3, 1);
    let who = record("notes", "who", vec![("w", Value::Int(1)), ("by", Value::Str(FC1_ACTOR.to_owned()))]);
    r1.push(who.clone());
    line.push("Q", T0 + 10, &[edit(header_file(&hdr(FC1_ACTOR, "q", &keys_of(&r1), &[], None))), edit(at("notes", "r", &r1))]);
    (line, who)
}

/// The purge of every place the preview names: `notes/who` and the step's
/// session header.
fn fc1_request(s: &dyn BackendRead, who: &Record) -> cretula::trash::PurgeRequest {
    let mut session = None;
    for h in cretula::storage::reachable(s, &replay::WALKER).expect("reachable") {
        let o = s.object(&h).expect("read").expect("stored");
        if let Ok(rec) = Record::decode(&o.bytes)
            && rec.table == "_sessions"
            && rec.fields.iter().any(|f| f.name == "actor" && f.value == Value::Str(FC1_ACTOR.to_owned()))
        {
            session = Some((rec.id.clone(), h));
        }
    }
    let (sid, sver) = session.expect("the step's session header");
    let targets = vec![
        cretula::trash::PurgeTarget { table: "_sessions".into(), id: sid, version: sver },
        cretula::trash::PurgeTarget { table: "notes".into(), id: "who".into(), version: who.hash().expect("hash") },
    ];
    let deletes = cretula::trash::purge_deletes(s, &targets).expect("deletes");
    let mut header = hdr("purger", "p", &[], &deletes, None);
    header.kind = SessionKind::Maintenance;
    let mut i = 0u32;
    let header = header
        .to_record(&mut || {
            i += 1;
            let mut n = [0u8; 16];
            n.copy_from_slice(&sha256(format!("p1/{i}").as_bytes())[..16]);
            Ok(n)
        })
        .expect("header");
    cretula::trash::PurgeRequest {
        targets,
        fields: vec!["actor".to_owned(), "by".to_owned()],
        reason: "cleanup".to_owned(),
        option: cretula::trash::PurgeOption::Delete,
        keep: Default::default(),
        header,
    }
}

/// `(event_ms, actor)` of every window leaf of the replay state's gate tree.
fn fc1_windows(s: &dyn BackendRead) -> Vec<(u64, String)> {
    let gate = replay::state(s).expect("state").expect("replayed").gate;
    let mut windows = Vec::new();
    prolly::scan(&StoreNodes(s), &gate, None, &mut |k, _| {
        if let Ok(GateKey::Window { event_ms, actor, .. }) = GateKey::decode(k) {
            windows.push((event_ms, actor));
        }
        std::ops::ControlFlow::Continue(())
    })
    .expect("scan");
    windows
}

/// The window leaves the preview lists as unerasable, by event time.
fn fc1_listed(pv: &cretula::trash::PurgePreview) -> Vec<u64> {
    pv.unerasable
        .iter()
        .filter_map(|u| match u {
            cretula::trash::Unerasable::GateWindow { event_ms, .. } => Some(*event_ms),
            _ => None,
        })
        .collect()
}

#[test]
fn final_c_fc1_a_window_key_holding_a_target_actor_is_listed_as_unerasable() {
    let (mut line, who) = fc1_line();
    let mut b = mem();
    line.load(&mut b, "Q");
    let s = b.snapshot().expect("snap");
    assert!(fc1_windows(&*s).contains(&(FC1_EVENT_MS, FC1_ACTOR.to_owned())), "{:?}", fc1_windows(&*s));
    let req = fc1_request(&*s, &who);
    drop(s);
    let pv = cretula::trash::preview_purge(&b, &req, &QuietJudge).expect("preview");
    assert!(pv.hits.is_empty() && pv.unproven.is_empty(), "every other place is a target: {:?}", pv.hits);
    assert_eq!(fc1_listed(&pv), [FC1_EVENT_MS], "{:?}", pv.unerasable);
    assert_eq!(pv.unerasable.len(), 1, "only the window leaf: {:?}", pv.unerasable);
}

/// A P1 judge that finds nothing and takes the owner key's claim.
#[cfg(all(feature = "raw", feature = "admin", unix))]
struct OwnerJudge;

#[cfg(all(feature = "raw", feature = "admin", unix))]
impl cretula::trash::PurgeJudge for OwnerJudge {
    fn dims(&self, r: &dyn BackendRead) -> cretula::Result<cretula::guard::Dims> {
        QuietJudge.dims(r)
    }

    fn active_controls(&self, r: &dyn BackendRead) -> cretula::Result<std::collections::BTreeSet<Hash>> {
        QuietJudge.active_controls(r)
    }

    fn guarded_tables(&self, r: &dyn BackendRead) -> cretula::Result<std::collections::BTreeSet<String>> {
        QuietJudge.guarded_tables(r)
    }

    fn judge(&self, r: &dyn BackendRead, st: &cretula::trash::P1Step<'_>, c: &[(SignedClaim, Hash)]) -> cretula::Result<cretula::trash::P1Judged> {
        QuietJudge.judge(r, st, c)
    }

    fn owner_may_sign(&self, _: &dyn BackendRead, k: &PublicKey) -> bool {
        *k == epk(OWN)
    }
}

/// FC-1 on the file backend, through the whole purge: the preview lists the
/// window leaf, the purge is `Done`, and the rewritten file still holds the
/// actor in that leaf (the documented residual), in no record.
#[cfg(all(feature = "raw", feature = "admin", unix))]
#[test]
fn final_c_fc1_on_the_file_backend_the_leaf_is_listed_and_kept_by_the_rewrite() {
    use cretula::storage::log::LogBackend;
    use cretula::storage::vfs::OsVfs;
    let dir = std::env::temp_dir().join(format!("cretula-fc1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let mut b = LogBackend::create(OsVfs, &dir, "s", cfg()).expect("create");
    let (mut line, who) = fc1_line();
    line.load(&mut b, "Q");
    let s = b.snapshot().expect("snap");
    let req = fc1_request(&*s, &who);
    drop(s);
    let pv = cretula::trash::preview_purge(&b, &req, &OwnerJudge).expect("preview");
    assert!(pv.hits.is_empty(), "{:?}", pv.hits);
    assert_eq!(fc1_listed(&pv), [FC1_EVENT_MS], "{:?}", pv.unerasable);
    let tv = Value::List(
        req.targets
            .iter()
            .map(|x| Value::List(vec![Value::Str(x.table.clone()), Value::Str(x.id.clone()), Value::Bytes(x.version.0.to_vec())]))
            .collect(),
    );
    let claim = signed(
        Claim {
            kind: "purge".to_owned(),
            subject: Subject::Change(pv.plan_hash),
            actor: "owner".to_owned(),
            valid_ms: 1_000,
            body: vec![("reason".to_owned(), Value::Str("cleanup".to_owned())), ("targets".to_owned(), tv)],
            session: systables::parse_hex(&req.header.id).expect("header id"),
            supersedes: None,
        },
        OWN,
    );
    let intent = cretula::guard::gate::Intent {
        expected_base: pv.base.commit,
        report_hash: pv.report_hash.expect("report hash"),
        report_body: pv.body.as_deref().expect("report body"),
    };
    let out = cretula::trash::purge_apply(&mut b, &req, &pv.plan_hash, &claim, &intent, &[], &OwnerJudge, &cretula::trash::PurgeOptions::new(T0 * 1000 + 5_000_000));
    assert!(matches!(out, Ok(cretula::trash::PurgeOutcome::Done { .. })), "{out:?}");
    drop(b);
    let b = LogBackend::open(OsVfs, &dir, "s", cfg()).expect("reopen");
    let s = b.snapshot().expect("snap");
    let mut holders = std::collections::BTreeMap::<(u8, bool), usize>::new();
    for h in cretula::storage::reachable(&*s, &replay::WALKER).expect("reachable") {
        let o = s.object(&h).expect("read").expect("stored");
        if o.bytes.windows(FC1_ACTOR.len()).any(|w| w == FC1_ACTOR.as_bytes()) {
            *holders.entry((o.kind.0, o.repr == cretula::storage::Repr::Full)).or_insert(0) += 1;
        }
    }
    assert_eq!(holders.keys().copied().collect::<Vec<_>>(), [(cretula::storage::ObjKind::NODE.0, true)], "only a tree node holds it: {holders:?}");
    assert!(fc1_windows(&*s).contains(&(FC1_EVENT_MS, FC1_ACTOR.to_owned())), "the leaf the preview listed");
    drop(s);
    drop(b);
    let file = std::fs::read(dir.join("s.vlog")).expect("vlog");
    let in_file = file.windows(FC1_ACTOR.len()).filter(|w| *w == FC1_ACTOR.as_bytes()).count();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(in_file > 0, "the rewritten file holds the actor in the clear");
}

fn signed_grant(insert: u32, tag: &str) -> SignedGrant {
    let mut g = SignedGrant {
        grant: Grant {
            actor: "ada".to_owned(),
            scope: SCOPE.to_owned(),
            tables: vec!["notes".to_owned()],
            limits: GrantLimits { insert, modify: 0, delete: 5 },
            max_level_touched: 0,
            max_loss_weight: 0,
            expires_ms: 4_000_000_000_000,
            instruction_ref: format!("test:{tag}"),
            instruction_hash: Hash(sha256(tag.as_bytes())),
            issued_by: "owner".to_owned(),
        },
        sigs: Vec::new(),
    };
    let msg = grant_signing_message(&g.id().expect("id"));
    g.sigs = vec![sig_over(OWN, &msg).blob()];
    g
}

fn usage_of(b: &dyn Backend, grant: &Hash) -> GrantUsage {
    let s = b.snapshot().expect("snap");
    let gate = replay::state(&*s).expect("state").expect("replayed").gate;
    let key = GateKey::Grant { grant_id: *grant }.encode().expect("key");
    match prolly::get(&StoreNodes(&*s), &gate, &key).expect("get") {
        Some(v) => GrantUsage::decode(&s.object(&v).expect("read").expect("blob").bytes).expect("usage"),
        None => GrantUsage::default(),
    }
}

/// A grant of 5 inserts and 5 deletes for `ada`, used in three steps: 3
/// inserts, 1 delete, 3 inserts (over), then a new grant, a use of the
/// voided grant, and the deletion of what the step over the limit wrote.
fn grant_line() -> (E8Line, Hash) {
    let g = signed_grant(5, "grant");
    let gid = g.id().expect("id");
    let mut line = E8Line::root(T0);
    line.push("GR", T0 + 10, &[
        edit(header_file(&hdr("root", "gr", &[("_grants".to_owned(), gid.to_hex())], &[], None))),
        edit(system_file(&g, "grant")),
    ]);
    let u1 = notes("u", 3, 1);
    line.push("U1", T0 + 20, &[edit(header_file(&hdr("ada", "u1", &keys_of(&u1), &[], Some(gid)))), edit(at("notes", "u", &u1))]);
    let gone = vec![("notes".to_owned(), u1[0].id.clone())];
    line.push("U1b", T0 + 30, &[edit(header_file(&hdr("ada", "u1b", &[], &gone, Some(gid)))), edit(at("notes", "u", &u1[1..]))]);
    let u2 = notes("v", 3, 1);
    line.push("U2", T0 + 40, &[edit(header_file(&hdr("ada", "u2", &keys_of(&u2), &[], Some(gid)))), edit(at("notes", "v", &u2))]);
    let g2 = signed_grant(50, "grant-2");
    line.push("RS", T0 + 50, &[
        edit(header_file(&hdr("root", "rs", &[("_grants".to_owned(), g2.id().expect("id").to_hex())], &[], None))),
        edit(system_file(&g2, "grant-2")),
    ]);
    let u4 = notes("x", 1, 1);
    line.push("U4", T0 + 60, &[edit(header_file(&hdr("ada", "u4", &keys_of(&u4), &[], Some(gid)))), edit(at("notes", "x", &u4))]);
    line.push("D", T0 + 70, &[edit(header_file(&hdr("root", "d", &[], &keys_of(&u2), None))), (replay_common::path_of("notes", "v"), None)]);
    (line, gid)
}

#[test]
fn eighteen_and_grant_usage_only_rise_and_18_closes_only_when_the_event_is_gone() {
    let (mut line, gid) = grant_line();
    let mut b = mem();
    let used = |insert, delete| GrantUsage { insert, delete, ..GrantUsage::default() };
    let r = line.load(&mut b, "U1");
    assert_eq!(judged(r.steps.last().expect("U1")).verdict, Verdict::Allow, "{:?}", codes(judged(r.steps.last().expect("U1"))));
    assert_eq!(usage_of(&b, &gid), used(3, 0));
    line.load(&mut b, "U1b");
    assert_eq!(usage_of(&b, &gid), used(3, 1), "a delete adds, the insert is not given back");
    let r = line.load(&mut b, "U2");
    let e = judged(r.steps.last().expect("U2"));
    assert_eq!(e.verdict, Verdict::Reject, "{:?}", codes(e));
    assert!(codes(e).contains(&"grant-exceeded-insert"), "{:?}", codes(e));
    assert_eq!(usage_of(&b, &gid), used(6, 1), "the step over the limit is still counted");
    let s = b.snapshot().expect("snap");
    let eighteen = open_ids(&*s, PendingKind::GrantExceeded);
    assert_eq!(eighteen.len(), 1, "{eighteen:?}");
    assert_eq!(eighteen[0].2[0], gid.0.to_vec());
    assert_eq!(eighteen[0].2[2], b"insert".to_vec());
    assert!(open_ids(&*s, PendingKind::GuardRejected).is_empty(), "a quota is 18's, not 20's");
    drop(s);
    line.load(&mut b, "RS");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::GrantExceeded), eighteen, "a new grant does not close 18");
    drop(s);
    let r = line.load(&mut b, "U4");
    let e = judged(r.steps.last().expect("U4"));
    assert!(codes(e).contains(&"grant-voided"), "{:?}", codes(e));
    assert_eq!(usage_of(&b, &gid), used(6, 1), "a voided grant is not charged");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::GrantExceeded), eighteen);
    assert!(!open_ids(&*s, PendingKind::GuardRejected).is_empty(), "grant-voided is 20");
    drop(s);
    line.load(&mut b, "D");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GrantExceeded).is_empty(), "nothing U2 wrote remains");
    assert!(closed_ids(&*s, PendingKind::GrantExceeded).iter().any(|(id, _)| *id == eighteen[0].0));
    drop(s);
    assert_eq!(usage_of(&b, &gid), used(6, 1), "usage never falls");
    // The same history in one batch, and the same cursor again: the same
    // usage and the same state (a committed event is charged once).
    let mut one = mem();
    let all = line.load(&mut one, "D");
    assert_eq!(usage_of(&one, &gid), used(6, 1));
    let again = line.load(&mut one, "D");
    assert!(again.steps.is_empty());
    assert_eq!(usage_of(&one, &gid), used(6, 1));
    let st = |b: &dyn Backend| replay::state(&*b.snapshot().expect("snap")).expect("state").expect("replayed").id().expect("id");
    assert_eq!(st(&one), st(&b), "one batch or seven: the same replay state");
    assert_eq!(all.steps.last().expect("D").replay_id, st(&b));
}

fn guard_record(row: &GuardRow) -> Record {
    let id = row.id().to_owned();
    Record {
        table: "_guard".to_owned(),
        id: id.clone(),
        fields: row
            .fields()
            .expect("fields")
            .into_iter()
            .map(|(n, v)| {
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&sha256(format!("_guard/{id}/{n}").as_bytes())[..16]);
                Field { name: n, nonce, value: v }
            })
            .collect(),
    }
}

/// The owner's confirmation of a judged event (and the maintainer's half
/// when it is critical): every confirmable reason, its bounds.
fn confirmations_of(e: &replay::E8Summary, n: i64) -> Vec<SignedClaim> {
    let max = e.reasons.iter().map(|(_, _, s)| *s).filter(|s| s.confirmable()).max().expect("a confirmable reason");
    let mut acked: Vec<Hash> = e.reasons.iter().filter(|(_, _, s)| s.confirmable()).map(|(_, k, _)| *k).collect();
    acked.sort();
    acked.dedup();
    let mut bounds = e.bounds.clone();
    bounds.sort();
    let body = ConfirmBody {
        expires_ms: None,
        bounds,
        max_severity: max,
        reasons_acked: acked,
        report_hash_seen: Hash([0x42; 32]),
    };
    let claim = |actor: &str, k: i64| Claim {
        kind: "confirm".to_owned(),
        subject: Subject::Change(e.change_digest),
        actor: actor.to_owned(),
        valid_ms: 1_000 + k,
        body: body.to_entries().expect("body"),
        session: Hash(sha256(format!("confirm/{k}").as_bytes())),
        supersedes: None,
    };
    let mut out = vec![signed(claim("owner", n), OWN)];
    if max == Severity::Critical {
        out.push(signed(claim("maintainer", n + 1), MNT));
    }
    out
}

#[test]
fn sixteen_opens_on_the_rules_in_force_and_a_raw_loosening_does_not_close_it() {
    let rule = GuardRow::invariant(Rule {
        id: "nobad".to_owned(),
        table: "notes".to_owned(),
        strength: Strength::Hard,
        kind: RuleKind::ForbidField { field: "bad".to_owned() },
    });
    let rule_rec = guard_record(&rule);
    let guard_key = vec![("_guard".to_owned(), rule_rec.id.clone())];
    let rule_step = || vec![edit(header_file(&hdr("root", "rule", &guard_key, &[], None))), edit(at("_guard", "_", std::slice::from_ref(&rule_rec)))];
    // What the guard asks of the rule step, read from a replay without the
    // confirmation (a confirmation is outside the event it confirms).
    let mut dry = E8Line::root(T0);
    dry.push("RULE", T0 + 10, &rule_step());
    let mut scratch = mem();
    let r = dry.load(&mut scratch, "RULE");
    let asked = judged(r.steps.last().expect("RULE")).clone();
    assert!(matches!(asked.verdict, Verdict::Confirm(_)), "{:?}", codes(&asked));
    // The real line: the rule with its confirmation, a record that breaks
    // it, the raw rule deleted without one, then the record fixed.
    let mut line = E8Line::root(T0);
    let mut e = rule_step();
    e.extend(confirmations_of(&asked, 50).iter().map(claim_file));
    line.push("RULE", T0 + 10, &e);
    let bad = record("notes", "n2", vec![("bad", Value::Int(1)), ("w", Value::Int(1))]);
    line.push("BAD", T0 + 20, &[edit(header_file(&hdr("ada", "bad", &keys_of(std::slice::from_ref(&bad)), &[], None))), edit(at("notes", "b", &[bad]))]);
    line.push("LOOSE", T0 + 30, &[edit(header_file(&hdr("ada", "loose", &[], &guard_key, None))), (replay_common::path_of("_guard", "_"), None)]);
    let good = note("n2", 2);
    line.push("FIX", T0 + 40, &[edit(header_file(&hdr("ada", "fix", &keys_of(std::slice::from_ref(&good)), &[], None))), edit(at("notes", "b", &[good]))]);
    let mut b = mem();
    let r = line.load(&mut b, "RULE");
    let e = judged(r.steps.last().expect("RULE"));
    assert!(e.releases, "the confirmed rule takes effect: {:?}", codes(e));
    assert!(effective_controls(&b).contains(&("_guard".to_owned(), "inv-nobad".to_owned())));
    assert!(blocking(&b).is_empty(), "{:?}", blocking(&b));
    let r = line.load(&mut b, "BAD");
    let e = judged(r.steps.last().expect("BAD"));
    assert_eq!(e.verdict, Verdict::Reject, "{:?}", codes(e));
    let s = b.snapshot().expect("snap");
    let sixteen = open_ids(&*s, PendingKind::Invariant);
    assert_eq!(sixteen.len(), 1, "{sixteen:?}");
    assert_eq!(sixteen[0].2[0], b"nobad".to_vec());
    assert!(open_ids(&*s, PendingKind::GuardRejected).is_empty(), "a declared invariant is 16's, not 20's");
    drop(s);
    line.load(&mut b, "LOOSE");
    assert!(effective_controls(&b).contains(&("_guard".to_owned(), "inv-nobad".to_owned())), "a raw deletion is not in force");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::Invariant), sixteen, "the raw loosening does not close 16");
    assert_eq!(open_ids(&*s, PendingKind::GuardUnconfirmed).len(), 1, "the loosening waits for its confirmation");
    drop(s);
    line.load(&mut b, "FIX");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::Invariant).is_empty(), "the instance holds under the rule in force");
    assert!(closed_ids(&*s, PendingKind::Invariant).iter().any(|(id, _)| *id == sixteen[0].0));
    drop(s);
    // The same instance broken again opens under a new id
    // that keeps the time of its first violation; the old id stays closed.
    let bad2 = record("notes", "n2", vec![("bad", Value::Int(2)), ("w", Value::Int(1))]);
    line.push("BAD2", T0 + 50, &[edit(header_file(&hdr("ada", "bad2", &keys_of(std::slice::from_ref(&bad2)), &[], None))), edit(at("notes", "b", &[bad2]))]);
    line.load(&mut b, "BAD2");
    let s = b.snapshot().expect("snap");
    let again: Vec<replay::Pending> = replay::open_pending(&*s).expect("open").into_iter().filter(|p| p.kind == PendingKind::Invariant).collect();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_ne!(again[0].id(), sixteen[0].0, "a new id");
    assert_eq!(again[0].object, sixteen[0].2, "the same instance");
    assert_eq!(again[0].first_ms, (T0 + 50) * 1000);
    assert_eq!(again[0].origin_ms, sixteen[0].1, "the time of the first violation");
    assert!(closed_ids(&*s, PendingKind::Invariant).iter().any(|(id, _)| *id == sixteen[0].0));
}

#[test]
fn e8_rule_without_a_confirmation_keeps_a_control_change_out_of_force_and_a_later_step_cannot_approve_it() {
    let row = at("_actors", "_", &[actor_rec("ada", ADA)]);
    let mut line = E8Line::root(T0);
    line.push("A", T0 + 10, &[edit(header_file(&hdr("root", "a", &[("_actors".to_owned(), "ada".to_owned())], &[], None))), edit(row)]);
    line.push("N", T0 + 20, &insert_step("bob", "n", 1));
    let mut b = mem();
    let r = line.load(&mut b, "N");
    assert!(!judged(&r.steps[1]).releases);
    assert!(judged(&r.steps[2]).releases, "the later step passes on its own");
    assert!(effective_controls(&b).is_empty(), "and does not approve the earlier candidate");
    let s = b.snapshot().expect("snap");
    assert_eq!(open_ids(&*s, PendingKind::GuardUnconfirmed).len(), 1);
}

#[test]
fn a_store_replayed_without_a_step_rule_refuses_to_continue_under_e8() {
    let mut line = E8Line::root(T0);
    line.push("N", T0 + 10, &insert_step("bob", "n", 1));
    let mut b = mem();
    let rev = hex(&line.tips[0].1);
    replay::load_git(&mut b, &mut line.g, &rev, &opts()).expect("load");
    let rev = hex(&line.tips[1].1);
    let err = replay::load_git(&mut b, &mut line.g, &rev, &Options::e8(1)).expect_err("another configuration");
    assert!(cretula::j1_state::is_rebuild_from_git(&err), "{err:?}");
    let mut c = mem();
    let rev0 = hex(&line.tips[0].1);
    replay::load_git(&mut c, &mut line.g, &rev0, &Options::e8(1)).expect("load");
    let err = replay::load_git(&mut c, &mut line.g, &rev, &opts()).expect_err("and back");
    assert!(cretula::j1_state::is_rebuild_from_git(&err), "{err:?}");
}

// ---------------------------------------------------------------- step-before levels and pending lifecycle

/// One `_claims` file holding `claims` (one session).
fn claims_file(claims: &[SignedClaim]) -> Edit {
    let mut recs: Vec<Record> = claims
        .iter()
        .map(|c| {
            let tag = c.claim.id().expect("id").to_hex();
            let mut i = 0u32;
            c.to_record(&mut || {
                i += 1;
                let mut n = [0u8; 16];
                n.copy_from_slice(&sha256(format!("claim/{tag}/{i}").as_bytes())[..16]);
                Ok(n)
            })
            .expect("claim record")
        })
        .collect();
    recs.sort_by(|a, b| a.id.cmp(&b.id));
    let (scope, name) = systables::session_bucket(&claims[0].claim.session);
    edit((format!("db/_claims/{scope}/{name}.vtx"), file("_claims", &scope, &recs)))
}

/// ada's `audit` of `r`'s content.
fn audit(r: &Record, n: i64) -> SignedClaim {
    signed(
        Claim {
            kind: "audit".to_owned(),
            subject: Subject::Version {
                table: r.table.clone(),
                id: r.id.clone(),
                content_hash: r.content_hash(&|_| true).expect("content"),
            },
            actor: "ada".to_owned(),
            valid_ms: 1_000 + n,
            body: vec![("n".to_owned(), Value::Int(n)), ("result".to_owned(), Value::Str("pass".into()))],
            session: Hash(sha256(b"audits")),
            supersedes: None,
        },
        ADA,
    )
}

/// D0, and D1 for one content-bound `audit`.
fn d1_policy() -> Record {
    let level = |id: u8, require: Option<Cond>| Level { id, name: format!("D{id}"), require };
    let audit = Cond::Claim(ClaimCond {
        kind: "audit".to_owned(),
        bound: Bound::Content,
        eq: vec![],
        spec_eq: None,
        family_not_writer: false,
        not_in_batch_with: None,
        count_ge: 1,
        distinct_families: None,
    });
    let p = Policy::build(vec![level(0, None), level(1, Some(audit))], vec![], std::collections::BTreeMap::new()).expect("policy");
    record("_policy", "main", vec![("policy", Value::Bytes(p.encode()))])
}

/// `G`: `n` notes `m*` audited by ada under [`d1_policy`] (each D1), then
/// `X`: bob changes every one of them (each D1 to D0 after the step).
fn graded_line(n: usize) -> E8Line {
    let mut line = graded_g(n);
    let x = notes("m", n, 2);
    line.push("X", T0 + 10, &[edit(header_file(&hdr("bob", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))]);
    line
}

/// `G` of [`graded_line`] alone.
fn graded_g(n: usize) -> E8Line {
    let m = notes("m", n, 1);
    let audits: Vec<SignedClaim> = m.iter().enumerate().map(|(i, r)| audit(r, i as i64)).collect();
    let mut touched = keys_of(&m);
    touched.push(("_actors".to_owned(), "ada".to_owned()));
    touched.push(("_policy".to_owned(), "main".to_owned()));
    touched.extend(audits.iter().map(|c| ("_claims".to_owned(), c.claim.id().expect("id").to_hex())));
    E8Line::new(T0, &[
        edit(header_file(&hdr("root", "g", &touched, &[], None))),
        edit(at("notes", "m", &m)),
        edit(at("_actors", "_", &[actor_rec("ada", ADA)])),
        edit(at("_policy", "_", &[d1_policy()])),
        claims_file(&audits),
    ])
}

/// Grant `level` and `loss` checks (`grant-over-level`, `grant-over-loss`):
/// they count the step-before levels, so a grant that
/// allows D0 and no loss is exceeded by changes to D1 records (18 for each
/// dimension, a reject).
#[test]
fn a_grant_counts_the_step_before_level_and_loss() {
    let mut g = SignedGrant {
        grant: Grant {
            actor: "ada".to_owned(),
            scope: SCOPE.to_owned(),
            tables: vec!["notes".to_owned()],
            limits: GrantLimits { insert: 0, modify: 5, delete: 0 },
            max_level_touched: 0,
            max_loss_weight: 0,
            expires_ms: 4_000_000_000_000,
            instruction_ref: "test:level".to_owned(),
            instruction_hash: Hash(sha256(b"level")),
            issued_by: "owner".to_owned(),
        },
        sigs: Vec::new(),
    };
    let msg = grant_signing_message(&g.id().expect("id"));
    g.sigs = vec![sig_over(OWN, &msg).blob()];
    let gid = g.id().expect("id");
    let mut line = graded_g(3);
    line.push("GR", T0 + 5, &[
        edit(header_file(&hdr("root", "gr", &[("_grants".to_owned(), gid.to_hex())], &[], None))),
        edit(system_file(&g, "level")),
    ]);
    let y = notes("m", 3, 2);
    line.push("Y", T0 + 10, &[edit(header_file(&hdr("ada", "y", &keys_of(&y), &[], Some(gid)))), edit(at("notes", "m", &y))]);
    let mut b = mem();
    let r = line.load(&mut b, "Y");
    let e = judged(r.steps.last().expect("Y"));
    assert!(codes(e).contains(&"grant-exceeded-level"), "{:?}", codes(e));
    assert!(codes(e).contains(&"grant-exceeded-loss"), "{:?}", codes(e));
    assert_eq!(e.verdict, Verdict::Reject);
    let s = b.snapshot().expect("snap");
    let dims: Vec<Vec<u8>> = open_ids(&*s, PendingKind::GrantExceeded).into_iter().map(|(_, _, o)| o[2].clone()).collect();
    assert!(dims.contains(&b"level".to_vec()) && dims.contains(&b"loss".to_vec()), "{dims:?}");
}

/// A1 weighs each record the step changes at its
/// step-before level (D1, weight 2), A7 counts the drop to D0, in one batch
/// or after a batch boundary; with every record D0 the same step would
/// pass (1,501 fifths, no A1, no A7).
#[test]
fn a1_and_a7_read_the_step_before_levels() {
    let n = 300;
    for split in [false, true] {
        let mut line = graded_line(n);
        let mut b = mem();
        if split {
            line.load(&mut b, "G");
        }
        let r = line.load(&mut b, "X");
        let e = judged(r.steps.last().expect("X"));
        assert_eq!(e.own_fifths, 10 * n as u64 + 1, "split {split}: 300 modifies of D1 records and the header");
        assert!(codes(e).contains(&"a1-blast-radius"), "split {split}: {:?}", codes(e));
        assert!(codes(e).contains(&"a7-trust-loss"), "split {split}: {:?}", codes(e));
        assert!(!codes(e).contains(&"a1-unverified"), "split {split}: the levels are known");
        assert_eq!(e.verdict, Verdict::Confirm(Severity::High), "split {split}");
        let s = b.snapshot().expect("snap");
        assert!(
            open_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(_, _, o)| o[1] == e.change_digest.0.to_vec()),
            "split {split}: X opens 17"
        );
    }
}

/// Step-before level lookup fails closed: a store without the grade table cannot know the
/// levels, so A1 and A7 are unverified (never D0).
#[test]
fn without_a_grade_the_levels_are_unverified() {
    let mut c = cfg();
    c.upper.retain(|u| u.id != cretula::grade::GRADE_UPPER_ID);
    c.derived = Some(std::sync::Arc::new(replay::ReplayBuilder));
    let mut b = MemBackend::new(c).expect("mem");
    let mut line = graded_line(20);
    let r = line.load(&mut b, "X");
    let e = judged(r.steps.last().expect("X"));
    assert!(codes(e).contains(&"a1-unverified"), "{:?}", codes(e));
    assert!(codes(e).contains(&"a7-unverified"), "{:?}", codes(e));
    assert!(matches!(e.verdict, Verdict::Confirm(_)), "{:?}", e.verdict);
}

/// What the guard asks of step `name` (`e` on the tip of `line`), read from a
/// replay without the confirmations; `e` with them.
fn confirmed(line: &E8Line, name: &'static str, secs: i64, e: Vec<Edit>, n: i64) -> Vec<Edit> {
    let mut dry = E8Line { g: line.g.clone(), tips: line.tips.clone() };
    dry.push(name, secs, &e);
    let mut scratch = mem();
    let r = dry.load(&mut scratch, name);
    let asked = judged(r.steps.last().expect("step")).clone();
    let mut out = e;
    out.extend(confirmations_of(&asked, n).iter().map(claim_file));
    out
}

/// `G` with 1,100 notes `m*`, `X`: ada changes them all (A1 low: 17).
fn seventeen_line() -> E8Line {
    let first = notes("m", 1100, 1);
    let mut line = E8Line::new(T0, &[edit(header_file(&hdr("root", "g", &keys_of(&first), &[], None))), edit(at("notes", "m", &first))]);
    let x = notes("m", 1100, 2);
    line.push("X", T0 + 10, &[edit(header_file(&hdr("ada", "x", &keys_of(&x), &[], None))), edit(at("notes", "m", &x))]);
    line
}

/// A confirmation that first appears at a later step
/// closes 17 when it counts for the event as it was (judged against the
/// record the entry keeps, with the later step's gate view); one that
/// does not count leaves it open.
#[test]
fn a_later_confirmation_closes_17() {
    let mut line = seventeen_line();
    let mut b = mem();
    let r = line.load(&mut b, "X");
    let e = judged(r.steps.last().expect("X")).clone();
    assert_eq!(e.verdict, Verdict::Confirm(Severity::Low));
    let s = b.snapshot().expect("snap");
    let x17 = open_ids(&*s, PendingKind::GuardUnconfirmed);
    assert_eq!(x17.len(), 1, "{x17:?}");
    drop(s);
    // Signed with ada's key as the owner: it does not count.
    let good = confirmations_of(&e, 70);
    let mut other = good[0].claim.clone();
    other.valid_ms += 1;
    let bad = signed(other, ADA);
    line.push("C0", T0 + 20, &[edit(header_file(&hdr("carol", "c0", &[], &[], None))), claim_file(&bad)]);
    line.load(&mut b, "C0");
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, _, _)| *id == x17[0].0), "a confirmation that does not count");
    drop(s);
    line.push("C", T0 + 30, &[edit(header_file(&hdr("carol", "c", &[], &[], None))), claim_file(&good[0])]);
    line.load(&mut b, "C");
    let s = b.snapshot().expect("snap");
    assert!(!open_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, _, _)| *id == x17[0].0), "the owner's later confirmation closes X's 17");
    assert!(closed_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, at)| *id == x17[0].0 && *at == (T0 + 30) * 1000));
}

/// Pending 17 closes when its remaining impact, judged again under the
/// policy in force after a later step, is `allow`: A1 turned off by a
/// confirmed `_guard` change. The same change left unconfirmed (raw only)
/// closes nothing.
#[test]
fn pending_17_closes_when_the_policy_in_force_lifts_its_reason() {
    let off = guard_record(&GuardRow::Detectors(DetectorsRow {
        off: vec!["a1".to_owned()],
        ..DetectorsRow::default()
    }));
    let key = vec![("_guard".to_owned(), off.id.clone())];
    let change = || vec![edit(header_file(&hdr("root", "p", &key, &[], None))), edit(at("_guard", "_", std::slice::from_ref(&off)))];
    for confirm in [false, true] {
        let mut line = seventeen_line();
        let mut b = mem();
        line.load(&mut b, "X");
        let x17 = open_ids(&*b.snapshot().expect("snap"), PendingKind::GuardUnconfirmed);
        assert_eq!(x17.len(), 1);
        let e = if confirm { confirmed(&line, "P", T0 + 20, change(), 90) } else { change() };
        line.push("P", T0 + 20, &e);
        let r = line.load(&mut b, "P");
        assert_eq!(judged(r.steps.last().expect("P")).releases, confirm, "confirm {confirm}");
        let s = b.snapshot().expect("snap");
        let still = open_ids(&*s, PendingKind::GuardUnconfirmed).iter().any(|(id, _, _)| *id == x17[0].0);
        assert_eq!(still, !confirm, "confirm {confirm}: only the policy in force judges X again");
    }
}

/// Pending 20: a `reject` of a policy-dependent kind (A3 on a protected
/// field) closes once the effective policy no longer protects the field;
/// one of a fixed kind (a missing grant) never closes that way.
#[test]
fn pending_20_closes_when_the_policy_in_force_no_longer_rejects() {
    let protect = |fields: &[(&str, &str)]| {
        guard_record(&GuardRow::Protected(fields.iter().map(|(t, f)| ((*t).to_owned(), (*f).to_owned())).collect()))
    };
    let on = protect(&[("notes", "t")]);
    let gk = vec![("_guard".to_owned(), on.id.clone())];
    // 200 notes with a text; W clears three: under A3's own thresholds
    // (five, or two percent) that alone asks for nothing.
    let texts = |cleared: usize| -> Vec<Record> {
        (0..200)
            .map(|i| {
                let t = if i < cleared { format!("s{i}") } else { Hash(sha256(format!("text {i}").as_bytes())).to_hex() };
                record("notes", &format!("p{i:05}"), vec![("t", Value::Str(t)), ("w", Value::Int(1))])
            })
            .collect()
    };
    let mut line = E8Line::root(T0);
    let first = texts(0);
    line.push("N", T0 + 5, &[edit(header_file(&hdr("root", "n", &keys_of(&first), &[], None))), edit(at("notes", "p", &first))]);
    let e = confirmed(&line, "ON", T0 + 10, vec![edit(header_file(&hdr("root", "on", &gk, &[], None))), edit(at("_guard", "_", std::slice::from_ref(&on)))], 110);
    line.push("ON", T0 + 10, &e);
    // W: a protected field cleared (A3, a policy's reject). V: a missing
    // grant (a fixed reject).
    let changed = texts(3);
    line.push("W", T0 + 20, &[edit(header_file(&hdr("ada", "w", &keys_of(&changed[..3]), &[], None))), edit(at("notes", "p", &changed))]);
    let v = notes("v", 3, 1);
    line.push("V", T0 + 25, &[edit(header_file(&hdr("ada", "v", &keys_of(&v), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "v", &v))]);
    let mut b = mem();
    let r = line.load(&mut b, "V");
    let (w, vv) = (judged(&r.steps[r.steps.len() - 2]).clone(), judged(r.steps.last().expect("V")).clone());
    assert!(codes(&w).contains(&"a3-protected-field"), "{:?}", codes(&w));
    assert_eq!(w.verdict, Verdict::Reject);
    let s = b.snapshot().expect("snap");
    let twenty = open_ids(&*s, PendingKind::GuardRejected);
    let id_of = |e: &replay::E8Summary, code: &str| {
        let k = e.reasons.iter().find(|(c, _, _)| c == code).expect("reason").1;
        twenty.iter().find(|(_, _, o)| o[1] == k.0.to_vec()).expect("20").0
    };
    let (a3_20, missing_20) = (id_of(&w, "a3-protected-field"), id_of(&vv, "grant-missing"));
    let before_wg = twenty.clone();
    drop(s);
    // WG: the protected field cleared again, under a valid grant that
    // allows no change: A3 (the policy's) and the grant's own reject (a
    // fixed one, which the policy in force cannot judge again).
    let mut g = SignedGrant {
        grant: Grant {
            actor: "ada".to_owned(),
            scope: SCOPE.to_owned(),
            tables: vec!["notes".to_owned()],
            limits: GrantLimits { insert: 0, modify: 0, delete: 0 },
            max_level_touched: 0,
            max_loss_weight: 0,
            expires_ms: 4_000_000_000_000,
            instruction_ref: "test:wg".to_owned(),
            instruction_hash: Hash(sha256(b"wg")),
            issued_by: "owner".to_owned(),
        },
        sigs: Vec::new(),
    };
    let msg = grant_signing_message(&g.id().expect("id"));
    g.sigs = vec![sig_over(OWN, &msg).blob()];
    let gid = g.id().expect("id");
    line.push("GR", T0 + 26, &[
        edit(header_file(&hdr("root", "gr", &[("_grants".to_owned(), gid.to_hex())], &[], None))),
        edit(system_file(&g, "wg")),
    ]);
    let changed2 = texts(6);
    line.push("WG", T0 + 27, &[edit(header_file(&hdr("ada", "wg", &keys_of(&changed2[3..6]), &[], Some(gid)))), edit(at("notes", "p", &changed2))]);
    let r = line.load(&mut b, "WG");
    let wg = judged(r.steps.last().expect("WG")).clone();
    assert!(codes(&wg).contains(&"a3-protected-field"), "{:?}", codes(&wg));
    assert!(codes(&wg).iter().any(|c| c.starts_with("grant-exceeded")), "{:?}", codes(&wg));
    let wg_20: Vec<Hash> = open_ids(&*b.snapshot().expect("snap"), PendingKind::GuardRejected)
        .into_iter()
        .filter(|e| !before_wg.contains(e))
        .map(|(id, _, _)| id)
        .collect();
    assert!(!wg_20.is_empty(), "WG opened 20");
    let off = protect(&[]);
    let e = confirmed(&line, "OFF", T0 + 30, vec![edit(header_file(&hdr("root", "off", &gk, &[], None))), edit(at("_guard", "_", std::slice::from_ref(&off)))], 130);
    line.push("OFF", T0 + 30, &e);
    let r = line.load(&mut b, "OFF");
    assert!(judged(r.steps.last().expect("OFF")).releases, "{:?}", codes(judged(r.steps.last().expect("OFF"))));
    let s = b.snapshot().expect("snap");
    let open: Vec<Hash> = open_ids(&*s, PendingKind::GuardRejected).into_iter().map(|(id, _, _)| id).collect();
    assert!(!open.contains(&a3_20), "the field is no longer protected: W judged again is not a reject");
    assert!(open.contains(&missing_20), "a missing grant is not the policy's to lift");
    assert!(wg_20.iter().all(|id| open.contains(id)), "WG's grant reject is fixed: the policy lifting A3 does not close it");
}

/// A 17 or 20 whose impact went closes; a later step that brings back
/// a value its event wrote opens it again under a new id that keeps the
/// event's time.
#[test]
fn pending_17_and_20_recur_with_the_events_time() {
    // 17: X's values replaced by Y, then put back by Z.
    let mut line = seventeen_line();
    let y = notes("m", 1100, 3);
    line.push("Y", T0 + 20, &[edit(header_file(&hdr("bob", "y", &keys_of(&y), &[], None))), edit(at("notes", "m", &y))]);
    let z = notes("m", 1100, 2);
    line.push("Z", T0 + 30, &[edit(header_file(&hdr("carol", "z", &keys_of(&z), &[], None))), edit(at("notes", "m", &z))]);
    let mut b = mem();
    let r = line.load(&mut b, "X");
    let xd = judged(r.steps.last().expect("X")).change_digest;
    let x17 = |b: &MemBackend| -> Vec<replay::Pending> {
        replay::open_pending(&*b.snapshot().expect("snap"))
            .expect("open")
            .into_iter()
            .filter(|p| p.kind == PendingKind::GuardUnconfirmed && p.object[1] == xd.0.to_vec())
            .collect()
    };
    let first = x17(&b);
    assert_eq!(first.len(), 1);
    line.load(&mut b, "Y");
    assert!(x17(&b).is_empty(), "Y replaced every value X wrote");
    line.load(&mut b, "Z");
    let again = x17(&b);
    assert_eq!(again.len(), 1, "Z brought X's values back");
    assert_ne!(again[0].id(), first[0].id());
    assert_eq!((again[0].first_ms, again[0].origin_ms), ((T0 + 30) * 1000, (T0 + 10) * 1000));
    // 20: R's notes deleted, then the same versions put back.
    let mut line = E8Line::root(T0);
    let r1 = notes("r", 3, 1);
    line.push("R", T0 + 10, &[edit(header_file(&hdr("ada", "r", &keys_of(&r1), &[], Some(Hash([0x99; 32]))))), edit(at("notes", "r", &r1))]);
    line.push("Q", T0 + 20, &[edit(header_file(&hdr("bob", "q", &[], &keys_of(&r1), None))), (replay_common::path_of("notes", "r"), None)]);
    line.push("P", T0 + 30, &[edit(header_file(&hdr("carol", "p", &keys_of(&r1), &[], None))), edit(at("notes", "r", &r1))]);
    let mut b = mem();
    line.load(&mut b, "R");
    let twenty = |b: &MemBackend| -> Vec<replay::Pending> {
        replay::open_pending(&*b.snapshot().expect("snap")).expect("open").into_iter().filter(|p| p.kind == PendingKind::GuardRejected).collect()
    };
    let before = twenty(&b);
    assert!(!before.is_empty());
    line.load(&mut b, "Q");
    assert!(twenty(&b).is_empty(), "nothing R wrote remains");
    line.load(&mut b, "P");
    let after = twenty(&b);
    assert_eq!(after.len(), before.len(), "{after:?}");
    for p in &after {
        assert!(before.iter().all(|o| o.id() != p.id()), "new ids");
        assert!(before.iter().any(|o| o.object == p.object), "the same events");
        assert_eq!((p.first_ms, p.origin_ms), ((T0 + 30) * 1000, (T0 + 10) * 1000));
    }
    let closed = closed_ids(&*b.snapshot().expect("snap"), PendingKind::GuardRejected);
    assert!(before.iter().all(|o| closed.iter().any(|(id, _)| *id == o.id())), "the old ids stay closed");
}

/// A claim whose `valid_ms` is more than an hour after the
/// step's engine time is `claim-future` (20); exactly an hour is not.
#[test]
fn claim_future_is_strictly_more_than_an_hour() {
    let claim = |n: i64, valid_ms: i64| {
        signed(
            Claim {
                kind: "audit".to_owned(),
                subject: Subject::Key { ns: "audit".to_owned(), key: format!("k{n}") },
                actor: "maintainer".to_owned(),
                valid_ms,
                body: vec![("result".to_owned(), Value::Str("pass".into()))],
                session: Hash(sha256(format!("future/{n}").as_bytes())),
                supersedes: None,
            },
            MNT,
        )
    };
    let late = claim(1, (T0 + 10) * 1000 + 3_600_001);
    let edge = claim(2, (T0 + 20) * 1000 + 3_600_000);
    let step = |c: &SignedClaim, tag: &str| {
        let k = vec![("_claims".to_owned(), c.claim.id().expect("id").to_hex())];
        vec![edit(header_file(&hdr("ada", tag, &k, &[], None))), claim_file(c)]
    };
    let mut line = E8Line::root(T0);
    line.push("L", T0 + 10, &step(&late, "l"));
    line.push("E", T0 + 20, &step(&edge, "e"));
    let mut b = mem();
    let r = line.load(&mut b, "L");
    let l = judged(r.steps.last().expect("L"));
    assert!(codes(l).contains(&"claim-future"), "{:?}", codes(l));
    assert_eq!(l.verdict, Verdict::Reject);
    let key = l.reasons.iter().find(|(c, _, _)| c == "claim-future").expect("reason").1;
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardRejected).iter().any(|(_, _, o)| o[1] == key.0.to_vec()), "claim-future is 20");
    drop(s);
    let r = line.load(&mut b, "E");
    let e = judged(r.steps.last().expect("E"));
    assert!(!codes(e).contains(&"claim-future"), "exactly an hour: {:?}", codes(e));
}

/// A `claim-future` 20 stays open while its claim is
/// there and still more than an hour ahead; it closes when the time catches
/// up (the claim is then at most an hour ahead) or the claim is taken out.
#[test]
fn a_claim_future_20_stays_open_until_time_catches_up_or_the_claim_goes() {
    let claim = |key: &str, valid_ms: i64| {
        signed(
            Claim {
                kind: "audit".to_owned(),
                subject: Subject::Key { ns: "audit".to_owned(), key: key.to_owned() },
                actor: "maintainer".to_owned(),
                valid_ms,
                body: vec![("result".to_owned(), Value::Str("pass".into()))],
                session: Hash(sha256(format!("ahead/{key}").as_bytes())),
                supersedes: None,
            },
            MNT,
        )
    };
    // Ten hours ahead of `L` (T0 + 10 s).
    let stays = claim("stays", (T0 + 10) * 1000 + 36_000_000);
    let goes = claim("goes", (T0 + 10) * 1000 + 36_000_000);
    let keys = |c: &SignedClaim| vec![("_claims".to_owned(), c.claim.id().expect("id").to_hex())];
    let mut line = E8Line::root(T0);
    let mut l = vec![edit(header_file(&hdr("ada", "l", &[keys(&stays), keys(&goes)].concat(), &[], None)))];
    l.push(claim_file(&stays));
    l.push(claim_file(&goes));
    line.push("L", T0 + 10, &l);
    let other = |tag: &str| {
        let n = notes(tag, 1, 1);
        vec![edit(header_file(&hdr("bob", tag, &keys_of(&n), &[], None))), edit(at("notes", tag, &n))]
    };
    line.push("N", T0 + 20, &other("n"));
    line.push("D", T0 + 30, &[edit(header_file(&hdr("ada", "d", &[], &keys(&goes), None))), (claim_file(&goes).0, None)]);
    // Nine hours later: `stays` is still more than an hour ahead.
    line.push("E", T0 + 10 + 32_390, &other("e"));
    // Twenty seconds on: it is now at most an hour ahead.
    line.push("F", T0 + 10 + 32_410, &other("f"));
    let mut b = mem();
    let r = line.load(&mut b, "L");
    let l = judged(r.steps.last().expect("L"));
    let future: Vec<Vec<u8>> = l.reasons.iter().filter(|(c, _, _)| c == "claim-future").map(|(_, k, _)| k.0.to_vec()).collect();
    assert_eq!(future.len(), 2, "{:?}", codes(l));
    let open20 = |b: &MemBackend| {
        open_ids(&*b.snapshot().expect("snap"), PendingKind::GuardRejected)
            .into_iter()
            .filter(|(_, _, o)| future.contains(&o[1]))
            .count()
    };
    assert_eq!(open20(&b), 2, "two claim-future 20");
    line.load(&mut b, "N");
    assert_eq!(open20(&b), 2, "an unrelated step closes neither");
    line.load(&mut b, "D");
    assert_eq!(open20(&b), 1, "the claim taken out closes its 20");
    line.load(&mut b, "E");
    assert_eq!(open20(&b), 1, "still more than an hour ahead");
    line.load(&mut b, "F");
    assert_eq!(open20(&b), 0, "the time caught up");
}

/// A stamped kind's first arrival is its stamp, not its
/// key. An owner's `void` far in the future arrives (claim-future), is
/// taken out, and comes back while still more than an hour ahead: it is no
/// first arrival, so it is no claim-future again.
#[test]
fn a_claim_that_comes_back_is_no_first_arrival() {
    let far = signed(
        Claim {
            kind: "void".to_owned(),
            subject: Subject::Key { ns: "void".to_owned(), key: format!("claim:{}", "44".repeat(32)) },
            actor: "owner".to_owned(),
            valid_ms: (T0 + 10) * 1000 + 36_000_000,
            body: Vec::new(),
            session: Hash(sha256(b"future/back")),
            supersedes: None,
        },
        OWN,
    );
    let k = vec![("_claims".to_owned(), far.claim.id().expect("id").to_hex())];
    let mut line = E8Line::root(T0);
    line.push("L", T0 + 10, &[edit(header_file(&hdr("ada", "l", &k, &[], None))), claim_file(&far)]);
    line.push("D", T0 + 20, &[edit(header_file(&hdr("ada", "d", &[], &k, None))), (claim_file(&far).0, None)]);
    line.push("A", T0 + 30, &[edit(header_file(&hdr("ada", "a", &k, &[], None))), claim_file(&far)]);
    let mut b = mem();
    let r = line.load(&mut b, "L");
    assert!(codes(judged(r.steps.last().expect("L"))).contains(&"claim-future"));
    line.load(&mut b, "D");
    let r = line.load(&mut b, "A");
    let a = judged(r.steps.last().expect("A"));
    assert!(!codes(a).contains(&"claim-future"), "the claim came back, it did not arrive: {:?}", codes(a));
}

/// An `allow` step that brings a confirmation of itself
/// that does not count says so (`bad-confirmation`); with no control
/// candidate of its own nothing is held, so no 17.
#[test]
fn an_allow_step_with_a_bad_confirmation_says_so() {
    let mut line = E8Line::root(T0);
    let step = insert_step("bob", "z", 3);
    let mut dry = E8Line { g: line.g.clone(), tips: line.tips.clone() };
    dry.push("Z", T0 + 10, &step);
    let r = dry.load(&mut mem(), "Z");
    let digest = judged(r.steps.last().expect("Z")).change_digest;
    let body = ConfirmBody {
        expires_ms: None,
        bounds: Vec::new(),
        max_severity: Severity::Low,
        reasons_acked: Vec::new(),
        report_hash_seen: Hash([0x42; 32]),
    };
    let c = signed(
        Claim {
            kind: "confirm".to_owned(),
            subject: Subject::Change(digest),
            actor: "maintainer".to_owned(),
            valid_ms: 1_000,
            body: body.to_entries().expect("body"),
            session: Hash(sha256(b"bad-confirm")),
            supersedes: None,
        },
        ADA,
    );
    let mut e = step;
    e.push(claim_file(&c));
    line.push("Z", T0 + 10, &e);
    let mut b = mem();
    let r = line.load(&mut b, "Z");
    let z = judged(r.steps.last().expect("Z"));
    assert_eq!(z.verdict, Verdict::Allow, "{:?}", codes(z));
    assert!(!z.releases);
    assert_eq!(z.diagnostics, vec!["bad-confirmation"]);
    let s = b.snapshot().expect("snap");
    assert!(open_ids(&*s, PendingKind::GuardUnconfirmed).is_empty(), "nothing of the step is held");
}
