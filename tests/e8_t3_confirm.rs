// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! confirmation decisions (`src/guard/authorization.rs`): the
//! twelve states, the E4 and E8 layers, critical pairs, the anchor half,
//! late confirmations, adoptions, and the comparison with
//! `tests/ref_py/e8_t3_confirm_vectors.txt` (computed by
//! `e8_t3_confirm_ref.py` from `e8_ref.py`'s `confirmation_decision` and
//! `quorum_ok`, not by this crate). Every key is made here from a fixed
//! test seed and is test only.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::evidence::{
    ActorKey, AnchorStatement, Batch, Claim, Judge, NAMESPACE, PublicKey, Reason, Revocation, Revoked, Role, Scope, Seal,
    Sig, SignedClaim, Subject, Table, TrustView, VerifiedSeal, claim_status, verify_anchor_chain,
};
use cretula::guard::authorization::{
    AdoptionInput, Approval, Arrival, Candidate, Decision, EXPIRING_MS, Event, Facts, StepSigners, adoption_decision,
    approval, confirm_failures, confirm_status, decide, judge_confirmation, quorum_met, report_impacts,
};
use cretula::guard::{
    self, Committer, ConfirmBody, ConfirmStatus, Dims, Entry, ExportKind, ExportRow, GroupKey, GroupRow, Impact, Metric,
    Op, PolicyRoots, ReasonInstance, ReasonRow, Report, Severity, Snapshot, Verdict, Version, WriteOp,
};
use cretula::record::{Nonce, Record};
use cretula::session::{Deletion, Session, SessionKind};
use cretula::systables::{SystemRecord, parse_hex};
use e4_common::{public_key, seed, sshsig_sign};

const VECTORS: &str = include_str!("ref_py/e8_t3_confirm_vectors.txt");

// Test-only key seeds.
const OWN: u8 = 1;
const ADA: u8 = 2;
const OWN2: u8 = 3;
const MNT: u8 = 4;
const OWN_OLD: u8 = 5;
const BOB: u8 = 6;
const STRANGER: u8 = 8;
const AUTO: u8 = 9;
const MNT2: u8 = 14;
const MNT_NEW: u8 = 21;

const T0: i64 = 1_700_000_000_000;
const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const SUBJECT: Hash = Hash([0xcd; 32]);
const OTHER_SUBJECT: Hash = Hash([0xce; 32]);
const SEEN: Hash = Hash([0x5e; 32]);

use Severity::{Critical, High, Low};

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn key(n: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(n)))
}

fn kb(n: u8) -> Vec<u8> {
    key(n).bytes()
}

fn sig_over(n: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(n)), sshsig_sign(&seed(n), NAMESPACE, msg))
}

// ---------------------------------------------------------------- views (as tests/e4_t3_status.rs)

#[derive(Clone)]
struct V {
    owners: Vec<u8>,
    owner_revoked: Vec<u8>,
    maint: Vec<u8>,
    maint_revoked: Vec<u8>,
    auto: Vec<u8>,
    actors: Vec<(&'static str, u8, bool)>,
}

fn base_v() -> V {
    V {
        owners: vec![OWN],
        owner_revoked: vec![OWN_OLD],
        maint: vec![MNT, MNT2],
        maint_revoked: vec![],
        auto: vec![AUTO],
        actors: vec![("ada", ADA, false), ("bob", BOB, false)],
    }
}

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

fn view(v: &V) -> TrustView {
    let all = |a: &[u8], b: &[u8]| [a, b].concat();
    let owners0 = all(&v.owners, &v.owner_revoked);
    let s0 = sign_anchor(
        AnchorStatement {
            seq: 0,
            prev: None,
            owner_keys: keys(&owners0),
            maintainer_keys: keys(&all(&v.maint, &v.maint_revoked)),
            release_keys: vec![],
            automation_keys: keys(&v.auto),
            revoked: vec![],
            release_floor: 0,
            withdrawn: vec![],
            sigs: vec![],
        },
        &owners0,
    );
    let id0 = s0.id().expect("id");
    let mut chain = vec![s0.clone()];
    let mut revoked: Vec<Revoked> = Vec::new();
    for (list, role) in [(&v.owner_revoked, Role::Owner), (&v.maint_revoked, Role::Maintainer)] {
        for s in list {
            revoked.push(Revoked {
                key: key(*s),
                role,
                kind: Revocation::Retired,
                cut: None,
            });
        }
    }
    if !revoked.is_empty() {
        let mut s1 = s0;
        s1.seq = 1;
        s1.prev = Some(id0);
        s1.owner_keys = keys(&v.owners);
        s1.maintainer_keys = keys(&v.maint);
        s1.revoked = revoked;
        chain.push(sign_anchor(s1, &v.owners[..1]));
    }
    let anchor = verify_anchor_chain(&chain, &id0, None).expect("chain").latest();
    let actors: Vec<ActorKey> = v
        .actors
        .iter()
        .map(|(a, s, r)| ActorKey {
            actor: (*a).to_owned(),
            key: key(*s),
            revoked: *r,
        })
        .collect();
    TrustView::new(anchor, &actors, h(0x77))
}

fn gate() -> TrustView {
    view(&base_v())
}

/// The candidate view of a step that adds a maintainer key.
fn with_new_maintainer() -> TrustView {
    let mut v = base_v();
    v.maint.push(MNT_NEW);
    view(&v)
}

/// A later gate view: `MNT` revoked, `MNT_NEW` added.
fn later() -> TrustView {
    let mut v = base_v();
    v.maint = vec![MNT2, MNT_NEW];
    v.maint_revoked = vec![MNT];
    view(&v)
}

fn two_owners() -> TrustView {
    let mut v = base_v();
    v.owners = vec![OWN, OWN2];
    v.owner_revoked = vec![];
    view(&v)
}

// ---------------------------------------------------------------- events and bodies

/// The reason table shared with `e8_t3_confirm_ref.py`.
fn inst(i: usize) -> ReasonInstance {
    match i {
        0 => ReasonInstance::new("a13-unattributed", Some("places"), None, None),
        1 => ReasonInstance::new("a2-group-zeroed", Some("places"), Some(vec![s("east")]), None),
        2 => ReasonInstance::new("a10-rule-loosened", Some("_guard"), None, Some("detectors")),
        3 => ReasonInstance::new("a10-trust-anchor", None, None, Some("trust/anchor.vtx")),
        4 => ReasonInstance::new("a7-trust-loss", None, None, None),
        5 => ReasonInstance::new("a11-model-residue", Some("places"), None, Some("name")),
        _ => panic!("no reason {i}"),
    }
    .expect("instance")
}

fn rkey(i: usize) -> Hash {
    inst(i).key().expect("key")
}

/// The group table shared with `e8_t3_confirm_ref.py`.
fn grp(g: usize) -> GroupKey {
    match g {
        0 => GroupKey::new("_sessions", Some(vec![])),
        1 => GroupKey::new("places", Some(vec![s("east")])),
        2 => GroupKey::new("places", None),
        _ => panic!("no group {g}"),
    }
}

fn imp(g: Option<usize>, metric: Metric, value: i64) -> Impact {
    Impact {
        group: g.map(grp),
        metric,
        value,
    }
}

fn signers(actors: &[&str], key_seeds: &[u8]) -> StepSigners {
    StepSigners {
        actors: actors.iter().map(|a| (*a).to_owned()).collect(),
        keys: key_seeds.iter().map(|n| kb(*n)).collect(),
    }
}

fn event_with(reasons: &[(usize, Severity)], impacts: Vec<Impact>, verdict: Verdict) -> Event {
    Event {
        subject: SUBJECT,
        verdict,
        reasons: reasons.iter().map(|(i, sev)| (inst(*i), *sev)).collect(),
        impacts,
        signers: signers(&["bob"], &[BOB]),
        anchor_extension: false,
    }
}

fn high_event() -> Event {
    event_with(
        &[(0, Low), (1, High)],
        vec![imp(Some(1), Metric::Removed, 3), imp(None, Metric::LossWeight, 10)],
        Verdict::Confirm(High),
    )
}

fn low_event() -> Event {
    event_with(&[(0, Low)], vec![imp(Some(1), Metric::Removed, 3)], Verdict::Confirm(Low))
}

fn critical_event() -> Event {
    event_with(&[(0, Low), (2, Critical)], vec![imp(Some(1), Metric::Removed, 3)], Verdict::Confirm(Critical))
}

fn body(exp: Option<i64>, max: Severity, acked: &[usize], bounds: &[(Option<usize>, Metric, i64)]) -> ConfirmBody {
    ConfirmBody {
        expires_ms: exp,
        bounds: bounds
            .iter()
            .map(|(g, m, n)| (guard::bound_key(g.map(grp).as_ref(), *m).expect("bound key"), *n))
            .collect(),
        max_severity: max,
        reasons_acked: acked.iter().map(|i| rkey(*i)).collect(),
        report_hash_seen: SEEN,
    }
}

fn high_body(exp: Option<i64>) -> ConfirmBody {
    body(exp, High, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)])
}

fn low_body(exp: Option<i64>) -> ConfirmBody {
    body(exp, Low, &[0], &[(Some(1), Metric::Removed, 3)])
}

fn critical_body(exp: Option<i64>) -> ConfirmBody {
    body(exp, Critical, &[0, 2], &[(Some(1), Metric::Removed, 3)])
}

fn session(n: u8) -> Hash {
    h(0xa0 + n)
}

fn confirm_about(subject: Hash, actor: &str, b: &ConfirmBody) -> Claim {
    guard::confirm_claim(Subject::Change(subject), actor, 1_000, session(3), b).expect("confirm claim")
}

fn confirm(actor: &str, b: &ConfirmBody) -> Claim {
    confirm_about(SUBJECT, actor, b)
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

fn cid(c: &SignedClaim) -> Hash {
    c.claim.id().expect("id")
}

fn rec(id: &Hash) -> Hash {
    let mut b = id.0;
    b[0] ^= 0xff;
    Hash(b)
}

// ---------------------------------------------------------------- steps

/// What one step holds.
#[derive(Default)]
struct Step {
    claims: Vec<SignedClaim>,
    batches: Vec<Batch>,
    seals: Vec<VerifiedSeal>,
    reverts: Vec<Hash>,
}

impl Step {
    fn of(claims: Vec<SignedClaim>) -> Step {
        Step {
            claims,
            ..Step::default()
        }
    }

    fn table(&self) -> Table<'_> {
        let mut t = Table::new();
        for c in &self.claims {
            t.claim(c, rec(&cid(c))).expect("id");
        }
        for b in &self.batches {
            t.batch(b).expect("root");
        }
        for x in &self.seals {
            t.seal(x);
        }
        for r in &self.reverts {
            t.revert(*r);
        }
        t
    }

    fn run(&self, e: &Event, gate: &TrustView, candidate: Option<&TrustView>, event_ms: i64, t_ms: i64, ci: bool) -> Decision {
        let table = self.table();
        let at = Arrival {
            gate,
            candidate,
            table: &table,
            event_ms,
            t_ms,
            ci,
        };
        let confirms: Vec<&SignedClaim> = self.claims.iter().filter(|c| c.claim.kind == "confirm").collect();
        decide(e, &at, &confirms).expect("decide")
    }

    /// At the step's own time, not in CI, with the base gate view.
    fn at(&self, e: &Event) -> Decision {
        self.run(e, &gate(), None, T0, T0, false)
    }
}

fn one(d: &Decision) -> &'static str {
    assert_eq!(d.confirmations.len(), 1, "one confirmation");
    d.confirmations[0].standing.code()
}

fn by_id(d: &Decision, c: &SignedClaim) -> &'static str {
    let id = cid(c);
    d.confirmations
        .iter()
        .find(|j| j.id == Some(id))
        .map(|j| j.standing.code())
        .expect("judged")
}

// ---------------------------------------------------------------- E8 alone (typed facts)

struct F {
    body: Vec<(String, Value)>,
    subject: Subject,
    actor: String,
    key: Option<Vec<u8>>,
    new_key: bool,
    first: Option<i64>,
    t: i64,
    ci: bool,
}

impl F {
    fn new(actor: &str, b: &ConfirmBody) -> F {
        F {
            body: b.to_entries().expect("body"),
            subject: Subject::Change(SUBJECT),
            actor: actor.to_owned(),
            key: Some(vec![0x11; 32]),
            new_key: false,
            first: Some(T0),
            t: T0,
            ci: false,
        }
    }

    fn facts(&self) -> Facts<'_> {
        Facts {
            body: &self.body,
            subject: &self.subject,
            actor: &self.actor,
            key: self.key.as_deref(),
            new_key: self.new_key,
            first_seen_ms: self.first,
            t_ms: self.t,
            ci: self.ci,
        }
    }

    fn failing(&self, e: &Event) -> Vec<ConfirmStatus> {
        confirm_failures(e, &self.facts()).expect("failures")
    }

    fn status(&self, e: &Event) -> ConfirmStatus {
        confirm_status(e, &self.facts()).expect("status")
    }
}

fn without(entries: &[(String, Value)], name: &str) -> Vec<(String, Value)> {
    entries.iter().filter(|(n, _)| n != name).cloned().collect()
}

fn auto_event() -> Event {
    low_event()
}

/// Each of the twelve states in a case where only it fails.
#[test]
fn twelve_states_each_alone() {
    use ConfirmStatus as C;
    let e = high_event();
    let ok = F::new("owner", &high_body(None));
    assert_eq!(ok.failing(&e), Vec::<C>::new());
    assert_eq!(ok.status(&e), C::Ok);

    let mut f = F::new("owner", &high_body(None));
    f.body = without(&f.body, "report_hash_seen");
    assert_eq!(f.failing(&e), [C::Shape]);

    let mut f = F::new("owner", &high_body(None));
    f.subject = Subject::Change(OTHER_SUBJECT);
    assert_eq!(f.failing(&e), [C::Subject]);

    let mut rejected = high_event();
    rejected.verdict = Verdict::Reject;
    rejected.reasons.push((inst(5), Severity::Reject));
    assert_eq!(ok.failing(&rejected), [C::Unconfirmable]);

    let mut mine = high_event();
    mine.signers = signers(&["ada", "owner"], &[ADA]);
    assert_eq!(ok.failing(&mine), [C::SelfSigned]);

    let mut f = F::new("owner", &high_body(None));
    f.new_key = true;
    assert_eq!(f.failing(&e), [C::NewKey]);

    // A maintainer's critical candidate cannot approve a high event.
    let f = F::new("maintainer", &body(None, Critical, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Role]);

    let f = F::new("automation", &low_body(None));
    assert_eq!(f.failing(&auto_event()), [C::AutomationWindow]);

    let mut f = F::new("owner", &high_body(Some(T0)));
    f.t = T0;
    assert_eq!(f.failing(&e), [C::Expired]);

    let mut f = F::new("owner", &high_body(Some(T0 + EXPIRING_MS)));
    f.ci = true;
    assert_eq!(f.failing(&e), [C::Expiring]);

    let f = F::new("owner", &body(None, High, &[0], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Reasons]);

    let f = F::new("owner", &body(None, Low, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Severity]);

    let f = F::new("owner", &body(None, High, &[0, 1], &[(Some(1), Metric::Removed, 2), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Bounds]);
}

/// The four double failures of the plan: the first in order wins.
#[test]
fn double_failures_take_the_first() {
    use ConfirmStatus as C;
    let e = high_event();

    let mut f = F::new("owner", &high_body(None));
    f.body = without(&f.body, "max_severity");
    f.subject = Subject::Change(OTHER_SUBJECT);
    assert_eq!(f.failing(&e), [C::Shape, C::Subject]);
    assert_eq!(f.status(&e), C::Shape);

    let mut mine = high_event();
    mine.signers = signers(&["owner"], &[]);
    let mut f = F::new("owner", &high_body(None));
    f.subject = Subject::Change(OTHER_SUBJECT);
    assert_eq!(f.failing(&mine), [C::Subject, C::SelfSigned]);
    assert_eq!(f.status(&mine), C::Subject);

    let f = F::new("maintainer", &body(Some(T0), Critical, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Role, C::Expired]);
    assert_eq!(f.status(&e), C::Role);

    let f = F::new("owner", &body(None, High, &[0], &[(Some(1), Metric::Removed, 2), (None, Metric::LossWeight, 10)]));
    assert_eq!(f.failing(&e), [C::Reasons, C::Bounds]);
    assert_eq!(f.status(&e), C::Reasons);
}

/// Severity `reject`: a key of the refusing reason in `reasons_acked` does
/// not let anything through.
#[test]
fn a_reject_cannot_be_confirmed() {
    let mut e = high_event();
    e.verdict = Verdict::Reject;
    e.reasons.push((inst(5), Severity::Reject));
    let b = body(None, High, &[0, 1, 5], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
    assert_eq!(F::new("owner", &b).status(&e), ConfirmStatus::Unconfirmable);
    let step = Step::of(vec![signed(confirm("owner", &b), OWN)]);
    let d = step.at(&e);
    assert_eq!(one(&d), "confirm-unconfirmable");
    assert_eq!(d.approval, Approval::Unconfirmable);
    assert!(!d.approval.passes());
}

/// A reason waived to `none` needs no key; one signed for anyway is fine.
#[test]
fn waived_reasons_need_no_key() {
    let mut e = high_event();
    e.reasons.push((inst(2), Severity::None));
    assert_eq!(F::new("owner", &high_body(None)).status(&e), ConfirmStatus::Ok);
    let extra = body(None, High, &[0, 1, 2, 4], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
    assert_eq!(F::new("owner", &extra).status(&e), ConfirmStatus::Ok);
}

/// State 6 (a) and (b): who may claim what and approve what.
#[test]
fn roles() {
    use ConfirmStatus as C;
    let low = low_event();
    let high = high_event();
    let critical = critical_event();
    for (actor, max, e, want) in [
        ("owner", Low, &low, C::Ok),
        ("maintainer", Low, &low, C::Ok),
        ("automation", Low, &low, C::AutomationWindow),
        ("ada", Low, &low, C::Role),
        ("release", Low, &low, C::Role),
        ("maintainer", High, &low, C::Role),
        ("automation", Critical, &low, C::Role),
        ("owner", High, &high, C::Ok),
        ("maintainer", Critical, &high, C::Role),
        ("owner", Critical, &critical, C::Ok),
        ("maintainer", Critical, &critical, C::Ok),
        ("automation", Low, &critical, C::Role),
    ] {
        let acked: Vec<usize> = e.reasons.iter().map(|(r, _)| [0, 1, 2].into_iter().find(|i| inst(*i) == *r).expect("index")).collect();
        let b = body(None, max, &acked, &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
        assert_eq!(F::new(actor, &b).status(e), want, "{actor} {max:?} on {:?}", e.severity());
    }
    // Severity none: any of the three roles, nobody else.
    let none = event_with(&[(2, Severity::None)], vec![], Verdict::Allow);
    let b = body(None, Low, &[], &[]);
    assert_eq!(F::new("maintainer", &b).status(&none), C::Ok);
    assert_eq!(F::new("ada", &b).status(&none), C::Role);
}

/// `confirm-automation-window` on E8's own input, without E4.
#[test]
fn automation_window_direct() {
    use ConfirmStatus as C;
    let e = auto_event();
    let at = |exp: Option<i64>, first: Option<i64>| {
        let mut f = F::new("automation", &low_body(exp));
        f.first = first;
        f.status(&e)
    };
    assert_eq!(at(None, Some(T0)), C::AutomationWindow);
    assert_eq!(at(Some(T0 + 30 * DAY + 1), Some(T0)), C::AutomationWindow);
    assert_eq!(at(Some(T0), Some(T0)), C::AutomationWindow);
    assert_eq!(at(Some(T0 + 1), Some(T0)), C::Ok);
    assert_eq!(at(Some(T0 + 30 * DAY), Some(T0)), C::Ok);
    assert_eq!(at(Some(T0 + DAY), None), C::AutomationWindow);
}

/// CI's one hour: `t + 3,600,000 = expires_ms` is expiring, one millisecond
/// less is not; outside CI it is fine; expired wins over expiring.
#[test]
fn ci_hour() {
    use ConfirmStatus as C;
    let e = high_event();
    let at = |exp: i64, t: i64, ci: bool| {
        let mut f = F::new("owner", &high_body(Some(exp)));
        f.t = t;
        f.ci = ci;
        f.status(&e)
    };
    assert_eq!(at(T0 + HOUR, T0, true), C::Expiring);
    assert_eq!(at(T0 + HOUR + 1, T0, true), C::Ok);
    assert_eq!(at(T0 + HOUR, T0, false), C::Ok);
    assert_eq!(at(T0, T0, true), C::Expired);
    assert_eq!(at(T0 + 1, T0, false), C::Ok);
    assert_eq!(at(T0, T0 - 1, false), C::Ok);
    assert_eq!(at(T0, T0, false), C::Expired);
}

/// Bounds: the nominal header is taken off once; another header is
/// counted; a metric not listed has bound 0.
#[test]
fn bounds() {
    use ConfirmStatus as C;
    let raw = vec![
        imp(Some(0), Metric::Inserted, 2),
        imp(Some(1), Metric::Removed, 3),
        imp(None, Metric::LossWeight, 10),
    ];
    let taken = guard::without_own_session_header(&raw, &grp(0)).expect("taken");
    let mut e = high_event();
    e.impacts = taken;
    // A second header is left in `inserted`.
    assert_eq!(F::new("owner", &high_body(None)).status(&e), C::Bounds);
    let b = body(None, High, &[0, 1], &[(Some(0), Metric::Inserted, 1), (Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
    assert_eq!(F::new("owner", &b).status(&e), C::Ok);
    // The unknown group is its own bound.
    let mut e = high_event();
    e.impacts.push(imp(Some(2), Metric::Changed, 1));
    assert_eq!(F::new("owner", &high_body(None)).status(&e), C::Bounds);
    let b = body(None, High, &[0, 1], &[(Some(1), Metric::Removed, 3), (Some(2), Metric::Changed, 1), (None, Metric::LossWeight, 10)]);
    assert_eq!(F::new("owner", &b).status(&e), C::Ok);
    // A bad event is an error, whatever the claim.
    let mut e = high_event();
    e.impacts.push(imp(None, Metric::Removed, 1));
    assert!(confirm_status(&e, &F::new("owner", &high_body(None)).facts()).is_err());
    let mut e = high_event();
    e.impacts.push(imp(None, Metric::LossWeight, -1));
    assert!(confirm_status(&e, &F::new("owner", &high_body(None)).facts()).is_err());
}

// ---------------------------------------------------------------- E4 then E8

/// E4 judges first, with its own codes; E8's twelve states come after.
#[test]
fn e4_comes_first() {
    let e = high_event();
    let good = confirm("owner", &high_body(None));
    assert_eq!(one(&Step::of(vec![signed(good.clone(), OWN)]).at(&e)), "ok");

    // Body names out of order: E4 `malformed`, not `confirm-shape`.
    let mut c = good.clone();
    c.body.reverse();
    assert_eq!(one(&Step::of(vec![signed(c, OWN)]).at(&e)), "malformed");

    // A broken signature on a self-signed confirmation: E4 first.
    let mut mine = high_event();
    mine.signers = signers(&["owner"], &[]);
    let broken = SignedClaim {
        sig: Some(sig_over(OWN, b"another message")),
        claim: good.clone(),
    };
    assert_eq!(one(&Step::of(vec![broken]).at(&mine)), "bad-signature");
    assert_eq!(one(&Step::of(vec![signed(good.clone(), OWN)]).at(&mine)), "confirm-self");

    // The expiry changed after signing: the signature no longer verifies.
    let mut moved = signed(confirm("owner", &high_body(Some(T0 + DAY))), OWN);
    moved.claim = confirm("owner", &high_body(Some(T0 + 2 * DAY)));
    assert_eq!(one(&Step::of(vec![moved]).at(&e)), "bad-signature");

    let bare = SignedClaim {
        claim: good.clone(),
        sig: None,
    };
    assert_eq!(one(&Step::of(vec![bare]).at(&e)), "unsigned");
    assert_eq!(one(&Step::of(vec![signed(good.clone(), OWN_OLD)]).at(&e)), "key-revoked");
    assert_eq!(one(&Step::of(vec![signed(confirm("zed", &high_body(None)), OWN)]).at(&e)), "unknown-actor");

    // A key only the candidate view holds is E8's `confirm-new-key`.
    let fresh = signed(confirm("maintainer", &low_body(None)), MNT_NEW);
    let step = Step::of(vec![fresh.clone()]);
    let cand = with_new_maintainer();
    assert_eq!(one(&step.run(&low_event(), &gate(), Some(&cand), T0, T0, false)), "confirm-new-key");
    assert_eq!(one(&step.run(&low_event(), &gate(), None, T0, T0, false)), "bad-signature");
    // The same key once in the gate view counts.
    assert_eq!(one(&step.run(&low_event(), &cand, None, T0, T0, false)), "ok");
    // A broken signature by the new key stays E4.
    let broken_new = SignedClaim {
        sig: Some(sig_over(MNT_NEW, b"x")),
        claim: fresh.claim.clone(),
    };
    assert_eq!(one(&Step::of(vec![broken_new]).run(&low_event(), &gate(), Some(&cand), T0, T0, false)), "bad-signature");
    // A key that verifies but neither view holds stays E4.
    let stranger = signed(confirm("maintainer", &low_body(None)), STRANGER);
    assert_eq!(one(&Step::of(vec![stranger]).run(&low_event(), &gate(), Some(&cand), T0, T0, false)), "bad-signature");
    // A malformed claim by the new key, verifying: E4 `malformed` first.
    let mut odd = confirm("maintainer", &low_body(None));
    odd.body.reverse();
    let odd = signed(odd, MNT_NEW);
    assert!(odd.verify_sig().expect("verifies"));
    assert_eq!(one(&Step::of(vec![odd]).run(&low_event(), &gate(), Some(&cand), T0, T0, false)), "malformed");
    // New key and self: self is state 4, new key 5.
    let mut mine = low_event();
    mine.signers = signers(&["maintainer"], &[]);
    assert_eq!(one(&step.run(&mine, &gate(), Some(&cand), T0, T0, false)), "confirm-self");

    // Used: its session reverted, or retracted.
    let c = signed(good.clone(), OWN);
    let mut step = Step::of(vec![c.clone()]);
    step.reverts.push(c.claim.session);
    assert_eq!(one(&step.at(&e)), "session-reverted");
    let r = Claim {
        kind: "retract".to_owned(),
        subject: Subject::Claim(cid(&c)),
        actor: "owner".to_owned(),
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), s("noise"))],
        session: session(5),
        supersedes: Some(cid(&c)),
    };
    let step = Step::of(vec![c.clone(), signed(r, OWN)]);
    assert_eq!(one(&step.at(&e)), "retracted");

    // E4's `confirmation-expired` waits for E8's order: self comes first.
    let late = signed(confirm("owner", &high_body(Some(T0))), OWN);
    assert_eq!(one(&Step::of(vec![late.clone()]).at(&e)), "confirmation-expired");
    assert_eq!(one(&Step::of(vec![late]).at(&mine_owner())), "confirm-self");
}

fn mine_owner() -> Event {
    let mut e = high_event();
    e.signers = signers(&["kim"], &[OWN]);
    e
}

/// at the E4 entry: these stay E4 `malformed`.
#[test]
fn automation_expiry_at_the_e4_entry() {
    let e = auto_event();
    let auto = |exp: Option<i64>| signed(confirm("automation", &low_body(exp)), AUTO);
    assert_eq!(one(&Step::of(vec![auto(Some(T0))]).at(&e)), "malformed");
    assert_eq!(one(&Step::of(vec![auto(Some(T0 + 30 * DAY + 1))]).at(&e)), "malformed");
    assert_eq!(one(&Step::of(vec![auto(None)]).at(&e)), "malformed");
    assert_eq!(one(&Step::of(vec![auto(Some(T0 + 1))]).at(&e)), "ok");
    assert_eq!(one(&Step::of(vec![auto(Some(T0 + 30 * DAY))]).at(&e)), "ok");
    // No first event time: E4 says malformed; the gate entry refuses one below 1.
    let c = auto(Some(T0 + DAY));
    let step = Step::of(vec![c.clone()]);
    assert_eq!(claim_status(&gate(), &step.table(), &c, None, T0), Some(Reason::Malformed));
    let table = step.table();
    let g = gate();
    let at = Arrival {
        gate: &g,
        candidate: None,
        table: &table,
        event_ms: 0,
        t_ms: T0,
        ci: false,
    };
    assert!(judge_confirmation(&e, &at, &c).is_err());
    // An automation confirmation of a high event: E8 `confirm-role`.
    let b = body(Some(T0 + DAY), Low, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
    assert_eq!(one(&Step::of(vec![signed(confirm("automation", &b), AUTO)]).at(&high_event())), "confirm-role");
}

/// CI and merge time.
#[test]
fn ci_then_merge() {
    let e = high_event();
    let c = signed(confirm("owner", &high_body(Some(T0 + 2 * HOUR))), OWN);
    let step = Step::of(vec![c]);
    // CI two hours before: fine. One hour before: expiring.
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0, true)), "ok");
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0 + HOUR, true)), "confirmation-expiring");
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0 + HOUR - 1, true)), "ok");
    // The merge lands after the expiry: expired, though CI passed.
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0 + 2 * HOUR, false)), "confirmation-expired");
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0 + 2 * HOUR - 1, false)), "ok");
    // Omitted expiry: never expires.
    let forever = Step::of(vec![signed(confirm("owner", &high_body(None)), OWN)]);
    assert_eq!(one(&forever.run(&e, &gate(), None, T0, i64::MAX, true)), "ok");
}

// ---------------------------------------------------------------- the action

#[test]
fn low_and_high_take_one() {
    let d = Step::of(vec![signed(confirm("maintainer", &low_body(None)), MNT)]).at(&low_event());
    assert_eq!(d.approval, Approval::Approved);
    let d = Step::of(vec![signed(confirm("owner", &high_body(None)), OWN)]).at(&high_event());
    assert_eq!(d.approval, Approval::Approved);
    let d = Step::of(vec![]).at(&high_event());
    assert_eq!(d.approval, Approval::Unconfirmed);
    // A maintainer's critical candidate on a high event.
    let b = body(None, Critical, &[0, 1], &[(Some(1), Metric::Removed, 3), (None, Metric::LossWeight, 10)]);
    let d = Step::of(vec![signed(confirm("maintainer", &b), MNT)]).at(&high_event());
    assert_eq!(one(&d), "confirm-role");
    assert_eq!(d.approval, Approval::Unconfirmed);
    let none = event_with(&[(2, Severity::None)], vec![], Verdict::Allow);
    assert_eq!(Step::of(vec![]).at(&none).approval, Approval::NotNeeded);
}

#[test]
fn critical_pairs() {
    let e = critical_event();
    let owner = |exp: Option<i64>| signed(confirm("owner", &critical_body(exp)), OWN);
    let maint = |exp: Option<i64>, by: u8| signed(confirm("maintainer", &critical_body(exp)), by);

    let d = Step::of(vec![owner(None), maint(None, MNT)]).at(&e);
    assert!(d.confirmations.iter().all(|j| j.standing.is_ok()));
    assert_eq!(d.approval, Approval::Approved);

    // Each ok alone, but the expiries differ.
    let d = Step::of(vec![owner(Some(T0 + DAY)), maint(Some(T0 + 2 * DAY), MNT)]).at(&e);
    assert!(d.confirmations.iter().all(|j| j.standing.is_ok()));
    assert_eq!(d.approval, Approval::PairMissing);
    // Same expiry: a pair.
    let d = Step::of(vec![owner(Some(T0 + DAY)), maint(Some(T0 + DAY), MNT)]).at(&e);
    assert_eq!(d.approval, Approval::Approved);

    // report_hash_seen differs.
    let mut other = critical_body(None);
    other.report_hash_seen = h(0x5f);
    let d = Step::of(vec![owner(None), signed(confirm("maintainer", &other), MNT)]).at(&e);
    assert_eq!(d.approval, Approval::PairMissing);

    // Two owner keys, two maintainer keys, one half only.
    let d = Step::of(vec![owner(None), signed(confirm("owner", &critical_body(None)), OWN2)]).run(&e, &two_owners(), None, T0, T0, false);
    assert!(d.confirmations.iter().all(|j| j.standing.is_ok()));
    assert_eq!(d.approval, Approval::PairMissing);
    let d = Step::of(vec![maint(None, MNT), maint(None, MNT2)]).at(&e);
    assert_eq!(d.approval, Approval::PairMissing);
    let d = Step::of(vec![owner(None)]).at(&e);
    assert_eq!(d.approval, Approval::PairMissing);
    // One half is not ok (expired): no pair.
    let d = Step::of(vec![owner(None), maint(Some(T0), MNT)]).at(&e);
    assert_eq!(d.approval, Approval::PairMissing);
    // A pair with an automation candidate does not exist.
    assert!(!quorum_met(Critical, &[cand("owner", 1, 0, 0), cand("automation", 2, 0, 0)], false));
}

fn cand(actor: &str, k: u8, subject: u8, body: u8) -> Candidate {
    Candidate {
        actor: actor.to_owned(),
        key: Some(vec![k; 32]),
        subject: vec![subject],
        body: vec![body],
    }
}

/// Same key for both halves is no pair; a candidate without a key never
/// makes half.
#[test]
fn pair_keys_differ() {
    assert!(quorum_met(Critical, &[cand("owner", 1, 0, 0), cand("maintainer", 2, 0, 0)], false));
    assert!(!quorum_met(Critical, &[cand("owner", 1, 0, 0), cand("maintainer", 1, 0, 0)], false));
    let mut keyless = cand("maintainer", 2, 0, 0);
    keyless.key = None;
    assert!(!quorum_met(Critical, &[cand("owner", 1, 0, 0), keyless.clone()], false));
    assert!(!quorum_met(Critical, &[keyless], true));
    assert!(!quorum_met(Severity::Reject, &[cand("owner", 1, 0, 0), cand("maintainer", 2, 0, 0)], false));
}

/// The anchor half.
#[test]
fn anchor_half() {
    let anchor_only = |extension: bool| {
        let mut e = event_with(&[(0, Low), (3, Critical)], vec![imp(Some(1), Metric::Removed, 3)], Verdict::Confirm(Critical));
        e.anchor_extension = extension;
        e
    };
    let mb = body(None, Critical, &[0, 3], &[(Some(1), Metric::Removed, 3)]);
    let m = signed(confirm("maintainer", &mb), MNT);
    assert_eq!(Step::of(vec![m.clone()]).at(&anchor_only(true)).approval, Approval::Approved);
    assert_eq!(Step::of(vec![m.clone()]).at(&anchor_only(false)).approval, Approval::PairMissing);
    // The maintainer half still covers every reason.
    let short = signed(confirm("maintainer", &body(None, Critical, &[3], &[(Some(1), Metric::Removed, 3)])), MNT);
    let d = Step::of(vec![short]).at(&anchor_only(true));
    assert_eq!(one(&d), "confirm-reasons");
    assert_eq!(d.approval, Approval::PairMissing);
    // Another critical reason in the step: a full pair.
    let mut both = event_with(
        &[(0, Low), (2, Critical), (3, Critical)],
        vec![imp(Some(1), Metric::Removed, 3)],
        Verdict::Confirm(Critical),
    );
    both.anchor_extension = true;
    let fb = body(None, Critical, &[0, 2, 3], &[(Some(1), Metric::Removed, 3)]);
    let mf = signed(confirm("maintainer", &fb), MNT);
    assert_eq!(Step::of(vec![mf.clone()]).at(&both).approval, Approval::PairMissing);
    let of = signed(confirm("owner", &fb), OWN);
    assert_eq!(Step::of(vec![mf, of]).at(&both).approval, Approval::Approved);
    // Only a maintainer key revoked: the anchor reason is effective none.
    let revoke = event_with(&[(3, Severity::None)], vec![], Verdict::Allow);
    assert_eq!(Step::of(vec![]).at(&revoke).approval, Approval::NotNeeded);
    let with_low = event_with(&[(0, Low), (3, Severity::None)], vec![imp(Some(1), Metric::Removed, 3)], Verdict::Confirm(Low));
    let d = Step::of(vec![signed(confirm("maintainer", &low_body(None)), MNT)]).at(&with_low);
    assert_eq!(one(&d), "ok");
    assert_eq!(d.approval, Approval::Approved);
}

/// Self-signing looks at every new header, not only the nominal one.
#[test]
fn self_signing_every_header() {
    let mut e = low_event();
    e.signers = signers(&["ada", "maintainer"], &[ADA]);
    let d = Step::of(vec![signed(confirm("maintainer", &low_body(None)), MNT)]).at(&e);
    assert_eq!(one(&d), "confirm-self");
    // By key: the signer's key is a header actor's key.
    let mut e = low_event();
    e.signers = signers(&["ada", "bob"], &[ADA, MNT]);
    let d = Step::of(vec![signed(confirm("maintainer", &low_body(None)), MNT)]).at(&e);
    assert_eq!(one(&d), "confirm-self");
    let d = Step::of(vec![signed(confirm("maintainer", &low_body(None)), MNT2)]).at(&e);
    assert_eq!(one(&d), "ok");
}

// ---------------------------------------------------------------- late confirmations and carries

/// A confirmation arriving after the event: bounds from the original
/// event, the expiry at the arriving step's time, trust in its gate view.
#[test]
fn late_confirmations() {
    let original = high_event();
    let t1 = T0;
    let t2 = T0 + 10 * DAY;
    let g2 = later();
    let run = |c: SignedClaim, e: &Event, view: &TrustView, t: i64| one(&Step::of(vec![c]).run(e, view, None, t, t, false));

    // Expiry tested at the arriving step's time.
    let c = signed(confirm("owner", &high_body(Some(t1 + DAY))), OWN);
    assert_eq!(run(c.clone(), &original, &g2, t2), "confirmation-expired");
    assert_eq!(run(c, &original, &gate(), t1), "ok");

    // Bounds of the original event, not of the current state.
    let c = signed(confirm("owner", &high_body(None)), OWN);
    assert_eq!(run(c.clone(), &original, &g2, t2), "ok");
    let mut now = high_event();
    now.impacts[0].value = 4;
    assert_eq!(run(c, &now, &g2, t2), "confirm-bounds");

    // Trust of the arriving step.
    let low = low_event();
    let new_key = signed(confirm("maintainer", &low_body(None)), MNT_NEW);
    assert_eq!(run(new_key.clone(), &low, &g2, t2), "ok");
    assert_eq!(run(new_key, &low, &gate(), t1), "bad-signature");
    let old_key = signed(confirm("maintainer", &low_body(None)), MNT);
    assert_eq!(run(old_key.clone(), &low, &g2, t2), "key-revoked");
    assert_eq!(run(old_key, &low, &gate(), t1), "ok");

    // The step time and the expiry time apart: the automation window counts
    // from the step the claim arrives in, the expiry from time.
    let auto = signed(confirm("automation", &low_body(Some(t2 + DAY))), AUTO);
    let apart = |t: i64| one(&Step::of(vec![auto.clone()]).run(&low, &g2, None, t2, t, false));
    assert_eq!(apart(t2 + 2 * DAY), "confirmation-expired");
    assert_eq!(apart(t2 + DAY - 1), "ok");
    assert_eq!(apart(t2 - 31 * DAY), "ok");
}

/// A carry mends grading, never a gate judgement: an old confirmation
/// does not become a new approval.
#[test]
fn a_carry_is_not_a_new_approval() {
    let e = low_event();
    let c = signed(confirm("maintainer", &low_body(None)), MNT);
    let id = cid(&c);
    let items = Batch::sorted("owner", vec![("_claims".to_owned(), id.to_hex(), rec(&id))], vec![], vec![]);
    let mut seal = Seal {
        scope: Scope::Carry,
        root: items.root().expect("root"),
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: "owner".into(),
        time_ms: 1_000,
        sig: Sig::ed25519(public_key(&seed(OWN)), [0; 64]),
    };
    seal.sig = sig_over(OWN, &seal.signing_message().expect("msg"));
    let step = Step {
        claims: vec![c.clone()],
        batches: vec![items],
        seals: vec![seal.verified().expect("verified")],
        reverts: vec![],
    };
    let g2 = later();
    let table = step.table();
    assert!(Judge::new(&g2, &table).carried().contains(&id), "the carry applies");
    assert_eq!(claim_status(&g2, &table, &c, None, T0 + 10 * DAY), None, "grading counts it");
    assert_eq!(one(&step.run(&e, &g2, None, T0 + 10 * DAY, T0 + 10 * DAY, false)), "key-revoked");
    // At the historical step it was, and stays, ok.
    assert_eq!(one(&step.run(&e, &gate(), None, T0, T0, false)), "ok");
}

// ---------------------------------------------------------------- reports

fn nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn place(id: &str, region: &str, seed: u8) -> Version {
    Version::Full(Record {
        table: "places".to_owned(),
        id: id.to_owned(),
        fields: vec![
            cretula::record::Field {
                name: "name".to_owned(),
                nonce: nonce(seed, 0),
                value: s(id),
            },
            cretula::record::Field {
                name: "region".to_owned(),
                nonce: nonce(seed, 1),
                value: s(region),
            },
        ],
    })
}

fn header() -> Record {
    let session = Session {
        actor: "kim".to_owned(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "ticket-9".to_owned(),
        instruction_hash: h(0x01),
        tool: "cli".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: vec![],
        deletes: vec![Deletion {
            table: "places".to_owned(),
            id: "p2".to_owned(),
            reason: "mistake".to_owned(),
        }],
        started_ms: T0,
    };
    let mut i = 0;
    session
        .to_record(&mut || {
            i += 1;
            Ok::<Nonce, cretula::Error>(nonce(0xA0, i - 1))
        })
        .expect("header")
}

fn kk(t: &str, i: &str) -> (String, String) {
    (t.to_owned(), i.to_owned())
}

/// `(report hash, event)` of deleting `p2` from `base`.
fn delete_p2(base: &Snapshot) -> (Hash, Event) {
    let head = header();
    let sid = parse_hex(&head.id).expect("hex");
    let ops = vec![
        WriteOp::Insert(kk(&head.table, &head.id), Version::Full(head.clone())),
        WriteOp::Delete(kk("places", "p2")),
    ];
    let m = guard::materialize(base, &ops, Committer::Local(sid)).expect("materialize");
    let dims = Dims::from([("places".to_owned(), vec!["region".to_owned()])]);
    let groups = m.groups(base, &dims).expect("groups");
    let mut r = Report::new(
        Op::plain(m.nominal.kind, Entry::Commit),
        m.nominal.session,
        &m.nominal.actor,
        &m.nominal.instruction_ref,
        PolicyRoots::default(),
        h(0x32),
        m.change_digest().expect("digest"),
        h(0x33),
    );
    r.groups = groups.clone();
    r.reasons = vec![ReasonRow {
        instance: inst(0),
        raw: Low,
        waived: Low,
        effective: Low,
        count: 1,
        samples: vec![],
    }];
    r.verdict = Verdict::Confirm(Low);
    let hash = guard::report_hash(&guard::encode_report(&r).expect("report"));
    let event = Event::from_report(&r, m.change_digest().expect("digest"), Some(&grp(0)), signers(&["kim"], &[]), false)
        .expect("event");
    assert_eq!(event.impacts, m.bound_impacts(&groups, &dims).expect("bound impacts"), "report_impacts = bound_impacts");
    (hash, event)
}

fn places(extra: bool, mask_p2: bool) -> Snapshot {
    let mut b = Snapshot::new();
    b.insert(kk("places", "p1"), place("p1", "east", 1));
    let p2 = place("p2", "east", 2);
    let p2 = if mask_p2 { Version::Masked(p2.hash().expect("hash")) } else { p2 };
    b.insert(kk("places", "p2"), p2);
    if extra {
        b.insert(kk("places", "p9"), place("p9", "east", 9));
    }
    b
}

/// One more unrelated record: the report hash changes, the bounds do not,
/// the confirmation is still `ok` (`report_hash_seen` is never compared).
/// A same-root mask of the deleted record moves it to the unknown group:
/// the recomputed report has another bound (T7 asserts `Stale` there).
#[test]
fn unrelated_changes_keep_a_confirmation() {
    let (h1, e1) = delete_p2(&places(false, false));
    let (h2, e2) = delete_p2(&places(true, false));
    assert_ne!(h1, h2, "the report changed");
    assert_eq!(e1.subject, e2.subject, "the change did not");
    let b = body(None, Low, &[0], &[(Some(1), Metric::Removed, 1)]);
    let facts = |e: &Event| {
        let mut f = F::new("owner", &b);
        f.subject = Subject::Change(e.subject);
        f.status(e)
    };
    assert_eq!(facts(&e1), ConfirmStatus::Ok);
    assert_eq!(facts(&e2), ConfirmStatus::Ok);
    let (h3, e3) = delete_p2(&places(false, true));
    assert_ne!(h1, h3);
    assert_eq!(e1.subject, e3.subject, "same root, same change");
    assert_eq!(facts(&e3), ConfirmStatus::Bounds);
}

#[test]
fn report_impacts_take_eight_metrics() {
    let mut r = Report::new(
        Op::plain(guard::OpKind::Work, Entry::Commit),
        h(0xab),
        "kim",
        "",
        PolicyRoots::default(),
        h(0x32),
        h(0x01),
        h(0x33),
    );
    r.groups = vec![
        GroupRow {
            group: grp(0),
            before: 0,
            inserted: 2,
            changed: 0,
            removed: 0,
            moved_in: 0,
            after: 0,
        },
        GroupRow {
            group: grp(1),
            before: 5,
            inserted: 0,
            changed: 1,
            removed: 0,
            moved_in: 2,
            after: 5,
        },
    ];
    r.trust.loss_weight = 7;
    r.trust.records_dropped = vec![(2, 1, 3), (3, 0, 4)];
    r.export = vec![
        ExportRow {
            name: "a".into(),
            before: 10,
            after: 4,
            kind: ExportKind::Exact,
            version: 1,
        },
        ExportRow {
            name: "b".into(),
            before: 1,
            after: 3,
            kind: ExportKind::Exact,
            version: 1,
        },
    ];
    let got = report_impacts(&r, Some(&grp(0))).expect("impacts");
    assert_eq!(
        got,
        vec![
            imp(Some(0), Metric::Inserted, 1),
            imp(Some(1), Metric::Changed, 1),
            imp(Some(1), Metric::MovedIn, 2),
            imp(None, Metric::LossWeight, 7),
            imp(None, Metric::RecordsDropped, 7),
            imp(None, Metric::ExportBytes, 8),
        ]
    );
    assert_eq!(report_impacts(&r, None).expect("impacts")[0].value, 2);
    assert!(report_impacts(&r, Some(&grp(1))).is_err(), "no inserted item in that group");
}

// ---------------------------------------------------------------- adoptions and the entry

#[test]
fn one_confirmation_per_adoption() {
    let a = h(0x0a);
    let b = h(0x0b);
    let event_of = |id: Hash| {
        let mut e = low_event();
        e.subject = id;
        e
    };
    let for_a = signed(confirm_about(a, "maintainer", &low_body(None)), MNT);
    let step = Step::of(vec![for_a.clone()]);
    let table = step.table();
    let g = gate();
    let at = Arrival {
        gate: &g,
        candidate: None,
        table: &table,
        event_ms: T0,
        t_ms: T0,
        ci: false,
    };
    let da = adoption_decision(
        &AdoptionInput {
            adopt_id: a,
            event: event_of(a),
            confirmations: vec![&for_a],
        },
        &at,
    )
    .expect("a");
    assert_eq!(da.approval, Approval::Approved);
    let db = adoption_decision(
        &AdoptionInput {
            adopt_id: b,
            event: event_of(b),
            confirmations: vec![&for_a],
        },
        &at,
    )
    .expect("b");
    assert_eq!(one(&db), "confirm-subject");
    assert_eq!(db.approval, Approval::Unconfirmed);
    assert!(
        adoption_decision(
            &AdoptionInput {
                adopt_id: b,
                event: event_of(a),
                confirmations: vec![&for_a],
            },
            &at,
        )
        .is_err()
    );
}

#[test]
fn decisions_list_by_claim_id() {
    let e = critical_event();
    let o = signed(confirm("owner", &critical_body(None)), OWN);
    let m = signed(confirm("maintainer", &critical_body(None)), MNT);
    let x = signed(confirm("ada", &critical_body(None)), ADA);
    let d = Step::of(vec![x.clone(), m.clone(), o.clone()]).at(&e);
    let ids: Vec<Option<Hash>> = d.confirmations.iter().map(|j| j.id).collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted);
    assert_eq!(by_id(&d, &x), "confirm-role");
    assert_eq!(by_id(&d, &o), "ok");
    assert_eq!(by_id(&d, &m), "ok");
    assert_eq!(d.approval, Approval::Approved);
    // Only confirm claims are confirmations.
    let audit = Claim {
        kind: "audit".to_owned(),
        ..o.claim.clone()
    };
    let a = signed(audit, OWN);
    let step = Step::of(vec![a.clone()]);
    let table = step.table();
    let g = gate();
    let at = Arrival {
        gate: &g,
        candidate: None,
        table: &table,
        event_ms: T0,
        t_ms: T0,
        ci: false,
    };
    assert!(decide(&e, &at, &[&a]).is_err());
    // A diagnostics list never changes the state.
    let j = judge_confirmation(&e, &at, &o).expect("judged");
    assert!(j.standing.is_ok());
    assert!(j.failing.is_empty());
    assert_eq!(approval(&e, &[j.candidate.expect("candidate")]), Approval::PairMissing);
}

// ---------------------------------------------------------------- against e8_ref.py

fn list(v: &str) -> Vec<&str> {
    if v == "-" { vec![] } else { v.split(',').collect() }
}

fn opt_i64(v: &str) -> Option<i64> {
    (v != "-").then(|| v.parse().expect("int"))
}

fn opt_usize(v: &str) -> Option<usize> {
    (v != "-").then(|| v.parse().expect("index"))
}

fn metric(code: &str) -> Metric {
    Metric::ALL.into_iter().find(|m| m.code() == code).expect("metric")
}

fn sev(code: &str) -> Severity {
    Severity::of_code(code).expect("severity")
}

/// `group:metric:value` items.
fn triples(v: &str) -> Vec<(Option<usize>, Metric, i64)> {
    list(v)
        .into_iter()
        .map(|t| {
            let p: Vec<&str> = t.split(':').collect();
            (opt_usize(p[0]), metric(p[1]), p[2].parse().expect("int"))
        })
        .collect()
}

/// The body exactly as `e8_t3_confirm_ref.body` builds it.
fn vector_body(p: &BTreeMap<&str, &str>) -> Vec<(String, Value)> {
    let shape = p["shape"];
    let mut entries: Vec<(String, Value)> = Vec::new();
    if shape == "exp0" {
        entries.push(("expires_ms".into(), Value::Int(0)));
    } else if let Some(e) = opt_i64(p["exp"]) {
        entries.push(("expires_ms".into(), Value::Int(e)));
    }
    let mut pairs: Vec<(Hash, i64)> = triples(p["bounds"])
        .into_iter()
        .map(|(g, m, n)| (guard::bound_key(g.map(grp).as_ref(), m).expect("bound key"), n))
        .collect();
    pairs.sort();
    if shape == "neg" {
        if pairs.is_empty() {
            pairs.push((guard::bound_key(Some(&grp(0)), Metric::Inserted).expect("key"), -1));
        } else {
            pairs[0].1 = -1;
        }
    }
    let mut flat: Vec<Value> = pairs.iter().flat_map(|(k, n)| [Value::Bytes(k.0.to_vec()), Value::Int(*n)]).collect();
    if shape == "odd" {
        flat.push(Value::Int(0));
    }
    let bounds = ("impact_bounds_seen".to_owned(), Value::List(flat));
    let max = ("max_severity".to_owned(), s(if shape == "sev0" { "none" } else { p["sev"] }));
    if shape == "order" {
        entries.extend([max, bounds]);
    } else {
        entries.extend([bounds, max]);
    }
    let mut acked: Vec<Hash> = list(p["acked"]).into_iter().map(|i| rkey(i.parse().expect("index"))).collect::<BTreeSet<_>>().into_iter().collect();
    if shape == "dup" {
        let first = acked.first().copied().unwrap_or_else(|| rkey(0));
        if acked.is_empty() {
            acked.push(first);
        }
        acked.push(first);
    }
    entries.push(("reasons_acked".into(), Value::List(acked.iter().map(|k| Value::Bytes(k.0.to_vec())).collect())));
    if shape != "missing" {
        entries.push(("report_hash_seen".into(), Value::Bytes(SEEN.0.to_vec())));
    }
    if shape == "extra" {
        entries.push(("zz".into(), Value::Int(1)));
    }
    entries
}

fn vector_decision(p: &BTreeMap<&str, &str>) -> String {
    let verdict = match p["verdict"] {
        "reject" => Verdict::Reject,
        "allow" => Verdict::Allow,
        _ => Verdict::Confirm(Low),
    };
    let mut impacts: Vec<Impact> = triples(p["imp"]).into_iter().map(|(g, m, v)| imp(g, m, v)).collect();
    if p["own"] == "1" {
        match guard::without_own_session_header(&impacts, &grp(0)) {
            Ok(v) => impacts = v,
            Err(_) => return "err".into(),
        }
    }
    let event = Event {
        subject: SUBJECT,
        verdict,
        reasons: list(p["trig"])
            .into_iter()
            .map(|t| {
                let (i, e) = t.split_once(':').expect("trig");
                (inst(i.parse().expect("index")), sev(e))
            })
            .collect(),
        impacts,
        signers: StepSigners {
            actors: list(p["hact"]).into_iter().map(str::to_owned).collect(),
            keys: list(p["hkey"]).into_iter().map(|n| vec![n.parse::<u8>().expect("key"); 32]).collect(),
        },
        anchor_extension: false,
    };
    let body = vector_body(p);
    let subject = Subject::Change(if p["subj"] == "same" { SUBJECT } else { OTHER_SUBJECT });
    let key = opt_usize(p["key"]).map(|n| vec![u8::try_from(n).expect("key"); 32]);
    let facts = Facts {
        body: &body,
        subject: &subject,
        actor: p["actor"],
        key: key.as_deref(),
        new_key: p["newkey"] == "1",
        first_seen_ms: opt_i64(p["ev"]),
        t_ms: p["t"].parse().expect("t"),
        ci: p["ci"] == "1",
    };
    match confirm_status(&event, &facts) {
        Ok(s) => s.code().to_owned(),
        Err(_) => "err".to_owned(),
    }
}

fn vector_quorum(p: &BTreeMap<&str, &str>) -> String {
    let cands: Vec<Candidate> = list(p["signers"])
        .into_iter()
        .map(|t| {
            let q: Vec<&str> = t.split(':').collect();
            cand(q[0], q[1].parse().expect("key"), q[2].parse().expect("subject"), q[3].parse().expect("body"))
        })
        .collect();
    u8::from(quorum_met(sev(p["sev"]), &cands, p["half"] == "1")).to_string()
}

/// Every case of `e8_t3_confirm_vectors.txt`, Rust against `e8_ref.py`.
#[test]
fn agrees_with_e8_ref() {
    let mut mismatches = Vec::new();
    let (mut d, mut q) = (0, 0);
    for line in VECTORS.lines().filter(|l| !l.trim().is_empty()) {
        let (lhs, want) = line.split_once(" => ").expect("=>");
        let mut tokens = lhs.split(' ');
        let kind = tokens.next().expect("kind");
        let name = tokens.next().expect("name");
        let p: BTreeMap<&str, &str> = tokens.map(|t| t.split_once('=').expect("k=v")).collect();
        let got = match kind {
            "D" => {
                d += 1;
                vector_decision(&p)
            }
            "Q" => {
                q += 1;
                vector_quorum(&p)
            }
            _ => panic!("unknown line {line}"),
        };
        if got != want {
            mismatches.push(format!("{name}: python {want}, rust {got}"));
        }
    }
    eprintln!("e8_t3_confirm_vectors.txt: {d} decisions, {q} quorums, {} mismatches", mismatches.len());
    assert!(d >= 600 && q >= 200, "vectors missing");
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn every_state_appears_in_the_vectors() {
    let seen: BTreeSet<&str> = VECTORS
        .lines()
        .filter(|l| l.starts_with("D "))
        .filter_map(|l| l.split_once(" => ").map(|(_, w)| w))
        .collect();
    for s in ConfirmStatus::FAILURES.iter().chain([&ConfirmStatus::Ok]) {
        assert!(seen.contains(s.code()), "no vector for {}", s.code());
    }
}
