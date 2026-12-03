// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Claim status, gate stamps, grant signatures, seal verdicts, and
//! the purge hold step. Every key is made here from a
//! fixed test seed and is test only.

#![cfg(feature = "build")]

mod e4_common;

use std::collections::{BTreeMap, BTreeSet};
use std::slice;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::State;
use cretula::evidence::{
    ActorKey, AnchorStatement, Batch, CarryObject, CarryStanding, Claim, GateStamp, HoldWhy, Judge, NAMESPACE, OpenHold, PublicKey,
    PurgeAction, PurgeStep, Reason, ReleaseEffect, RetractFact, Revocation, Revoked, Role, Scope, Seal, SealFault,
    SealReject, Sig, SignedClaim, Subject, Table, TargetEffect, TargetState, TrustView, VerifiedSeal, carry_targets,
    claim_status, gate_verdict, grant_sigs_verdict, grant_verdict, live_reason, purge_step, seal_stamp,
    verify_anchor_chain, void_object, within_ceiling,
};
use cretula::record::Nonce;
use cretula::systables::{Grant, GrantLimits, SignedGrant, SystemRecord};
use e4_common::{public_key, seed, sshsig_sign};

// Test-only key seeds.
const OWN: u8 = 1;
const ADA: u8 = 2;
const OWN2: u8 = 3;
const MNT: u8 = 4;
const OWN_OLD: u8 = 5;
const BOB: u8 = 6;
const ADA_OLD: u8 = 7;
const STRANGER: u8 = 8;
const AUTO: u8 = 9;
const MNT2: u8 = 14;
const ADA_NEW: u8 = 20;

const DAY: i64 = 24 * 60 * 60 * 1000;
const NOW: i64 = 5_000;

fn h(b: u8) -> Hash {
    Hash([b; 32])
}

fn key(s: u8) -> PublicKey {
    PublicKey::Ed25519(public_key(&seed(s)))
}

fn sig_over(s: u8, msg: &[u8]) -> Sig {
    Sig::ed25519(public_key(&seed(s)), sshsig_sign(&seed(s), NAMESPACE, msg))
}

// ---------------------------------------------------------------- views

#[derive(Clone)]
struct V {
    owners: Vec<u8>,
    owner_revoked: Vec<u8>,
    maint: Vec<u8>,
    maint_revoked: Vec<u8>,
    auto: Vec<u8>,
    actors: Vec<(&'static str, u8, bool)>,
}

fn base() -> V {
    V {
        owners: vec![OWN],
        owner_revoked: vec![OWN_OLD],
        maint: vec![MNT, MNT2],
        maint_revoked: vec![],
        auto: vec![AUTO],
        actors: vec![("ada", ADA, false), ("ada", ADA_OLD, true), ("bob", BOB, false)],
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

/// A trust view: a genesis anchor naming every key of `v`, then (when
/// something is revoked) a statement revoking those keys.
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

// ---------------------------------------------------------------- claims

fn s(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (k.to_owned(), v)
}

fn session(n: u8) -> Hash {
    h(0xa0 + n)
}

fn claim(kind: &str, subject: Subject, actor: &str, body: Vec<(String, Value)>) -> Claim {
    Claim {
        kind: kind.to_owned(),
        subject,
        actor: actor.to_owned(),
        valid_ms: 1_000,
        body,
        session: session(3),
        supersedes: None,
    }
}

fn version() -> Subject {
    Subject::Version {
        table: "notes".into(),
        id: "n1".into(),
        content_hash: h(0x11),
    }
}

/// An `audit` claim; `n` keeps ids apart.
fn audit(actor: &str, n: i64) -> Claim {
    claim("audit", version(), actor, vec![kv("n", Value::Int(n))])
}

fn confirm(actor: &str, expires: Option<i64>, n: i64) -> Claim {
    let mut body = vec![kv("n", Value::Int(n))];
    if let Some(e) = expires {
        body.insert(0, kv("expires_ms", Value::Int(e)));
    }
    claim("confirm", Subject::Change(h(0xcd)), actor, body)
}

fn retract(target: Hash, actor: &str, sess: u8) -> Claim {
    let mut c = claim("retract", Subject::Claim(target), actor, vec![kv("reason", s("noise"))]);
    c.supersedes = Some(target);
    c.session = session(sess);
    c
}

fn correction(target: &Claim, target_id: Hash, sess: u8, n: i64) -> Claim {
    let mut c = target.clone();
    c.supersedes = Some(target_id);
    c.session = session(sess);
    c.body.retain(|(k, _)| k != "n");
    c.body.push(kv("n", Value::Int(n)));
    c
}

fn purge(targets: &[(&str, &str, Hash)], n: u8) -> Claim {
    let list = targets
        .iter()
        .map(|(t, i, x)| Value::List(vec![s(t), s(i), Value::Bytes(x.0.to_vec())]))
        .collect();
    claim(
        "purge",
        Subject::Change(h(n)),
        "owner",
        vec![kv("reason", s("personal-data")), kv("targets", Value::List(list))],
    )
}

fn void(key_text: &str) -> Claim {
    claim(
        "void",
        Subject::Key {
            ns: "void".into(),
            key: key_text.into(),
        },
        "owner",
        vec![kv("reason", s("forged-signature"))],
    )
}

fn signed(c: Claim, by: u8) -> SignedClaim {
    let msg = c.signing_message().expect("msg");
    SignedClaim {
        sig: Some(sig_over(by, &msg)),
        claim: c,
    }
}

fn bad(c: Claim, by: u8) -> SignedClaim {
    SignedClaim {
        sig: Some(sig_over(by, b"another message")),
        claim: c,
    }
}

fn bare(c: Claim) -> SignedClaim {
    SignedClaim { claim: c, sig: None }
}

fn cid(c: &SignedClaim) -> Hash {
    c.claim.id().expect("id")
}

/// Record hash of a claim's `_claims` version in these tests.
fn rec(id: &Hash) -> Hash {
    let mut b = id.0;
    b[0] ^= 0xff;
    Hash(b)
}

// ---------------------------------------------------------------- batches and seals

fn seal(by: u8, scope: Scope, root: Hash, actor: &str, time_ms: i64) -> Seal {
    let mut x = Seal {
        scope,
        root,
        state: None,
        chain: String::new(),
        prev: None,
        seq: 0,
        actor: actor.into(),
        time_ms,
        sig: Sig::ed25519(public_key(&seed(by)), [0; 64]),
    };
    x.sig = sig_over(by, &x.signing_message().expect("msg"));
    x
}

fn snapshot_seal(by: u8, actor: &str, time_ms: i64) -> Seal {
    let st = State {
        db_root: h(0xe1),
        level_roots: vec![(0, h(0xe2))],
    };
    let mut x = seal(by, Scope::Snapshot, st.hash().expect("state"), actor, time_ms);
    x.state = Some(st);
    x.sig = sig_over(by, &x.signing_message().expect("msg"));
    x
}

fn claims_batch(actor: &str, ids: &[Hash]) -> Batch {
    Batch::sorted(actor, vec![], ids.to_vec(), vec![])
}

fn items_batch(items: &[(&str, Hash, Hash)]) -> Batch {
    Batch::sorted(
        "owner",
        items.iter().map(|(t, id, r)| ((*t).to_owned(), id.to_hex(), *r)).collect(),
        vec![],
        vec![],
    )
}

fn batch_seal(by: u8, b: &Batch) -> Seal {
    seal(by, Scope::Batch, b.root().expect("root"), &b.actor, 1_000)
}

fn carry_seal(by: u8, b: &Batch) -> Seal {
    seal(by, Scope::Carry, b.root().expect("root"), "owner", 1_000)
}

fn verified(x: &Seal) -> VerifiedSeal {
    x.verified().expect("verified")
}

/// Everything one snapshot holds.
#[derive(Default)]
struct Snap {
    claims: Vec<SignedClaim>,
    batches: Vec<Batch>,
    seals: Vec<VerifiedSeal>,
    reverts: Vec<Hash>,
    first_seen: Vec<(Hash, i64)>,
}

impl Snap {
    fn of(claims: Vec<SignedClaim>) -> Snap {
        Snap {
            claims,
            ..Snap::default()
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
        for (id, ms) in &self.first_seen {
            t.first_seen(*id, *ms);
        }
        t
    }

    /// Reason code of each claim, in order.
    fn reasons(&self, v: &TrustView, as_of: i64) -> Vec<Option<&'static str>> {
        let t = self.table();
        let j = Judge::new(v, &t);
        self.claims.iter().map(|c| j.status(&cid(c), as_of).map(Reason::code)).collect()
    }
}

fn reasons(v: &TrustView, claims: Vec<SignedClaim>) -> Vec<Option<&'static str>> {
    Snap::of(claims).reasons(v, NOW)
}

// ---------------------------------------------------------------- the nine reasons

#[test]
fn nine_codes_and_the_frozen_five() {
    let codes: Vec<&str> = Reason::ALL.iter().map(|r| r.code()).collect();
    assert_eq!(
        codes,
        [
            "malformed",
            "unknown-actor",
            "bad-signature",
            "unsigned",
            "key-revoked",
            "session-reverted",
            "retracted",
            "superseded",
            "confirmation-expired"
        ]
    );
    let frozen: Vec<bool> = Reason::ALL.iter().map(|r| r.frozen()).collect();
    assert_eq!(frozen, [true, true, true, true, true, false, false, false, false]);
}

#[test]
fn signatures_batches_and_keys() {
    let v = view(&base());
    assert_eq!(reasons(&v, vec![signed(audit("ada", 1), ADA)]), [None], "same actor single signature");
    assert_eq!(reasons(&v, vec![bare(audit("ada", 1))]), [Some("unsigned")]);
    assert_eq!(reasons(&v, vec![bad(audit("ada", 1), ADA)]), [Some("bad-signature")]);
    assert_eq!(reasons(&v, vec![signed(audit("ada", 1), STRANGER)]), [Some("bad-signature")], "key never ada's");
    assert_eq!(reasons(&v, vec![signed(audit("ada", 1), BOB)]), [Some("bad-signature")], "bob's key");
    assert_eq!(reasons(&v, vec![signed(audit("ada", 1), ADA_OLD)]), [Some("key-revoked")]);
    assert_eq!(reasons(&v, vec![signed(audit("zed", 1), ADA)]), [Some("unknown-actor")]);
    let mut nope = audit("zed", 1);
    nope.kind = "Nope".into();
    assert_eq!(reasons(&v, vec![bad(nope, ADA)]), [Some("malformed")], "malformed before unknown actor");
    assert_eq!(reasons(&v, vec![bad(audit("zed", 1), ADA)]), [Some("unknown-actor")], "unknown before bad signature");
    let mut zero = audit("ada", 1);
    zero.session = Hash::ZERO;
    assert_eq!(reasons(&v, vec![signed(zero, ADA)]), [Some("malformed")]);
    let mut early = audit("ada", 1);
    early.valid_ms = 0;
    assert_eq!(reasons(&v, vec![signed(early, ADA)]), [Some("malformed")]);
    assert_eq!(reasons(&v, vec![signed(confirm("ada", Some(0), 1), ADA)]), [Some("malformed")]);
    assert_eq!(reasons(&v, vec![signed(confirm("ada", None, 1), ADA)]), [None], "no expiry outside automation");
    assert_eq!(reasons(&v, vec![signed(audit("owner", 1), OWN)]), [None]);
    assert_eq!(reasons(&v, vec![signed(audit("owner", 1), OWN_OLD)]), [Some("key-revoked")]);
    // Revocation comes before the session check: 1 to 5 first.
    let mut snap = Snap::of(vec![signed(audit("ada", 1), ADA_OLD)]);
    snap.reverts = vec![session(3)];
    assert_eq!(snap.reasons(&v, NOW), [Some("key-revoked")]);
    let mut snap = Snap::of(vec![bare(audit("ada", 1))]);
    snap.reverts = vec![session(3)];
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
    let mut snap = Snap::of(vec![signed(audit("ada", 1), ADA)]);
    snap.reverts = vec![session(3)];
    assert_eq!(snap.reasons(&v, NOW), [Some("session-reverted")]);
}

#[test]
fn shared_and_anchor_keys_count_for_nobody() {
    let mut b = base();
    b.actors = vec![("ada", ADA, false), ("ada", OWN2, false), ("bob", OWN2, false), ("ada", OWN, false)];
    let v = view(&b);
    let got = reasons(
        &v,
        vec![signed(audit("bob", 1), OWN2), signed(audit("ada", 2), OWN2), signed(audit("ada", 3), ADA), signed(audit("ada", 4), OWN), signed(audit("owner", 5), OWN)],
    );
    assert_eq!(got, [Some("unknown-actor"), Some("bad-signature"), None, Some("bad-signature"), None]);
}

#[test]
fn a_batch_covers_only_its_own_actor() {
    let v = view(&base());
    let c = bare(audit("ada", 1));
    let other = bare(audit("bob", 2));
    let b = claims_batch("ada", &[cid(&c), cid(&other)]);
    let mut snap = Snap::of(vec![c.clone(), other.clone()]);
    snap.seals = vec![verified(&batch_seal(ADA, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [None, Some("unsigned")], "bob's claim in ada's batch");
    // Bob's batch listing ada's claim covers nobody of ada's.
    let b = claims_batch("bob", &[cid(&c)]);
    let mut snap = Snap::of(vec![c.clone()]);
    snap.seals = vec![verified(&batch_seal(BOB, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
    // A batch seal by a revoked key covers nothing; a current one saves a
    // revoked single signature.
    let b = claims_batch("ada", &[cid(&c)]);
    let mut snap = Snap::of(vec![c.clone()]);
    snap.seals = vec![verified(&batch_seal(ADA_OLD, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
    let old = signed(audit("ada", 3), ADA_OLD);
    let b = claims_batch("ada", &[cid(&old)]);
    let mut snap = Snap::of(vec![old]);
    snap.seals = vec![verified(&batch_seal(ADA, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [None]);
    // Maintainer batches work like any actor's.
    let m = bare(audit("maintainer", 4));
    let b = claims_batch("maintainer", &[cid(&m)]);
    let mut snap = Snap::of(vec![m]);
    snap.seals = vec![verified(&batch_seal(MNT, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [None]);
}

#[test]
fn the_owner_never_takes_a_batch() {
    let v = view(&base());
    let c = bare(audit("owner", 1));
    let b = claims_batch("owner", &[cid(&c)]);
    let x = batch_seal(OWN, &b);
    let mut snap = Snap::of(vec![c]);
    snap.batches = vec![b];
    match x.verified() {
        Ok(ok) => snap.seals = vec![ok],
        Err(e) => assert_eq!(e, SealReject::Fault(SealFault::BadScope("a batch seal is by a role actor, the maintainer, or automation"))),
    }
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
}

#[test]
fn a_batch_seal_with_a_broken_signature_covers_nothing() {
    let v = view(&base());
    let c = bare(audit("ada", 1));
    let b = claims_batch("ada", &[cid(&c)]);
    let mut x = batch_seal(ADA, &b);
    x.time_ms += 1;
    let mut snap = Snap::of(vec![c]);
    snap.batches = vec![b];
    match x.verified() {
        Ok(ok) => snap.seals = vec![ok],
        Err(e) => assert_eq!(e, SealReject::BadSignature),
    }
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
}

/// An automation batch seal covers only a batch of automation's own
/// `confirm` and `retract` claims with no items and no sessions; otherwise
/// it is `bad-scope` and covers nobody.
#[test]
fn automation_batches() {
    let v = view(&base());
    let conf = bare(confirm("automation", Some(1_000 + DAY), 1));
    let first = vec![(cid(&conf), 1_000)];
    let run = |claims: Vec<SignedClaim>, b: Batch| {
        let x = batch_seal(AUTO, &b);
        let fault = {
            let mut t = Table::new();
            for c in &claims {
                t.claim(c, Hash::ZERO).expect("id");
            }
            x.check_batch(&b, |id| t.get(id).map(|c| &c.claim))
        };
        let mut snap = Snap::of(claims);
        snap.seals = vec![verified(&x)];
        snap.batches = vec![b];
        snap.first_seen = first.clone();
        (fault, snap.reasons(&v, 1_500))
    };
    let (f, got) = run(vec![conf.clone()], claims_batch("automation", &[cid(&conf)]));
    assert_eq!((f, got), (Ok(()), vec![None]), "own confirm");
    let ada = signed(audit("ada", 2), ADA);
    let (f, got) = run(vec![conf.clone(), ada.clone()], claims_batch("automation", &[cid(&conf), cid(&ada)]));
    assert!(matches!(f, Err(SealFault::BadScope(_))), "someone else's claim");
    assert_eq!(got, [Some("unsigned"), None]);
    let ada_confirm = signed(confirm("ada", None, 7), ADA);
    let (f, got) = run(vec![conf.clone(), ada_confirm.clone()], claims_batch("automation", &[cid(&conf), cid(&ada_confirm)]));
    assert!(matches!(f, Err(SealFault::BadScope(_))), "someone else's confirm");
    assert_eq!(got, [Some("unsigned"), None]);
    let own_audit = signed(audit("automation", 3), AUTO);
    let (f, got) = run(vec![conf.clone(), own_audit.clone()], claims_batch("automation", &[cid(&conf), cid(&own_audit)]));
    assert!(matches!(f, Err(SealFault::BadScope(_))), "its own audit");
    assert_eq!(got, [Some("unsigned"), Some("malformed")]);
    let with_items = Batch::sorted("automation", vec![("_grants".into(), h(1).to_hex(), h(2))], vec![cid(&conf)], vec![]);
    let (f, got) = run(vec![conf.clone()], with_items);
    assert!(matches!(f, Err(SealFault::BadScope(_))), "items");
    assert_eq!(got, [Some("unsigned")]);
    let with_sessions = Batch::sorted("automation", vec![], vec![cid(&conf)], vec![h(8)]);
    let (f, got) = run(vec![conf.clone()], with_sessions);
    assert!(matches!(f, Err(SealFault::BadScope(_))), "sessions");
    assert_eq!(got, [Some("unsigned")]);
    let (f, got) = run(vec![conf.clone()], claims_batch("automation", &[cid(&conf), h(0x99)]));
    assert!(matches!(f, Err(SealFault::BadScope(_))), "a claim that is not here");
    assert_eq!(got, [Some("unsigned")]);
    let own_retract = bare(retract(cid(&conf), "automation", 4));
    let (f, got) = run(vec![conf.clone(), own_retract.clone()], claims_batch("automation", &[cid(&conf), cid(&own_retract)]));
    assert_eq!(f, Ok(()), "confirm and retract");
    assert_eq!(got, [Some("retracted"), None]);
}

#[test]
fn carry() {
    let v = view(&base());
    let old = signed(audit("ada", 1), ADA_OLD);
    let run = |claims: Vec<SignedClaim>, items: Vec<(&str, Hash, Hash)>| {
        let b = items_batch(&items);
        let mut snap = Snap::of(claims);
        snap.seals = vec![verified(&carry_seal(OWN, &b))];
        snap.batches = vec![b];
        snap.reasons(&v, NOW)
    };
    let id = cid(&old);
    assert_eq!(run(vec![old.clone()], vec![("_claims", id, rec(&id))]), [None], "carried");
    assert_eq!(run(vec![old.clone()], vec![("_claims", id, h(3))]), [Some("key-revoked")], "other record hash");
    assert_eq!(
        run(vec![old.clone()], vec![("_claims", id, rec(&id)), ("_grants", h(0x50), h(0x51))]),
        [None],
        "with a grant item"
    );
    let math = bad(audit("ada", 2), ADA_OLD);
    let mid = cid(&math);
    assert_eq!(run(vec![math], vec![("_claims", mid, rec(&mid))]), [Some("bad-signature")]);
    let never = signed(audit("ada", 3), STRANGER);
    let nid = cid(&never);
    assert_eq!(run(vec![never], vec![("_claims", nid, rec(&nid))]), [Some("bad-signature")]);
    let unsigned = bare(audit("ada", 4));
    let uid = cid(&unsigned);
    assert_eq!(run(vec![unsigned], vec![("_claims", uid, rec(&uid))]), [Some("unsigned")]);
    // A carry naming a purge, or a table other than _claims and _grants,
    // carries nothing, not even the claim beside it.
    let p = signed(purge(&[("notes", "n1", h(0x31))], 0x41), OWN);
    let pid = cid(&p);
    assert_eq!(
        run(vec![old.clone(), p.clone()], vec![("_claims", id, rec(&id)), ("_claims", pid, rec(&pid))]),
        [Some("key-revoked"), None]
    );
    assert_eq!(
        run(vec![old.clone()], vec![("_claims", id, rec(&id)), ("notes", h(0x52), h(0x53))]),
        [Some("key-revoked")]
    );
    // A purge signed by a revoked owner key is never carried.
    let p_old = signed(purge(&[("notes", "n1", h(0x31))], 0x42), OWN_OLD);
    let qid = cid(&p_old);
    assert_eq!(run(vec![p_old], vec![("_claims", qid, rec(&qid))]), [Some("key-revoked")]);
    // A carry seal by a revoked owner key carries nothing.
    let b = items_batch(&[("_claims", id, rec(&id))]);
    let mut snap = Snap::of(vec![old]);
    snap.seals = vec![verified(&carry_seal(OWN_OLD, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [Some("key-revoked")]);
}

#[test]
fn carry_targets_takes_grants_by_past_keys() {
    let v = view(&base());
    let g = grant("maintainer", &[MNT]);
    let gid = g.id().expect("id");
    let old_owner = grant("owner", &[OWN_OLD]);
    let oid = old_owner.id().expect("id");
    let mut strange = grant("maintainer", &[STRANGER]);
    strange.grant.scope = "elsewhere".into();
    let msg = cretula::evidence::grant_signing_message(&strange.id().expect("id"));
    strange.sigs = vec![sig_over(STRANGER, &msg).blob()];
    let sid = strange.id().expect("id");
    let b = items_batch(&[("_grants", gid, h(1)), ("_grants", oid, h(2)), ("_grants", sid, h(3))]);
    let x = verified(&carry_seal(OWN, &b));
    let found: BTreeMap<String, (&SignedGrant, Hash)> =
        [(gid.to_hex(), (&g, h(1))), (oid.to_hex(), (&old_owner, h(2))), (sid.to_hex(), (&strange, h(3)))].into();
    // The standing J1 passes is that of each grant's first stamp: the two
    // real grants counted when they arrived; the stranger's never did.
    let lookup = |table: &str, id: &str| {
        (table == "_grants").then(|| found.get(id)).flatten().map(|(grant, record_hash)| CarryObject::Grant {
            grant,
            record_hash: *record_hash,
            standing: if *id == sid.to_hex() { CarryStanding::NotCarried } else { CarryStanding::Counted },
        })
    };
    let mut got = carry_targets(&v, &x, &b, lookup);
    got.sort();
    let mut want = vec![(2, gid), (2, oid)];
    want.sort();
    assert_eq!(got, want, "maintainer {gid:?}, old owner {oid:?}");
}

// ---------------------------------------------------------------- lifecycle

#[test]
fn retractions_and_corrections() {
    let v = view(&base());
    // A retraction of a claim with a bad signature still counts.
    let t = bad(audit("ada", 1), ADA);
    let r = signed(retract(cid(&t), "ada", 4), ADA);
    assert_eq!(reasons(&v, vec![t, r]), [Some("bad-signature"), None]);
    // A retraction of a retraction is malformed; the target stays ended.
    let t = signed(audit("ada", 1), ADA);
    let r1 = signed(retract(cid(&t), "ada", 4), ADA);
    let r2 = signed(retract(cid(&r1), "ada", 5), ADA);
    assert_eq!(reasons(&v, vec![t.clone(), r1.clone(), r2]), [Some("retracted"), None, Some("malformed")]);
    // The retraction's session reverted: the target lives; unreverted: ended.
    let mut snap = Snap::of(vec![t.clone(), r1.clone()]);
    snap.reverts = vec![session(4)];
    assert_eq!(snap.reasons(&v, NOW), [None, Some("session-reverted")]);
    snap.reverts.clear();
    assert_eq!(snap.reasons(&v, NOW), [Some("retracted"), None]);
    // A retraction and a correction of the same claim: retracted.
    let fix = signed(correction(&t.claim, cid(&t), 5, 2), ADA);
    assert_eq!(reasons(&v, vec![t.clone(), r1.clone(), fix.clone()]), [Some("retracted"), None, None]);
    assert_eq!(reasons(&v, vec![t.clone(), fix.clone()]), [Some("superseded"), None]);
    // Two corrections at the same valid_ms: the target is superseded, they
    // stand side by side.
    let fix2 = signed(correction(&t.claim, cid(&t), 6, 3), ADA);
    assert_eq!(reasons(&v, vec![t.clone(), fix.clone(), fix2]), [Some("superseded"), None, None]);
    // A correction by another actor, or about another subject, with the
    // target present: malformed, the target unaffected.
    let mut cross = correction(&t.claim, cid(&t), 5, 4);
    cross.actor = "bob".into();
    assert_eq!(reasons(&v, vec![t.clone(), signed(cross, BOB)]), [None, Some("malformed")]);
    let mut moved = correction(&t.claim, cid(&t), 5, 5);
    moved.subject = Subject::Change(h(0x44));
    assert_eq!(reasons(&v, vec![t.clone(), signed(moved, ADA)]), [None, Some("malformed")]);
    // Someone else's retraction, with the target present: malformed.
    let by_bob = signed(retract(cid(&t), "bob", 4), BOB);
    assert_eq!(reasons(&v, vec![t.clone(), by_bob]), [None, Some("malformed")]);
    // The owner may retract anyone's claim.
    let by_owner = signed(retract(cid(&t), "owner", 4), OWN);
    assert_eq!(reasons(&v, vec![t.clone(), by_owner]), [Some("retracted"), None]);
    // A correction whose target is absent counts and ends nothing.
    let lone = signed(correction(&t.claim, h(0x99), 5, 6), ADA);
    assert_eq!(reasons(&v, vec![lone]), [None]);
}

#[test]
fn expired_correction_still_ends_its_target() {
    let v = view(&base());
    let t = signed(confirm("ada", None, 1), ADA);
    let mut fix = correction(&t.claim, cid(&t), 4, 2);
    fix.body.insert(0, kv("expires_ms", Value::Int(100)));
    let got = reasons(&v, vec![t, signed(fix, ADA)]);
    assert_eq!(got, [Some("superseded"), Some("confirmation-expired")]);
    // Retraction before expiry: retracted.
    let t = signed(confirm("ada", Some(100), 3), ADA);
    let r = signed(retract(cid(&t), "ada", 4), ADA);
    assert_eq!(reasons(&v, vec![t, r]), [Some("retracted"), None]);
}

#[test]
fn purge_retractions() {
    let v = view(&base());
    let p = signed(purge(&[("notes", "n1", h(0x31))], 0x41), OWN);
    let by_ada = signed(retract(cid(&p), "ada", 4), ADA);
    assert_eq!(reasons(&v, vec![p.clone(), by_ada]), [None, Some("malformed")]);
    let by_owner = signed(retract(cid(&p), "owner", 4), OWN);
    assert_eq!(reasons(&v, vec![p.clone(), by_owner]), [Some("retracted"), None]);
    let mut not_owner = purge(&[("notes", "n1", h(0x31))], 0x42);
    not_owner.actor = "ada".into();
    assert_eq!(reasons(&v, vec![signed(not_owner, ADA)]), [Some("malformed")]);
}

#[test]
fn automation_confirmations() {
    let v = view(&base());
    let run = |c: Claim, first: Option<i64>, as_of: i64| {
        let sc = signed(c, AUTO);
        let mut snap = Snap::of(vec![sc.clone()]);
        if let Some(f) = first {
            snap.first_seen = vec![(cid(&sc), f)];
        }
        snap.reasons(&v, as_of)[0]
    };
    assert_eq!(run(confirm("automation", None, 1), Some(1_000), 1_500), Some("malformed"), "no expiry");
    assert_eq!(run(confirm("automation", Some(2_000), 1), None, 1_500), Some("malformed"), "no first event time");
    assert_eq!(run(confirm("automation", Some(2_000), 1), Some(0), 1_500), Some("malformed"), "first event time 0");
    assert_eq!(run(confirm("automation", Some(1_000 + 30 * DAY), 1), Some(1_000), 1_500), None, "30 days");
    assert_eq!(run(confirm("automation", Some(1_001 + 30 * DAY), 1), Some(1_000), 1_500), Some("malformed"), "30 days and 1 ms");
    assert_eq!(run(confirm("automation", Some(1_000), 1), Some(1_000), 900), Some("malformed"), "expires at the event");
    assert_eq!(run(confirm("automation", Some(1_001), 1), Some(1_000), 900), None, "1 ms after the event");
    assert_eq!(run(confirm("automation", Some(2_000), 1), Some(1_000), 1_999), None);
    assert_eq!(run(confirm("automation", Some(2_000), 1), Some(1_000), 2_000), Some("confirmation-expired"));
    // valid_ms is the signer's word: far ahead, it neither helps nor hurts.
    let mut future = confirm("automation", Some(2_000), 2);
    future.valid_ms = 10_000_000_000_000;
    assert_eq!(run(future, Some(1_000), 1_500), None);
    let mut long = confirm("automation", Some(10_000_000_000_000 + DAY), 3);
    long.valid_ms = 10_000_000_000_000;
    assert_eq!(run(long, Some(1_000), 1_500), Some("malformed"), "valid_ms does not move the window");
    // Only an automation confirm needs a first event time.
    assert_eq!(reasons(&v, vec![signed(audit("ada", 9), ADA)]), [None]);
    let audit_claim = signed(audit("ada", 9), ADA);
    assert_eq!(claim_status(&v, &Table::new(), &audit_claim, Some(0), NOW), None);
}

#[test]
fn automation_retractions() {
    let v = view(&base());
    let absent = signed(retract(h(0x99), "automation", 4), AUTO);
    assert_eq!(reasons(&v, vec![absent.clone()]), [None], "target absent: counts, ends nothing");
    // The same retraction once a claim of someone else with that id is
    // present would be malformed; ada's claim stays.
    let t = signed(audit("ada", 1), ADA);
    let r = signed(retract(cid(&t), "automation", 4), AUTO);
    assert_eq!(reasons(&v, vec![t, r]), [None, Some("malformed")]);
    let own = signed(confirm("automation", Some(2_000), 1), AUTO);
    let r = signed(retract(cid(&own), "automation", 4), AUTO);
    let mut snap = Snap::of(vec![own.clone(), r]);
    snap.first_seen = vec![(cid(&own), 1_000)];
    assert_eq!(snap.reasons(&v, 1_500), [Some("retracted"), None]);
}

#[test]
fn order_does_not_matter() {
    let v = view(&base());
    let t = signed(audit("ada", 1), ADA);
    let r = signed(retract(cid(&t), "ada", 4), ADA);
    let fix = signed(correction(&t.claim, cid(&t), 5, 2), ADA);
    let fwd = reasons(&v, vec![t.clone(), r.clone(), fix.clone()]);
    let mut back = reasons(&v, vec![fix, r, t]);
    back.reverse();
    assert_eq!(fwd, back);
}

#[test]
fn void_claims() {
    let v = view(&base());
    let id = "ab".repeat(32);
    for (name, code) in [("claim", 1), ("grant", 2), ("adopt", 3), ("revert", 4), ("seal", 5)] {
        let c = signed(void(&format!("{name}:{id}")), OWN);
        assert_eq!(reasons(&v, vec![c.clone()]), [None], "{name}");
        assert_eq!(void_object(&c.claim), Some((code, Hash([0xab; 32]))), "{name}");
    }
    let audit_void = signed(void(&format!("audit:{id}")), OWN);
    assert_eq!(reasons(&v, vec![audit_void.clone()]), [None]);
    assert_eq!(void_object(&audit_void.claim), None);
    for n in ["0", "1", "6"] {
        let c = signed(void(&format!("{n}:{id}")), OWN);
        assert_eq!(reasons(&v, vec![c.clone()]), [Some("malformed")], "{n}");
        assert_eq!(void_object(&c.claim), None);
    }
    let mut by_ada = void(&format!("claim:{id}"));
    by_ada.actor = "ada".into();
    assert_eq!(reasons(&v, vec![signed(by_ada, ADA)]), [Some("malformed")]);
    // Unsigned, in someone else's batch: unsigned.
    let u = bare(void(&format!("claim:{id}")));
    let b = claims_batch("ada", &[cid(&u)]);
    let mut snap = Snap::of(vec![u]);
    snap.seals = vec![verified(&batch_seal(ADA, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [Some("unsigned")]);
    // A key outside the anchor, actor owner.
    assert_eq!(reasons(&v, vec![signed(void(&format!("claim:{id}")), STRANGER)]), [Some("bad-signature")]);
    // An owner key added in the same step: the gate stamp does not count.
    let mut later = base();
    later.owners = vec![OWN, OWN2];
    later.owner_revoked = vec![];
    let c = signed(void(&format!("claim:{id}")), OWN2);
    let stamp = gate_verdict(&view(&base()), &Table::new(), &c, 1_000).expect("stamp");
    assert_eq!(stamp, GateStamp { counts: false, reason: Some("bad-signature"), event_ms: 1_000 });
    assert_eq!(claim_status(&view(&later), &Table::new(), &c, None, NOW), None);
}

// ---------------------------------------------------------------- gate stamps

#[test]
fn gate_stamps_freeze_the_first_five() {
    let gate = view(&base());
    let mut with_new = base();
    with_new.actors.push(("ada", ADA_NEW, false));
    let snap_view = view(&with_new);
    // 1. A key added in the same step is not in the gate view.
    let c = signed(confirm("ada", None, 1), ADA_NEW);
    let stamp = gate_verdict(&gate, &Table::new(), &c, 1_000).expect("stamp");
    assert_eq!(stamp, GateStamp { counts: false, reason: Some("bad-signature"), event_ms: 1_000 });
    assert_eq!(claim_status(&snap_view, &Table::new(), &c, None, NOW), None, "the snapshot view counts it");
    // 2. A stamp is a value of its own view: judging the same claim with a
    // later view gives another value, the first one is not touched.
    let again = gate_verdict(&snap_view, &Table::new(), &c, 2_000).expect("stamp");
    assert!(again.counts);
    assert_eq!(stamp.reason, Some("bad-signature"));
    // 3. A reverted session is not frozen.
    let r = signed(confirm("ada", None, 2), ADA);
    let mut t = Table::new();
    t.revert(session(3));
    let stamp = gate_verdict(&gate, &t, &r, 1_000).expect("stamp");
    assert!(stamp.counts);
    let rid = cid(&r);
    let reverted: BTreeSet<Hash> = [session(3)].into();
    assert_eq!(live_reason(&r.claim, &rid, &reverted, &[], NOW), Some(Reason::SessionReverted));
    assert_eq!(live_reason(&r.claim, &rid, &BTreeSet::new(), &[], NOW), None);
    // 4. Grading with the stamp's event time gives what a direct first-seen
    // time gives.
    let a = signed(confirm("automation", Some(1_000 + DAY), 3), AUTO);
    let stamp = gate_verdict(&gate, &Table::new(), &a, 1_000).expect("stamp");
    assert!(stamp.counts);
    assert_eq!(
        claim_status(&gate, &Table::new(), &a, Some(stamp.event_ms), 1_500),
        claim_status(&gate, &Table::new(), &a, Some(1_000), 1_500)
    );
    // 5. Automation windows against the event time.
    let at = |expires: i64| {
        gate_verdict(&gate, &Table::new(), &signed(confirm("automation", Some(expires), 4), AUTO), 1_000)
            .expect("stamp")
            .reason
    };
    assert_eq!(at(1_000 + 30 * DAY), None);
    assert_eq!(at(1_001 + 30 * DAY), Some("malformed"));
    assert_eq!(at(1_000), Some("malformed"));
    assert_eq!(at(1_001), None);
    let none = signed(confirm("automation", None, 5), AUTO);
    assert_eq!(gate_verdict(&gate, &Table::new(), &none, 1_000).expect("stamp").reason, Some("malformed"));
    assert!(gate_verdict(&gate, &Table::new(), &a, 0).is_err(), "event time below 1");
    assert!(gate_verdict(&gate, &Table::new(), &a, -1).is_err());
    // 6. An unsigned automation confirm counts only with its batch seal in
    // the same step.
    let u = bare(confirm("automation", Some(1_000 + DAY), 6));
    let b = claims_batch("automation", &[cid(&u)]);
    let x = verified(&batch_seal(AUTO, &b));
    let mut t = Table::new();
    t.claim(&u, h(1)).expect("id");
    t.batch(&b).expect("root");
    t.seal(&x);
    assert!(gate_verdict(&gate, &t, &u, 1_000).expect("stamp").counts);
    let mut t = Table::new();
    t.claim(&u, h(1)).expect("id");
    assert_eq!(gate_verdict(&gate, &t, &u, 1_000).expect("stamp").reason, Some("unsigned"));
    // Termination and expiry never enter a stamp.
    let old = signed(confirm("ada", Some(100), 7), ADA);
    let end = signed(retract(cid(&old), "ada", 4), ADA);
    let mut t = Table::new();
    t.claim(&old, h(1)).expect("id");
    t.claim(&end, h(2)).expect("id");
    assert!(gate_verdict(&gate, &t, &old, 1_000).expect("stamp").counts);
}

#[test]
fn ceilings_fail_closed() {
    assert!(within_ceiling("automation", "low"));
    assert!(!within_ceiling("automation", "high"));
    assert!(within_ceiling("maintainer", "low"));
    assert!(!within_ceiling("maintainer", "high"));
    assert!(within_ceiling("owner", "high"));
    assert!(!within_ceiling("owner", "critical"));
    assert!(!within_ceiling("owner", "medium"), "unknown severity");
    assert!(!within_ceiling("ada", "low"), "an _actors actor");
    assert!(!within_ceiling("release", "low"));
    assert!(!within_ceiling("nobody", "low"));
    // A low confirmation still counts in a snapshot; the ceiling is E8's.
    let v = view(&base());
    let c = signed(confirm("automation", Some(2_000), 1), AUTO);
    assert_eq!(claim_status(&v, &Table::new(), &c, Some(1_000), 1_500), None);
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
fn grant_signature_layer() {
    let v = view(&base());
    let msg = b"cretula/v1/grant-sig\0 test message".as_slice();
    let ok = |s: u8| sig_over(s, msg);
    let broken = |s: u8| sig_over(s, b"other");
    let g = |by: &str, sigs: &[Sig], second: bool| grant_sigs_verdict(&v, msg, by, sigs, second);
    assert_eq!(g("maintainer", &[], false), Some("grant-unsigned"));
    assert_eq!(g("maintainer", &[ok(MNT), broken(MNT2)], false), Some("grant-bad-signature"), "one good one bad");
    assert_eq!(g("maintainer", &[ok(MNT)], false), None);
    assert_eq!(g("maintainer", &[ok(MNT)], true), Some("grant-role"));
    assert_eq!(g("maintainer", &[ok(MNT), ok(MNT)], true), Some("grant-role"), "one key twice");
    assert_eq!(
        g("maintainer", &[ok(MNT), ok(MNT2)], true),
        Some("grant-role"),
        "two maintainers never pass a grant that needs a second signer"
    );
    assert_eq!(g("owner", &[ok(OWN), ok(OWN)], true), Some("grant-role"), "the owner key twice is not a second signer");
    assert_eq!(g("owner", &[ok(OWN), ok(OWN_OLD)], true), Some("grant-role"), "a second owner key is not a maintainer");
    assert_eq!(g("owner", &[ok(OWN)], false), None);
    assert_eq!(g("owner", &[ok(OWN)], true), Some("grant-role"));
    assert_eq!(g("owner", &[ok(OWN), ok(MNT)], true), None);
    assert_eq!(g("owner", &[ok(MNT)], false), Some("grant-role"), "a role key present is not enough");
    assert_eq!(g("maintainer", &[ok(MNT), ok(ADA)], false), None, "another role's good signature beside a full threshold");
    assert_eq!(g("maintainer", &[ok(MNT), ok(OWN)], true), Some("grant-role"));
    assert_eq!(g("maintainer", &[ok(AUTO)], false), Some("grant-role"), "automation");
    assert_eq!(g("maintainer", &[ok(ADA)], false), Some("grant-role"), "_actors key");
    assert_eq!(g("owner", &[ok(OWN_OLD)], false), Some("grant-role"), "revoked key");
    assert_eq!(g("owner", &[ok(OWN2)], false), Some("grant-role"), "key added in this step");
    assert_eq!(g("owner", &[broken(MNT)], false), Some("grant-bad-signature"), "math before role");
    assert_eq!(g("ada", &[ok(ADA)], false), Some("grant-role"));
    // Through the record and its signing message.
    let two_maint = grant("maintainer", &[MNT, MNT2]);
    assert_eq!(grant_verdict(&v, &two_maint, true, 1_000).expect("stamp").reason, Some("grant-role"));
    let rec = grant("owner", &[OWN, MNT]);
    assert_eq!(grant_verdict(&v, &rec, true, 1_000).expect("stamp"), GateStamp { counts: true, reason: None, event_ms: 1_000 });
    assert_eq!(grant_verdict(&v, &grant("owner", &[]), false, 1_000).expect("stamp").reason, Some("grant-unsigned"));
    let mut moved = rec.clone();
    moved.grant.scope = "other".into();
    assert_eq!(grant_verdict(&v, &moved, false, 1_000).expect("stamp").reason, Some("grant-bad-signature"));
    assert!(grant_verdict(&v, &rec, false, 0).is_err());
}

// ---------------------------------------------------------------- seals

#[test]
fn seal_time_is_at_least_one() {
    for (t, ok) in [(0, false), (-1, false), (1, true)] {
        let x = seal(ADA, Scope::Batch, h(7), "ada", t);
        x.verify_sig().expect("re-signed");
        let mut nonce = 0u8;
        let mut fresh = || -> cretula::Result<Nonce> {
            nonce += 1;
            Ok([nonce; 16])
        };
        if ok {
            assert_eq!(x.check(), Ok(()));
            x.to_record(&mut fresh).expect("record");
            assert!(x.verified().is_ok());
        } else {
            assert_eq!(x.check(), Err(SealFault::Malformed("time_ms is below 1")), "{t}");
            assert!(x.to_record(&mut fresh).is_err(), "{t}");
            assert_eq!(x.verified().map(|_| ()), Err(SealReject::Fault(SealFault::Malformed("time_ms is below 1"))));
        }
    }
}

#[test]
fn seal_stamps() {
    fn none(_: &Hash) -> Option<&'static Claim> {
        None
    }
    let v = view(&base());
    let stamp = |x: &Seal| seal_stamp(&v, x, None, none, 1_000).expect("stamp").reason;
    assert_eq!(stamp(&snapshot_seal(MNT, "maintainer", 1)), None);
    assert_eq!(stamp(&snapshot_seal(OWN, "owner", 1)), None);
    assert_eq!(stamp(&snapshot_seal(OWN_OLD, "owner", 1)), Some("key-revoked"));
    assert_eq!(stamp(&snapshot_seal(STRANGER, "maintainer", 1)), Some("bad-signature"));
    assert_eq!(stamp(&snapshot_seal(MNT, "maintainer", 0)), Some("malformed"));
    let mut broken = snapshot_seal(MNT, "maintainer", 1);
    broken.time_ms = 2;
    assert_eq!(stamp(&broken), Some("bad-signature"));
    assert_eq!(stamp(&snapshot_seal(ADA, "ada", 1)), Some("bad-scope"));
    let b = items_batch(&[("_claims", h(1), h(2))]);
    let c = carry_seal(OWN, &b);
    assert_eq!(seal_stamp(&v, &c, Some(&b), none, 1_000).expect("stamp").reason, None);
    assert_eq!(seal_stamp(&v, &c, None, none, 1_000).expect("stamp").reason, Some("bad-scope"));
    assert!(seal_stamp(&v, &c, Some(&b), none, 0).is_err());
}

// ---------------------------------------------------------------- PurgeHeld

const X: u8 = 0x31;
const Y: u8 = 0x32;
const Z: u8 = 0x33;

fn rec_state(t: &str, i: &str) -> TargetState {
    TargetState::Record {
        table: t.into(),
        id: i.into(),
    }
}

struct World {
    gate: TrustView,
}

impl World {
    fn new() -> World {
        World { gate: view(&base()) }
    }

    /// An open hold for `p`, stamped with the gate view at `event_ms`.
    fn hold(&self, p: &SignedClaim) -> OpenHold {
        OpenHold {
            purge: cid(p),
            targets: p.claim.purge_targets().expect("targets"),
            signer: p.sig.as_ref().map(|s| s.key().clone()),
            stamp: gate_verdict(&self.gate, &Table::new(), p, 1_000).expect("stamp"),
        }
    }

    fn retract_fact(&self, r: &SignedClaim, with: &[&SignedClaim]) -> RetractFact {
        let mut t = Table::new();
        for c in with {
            t.claim(c, h(1)).expect("id");
        }
        RetractFact {
            id: cid(r),
            target: r.claim.retract_target().expect("target"),
            actor: r.claim.actor.clone(),
            signer: r.sig.as_ref().map(|s| s.key().clone()),
            session: r.claim.session,
            stamp: Some(gate_verdict(&self.gate, &t, r, 1_000).expect("stamp")),
        }
    }
}

fn states(s: &[(u8, TargetState)]) -> impl Fn(&Hash) -> TargetState + use<> {
    let m: BTreeMap<Hash, TargetState> = s.iter().map(|(b, st)| (h(*b), st.clone())).collect();
    move |x| m.get(x).cloned().unwrap_or(TargetState::Absent)
}

/// [`purge_step`] with no closed holds.
fn run_step(
    open: &[OpenHold],
    arrived: &[OpenHold],
    retracts: &[RetractFact],
    reverted: &BTreeSet<Hash>,
    view: &TrustView,
    state_of: impl Fn(&Hash) -> TargetState,
) -> PurgeStep {
    purge_step(open, arrived, &BTreeSet::new(), retracts, reverted, view, state_of)
}
fn outcome<'a>(step: &'a PurgeStep, p: &OpenHold) -> &'a cretula::evidence::PurgeOutcome {
    step.outcomes.iter().find(|o| o.purge == p.purge).expect("outcome")
}

fn owner_purge(targets: &[(&str, &str, u8)], n: u8, by: u8) -> SignedClaim {
    let t: Vec<(&str, &str, Hash)> = targets.iter().map(|(a, b, c)| (*a, *b, h(*c))).collect();
    signed(purge(&t, n), by)
}

#[test]
fn release_keeps_the_union_hidden() {
    let w = World::new();
    let a = owner_purge(&[("notes", "x", X), ("notes", "y", Y)], 0x41, OWN);
    let b = owner_purge(&[("notes", "y", Y)], 0x42, OWN);
    let (ha, hb) = (w.hold(&a), w.hold(&b));
    let ra = w.retract_fact(&signed(retract(cid(&a), "owner", 4), OWN), &[&a]);
    // 1. A names X and Y, B names Y; only A is retracted. B waits for Y.
    let st = states(&[(X, rec_state("notes", "x"))]);
    let step = run_step(&[ha.clone(), hb.clone()], &[], slice::from_ref(&ra), &BTreeSet::new(), &w.gate, st);
    match &outcome(&step, &ha).action {
        PurgeAction::Release { by, targets } => {
            assert_eq!(*by, ra.id);
            assert_eq!(targets, &[(h(X), ReleaseEffect::Visible), (h(Y), ReleaseEffect::StillHeld)]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(step.hidden, [h(Y)].into());
    assert!(outcome(&step, &ha).closed);
    assert!(!outcome(&step, &hb).closed);
    // 2. X already masked: it stays masked.
    let st = states(&[(X, TargetState::Masked)]);
    let step = run_step(&[ha.clone(), hb.clone()], &[], &[ra], &BTreeSet::new(), &w.gate, st);
    match &outcome(&step, &ha).action {
        PurgeAction::Release { targets, .. } => {
            assert_eq!(targets, &[(h(X), ReleaseEffect::StayMasked), (h(Y), ReleaseEffect::StillHeld)]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn only_a_good_owner_retraction_releases() {
    let w = World::new();
    let p = owner_purge(&[("notes", "x", X)], 0x41, OWN);
    let hp = w.hold(&p);
    let st = || states(&[(X, rec_state("notes", "x"))]);
    let released = |rs: &[RetractFact], reverted: &BTreeSet<Hash>, v: &TrustView| {
        let step = run_step(slice::from_ref(&hp), &[], rs, reverted, v, st());
        matches!(outcome(&step, &hp).action, PurgeAction::Release { .. })
    };
    let none = BTreeSet::new();
    let good = w.retract_fact(&signed(retract(cid(&p), "owner", 4), OWN), &[&p]);
    assert!(released(slice::from_ref(&good), &none, &w.gate));
    // 3. Unsigned, badly signed, by someone else, without a stamp, with a
    // stamp that does not count: no release; the authorized hold masks.
    let unsigned = w.retract_fact(&bare(retract(cid(&p), "owner", 4)), &[&p]);
    let broken = w.retract_fact(&bad(retract(cid(&p), "owner", 4), OWN), &[&p]);
    let by_ada = w.retract_fact(&signed(retract(cid(&p), "ada", 4), ADA), &[&p]);
    let mut no_stamp = good.clone();
    no_stamp.stamp = None;
    let mut not_counting = good.clone();
    not_counting.stamp = Some(GateStamp { counts: false, reason: Some("bad-signature"), event_ms: 1_000 });
    for (name, r) in [("unsigned", &unsigned), ("broken", &broken), ("ada", &by_ada), ("no stamp", &no_stamp), ("not counting", &not_counting)] {
        let step = run_step(slice::from_ref(&hp), &[], slice::from_ref(r), &none, &w.gate, st());
        assert_eq!(outcome(&step, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]), "{name}");
    }
    // 4. A stamp that does not count, even with a carry J1 added (not an
    // input here): no release.
    assert!(!released(&[not_counting], &none, &w.gate));
    // 5. An old hold, then a good owner retraction: released.
    let mut forged = purge(&[("notes", "x", h(X))], 0x43);
    forged.actor = "ada".into();
    let forged = signed(forged, ADA);
    let hf = w.hold(&forged);
    assert!(!hf.stamp.counts);
    let step = run_step(slice::from_ref(&hf), &[], &[], &none, &w.gate, st());
    assert_eq!(outcome(&step, &hf).action, PurgeAction::Hold(HoldWhy::Unauthorized));
    let rf = w.retract_fact(&signed(retract(cid(&forged), "owner", 4), OWN), &[&forged]);
    let step = run_step(slice::from_ref(&hf), &[], &[rf], &none, &w.gate, st());
    assert!(matches!(outcome(&step, &hf).action, PurgeAction::Release { .. }));
    // 6. The purge claim deleted or masked: the hold entry still judges the
    // same (purge_step never reads the claim).
    let step = run_step(slice::from_ref(&hp), &[], &[by_ada], &none, &w.gate, st());
    assert_eq!(outcome(&step, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
    // 7. The retraction's session reverted: no release, the hold masks. The
    // revert removed in a later step: released, the masked target stays.
    let reverted: BTreeSet<Hash> = [session(4)].into();
    let step = run_step(slice::from_ref(&hp), &[], slice::from_ref(&good), &reverted, &w.gate, st());
    assert_eq!(outcome(&step, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
    assert!(outcome(&step, &hp).closed);
    let p2 = owner_purge(&[("notes", "x", X), ("notes", "z", Z)], 0x44, OWN);
    let hp2 = w.hold(&p2);
    let good2 = w.retract_fact(&signed(retract(cid(&p2), "owner", 4), OWN), &[&p2]);
    let step = run_step(slice::from_ref(&hp2), &[], slice::from_ref(&good2), &reverted, &w.gate, st());
    assert!(!outcome(&step, &hp2).closed, "z still waits");
    let st2 = states(&[(X, TargetState::Masked)]);
    let step = run_step(&step.open, &[], &[good2], &none, &w.gate, st2);
    match &outcome(&step, &hp2).action {
        PurgeAction::Release { targets, .. } => {
            assert_eq!(targets, &[(h(X), ReleaseEffect::StayMasked), (h(Z), ReleaseEffect::Dropped)]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn release_checks_the_signer_again() {
    // 9. Signed by owner key OWN2 that counted at first; OWN2 revoked by
    // the step it would run in: no release. A new retraction by OWN: release.
    let mut first = base();
    first.owners = vec![OWN, OWN2];
    first.owner_revoked = vec![];
    let w = World { gate: view(&first) };
    let mut later = base();
    later.owner_revoked = vec![OWN2];
    let later = view(&later);
    let p = owner_purge(&[("notes", "x", X)], 0x41, OWN);
    let hp = w.hold(&p);
    let r = w.retract_fact(&signed(retract(cid(&p), "owner", 4), OWN2), &[&p]);
    assert!(r.stamp.is_some_and(|s| s.counts));
    let st = || states(&[(X, rec_state("notes", "x"))]);
    let reverted: BTreeSet<Hash> = [session(4)].into();
    let step = run_step(slice::from_ref(&hp), &[], slice::from_ref(&r), &reverted, &w.gate, st());
    assert!(matches!(outcome(&step, &hp).action, PurgeAction::Mask(_)));
    let step = run_step(slice::from_ref(&hp), &[], slice::from_ref(&r), &BTreeSet::new(), &later, st());
    assert_eq!(outcome(&step, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
    let w2 = World { gate: later.clone() };
    let fresh = w2.retract_fact(&signed(retract(cid(&p), "owner", 5), OWN), &[&p]);
    let step = run_step(slice::from_ref(&hp), &[], &[r, fresh.clone()], &BTreeSet::new(), &later, st());
    match &outcome(&step, &hp).action {
        PurgeAction::Release { by, .. } => assert_eq!(*by, fresh.id),
        other => panic!("{other:?}"),
    }
}

#[test]
fn release_before_any_mask() {
    let w = World::new();
    let p = owner_purge(&[("notes", "x", X)], 0x41, OWN);
    let hp = w.hold(&p);
    let st = || states(&[(X, rec_state("notes", "x"))]);
    // 10. The retraction came first (its stamp judged without the target);
    // the purge arrives: released, nothing masked.
    let early = w.retract_fact(&signed(retract(cid(&p), "owner", 4), OWN), &[]);
    let step = run_step(&[], slice::from_ref(&hp), &[early], &BTreeSet::new(), &w.gate, st());
    assert!(matches!(&outcome(&step, &hp).action, PurgeAction::Release { targets, .. } if targets == &[(h(X), ReleaseEffect::Visible)]));
    assert!(step.open.is_empty() && step.hidden.is_empty());
    // 11. Same step.
    let same = w.retract_fact(&signed(retract(cid(&p), "owner", 4), OWN), &[&p]);
    let step = run_step(&[], slice::from_ref(&hp), slice::from_ref(&same), &BTreeSet::new(), &w.gate, st());
    assert!(matches!(outcome(&step, &hp).action, PurgeAction::Release { .. }));
    // 8. Released; then the retraction's session is reverted and the same
    // purge is passed again: with the closed set J1 keeps, nothing reopens
    // and nothing is masked.
    let closed: BTreeSet<Hash> = [hp.purge].into();
    let reverted: BTreeSet<Hash> = [session(4)].into();
    let again = purge_step(&[], slice::from_ref(&hp), &closed, slice::from_ref(&same), &reverted, &w.gate, st());
    assert!(again.outcomes.is_empty() && again.open.is_empty() && again.hidden.is_empty());
    // An open hold whose id J1 also put in `closed` is a J1 error: it is
    // still judged (fail closed) and reported, never dropped quietly.
    let again = purge_step(slice::from_ref(&hp), slice::from_ref(&hp), &closed, &[], &reverted, &w.gate, st());
    assert_eq!(again.conflicts, closed, "open and closed at once");
    assert_eq!(outcome(&again, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
    // The same input without the closed set masks: the set is what keeps a
    // release one-time.
    let reopened = purge_step(&[], slice::from_ref(&hp), &BTreeSet::new(), slice::from_ref(&same), &reverted, &w.gate, st());
    assert_eq!(outcome(&reopened, &hp).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
    // 15. A retraction of a purge whose hold closed after masking: nothing.
    let after = purge_step(&[], &[], &closed, &[same], &BTreeSet::new(), &w.gate, st());
    assert!(after.outcomes.is_empty() && after.hidden.is_empty());
}

#[test]
fn masking_waits_for_every_target() {
    let w = World::new();
    let none = BTreeSet::new();
    // 12. Three targets, two present: two masked, one waiting, still open.
    let p = owner_purge(&[("notes", "x", X), ("notes", "y", Y), ("notes", "z", Z)], 0x41, OWN);
    let hp = w.hold(&p);
    let two = states(&[(X, rec_state("notes", "x")), (Y, rec_state("notes", "y"))]);
    let step = run_step(&[], slice::from_ref(&hp), &[], &none, &w.gate, two);
    assert_eq!(
        outcome(&step, &hp).action,
        PurgeAction::Mask(vec![(h(X), TargetEffect::Mask), (h(Y), TargetEffect::Mask), (h(Z), TargetEffect::Waiting)])
    );
    assert!(!outcome(&step, &hp).closed);
    assert_eq!(step.hidden, [h(X), h(Y), h(Z)].into());
    // 16. The same step again with the masks applied: nothing new.
    let after = states(&[(X, TargetState::Masked), (Y, TargetState::Masked)]);
    let again = run_step(&step.open, &[], &[], &none, &w.gate, after);
    assert_eq!(
        outcome(&again, &hp).action,
        PurgeAction::Mask(vec![(h(X), TargetEffect::AlreadyMasked), (h(Y), TargetEffect::AlreadyMasked), (h(Z), TargetEffect::Waiting)])
    );
    assert_eq!(again.open, step.open);
    // The third arrives: masked, closed.
    let all = states(&[(X, TargetState::Masked), (Y, TargetState::Masked), (Z, rec_state("notes", "z"))]);
    let done = run_step(&again.open, &[], &[], &none, &w.gate, all);
    assert!(outcome(&done, &hp).closed);
    assert!(done.open.is_empty() && done.hidden.is_empty());
    // 13. Authorized, then the owner key revoked; a late version: held.
    let mut first = base();
    first.owners = vec![OWN, OWN2];
    first.owner_revoked = vec![];
    let w2 = World { gate: view(&first) };
    let q = owner_purge(&[("notes", "x", X)], 0x45, OWN2);
    let hq = w2.hold(&q);
    assert!(hq.stamp.counts);
    let mut later = base();
    later.owner_revoked = vec![OWN2];
    let step = run_step(slice::from_ref(&hq), &[], &[], &none, &view(&later), states(&[(X, rec_state("notes", "x"))]));
    assert_eq!(outcome(&step, &hq).action, PurgeAction::Hold(HoldWhy::SignerRevoked));
    assert_eq!(step.hidden, [h(X)].into());
    // 14. Wrong key, wrong kind: target-mismatch, not masked, open.
    let r = owner_purge(&[("notes", "x", X), ("notes", "y", Y)], 0x46, OWN);
    let hr = w.hold(&r);
    let odd = states(&[(X, rec_state("notes", "other")), (Y, TargetState::Other)]);
    let step = run_step(&[], slice::from_ref(&hr), &[], &none, &w.gate, odd);
    assert_eq!(
        outcome(&step, &hr).action,
        PurgeAction::Mask(vec![(h(X), TargetEffect::TargetMismatch), (h(Y), TargetEffect::TargetMismatch)])
    );
    assert!(!outcome(&step, &hr).closed);
    let other_table = states(&[(X, rec_state("other", "x")), (Y, rec_state("notes", "y"))]);
    let step = run_step(&[], slice::from_ref(&hr), &[], &none, &w.gate, other_table);
    assert_eq!(
        outcome(&step, &hr).action,
        PurgeAction::Mask(vec![(h(X), TargetEffect::TargetMismatch), (h(Y), TargetEffect::Mask)])
    );
}

/// a recognizable purge is held whoever signed it and
/// whatever else is wrong with it; it never masks; an owner retraction
/// releases it.
#[test]
fn every_recognizable_purge_is_held() {
    let w = World::new();
    let none = BTreeSet::new();
    let st = || states(&[(X, rec_state("notes", "x"))]);
    let by_ada = owner_purge(&[("notes", "x", X)], 0x41, ADA);
    let mut actor_ada = purge(&[("notes", "x", h(X))], 0x42);
    actor_ada.actor = "ada".into();
    let actor_ada = signed(actor_ada, ADA);
    let mut extra = purge(&[("notes", "x", h(X))], 0x43);
    extra.body.push(kv("zzz", Value::Int(1)));
    let extra = signed(extra, OWN);
    assert!(extra.claim.malformed().is_some() && extra.claim.purge_targets().is_some());
    for p in [&by_ada, &actor_ada, &extra] {
        let hp = w.hold(p);
        assert!(!hp.stamp.counts);
        let step = run_step(&[], slice::from_ref(&hp), &[], &none, &w.gate, st());
        assert_eq!(outcome(&step, &hp).action, PurgeAction::Hold(HoldWhy::Unauthorized));
        assert_eq!(step.hidden, [h(X)].into());
        assert!(!outcome(&step, &hp).closed);
        let r = w.retract_fact(&signed(retract(cid(p), "owner", 4), OWN), &[p]);
        let step = run_step(&step.open, &[], &[r], &none, &w.gate, st());
        assert!(matches!(outcome(&step, &hp).action, PurgeAction::Release { .. }));
        assert!(step.hidden.is_empty());
    }
}

#[test]
fn snapshot_status_and_hold_side_by_side() {
    // 17. After a release, the retraction's session is reverted: in a
    // snapshot the purge counts again, while the hold stays closed.
    let w = World::new();
    let p = owner_purge(&[("notes", "x", X)], 0x41, OWN);
    let r = signed(retract(cid(&p), "owner", 4), OWN);
    let hp = w.hold(&p);
    let rf = w.retract_fact(&r, &[&p]);
    let step = run_step(slice::from_ref(&hp), &[], &[rf], &BTreeSet::new(), &w.gate, states(&[]));
    assert!(outcome(&step, &hp).closed);
    let closed: BTreeSet<Hash> = [hp.purge].into();
    let mut snap = Snap::of(vec![p, r]);
    snap.reverts = vec![session(4)];
    assert_eq!(snap.reasons(&w.gate, NOW), [None, Some("session-reverted")]);
    let arrived: Vec<OpenHold> = [hp].into_iter().filter(|x| !closed.contains(&x.purge)).collect();
    let again = run_step(&[], &arrived, &[], &[session(4)].into(), &w.gate, states(&[]));
    assert!(again.outcomes.is_empty() && again.hidden.is_empty());
}

// ---------------------------------------------------------------- facts for the rule evaluator

#[test]
fn facts_carry_counts() {
    let v = view(&base());
    let a = signed(audit("ada", 1), ADA);
    let u = bare(audit("ada", 2));
    let b = claims_batch("bob", &[cid(&u)]);
    let mut snap = Snap::of(vec![a.clone(), u.clone()]);
    snap.batches = vec![b.clone()];
    let t = snap.table();
    let j = Judge::new(&v, &t);
    let fa = j.fact(&cid(&a), NOW).expect("fact");
    assert!(fa.counts && fa.readable && fa.kind.as_deref() == Some("audit") && fa.batches.is_empty());
    let fu = j.fact(&cid(&u), NOW).expect("fact");
    assert!(!fu.counts);
    assert_eq!(fu.batches, [b.root().expect("root")]);
    assert!(j.fact(&h(9), NOW).is_none());
}

#[test]
fn each_claim_signature_is_verified_once() {
    let v = view(&base());
    let t0 = signed(audit("ada", 0), ADA);
    let mut claims = vec![t0.clone()];
    for i in 1..200 {
        claims.push(signed(correction(&t0.claim, cid(&t0), 4, i), ADA));
    }
    let snap = Snap::of(claims);
    let t = snap.table();
    let j = Judge::new(&v, &t);
    for c in &snap.claims {
        let _ = j.status(&cid(c), NOW);
    }
    assert_eq!(j.verifications(), 200);
}

// ---------------------------------------------------------------- carry, caches, stamps, one-time release

const ADA_OLD2: u8 = 21;

fn stamp_reason(v: &TrustView, c: &SignedClaim, t: &Table<'_>) -> Option<Reason> {
    gate_verdict(v, t, c, 1_000).expect("stamp").reason.and_then(Reason::of_code)
}

/// `carry_targets` for one claim, the way J1 calls it: with the reason of
/// the claim's gate stamp.
fn carry_claim(v: &TrustView, c: &SignedClaim, reason: Option<Reason>) -> Vec<(u8, Hash)> {
    let id = cid(c);
    let b = items_batch(&[("_claims", id, rec(&id))]);
    let x = verified(&carry_seal(OWN, &b));
    let hex = id.to_hex();
    carry_targets(v, &x, &b, |t: &str, i: &str| {
        (t == "_claims" && i == hex).then_some(CarryObject::Claim {
            claim: c,
            record_hash: rec(&id),
            standing: standing_of(reason),
        })
    })
}

/// What J1 derives from a stamp's reason (unknown codes never reach here).
fn standing_of(reason: Option<Reason>) -> CarryStanding {
    match reason {
        None => CarryStanding::Counted,
        Some(Reason::KeyRevoked) => CarryStanding::KeyRevoked,
        Some(_) => CarryStanding::NotCarried,
    }
}

fn carry_grant_at(v: &TrustView, g: &SignedGrant, standing: CarryStanding, stored: Hash) -> Vec<(u8, Hash)> {
    let id = g.id().expect("id");
    let b = items_batch(&[("_grants", id, h(0x5a))]);
    let x = verified(&carry_seal(OWN, &b));
    let hex = id.to_hex();
    carry_targets(v, &x, &b, |t: &str, i: &str| {
        (t == "_grants" && i == hex).then_some(CarryObject::Grant {
            grant: g,
            record_hash: stored,
            standing,
        })
    })
}

fn carry_grant(v: &TrustView, g: &SignedGrant, standing: CarryStanding) -> Vec<(u8, Hash)> {
    carry_grant_at(v, g, standing, h(0x5a))
}

/// A grant's standing from its stamp in `v` with E8's bit.
fn grant_standing(v: &TrustView, g: &SignedGrant, need_second: bool) -> CarryStanding {
    CarryStanding::of_stamp(&grant_verdict(v, g, need_second, 1_000).expect("stamp"))
}

#[test]
fn carry_takes_only_a_revoked_key() {
    let v = view(&base());
    let old = signed(audit("ada", 1), ADA_OLD);
    let r = stamp_reason(&v, &old, &Table::new());
    assert_eq!(r, Some(Reason::KeyRevoked));
    assert_eq!(carry_claim(&v, &old, r), [(1, cid(&old))]);
    assert_eq!(carry_claim(&v, &old, None), [(1, cid(&old))], "a stamp that counts");
    for other in [Reason::Malformed, Reason::UnknownActor, Reason::BadSignature, Reason::Unsigned] {
        assert!(carry_claim(&v, &old, Some(other)).is_empty(), "{other:?}");
    }
    // A1: automation, current key, 365 days.
    let a1 = signed(confirm("automation", Some(1_000 + 365 * DAY), 1), AUTO);
    let r = stamp_reason(&v, &a1, &Table::new());
    assert_eq!(r, Some(Reason::Malformed));
    assert!(carry_claim(&v, &a1, r).is_empty());
    // A2: ada's revoked key retracts bob's claim, which is present.
    let bobs = signed(audit("bob", 2), BOB);
    let a2 = signed(retract(cid(&bobs), "ada", 4), ADA_OLD);
    let mut t = Table::new();
    t.claim(&bobs, rec(&cid(&bobs))).expect("id");
    let r = stamp_reason(&v, &a2, &t);
    assert_eq!(r, Some(Reason::Malformed));
    assert!(carry_claim(&v, &a2, r).is_empty());
    // The same in a snapshot with a carry seal naming it.
    let b = items_batch(&[("_claims", cid(&a2), rec(&cid(&a2)))]);
    let mut snap = Snap::of(vec![bobs.clone(), a2.clone()]);
    snap.seals = vec![verified(&carry_seal(OWN, &b))];
    snap.batches = vec![b];
    let t2 = snap.table();
    let j = Judge::new(&v, &t2);
    assert!(j.carried().is_empty());
    assert_eq!(j.status(&cid(&a2), NOW), Some(Reason::Malformed));
    assert_eq!(j.status(&cid(&bobs), NOW), None);
    // A3: the owner alone where a second signer is needed.
    let g = grant("owner", &[OWN]);
    assert_eq!(grant_verdict(&v, &g, true, 1_000).expect("stamp").reason, Some("grant-role"));
    assert!(carry_grant(&v, &g, grant_standing(&v, &g, true)).is_empty());
    assert_eq!(carry_grant(&v, &g, grant_standing(&v, &g, false)), [(2, g.id().expect("id"))]);
    // An owner key revoked since, with a maintainer: it counted when it
    // arrived (stamp Counted), so a carry stands in for the revoked key.
    let g2 = grant("owner", &[OWN_OLD, MNT]);
    assert_eq!(grant_verdict(&v, &g2, true, 1_000).expect("stamp").reason, Some("grant-role"));
    assert_eq!(carry_grant(&v, &g2, CarryStanding::Counted), [(2, g2.id().expect("id"))]);
    assert!(carry_grant(&v, &g2, CarryStanding::NotCarried).is_empty());
    let g4 = grant("maintainer", &[MNT, MNT2]);
    assert!(carry_grant(&v, &g4, grant_standing(&v, &g4, true)).is_empty(), "two maintainers where a second is needed");
    // A grant has no key-revoked reason of its own: only Counted carries.
    assert!(carry_grant(&v, &g, CarryStanding::KeyRevoked).is_empty());
}

#[test]
fn carry_checks_every_grant_signature() {
    let v = view(&base());
    let mut g = grant("owner", &[OWN_OLD]);
    assert_eq!(carry_grant(&v, &g, CarryStanding::Counted).len(), 1);
    let msg = cretula::evidence::grant_signing_message(&g.id().expect("id"));
    assert!(sig_over(MNT, b"another message").verify(&msg).is_err());
    g.sigs.push(sig_over(MNT, b"another message").blob());
    g.sigs.sort();
    assert!(carry_grant(&v, &g, CarryStanding::Counted).is_empty());
}

#[test]
fn carry_standing_fails_closed() {
    let s = |counts, reason| CarryStanding::of_stamp(&GateStamp { counts, reason, event_ms: 1_000 });
    assert_eq!(s(true, None), CarryStanding::Counted);
    assert_eq!(s(false, Some("key-revoked")), CarryStanding::KeyRevoked);
    assert_eq!(s(false, Some("malformed")), CarryStanding::NotCarried);
    assert_eq!(s(false, Some("no-such-code")), CarryStanding::NotCarried, "an unknown code is never a count");
    assert_eq!(s(false, None), CarryStanding::NotCarried, "a stamp that did not count, with no reason");
    assert_eq!(s(true, Some("key-revoked")), CarryStanding::NotCarried, "an inconsistent stamp");
}

#[test]
fn carry_of_a_grant_checks_the_record_hash() {
    let v = view(&base());
    let g = grant("owner", &[OWN]);
    assert_eq!(carry_grant_at(&v, &g, CarryStanding::Counted, h(0x5a)).len(), 1);
    assert!(carry_grant_at(&v, &g, CarryStanding::Counted, h(0x5b)).is_empty(), "another stored version");
}

#[test]
fn a_batch_never_covers_a_version_with_a_bad_signature() {
    let v = view(&base());
    let forged = bad(audit("ada", 7), ADA);
    let b = claims_batch("ada", &[cid(&forged)]);
    let mut snap = Snap::of(vec![forged]);
    snap.seals = vec![verified(&batch_seal(ADA, &b))];
    snap.batches = vec![b];
    assert_eq!(snap.reasons(&v, NOW), [Some("bad-signature")]);
}

#[test]
fn carry_needs_a_key_the_actor_ever_held() {
    let gate = view(&base());
    let old = signed(audit("ada", 1), ADA_OLD);
    let r = stamp_reason(&gate, &old, &Table::new());
    assert_eq!(r, Some(Reason::KeyRevoked));
    assert_eq!(carry_claim(&gate, &old, r).len(), 1);
    // By the carry's step the key left `_actors` altogether.
    let mut gone = base();
    gone.actors.retain(|(_, k, _)| *k != ADA_OLD);
    assert!(carry_claim(&view(&gone), &old, r).is_empty());
}

#[test]
fn caches_are_keyed_by_version() {
    let mut b = base();
    b.actors.push(("ada", ADA_OLD2, true));
    let v = view(&b);
    // Same claim id, another signature: the cached verdict is not reused.
    let good = signed(audit("ada", 1), ADA);
    let forged = bad(audit("ada", 1), ADA);
    assert_eq!(cid(&good), cid(&forged));
    let mut t = Table::new();
    t.claim(&good, rec(&cid(&good))).expect("id");
    let j = Judge::new(&v, &t);
    assert_eq!(j.status(&cid(&good), NOW), None);
    assert_eq!(j.reason_of(&forged, None, NOW), Some(Reason::BadSignature));
    assert_eq!(j.frozen_reason(&forged, None), Some(Reason::BadSignature));
    assert_eq!(j.gate_stamp(&forged, 1_000).expect("stamp").reason, Some("bad-signature"));
    // A carry names one version by its record hash; another version of the
    // same claim is not carried.
    let v1 = signed(audit("ada", 2), ADA_OLD);
    let v2 = signed(audit("ada", 2), ADA_OLD2);
    let id = cid(&v1);
    assert_eq!(id, cid(&v2));
    let cb = items_batch(&[("_claims", id, rec(&id))]);
    let x = verified(&carry_seal(OWN, &cb));
    let mut t = Table::new();
    t.claim(&v1, rec(&id)).expect("id");
    t.batch(&cb).expect("root");
    t.seal(&x);
    let j = Judge::new(&v, &t);
    assert_eq!(j.status(&id, NOW), None);
    assert_eq!(j.reason_of(&v2, None, NOW), Some(Reason::KeyRevoked));
}

#[test]
fn a_carry_never_enters_a_stamp() {
    let v = view(&base());
    let old = signed(audit("ada", 1), ADA_OLD);
    let id = cid(&old);
    let cb = items_batch(&[("_claims", id, rec(&id))]);
    let x = verified(&carry_seal(OWN, &cb));
    let mut t = Table::new();
    t.claim(&old, rec(&id)).expect("id");
    t.batch(&cb).expect("root");
    t.seal(&x);
    assert_eq!(
        gate_verdict(&v, &t, &old, 1_000).expect("stamp"),
        GateStamp {
            counts: false,
            reason: Some("key-revoked"),
            event_ms: 1_000
        }
    );
    assert_eq!(claim_status(&v, &t, &old, None, NOW), None, "the snapshot counts the carry");
    let r = stamp_reason(&v, &old, &t);
    assert_eq!(carry_claim(&v, &old, r), [(1, id)], "J1 fills the carry field from the stamp's reason");
}

#[test]
fn an_open_entry_is_judged_once() {
    let w = World::new();
    let p = owner_purge(&[("notes", "x", X)], 0x41, OWN);
    let mut first = w.hold(&p);
    first.stamp = GateStamp {
        counts: false,
        reason: Some("bad-signature"),
        event_ms: 1_000,
    };
    let again = w.hold(&p);
    assert!(again.stamp.counts);
    let st = || states(&[(X, rec_state("notes", "x"))]);
    let s = run_step(slice::from_ref(&first), slice::from_ref(&again), &[], &BTreeSet::new(), &w.gate, st());
    assert_eq!(outcome(&s, &first).action, PurgeAction::Hold(HoldWhy::Unauthorized));
    assert_eq!(s.open, vec![first.clone()]);
    // A counting stamp and an owner key release nothing when the actor is
    // not the owner.
    let mut liar = w.retract_fact(&signed(retract(cid(&p), "owner", 4), OWN), &[&p]);
    liar.actor = "ada".into();
    let s = run_step(slice::from_ref(&again), &[], &[liar], &BTreeSet::new(), &w.gate, st());
    assert_eq!(outcome(&s, &again).action, PurgeAction::Mask(vec![(h(X), TargetEffect::Mask)]));
}

// ---------------------------------------------------------------- RSA-4096 grants

// Two RSA-4096 keys made once for this test with `ssh-keygen -t rsa -b 4096`;
// they signed the genesis anchor below and the grant messages of
// [`grant`] (`ssh-keygen -Y sign -n cretula`), and their private halves
// were deleted right after. Test only.
const RSA_OWNER_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDJQkmIh4Gw+mfsPjyXIlr2xYSB4486mV5I+Fc3osZj14HIpRFrvsQgL9P52NJ9HD6vMdLDchDyKfnbjxP1Zl03UadgNo6g4XSEa9+BkXxKc94gznId/bYo8nuq2QlbILXnjSqmerxBJSttEsHrxS93Hp3F+y26B9VKGRTet6Bzdzu/9t8PGrR23TZNCcFY27/B+PKMgGT/mrA7doKN/CRI9gk9qkXOthqQNqAaPe0cK83DS1osYpGINgf7X/DVUh3CG02eDUv9cyF6XpiQNJWnXNRJCweiw2LYsI53SM14beyHW/qyIIzLo77uFG6BrJv2AQYk986ja7s2CsVu3bDrwwVO/e9aIkY+zmS/7194PXHmckOCY3UDAvACHFH0rRpGNPH8mdHeEfdRAEseQb27xpIAWVMfZ9fkB1XkxaeJ1mIUN4NfRyQjwgv4DeZyc+EiIwM4pPmx3piVvhE58MTqoZvPGGORU5UV0KLVt8kqIGV4SkvbghfIfMfXU8RVWnkFRGgkWsbhh3JwwHyuKDIG0BSh2kZWJ5FdGPh4Cgut3yIE+J5zuht+eUJMRZySPqh57DLVAgcrJjkiaDKSGZRGQk4oUGBwnUOqxEOJ5WpdoeHc+M6Zf86LxaWtpOIfdxst4XiAO7x02ldEVzfTDzOWdGKxPkH4ZjzCrshEbtXYiQ== t3-owner";
const RSA_MAINT_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDD+6CeSd/XTKVfLBysHYVsFx+ygs9EZgoC56nGSMWkvm92EllLKQAEEHgwXopomwD2pOU8rIRoX1z827tDFV7de8p3sycuVKO/so0xaCBQAu9v/VWPs0bFScG4zKEbtR/7TZ20VqLWWTQa77DHvmbHwhel7fkma39saARmB/7VkyV5X/pgrSnbM/h/a7BKyenOeCokZEnK59E/OhrApCGJwZUmV4PPkBcFJRlIzh0uUGk2ZMmEwO/v0+5IxjyJx4FYAXWqqmj4RmTC3JSOzcX/iJCDwFcVVx0J6g6f7jfExTPHfa9qjZEiBRuBAcOZF83eqYRcmMA8CBNiyrO1dKXsuQrVp7XQkxuQSGDxsD7hqFPdVmUL6/U5oHfjJN/bnjZ50370AHA1sj+n7oVyJE25dvLtKmpGk8zVkVqtzE4G+8MIu9FlUKfWnl8KgwNOe2glNkl/S5M/iZvso8wUSyivqb2LKGyoC1x8B2dKQREfL4HxsoIAW7sr3klTG7NgN3R6AA/w5GLWdFengMOJvkjX1FDusDMHrda4WfS2ywuJrR0CS8/2a7YGmBx80q9KiVZkzKgY2oaleIDVm0HW4WPZ4c/Q7lspuvSkaWPU5Da5s3qhviAirthRMuA6fRVH/1XAz8DsYxlQpSKpkaRTAOZ3pkW2Lue6hG8t/z11p1WOsQ== t3-maint";
const RSA_ANCHOR_BY_OWNER: &str = r"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAhcAAAAHc3NoLXJzYQAAAAMBAAEAAAIBAMlCSYiHgbD6Z+w+PJciWv
bFhIHjjzqZXkj4VzeixmPXgcilEWu+xCAv0/nY0n0cPq8x0sNyEPIp+duPE/VmXTdRp2A2
jqDhdIRr34GRfEpz3iDOch39tijye6rZCVsgteeNKqZ6vEElK20SwevFL3cencX7LboH1U
oZFN63oHN3O7/23w8atHbdNk0JwVjbv8H48oyAZP+asDt2go38JEj2CT2qRc62GpA2oBo9
7RwrzcNLWixikYg2B/tf8NVSHcIbTZ4NS/1zIXpemJA0ladc1EkLB6LDYtiwjndIzXht7I
db+rIgjMujvu4UboGsm/YBBiT3zqNruzYKxW7dsOvDBU7971oiRj7OZL/vX3g9ceZyQ4Jj
dQMC8AIcUfStGkY08fyZ0d4R91EASx5BvbvGkgBZUx9n1+QHVeTFp4nWYhQ3g19HJCPCC/
gN5nJz4SIjAzik+bHemJW+ETnwxOqhm88YY5FTlRXQotW3ySogZXhKS9uCF8h8x9dTxFVa
eQVEaCRaxuGHcnDAfK4oMgbQFKHaRlYnkV0Y+HgKC63fIgT4nnO6G355QkxFnJI+qHnsMt
UCBysmOSJoMpIZlEZCTihQYHCdQ6rEQ4nlal2h4dz4zpl/zovFpa2k4h93Gy3heIA7vHTa
V0RXN9MPM5Z0YrE+QfhmPMKuyERu1diJAAAAB2NyZXR1bGEAAAAAAAAABnNoYTUxMgAAAh
QAAAAMcnNhLXNoYTItNTEyAAACALMEcUZn31cZM/bGUKK0WWbxpOPGKyyiOJiQCqxrItyT
+yIwNAn3u9rbqovsEJkRT1/2TZvAfwIJu9aZoUmje4wLOhy6LH619c4Mt/HdVJ1FgvhSxZ
2r3tX4IXfY5nBN9ZVVy0hcX3jIFelaqUx7PPsxKy2NuBGy3G17vXIFPIgEy7PSh032oOvL
taBBCBfluF8vSKGPUFrn9IhPruk5dviwI/856J2C6NUbr94Ka+zdKpLvXUWVmsoiq+FYcs
OB/XWvABgJqsUU2ojycie+LG7941BSHG5PbL6GnIYllS6eHszHUkv/WVZT1mLbFZ7sMyZJ
vn3wzQ5GAjs6ppU3MgJmoKHW6iaKg7WW25co1RIxl7SDPZOQvC6DvI/yn2GWM/6GdyqQA8
w/jopg0rWt4IskzIjIKLrl20OH+81QZC13xiyq/jMWfIjsVYBkbna+IjrEm1HLqbBzlcbA
WCs50cG6gkfzY4Yi0uy0vYhEl8ifqxlLhLvQNCSyupSP7tztOfGWIWn9mBTmtYycgLeGq7
QwFGvelt9Qof3EEXa4dHaiIF3t57GMEGt3xTzZ1sz7kazOUpNgXEofyKScw/eEFjLk6fMg
dyx4HHd8yIpFmy/sj8DDn00JObIQP7PX5uHhgO7stIYyIYyfJYvymuaZL95bt52HOLnbCJ
2rVukFcz8K
-----END SSH SIGNATURE-----
";
const RSA_OWNER_GRANT_BY_OWNER: &str = r"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAhcAAAAHc3NoLXJzYQAAAAMBAAEAAAIBAMlCSYiHgbD6Z+w+PJciWv
bFhIHjjzqZXkj4VzeixmPXgcilEWu+xCAv0/nY0n0cPq8x0sNyEPIp+duPE/VmXTdRp2A2
jqDhdIRr34GRfEpz3iDOch39tijye6rZCVsgteeNKqZ6vEElK20SwevFL3cencX7LboH1U
oZFN63oHN3O7/23w8atHbdNk0JwVjbv8H48oyAZP+asDt2go38JEj2CT2qRc62GpA2oBo9
7RwrzcNLWixikYg2B/tf8NVSHcIbTZ4NS/1zIXpemJA0ladc1EkLB6LDYtiwjndIzXht7I
db+rIgjMujvu4UboGsm/YBBiT3zqNruzYKxW7dsOvDBU7971oiRj7OZL/vX3g9ceZyQ4Jj
dQMC8AIcUfStGkY08fyZ0d4R91EASx5BvbvGkgBZUx9n1+QHVeTFp4nWYhQ3g19HJCPCC/
gN5nJz4SIjAzik+bHemJW+ETnwxOqhm88YY5FTlRXQotW3ySogZXhKS9uCF8h8x9dTxFVa
eQVEaCRaxuGHcnDAfK4oMgbQFKHaRlYnkV0Y+HgKC63fIgT4nnO6G355QkxFnJI+qHnsMt
UCBysmOSJoMpIZlEZCTihQYHCdQ6rEQ4nlal2h4dz4zpl/zovFpa2k4h93Gy3heIA7vHTa
V0RXN9MPM5Z0YrE+QfhmPMKuyERu1diJAAAAB2NyZXR1bGEAAAAAAAAABnNoYTUxMgAAAh
QAAAAMcnNhLXNoYTItNTEyAAACAH7eoGcYXla5w0Yd9hEZqWKzWcPlyPBzRlFMBeDGmebV
M+Wvn/JpwqXSzKoKtkw2bjMkP9j6q5vwff6+XGQD3PrtrfjaMQmUkPDMVhLXvYS1w1tc+v
xMOxBrZCLoRHIeRCLHTYLzs6j1gpQdtOSy/Qu+LPTP3FxW1B/0gthkCQK43SYUsOq1WPzr
HbP+C6cP/nI5RwdAh6kPZl4Tlzmo4KqjNDSlYSRI8wM2oxEj02pFqITIL9n/QeBWT/zwYy
0DTlfU5n9CuUAorhLedRNYhA42aGs6moK7rjr75CJ2r5ybI61g+YRSCUSO3aUcz+I3/MGv
sNsoHP0MGiF3HwG3P4nMfxPh3IywmvAijBcgNt0RI7SpmM9jg7ZJWtZLwsPUNTd+2oEjNr
S5hcT8vmbqA7mOip8rzWyslIxWhKW83zwPjPBKCmHklbtRoshjImrUlBw2u4BXPdG3YcO1
a/IEO37VX1Ny+GNjmCzggDOd0rCjLapMFtfsT7fc382mvjQaELya1x1olpJQ9iXr8TxN6A
pT1Evi3OlQ45weL4JlYjJYfF2VYzujY4F6q197t4vvBmOA+nbbQWmJZ7StkCkCQR40TyVg
vhvh/P0EXoHRXNfgpVL06tU7e+KeEledoYu5jU8YXxz9DsNtok9Lc0nk/BovfYnNwcWovW
byy1/yFqWT
-----END SSH SIGNATURE-----
";
const RSA_OWNER_GRANT_BY_MAINT: &str = r"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAhcAAAAHc3NoLXJzYQAAAAMBAAEAAAIBAMP7oJ5J39dMpV8sHKwdhW
wXH7KCz0RmCgLnqcZIxaS+b3YSWUspAAQQeDBeimibAPak5TyshGhfXPzbu0MVXt17ynez
Jy5Uo7+yjTFoIFAC72/9VY+zRsVJwbjMoRu1H/tNnbRWotZZNBrvsMe+ZsfCF6Xt+SZrf2
xoBGYH/tWTJXlf+mCtKdsz+H9rsErJ6c54KiRkScrn0T86GsCkIYnBlSZXg8+QFwUlGUjO
HS5QaTZkyYTA7+/T7kjGPInHgVgBdaqqaPhGZMLclI7Nxf+IkIPAVxVXHQnqDp/uN8TFM8
d9r2qNkSIFG4EBw5kXzd6phFyYwDwIE2LKs7V0pey5CtWntdCTG5BIYPGwPuGoU91WZQvr
9Tmgd+Mk39ueNnnTfvQAcDWyP6fuhXIkTbl28u0qakaTzNWRWq3MTgb7wwi70WVQp9aeXw
qDA057aCU2SX9Lkz+Jm+yjzBRLKK+pvYsobKgLXHwHZ0pBER8vgfGyggBbuyveSVMbs2A3
dHoAD/DkYtZ0V6eAw4m+SNfUUO6wMwet1rhZ9LbLC4mtHQJLz/ZrtgaYHHzSr0qJVmTMqB
jahqV4gNWbQdbhY9nhz9DuWym69KRpY9TkNrmzeqG+ICKu2FEy4Dp9FUf/VcDPwOxjGVCl
IqmRpFMA5nemRbYu57qEby3/PXWnVY6xAAAAB2NyZXR1bGEAAAAAAAAABnNoYTUxMgAAAh
QAAAAMcnNhLXNoYTItNTEyAAACACj7Hi3nZR3rOmi8UeJSz+b4sG+lcc7kAOzu40Pj8WA8
3QtIs4FlGut3aQQRvqT/ucvB7R73YhXOCI4C5bEnKXw/dM50Ze7xowElStUcgaSPWp51uz
lcXKSggnQu30bde2hzVa2BnnxUJaLld7uejyEf+3H/3iI5sjE25rAFKy6Bea72T7n2IxDk
WbxfBrDBxUr9aDBSyOkP03FRHjNzyzgczZi10+iGSRRp8fec3YM5vCYa/0tR+A8DcLCDrk
SJlI5spjwmiAUAbaXZmcY3eMdKWU59RhIxQ7Gh1+58p8mBXUjEMl23F8+kLbvvKM+zHlyJ
X2qPCLpdH+l5wbvtmQaM4QRA66F9EGjKC7mikaMI01jDZGA77RhLhdoCgOQJZQNUkkdBmd
LUP4BLQ4NcYynwxjWXzbC7tS0hXheNG8WeYCotOnHnJsCiOx0NdDSJx++E5mVwaMlBVfLS
OIiVKqRrJrbyJhDPUExXteob228KxuJQT+z4Mr6qajj5/iVevsUCRUaoGFOBf+e6OPjFID
eyQT7zS7CedJDSWHvF/YPWhqpQGOEPXXhrjO2+k7w9w8OrmgU6OOefuqlwBtkAIuEWOyqE
3WCWM4I7GhkJwlhlx2yCZJdCkNi8B+TgNx7Lbkq3BZ1pvSjvQilOW67SL6gMGqcJUzB6kL
nCBhdUhM4f
-----END SSH SIGNATURE-----
";
const RSA_MAINT_GRANT_BY_MAINT: &str = r"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAhcAAAAHc3NoLXJzYQAAAAMBAAEAAAIBAMP7oJ5J39dMpV8sHKwdhW
wXH7KCz0RmCgLnqcZIxaS+b3YSWUspAAQQeDBeimibAPak5TyshGhfXPzbu0MVXt17ynez
Jy5Uo7+yjTFoIFAC72/9VY+zRsVJwbjMoRu1H/tNnbRWotZZNBrvsMe+ZsfCF6Xt+SZrf2
xoBGYH/tWTJXlf+mCtKdsz+H9rsErJ6c54KiRkScrn0T86GsCkIYnBlSZXg8+QFwUlGUjO
HS5QaTZkyYTA7+/T7kjGPInHgVgBdaqqaPhGZMLclI7Nxf+IkIPAVxVXHQnqDp/uN8TFM8
d9r2qNkSIFG4EBw5kXzd6phFyYwDwIE2LKs7V0pey5CtWntdCTG5BIYPGwPuGoU91WZQvr
9Tmgd+Mk39ueNnnTfvQAcDWyP6fuhXIkTbl28u0qakaTzNWRWq3MTgb7wwi70WVQp9aeXw
qDA057aCU2SX9Lkz+Jm+yjzBRLKK+pvYsobKgLXHwHZ0pBER8vgfGyggBbuyveSVMbs2A3
dHoAD/DkYtZ0V6eAw4m+SNfUUO6wMwet1rhZ9LbLC4mtHQJLz/ZrtgaYHHzSr0qJVmTMqB
jahqV4gNWbQdbhY9nhz9DuWym69KRpY9TkNrmzeqG+ICKu2FEy4Dp9FUf/VcDPwOxjGVCl
IqmRpFMA5nemRbYu57qEby3/PXWnVY6xAAAAB2NyZXR1bGEAAAAAAAAABnNoYTUxMgAAAh
QAAAAMcnNhLXNoYTItNTEyAAACAItWHdUIkHgsfGTFM2iRUJgk31xVctol6m2RH6Aou7/6
kIRi6k7/7D45sbuoMzWJ2WMp068irxQERz86GFtT96BKtCYmbKaKJT8gZlCtK1NB9dq8TX
cxVhC9ZJBXtA18Q/gFDQBpaOYVRZjZFLLhEPGLcBDRBplDxQRWTCiQHbM2tJ/dBigV+xNw
8u8ih4UzGUhAADEERsbi/0k66MJHZKQN8CoqDfTGma/IphEAtxwbJiBrNMLoXW7YlpqNBF
MrM0OR7c3oQsm0Yfl9mvKkTFG6NFucVFirpjtDCPbTGaSm3SiphLUHTAi6y1oR+z4xSqFG
0UAn2E8G2Brt9HGd9h3l/s769Soy6jRppX/hOYJ/HljJ03O5gIe18AbACwpuqz4OwtX/Ve
7jZ8d8WX5ishG1k327R3pWEYokW6WW9foXiPCS5DPnFgNeTnd0zXdQjNo29yUWBFSCZNeh
Qwc3+plo6EhY28/uwdKS8sgxl2E3qX6d4Hj0Xf786MRxr0nW2tEwXXzXonr2fmSy5u7bOk
sa09a94fb+hh0b1Y6l6006nH9lO7yrpIGkvnjFwaGBd0rQ8p25nDbO6Xe5SHGhI94KdFxc
S3WvnlEVkWN+XsWo48ba0nZ+KQyDnEGyF/iy0xptQomqHqIND7+gYz/soh74Ghsna87/Gk
3Pkz0Dqeyj
-----END SSH SIGNATURE-----
";

fn rsa_grant(issued_by: &str, armored: &[(&str, &PublicKey)]) -> SignedGrant {
    let mut g = grant(issued_by, &[]);
    let mut blobs: Vec<Vec<u8>> = armored
        .iter()
        .map(|(a, k)| Sig::from_armored(a.as_bytes(), k).expect("armored signature").blob())
        .collect();
    blobs.sort();
    g.sigs = blobs;
    g
}

#[test]
fn rsa_owner_and_maintainer_grants() {
    let own = PublicKey::from_openssh_line(RSA_OWNER_PUB.as_bytes()).expect("owner key");
    let mnt = PublicKey::from_openssh_line(RSA_MAINT_PUB.as_bytes()).expect("maintainer key");
    assert!(own.is_rsa() && mnt.is_rsa());
    let mut a = AnchorStatement {
        seq: 0,
        prev: None,
        owner_keys: vec![own.clone()],
        maintainer_keys: vec![mnt.clone()],
        release_keys: vec![],
        automation_keys: vec![],
        revoked: vec![],
        release_floor: 0,
        withdrawn: vec![],
        sigs: vec![],
    };
    a.sigs = vec![Sig::from_armored(RSA_ANCHOR_BY_OWNER.as_bytes(), &own).expect("anchor signature")];
    let id0 = a.id().expect("id");
    let v = TrustView::new(verify_anchor_chain(slice::from_ref(&a), &id0, None).expect("chain").latest(), &[], h(0x77));
    let stamp = |g: &SignedGrant, second: bool| grant_verdict(&v, g, second, 1_000).expect("stamp").reason;
    let both = rsa_grant("owner", &[(RSA_OWNER_GRANT_BY_OWNER, &own), (RSA_OWNER_GRANT_BY_MAINT, &mnt)]);
    assert_eq!(stamp(&both, true), None, "owner and maintainer, both RSA");
    let owner_alone = rsa_grant("owner", &[(RSA_OWNER_GRANT_BY_OWNER, &own)]);
    assert_eq!(stamp(&owner_alone, false), None);
    assert_eq!(stamp(&owner_alone, true), Some("grant-role"));
    let maint = rsa_grant("maintainer", &[(RSA_MAINT_GRANT_BY_MAINT, &mnt)]);
    assert_eq!(stamp(&maint, false), None);
    assert_eq!(stamp(&maint, true), Some("grant-role"));
    let wrong = rsa_grant("maintainer", &[(RSA_OWNER_GRANT_BY_MAINT, &mnt)]);
    assert_eq!(stamp(&wrong, false), Some("grant-bad-signature"), "a signature over the other grant");
}