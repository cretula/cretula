// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Local revert preview and apply: the engine selects and plans the
//! set, fills the header, fixes the material, proves its own plan, and lands
//! the data, the markers, the attribution of restored writes, the report,
//! and the local gate in one transaction; the material is planned again
//! under the lock and any difference is refused. Landing draws record
//! nonces from the operating system, so the writing cases are Unix only.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use std::collections::{BTreeMap, BTreeSet};

use cretula::commit;
use cretula::evidence::{SignedClaim, Subject};
use cretula::guard::authorization::Approval;
use cretula::guard::gate::{self, LocalHooks, LocalLanded, LocalPreview, LocalRefusal, LocalSource, Refusal};
use cretula::guard::revert::{
    RevertFilter, RevertMaterial, RevertOperation, RevertOutcome, RevertPreview, RevertRequest, RevertTarget, Scope,
};
use cretula::guard::{self, ConfirmBody, Entry, GroupKey, OpArgs, OpKind, Severity, Verdict};
use cretula::history;
use cretula::record::Record;
use cretula::replay;
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Head, LocalState, ReadStore};
use cretula::systables::{REVERTS_TABLE, Revert, SystemRecord};
use cretula::{Error, Hash};

const UUID: [u8; 16] = [76; 16];
const T0: i64 = replay_common::T0 * 1000;
const T: i64 = T0 + 120_000;

type Applied = Result<LocalLanded, LocalRefusal>;

fn replayed() -> MemBackend {
    replayed_with(&[])
}

fn replayed_with(first: &[ci_common::Edit]) -> MemBackend {
    let mut line = ci_common::Line::new(first);
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    b
}

fn at(now: i64) -> LocalHooks<'static> {
    LocalHooks { now_ms: Some(now), ..LocalHooks::default() }
}

fn note(id: &str, w: i64) -> Record {
    ci_common::note(id, w)
}

fn confirm(p: &LocalPreview, actor: &str, signer: u8, valid_ms: i64) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own)).expect("impacts")
        .iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
    let body = ConfirmBody {
        max_severity: Severity::Critical, bounds, expires_ms: None, report_hash_seen: p.report_hash,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable())
            .map(|r| r.instance.key().expect("reason")).collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, Hash([4; 32]), &body)
        .expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

/// The confirmations a previewed step asks for: none, the owner's, or the
/// owner's and the maintainer's. `again` previews it with some.
fn sign(asked: &LocalPreview, again: &dyn Fn(&[SignedClaim]) -> LocalPreview) -> Vec<SignedClaim> {
    if !matches!(asked.report.verdict, Verdict::Confirm(_)) {
        return Vec::new();
    }
    let t = asked.time_ms;
    let mut claims = vec![confirm(asked, "owner", ci_common::OWN, t - 5)];
    if again(&claims).approval != Approval::Approved {
        claims.push(confirm(asked, "maintainer", ci_common::MNT, t - 6));
    }
    claims
}

/// One ordinary formal write of `actor` (delegated from `parent`): its
/// session id.
fn write(b: &mut MemBackend, tag: &str, actor: &str, parent: Option<Hash>, ops: Vec<(Option<Record>, Option<Record>)>) -> Hash {
    let ops: Vec<gate::LocalOperation> = ops
        .into_iter()
        .map(|(before, after)| {
            let r = after.as_ref().or(before.as_ref()).expect("a version");
            gate::LocalOperation { key: (r.table.clone(), r.id.clone()), before, after }
        })
        .collect();
    let touched: Vec<_> = ops.iter().filter(|o| o.after.is_some()).map(|o| o.key.clone()).collect();
    let deletes: Vec<_> = ops.iter().filter(|o| o.after.is_none()).map(|o| o.key.clone()).collect();
    let mut header = ci_common::hdr(actor, tag, &touched, &deletes, None);
    header.parent = parent;
    let input = gate::LocalInput {
        header: t4b_common::header_record(&header),
        session_id: header.id().expect("header id"),
        operations: ops,
        source_base: b.snapshot().expect("snapshot").head().commit,
        proposal_hash: None,
        grant: None,
    };
    let (p, claims) = {
        let pv = |c: &[SignedClaim]| gate::preview_local_fixture(&*b, &input, None, c, T).expect("preview");
        let claims = sign(&pv(&[]), &pv);
        (pv(&claims), claims)
    };
    gate::apply_local_fixture(b, LocalSource::Direct, &input, &p.intent(), &claims, false, &at(T)).expect("the write lands");
    input.session_id
}

fn revert_header(tag: &str) -> Session {
    let mut s = ci_common::hdr("fixer", tag, &[], &[], None);
    s.kind = SessionKind::Revert;
    s.scope = None;
    s
}

fn request(target: RevertTarget, tag: &str) -> RevertRequest {
    RevertRequest { target, scope: Scope::Whole, reason: "mistake".to_owned(), header: revert_header(tag) }
}

fn batch(target: RevertTarget, tag: &str, records: &[&str], last: bool) -> RevertRequest {
    let records = records.iter().map(|id| ("notes".to_owned(), (*id).to_owned())).collect();
    RevertRequest { scope: Scope::Batch { records, last }, ..request(target, tag) }
}

fn land_request(b: &mut MemBackend, req: &RevertRequest) -> (RevertPreview, LocalLanded) {
    let (p, claims) = signed(b, req);
    let m = p.material.clone();
    let landed = apply(b, &p, &m, &claims).expect("the step lands");
    (p, landed)
}

fn preview(b: &MemBackend, req: &RevertRequest) -> RevertPreview {
    gate::preview_revert_fixture(b, req, &[], T).expect("preview").expect("something to do")
}

fn again(b: &MemBackend, m: &RevertMaterial, claims: &[SignedClaim]) -> RevertPreview {
    gate::preview_revert_material_fixture(b, m, claims, T).expect("preview again")
}

/// The preview of `req` with the confirmations it asks for, all on one
/// material.
fn signed(b: &MemBackend, req: &RevertRequest) -> (RevertPreview, Vec<SignedClaim>) {
    let first = preview(b, req);
    let claims = sign(&first.gate, &|c| again(b, &first.material, c).gate);
    let p = again(b, &first.material, &claims);
    assert_eq!(p.gate.report_hash, first.gate.report_hash, "one material, one report");
    (p, claims)
}

fn apply(b: &mut MemBackend, p: &RevertPreview, m: &RevertMaterial, claims: &[SignedClaim]) -> Applied {
    gate::revert_apply_fixture(b, m, &p.gate.intent(), claims, &at(T))
}

fn revert(b: &mut MemBackend, target: RevertTarget, tag: &str) -> (RevertPreview, LocalLanded) {
    let (p, claims) = signed(b, &request(target, tag));
    let m = p.material.clone();
    let landed = apply(b, &p, &m, &claims).expect("the revert lands");
    (p, landed)
}

/// Everything a refused write must leave as it was.
#[derive(Debug, PartialEq)]
struct Seen {
    head: Head,
    local: LocalState,
    db: BTreeMap<(String, String), Hash>,
    reachable: usize,
    tip: Option<Hash>,
}

fn seen(b: &dyn ReadStore) -> Seen {
    let s = b.snapshot().expect("snapshot");
    Seen {
        head: s.head(),
        local: s.local().clone(),
        db: replay_common::db_of(&*s),
        reachable: cretula::storage::reachable(&*s, &replay::WALKER).expect("closure").len(),
        tip: history::tip(&*s).expect("tip").map(|e| e.commit),
    }
}

fn leaf(b: &MemBackend, table: &str, id: &str) -> Option<Hash> {
    seen(b).db.get(&(table.to_owned(), id.to_owned())).copied()
}

fn hash(r: &Record) -> Hash {
    r.hash().expect("hash")
}

/// `(session, by_session)` of every `_reverts` row in force.
fn markers(b: &MemBackend) -> BTreeSet<(Hash, Hash)> {
    let s = b.snapshot().expect("snapshot");
    replay_common::db_of(&*s)
        .into_iter()
        .filter(|((t, _), _)| t == REVERTS_TABLE)
        .map(|(_, h)| {
            let o = s.object(&h).expect("read").expect("present");
            let rv = Revert::from_record(&Record::decode(&o.bytes).expect("record")).expect("marker");
            (rv.session, rv.by_session)
        })
        .collect()
}

/// Sessions of the writes of `(table, id)` at the newest commit.
fn owners_at_tip(b: &MemBackend, table: &str, id: &str) -> BTreeSet<Hash> {
    let s = b.snapshot().expect("snapshot");
    let seq = history::tip(&*s).expect("tip").expect("a commit").seq;
    history::record_writes_of(&*s, table, id).expect("writes").into_iter().filter(|w| w.seq == seq).map(|w| w.session).collect()
}

fn invalid<R>(r: &Result<R, LocalRefusal>) -> bool {
    matches!(r, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { .. }))))
}

fn stale_at<R>(r: &Result<R, LocalRefusal>) -> Option<Option<String>> {
    match r {
        Err(LocalRefusal::Gate(Refusal::Stale { at })) => Some(at.clone()),
        _ => None,
    }
}

#[cfg(unix)]
#[test]
fn history_and_attribution_set_unrevert_and_markers() {
    let mut b = replayed();
    let s1 = write(&mut b, "s1", "ann", None, vec![(None, Some(note("k", 1)))]);
    let _t = write(&mut b, "t", "bob", None, vec![(Some(note("k", 1)), Some(note("k", 2)))]);
    let s2 = write(&mut b, "s2", "ann", None, vec![(Some(note("k", 2)), Some(note("k", 3)))]);
    let set: Vec<Hash> = BTreeSet::from([s1, s2]).into_iter().collect();

    // S/T/S: the set is one session; the other session's value is adopted,
    // its own stored version reused.
    let (p, landed) = revert(&mut b, RevertTarget::Sessions(vec![s2, s1, s2]), "r");
    let r = p.material.session_id;
    assert_eq!(p.details.sessions, set);
    assert_eq!(p.material.sessions, set, "the material keeps the expanded set");
    assert_eq!((p.gate.report.op.kind, p.gate.report.op.entry), (OpKind::Revert, Entry::RevertSessions));
    let params: BTreeSet<Hash> = p.gate.report.op.params.iter().copied().collect();
    assert_eq!(params.into_iter().collect::<Vec<_>>(), set, "P names exactly the marked sessions");
    assert_eq!(leaf(&b, "notes", "k"), Some(hash(&note("k", 2))));
    assert_eq!(markers(&b), set.iter().map(|s| (*s, r)).collect());
    let header = Session::from_record(&p.material.header).expect("header");
    assert_eq!(header.kind, SessionKind::Revert);
    assert_eq!(header.touched, vec![("notes".to_owned(), "k".to_owned())], "the engine declares the data it writes");
    assert!(header.deletes.is_empty());
    {
        let s = b.snapshot().expect("snapshot");
        let c = commit::read_commit(&*s, &landed.landed.commit).expect("commit");
        assert_eq!((c.session, c.impact, c.attribution), (r, Some(p.gate.report_hash), None));
    }
    assert_eq!(owners_at_tip(&b, "notes", "k"), BTreeSet::from([r]), "an ordinary revert's writes are the runner's");

    // The unrevert: the revert's own write is undone, its markers go, and
    // the restored path goes back to the session that owned it before.
    let (u, landed) = revert(&mut b, RevertTarget::Unrevert(r), "u");
    let uid = u.material.session_id;
    assert!(u.material.unrevert);
    assert_eq!(u.gate.report.op.params, vec![r]);
    assert_eq!(leaf(&b, "notes", "k"), Some(hash(&note("k", 3))));
    assert_eq!(markers(&b), BTreeSet::from([(r, uid)]));
    assert_eq!(owners_at_tip(&b, "notes", "k"), BTreeSet::from([s2]), "the restored write belongs to its owner before the revert");
    {
        let s = b.snapshot().expect("snapshot");
        assert!(commit::read_commit(&*s, &landed.landed.commit).expect("commit").attribution.is_some());
    }
    let header = Session::from_record(&u.material.header).expect("header");
    assert_eq!(header.deletes.len(), 2, "the revert's two markers are declared deletions");

    // A target that is no longer a revert with a marker in force.
    assert!(gate::preview_revert_fixture(&b, &request(RevertTarget::Unrevert(r), "u2"), &[], T).is_err());

    // Reverting the unrevert puts the markers back; the data stays.
    let (v, _) = revert(&mut b, RevertTarget::Sessions(vec![uid]), "v");
    let vid = v.material.session_id;
    assert_eq!(leaf(&b, "notes", "k"), Some(hash(&note("k", 3))), "only markers move");
    assert_eq!(markers(&b), BTreeSet::from([(s1, r), (s2, r), (uid, vid)]));
}

#[cfg(unix)]
#[test]
fn proof_and_policy_material_is_planned_again() {
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1))), (None, Some(note("b", 1)))]);
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let m = p.material.clone();
    assert_eq!(m.operations.iter().filter(|o| o.after.is_none()).count(), 2, "both inserts are deleted");
    let before = seen(&b);
    let mut tampered: Vec<(&str, RevertMaterial)> = Vec::new();
    let mut x = m.clone();
    x.operations.insert(0, RevertOperation { key: ("notes".to_owned(), "zz".to_owned()), before: None, after: Some(note("zz", 1)) });
    tampered.push(("an extra harmless row", x));
    let mut x = m.clone();
    x.operations.remove(0);
    tampered.push(("a missing row", x));
    let mut x = m.clone();
    x.operations[0].after = Some(note("a", 2));
    tampered.push(("a wrong value", x));
    let mut x = m.clone();
    x.nonces.push([7; 16]);
    tampered.push(("an extra nonce", x));
    let mut x = m.clone();
    x.nonces.clear();
    tampered.push(("no nonce", x));
    let mut x = m.clone();
    x.sessions.push(Hash([0xee; 32]));
    tampered.push(("another set", x));
    let mut x = m.clone();
    x.unrevert = true;
    tampered.push(("an unrevert claim", x));
    for (what, x) in &tampered {
        let got = apply(&mut b, &p, x, &claims);
        assert!(invalid(&got), "{what}: {got:?}");
        assert_eq!(seen(&b), before, "{what} wrote");
    }

    // The ordinary entry does not take a revert header.
    let mut h = ci_common::hdr("ann", "fake", &[("notes".to_owned(), "c".to_owned())], &[], None);
    h.kind = SessionKind::Revert;
    let input = gate::LocalInput {
        header: t4b_common::header_record(&h),
        session_id: h.id().expect("id"),
        operations: vec![gate::LocalOperation { key: ("notes".to_owned(), "c".to_owned()), before: None, after: Some(note("c", 1)) }],
        source_base: before.head.commit,
        proposal_hash: None,
        grant: None,
    };
    assert!(gate::preview_local_fixture(&b, &input, None, &[], T).is_err(), "a revert header in the ordinary entry");

    // The material as previewed lands.
    apply(&mut b, &p, &m, &claims).expect("lands");
    assert_eq!((leaf(&b, "notes", "a"), leaf(&b, "notes", "b")), (None, None));
}

#[cfg(unix)]
#[test]
fn proof_and_policy_a4_is_lowered_to_high_only_for_the_proven_revert() {
    use cretula::ce::Value;
    let body = |s: &str| ci_common::record("notes", "x", vec![("body", Value::Str(s.to_owned()))]);
    let old = body("a\u{fffd}b");
    let mut b = replayed_with(&[replay_common::edit(replay_common::at("notes", "x", std::slice::from_ref(&old)))]);
    assert_eq!(leaf(&b, "notes", "x"), Some(hash(&old)), "Git holds the old value");
    // Writing the replacement character in an ordinary step is a reject.
    let w = write(&mut b, "w", "ann", None, vec![(Some(old.clone()), Some(body("ab")))]);
    let mut h = ci_common::hdr("ann", "again", &[("notes".to_owned(), "x".to_owned())], &[], None);
    h.scope = None;
    let input = gate::LocalInput {
        header: t4b_common::header_record(&h),
        session_id: h.id().expect("id"),
        operations: vec![gate::LocalOperation { key: ("notes".to_owned(), "x".to_owned()), before: Some(body("ab")), after: Some(old.clone()) }],
        source_base: b.snapshot().expect("snapshot").head().commit,
        proposal_hash: None,
        grant: None,
    };
    let ordinary = gate::preview_local_fixture(&b, &input, None, &[], T).expect("preview");
    assert_eq!(ordinary.report.verdict, Verdict::Reject, "the ordinary entry gets no exception");
    // The proven revert of `w` puts the same value back: an `a4` reason is lowered to high.
    let p = preview(&b, &request(RevertTarget::Sessions(vec![w]), "r"));
    let a4: Vec<_> = p.gate.report.reasons.iter().filter(|r| r.instance.code().starts_with("a4")).collect();
    assert!(!a4.is_empty(), "{:?}", p.gate.report.reasons);
    assert!(a4.iter().all(|r| r.effective == Severity::High), "{a4:?}");
    assert_eq!(p.gate.report.verdict, Verdict::Confirm(Severity::High));
    let before = seen(&b);
    let m = p.material.clone();
    let got = apply(&mut b, &p, &m, &[]);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Unconfirmed { .. } | Refusal::Confirmations(_)))), "{got:?}");
    assert_eq!(seen(&b), before);
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![w]), "r2"));
    let m = p.material.clone();
    apply(&mut b, &p, &m, &claims).expect("confirmed, it lands");
    assert_eq!(leaf(&b, "notes", "x"), Some(hash(&old)), "the stored version comes back");
}

#[cfg(unix)]
#[test]
fn proof_and_policy_selection() {
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let child = write(&mut b, "c", "cid", Some(a), vec![(None, Some(note("c", 1)))]);
    let other = write(&mut b, "o", "bob", None, vec![(None, Some(note("o", 1)))]);
    let filter = |f: RevertFilter| gate::preview_revert_fixture(&b, &request(RevertTarget::Filter(f), "f"), &[], T);
    let all = RevertFilter { from_ms: T0, until_ms: T + 1_000_000, ..RevertFilter::default() };
    let picked = |f: RevertFilter| filter(f).expect("preview").expect("something").details.sessions;
    let sorted = |v: &[Hash]| -> Vec<Hash> { v.iter().copied().collect::<BTreeSet<_>>().into_iter().collect() };
    assert_eq!(picked(RevertFilter { actor: Some("ann".to_owned()), ..all.clone() }), vec![a]);
    assert_eq!(picked(RevertFilter { instruction_ref: Some("test:o".to_owned()), ..all.clone() }), vec![other]);
    assert_eq!(picked(RevertFilter { family: Some(a), ..all.clone() }), sorted(&[a, child]));
    assert!(filter(RevertFilter { actor: Some("nobody".to_owned()), ..all.clone() }).expect("preview").is_none(), "nothing to do");
    assert!(filter(RevertFilter { from_ms: T + 1_000_000, until_ms: T + 2_000_000, ..all.clone() }).expect("preview").is_none());
    assert!(filter(RevertFilter { from_ms: T, until_ms: T, ..all.clone() }).is_err(), "an empty range");
    let empty = gate::preview_revert_fixture(&b, &request(RevertTarget::Sessions(Vec::new()), "e"), &[], T);
    assert!(matches!(&empty, Err(Error::Invalid { what }) if what.contains("empty revert target")), "an empty list is no request: {empty:?}");
    assert!(gate::preview_revert_fixture(&b, &request(RevertTarget::Sessions(vec![Hash([0xee; 32])]), "x"), &[], T).is_err());
    assert!(gate::preview_revert_fixture(&b, &request(RevertTarget::Unrevert(a), "w"), &[], T).is_err(), "a work session");
    let mut bad = request(RevertTarget::Sessions(vec![a]), "bad");
    bad.header.touched = vec![("notes".to_owned(), "a".to_owned())];
    assert!(gate::preview_revert_fixture(&b, &bad, &[], T).is_err(), "the template declares nothing");
    let mut bad = request(RevertTarget::Sessions(vec![a]), "bad");
    bad.header.kind = SessionKind::Work;
    assert!(gate::preview_revert_fixture(&b, &bad, &[], T).is_err(), "a work header");
    let mut bad = request(RevertTarget::Sessions(vec![a]), "bad");
    bad.reason = "Bad Reason 1".to_owned();
    assert!(gate::preview_revert_fixture(&b, &bad, &[], T).is_err(), "not a reason code");

    // Several sessions are one set reverted once.
    let (p, _) = revert(&mut b, RevertTarget::Filter(RevertFilter { family: Some(a), ..all }), "fam");
    assert_eq!(p.details.sessions, sorted(&[a, child]));
    assert_eq!((leaf(&b, "notes", "a"), leaf(&b, "notes", "c")), (None, None));
    assert_eq!(leaf(&b, "notes", "o"), Some(hash(&note("o", 1))), "outside the set nothing moves");
    assert_eq!(markers(&b).len(), 2);
}

#[cfg(unix)]
#[test]
fn atomic_concurrent_stale_and_resend() {
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let m = p.material.clone();
    // The head moved after the preview: Stale at the base, nothing judged.
    write(&mut b, "later", "bob", None, vec![(None, Some(note("later", 1)))]);
    let before = seen(&b);
    let got = apply(&mut b, &p, &m, &claims);
    assert_eq!(stale_at(&got), Some(Some("base.head".to_owned())), "{got:?}");
    assert_eq!(seen(&b), before);
    assert!(matches!(gate::preview_revert_material_fixture(&b, &m, &[], T), Err(Error::Stale)));

    // Previewed again on the new head, it lands once; the same intent again
    // is Stale and writes nothing.
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r2"));
    let m = p.material.clone();
    let landed = apply(&mut b, &p, &m, &claims).expect("lands");
    let after = seen(&b);
    assert_eq!(after.head.txn, before.head.txn + 1, "one transaction");
    assert_eq!(landed.gate.head, landed.landed.commit, "the local gate moves with the head");
    let got = apply(&mut b, &p, &m, &claims);
    assert_eq!(stale_at(&got), Some(Some("base.head".to_owned())), "{got:?}");
    assert_eq!(seen(&b), after, "a resend writes nothing");
    assert_eq!(leaf(&b, "notes", "later"), Some(hash(&note("later", 1))));
}

fn tip_time(b: &MemBackend) -> i64 {
    history::tip(&*b.snapshot().expect("snapshot")).expect("tip").expect("a commit").time_ms
}

fn reason_of(p: &RevertPreview, code: &str) -> Option<Severity> {
    p.gate.report.reasons.iter().find(|r| r.instance.code() == code).map(|r| r.effective)
}

#[cfg(unix)]
#[test]
fn restore_and_batch_restore_at() {
    let mut b = replayed();
    let ann = write(&mut b, "a1", "ann", None, vec![(None, Some(note("k", 1)))]);
    let t0 = tip_time(&b);
    let bob = write(&mut b, "b1", "bob", None, vec![
        (Some(note("k", 1)), Some(note("k", 2))),
        (None, Some(note("n", 1))),
        (None, Some(ci_common::note("m", 1)).map(|r| Record { table: "misc".to_owned(), ..r })),
    ]);
    let at = |tables: &[&str], keys: &[(&str, &str)]| RevertTarget::RestoreAt {
        at_ms: t0,
        tables: tables.iter().map(|t| (*t).to_owned()).collect(),
        keys: keys.iter().map(|(t, i)| ((*t).to_owned(), (*i).to_owned())).collect(),
    };
    // Batches are for session sets only; system tables are not restored.
    assert!(gate::preview_revert_fixture(&b, &RevertRequest { scope: Scope::Batch { records: BTreeSet::from([("notes".to_owned(), "k".to_owned())]), last: true }, ..request(at(&["notes"], &[]), "x") }, &[], T).is_err());
    assert!(gate::preview_revert_fixture(&b, &request(at(&["_reverts"], &[]), "x"), &[], T).is_err());

    let p = preview(&b, &request(at(&["notes"], &[]), "r"));
    assert_eq!((p.gate.report.op.entry, p.gate.report.op.kind), (Entry::RestoreAt, OpKind::Revert));
    assert!(matches!(&p.gate.report.op.args, OpArgs::RestoreAt { at_ms, keys } if *at_ms == t0 && keys.len() == 2), "{:?}", p.gate.report.op.args);
    assert_eq!(p.details.rolled_back, vec![bob], "the session whose later writes come off");
    assert_eq!(reason_of(&p, "restore-others"), Some(Severity::High));
    assert_eq!(reason_of(&p, "restore-own"), None);
    let header = Session::from_record(&p.material.header).expect("header");
    assert_eq!(header.touched, vec![("notes".to_owned(), "k".to_owned())]);
    assert_eq!(header.deletes.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), vec!["n"], "new at the head, in scope: deleted");
    let (p, _) = land_request(&mut b, &request(at(&["notes"], &[]), "r"));
    assert_eq!(leaf(&b, "notes", "k"), Some(hash(&note("k", 1))), "T0's exact version");
    assert_eq!(leaf(&b, "notes", "n"), None);
    assert!(leaf(&b, "misc", "m").is_some(), "outside the scope nothing moves");
    assert!(markers(&b).is_empty(), "a restore-at writes no marker");
    assert_eq!(p.details.progress_after, (2, 2));
    // Nothing left to restore: nothing to do.
    assert!(gate::preview_revert_fixture(&b, &request(at(&["notes"], &[]), "again"), &[], T).expect("preview").is_none());

    // A header template that names the victim's actor gains nothing: the
    // write of another session comes off at high, matched by session id.
    let mut b = replayed();
    write(&mut b, "a1", "ann", None, vec![(None, Some(note("k", 1)))]);
    let t0 = tip_time(&b);
    let victim = write(&mut b, "f1", "fixer", None, vec![(Some(note("k", 1)), Some(note("k", 3)))]);
    let p = preview(&b, &request(RevertTarget::RestoreAt { at_ms: t0, tables: Vec::new(), keys: vec![("notes".to_owned(), "k".to_owned())] }, "own"));
    assert_eq!(p.details.rolled_back, vec![victim]);
    assert_eq!(reason_of(&p, "restore-others"), Some(Severity::High), "the template's actor is the victim's");
    assert_eq!(reason_of(&p, "restore-own"), None);
    let _ = ann;
}

/// A field write attributed to another session after
/// T0 counts as that session's, beside the record's own session.
#[cfg(unix)]
#[test]
fn restore_and_batch_restore_at_counts_attributed_field_writes() {
    let mut b = replayed();
    let s1 = write(&mut b, "s1", "ann", None, vec![(None, Some(note("k", 1)))]);
    write(&mut b, "t", "bob", None, vec![(Some(note("k", 1)), Some(note("k", 2)))]);
    let s2 = write(&mut b, "s2", "ann", None, vec![(Some(note("k", 2)), Some(note("k", 3)))]);
    // T0 after s2's own write: s2 is rolled back only through the field
    // write the unrevert attributes to it.
    let t0 = tip_time(&b);
    let (r, _) = revert(&mut b, RevertTarget::Sessions(vec![s1, s2]), "r");
    let (u, _) = revert(&mut b, RevertTarget::Unrevert(r.material.session_id), "u");
    write(&mut b, "z", "zed", None, vec![(Some(note("k", 3)), Some(note("k", 4)))]);
    let p = preview(&b, &request(RevertTarget::RestoreAt { at_ms: t0, tables: Vec::new(), keys: vec![("notes".to_owned(), "k".to_owned())] }, "rs"));
    let rolled: BTreeSet<Hash> = p.details.rolled_back.iter().copied().collect();
    assert!(rolled.contains(&s2) && rolled.contains(&r.material.session_id) && rolled.contains(&u.material.session_id), "{rolled:?}");
    assert_eq!(reason_of(&p, "restore-others"), Some(Severity::High));
}

/// A record outside the closing batch that cannot be
/// proven is not done; the close is refused and no marker is written.
#[cfg(unix)]
#[test]
fn restore_and_batch_close_refuses_an_unproven_record_outside() {
    let mut b = replayed();
    write(&mut b, "t", "bob", None, vec![(None, Some(note("b", 1)))]);
    let s = write(&mut b, "s", "ann", None, vec![(Some(note("b", 1)), None), (None, Some(note("a", 1)))]);
    // The only version of `b` the revert would bring back is masked.
    {
        use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
        let h = hash(&note("b", 1));
        let masked = {
            let snap = b.snapshot().expect("snapshot");
            cretula::record::mask_bytes(&snap.object(&h).expect("read").expect("object").bytes).expect("mask")
        };
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.mask_object(&h, &masked).expect("mask");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let got = gate::preview_revert_fixture(&b, &batch(RevertTarget::Sessions(vec![s]), "close", &["a"], true), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("outside the closing batch")), "{got:?}");
    assert!(markers(&b).is_empty());
}

#[cfg(unix)]
#[test]
fn restore_and_batch_batches() {
    let mut b = replayed();
    let s = write(&mut b, "s", "ann", None, vec![
        (None, Some(note("a", 1))),
        (None, Some(note("b", 1))),
        (None, Some(note("c", 1))),
    ]);
    let target = || RevertTarget::Sessions(vec![s]);
    // A closing batch that leaves records undone is refused.
    assert!(gate::preview_revert_fixture(&b, &batch(target(), "x", &["a"], true), &[], T).is_err());

    let (p, _) = land_request(&mut b, &batch(target(), "b1", &["a", "b"], false));
    match &p.gate.report.op.args {
        OpArgs::RevertBatch { sessions, records, last } => {
            assert_eq!((sessions.as_slice(), records.len(), *last), (&[s][..], 2, false));
        }
        other => panic!("{other:?}"),
    }
    assert!(p.gate.report.op.params.is_empty(), "P is the markers this step adds: none before the close");
    assert_eq!((p.details.progress, p.details.progress_after), ((0, 3), (2, 3)));
    assert_eq!((leaf(&b, "notes", "a"), leaf(&b, "notes", "b")), (None, None));
    assert!(leaf(&b, "notes", "c").is_some());
    assert!(markers(&b).is_empty(), "the testimony of the set still stands until the close");

    let (p, _) = land_request(&mut b, &batch(target(), "b2", &["c"], true));
    assert_eq!(p.gate.report.op.params, vec![s]);
    assert_eq!(p.details.progress_after, (3, 3));
    assert_eq!(leaf(&b, "notes", "c"), None);
    assert_eq!(markers(&b), BTreeSet::from([(s, p.material.session_id)]), "the close writes the markers");
}

// ---------------------------------------------------------------- filters and proof

fn id_of(s: &Session) -> Hash {
    s.id().expect("id")
}

/// Masks the stored header of session `id`: it can no longer be read.
fn mask_header(b: &mut MemBackend, id: &Hash) {
    use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
    let (v, masked) = {
        let s = b.snapshot().expect("snapshot");
        let v = history::history(&*s, commit::SESSIONS_TABLE, &id.to_hex()).expect("history").last().and_then(|v| v.version).expect("a header");
        let o = s.object(&v).expect("read").expect("present");
        (v, cretula::record::mask_bytes(&o.bytes).expect("mask"))
    };
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    txn.mask_object(&v, &masked).expect("mask");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

fn incomplete<R: std::fmt::Debug>(r: &cretula::Result<R>, who: &[Hash]) -> bool {
    match r {
        Err(Error::Invalid { what }) => {
            what.contains("revert-filter-incomplete") && who.iter().all(|h| what.contains(&h.to_hex()[..12]))
        }
        _ => false,
    }
}

/// A filter sees every session a write belongs to, the nominal one and
/// those the attribution names, in one first-parent commit.
#[cfg(unix)]
#[test]
fn proof_and_policy_filter_sees_every_owner_of_a_commit() {
    use replay_common::{at, edit, header_file};
    let key = |id: &str| vec![("notes".to_owned(), id.to_owned())];
    let ann = ci_common::hdr("ann", "x", &key("x"), &[], None);
    let bob = ci_common::hdr("bob", "y", &key("y"), &[], None);
    let mut b = replayed_with(&[
        edit(header_file(&ann)),
        edit(at("notes", "x", &[note("x", 1)])),
        edit(header_file(&bob)),
        edit(at("notes", "y", &[note("y", 1)])),
    ]);
    let all = RevertFilter { from_ms: 1, until_ms: i64::MAX, ..RevertFilter::default() };
    for (actor, id) in [("ann", id_of(&ann)), ("bob", id_of(&bob))] {
        let got = gate::preview_revert_fixture(&b, &request(RevertTarget::Filter(RevertFilter { actor: Some(actor.to_owned()), ..all.clone() }), "f"), &[], T);
        assert_eq!(got.expect("preview").expect("selected").details.sessions, vec![id], "{actor}");
    }
    let (_, _) = revert(&mut b, RevertTarget::Filter(RevertFilter { actor: Some("bob".to_owned()), ..all }), "rb");
    assert_eq!(leaf(&b, "notes", "y"), None);
    assert!(leaf(&b, "notes", "x").is_some());
}

/// A member that may match but cannot be judged gives no material.
#[cfg(unix)]
#[test]
fn proof_and_policy_filter_that_cannot_be_judged_is_refused() {
    let all = RevertFilter { from_ms: T0, until_ms: T + 1_000_000, ..RevertFilter::default() };
    let by = |actor: &str| RevertFilter { actor: Some(actor.to_owned()), ..all.clone() };
    // Partly unreadable: the readable one does not land alone.
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let c = write(&mut b, "c", "ann", None, vec![(None, Some(note("c", 1)))]);
    let (p, _) = signed(&b, &request(RevertTarget::Filter(by("ann")), "f"));
    assert_eq!(p.details.sessions, BTreeSet::from([a, c]).into_iter().collect::<Vec<_>>());
    mask_header(&mut b, &c);
    let got = gate::preview_revert_fixture(&b, &request(RevertTarget::Filter(by("ann")), "f2"), &[], T);
    assert!(incomplete(&got, &[c]), "{got:?}");
    // The material of the complete selection says so too.
    let again = gate::preview_revert_material_fixture(&b, &p.material, &[], T);
    assert!(incomplete(&again, &[c]), "{again:?}");
    // All unreadable: not "nothing to do".
    mask_header(&mut b, &a);
    let got = gate::preview_revert_fixture(&b, &request(RevertTarget::Filter(by("ann")), "f3"), &[], T);
    assert!(incomplete(&got, &[a, c]), "{got:?}");

    // An ancestor that cannot be read leaves its family undecided.
    let mut b = replayed();
    let root = write(&mut b, "r", "rae", None, vec![(None, Some(note("r", 1)))]);
    let mid = write(&mut b, "m", "max", Some(root), vec![(None, Some(note("m", 1)))]);
    let leafs = write(&mut b, "l", "lee", Some(mid), vec![(None, Some(note("l", 1)))]);
    mask_header(&mut b, &mid);
    let got = gate::preview_revert_fixture(&b, &request(RevertTarget::Filter(RevertFilter { family: Some(root), ..all.clone() }), "fam"), &[], T);
    assert!(incomplete(&got, &[mid, leafs]), "{got:?}");
}

/// A fixed material that names a session with no write on this line is
/// refused, though its marker and operations are exactly what the engine
/// would plan.
#[cfg(unix)]
#[test]
fn proof_and_policy_material_target_must_be_on_the_chain() {
    let mut b = replayed();
    write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let stranger = Hash([0x5e; 32]);
    let head = b.snapshot().expect("snapshot").head().commit;
    let s = revert_header("stranger");
    let mut n = 0u8;
    let mut fresh = || -> cretula::Result<[u8; 16]> {
        n += 1;
        Ok([n; 16])
    };
    let header = s.to_record(&mut fresh).expect("header");
    let id = id_of(&s);
    let marker = Revert { session: stranger, by_session: id, reason: "mistake".to_owned() };
    let mut drawn: Vec<[u8; 16]> = Vec::new();
    let rec = marker
        .to_record(&mut || {
            let n = [0x70 + u8::try_from(drawn.len()).expect("few"); 16];
            drawn.push(n);
            Ok(n)
        })
        .expect("marker");
    let m = RevertMaterial {
        header,
        session_id: id,
        reason: "mistake".to_owned(),
        sessions: vec![stranger],
        unrevert: false,
        filter: None,
        scope: Scope::Whole,
        restore: None,
        nonces: drawn,
        operations: vec![RevertOperation { key: (REVERTS_TABLE.to_owned(), rec.id.clone()), before: None, after: Some(rec) }],
        source_base: head,
    };
    let got = gate::preview_revert_material_fixture(&b, &m, &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("changed nothing")), "{got:?}");
}

/// Under the lock the base, the material, and the report bytes come
/// before the confirmations: a report that differs is Stale even with a
/// confirmation list that is itself bad.
#[cfg(unix)]
#[test]
fn atomic_concurrent_stale_before_confirmations() {
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let p = preview(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let other = preview(&b, &request(RevertTarget::Sessions(vec![a]), "other"));
    let c = confirm(&p.gate, "owner", ci_common::OWN, p.gate.time_ms - 5);
    assert_eq!(p.gate.base.head, other.gate.base.head);
    let intent = gate::LocalIntent { base: &p.gate.base, report_body: &other.gate.body, report_hash: other.gate.report_hash };
    let before = seen(&b);
    let got = gate::revert_apply_fixture(&mut b, &p.material, &intent, &[c.clone(), c], &at(T));
    assert!(matches!(stale_at(&got), Some(Some(_))), "{got:?}");
    assert_eq!(seen(&b), before);
}

/// The private checker binds the expected header, every new
/// marker's reason, and the whole key set, on its own.
#[cfg(unix)]
#[test]
fn proof_and_policy_checker_binds_header_reason_and_keys() {
    use cretula::guard::revert::{self, RevertSet};
    use cretula::guard::{Committer, Snapshot, Version, WriteOp};
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let p = preview(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let m = &p.material;
    let s = b.snapshot().expect("snapshot");
    let base: Snapshot = m.operations.iter().filter(|o| o.before.is_some())
        .map(|o| (o.key.clone(), Version::Full(note(&o.key.1, 1)))).collect();
    let ops = |extra: Option<Record>| -> Vec<WriteOp> {
        let mut out = vec![WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), m.header.id.clone()), Version::Full(m.header.clone()))];
        for o in &m.operations {
            out.push(match (&o.before, &o.after) {
                (_, None) => WriteOp::Delete(o.key.clone()),
                (None, Some(r)) => WriteOp::Insert(o.key.clone(), Version::Full(r.clone())),
                (Some(_), Some(r)) => WriteOp::Replace(o.key.clone(), Version::Full(r.clone())),
            });
        }
        out.extend(extra.map(|r| WriteOp::Insert((r.table.clone(), r.id.clone()), Version::Full(r))));
        out
    };
    let set = RevertSet::new(&*s, [a]).expect("set");
    let check = |o: Vec<WriteOp>, reason: &str| {
        let step = guard::materialize(&base, &o, Committer::Local(m.session_id)).expect("materialize");
        revert::check_local_step(&*s, &set, &Scope::Whole, &BTreeSet::new(), &step, &[], &m.header, reason)
    };
    check(ops(None), "mistake").expect("the engine's own step");
    assert!(check(ops(None), "typo").is_err(), "a marker with another legal reason");
    assert!(check(ops(Some(note("zz", 1))), "mistake").is_err(), "an extra harmless row");
}

/// The rules judged are those after the step. A revert that brings a
/// hard `min_count` back and leaves its group short is refused, the
/// comparison base read for the restored rule's table.
#[cfg(unix)]
#[test]
fn proof_and_policy_restored_hard_rule_is_judged_on_its_base() {
    use cretula::ce::Value;
    use cretula::guard::GuardRow;
    use cretula::guard::invariant::{Rule, RuleKind, Strength};
    let row = GuardRow::invariant(Rule {
        id: "floor".to_owned(),
        table: "notes".to_owned(),
        strength: Strength::Hard,
        kind: RuleKind::MinCount { dims: Vec::new(), min: 2, required: vec![Vec::<Value>::new()] },
    });
    let rule = ci_common::record("_guard", row.id(), row.fields().expect("fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect());
    let mut b = replayed();
    write(&mut b, "base", "ann", None, vec![(None, Some(rule.clone())), (None, Some(note("a", 1))), (None, Some(note("b", 1)))]);
    let s = write(&mut b, "s", "sam", None, vec![(Some(rule.clone()), None), (None, Some(note("c", 1)))]);
    write(&mut b, "t", "tom", None, vec![(Some(note("a", 1)), None)]);
    let p = preview(&b, &request(RevertTarget::Sessions(vec![s]), "r"));
    let reasons: Vec<(&str, Severity)> = p.gate.report.reasons.iter().map(|r| (r.instance.code(), r.effective)).collect();
    assert_eq!(p.gate.report.verdict, Verdict::Reject, "{reasons:?}");
    assert!(reasons.contains(&("inv-violated", Severity::Reject)), "the restored rule's shortfall: {reasons:?}");
    let m = p.material.clone();
    let before = seen(&b);
    let got = apply(&mut b, &p, &m, &[]);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Rejected { .. }))), "{got:?}");
    assert_eq!(seen(&b), before);
}

/// Deleting a record with thousands of `_k` elements writes a history
/// entry per element; on the append-log backend the landing stays within
/// the admission the preview estimated.
#[cfg(unix)]
#[test]
fn atomic_concurrent_large_list_deletion_fits_its_admission() {
    use cretula::ce::Value;
    use cretula::storage::LogBackend;
    use cretula::storage::vfs::OsVfs;
    use replay_common::{at as file_at, edit, header_file};
    let items: Vec<Value> = (0..3000)
        .map(|i| Value::Map(vec![("_k".to_owned(), Value::Str(format!("0123456789ab-{}", i + 1))), ("v".to_owned(), Value::Int(i))]))
        .collect();
    let big = ci_common::record("notes", "big", vec![("items", Value::List(items)), ("w", Value::Int(1))]);
    let author = ci_common::hdr("ann", "big", &[("notes".to_owned(), "big".to_owned())], &[], None);
    let mut line = ci_common::Line::new(&[]);
    line.push_confirmed("B", "G", replay_common::T0 + 1, &[edit(header_file(&author)), edit(file_at("notes", "big", &[big]))], 8);
    let dir = std::env::temp_dir().join(format!("cretula-revert-big-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let mut b = LogBackend::create(OsVfs, &dir, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
    let oid = line.fake_hex("B");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    let req = request(RevertTarget::Sessions(vec![id_of(&author)]), "r");
    let first = gate::preview_revert_fixture(&b, &req, &[], T).expect("preview").expect("something to do");
    let claims = sign(&first.gate, &|c| gate::preview_revert_material_fixture(&b, &first.material, c, T).expect("again").gate);
    let p = gate::preview_revert_material_fixture(&b, &first.material, &claims, T).expect("again");
    assert!(p.gate.parts.size.kv_entries > 3000, "an entry per deleted element: {:?}", p.gate.parts.size);
    let got = gate::revert_apply_fixture(&mut b, &p.material, &p.gate.intent(), &claims, &at(T));
    let landed = got.map(|l| l.landed.commit);
    drop(b);
    // Opened again, the store holds the landed step.
    let reopened = landed.as_ref().ok().map(|_| {
        use cretula::storage::BackendRead;
        let path = cretula::storage::StorePath { dir: &dir, name: "s", store_uuid: UUID, genesis: ci_common::genesis() };
        let snap = cretula::storage::open_os(&path).expect("reopen");
        (snap.head().commit, replay_common::db_of(&snap).contains_key(&("notes".to_owned(), "big".to_owned())))
    });
    let _ = std::fs::remove_dir_all(&dir);
    let landed = landed.expect("a large deletion lands within its admission");
    assert_eq!(reopened, Some((landed, false)), "the reopened store is the landed one");
}

/// The base moves without the head (a reference the base pins): the
/// apply is Stale at that field and writes nothing.
#[cfg(unix)]
#[test]
fn atomic_concurrent_same_head_drift_is_stale() {
    use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let name = format!("proposal/{}", &p.material.session_id.to_hex()[..12]);
    {
        let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        let head = txn.head();
        commit::set_ref(&mut *txn, &name, head.commit).expect("ref");
        txn.commit(head, Durability::Full).expect("commit");
    }
    let before = seen(&b);
    assert_eq!(before.head.commit, p.gate.base.head, "the head did not move");
    let m = p.material.clone();
    let got = apply(&mut b, &p, &m, &claims);
    assert_eq!(stale_at(&got), Some(Some(format!("base.refs.{name}"))), "{got:?}");
    assert_eq!(seen(&b), before);
}

fn mask(b: &mut MemBackend, h: &Hash) {
    use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
    let masked = {
        let snap = b.snapshot().expect("snapshot");
        cretula::record::mask_bytes(&snap.object(h).expect("read").expect("object").bytes).expect("mask")
    };
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    txn.mask_object(h, &masked).expect("mask");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

/// A record outside the closing batch whose value is left
/// unproven (only a masked version holds it) is not done: the close is
/// refused.
#[cfg(unix)]
#[test]
fn restore_and_batch_close_refuses_a_partly_unproven_record() {
    let mut b = replayed();
    write(&mut b, "t", "bob", None, vec![(None, Some(note("b", 1)))]);
    let s = write(&mut b, "s", "ann", None, vec![(Some(note("b", 1)), Some(note("b", 2))), (None, Some(note("a", 1)))]);
    mask(&mut b, &hash(&note("b", 1)));
    let open = gate::preview_revert_fixture(&b, &batch(RevertTarget::Sessions(vec![s]), "o", &["a"], false), &[], T)
        .expect("preview")
        .expect("something");
    assert_eq!(open.details.progress.0, 0, "the unproven record is not done");
    let got = gate::preview_revert_fixture(&b, &batch(RevertTarget::Sessions(vec![s]), "close", &["a"], true), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("outside the closing batch")), "{got:?}");
    // Inside the closing batch it is not done either: no markers.
    let got = gate::preview_revert_fixture(&b, &batch(RevertTarget::Sessions(vec![s]), "close2", &["a", "b"], true), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("not proven in full")), "{got:?}");
}

/// A restore-at that can bring nothing back gives no
/// material and no "nothing to do": it names the records.
#[cfg(unix)]
#[test]
fn restore_and_batch_restore_at_with_nothing_provable() {
    let mut b = replayed();
    write(&mut b, "a1", "ann", None, vec![(None, Some(note("k", 1)))]);
    let t0 = tip_time(&b);
    write(&mut b, "a2", "bob", None, vec![(Some(note("k", 1)), Some(note("k", 2)))]);
    mask(&mut b, &hash(&note("k", 1)));
    let target = RevertTarget::RestoreAt { at_ms: t0, tables: Vec::new(), keys: vec![("notes".to_owned(), "k".to_owned())] };
    let got = gate::preview_revert_fixture(&b, &request(target.clone(), "r"), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("revert-unprovable") && what.contains("notes/k")), "{got:?}");
    // The outcome entry says it as a read-only result.
    match gate::preview_revert_outcome_fixture(&b, &request(target, "r"), &[], T).expect("outcome") {
        RevertOutcome::Unverified(d) => {
            assert_eq!(d.unprovable.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(), vec![("notes".to_owned(), "k".to_owned())]);
        }
        other => panic!("{other:?}"),
    }
}

/// A revert's confirmation that names another report does not
/// count at the landing.
#[cfg(unix)]
#[test]
fn proof_and_policy_confirmation_must_name_this_report() {
    let mut b = replayed();
    let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
    let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
    let other = preview(&b, &request(RevertTarget::Sessions(vec![a]), "other"));
    let wrong: Vec<SignedClaim> = claims
        .iter()
        .map(|c| {
            let mut body = ConfirmBody::read(&c.claim.body).expect("body");
            body.report_hash_seen = other.gate.report_hash;
            let claim = guard::confirm_claim(c.claim.subject.clone(), &c.claim.actor, c.claim.valid_ms, Hash([9; 32]), &body).expect("claim");
            ci_common::signed_claim(claim, if c.claim.actor == "owner" { ci_common::OWN } else { ci_common::MNT })
        })
        .collect();
    let wrong = if wrong.is_empty() {
        let c = confirm(&p.gate, "owner", ci_common::OWN, p.gate.time_ms - 5);
        let mut body = ConfirmBody::read(&c.claim.body).expect("body");
        body.report_hash_seen = other.gate.report_hash;
        let claim = guard::confirm_claim(c.claim.subject.clone(), "owner", c.claim.valid_ms, Hash([9; 32]), &body).expect("claim");
        vec![ci_common::signed_claim(claim, ci_common::OWN)]
    } else {
        wrong
    };
    // The preview agrees with the landing: the confirmation is left out of
    // the quorum, not approved and marked at once.
    let shown = gate::preview_revert_material_fixture(&b, &p.material, &wrong, T).expect("preview");
    assert!(shown.gate.confirmations.iter().any(|(_, s)| *s == gate::REPORT_MISMATCH));
    if !wrong.is_empty() && matches!(p.gate.report.verdict, Verdict::Confirm(_)) {
        assert_ne!(shown.gate.approval, Approval::Approved, "{:?}", shown.gate.confirmations);
    }
    let before = seen(&b);
    let m = p.material.clone();
    let got = apply(&mut b, &p, &m, &wrong);
    assert!(
        matches!(&got, Err(LocalRefusal::Gate(Refusal::Confirmations(states))) if states.iter().any(|(_, s)| *s == gate::REPORT_MISMATCH)),
        "{got:?}"
    );
    assert_eq!(seen(&b), before);
}

/// The restore-at proof takes one nominal header declaring
/// exactly the step's writes; a second new header is refused.
#[cfg(unix)]
#[test]
fn restore_and_batch_restore_at_proof_is_exact() {
    use cretula::guard::revert;
    use cretula::guard::{Committer, Snapshot, Version, WriteOp};
    let mut b = replayed();
    write(&mut b, "a1", "ann", None, vec![(None, Some(note("k", 1)))]);
    let t0 = tip_time(&b);
    write(&mut b, "a2", "bob", None, vec![(Some(note("k", 1)), Some(note("k", 2)))]);
    let target = RevertTarget::RestoreAt { at_ms: t0, tables: Vec::new(), keys: vec![("notes".to_owned(), "k".to_owned())] };
    let p = preview(&b, &request(target, "r"));
    let m = &p.material;
    let base: Snapshot = BTreeMap::from([(("notes".to_owned(), "k".to_owned()), Version::Full(note("k", 2)))]);
    let mut ops = vec![WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), m.header.id.clone()), Version::Full(m.header.clone()))];
    for o in &m.operations {
        ops.push(WriteOp::Replace(o.key.clone(), Version::Full(o.after.clone().expect("a version"))));
    }
    let s = b.snapshot().expect("snapshot");
    let check = |ops: &[WriteOp]| {
        let step = guard::materialize(&base, ops, Committer::Local(m.session_id)).expect("materialize");
        revert::replay_demotion(&*s, &step, &[], Some(&p.gate.report.op), &BTreeSet::new()).expect("proof")
    };
    assert!(check(&ops).proven(), "the engine's own step");
    let extra = t4b_common::header_record(&revert_header("extra"));
    let mut more = ops.clone();
    more.push(WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), extra.id.clone()), Version::Full(extra)));
    assert!(!check(&more).proven(), "a second new header");
    // One header that declares the same writes but carries a proposal: the
    // local entry refuses such a header, so the proof does too.
    let mut h = Session::from_record(&m.header).expect("header");
    h.proposal_hash = Some(Hash([3; 32]));
    let rec = t4b_common::header_record(&h);
    let id = h.id().expect("id");
    let mut with_proposal = vec![WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), rec.id.clone()), Version::Full(rec))];
    with_proposal.extend(ops[1..].iter().cloned());
    let step = guard::materialize(&base, &with_proposal, Committer::Local(id)).expect("materialize");
    let op = guard::Op { kind: OpKind::Revert, params: Vec::new(), entry: Entry::RestoreAt, args: p.gate.report.op.args.clone() };
    assert!(!revert::replay_demotion(&*s, &step, &[], Some(&op), &BTreeSet::new()).expect("proof").proven(), "a proposal header");
}

/// Version 1 batch arguments, byte for byte with `test_e8_ref.py`
/// (`test_revert_batch_args`).
#[test]
fn restore_and_batch_args_vector() {
    let op = guard::Op {
        kind: OpKind::Revert,
        params: Vec::new(),
        entry: Entry::RevertSessions,
        args: OpArgs::RevertBatch {
            sessions: vec![Hash([0xCD; 32]), Hash([0xAB; 32])],
            records: vec![("b".to_owned(), "1".to_owned()), ("A".to_owned(), "2".to_owned())],
            last: false,
        },
    };
    let bytes = cretula::ce::encode(&op.to_value().expect("op")).expect("ce");
    let hex: String = bytes.iter().map(|x| format!("{x:02x}")).collect();
    assert_eq!(hex, REVERT_BATCH_OP_HEX);
    let dup = guard::Op { args: OpArgs::RevertBatch { sessions: vec![Hash([1; 32]), Hash([1; 32])], records: vec![("t".to_owned(), "i".to_owned())], last: true }, ..op.clone() };
    assert!(dup.to_value().is_err(), "sessions are strictly ascending");
    let empty = guard::Op { args: OpArgs::RevertBatch { sessions: vec![Hash([1; 32])], records: Vec::new(), last: true }, ..op };
    assert!(empty.to_value().is_err(), "a batch names its records");
}

const REVERT_BATCH_OP_HEX: &str = "0804046b696e64050672657665727406706172616d73070005656e747279050f7265766572742d73657373696f6e7304617267730704030207020620abababababababababababababababababababababababababababababababab0620cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd07020702050141050132070205016205013101";

/// A revert batch's confirmation names its own report; one
/// signed for batch A is left out of batch B's quorum (`report-mismatch`),
/// in the preview and the landing alike, and B writes nothing.
#[test]
fn a_batch_confirmation_does_not_count_for_another_batch() {
    let mut b = replayed();
    let s = write(&mut b, "s", "ann", None, vec![(None, Some(note("a", 1))), (None, Some(note("b", 1)))]);
    let target = || RevertTarget::Sessions(vec![s]);
    let (pa, own) = signed(&b, &batch(target(), "ba", &["a"], false));
    let ca = if own.is_empty() { vec![confirm(&pa.gate, "owner", ci_common::OWN, pa.gate.time_ms - 5)] } else { own.clone() };
    let pb = preview(&b, &batch(target(), "bb", &["b"], false));
    assert_ne!(pa.gate.report_hash, pb.gate.report_hash);
    let shown = gate::preview_revert_material_fixture(&b, &pb.material, &ca, T).expect("preview");
    assert!(shown.gate.confirmations.iter().all(|(_, s)| *s == gate::REPORT_MISMATCH), "{:?}", shown.gate.confirmations);
    let before = seen(&b);
    let got = apply(&mut b, &shown, &pb.material, &ca);
    assert!(
        matches!(&got, Err(LocalRefusal::Gate(Refusal::Confirmations(states))) if states.iter().all(|(_, s)| *s == gate::REPORT_MISMATCH)),
        "{got:?}"
    );
    assert_eq!(seen(&b), before);
    let again = gate::preview_revert_material_fixture(&b, &pa.material, &own, T).expect("preview");
    apply(&mut b, &again, &pa.material, &own).expect("batch A lands on its own confirmations");
}

/// `main` moved under the writer lock, the head kept: a revert is
/// Stale at `base.main` (not the full read's Invalid), nothing written.
#[test]
fn a_moved_main_stales_a_revert_under_the_lock() {
    use cretula::storage::{Backend, Durability, LocalChange, SpaceBudget, WriteClass};
    for remove in [false, true] {
        let mut b = replayed();
        let a = write(&mut b, "a", "ann", None, vec![(None, Some(note("a", 1)))]);
        let (p, claims) = signed(&b, &request(RevertTarget::Sessions(vec![a]), "r"));
        let head = seen(&b).head.commit;
        let after = std::cell::RefCell::new(None);
        let hook = |be: &mut dyn Backend| -> cretula::Result<()> {
            let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(1 << 16))?;
            txn.set_local(if remove {
                LocalChange::DeleteRef { name: "main".to_owned() }
            } else {
                LocalChange::SetRef { name: "main".to_owned(), target: head }
            })?;
            let h = txn.head();
            txn.commit(h, Durability::Full)?;
            *after.borrow_mut() = Some(seen(&*be));
            Ok(())
        };
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&hook), ..LocalHooks::default() };
        let got = gate::revert_apply_fixture(&mut b, &p.material, &p.gate.intent(), &claims, &hooks);
        assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Stale { at: Some(at) })) if at == "base.main"), "remove {remove}: {got:?}");
        assert_eq!(Some(seen(&b)), after.into_inner());
    }
}
