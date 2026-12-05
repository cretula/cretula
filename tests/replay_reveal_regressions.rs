// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Regression cases for the formal replay's judging of records that an
//! outer purge hold hid and a later release reveals. Every case runs
//! through the formal entries (`replay::formal_options`, `j1_ci::check`,
//! `j1_ci::publish`), never a hand-made `Options`.
//!
//! Every history is built in memory; the CI and publish cases write it to a
//! throw-away Git repository. Every key is a fixed test seed and is test
//! only.

#![cfg(feature = "store")]
// The helpers below serve the Unix-only cases too; elsewhere some go unused.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;

use std::collections::BTreeSet;
use std::path::Path;

use cretula::ce::Value;
use cretula::commit::SESSIONS_TABLE;
use cretula::evidence::{Claim, Sig, SignedClaim, Subject};
use cretula::gitsrc::Oid;
use cretula::guard::authorization::Approval;
use cretula::guard::gate::{self, LocalHooks, LocalPreview};
use cretula::guard::revert::{RevertRequest, RevertTarget, Scope};
use cretula::guard::{self, ConfirmBody, GroupKey, Severity};
use cretula::hash::sha256::sha256;
use cretula::j1_ci::{self, CheckOutcome, CheckRequest, PublishRequest, RefreshError};
use cretula::j1_state::{self, HoldState};
use cretula::record::Record;
use cretula::replay::{self, LoadReport, PendingKind};
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{BackendRead, ReadStore, Repr};
use cretula::systables::{self, REPORTS_TABLE, Revert, SystemRecord};
use cretula::Hash;

use ci_common::{Edit, Line, OWN, Repo, STRANGER, anchor_edit, epk, genesis, genesis_statement, hdr, insert_step, keys_of, sig_over};
use e4_common::{public_key, seed};
use replay_common::{T0, at, edit, header_file};

/// The candidate's `--now-ms`: well after every Git time of the fixtures.
const NOW: i64 = (T0 + 1_000) * 1000;
/// A second owner key the anchor rotates to.
const OWN2: u8 = 0x23;
const UUID: [u8; 16] = [77; 16];
/// The time of the local revert previews.
const T: i64 = T0 * 1000 + 120_000;

// ---------------------------------------------------------------- fixtures

fn secret() -> Record {
    ci_common::record("notes", "secret", vec![("name", Value::Str("zq-reveal-purge-81".into())), ("w", Value::Int(1))])
}

fn hash_of(r: &Record) -> Hash {
    r.hash().expect("hash")
}

fn session_of(tag: &str) -> Hash {
    Hash(sha256(format!("reveal-regress/{tag}").as_bytes()))
}

/// A `purge` of `targets` by `actor`, signed by `key` (none: unsigned).
fn purge_of(targets: &[(&str, &str, Hash)], actor: &str, key: Option<u8>, tag: &str) -> SignedClaim {
    let list = Value::List(
        targets
            .iter()
            .map(|(t, i, h)| Value::List(vec![Value::Str((*t).to_owned()), Value::Str((*i).to_owned()), Value::Bytes(h.0.to_vec())]))
            .collect(),
    );
    let claim = Claim {
        kind: "purge".to_owned(),
        subject: Subject::Change(Hash(sha256(tag.as_bytes()))),
        actor: actor.to_owned(),
        valid_ms: 1_000,
        body: vec![("reason".to_owned(), Value::Str("privacy".into())), ("targets".to_owned(), list)],
        session: session_of(tag),
        supersedes: None,
    };
    match key {
        Some(k) => ci_common::signed_claim(claim, k),
        None => SignedClaim { sig: None, claim },
    }
}

fn owner_purge(r: &Record, tag: &str) -> SignedClaim {
    purge_of(&[(r.table.as_str(), r.id.as_str(), hash_of(r))], "owner", Some(OWN), tag)
}

/// A purge the owner's name carries with a key the anchor does not list.
fn bad_key_purge(r: &Record, tag: &str) -> SignedClaim {
    purge_of(&[(r.table.as_str(), r.id.as_str(), hash_of(r))], "owner", Some(STRANGER), tag)
}

/// The owner's retraction of `target`, in the claim session `session`.
fn retract_in(target: Hash, session: Hash) -> SignedClaim {
    ci_common::signed_claim(
        Claim {
            kind: "retract".to_owned(),
            subject: Subject::Claim(target),
            actor: "owner".to_owned(),
            valid_ms: 2_000,
            body: vec![("reason".to_owned(), Value::Str("wrong".into()))],
            session,
            supersedes: Some(target),
        },
        OWN,
    )
}

fn retract_of(target: Hash, tag: &str) -> SignedClaim {
    retract_in(target, session_of(tag))
}

fn id(c: &SignedClaim) -> Hash {
    c.claim.id().expect("claim id")
}

/// The `_claims` record of `c`, with nonces fixed by its id.
fn claim_record(c: &SignedClaim) -> Record {
    let tag = id(c).to_hex();
    let fields = c
        .fields()
        .expect("claim fields")
        .into_iter()
        .enumerate()
        .map(|(i, (name, value))| {
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&sha256(format!("claim/{tag}/{}", i + 1).as_bytes())[..16]);
            cretula::record::Field { name, nonce, value }
        })
        .collect();
    let rec = Record { table: "_claims".to_owned(), id: tag, fields };
    assert_eq!(SignedClaim::from_record(&rec).expect("reads back").claim.id().expect("id"), id(c));
    rec
}

fn claim_path(c: &SignedClaim) -> String {
    let (scope, name) = cretula::systables::session_bucket(&c.claim.session);
    format!("db/_claims/{scope}/{name}.vtx")
}

/// The file of `c` (one claim per session bucket).
fn put(c: &SignedClaim) -> Edit {
    let (scope, _) = cretula::systables::session_bucket(&c.claim.session);
    (claim_path(c), Some(replay_common::file("_claims", &scope, &[claim_record(c)])))
}

/// The file of `c` removed.
fn gone(c: &SignedClaim) -> Edit {
    (claim_path(c), None)
}

/// ada's step that brings `recs` in the file `scope`.
fn notes_in(scope: &str, recs: &[Record]) -> Vec<Edit> {
    vec![edit(header_file(&hdr("ada", scope, &keys_of(recs), &[], None))), edit(at("notes", scope, recs))]
}

fn mem() -> MemBackend {
    MemBackend::new(j1_ci::backend_config(genesis())).expect("mem")
}

/// Replays `line` up to `name` into `b` (from where `b` stands).
fn to(b: &mut MemBackend, line: &Line, name: &str) -> LoadReport {
    let mut src = line.g.clone();
    replay::load_git(b, &mut src, &line.fake_hex(name), &replay::formal_options(1)).unwrap_or_else(|e| panic!("{name}: {e:?}"))
}

fn open_holds(r: &dyn BackendRead) -> usize {
    replay::open_pending(r).expect("open").iter().filter(|p| p.kind == PendingKind::PurgeHeld).count()
}

fn held(b: &MemBackend) -> usize {
    open_holds(&*b.snapshot().expect("s"))
}

fn open_kinds(r: &dyn BackendRead) -> BTreeSet<u8> {
    replay::open_pending(r).expect("open").iter().map(|p| p.kind.code()).collect()
}

fn repr_in(b: &MemBackend, h: &Hash) -> Option<Repr> {
    b.snapshot().expect("s").object(h).expect("object").map(|o| o.repr)
}

fn hold_in(b: &MemBackend, claim: &Hash) -> Option<HoldState> {
    let s = b.snapshot().expect("s");
    let gate = replay::state(&*s).expect("state").expect("replayed").gate;
    j1_state::hold_leaves(&*s, &gate).expect("holds").into_iter().find(|(c, _)| c == claim).map(|(_, l)| l.state)
}

fn oid(repo: &Repo, name: &str) -> Oid {
    Oid::from_hex(&repo.hex(name)).expect("oid")
}

/// Replays `name` of `repo` (a real Git repository) into a new store.
fn from_git(repo: &Repo, name: &str) -> MemBackend {
    let mut b = mem();
    let mut git = cretula::gitsrc::Git::open(&repo.dir).expect("git");
    replay::load_git(&mut b, &mut git, &repo.hex(name), &replay::formal_options(1)).expect("replay from git");
    b
}

fn check(repo: &Repo) -> CheckOutcome {
    j1_ci::check(&CheckRequest {
        repo: &repo.dir,
        base: &oid(repo, "B"),
        head: &oid(repo, "H"),
        merge: &oid(repo, "M"),
        now_ms: NOW,
        genesis: genesis(),
        store: None,
    })
}

fn kinds(entries: &[(Hash, u8)]) -> BTreeSet<u8> {
    entries.iter().map(|(_, k)| *k).collect()
}

/// The publish replay of `name` with `name` as the trusted main.
fn publish_at(repo: &Repo, name: &str) -> Result<j1_ci::Published, RefreshError> {
    let out = repo.scratch("formal.vlog");
    let got = j1_ci::publish(&PublishRequest {
        repo: &repo.dir,
        oid: &oid(repo, name),
        main: &oid(repo, name),
        trust: &ci_common::trust_record(false),
        previous: None,
        out: &out,
        now_ms: NOW,
        genesis: genesis(),
    });
    if let Some(d) = out.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
    got
}

/// ada's step that brings `claims`, each declared in its header (with the
/// confirmations the step asks of it, `n` numbering their sessions).
fn claims_step(line: &mut Line, name: &str, parent: &str, secs: i64, claims: &[&SignedClaim], n: i64) {
    let touched: Vec<(String, String)> = claims.iter().map(|c| ("_claims".to_owned(), id(c).to_hex())).collect();
    let mut e = vec![edit(header_file(&hdr("ada", &format!("claims-{name}"), &touched, &[], None)))];
    e.extend(claims.iter().map(|c| put(c)));
    line.push_confirmed(name, parent, secs, &e, n);
}

fn rotation_edit() -> Edit {
    let s0 = genesis_statement(OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.owner_keys = vec![epk(OWN2)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    let mut sigs = vec![sig_over(OWN, &msg), sig_over(OWN2, &msg)];
    sigs.sort_by_key(|g| g.key().bytes());
    s1.sigs = sigs;
    anchor_edit(&[s0, s1])
}

// ---------------------------------------------------------------- bad signatures

/// The history `D, O, I, B, H` and the merge `M`: an unauthorized purge `O`
/// hides the row of the purge `I` (signed with a key off the anchor); `B`
/// carries the owner's retraction of `I` (or nothing, without
/// `retracted`); `H` is the owner's retraction of `O`, which reveals `I`.
fn hidden_bad_signature(retracted: bool) -> Repo {
    let x = secret();
    let i = bad_key_purge(&x, "bs-i");
    let row = claim_record(&i);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "bs-o");
    let ro = retract_of(id(&o), "bs-ro");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "O", "D", T0 + 20, &[&o], 200);
    claims_step(&mut line, "I", "O", T0 + 30, &[&i], 210);
    if retracted {
        claims_step(&mut line, "B", "I", T0 + 40, &[&retract_of(id(&i), "bs-ri")], 220);
    } else {
        line.push("B", "I", T0 + 40, &insert_step("ada", "b", 1));
    }
    claims_step(&mut line, "H", "B", T0 + 50, &[&ro], 230);
    line.merge("M", "B", "H", T0 + 60, &[put(&ro)]);
    line.materialize()
}

/// A purge with a bad signature, hidden by an outer hold when it arrives,
/// opens `BadSignature` (19) when the hold is released, as it does when it
/// arrives in the open: the CI check and the publish replay refuse, also
/// when the owner's retraction already closed the purge's own hold.
#[test]
fn a_bad_signature_revealed_by_a_release_opens_bad_signature() {
    for retracted in [false, true] {
        let repo = hidden_bad_signature(retracted);
        let b = from_git(&repo, "H");
        let s = b.snapshot().expect("s");
        let bad = PendingKind::BadSignature.code();
        assert!(open_kinds(&*s).contains(&bad), "retracted {retracted}: {:?}", open_kinds(&*s));
        if retracted {
            assert_eq!(open_holds(&*s), 0, "the retraction closed the purge's own hold: 19 is the only entry");
        }
        let got = check(&repo);
        assert!(kinds(&got.new_blocking).contains(&bad), "retracted {retracted}: {:?}", got.new_blocking);
        assert_ne!(cretula::j1_git::outer(&got.causes).0, 0, "retracted {retracted}: the check fails");
        assert_eq!(publish_at(&repo, "H").err(), Some(RefreshError::Ticket), "retracted {retracted}: no ticket");
    }
}

// ---------------------------------------------------------------- two versions of one claim

/// A valid owner purge of the secret and a second version of the same claim
/// (a forged signature of `OWN2`, or none), the pair chosen so that the
/// valid version's record hash sorts after the other's: the order versions
/// are stored in, not their hashes, decides which is judged.
fn two_versions(unsigned: bool) -> (SignedClaim, SignedClaim) {
    let x = secret();
    for n in 0..512 {
        let valid = owner_purge(&x, &format!("dup-{n}"));
        let sig = if unsigned { None } else { Some(Sig::ed25519(public_key(&seed(OWN2)), [0u8; 64])) };
        let other = SignedClaim { sig, claim: valid.claim.clone() };
        assert_eq!(id(&valid), id(&other), "one claim id");
        if hash_of(&claim_record(&valid)) > hash_of(&claim_record(&other)) {
            return (valid, other);
        }
    }
    panic!("no pair in order");
}
/// The history where an unauthorized purge `O` names both stored versions
/// of the claim `C`; the owner's retraction of `O` reveals them; `rotate`
/// moves the owner key off `C`'s signer; then the target arrives.
fn two_versions_store(valid_first: bool, unsigned: bool, rotate: bool) -> (MemBackend, Hash, Hash) {
    let x = secret();
    let (valid, other) = two_versions(unsigned);
    let cid = id(&valid);
    let (rv, ro_) = (claim_record(&valid), claim_record(&other));
    let o = purge_of(&[("_claims", cid.to_hex().as_str(), hash_of(&rv)), ("_claims", cid.to_hex().as_str(), hash_of(&ro_))], "owner", None, "dup-o");
    let release = retract_of(id(&o), "dup-ro");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "O", "G", T0 + 10, &[&o], 300);
    let (first, second) = if valid_first { (&valid, &other) } else { (&other, &valid) };
    claims_step(&mut line, "V1", "O", T0 + 20, &[first], 310);
    claims_step(&mut line, "V2", "V1", T0 + 30, &[second], 320);
    claims_step(&mut line, "RO", "V2", T0 + 40, &[&release], 330);
    let mut last = "RO";
    if rotate {
        line.push("K", "RO", T0 + 50, &[rotation_edit()]);
        last = "K";
    }
    line.push("W", last, T0 + 60, &notes_in("w", std::slice::from_ref(&x)));
    let mut b = mem();
    to(&mut b, &line, "RO");
    assert_eq!(held(&b), 1, "only the purge `C` waits for its target");
    to(&mut b, &line, "W");
    (b, cid, hash_of(&x))
}

/// Two stored versions of one claim, both named by an outer hold, are
/// judged as one: the version stored first decides. When that is the
/// owner's valid version, a forged or unsigned copy stored after it does not
/// block it: it masks the target that arrives later while its signer is in
/// force, and is held (not masked) once the anchor drops that signer. When
/// the forged or unsigned copy was stored first it is the one judged and
/// failed: nothing is masked and the hold stays open.
#[test]
fn two_versions_of_one_purge_never_lend_each_other_a_signer() {
    for unsigned in [false, true] {
        for valid_first in [true, false] {
            for rotate in [false, true] {
                let (b, cid, vx) = two_versions_store(valid_first, unsigned, rotate);
                let case = format!("unsigned {unsigned}, valid stored first {valid_first}, rotated {rotate}");
                if valid_first && !rotate {
                    assert_eq!(repr_in(&b, &vx), Some(Repr::Masked), "{case}: the valid version is not blocked by the other");
                    assert_eq!(hold_in(&b, &cid), Some(HoldState::Masked), "{case}");
                    assert_eq!(held(&b), 0, "{case}");
                } else {
                    assert_eq!(repr_in(&b, &vx), Some(Repr::Full), "{case}: nothing is masked");
                    assert_eq!(hold_in(&b, &cid), Some(HoldState::Open), "{case}");
                    assert_eq!(held(&b), 1, "{case}");
                }
            }
        }
    }
}
// ---------------------------------------------------------------- a revert lifted in the revealing step

/// The Git edit that holds exactly `rec` (its nonces kept).
fn dump(rec: &Record) -> Edit {
    if !rec.table.starts_with('_') {
        return edit(at(&rec.table, &rec.id, std::slice::from_ref(rec)));
    }
    let scope = if rec.table == SESSIONS_TABLE {
        systables::month_scope(Session::from_record(rec).expect("header").started_ms)
    } else {
        systables::id_scope(&rec.table, &rec.id).expect("scope")
    };
    let path = format!("db/{}/{scope}/{}.vtx", rec.table, &rec.id[..12]);
    (path, Some(replay_common::file(&rec.table, &scope, std::slice::from_ref(rec))))
}

fn record_at(b: &MemBackend, key: &(String, String)) -> Record {
    let s = b.snapshot().expect("snapshot");
    let h = *replay_common::db_of(&*s).get(key).expect("present");
    Record::decode(&s.object(&h).expect("read").expect("object").bytes).expect("record")
}

fn confirm(p: &LocalPreview, actor: &str, signer: u8, valid_ms: i64) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own))
        .expect("impacts")
        .iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
        .collect();
    let body = ConfirmBody {
        max_severity: Severity::Critical,
        bounds,
        expires_ms: None,
        report_hash_seen: p.report_hash,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, Hash([4; 32]), &body).expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

fn both(p: &LocalPreview) -> Vec<SignedClaim> {
    let t = p.time_ms;
    vec![confirm(p, "owner", OWN, t - 5), confirm(p, "maintainer", ci_common::MNT, t - 6)]
}

/// A local revert of the session `w`, previewed, confirmed, and landed on
/// `b`, dumped as the edits of one Git commit.
fn landed_as_git(b: &mut MemBackend, w: Hash) -> (LocalPreview, Vec<Edit>) {
    let mut header = hdr("fixer", "r", &[], &[], None);
    header.kind = SessionKind::Revert;
    header.scope = None;
    let req = RevertRequest { target: RevertTarget::Sessions(vec![w]), scope: Scope::Whole, reason: "mistake".to_owned(), header };
    let first = gate::preview_revert_fixture(&*b, &req, &[], T).expect("preview").expect("something");
    let again = |c: &[SignedClaim]| gate::preview_revert_material_fixture(&*b, &first.material, c, T).expect("again");
    let owner = both(&first.gate)[..1].to_vec();
    let claims = if again(&owner).gate.approval == Approval::Approved { owner } else { both(&first.gate) };
    let p = again(&claims);
    let hooks = LocalHooks { now_ms: Some(T), ..LocalHooks::default() };
    let landed = gate::revert_apply_fixture(b, &p.material, &p.gate.intent(), &claims, &hooks).expect("lands");
    let mut edits = vec![dump(&p.material.header)];
    for o in &p.material.operations {
        edits.push(dump(o.after.as_ref().expect("these cases delete nothing")));
    }
    let mut claims: std::collections::BTreeMap<Hash, Vec<Record>> = std::collections::BTreeMap::new();
    for key in &landed.landed.added {
        let rec = record_at(b, key);
        match key.0.as_str() {
            REPORTS_TABLE => edits.push(dump(&rec)),
            systables::CLAIMS_TABLE => {
                let session = SignedClaim::from_record(&rec).expect("claim").claim.session;
                claims.entry(session).or_default().push(rec);
            }
            _ => edits.push(dump(&rec)),
        }
    }
    for (session, mut recs) in claims {
        recs.sort_by(|a, b| a.id.cmp(&b.id));
        let (scope, name) = systables::session_bucket(&session);
        edits.push((format!("db/_claims/{scope}/{name}.vtx"), Some(replay_common::file(systables::CLAIMS_TABLE, &scope, &recs))));
    }
    (p.gate, edits)
}

fn plain_header(actor: &str, tag: &str) -> Session {
    let mut h = hdr(actor, tag, &[], &[], None);
    h.scope = None;
    h
}

/// Both retractions (of the outer purge and of the inner purge) belong to a
/// session a revert marker names, so neither counts. A step that removes
/// the marker (confirmed) lets the first release the outer hold; the inner
/// purge it reveals is then judged with the marks the step left, so the
/// second counts too: the inner purge is released and masks nothing.
#[cfg(unix)]
#[test]
fn a_step_that_lifts_a_revert_judges_the_revealed_purge_under_the_lifted_marks() {
    let x = secret();
    let vx = hash_of(&x);
    let i = owner_purge(&x, "lift-i");
    let row = claim_record(&i);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "lift-o");
    let bad = ci_common::record("notes", "x", vec![("body", Value::Str("a\u{fffd}b".to_owned()))]);
    let good = ci_common::record("notes", "x", vec![("body", Value::Str("ab".to_owned()))]);
    let mut work = hdr("ann", "lift-w", &[("notes".to_owned(), "x".to_owned())], &[], None);
    work.scope = None;
    let w = work.id().expect("id");
    let ro = retract_in(id(&o), w);
    let ri = retract_in(id(&i), w);
    let base = || {
        let mut line = Line::new(&[edit(at("notes", "x", std::slice::from_ref(&bad)))]);
        line.push_confirmed("A", "G", T0 + 1, &[edit(header_file(&work)), edit(at("notes", "x", std::slice::from_ref(&good)))], 8);
        line
    };
    // The revert is landed locally on a history without the holds (a local
    // preview refuses claims it cannot read), and its commit is replayed on
    // the history with them.
    let (edits, marker_path) = {
        let plain = base();
        let mut local = MemBackend::new(replay::engine_config(UUID, genesis())).expect("backend");
        let mut src = plain.g.clone();
        replay::load_git(&mut local, &mut src, &plain.fake_hex("A"), &replay::formal_options(1)).expect("replay");
        let (p, edits) = landed_as_git(&mut local, w);
        let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
        let (path, _) = dump(&record_at(&local, &(systables::REVERTS_TABLE.to_owned(), marker.id().expect("id").to_hex())));
        (edits, path)
    };
    let mut line = base();
    line.push("R", "A", T0 + 300, &edits);
    line.push("D", "R", T0 + 310, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "O", "D", T0 + 320, &[&o], 200);
    claims_step(&mut line, "I", "O", T0 + 330, &[&i], 210);
    let touched = vec![("_claims".to_owned(), id(&ro).to_hex()), ("_claims".to_owned(), id(&ri).to_hex())];
    line.push_confirmed("C", "I", T0 + 340, &[edit(header_file(&hdr("ada", "lift-c", &touched, &[], None))), ci_common::claims_edit(&[ro, ri])], 240);
    line.push_confirmed("U", "C", T0 + 400, &[edit(header_file(&plain_header("kim", "lift-u"))), (marker_path, None)], 50);

    let mut b = mem();
    to(&mut b, &line, "C");
    assert_eq!(held(&b), 1, "the retractions of a reverted session release nothing");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Open));
    let rep = to(&mut b, &line, "U");
    assert!(rep.steps[0].e8.as_ref().is_some_and(|e| e.releases), "the marker's removal is released: {:?}", rep.steps[0].e8);
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released), "the outer hold is released");
    assert_eq!(hold_in(&b, &id(&i)), Some(HoldState::Released), "the inner purge is judged with its retraction counting");
    assert_eq!(repr_in(&b, &vx), Some(Repr::Full), "the retracted purge masks nothing");
    assert_eq!(held(&b), 0);
}
// ---------------------------------------------------------------- a stamped retraction revealed

/// The history `R, O, H` (`RO` next): the owner's retraction `R2` of the
/// waiting purge `H2` arrives and is stamped; the outer hold `O` then hides
/// `R2`'s row; `H2` arrives and opens its hold, as the hidden retraction is
/// out of sight.
fn hidden_retraction() -> (Line, SignedClaim, SignedClaim, SignedClaim) {
    let x = secret();
    let h2 = owner_purge(&x, "rr-h2");
    let r2 = retract_of(id(&h2), "rr-r2");
    let row = claim_record(&r2);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "rr-o");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "R", "G", T0 + 10, &[&r2], 400);
    claims_step(&mut line, "O", "R", T0 + 20, &[&o], 410);
    claims_step(&mut line, "H", "O", T0 + 30, &[&h2], 420);
    (line, h2, r2, o)
}

/// A retraction that was stamped before an outer hold hid it counts again
/// in the step that releases that hold: the purge it retracts is released
/// then, not left open (which would refuse the publish replay).
#[test]
fn a_stamped_retraction_released_by_an_outer_hold_releases_its_target_at_once() {
    let (mut line, h2, _, o) = hidden_retraction();
    claims_step(&mut line, "RO", "H", T0 + 40, &[&retract_of(id(&o), "rr-ro")], 430);
    let mut b = mem();
    to(&mut b, &line, "H");
    assert_eq!(held(&b), 2, "the outer hold and the purge whose retraction it hides");
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Open));
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Released), "released in the same step");
    assert_eq!(held(&b), 0, "nothing stays open");
    let repo = line.materialize();
    assert!(publish_at(&repo, "RO").is_ok(), "the line publishes");
}

/// The step after the release deletes the retraction's file and brings the
/// purge's target: the purge was released already, so the target is not
/// masked.
#[test]
fn a_released_retraction_deleted_with_the_target_arriving_masks_nothing() {
    let x = secret();
    let (mut line, h2, r2, o) = hidden_retraction();
    claims_step(&mut line, "RO", "H", T0 + 40, &[&retract_of(id(&o), "rr-ro")], 430);
    let mut next = notes_in("n", std::slice::from_ref(&x));
    next.push(gone(&r2));
    line.push_confirmed("N", "RO", T0 + 50, &next, 440);
    let mut b = mem();
    to(&mut b, &line, "N");
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Released));
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
}

/// One outer hold hides both a retraction (stamped before) and the purge it
/// retracts (never stamped), and the retraction's file is deleted before
/// the hold is released. The release reveals both in one step: the purge is
/// released by the retraction, and masks nothing when its target arrives.
#[test]
fn a_release_revealing_a_purge_and_its_deleted_retraction_releases_the_purge() {
    let x = secret();
    let h2 = owner_purge(&x, "pr-h2");
    let r2 = retract_of(id(&h2), "pr-r2");
    let (row_r, row_h) = (claim_record(&r2), claim_record(&h2));
    let o = purge_of(&[("_claims", row_r.id.as_str(), hash_of(&row_r)), ("_claims", row_h.id.as_str(), hash_of(&row_h))], "owner", None, "pr-o");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "R", "G", T0 + 10, &[&r2], 700);
    claims_step(&mut line, "O", "R", T0 + 20, &[&o], 710);
    claims_step(&mut line, "H", "O", T0 + 30, &[&h2], 720);
    line.push("X", "H", T0 + 40, &[gone(&r2)]);
    claims_step(&mut line, "RO", "X", T0 + 50, &[&retract_of(id(&o), "pr-ro")], 730);
    line.push("W", "RO", T0 + 60, &notes_in("w", std::slice::from_ref(&x)));
    let mut b = mem();
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Released), "judged with the retraction in the step that reveals both");
    to(&mut b, &line, "W");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
}

// ---------------------------------------------------------------- reveal before mask

/// ada's step that brings `claims` and the notes `recs` (file `scope`)
/// under one header.
#[allow(clippy::too_many_arguments)]
fn claims_and_notes(line: &mut Line, name: &str, parent: &str, secs: i64, claims: &[&SignedClaim], scope: &str, recs: &[Record], n: i64) {
    let mut touched: Vec<(String, String)> = claims.iter().map(|c| ("_claims".to_owned(), id(c).to_hex())).collect();
    touched.extend(keys_of(recs));
    let mut e = vec![edit(header_file(&hdr("ada", &format!("both-{name}"), &touched, &[], None)))];
    e.extend(claims.iter().map(|c| put(c)));
    e.push(edit(at("notes", scope, recs)));
    line.push_confirmed(name, parent, secs, &e, n);
}

/// The step that releases the outer hold also brings the target of the
/// purge whose retraction that hold hid: the retraction is judged before
/// anything is masked, so the purge is released and the target stays.
#[test]
fn a_target_arriving_with_the_release_of_its_hidden_retraction_masks_nothing() {
    let x = secret();
    let (mut line, h2, _, o) = hidden_retraction();
    let ro = retract_of(id(&o), "rr-ro");
    claims_and_notes(&mut line, "RO", "H", T0 + 40, &[&ro], "n", std::slice::from_ref(&x), 430);
    let mut b = mem();
    to(&mut b, &line, "H");
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Open));
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Released), "the hidden retraction counts in the step that reveals it");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
    assert_eq!(held(&b), 0);
}

/// Without a retraction the same step masks at once: the target arrives
/// with the release of an unrelated outer hold.
#[test]
fn a_target_arriving_with_an_unrelated_release_is_masked_in_that_step() {
    let x = secret();
    let h2 = owner_purge(&x, "um-h2");
    let other = ci_common::record("notes", "other", vec![("w", Value::Int(3))]);
    let o = purge_of(&[("notes", "other", hash_of(&other))], "owner", None, "um-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&other)));
    claims_step(&mut line, "O", "D", T0 + 20, &[&o], 500);
    claims_step(&mut line, "H", "O", T0 + 30, &[&h2], 510);
    claims_and_notes(&mut line, "RO", "H", T0 + 40, &[&retract_of(id(&o), "um-ro")], "n", std::slice::from_ref(&x), 520);
    let mut b = mem();
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Masked), "masked in the same step");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Masked));
    assert_eq!(held(&b), 0);
}

/// Two rounds: the release of `O` reveals a deleted, stamped retraction
/// `R2` of the purge `H2` and the retraction `RQ` of the hold `Q` that hides
/// `H2`'s row; `H2` itself is revealed only in the next round. `R2` is kept
/// for the round in which `H2` arrives, so `H2` is released and masks
/// nothing.
#[test]
fn a_retraction_revealed_a_round_before_its_purge_still_releases_it() {
    let x = secret();
    let h2 = owner_purge(&x, "rb-h2");
    let r2 = retract_of(id(&h2), "rb-r2");
    let row_h = claim_record(&h2);
    let q = purge_of(&[("_claims", row_h.id.as_str(), hash_of(&row_h))], "owner", None, "rb-q");
    let rq = retract_of(id(&q), "rb-rq");
    let (row_r, row_rq) = (claim_record(&r2), claim_record(&rq));
    let o = purge_of(&[("_claims", row_r.id.as_str(), hash_of(&row_r)), ("_claims", row_rq.id.as_str(), hash_of(&row_rq))], "owner", None, "rb-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "Q", "D", T0 + 20, &[&q], 600);
    claims_step(&mut line, "H", "Q", T0 + 30, &[&h2], 610);
    claims_step(&mut line, "R", "H", T0 + 40, &[&r2], 620);
    claims_step(&mut line, "O", "R", T0 + 50, &[&o], 630);
    claims_step(&mut line, "RQ", "O", T0 + 60, &[&rq], 640);
    line.push("X", "RQ", T0 + 70, &[gone(&r2)]);
    claims_step(&mut line, "RO", "X", T0 + 80, &[&retract_of(id(&o), "rb-ro")], 650);
    let mut b = mem();
    to(&mut b, &line, "X");
    assert_eq!(hold_in(&b, &id(&h2)), None, "the purge is still hidden");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full));
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&q)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Released), "judged with the retraction an earlier round revealed");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
    assert_eq!(held(&b), 0);
}

/// An outer hold names the row of the purge `H2` twice with one hash: under
/// a row key main never wrote first, then under its own key. The release
/// still judges `H2` (a stamp, and its target masked), as the wrong key
/// does not use up the hash.
#[test]
fn a_hash_named_first_under_a_wrong_row_key_is_still_judged_under_its_own() {
    let x = secret();
    let h2 = owner_purge(&x, "wk-h2");
    let row = claim_record(&h2);
    let o = purge_of(&[("_claims", "0", hash_of(&row)), ("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "wk-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "O", "D", T0 + 20, &[&o], 800);
    claims_step(&mut line, "H", "O", T0 + 30, &[&h2], 810);
    claims_step(&mut line, "RO", "H", T0 + 40, &[&retract_of(id(&o), "wk-ro")], 820);
    let mut b = mem();
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Masked), "the purge is judged under its own key");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Masked));
    assert_eq!(held(&b), 0);
}

/// Two versions of one retraction, both verifying: the first (stamped) by
/// `OWN`, which the anchor then drops, the second by `OWN2`. Both are
/// revealed in the step that brings the purge's target. Which version the
/// stamp was taken on is not known here, so the purge is neither released
/// nor masked: it stays open and the target stays.
#[test]
fn two_verifying_versions_of_one_retraction_with_a_dropped_key_mask_nothing() {
    let x = secret();
    let h2 = ci_common::signed_claim(owner_purge(&x, "kv-h2").claim, OWN2);
    let old = retract_of(id(&h2), "kv-r");
    let new = ci_common::signed_claim(old.claim.clone(), OWN2);
    assert_eq!(id(&old), id(&new), "one claim id");
    let (row_old, row_new) = (claim_record(&old), claim_record(&new));
    let o = purge_of(&[("_claims", row_old.id.as_str(), hash_of(&row_old)), ("_claims", row_new.id.as_str(), hash_of(&row_new))], "owner", None, "kv-o");
    let ro = ci_common::signed_claim(retract_of(id(&o), "kv-ro").claim, OWN2);
    let mut line = Line::new(&[]);
    claims_step(&mut line, "R", "G", T0 + 10, &[&old], 900);
    claims_step(&mut line, "O", "R", T0 + 20, &[&o], 910);
    line.push("K", "O", T0 + 30, &[rotation_edit()]);
    claims_step(&mut line, "H", "K", T0 + 40, &[&h2], 920);
    claims_step(&mut line, "R2", "H", T0 + 50, &[&new], 930);
    claims_and_notes(&mut line, "RO", "R2", T0 + 60, &[&ro], "n", std::slice::from_ref(&x), 940);
    let mut b = mem();
    to(&mut b, &line, "R2");
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Open));
    let rep = to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "nothing is masked");
    assert_eq!(hold_in(&b, &id(&h2)), Some(HoldState::Open), "neither released nor masked");
    assert_eq!(held(&b), 1);
    assert!(rep.steps[0].held.iter().any(|(_, why)| why == "retract-in-doubt"), "{:?}", rep.steps[0].held);
}

/// The owner's retraction `R` of the purge `P` arrives hidden by an outer
/// hold that is never released; `P` then arrives with its target stored.
/// `R` may still release `P`, so `P` masks nothing and stays open, and a
/// second purge naming the same target does not mask it either; a purge
/// of another target is masked in the same step.
#[test]
fn a_purge_whose_valid_retraction_is_still_hidden_masks_nothing() {
    let x = secret();
    let y = ci_common::record("notes", "y", vec![("w", Value::Int(2))]);
    let p = owner_purge(&x, "hd-p");
    let shared = owner_purge(&x, "hd-s");
    let q = owner_purge(&y, "hd-q");
    let r = retract_of(id(&p), "hd-r");
    let row = claim_record(&r);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "hd-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", &[x.clone(), y.clone()]));
    claims_step(&mut line, "O", "D", T0 + 20, &[&o], 1000);
    claims_step(&mut line, "R", "O", T0 + 30, &[&r], 1010);
    claims_step(&mut line, "P", "R", T0 + 40, &[&p, &shared, &q], 1020);
    let mut b = mem();
    let rep = to(&mut b, &line, "P");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open), "its retraction may still release it");
    assert_eq!(hold_in(&b, &id(&shared)), Some(HoldState::Open), "the shared target is kept");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full));
    assert_eq!(hold_in(&b, &id(&q)), Some(HoldState::Masked), "an independent purge completes");
    assert_eq!(repr_in(&b, &hash_of(&y)), Some(Repr::Masked));
    let why: Vec<&str> = rep.steps.last().expect("step").held.iter().map(|(_, w)| w.as_str()).collect();
    assert_eq!(why.iter().filter(|w| **w == "retract-in-doubt").count(), 2, "{why:?}");
}

// ---------------------------------------------------------------- a revert marker that cannot be read

/// A `_reverts` marker in force is masked by the owner's purge, so the
/// sessions it reverts cannot be read. The owner's retraction of a later
/// purge, in a session of its own, then arrives with the purge's target:
/// the purge is neither released nor masked, it stays open.
#[cfg(unix)]
#[test]
fn a_masked_revert_marker_leaves_a_retracted_purge_open() {
    let x = secret();
    let p = owner_purge(&x, "mm-p");
    let rp = retract_of(id(&p), "mm-rp");
    let bad = ci_common::record("notes", "x", vec![("body", Value::Str("a\u{fffd}b".to_owned()))]);
    let good = ci_common::record("notes", "x", vec![("body", Value::Str("ab".to_owned()))]);
    let mut work = hdr("ann", "mm-w", &[("notes".to_owned(), "x".to_owned())], &[], None);
    work.scope = None;
    let w = work.id().expect("id");
    let base = || {
        let mut line = Line::new(&[edit(at("notes", "x", std::slice::from_ref(&bad)))]);
        line.push_confirmed("A", "G", T0 + 1, &[edit(header_file(&work)), edit(at("notes", "x", std::slice::from_ref(&good)))], 8);
        line
    };
    let (edits, marker) = {
        let plain = base();
        let mut local = MemBackend::new(replay::engine_config(UUID, genesis())).expect("backend");
        let mut src = plain.g.clone();
        replay::load_git(&mut local, &mut src, &plain.fake_hex("A"), &replay::formal_options(1)).expect("replay");
        let (p, edits) = landed_as_git(&mut local, w);
        let m = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
        (edits, record_at(&local, &(systables::REVERTS_TABLE.to_owned(), m.id().expect("id").to_hex())))
    };
    let mask = purge_of(&[(systables::REVERTS_TABLE, marker.id.as_str(), hash_of(&marker))], "owner", Some(OWN), "mm-m");
    let mut line = base();
    line.push("R", "A", T0 + 300, &edits);
    claims_step(&mut line, "M", "R", T0 + 310, &[&mask], 300);
    claims_step(&mut line, "P", "M", T0 + 320, &[&p], 310);
    claims_and_notes(&mut line, "RX", "P", T0 + 330, &[&rp], "n", std::slice::from_ref(&x), 320);
    let mut b = mem();
    to(&mut b, &line, "P");
    assert_eq!(repr_in(&b, &hash_of(&marker)), Some(Repr::Masked), "the marker is masked");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open));
    let rep = to(&mut b, &line, "RX");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open), "neither released nor masked");
    assert!(rep.steps[0].held.iter().any(|(_, why)| why == "retract-in-doubt"), "{:?}", rep.steps[0].held);
}

// ---------------------------------------------------------------- claim-future revealed

/// A claim by the owner whose `valid_ms` is a day after the step, signed.
fn future_claim(kind: &str, tag: &str) -> SignedClaim {
    let retract = kind == "retract";
    let target = Hash(sha256(format!("fc-target/{tag}").as_bytes()));
    ci_common::signed_claim(
        Claim {
            kind: kind.to_owned(),
            subject: if retract { Subject::Claim(target) } else { Subject::Change(target) },
            actor: "owner".to_owned(),
            valid_ms: (T0 + 86_400) * 1000,
            body: vec![("reason".to_owned(), Value::Str("wrong".into()))],
            session: session_of(tag),
            supersedes: retract.then_some(target),
        },
        OWN,
    )
}

/// Claims more than an hour in the future that arrive hidden by an outer
/// hold (a stamped kind and one without a stamp) open `claim-future` (20)
/// in the step that reveals them, as they would have on arriving in the
/// open.
#[test]
fn a_revealed_claim_from_the_future_opens_claim_future() {
    let stamped = future_claim("retract", "fc-r");
    let plain = future_claim("review", "fc-v");
    let (row_s, row_p) = (claim_record(&stamped), claim_record(&plain));
    let o = purge_of(&[("_claims", row_s.id.as_str(), hash_of(&row_s)), ("_claims", row_p.id.as_str(), hash_of(&row_p))], "owner", None, "fc-o");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "O", "G", T0 + 10, &[&o], 1100);
    claims_step(&mut line, "F", "O", T0 + 20, &[&stamped, &plain], 1105);
    claims_step(&mut line, "RO", "F", T0 + 30, &[&retract_of(id(&o), "fc-ro")], 1110);
    let rejected = PendingKind::GuardRejected;
    let mut b = mem();
    to(&mut b, &line, "F");
    let count = |b: &MemBackend| replay::open_pending(&*b.snapshot().expect("s")).expect("open").iter().filter(|p| p.kind == rejected).count();
    assert_eq!(count(&b), 0, "hidden on arrival: nothing judged");
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(count(&b), 2, "one claim-future each");
}

// ---------------------------------------------------------------- holds that name a hash under another key

/// The stamped owner retraction `R` of the purge `P` is hidden by an
/// outer hold that names `R`'s hash under a key main never wrote it under;
/// `P` then arrives with its target stored. `R` still counts as a hidden
/// retraction (holds hide by hash), so `P` masks nothing and stays open.
#[test]
fn a_wrong_key_hold_hiding_a_retraction_keeps_its_purge_from_masking() {
    let x = secret();
    let p = owner_purge(&x, "wk1-p");
    let r = retract_of(id(&p), "wk1-r");
    let row = claim_record(&r);
    let o = purge_of(&[("notes", "bogus", hash_of(&row))], "owner", None, "wk1-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "R", "D", T0 + 20, &[&r], 1200);
    claims_step(&mut line, "O", "R", T0 + 30, &[&o], 1210);
    claims_step(&mut line, "P", "O", T0 + 40, &[&p], 1220);
    let mut b = mem();
    let rep = to(&mut b, &line, "P");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Open));
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the purge masks nothing");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open));
    let last = rep.steps.last().expect("step");
    assert!(last.held.iter().any(|(_, why)| why == "retract-in-doubt"), "{:?}", last.held);
}

/// The same hold is released in the step that brings `P`'s target: `R`
/// is revealed under its own key and releases `P`.
#[test]
fn a_wrong_key_hold_released_with_the_target_reveals_the_retraction() {
    let x = secret();
    let p = owner_purge(&x, "wk2-p");
    let r = retract_of(id(&p), "wk2-r");
    let row = claim_record(&r);
    let o = purge_of(&[("notes", "bogus", hash_of(&row))], "owner", None, "wk2-o");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "R", "G", T0 + 10, &[&r], 1300);
    claims_step(&mut line, "O", "R", T0 + 20, &[&o], 1310);
    claims_step(&mut line, "P", "O", T0 + 30, &[&p], 1320);
    claims_and_notes(&mut line, "RO", "P", T0 + 40, &[&retract_of(id(&o), "wk2-ro")], "n", std::slice::from_ref(&x), 1330);
    let mut b = mem();
    to(&mut b, &line, "P");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open));
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Released), "the revealed retraction counts");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the retracted purge masks nothing");
    assert_eq!(held(&b), 0);
}

/// A claim a day in the future, hidden on arrival by a hold that names its
/// hash under another key, opens `claim-future` (20) when the hold is
/// released, and the publish replay is refused while it is open.
#[test]
fn a_wrong_key_hold_does_not_carry_a_claim_from_the_future_past_claim_future() {
    let f = future_claim("review", "wk3-f");
    let row = claim_record(&f);
    let o = purge_of(&[("notes", "bogus", hash_of(&row))], "owner", None, "wk3-o");
    let mut line = Line::new(&[]);
    claims_step(&mut line, "O", "G", T0 + 10, &[&o], 1400);
    claims_step(&mut line, "F", "O", T0 + 20, &[&f], 1410);
    claims_step(&mut line, "RO", "F", T0 + 30, &[&retract_of(id(&o), "wk3-ro")], 1420);
    let repo = line.materialize();
    let b = from_git(&repo, "RO");
    let s = b.snapshot().expect("s");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert!(open_kinds(&*s).contains(&PendingKind::GuardRejected.code()), "{:?}", open_kinds(&*s));
    assert_eq!(publish_at(&repo, "RO").err(), Some(RefreshError::Ticket), "no ticket while 20 is open");
}

// ---------------------------------------------------------------- doubt and reverted sessions

/// The owner's retraction of `P` arrives (and counts) in the session `w`;
/// a revert of `w` then comes into force; `P` arrives with its target. The
/// retraction's session is reverted, so it releases nothing: `P` masks.
#[cfg(unix)]
#[test]
fn a_retraction_in_a_session_reverted_later_releases_nothing() {
    let x = secret();
    let p = owner_purge(&x, "rs-p");
    let bad = ci_common::record("notes", "x", vec![("body", Value::Str("a\u{fffd}b".to_owned()))]);
    let good = ci_common::record("notes", "x", vec![("body", Value::Str("ab".to_owned()))]);
    let mut work = hdr("ann", "rs-w", &[("notes".to_owned(), "x".to_owned())], &[], None);
    work.scope = None;
    let w = work.id().expect("id");
    let rp = retract_in(id(&p), w);
    // The retraction is on the history the revert is landed on locally.
    let base = || {
        let mut line = Line::new(&[edit(at("notes", "x", std::slice::from_ref(&bad)))]);
        line.push_confirmed("A", "G", T0 + 1, &[edit(header_file(&work)), edit(at("notes", "x", std::slice::from_ref(&good)))], 8);
        claims_step(&mut line, "C", "A", T0 + 200, &[&rp], 1500);
        line
    };
    let edits = {
        let plain = base();
        let mut local = MemBackend::new(replay::engine_config(UUID, genesis())).expect("backend");
        let mut src = plain.g.clone();
        replay::load_git(&mut local, &mut src, &plain.fake_hex("C"), &replay::formal_options(1)).expect("replay");
        landed_as_git(&mut local, w).1
    };
    let mut line = base();
    line.push("R", "C", T0 + 300, &edits);
    claims_and_notes(&mut line, "P", "R", T0 + 320, &[&p], "n", std::slice::from_ref(&x), 1510);
    let mut b = mem();
    let rep = to(&mut b, &line, "R");
    let last = rep.steps.last().expect("step");
    assert!(last.e8.as_ref().is_some_and(|e| e.releases), "the revert comes into force: {:?}", last.e8);
    to(&mut b, &line, "P");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Masked), "a reverted session's retraction releases nothing");
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Masked));
}

/// A purge in doubt whose only target another purge masked already stays
/// open: a retraction may still release it, so it is not closed as masked.
#[test]
fn a_purge_in_doubt_is_not_closed_as_masked() {
    let x = secret();
    let q = owner_purge(&x, "dm-q");
    let p = owner_purge(&x, "dm-p");
    let r = retract_of(id(&p), "dm-r");
    let row = claim_record(&r);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "dm-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "Q", "D", T0 + 20, &[&q], 1600);
    claims_step(&mut line, "O", "Q", T0 + 30, &[&o], 1610);
    claims_step(&mut line, "R", "O", T0 + 40, &[&r], 1620);
    claims_step(&mut line, "P", "R", T0 + 50, &[&p], 1630);
    let mut b = mem();
    let rep = to(&mut b, &line, "P");
    assert_eq!(hold_in(&b, &id(&q)), Some(HoldState::Masked));
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Masked));
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open), "kept open while its retraction is hidden");
    let last = rep.steps.last().expect("step");
    assert!(last.held.iter().any(|(_, why)| why == "retract-in-doubt"), "{:?}", last.held);
}

// ---------------------------------------------------------------- erase scan of raw text bytes

/// A string erase target is also found in a field that stores the same text
/// as raw UTF-8 bytes (bytes that are not a canonical value on their own);
/// bytes that are not valid text, or only contain the text, are not hits.
#[test]
fn an_erase_scan_finds_a_string_stored_as_raw_utf8_bytes() {
    use cretula::guard::erase::ScanCredential;
    let secret = "zq-erase-utf8-91";
    let field = |name: &str, value: Value| cretula::record::Field { name: name.to_owned(), nonce: replay_common::nonce_of(name), value };
    let target = Record { table: "t".to_owned(), id: "x".to_owned(), fields: vec![field("name", Value::Str(secret.to_owned()))] };
    let cred = ScanCredential::new(Hash([1; 32]), [2; 32], &[target], &["name".to_owned()], BTreeSet::new()).expect("credential");
    let raw = secret.as_bytes().to_vec();
    assert!(cretula::ce::decode(&raw).is_err(), "the bytes are not a value on their own");
    let mut longer = raw.clone();
    longer.extend_from_slice(b"-more");
    let mut not_text = raw.clone();
    not_text.push(0xff);
    let other = Record {
        table: "o".to_owned(),
        id: "r".to_owned(),
        fields: vec![
            field("raw", Value::Bytes(raw)),
            field("longer", Value::Bytes(longer)),
            field("not_text", Value::Bytes(not_text)),
        ],
    };
    assert_eq!(cred.hit_fields(&other).expect("scan"), vec!["raw".to_owned()]);
}

// ---------------------------------------------------------------- the device directory

/// An existing directory and a missing one (with a missing parent) both
/// open, and both then sync their directory, its parent included.
#[cfg(unix)]
#[test]
fn a_device_directory_syncs_whether_or_not_it_existed() {
    use cretula::frozen::install::FsDir;
    use cretula::frozen_state::Durable;
    let base = std::env::temp_dir().join(format!("reveal-regress-fsdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("base");
    let existing = base.join("existing");
    std::fs::create_dir(&existing).expect("existing");
    let mut dir = FsDir::open(&existing).expect("opens an existing directory");
    dir.sync_dir().expect("syncs it");
    let fresh = base.join("a").join("b");
    let mut dir = FsDir::open(&fresh).expect("opens a missing directory");
    assert!(Path::new(&fresh).is_dir());
    dir.sync_dir().expect("syncs it");
    let _ = std::fs::remove_dir_all(&base);
}
