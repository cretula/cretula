// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The formal replay recognizes every `purge` and judges its `PurgeHeld`
//! hold from the gate's hold leaves (`0x06`, `e8-step-10`). Every case runs
//! through the formal entries (`replay::formal_options`, `j1_ci::check`,
//! `j1_ci::publish`, `rebuild::rebuild_from_git`), never a hand-made
//! `Options`.
//!
//! Every history is built in memory; the CI, publish, and original-tree
//! cases write it to a throw-away Git repository. Every key is a fixed test
//! seed and is test only.

#![cfg(feature = "store")]

mod ci_common;
mod e4_common;
mod replay_common;

use std::collections::BTreeSet;
use std::path::Path;

use cretula::Hash;
use cretula::ce::Value;
use cretula::dump::{self, Body};
use cretula::evidence::{Claim, SignedClaim, Subject};
use cretula::gitsrc::{Git, Oid};
use cretula::hash::sha256::sha256;
use cretula::j1_ci::{self, CheckOutcome, CheckRequest, PublishRequest, RefreshError};
use cretula::j1_state::{self, HoldState};
use cretula::prolly;
use cretula::record::Record;
use cretula::replay::{self, LoadReport, PendingKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, BackendRead, Durability, ObjKind, ReadStore, Repr, SpaceBudget, WriteClass};
use cretula::systables::SystemRecord;

use ci_common::{Edit, Line, OWN, Repo, STRANGER, anchor_edit, epk, genesis, genesis_statement, hdr, insert_step, keys_of, sig_over};
use replay_common::{T0, at, edit, header_file, path_of};

/// The candidate's `--now-ms`: well after every Git time of the fixtures.
const NOW: i64 = (T0 + 1_000) * 1000;
/// A second owner key the anchor rotates to.
const OWN2: u8 = 0x23;

// ---------------------------------------------------------------- fixtures

fn secret() -> Record {
    ci_common::record("notes", "secret", vec![("name", Value::Str("zq-replay-purge-71".into())), ("w", Value::Int(1))])
}

fn later() -> Record {
    ci_common::record("notes", "later", vec![("name", Value::Str("zq-replay-later-72".into())), ("w", Value::Int(2))])
}

fn hash_of(r: &Record) -> Hash {
    r.hash().expect("hash")
}

fn session_of(tag: &str) -> Hash {
    Hash(sha256(format!("replay-purge/{tag}").as_bytes()))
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

fn unsigned_purge(r: &Record, tag: &str) -> SignedClaim {
    purge_of(&[(r.table.as_str(), r.id.as_str(), hash_of(r))], "owner", None, tag)
}

/// The owner's retraction of `target`.
fn retract_of(target: Hash, tag: &str) -> SignedClaim {
    ci_common::signed_claim(
        Claim {
            kind: "retract".to_owned(),
            subject: Subject::Claim(target),
            actor: "owner".to_owned(),
            valid_ms: 2_000,
            body: vec![("reason".to_owned(), Value::Str("wrong".into()))],
            session: session_of(tag),
            supersedes: Some(target),
        },
        OWN,
    )
}

fn id(c: &SignedClaim) -> Hash {
    c.claim.id().expect("claim id")
}

/// The `_claims` record of `c`, with nonces fixed by its id. Built field by
/// field, as Git may carry it: a malformed claim (a `purge` whose actor is
/// not the owner) is still a record replay must judge.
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

fn repr(r: &dyn BackendRead, h: &Hash) -> Option<Repr> {
    r.object(h).expect("object").map(|o| o.repr)
}

fn repr_in(b: &MemBackend, h: &Hash) -> Option<Repr> {
    repr(&*b.snapshot().expect("s"), h)
}

fn hold_state(r: &dyn BackendRead, claim: &Hash) -> Option<HoldState> {
    let gate = replay::state(r).expect("state").expect("replayed").gate;
    j1_state::hold_leaves(r, &gate).expect("holds").into_iter().find(|(c, _)| c == claim).map(|(_, l)| l.state)
}

fn hold_in(b: &MemBackend, claim: &Hash) -> Option<HoldState> {
    hold_state(&*b.snapshot().expect("s"), claim)
}

fn in_purged(r: &dyn BackendRead, h: &Hash) -> bool {
    let st = replay::state(r).expect("state").expect("replayed");
    prolly::get(&cretula::hashing::StoreNodes(r), &st.purged, &h.0).expect("purged").is_some()
}

fn masked_in_dump(r: &dyn BackendRead, h: &Hash) -> bool {
    let items = dump::snapshot_items(r, &r.head().db_root).expect("items");
    items.iter().any(|i| i.hash == *h && matches!(i.body, Body::Masked(_)))
}

fn leaf_of(r: &dyn BackendRead, table: &str, rid: &str) -> Option<Hash> {
    replay_common::db_of(r).get(&(table.to_owned(), rid.to_owned())).copied()
}

fn oid(repo: &Repo, name: &str) -> Oid {
    Oid::from_hex(&repo.hex(name)).expect("oid")
}

/// Replays `name` of `repo` (a real Git repository) into a new store.
fn from_git(repo: &Repo, name: &str) -> MemBackend {
    let mut b = mem();
    let mut git = Git::open(&repo.dir).expect("git");
    replay::load_git(&mut b, &mut git, &repo.hex(name), &replay::formal_options(1)).expect("replay from git");
    b
}

fn check(repo: &Repo, store: Option<&Path>) -> CheckOutcome {
    j1_ci::check(&CheckRequest {
        repo: &repo.dir,
        base: &oid(repo, "B"),
        head: &oid(repo, "H"),
        merge: &oid(repo, "M"),
        now_ms: NOW,
        genesis: genesis(),
        store,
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
/// confirmations the step gate asks of it, `n` numbering their sessions): a step that
/// leaves nothing open but what the claims themselves open.
fn claims_step(line: &mut Line, name: &str, parent: &str, secs: i64, claims: &[&SignedClaim], n: i64) {
    let touched: Vec<(String, String)> = claims.iter().map(|c| ("_claims".to_owned(), id(c).to_hex())).collect();
    let mut e = vec![edit(header_file(&hdr("ada", &format!("claims-{name}"), &touched, &[], None)))];
    e.extend(claims.iter().map(|c| put(c)));
    line.push_confirmed(name, parent, secs, &e, n);
}

fn j1_git_exit(got: &CheckOutcome) -> u8 {
    cretula::j1_git::outer(&got.causes).0
}

// ---------------------------------------------------------------- masking

/// An owner purge masks under the formal replay: the version is masked, in
/// `purged`, dumped as a masked block, its hold closed as masked, nothing
/// open; the original tree still compares.
#[test]
fn an_owner_purge_masks_under_the_formal_replay() {
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "s1");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("P", "D", T0 + 20, &[put(&p)]);
    let repo = line.materialize();
    let b = from_git(&repo, "P");
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "the owner's purge masks the target");
    assert!(in_purged(&*s, &vx), "the masked version joins purged");
    assert!(masked_in_dump(&*s, &vx), "dumped as a masked block");
    assert_eq!(open_holds(&*s), 0, "every target masked: the hold closes");
    assert_eq!(hold_state(&*s, &id(&p)), Some(HoldState::Masked));
    let mut git = Git::open(&repo.dir).expect("git");
    assert_eq!(replay::check_original_tree(&*s, &mut git, &oid(&repo, "P")).expect("check"), None);
}

/// The purge and the deletion of the row in one commit, then the same file
/// back: the leaf is on the head again, still masked, dumped masked, and
/// the original tree compares.
#[test]
fn a_row_brought_back_after_the_purge_stays_masked() {
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "s7");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("P", "D", T0 + 20, &[put(&p), (path_of("notes", "d"), None)]);
    line.push("V", "P", T0 + 30, &[edit(at("notes", "d", std::slice::from_ref(&x)))]);
    let repo = line.materialize();
    let b = from_git(&repo, "V");
    let s = b.snapshot().expect("s");
    assert_eq!(leaf_of(&*s, "notes", "secret"), Some(vx), "the row is on the head again");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "still masked");
    assert!(masked_in_dump(&*s, &vx), "dumped as a masked block, never the text");
    assert!(in_purged(&*s, &vx));
    assert_eq!(open_holds(&*s), 0);
    let mut git = Git::open(&repo.dir).expect("git");
    assert_eq!(replay::check_original_tree(&*s, &mut git, &oid(&repo, "V")).expect("check"), None);
}

// ---------------------------------------------------------------- unauthorized purges block

/// On a line that otherwise publishes, the owner's purge masks and the
/// publish replay issues a ticket; three unauthorized purges in the same
/// place (unsigned; an unknown actor; the owner's name with a key off the
/// anchor) each open `PurgeHeld` (8): the CI check fails with 8 among the
/// new blocking entries and the publish replay issues no ticket.
#[test]
fn unauthorized_purges_hold_fail_ci_and_get_no_ticket() {
    let x = secret();
    let vx = hash_of(&x);
    let t = [("notes", "secret", vx)];
    let cases = [
        ("the owner", purge_of(&t, "owner", Some(OWN), "o2"), false),
        ("unsigned", purge_of(&t, "owner", None, "u2"), true),
        ("unknown actor", purge_of(&t, "mallory", Some(STRANGER), "m2"), true),
        ("owner name, key off the anchor", purge_of(&t, "owner", Some(STRANGER), "k2"), true),
    ];
    for (n, (name, p, holds)) in cases.into_iter().enumerate() {
        let mut line = Line::new(&[]);
        line.push("B", "G", T0 + 10, &notes_in("b", std::slice::from_ref(&x)));
        claims_step(&mut line, "H", "B", T0 + 20, &[&p], 100 + 10 * n as i64);
        line.merge("M", "B", "H", T0 + 30, &[put(&p)]);
        let repo = line.materialize();
        let got = check(&repo, None);
        let new = kinds(&got.new_blocking);
        let b = from_git(&repo, "H");
        let s = b.snapshot().expect("s");
        let published = publish_at(&repo, "H");
        if holds {
            assert!(new.contains(&PendingKind::PurgeHeld.code()), "{name}: {:?}", got.new_blocking);
            assert_ne!(j1_git_exit(&got), 0, "{name}: the check fails");
            assert_eq!(published.err(), Some(RefreshError::Ticket), "{name}: no ticket");
            assert_eq!(open_holds(&*s), 1, "{name}");
            // A key off the anchor is also a bad signature (19); the other two
            // leave the hold as the only open entry.
            let bad_key = name == "owner name, key off the anchor";
            let others: Vec<_> = replay::open_pending(&*s)
                .expect("open")
                .into_iter()
                .filter(|p| p.kind != PendingKind::PurgeHeld && !(bad_key && p.kind == PendingKind::BadSignature))
                .collect();
            assert!(others.is_empty(), "{name}: the hold is the only open entry: {others:?}");
            assert_eq!(repr(&*s, &vx), Some(Repr::Full), "{name}: a hold masks nothing");
            assert!(replay::held_versions(&*s).expect("held").contains(&vx), "{name}: but hides it");
            assert_eq!(hold_state(&*s, &id(&p)), Some(HoldState::Open), "{name}");
        } else {
            assert!(!new.contains(&PendingKind::PurgeHeld.code()), "{name}: {:?}", got.new_blocking);
            assert!(published.is_ok(), "{name}: the line publishes: {:?}", published.err());
            assert_eq!(open_holds(&*s), 0, "{name}");
            assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "{name}");
            assert_eq!(hold_state(&*s, &id(&p)), Some(HoldState::Masked), "{name}");
        }
    }
}

// ---------------------------------------------------------------- closed holds stay closed

/// An unsigned purge, the owner's retraction closes it; the purge file
/// deleted (with the retraction) and added back never opens it again.
#[test]
fn a_released_hold_does_not_reopen_when_its_file_comes_back() {
    let x = secret();
    let vx = hash_of(&x);
    let u = unsigned_purge(&x, "s3");
    let r = retract_of(id(&u), "s3r");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("U", "D", T0 + 20, &[put(&u)]);
    line.push("R", "U", T0 + 30, &[put(&r)]);
    line.push("E", "R", T0 + 40, &[gone(&u), gone(&r)]);
    line.push("W", "E", T0 + 50, &[put(&u)]);
    line.push("Z", "W", T0 + 60, &insert_step("ada", "z", 1));
    let mut b = mem();
    to(&mut b, &line, "U");
    assert_eq!(held(&b), 1, "unsigned, held");
    for step in ["R", "E", "W", "Z"] {
        to(&mut b, &line, step);
        assert_eq!(held(&b), 0, "{step}: released once, closed for good");
        assert_eq!(repr_in(&b, &vx), Some(Repr::Full), "{step}: a release masks nothing");
        assert_eq!(hold_in(&b, &id(&u)), Some(HoldState::Released), "{step}");
    }
}

/// The owner's purge of a version not stored yet, released by the owner;
/// the purge file deleted (with the retraction) and added back; the
/// version arrives: it is neither held nor masked (a release never masks).
#[test]
fn a_released_purge_never_masks_a_target_that_arrives_later() {
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "s5");
    let r = retract_of(id(&p), "s5r");
    let mut line = Line::new(&[]);
    line.push("P", "G", T0 + 10, &[put(&p)]);
    line.push("R", "P", T0 + 20, &[put(&r)]);
    line.push("E", "R", T0 + 30, &[gone(&p), gone(&r)]);
    line.push("A", "E", T0 + 40, &[put(&p)]);
    line.push("W", "A", T0 + 50, &notes_in("w", std::slice::from_ref(&x)));
    let mut b = mem();
    to(&mut b, &line, "P");
    assert_eq!(held(&b), 1, "waiting for its target");
    assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Open));
    for step in ["R", "E", "A", "W"] {
        to(&mut b, &line, step);
        assert_eq!(held(&b), 0, "{step}: released, never reopened");
        assert_eq!(hold_in(&b, &id(&p)), Some(HoldState::Released), "{step}");
    }
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vx), Some(Repr::Full), "the released purge does not mask the late target");
    assert!(!replay::held_versions(&*s).expect("held").contains(&vx));
    assert!(!in_purged(&*s, &vx));
}

/// An unsigned purge whose file is deleted is still judged: the owner's
/// retraction that comes after closes it.
#[test]
fn a_deleted_purge_is_released_by_a_later_retraction() {
    let x = secret();
    let u = unsigned_purge(&x, "s4");
    let r = retract_of(id(&u), "s4r");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("U", "D", T0 + 20, &[put(&u)]);
    line.push("E", "U", T0 + 30, &[gone(&u)]);
    line.push("R", "E", T0 + 40, &[put(&r)]);
    let mut b = mem();
    to(&mut b, &line, "E");
    assert_eq!(held(&b), 1, "the deleted purge still holds");
    to(&mut b, &line, "R");
    assert_eq!(held(&b), 0, "the retraction releases it");
    assert_eq!(hold_in(&b, &id(&u)), Some(HoldState::Released));
}

/// The owner's retraction before the purge (an earlier commit) or in the
/// same commit releases it on arrival; it does not open again when it
/// comes back.
#[test]
fn a_retraction_already_in_the_store_or_in_the_same_commit_releases_on_arrival() {
    let x = secret();
    let vx = hash_of(&x);
    let u = unsigned_purge(&x, "r5");
    let r = retract_of(id(&u), "r5r");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("R", "D", T0 + 20, &[put(&r)]);
    line.push("U", "R", T0 + 30, &[put(&u)]);
    line.push("E", "U", T0 + 40, &[gone(&u)]);
    line.push("W", "E", T0 + 50, &[put(&u)]);
    let mut b = mem();
    for step in ["U", "E", "W"] {
        to(&mut b, &line, step);
        assert_eq!(held(&b), 0, "earlier retraction, {step}");
        assert_eq!(hold_in(&b, &id(&u)), Some(HoldState::Released), "earlier retraction, {step}");
        assert_eq!(repr_in(&b, &vx), Some(Repr::Full));
    }
    let u2 = unsigned_purge(&x, "r5b");
    let r2 = retract_of(id(&u2), "r5br");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("U", "D", T0 + 20, &[put(&u2), put(&r2)]);
    line.push("E", "U", T0 + 30, &[gone(&u2)]);
    line.push("W", "E", T0 + 40, &[put(&u2)]);
    let mut b = mem();
    for step in ["U", "E", "W"] {
        to(&mut b, &line, step);
        assert_eq!(held(&b), 0, "same commit, {step}");
        assert_eq!(hold_in(&b, &id(&u2)), Some(HoldState::Released), "same commit, {step}");
    }
}

// ---------------------------------------------------------------- a hold over a hold

/// The three inner purges a nested case uses: the owner's, the owner's
/// with the owner's retraction of it, and an unsigned one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inner {
    Owner,
    Retracted,
    Unsigned,
}

/// An unauthorized purge `O` names the row of the purge `I`, which arrives
/// while `O` holds it (unreadable, no stamp, no hold of its own); with
/// `Retracted`, the owner's retraction of `I` arrives while `O` still
/// holds. The owner's retraction of `O` comes in `RO`, the last commit.
fn nested(inner: Inner, tag: &str) -> (Line, SignedClaim, SignedClaim) {
    let x = secret();
    let i = match inner {
        Inner::Owner | Inner::Retracted => owner_purge(&x, &format!("i-{tag}")),
        Inner::Unsigned => unsigned_purge(&x, &format!("i-{tag}")),
    };
    let row = claim_record(&i);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, &format!("o-{tag}"));
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    claims_step(&mut line, "O", "D", T0 + 20, &[&o], 200);
    claims_step(&mut line, "I", "O", T0 + 30, &[&i], 210);
    let mut last = "I";
    if inner == Inner::Retracted {
        claims_step(&mut line, "RI", "I", T0 + 40, &[&retract_of(id(&i), &format!("ri-{tag}"))], 220);
        last = "RI";
    }
    claims_step(&mut line, "RO", last, T0 + 50, &[&retract_of(id(&o), &format!("ro-{tag}"))], 230);
    (line, o, i)
}

/// The step that releases `O` judges `I` itself: the owner's purge masks
/// its target, the retracted one is released, the unsigned one is held.
/// Nothing waits for a later step.
#[test]
fn a_purge_held_by_another_hold_is_judged_in_the_step_that_releases_it() {
    let vx = hash_of(&secret());
    for (inner, tag) in [(Inner::Owner, "n-own"), (Inner::Retracted, "n-ret"), (Inner::Unsigned, "n-uns")] {
        let (line, o, i) = nested(inner, tag);
        let mut b = mem();
        to(&mut b, &line, "I");
        assert_eq!(held(&b), 1, "{inner:?}: only the outer hold is open");
        assert_eq!(hold_in(&b, &id(&i)), None, "{inner:?}: the held inner purge took no hold");
        assert_eq!(repr_in(&b, &vx), Some(Repr::Full));
        to(&mut b, &line, "RO");
        let s = b.snapshot().expect("s");
        assert_eq!(hold_state(&*s, &id(&o)), Some(HoldState::Released), "{inner:?}");
        match inner {
            Inner::Owner => {
                assert_eq!(hold_state(&*s, &id(&i)), Some(HoldState::Masked), "the inner purge masks in the same step");
                assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
                assert_eq!(open_holds(&*s), 0);
            }
            Inner::Retracted => {
                assert_eq!(hold_state(&*s, &id(&i)), Some(HoldState::Released), "released by the retraction already in the store");
                assert_eq!(repr(&*s, &vx), Some(Repr::Full));
                assert_eq!(open_holds(&*s), 0);
            }
            Inner::Unsigned => {
                assert_eq!(hold_state(&*s, &id(&i)), Some(HoldState::Open), "the unsigned inner purge holds");
                assert_eq!(open_holds(&*s), 1);
                assert!(replay::held_versions(&*s).expect("held").contains(&vx));
            }
        }
    }
}

/// With the release as the last commit, the publish replay sees the inner
/// purge judged: a ticket and the target masked for the owner's purge, a
/// ticket and the text kept for the retracted one, no ticket for the
/// unsigned one.
#[test]
fn a_release_as_the_last_commit_leaves_nothing_unjudged_for_the_ticket() {
    let vx = hash_of(&secret());
    for (inner, tag) in [(Inner::Owner, "p-own"), (Inner::Retracted, "p-ret"), (Inner::Unsigned, "p-uns")] {
        let (line, _, _) = nested(inner, tag);
        let repo = line.materialize();
        let published = publish_at(&repo, "RO");
        let b = from_git(&repo, "RO");
        let s = b.snapshot().expect("s");
        match inner {
            Inner::Owner => {
                assert!(published.is_ok(), "{inner:?}: {:?}", published.err());
                assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
            }
            Inner::Retracted => {
                assert!(published.is_ok(), "{inner:?}: {:?}", published.err());
                assert_eq!(repr(&*s, &vx), Some(Repr::Full));
            }
            Inner::Unsigned => {
                assert_eq!(published.err(), Some(RefreshError::Ticket), "{inner:?}");
                assert_eq!(open_holds(&*s), 1);
            }
        }
    }
}

/// Two unauthorized holds name the inner purge's row: releasing one leaves
/// the row unreadable (the other still names it), so the inner purge is
/// not judged; releasing the second judges it.
#[test]
fn a_purge_two_holds_name_is_judged_only_when_both_are_released() {
    let x = secret();
    let vx = hash_of(&x);
    let i = owner_purge(&x, "two-i");
    let row = claim_record(&i);
    let target = [("_claims", row.id.as_str(), hash_of(&row))];
    let (o1, o2) = (purge_of(&target, "owner", None, "two-o1"), purge_of(&target, "owner", None, "two-o2"));
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("O", "D", T0 + 20, &[put(&o1), put(&o2)]);
    line.push("I", "O", T0 + 30, &[put(&i)]);
    line.push("R1", "I", T0 + 40, &[put(&retract_of(id(&o1), "two-r1"))]);
    line.push("R2", "R1", T0 + 50, &[put(&retract_of(id(&o2), "two-r2"))]);
    let mut b = mem();
    to(&mut b, &line, "R1");
    assert_eq!(hold_in(&b, &id(&o1)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&i)), None, "still unreadable under the second hold: not judged");
    assert_eq!(held(&b), 1);
    assert_eq!(repr_in(&b, &vx), Some(Repr::Full));
    to(&mut b, &line, "R2");
    assert_eq!(hold_in(&b, &id(&i)), Some(HoldState::Masked), "judged once both are released");
    assert_eq!(repr_in(&b, &vx), Some(Repr::Masked));
    assert_eq!(held(&b), 0);
}

/// The step that releases the outer hold also deletes the inner purge's
/// file, or replaces the row's version: the version the outer hold named is
/// judged all the same.
#[test]
fn a_revealed_purge_is_judged_even_when_its_row_goes_in_the_same_step() {
    let x = secret();
    let vx = hash_of(&x);
    let i = owner_purge(&x, "gone-i");
    let row = claim_record(&i);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "gone-o");
    let ro = retract_of(id(&o), "gone-ro");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("O", "D", T0 + 20, &[put(&o)]);
    line.push("I", "O", T0 + 30, &[put(&i)]);
    line.push("RO", "I", T0 + 40, &[put(&ro), gone(&i)]);
    let mut b = mem();
    to(&mut b, &line, "RO");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Released));
    assert_eq!(hold_in(&b, &id(&i)), Some(HoldState::Masked), "the version the hold named is judged");
    assert_eq!(repr_in(&b, &vx), Some(Repr::Masked));
    assert_eq!(held(&b), 0);
}

/// An unsigned inner purge already holds; an unauthorized outer purge then
/// hides its row. The owner's retraction of the inner purge releases it at
/// once, judged from its leaf; the outer hold stays.
#[test]
fn an_open_hold_hidden_by_another_is_released_by_its_retraction() {
    let x = secret();
    let vx = hash_of(&x);
    let i = unsigned_purge(&x, "hid-i");
    let row = claim_record(&i);
    let o = purge_of(&[("_claims", row.id.as_str(), hash_of(&row))], "owner", None, "hid-o");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("I", "D", T0 + 20, &[put(&i)]);
    line.push("O", "I", T0 + 30, &[put(&o)]);
    line.push("RI", "O", T0 + 40, &[put(&retract_of(id(&i), "hid-ri"))]);
    let mut b = mem();
    to(&mut b, &line, "O");
    assert_eq!(held(&b), 2, "both hold");
    to(&mut b, &line, "RI");
    assert_eq!(hold_in(&b, &id(&i)), Some(HoldState::Released), "released from its leaf");
    assert_eq!(hold_in(&b, &id(&o)), Some(HoldState::Open), "the outer hold stays");
    assert_eq!(held(&b), 1);
    assert_eq!(repr_in(&b, &vx), Some(Repr::Full));
}

// ---------------------------------------------------------------- unreadable targets

/// A target whose read fails, or whose stored bytes do not decode, as a
/// full record (to be masked) or as a masked one (found masked already),
/// keeps its hold open (`target-unreadable`) and is not added to `purged`;
/// the replay goes on.
#[cfg(feature = "fault-injection")]
#[test]
fn a_target_that_cannot_be_read_keeps_its_hold() {
    use cretula::replay::inject::{TargetFault, arm_target};
    let x = secret();
    let vx = hash_of(&x);
    for fault in [TargetFault::Read, TargetFault::Garbage] {
        // Full: the owner's purge of the stored note.
        let p = owner_purge(&x, &format!("full-{fault:?}"));
        let mut line = Line::new(&[]);
        line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
        line.push("P", "D", T0 + 20, &[put(&p)]);
        let mut b = mem();
        to(&mut b, &line, "D");
        arm_target(Some((vx, fault)));
        let rep = to(&mut b, &line, "P");
        arm_target(None);
        let s = b.snapshot().expect("s");
        assert!(rep.steps[0].held.iter().any(|(_, why)| why == "target-unreadable"), "{fault:?}: {:?}", rep.steps[0].held);
        assert_eq!(open_holds(&*s), 1, "full {fault:?}: held");
        assert_eq!(hold_state(&*s, &id(&p)), Some(HoldState::Open));
        assert_eq!(repr(&*s, &vx), Some(Repr::Full), "full {fault:?}: not masked");
        assert!(!in_purged(&*s, &vx), "full {fault:?}: not in purged");

        // Masked: a first purge masked it; a second names it again.
        let first = owner_purge(&x, &format!("first-{fault:?}"));
        let again = owner_purge(&x, &format!("again-{fault:?}"));
        let mut line = Line::new(&[]);
        line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
        line.push("P", "D", T0 + 20, &[put(&first)]);
        line.push("Q", "P", T0 + 30, &[put(&again)]);
        let mut b = mem();
        to(&mut b, &line, "P");
        assert_eq!(repr_in(&b, &vx), Some(Repr::Masked));
        arm_target(Some((vx, fault)));
        let rep = to(&mut b, &line, "Q");
        arm_target(None);
        assert!(rep.steps[0].held.iter().any(|(_, why)| why == "target-unreadable"), "masked {fault:?}: {:?}", rep.steps[0].held);
        assert_eq!(hold_in(&b, &id(&again)), Some(HoldState::Open), "masked {fault:?}: held");
        assert_eq!(held(&b), 1);
    }
}

/// A target whose hash names a masked version of another row is a
/// mismatch: the hold stays open (`target-mismatch`).
#[test]
fn a_masked_version_of_another_row_is_a_target_mismatch() {
    let (x, y) = (secret(), later());
    let vy = hash_of(&y);
    let first = owner_purge(&y, "mm-first");
    let wrong = purge_of(&[("notes", "secret", vy)], "owner", Some(OWN), "mm-wrong");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", &[y.clone(), x.clone()]));
    line.push("P", "D", T0 + 20, &[put(&first)]);
    line.push("Q", "P", T0 + 30, &[put(&wrong)]);
    let mut b = mem();
    to(&mut b, &line, "P");
    assert_eq!(repr_in(&b, &vy), Some(Repr::Masked));
    let rep = to(&mut b, &line, "Q");
    assert!(rep.steps[0].held.iter().any(|(_, why)| why == "target-mismatch"), "{:?}", rep.steps[0].held);
    assert_eq!(hold_in(&b, &id(&wrong)), Some(HoldState::Open));
    assert_eq!(repr_in(&b, &hash_of(&x)), Some(Repr::Full), "the row the purge names is untouched");
}

// ---------------------------------------------------------------- signer revoked while waiting

/// The owner's purge waits for its target; the anchor then rotates the
/// owner key; the target arrives: `signer-revoked`, held, not masked.
#[test]
fn a_waiting_purge_whose_signer_was_revoked_holds_and_masks_nothing() {
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "s7k");
    let s0 = genesis_statement(OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.owner_keys = vec![epk(OWN2)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    // One owner key of statement 0 and the owner key it adds sign it.
    let mut sigs = vec![sig_over(OWN, &msg), sig_over(OWN2, &msg)];
    sigs.sort_by_key(|g| g.key().bytes());
    s1.sigs = sigs;
    let mut line = Line::new(&[]);
    line.push("P", "G", T0 + 10, &[put(&p)]);
    line.push("K", "P", T0 + 20, &[anchor_edit(&[s0, s1])]);
    line.push("W", "K", T0 + 30, &notes_in("w", std::slice::from_ref(&x)));
    let mut b = mem();
    to(&mut b, &line, "P");
    assert_eq!(held(&b), 1, "waiting");
    let k = to(&mut b, &line, "K");
    assert!(!k.steps[0].anchor_broken, "the rotation is a verified extension");
    let w = to(&mut b, &line, "W");
    assert!(w.steps[0].held.iter().any(|(_, why)| why == "signer-revoked"), "{:?}", w.steps[0].held);
    assert_eq!(held(&b), 1, "still held");
    assert_eq!(repr_in(&b, &vx), Some(Repr::Full), "a revoked signer masks nothing");
    assert!(replay::held_versions(&*b.snapshot().expect("s")).expect("held").contains(&vx));
}

// ---------------------------------------------------------------- batches, exact B and cold

/// A history with holds open part of the way: one replay, every step on
/// its own, and two other cuts give the same `replay_id` and the same
/// pending sets; exact `B` and a cold check agree while `B` holds.
#[test]
fn any_cut_of_the_history_and_exact_b_versus_cold_agree() {
    let x = secret();
    let y = later();
    let u = unsigned_purge(&x, "b8u");
    let p = owner_purge(&y, "b8p");
    let r = retract_of(id(&u), "b8r");
    let names = ["D", "U", "P", "R", "W", "E", "Z"];
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("U", "D", T0 + 20, &[put(&u)]);
    line.push("P", "U", T0 + 30, &[put(&p)]);
    line.push("R", "P", T0 + 40, &[put(&r)]);
    line.push("W", "R", T0 + 50, &notes_in("w", std::slice::from_ref(&y)));
    line.push("E", "W", T0 + 60, &[gone(&u), gone(&p)]);
    line.push("Z", "E", T0 + 70, &insert_step("ada", "z", 1));
    let fingerprint = |b: &MemBackend| {
        let s = b.snapshot().expect("s");
        let st = replay::state(&*s).expect("state").expect("replayed");
        (st.id().expect("replay id"), replay_common::open_of(&*s), st.gate)
    };
    let cuts: [&[&str]; 4] = [&["Z"], &names, &["U", "R", "Z"], &["P", "E", "Z"]];
    let mut at_p = Vec::new();
    let mut ends = Vec::new();
    for cut in cuts {
        let mut b = mem();
        for stop in cut {
            to(&mut b, &line, stop);
        }
        ends.push(fingerprint(&b));
        let mut c = mem();
        to(&mut c, &line, "P");
        at_p.push(fingerprint(&c));
    }
    assert!(ends.windows(2).all(|w| w[0] == w[1]), "every cut ends in one state");
    assert!(at_p.windows(2).all(|w| w[0] == w[1]));
    {
        let mut b = mem();
        to(&mut b, &line, "P");
        assert_eq!(held(&b), 2, "two holds open at P");
        let mut c = mem();
        for stop in ["D", "U", "P"] {
            to(&mut c, &line, stop);
        }
        assert_eq!(fingerprint(&b), fingerprint(&c), "one replay and steps agree with holds open");
    }
    // Exact B and cold, with B holding.
    let mut line = Line::new(&[]);
    line.push("X", "G", T0 + 5, &notes_in("x", std::slice::from_ref(&x)));
    line.push("B", "X", T0 + 10, &[put(&u)]);
    let h = insert_step("bob", "h", 2);
    line.push("H", "X", T0 + 20, &h);
    line.merge("M", "B", "H", T0 + 30, &h);
    let repo = line.materialize();
    let file = repo.scratch("store.vlog");
    j1_ci::refresh(&repo.dir, &oid(&repo, "B"), &file, NOW, genesis()).expect("refresh B");
    let hit = check(&repo, Some(&file));
    let cold = check(&repo, None);
    if let Some(d) = file.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
    assert!(hit.compared && cold.cold, "{:?} {:?}", hit.causes, cold.causes);
    assert!(kinds(&hit.base_blocking).contains(&PendingKind::PurgeHeld.code()), "B holds");
    assert_eq!(hit.judgment, cold.judgment);
    assert_eq!(hit.causes, cold.causes);
    assert_eq!(hit.new_blocking, cold.new_blocking);
    assert_eq!(hit.base_blocking, cold.base_blocking);
}

// ---------------------------------------------------------------- a store of `e8-step-9`

/// A store replayed under `e8-step-9` (its configuration digest) is
/// refused with `REBUILD_FROM_GIT`: the new hold leaves exist only under
/// the new digest.
#[test]
fn a_store_of_e8_step_9_is_rebuilt_from_git() {
    let digest = |rule: &[u8]| {
        let mut pre = replay::DOMAIN_REPLAY_CONFIG.to_vec();
        pre.extend_from_slice(&j1_state::RULE_VERSION.to_be_bytes());
        pre.extend_from_slice(&replay::default_policy().0);
        pre.extend_from_slice(b"step\0");
        pre.extend_from_slice(rule);
        Hash(sha256(&pre))
    };
    assert_eq!(digest(b"e8-step-11"), replay::formal_config_digest(), "the digest of the rule in force");
    let mut line = Line::new(&[]);
    line.push("A", "G", T0 + 10, &insert_step("ada", "a", 1));
    // `e8-step-10` judged reveals before its masks were settled: its
    // stores are rebuilt too.
    for rule in [&b"e8-step-9"[..], b"e8-step-10"] {
        let old = digest(rule);
        assert_ne!(old, replay::formal_config_digest());
        let mut b = mem();
        to(&mut b, &line, "G");
        {
            let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("txn");
            let mut st = replay::state(&*txn).expect("state").expect("replayed");
            st.config = old;
            let sh = txn.put_object(ObjKind::PENDING, &st.encode().expect("state")).expect("state");
            replay::set_state_keeping_roots(&mut *txn, sh).expect("pending");
            let hd = txn.head();
            txn.commit(hd, Durability::Full).expect("commit");
        }
        let mut src = line.g.clone();
        let got = replay::load_git(&mut b, &mut src, &line.fake_hex("A"), &replay::formal_options(1));
        assert!(got.as_ref().is_err_and(j1_state::is_rebuild_from_git), "{got:?}");
    }
}

// ---------------------------------------------------------------- a store built from Git alone

/// A new store directory rebuilt from Git (no `erased` root, nothing
/// purged locally) whose history holds the owner's purge holds the target
/// masked.
#[test]
fn a_rebuild_from_git_alone_masks_the_target() {
    use cretula::rebuild::{RebuildOptions, rebuild_from_git};
    use cretula::storage::log::LogBackend;
    use cretula::storage::vfs::MemVfs;
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "r10");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("P", "D", T0 + 20, &[put(&p)]);
    line.push("Z", "P", T0 + 30, &insert_step("ada", "z", 1));
    let vfs = MemVfs::new();
    let dir = Path::new("/r10");
    let cfg = || replay::engine_config([0x5c; 16], genesis());
    {
        let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg()).expect("create");
        let mut src = line.g.clone();
        replay::load_git(&mut b, &mut src, &line.fake_hex("G"), &replay::formal_options(1)).expect("G");
    }
    let mut src = line.g.clone();
    let out = rebuild_from_git(&vfs, dir, "s", &cfg(), &mut src, &line.fake_hex("Z"), &RebuildOptions::new(replay::formal_options(1)));
    assert!(out.is_ok(), "{out:?}");
    let b = LogBackend::open(vfs.clone(), dir, "s", cfg()).expect("open");
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked), "masked from the purge in Git history");
    assert!(in_purged(&*s, &vx));
    assert!(masked_in_dump(&*s, &vx));
    assert_eq!(open_holds(&*s), 0);
}

// ---------------------------------------------------------------- the store file after a replayed purge (0.2 attack round, purge B)

fn file_bytes(vfs: &cretula::storage::vfs::MemVfs, p: &Path) -> Vec<u8> {
    use cretula::storage::vfs::{OpenMode, Vfs, VfsFile};
    let f = vfs.open(p, OpenMode::ReadOnly).expect("open file");
    let n = usize::try_from(f.len().expect("len")).expect("n");
    let mut b = vec![0u8; n];
    let mut off = 0;
    while off < n {
        let k = f.read_at(&mut b[off..], off as u64).expect("read");
        if k == 0 {
            break;
        }
        off += k;
    }
    b
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// A store following `main` in two loads, the owner's `purge` in the
/// second: the version the first load wrote in full is masked, and the
/// load rewrites the whole file, so its full text is not left in
/// `<name>.vlog`. With another handle open the rewrite cannot run: the
/// load lands and its report says the full bytes are still in the file.
#[test]
fn a_replayed_purge_of_a_version_already_in_the_file_rewrites_the_file() {
    use cretula::storage::RewriteState;
    use cretula::storage::log::LogBackend;
    use cretula::storage::vfs::MemVfs;
    for busy in [false, true] {
        let x = secret();
        let vx = hash_of(&x);
        let p = owner_purge(&x, "file-two-loads");
        let mut line = Line::new(&[]);
        line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
        line.push("P", "D", T0 + 20, &[put(&p)]);
        let vfs = MemVfs::new();
        let dir = Path::new("/two-loads");
        let vlog = Path::new("/two-loads/s.vlog");
        let cfg = || replay::engine_config([0x5d; 16], genesis());
        let secret_bytes = b"zq-replay-purge-71";
        {
            let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg()).expect("create");
            let mut src = line.g.clone();
            let rep = replay::load_git(&mut b, &mut src, &line.fake_hex("D"), &replay::formal_options(1)).expect("D");
            assert!(rep.masked_in_file.is_empty() && rep.rewrite.is_none(), "{rep:?}");
        }
        assert!(has(&file_bytes(&vfs, vlog), secret_bytes), "the first load wrote the version in full");
        let rep = {
            let other = busy.then(|| LogBackend::open(vfs.clone(), dir, "s", cfg()).expect("other handle"));
            let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg()).expect("open");
            let mut src = line.g.clone();
            let rep = replay::load_git(&mut b, &mut src, &line.fake_hex("P"), &replay::formal_options(1)).expect("P");
            drop(other);
            rep
        };
        assert_eq!(rep.masked_in_file, vec![vx], "busy={busy}");
        let b = LogBackend::open(vfs.clone(), dir, "s", cfg()).expect("open");
        let s = b.snapshot().expect("s");
        assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
        assert_eq!(hold_state(&*s, &id(&p)), Some(HoldState::Masked));
        assert!(in_purged(&*s, &vx));
        assert_eq!(s.local().rewrite, RewriteState::None);
        let in_file = has(&file_bytes(&vfs, vlog), secret_bytes);
        assert_eq!(in_file, busy, "busy={busy}: the full text in the store file: {in_file}; rewrite {:?}", rep.rewrite);
        match &rep.rewrite {
            Some(Ok(r)) => {
                assert!(!busy, "{r:?}");
                assert_eq!(b.meta().generation, r.generation);
            }
            Some(Err(e)) => assert!(busy, "the rewrite failed: {e}"),
            None => panic!("busy={busy}: no rewrite after a mask of a version in the file: {rep:?}"),
        }
    }
}

/// One cold walk through the purge (the way `publish` and
/// `rebuild_from_git` replay): the full frame never reaches the file, and
/// the load does not rewrite it.
#[test]
fn a_replayed_purge_in_one_walk_needs_no_rewrite() {
    use cretula::storage::log::LogBackend;
    use cretula::storage::vfs::MemVfs;
    let x = secret();
    let vx = hash_of(&x);
    let p = owner_purge(&x, "file-one-walk");
    let mut line = Line::new(&[]);
    line.push("D", "G", T0 + 10, &notes_in("d", std::slice::from_ref(&x)));
    line.push("P", "D", T0 + 20, &[put(&p)]);
    line.push("Z", "P", T0 + 30, &insert_step("ada", "z", 1));
    let vfs = MemVfs::new();
    let dir = Path::new("/one-walk");
    let cfg = || replay::engine_config([0x5e; 16], genesis());
    let rep = {
        let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg()).expect("create");
        let mut src = line.g.clone();
        replay::load_git(&mut b, &mut src, &line.fake_hex("Z"), &replay::formal_options(1)).expect("Z")
    };
    assert!(rep.masked_in_file.is_empty() && rep.rewrite.is_none(), "{rep:?}");
    let b = LogBackend::open(vfs.clone(), dir, "s", cfg()).expect("open");
    let s = b.snapshot().expect("s");
    assert_eq!(repr(&*s, &vx), Some(Repr::Masked));
    assert!(!has(&file_bytes(&vfs, Path::new("/one-walk/s.vlog")), b"zq-replay-purge-71"));
}
