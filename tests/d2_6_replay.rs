// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Replay of a revert or an adoption: the first stamp a replayed revert or adoption takes
//! under the step rule is stored and does not count, and a local unrevert
//! asks for a marker whose first stamp counts. A local revert committed to
//! Git with its report replays lowered as it was previewed; landing
//! draws record nonces from the operating system, so those cases are Unix
//! only.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use cretula::ce::Value;
use cretula::commit::SESSIONS_TABLE;
use cretula::evidence::{SignedClaim, Subject};
use cretula::guard::authorization::Approval;
use cretula::guard::gate::{self, LocalHooks, LocalPreview};
use cretula::guard::revert::{RevertRequest, RevertTarget, Scope};
use cretula::guard::{self, ConfirmBody, GroupKey, Severity};
use cretula::j1_state::ObjectCode;
use cretula::j1_step;
use cretula::record::Record;
use cretula::replay;
use cretula::session::{Session, SessionKind};
use cretula::storage::ReadStore;
use cretula::storage::mem::MemBackend;
use cretula::systables::{self, Adopt, AdoptKind, REPORTS_TABLE, Revert, SystemRecord};
use cretula::{Error, Hash};
use replay_common::{at, edit, header_file, system_file};

const UUID: [u8; 16] = [77; 16];
const T: i64 = replay_common::T0 * 1000 + 120_000;

fn id(s: &Session) -> Hash {
    s.id().expect("id")
}

fn confirm(p: &LocalPreview, actor: &str, signer: u8, valid_ms: i64) -> SignedClaim {
    confirm_seen(p, actor, signer, valid_ms, p.report_hash, Hash([4; 32]))
}

/// [`confirm`] naming report `seen`, in claim session `session`.
fn confirm_seen(p: &LocalPreview, actor: &str, signer: u8, valid_ms: i64, seen: Hash, session: Hash) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own)).expect("impacts")
        .iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
    let body = ConfirmBody {
        max_severity: Severity::Critical, bounds, expires_ms: None, report_hash_seen: seen,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable())
            .map(|r| r.instance.key().expect("reason")).collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, session, &body)
        .expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

/// The owner's and the maintainer's confirmations of a local preview.
fn both(p: &LocalPreview) -> Vec<SignedClaim> {
    let t = p.time_ms;
    vec![confirm(p, "owner", ci_common::OWN, t - 5), confirm(p, "maintainer", ci_common::MNT, t - 6)]
}

fn formal(line: &mut ci_common::Line, name: &str) -> MemBackend {
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex(name);
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    b
}

/// The Git file edit that holds exactly `rec` (its nonces kept).
fn dump(rec: &Record) -> ci_common::Edit {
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

/// A local revert or restore-at previewed, confirmed, and landed on a
/// formal store, then dumped as one Git commit with the same records (the
/// header, the data, the markers, the report, the confirmations).
fn landed_as_git(b: &mut MemBackend, req: &RevertRequest, report_row: bool) -> (LocalPreview, Vec<ci_common::Edit>) {
    let first = gate::preview_revert_fixture(&*b, req, &[], T).expect("preview").expect("something");
    let again = |c: &[SignedClaim]| gate::preview_revert_material_fixture(&*b, &first.material, c, T).expect("again");
    let owner = both(&first.gate)[..1].to_vec();
    let claims = if again(&owner).gate.approval == Approval::Approved { owner } else { both(&first.gate) };
    let p = again(&claims);
    let hooks = LocalHooks { now_ms: Some(T), ..LocalHooks::default() };
    let landed = gate::revert_apply_fixture(b, &p.material, &p.gate.intent(), &claims, &hooks).expect("lands");
    let mut edits = vec![dump(&p.material.header)];
    for o in &p.material.operations {
        match &o.after {
            Some(rec) => edits.push(dump(rec)),
            None => panic!("these cases delete nothing"),
        }
    }
    let mut claims: std::collections::BTreeMap<Hash, Vec<Record>> = std::collections::BTreeMap::new();
    for key in &landed.landed.added {
        let rec = record_at(b, key);
        match key.0.as_str() {
            REPORTS_TABLE if !report_row => {}
            systables::CLAIMS_TABLE => {
                let session = SignedClaim::from_record(&rec).expect("claim").claim.session;
                claims.entry(session).or_default().push(rec);
            }
            _ => edits.push(dump(&rec)),
        }
    }
    // One `_claims` file per session (its dump scope).
    for (session, mut recs) in claims {
        recs.sort_by(|a, b| a.id.cmp(&b.id));
        let (scope, name) = systables::session_bucket(&session);
        edits.push((format!("db/_claims/{scope}/{name}.vtx"), Some(replay_common::file(systables::CLAIMS_TABLE, &scope, &recs))));
    }
    (p.gate, edits)
}

fn summary(line: &mut ci_common::Line, name: &str) -> replay::E8Summary {
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex(name);
    let r = replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    r.steps.last().and_then(|s| s.e8.clone()).expect("judged")
}

fn effective(s: &replay::E8Summary, code: &str) -> Option<Severity> {
    s.reasons.iter().find(|(c, _, _)| c == code).map(|(_, _, e)| *e)
}

/// The ids of the rows of `table` the gate keeps in force after `name`,
/// and whether the raw tree holds row `id` of it.
fn marks_at(line: &mut ci_common::Line, name: &str, table: &str) -> (Vec<String>, std::collections::BTreeSet<String>) {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    let gate_root = replay::state(&*s).expect("state").expect("replayed").gate;
    let marks = j1_step::effective_marks(&*s, &gate_root, table, &std::collections::BTreeSet::new()).expect("marks");
    let raw = replay_common::db_of(&*s).into_keys().filter(|(t, _)| t == table).map(|(_, id)| id).collect();
    (marks.into_keys().map(|(_, id)| id).collect(), raw)
}

fn has(s: &replay::E8Summary, code: &str) -> bool {
    s.reasons.iter().any(|(c, _, _)| c == code)
}

/// A line where session `lead` writes a note (G).
fn lead_line() -> (ci_common::Line, Hash) {
    let mut lead = ci_common::hdr("ann", "lead", &[("notes".to_owned(), "k".to_owned())], &[], None);
    lead.scope = None;
    let line = ci_common::Line::new(&[edit(header_file(&lead)), edit(at("notes", "k", &[ci_common::note("k", 1)]))]);
    (line, id(&lead))
}

fn plain_header(actor: &str, tag: &str) -> Session {
    let mut h = ci_common::hdr(actor, tag, &[], &[], None);
    h.scope = None;
    h
}

/// A step that calls itself a revert, child of `parent`: judged with the
/// step-before emergency state.
fn revert_child(parent: Hash, tag: &str) -> Vec<ci_common::Edit> {
    let mut h = plain_header("fixer", tag);
    h.kind = SessionKind::Revert;
    h.parent = Some(parent);
    vec![edit(header_file(&h))]
}

/// A suspension in force stays in force when a lift
/// arrives in a step that is not released; the revert step under the
/// suspended parent is refused `session-suspended`.
#[test]
fn replay_unreleased_lift_keeps_the_suspension() {
    let (mut line, lead) = lead_line();
    let suspend = systables::Suspension::Suspend { session: lead, by: "owner".into(), reason: "ops-halt".into() };
    line.push_confirmed("S", "G", replay_common::T0 + 1, &[edit(header_file(&plain_header("kim", "s"))), edit(system_file(&suspend, "s"))], 8);
    let sid = suspend.id().expect("id").to_hex();
    assert_eq!(marks_at(&mut line, "S", systables::SUSPENDS_TABLE).0, vec![sid.clone()], "the confirmed suspension is in force");
    let lift = systables::Suspension::Lift { suspend: suspend.id().expect("id"), by: "owner".into() };
    line.push("L", "S", replay_common::T0 + 2, &[edit(header_file(&plain_header("kim", "l"))), edit(system_file(&lift, "l"))]);
    let (marks, raw) = marks_at(&mut line, "L", systables::SUSPENDS_TABLE);
    assert_eq!(marks, vec![sid], "the unreleased lift is not in force");
    assert_eq!(raw.len(), 2, "the raw tree holds both rows");
    line.push("R", "L", replay_common::T0 + 3, &revert_child(lead, "r"));
    let s = summary(&mut line, "R");
    assert!(has(&s, "session-suspended"), "{:?}", s.reasons);
}

/// The other way: a suspension whose step is not
/// released blocks nothing.
#[test]
fn replay_unreleased_suspension_blocks_nothing() {
    let (mut line, lead) = lead_line();
    let suspend = systables::Suspension::Suspend { session: lead, by: "owner".into(), reason: "ops-halt".into() };
    line.push("S", "G", replay_common::T0 + 1, &[edit(header_file(&plain_header("kim", "s"))), edit(system_file(&suspend, "s"))]);
    let (marks, raw) = marks_at(&mut line, "S", systables::SUSPENDS_TABLE);
    assert!(marks.is_empty() && raw.len() == 1, "{marks:?} {raw:?}");
    line.push("R", "S", replay_common::T0 + 3, &revert_child(lead, "r"));
    let s = summary(&mut line, "R");
    assert!(!has(&s, "session-suspended"), "{:?}", s.reasons);
}

/// As the local entry, a Git revert step's parent must have a
/// header readable before the step.
#[test]
fn replay_revert_parent_must_have_a_header() {
    let (mut line, _) = lead_line();
    line.push("R", "G", replay_common::T0 + 3, &revert_child(Hash([7; 32]), "r"));
    let s = summary(&mut line, "R");
    assert!(has(&s, "session-suspended"), "{:?}", s.reasons);
}

/// The gate keeps the markers in force. A proven, confirmed
/// revert's marker takes effect; the same step without its confirmations
/// leaves it out though the raw tree holds it; an unconfirmed step that
/// deletes a marker in force leaves it in force.
#[cfg(unix)]
#[test]
fn replay_markers_in_force_follow_release() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let mid = marker.id().expect("id").to_hex();
    let path = dump(&record_at(&local, &(systables::REVERTS_TABLE.to_owned(), mid.clone()))).0;
    line.push("R", "A", replay_common::T0 + 300, &edits);
    assert!(summary(&mut line, "R").releases);
    assert_eq!(marks_at(&mut line, "R", systables::REVERTS_TABLE).0, vec![mid.clone()]);
    line.push("U", "R", replay_common::T0 + 400, &[(path, None)]);
    assert!(!summary(&mut line, "U").releases);
    let (marks, raw) = marks_at(&mut line, "U", systables::REVERTS_TABLE);
    assert!(!raw.contains(&mid), "the raw tree lost it");
    assert_eq!(marks, vec![mid.clone()], "an unreleased deletion leaves it in force");
    let bare: Vec<ci_common::Edit> = edits.into_iter().filter(|(path, _)| !path.starts_with("db/_claims/")).collect();
    line.push("P", "A", replay_common::T0 + 300, &bare);
    assert!(!summary(&mut line, "P").releases);
    let (marks, raw) = marks_at(&mut line, "P", systables::REVERTS_TABLE);
    assert!(raw.contains(&mid) && marks.is_empty(), "{marks:?} {raw:?}");
}

/// A marker taken out of force does not come back on
/// a released step that proves no revert, though its first stamp counted.
#[cfg(unix)]
#[test]
fn replay_counted_marker_does_not_ride_back() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let mid = marker.id().expect("id").to_hex();
    let (path, file) = dump(&record_at(&local, &(systables::REVERTS_TABLE.to_owned(), mid.clone())));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    assert_eq!(marks_at(&mut line, "R", systables::REVERTS_TABLE).0, vec![mid.clone()]);
    line.push_confirmed("U", "R", replay_common::T0 + 400, &[edit(header_file(&plain_header("kim", "u"))), (path.clone(), None)], 9);
    let s = summary(&mut line, "U");
    assert!(s.releases, "{:?}", s.reasons);
    assert!(marks_at(&mut line, "U", systables::REVERTS_TABLE).0.is_empty(), "a released removal takes it out");
    // The same marker file back, with every confirmation the step asks (in
    // claim files of their own: 20 is clear of U's).
    line.push_confirmed("V", "U", replay_common::T0 + 500, &[edit(header_file(&plain_header("kim", "v"))), (path, file)], 20);
    let s = summary(&mut line, "V");
    assert!(s.releases, "{:?} {:?} {:?}", s.verdict, s.reasons, s.confirmations);
    let (marks, raw) = marks_at(&mut line, "V", systables::REVERTS_TABLE);
    assert!(raw.contains(&mid), "the raw tree holds it again");
    assert!(marks.is_empty(), "no proof in this step: it stays out of force");
}

/// The blocking pending kinds open at `name`, and the `MarkerDiverged`
/// keys among them.
fn open_at(line: &mut ci_common::Line, name: &str) -> (std::collections::BTreeSet<u8>, Vec<(String, String)>) {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    let open = replay::open_pending(&*s).expect("pending");
    let kinds = open.iter().filter(|p| p.kind.blocks()).map(|p| p.kind.code()).collect();
    let keys = open
        .iter()
        .filter(|p| p.kind == replay::PendingKind::MarkerDiverged)
        .map(|p| (String::from_utf8(p.object[0].clone()).expect("t"), String::from_utf8(p.object[1].clone()).expect("id")))
        .collect();
    (kinds, keys)
}

fn publish_check(line: &mut ci_common::Line, name: &str) -> (Result<replay::PublishCheck, Error>, Vec<(String, String)>) {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    (replay::check_publish(&*s), replay::marker_divergence(&*s).expect("divergence"))
}

fn levels_at(line: &mut ci_common::Line, name: &str) -> Vec<(u8, Hash)> {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    cretula::grade::grade_head(&*s).expect("grade").stamp.levels
}

/// A step of `kim` that rewrites the note `x` of [`a4_line`].
fn rewrite_x(tag: &str) -> Vec<ci_common::Edit> {
    let mut h = plain_header("kim", tag);
    h.touched = vec![("notes".to_owned(), "x".to_owned())];
    vec![edit(header_file(&h)), edit(at("notes", "x", &[ci_common::record("notes", "x", vec![("body", Value::Str(format!("ab {tag}")))])]))]
}

/// R lands a proven revert's marker in
/// force; U deletes it without confirmation, so the raw tree lacks a marker
/// the gate keeps. `MarkerDiverged` (22) is open and the publish gate says
/// `Pending`; an unrelated step and a late confirmation of U leave it open;
/// putting the row back closes it, and the levels are those of the line
/// without U.
#[cfg(unix)]
fn diverged_line() -> (ci_common::Line, String, ci_common::Edit) {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let mid = marker.id().expect("id").to_hex();
    let file = dump(&record_at(&local, &(systables::REVERTS_TABLE.to_owned(), mid.clone())));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    line.push("U", "R", replay_common::T0 + 400, &u_edits(&mid, &file.0));
    (line, mid, file)
}

/// U of [`diverged_line`]: a header that declares the deletion of the
/// marker, and the deletion.
#[cfg(unix)]
fn u_edits(mid: &str, path: &str) -> Vec<ci_common::Edit> {
    let mut h = ci_common::hdr("kim", "u", &[], &[(systables::REVERTS_TABLE.to_owned(), mid.to_owned())], None);
    h.scope = None;
    vec![edit(header_file(&h)), (path.to_owned(), None)]
}

/// The session of U.
#[cfg(unix)]
fn u_session(mid: &str) -> Hash {
    let mut h = ci_common::hdr("kim", "u", &[], &[(systables::REVERTS_TABLE.to_owned(), mid.to_owned())], None);
    h.scope = None;
    id(&h)
}

/// L of [`diverged_line`]: every confirmation U asks, late.
#[cfg(unix)]
fn late_confirmation(line: &mut ci_common::Line) -> Vec<ci_common::Edit> {
    let asked = summary(line, "U");
    let mut e = vec![edit(header_file(&plain_header("kim", "l")))];
    e.extend(ci_common::confirmations_of(&asked, 30).iter().map(|c| ci_common::claims_edit(std::slice::from_ref(c))));
    e
}

/// Whether a `GuardUnconfirmed` of `session` is open at `name`.
fn unconfirmed_of(line: &mut ci_common::Line, name: &str, session: Hash) -> bool {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    replay::open_pending(&*s)
        .expect("pending")
        .iter()
        .any(|p| p.kind == replay::PendingKind::GuardUnconfirmed && p.object[0] == session.0.to_vec())
}

#[cfg(unix)]
#[test]
fn marker_divergence_blocks_publishing_until_the_row_is_back() {
    let (mut line, mid, file) = diverged_line();
    let key = (systables::REVERTS_TABLE.to_owned(), mid);
    let (kinds_u, open) = open_at(&mut line, "U");
    assert_eq!(open, vec![key.clone()]);
    assert!(kinds_u.len() > 1, "U opens its own event entry too: {kinds_u:?}");
    let (got, d) = publish_check(&mut line, "U");
    assert_eq!(d, vec![key.clone()]);
    // The direct comparison answers first: one diverged key.
    assert!(matches!(got, Err(Error::Pending { count: 1 })), "{got:?}");
    // A late confirmation closes U's 17 and leaves 22 open; so does an
    // unrelated step.
    let u = u_session(&key.1);
    assert!(unconfirmed_of(&mut line, "U", u), "U waits for a confirmation: {kinds_u:?}");
    let late = late_confirmation(&mut line);
    line.push("L", "U", replay_common::T0 + 500, &late);
    assert!(!unconfirmed_of(&mut line, "L", u), "the late confirmation closed U's 17");
    assert_eq!(open_at(&mut line, "L").1, vec![key.clone()], "a late confirmation does not close it");
    line.push("W", "L", replay_common::T0 + 600, &rewrite_x("w"));
    assert_eq!(open_at(&mut line, "W").1, vec![key.clone()]);
    assert!(matches!(publish_check(&mut line, "W").0, Err(Error::Pending { .. })));
    // The row put back as it was: closed, nothing diverges.
    line.push("B", "W", replay_common::T0 + 700, &[edit(header_file(&plain_header("kim", "b"))), file]);
    assert!(open_at(&mut line, "B").1.is_empty());
    assert!(publish_check(&mut line, "B").1.is_empty());
    line.push("W2", "R", replay_common::T0 + 500, &rewrite_x("w"));
    assert_eq!(levels_at(&mut line, "B"), levels_at(&mut line, "W2"), "the levels of the line without U");
}

/// The other way: a marker whose step is not released is in the raw
/// tree only; deleting the row closes it.
#[cfg(unix)]
#[test]
fn unreleased_marker_blocks_publishing_until_deleted() {
    let (mut line, w) = witness_line();
    let mut fixer = plain_header("fixer", "m");
    fixer.kind = SessionKind::Revert;
    let marker = Revert { session: w, by_session: id(&fixer), reason: "mistake".to_owned() };
    let file = system_file(&marker, "m");
    line.push("M", "A", replay_common::T0 + 2, &[edit(header_file(&fixer)), edit(file.clone())]);
    let key = (systables::REVERTS_TABLE.to_owned(), marker.id().expect("id").to_hex());
    assert_eq!(open_at(&mut line, "M").1, vec![key.clone()]);
    let (got, d) = publish_check(&mut line, "M");
    assert_eq!(d, vec![key]);
    assert!(matches!(got, Err(Error::Pending { .. })), "{got:?}");
    line.push("D", "M", replay_common::T0 + 3, &[edit(header_file(&plain_header("kim", "d"))), (file.0, None)]);
    assert!(open_at(&mut line, "D").1.is_empty());
    assert!(publish_check(&mut line, "D").1.is_empty());
    line.push("N", "A", replay_common::T0 + 2, &[edit(header_file(&fixer))]);
    assert_eq!(levels_at(&mut line, "D"), levels_at(&mut line, "N"), "the levels of the line that never had it");
}

/// While a marker diverges, the raw grade's levels are not the
/// gate's, so a step that rewrites a graded record is judged with
/// `a1-unverified` and `a7-unverified`; the same step on the line without
/// the divergence is not.
#[cfg(unix)]
#[test]
fn divergence_leaves_the_levels_unknown() {
    let (mut line, _, _) = diverged_line();
    line.push("W", "U", replay_common::T0 + 500, &rewrite_x("w"));
    line.push("W2", "R", replay_common::T0 + 500, &rewrite_x("w"));
    let diverged = summary(&mut line, "W");
    let clean = summary(&mut line, "W2");
    assert!(has(&diverged, "a1-unverified"), "{:?}", diverged.reasons);
    assert!(!has(&clean, "a1-unverified"), "{:?}", clean.reasons);
}

/// Cold and warm replays, and CI's check of U, agree on
/// the entry; CI reports it as new.
#[cfg(unix)]
#[test]
fn marker_divergence_is_the_same_cold_warm_and_in_ci() {
    let (mut line, mid, file) = diverged_line();
    let key = vec![(systables::REVERTS_TABLE.to_owned(), mid)];
    let cold = open_at(&mut line, "U").1;
    let mut warm = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let r_oid = line.fake_hex("R");
    replay::load_git(&mut warm, &mut line.g, &r_oid, &replay::formal_options(1)).expect("to R");
    let u_oid = line.fake_hex("U");
    replay::load_git(&mut warm, &mut line.g, &u_oid, &replay::formal_options(1)).expect("on to U");
    let s = warm.snapshot().expect("snapshot");
    let warm_keys: Vec<(String, String)> = replay::open_pending(&*s)
        .expect("pending")
        .iter()
        .filter(|p| p.kind == replay::PendingKind::MarkerDiverged)
        .map(|p| (String::from_utf8(p.object[0].clone()).expect("t"), String::from_utf8(p.object[1].clone()).expect("id")))
        .collect();
    assert_eq!(cold, key);
    assert_eq!(warm_keys, key);
    line.merge("M", "R", "U", replay_common::T0 + 450, &u_edits(&key[0].1, &file.0));
    let repo = line.materialize();
    let hex = |n: &str| cretula::gitsrc::Oid::from_hex(&repo.hex(n)).expect("oid");
    let got = cretula::j1_ci::check(&cretula::j1_ci::CheckRequest {
        repo: &repo.dir,
        base: &hex("R"),
        head: &hex("U"),
        merge: &hex("M"),
        now_ms: (replay_common::T0 + 1_000) * 1000,
        genesis: ci_common::genesis(),
        store: None,
    });
    assert!(got.new_blocking.iter().any(|(_, c)| *c == replay::PendingKind::MarkerDiverged.code()), "{:?}", got.new_blocking);
}

/// The publish gate's direct comparison stands without the ledger:
/// with no `MarkerDiverged` entry written, `check_publish` answers with the
/// one diverged key before the ledger's count, and publish still
/// refuses while the raw marker is missing.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn the_direct_comparison_stands_without_the_ledger() {
    let (mut line, _, _) = diverged_line();
    let late = late_confirmation(&mut line);
    line.push("L", "U", replay_common::T0 + 500, &late);
    replay::skip_marker_ledger(true);
    let (kinds, open) = open_at(&mut line, "L");
    let (got, d) = publish_check(&mut line, "L");
    let repo = line.materialize();
    let target = cretula::gitsrc::Oid::from_hex(&repo.hex("L")).expect("oid");
    let out = repo.scratch("formal.vlog");
    let trust = ci_common::trust_record(false);
    let ticket = cretula::j1_ci::publish(&cretula::j1_ci::PublishRequest {
        repo: &repo.dir,
        oid: &target,
        main: &target,
        trust: &trust,
        previous: None,
        out: &out,
        now_ms: (replay_common::T0 + 1_000) * 1000,
        genesis: ci_common::genesis(),
    });
    replay::skip_marker_ledger(false);
    // No ledger entry; what else the line leaves open blocks too, but the
    // direct comparison answers first, with the one diverged key.
    assert!(open.is_empty() && kinds.len() > 1, "{kinds:?}");
    assert_eq!(d.len(), 1);
    assert!(matches!(got, Err(Error::Pending { count: 1 })), "{got:?}");
    assert!(matches!(ticket, Err(cretula::j1_ci::RefreshError::Ticket)), "{:?}", ticket.as_ref().map(|_| ()));
    if let Some(d) = out.parent() {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The testimony line of `testimony_only_revert_reports_its_effects`: G,
/// then A with `witness` and one claim of its session.
fn witness_line() -> (ci_common::Line, Hash) {
    let mut line = ci_common::Line::new(&[]);
    let witness = ci_common::hdr("ann", "witness", &[], &[], None);
    let body = ConfirmBody {
        max_severity: Severity::High, bounds: Vec::new(), expires_ms: None, report_hash_seen: Hash([7; 32]),
        reasons_acked: Vec::new(),
    };
    let claim = guard::confirm_claim(Subject::Change(Hash([8; 32])), "owner", replay_common::T0 * 1000, id(&witness), &body)
        .expect("claim");
    let claim = ci_common::signed_claim(claim, ci_common::OWN);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&witness)), ci_common::claims_edit(&[claim])], 8);
    (line, id(&witness))
}

/// Two markers in force name one session; a second
/// revert of it takes no force more, and taking one marker out gives none
/// back.
#[cfg(unix)]
#[test]
fn two_markers_of_one_session_count_once() {
    let (mut line, w) = witness_line();
    let mut local = formal(&mut line, "A");
    let (p1, _) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r1"), true);
    assert_eq!(p1.report.trust.claims_lost, 1);
    let second = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Sessions(vec![w]), "r2"), &[], T)
        .expect("preview")
        .expect("a second marker");
    assert_eq!((second.gate.report.trust.audits_invalidated, second.gate.report.trust.claims_lost), (0, 0));
    landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r2"), true);
    let un = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Unrevert(p1.report.session), "u"), &[], T)
        .expect("preview")
        .expect("something");
    assert_eq!(un.gate.report.trust.claims_gained, 0, "the other marker still holds");
}

/// A marker in force that cannot be read (masked)
/// fails closed: an unrevert of it is refused, and a second revert of its
/// session counts the claim it may take the force from.
#[cfg(unix)]
#[test]
fn masked_marker_in_force_fails_closed() {
    use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
    let (mut line, w) = witness_line();
    let mut local = formal(&mut line, "A");
    let (p1, _) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r1"), true);
    let marker = Revert { session: w, by_session: p1.report.session, reason: "mistake".to_owned() };
    let h = {
        let s = local.snapshot().expect("snapshot");
        *replay_common::db_of(&*s).get(&(systables::REVERTS_TABLE.to_owned(), marker.id().expect("id").to_hex())).expect("marker")
    };
    let masked = {
        let s = local.snapshot().expect("snapshot");
        cretula::record::mask_bytes(&s.object(&h).expect("read").expect("object").bytes).expect("mask")
    };
    let mut txn = local.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    txn.mask_object(&h, &masked).expect("mask");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    let got = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Unrevert(p1.report.session), "u"), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("cannot be read")), "{got:?}");
    let second = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Sessions(vec![w]), "r2"), &[], T)
        .expect("preview")
        .expect("a second marker");
    assert_eq!(second.gate.report.trust.claims_lost, 1);
}

/// A marker whose step is not released takes no force
/// from the testimony of the session it names: a revert of that session
/// afterwards still finds the one claim to take the force from.
#[cfg(unix)]
#[test]
fn replay_unreleased_marker_leaves_testimony_in_force() {
    let mut line = ci_common::Line::new(&[]);
    let witness = ci_common::hdr("ann", "witness", &[], &[], None);
    let body = ConfirmBody {
        max_severity: Severity::High, bounds: Vec::new(), expires_ms: None, report_hash_seen: Hash([7; 32]),
        reasons_acked: Vec::new(),
    };
    let claim = guard::confirm_claim(Subject::Change(Hash([8; 32])), "owner", replay_common::T0 * 1000, id(&witness), &body)
        .expect("claim");
    let claim = ci_common::signed_claim(claim, ci_common::OWN);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&witness)), ci_common::claims_edit(&[claim])], 8);
    let mut fixer = plain_header("fixer", "m");
    fixer.kind = SessionKind::Revert;
    let marker = Revert { session: id(&witness), by_session: id(&fixer), reason: "mistake".to_owned() };
    line.push("M", "A", replay_common::T0 + 2, &[edit(header_file(&fixer)), edit(system_file(&marker, "m"))]);
    let (marks, raw) = marks_at(&mut line, "M", systables::REVERTS_TABLE);
    assert!(marks.is_empty() && raw.len() == 1, "{marks:?} {raw:?}");
    let local = formal(&mut line, "M");
    let p = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Sessions(vec![id(&witness)]), "r"), &[], T)
        .expect("preview")
        .expect("something");
    assert_eq!((p.gate.report.trust.audits_invalidated, p.gate.report.trust.claims_lost), (1, 1));
}

/// The replacement-character line: G holds `x` with U+FFFD, A cleans it
/// (session `w`); a revert of `w` puts the old value back.
fn a4_line() -> (ci_common::Line, Hash) {
    let body = |s: &str| ci_common::record("notes", "x", vec![("body", Value::Str(s.to_owned()))]);
    let mut line = ci_common::Line::new(&[edit(at("notes", "x", &[body("a\u{fffd}b")]))]);
    let mut w = ci_common::hdr("ann", "w", &[("notes".to_owned(), "x".to_owned())], &[], None);
    w.scope = None;
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&w)), edit(at("notes", "x", &[body("ab")]))], 8);
    (line, id(&w))
}

fn revert_request(target: RevertTarget, tag: &str) -> RevertRequest {
    let mut header = ci_common::hdr("fixer", tag, &[], &[], None);
    header.kind = SessionKind::Revert;
    header.scope = None;
    RevertRequest { target, scope: Scope::Whole, reason: "mistake".to_owned(), header }
}

/// A revert previewed and confirmed locally, then committed to Git with
/// its report, replays lowered as the local preview was (`a4-replacement-char` at high), its
/// confirmations counting; without the report its confirmations name, the
/// same step is judged by the ordinary rules (`a4-replacement-char` stays a reject) and says
/// why.
#[cfg(unix)]
#[test]
fn replay_requires_bound_hint() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let req = revert_request(RevertTarget::Sessions(vec![w]), "r");
    let (p, edits) = landed_as_git(&mut local, &req, true);
    assert_eq!(p.report.reasons.iter().find(|r| r.instance.code() == "a4-replacement-char").map(|r| r.effective), Some(Severity::High));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-")), "{:?}", s.diagnostics);
    assert_eq!(s.change_digest, p.report.change_digest, "the same step");
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::High), "{:?}", s.reasons);
    assert!(s.releases, "the local confirmations count in Git: {:?}", s.confirmations);
    // Its marker counts: the testimony of `w` loses its force in Git too.
    let mut fresh = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex("R");
    replay::load_git(&mut fresh, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    let snap = fresh.snapshot().expect("snapshot");
    let gate_root = replay::state(&*snap).expect("state").expect("replayed").gate;
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let stamp = j1_step::stored_stamp(&*snap, &gate_root, ObjectCode::Revert, &marker.id().expect("id")).expect("read").expect("stamped");
    assert!(stamp.counts(), "{stamp:?}");

    // The same step without its report: no hint.
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (_, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), false);
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(s.diagnostics.contains(&"hint-missing"), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
    assert!(!s.releases);
}

/// A report of the same change under another operation or session, stored
/// as its own `_reports` row, and an owner's confirmation naming it (in its
/// own claim session, so in its own file).
fn other_report(p: &LocalPreview, edit_report: impl FnOnce(&mut guard::Report)) -> Vec<ci_common::Edit> {
    let mut report = p.report.clone();
    edit_report(&mut report);
    let body = guard::encode_report(&report).expect("report");
    let hash = guard::report_hash(&body);
    let mut n = 0u8;
    let rec = systables::Report { hash, body }
        .to_record(&mut || {
            n += 1;
            Ok([0x60 + n; 16])
        })
        .expect("report row");
    let claim = confirm_seen(p, "owner", ci_common::OWN, p.time_ms - 4, hash, Hash([5; 32]));
    vec![dump(&rec), ci_common::claims_edit(&[claim])]
}

/// Two hints that hold and derive different operations: the step is
/// judged by the ordinary rules, and `a4-replacement-char` stays a reject.
#[cfg(unix)]
#[test]
fn replay_conflicting_hints_fail_closed() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, mut edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    edits.extend(other_report(&p, |r| {
        r.op.args = guard::OpArgs::RevertBatch { sessions: vec![w], records: vec![("notes".to_owned(), "x".to_owned())], last: true };
    }));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(s.diagnostics.contains(&"hint-conflict"), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
}

/// A confirmation naming a report of another session is no hint (the
/// step's own report is left out); that report arriving with the step is a
/// row outside the proof: `out-of-scope`.
#[cfg(unix)]
#[test]
fn replay_confused_hint_is_no_hint() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, mut edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), false);
    edits.extend(other_report(&p, |r| r.session = Hash([0x99; 32])));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(s.diagnostics.contains(&"out-of-scope"), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
}

/// A row smuggled into an evidence table with the revert (an
/// `_adopts` row) is outside the proven derivation: not lowered, and said.
#[cfg(unix)]
#[test]
fn replay_smuggled_evidence_row_is_not_lowered() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, mut edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let adopt = Adopt {
        from: w,
        kind: AdoptKind::Write,
        table: "notes".to_owned(),
        id: "x".to_owned(),
        field: None,
        to: p.report.session,
        by: p.report.session,
        reason: None,
        supersedes: None,
    };
    edits.push(edit(system_file(&adopt, "smuggled")));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    // The smuggled row changes the change digest: the report arriving with
    // the step is no longer one of this change, and no
    // confirmation names this step, so nothing lowers it.
    assert_ne!(s.change_digest, p.report.change_digest);
    assert!(s.diagnostics.contains(&"out-of-scope"), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
}

/// Replaying the line in one go (cold) and up to A then on to R (warm)
/// gives the same state: the data, the gate (stamps, usage, window, pending
/// keys), and the local pending tree.
#[cfg(unix)]
#[test]
fn replay_cold_and_warm_agree() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (_, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let cold = formal(&mut line, "R");
    let mut warm = formal(&mut line, "A");
    let oid = line.fake_hex("R");
    replay::load_git(&mut warm, &mut line.g, &oid, &replay::formal_options(1)).expect("warm replay");
    let view = |b: &MemBackend| {
        let s = b.snapshot().expect("snapshot");
        let st = replay::state(&*s).expect("state").expect("replayed");
        (s.head().db_root, st.gate, st.commit, s.local().pending)
    };
    assert_eq!(view(&cold), view(&warm));
}

/// A revert of a session that only wrote testimony writes only
/// its marker; the report says the claims it takes the force from (key 11)
/// and leaves `a1-unverified` and `a7-unverified` instead of judging them
/// on levels that miss the drops. Its unrevert says the claims that regain
/// force.
#[cfg(unix)]
#[test]
fn testimony_only_revert_reports_its_effects() {
    let mut line = ci_common::Line::new(&[]);
    let witness = ci_common::hdr("ann", "witness", &[], &[], None);
    let body = ConfirmBody {
        max_severity: Severity::High, bounds: Vec::new(), expires_ms: None, report_hash_seen: Hash([7; 32]),
        reasons_acked: Vec::new(),
    };
    let claim = guard::confirm_claim(Subject::Change(Hash([8; 32])), "owner", replay_common::T0 * 1000, id(&witness), &body)
        .expect("claim");
    let claim = ci_common::signed_claim(claim, ci_common::OWN);
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&witness)), ci_common::claims_edit(&[claim])], 8);
    let mut local = formal(&mut line, "A");
    let (p, _) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![id(&witness)]), "r"), true);
    assert_eq!((p.report.trust.audits_invalidated, p.report.trust.claims_lost, p.report.trust.claims_gained), (1, 1, 0));
    let codes: Vec<&str> = p.report.reasons.iter().map(|r| r.instance.code()).collect();
    assert!(codes.contains(&"a7-unverified") || codes.contains(&"a1-unverified"), "{codes:?}");
    let first = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Unrevert(p.report.session), "u"), &[], T)
        .expect("preview")
        .expect("something");
    assert_eq!((first.gate.report.trust.claims_gained, first.gate.report.trust.audits_invalidated), (1, 0));
}

/// Every claim that cannot be read counts on the side
/// of the reverted session, one each.
#[cfg(unix)]
#[test]
fn testimony_counts_every_unreadable_claim() {
    use cretula::storage::{Backend, Durability, SpaceBudget, WriteClass};
    let mut line = ci_common::Line::new(&[]);
    let witness = ci_common::hdr("ann", "witness", &[], &[], None);
    let claims: Vec<SignedClaim> = (0u8..3)
        .map(|i| {
            let body = ConfirmBody {
                max_severity: Severity::High, bounds: Vec::new(), expires_ms: None, report_hash_seen: Hash([7; 32]),
                reasons_acked: Vec::new(),
            };
            let c = guard::confirm_claim(Subject::Change(Hash([0x30 + i; 32])), "owner", replay_common::T0 * 1000, id(&witness), &body)
                .expect("claim");
            ci_common::signed_claim(c, ci_common::OWN)
        })
        .collect();
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&witness)), ci_common::claims_edit(&claims)], 8);
    let mut local = formal(&mut line, "A");
    // Two of the three claims cannot be read.
    let hashes: Vec<Hash> = {
        let s = local.snapshot().expect("snapshot");
        replay_common::db_of(&*s).into_iter().filter(|((t, _), _)| t == systables::CLAIMS_TABLE).map(|(_, h)| h).take(2).collect()
    };
    for h in &hashes {
        let masked = {
            let s = local.snapshot().expect("snapshot");
            cretula::record::mask_bytes(&s.object(h).expect("read").expect("object").bytes).expect("mask")
        };
        let mut txn = local.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.mask_object(h, &masked).expect("mask");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let p = gate::preview_revert_fixture(&local, &revert_request(RevertTarget::Sessions(vec![id(&witness)]), "r"), &[], T)
        .expect("preview")
        .expect("something");
    assert_eq!((p.gate.report.trust.audits_invalidated, p.gate.report.trust.claims_lost), (3, 3));
}

/// A revert proven in Git whose confirmations do not
/// stand is booked under the ordinary judgement: `a4-replacement-char` stays a reject.
#[cfg(unix)]
#[test]
fn replay_proven_but_unconfirmed_is_booked_plain() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    // The step without its confirmations, and one that names its report but
    // does not cover its severity.
    let mut edits: Vec<ci_common::Edit> = edits.into_iter().filter(|(path, _)| !path.starts_with("db/_claims/")).collect();
    let low = ConfirmBody {
        max_severity: Severity::Low, bounds: Vec::new(), expires_ms: None, report_hash_seen: p.report_hash,
        reasons_acked: Vec::new(),
    };
    let c = guard::confirm_claim(Subject::Change(p.report.change_digest), "owner", p.time_ms - 5, Hash([4; 32]), &low).expect("claim");
    edits.push(ci_common::claims_edit(&[ci_common::signed_claim(c, ci_common::OWN)]));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-")), "proven: {:?}", s.diagnostics);
    assert!(!s.releases);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
    assert_eq!(s.verdict, guard::Verdict::Reject);
    // Its marker does not count: the testimony of `w` keeps its force.
    let fresh = formal(&mut line, "R");
    let snap = fresh.snapshot().expect("snapshot");
    let gate_root = replay::state(&*snap).expect("state").expect("replayed").gate;
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let stamp = j1_step::stored_stamp(&*snap, &gate_root, ObjectCode::Revert, &marker.id().expect("id")).expect("read").expect("stamped");
    assert!(!stamp.counts(), "{stamp:?}");
}

/// A restore-at proven in Git whose confirmation covers
/// only `low` cannot stand on the lowered event (`restore-others` is high);
/// the fallback books the ordinary judgement and never releases, though
/// that judgement alone might be covered.
#[cfg(unix)]
#[test]
fn replay_fallback_never_releases() {
    let mut line = ci_common::Line::new(&[]);
    let mut ann = ci_common::hdr("ann", "a", &[("notes".to_owned(), "k".to_owned())], &[], None);
    ann.scope = None;
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[edit(header_file(&ann)), edit(at("notes", "k", &[ci_common::note("k", 1)]))], 8);
    let mut bob = ci_common::hdr("bob", "b", &[("notes".to_owned(), "k".to_owned())], &[], None);
    bob.scope = None;
    line.push_confirmed("B", "A", replay_common::T0 + 2, &[edit(header_file(&bob)), edit(at("notes", "k", &[ci_common::note("k", 2)]))], 9);
    let mut local = formal(&mut line, "B");
    let target = RevertTarget::RestoreAt { at_ms: (replay_common::T0 + 1) * 1000, tables: Vec::new(), keys: vec![("notes".to_owned(), "k".to_owned())] };
    let (p, edits) = landed_as_git(&mut local, &revert_request(target, "r"), true);
    assert!(p.report.reasons.iter().any(|r| r.instance.code() == "restore-others"));
    let mut edits: Vec<ci_common::Edit> = edits.into_iter().filter(|(path, _)| !path.starts_with("db/_claims/")).collect();
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own)).expect("impacts")
        .iter().map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value)).collect();
    let low = ConfirmBody {
        max_severity: Severity::Low, bounds, expires_ms: None, report_hash_seen: p.report_hash,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("key")).collect(),
    };
    let c = guard::confirm_claim(Subject::Change(p.report.change_digest), "owner", p.time_ms - 5, Hash([4; 32]), &low).expect("claim");
    edits.push(ci_common::claims_edit(&[ci_common::signed_claim(c, ci_common::OWN)]));
    line.push("R", "B", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-")), "proven: {:?}", s.diagnostics);
    assert!(!s.releases, "{:?} {:?}", s.reasons, s.confirmations);
    // The confirmation keeps the standing that refused it on the lowered
    // event; the fallback does not judge it again.
    assert!(s.confirmations.iter().any(|(_, st)| *st != "ok"), "{:?}", s.confirmations);
}

/// A confirmation of the step that names a report no
/// hint derives does not let the lowered step release: booked plain, its
/// marker does not count.
#[cfg(unix)]
#[test]
fn replay_confirmation_naming_another_report_does_not_release() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, mut edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let stray = confirm_seen(&p, "owner", ci_common::OWN, p.time_ms - 4, Hash([0x42; 32]), Hash([5; 32]));
    edits.push(ci_common::claims_edit(&[stray]));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.releases);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
    let fresh = formal(&mut line, "R");
    let snap = fresh.snapshot().expect("snapshot");
    let gate_root = replay::state(&*snap).expect("state").expect("replayed").gate;
    let marker = Revert { session: w, by_session: p.report.session, reason: "mistake".to_owned() };
    let stamp = j1_step::stored_stamp(&*snap, &gate_root, ObjectCode::Revert, &marker.id().expect("id")).expect("read").expect("stamped");
    assert!(!stamp.counts(), "{stamp:?}");
}

/// A confirmation of another change riding with a proven
/// revert is outside the proof: not lowered, said.
#[cfg(unix)]
#[test]
fn replay_foreign_confirmation_is_outside_the_proof() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (_, mut edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    let body = ConfirmBody {
        max_severity: Severity::High, bounds: Vec::new(), expires_ms: None, report_hash_seen: Hash([7; 32]),
        reasons_acked: Vec::new(),
    };
    let c = guard::confirm_claim(Subject::Change(Hash([0x55; 32])), "owner", replay_common::T0 * 1000, Hash([6; 32]), &body).expect("claim");
    edits.push(ci_common::claims_edit(&[ci_common::signed_claim(c, ci_common::OWN)]));
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(s.diagnostics.contains(&"out-of-scope"), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::Reject), "{:?}", s.reasons);
    assert!(!s.releases);
}

/// A revert that is not proven is judged with the inputs
/// as they are: no `a1-unverified` or `a7-unverified` from its markers.
#[cfg(unix)]
#[test]
fn replay_unproven_revert_keeps_the_ordinary_inputs() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (_, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), false);
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(s.diagnostics.contains(&"hint-missing"), "{:?}", s.diagnostics);
    // The same line's plain step A shows what the ordinary inputs give.
    let a = summary(&mut line, "A");
    for code in ["a1-unverified", "a7-unverified"] {
        assert_eq!(effective(&s, code).is_some(), effective(&a, code).is_some(), "{code}: {:?} / {:?}", s.reasons, a.reasons);
    }
}

/// A batch that does not close replays proven against its version 1
/// arguments (parameters empty, no marker), lowered as the local preview was.
#[cfg(unix)]
#[test]
fn replay_batch_args_are_proven() {
    let body = |s: &str| ci_common::record("notes", "x", vec![("body", Value::Str(s.to_owned()))]);
    let mut line = ci_common::Line::new(&[edit(at("notes", "x", &[body("a\u{fffd}b")]))]);
    let keys = vec![("notes".to_owned(), "x".to_owned()), ("notes".to_owned(), "y".to_owned())];
    let mut w = ci_common::hdr("ann", "w", &keys, &[], None);
    w.scope = None;
    line.push_confirmed("A", "G", replay_common::T0 + 1, &[
        edit(header_file(&w)),
        edit(at("notes", "x", &[body("ab")])),
        edit(at("notes", "y", &[ci_common::note("y", 1)])),
    ], 8);
    let mut local = formal(&mut line, "A");
    let req = RevertRequest {
        scope: Scope::Batch { records: std::collections::BTreeSet::from([keys[0].clone()]), last: false },
        ..revert_request(RevertTarget::Sessions(vec![id(&w)]), "b1")
    };
    let (p, edits) = landed_as_git(&mut local, &req, true);
    assert!(p.report.op.params.is_empty());
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-")), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::High), "{:?}", s.reasons);
}

/// A restore-at replays with the reasons the local preview gave it
/// (`restore-others` at high), against T0.
#[cfg(unix)]
#[test]
fn replay_restore_at_gives_the_local_reasons() {
    let (mut line, _) = a4_line();
    let mut local = formal(&mut line, "A");
    let t0 = replay_common::T0 * 1000;
    let target = RevertTarget::RestoreAt { at_ms: t0, tables: Vec::new(), keys: vec![("notes".to_owned(), "x".to_owned())] };
    let (p, edits) = landed_as_git(&mut local, &revert_request(target, "rs"), true);
    let local_reasons: Vec<(String, Severity)> = p.report.reasons.iter().map(|r| (r.instance.code().to_owned(), r.effective)).collect();
    assert!(local_reasons.contains(&("restore-others".to_owned(), Severity::High)), "{local_reasons:?}");
    line.push("R", "A", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-")), "{:?}", s.diagnostics);
    assert_eq!(effective(&s, "restore-others"), Some(Severity::High), "{:?}", s.reasons);
    assert_eq!(effective(&s, "a4-replacement-char"), Some(Severity::High), "{:?}", s.reasons);
}

/// `E8_UNDECIDED` is a stamp reason code, so the first replayed
/// `_reverts` and `_adopts` rows are stamped, readable, and not counted, and
/// the replay completes. An unrevert of a revert whose marker
/// does not count is refused.
#[test]
fn replay_first_revert_and_adopt_stamps_are_stored_and_do_not_count() {
    let key = vec![("notes".to_owned(), "w".to_owned())];
    let work = ci_common::hdr("ann", "w", &key, &[], None);
    let mut fixer = ci_common::hdr("fixer", "r", &[], &[], None);
    fixer.kind = SessionKind::Revert;
    let adopter = ci_common::hdr("ada", "a", &[], &[], None);
    let marker = Revert { session: id(&work), by_session: id(&fixer), reason: "mistake".to_owned() };
    let adopt = Adopt {
        from: id(&work),
        kind: AdoptKind::Write,
        table: "notes".to_owned(),
        id: "w".to_owned(),
        field: None,
        to: id(&adopter),
        by: id(&adopter),
        reason: None,
        supersedes: None,
    };
    let mut line = ci_common::Line::new(&[
        edit(header_file(&work)),
        edit(at("notes", "w", &[ci_common::note("w", 1)])),
        edit(header_file(&fixer)),
        edit(system_file(&marker, "r")),
        edit(header_file(&adopter)),
        edit(system_file(&adopt, "a")),
    ]);
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("the replay completes");
    let s = b.snapshot().expect("snapshot");
    let gate_root = replay::state(&*s).expect("state").expect("replayed").gate;
    for (object, oid) in [(ObjectCode::Revert, marker.id().expect("id")), (ObjectCode::Adopt, adopt.id().expect("id"))] {
        let stamp = j1_step::stored_stamp(&*s, &gate_root, object, &oid).expect("read").expect("a first stamp");
        assert!(!stamp.counts(), "{object:?}");
        assert_eq!(stamp.reason, j1_step::E8_UNDECIDED, "{object:?}");
    }
    let mut header = ci_common::hdr("fixer", "u", &[], &[], None);
    header.kind = SessionKind::Revert;
    header.scope = None;
    let req = RevertRequest { target: RevertTarget::Unrevert(id(&fixer)), scope: Scope::Whole, reason: "mistake".to_owned(), header };
    let got = gate::preview_revert_fixture(&b, &req, &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("no marker in force")), "{got:?}");
}

/// The step of a legal, released Git freeze signed by the owner for
/// epoch 0 (its header declares the row).
fn freeze_step(tag: &str) -> Vec<ci_common::Edit> {
    use cretula::guard::{FreezeRow, GuardRow};
    let msg = cretula::evidence::freeze_signing_message("ops-halt", 0).expect("message");
    let sig = ci_common::sig_over(ci_common::OWN, &msg);
    let row = GuardRow::Freeze(FreezeRow {
        frozen: true,
        epoch: 0,
        reason: Some("ops-halt".to_owned()),
        sig: Some((sig.key().bytes(), sig.sig().to_vec())),
    });
    let rec = ci_common::record("_guard", row.id(), row.fields().expect("fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect());
    let h = ci_common::hdr("kim", tag, &[("_guard".to_owned(), "freeze".to_owned())], &[], None);
    vec![edit(header_file(&h)), edit(at("_guard", "_", &[rec]))]
}

/// A revert step under a freeze in
/// force before it is refused `store-frozen` whether its proof holds or it
/// falls back to the ordinary judgement; the freeze is the step-before
/// effective one, not the step's own state.
#[test]
fn replay_frozen_store_refuses_an_unproven_revert() {
    let (mut line, lead) = lead_line();
    line.push_confirmed("F", "G", replay_common::T0 + 1, &freeze_step("f"), 8);
    assert!(summary(&mut line, "F").releases);
    line.push("R", "F", replay_common::T0 + 3, &revert_child(lead, "r"));
    let s = summary(&mut line, "R");
    assert!(has(&s, "store-frozen") && !s.releases, "{:?}", s.reasons);
    // An ordinary step is stopped the same way (no longer revert-only).
    line.push("O", "F", replay_common::T0 + 3, &[edit(header_file(&plain_header("kim", "o")))]);
    assert!(has(&summary(&mut line, "O"), "store-frozen"));
}

/// The proven revert of [`replay_requires_bound_hint`], on top of a released
/// freeze: proven, and still refused `store-frozen`.
#[cfg(unix)]
#[test]
fn replay_frozen_store_refuses_a_proven_revert() {
    let (mut line, w) = a4_line();
    let mut local = formal(&mut line, "A");
    let (p, edits) = landed_as_git(&mut local, &revert_request(RevertTarget::Sessions(vec![w]), "r"), true);
    line.push_confirmed("F", "A", replay_common::T0 + 200, &freeze_step("f"), 9);
    assert!(summary(&mut line, "F").releases);
    line.push("R", "F", replay_common::T0 + 300, &edits);
    let s = summary(&mut line, "R");
    assert_eq!(s.change_digest, p.report.change_digest);
    assert!(!s.diagnostics.iter().any(|d| d.starts_with("hint-") || d.starts_with("revert-")), "proven: {:?}", s.diagnostics);
    assert!(has(&s, "store-frozen") && !s.releases, "{:?}", s.reasons);
}

/// An ordinary Git step whose nominal header names a parent with no
/// header before the step is refused as a revert step is.
#[test]
fn replay_ordinary_parent_must_have_a_header() {
    let (mut line, _) = lead_line();
    let mut h = plain_header("kim", "p");
    h.parent = Some(Hash([7; 32]));
    line.push("P", "G", replay_common::T0 + 3, &[edit(header_file(&h))]);
    let s = summary(&mut line, "P");
    assert!(has(&s, "session-suspended"), "{:?}", s.reasons);
}
