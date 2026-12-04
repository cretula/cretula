// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Emergency controls on the Git side (`e8-step-7` to `e8-step-9`): every replayed step is
//! judged with the step-before effective freeze and suspensions; a Git
//! suspension, lift, freeze, or unfreeze takes effect only on a released
//! step of its own; `_suspends` only grows in the effective view and a lift
//! names a suspension in force; the emergency reasons stay with A10 off;
//! cold, warm, reopened, and CI judgements agree.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use std::collections::BTreeSet;

use cretula::evidence::{Sig, freeze_signing_message};
use cretula::guard::{self, FreezeRow, GuardRow, Severity};
use cretula::j1_step;
use cretula::replay;
use cretula::session::Session;
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, Durability, ReadStore, SpaceBudget, WriteClass};
use cretula::systables::{self, Suspension, SystemRecord};
use cretula::{Error, Hash};
use replay_common::{at, edit, header_file, system_file};

const UUID: [u8; 16] = [90; 16];
const T0S: i64 = replay_common::T0;

fn id(s: &Session) -> Hash {
    s.id().expect("id")
}

fn formal(line: &mut ci_common::Line, name: &str) -> MemBackend {
    let mut b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    let oid = line.fake_hex(name);
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    b
}

fn summary(line: &mut ci_common::Line, name: &str) -> replay::E8Summary {
    let b = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    summary_on(b, line, name)
}

fn summary_on(mut b: MemBackend, line: &mut ci_common::Line, name: &str) -> replay::E8Summary {
    let oid = line.fake_hex(name);
    let r = replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    r.steps.last().and_then(|s| s.e8.clone()).expect("judged")
}

fn has(s: &replay::E8Summary, code: &str) -> bool {
    s.reasons.iter().any(|(c, _, _)| c == code)
}

fn effective(s: &replay::E8Summary, code: &str) -> Option<Severity> {
    s.reasons.iter().find(|(c, _, _)| c == code).map(|(_, _, e)| *e)
}

/// The effective rows of `table` after `name` and the raw ones.
fn marks_at(line: &mut ci_common::Line, name: &str, table: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let b = formal(line, name);
    marks_of(&b, table)
}

fn marks_of(b: &MemBackend, table: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let s = b.snapshot().expect("snapshot");
    let gate_root = replay::state(&*s).expect("state").expect("replayed").gate;
    let marks = j1_step::effective_marks(&*s, &gate_root, table, &BTreeSet::new()).expect("marks");
    let raw = replay_common::db_of(&*s).into_keys().filter(|(t, _)| t == table).map(|(_, id)| id).collect();
    (marks.into_keys().map(|(_, id)| id).collect(), raw)
}

/// The effective freeze row after `name`.
fn freeze_at(line: &mut ci_common::Line, name: &str) -> Option<FreezeRow> {
    let b = formal(line, name);
    let s = b.snapshot().expect("snapshot");
    let gate_root = replay::state(&*s).expect("state").expect("replayed").gate;
    let view = j1_step::GateView::load(&*s, &gate_root, &ci_common::genesis(), None).expect("view");
    guard::emergency::effective_freeze(view.controls()).expect("freeze")
}

fn lead_line() -> (ci_common::Line, Hash) {
    let lead = ci_common::hdr("ann", "lead", &[("notes".to_owned(), "k".to_owned())], &[], None);
    let line = ci_common::Line::new(&[edit(header_file(&lead)), edit(at("notes", "k", &[ci_common::note("k", 1)]))]);
    (line, id(&lead))
}

/// A header of `kim` that declares `touched` (scope declared).
fn kim(tag: &str, touched: &[(&str, &str)]) -> Session {
    let t: Vec<(String, String)> = touched.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())).collect();
    ci_common::hdr("kim", tag, &t, &[], None)
}

fn suspension(session: Hash, by: &str, reason: &str) -> Suspension {
    Suspension::Suspend { session, by: by.to_owned(), reason: reason.to_owned() }
}

/// A step that adds `row` with a header declaring it.
fn suspends_step(tag: &str, row: &Suspension) -> Vec<ci_common::Edit> {
    let sid = row.id().expect("id").to_hex();
    vec![edit(header_file(&kim(tag, &[(systables::SUSPENDS_TABLE, &sid)]))), edit(system_file(row, tag))]
}

/// A step of a child session of `parent` that writes a note.
fn child_step(tag: &str, parent: Hash) -> Vec<ci_common::Edit> {
    let mut h = kim(tag, &[("notes", tag)]);
    h.parent = Some(parent);
    vec![edit(header_file(&h)), edit(at("notes", tag, &[ci_common::note(tag, 1)]))]
}

/// A plain step of `kim` that writes a note.
fn note_step(tag: &str) -> Vec<ci_common::Edit> {
    vec![edit(header_file(&kim(tag, &[("notes", tag)]))), edit(at("notes", tag, &[ci_common::note(tag, 1)]))]
}

fn freeze_sig(signer: u8, reason: &str, epoch: u64) -> Sig {
    ci_common::sig_over(signer, &freeze_signing_message(reason, epoch).expect("message"))
}

fn freeze_record(row: &FreezeRow) -> cretula::record::Record {
    let g = GuardRow::Freeze(row.clone());
    ci_common::record("_guard", g.id(), g.fields().expect("fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect())
}

fn frozen_row(signer: u8, epoch: i64) -> FreezeRow {
    let sig = freeze_sig(signer, "ops-halt", u64::try_from(epoch).expect("epoch"));
    FreezeRow { frozen: true, epoch, reason: Some("ops-halt".to_owned()), sig: Some((sig.key().bytes(), sig.sig().to_vec())) }
}

/// A step that writes `_guard/freeze` as `row`.
fn freeze_step(tag: &str, row: &FreezeRow) -> Vec<ci_common::Edit> {
    vec![edit(header_file(&kim(tag, &[("_guard", "freeze")]))), edit(at("_guard", "_", &[freeze_record(row)]))]
}

// ---------------------------------------------------------------- suspend, lift, standing

/// A Git suspension is `a10-rule-tightened` high with no local exception:
/// unconfirmed it stays out of force; confirmed it takes effect and the
/// session's children are refused from the next step on.
#[test]
fn git_suspend_requires_confirmation() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id").to_hex();
    line.push("S", "G", T0S + 1, &suspends_step("s", &row));
    let s = summary(&mut line, "S");
    assert_eq!(effective(&s, "a10-rule-tightened"), Some(Severity::High), "{:?}", s.reasons);
    assert!(!s.releases);
    let (eff, raw) = marks_at(&mut line, "S", systables::SUSPENDS_TABLE);
    assert!(eff.is_empty() && raw.contains(&sid));
    line.push("C", "S", T0S + 2, &child_step("c", lead));
    assert!(!has(&summary(&mut line, "C"), "session-suspended"), "an unreleased suspension stops nothing");

    line.push_confirmed("SC", "G", T0S + 1, &suspends_step("s", &row), 8);
    assert!(summary(&mut line, "SC").releases);
    assert!(marks_at(&mut line, "SC", systables::SUSPENDS_TABLE).0.contains(&sid));
    line.push("C2", "SC", T0S + 2, &child_step("c2", lead));
    let c = summary(&mut line, "C2");
    assert!(has(&c, "session-suspended"), "an ordinary step under a suspended parent: {:?}", c.reasons);
    assert!(!c.releases);
}

/// A lift takes effect on a released step of its own over a suspension in
/// force before the step; a lift of an unreleased suspension, or of one the
/// same step adds, is `control-row-invalid` and changes nothing.
#[test]
fn git_lift_needs_a_suspension_in_force() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id");
    let lift = Suspension::Lift { suspend: sid, by: "owner".to_owned() };
    // In force, then lifted.
    line.push_confirmed("S", "G", T0S + 1, &suspends_step("s", &row), 8);
    line.push_confirmed("L", "S", T0S + 2, &suspends_step("l", &lift), 9);
    let l = summary(&mut line, "L");
    assert_eq!(effective(&l, "a10-suspend-lift"), Some(Severity::High));
    assert!(l.releases);
    assert!(marks_at(&mut line, "L", systables::SUSPENDS_TABLE).0.contains(&lift.id().expect("id").to_hex()));
    line.push("C", "L", T0S + 3, &child_step("c", lead));
    assert!(!has(&summary(&mut line, "C"), "session-suspended"), "lifted");
    // The suspension never released: its lift is invalid.
    line.push("U", "G", T0S + 1, &suspends_step("s", &row));
    line.push_confirmed("UL", "U", T0S + 2, &suspends_step("l", &lift), 10);
    let ul = summary(&mut line, "UL");
    assert!(has(&ul, "control-row-invalid") && !ul.releases, "{:?}", ul.reasons);
    assert!(marks_at(&mut line, "UL", systables::SUSPENDS_TABLE).0.is_empty());
    // A suspension and its lift in one step: the lift reads no target.
    let mut both = suspends_step("sl", &row);
    let lsid = lift.id().expect("id").to_hex();
    let h = kim("sl", &[(systables::SUSPENDS_TABLE, &sid.to_hex()), (systables::SUSPENDS_TABLE, &lsid)]);
    both[0] = edit(header_file(&h));
    both.push(edit(system_file(&lift, "sl")));
    line.push_confirmed("SL", "G", T0S + 1, &both, 11);
    let sl = summary(&mut line, "SL");
    assert!(has(&sl, "control-row-invalid") && !sl.releases, "{:?}", sl.reasons);
    assert!(marks_at(&mut line, "SL", systables::SUSPENDS_TABLE).0.is_empty());
}

/// `_suspends` only grows: a deletion or a replacement of a row in force is
/// refused and the leaf stays; the identical row put back only closes the
/// difference.
#[test]
fn git_suspends_only_grow() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id").to_hex();
    let (path, file) = system_file(&row, "s");
    line.push_confirmed("S", "G", T0S + 1, &suspends_step("s", &row), 8);
    let del = vec![edit(header_file(&ci_common::hdr("kim", "d", &[], &[(systables::SUSPENDS_TABLE.to_owned(), sid.clone())], None))), (path.clone(), None)];
    line.push_confirmed("D", "S", T0S + 2, &del, 9);
    let d = summary(&mut line, "D");
    assert!(has(&d, "append-only") && !d.releases, "{:?}", d.reasons);
    let (eff, raw) = marks_at(&mut line, "D", systables::SUSPENDS_TABLE);
    assert!(eff.contains(&sid) && !raw.contains(&sid), "the raw tree lost it, the leaf stays");
    line.push("C", "D", T0S + 3, &child_step("c", lead));
    assert!(has(&summary(&mut line, "C"), "session-suspended"));
    // The same row back.
    line.push_confirmed("R", "D", T0S + 3, &[edit(header_file(&kim("r", &[(systables::SUSPENDS_TABLE, &sid)]))), (path.clone(), Some(file))], 10);
    let r = summary(&mut line, "R");
    assert!(!has(&r, "append-only"), "{:?}", r.reasons);
    let (eff, raw) = marks_at(&mut line, "R", systables::SUSPENDS_TABLE);
    assert!(eff.contains(&sid) && raw.contains(&sid));
    // Another version under the same id.
    let other = system_file(&row, "other-nonces");
    line.push_confirmed("V", "D", T0S + 3, &[edit(header_file(&kim("v", &[(systables::SUSPENDS_TABLE, &sid)]))), edit(other)], 12);
    let v = summary(&mut line, "V");
    assert!(has(&v, "append-only") && !v.releases, "{:?}", v.reasons);
}

/// Standing is the step-before view: a step that adds a suspension of its
/// own parent is not stopped by it; the next one is. A parent with no
/// header before the step is refused for any step, not only a revert.
#[test]
fn git_standing_reads_the_step_before_view() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id").to_hex();
    let mut h = kim("own", &[(systables::SUSPENDS_TABLE, &sid)]);
    h.parent = Some(lead);
    line.push_confirmed("S", "G", T0S + 1, &[edit(header_file(&h)), edit(system_file(&row, "own"))], 8);
    let s = summary(&mut line, "S");
    assert!(!has(&s, "session-suspended") && s.releases, "{:?}", s.reasons);
    line.push("C", "S", T0S + 2, &child_step("c", lead));
    assert!(has(&summary(&mut line, "C"), "session-suspended"));
    line.push("P", "G", T0S + 2, &child_step("p", Hash([7; 32])));
    let p = summary(&mut line, "P");
    assert!(has(&p, "session-suspended"), "a parent without a header: {:?}", p.reasons);
}

/// A suspension in force that cannot be read leaves every standing unknown:
/// the next step is refused.
#[test]
fn git_unreadable_suspension_in_force_fails_closed() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id").to_hex();
    line.push_confirmed("S", "G", T0S + 1, &suspends_step("s", &row), 8);
    let mut b = formal(&mut line, "S");
    let h = *replay_common::db_of(&*b.snapshot().expect("snapshot")).get(&(systables::SUSPENDS_TABLE.to_owned(), sid)).expect("row");
    let masked = cretula::record::mask_bytes(&b.snapshot().expect("snapshot").object(&h).expect("read").expect("object").bytes).expect("mask");
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
    txn.mask_object(&h, &masked).expect("mask");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
    line.push("X", "S", T0S + 2, &note_step("x"));
    let x = summary_on(b, &mut line, "X");
    assert!(has(&x, "session-suspended") && !x.releases, "{:?}", x.reasons);
}

/// A late confirmation and an unrelated step release no earlier
/// suspension; the raw row stays where it is, and `_suspends` opens no 22.
#[test]
fn late_confirmation_and_unrelated_steps_release_nothing() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let sid = row.id().expect("id").to_hex();
    line.push("S", "G", T0S + 1, &suspends_step("s", &row));
    let asked = summary(&mut line, "S");
    let mut late = vec![edit(header_file(&kim("late", &[])))];
    late.extend(ci_common::confirmations_of(&asked, 30).iter().map(|c| ci_common::claims_edit(std::slice::from_ref(c))));
    line.push("L", "S", T0S + 2, &late);
    line.push("U", "L", T0S + 3, &note_step("u"));
    let (eff, raw) = marks_at(&mut line, "U", systables::SUSPENDS_TABLE);
    assert!(eff.is_empty() && raw.contains(&sid), "{eff:?} {raw:?}");
    let b = formal(&mut line, "U");
    let open = replay::open_pending(&*b.snapshot().expect("snapshot")).expect("pending");
    assert!(!open.iter().any(|p| p.kind == replay::PendingKind::MarkerDiverged), "no 22 for _suspends");
    line.push("C", "U", T0S + 4, &child_step("c", lead));
    assert!(!has(&summary(&mut line, "C"), "session-suspended"));
    // A freeze of a step kept out of force (it rides with a row that needs
    // confirming) stays out across an unrelated step.
    let mut fz = freeze_step("fz", &frozen_row(ci_common::OWN, 0));
    fz[0] = edit(header_file(&kim("fz", &[("_actors", "ada"), ("_guard", "freeze")])));
    fz.push(edit(at("_actors", "_", &[ci_common::ada_actor()])));
    line.push("FZ", "G", T0S + 1, &fz);
    line.push_confirmed("FU", "FZ", T0S + 2, &note_step("fu"), 31);
    assert!(summary(&mut line, "FU").releases);
    assert!(freeze_at(&mut line, "FU").is_none(), "an unrelated step releases no earlier candidate");
}

// ---------------------------------------------------------------- freeze and unfreeze

/// A legal Git freeze (signed for the current epoch by a role in force
/// before the step) gives no reason of its own and takes effect; later
/// steps are refused `store-frozen`. A freeze that rides with another
/// reason, one signed by a key the same step adds, and one that does not
/// decode take no effect. An unfreeze is critical: the owner alone does not
/// release it, the owner and a maintainer do.
#[test]
#[allow(clippy::too_many_lines)]
fn git_freeze_and_unfreeze() {
    let (mut line, _) = lead_line();
    let row = frozen_row(ci_common::OWN, 0);
    line.push_confirmed("F", "G", T0S + 1, &freeze_step("f", &row), 8);
    let f = summary(&mut line, "F");
    assert!(!has(&f, "guard-freeze-direct") && !has(&f, "a10-rule-tightened") && f.releases, "{:?}", f.reasons);
    assert_eq!(freeze_at(&mut line, "F"), Some(row.clone()));
    line.push_confirmed("O", "F", T0S + 2, &note_step("o"), 9);
    let o = summary(&mut line, "O");
    assert!(has(&o, "store-frozen") && !o.releases, "{:?}", o.reasons);

    // Owner alone: not released; owner and maintainer: unfrozen at 1.
    let open = FreezeRow { frozen: false, epoch: 1, reason: None, sig: None };
    let mut u = freeze_step("u", &open);
    line.push("U0", "F", T0S + 2, &u);
    let asked = summary(&mut line, "U0");
    assert_eq!(effective(&asked, "a10-unfreeze"), Some(Severity::Critical));
    let both = ci_common::confirmations_of(&asked, 20);
    assert_eq!(both.len(), 2);
    let mut owner_only = u.clone();
    owner_only.push(ci_common::claims_edit(&both[..1]));
    line.push("U1", "F", T0S + 2, &owner_only);
    assert!(!summary(&mut line, "U1").releases);
    assert!(freeze_at(&mut line, "U1").is_some_and(|r| r.frozen));
    for c in &both {
        u.push(ci_common::claims_edit(std::slice::from_ref(c)));
    }
    line.push("U2", "F", T0S + 2, &u);
    assert!(summary(&mut line, "U2").releases);
    assert_eq!(freeze_at(&mut line, "U2"), Some(open));
    line.push("O2", "U2", T0S + 3, &note_step("o2"));
    assert!(!has(&summary(&mut line, "O2"), "store-frozen"));

    // A freeze with another row that needs confirming: nothing takes effect.
    let mut smuggled = freeze_step("fs", &row);
    smuggled[0] = edit(header_file(&kim("fs", &[("_actors", "ada"), ("_guard", "freeze")])));
    smuggled.push(edit(at("_actors", "_", &[ci_common::ada_actor()])));
    line.push("FS", "G", T0S + 1, &smuggled);
    let fs = summary(&mut line, "FS");
    assert!(has(&fs, "a10-actors-changed") && !fs.releases, "{:?}", fs.reasons);
    assert!(freeze_at(&mut line, "FS").is_none());

    // Signed by an automation key the same step adds: not a legal freeze.
    let s0 = ci_common::genesis_statement(ci_common::OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.automation_keys = vec![ci_common::epk(0x77)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![ci_common::sig_over(ci_common::OWN, &msg)];
    let mut fk = freeze_step("fk", &frozen_row(0x77, 0));
    fk.push(ci_common::anchor_edit(&[s0, s1]));
    line.push_confirmed("FK", "G", T0S + 1, &fk, 12);
    let k = summary(&mut line, "FK");
    assert!(has(&k, "guard-freeze-direct") && !k.releases, "{:?}", k.reasons);
    assert!(freeze_at(&mut line, "FK").is_none());

    // A freeze row that does not decode (frozen, no signature).
    use cretula::ce::Value;
    let bad = ci_common::record("_guard", "freeze", vec![
        ("frozen", Value::Bool(true)),
        ("freeze_epoch", Value::Int(0)),
        ("reason", Value::Str("ops-halt".to_owned())),
        ("sig", Value::Null),
    ]);
    let fb = vec![edit(header_file(&kim("fb", &[("_guard", "freeze")]))), edit(at("_guard", "_", &[bad]))];
    line.push_confirmed("FB", "G", T0S + 1, &fb, 13);
    let fb = summary(&mut line, "FB");
    assert!(has(&fb, "control-row-invalid") && !fb.releases, "{:?}", fb.reasons);
}

/// An unfreeze that rides with another change (`e8-step-8`)
/// is judged under the freeze in force before the step. A doubly confirmed
/// unfreeze in the same step as a lift of a suspension in force is refused
/// `store-frozen`: the store stays frozen and the suspension stands.
#[test]
fn git_unfreeze_takes_nothing_else_with_it() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let lift = Suspension::Lift { suspend: row.id().expect("id"), by: "owner".to_owned() };
    let lid = lift.id().expect("id").to_hex();
    line.push_confirmed("S", "G", T0S + 1, &suspends_step("s", &row), 8);
    line.push_confirmed("F", "S", T0S + 2, &freeze_step("f", &frozen_row(ci_common::OWN, 0)), 9);
    let open = FreezeRow { frozen: false, epoch: 1, reason: None, sig: None };
    let mut both = freeze_step("ul", &open);
    both[0] = edit(header_file(&kim("ul", &[("_guard", "freeze"), (systables::SUSPENDS_TABLE, &lid)])));
    both.push(edit(system_file(&lift, "ul")));
    // Every confirmation the step's reasons ask, the owner's and a
    // maintainer's of another key over one body (critical).
    line.push("UL0", "F", T0S + 3, &both);
    let asked = summary(&mut line, "UL0");
    let claims = ci_common::confirmations_of(&asked, 10);
    assert_eq!(claims.len(), 2, "{:?}", asked.reasons);
    for c in &claims {
        both.push(ci_common::claims_edit(std::slice::from_ref(c)));
    }
    line.push("UL", "F", T0S + 3, &both);
    let ul = summary(&mut line, "UL");
    assert!(has(&ul, "a10-unfreeze") && has(&ul, "store-frozen") && !ul.releases, "{:?}", ul.reasons);
    assert!(freeze_at(&mut line, "UL").is_some_and(|r| r.frozen), "still frozen");
    assert!(!marks_at(&mut line, "UL", systables::SUSPENDS_TABLE).0.contains(&lid), "the lift is not in force");
    line.push("C", "UL", T0S + 4, &child_step("c", lead));
    let c = summary(&mut line, "C");
    assert!(has(&c, "store-frozen") && has(&c, "session-suspended"), "{:?}", c.reasons);
    // The same unfreeze alone is released.
    line.push_confirmed("U", "F", T0S + 3, &freeze_step("u", &open), 11);
    assert!(summary(&mut line, "U").releases);
    assert_eq!(freeze_at(&mut line, "U"), Some(open));
}

/// A doubly confirmed unfreeze in the same step (`e8-step-9`)
/// as a verified `trust/anchor.vtx` extension (both step-before confirming
/// keys kept, one automation key added) is judged under the freeze in force:
/// `store-frozen`, nothing released, and the effective freeze stays frozen
/// cold, step by step, and in CI's exact-B judgement. The unfreeze alone is
/// still released.
#[cfg(unix)]
#[test]
fn git_unfreeze_with_an_anchor_extension_stays_frozen() {
    let (mut line, _) = lead_line();
    let frozen = frozen_row(ci_common::OWN, 0);
    line.push_confirmed("F", "G", T0S + 1, &freeze_step("f", &frozen), 8);
    let s0 = ci_common::genesis_statement(ci_common::OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.automation_keys = vec![ci_common::epk(0x77)];
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![ci_common::sig_over(ci_common::OWN, &msg)];
    assert_eq!((s1.owner_keys.clone(), s1.maintainer_keys.clone()), (s0.owner_keys.clone(), s0.maintainer_keys.clone()));
    let open = FreezeRow { frozen: false, epoch: 1, reason: None, sig: None };
    let mut ua = freeze_step("ua", &open);
    ua.push(ci_common::anchor_edit(&[s0, s1]));
    line.push("UA0", "F", T0S + 2, &ua);
    let asked = summary(&mut line, "UA0");
    let claims = ci_common::confirmations_of(&asked, 20);
    assert_eq!(claims.len(), 2, "owner and maintainer: {:?}", asked.reasons);
    for c in &claims {
        ua.push(ci_common::claims_edit(std::slice::from_ref(c)));
    }
    line.push("UA", "F", T0S + 2, &ua);
    let s = summary(&mut line, "UA");
    assert!(has(&s, "a10-unfreeze") && has(&s, "store-frozen") && !s.releases, "{:?}", s.reasons);
    assert_eq!(s.verdict, guard::Verdict::Reject);
    // Cold: the anchor extension is effective, the freeze is not lifted.
    let cold = formal(&mut line, "UA");
    let chain_len = |b: &MemBackend| {
        cretula::j1_anchor::read_at_head(b).expect("anchor").chain().map(|c| c.len()).expect("chain")
    };
    assert_eq!(chain_len(&cold), 2, "the verified extension took effect");
    assert_eq!(freeze_at(&mut line, "UA"), Some(frozen.clone()), "cold: still frozen");
    // Step by step (G, F, then UA on the stored state).
    let mut warm = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    for name in ["G", "F", "UA"] {
        let oid = line.fake_hex(name);
        replay::load_git(&mut warm, &mut line.g, &oid, &replay::formal_options(1)).expect("step");
    }
    let gate = |b: &MemBackend| {
        let s = b.snapshot().expect("snapshot");
        replay::state(&*s).expect("state").expect("replayed").gate
    };
    assert_eq!(gate(&warm), gate(&cold));
    let warm_freeze = {
        let s = warm.snapshot().expect("snapshot");
        let view = j1_step::GateView::load(&*s, &gate(&warm), &ci_common::genesis(), None).expect("view");
        guard::emergency::effective_freeze(view.controls()).expect("freeze")
    };
    assert_eq!(warm_freeze, Some(frozen.clone()), "step by step: still frozen");
    // CI exact-B on UA.
    line.merge("M", "F", "UA", T0S + 3, &ua);
    let repo = line.materialize();
    let hex = |n: &str| cretula::gitsrc::Oid::from_hex(&repo.hex(n)).expect("oid");
    let got = cretula::j1_ci::check(&cretula::j1_ci::CheckRequest {
        repo: &repo.dir,
        base: &hex("F"),
        head: &hex("UA"),
        merge: &hex("M"),
        now_ms: (T0S + 1_000) * 1000,
        genesis: ci_common::genesis(),
        store: None,
    });
    let ci = got.judgment.as_ref().and_then(|j| j.e8.clone()).expect("CI judged UA");
    assert!(has(&ci, "store-frozen") && !ci.releases && ci.verdict == guard::Verdict::Reject, "{:?}", ci.reasons);
    assert!(!got.causes.is_empty(), "exact-B refuses the candidate");
    // The same unfreeze alone is released.
    line.push_confirmed("U", "F", T0S + 2, &freeze_step("u", &open), 21);
    assert!(summary(&mut line, "U").releases);
    assert_eq!(freeze_at(&mut line, "U"), Some(open));
}

/// With A10 off the emergency rows keep their reasons: an unconfirmed Git
/// suspension still needs its confirmation and takes no effect.
#[test]
fn git_emergency_reasons_survive_a10_off() {
    let (mut line, lead) = lead_line();
    let mut d = guard::GuardConfig::from_effective(&guard::Snapshot::new()).expect("defaults").detectors;
    d.off = vec!["a10".to_owned()];
    let g = GuardRow::Detectors(d);
    let det = ci_common::record("_guard", g.id(), g.fields().expect("fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect());
    line.push_confirmed("O", "G", T0S + 1, &[edit(header_file(&kim("off", &[("_guard", "detectors")]))), edit(at("_guard", "_", &[det]))], 8);
    let row = suspension(lead, "owner", "ops-halt");
    line.push("S", "O", T0S + 2, &suspends_step("s", &row));
    let s = summary(&mut line, "S");
    assert!(has(&s, "a10-rule-tightened") && !s.releases, "{:?}", s.reasons);
    assert!(marks_at(&mut line, "S", systables::SUSPENDS_TABLE).0.is_empty());
}

// ---------------------------------------------------------------- one rule, four paths

/// Cold, warm (step by step), and reopened replays agree on the gate root,
/// the effective suspensions and the freeze; CI's exact-B judgement of the
/// last step agrees with the replay's.
#[cfg(unix)]
#[test]
fn cold_warm_reopen_and_ci_agree() {
    let (mut line, lead) = lead_line();
    let row = suspension(lead, "owner", "ops-halt");
    let lift = Suspension::Lift { suspend: row.id().expect("id"), by: "owner".to_owned() };
    line.push_confirmed("S", "G", T0S + 1, &suspends_step("s", &row), 8);
    line.push_confirmed("F", "S", T0S + 2, &freeze_step("f", &frozen_row(ci_common::OWN, 0)), 9);
    line.push_confirmed("L", "F", T0S + 3, &suspends_step("l", &lift), 10);
    let state = |b: &dyn ReadStore| {
        let s = b.snapshot().expect("snapshot");
        replay::state(&*s).expect("state").expect("replayed").gate
    };
    let cold = formal(&mut line, "L");
    let mut warm = MemBackend::new(replay::engine_config(UUID, ci_common::genesis())).expect("backend");
    for name in ["G", "S", "F", "L"] {
        let oid = line.fake_hex(name);
        replay::load_git(&mut warm, &mut line.g, &oid, &replay::formal_options(1)).expect("step");
    }
    assert_eq!(state(&cold), state(&warm));
    assert_eq!(marks_of(&cold, systables::SUSPENDS_TABLE), marks_of(&warm, systables::SUSPENDS_TABLE));
    // Reopened from disk.
    let dir = std::env::temp_dir().join(format!("cretula-replay-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    {
        let mut b = cretula::storage::LogBackend::create(cretula::storage::vfs::OsVfs, &dir, "s", replay::engine_config(UUID, ci_common::genesis()))
            .expect("store");
        let oid = line.fake_hex("L");
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    }
    let b = cretula::storage::LogBackend::open(cretula::storage::vfs::OsVfs, &dir, "s", replay::engine_config(UUID, ci_common::genesis())).expect("reopen");
    assert_eq!(state(&b), state(&cold));
    drop(b);
    let _ = std::fs::remove_dir_all(&dir);
    // CI exact-B on L.
    line.merge("M", "F", "L", T0S + 4, &suspends_step("l", &lift));
    let repo = line.materialize();
    let hex = |n: &str| cretula::gitsrc::Oid::from_hex(&repo.hex(n)).expect("oid");
    let got = cretula::j1_ci::check(&cretula::j1_ci::CheckRequest {
        repo: &repo.dir,
        base: &hex("F"),
        head: &hex("L"),
        merge: &hex("M"),
        now_ms: (T0S + 1_000) * 1000,
        genesis: ci_common::genesis(),
        store: None,
    });
    let ci = got.judgment.as_ref().and_then(|j| j.e8.clone()).expect("CI judged L");
    let replayed = summary(&mut line, "L");
    let codes = |s: &replay::E8Summary| s.reasons.iter().map(|(c, _, e)| (c.clone(), *e)).collect::<Vec<_>>();
    assert_eq!(codes(&ci), codes(&replayed), "CI judges the lift as the replay does");
    assert!(has(&replayed, "a10-suspend-lift"));
}

/// The rule id moves with the decision (cold rebuild of older stores).
#[test]
fn rule_id_matches_current_step_rule() {
    assert_eq!(replay::StepRule::e8().id(), b"e8-step-11");
    let _ = Error::Stale;
}
