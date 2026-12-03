// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Local emergency stop: `preview_tighten` / `tighten_apply_*` and
//! `preview_emergency_release*` / `emergency_release_apply_*` on real OS log
//! stores replayed from an anchored, signed line, with real action
//! signatures. A Tighten decides under the writer lock before any admission
//! and admits on the bytes it really appends; a release is a formal write.
//! Landing draws record nonces from the operating system, so the writing
//! cases are Unix only; off Unix the entries refuse.

#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod ci_common;
mod e4_common;
mod replay_common;
mod t4b_common;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use cretula::evidence::{AnchorStatement, Role, Sig, SignedClaim, Subject};
use cretula::guard::authorization::Approval;
use cretula::guard::emergency::{
    self as em, ReleaseAction, ReleaseRequest, Tighten, TightenAction, TightenRequest,
};
use cretula::guard::gate::{
    self, LocalHooks, LocalLanded, LocalPreview, LocalRefusal, LocalSource, Refusal, ReleasePreview, TightenOutcome,
    TightenRefusal, TightenState,
};
use cretula::guard::{self, ConfirmBody, GroupKey, Severity, Verdict};
use cretula::record::Record;
use cretula::replay;
use cretula::session::{Session, SessionKind};
use cretula::storage::vfs::OsVfs;
use cretula::storage::{Backend, BackendRead, FullCause, LogBackend, ReadStore, SpaceLimits, StorePath, open_os};
use cretula::systables::{SUSPENDS_TABLE, Suspension, SystemRecord};
use cretula::{Error, Hash, j1_step};
use replay_common::{at, edit, header_file};

const UUID: [u8; 16] = [88; 16];
const T0S: i64 = replay_common::T0;
const T: i64 = T0S * 1000 + 120_000;
/// The automation key a second anchor statement adds.
const AUTO: u8 = 0x77;

// ---------------------------------------------------------------- stores

struct Store(PathBuf);

impl Store {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cretula-emergency-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }

    fn replayed(tag: &str, line: &mut ci_common::Line, name: &str) -> Self {
        let s = Self::new(tag);
        let mut b = LogBackend::create(OsVfs, &s.0, "s", replay::engine_config(UUID, ci_common::genesis())).expect("store");
        let oid = line.fake_hex(name);
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
        s
    }

    fn path(&self) -> StorePath<'_> {
        StorePath { dir: &self.0, name: "s", store_uuid: UUID, genesis: ci_common::genesis() }
    }

    /// A handle under the engine's settings, with `limits` until the local
    /// state carries its own.
    fn open(&self, limits: Option<SpaceLimits>) -> LogBackend<OsVfs> {
        let mut cfg = replay::engine_config(UUID, ci_common::genesis());
        if let Some(l) = limits {
            cfg.limits = l;
        }
        LogBackend::open(OsVfs, &self.0, "s", cfg).expect("open")
    }

    fn files(&self) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(&self.0)
            .expect("list")
            .filter_map(|e| {
                let p = e.expect("entry").path();
                let name = p.file_name()?.to_str()?.to_owned();
                (name != "s.open" && name != "s.lock").then(|| (name, fs::read(&p).expect("store file")))
            })
            .collect()
    }

    /// A byte copy of the store's files under a new directory.
    fn copy(&self, tag: &str) -> Store {
        let s = Store::new(tag);
        for (name, bytes) in self.files() {
            fs::write(s.0.join(name), bytes).expect("copy");
        }
        s
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn at_time(now: i64) -> LocalHooks<'static> {
    LocalHooks { now_ms: Some(now), ..LocalHooks::default() }
}

// ---------------------------------------------------------------- lines

/// The session `lead` writes note `k` in G; `ann` is its actor.
fn lead() -> Session {
    ci_common::hdr("ann", "lead", &[("notes".to_owned(), "k".to_owned())], &[], None)
}

fn lead_line() -> (ci_common::Line, Hash) {
    let l = lead();
    let line = ci_common::Line::new(&[edit(header_file(&l)), edit(at("notes", "k", &[ci_common::note("k", 1)]))]);
    (line, l.id().expect("id"))
}

/// Statement 1 on G's statement 0: `maintainers` and `automation` replace
/// the old lists, signed by the owner.
fn statement_1(maintainers: &[u8], automation: &[u8]) -> Vec<AnchorStatement> {
    let s0 = ci_common::genesis_statement(ci_common::OWN);
    let mut s1 = s0.clone();
    s1.seq = 1;
    s1.prev = Some(s0.id().expect("id"));
    s1.maintainer_keys = maintainers.iter().map(|k| ci_common::epk(*k)).collect();
    s1.automation_keys = automation.iter().map(|k| ci_common::epk(*k)).collect();
    s1.sigs.clear();
    let msg = s1.signing_message().expect("msg");
    s1.sigs = vec![ci_common::sig_over(ci_common::OWN, &msg)];
    vec![s0, s1]
}

/// G with `lead`, then A: an automation key, released.
fn automation_line() -> (ci_common::Line, Hash) {
    let (mut line, lead) = lead_line();
    let h = ci_common::hdr("root", "anchor", &[], &[], None);
    line.push_confirmed("A", "G", T0S + 1, &[edit(header_file(&h)), ci_common::anchor_edit(&statement_1(&[ci_common::MNT], &[AUTO]))], 7);
    (line, lead)
}

// ---------------------------------------------------------------- requests

fn em_header(tag: &str, key: (String, String), parent: Option<Hash>) -> Session {
    let mut h = ci_common::hdr("ops", tag, &[key], &[], None);
    h.kind = SessionKind::Maintenance;
    h.parent = parent;
    h
}

fn suspend_key(session: Hash, reason: &str, role: Role) -> (String, String) {
    let s = Suspension::Suspend { session, by: role.as_str().to_owned(), reason: reason.to_owned() };
    (SUSPENDS_TABLE.to_owned(), s.id().expect("id").to_hex())
}

fn suspend_req(tag: &str, session: Hash, reason: &str, role: Role) -> TightenRequest {
    let key = suspend_key(session, reason, role);
    TightenRequest {
        action: TightenAction::Suspend { session, reason: reason.to_owned(), role },
        header: t4b_common::header_record(&em_header(tag, key, None)),
    }
}

fn freeze_key() -> (String, String) {
    ("_guard".to_owned(), "freeze".to_owned())
}

fn freeze_req(tag: &str, reason: &str, epoch: i64) -> TightenRequest {
    TightenRequest {
        action: TightenAction::Freeze { reason: reason.to_owned(), epoch },
        header: t4b_common::header_record(&em_header(tag, freeze_key(), None)),
    }
}

fn sign(req: &TightenRequest, key: u8) -> Sig {
    ci_common::sig_over(key, &req.signing_message().expect("message"))
}

type Tightened = Result<TightenOutcome, TightenRefusal>;

fn tighten_with(b: &mut LogBackend<OsVfs>, req: &TightenRequest, sig: &Sig, hooks: &LocalHooks<'_>) -> Tightened {
    gate::tighten_apply_fixture(b, req, &req.tighten(), sig, hooks)
}

fn tighten(b: &mut LogBackend<OsVfs>, req: &TightenRequest, sig: &Sig) -> Tightened {
    tighten_with(b, req, sig, &at_time(T))
}

fn landed(got: Tightened) -> Box<gate::TightenLanded> {
    match got {
        Ok(TightenOutcome::Landed(l)) => l,
        other => panic!("expected a landing: {other:?}"),
    }
}

fn unchanged(got: &Tightened) -> bool {
    matches!(got, Ok(TightenOutcome::Unchanged(_)))
}

fn invalid_with(got: &Tightened, part: &str) -> bool {
    matches!(got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what })))) if what.contains(part))
}

fn full_cause(got: &Tightened) -> Option<FullCause> {
    match got {
        Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Full { cause, .. })))) => Some(*cause),
        _ => None,
    }
}

// ---------------------------------------------------------------- readouts

fn ordinary(b: &dyn ReadStore, tag: &str, parent: Option<Hash>) -> gate::LocalInput {
    let rec = ci_common::note(tag, 1);
    let key = (rec.table.clone(), rec.id.clone());
    let mut header = ci_common::hdr("writer", tag, std::slice::from_ref(&key), &[], None);
    header.parent = parent;
    gate::LocalInput {
        header: t4b_common::header_record(&header),
        session_id: header.id().expect("header id"),
        operations: vec![gate::LocalOperation { key, before: None, after: Some(rec) }],
        source_base: b.snapshot().expect("snapshot").head().commit,
        proposal_hash: None,
        grant: None,
    }
}

/// The confirmations an ordinary preview asks for: none, the owner's, or
/// the owner's and the maintainer's.
fn ordinary_claims(b: &dyn ReadStore, w: &gate::LocalInput) -> (LocalPreview, Vec<SignedClaim>) {
    let p = gate::preview_local_fixture(b, w, None, &[], T).expect("preview");
    if !matches!(p.report.verdict, Verdict::Confirm(_)) {
        return (p, Vec::new());
    }
    let mut claims = vec![confirm(&p, "owner", ci_common::OWN, T - 5)];
    let again = gate::preview_local_fixture(b, w, None, &claims, T).expect("preview");
    if again.approval != Approval::Approved {
        claims.push(confirm(&p, "maintainer", ci_common::MNT, T - 6));
    }
    (gate::preview_local_fixture(b, w, None, &claims, T).expect("preview"), claims)
}

/// The effective gate root of the formal line now.
fn gate_root(b: &dyn ReadStore) -> Hash {
    gate::preview_local_fixture(b, &ordinary(b, "probe", None), None, &[], T).expect("the formal line is usable").base.gate
}

/// The effective `_suspends` ids and the raw ones.
fn suspends(b: &dyn ReadStore) -> (BTreeSet<String>, BTreeSet<String>) {
    let root = gate_root(b);
    let s = b.snapshot().expect("snapshot");
    let eff = j1_step::effective_marks(&*s, &root, SUSPENDS_TABLE, &BTreeSet::new()).expect("marks");
    let raw = replay_common::db_of(&*s).into_keys().filter(|(t, _)| t == SUSPENDS_TABLE).map(|(_, id)| id).collect();
    (eff.into_keys().map(|(_, id)| id).collect(), raw)
}

fn head(b: &dyn ReadStore) -> Hash {
    b.snapshot().expect("snapshot").head().commit
}

fn freeze_state(b: &dyn ReadStore) -> (bool, i64) {
    let p = gate::preview_tighten_fixture(b, &freeze_req("probe-freeze", "ops-halt", 0), T).expect("preview");
    (p.state == TightenState::Unchanged, p.epoch.expect("epoch"))
}

/// A confirmation of a local preview by `actor` with `signer`.
fn confirm(p: &LocalPreview, actor: &str, signer: u8, valid_ms: i64) -> SignedClaim {
    let own = GroupKey::new("_sessions", Some(Vec::new()));
    let bounds = guard::authorization::report_impacts(&p.report, Some(&own))
        .expect("impacts")
        .iter()
        .map(|i| (guard::bound_key(i.group.as_ref(), i.metric).expect("bound"), i.value))
        .collect();
    let max = match p.report.verdict {
        Verdict::Confirm(s) => s,
        _ => Severity::Critical,
    };
    let body = ConfirmBody {
        max_severity: max,
        bounds,
        expires_ms: None,
        report_hash_seen: p.report_hash,
        reasons_acked: p.report.reasons.iter().filter(|r| r.effective.confirmable()).map(|r| r.instance.key().expect("reason")).collect(),
    };
    let claim = guard::confirm_claim(Subject::Change(p.report.change_digest), actor, valid_ms, Hash([4; 32]), &body).expect("confirmation");
    ci_common::signed_claim(claim, signer)
}

fn release_header(tag: &str, key: (String, String)) -> Record {
    t4b_common::header_record(&em_header(tag, key, None))
}

fn lift_req(tag: &str, suspend: Hash, by: Role) -> ReleaseRequest {
    let lift = Suspension::Lift { suspend, by: by.as_str().to_owned() };
    let key = (SUSPENDS_TABLE.to_owned(), lift.id().expect("id").to_hex());
    ReleaseRequest { action: ReleaseAction::Lift { suspend, by }, header: release_header(tag, key) }
}

fn unfreeze_req(tag: &str, by: Role) -> ReleaseRequest {
    ReleaseRequest { action: ReleaseAction::Unfreeze { by }, header: release_header(tag, freeze_key()) }
}

fn release_preview(b: &dyn ReadStore, req: &ReleaseRequest) -> ReleasePreview {
    gate::preview_emergency_release_fixture(b, req, &[], T).expect("release preview")
}

fn release_again(b: &dyn ReadStore, p: &ReleasePreview, claims: &[SignedClaim]) -> ReleasePreview {
    gate::preview_emergency_release_material_fixture(b, &p.material, claims, T).expect("release preview again")
}

fn release_apply(b: &mut dyn Backend, p: &ReleasePreview, claims: &[SignedClaim]) -> Result<LocalLanded, LocalRefusal> {
    gate::emergency_release_apply_fixture(b, &p.material, &p.gate.intent(), claims, &at_time(T))
}

// ---------------------------------------------------------------- 1. trust, target, header, head

/// Three legal roles land; a wrong target, a changed reason, a role that may
/// not sign, `by` that is not the signing role, an unknown target, a header
/// outside the rules, a suspended parent, and a key the anchor dropped
/// before the lock are refused with nothing written. A head moved before
/// the lock still lets the stop land; the ordinary entry cannot write an
/// emergency row; a signed ordinary write is stopped by the suspension and
/// the freeze that landed before it.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn tighten_trust_and_head() {
    let (mut line, lead) = automation_line();
    let s = Store::replayed("trust", &mut line, "A");
    let mut b = s.open(None);

    // Owner suspends; the row and the effective leaf land in one commit.
    let owner = suspend_req("t-own", lead, "ops-halt", Role::Owner);
    let pv = gate::preview_tighten_fixture(&b, &owner, T).expect("preview");
    assert_eq!((pv.state, pv.action, pv.tighten), (TightenState::Write, guard::Entry::Suspend, Tighten { target: lead }));
    assert_eq!(pv.message, owner.signing_message().expect("message"));
    let sid = pv.suspend_id.expect("id");
    let rows_before = replay_common::db_of(&*b.snapshot().expect("snapshot"));
    let l = landed(tighten(&mut b, &owner, &sign(&owner, ci_common::OWN)));
    assert_eq!(l.suspend_id, Some(sid));
    let rows_after = replay_common::db_of(&*b.snapshot().expect("snapshot"));
    let added: BTreeSet<(String, String)> = rows_after.keys().filter(|k| rows_before.get(*k) != rows_after.get(*k)).cloned().collect();
    let want: BTreeSet<(String, String)> = [
        ("_sessions".to_owned(), owner.header.id.clone()),
        (SUSPENDS_TABLE.to_owned(), sid.to_hex()),
        ("_reports".to_owned(), l.landed.landed.report_hash.to_hex()),
    ]
    .into_iter()
    .collect();
    assert_eq!(added, want, "the header, the row, and the report only");
    assert!(rows_before.keys().all(|k| rows_after.contains_key(k)));
    assert_eq!(l.landed.landed.report.op.entry, guard::Entry::Suspend);
    let reasons = &l.landed.landed.report.reasons;
    assert!(
        !reasons.iter().any(|r| r.instance.code().starts_with("a10") || r.instance.code().starts_with("a12") || r.effective == Severity::Reject),
        "the action row and the header give no reason: {reasons:?}"
    );
    let (eff, raw) = suspends(&b);
    assert!(eff.contains(&sid.to_hex()) && raw.contains(&sid.to_hex()));

    // Maintainer freezes at epoch 0; automation suspends while frozen (the
    // freeze does not stop a legal Tighten).
    let fz = freeze_req("t-mnt", "ops-halt", 0);
    let l = landed(tighten(&mut b, &fz, &sign(&fz, ci_common::MNT)));
    assert_eq!(l.freeze.as_ref().map(|r| (r.frozen, r.epoch)), Some((true, 0)));
    assert_eq!(freeze_state(&b), (true, 0));
    let auto = suspend_req("t-auto", lead, "bad-batch", Role::Automation);
    landed(tighten(&mut b, &auto, &sign(&auto, AUTO)));

    // Refusals write nothing.
    let before = s.files();
    let other = suspend_req("t-x", lead, "other-cause", Role::Owner);
    let sig = sign(&other, ci_common::OWN);
    let got = gate::tighten_apply_fixture(&mut b, &other, &Tighten { target: Hash([9; 32]) }, &sig, &at_time(T));
    assert!(invalid_with(&got, "tighten-target"), "{got:?}");
    let changed = suspend_req("t-x", lead, "changed-cause", Role::Owner);
    let got = tighten(&mut b, &changed, &sig);
    assert!(matches!(got, Err(TightenRefusal::Action(em::Refusal::BadSignature))), "{got:?}");
    let got = tighten(&mut b, &other, &sign(&other, ci_common::STRANGER));
    assert!(matches!(got, Err(TightenRefusal::Action(em::Refusal::Role))), "{got:?}");
    let as_mnt = suspend_req("t-x", lead, "other-cause", Role::Maintainer);
    let got = tighten(&mut b, &as_mnt, &sign(&as_mnt, ci_common::OWN));
    assert!(matches!(got, Err(TightenRefusal::Action(em::Refusal::Actor))), "{got:?}");
    let ghost = suspend_req("t-x", Hash([7; 32]), "other-cause", Role::Owner);
    let got = tighten(&mut b, &ghost, &sign(&ghost, ci_common::OWN));
    assert!(invalid_with(&got, "tighten-target"), "an unknown target: {got:?}");
    let mut wide = em_header("t-x", suspend_key(lead, "other-cause", Role::Owner), None);
    wide.touched.push(("notes".to_owned(), "k".to_owned()));
    wide.touched.sort();
    let wide = TightenRequest { header: t4b_common::header_record(&wide), ..other.clone() };
    let got = tighten(&mut b, &wide, &sign(&wide, ci_common::OWN));
    assert!(invalid_with(&got, "emergency-header"), "{got:?}");
    let mut work = em_header("t-x", suspend_key(lead, "other-cause", Role::Owner), None);
    work.kind = SessionKind::Work;
    let work = TightenRequest { header: t4b_common::header_record(&work), ..other.clone() };
    let got = tighten(&mut b, &work, &sign(&work, ci_common::OWN));
    assert!(invalid_with(&got, "emergency-header"), "{got:?}");
    // A parent in force suspended.
    let mut child = em_header("t-x", suspend_key(lead, "other-cause", Role::Owner), Some(lead));
    child.parent = Some(lead);
    let child = TightenRequest { header: t4b_common::header_record(&child), ..other.clone() };
    let got = tighten(&mut b, &child, &sign(&child, ci_common::OWN));
    assert!(invalid_with(&got, "session-suspended"), "{got:?}");
    // The ordinary entry does not write an emergency row.
    let mut rogue = ordinary(&b, "rogue", None);
    let row = Suspension::Suspend { session: lead, by: "owner".into(), reason: "rogue-row".into() };
    let rec = row.to_record(&mut || Ok([3; 16])).expect("row");
    let key = (rec.table.clone(), rec.id.clone());
    rogue.operations = vec![gate::LocalOperation { key: key.clone(), before: None, after: Some(rec) }];
    let mut h = ci_common::hdr("writer", "rogue", &[key], &[], None);
    h.scope = None;
    rogue.header = t4b_common::header_record(&h);
    rogue.session_id = h.id().expect("id");
    assert!(gate::preview_local_fixture(&b, &rogue, None, &[], T).is_err(), "the ordinary entry refuses a _suspends row");
    assert_eq!(s.files(), before, "refusals write nothing");

    drop(b);

    // A head moved before the lock (no base is bound): the stop lands.
    {
        let (mut line, lead) = lead_line();
        let s2 = Store::replayed("head", &mut line, "G");
        let mut b2 = s2.open(None);
        let w = ordinary(&b2, "moved", None);
        let (pw, claims) = ordinary_claims(&b2, &w);
        let req = suspend_req("t-head", lead, "ops-halt", Role::Owner);
        let move_head = |be: &mut dyn Backend| {
            gate::apply_local_fixture(be, LocalSource::Direct, &w, &pw.intent(), &claims, false, &at_time(T)).expect("the head moves");
            Ok(())
        };
        let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&move_head), ..LocalHooks::default() };
        let moved_from = head(&b2);
        let l = landed(tighten_with(&mut b2, &req, &sign(&req, ci_common::OWN), &hooks));
        let parent = cretula::commit::read_commit(&*b2.snapshot().expect("snapshot"), &l.landed.landed.commit).expect("commit").parents;
        assert_ne!(parent, vec![moved_from], "the stop landed on the moved head");
        assert_eq!(l.landed.landed.commit, head(&b2));
    }

    // A key the effective anchor drops before the lock signs for nothing.
    let (mut line, lead) = lead_line();
    let h = ci_common::hdr("root", "drop-mnt", &[], &[], None);
    line.push_confirmed("D", "G", T0S + 1, &[edit(header_file(&h)), ci_common::anchor_edit(&statement_1(&[ci_common::ADA], &[]))], 9);
    let s3 = Store::replayed("anchor", &mut line, "G");
    let mut b3 = s3.open(None);
    let req = suspend_req("t-anc", lead, "ops-halt", Role::Maintainer);
    let sig = sign(&req, ci_common::MNT);
    assert_eq!(gate::preview_tighten_fixture(&b3, &req, T).expect("preview").state, TightenState::Write);
    let line = RefCell::new(line);
    let switch = |be: &mut dyn Backend| {
        let mut l = line.borrow_mut();
        let oid = l.fake_hex("D");
        replay::load_git(be, &mut l.g, &oid, &replay::formal_options(1)).map(|_| ())
    };
    let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&switch), ..LocalHooks::default() };
    let got = tighten_with(&mut b3, &req, &sig, &hooks);
    assert!(matches!(got, Err(TightenRefusal::Action(em::Refusal::Role))), "the lock reads the anchor in force: {got:?}");
    assert!(suspends(&b3).0.is_empty());

    // A store swapped under the path before the lock: refused, nothing written.
    let (mut line, lead) = lead_line();
    let s4 = Store::replayed("swap", &mut line, "G");
    let other_uuid = [89; 16];
    let s5 = Store::new("swap-other");
    {
        let mut ob = LogBackend::create(OsVfs, &s5.0, "s", replay::engine_config(other_uuid, ci_common::genesis())).expect("other");
        let oid = line.fake_hex("G");
        replay::load_git(&mut ob, &mut line.g, &oid, &replay::formal_options(1)).expect("replay other");
    }
    let mut b4 = s4.open(None);
    let req = suspend_req("t-swap", lead, "ops-halt", Role::Owner);
    let other_files = s5.files();
    let swap = |_: &mut dyn Backend| {
        for (name, bytes) in &other_files {
            let tmp = s4.0.join(format!("{name}.swap"));
            fs::write(&tmp, bytes).expect("write");
            fs::rename(&tmp, s4.0.join(name)).expect("rename");
        }
        Ok(())
    };
    let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&swap), ..LocalHooks::default() };
    let got = tighten_with(&mut b4, &req, &sign(&req, ci_common::OWN), &hooks);
    assert!(got.is_err(), "another store under the path: {got:?}");
    assert_eq!(s4.files(), other_files, "nothing written to the store found there");
}

/// A signed ordinary write is stopped by a suspension and a freeze that
/// land before it: Stale first (the head moved), then, previewed again, its
/// standing; nothing lands.
#[cfg(unix)]
#[test]
fn signed_ordinary_write_is_stopped() {
    let (mut line, lead) = lead_line();
    let s = Store::replayed("stopped", &mut line, "G");
    let mut b = s.open(None);
    let w = ordinary(&b, "child", Some(lead));
    let pw = gate::preview_local_fixture(&b, &w, None, &[], T).expect("preview");
    let req = suspend_req("t-stop", lead, "ops-halt", Role::Owner);
    landed(tighten(&mut b, &req, &sign(&req, ci_common::OWN)));
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &pw.intent(), &[], false, &at_time(T));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Stale { .. }))), "{got:?}");
    let w = ordinary(&b, "child", Some(lead));
    let pw = gate::preview_local_fixture(&b, &w, None, &[], T).expect("preview again");
    assert!(pw.report.reasons.iter().any(|r| r.instance.code() == "session-suspended"));
    let before = s.files();
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &pw.intent(), &[], false, &at_time(T));
    assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what }))) if what.contains("session-suspended")), "{got:?}");
    // Frozen: any ordinary write is stopped.
    let fz = freeze_req("t-stop-f", "ops-halt", 0);
    landed(tighten(&mut b, &fz, &sign(&fz, ci_common::OWN)));
    let w = ordinary(&b, "plain", None);
    let pw = gate::preview_local_fixture(&b, &w, None, &[], T).expect("preview frozen");
    assert!(pw.report.reasons.iter().any(|r| r.instance.code() == "store-frozen"));
    let mid = s.files();
    let got = gate::apply_local_fixture(&mut b, LocalSource::Direct, &w, &pw.intent(), &[], false, &at_time(T));
    assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what }))) if what.contains("store-frozen")), "{got:?}");
    assert_eq!(s.files(), mid);
    assert_ne!(before, mid);
}

/// The encoded nominal header is at most 4 KiB; 4096 bytes pass, 4097
/// are `Limit` in the preview (before any material) and in the landing.
#[cfg(unix)]
#[test]
fn tighten_header_limit() {
    let (mut line, lead) = lead_line();
    let s = Store::replayed("hdr", &mut line, "G");
    let mut b = s.open(None);
    let sized = |n: usize| {
        let key = suspend_key(lead, "ops-halt", Role::Owner);
        let mut h = em_header("t-size", key, None);
        h.instruction_ref = "x".repeat(n);
        TightenRequest {
            action: TightenAction::Suspend { session: lead, reason: "ops-halt".into(), role: Role::Owner },
            header: t4b_common::header_record(&h),
        }
    };
    let n = (1..4096).find(|n| sized(*n).header.encode().expect("bytes").len() == em::MAX_TIGHTEN_HEADER).expect("a 4096-byte header");
    let over = sized(n + 1);
    assert_eq!(over.header.encode().expect("bytes").len(), em::MAX_TIGHTEN_HEADER + 1);
    let got = gate::preview_tighten_fixture(&b, &over, T);
    assert!(matches!(got, Err(Error::Limit { max: 4096, .. })), "{got:?}");
    let before = s.files();
    let got = tighten(&mut b, &over, &sign(&over, ci_common::OWN));
    assert!(matches!(got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Limit { max: 4096, .. }))))), "{got:?}");
    assert_eq!(s.files(), before);
    let exact = sized(n);
    gate::preview_tighten_fixture(&b, &exact, T).expect("4096 bytes preview");
    landed(tighten(&mut b, &exact, &sign(&exact, ci_common::OWN)));
}

// ---------------------------------------------------------------- 2. admission and resend

/// Limits whose emergency line is `cap`, with the normal and the remedy
/// lines below `under` (the store is past both).
fn limits_at(cap: u64, under: u64) -> SpaceLimits {
    for pct in (1..=100u8).rev() {
        let guess = u128::from(cap) * 100 / (100 + u128::from(pct));
        for max in guess.saturating_sub(3)..=guess + 3 {
            let max = u64::try_from(max).expect("fits");
            let reserve = u64::try_from(u128::from(max) * u128::from(pct) / 100).expect("fits");
            if max + reserve == cap && max < under {
                let l = SpaceLimits { max_file_bytes: max, warn_file_bytes: max, reserve_percent: pct, emergency_bytes: reserve };
                l.validate().expect("limits");
                return l;
            }
        }
    }
    panic!("no limits put the emergency line at {cap}");
}

/// Space: a Tighten past the normal and the remedy lines lands on the
/// emergency allowance with exactly its appended bytes (the estimate would
/// not fit), one byte short is `ReserveInsufficient` with the actual need,
/// at the line it is `ReserveExhausted`, and the same action in force is
/// `Unchanged` there; a real disk full and a busy writer lock are kept
/// apart; two writers of one action land it once; a freeze of another
/// reason at the same epoch is the original row, an old freeze after an
/// unfreeze is Stale, and a lifted id is refused while a new id lands.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn retry_before_admission() {
    let (mut line, lead) = lead_line();
    let base = Store::replayed("adm", &mut line, "G");
    let req = suspend_req("t-adm", lead, "ops-halt", Role::Owner);
    let sig = sign(&req, ci_common::OWN);

    // The actual bytes, on a copy with room. Every landing of this action
    // below draws the same record nonces, so it appends the same bytes.
    let fixed = || {
        let n = Cell::new(0u64);
        move || -> cretula::Result<[u8; 16]> {
            n.set(n.get() + 1);
            let mut out = [0xd8u8; 16];
            out[..8].copy_from_slice(&n.get().to_be_bytes());
            Ok(out)
        }
    };
    let probe = base.copy("adm-probe");
    let (file, actual, estimate) = {
        let mut b = probe.open(None);
        let pv = gate::preview_tighten_fixture(&b, &req, T).expect("preview");
        let nonces = fixed();
        let hooks = LocalHooks { now_ms: Some(T), nonces: Some(&nonces), ..LocalHooks::default() };
        let l = landed(tighten_with(&mut b, &req, &sig, &hooks));
        (l.space_before.file_bytes, l.appended_bytes(), pv.capacity.approx_bytes.expect("approx"))
    };
    assert!(actual > 0 && estimate > 0);
    eprintln!("small store: file {file} B, tighten appended {actual} B, preview approx {estimate} B");

    // Exactly enough.
    let exact = base.copy("adm-exact");
    let lim = limits_at(file + actual, file);
    {
        let b = exact.open(Some(lim));
        let sp = b.space().expect("space");
        assert_eq!((sp.normal_available, sp.remedy_available, sp.emergency_available), (0, 0, actual), "past the normal and remedy lines");
    }
    let mut b = exact.open(Some(lim));
    let nonces = fixed();
    let hooks = LocalHooks { now_ms: Some(T), nonces: Some(&nonces), ..LocalHooks::default() };
    let l = landed(tighten_with(&mut b, &req, &sig, &hooks));
    assert_eq!(l.appended_bytes(), actual, "the same bytes as on the copy");
    assert_eq!(l.space_after.file_bytes, file + actual, "the emergency line reached exactly");
    // At the line: the same action in force is Unchanged, a new one is
    // ReserveExhausted.
    let again = suspend_req("t-adm-again", lead, "ops-halt", Role::Owner);
    let got = tighten(&mut b, &again, &sign(&again, ci_common::OWN));
    assert!(unchanged(&got), "{got:?}");
    let fz = freeze_req("t-adm-f", "ops-halt", 0);
    let held = exact.files();
    let got = tighten(&mut b, &fz, &sign(&fz, ci_common::OWN));
    assert_eq!(full_cause(&got), Some(FullCause::ReserveExhausted), "{got:?}");
    assert_eq!(exact.files(), held);
    drop(b);

    // One byte short: the actual need, nothing written.
    let short = base.copy("adm-short");
    let mut b = short.open(Some(limits_at(file + actual - 1, file)));
    let held = short.files();
    let nonces = fixed();
    let hooks = LocalHooks { now_ms: Some(T), nonces: Some(&nonces), ..LocalHooks::default() };
    let got = tighten_with(&mut b, &req, &sig, &hooks);
    assert_eq!(full_cause(&got), Some(FullCause::ReserveInsufficient { need: actual, have: actual - 1 }), "{got:?}");
    assert_eq!(short.files(), held);
    drop(b);

    // The writer lock held by another handle: Locked, nothing written.
    let busy = base.copy("adm-busy");
    let mut b = busy.open(None);
    let held = busy.files();
    {
        let mut other = busy.open(None);
        let _txn = other.begin(cretula::storage::WriteClass::Normal, cretula::storage::SpaceBudget::new(1 << 20)).expect("hold");
        let got = tighten(&mut b, &req, &sig);
        assert!(matches!(got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Locked))))), "{got:?}");
    }
    assert_eq!(busy.files(), held);

    // Two writers of one action: the other lands it before this one's lock;
    // this one finds it in force.
    let race = base.copy("adm-race");
    let mut b = race.open(None);
    let first = |_: &mut dyn Backend| {
        let mut other = race.open(None);
        landed(tighten(&mut other, &req, &sig));
        Ok(())
    };
    let hooks = LocalHooks { now_ms: Some(T), before_lock: Some(&first), ..LocalHooks::default() };
    let txn = b.snapshot().expect("snapshot").head().txn;
    let got = tighten_with(&mut b, &req, &sig, &hooks);
    assert!(unchanged(&got), "{got:?}");
    assert_eq!(b.snapshot().expect("snapshot").head().txn, txn + 1, "one landing");
    // The lock is held from the decision to the commit.
    let blocked = Cell::new(None);
    let probe_lock = || {
        let mut other = race.open(None);
        blocked.set(Some(other.begin(cretula::storage::WriteClass::Normal, cretula::storage::SpaceBudget::new(1 << 20)).is_err()));
    };
    let next = suspend_req("t-adm-lock", lead, "second-cause", Role::Owner);
    let hooks = LocalHooks { now_ms: Some(T), in_lock: Some(&probe_lock), ..LocalHooks::default() };
    landed(tighten_with(&mut b, &next, &sign(&next, ci_common::OWN), &hooks));
    assert_eq!(blocked.get(), Some(true), "no other writer between the decision and the commit");
    drop(b);

    // Freeze: another reason at the same epoch is the original row; after an
    // unfreeze the old signature is Stale.
    let fr = base.copy("adm-freeze");
    let mut b = fr.open(None);
    let a = freeze_req("t-fa", "ops-halt", 0);
    let sig_a = sign(&a, ci_common::OWN);
    landed(tighten(&mut b, &a, &sig_a));
    let other = freeze_req("t-fb", "other-cause", 0);
    match tighten(&mut b, &other, &sign(&other, ci_common::MNT)) {
        Ok(TightenOutcome::Unchanged(u)) => assert_eq!(u.freeze.and_then(|r| r.reason), Some("ops-halt".to_owned())),
        got => panic!("{got:?}"),
    }
    unfreeze(&mut b, "u1");
    assert_eq!(freeze_state(&b), (false, 1));
    let got = tighten(&mut b, &a, &sig_a);
    assert!(matches!(got, Err(TightenRefusal::Stale { current_epoch: 1 })), "{got:?}");
    drop(b);

    // Lift: the lifted id is refused, a new id lands.
    let lf = base.copy("adm-lift");
    let mut b = lf.open(None);
    let l = landed(tighten(&mut b, &req, &sig));
    let sid = l.suspend_id.expect("id");
    lift(&mut b, "l1", sid, Role::Owner);
    let got = tighten(&mut b, &suspend_req("t-again", lead, "ops-halt", Role::Owner), &sig);
    assert!(matches!(got, Err(TightenRefusal::Action(em::Refusal::Lifted))), "{got:?}");
    let fresh = suspend_req("t-fresh", lead, "new-cause", Role::Owner);
    landed(tighten(&mut b, &fresh, &sign(&fresh, ci_common::OWN)));
}

/// A real disk full (`StorageFull` from the file layer) is an I/O error, not
/// `Full`, and writes nothing.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn disk_full_is_io() {
    use cretula::storage::crash::CrashVfs;
    use cretula::storage::vfs::FaultOp;
    let (mut line, lead) = lead_line();
    let dir = std::path::Path::new("/d28-io");
    let cfg = replay::engine_config(UUID, ci_common::genesis());
    let vfs = CrashVfs::new(dir);
    let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg.clone()).expect("create");
    let oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    let req = suspend_req("t-io", lead, "ops-halt", Role::Owner);
    let h = b.snapshot().expect("snapshot").head();
    vfs.fail_op(FaultOp::Write, 0, std::io::ErrorKind::StorageFull);
    let got = gate::tighten_apply_fixture(&mut b, &req, &req.tighten(), &sign(&req, ci_common::OWN), &at_time(T));
    assert!(matches!(&got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Io(e))))) if e.kind() == std::io::ErrorKind::StorageFull), "{got:?}");
    assert_eq!(b.snapshot().expect("snapshot").head(), h);
}

// ---------------------------------------------------------------- 3. release

fn unfreeze(b: &mut LogBackend<OsVfs>, tag: &str) -> LocalLanded {
    let req = unfreeze_req(tag, Role::Owner);
    let p = release_preview(&*b, &req);
    let claims = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5), confirm(&p.gate, "maintainer", ci_common::MNT, T - 6)];
    let p = release_again(&*b, &p, &claims);
    assert_eq!(p.gate.approval, Approval::Approved);
    release_apply(&mut *b, &p, &claims).expect("unfreeze lands")
}

fn lift(b: &mut LogBackend<OsVfs>, tag: &str, sid: Hash, by: Role) -> LocalLanded {
    let req = lift_req(tag, sid, by);
    let p = release_preview(&*b, &req);
    let (actor, key) = if by == Role::Owner { ("owner", ci_common::OWN) } else { ("maintainer", ci_common::MNT) };
    let claims = vec![confirm(&p.gate, actor, key, T - 5)];
    let p = release_again(&*b, &p, &claims);
    release_apply(&mut *b, &p, &claims).expect("lift lands")
}

/// Releases: several suspensions are lifted one id at a time (the session
/// stays suspended until each is), with the reasons even with detector `a10` off; a
/// wrong role, an expired or an old confirmation, a drifted material, and
/// an executor without a counting confirmation of its own are refused; an
/// unfreeze needs the owner and a maintainer of another key over the same
/// body and refuses an epoch overflow; after a real commit the reopened
/// store holds the rows and the effective leaves in agreement.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn release_gate_and_reopen() {
    let (mut line, lead) = lead_line();
    let s = Store::replayed("rel", &mut line, "G");
    let mut b = s.open(None);
    let a = suspend_req("t-ra", lead, "ops-halt", Role::Owner);
    let sa = landed(tighten(&mut b, &a, &sign(&a, ci_common::OWN))).suspend_id.expect("id");
    let m = suspend_req("t-rb", lead, "bad-batch", Role::Maintainer);
    let sb = landed(tighten(&mut b, &m, &sign(&m, ci_common::MNT))).suspend_id.expect("id");

    // The lift of a: high, `a10-suspend-lift`; the session stays suspended
    // by b.
    let req = lift_req("l-a", sa, Role::Owner);
    let p = release_preview(&b, &req);
    assert!(p.gate.report.reasons.iter().any(|r| r.instance.code() == "a10-suspend-lift" && r.effective == Severity::High));
    // Wrong role: a maintainer's confirmation does not reach a high lift.
    let held = s.files();
    let claims = vec![confirm(&p.gate, "maintainer", ci_common::MNT, T - 5)];
    let again = release_again(&b, &p, &claims);
    let got = release_apply(&mut b, &again, &claims);
    assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Confirmations(states))) if states.iter().any(|(_, s)| *s == "confirm-role")), "{got:?}");
    // The executor is proven by its own counting confirmation: a lift the
    // maintainer executes on the owner's confirmation alone is refused.
    let pm = release_preview(&b, &lift_req("l-m", sa, Role::Maintainer));
    let claims = vec![confirm(&pm.gate, "owner", ci_common::OWN, T - 5)];
    let pm = release_again(&b, &pm, &claims);
    assert_eq!(pm.gate.approval, Approval::Approved);
    let got = release_apply(&mut b, &pm, &claims);
    assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what }))) if what.contains("emergency-executor")), "{got:?}");
    // An expired confirmation.
    let mut late = confirm(&p.gate, "owner", ci_common::OWN, T - 5);
    {
        let mut body = ConfirmBody::read(&late.claim.body).expect("body");
        body.expires_ms = Some(T - 1);
        let claim = guard::confirm_claim(late.claim.subject.clone(), "owner", T - 5, Hash([4; 32]), &body).expect("claim");
        late = ci_common::signed_claim(claim, ci_common::OWN);
    }
    let pl = release_again(&b, &p, std::slice::from_ref(&late));
    let got = release_apply(&mut b, &pl, std::slice::from_ref(&late));
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Confirmations(_)))), "{got:?}");
    // A role that may not execute.
    let got = gate::preview_emergency_release_fixture(&b, &lift_req("l-x", sa, Role::Automation), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("emergency-role")), "{:?}", got.as_ref().map(|_| ()));
    // A drifted material: the row is not the engine's.
    let mut drifted = p.clone();
    drifted.material.row = Suspension::Lift { suspend: sb, by: "owner".into() }.to_record(&mut || Ok([5; 16])).expect("row");
    let claims = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5)];
    let got = release_apply(&mut b, &drifted, &claims);
    assert!(matches!(&got, Err(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what }))) if what.contains("emergency-material")), "{got:?}");
    assert_eq!(s.files(), held, "refusals write nothing");
    let p = release_again(&b, &p, &claims);
    release_apply(&mut b, &p, &claims).expect("lift a");
    // An old confirmation of the same step again does not land a second.
    let got = release_apply(&mut b, &p, &claims);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Stale { .. }))), "{got:?}");
    let w = ordinary(&b, "child", Some(lead));
    let pw = gate::preview_local_fixture(&b, &w, None, &[], T).expect("preview");
    assert!(pw.report.reasons.iter().any(|r| r.instance.code() == "session-suspended"), "b still suspends it");
    let got = gate::preview_emergency_release_fixture(&b, &lift_req("l-a2", sa, Role::Owner), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("lifted")), "{:?}", got.as_ref().map(|_| ()));
    lift(&mut b, "l-b", sb, Role::Owner);
    let w = ordinary(&b, "child2", Some(lead));
    let pw = gate::preview_local_fixture(&b, &w, None, &[], T).expect("preview");
    assert!(!pw.report.reasons.iter().any(|r| r.instance.code() == "session-suspended"), "every suspension lifted");
    let (eff, raw) = suspends(&b);
    assert_eq!(eff, raw, "effective leaves and raw rows agree");
    assert_eq!(eff.len(), 4);

    // Unfreeze: one confirmation, two keys of one role, another body.
    let fz = freeze_req("t-rf", "ops-halt", 0);
    landed(tighten(&mut b, &fz, &sign(&fz, ci_common::OWN)));
    let req = unfreeze_req("u-a", Role::Owner);
    let p = release_preview(&b, &req);
    assert!(p.gate.report.reasons.iter().any(|r| r.instance.code() == "a10-unfreeze" && r.effective == Severity::Critical));
    let one = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5)];
    let pn = release_again(&b, &p, &one);
    let got = release_apply(&mut b, &pn, &one);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Unconfirmed { .. }))), "{got:?}");
    let same_role = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5), confirm(&p.gate, "owner", ci_common::OWN, T - 7)];
    let pn = release_again(&b, &p, &same_role);
    let got = release_apply(&mut b, &pn, &same_role);
    assert!(got.is_err(), "two confirmations of one key: {got:?}");
    let mut other_body = confirm(&p.gate, "maintainer", ci_common::MNT, T - 6);
    {
        let mut body = ConfirmBody::read(&other_body.claim.body).expect("body");
        body.expires_ms = Some(T + 3_600_000);
        let claim = guard::confirm_claim(other_body.claim.subject.clone(), "maintainer", T - 6, Hash([4; 32]), &body).expect("claim");
        other_body = ci_common::signed_claim(claim, ci_common::MNT);
    }
    let mixed = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5), other_body];
    let pn = release_again(&b, &p, &mixed);
    let got = release_apply(&mut b, &pn, &mixed);
    assert!(got.is_err(), "the pair over different bodies: {got:?}");
    let both = vec![confirm(&p.gate, "owner", ci_common::OWN, T - 5), confirm(&p.gate, "maintainer", ci_common::MNT, T - 6)];
    let p2 = release_again(&b, &p, &both);
    release_apply(&mut b, &p2, &both).expect("unfreeze");
    assert_eq!(freeze_state(&b), (false, 1));
    let got = gate::preview_emergency_release_fixture(&b, &unfreeze_req("u-b", Role::Owner), &[], T);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("not-frozen")), "{:?}", got.as_ref().map(|_| ()));

    // Reopen: the rows and the leaves agree, the store answers the same.
    drop(b);
    let b = s.open(None);
    let (eff2, raw2) = suspends(&b);
    assert_eq!((eff2, raw2), (eff.clone(), eff));
    assert_eq!(freeze_state(&b), (false, 1));
    let snap = open_os(&s.path()).expect("snapshot");
    assert_eq!(snap.head(), b.snapshot().expect("snapshot").head());
}

/// `i64::MAX` epochs: an unfreeze would pass the top, `Limit`.
#[test]
fn unfreeze_epoch_overflow() {
    let row = guard::FreezeRow { frozen: true, epoch: i64::MAX, reason: Some("ops-halt".into()), sig: Some((vec![1; 32], vec![2; 64])) };
    let got = em::unfreeze(Some(&row), Some(Role::Owner));
    assert!(matches!(got, Err(Error::Limit { .. })), "{got:?}");
}

/// With detector `a10` off: the emergency reasons stay (a lift is still `a10-suspend-lift`
/// high and needs its confirmation).
#[cfg(unix)]
#[test]
fn release_reasons_survive_a10_off() {
    let (mut line, lead) = lead_line();
    let mut d = guard::GuardConfig::from_effective(&guard::Snapshot::new()).expect("defaults").detectors;
    d.off = vec!["a10".to_owned()];
    let row = guard::GuardRow::Detectors(d);
    let det = ci_common::record("_guard", row.id(), row.fields().expect("fields").iter().map(|(n, v)| (n.as_str(), v.clone())).collect());
    let h = ci_common::hdr("root", "off", &[("_guard".to_owned(), "detectors".to_owned())], &[], None);
    line.push_confirmed("O", "G", T0S + 1, &[edit(header_file(&h)), edit(at("_guard", "_", &[det]))], 11);
    let s = Store::replayed("off", &mut line, "O");
    let mut b = s.open(None);
    let probe = gate::preview_local_fixture(&b, &ordinary(&b, "p", None), None, &[], T).expect("preview");
    assert!(probe.report.disabled.iter().any(|d| d == "a10"), "detector a10 is off: {:?}", probe.report.disabled);
    let a = suspend_req("t-off", lead, "ops-halt", Role::Owner);
    let sid = landed(tighten(&mut b, &a, &sign(&a, ci_common::OWN))).suspend_id.expect("id");
    let p = release_preview(&b, &lift_req("l-off", sid, Role::Owner));
    assert!(p.gate.report.reasons.iter().any(|r| r.instance.code() == "a10-suspend-lift"), "{:?}", p.gate.report.reasons);
    let got = release_apply(&mut b, &p, &[]);
    assert!(matches!(got, Err(LocalRefusal::Gate(Refusal::Unconfirmed { .. }))), "{got:?}");
}

/// Crashes at every boundary of a Tighten and a lift: the reopened store
/// holds the old state or the whole step (row, report, history, effective
/// leaf); an uncertain commit sent again lands once or is Unchanged.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn crash_boundaries_are_whole_steps() {
    use cretula::storage::crash::CrashVfs;
    use cretula::storage::vfs::FaultOp;
    let (mut line, lead) = lead_line();
    let dir = std::path::Path::new("/d28-crash");
    let cfg = replay::engine_config(UUID, ci_common::genesis());
    let vfs = CrashVfs::new(dir);
    let mut b = LogBackend::create(vfs.clone(), dir, "s", cfg.clone()).expect("create");
    let oid = line.fake_hex("G");
    replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    let state = |b: &dyn ReadStore| {
        let s = b.snapshot().expect("snapshot");
        let raw: BTreeSet<String> = replay_common::db_of(&*s).into_keys().filter(|(t, _)| t == SUSPENDS_TABLE || t == "_reports").map(|(t, id)| format!("{t}/{id}")).collect();
        drop(s);
        (head(b), raw, suspends(b).0)
    };
    let req = suspend_req("t-crash", lead, "ops-halt", Role::Owner);
    let sig = sign(&req, ci_common::OWN);
    let old = state(&b);
    let from = vfs.boundaries();
    let l = landed(gate::tighten_apply_fixture(&mut b, &req, &req.tighten(), &sig, &at_time(T)));
    let new = state(&b);
    assert!(new.2.contains(&l.suspend_id.expect("id").to_hex()));
    drop(b);
    let to = vfs.boundaries();
    let (mut olds, mut news) = (0, 0);
    for point in from..to {
        let cp = vfs.crash_at(point);
        for plan in [cp.keep_all(), cp.lose_all()] {
            let rv = cp.recover(&plan).expect("recover");
            let b = LogBackend::open(rv, dir, "s", cfg.clone()).expect("reopen");
            let got = state(&b);
            if got == old {
                olds += 1;
            } else {
                assert_eq!(got, new, "boundary {point}: the old store or the whole step");
                news += 1;
            }
        }
    }
    assert!(olds > 0 && news > 0, "both outcomes ({olds} old, {news} new)");

    // An I/O failure after the commit point is uncertain; the one look finds
    // it landed, and the same action again is Unchanged without a write.
    let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg.clone()).expect("reopen");
    let next = suspend_req("t-unc", lead, "second-cause", Role::Owner);
    let nsig = sign(&next, ci_common::OWN);
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let got = gate::tighten_apply_fixture(&mut b, &next, &next.tighten(), &nsig, &at_time(T));
    drop(b);
    let mut b = LogBackend::open(vfs.clone(), dir, "s", cfg.clone()).expect("reopen after an uncertain commit");
    let txn = b.snapshot().expect("snapshot").head().txn;
    let again = gate::tighten_apply_fixture(&mut b, &next, &next.tighten(), &nsig, &at_time(T));
    match (&got, &again) {
        (Ok(TightenOutcome::Unchanged(u)), _) => assert!(u.after_uncertain),
        (Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { .. })))), Ok(TightenOutcome::Unchanged(_)))
        | (Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { .. })))), Ok(TightenOutcome::Landed(_))) => {}
        other => panic!("{other:?}"),
    }
    if unchanged(&again) {
        assert_eq!(b.snapshot().expect("snapshot").head().txn, txn, "Unchanged writes nothing");
    }
}

// ---------------------------------------------------------------- uncertain commits

/// A crash store replayed to G, and a controlled writer on it (no sync at
/// open, as the narrow entries open one) that has landed one Tighten, so
/// the base it holds is its own durable commit.
#[cfg(all(unix, feature = "fault-injection"))]
fn crash_store(path: &str) -> (cretula::storage::crash::CrashVfs, std::path::PathBuf, LogBackend<cretula::storage::crash::CrashVfs>, Hash) {
    use cretula::storage::crash::CrashVfs;
    let (mut line, lead) = lead_line();
    let dir = std::path::PathBuf::from(path);
    let cfg = replay::engine_config(UUID, ci_common::genesis());
    let vfs = CrashVfs::new(&dir);
    {
        let mut b = LogBackend::create(vfs.clone(), &dir, "s", cfg.clone()).expect("create");
        let oid = line.fake_hex("G");
        replay::load_git(&mut b, &mut line.g, &oid, &replay::formal_options(1)).expect("replay");
    }
    let mut w = cretula::storage::log::open_controlled_on(vfs.clone(), &dir, "s", cfg).expect("controlled writer");
    let first = suspend_req("t-c0", lead, "first-cause", Role::Owner);
    landed(gate::tighten_apply_fixture(&mut w, &first, &first.tighten(), &sign(&first, ci_common::OWN), &at_time(T)));
    (vfs, dir, w, lead)
}

/// The store as it is after power is lost right now (nothing unsynced
/// survives), reopened.
#[cfg(all(unix, feature = "fault-injection"))]
fn power_lost_now(vfs: &cretula::storage::crash::CrashVfs, dir: &std::path::Path) -> impl ReadStore {
    let cp = vfs.crash_at(vfs.boundaries());
    let rv = cp.recover(&cp.lose_all()).expect("recover");
    LogBackend::open(rv, dir, "s", replay::engine_config(UUID, ci_common::genesis())).expect("reopen")
}

/// The last sync of a Tighten's commit fails. The one look
/// syncs the store again and finds the commit by its identity before it
/// answers `Unchanged`: power lost right after that answer keeps the action.
/// When the look cannot sync either, the answer stays `CommitUncertain`.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn an_uncertain_commit_is_answered_only_once_durable() {
    use cretula::storage::vfs::FaultOp;
    let (vfs, dir, mut w, lead) = crash_store("/d28b-look");
    let req = suspend_req("t-c1", lead, "ops-halt", Role::Owner);
    let sid = req.suspension().expect("suspension").id().expect("id").to_hex();
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let got = gate::tighten_apply_fixture(&mut w, &req, &req.tighten(), &sign(&req, ci_common::OWN), &at_time(T));
    match &got {
        Ok(TightenOutcome::Unchanged(u)) => assert!(u.after_uncertain),
        other => panic!("the look syncs and finds the commit: {other:?}"),
    }
    drop(w);
    let after = power_lost_now(&vfs, &dir);
    assert!(suspends(&after).0.contains(&sid), "answered in force, so it survives the power loss");

    // The look cannot sync: still uncertain.
    let (vfs, _, mut w, lead) = crash_store("/d28b-unsure");
    let req = suspend_req("t-c2", lead, "ops-halt", Role::Owner);
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let got = gate::tighten_apply_fixture(&mut w, &req, &req.tighten(), &sign(&req, ci_common::OWN), &at_time(T));
    assert!(matches!(got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { .. }))))), "{got:?}");
}

/// A controlled writer that sees a commit whose last sync
/// failed builds no `Unchanged` on it before it is durable: the resend
/// syncs the base it pinned, and power lost right after keeps the action.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn a_resend_pins_a_durable_base() {
    use cretula::storage::vfs::FaultOp;
    let (vfs, dir, mut w, lead) = crash_store("/d28b-resend");
    let req = suspend_req("t-c3", lead, "ops-halt", Role::Owner);
    let sid = req.suspension().expect("suspension").id().expect("id").to_hex();
    let sig = sign(&req, ci_common::OWN);
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let got = gate::tighten_apply_fixture(&mut w, &req, &req.tighten(), &sig, &at_time(T));
    assert!(matches!(got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::CommitUncertain { .. }))))), "{got:?}");
    let again = gate::tighten_apply_fixture(&mut w, &req, &req.tighten(), &sig, &at_time(T));
    assert!(unchanged(&again), "{again:?}");
    drop(w);
    let after = power_lost_now(&vfs, &dir);
    assert!(suspends(&after).0.contains(&sid), "the Unchanged answer rests on a durable base");
}

/// The one look reads what it answers with on the base it
/// confirmed the commit on, under the same lock. A's last sync fails; the
/// look syncs again and finds A; right there a second writer B tries to land
/// a Tighten on top of it whose last sync (and its own look's) fails, and
/// power is lost at once.
/// A's `Unchanged` receipt names the synced head the reopened store holds,
/// with A's suspension in force; B never landed in between.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
fn the_look_answers_on_the_base_it_confirmed() {
    use cretula::storage::vfs::FaultOp;
    let (vfs, dir, mut w, lead) = crash_store("/d28b-race");
    let req = suspend_req("t-ra", lead, "ops-halt", Role::Owner);
    let sid = req.suspension().expect("suspension").id().expect("id").to_hex();
    let other = freeze_req("t-rb", "ops-halt", 0);
    let b_got: RefCell<Option<Tightened>> = RefCell::new(None);
    let land_b = || {
        let cfg = replay::engine_config(UUID, ci_common::genesis());
        let mut b = cretula::storage::log::open_controlled_on(vfs.clone(), &dir, "s", cfg).expect("writer B");
        // B's base sync and its body sync pass; its last sync and the sync
        // of its own look fail, so its commit stays unsynced.
        vfs.fail_op(FaultOp::Sync, 2, std::io::ErrorKind::Other);
        vfs.fail_op(FaultOp::Sync, 2, std::io::ErrorKind::Other);
        *b_got.borrow_mut() = Some(gate::tighten_apply_fixture(&mut b, &other, &other.tighten(), &sign(&other, ci_common::OWN), &at_time(T)));
    };
    vfs.fail_op(FaultOp::Sync, 1, std::io::ErrorKind::Other);
    let hooks = LocalHooks { now_ms: Some(T), after_look: Some(&land_b), ..LocalHooks::default() };
    let got = gate::tighten_apply_fixture(&mut w, &req, &req.tighten(), &sign(&req, ci_common::OWN), &hooks);
    let b_got = b_got.into_inner();
    let receipt = match &got {
        Ok(TightenOutcome::Unchanged(u)) => {
            assert!(u.after_uncertain);
            u.head
        }
        other => panic!("the look syncs and finds the commit: {other:?} (B: {b_got:?})"),
    };
    drop(w);
    let after = power_lost_now(&vfs, &dir);
    assert_eq!(head(&after), receipt, "the receipt's head is the synced one (B: {b_got:?})");
    assert!(suspends(&after).0.contains(&sid), "answered in force, so it survives the power loss");
    assert!(
        matches!(b_got, Some(Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Locked)))))),
        "no other writer lands between the look and its answer: {b_got:?}"
    );
}

/// A resend in force is held to the standing a new write is:
/// a Suspend and a Freeze whose header's parent was suspended after they
/// landed are refused, not `Unchanged`.
#[cfg(unix)]
#[test]
fn a_resend_checks_the_header_standing() {
    let (mut line, lead) = lead_line();
    let s = Store::replayed("standing", &mut line, "G");
    let mut b = s.open(None);
    let root = ci_common::hdr("root", "g", &[("_policy".to_owned(), "main".to_owned())], &[], None).id().expect("id");
    let header = |tag: &str, key: (String, String)| t4b_common::header_record(&em_header(tag, key, Some(root)));
    let sus = TightenRequest {
        header: header("t-sp", suspend_key(lead, "ops-halt", Role::Owner)),
        ..suspend_req("t-sp", lead, "ops-halt", Role::Owner)
    };
    let sus_sig = sign(&sus, ci_common::OWN);
    landed(tighten(&mut b, &sus, &sus_sig));
    let fz = TightenRequest { header: header("t-fp", freeze_key()), ..freeze_req("t-fp", "ops-halt", 0) };
    let fz_sig = sign(&fz, ci_common::OWN);
    landed(tighten(&mut b, &fz, &fz_sig));
    assert!(unchanged(&tighten(&mut b, &sus, &sus_sig)), "in force, parent clear");
    let halt_root = suspend_req("t-root", root, "ops-halt", Role::Owner);
    landed(tighten(&mut b, &halt_root, &sign(&halt_root, ci_common::OWN)));
    let held = s.files();
    let got = tighten(&mut b, &sus, &sus_sig);
    assert!(invalid_with(&got, "session-suspended"), "{got:?}");
    let got = tighten(&mut b, &fz, &fz_sig);
    assert!(invalid_with(&got, "session-suspended"), "{got:?}");
    assert_eq!(s.files(), held);
}

/// The receipt counts its own commit only. Another writer
/// lands a second Tighten right after the first one's commit; the first
/// receipt's space is the one its commit left, which the second one starts
/// from.
#[cfg(unix)]
#[test]
fn a_receipt_counts_its_own_commit_only() {
    let (mut line, lead) = lead_line();
    let s = Store::replayed("receipt", &mut line, "G");
    let mut b = s.open(None);
    let first = suspend_req("t-r1", lead, "ops-halt", Role::Owner);
    let second = freeze_req("t-r2", "ops-halt", 0);
    let other = std::cell::RefCell::new(None);
    let land_second = || {
        let mut o = s.open(None);
        *other.borrow_mut() = Some(landed(tighten(&mut o, &second, &sign(&second, ci_common::OWN))));
    };
    let start = b.space().expect("space").file_bytes;
    let hooks = LocalHooks { now_ms: Some(T), after_commit: Some(&land_second), ..LocalHooks::default() };
    let l1 = landed(tighten_with(&mut b, &first, &sign(&first, ci_common::OWN), &hooks));
    let l2 = other.borrow_mut().take().expect("the second landed");
    let end = b.space().expect("space").file_bytes;
    assert_eq!(l1.space_before.file_bytes, start);
    assert_eq!(l1.space_after.file_bytes, l2.space_before.file_bytes, "the first receipt ends where the second begins");
    assert_eq!(l1.appended + l2.appended, end - start);
    assert_eq!(l1.appended_bytes(), l1.appended);
    assert_eq!(l1.space_after.emergency_available + l1.appended, l1.space_before.emergency_available);
}

// ---------------------------------------------------------------- measurements

/// Run with `--ignored --nocapture`: the bytes one real emergency step
/// appends on a small and on a large store (min, median, max), the size of
/// a legal emergency header, and the in-lock computation against the
/// append and its syncs.
#[cfg(all(unix, feature = "fault-injection"))]
#[test]
#[ignore = "measurement; run explicitly"]
fn measure_sizes_and_phases() {
    use cretula::storage::log::take_commit_probe;
    let sessions: usize = std::env::var("D28_SESSIONS").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    let rounds: usize = std::env::var("D28_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    for (label, n) in [("small", 0usize), ("large", sessions)] {
        let (mut line, lead) = lead_line();
        if n > 0 {
            // `n` sessions in one Git step, a thousand headers a file.
            let mut by_file: BTreeMap<String, Vec<Record>> = BTreeMap::new();
            for i in 0..n {
                let mut h = ci_common::hdr("bulk", &format!("bulk-{i}"), &[], &[], None);
                h.scope = None;
                let rec = t4b_common::header_record(&h);
                let scope = cretula::systables::month_scope(h.started_ms);
                by_file.entry(format!("db/_sessions/{scope}/bulk{:05}.vtx", i / 1000)).or_default().push(rec);
            }
            let mut edits = vec![edit(header_file(&ci_common::hdr("root", "bulk", &[], &[], None)))];
            for (path, mut recs) in by_file {
                recs.sort_by(|a, b| a.id.cmp(&b.id));
                let scope = path.split('/').nth(2).expect("scope").to_owned();
                edits.push((path, Some(replay_common::file("_sessions", &scope, &recs))));
            }
            line.push("B", "G", T0S + 1, &edits);
        }
        let started = std::time::Instant::now();
        let s = Store::replayed(&format!("measure-{label}"), &mut line, if n > 0 { "B" } else { "G" });
        let replayed_in = started.elapsed();
        let mut b = s.open(None);
        let sessions_now = replay_common::db_of(&*b.snapshot().expect("snapshot")).keys().filter(|(t, _)| t == "_sessions").count();
        let mut bytes = Vec::new();
        let mut phases = Vec::new();
        for i in 0..rounds {
            let req = if i % 2 == 0 {
                suspend_req(&format!("m-{label}-{i}"), lead, &format!("cause-{}", ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s", "t"][i / 2 % 20]), Role::Owner)
            } else if i % 4 == 1 {
                freeze_req(&format!("m-{label}-{i}"), "ops-halt", (i as i64 - 1) / 4)
            } else {
                unfreeze(&mut b, &format!("m-u-{label}-{i}"));
                let _ = take_commit_probe();
                continue;
            };
            let now = T + i as i64 * 1_000;
            let got = gate::tighten_apply_fixture(&mut b, &req, &req.tighten(), &sign(&req, ci_common::OWN), &at_time(now));
            match got {
                Ok(TightenOutcome::Landed(l)) => {
                    bytes.push(l.appended_bytes());
                    if let Some(p) = take_commit_probe() {
                        assert_eq!(p.appended, l.appended_bytes());
                        phases.push((p.in_lock.expect("planned"), p.write_sync));
                    }
                }
                other => panic!("round {i}: {other:?}"),
            }
        }
        bytes.sort_unstable();
        let med = bytes[bytes.len() / 2];
        let mut lock: Vec<_> = phases.iter().map(|p| p.0).collect();
        let mut sync: Vec<_> = phases.iter().map(|p| p.1).collect();
        lock.sort();
        sync.sort();
        let under = lock.iter().filter(|d| d.as_micros() < 2_000).count();
        eprintln!(
            "emergency {label}: {sessions_now} sessions (replayed in {replayed_in:?}); {} steps appended min {} / median {med} / max {} B; \
             in-lock min {:?} / median {:?} / max {:?} ({under} of {} under 2 ms); append+sync min {:?} / median {:?} / max {:?}",
            bytes.len(), bytes[0], bytes[bytes.len() - 1], lock[0], lock[lock.len() / 2], lock[lock.len() - 1], lock.len(),
            sync[0], sync[sync.len() / 2], sync[sync.len() - 1],
        );
    }
    // A legal emergency header: the shape the engine accepts.
    let (_, lead) = lead_line();
    for req in [suspend_req("measure-header", lead, "ops-halt", Role::Owner), freeze_req("measure-header", "ops-halt", 0)] {
        eprintln!("header: {} B encoded (limit {})", req.header.encode().expect("bytes").len(), em::MAX_TIGHTEN_HEADER);
    }
}

// ---------------------------------------------------------------- commits outside the formal entry

/// A commit outside the formal entry (a raw writer) on top of `s`, with
/// `records` and its own header.
fn raw_commit(s: &Store, tag: &str, records: &[Record]) {
    use cretula::commit::{self, Commit};
    use cretula::hashing::{StoreNodes, write_nodes};
    use cretula::storage::{Durability, ObjKind, SpaceBudget, WriteClass};
    let mut b = s.open(None);
    let mut txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 24)).expect("begin");
    let h = ci_common::hdr("raw", tag, &[], &[], None);
    let hd = t4b_common::header_record(&h);
    let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
    for r in records.iter().chain(std::iter::once(&hd)) {
        let v = txn.put_object(ObjKind::RECORD, &r.encode().expect("bytes")).expect("put");
        per.entry(r.table.clone()).or_default().insert(r.id.as_bytes().to_vec(), Some(v));
    }
    let head = txn.head();
    let db = commit::read_db(&*txn, &commit::read_commit(&*txn, &head.commit).expect("commit").db_root).expect("db");
    let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
    for (t, e) in per {
        let root = tables.get(&t).copied().unwrap_or_else(cretula::prolly::empty_root);
        let up = cretula::prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
        write_nodes(&mut *txn, &up.nodes).expect("nodes");
        tables.insert(t, up.root);
    }
    let pairs: Vec<(&str, Hash)> = tables.iter().map(|(n, x)| (n.as_str(), *x)).collect();
    let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
    let c = Commit {
        parents: vec![head.commit],
        db_root,
        level_roots: Vec::new(),
        time_ms: head.time_ms + 1000,
        session: h.id().expect("id"),
        attribution: None,
        proposal: None,
        impact: None,
        git: None,
    };
    let id = commit::write_commit(&mut *txn, &c).expect("commit");
    cretula::history::step(&mut *txn, id).expect("step");
    let published = txn.head();
    txn.commit(published, Durability::Full).expect("write");
}

/// With the head pushed past the last judged commit by a commit
/// outside the formal entry, a Git suspension that was not released stays
/// out of force across a narrow landing, and a `_suspends` row such a
/// commit wrote is never merged in: the read fails closed (a trusted
/// rebuild is needed) and nothing is written.
#[cfg(unix)]
#[test]
fn unjudged_suspends_never_come_into_force() {
    use cretula::trash;
    let (mut line, lead) = lead_line();
    let note_path = at("notes", "k", &[ci_common::note("k", 1)]).0;
    let del = ci_common::hdr("kim", "del", &[], &[("notes".to_owned(), "k".to_owned())], None);
    line.push_confirmed("D", "G", T0S + 1, &[edit(header_file(&del)), (note_path, None)], 7);
    let git_row = Suspension::Suspend { session: lead, by: "owner".into(), reason: "ops-halt".into() };
    let gid = git_row.id().expect("id").to_hex();
    let sh = ci_common::hdr("kim", "s", &[(SUSPENDS_TABLE.to_owned(), gid.clone())], &[], None);
    line.push("S", "D", T0S + 2, &[edit(header_file(&sh)), edit(replay_common::system_file(&git_row, "s"))]);
    let s = Store::replayed("unjudged", &mut line, "S");
    // A raw note: the head leaves the judged commit; a narrow undelete
    // lands and the Git candidate stays out of force.
    raw_commit(&s, "raw-note", &[ci_common::note("raw", 1)]);
    let req = t4b_common::request("notes", "k", None, T0S * 1000);
    let p = trash::preview_undelete(&open_os(&s.path()).expect("snapshot"), &req).expect("undelete preview");
    assert!(!p.gate.report.reasons.iter().any(|r| r.instance.code() == "session-suspended"));
    trash::undelete_apply_os(&s.path(), &req, &t4b_common::intent(&p), &[]).expect("undelete lands");
    let snap = open_os(&s.path()).expect("snapshot");
    let root = replay::state(&snap).expect("state").expect("replayed").gate;
    let eff = j1_step::effective_marks(&snap, &root, SUSPENDS_TABLE, &BTreeSet::new()).expect("marks");
    let raw: BTreeSet<String> = replay_common::db_of(&snap).into_keys().filter(|(t, _)| t == SUSPENDS_TABLE).map(|(_, id)| id).collect();
    assert!(eff.is_empty() && raw.contains(&gid), "{eff:?} {raw:?}");
    // A raw `_suspends` row outside the formal entry: refused, not merged.
    let s2 = {
        let (mut line, lead) = lead_line();
        line.push_confirmed("D", "G", T0S + 1, &[edit(header_file(&del)), (at("notes", "k", &[ci_common::note("k", 1)]).0, None)], 7);
        let s2 = Store::replayed("unjudged-2", &mut line, "D");
        let rogue = Suspension::Suspend { session: lead, by: "owner".into(), reason: "rogue-row".into() };
        let rec = rogue.to_record(&mut || Ok([9; 16])).expect("row");
        raw_commit(&s2, "raw-suspend", &[rec]);
        s2
    };
    let before = s2.files();
    let got = trash::preview_undelete(&open_os(&s2.path()).expect("snapshot"), &req);
    assert!(matches!(&got, Err(Error::Invalid { what }) if what.contains("suspends-unjudged")), "{:?}", got.as_ref().map(|_| ()));
    assert_eq!(s2.files(), before);
}

// ---------------------------------------------------------------- 5. entry line

/// Off Unix the Tighten entry refuses before it opens anything.
#[cfg(not(unix))]
#[test]
fn tighten_is_unix_only() {
    let (_, lead) = lead_line();
    let dir = std::env::temp_dir().join("cretula-emergency-nonunix");
    let path = StorePath { dir: &dir, name: "s", store_uuid: UUID, genesis: ci_common::genesis() };
    let req = suspend_req("t-win", lead, "ops-halt", Role::Owner);
    let got = gate::tighten_apply_os(&path, &req, &req.tighten(), &sign(&req, ci_common::OWN));
    assert!(matches!(&got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(Error::Invalid { what })))) if what.contains("unsupported-platform")), "{got:?}");
}

/// The OS entries on a real store path: a Tighten lands, a resend is
/// Unchanged, and the release lands through its own entry.
#[cfg(unix)]
#[test]
fn os_entries() {
    use cretula::guard::gate::OsOptions;
    let (mut line, lead) = lead_line();
    let s = Store::replayed("os", &mut line, "G");
    let path = s.path();
    let req = suspend_req("t-os", lead, "ops-halt", Role::Owner);
    let snap = open_os(&path).expect("snapshot");
    let pv = gate::preview_tighten(&snap, &req).expect("preview");
    drop(snap);
    let sig = ci_common::sig_over(ci_common::OWN, &pv.message);
    let got = gate::tighten_apply_os(&path, &pv.request, &pv.tighten, &sig).expect("lands");
    assert!(got.wrote_store());
    let files = s.files();
    let again = gate::tighten_apply_os(&path, &pv.request, &pv.tighten, &sig).expect("again");
    assert!(!again.wrote_store());
    assert_eq!(s.files(), files, "Unchanged writes nothing");
    let sid = pv.suspend_id.expect("id");
    // A store that needs recovery: its own refusal, nothing written.
    fs::write(s.0.join("s.rewrite-pending"), b"left by a crash").expect("pending");
    let held = s.files();
    let fz = freeze_req("t-os-f", "ops-halt", 0);
    let got = gate::tighten_apply_os(&path, &fz, &fz.tighten(), &sign(&fz, ci_common::OWN));
    assert!(matches!(&got, Err(TightenRefusal::Gate(LocalRefusal::Gate(Refusal::Error(e)))) if cretula::storage::is_needs_recovery(e)), "{got:?}");
    assert_eq!(s.files(), held);
    fs::remove_file(s.0.join("s.rewrite-pending")).expect("remove");
    let snap = open_os(&path).expect("snapshot");
    let req = lift_req("l-os", sid, Role::Owner);
    let p = gate::preview_emergency_release(&snap, &req, &[]).expect("release preview");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64;
    let claims = vec![confirm(&p.gate, "owner", ci_common::OWN, now - 5_000)];
    let p = gate::preview_emergency_release_material(&snap, &p.material, &claims).expect("again");
    drop(snap);
    gate::emergency_release_apply_os(&path, &p.material, &p.gate.intent(), &claims, &OsOptions::default()).expect("lift lands");
}
