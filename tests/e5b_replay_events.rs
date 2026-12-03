// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Adoptions and reverts that arrive late, go away, or do not fit the
//! event; append-only records and header life cycles; nonce edges; held
//! and masked purges; the publish gate; and what masking in Git history
//! does and does not keep. Events reopened together, evidence that still
//! counts, deletions that are over, masked covers in batch and stepwise
//! replay, superseding the policy refuses, one-snapshot dumps, masks that
//! survive compaction, dump paths of masked synthetic headers, and the
//! masked-header scope table.

#![cfg(feature = "store")]

mod replay_common;

use std::path::Path as FsPath;

use cretula::Hash;
use cretula::ce::Value;
use cretula::dump::{self, Layout, Partition};
use cretula::hash::sha256::sha256;
use cretula::record::{Field, Masked, Record};
use cretula::replay::{
    self, AdoptPolicy, LoadReport, MaskDecision, MaskVerdict, Options, Pending, PendingKind, StepReport,
};
use cretula::session::{self, Session};
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, Vfs};
use cretula::storage::{
    Backend, ReadStore, BackendSnap, BackendTxn, ChangeSize, Durability, LogBackend, Maintenance, Repr, RewritePlan,
    RewritePurpose, SpaceBudget, SpaceReport, StoreIdentity, StoreMeta, WriteClass, reachable,
};
use cretula::systables::{Adopt, AdoptKind, Revert, SystemRecord};
use cretula::vtx;

use replay_common::*;

type Edit = (String, Option<Vec<u8>>);

fn recognize(r: &Record) -> Option<Vec<Hash>> {
    if r.table != "purge" {
        return None;
    }
    match r.field("target") {
        Some(Value::Bytes(b)) => Some(vec![Hash(b.as_slice().try_into().ok()?)]),
        _ => None,
    }
}

struct MaskAll;

impl MaskDecision for MaskAll {
    fn decide(&self, _: &Record, _: &[Hash]) -> MaskVerdict {
        MaskVerdict::Mask
    }
}

struct DenyAll;

impl AdoptPolicy for DenyAll {
    fn allows(&self, _: &Adopt, _: &Pending) -> bool {
        false
    }

    fn allows_revert(&self, _: &Revert, _: &Pending) -> bool {
        false
    }
}

/// Refuses only adoptions that supersede another.
struct DenySuperseding;

impl AdoptPolicy for DenySuperseding {
    fn allows(&self, a: &Adopt, _: &Pending) -> bool {
        a.supersedes.is_none()
    }

    fn allows_revert(&self, _: &Revert, _: &Pending) -> bool {
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Plain,
    Hold,
    Mask,
    Deny,
    DenySup,
}

fn opts(mode: Mode) -> Options<'static> {
    let policy = |s: &str| Hash(sha256(format!("test-policy/{s}").as_bytes()));
    match mode {
        Mode::Plain => Options::new(1),
        Mode::Hold => Options {
            purge: Some(&recognize),
            policy: policy("hold"),
            ..Options::new(1)
        },
        Mode::Mask => Options {
            purge: Some(&recognize),
            decide: &MaskAll,
            policy: policy("mask"),
            ..Options::new(1)
        },
        Mode::Deny => Options {
            adopt: &DenyAll,
            policy: policy("deny"),
            ..Options::new(1)
        },
        Mode::DenySup => Options {
            adopt: &DenySuperseding,
            policy: policy("deny-superseding"),
            ..Options::new(1)
        },
    }
}

/// A history built and replayed one commit at a time.
struct H {
    src: Fake,
    b: MemBackend,
    head: Option<Vec<u8>>,
    secs: i64,
    mode: Mode,
    tips: Vec<Vec<u8>>,
}

impl H {
    fn new(mode: Mode) -> H {
        H {
            src: Fake::new(20),
            b: MemBackend::new(replay::engine_config([5; 16], Hash::ZERO)).expect("backend"),
            head: None,
            secs: T0,
            mode,
            tips: Vec::new(),
        }
    }

    fn commit(&mut self, e: &[Edit]) -> Vec<u8> {
        self.secs += 10;
        let c = self.src.child(self.head.as_deref(), self.secs, &edits(e));
        self.head = Some(c.clone());
        self.tips.push(c.clone());
        c
    }

    fn load(&mut self) -> LoadReport {
        let tip = self.head.clone().expect("head");
        replay::load_git(&mut self.b, &mut self.src, &hex(&tip), &opts(self.mode)).expect("load")
    }

    fn go(&mut self, e: &[Edit]) -> StepReport {
        self.commit(e);
        self.load().steps.pop().expect("one step")
    }

    fn session(&self) -> Hash {
        head_commit(&self.b).session
    }

    fn open(&self, kind: PendingKind) -> Vec<Pending> {
        let s = self.b.snapshot().expect("s");
        replay::open_pending(&*s).expect("open").into_iter().filter(|p| p.kind == kind).collect()
    }

    fn closed_ids(&self) -> Vec<Hash> {
        let s = self.b.snapshot().expect("s");
        replay::closed_pending(&*s).expect("closed").into_iter().map(|(p, _)| p.id()).collect()
    }

    fn version(&self, table: &str, id: &str) -> Option<Hash> {
        db_of(&*self.b.snapshot().expect("s")).get(&(table.to_owned(), id.to_owned())).copied()
    }
}

fn sid(s: &Session) -> Hash {
    s.id().expect("id")
}

fn x(v: &str) -> Edit {
    edit(at("note", "a", &[rec("note", "x", &[("text", v)])]))
}

fn adopt(from: Hash, kind: AdoptKind, id: &str, field: Option<&str>, to: Hash, by: Hash, sup: Option<Hash>) -> Adopt {
    Adopt {
        from,
        kind,
        table: "note".into(),
        id: id.into(),
        field: field.map(str::to_owned),
        to,
        by,
        reason: (kind == AdoptKind::Delete).then(|| "gone".to_owned()),
        supersedes: sup,
    }
}

fn hf(s: &Session) -> Edit {
    edit(header_file(s))
}

fn sf<T: SystemRecord>(v: &T, tag: &str) -> Edit {
    edit(system_file(v, tag))
}

fn aid(a: &Adopt) -> Hash {
    a.id().expect("id")
}

// ---------------------------------------------------------------- covers that arrive late or go away

#[test]
fn a_late_competing_adoption_reopens_and_superseding_it_closes_again() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let u = h.session();
    let ev = h.open(PendingKind::Unattributed)[0].id();
    let (a, b, c) = (header("a", &[], &[]), header("b", &[], &[]), header("c", &[], &[]));
    let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
    let st = h.go(&[hf(&a), sf(&to_a, "1")]);
    assert_eq!(st.closed, vec![ev], "the only adoption closes it");
    let to_b = adopt(u, AdoptKind::Write, "x", None, sid(&b), sid(&b), None);
    let st = h.go(&[hf(&b), sf(&to_b, "2")]);
    assert_eq!(st.reopened.len(), 1, "a competing adoption takes the cover away");
    let (old, ev2) = st.reopened[0];
    assert_eq!(old, ev);
    assert_ne!(ev2, ev, "it opens again under a new id");
    assert_eq!(h.open(PendingKind::Unattributed).iter().map(Pending::id).collect::<Vec<_>>(), vec![ev2]);
    assert!(h.closed_ids().contains(&ev), "the old closing stays on record");
    let fix = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&c), Some(aid(&to_b)));
    let st = h.go(&[hf(&c), sf(&fix, "3")]);
    assert_eq!(st.closed, vec![ev2], "superseding the wrong one closes it again");
    assert!(h.open(PendingKind::Unattributed).is_empty());
}

#[test]
fn a_late_competing_delete_adoption_reopens_the_deletion_while_the_key_is_absent() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    h.go(&[("db/note/a.vtx".to_owned(), None)]);
    let u = h.session();
    let ud = h.open(PendingKind::UndeclaredDelete)[0].id();
    let (a, b) = (header("a", &[], &[]), header("b", &[], &[]));
    let to_a = adopt(u, AdoptKind::Delete, "x", None, sid(&a), sid(&a), None);
    let st = h.go(&[hf(&a), sf(&to_a, "1")]);
    assert!(st.closed.contains(&ud));
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty() && h.open(PendingKind::Unattributed).len() == 1);
    let to_b = adopt(u, AdoptKind::Delete, "x", None, sid(&b), sid(&b), None);
    let st = h.go(&[hf(&b), sf(&to_b, "2")]);
    assert_eq!(st.reopened.len(), 2, "the deletion and its Unattributed both reopen");
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1);
    let st = h.go(&[x("1")]);
    assert!(st.reopened.is_empty());
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty(), "the key back closes it for good");
}

#[test]
fn removing_the_revert_reopens_unattributed() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let u = h.session();
    let r = header("r", &[], &[]);
    let rv = Revert {
        session: u,
        by_session: sid(&r),
        reason: "undo".into(),
    };
    let (rp, rb) = system_file(&rv, "rv");
    let st = h.go(&[hf(&r), (rp.clone(), Some(rb))]);
    assert_eq!(st.closed.len(), 1);
    let d = header("d", &[], &[("_reverts", &rv.id().expect("id").to_hex())]);
    let st = h.go(&[hf(&d), (rp, None)]);
    assert_eq!(st.reopened.len(), 1, "the revert is gone, so is the cover");
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty(), "the declared deletion of the revert is fine");
}

// ---------------------------------------------------------------- the cover must fit the event

#[test]
fn an_ambiguous_deletion_needs_a_delete_adoption_to_a_declarer() {
    let mut h = H::new(Mode::Plain);
    let s0 = header("s0", &[("note", "x")], &[]);
    h.go(&[hf(&s0), x("1")]);
    let (da, db) = (header("da", &[], &[("note", "x")]), header("db", &[], &[("note", "x")]));
    h.go(&[hf(&da), hf(&db), ("db/note/a.vtx".to_owned(), None)]);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty(), "a declared deletion");
    let amb = h.open(PendingKind::AmbiguousAttribution);
    assert_eq!(amb.len(), 1);
    assert_eq!(amb[0].detail[1], vec![1], "the event keeps its operation");
    let (lo, hi) = if sid(&da) < sid(&db) { (sid(&da), sid(&db)) } else { (sid(&db), sid(&da)) };
    let w = header("w", &[], &[]);
    let wrong = adopt(lo, AdoptKind::Write, "x", None, hi, sid(&w), None);
    h.go(&[hf(&w), sf(&wrong, "w")]);
    assert_eq!(h.open(PendingKind::AmbiguousAttribution).len(), 1, "a write adoption does not settle a deletion");
    let w2 = header("w2", &[], &[]);
    let other_id = adopt(lo, AdoptKind::Delete, "y", None, hi, sid(&w2), None);
    h.go(&[hf(&w2), sf(&other_id, "o")]);
    assert_eq!(h.open(PendingKind::AmbiguousAttribution).len(), 1, "another record does not settle it");
    let w3 = header("w3", &[], &[]);
    let right = adopt(lo, AdoptKind::Delete, "x", None, hi, sid(&w3), None);
    h.go(&[hf(&w3), sf(&right, "r")]);
    assert!(h.open(PendingKind::AmbiguousAttribution).is_empty());
}

#[test]
fn two_ambiguous_writes_of_one_record_are_two_events() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let (a, b) = (header("a", &[("note", "x")], &[]), header("b", &[("note", "x")], &[]));
    h.go(&[hf(&a), hf(&b), x("2")]);
    let (c, d) = (header("c", &[("note", "x")], &[]), header("d", &[("note", "x")], &[]));
    h.go(&[hf(&c), hf(&d), x("3")]);
    let both = h.open(PendingKind::AmbiguousAttribution);
    assert_eq!(both.len(), 2, "the second event does not overwrite the first");
    let (lo, hi) = if sid(&c) < sid(&d) { (sid(&c), sid(&d)) } else { (sid(&d), sid(&c)) };
    let e = header("e", &[], &[]);
    let fix = adopt(lo, AdoptKind::Write, "x", None, hi, sid(&e), None);
    h.go(&[hf(&e), sf(&fix, "e")]);
    let left = h.open(PendingKind::AmbiguousAttribution);
    assert_eq!(left.len(), 1, "settling C/D leaves A/B open");
    let ab_lo = if sid(&a) < sid(&b) { sid(&a) } else { sid(&b) };
    assert_eq!(left[0].detail[0], ab_lo.0.to_vec());
}

#[test]
fn unattributed_needs_a_whole_record_adoption() {
    let mut h = H::new(Mode::Plain);
    h.go(&[edit(at("note", "a", &[rec("note", "x", &[("a", "1"), ("b", "2")])]))]);
    let u = h.session();
    let f = header("f", &[], &[]);
    let one_field = adopt(u, AdoptKind::Write, "x", Some("a"), sid(&f), sid(&f), None);
    h.go(&[hf(&f), sf(&one_field, "f")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "one field of two does not settle it");
    let g = header("g", &[], &[]);
    let whole = adopt(u, AdoptKind::Write, "x", None, sid(&g), sid(&g), None);
    h.go(&[hf(&g), sf(&whole, "g")]);
    assert!(h.open(PendingKind::Unattributed).is_empty());
}

// ---------------------------------------------------------------- structure and authority

#[test]
fn adopting_in_the_same_commit_does_not_count() {
    let mut h = H::new(Mode::Plain);
    let s = header("s", &[], &[]);
    let t = (T0 + 10) * 1000;
    let u = sid(&Session::unattributed(vec![("note".into(), "x".into())], Vec::new(), t).expect("u"));
    let a = adopt(u, AdoptKind::Write, "x", None, sid(&s), sid(&s), None);
    h.go(&[x("1"), hf(&s), sf(&a, "a")]);
    let un = h.open(PendingKind::Unattributed);
    assert_eq!(un.len(), 1, "a header cannot adopt the change it came with");
    assert_eq!(un[0].detail[0], u.0.to_vec(), "the test predicted the synthetic session");
    assert_eq!(h.session(), sid(&s));
    h.go(&[]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "nor later");
}

#[test]
fn adoptions_to_the_synthetic_session_or_from_nowhere_do_not_count() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let u = h.session();
    let s = header("s", &[], &[]);
    let to_u = adopt(u, AdoptKind::Write, "x", None, u, sid(&s), None);
    h.go(&[hf(&s), sf(&to_u, "u")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "to = from = U leaves it unattributed");
    let (a, b) = (header("a", &[], &[]), header("b", &[], &[]));
    let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
    let to_b = adopt(u, AdoptKind::Write, "x", None, sid(&b), sid(&b), None);
    h.go(&[hf(&a), hf(&b), sf(&to_a, "a"), sf(&to_b, "b")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "competing adoptions");
    let z = header("z", &[], &[]);
    let nowhere = adopt(Hash([9; 32]), AdoptKind::Write, "x", None, sid(&z), sid(&z), Some(aid(&to_b)));
    let elsewhere = adopt(u, AdoptKind::Write, "other", None, sid(&z), sid(&z), Some(aid(&to_b)));
    h.go(&[hf(&z), sf(&nowhere, "n"), sf(&elsewhere, "e")]);
    assert_eq!(
        h.open(PendingKind::Unattributed).len(),
        1,
        "a supersedes from a missing session or another target removes nothing"
    );
    let missing = header("missing", &[], &[]);
    let q = header("q", &[], &[]);
    let to_missing = adopt(u, AdoptKind::Write, "x", None, sid(&missing), sid(&q), Some(aid(&to_b)));
    h.go(&[hf(&q), sf(&to_missing, "m")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "a `to` header that is not there does not count");
}

#[test]
fn the_adoption_policy_can_refuse() {
    let mut h = H::new(Mode::Deny);
    h.go(&[x("1")]);
    let u = h.session();
    let a = header("a", &[], &[]);
    let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
    h.go(&[hf(&a), sf(&to_a, "a")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "without authority the event stays open");
    let s = h.b.snapshot().expect("s");
    assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { .. })));
}

fn replay_ids(rep: &LoadReport) -> Vec<Hash> {
    rep.steps.iter().map(|s| s.replay_id).collect()
}

#[test]
fn a_late_header_gives_the_same_steps_in_every_replay_mode() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let u = h.session();
    let (b, t) = (header("b", &[], &[]), header("t", &[], &[]));
    let to_t = adopt(u, AdoptKind::Write, "x", None, sid(&t), sid(&b), None);
    h.go(&[hf(&b), sf(&to_t, "t")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "no `to` header yet");
    let st = h.go(&[hf(&t)]);
    assert_eq!(st.closed.len(), 1, "it counts once its `to` header is there");

    let mut step_ids = Vec::new();
    let mut fresh = MemBackend::new(replay::engine_config([6; 16], Hash::ZERO)).expect("b");
    for tip in &h.tips.clone() {
        step_ids.extend(replay_ids(&replay::load_git(&mut fresh, &mut h.src, &hex(tip), &Options::new(1)).expect("step")));
    }
    let mut full = MemBackend::new(replay::engine_config([6; 16], Hash::ZERO)).expect("b");
    let tip = h.tips.last().cloned().expect("tip");
    let full_ids = replay_ids(&replay::load_git(&mut full, &mut h.src, &hex(&tip), &Options::new(1)).expect("full"));
    assert_eq!(step_ids, full_ids, "stepwise equals full");
    let vfs = MemVfs::new();
    let dir = FsPath::new("/ev");
    let cfg = replay::engine_config([6; 16], Hash::ZERO);
    let mut lb = LogBackend::create(vfs.clone(), dir, "e", cfg.clone()).expect("create");
    let mut log_ids = Vec::new();
    for tip in &h.tips.clone() {
        log_ids.extend(replay_ids(&replay::load_git(&mut lb, &mut h.src, &hex(tip), &Options::new(1)).expect("log")));
        drop(lb);
        vfs.remove(&dir.join("e.vidx")).expect("remove vidx");
        lb = LogBackend::open(vfs.clone(), dir, "e", cfg.clone()).expect("reopen");
    }
    assert_eq!(log_ids, full_ids, "after .vidx loss equals full");
}

// ---------------------------------------------------------------- returns, append-only records, headers

#[test]
fn putting_a_record_back_closes_only_the_deletion() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    h.go(&[("db/note/a.vtx".to_owned(), None)]);
    let u2 = h.session();
    let ud1 = h.open(PendingKind::UndeclaredDelete)[0].id();
    h.go(&[x("1")]);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
    assert!(
        h.open(PendingKind::Unattributed).iter().any(|p| p.detail[0] == u2.0.to_vec()),
        "the deletion's Unattributed stays"
    );
    h.go(&[("db/note/a.vtx".to_owned(), None)]);
    let ud2 = h.open(PendingKind::UndeclaredDelete)[0].id();
    assert_ne!(ud1, ud2, "a second deletion is a new event");
}

fn masked_other(path_file: &(String, Vec<u8>)) -> (String, Vec<u8>) {
    let d = vtx::parse_bytes(&path_file.1).expect("parse");
    let id = d.records[0].id().to_owned();
    let m = Masked {
        table: d.table.clone(),
        id: id.clone(),
        fields: vec![("actor".to_owned(), Hash([7; 32]))],
    };
    let text = vtx::write(&vtx::Dump {
        table: d.table,
        scope: d.scope,
        records: vec![vtx::Record::Masked {
            id,
            record_hash: m.hash().to_hex(),
            leaves: m.fields.iter().map(|(n, h)| vtx::Leaf { name: n.clone(), hash: h.to_hex() }).collect(),
        }],
    })
    .expect("write");
    (path_file.0.clone(), text.into_bytes())
}

#[test]
fn append_only_records_come_back_only_with_their_original_version() {
    let mut h = H::new(Mode::Plain);
    let s = header("s", &[("note", "x")], &[]);
    let file = header_file(&s);
    h.go(&[edit(file.clone()), x("1")]);
    let key = s.id().expect("id").to_hex();
    let other = masked_other(&file);
    h.go(&[edit(other.clone())]);
    let ud = h.open(PendingKind::UndeclaredDelete);
    assert_eq!(ud.len(), 1, "another version of an append-only record");
    assert_eq!(ud[0].part(1), key);
    h.go(&[edit(file.clone())]);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty(), "the original version closes it");
    h.go(&[(file.0.clone(), None)]);
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1);
    h.go(&[edit(other)]);
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1, "another version does not put it back");
    h.go(&[edit(file)]);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
}

#[test]
fn a_header_put_back_declares_nothing() {
    let mut h = H::new(Mode::Plain);
    let s = header("s", &[("note", "x")], &[]);
    let file = header_file(&s);
    h.go(&[edit(file.clone()), x("1")]);
    let d = header("d", &[], &[("_sessions", &sid(&s).to_hex())]);
    h.go(&[hf(&d), (file.0.clone(), None)]);
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1, "append-only deletions are always open");
    h.go(&[edit(file), x("2")]);
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty(), "the original header is back");
    assert_ne!(h.session(), sid(&s), "the returning header is not this commit's declaration");
    let un = h.open(PendingKind::Unattributed);
    assert_eq!(un.len(), 1, "the change to x is unattributed");
}

fn syn_file(b: &dyn Backend, id: &Hash) -> (String, Vec<u8>) {
    let s = b.snapshot().expect("s");
    let h = session::read_header(&*s, &s.head().commit, id).expect("read").expect("header");
    let rec = h.unattributed_record().expect("record");
    let scope = cretula::systables::month_scope(h.started_ms);
    (format!("db/_sessions/{scope}/{}.vtx", &rec.id[..12]), file("_sessions", &scope, &[rec]))
}

fn claim(target: &Hash) -> Edit {
    let r = Record {
        table: "purge".into(),
        id: format!("p{}", &target.to_hex()[..8]),
        fields: vec![Field {
            name: "target".into(),
            nonce: [5; 16],
            value: Value::Bytes(target.0.to_vec()),
        }],
    };
    let scope = r.id.clone();
    (format!("db/purge/{scope}.vtx"), Some(file("purge", &scope, &[r])))
}

#[test]
fn a_masked_synthetic_header_stays_when_its_last_file_goes() {
    let mut h = H::new(Mode::Mask);
    h.go(&[x("1")]);
    let u = h.session();
    let sf_u = syn_file(&h.b, &u);
    h.go(&[edit(sf_u.clone())]);
    let v = h.version("_sessions", &u.to_hex()).expect("header");
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.masked, vec![v]);
    h.go(&[(sf_u.0.clone(), None)]);
    assert_eq!(h.version("_sessions", &u.to_hex()), Some(v), "replay made it; losing its file deletes nothing");
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
    let forged = masked_other(&sf_u);
    h.go(&[edit(forged)]);
    let unp = h.open(PendingKind::Unparseable);
    assert_eq!(unp.len(), 1);
    assert_eq!(unp[0].detail[1], b"forged-header".to_vec(), "another version of a replay-made header is forged");
    assert_eq!(h.version("_sessions", &u.to_hex()), Some(v));
}

// ---------------------------------------------------------------- nonces and candidates

#[test]
fn moving_a_record_while_changing_it_is_reported_undecidable() {
    let mut h = H::new(Mode::Plain);
    h.go(&[edit(at("t", "a", &[rec_n("t", "r", &[("y", 2, 9)])]))]);
    let st = h.go(&[("db/t/a.vtx".to_owned(), None), edit(at("t", "b", &[rec_n("t", "r", &[("y", 5, 9)])]))]);
    assert_eq!(st.undecidable, vec![("t".to_owned(), "r".to_owned(), "winning path changed".to_owned())]);
    assert!(h.open(PendingKind::NonceMismatch).is_empty());
}

#[test]
fn removing_a_field_does_not_repair_a_reused_nonce() {
    let mut h = H::new(Mode::Plain);
    let t = |f: &[(&str, i64, u8)]| edit(at("t", "_", &[rec_n("t", "r", f)]));
    h.go(&[t(&[("y", 2, 9), ("z", 1, 1)])]);
    h.go(&[t(&[("y", 5, 9), ("z", 1, 1)])]);
    assert_eq!(h.open(PendingKind::NonceMismatch).len(), 1);
    h.go(&[t(&[("z", 1, 1)])]);
    assert_eq!(h.open(PendingKind::NonceMismatch).len(), 1, "removing the field closes nothing");
    h.go(&[t(&[("y", 5, 9), ("z", 1, 1)])]);
    assert_eq!(h.open(PendingKind::NonceMismatch).len(), 1, "adding it back with the reused nonce keeps it");
    h.go(&[t(&[("y", 6, 10), ("z", 1, 1)])]);
    assert!(h.open(PendingKind::NonceMismatch).is_empty(), "a normal write closes it");
}

#[test]
fn two_equal_candidates_vanishing_together() {
    let mut h = H::new(Mode::Plain);
    let a = edit(at("note", "a", &[rec("note", "x", &[("text", "same")])]));
    let b = edit(at("note", "b", &[rec("note", "x", &[("text", "same")])]));
    h.go(&[a.clone(), b.clone()]);
    let dup = h.open(PendingKind::DuplicateId)[0].id();
    let st = h.go(&[("db/note/a.vtx".to_owned(), None), ("db/note/b.vtx".to_owned(), None)]);
    assert!(st.closed.contains(&dup));
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1);
    h.go(&[a, b]);
    let again = h.open(PendingKind::DuplicateId);
    assert_eq!(again.len(), 1);
    assert_ne!(again[0].id(), dup, "a new duplicate is a new event");
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
}

// ---------------------------------------------------------------- purges

#[test]
fn a_held_purge_dumps_masked() {
    let mut h = H::new(Mode::Hold);
    let s = header("s", &[("note", "x"), ("purge", "p")], &[]);
    let secret = rec("note", "x", &[("text", "secret")]);
    let v = secret.hash().expect("h");
    h.go(&[hf(&s), edit(at("note", "a", std::slice::from_ref(&secret)))]);
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.held.len(), 1);
    assert_eq!(h.b.snapshot().expect("s").object(&v).expect("o").expect("stored").repr, Repr::Full, "local reads stay");
    let dir = std::env::temp_dir().join(format!("e5b-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let layout = Layout::new().with_default(Partition::Single);
    replay::dump_store(&mut h.b, &dir, &layout).expect("dump");
    let bytes = std::fs::read(dir.join("db/note.vtx")).expect("file");
    let parsed = dump::classify("db/note.vtx", &bytes).expect("usable");
    assert!(matches!(parsed.dump.records[0], vtx::Record::Masked { .. }), "the held version is dumped masked");
    assert!(!String::from_utf8_lossy(&bytes).contains("secret"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_policy_refuses_to_continue_and_a_rebuild_agrees() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let v = h.version("note", "x").expect("x");
    h.commit(&[claim(&v)]);
    let tip = h.head.clone().expect("tip");
    let err = replay::load_git(&mut h.b, &mut h.src, &hex(&tip), &opts(Mode::Hold));
    assert!(matches!(err, Err(cretula::Error::Invalid { .. })), "a store replayed under another policy");
    let mut fresh = MemBackend::new(replay::engine_config([2; 16], Hash::ZERO)).expect("b");
    replay::load_git(&mut fresh, &mut h.src, &hex(&tip), &opts(Mode::Hold)).expect("rebuild");
    let s = fresh.snapshot().expect("s");
    assert_eq!(replay::open_pending(&*s).expect("o").iter().filter(|p| p.kind == PendingKind::PurgeHeld).count(), 1);
}

#[test]
fn a_mask_waits_for_the_version_to_arrive() {
    let mut h = H::new(Mode::Mask);
    let later = rec("note", "x", &[("text", "later")]);
    let v = later.hash().expect("h");
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.not_stored, vec![v]);
    assert_eq!(h.open(PendingKind::PurgeHeld).len(), 1, "a mask that cannot happen yet keeps blocking");
    let st = h.go(&[edit(at("note", "a", &[later]))]);
    assert_eq!(st.masked, vec![v], "the version is masked in the commit that brings it");
    assert!(h.open(PendingKind::PurgeHeld).is_empty());
    assert_eq!(h.b.snapshot().expect("s").object(&v).expect("o").expect("stored").repr, Repr::Masked);
}

// ---------------------------------------------------------------- the publish gate

type Case = (PendingKind, Mode, Box<dyn Fn(&mut H)>);

fn sole(mode: Mode, build: &dyn Fn(&mut H)) -> H {
    let mut h = H::new(mode);
    build(&mut h);
    h
}

#[test]
fn every_blocking_kind_alone_blocks_with_count_one() {
    let t = |f: &[(&str, i64, u8)]| edit(at("t", "_", &[rec_n("t", "r", f)]));
    let cases: Vec<Case> = vec![
        (PendingKind::Unparseable, Mode::Plain, Box::new(|h: &mut H| {
            h.go(&[("db/note/a.vtx".to_owned(), Some(b"bad\n".to_vec()))]);
        })),
        (PendingKind::DuplicateId, Mode::Plain, Box::new(|h: &mut H| {
            let s = header("s", &[("note", "x")], &[]);
            let a = edit(at("note", "a", &[rec("note", "x", &[("text", "1")])]));
            let b = edit(at("note", "b", &[rec("note", "x", &[("text", "1")])]));
            h.go(&[hf(&s), a, b]);
        })),
        (PendingKind::Unattributed, Mode::Plain, Box::new(|h: &mut H| {
            h.go(&[x("1")]);
        })),
        (PendingKind::UndeclaredDelete, Mode::Plain, Box::new(|h: &mut H| {
            let s = header("s", &[], &[]);
            let f = header_file(&s);
            h.go(&[edit(f.clone())]);
            let d = header("d", &[], &[("_sessions", &sid(&s).to_hex())]);
            h.go(&[hf(&d), (f.0, None)]);
        })),
        (PendingKind::AmbiguousAttribution, Mode::Plain, Box::new(|h: &mut H| {
            let (a, b) = (header("a", &[("note", "x")], &[]), header("b", &[("note", "x")], &[]));
            h.go(&[hf(&a), hf(&b), x("1")]);
        })),
        (PendingKind::NonceMismatch, Mode::Plain, Box::new(move |h: &mut H| {
            let s = header("s", &[("t", "r")], &[]);
            h.go(&[hf(&s), t(&[("y", 2, 2)])]);
            let s2 = header("s2", &[("t", "r")], &[]);
            h.go(&[hf(&s2), t(&[("y", 2, 3)])]);
        })),
        (PendingKind::PurgeHeld, Mode::Hold, Box::new(|h: &mut H| {
            let target = Hash([3; 32]);
            let (p, b) = claim(&target);
            let id = p.trim_start_matches("db/purge/").trim_end_matches(".vtx").to_owned();
            let s = header("s", &[("purge", &id)], &[]);
            h.go(&[hf(&s), (p, b)]);
        })),
    ];
    for (kind, mode, build) in cases {
        let mut h = sole(mode, &*build);
        let rep = h.load();
        let s = h.b.snapshot().expect("s");
        let open = replay::open_pending(&*s).expect("open");
        assert_eq!(open.iter().map(|p| p.kind).collect::<Vec<_>>(), vec![kind], "{kind:?} alone");
        assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { count: 1 })), "{kind:?}");
        drop(s);
        assert_eq!(rep.exit_code(), 6, "{kind:?}");
        h.secs += 40 * 86_400;
        let rep = h.go_report(&[]);
        let s = h.b.snapshot().expect("s");
        assert_eq!(open_kind(&*s, "TimeClamped").len(), 1, "{kind:?} with a clamp");
        assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { count: 1 })), "{kind:?}");
        assert_eq!(rep.exit_code(), 6);
    }
}

impl H {
    fn go_report(&mut self, e: &[Edit]) -> LoadReport {
        self.commit(e);
        self.load()
    }
}

#[test]
fn the_gate_needs_the_replayed_head() {
    let b = MemBackend::new(replay::engine_config([1; 16], Hash::ZERO)).expect("b");
    assert!(matches!(replay::check_publish(&*b.snapshot().expect("s")), Err(cretula::Error::Invalid { .. })));
    let mut h = H::new(Mode::Plain);
    let s = header("s", &[("note", "x")], &[]);
    h.go(&[hf(&s), x("1")]);
    replay::check_publish(&*h.b.snapshot().expect("s")).expect("clean");
    let mut txn = h.b.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
    let mut i = 0u8;
    let (_, head) = session::open_session(&mut *txn, &header("local", &[], &[]), (T0 + 1_000_000) * 1000, &mut || {
        i += 1;
        Ok([i; 16])
    })
    .expect("open");
    txn.commit(head, Durability::Full).expect("commit");
    assert!(
        matches!(replay::check_publish(&*h.b.snapshot().expect("s")), Err(cretula::Error::Invalid { .. })),
        "a local draft head has no pending set"
    );
}

// ---------------------------------------------------------------- masking in Git history ( scope)

fn masked_file(table: &str, scope: &str, r: &Record) -> Vec<u8> {
    let m = r.mask().expect("mask");
    vtx::write(&vtx::Dump {
        table: table.into(),
        scope: scope.into(),
        records: vec![vtx::Record::Masked {
            id: r.id.clone(),
            record_hash: m.hash().to_hex(),
            leaves: m.fields.iter().map(|(n, h)| vtx::Leaf { name: n.clone(), hash: h.to_hex() }).collect(),
        }],
    })
    .expect("write")
    .into_bytes()
}

type Row = (Hash, Vec<(u8, Vec<Vec<u8>>, i64)>);

fn rows(first: Vec<Edit>) -> Vec<Row> {
    let mut h = H::new(Mode::Plain);
    let mut out = Vec::new();
    for e in [first, vec![edit(at("note", "b", &[rec("note", "y", &[("text", "y")])]))]] {
        h.go(&e);
        let s = h.b.snapshot().expect("s");
        let mut open: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().map(|p| (p.kind.code(), p.object, p.first_ms)).collect();
        open.sort();
        out.push((s.head().db_root, open));
    }
    out
}

#[test]
fn masking_data_in_git_keeps_roots_but_masking_a_declaring_header_cannot() {
    let s = header("s", &[("note", "x")], &[]);
    let xr = rec("note", "x", &[("text", "kept")]);
    let plain = rows(vec![hf(&s), edit(at("note", "a", std::slice::from_ref(&xr)))]);
    let data_masked = rows(vec![hf(&s), ("db/note/a.vtx".to_owned(), Some(masked_file("note", "a", &xr)))]);
    assert_eq!(plain, data_masked, "a masked data record gives the same roots and pending entries");
    let (hp, hb) = header_file(&s);
    let d = vtx::parse_bytes(&hb).expect("parse");
    let full = d.records[0].to_record("_sessions").expect("full");
    let header_masked = rows(vec![
        (hp, Some(masked_file("_sessions", &d.scope, &full))),
        edit(at("note", "a", std::slice::from_ref(&xr))),
    ]);
    assert_ne!(plain[0].0, header_masked[0].0, "a masked header cannot prove what it declared");
    assert!(header_masked[0].1.iter().any(|(k, _, _)| *k == PendingKind::Unattributed.code()));
}

/// Every step's data root and open entries (kind code, pending id).
type Trace = Vec<(Hash, Vec<(u8, Hash)>)>;

fn trace(steps: &[Vec<Edit>]) -> Trace {
    let mut h = H::new(Mode::Plain);
    let mut out = Vec::new();
    for e in steps {
        h.go(e);
        let s = h.b.snapshot().expect("s");
        let mut open: Vec<_> = replay::open_pending(&*s).expect("o").into_iter().map(|p| (p.kind.code(), p.id())).collect();
        open.sort();
        out.push((s.head().db_root, open));
    }
    out
}

/// The one-record file `pf` of `table` with its record masked.
fn masked_of(table: &str, pf: &(String, Vec<u8>)) -> Edit {
    let d = vtx::parse_bytes(&pf.1).expect("parse");
    let full = d.records[0].to_record(table).expect("full");
    (pf.0.clone(), Some(masked_file(table, &d.scope, &full)))
}

fn has(t: &Trace, step: usize, kind: PendingKind) -> bool {
    t[step].1.iter().any(|(k, _)| *k == kind.code())
}

/// The synthetic session of a first commit `x("1")` in [`H`].
fn first_synthetic() -> Hash {
    sid(&Session::unattributed(vec![("note".into(), "x".into())], Vec::new(), (T0 + 10) * 1000).expect("u"))
}

/// An ordinary
/// header with nothing declared, an adoption owned through `by`, one side
/// of two competing adoptions, a revert owned through `by_session`, and
/// the earlier side of a reused nonce.
#[test]
fn masked_header_scope_rows() {
    // An ordinary header with empty `touched` and `deletes`: root and
    // pending both change (the header's own key goes to a synthetic one).
    let e = header("e", &[], &[]);
    let plain = trace(&[vec![hf(&e)]]);
    let masked = trace(&[vec![masked_of("_sessions", &header_file(&e))]]);
    assert_ne!(plain[0].0, masked[0].0, "an empty masked header breaks the root");
    assert!(!has(&plain, 0, PendingKind::Unattributed) && has(&masked, 0, PendingKind::Unattributed));

    // An adoption owned through `by`: root and pending change.
    let u = first_synthetic();
    let a = header("a", &[], &[]);
    let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
    let plain = trace(&[vec![x("1")], vec![hf(&a), sf(&to_a, "a")]]);
    let masked = trace(&[vec![x("1")], vec![hf(&a), masked_of("_adopts", &system_file(&to_a, "a"))]]);
    assert_eq!(plain[0], masked[0]);
    assert_ne!(plain[1].0, masked[1].0, "an adoption owned through `by` breaks the root when masked");
    assert!(!has(&plain, 1, PendingKind::Unattributed), "the adoption settles U");
    assert!(has(&masked, 1, PendingKind::Unattributed), "masked, it settles nothing");

    // One side of two competing adoptions, both declared by `w`: the roots
    // stay, the entry closes (this direction lets a release through).
    let b = header("b", &[], &[]);
    let to_b = adopt(u, AdoptKind::Write, "x", None, sid(&b), sid(&b), None);
    let (ka, kb) = (aid(&to_a).to_hex(), aid(&to_b).to_hex());
    let w = header("w", &[("_adopts", &ka), ("_adopts", &kb)], &[]);
    let plain = trace(&[vec![x("1")], vec![hf(&a), hf(&b)], vec![hf(&w), sf(&to_a, "a"), sf(&to_b, "b")]]);
    let masked = trace(&[
        vec![x("1")],
        vec![hf(&a), hf(&b)],
        vec![hf(&w), sf(&to_a, "a"), masked_of("_adopts", &system_file(&to_b, "b"))],
    ]);
    for (i, (p, m)) in plain.iter().zip(&masked).enumerate() {
        assert_eq!(p.0, m.0, "step {i}: same roots");
    }
    assert!(has(&plain, 2, PendingKind::Unattributed), "competing adoptions keep U open");
    assert!(!has(&masked, 2, PendingKind::Unattributed), "masking one side closes it");

    // A revert owned through `by_session`: root and pending change.
    let r = header("r", &[], &[]);
    let rv = Revert {
        session: u,
        by_session: sid(&r),
        reason: "undo".into(),
    };
    let plain = trace(&[vec![x("1")], vec![hf(&r), sf(&rv, "rv")]]);
    let masked = trace(&[vec![x("1")], vec![hf(&r), masked_of("_reverts", &system_file(&rv, "rv"))]]);
    assert_ne!(plain[1].0, masked[1].0, "a revert owned through `by_session` breaks the root when masked");
    assert!(!has(&plain, 1, PendingKind::Unattributed) && has(&masked, 1, PendingKind::Unattributed));

    // The earlier side of a reused nonce: same roots, the entry never opens.
    let t = |f: &[(&str, i64, u8)]| at("t", "_", &[rec_n("t", "r", f)]);
    let (s1, s2) = (header("s1", &[("t", "r")], &[]), header("s2", &[("t", "r")], &[]));
    let first = t(&[("y", 2, 9)]);
    let plain = trace(&[vec![hf(&s1), edit(first.clone())], vec![hf(&s2), edit(t(&[("y", 5, 9)]))]]);
    let masked = trace(&[vec![hf(&s1), masked_of("t", &first)], vec![hf(&s2), edit(t(&[("y", 5, 9)]))]]);
    assert_eq!(plain[0].0, masked[0].0);
    assert_eq!(plain[1].0, masked[1].0, "nonces do not reach the root");
    assert!(has(&plain, 1, PendingKind::NonceMismatch) && !has(&masked, 1, PendingKind::NonceMismatch));
}

// ---------------------------------------------------------------- reopened events

/// Entries opened again (the original event is older than the entry).
fn reopened_of(h: &H, kind: PendingKind) -> Vec<Pending> {
    h.open(kind).into_iter().filter(|p| p.origin_ms != p.first_ms).collect()
}

#[test]
fn events_reopened_in_one_commit_stay_apart() {
    let mut h = H::new(Mode::Mask);
    h.go(&[x("1")]);
    let u1 = h.session();
    h.go(&[edit(at("note", "b", &[rec("note", "y", &[("text", "1")])]))]);
    let u2 = h.session();
    let s = header("s", &[], &[]);
    let a1 = adopt(u1, AdoptKind::Write, "x", None, sid(&s), sid(&s), None);
    let a2 = adopt(u2, AdoptKind::Write, "y", None, sid(&s), sid(&s), None);
    let st = h.go(&[hf(&s), sf(&a1, "1"), sf(&a2, "2")]);
    assert_eq!(st.closed.len(), 2);
    let v = h.version("_sessions", &sid(&s).to_hex()).expect("s");
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.masked, vec![v]);
    assert_eq!(st.reopened.len(), 2, "both lose their `to` and `by`");
    assert_ne!(st.reopened[0].1, st.reopened[1].1, "two events, two entries");
    let back = reopened_of(&h, PendingKind::Unattributed);
    let mut from: Vec<Vec<u8>> = back.iter().map(|p| p.detail[0].clone()).collect();
    from.sort();
    let mut want = vec![u1.0.to_vec(), u2.0.to_vec()];
    want.sort();
    assert_eq!(from, want, "each keeps its own event");
    assert!(back.iter().all(|p| p.origin_ms < p.first_ms));
    let t = header("t", &[], &[]);
    let fix = adopt(u1, AdoptKind::Write, "x", None, sid(&t), sid(&t), None);
    h.go(&[hf(&t), sf(&fix, "3")]);
    let left = reopened_of(&h, PendingKind::Unattributed);
    assert_eq!(left.len(), 1, "settling one leaves the other");
    assert_eq!(left[0].detail[0], u2.0.to_vec());

    // Two ambiguous writes of one key losing their cover together.
    let mut h = H::new(Mode::Mask);
    h.go(&[x("1")]);
    let (a, b) = (header("a", &[("note", "x")], &[]), header("b", &[("note", "x")], &[]));
    h.go(&[hf(&a), hf(&b), x("2")]);
    let (c, d) = (header("c", &[("note", "x")], &[]), header("d", &[("note", "x")], &[]));
    h.go(&[hf(&c), hf(&d), x("3")]);
    let pair = |p: Hash, q: Hash| if p < q { (p, q) } else { (q, p) };
    let ((ab_lo, ab_hi), (cd_lo, cd_hi)) = (pair(sid(&a), sid(&b)), pair(sid(&c), sid(&d)));
    let s = header("s", &[], &[]);
    let f1 = adopt(ab_lo, AdoptKind::Write, "x", None, ab_hi, sid(&s), None);
    let f2 = adopt(cd_lo, AdoptKind::Write, "x", None, cd_hi, sid(&s), None);
    let st = h.go(&[hf(&s), sf(&f1, "1"), sf(&f2, "2")]);
    assert_eq!(st.closed.len(), 2);
    let v = h.version("_sessions", &sid(&s).to_hex()).expect("s");
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.reopened.len(), 2);
    assert_ne!(st.reopened[0].1, st.reopened[1].1);
    assert_eq!(reopened_of(&h, PendingKind::AmbiguousAttribution).len(), 2, "both ambiguous events are open");
}

#[test]
fn a_cover_still_valid_closes_the_reopened_event() {
    let mut h = H::new(Mode::Plain);
    h.go(&[x("1")]);
    let u = h.session();
    let r = header("r", &[], &[]);
    let rv = Revert {
        session: u,
        by_session: sid(&r),
        reason: "undo".into(),
    };
    let key = rv.id().expect("id").to_hex();
    let (rp, rb) = system_file(&rv, "rv");
    let ev = h.open(PendingKind::Unattributed)[0].id();
    let st = h.go(&[hf(&r), (rp.clone(), Some(rb.clone()))]);
    assert_eq!(st.closed, vec![ev]);
    let d = header("d", &[], &[("_reverts", &key)]);
    let st = h.go(&[hf(&d), (rp.clone(), None)]);
    assert_eq!(st.reopened.len(), 1);
    let again = st.reopened[0].1;
    let p = header("p", &[("_reverts", &key)], &[]);
    let st = h.go(&[hf(&p), (rp, Some(rb))]);
    assert_eq!(st.closed, vec![again], "the same revert, back in the root, counts for the original event");
    assert!(h.open(PendingKind::Unattributed).is_empty());
}

#[test]
fn a_deletion_whose_key_came_back_does_not_reopen() {
    let mut h = H::new(Mode::Plain);
    let s0 = header("s0", &[("note", "x")], &[]);
    h.go(&[hf(&s0), x("1")]);
    h.go(&[("db/note/a.vtx".to_owned(), None)]);
    let u = h.session();
    assert_eq!(h.open(PendingKind::UndeclaredDelete).len(), 1);
    let a = header("a", &[], &[]);
    let to_a = adopt(u, AdoptKind::Delete, "x", None, sid(&a), sid(&a), None);
    let st = h.go(&[hf(&a), sf(&to_a, "a")]);
    assert_eq!(st.closed.len(), 2, "the deletion and its Unattributed");
    let p = header("p", &[("note", "x")], &[]);
    h.go(&[hf(&p), x("1")]);
    let b = header("b", &[], &[]);
    let to_b = adopt(u, AdoptKind::Delete, "x", None, sid(&b), sid(&b), None);
    let st = h.go(&[hf(&b), sf(&to_b, "b")]);
    assert_eq!(st.reopened.len(), 1, "the competing adoption still reopens the Unattributed");
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1);
    let d = header("d", &[], &[("note", "x")]);
    let st = h.go(&[hf(&d), ("db/note/a.vtx".to_owned(), None)]);
    assert!(st.reopened.is_empty(), "a declared later deletion does not bring back the old one");
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
}

#[test]
fn a_masked_cover_judges_the_same_in_batch_and_stepwise() {
    for revert in [false, true] {
        let mut h = H::new(Mode::Mask);
        let mut ids = vec![h.go(&[x("1")]).replay_id];
        let u = h.session();
        let a = header("a", &[], &[]);
        let (table, key, cover) = if revert {
            let rv = Revert {
                session: u,
                by_session: sid(&a),
                reason: "undo".into(),
            };
            ("_reverts", rv.id().expect("id").to_hex(), sf(&rv, "rv"))
        } else {
            let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
            ("_adopts", aid(&to_a).to_hex(), sf(&to_a, "a"))
        };
        let st = h.go(&[hf(&a), cover]);
        assert_eq!(st.closed.len(), 1);
        ids.push(st.replay_id);
        let v = h.version(table, &key).expect("cover");
        let st = h.go(&[claim(&v)]);
        assert_eq!(st.masked, vec![v]);
        assert_eq!(st.reopened.len(), 1, "{table}: a masked cover decides nothing");
        ids.push(st.replay_id);
        ids.push(h.go(&[]).replay_id);
        let mut full = MemBackend::new(replay::engine_config([5; 16], Hash::ZERO)).expect("b");
        let tip = h.tips.last().cloned().expect("tip");
        let rep = replay::load_git(&mut full, &mut h.src, &hex(&tip), &opts(Mode::Mask)).expect("full");
        assert_eq!(replay_ids(&rep), ids, "{table}: batch equals stepwise");
        let s = full.snapshot().expect("s");
        assert!(matches!(replay::check_publish(&*s), Err(cretula::Error::Pending { .. })));
    }
}

#[test]
fn a_superseding_adoption_the_policy_refuses_removes_nothing() {
    let mut h = H::new(Mode::DenySup);
    h.go(&[x("1")]);
    let u = h.session();
    let (a, b) = (header("a", &[], &[]), header("b", &[], &[]));
    let to_a = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&a), None);
    let to_b = adopt(u, AdoptKind::Write, "x", None, sid(&b), sid(&b), None);
    h.go(&[hf(&a), hf(&b), sf(&to_a, "a"), sf(&to_b, "b")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "competing adoptions");
    let c = header("c", &[], &[]);
    let sup = adopt(u, AdoptKind::Write, "x", None, sid(&a), sid(&c), Some(aid(&to_b)));
    h.go(&[hf(&c), sf(&sup, "s")]);
    assert_eq!(h.open(PendingKind::Unattributed).len(), 1, "a refused adoption supersedes nothing");
    assert!(matches!(replay::check_publish(&*h.b.snapshot().expect("s")), Err(cretula::Error::Pending { count: 1 })));
}

type Hook = Box<dyn FnOnce(&mut MemBackend) + Send + Sync>;

/// A backend that lets another writer run just before its `at`-th `begin`.
struct Racer {
    inner: MemBackend,
    begins: usize,
    at: usize,
    hook: Option<Hook>,
}

impl ReadStore for Racer {
    fn meta(&self) -> StoreMeta {
        self.inner.meta()
    }

    fn snapshot(&self) -> cretula::error::Result<Box<dyn BackendSnap + '_>> {
        self.inner.snapshot()
    }

    fn space(&self) -> cretula::error::Result<SpaceReport> {
        self.inner.space()
    }

    fn estimate(&self, change: &ChangeSize) -> cretula::error::Result<SpaceBudget> {
        self.inner.estimate(change)
    }
}

impl Backend for Racer {
    fn begin(&mut self, class: WriteClass, budget: SpaceBudget) -> cretula::error::Result<Box<dyn BackendTxn + '_>> {
        self.begins += 1;
        if self.begins == self.at
            && let Some(f) = self.hook.take()
        {
            f(&mut self.inner);
        }
        self.inner.begin(class, budget)
    }

    fn maintain(&mut self) -> cretula::error::Result<Box<dyn Maintenance + '_>> {
        self.inner.maintain()
    }
}

#[test]
fn a_dump_takes_held_versions_paths_and_records_from_one_snapshot() {
    for at_begin in [1, 2] {
        let mut h = H::new(Mode::Hold);
        let s = header("s", &[("note", "x")], &[]);
        let secret = rec("note", "x", &[("text", "secret")]);
        let v = secret.hash().expect("h");
        h.go(&[hf(&s), edit(at("note", "a", std::slice::from_ref(&secret)))]);
        h.commit(&[claim(&v)]);
        let tip = h.head.clone().expect("tip");
        let mut src = h.src.clone();
        let inner = std::mem::replace(&mut h.b, MemBackend::new(replay::engine_config([5; 16], Hash::ZERO)).expect("b"));
        let mut racer = Racer {
            inner,
            begins: 0,
            at: at_begin,
            hook: Some(Box::new(move |b: &mut MemBackend| {
                replay::load_git(b, &mut src, &hex(&tip), &opts(Mode::Hold)).expect("the other writer");
            })),
        };
        let dir = std::env::temp_dir().join(format!("e5b-race-{}-{at_begin}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let layout = Layout::new().with_default(Partition::Single);
        let got = replay::dump_store(&mut racer, &dir, &layout);
        let s = racer.inner.snapshot().expect("s");
        let marker = dump::dumped(&*s).expect("marker");
        match got {
            Ok(_) => {
                let bytes = std::fs::read(dir.join("db/note.vtx")).expect("file");
                assert!(!String::from_utf8_lossy(&bytes).contains("secret"), "begin {at_begin}: a held version dumped in full");
                assert_eq!(marker.map(|m| m.commit), Some(s.head().commit));
            }
            Err(cretula::Error::Stale) => {
                assert!(marker.is_none_or(|m| m.commit != s.head().commit), "begin {at_begin}: no marker for the moved head");
            }
            Err(e) => panic!("begin {at_begin}: {e}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn compact(b: &mut MemBackend) {
    let plan = {
        let s = b.snapshot().expect("snapshot");
        let m = b.meta();
        RewritePlan {
            purpose: RewritePurpose::Compact,
            base: StoreIdentity {
                store_uuid: m.store_uuid,
                generation: m.generation,
                txn: s.head().txn,
            },
            base_head: s.head(),
            base_local: s.local_hash().expect("local hash"),
            keep: reachable(&*s, &replay::WALKER).expect("reachable"),
        }
    };
    b.maintain().expect("maintain").rewrite(&plan, &replay::WALKER).expect("rewrite");
}

#[test]
fn a_masked_losing_candidate_stays_masked_after_compaction() {
    let mut h = H::new(Mode::Mask);
    let a = rec("note", "x", &[("text", "from-a")]);
    let b = rec("note", "x", &[("text", "from-b")]);
    let vb = b.hash().expect("h");
    h.go(&[edit(at("note", "a", &[a])), edit(at("note", "b", std::slice::from_ref(&b)))]);
    let st = h.go(&[claim(&vb)]);
    assert_eq!(st.masked, vec![vb], "the losing candidate is masked");
    h.go(&[("db/note/b.vtx".to_owned(), None)]);
    compact(&mut h.b);
    let repr = |h: &H| h.b.snapshot().expect("s").object(&vb).expect("o").map(|o| o.repr);
    assert_eq!(repr(&h), Some(Repr::Masked), "the masked version survives compaction");
    h.go(&[edit(at("note", "c", &[b]))]);
    assert_eq!(repr(&h), Some(Repr::Masked), "its full text loaded again stays masked");
    let s = h.b.snapshot().expect("s");
    assert_eq!(replay::candidates(&*s, "note", "x").expect("c").last().map(|(_, v)| *v), Some(vb));
}

fn dump_dir(h: &mut H, tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("e5b-syn-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    replay::dump_store(&mut h.b, &dir, &Layout::new().with_default(Partition::Single)).expect("dump");
    dir
}

#[test]
fn a_masked_synthetic_header_without_a_file_dumps_to_its_month() {
    for with_file in [false, true] {
        let mut h = H::new(Mode::Mask);
        h.go(&[x("1")]);
        let u = h.session();
        let sf_u = syn_file(&h.b, &u);
        if with_file {
            h.go(&[edit(sf_u.clone())]);
        }
        let v = h.version("_sessions", &u.to_hex()).expect("header");
        let st = h.go(&[claim(&v)]);
        assert_eq!(st.masked, vec![v]);
        if with_file {
            h.go(&[(sf_u.0.clone(), None)]);
        }
        let s = h.b.snapshot().expect("s");
        assert_eq!(replay::path_of(&*s, "_sessions", &u.to_hex()).expect("p"), None, "no file holds it");
        drop(s);
        let dir = dump_dir(&mut h, if with_file { "gone" } else { "never" });
        let bytes = std::fs::read(dir.join(&sf_u.0)).expect("the header's month file");
        let parsed = dump::classify(&sf_u.0, &bytes).expect("usable");
        assert!(
            matches!(&parsed.dump.records[0], vtx::Record::Masked { id, .. } if *id == u.to_hex()),
            "the synthetic header is dumped masked"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ----------------------------------------------------------------

/// A new `_reports` row: excluded from attribution.
fn n56_report_file() -> Edit {
    use cretula::guard::{self, Entry, Op, OpKind, PolicyRoots};
    use cretula::systables;
    let r = guard::Report::new(
        Op::plain(OpKind::Work, Entry::Replay),
        Hash([0xAB; 32]),
        "owner",
        "",
        PolicyRoots::default(),
        Hash([0x32; 32]),
        Hash([0x31; 32]),
        Hash([0x33; 32]),
    );
    let body = guard::encode_report(&r).expect("body");
    let stored = systables::Report {
        hash: guard::report_hash(&body),
        body,
    };
    let mut i = 0u32;
    let rec = stored
        .to_record(&mut || {
            i += 1;
            Ok::<_, cretula::Error>(nonce_of(&format!("n56-report/{i}")))
        })
        .expect("report record");
    let scope = systables::id_scope("_reports", &rec.id).expect("scope");
    edit((format!("db/_reports/{scope}/{}.vtx", &rec.id[..12]), file("_reports", &scope, &[rec])))
}

/// with `replay_made`: a synthetic header made in a step that also
/// brings a report is rebuilt from history without the report, so once
/// masked and without its file it is still the header replay made.
#[test]
fn n56_a_masked_synthetic_header_beside_a_report_is_still_replay_made() {
    let mut h = H::new(Mode::Mask);
    h.go(&[x("1"), n56_report_file()]);
    let u = h.session();
    let sf_u = syn_file(&h.b, &u);
    h.go(&[edit(sf_u.clone())]);
    let v = h.version("_sessions", &u.to_hex()).expect("header");
    let st = h.go(&[claim(&v)]);
    assert_eq!(st.masked, vec![v]);
    h.go(&[(sf_u.0.clone(), None)]);
    assert_eq!(h.version("_sessions", &u.to_hex()), Some(v), "replay made it; losing its file deletes nothing");
    assert!(h.open(PendingKind::UndeclaredDelete).is_empty());
}