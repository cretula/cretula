// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! revert of a session set and its proof.
//!
//! Real commits on the memory backend. The planner ([`revert::plan`]) is
//! checked against the independent model (`tests/v04_model`) and the
//! `testdata/incidents/v04_*.scn` scripts; its candidate must pass the
//! checker ([`revert::check`]), and tampered candidates must not. The
//! replay lowering refuses a step without a hint or with a hint the step
//! does not fit; a masked `_reverts` row is the T1b vector.

#![forbid(unsafe_code)]
#![cfg(feature = "store")]

mod headers;
mod v04_model;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, AttribEntry, Attribution, Commit};
use cretula::guard::revert::{self, NotProven, Outcome, Plan, Proof, RevertSet, Scope};
use cretula::guard::{self, Committer, Entry, Materialized, Op, OpArgs, OpKind, Snapshot, Version, WriteOp};
use cretula::hashing::write_nodes;
use cretula::history::{self, Path};
use cretula::prolly;
use cretula::record::{self, Field, Nonce, Record};
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, Durability, ObjKind, SpaceBudget, WriteClass};
use cretula::systables::{Revert, SystemRecord, parse_hex};
use v04_model::{Change, Fields, Model, Op as MOp, P, PRESENT, State};

type Key = (String, String);
type Tables = BTreeMap<String, BTreeMap<String, Record>>;

const TABLE: &str = "note";

// ---------------------------------------------------------------- sessions

fn wid(name: &str) -> Hash {
    headers::session_id(name)
}

fn rheader(name: &str) -> Session {
    let mut s = headers::header(name);
    s.kind = SessionKind::Revert;
    s
}

fn rid(name: &str) -> Hash {
    rheader(name).id().expect("id")
}

fn rheader_record(name: &str) -> Record {
    let mut i = 0u32;
    rheader(name)
        .to_record(&mut || {
            i += 1;
            let d = cretula::hash::sha256::sha256(format!("revert-nonce/{name}/{i}").as_bytes());
            let mut n = [0u8; 16];
            n.copy_from_slice(&d[..16]);
            Ok(n)
        })
        .expect("header record")
}

// ---------------------------------------------------------------- the store

struct Store {
    b: MemBackend,
    tables: Tables,
    time: i64,
    nonce: u64,
    names: BTreeMap<Hash, String>,
    head: Option<Hash>,
}

impl Store {
    fn new(work: &[&str]) -> Self {
        let mut s = Store {
            b: MemBackend::new(history::engine_config([5; 16], Hash::ZERO)).expect("backend"),
            tables: Tables::new(),
            time: 1_000,
            nonce: 0,
            names: BTreeMap::new(),
            head: None,
        };
        let mut all: Vec<&str> = work.to_vec();
        all.push("init");
        for n in all {
            s.names.insert(wid(n), n.to_owned());
            s.tables
                .entry(commit::SESSIONS_TABLE.to_owned())
                .or_default()
                .insert(wid(n).to_hex(), headers::header_record(n));
        }
        s
    }

    fn fresh(&mut self) -> Nonce {
        self.nonce += 1;
        let mut n = [0u8; 16];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        n[8] = 0xa5;
        n
    }

    fn name(&self, h: &Hash) -> String {
        self.names.get(h).cloned().unwrap_or_else(|| h.to_hex())
    }

    /// Writes one commit with the given changes and returns its sequence number.
    fn commit(&mut self, session: Hash, changes: &[(Key, Option<Record>)], attrib: &[AttribEntry]) -> u64 {
        for ((t, id), rec) in changes {
            let rows = self.tables.entry(t.clone()).or_default();
            match rec {
                Some(r) => {
                    rows.insert(id.clone(), r.clone());
                }
                None => {
                    rows.remove(id);
                }
            }
        }
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(256 << 20)).expect("begin");
        let mut roots = Vec::new();
        for (t, rows) in &self.tables {
            if rows.is_empty() {
                continue;
            }
            let mut entries = Vec::new();
            for (id, r) in rows {
                let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                entries.push((id.clone().into_bytes(), h));
            }
            let up = prolly::build(&entries).expect("build");
            write_nodes(&mut *txn, &up.nodes).expect("nodes");
            roots.push((t.clone(), up.root));
        }
        let pairs: Vec<(&str, Hash)> = roots.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
        let attribution = if attrib.is_empty() {
            None
        } else {
            let a = Attribution::new(attrib.to_vec()).expect("attribution");
            Some(commit::write_attribution(&mut *txn, &a).expect("write attribution"))
        };
        self.time += 10;
        let c = Commit {
            parents: self.head.into_iter().collect(),
            db_root,
            level_roots: Vec::new(),
            time_ms: self.time,
            session,
            attribution,
            proposal: None,
            impact: None,
            git: None,
        };
        let head = commit::write_commit(&mut *txn, &c).expect("write commit");
        let rep = history::step(&mut *txn, head).expect("step");
        let h = txn.head();
        txn.commit(h, Durability::Batch).expect("commit");
        self.head = Some(head.commit);
        rep.added.last().expect("added").seq
    }

    fn snapshot(&self) -> Box<dyn cretula::storage::BackendSnap + '_> {
        self.b.snapshot().expect("snapshot")
    }

    /// The head as the T1b base snapshot.
    fn base(&self) -> Snapshot {
        let mut out = Snapshot::new();
        for (t, rows) in &self.tables {
            for (id, r) in rows {
                out.insert((t.clone(), id.clone()), Version::Full(r.clone()));
            }
        }
        out
    }

    fn get(&self, k: &Key) -> Option<&Record> {
        self.tables.get(&k.0).and_then(|t| t.get(&k.1))
    }

    fn mask(&mut self, h: &Hash) {
        let snap_bytes = {
            let s = self.snapshot();
            let o = s.object(h).expect("object").expect("present");
            record::mask_bytes(&o.bytes).expect("mask bytes")
        };
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(256 << 20)).expect("begin");
        txn.mask_object(h, &snap_bytes).expect("mask");
        let head = txn.head();
        txn.commit(head, Durability::Batch).expect("commit");
    }
}

fn header_op(by: &str) -> WriteOp {
    let r = rheader_record(by);
    WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), r.id.clone()), Version::Full(r))
}

fn changes_of(ops: &[WriteOp]) -> Vec<(Key, Option<Record>)> {
    ops.iter()
        .map(|op| match op {
            WriteOp::Insert(k, Version::Full(r)) | WriteOp::Replace(k, Version::Full(r)) => (k.clone(), Some(r.clone())),
            WriteOp::Delete(k) => (k.clone(), None),
            other => panic!("unexpected op {other:?}"),
        })
        .collect()
}

thread_local! {
    /// What a random history wrote, for failure messages.
    static CONTEXT: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

struct Landed {
    plan: Plan,
    proof: Proof,
    m: Materialized,
    ops: Vec<WriteOp>,
    seq: Option<u64>,
}

/// Plans the revert of `targets` by `by`, checks the planner's own
/// candidate, and lands it when `land`.
fn revert_by(st: &mut Store, targets: &[Hash], by: &str, scope: &Scope, land: bool) -> Landed {
    st.names.insert(rid(by), by.to_owned());
    let mut n = st.nonce;
    let (plan, ops) = {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, targets.iter().copied()).expect("set");
        let mut fresh = || {
            n += 1;
            let mut x = [0u8; 16];
            x[..8].copy_from_slice(&n.to_le_bytes());
            x[8] = 0x5b;
            Ok(x)
        };
        let plan = revert::plan(&*snap, &set, scope, &BTreeSet::new(), &rid(by), &mut fresh).expect("plan");
        let ops = plan.ops(&rid(by), "mistake", &mut fresh).expect("ops");
        (plan, ops)
    };
    st.nonce = n;
    let mut all = vec![header_op(by)];
    all.extend(ops.iter().cloned());
    let m = guard::materialize(&st.base(), &all, Committer::Local(rid(by))).expect("materialize");
    let proof = {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, targets.iter().copied()).expect("set");
        let p = revert::check(&*snap, &set, scope, &BTreeSet::new(), &m, &plan.attribution).expect("check");
        if !p.proven() {
            panic!("local check fails: {:?}\nplan {:?}\n{}", p.reasons, plan.records, CONTEXT.with(|c| c.borrow().clone()));
        }
        revert::check_local(&*snap, &set, scope, &BTreeSet::new(), &m, &plan.attribution).expect("local check agrees");
        p
    };
    let seq = if land {
        let mut ch = changes_of(&ops);
        ch.push(((commit::SESSIONS_TABLE.to_owned(), rid(by).to_hex()), Some(rheader_record(by))));
        Some(st.commit(rid(by), &ch, &plan.attribution))
    } else {
        None
    };
    Landed { plan, proof, m, ops, seq }
}

fn check_with(st: &Store, targets: &[Hash], scope: &Scope, m: &Materialized, attrib: &[AttribEntry]) -> Proof {
    let snap = st.snapshot();
    let set = RevertSet::new(&*snap, targets.iter().copied()).expect("set");
    revert::check(&*snap, &set, scope, &BTreeSet::new(), m, attrib).expect("check")
}

fn s(v: &str) -> Value {
    Value::Str(v.to_owned())
}

// ---------------------------------------------------------------- model <-> records

fn top(path: &str) -> &str {
    let end = path.find(['.', '[']).unwrap_or(path.len());
    &path[..end]
}

fn element_key_of(path: &str) -> Option<(&str, &str)> {
    let open = path.find("[k=")?;
    let close = path[open..].find(']')? + open;
    Some((&path[open + 3..close], &path[close + 1..]))
}

/// Model fields to field values: `a` a string, `a.b` a map entry, `a[k=K]`
/// a keyed element (`v` holds its value unless it is `{}`), `a[k=K].b` an
/// element entry.
fn values_of(fields: &Fields) -> Vec<(String, Value)> {
    let mut order: Vec<String> = Vec::new();
    let mut scalars: BTreeMap<String, Value> = BTreeMap::new();
    let mut maps: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
    let mut lists: BTreeMap<String, BTreeMap<String, Vec<(String, Value)>>> = BTreeMap::new();
    for (p, v) in fields {
        let t = top(p).to_owned();
        if !order.contains(&t) {
            order.push(t.clone());
        }
        if let Some((k, rest)) = element_key_of(p) {
            let el = lists.entry(t).or_default().entry(k.to_owned()).or_default();
            if rest.is_empty() {
                if v != "{}" {
                    el.push(("v".to_owned(), s(v)));
                }
            } else {
                el.push((rest.trim_start_matches('.').to_owned(), s(v)));
            }
        } else if p.len() > t.len() {
            let sub = p[t.len() + 1..].to_owned();
            maps.entry(t).or_default().push((sub, s(v)));
        } else {
            scalars.insert(t, s(v));
        }
    }
    order
        .into_iter()
        .map(|t| {
            let v = if let Some(v) = scalars.remove(&t) {
                v
            } else if let Some(m) = maps.remove(&t) {
                Value::Map(m)
            } else {
                let els = lists.remove(&t).unwrap_or_default();
                Value::List(
                    els.into_iter()
                        .map(|(k, mut pairs)| {
                            pairs.insert(0, ("_k".to_owned(), Value::Str(k)));
                            Value::Map(pairs)
                        })
                        .collect(),
                )
            };
            (t, v)
        })
        .collect()
}

fn text(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

fn fields_of(rec: &Record) -> Fields {
    let mut out = Fields::new();
    for f in &rec.fields {
        match &f.value {
            Value::Map(pairs) => {
                for (k, v) in pairs {
                    out.insert(format!("{}.{k}", f.name), text(v));
                }
            }
            Value::List(items) => {
                for it in items {
                    let Value::Map(pairs) = it else { panic!("list item") };
                    let key = pairs.iter().find(|(k, _)| k == "_k").map(|(_, v)| text(v)).expect("_k");
                    let base = format!("{}[k={key}]", f.name);
                    let v = pairs.iter().find(|(k, _)| k == "v").map_or_else(|| "{}".to_owned(), |(_, v)| text(v));
                    out.insert(base.clone(), v);
                    for (k, v) in pairs.iter().filter(|(k, _)| k != "_k" && k != "v") {
                        out.insert(format!("{base}.{k}"), text(v));
                    }
                }
            }
            v => {
                out.insert(f.name.clone(), text(v));
            }
        }
    }
    out
}

fn engine_path(model_path: &str) -> Path {
    match element_key_of(model_path) {
        Some((k, _)) => Path::Element {
            field: top(model_path).to_owned(),
            key: k.to_owned(),
        },
        None => Path::Field(top(model_path).to_owned()),
    }
}

fn label(p: &Path) -> String {
    match p {
        Path::Exists => "exists".to_owned(),
        Path::Field(f) => f.clone(),
        Path::Element { field, key } => format!("{field}[k={key}]"),
    }
}

fn model_label(p: &P) -> String {
    match p {
        P::Exists => "exists".to_owned(),
        P::Field(f) => match element_key_of(f) {
            Some((k, _)) => format!("{}[k={k}]", top(f)),
            None => top(f).to_owned(),
        },
    }
}

/// Commits whatever turns the engine tables into the model's state.
fn sync_model(st: &mut Store, model: &State, session: Hash) -> u64 {
    let mut changes = Vec::new();
    let ids: BTreeSet<String> = model.keys().cloned().chain(st.tables.get(TABLE).into_iter().flat_map(|t| t.keys().cloned())).collect();
    for id in ids {
        let k = (TABLE.to_owned(), id.clone());
        let prev = st.get(&k).cloned();
        let next = match model.get(&id) {
            None => None,
            Some(f) => {
                let mut fresh = Vec::new();
                for _ in 0..f.len() + 1 {
                    fresh.push(st.fresh());
                }
                let mut it = fresh.into_iter();
                Some(
                    Record::from_values(TABLE, &id, values_of(f), prev.as_ref(), &mut || Ok(it.next().expect("nonce")))
                        .expect("record"),
                )
            }
        };
        if next != prev {
            changes.push((k, next));
        }
    }
    st.commit(session, &changes, &[])
}

fn engine_state(st: &Store) -> State {
    st.tables.get(TABLE).map(|t| t.iter().map(|(id, r)| (id.clone(), fields_of(r))).collect()).unwrap_or_default()
}

/// The plan's outcome on the model's terms: every record of the table.
fn planned_state(st: &Store, plan: &Plan) -> State {
    let mut out = engine_state(st);
    for rp in plan.records.iter().filter(|rp| rp.key.0 == TABLE) {
        match &rp.outcome {
            Outcome::Absent => {
                out.remove(&rp.key.1);
            }
            Outcome::Write(r) => {
                out.insert(rp.key.1.clone(), fields_of(r));
            }
            Outcome::Keep => {}
        }
    }
    out
}

// ---------------------------------------------------------------- reference scripts (parser as in e2c_v04_model)

fn incidents() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/incidents")
}

#[derive(Debug, Default, Clone)]
struct Step {
    kv: BTreeMap<String, String>,
    vtp: Vec<String>,
    expect: Vec<(String, String, String)>,
}

#[derive(Debug, Default, Clone)]
struct Case {
    name: String,
    history: Vec<MOp>,
    steps: Vec<Step>,
}

#[derive(Debug, Default)]
struct Script {
    start: State,
    prelude: Case,
    cases: Vec<Case>,
}

fn read_block(lines: &[&str], i: &mut usize) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut path = String::new();
    while *i < lines.len() {
        let l = lines[*i];
        *i += 1;
        if l == "end" {
            break;
        }
        if let Some(p) = l.strip_prefix("@ ") {
            path = p.to_owned();
        } else if let Some(v) = l.strip_prefix("= ") {
            out.insert(path.clone(), v.to_owned());
        }
    }
    out
}

fn kv_line(l: &str) -> Option<(&str, &str)> {
    let (k, v) = l.split_once(": ").or_else(|| l.strip_suffix(':').map(|k| (k, "")))?;
    Some((k.trim(), v.trim()))
}

fn parse(text: &str) -> Script {
    let lines: Vec<&str> = text.lines().collect();
    let mut sc = Script::default();
    let mut cur = Case::default();
    let mut in_case = false;
    let mut step: Option<Step> = None;
    let mut sub = "";
    let mut top_key = String::new();
    let mut i = 0;
    let finish = |cur: &mut Case, step: &mut Option<Step>| {
        if let Some(st) = step.take() {
            cur.steps.push(st);
        }
    };
    while i < lines.len() {
        let l = lines[i];
        i += 1;
        if l.starts_with('#') || l.trim().is_empty() {
            continue;
        }
        if l.starts_with("cretula-text") {
            while i < lines.len() && lines[i] != "---" {
                if let Some(id) = lines[i].strip_prefix("record ") {
                    i += 1;
                    let fields = read_block(&lines, &mut i);
                    sc.start.insert(id.to_owned(), fields);
                } else {
                    i += 1;
                }
            }
            i += 1;
            continue;
        }
        if let Some(name) = l.strip_prefix("case ") {
            finish(&mut cur, &mut step);
            if in_case {
                sc.cases.push(std::mem::take(&mut cur));
            } else {
                sc.prelude = std::mem::take(&mut cur);
            }
            in_case = true;
            cur.name = name.to_owned();
            continue;
        }
        let op = |session: &str, record: &str, change| MOp {
            session: session.to_owned(),
            record: record.to_owned(),
            change,
        };
        if let Some(rest) = l.strip_prefix("write session=") {
            let mut parts = rest.splitn(4, ' ');
            let (se, id, path, value) = (parts.next(), parts.next(), parts.next(), parts.next());
            cur.history.push(op(
                se.expect("session"),
                id.expect("id"),
                Change::Set(path.expect("path").to_owned(), value.expect("value").to_owned()),
            ));
            continue;
        }
        if let Some(rest) = l.strip_prefix("delete session=") {
            let (se, id) = rest.split_once(' ').expect("delete line");
            cur.history.push(op(se, id, Change::Delete));
            continue;
        }
        if let Some(rest) = l.strip_prefix("insert session=") {
            let (se, id) = rest.split_once(' ').expect("insert line");
            let fields = read_block(&lines, &mut i);
            cur.history.push(op(se, id, Change::Insert(fields)));
            continue;
        }
        if l.starts_with("step ") {
            finish(&mut cur, &mut step);
            step = Some(Step::default());
            sub = "";
            continue;
        }
        let Some(st) = step.as_mut() else { continue };
        if l == "vtp:" {
            while i < lines.len() && lines[i] != "---" {
                st.vtp.push(lines[i].to_owned());
                i += 1;
            }
            i += 1;
            continue;
        }
        if let Some(inner) = l.strip_prefix("    ") {
            if sub == "expect"
                && let Some((k, v)) = kv_line(inner)
            {
                st.expect.push((top_key.clone(), k.trim_matches('"').to_owned(), v.to_owned()));
            }
            continue;
        }
        if let Some(inner) = l.strip_prefix("  ") {
            if sub == "expect"
                && let Some((k, v)) = kv_line(inner)
            {
                top_key = k.to_owned();
                st.expect.push((top_key.clone(), String::new(), v.to_owned()));
            }
            continue;
        }
        if let Some((k, v)) = kv_line(l) {
            sub = if k == "expect" { "expect" } else { "" };
            st.kv.insert(k.to_owned(), v.to_owned());
        }
    }
    finish(&mut cur, &mut step);
    if in_case {
        sc.cases.push(cur);
    } else {
        sc.prelude = cur;
    }
    sc
}

fn patches(lines: &[String], session: &str) -> Vec<MOp> {
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < refs.len() {
        let l = refs[i];
        i += 1;
        if let Some(id) = l.strip_prefix("patch ") {
            for (p, v) in read_block(&refs, &mut i) {
                out.push(MOp {
                    session: session.to_owned(),
                    record: id.to_owned(),
                    change: Change::Set(p, v),
                });
            }
        }
    }
    out
}

fn split_path(key: &str) -> (String, P) {
    match key.split_once('.') {
        Some((id, "exists")) => (id.to_owned(), P::Exists),
        Some((id, p)) => (id.to_owned(), P::Field(p.to_owned())),
        None => (key.to_owned(), P::Exists),
    }
}

fn unquote(v: &str) -> &str {
    v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v)
}

#[derive(Default)]
struct Tally {
    reverts: usize,
    fields: usize,
    attributions: usize,
    write_sessions: usize,
    mismatches: usize,
}

/// The session a revert step's target names: a revert session when some
/// earlier step ran under that name.
fn target_id(name: &str, executors: &BTreeSet<String>) -> Hash {
    if executors.contains(name) { rid(name) } else { wid(name) }
}

fn run_case(file: &str, start: &State, case: &Case, hist: &[MOp], t: &mut Tally) {
    let mut sessions: BTreeSet<&str> = hist.iter().map(|o| o.session.as_str()).collect();
    for st in &case.steps {
        if st.kv.get("action").map(String::as_str) == Some("propose")
            && let Some(se) = st.kv.get("session")
        {
            sessions.insert(se);
        }
    }
    let mut store = Store::new(&sessions.iter().copied().collect::<Vec<_>>());
    let mut m = Model::new(start.clone());
    sync_model(&mut store, start, wid("init"));
    for op in hist {
        m.commit(std::slice::from_ref(op));
        sync_model(&mut store, m.state(), wid(&op.session));
    }
    let mut executors: BTreeSet<String> = BTreeSet::new();
    let mut reverted: BTreeMap<String, String> = BTreeMap::new();
    for (n, st) in case.steps.iter().enumerate() {
        let ctx = format!("{file} case {:?} step {}", case.name, n + 1);
        let applied = st.expect.iter().any(|(k, s, v)| k == "applied" && s.is_empty() && v == "true");
        let action = st.kv.get("action").map(String::as_str).unwrap_or("");
        let session = st.kv.get("session").cloned().unwrap_or_default();
        match action {
            "propose" if applied => {
                m.commit(&patches(&st.vtp, &session));
                sync_model(&mut store, m.state(), wid(&session));
            }
            "revert_session" => {
                let target = st.kv.get("target").expect("target").clone();
                let tid = target_id(&target, &executors);
                let mismatch = st.kv.get("semantic").map(String::as_str) == Some("mismatch");
                // Attribution expectations read the state before the revert.
                for (k, sub, v) in &st.expect {
                    if k != "attribution" || sub.is_empty() {
                        continue;
                    }
                    let (rec, mp) = split_path(sub);
                    let path = match &mp {
                        P::Exists => Path::Exists,
                        P::Field(f) => engine_path(f),
                    };
                    let snap = store.snapshot();
                    let tip = history::tip(&*snap).expect("tip").expect("some").seq;
                    let w = history::last_write_not_in(&*snap, TABLE, &rec, &path, &BTreeSet::from([tid]), tip)
                        .expect("lookup")
                        .unwrap_or_else(|| panic!("{ctx}: no other write of {sub}"));
                    let want: BTreeMap<&str, &str> = v.split(' ').filter_map(|x| x.split_once('=')).collect();
                    assert_eq!(Some(&store.name(&w.session).as_str()), want.get("last_non_s"), "{ctx}: {sub} session");
                    assert_eq!(Some(&(w.seq - 1).to_string().as_str()), want.get("seq"), "{ctx}: {sub} seq");
                    let ver = history::version_at(&*snap, TABLE, &rec, w.seq).expect("version").expect("entry");
                    let after = match (&mp, ver.version) {
                        (P::Exists, Some(_)) => PRESENT.to_owned(),
                        (_, None) => "absent".to_owned(),
                        (P::Field(f), Some(h)) => {
                            let o = snap.object(&h).expect("object").expect("present");
                            let r = Record::decode(&o.bytes).expect("record");
                            fields_of(&r).get(f).map_or_else(|| "absent".to_owned(), |x| unquote(x).to_owned())
                        }
                    };
                    assert_eq!(Some(&after.as_str()), want.get("value_after"), "{ctx}: {sub} value after");
                    t.attributions += 1;
                }
                if mismatch {
                    // The caller's candidate carries a value the derivation does not give.
                    let l = revert_by(&mut store, &[tid], &session, &Scope::Whole, false);
                    let mut ops = vec![header_op(&session)];
                    for op in l.ops {
                        ops.push(match op {
                            WriteOp::Replace(k, Version::Full(mut r)) => {
                                let bad = st.kv.get("supplied_body.text").cloned().unwrap_or_else(|| "\"x\"".to_owned());
                                for f in &mut r.fields {
                                    if f.name == "body" {
                                        f.value = Value::Map(vec![("text".to_owned(), s(&bad))]);
                                        f.nonce = [0x77; 16];
                                    }
                                }
                                WriteOp::Replace(k, Version::Full(r))
                            }
                            other => other,
                        });
                    }
                    let mm = guard::materialize(&store.base(), &ops, Committer::Local(rid(&session))).expect("materialize");
                    let p = check_with(&store, &[tid], &Scope::Whole, &mm, &[]);
                    assert!(!p.proven(), "{ctx}: a mismatching candidate is not a proven revert");
                    assert!(p.reasons.iter().any(|r| matches!(r, NotProven::Mismatch(..))), "{ctx}: {:?}", p.reasons);
                    t.mismatches += 1;
                    continue;
                }
                let before = m.clone();
                let out = m.revert(&target);
                let l = revert_by(&mut store, &[tid], &session, &Scope::Whole, applied);
                executors.insert(session.clone());
                assert!(l.proof.proven(), "{ctx}: {:?}", l.proof.reasons);
                assert_eq!(planned_state(&store, &l.plan), out.state, "{ctx}: plan equals the reference model");
                let got: BTreeSet<(String, String)> =
                    l.plan.conflicts().iter().filter(|(k, _)| k.0 == TABLE).map(|(k, p)| (k.1.clone(), label(p))).collect();
                let want: BTreeSet<(String, String)> = out.conflicts.iter().map(|(r, p)| (r.clone(), model_label(p))).collect();
                assert_eq!(got, want, "{ctx}: conflicts");
                if !applied {
                    continue;
                }
                let seq = l.seq.expect("landed");
                let owners = match reverted.get(&target) {
                    Some(_) => before.unrevert_owner(&target, &session, &out.state),
                    None => BTreeMap::new(),
                };
                let owner = |r: &str, p: &P| owners.get(&(r.to_owned(), p.clone())).cloned().unwrap_or_else(|| session.clone());
                m.commit_state(&out.state, &owner);
                assert_eq!(engine_state(&store), *m.state(), "{ctx}: engine state equals the model after landing");
                let snap = store.snapshot();
                for (k, sub, v) in &st.expect {
                    if k != "write_session" || sub.is_empty() {
                        continue;
                    }
                    let (rec, mp) = split_path(sub);
                    let path = match &mp {
                        P::Exists => Path::Exists,
                        P::Field(f) => engine_path(f),
                    };
                    let w = history::path_writes(&*snap, TABLE, &rec, &path).expect("writes");
                    let w = w.iter().find(|w| w.seq == seq).unwrap_or_else(|| panic!("{ctx}: no write of {sub}"));
                    assert_eq!(store.name(&w.session), *v, "{ctx}: write session of {sub}");
                    t.write_sessions += 1;
                }
                reverted.insert(session.clone(), target.clone());
                t.reverts += 1;
            }
            _ => continue,
        }
        if !applied {
            continue;
        }
        let state = engine_state(&store);
        for (k, sub, v) in &st.expect {
            if k != "fields" || sub.is_empty() || sub.starts_with('_') {
                continue;
            }
            let (rec, mp) = split_path(sub);
            let got = match &mp {
                P::Exists => Some(if state.contains_key(&rec) { PRESENT } else { "absent" }.to_owned()),
                P::Field(p) => state.get(&rec).and_then(|r| r.get(p)).cloned(),
            };
            assert_eq!(got.as_deref(), Some(v.as_str()), "{ctx}: field {sub}");
            t.fields += 1;
        }
    }
}

/// Every `v04_*.scn` revert on the memory backend: the plan equals the
/// model, its conflicts are the model's, the check proves it, landing it
/// gives the model's state and the scripts' fields, attributions, and
/// write sessions; the semantic-mismatch candidate is refused.
#[test]
fn v04_scripts_on_the_memory_backend() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(incidents())
        .expect("incidents")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("v04_") && n.ends_with(".scn")))
        .collect();
    files.sort();
    assert!(files.len() >= 10);
    let mut t = Tally::default();
    for f in &files {
        let name = f.file_name().and_then(|n| n.to_str()).expect("name").to_owned();
        let sc = parse(&std::fs::read_to_string(f).expect("read"));
        let mut runs: Vec<(&Case, &[MOp])> = Vec::new();
        if !sc.prelude.steps.is_empty() {
            runs.push((&sc.prelude, &sc.prelude.history));
        }
        for c in &sc.cases {
            let h: &[MOp] = if c.history.is_empty() { &sc.prelude.history } else { &c.history };
            runs.push((c, h));
        }
        for (c, h) in runs {
            run_case(&name, &sc.start, c, h, &mut t);
        }
    }
    eprintln!(
        "v04 on the engine: {} files, {} reverts, {} fields, {} attributions, {} write sessions, {} mismatches",
        files.len(),
        t.reverts,
        t.fields,
        t.attributions,
        t.write_sessions,
        t.mismatches
    );
    assert!(t.reverts >= 14, "landed reverts: {}", t.reverts);
    assert!(t.attributions >= 4 && t.write_sessions >= 1 && t.mismatches >= 1);
}

// ---------------------------------------------------------------- random histories against the model

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const NAMES: [&str; 3] = ["S", "T", "U"];

fn random_path(rng: &mut Rng) -> String {
    match rng.below(5) {
        0 | 1 => format!("p{}", rng.below(2)),
        _ => format!("l[k=aaaaaaaaaaaa-{}]", rng.below(3) + 1),
    }
}

/// Random single-session commits (insert, delete, set, unset of scalar
/// fields and keyed elements) on the model and the engine alike; every
/// revert of a single session and of a pair matches the model, the check
/// proves the planner's candidate, and landing gives the model's state.
#[test]
fn random_histories_match_the_model_and_prove() {
    let mut rng = Rng(51);
    let mut reverts = 0;
    for i in 0..150 {
        let mut start = State::new();
        for r in 0..2 {
            let mut f = Fields::new();
            f.insert("p0".to_owned(), format!("{}", rng.below(3)));
            f.insert("l[k=aaaaaaaaaaaa-1]".to_owned(), format!("{}", rng.below(3)));
            start.insert(format!("r{r}"), f);
        }
        let mut store = Store::new(&NAMES);
        let mut m = Model::new(start.clone());
        sync_model(&mut store, &start, wid("init"));
        for _ in 0..rng.below(8) + 2 {
            let se = NAMES[rng.below(3) as usize];
            let r = format!("r{}", rng.below(3));
            let present = m.state().contains_key(&r);
            let change = match (present, rng.below(7)) {
                (false, _) => {
                    let mut f = Fields::new();
                    f.insert("p0".to_owned(), format!("{}", rng.below(3)));
                    Change::Insert(f)
                }
                (true, 0) => Change::Delete,
                (true, 1) => Change::Unset(random_path(&mut rng)),
                _ => Change::Set(random_path(&mut rng), format!("{}", rng.below(3))),
            };
            m.commit(&[MOp {
                session: se.to_owned(),
                record: r,
                change,
            }]);
            sync_model(&mut store, m.state(), wid(se));
        }
        let pick: Vec<&str> = match i % 3 {
            0 => vec!["S"],
            1 => vec!["T"],
            _ => vec!["S", "U"],
        };
        let ids: Vec<Hash> = pick.iter().map(|n| wid(n)).collect();
        let touched = m.writes().iter().any(|w| pick.contains(&w.session.as_str()));
        if !touched {
            continue;
        }
        let out = m.revert_set(&pick);
        let l = revert_by(&mut store, &ids, &format!("R{i}"), &Scope::Whole, true);
        assert!(l.proof.proven(), "history {i}: {:?}\n{:#?}", l.proof.reasons, m.writes());
        assert_eq!(engine_state(&store), out.state, "history {i}: landed state equals the model\n{:#?}", m.writes());
        reverts += 1;
    }
    assert!(reverts > 80, "reverts run: {reverts}");
}

// ---------------------------------------------------------------- an ordered reference model

/// A second, order-aware reference model: records hold scalar fields and
/// one keyed list `l` in list order. Skip-set replay applies every write
/// not by the set; a list element goes right after the element before it
/// in the version written (first when it is first there); an anchor that
/// cannot be rebuilt (that element missing, or an insertion meeting an
/// element already there) leaves the list as it is now. Absent and empty
/// lists are the same value.
mod om {
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Rec {
        pub p: BTreeMap<String, String>,
        pub l: Vec<(String, String)>,
        /// Representation only: an empty list is kept as `[]`.
        pub empty_present: bool,
    }

    pub type State = BTreeMap<String, Rec>;

    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub enum MP {
        Exists,
        P(String),
        E(String),
    }

    #[derive(Clone, Debug)]
    pub struct W {
        pub seq: usize,
        pub session: String,
        pub rec: String,
        pub path: MP,
        pub before: Option<String>,
        pub after: Option<String>,
    }

    #[derive(Clone, Debug)]
    pub enum Op {
        Insert(String, bool),
        Delete,
        SetP(String, String),
        UnsetP(String),
        LIns(String, String, usize),
        LRem(String, bool),
        LSet(String, String),
    }

    pub struct Model {
        pub snaps: Vec<State>,
        pub writes: Vec<W>,
    }

    fn val(r: Option<&Rec>, p: &MP) -> Option<String> {
        let r = r?;
        match p {
            MP::Exists => Some("present".to_owned()),
            MP::P(n) => r.p.get(n).cloned(),
            MP::E(k) => r.l.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone()),
        }
    }

    fn paths(r: Option<&Rec>) -> Vec<MP> {
        let Some(r) = r else { return Vec::new() };
        let mut out = vec![MP::Exists];
        out.extend(r.p.keys().map(|n| MP::P(n.clone())));
        out.extend(r.l.iter().map(|(k, _)| MP::E(k.clone())));
        out
    }

    impl Model {
        pub fn new(s: State) -> Self {
            Self {
                snaps: vec![s],
                writes: Vec::new(),
            }
        }

        pub fn state(&self) -> &State {
            self.snaps.last().expect("state")
        }

        /// Applies `(session, record, op)` in order as one commit.
        pub fn commit(&mut self, ops: &[(String, String, Op)]) {
            let before = self.state().clone();
            let mut after = before.clone();
            let mut owner: BTreeMap<(String, MP), String> = BTreeMap::new();
            for (s, r, op) in ops {
                let mut own = |p: MP| {
                    owner.insert((r.clone(), p), s.clone());
                };
                match op {
                    Op::Insert(p0, ep) => {
                        let mut rec = Rec::default();
                        rec.p.insert("p0".to_owned(), p0.clone());
                        rec.empty_present = *ep;
                        after.insert(r.clone(), rec);
                        own(MP::Exists);
                        own(MP::P("p0".to_owned()));
                    }
                    Op::Delete => {
                        if let Some(old) = after.remove(r) {
                            for p in paths(Some(&old)) {
                                own(p);
                            }
                        }
                    }
                    Op::SetP(n, v) => {
                        after.get_mut(r).expect("present").p.insert(n.clone(), v.clone());
                        own(MP::P(n.clone()));
                    }
                    Op::UnsetP(n) => {
                        after.get_mut(r).expect("present").p.remove(n);
                        own(MP::P(n.clone()));
                    }
                    Op::LIns(k, v, pos) => {
                        let rec = after.get_mut(r).expect("present");
                        let at = (*pos).min(rec.l.len());
                        rec.l.insert(at, (k.clone(), v.clone()));
                        rec.empty_present = false;
                        own(MP::E(k.clone()));
                    }
                    Op::LRem(k, keep) => {
                        let rec = after.get_mut(r).expect("present");
                        rec.l.retain(|(x, _)| x != k);
                        rec.empty_present = rec.l.is_empty() && *keep;
                        own(MP::E(k.clone()));
                    }
                    Op::LSet(k, v) => {
                        let rec = after.get_mut(r).expect("present");
                        if let Some(slot) = rec.l.iter_mut().find(|(x, _)| x == k) {
                            slot.1 = v.clone();
                        }
                        own(MP::E(k.clone()));
                    }
                }
            }
            let seq = self.snaps.len();
            let recs: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
            for r in recs {
                let mut ps: Vec<MP> = paths(before.get(r));
                ps.extend(paths(after.get(r)));
                ps.sort();
                ps.dedup();
                for p in ps {
                    let (b, a) = (val(before.get(r), &p), val(after.get(r), &p));
                    if b != a {
                        let session = owner.get(&(r.clone(), p.clone())).expect("owned write").clone();
                        self.writes.push(W {
                            seq,
                            session,
                            rec: r.clone(),
                            path: p,
                            before: b,
                            after: a,
                        });
                    }
                }
            }
            self.snaps.push(after);
        }

        /// Skip-set replay (see the module docs).
        pub fn revert(&self, set: &[&str]) -> State {
            let mut world = self.snaps[0].clone();
            let mut broken: BTreeSet<String> = BTreeSet::new();
            for q in 1..self.snaps.len() {
                let snap = &self.snaps[q];
                let recs: BTreeSet<&String> = self.writes.iter().filter(|w| w.seq == q).map(|w| &w.rec).collect();
                for r in recs {
                    let pos = |k: &str| snap.get(r).and_then(|x| x.l.iter().position(|(y, _)| y == k)).map_or(0, |i| i + 1);
                    let mut ws: Vec<&W> = self.writes.iter().filter(|w| w.seq == q && &w.rec == r).collect();
                    ws.sort_by_key(|w| match &w.path {
                        MP::Exists => (0, 0),
                        MP::P(_) => (1, 0),
                        MP::E(k) => (2, if w.after.is_none() { 0 } else { pos(k) }),
                    });
                    let mut fresh = false;
                    for w in ws {
                        if set.contains(&w.session.as_str()) || fresh {
                            continue;
                        }
                        if w.path == MP::Exists {
                            broken.remove(r);
                            match snap.get(r) {
                                Some(v) if w.after.is_some() => {
                                    world.insert(r.clone(), v.clone());
                                    fresh = true;
                                }
                                _ => {
                                    world.remove(r);
                                }
                            }
                            continue;
                        }
                        let Some(rec) = world.get_mut(r) else {
                            if let Some(v) = snap.get(r) {
                                world.insert(r.clone(), v.clone());
                                broken.remove(r);
                                fresh = true;
                            }
                            continue;
                        };
                        match (&w.path, &w.after) {
                            (MP::P(n), Some(v)) => {
                                rec.p.insert(n.clone(), v.clone());
                            }
                            (MP::P(n), None) => {
                                rec.p.remove(n);
                            }
                            (MP::E(_), _) if broken.contains(r) => {}
                            (MP::E(k), None) => rec.l.retain(|(x, _)| x != k),
                            (MP::E(k), Some(v)) => match rec.l.iter().position(|(x, _)| x == k) {
                                Some(i) if w.before.is_some() => rec.l[i].1 = v.clone(),
                                Some(_) => {
                                    broken.insert(r.clone());
                                }
                                None => {
                                    let src = &snap.get(r).expect("written version").l;
                                    let i = src.iter().position(|(x, _)| x == k).expect("element");
                                    let at = if i == 0 { Some(0) } else { rec.l.iter().position(|(y, _)| *y == src[i - 1].0).map(|j| j + 1) };
                                    match at {
                                        Some(j) => rec.l.insert(j, (k.clone(), v.clone())),
                                        None => {
                                            broken.insert(r.clone());
                                        }
                                    }
                                }
                            },
                            (MP::Exists, _) => {}
                        }
                    }
                }
            }
            let now = self.state();
            for r in broken {
                if let Some(rec) = world.get_mut(&r) {
                    rec.l = now.get(&r).map(|x| x.l.clone()).unwrap_or_default();
                }
            }
            world
        }
    }
}

type Norm = BTreeMap<String, (BTreeMap<String, String>, Vec<(String, String)>)>;

fn om_values(r: &om::Rec) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = r.p.iter().map(|(n, v)| (n.clone(), s(v))).collect();
    if !r.l.is_empty() || r.empty_present {
        let items = r.l.iter().map(|(k, v)| Value::Map(vec![("_k".to_owned(), s(k)), ("v".to_owned(), s(v))])).collect();
        out.push(("l".to_owned(), Value::List(items)));
    }
    out
}

fn om_norm_model(st: &om::State) -> Norm {
    st.iter().map(|(id, r)| (id.clone(), (r.p.clone(), r.l.clone()))).collect()
}

fn om_norm_engine(st: &Store) -> Norm {
    let mut out = Norm::new();
    for (id, rec) in st.tables.get(TABLE).into_iter().flatten() {
        let mut p = BTreeMap::new();
        let mut l = Vec::new();
        for f in &rec.fields {
            match &f.value {
                Value::List(items) => {
                    for it in items {
                        let Value::Map(pairs) = it else { panic!("item") };
                        let get = |n: &str| pairs.iter().find(|(k, _)| k == n).map(|(_, v)| text(v)).expect("entry");
                        l.push((get("_k"), get("v")));
                    }
                }
                v => {
                    p.insert(f.name.clone(), text(v));
                }
            }
        }
        out.insert(id.clone(), (p, l));
    }
    out
}

/// Commits the model's last commit on the engine, with an attribution
/// object giving each record and field the model's owner.
fn om_sync(st: &mut Store, m: &om::Model, default: &str) {
    let state = m.state();
    let seq = m.snaps.len() - 1;
    let mut changes = Vec::new();
    let ids: BTreeSet<String> =
        state.keys().cloned().chain(st.tables.get(TABLE).into_iter().flat_map(|t| t.keys().cloned())).collect();
    for id in ids {
        let k = (TABLE.to_owned(), id.clone());
        let prev = st.get(&k).cloned();
        let next = match state.get(&id) {
            None => None,
            Some(r) => {
                let values = om_values(r);
                let mut fresh = Vec::new();
                for _ in 0..=values.len() {
                    fresh.push(st.fresh());
                }
                let mut it = fresh.into_iter();
                Some(Record::from_values(TABLE, &id, values, prev.as_ref(), &mut || Ok(it.next().expect("nonce"))).expect("record"))
            }
        };
        if next != prev {
            changes.push((k, next));
        }
    }
    let mut entries = Vec::new();
    let writes: Vec<&om::W> = m.writes.iter().filter(|w| w.seq == seq).collect();
    let recs: BTreeSet<&String> = writes.iter().map(|w| &w.rec).collect();
    for r in recs {
        let ws: Vec<&&om::W> = writes.iter().filter(|w| &w.rec == r).collect();
        let record = ws.iter().find(|w| w.path == om::MP::Exists).map(|w| w.session.clone());
        let inherited = record.clone().unwrap_or_else(|| default.to_owned());
        if let Some(o) = &record
            && o != default
        {
            entries.push(AttribEntry {
                table: TABLE.to_owned(),
                id: r.clone(),
                field: String::new(),
                session: wid(o),
            });
        }
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for w in &ws {
            match &w.path {
                om::MP::P(n) => {
                    fields.insert(n.clone(), w.session.clone());
                }
                om::MP::E(_) => {
                    fields.insert("l".to_owned(), w.session.clone());
                }
                om::MP::Exists => {}
            }
        }
        for (f, o) in fields {
            if o != inherited {
                entries.push(AttribEntry {
                    table: TABLE.to_owned(),
                    id: r.clone(),
                    field: f,
                    session: wid(&o),
                });
            }
        }
    }
    st.commit(wid(default), &changes, &entries);
}

fn om_start(rng: &mut Rng) -> om::State {
    let mut start = om::State::new();
    for r in 0..3 {
        let mut rec = om::Rec::default();
        rec.p.insert("p0".to_owned(), format!("{}", rng.below(3)));
        let mut pool: Vec<u64> = (1..=5).collect();
        for _ in 0..rng.below(4) {
            let i = rng.below(pool.len() as u64) as usize;
            let k = pool.remove(i);
            let at = rng.below(rec.l.len() as u64 + 1) as usize;
            rec.l.insert(at, (format!("aaaaaaaaaaaa-{k}"), format!("{}", rng.below(3))));
        }
        rec.empty_present = rec.l.is_empty() && rng.below(2) == 0;
        start.insert(format!("r{r}"), rec);
    }
    start
}

/// One random commit: 1 to 3 operations, possibly by different sessions;
/// the list of one record has one session per commit, a deleted record
/// nothing else, and no key is removed and put back in one commit.
fn om_ops(rng: &mut Rng, state: &om::State) -> Vec<(String, String, om::Op)> {
    let mut cur = state.clone();
    let mut out = Vec::new();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut deleted: BTreeSet<String> = BTreeSet::new();
    let mut list_owner: BTreeMap<String, String> = BTreeMap::new();
    let mut removed: BTreeSet<(String, String)> = BTreeSet::new();
    for _ in 0..rng.below(3) + 1 {
        let r = format!("r{}", rng.below(4));
        if deleted.contains(&r) {
            continue;
        }
        let mut s = NAMES[rng.below(3) as usize].to_owned();
        let op = match cur.get(&r) {
            None => om::Op::Insert(format!("{}", rng.below(3)), rng.below(2) == 0),
            Some(rec) => match rng.below(8) {
                0 if !touched.contains(&r) => om::Op::Delete,
                1 => om::Op::SetP(format!("p{}", rng.below(2)), format!("{}", rng.below(3))),
                2 if !rec.p.is_empty() => {
                    let names: Vec<&String> = rec.p.keys().collect();
                    om::Op::UnsetP(names[rng.below(names.len() as u64) as usize].clone())
                }
                3..=5 => {
                    let free: Vec<String> = (1..=5)
                        .map(|k| format!("aaaaaaaaaaaa-{k}"))
                        .filter(|k| !rec.l.iter().any(|(x, _)| x == k) && !removed.contains(&(r.clone(), k.clone())))
                        .collect();
                    if free.is_empty() {
                        continue;
                    }
                    let k = free[rng.below(free.len() as u64) as usize].clone();
                    om::Op::LIns(k, format!("{}", rng.below(3)), rng.below(rec.l.len() as u64 + 1) as usize)
                }
                6 if !rec.l.is_empty() => {
                    let k = rec.l[rng.below(rec.l.len() as u64) as usize].0.clone();
                    om::Op::LRem(k, rng.below(2) == 0)
                }
                7 if !rec.l.is_empty() => {
                    let k = rec.l[rng.below(rec.l.len() as u64) as usize].0.clone();
                    om::Op::LSet(k, format!("{}", rng.below(3)))
                }
                _ => om::Op::SetP("p0".to_owned(), format!("{}", rng.below(3))),
            },
        };
        match &op {
            om::Op::LIns(..) | om::Op::LRem(..) | om::Op::LSet(..) => {
                s = list_owner.entry(r.clone()).or_insert(s).clone();
            }
            _ => {}
        }
        if let om::Op::LRem(k, _) = &op {
            removed.insert((r.clone(), k.clone()));
        }
        if let om::Op::Delete = op {
            deleted.insert(r.clone());
        }
        touched.insert(r.clone());
        let mut m = om::Model::new(cur.clone());
        let one = (s, r, op);
        m.commit(std::slice::from_ref(&one));
        cur = m.state().clone();
        out.push(one);
    }
    out
}

/// `n` random histories from `seed` on the ordered model and the engine:
/// list order not by key, several sessions in one commit, several
/// operations, lists emptied and refilled (kept as `[]` or left out). Each
/// revert of one or two sessions: the check proves the planner's candidate
/// and the landed state equals the model.
fn ordered_random(seed: u64, n: usize) -> (usize, usize) {
    let mut rng = Rng(seed);
    let (mut reverts, mut list_conflicts) = (0, 0);
    for i in 0..n {
        let start = om_start(&mut rng);
        let mut store = Store::new(&NAMES);
        let mut m = om::Model::new(start.clone());
        {
            // The genesis commit: every record by `init`.
            let ids: Vec<(String, om::Rec)> = start.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let mut changes = Vec::new();
            for (id, r) in ids {
                let values = om_values(&r);
                let mut fresh = Vec::new();
                for _ in 0..=values.len() {
                    fresh.push(store.fresh());
                }
                let mut it = fresh.into_iter();
                let rec = Record::from_values(TABLE, &id, values, None, &mut || Ok(it.next().expect("nonce"))).expect("record");
                changes.push(((TABLE.to_owned(), id), Some(rec)));
            }
            store.commit(wid("init"), &changes, &[]);
        }
        for _ in 0..rng.below(7) + 2 {
            let ops = om_ops(&mut rng, m.state());
            if ops.is_empty() {
                continue;
            }
            m.commit(&ops);
            om_sync(&mut store, &m, &ops[0].0);
        }
        let pick: Vec<&str> = match rng.below(4) {
            0 => vec!["S"],
            1 => vec!["T"],
            2 => vec!["U"],
            _ => vec!["S", "T"],
        };
        if !m.writes.iter().any(|w| pick.contains(&w.session.as_str())) {
            continue;
        }
        let want = om_norm_model(&m.revert(&pick));
        let ids: Vec<Hash> = pick.iter().map(|n| wid(n)).collect();
        let ctx = format!("seed {seed} history {i} revert {pick:?}\nsnaps {:?}\nwrites {:?}", m.snaps, m.writes);
        CONTEXT.with(|c| *c.borrow_mut() = ctx.clone());
        let l = revert_by(&mut store, &ids, &format!("R{i}"), &Scope::Whole, true);
        assert!(l.proof.proven(), "{ctx}: {:?}", l.proof.reasons);
        assert_eq!(om_norm_engine(&store), want, "{ctx}");
        assert_eq!(l.plan.unprovable, l.proof.unprovable, "seed {seed} history {i}: unproven lists");
        if l.plan.unprovable.iter().any(|(_, p)| *p == Path::Field("l".into())) {
            list_conflicts += 1;
        }
        reverts += 1;
    }
    (reverts, list_conflicts)
}

#[test]
fn ordered_random_a() {
    let (n, c) = ordered_random(0x5eed_0001, 2_500);
    eprintln!("ordered random a: {n} reverts, {c} lists left by anchor");
    assert!(n > 1_500);
}

#[test]
fn ordered_random_b() {
    let (n, c) = ordered_random(0x5eed_0002, 2_500);
    eprintln!("ordered random b: {n} reverts, {c} lists left by anchor");
    assert!(n > 1_500);
}

#[test]
fn ordered_random_c() {
    let (n, c) = ordered_random(0x5eed_0003, 2_500);
    eprintln!("ordered random c: {n} reverts, {c} lists left by anchor");
    assert!(n > 1_500);
}

#[test]
fn ordered_random_d() {
    let (n, c) = ordered_random(0x5eed_0004, 2_500);
    eprintln!("ordered random d: {n} reverts, {c} lists left by anchor");
    assert!(n > 1_500);
}

// ---------------------------------------------------------------- small fixtures

fn rec(id: &str, pairs: &[(&str, Value)], st: &mut Store) -> Record {
    Record {
        table: TABLE.to_owned(),
        id: id.to_owned(),
        fields: pairs
            .iter()
            .map(|(n, v)| Field {
                name: (*n).to_owned(),
                nonce: st.fresh(),
                value: v.clone(),
            })
            .collect(),
    }
}

/// `prev` with field `name` set (a fresh nonce when the value changes).
fn with(prev: &Record, name: &str, v: Value, st: &mut Store) -> Record {
    let mut values: Vec<(String, Value)> = prev.fields.iter().map(|f| (f.name.clone(), f.value.clone())).collect();
    match values.iter_mut().find(|(n, _)| n == name) {
        Some(slot) => slot.1 = v,
        None => values.push((name.to_owned(), v)),
    }
    let n = st.fresh();
    Record::from_values(TABLE, &prev.id, values, Some(prev), &mut || Ok(n)).expect("record")
}

fn k(id: &str) -> Key {
    (TABLE.to_owned(), id.to_owned())
}

/// S: 0→1, T: 1→2, S: 2→3 and an untouched record; returns the store.
fn s_t_s() -> Store {
    let mut st = Store::new(&["S", "T", "U"]);
    let a = rec("a", &[("w", s("0")), ("x", s("keep"))], &mut st);
    let b = rec("b", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone())), (k("b"), Some(b))], &[]);
    let mut cur = a;
    for (who, v) in [("S", "1"), ("T", "2"), ("S", "3")] {
        cur = with(&cur, "w", s(v), &mut st);
        st.commit(wid(who), &[(k("a"), Some(cur.clone()))], &[]);
    }
    st
}

fn value(st: &Store, id: &str, f: &str) -> Option<Value> {
    st.get(&k(id)).and_then(|r| r.field(f)).cloned()
}

#[test]
fn s_t_s_gives_the_other_sessions_value_and_lands() {
    let mut st = s_t_s();
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.conflicts(), vec![(k("a"), Path::Field("w".into()))]);
    assert_eq!(value(&st, "a", "w"), Some(s("2")));
    assert_eq!(l.plan.baseline_seq, 1, "the commit before S's first write");
    assert_eq!(l.m.revert_sessions, vec![wid("S")]);
    assert!(l.proof.exceptions(false).revert_proven);
}

// ---------------------------------------------------------------- tampered candidates

fn tampered(st: &Store, by: &str, base_ops: &[WriteOp], f: impl FnOnce(&mut Vec<WriteOp>)) -> Materialized {
    let mut ops = vec![header_op(by)];
    ops.extend(base_ops.iter().cloned());
    f(&mut ops);
    guard::materialize(&st.base(), &ops, Committer::Local(rid(by))).expect("materialize")
}

#[test]
fn a_candidate_with_a_wrong_value_a_missing_change_or_an_outside_change_is_not_proven() {
    let mut st = s_t_s();
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven());
    // A value the derivation does not give (the current 3: the old rule).
    let a = st.get(&k("a")).cloned().expect("a");
    let wrong = tampered(&st, "R", &l.ops, |ops| {
        ops.retain(|o| !matches!(o, WriteOp::Replace(..)));
    });
    let p = check_with(&st, &[wid("S")], &Scope::Whole, &wrong, &[]);
    assert_eq!(p.reasons, vec![NotProven::Mismatch(k("a"), Path::Field("w".into()))]);
    // A change outside the derived records.
    let b = st.get(&k("b")).cloned().expect("b");
    let mut st2 = s_t_s();
    let b2 = with(&b, "w", s("9"), &mut st2);
    let outside = tampered(&st, "R", &l.ops, |ops| ops.push(WriteOp::Replace(k("b"), Version::Full(b2))));
    let p = check_with(&st, &[wid("S")], &Scope::Whole, &outside, &[]);
    assert_eq!(p.reasons, vec![NotProven::OutOfScope(k("b"))]);
    assert_eq!(p.codes(), vec!["out-of-scope"]);
    // The old rule's value (keep S's 3) under another nonce is still a mismatch.
    let keep = with(&a, "w", s("3"), &mut st2);
    let old_rule = tampered(&st, "R", &l.ops, |ops| {
        for o in ops.iter_mut() {
            if let WriteOp::Replace(_, v) = o {
                *v = Version::Full(keep.clone());
            }
        }
    });
    assert!(!check_with(&st, &[wid("S")], &Scope::Whole, &old_rule, &[]).proven());
    // A marker for another session, or no marker.
    let no_marker = tampered(&st, "R", &l.ops, |ops| ops.retain(|o| !matches!(o, WriteOp::Insert((t, _), _) if t == "_reverts")));
    assert_eq!(check_with(&st, &[wid("S")], &Scope::Whole, &no_marker, &[]).reasons, vec![NotProven::Markers]);
    // An attribution entry on a plain revert.
    let attrib = [AttribEntry {
        table: TABLE.to_owned(),
        id: "a".to_owned(),
        field: "w".to_owned(),
        session: wid("T"),
    }];
    let p = check_with(&st, &[wid("S")], &Scope::Whole, &l.m, &attrib);
    assert_eq!(p.codes(), vec!["attribution-mismatch"]);
    // The local entry aborts when its own candidate does not check.
    let snap = st.snapshot();
    let set = RevertSet::new(&*snap, [wid("S")]).expect("set");
    let e = revert::check_local(&*snap, &set, &Scope::Whole, &BTreeSet::new(), &wrong, &[]).expect_err("abort");
    assert_eq!(e.code(), "Invalid");
}

// ---------------------------------------------------------------- masked `_reverts` (T1b vector)

fn t1b_nonce(seed: u8, i: usize) -> Nonce {
    let mut n = [seed; 16];
    n[15] = u8::try_from(i).expect("small");
    n
}

fn t1b_header_r() -> Record {
    let session = Session {
        actor: "kim".to_owned(),
        parent: None,
        kind: SessionKind::Revert,
        grant: None,
        instruction_ref: "undo".to_owned(),
        instruction_hash: Hash([0x01; 32]),
        tool: "cli".to_owned(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1_700_000_000_000,
    };
    let mut i = 0;
    session
        .to_record(&mut || {
            i += 1;
            Ok(t1b_nonce(0xC0, i - 1))
        })
        .expect("header")
}

fn t1b_revert_ops() -> Vec<WriteOp> {
    let head = t1b_header_r();
    let by = parse_hex(&head.id).expect("hex");
    let rv = Revert {
        session: Hash([0x77; 32]),
        by_session: by,
        reason: "mistake".to_owned(),
    };
    let mut i = 0;
    let r = rv
        .to_record(&mut || {
            i += 1;
            Ok(t1b_nonce(0xD0, i - 1))
        })
        .expect("revert");
    vec![
        WriteOp::Insert((head.table.clone(), head.id.clone()), Version::Full(head)),
        WriteOp::Insert(("_reverts".to_owned(), r.id.clone()), Version::Full(r)),
        WriteOp::Insert(("_reverts".to_owned(), "66".repeat(32)), Version::Masked(Hash([0x66; 32]))),
    ]
}

#[test]
fn a_masked_reverts_row_is_never_lowered() {
    let by = parse_hex(&t1b_header_r().id).expect("hex");
    let m = guard::materialize(&Snapshot::new(), &t1b_revert_ops(), Committer::Local(by)).expect("materialize");
    assert!(!m.revert_semantics, "the T1b vector");
    let st = Store::new(&[]);
    let snap = st.snapshot();
    let set = RevertSet::new(&*snap, [Hash([0x77; 32])]).expect("set");
    let p = revert::check(&*snap, &set, &Scope::Whole, &BTreeSet::new(), &m, &[]).expect("check");
    assert_eq!(p.reasons, vec![NotProven::RevertsRowUnreadable]);
    assert!(!p.exceptions(false).revert_proven);
    let hint = Op {
        kind: OpKind::Revert,
        params: vec![Hash([0x77; 32])],
        entry: Entry::RevertSessions,
        args: OpArgs::None,
    };
    let p = revert::replay_demotion(&*snap, &m, &[], Some(&hint), &BTreeSet::new()).expect("demotion");
    assert_eq!(p.codes(), vec!["reverts-row-unreadable"]);
    // Without the masked row the same step is proven.
    let ok: Vec<WriteOp> = t1b_revert_ops().into_iter().take(2).collect();
    let m = guard::materialize(&Snapshot::new(), &ok, Committer::Local(by)).expect("materialize");
    assert!(revert::check(&*snap, &set, &Scope::Whole, &BTreeSet::new(), &m, &[]).expect("check").proven());
}

// ---------------------------------------------------------------- replay lowering needs a hint

fn revert_hint(params: Vec<Hash>) -> Op {
    Op {
        kind: OpKind::Revert,
        params,
        entry: Entry::RevertSessions,
        args: OpArgs::None,
    }
}

#[test]
fn replay_lowering_needs_a_matching_hint() {
    let mut st = s_t_s();
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    let snap = st.snapshot();
    let none = revert::replay_demotion(&*snap, &l.m, &[], None, &BTreeSet::new()).expect("demotion");
    assert_eq!(none.codes(), vec!["hint-missing"]);
    assert!(!none.exceptions(false).revert_proven);
    let other = revert::replay_demotion(&*snap, &l.m, &[], Some(&revert_hint(vec![wid("T")])), &BTreeSet::new())
        .expect("demotion");
    assert_eq!(other.codes(), vec!["hint-mismatch"]);
    let undelete = Op {
        kind: OpKind::Revert,
        params: vec![wid("S")],
        entry: Entry::Undelete,
        args: OpArgs::Undelete(vec![(TABLE.to_owned(), "a".to_owned(), Hash([1; 32]))]),
    };
    assert_eq!(
        revert::replay_demotion(&*snap, &l.m, &[], Some(&undelete), &BTreeSet::new()).expect("d").codes(),
        vec!["hint-mismatch"]
    );
    let ok = revert::replay_demotion(&*snap, &l.m, &[], Some(&revert_hint(vec![wid("S")])), &BTreeSet::new())
        .expect("demotion");
    assert!(ok.proven(), "{:?}", ok.reasons);
    // The hint fits but the step's data does not.
    let wrong = tampered(&st, "R", &l.ops, |ops| ops.retain(|o| !matches!(o, WriteOp::Replace(..))));
    let p = revert::replay_demotion(&*snap, &wrong, &[], Some(&revert_hint(vec![wid("S")])), &BTreeSet::new())
        .expect("demotion");
    assert_eq!(p.codes(), vec!["path-mismatch"]);
}

#[test]
fn restore_at_and_undelete_hints_are_derived_and_checked() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let t0 = st.time;
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    st.commit(wid("T"), &[(k("a"), None)], &[]);
    let snap = st.snapshot();
    // undelete back to the version before the deletion.
    let hint = Op {
        kind: OpKind::Work,
        params: Vec::new(),
        entry: Entry::Undelete,
        args: OpArgs::Undelete(vec![(TABLE.to_owned(), "a".to_owned(), a1.hash().expect("h"))]),
    };
    let land = |r: &Record| {
        guard::materialize(
            &st.base(),
            &[header_op("Q"), WriteOp::Insert(k("a"), Version::Full(r.clone()))],
            Committer::Local(rid("Q")),
        )
        .expect("materialize")
    };
    assert!(revert::replay_demotion(&*snap, &land(&a1), &[], Some(&hint), &BTreeSet::new()).expect("d").proven());
    assert_eq!(
        revert::replay_demotion(&*snap, &land(&a), &[], Some(&hint), &BTreeSet::new()).expect("d").codes(),
        vec!["path-mismatch"]
    );
    // restore_at T0 gives the first version.
    let at = Op {
        kind: OpKind::Work,
        params: Vec::new(),
        entry: Entry::RestoreAt,
        args: OpArgs::RestoreAt {
            at_ms: t0,
            keys: vec![(TABLE.to_owned(), "a".to_owned())],
        },
    };
    // a restore-at's one header declares exactly what
    // it writes; the undeclared header above is not one.
    assert!(!revert::replay_demotion(&*snap, &land(&a), &[], Some(&at), &BTreeSet::new()).expect("d").proven());
    let mut declaring = rheader("Q2");
    declaring.touched = vec![k("a")];
    let mut i = 0u32;
    let declaring_rec = declaring
        .to_record(&mut || {
            i += 1;
            let d = cretula::hash::sha256::sha256(format!("restore-nonce/{i}").as_bytes());
            let mut n = [0u8; 16];
            n.copy_from_slice(&d[..16]);
            Ok(n)
        })
        .expect("header");
    let land = |r: &Record| {
        guard::materialize(
            &st.base(),
            &[
                WriteOp::Insert((commit::SESSIONS_TABLE.to_owned(), declaring_rec.id.clone()), Version::Full(declaring_rec.clone())),
                WriteOp::Insert(k("a"), Version::Full(r.clone())),
            ],
            Committer::Local(declaring.id().expect("id")),
        )
        .expect("materialize")
    };
    assert!(revert::replay_demotion(&*snap, &land(&a), &[], Some(&at), &BTreeSet::new()).expect("d").proven());
    assert!(!revert::replay_demotion(&*snap, &land(&a1), &[], Some(&at), &BTreeSet::new()).expect("d").proven());
    // A held version cannot be proven: the key stays as it is and is listed.
    let held = BTreeSet::from([a.hash().expect("h")]);
    let p = revert::replay_demotion(&*snap, &land(&a), &[], Some(&at), &held).expect("d");
    assert_eq!(p.codes(), vec!["path-mismatch"]);
    assert_eq!(p.unprovable, vec![(k("a"), Path::Exists)]);
}

// ---------------------------------------------------------------- what cannot be proven

/// T's value of `w` is only in a masked version: `w` keeps its current
/// value and is listed; rewriting it is not proven.
#[test]
fn a_value_only_in_a_masked_version_is_left_and_listed() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with(&a1, "w", s("secret"), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2.clone()))], &[]);
    let a3 = with(&a2, "x", s("1"), &mut st);
    let a3 = with(&a3, "w", s("3"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a3.clone()))], &[]);
    st.mask(&a2.hash().expect("h"));
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.unprovable, vec![(k("a"), Path::Field("w".into()))]);
    assert_eq!(l.proof.unprovable, l.plan.unprovable, "both algorithms list the same paths");
    let Outcome::Write(r) = &l.plan.records[0].outcome else { panic!("write") };
    assert_eq!(r.field("w"), Some(&s("3")), "w is left as it is");
    assert_eq!(r.field("x"), Some(&s("0")), "x is reverted");
    // A candidate that rewrites the unprovable path is not proven.
    let mut st2 = Store::new(&[]);
    let forged = with(r, "w", s("0"), &mut st2);
    let bad = tampered(&st, "R", &l.ops, |ops| {
        for o in ops.iter_mut() {
            if let WriteOp::Replace(_, v) = o {
                *v = Version::Full(forged.clone());
            }
        }
    });
    let p = check_with(&st, &[wid("S")], &Scope::Whole, &bad, &[]);
    assert_eq!(p.reasons, vec![NotProven::Mismatch(k("a"), Path::Field("w".into()))]);
}

/// The whole record only in a masked version: it is left and listed.
#[test]
fn a_record_whose_base_is_masked_and_current_unreadable_is_left() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    st.mask(&a.hash().expect("h"));
    st.mask(&a1.hash().expect("h"));
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.records[0].outcome, Outcome::Keep);
    assert_eq!(l.plan.unprovable, vec![(k("a"), Path::Exists), (k("a"), Path::Field("w".into()))]);
    assert!(l.ops.iter().all(|o| !matches!(o, WriteOp::Replace(..) | WriteOp::Delete(_))));
}

/// T's only version of the
/// record is masked and S deleted it. No field can be proven, so the record
/// stays absent and is listed with `Exists`; no empty record is rebuilt,
/// and both algorithms agree.
#[test]
fn an_absent_record_with_no_provable_field_stays_absent() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("secret"))], &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a.clone()))], &[]);
    st.commit(wid("S"), &[(k("a"), None)], &[]);
    st.mask(&a.hash().expect("h"));
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.records[0].outcome, Outcome::Keep);
    assert_eq!(l.plan.unprovable, vec![(k("a"), Path::Exists), (k("a"), Path::Field("w".into()))]);
    assert_eq!(l.proof.unprovable, l.plan.unprovable, "both algorithms list the same paths");
    assert!(l.ops.iter().all(|o| !matches!(o, WriteOp::Insert((t, _), _) if t == TABLE)), "no empty record is written");
    assert!(st.get(&k("a")).is_none(), "the record stays absent");
    // A candidate that rebuilds the empty record is not proven.
    let empty = Record { table: TABLE.to_owned(), id: "a".to_owned(), fields: Vec::new() };
    let mut st2 = Store::new(&["S", "T"]);
    let b = rec("a", &[("w", s("secret"))], &mut st2);
    st2.commit(wid("T"), &[(k("a"), Some(b.clone()))], &[]);
    st2.commit(wid("S"), &[(k("a"), None)], &[]);
    st2.mask(&b.hash().expect("h"));
    let forged = tampered(&st2, "R", &[], |ops| ops.push(WriteOp::Insert(k("a"), Version::Full(empty.clone()))));
    let p = check_with(&st2, &[wid("S")], &Scope::Whole, &forged, &[]);
    assert!(p.reasons.contains(&NotProven::Mismatch(k("a"), Path::Exists)), "{:?}", p.reasons);
}

/// The record is absent now, `a`'s value
/// is in a readable version and only `b`'s is masked. The record comes
/// back with `a` alone and `b` listed; no `Exists`, and both algorithms
/// agree.
#[test]
fn an_absent_record_with_one_provable_field_comes_back_with_it() {
    let mut st = Store::new(&["S", "T"]);
    let v1 = rec("a", &[("a", s("x")), ("b", s("s1"))], &mut st);
    st.commit(wid("T"), &[(k("a"), Some(v1.clone()))], &[]);
    let v2 = with(&v1, "b", s("s2"), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(v2.clone()))], &[]);
    st.commit(wid("S"), &[(k("a"), None)], &[]);
    st.mask(&v2.hash().expect("h"));
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    let Outcome::Write(r) = &l.plan.records[0].outcome else { panic!("write: {:?}", l.plan.records[0].outcome) };
    assert_eq!(r.field("a"), Some(&s("x")));
    assert_eq!(r.field("b"), None);
    assert_eq!(l.plan.unprovable, vec![(k("a"), Path::Field("b".into()))]);
    assert_eq!(l.proof.unprovable, l.plan.unprovable, "both algorithms list the same paths");
    assert_eq!(value(&st, "a", "a"), Some(s("x")));
}

// ---------------------------------------------------------------- batches by record

#[test]
fn batches_are_cut_by_record_and_only_the_last_writes_markers() {
    let mut st = Store::new(&["S", "T"]);
    let mut recs = Vec::new();
    for id in ["a", "b", "c"] {
        recs.push(rec(id, &[("w", s("0"))], &mut st));
    }
    st.commit(wid("init"), &recs.iter().map(|r| (k(&r.id), Some(r.clone()))).collect::<Vec<_>>(), &[]);
    let mut ch = Vec::new();
    for r in &recs {
        let n = with(r, "w", s("1"), &mut st);
        ch.push((k(&r.id), Some(n)));
    }
    st.commit(wid("S"), &ch, &[]);
    let first = Scope::Batch {
        records: BTreeSet::from([k("a"), k("b")]),
        last: false,
    };
    let l = revert_by(&mut st, &[wid("S")], "R1", &first, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.progress, (0, 3));
    assert!(!l.plan.markers);
    assert!(l.m.revert_sessions.is_empty(), "no marker before the last batch");
    // A closing batch while c still differs is refused by the planner and the check.
    let early = Scope::Batch {
        records: BTreeSet::from([k("a")]),
        last: true,
    };
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [wid("S")]).expect("set");
        let mut n = || Ok([9u8; 16]);
        assert!(revert::plan(&*snap, &set, &early, &BTreeSet::new(), &rid("R2"), &mut n).is_err());
    }
    let markers_only = tampered(&st, "R2", &[], |ops| {
        let rv = Revert {
            session: wid("S"),
            by_session: rid("R2"),
            reason: "mistake".to_owned(),
        };
        let r = rv.to_record(&mut || Ok([3u8; 16])).expect("record");
        ops.push(WriteOp::Insert(("_reverts".to_owned(), r.id.clone()), Version::Full(r)));
    });
    let p = check_with(&st, &[wid("S")], &early, &markers_only, &[]);
    assert_eq!(p.reasons, vec![NotProven::Remaining(1)]);
    // Markers in a batch that is not the last are refused.
    let not_last = Scope::Batch {
        records: BTreeSet::from([k("c")]),
        last: false,
    };
    let p = check_with(&st, &[wid("S")], &not_last, &markers_only, &[]);
    assert!(p.reasons.contains(&NotProven::Markers), "{:?}", p.reasons);
    // The closing batch.
    let last = Scope::Batch {
        records: BTreeSet::from([k("c")]),
        last: true,
    };
    let l = revert_by(&mut st, &[wid("S")], "R3", &last, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.progress, (2, 3), "a and b are done: partial 2 of 3");
    assert!(l.plan.markers);
    for id in ["a", "b", "c"] {
        assert_eq!(value(&st, id, "w"), Some(s("0")));
    }
    // A batch candidate that also touches a record outside the batch.
    let mut st = Store::new(&["S"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    let b = rec("b", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone())), (k("b"), Some(b.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    let b1 = with(&b, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1)), (k("b"), Some(b1))], &[]);
    let only_a = Scope::Batch {
        records: BTreeSet::from([k("a")]),
        last: false,
    };
    let both = tampered(&st, "R", &[], |ops| {
        ops.push(WriteOp::Replace(k("a"), Version::Full(a.clone())));
        ops.push(WriteOp::Replace(k("b"), Version::Full(b.clone())));
    });
    assert_eq!(check_with(&st, &[wid("S")], &only_a, &both, &[]).reasons, vec![NotProven::OutOfScope(k("b"))]);
}

// ---------------------------------------------------------------- revert of a revert

#[test]
fn revert_of_a_revert_gives_writes_back_and_its_revert_only_moves_markers() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with(&a1, "x", s("1"), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2))], &[]);
    let r1 = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(r1.proof.proven());
    assert_eq!(value(&st, "a", "w"), Some(s("0")));
    // Revert of R: w back to 1, owned by S again; S's marker removed; R's added.
    let r2 = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, true);
    assert!(r2.proof.proven(), "{:?}", r2.proof.reasons);
    assert_eq!(value(&st, "a", "w"), Some(s("1")));
    assert_eq!(value(&st, "a", "x"), Some(s("1")));
    let snap = st.snapshot();
    let ws = history::path_writes(&*snap, TABLE, "a", &Path::Field("w".into())).expect("writes");
    assert_eq!(ws.last().map(|w| w.session), Some(wid("S")), "the restored write belongs to S");
    let reverts = st.tables.get("_reverts").cloned().unwrap_or_default();
    let rows: Vec<Revert> = reverts.values().map(|r| Revert::from_record(r).expect("revert")).collect();
    assert_eq!(rows.len(), 1);
    assert_eq!((rows[0].session, rows[0].by_session), (rid("R"), rid("X")));
    drop(snap);
    // Revert of X (the un-revert): only the markers move; data stays.
    let before = st.tables.get(TABLE).cloned();
    let r3 = revert_by(&mut st, &[rid("X")], "Y", &Scope::Whole, true);
    assert!(r3.proof.proven(), "{:?}", r3.proof.reasons);
    assert_eq!(st.tables.get(TABLE).cloned(), before, "data does not change");
    let rows: BTreeSet<(Hash, Hash)> = st
        .tables
        .get("_reverts")
        .expect("reverts")
        .values()
        .map(|r| Revert::from_record(r).expect("revert"))
        .map(|r| (r.session, r.by_session))
        .collect();
    // S's marker is back, R is no longer reverted, X is.
    assert_eq!(rows, BTreeSet::from([(wid("S"), rid("R")), (rid("X"), rid("Y"))]));
    assert!(r3.plan.attribution.is_empty());
}

#[test]
fn a_wrong_owner_of_a_restored_write_is_not_proven() {
    let mut st = Store::new(&["S"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    let l = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, false);
    assert!(l.proof.proven());
    assert_eq!(
        l.plan.attribution,
        vec![AttribEntry {
            table: TABLE.to_owned(),
            id: "a".to_owned(),
            field: "w".to_owned(),
            session: wid("S"),
        }]
    );
    let p = check_with(&st, &[rid("R")], &Scope::Whole, &l.m, &[]);
    assert_eq!(p.reasons, vec![NotProven::Attribution(k("a"), "w".to_owned())]);
}

/// Elements of one list owned by S and by T, reverted together and then
/// un-reverted: the values come back, the field goes to the running
/// session, and the collapse is listed.
#[test]
fn elements_of_one_list_with_two_owners_collapse_to_the_runner() {
    let el = |key: &str, v: &str| Value::Map(vec![("_k".into(), s(key)), ("v".into(), s(v))]);
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("l", Value::List(vec![el("aaaaaaaaaaaa-1", "0"), el("aaaaaaaaaaaa-2", "0")]))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "l", Value::List(vec![el("aaaaaaaaaaaa-1", "s"), el("aaaaaaaaaaaa-2", "0")]), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with(&a1, "l", Value::List(vec![el("aaaaaaaaaaaa-1", "s"), el("aaaaaaaaaaaa-2", "t")]), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2.clone()))], &[]);
    let r = revert_by(&mut st, &[wid("S"), wid("T")], "R", &Scope::Whole, true);
    assert!(r.proof.proven(), "{:?}", r.proof.reasons);
    assert_eq!(st.get(&k("a")).and_then(|x| x.field("l")).cloned(), a.field("l").cloned());
    let x = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, true);
    assert!(x.proof.proven(), "{:?}", x.proof.reasons);
    assert_eq!(st.get(&k("a")).and_then(|x| x.field("l")).cloned(), a2.field("l").cloned());
    assert_eq!(x.plan.collapsed, vec![(k("a"), "l".to_owned())]);
    assert!(x.plan.attribution.is_empty(), "the whole field goes to the runner");
    // Giving the field to S is not what the derivation says.
    let wrong = [AttribEntry {
        table: TABLE.to_owned(),
        id: "a".to_owned(),
        field: "l".to_owned(),
        session: wid("S"),
    }];
    let mut s2 = Store::new(&["S", "T"]);
    let a = rec("a", &[("l", Value::List(vec![el("aaaaaaaaaaaa-1", "0"), el("aaaaaaaaaaaa-2", "0")]))], &mut s2);
    s2.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "l", Value::List(vec![el("aaaaaaaaaaaa-1", "s"), el("aaaaaaaaaaaa-2", "0")]), &mut s2);
    s2.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with(&a1, "l", Value::List(vec![el("aaaaaaaaaaaa-1", "s"), el("aaaaaaaaaaaa-2", "t")]), &mut s2);
    s2.commit(wid("T"), &[(k("a"), Some(a2))], &[]);
    revert_by(&mut s2, &[wid("S"), wid("T")], "R", &Scope::Whole, true);
    let l = revert_by(&mut s2, &[rid("R")], "X", &Scope::Whole, false);
    assert!(l.proof.proven());
    let p = check_with(&s2, &[rid("R")], &Scope::Whole, &l.m, &wrong);
    assert_eq!(p.reasons, vec![NotProven::Attribution(k("a"), "l".to_owned())]);
}

// ---------------------------------------------------------------- revert edge cases

fn el(key: &str, v: &str) -> Value {
    Value::Map(vec![("_k".into(), s(key)), ("v".into(), s(v))])
}

const K1: &str = "aaaaaaaaaaaa-1";
const K3: &str = "aaaaaaaaaaaa-3";

/// `prev` with list `l` set to `items`, or without `l` when `None`.
fn with_list(prev: &Record, items: Option<Vec<Value>>, st: &mut Store) -> Record {
    let mut values: Vec<(String, Value)> =
        prev.fields.iter().filter(|f| f.name != "l").map(|f| (f.name.clone(), f.value.clone())).collect();
    if let Some(items) = items {
        values.push(("l".to_owned(), Value::List(items)));
    }
    let n = st.fresh();
    Record::from_values(TABLE, &prev.id, values, Some(prev), &mut || Ok(n)).expect("record")
}

/// l = [k1, k3]; T removes k1, U removes k3 (the field goes away);
/// reverting T brings k1 back, whether the emptied list was left out or
/// kept as `[]`.
#[test]
fn b1_an_emptied_list_field_is_not_a_write_of_the_whole_list() {
    for keep_empty in [false, true] {
        let mut st = Store::new(&["S", "T", "U"]);
        let a = rec("a", &[("p0", s("0")), ("l", Value::List(vec![el(K1, "1"), el(K3, "3")]))], &mut st);
        st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
        let a1 = with_list(&a, Some(vec![el(K3, "3")]), &mut st);
        st.commit(wid("T"), &[(k("a"), Some(a1.clone()))], &[]);
        let a2 = with_list(&a1, if keep_empty { Some(Vec::new()) } else { None }, &mut st);
        st.commit(wid("U"), &[(k("a"), Some(a2))], &[]);
        let l = revert_by(&mut st, &[wid("T")], "R", &Scope::Whole, true);
        assert!(l.proof.proven(), "{:?}", l.proof.reasons);
        assert_eq!(value(&st, "a", "l"), Some(Value::List(vec![el(K1, "1")])), "keep_empty {keep_empty}");
        // The other way round: S removes k1, then T empties the list.
        let mut st = Store::new(&["S", "T"]);
        let a = rec("a", &[("p0", s("0")), ("l", Value::List(vec![el(K1, "1"), el(K3, "3")]))], &mut st);
        st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
        let a1 = with_list(&a, Some(vec![el(K3, "3")]), &mut st);
        st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
        let a2 = with_list(&a1, if keep_empty { Some(Vec::new()) } else { None }, &mut st);
        st.commit(wid("T"), &[(k("a"), Some(a2))], &[]);
        let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
        assert!(l.proof.proven(), "{:?}", l.proof.reasons);
        assert_eq!(value(&st, "a", "l"), Some(Value::List(vec![el(K1, "1")])), "keep_empty {keep_empty}");
    }
}

/// l = [k1, k3]; S removes k3, T puts k3 back first, U changes
/// it. Reverting S cannot rebuild k3's anchor: the whole list is left as
/// it is and listed, in both algorithms, and the revert still lands.
#[test]
fn b3_an_anchor_that_cannot_be_rebuilt_leaves_the_field_and_lists_it() {
    let mut st = Store::new(&["S", "T", "U"]);
    let a = rec("a", &[("p0", s("0")), ("l", Value::List(vec![el(K1, "1"), el(K3, "3")]))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with_list(&a, Some(vec![el(K1, "1")]), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with_list(&a1, Some(vec![el(K3, "3"), el(K1, "1")]), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2.clone()))], &[]);
    let a3 = with_list(&a2, Some(vec![el(K3, "9"), el(K1, "1")]), &mut st);
    st.commit(wid("U"), &[(k("a"), Some(a3.clone()))], &[]);
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.unprovable, vec![(k("a"), Path::Field("l".into()))]);
    assert_eq!(l.proof.unprovable, l.plan.unprovable);
    assert!(l.plan.conflicts().contains(&(k("a"), Path::Field("l".into()))));
    assert!(l.ops.iter().all(|o| !matches!(o, WriteOp::Replace(..))), "nothing else to change: the record stays");
    // A candidate that rebuilds the list anyway is not proven.
    let rebuilt = with_list(&a3, Some(vec![el(K1, "1"), el(K3, "9")]), &mut st);
    let bad = tampered(&st, "R", &l.ops, |ops| ops.push(WriteOp::Replace(k("a"), Version::Full(rebuilt))));
    assert_eq!(check_with(&st, &[wid("S")], &Scope::Whole, &bad, &[]).reasons, vec![NotProven::Mismatch(k("a"), Path::Field("l".into()))]);
}

/// A work session that changes data and deletes a `_reverts` row is
/// reverted in full: its data goes back and the marker returns.
#[test]
fn b2_a_work_session_deleting_a_marker_is_reverted_in_full() {
    let mut st = Store::new(&["S", "W"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    let marker = st.tables.get("_reverts").and_then(|t| t.iter().next()).map(|(id, r)| (id.clone(), r.clone())).expect("marker");
    let cur = st.get(&k("a")).cloned().expect("a");
    let evil = with(&cur, "x", s("EVIL"), &mut st);
    st.commit(wid("W"), &[(k("a"), Some(evil)), (("_reverts".to_owned(), marker.0.clone()), None)], &[]);
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [wid("W")]).expect("set");
        assert!(set.unreverts().is_empty(), "a work session is no un-revert");
    }
    let l = revert_by(&mut st, &[wid("W")], "Q", &Scope::Whole, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(value(&st, "a", "x"), Some(s("0")), "the data goes back");
    assert_eq!(st.tables.get("_reverts").and_then(|t| t.get(&marker.0)), Some(&marker.1), "the marker returns");
}

/// For a revert-kind session: deleting a marker it did not earn (it
/// reverted nobody) or writing data that restores nothing makes it a
/// plain member.
#[test]
fn b2_a_revert_session_that_writes_new_data_is_reverted_in_full() {
    let mut st = Store::new(&["S"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    // X reverts R properly (w back to 1) but also sets x = EVIL.
    let l = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, false);
    let mut ch = changes_of(&l.ops);
    for (key, r) in &mut ch {
        if key.1 == "a"
            && let Some(r) = r
        {
            *r = with(r, "x", s("EVIL"), &mut Store::new(&[]));
        }
    }
    ch.push(((commit::SESSIONS_TABLE.to_owned(), rid("X").to_hex()), Some(rheader_record("X"))));
    st.names.insert(rid("X"), "X".to_owned());
    st.commit(rid("X"), &ch, &l.plan.attribution);
    assert_eq!(value(&st, "a", "x"), Some(s("EVIL")));
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [rid("X")]).expect("set");
        assert!(set.unreverts().is_empty(), "writing new data is no restore");
    }
    let y = revert_by(&mut st, &[rid("X")], "Y", &Scope::Whole, true);
    assert!(y.proof.proven(), "{:?}", y.proof.reasons);
    assert_eq!(value(&st, "a", "x"), Some(s("0")), "EVIL goes");
    assert_eq!(value(&st, "a", "w"), Some(s("1")), "X's restore of w belongs to S and stays");
}

/// an un-revert whose collapsed list field is owned by its runner is
/// still an un-revert: reverting it moves the markers and no data.
#[test]
fn m13_reverting_an_unrevert_with_runner_owned_data_moves_no_data() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("l", Value::List(vec![el(K1, "0"), el(K3, "0")]))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with_list(&a, Some(vec![el(K1, "s"), el(K3, "0")]), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with_list(&a1, Some(vec![el(K1, "s"), el(K3, "t")]), &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2.clone()))], &[]);
    revert_by(&mut st, &[wid("S"), wid("T")], "R", &Scope::Whole, true);
    let x = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, true);
    assert_eq!(x.plan.collapsed, vec![(k("a"), "l".to_owned())], "l is owned by X");
    let before = st.get(&k("a")).cloned();
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [rid("X")]).expect("set");
        assert_eq!(set.unreverts(), &BTreeSet::from([rid("X")]));
    }
    let y = revert_by(&mut st, &[rid("X")], "Y", &Scope::Whole, true);
    assert!(y.proof.proven(), "{:?}", y.proof.reasons);
    assert_eq!(st.get(&k("a")).cloned(), before, "data does not move");
    let rows: BTreeSet<(Hash, Hash)> = st
        .tables
        .get("_reverts")
        .expect("reverts")
        .values()
        .map(|r| Revert::from_record(r).expect("revert"))
        .map(|r| (r.session, r.by_session))
        .collect();
    assert_eq!(rows, BTreeSet::from([(wid("S"), rid("R")), (wid("T"), rid("R")), (rid("X"), rid("Y"))]));
}

/// rows of append-only tables the set wrote stay; they are listed,
/// and a candidate that removes one is not proven.
#[test]
fn m10_append_only_rows_are_never_reverted() {
    let mut st = Store::new(&["S"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    let v_key = (commit::SESSIONS_TABLE.to_owned(), wid("V").to_hex());
    st.commit(wid("S"), &[(k("a"), Some(a1)), (v_key.clone(), Some(headers::header_record("V")))], &[]);
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(l.plan.append_only, vec![v_key.clone()]);
    assert!(l.ops.iter().all(|o| !matches!(o, WriteOp::Delete(key) if *key == v_key)));
    let bad = tampered(&st, "R", &l.ops, |ops| ops.push(WriteOp::Delete(v_key.clone())));
    assert_eq!(check_with(&st, &[wid("S")], &Scope::Whole, &bad, &[]).reasons, vec![NotProven::OutOfScope(v_key.clone())]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(st.tables.get(commit::SESSIONS_TABLE).is_some_and(|t| t.contains_key(&v_key.1)), "the header stays");
}

/// A marker naming another reverting session, an extra new
/// header, and an attribution entry for a record the step does not change
/// are all refused.
#[test]
fn wrong_marker_extra_header_and_phantom_attribution_are_refused() {
    let mut st = s_t_s();
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, false);
    assert!(l.proof.proven());
    // by_session is not the nominal session.
    let wrong = tampered(&st, "R", &l.ops, |ops| {
        ops.retain(|o| !matches!(o, WriteOp::Insert((t, _), _) if t == "_reverts"));
        let rv = Revert {
            session: wid("S"),
            by_session: wid("T"),
            reason: "mistake".to_owned(),
        };
        let r = rv.to_record(&mut || Ok([4u8; 16])).expect("record");
        ops.push(WriteOp::Insert(("_reverts".to_owned(), r.id.clone()), Version::Full(r)));
    });
    assert_eq!(check_with(&st, &[wid("S")], &Scope::Whole, &wrong, &[]).reasons, vec![NotProven::Markers]);
    // a second new header.
    let extra = tampered(&st, "R", &l.ops, |ops| ops.push(header_op("Z")));
    let zk = (commit::SESSIONS_TABLE.to_owned(), rid("Z").to_hex());
    assert_eq!(check_with(&st, &[wid("S")], &Scope::Whole, &extra, &[]).reasons, vec![NotProven::OutOfScope(zk)]);
    // an entry for the untouched record b.
    let phantom = [AttribEntry {
        table: TABLE.to_owned(),
        id: "b".to_owned(),
        field: "w".to_owned(),
        session: wid("T"),
    }];
    assert_eq!(
        check_with(&st, &[wid("S")], &Scope::Whole, &l.m, &phantom).reasons,
        vec![NotProven::Attribution(k("b"), "w".to_owned())]
    );
    // On a revert of a revert: an entry for a field the step does not write.
    let mut st = Store::new(&["S"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    let x = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, false);
    let mut more = x.plan.attribution.clone();
    more.push(AttribEntry {
        table: TABLE.to_owned(),
        id: "a".to_owned(),
        field: "x".to_owned(),
        session: wid("S"),
    });
    assert_eq!(
        check_with(&st, &[rid("R")], &Scope::Whole, &x.m, &more).reasons,
        vec![NotProven::Attribution(k("a"), "x".to_owned())]
    );
}

// ---------------------------------------------------------------- set queries

/// The adoption point must exist after its commit: S deletes the record in
/// the same commit where T's field write is attributed, so that commit is
/// not adoptable.
#[test]
fn adoption_needs_the_record_after_its_commit() {
    let mut st = Store::new(&["S", "T"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a.clone()))], &[]);
    // S deletes; the field x of the deletion belongs to T.
    let x_to_t = [AttribEntry {
        table: TABLE.to_owned(),
        id: "a".to_owned(),
        field: "x".to_owned(),
        session: wid("T"),
    }];
    st.commit(wid("S"), &[(k("a"), None)], &x_to_t);
    let a2 = rec("a", &[("w", s("2"))], &mut st);
    st.commit(wid("T"), &[(k("a"), Some(a2.clone()))], &[]);
    let snap = st.snapshot();
    let set = BTreeSet::from([wid("S")]);
    let adopt = history::first_write_after_not_in(&*snap, TABLE, "a", 0, &set).expect("lookup").expect("found");
    assert_eq!(adopt.write.seq, 3, "the deleting commit (2) is skipped");
    assert_eq!(adopt.version, a2.hash().expect("h"));
    // The single-session query is unchanged: it returns the write at 2.
    let old = history::first_write_after_not_by(&*snap, TABLE, "a", 0, &wid("S")).expect("lookup").expect("found");
    assert_eq!(old.seq, 2);
    drop(snap);
    let l = revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    assert!(l.proof.proven(), "{:?}", l.proof.reasons);
    assert_eq!(st.get(&k("a")), Some(&a2), "adopts T's record");
}

/// With one session the set queries equal the single-session ones.
#[test]
fn set_queries_with_one_session_equal_the_single_session_queries() {
    let st = s_t_s();
    let snap = st.snapshot();
    for name in ["S", "T", "U"] {
        let one = BTreeSet::from([wid(name)]);
        for upto in 0..6 {
            let p = Path::Field("w".into());
            assert_eq!(
                history::last_write_not_in(&*snap, TABLE, "a", &p, &one, upto).expect("set"),
                history::last_write_not_by(&*snap, TABLE, "a", &p, &wid(name), upto).expect("one"),
            );
        }
        let all = history::sessions_changes(&*snap, &one).expect("set");
        assert_eq!(all, history::session_changes(&*snap, &wid(name)).expect("one"));
    }
}

/// A revert-kind step that puts back R's replaced value over a
/// later write by somebody else is no un-revert; reverting it brings the
/// later write back.
#[test]
fn a_restore_over_a_later_write_is_no_unrevert() {
    let mut st = Store::new(&["S", "Y"]);
    let a = rec("a", &[("w", s("0")), ("x", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    let cur = st.get(&k("a")).cloned().expect("a");
    let y = with(&cur, "w", s("5"), &mut st);
    st.commit(wid("Y"), &[(k("a"), Some(y))], &[]);
    let l = revert_by(&mut st, &[rid("R")], "X", &Scope::Whole, false);
    let mut ch: Vec<(Key, Option<Record>)> = changes_of(&l.ops).into_iter().filter(|(key, _)| *key != k("a")).collect();
    ch.push((k("a"), Some(a1.clone())));
    ch.push(((commit::SESSIONS_TABLE.to_owned(), rid("X").to_hex()), Some(rheader_record("X"))));
    st.names.insert(rid("X"), "X".to_owned());
    st.commit(rid("X"), &ch, &l.plan.attribution);
    assert_eq!(value(&st, "a", "w"), Some(s("1")));
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [rid("X")]).expect("set");
        assert!(set.unreverts().is_empty(), "a restore over Y's write is no un-revert");
    }
    let z = revert_by(&mut st, &[rid("X")], "Z", &Scope::Whole, true);
    assert!(z.proof.proven(), "{:?}", z.proof.reasons);
    assert_eq!(value(&st, "a", "w"), Some(s("5")), "Y's write comes back");
}

/// A step that reverts a revert session and a work session at
/// once is no un-revert; reverting it brings the work session's data back.
#[test]
fn a_step_that_also_reverts_a_work_session_is_no_unrevert() {
    let mut st = Store::new(&["S", "V"]);
    let a = rec("a", &[("w", s("0")), ("v", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    let a2 = with(&a1, "v", s("1"), &mut st);
    st.commit(wid("V"), &[(k("a"), Some(a2))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    revert_by(&mut st, &[rid("R"), wid("V")], "X", &Scope::Whole, true);
    assert_eq!(value(&st, "a", "v"), Some(s("0")));
    {
        let snap = st.snapshot();
        let set = RevertSet::new(&*snap, [rid("X")]).expect("set");
        assert!(set.unreverts().is_empty(), "X also reverted the work session V");
    }
    let z = revert_by(&mut st, &[rid("X")], "Z", &Scope::Whole, true);
    assert!(z.proof.proven(), "{:?}", z.proof.reasons);
    assert_eq!(value(&st, "a", "v"), Some(s("1")), "V's data comes back");
}

/// A work-kind session that only deletes a marker, inserts its own
/// and restores the old value is still no un-revert.
#[test]
fn a_work_session_shaped_like_an_unrevert_is_no_unrevert() {
    let mut st = Store::new(&["S", "W"]);
    let a = rec("a", &[("w", s("0"))], &mut st);
    st.commit(wid("init"), &[(k("a"), Some(a.clone()))], &[]);
    let a1 = with(&a, "w", s("1"), &mut st);
    st.commit(wid("S"), &[(k("a"), Some(a1.clone()))], &[]);
    revert_by(&mut st, &[wid("S")], "R", &Scope::Whole, true);
    let marker = st.tables.get("_reverts").and_then(|t| t.iter().next()).map(|(id, r)| (id.clone(), r.clone())).expect("marker");
    let rv = Revert {
        session: rid("R"),
        by_session: wid("W"),
        reason: "mistake".to_owned(),
    };
    let r = rv.to_record(&mut || Ok([7u8; 16])).expect("record");
    st.commit(
        wid("W"),
        &[(k("a"), Some(a1.clone())), (("_reverts".to_owned(), marker.0.clone()), None), (("_reverts".to_owned(), r.id.clone()), Some(r))],
        &[],
    );
    let snap = st.snapshot();
    let set = RevertSet::new(&*snap, [wid("W")]).expect("set");
    assert!(set.unreverts().is_empty(), "only a revert-kind session can be an un-revert");
}