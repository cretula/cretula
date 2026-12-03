// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! index execution and `EXPLAIN`. The corpus (seed 0x1111) is
//! loaded in several sealed transactions so the index has a base, fragments,
//! dead rows, and masked rows; every filter then runs as a page of 64, a
//! page of 10,000, a count, a group, and a page past a cursor through the
//! interpreter, the brute-force path, and the index path, and the
//! three answers must agree. Paging is also checked through the
//! `QueryEngine` interface. Fallbacks, `as of`, held versions, `EXPLAIN`,
//! pages across id blocks, group routes at the key limit, damaged column
//! payloads, speed at 100,000 rows, and deliberate bugs (with
//! `fault-injection`).

#![cfg(feature = "store")]

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "v06/mod.rs"]
mod v06;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::index::maint::{self as ix, Force, IndexConfig};
use cretula::index::plan::{self, Path};
use cretula::prolly;
use cretula::query::exec::{self, Context, NoProviders, ReplayHolds, Visibility};
use cretula::query::{Failure, FieldType, FixedSpecs, IndexSpec};
use cretula::record::{self, Record};
use cretula::session::{Session, SessionKind};
use cretula::storage::mem::MemBackend;
use cretula::index::{BLOCK_ROWS, EncodedSegment, Segment};
use cretula::storage::{
    Backend, ReadStore, BackendRead, Durability, KeyRange, Kv, LocalChange, ObjKind, ScanStep, SpaceBudget, UpperKind,
    UpperTable, WriteClass,
};
use cretula::systables::SystemRecord;

use v06::{Answer, Cell, Corpus, Filter, Key, OracleError, QueryEngine, Scalar, Spec, Ty, format_date, generate};

// ---------------------------------------------------------------- specs and loading

fn index_spec(spec: &Spec) -> IndexSpec {
    let fields: Vec<(String, FieldType)> = spec
        .fields
        .iter()
        .map(|f| {
            let ty = match f.ty {
                Ty::Str => FieldType::Str,
                Ty::Int => FieldType::Int,
                Ty::Bool => FieldType::Bool,
                Ty::Date => FieldType::Date,
            };
            (f.name.clone(), ty)
        })
        .collect();
    let refs: Vec<(&str, FieldType)> = fields.iter().map(|(n, t)| (n.as_str(), *t)).collect();
    let names: Vec<&str> = spec.fields.iter().map(|f| f.name.as_str()).collect();
    let texts: Vec<&str> = spec.fields.iter().filter(|f| f.text).map(|f| f.name.as_str()).collect();
    let scans: Vec<&str> =
        spec.fields.iter().filter(|f| matches!(f.ty, Ty::Int | Ty::Date)).map(|f| f.name.as_str()).collect();
    let mut s = IndexSpec::new(&refs).strict(true).texts(&texts).scans(&scans).facets(&names);
    if let (Some(a), Some(b)) = (&spec.valid_from, &spec.valid_until) {
        s = s.valid(a, b);
    }
    s.validate().expect("index spec");
    s
}

fn session() -> (Hash, Record) {
    let s = Session {
        actor: "e3t4".to_string(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "test:e3t4".to_string(),
        instruction_hash: Hash(sha256(b"e3t4")),
        tool: "test".to_string(),
        proposal_hash: None,
        scope: None,
        touched: Vec::new(),
        deletes: Vec::new(),
        started_ms: 1,
    };
    let id = s.id().expect("session id");
    let mut i = 0u32;
    let rec = s
        .to_record(&mut || {
            i += 1;
            let d = sha256(format!("e3t4-nonce/{i}").as_bytes());
            let mut n = [0u8; 16];
            n.copy_from_slice(&d[..16]);
            Ok(n)
        })
        .expect("session record");
    (id, rec)
}

fn scalar_value(s: &Scalar) -> Value {
    match s {
        Scalar::Str(v) => Value::Str(v.clone()),
        Scalar::Int(n) => Value::Int(*n),
        Scalar::Bool(b) => Value::Bool(*b),
        Scalar::Date(d) => Value::Str(format_date(*d)),
    }
}

fn cell_value(c: &Cell) -> Value {
    match c {
        Cell::Null => Value::Null,
        Cell::One(s) => scalar_value(s),
        Cell::List(xs) => Value::List(xs.iter().map(scalar_value).collect()),
    }
}

type Edit = (String, String, Option<Record>);

/// A store with the index maintained by `index::maint::finish`.
struct Store {
    b: MemBackend,
    ic: IndexConfig,
    specs: FixedSpecs,
    bytes: BTreeMap<Hash, Vec<u8>>,
    versions: BTreeMap<(String, String), Hash>,
    nonce: u64,
    time: i64,
    sid: Hash,
    first: bool,
    commits: Vec<Hash>,
}

impl Store {
    fn new(specs: BTreeMap<String, IndexSpec>, vis: Arc<dyn Visibility + Send + Sync>) -> Self {
        let fixed = FixedSpecs(specs);
        let ic = IndexConfig::new(Arc::new(fixed.clone()), vis);
        let mut cfg = history::engine_config([0x44; 16], Hash::ZERO);
        cfg.upper.push(UpperTable {
            id: HOLD,
            name: "test-held",
            kind: UpperKind::Authoritative,
        });
        let b = MemBackend::new(ix::with_index(cfg, ic.clone())).expect("backend");
        Self {
            b,
            ic,
            specs: fixed,
            bytes: BTreeMap::new(),
            versions: BTreeMap::new(),
            nonce: 0,
            time: 1000,
            sid: session().0,
            first: true,
            commits: Vec::new(),
        }
    }

    fn rec(&mut self, table: &str, id: &str, values: Vec<(String, Value)>) -> Record {
        let mut n = self.nonce;
        let r = Record::from_values(table, id, values, None, &mut || {
            n += 1;
            let d = sha256(&n.to_be_bytes());
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            Ok(out)
        })
        .expect("record");
        self.nonce = n;
        r
    }

    /// One sealed (or raw) transaction with one commit of `edits`, then
    /// `masks` and `holds`.
    fn txn(&mut self, mut edits: Vec<Edit>, masks: &[Hash], holds: &[(Hash, bool)], sealed: bool) {
        if self.first {
            let (sid, header) = session();
            edits.push((commit::SESSIONS_TABLE.to_string(), sid.to_hex(), Some(header)));
            self.first = false;
        }
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        if !edits.is_empty() {
            let head0 = txn.head();
            let db = if head0.commit == Hash::ZERO { DbRoot::default() } else { commit::read_db(&*txn, &head0.db_root).expect("db") };
            let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
            for (t, id, r) in &edits {
                let v = r.as_ref().map(|r| {
                    let bytes = r.encode().expect("encode");
                    let h = txn.put_object(ObjKind::RECORD, &bytes).expect("put");
                    self.bytes.insert(h, bytes);
                    self.versions.insert((t.clone(), id.clone()), h);
                    h
                });
                if v.is_none() {
                    self.versions.remove(&(t.clone(), id.clone()));
                }
                per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
            }
            let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
            for (t, e) in per {
                let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
                let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
                write_nodes(&mut *txn, &up.nodes).expect("nodes");
                tables.insert(t, up.root);
            }
            let pairs: Vec<(&str, Hash)> =
                tables.iter().filter(|(_, h)| **h != prolly::empty_root()).map(|(n, h)| (n.as_str(), *h)).collect();
            let db_root = commit::write_db(&mut *txn, &pairs).expect("db");
            self.time += 1;
            let c = Commit {
                parents: if head0.commit == Hash::ZERO { Vec::new() } else { vec![head0.commit] },
                db_root,
                level_roots: Vec::new(),
                time_ms: self.time,
                session: self.sid,
                attribution: None,
                proposal: None,
                impact: None,
                git: None,
            };
            let new = commit::write_commit(&mut *txn, &c).expect("write commit");
            history::step(&mut *txn, new).expect("step");
            self.commits.push(new.commit);
        }
        for h in masks {
            let m = record::mask_bytes(&self.bytes[h]).expect("mask bytes");
            txn.mask_object(h, &m).expect("mask");
        }
        for (h, on) in holds {
            let change = if *on {
                LocalChange::PutUpper { table: HOLD, key: h.0.to_vec(), value: Vec::new() }
            } else {
                LocalChange::DeleteUpper { table: HOLD, key: h.0.to_vec() }
            };
            txn.set_local(change).expect("hold");
        }
        let head = txn.head();
        if sealed {
            ix::finish(txn, head, Durability::Full, &self.ic).expect("finish");
        } else {
            txn.commit(head, Durability::Full).expect("commit");
        }
    }

    fn compact(&mut self, force: Force) {
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        ix::compact(&mut *txn, &self.ic, force).expect("compact");
        let head = txn.head();
        ix::finish(txn, head, Durability::Full, &self.ic).expect("finish");
    }
}

const HOLD: u16 = 900;

/// Loads `corpus` so the index has a base, fragments, dead rows, merged
/// fragments, and masked rows, and the visible data equals the corpus.
fn load(corpus: &Corpus, vis: Arc<dyn Visibility + Send + Sync>) -> Store {
    let mut specs = BTreeMap::new();
    for t in &corpus.tables {
        specs.insert(t.name.clone(), index_spec(&t.spec));
    }
    let mut st = Store::new(specs, vis);
    let mut fix: Vec<Edit> = Vec::new();
    let mut first: Vec<Edit> = Vec::new();
    for (ti, t) in corpus.tables.iter().enumerate() {
        for (i, row) in t.rows.iter().enumerate() {
            let values: Vec<(String, Value)> = row.cells.iter().map(|(n, c)| (n.clone(), cell_value(c))).collect();
            let r = st.rec(&t.name, &row.id, values.clone());
            // Every fifth row starts as a decoy (other values), every
            // seventh is missing at first; both get their real version later.
            if (i + ti) % 7 == 3 {
                fix.push((t.name.clone(), row.id.clone(), Some(r)));
                continue;
            }
            if (i + ti) % 5 == 1 {
                let decoy: Vec<(String, Value)> = values.iter().take(1).cloned().collect();
                let d = st.rec(&t.name, &row.id, decoy);
                first.push((t.name.clone(), row.id.clone(), Some(d)));
                fix.push((t.name.clone(), row.id.clone(), Some(r)));
            } else {
                first.push((t.name.clone(), row.id.clone(), Some(r)));
            }
        }
        for k in 0..5 {
            let id = format!("zz-extra-{k}");
            let r = st.rec(&t.name, &id, Vec::new());
            first.push((t.name.clone(), id, Some(r)));
        }
    }
    st.txn(first, &[], &[], true);
    // Bring decoys and missing rows to their real version, in chunks.
    let chunk = fix.len().div_ceil(6).max(1);
    for (n, part) in fix.chunks(chunk).enumerate() {
        st.txn(part.to_vec(), &[], &[], true);
        if n == 2 {
            st.compact(Force::Merge);
        }
    }
    let mut gone = Vec::new();
    for t in &corpus.tables {
        for k in 0..5 {
            gone.push((t.name.clone(), format!("zz-extra-{k}"), None));
        }
    }
    st.txn(gone, &[], &[], true);
    let hidden: Vec<Hash> = corpus
        .tables
        .iter()
        .flat_map(|t| t.rows.iter().filter(|r| r.hidden).map(|r| (t.name.clone(), r.id.clone())))
        .map(|k| st.versions[&k])
        .collect();
    for part in hidden.chunks(hidden.len().div_ceil(3).max(1)) {
        st.txn(Vec::new(), part, &[], true);
    }
    st
}

// ---------------------------------------------------------------- engines

/// The brute-force path: the same held set under a provider id no stamp
/// carries, so coverage never holds.
struct BruteVis<V>(V);

impl<V: Visibility> Visibility for BruteVis<V> {
    fn id(&self) -> &str {
        "e3t4-brute"
    }

    fn held(&self, r: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        self.0.held(r)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Index,
    Brute,
}

struct Engine<'a> {
    r: &'a dyn BackendRead,
    specs: &'a FixedSpecs,
    mode: Mode,
}

fn key_of(k: &cretula::query::Key) -> Key {
    use cretula::query::Key as K;
    match k {
        K::Str(s) | K::Ref(s) | K::Num(s) => Key::Str(s.clone()),
        K::Int(n) => Key::Int(*n),
        K::Bool(b) => Key::Bool(*b),
        K::Date(d) => Key::Date(*d as i32),
    }
}

fn to_oracle(a: exec::Answer) -> Answer {
    match a {
        exec::Answer::Rows(p) => Answer::Rows(v06::Page {
            ids: p.rows.iter().map(|r| r.id.clone()).collect(),
            next_after: p.next_after,
            snapshot: p.snapshot.to_hex(),
            has_hidden: p.has_hidden,
        }),
        exec::Answer::Count(c) => Answer::Count(v06::Count {
            count: c.count,
            snapshot: c.snapshot.to_hex(),
            has_hidden: c.has_hidden,
        }),
        exec::Answer::Groups(g) => Answer::Groups(v06::Groups {
            groups: g.groups.iter().map(|x| v06::Group { keys: x.keys.iter().map(key_of).collect(), count: x.count }).collect(),
            total: g.total,
            ungrouped: g.ungrouped,
            snapshot: g.snapshot.to_hex(),
            has_hidden: g.has_hidden,
        }),
    }
}

fn kind_of(name: &str) -> v06::ErrorKind {
    use v06::ErrorKind as E;
    match name {
        "Syntax" => E::Syntax,
        "UnknownTable" => E::UnknownTable,
        "UnknownField" => E::UnknownField,
        "Type" => E::Type,
        "Param" => E::Param,
        "Unsupported" => E::Unsupported,
        _ => E::Limit,
    }
}

impl Engine<'_> {
    fn run(&self, table: &str, q: &str) -> Result<exec::Answer, Failure> {
        let ctx = Context { specs: self.specs, providers: &NoProviders };
        match self.mode {
            Mode::Index => exec::run(self.r, table, q, &ctx),
            Mode::Brute => exec::owner::run(self.r, table, q, &ctx, &BruteVis(ReplayHolds)).map(|c| c.answer),
        }
    }
}

impl QueryEngine for Engine<'_> {
    fn execute(&mut self, table: &str, query: &str) -> Result<Answer, OracleError> {
        match self.run(table, query) {
            Ok(a) => Ok(to_oracle(a)),
            Err(Failure::Query(e)) => Err(OracleError::Query(v06::QueryError::new(kind_of(e.kind.name()), e.span, e.msg))),
            Err(Failure::Store(e)) => panic!("store error on {query}: {e}"),
        }
    }
}

/// An answer without the snapshot id (each side names its own snapshot).
fn norm(a: Result<Answer, OracleError>) -> String {
    match a {
        Ok(Answer::Rows(p)) => format!("rows {:?} next {:?} hidden {}", p.ids, p.next_after, p.has_hidden),
        Ok(Answer::Count(c)) => format!("count {} hidden {}", c.count, c.has_hidden),
        Ok(Answer::Groups(g)) => format!("groups {:?} total {} ungrouped {} hidden {}", g.groups, g.total, g.ungrouped, g.has_hidden),
        Err(OracleError::Query(e)) => format!("error {} {:?}", e.kind.name(), e.span),
        Err(OracleError::MissingCommit) => "missing commit".to_owned(),
    }
}

fn queries(filter: &Filter, mid: Option<&str>) -> Vec<String> {
    let f = &filter.text;
    let pre = if f.is_empty() { String::new() } else { format!("{f} ") };
    let mut out = vec![
        format!("{pre}order id limit 64"),
        format!("{pre}order id limit 10000"),
        if f.is_empty() { "count".to_owned() } else { format!("count {f}") },
        if f.is_empty() {
            format!("count group by {}", filter.group_fields.join(", "))
        } else {
            format!("count {f} group by {}", filter.group_fields.join(", "))
        },
    ];
    if let Some(m) = mid {
        out.push(format!("{pre}order id after {} limit 7", v06::quote(m)));
    }
    out
}

struct Tally {
    total: usize,
    index_path: usize,
    fallbacks: BTreeMap<String, usize>,
}

/// Every filter through the interpreter, the brute-force path (every
/// `brute_every`-th filter), and the index path; returns the first
/// disagreement.
fn three_way(corpus: &mut Corpus, filters: &[Filter], st: &Store, brute_every: usize) -> Result<Tally, String> {
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let mut idx = Engine { r: &*snap, specs: &st.specs, mode: Mode::Index };
    let mut brute = Engine { r: &*snap, specs: &st.specs, mode: Mode::Brute };
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let mut tally = Tally { total: 0, index_path: 0, fallbacks: BTreeMap::new() };
    let mids: BTreeMap<String, String> = corpus
        .tables
        .iter()
        .map(|t| (t.name.clone(), t.rows.get(t.rows.len() / 2).map(|r| r.id.clone()).unwrap_or_default()))
        .collect();
    for (i, filter) in filters.iter().enumerate() {
        for q in queries(filter, mids.get(&filter.table).map(String::as_str)) {
            tally.total += 1;
            let want = norm(corpus.execute(&filter.table, &q));
            let got = norm(idx.execute(&filter.table, &q));
            if want != got {
                return Err(format!("q{i} index differs on {} :: {q}\n oracle {want}\n index  {got}", filter.table));
            }
            if brute_every > 0 && i % brute_every == 0 {
                let b = norm(brute.execute(&filter.table, &q));
                if b != want {
                    return Err(format!("q{i} brute differs on {} :: {q}\n oracle {want}\n brute  {b}", filter.table));
                }
            }
            if let Ok(e) = plan::explain(&*snap, &filter.table, &q, &ctx) {
                match e.path {
                    Path::Index => {
                        tally.index_path += 1;
                        // No record scan on the index path: only output rows are read.
                        let shown = match &e.answer {
                            exec::Answer::Rows(p) => p.rows.len() as u64,
                            _ => 0,
                        };
                        if e.records_read != shown {
                            return Err(format!("q{i} read {} records for {shown} output rows :: {q}", e.records_read));
                        }
                    }
                    _ => *tally.fallbacks.entry(e.fallback.unwrap_or_default()).or_insert(0) += 1,
                }
            }
        }
    }
    Ok(tally)
}

/// `or` of 3, 4, and 5 generated filters of one table, each in
/// parentheses (the generator itself writes at most two).
fn wide_ors(filters: &[Filter]) -> Vec<Filter> {
    let mut by_table: BTreeMap<&str, Vec<&Filter>> = BTreeMap::new();
    for f in filters.iter().filter(|f| !f.text.is_empty()) {
        by_table.entry(f.table.as_str()).or_default().push(f);
    }
    let mut out = Vec::new();
    for fs in by_table.values() {
        let mut i = 0;
        let mut width = 3;
        while i + width <= fs.len() && out.len() < filters.len() / 4 + 3 {
            let part = &fs[i..i + width];
            let text = part.iter().map(|f| format!("({})", f.text)).collect::<Vec<_>>().join(" or ");
            out.push(Filter {
                table: part[0].table.clone(),
                text,
                group_fields: part[0].group_fields.clone(),
                scalar_groups: part[0].scalar_groups,
            });
            i += width;
            width = if width == 5 { 3 } else { width + 1 };
        }
    }
    out
}

fn corpus_run(rows: u32, queries: u32, brute_every: usize) -> Result<Tally, String> {
    let mut g = generate(0x1111, rows, queries);
    let st = load(&g.corpus, Arc::new(ReplayHolds));
    let mut filters = g.filters.clone();
    filters.extend(wide_ors(&g.filters));
    let tally = three_way(&mut g.corpus, &filters, &st, brute_every)?;
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let mut idx = Engine { r: &*snap, specs: &st.specs, mode: Mode::Index };
    let take = g.filters.len().min(300);
    v06::self_check(&mut idx, &g.filters[..take])?;
    let rep = ix::verify(&*snap, &st.ic).map_err(|e| e.to_string())?;
    if rep.health != ix::Health::Current {
        return Err(format!("index not current: {:?}", rep.health));
    }
    Ok(tally)
}

#[test]
fn three_way_seed_1111_2000() {
    let t0 = Instant::now();
    let tally = corpus_run(2000, 2000, 1).expect("three-way");
    println!(
        "2000 rows / 2000 filters: {} queries, index path {}, fallbacks {:?}, {:?}",
        tally.total,
        tally.index_path,
        tally.fallbacks,
        t0.elapsed()
    );
    assert!(tally.index_path * 10 >= tally.total * 9, "most queries take the index path");
}

#[test]
#[ignore = "10,000 rows and filters; run with --release --ignored"]
fn three_way_seed_1111_10000() {
    let t0 = Instant::now();
    let tally = corpus_run(10_000, 10_000, 10).expect("three-way");
    println!(
        "10000 rows / 10000 filters (brute on every 10th): {} queries, index path {}, fallbacks {:?}, {:?}",
        tally.total,
        tally.index_path,
        tally.fallbacks,
        t0.elapsed()
    );
}

// ---------------------------------------------------------------- edges: validity, text columns, holds, fallbacks

struct UpperHolds;

impl Visibility for UpperHolds {
    fn id(&self) -> &str {
        "e3t4-upper/1"
    }

    fn held(&self, r: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        Ok(r.local()
            .upper
            .keys()
            .filter(|(t, _)| *t == HOLD)
            .filter_map(|(_, k)| <[u8; 32]>::try_from(k.as_slice()).ok().map(Hash))
            .collect())
    }
}

fn edge_spec() -> IndexSpec {
    IndexSpec::new(&[
        ("k", FieldType::Str),
        ("tags", FieldType::Str),
        ("n", FieldType::Int),
        ("d", FieldType::Date),
        ("from", FieldType::Date),
        ("until", FieldType::Date),
        ("t1", FieldType::Str),
        ("t2", FieldType::Str),
        ("ok", FieldType::Bool),
    ])
    .facets(&["k", "tags", "n", "ok", "d"])
    .scans(&["d", "n"])
    .texts(&["t1", "t2"])
    .valid("from", "until")
}

fn s(x: &str) -> Value {
    Value::Str(x.to_owned())
}

fn edge_row(st: &mut Store, i: usize) -> Record {
    let mut v: Vec<(String, Value)> = Vec::new();
    let ks = ["gb-lon", "gb-man", "fr", "GB", "us"];
    if i % 6 != 5 {
        v.push(("k".into(), if i.is_multiple_of(11) { Value::Null } else { s(ks[i % 5]) }));
    }
    if i.is_multiple_of(3) {
        v.push(("tags".into(), Value::List((0..(i % 4)).map(|j| s(["x", "y", "z"][j % 3])).collect())));
    }
    if i % 4 != 3 {
        v.push(("n".into(), if i.is_multiple_of(13) { s("5") } else { Value::Int((i % 17) as i64 - 4) }));
    }
    if i.is_multiple_of(2) {
        v.push(("d".into(), s(["2024-01-10", "2024-02-29", "1969-12-31", "bad"][i % 4])));
    }
    match i % 5 {
        0 => v.push(("from".into(), s("2024-01-01"))),
        1 => v.push(("from".into(), Value::Int(3))),
        2 => v.push(("from".into(), s("nope"))),
        _ => {}
    }
    match i % 7 {
        0 => v.push(("until".into(), s("2024-02-01"))),
        1 => v.push(("until".into(), Value::Null)),
        2 => v.push(("until".into(), Value::Bool(true))),
        _ => {}
    }
    v.push(("t1".into(), s(["Café Paris", "東京タワー", "banana", "an apple"][i % 4])));
    if i % 3 != 1 {
        v.push(("t2".into(), Value::List(vec![s(["second line", "ｶﾞｲﾄﾞ", "c++ code"][i % 3]), s("x")])));
    }
    if i % 5 == 4 {
        v.push(("ok".into(), Value::Bool(i.is_multiple_of(2))));
    }
    st.rec("edge", &format!("e{i:03}"), v)
}

const EDGE_QUERIES: &[&str] = &[
    "count",
    "k = gb-lon",
    "k = gb-*",
    "k = \"gb-*\"",
    "k = \"\"*",
    "not k = gb-lon",
    "k in (fr, us, GB)",
    "tags = x and not tags = y",
    "tags = x or n > 5",
    "(k = fr or k = us) and n between 0 and 9",
    "n >= 3",
    "n < 0",
    "d between 2024-01-01 and 2024-12-31",
    "d < 1970-01-01",
    "valid_at(2024-01-15)",
    "valid_at(2024-02-01)",
    "valid_at(2023-12-31)",
    "not valid_at(2024-01-15)",
    "text ~ \"paris\"",
    "text ~ \"code\"",
    "text ~ \"x\"",
    "text ~ \"東京\"",
    "text ~ \"ガイド\"",
    "text ~ \"line\" and k = fr",
    "ok = true",
    "not ok = false",
    "count k = gb-* group by k",
    "count group by tags",
    "count group by k, tags",
    "count group by n",
    "order id after e050 limit 9",
    "not (k = gb-lon or tags = z) order id limit 3",
    "k = fr or k = us or tags = z",
    "k = fr or n > 10 or text ~ \"banana\" or ok = true",
    "count k = gb-lon or k = fr or tags = x or valid_at(2024-01-15) or d < 1970-01-01",
    "not (k = fr or k = us or tags = y) order id limit 4",
    "count k = us or k = GB or n = 3 group by k",
];

fn edge_store(vis: Arc<dyn Visibility + Send + Sync>) -> Store {
    edge_store_upto(vis, 4, true, true)
}

/// The edge store after its first load and `rounds` edit rounds, then the
/// mask of e010 (`mask`) and the holds of e044 and e077 (`hold`). The same
/// arguments always give the same commits, so a store stopped after one
/// round has as its head the second commit of the full store: a
/// brute-force reference for `as of` that commit.
fn edge_store_upto(vis: Arc<dyn Visibility + Send + Sync>, rounds: usize, mask: bool, hold: bool) -> Store {
    let mut specs = BTreeMap::new();
    specs.insert("edge".to_owned(), edge_spec());
    let mut st = Store::new(specs, vis);
    let first: Vec<Edit> = (0..120).map(|i| ("edge".to_owned(), format!("e{i:03}"), Some(edge_row(&mut st, i)))).collect();
    st.txn(first, &[], &[], true);
    for round in 0..rounds {
        let mut ed = Vec::new();
        for i in (round..120).step_by(9) {
            let r = edge_row(&mut st, i + round * 3);
            let r = st.rec("edge", &format!("e{i:03}"), r.fields.into_iter().map(|f| (f.name, f.value)).collect());
            ed.push(("edge".to_owned(), format!("e{i:03}"), Some(r)));
        }
        if round == 2 {
            for i in (5..120).step_by(23) {
                ed.push(("edge".to_owned(), format!("e{i:03}"), None));
            }
        }
        st.txn(ed, &[], &[], true);
    }
    let v: Vec<Hash> = ["e010", "e044", "e077"].iter().filter_map(|id| st.versions.get(&("edge".to_owned(), (*id).to_owned())).copied()).collect();
    if mask {
        st.txn(Vec::new(), &v[..1], &[], true);
    }
    if hold {
        st.txn(Vec::new(), &[], &[(v[1], true), (v[2], true)], true);
    }
    st
}

/// `q` as of the second commit of the full edge store: the index answer
/// there, and the brute-force answer at the head of a store that stopped
/// at that commit (same commit hash, same visibility).
fn as_of_pair(full: &Store, partial: &Store, vis: &dyn Visibility, q: &str) -> Result<(plan::Explain, exec::Answer), String> {
    let old = full.commits[1];
    let sf = full.b.snapshot().map_err(|e| e.to_string())?;
    let sp = partial.b.snapshot().map_err(|e| e.to_string())?;
    if sp.head().commit != old {
        return Err("the partial store does not stop at the second commit".into());
    }
    let ctx = Context { specs: &full.specs, providers: &NoProviders };
    let qa = format!("{q} as of commit {}", old.to_hex());
    let e = plan::explain_with(&*sf, "edge", &qa, &ctx, vis).map_err(|e| format!("{qa}: {e}"))?;
    let b = exec::owner::run(&*sp, "edge", q, &ctx, &Renamed(vis)).map_err(|e| format!("{q}: {e}"))?;
    Ok((e, b.answer))
}

/// The same held set under an id no stamp carries: the brute-force path.
struct Renamed<'a>(&'a dyn Visibility);

impl Visibility for Renamed<'_> {
    fn id(&self) -> &str {
        "e3t4-renamed"
    }

    fn held(&self, r: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        self.0.held(r)
    }
}

fn compare_edge(st: &Store, vis: &dyn Visibility) -> Result<(), String> {
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    for q in EDGE_QUERIES {
        let a = exec::owner::run(&*snap, "edge", q, &ctx, vis).map_err(|e| format!("{q}: {e}"))?;
        let b = exec::owner::run(&*snap, "edge", q, &ctx, &Renamed(vis)).map_err(|e| format!("{q}: {e}"))?;
        if a != b {
            return Err(format!("index and brute differ on {q}:\n {:?}\n {:?}", a, b));
        }
        let e = plan::explain_with(&*snap, "edge", q, &ctx, vis).map_err(|e| format!("{q}: {e}"))?;
        if e.path != Path::Index {
            return Err(format!("{q} did not take the index path: {:?}", e.fallback));
        }
    }
    Ok(())
}

fn edges() -> Result<(), String> {
    let st = edge_store(Arc::new(UpperHolds));
    compare_edge(&st, &UpperHolds)
}

/// `as of` an older commit that still holds the held versions: the index
/// built in memory hides them like the brute-force path (now's visibility).
fn as_of_holds() -> Result<(), String> {
    let full = edge_store(Arc::new(UpperHolds));
    let partial = edge_store_upto(Arc::new(UpperHolds), 1, false, true);
    {
        let snap = full.b.snapshot().map_err(|e| e.to_string())?;
        if UpperHolds.held(&*snap).map_err(|e| e.to_string())?.len() != 2 {
            return Err("the edge store holds two versions".into());
        }
    }
    let mut hidden_seen = false;
    for q in EDGE_QUERIES {
        let (e, b) = as_of_pair(&full, &partial, &UpperHolds, q)?;
        if e.path != Path::SnapshotIndex {
            return Err(format!("{q} as of: path {:?}", e.path));
        }
        if e.answer != b {
            return Err(format!("as of with holds differs on {q}:\n {:?}\n {b:?}", e.answer));
        }
        if let exec::Answer::Count(c) = &b {
            hidden_seen |= c.has_hidden;
        }
    }
    if !hidden_seen {
        return Err("the held versions are not hidden in the old commit".into());
    }
    Ok(())
}

/// Every match in one segment and more than `limit` of them: the page must
/// still report the next cursor, and walking the cursor gives every row.
fn single_segment_paging() -> Result<(), String> {
    let mut specs = BTreeMap::new();
    specs.insert("edge".to_owned(), edge_spec());
    let mut st = Store::new(specs, Arc::new(ReplayHolds));
    let rows: Vec<Edit> = (0..200).map(|i| ("edge".to_owned(), format!("e{i:03}"), Some(edge_row(&mut st, i)))).collect();
    st.txn(rows, &[], &[], true);
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    for (filter, limit) in [("k = fr", 3u32), ("k = gb-*", 5), ("", 7), ("n >= 0", 1), ("text ~ \"banana\"", 4)] {
        let mut after: Option<String> = None;
        let mut seen = 0usize;
        loop {
            let cursor = after.as_ref().map(|a| format!("after {} ", v06::quote(a))).unwrap_or_default();
            let q = format!("{filter} order id {cursor}limit {limit}");
            let e = plan::explain(&*snap, "edge", &q, &ctx).map_err(|e| format!("{q}: {e}"))?;
            if e.path != Path::Index || e.segments != 1 {
                return Err(format!("{q}: path {:?}, {} segments", e.path, e.segments));
            }
            let b = exec::owner::run(&*snap, "edge", &q, &ctx, &BruteVis(ReplayHolds)).map_err(|e| e.to_string())?;
            if e.answer != b.answer {
                return Err(format!("single segment page differs on {q}"));
            }
            let exec::Answer::Rows(p) = e.answer else { return Err("not rows".into()) };
            seen += p.rows.len();
            match p.next_after {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        let count = match exec::run(&*snap, "edge", &format!("count {filter}"), &ctx).map_err(|e| e.to_string())? {
            exec::Answer::Count(c) => c.count as usize,
            _ => return Err("count".into()),
        };
        if seen != count || count <= limit as usize {
            return Err(format!("{filter}: walked {seen} rows, count {count}, limit {limit}"));
        }
    }
    Ok(())
}

fn strip(a: &exec::Answer) -> String {
    match a {
        exec::Answer::Rows(p) => format!("rows {:?} next {:?}", p.rows.iter().map(|r| &r.id).collect::<Vec<_>>(), p.next_after),
        exec::Answer::Count(c) => format!("count {}", c.count),
        exec::Answer::Groups(g) => format!("groups {:?} total {} ungrouped {}", g.groups, g.total, g.ungrouped),
    }
}

/// two stores with the same visible rows, one also holding 18
/// masked rows. Every number of the public `EXPLAIN` is the same, on the
/// index path and on the brute-force path.
fn explain_hides_hidden_rows() -> Result<(), String> {
    let masked: BTreeSet<usize> = (0..120).filter(|i| i % 7 == 2).take(18).collect();
    let mk = |with_hidden: bool| {
        let mut specs = BTreeMap::new();
        specs.insert("edge".to_owned(), edge_spec());
        let mut st = Store::new(specs, Arc::new(ReplayHolds));
        let rows: Vec<Edit> = (0..120)
            .filter(|i| with_hidden || !masked.contains(i))
            .map(|i| ("edge".to_owned(), format!("e{i:03}"), Some(edge_row(&mut st, i))))
            .collect();
        st.txn(rows, &[], &[], true);
        if with_hidden {
            let hs: Vec<Hash> = masked.iter().map(|i| st.versions[&("edge".to_owned(), format!("e{i:03}"))]).collect();
            st.txn(Vec::new(), &hs, &[], true);
        }
        st
    };
    let a = mk(true);
    let b = mk(false);
    let sa = a.b.snapshot().map_err(|e| e.to_string())?;
    let sb = b.b.snapshot().map_err(|e| e.to_string())?;
    let ca = Context { specs: &a.specs, providers: &NoProviders };
    let cb = Context { specs: &b.specs, providers: &NoProviders };
    let brute_only = ["count t1 = banana", "t1 = banana order id limit 5", "count t2 = x group by k", "not t1 = banana order id limit 3"];
    let mut brute_seen = 0;
    for q in EDGE_QUERIES.iter().copied().chain(brute_only) {
        let ea = plan::explain(&*sa, "edge", q, &ca).map_err(|e| format!("{q}: {e}"))?;
        let eb = plan::explain(&*sb, "edge", q, &cb).map_err(|e| format!("{q}: {e}"))?;
        if ea.path == Path::BruteForce {
            brute_seen += 1;
        }
        let shown = |e: &plan::Explain| (e.path, e.fallback.clone(), e.steps.clone(), e.segments, e.records_read, strip(&e.answer));
        if shown(&ea) != shown(&eb) {
            return Err(format!(
                "public EXPLAIN depends on hidden rows for {q}:\n {:?}\n {:?}",
                shown(&ea),
                shown(&eb)
            ));
        }
    }
    if brute_seen < brute_only.len() {
        return Err("the brute-force queries did not take the brute-force path".into());
    }
    Ok(())
}

/// An unsealed writer makes the brute-force path answer; `as of` an older
/// commit uses an index built in memory; both agree with brute force.
fn fallbacks() -> Result<(), String> {
    let mut st = edge_store(Arc::new(ReplayHolds));
    let specs = st.specs.clone();
    let ctx = Context { specs: &specs, providers: &NoProviders };
    {
        let partial = edge_store_upto(Arc::new(ReplayHolds), 1, false, false);
        for q in EDGE_QUERIES {
            let (e, b) = as_of_pair(&st, &partial, &ReplayHolds, q)?;
            if e.path != Path::SnapshotIndex {
                return Err(format!("{q} as of: path {:?}", e.path));
            }
            if e.answer != b {
                return Err(format!("as of differs on {q}"));
            }
            let snap = st.b.snapshot().map_err(|e| e.to_string())?;
            let qa = format!("{q} as of commit {}", st.commits[1].to_hex());
            if exec::run(&*snap, "edge", &qa, &ctx).map_err(|e| e.to_string())? != b {
                return Err(format!("public as of differs on {q}"));
            }
        }
    }
    let v = st.versions[&("edge".to_owned(), "e021".to_owned())];
    st.txn(Vec::new(), &[v], &[], false);
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    for q in EDGE_QUERIES {
        let e = plan::explain(&*snap, "edge", q, &ctx).map_err(|e| format!("{q}: {e}"))?;
        if e.path != Path::BruteForce || !e.fallback.as_deref().unwrap_or("").contains("Log") {
            return Err(format!("{q}: an unsealed writer did not force brute force ({:?})", e.fallback));
        }
        let a = exec::run(&*snap, "edge", q, &ctx).map_err(|e| e.to_string())?;
        let b = exec::owner::run(&*snap, "edge", q, &ctx, &BruteVis(ReplayHolds)).map_err(|e| e.to_string())?;
        if a != b.answer || a != e.answer {
            return Err(format!("fallback answer differs on {q}"));
        }
    }
    Ok(())
}

#[test]
fn edge_table_index_equals_brute_force() {
    edges().expect("edges");
}

#[test]
fn as_of_uses_the_current_held_set() {
    as_of_holds().expect("as of with holds");
}

#[test]
fn one_segment_with_more_matches_than_the_limit_pages_on() {
    single_segment_paging().expect("single segment paging");
}

#[test]
fn public_explain_does_not_depend_on_hidden_rows() {
    explain_hides_hidden_rows().expect("hidden rows stay hidden");
}

#[test]
fn fallbacks_and_as_of() {
    fallbacks().expect("fallbacks");
}

#[test]
fn explain_reports_steps_without_reading_records_for_counts() {
    let st = edge_store(Arc::new(ReplayHolds));
    let snap = st.b.snapshot().expect("snap");
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let e = plan::explain(&*snap, "edge", "count k = gb-* and not tags = y", &ctx).expect("explain");
    assert_eq!(e.path, Path::Index);
    assert_eq!(e.records_read, 0, "a facet count reads no record");
    let ops: Vec<&str> = e.steps.iter().map(|s| s.op).collect();
    assert_eq!(ops, vec!["And", "DictPrefix", "Not", "DictLookup"]);
    let count = match e.answer {
        exec::Answer::Count(c) => c.count,
        other => panic!("{other:?}"),
    };
    assert_eq!(e.steps[0].actual, count, "the root keeps the counted rows");
    assert!(e.segments > 1, "the edge store has fragments");
    let rows = plan::explain(&*snap, "edge", "k = fr order id limit 2", &ctx).expect("explain");
    assert!(rows.records_read <= 2, "a page reads only its rows");
    let b = plan::explain(&*snap, "nope", "count", &ctx);
    assert!(b.is_err());
}

// ---------------------------------------------------------------- blocks, cursors, group routes, damage

/// Base rows of [`multi_block_store`]: four id blocks, the last partial.
const MB_ROWS: usize = 3 * BLOCK_ROWS + 300;

fn mb_id(i: usize) -> String {
    format!("r{i:06}")
}

/// `MB_ROWS` edge rows in one sealed transaction: segment 0, block `b`
/// holding rows `b * BLOCK_ROWS..` (ids sort by number). With
/// `fragment`, a second sealed transaction updates every 97th row (dead in
/// the base, live in the fragment, so pages interleave two segments) and
/// deletes every 211th other row from 5.
fn multi_block_store(fragment: bool) -> Store {
    let mut specs = BTreeMap::new();
    specs.insert("edge".to_owned(), edge_spec());
    let mut st = Store::new(specs, Arc::new(ReplayHolds));
    let rows: Vec<Edit> = (0..MB_ROWS)
        .map(|i| {
            let r = edge_row(&mut st, i);
            let r = st.rec("edge", &mb_id(i), r.fields.into_iter().map(|f| (f.name, f.value)).collect());
            ("edge".to_owned(), mb_id(i), Some(r))
        })
        .collect();
    st.txn(rows, &[], &[], true);
    if fragment {
        let mut ed = Vec::new();
        for i in (0..MB_ROWS).step_by(97) {
            let r = edge_row(&mut st, i + 2);
            let r = st.rec("edge", &mb_id(i), r.fields.into_iter().map(|f| (f.name, f.value)).collect());
            ed.push(("edge".to_owned(), mb_id(i), Some(r)));
        }
        for i in (5..MB_ROWS).step_by(211).filter(|i| i % 97 != 0) {
            ed.push(("edge".to_owned(), mb_id(i), None));
        }
        st.txn(ed, &[], &[], true);
    }
    st
}

fn rows_of(a: &exec::Answer) -> Result<(Vec<String>, Option<String>), String> {
    match a {
        exec::Answer::Rows(p) => Ok((p.rows.iter().map(|r| r.id.clone()).collect(), p.next_after.clone())),
        other => Err(format!("not rows: {other:?}")),
    }
}

/// Pages over several id blocks and two segments with dead rows: the
/// cursor inside a block, on a block's last id, on the next block's first
/// id, between two blocks, before every id, past every id, on an updated
/// and on a deleted id; `limit` equal to and one less than what is left.
/// Each page equals brute force; walking the cursor gives the full list.
fn multi_block_paging() -> Result<(), String> {
    let st = multi_block_store(true);
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let brute = |q: &str| exec::owner::run(&*snap, "edge", q, &ctx, &BruteVis(ReplayHolds)).map(|c| c.answer).map_err(|e| format!("{q}: {e}"));
    let index = |q: &str| -> Result<exec::Answer, String> {
        let e = plan::explain(&*snap, "edge", q, &ctx).map_err(|e| format!("{q}: {e}"))?;
        if e.path != Path::Index || e.segments != 2 {
            return Err(format!("{q}: path {:?}, {} segments", e.path, e.segments));
        }
        exec::run(&*snap, "edge", q, &ctx).map_err(|e| format!("{q}: {e}"))
    };
    let b = BLOCK_ROWS;
    let cursors: Vec<Option<String>> = vec![
        None,
        Some(mb_id(500)),
        Some(mb_id(b - 1)),
        Some(mb_id(b)),
        Some(format!("{}z", mb_id(2 * b - 1))),
        Some(mb_id(3 * b - 1)),
        Some(mb_id(3 * b)),
        Some("a".to_owned()),
        Some("s".to_owned()),
        Some(mb_id(97 * 21)),
        Some(mb_id(5 + 211 * 3)),
        Some(mb_id(MB_ROWS - 1)),
    ];
    for filter in ["", "k = fr", "k = gb-*", "n >= 3", "text ~ \"banana\"", "tags = x or valid_at(2024-01-15)"] {
        let full_q = format!("{filter} order id limit 10000");
        let (full, _) = rows_of(&brute(&full_q)?)?;
        if full.len() < 200 {
            return Err(format!("{filter}: only {} rows", full.len()));
        }
        for cursor in &cursors {
            let c = cursor.as_ref().map(|a| format!("after {} ", v06::quote(a))).unwrap_or_default();
            let left = full.iter().filter(|id| cursor.as_ref().is_none_or(|a| id.as_str() > a.as_str())).count();
            for limit in [1usize, b + 1, left.max(1), left.saturating_sub(1).max(1)] {
                let q = format!("{filter} order id {c}limit {limit}");
                let (want, got) = (brute(&q)?, index(&q)?);
                if want != got {
                    return Err(format!("page differs on {q}:\n brute {:?}\n index {:?}", rows_of(&want)?, rows_of(&got)?));
                }
            }
        }
        let mut walked: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let c = after.as_ref().map(|a| format!("after {} ", v06::quote(a))).unwrap_or_default();
            let (ids, next) = rows_of(&index(&format!("{filter} order id {c}limit 700"))?)?;
            walked.extend(ids);
            match next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        if walked != full {
            return Err(format!("{filter}: walking the cursor gave {} rows, the full list has {}", walked.len(), full.len()));
        }
    }
    #[cfg(feature = "fault-injection")]
    {
        use cretula::index::plan::take_work;
        let check = |q: &str, max_ids: u64, scans: u64, texts: u64| -> Result<(), String> {
            take_work();
            exec::run(&*snap, "edge", q, &ctx).map_err(|e| format!("{q}: {e}"))?;
            let w = take_work();
            let ok = w.id_blocks <= max_ids && w.scan_blocks == scans && w.text_blocks == texts;
            if ok { Ok(()) } else { Err(format!("{q}: decoded {w:?}, want ids <= {max_ids}, scans {scans}, texts {texts}")) }
        };
        // Base: 4 blocks; fragment: 1 block.
        check("k = fr order id limit 5", 2, 0, 0)?;
        check(&format!("k = fr order id after {} limit 5", mb_id(2 * b + 500)), 2, 0, 0)?;
        check(&format!("order id after {} limit 3", mb_id(2 * b - 1)), 3, 0, 0)?;
        check("n >= 3 order id limit 5", 2, 5, 0)?;
        check("text ~ \"banana\" order id limit 5", 2, 0, 10)?;
        check("count k = fr", 0, 0, 0)?;
        check("count n >= 3", 0, 5, 0)?;
        check("count group by k, tags", 0, 0, 0)?;
    }
    Ok(())
}

fn wide_spec() -> IndexSpec {
    IndexSpec::new(&[("k", FieldType::Str), ("g", FieldType::Str), ("h", FieldType::Str), ("tags", FieldType::Str)])
        .facets(&["g", "h", "k", "tags"])
}

/// Rows of the `wide` table.
const WIDE_ROWS: usize = 8200;

fn wide_row(st: &mut Store, i: usize) -> Record {
    let mut v: Vec<(String, Value)> = vec![
        ("k".into(), s(&format!("k{i:05}"))),
        ("g".into(), s(&format!("g{:03}", i % 128))),
        ("h".into(), s(&format!("h{:02}", i % 65))),
    ];
    if !i.is_multiple_of(5) {
        let mut tags = vec![s(&format!("t{:02}", i % 64))];
        if i.is_multiple_of(3) {
            tags.push(s(&format!("t{:02}", (i * 7 + 1) % 64)));
        }
        v.push(("tags".into(), Value::List(tags)));
    }
    st.rec("wide", &format!("w{i:05}"), v)
}

/// Group routes at the key limit (8192 per field, 8192 pairs): 8200 rows
/// with distinct `k`, then seven updated, so the base has 8193 live keys
/// and the fragment seven. `g` has 128 values, `h` 65, `tags` 64 (multi-
/// valued, missing on every fifth row). Answers equal brute force; with
/// `fault-injection`, the segments grouped by intersections and by the
/// row walk are checked per query.
fn group_routes() -> Result<(), String> {
    let mut specs = BTreeMap::new();
    specs.insert("wide".to_owned(), wide_spec());
    let mut st = Store::new(specs, Arc::new(ReplayHolds));
    let rows: Vec<Edit> = (0..WIDE_ROWS).map(|i| ("wide".to_owned(), format!("w{i:05}"), Some(wide_row(&mut st, i)))).collect();
    st.txn(rows, &[], &[], true);
    let ed: Vec<Edit> = (1..=7).map(|j| ("wide".to_owned(), format!("w{:05}", j * 1000), Some(wide_row(&mut st, j * 1000)))).collect();
    st.txn(ed, &[], &[], true);
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    // (query, segments by intersections, segments by the walk)
    let cases: [(&str, u64, u64); 9] = [
        ("count group by k", 1, 1),
        ("count not k = k00000 group by k", 2, 0),
        ("count group by g, tags", 2, 0),
        ("count not g = g000 group by g, tags", 2, 0),
        ("count group by g, h", 1, 1),
        ("count group by g, h, tags", 0, 2),
        ("count g = g001 group by g, h", 2, 0),
        ("count group by tags", 2, 0),
        ("count group by tags, g", 2, 0),
    ];
    for (q, _bitmap, _walk) in cases {
        let e = plan::explain(&*snap, "wide", q, &ctx).map_err(|e| format!("{q}: {e}"))?;
        if e.path != Path::Index || e.segments != 2 {
            return Err(format!("{q}: path {:?}, {} segments", e.path, e.segments));
        }
        #[cfg(feature = "fault-injection")]
        cretula::index::plan::take_work();
        let a = exec::run(&*snap, "wide", q, &ctx).map_err(|e| format!("{q}: {e}"))?;
        #[cfg(feature = "fault-injection")]
        {
            let w = cretula::index::plan::take_work();
            if (w.group_bitmap, w.group_walk) != (_bitmap, _walk) {
                return Err(format!("{q}: {} segments by intersections and {} by the walk, want {_bitmap} and {_walk}", w.group_bitmap, w.group_walk));
            }
        }
        let b = exec::owner::run(&*snap, "wide", q, &ctx, &BruteVis(ReplayHolds)).map_err(|e| format!("{q}: {e}"))?;
        if a != b.answer {
            return Err(format!("groups differ on {q}: index {} brute {}", strip(&a), strip(&b.answer)));
        }
        if let exec::Answer::Groups(g) = &a
            && g.groups.is_empty()
        {
            return Err(format!("{q}: no groups"));
        }
    }
    Ok(())
}

#[test]
fn pages_across_id_blocks_and_segments() {
    multi_block_paging().expect("multi-block paging");
}

#[test]
fn group_routes_at_the_key_limit() {
    group_routes().expect("group routes");
}

fn blob_key(seg: u32, i: u32) -> Vec<u8> {
    let mut k = vec![0x05];
    k.extend_from_slice(b"edge\0");
    k.extend_from_slice(&seg.to_be_bytes());
    k.extend_from_slice(&i.to_be_bytes());
    k
}

/// The error a full decode of segment 0 reports.
fn full_decode_error(r: &dyn BackendRead) -> Result<String, String> {
    let mut mk = vec![0x04];
    mk.extend_from_slice(b"edge\0");
    mk.extend_from_slice(&0u32.to_be_bytes());
    let manifest = r.kv_get(Kv::IndexMeta, &mk).map_err(|e| e.to_string())?.ok_or("no directory")?;
    let prefix = blob_key(0, 0)[..mk.len()].to_vec();
    let mut blobs = Vec::new();
    r.kv_scan(Kv::IndexMeta, KeyRange::new(Some(prefix.as_slice()), None), &mut |k, v| {
        if !k.starts_with(&prefix) {
            return ScanStep::Stop;
        }
        blobs.push(v.to_vec());
        ScanStep::Continue
    })
    .map_err(|e| e.to_string())?;
    match Segment::decode(&EncodedSegment { manifest, blobs }) {
        Err(cretula::Error::Corrupt { what, .. }) => Ok(what.to_owned()),
        other => Err(format!("full decode: {other:?}")),
    }
}

/// Seals, then changes one index value in the same transaction, so the
/// stamp still covers the head and queries take the index.
fn damage(st: &mut Store, key: &[u8], f: &dyn Fn(&mut Vec<u8>)) {
    let mut txn = st.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
    ix::seal(&mut *txn, &st.ic).expect("seal");
    let mut v = txn.kv_get(Kv::IndexMeta, key).expect("get").expect("value");
    f(&mut v);
    txn.kv_put(Kv::IndexMeta, key, &v).expect("put");
    let head = txn.head();
    txn.commit(head, Durability::Full).expect("commit");
}

fn corrupt_what(r: Result<exec::Answer, Failure>) -> Option<String> {
    match r {
        Err(Failure::Store(cretula::Error::Corrupt { what, .. })) => Some(what.to_owned()),
        _ => None,
    }
}

/// A damaged id payload in the last block: a page that reads only block 0
/// succeeds; a cursor or hit in the last block reports what a full decode
/// reports; `verify` reports the damage. A short directory or a wrong
/// blob kind fails every page.
#[test]
fn damaged_payload_is_found_when_its_block_is_read() {
    // id, scans d, n, from, until, texts t1, t2, simhash
    let per = 8;
    let mut st = multi_block_store(false);
    damage(&mut st, &blob_key(0, 3 * per), &|v| v[7] ^= 0xff);
    let snap = st.b.snapshot().expect("snap");
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let full = full_decode_error(&*snap).expect("full decode fails");
    let ok = exec::run(&*snap, "edge", "k = fr order id limit 50", &ctx).expect("a page in block 0");
    let brute = exec::owner::run(&*snap, "edge", "k = fr order id limit 50", &ctx, &BruteVis(ReplayHolds)).expect("brute");
    assert_eq!(ok, brute.answer);
    exec::run(&*snap, "edge", "count k = fr", &ctx).expect("a count reads no column");
    for q in [
        format!("k = fr order id after {} limit 50", mb_id(3 * BLOCK_ROWS + 10)),
        format!("k = fr order id after {} limit 50", mb_id(3 * BLOCK_ROWS - 1)),
        "k = fr order id limit 5000".to_owned(),
    ] {
        assert_eq!(corrupt_what(exec::run(&*snap, "edge", &q, &ctx)).as_deref(), Some(full.as_str()), "{q}");
    }
    assert!(matches!(ix::verify(&*snap, &st.ic).expect("verify").health, ix::Health::Damaged(_)));

    let mut mk = vec![0x04];
    mk.extend_from_slice(b"edge\0");
    mk.extend_from_slice(&0u32.to_be_bytes());
    let mut short = multi_block_store(false);
    damage(&mut short, &mk, &|v| {
        v.pop();
    });
    let mut kind = multi_block_store(false);
    damage(&mut kind, &blob_key(0, 2 * per + 7), &|v| v[0] = 9);
    for (name, st) in [("short directory", &short), ("blob kind", &kind)] {
        let snap = st.b.snapshot().expect("snap");
        let ctx = Context { specs: &st.specs, providers: &NoProviders };
        for q in ["k = fr order id limit 5", "n >= 3 order id limit 5", "text ~ \"banana\" order id limit 5"] {
            assert!(corrupt_what(exec::run(&*snap, "edge", q, &ctx)).is_some(), "{name}: {q}");
        }
        assert!(matches!(ix::verify(&*snap, &st.ic).expect("verify").health, ix::Health::Damaged(_)), "{name}");
    }
}

// ---------------------------------------------------------------- speed

fn bulk_store(n: usize) -> Store {
    let mut specs = BTreeMap::new();
    specs.insert("edge".to_owned(), edge_spec());
    let mut st = Store::new(specs, Arc::new(ReplayHolds));
    let rows: Vec<Edit> = (0..n)
        .map(|i| {
            let r = edge_row(&mut st, i);
            let r = st.rec("edge", &format!("r{i:06}"), r.fields.into_iter().map(|f| (f.name, f.value)).collect());
            ("edge".to_owned(), format!("r{i:06}"), Some(r))
        })
        .collect();
    st.txn(rows, &[], &[], true);
    let mut ed = Vec::new();
    for i in (0..n).step_by(50) {
        let r = edge_row(&mut st, i + 1);
        let r = st.rec("edge", &format!("r{i:06}"), r.fields.into_iter().map(|f| (f.name, f.value)).collect());
        ed.push(("edge".to_owned(), format!("r{i:06}"), Some(r)));
    }
    st.txn(ed, &[], &[], true);
    st
}

/// Sorted samples of 21 blocks: p50 is the 11th, the one-sided 95% upper
/// bound of the median the 15th, p95 the 20th.
fn stats(v: &mut [std::time::Duration]) -> (u128, u128, u128) {
    v.sort();
    (v[10].as_micros(), v[14].as_micros(), v[19].as_micros())
}

/// query speed on `bulk_store` (2 segments). Run alone on the
/// reference machine:
/// `cargo test --release --test e3_plan -- --ignored measure_queries --nocapture --test-threads=1`.
/// The store is built in this process, so its pages are warm. `cold` is
/// each query's first run in the process, before any other run of it and
/// before its `EXPLAIN`; the index path keeps no column cache between
/// queries, so every later run decodes again. Then 21 blocks, each running
/// every query once in a fixed order: one sample per query per block.
/// Prints p50 / upper bound / p95 in µs and the raw samples in block order.
#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn measure_queries() {
    for n in [10_000usize, 100_000] {
        let st = bulk_store(n);
        let snap = st.b.snapshot().expect("snap");
        let ctx = Context { specs: &st.specs, providers: &NoProviders };
        let after = format!("k = gb-* order id after r{:06} limit 50", n / 2 + 7);
        let cases = [
            ("equality", "k = fr order id limit 50"),
            ("prefix", "k = gb-* order id limit 50"),
            ("range", "n between 2 and 6 order id limit 50"),
            ("combined", "k = gb-* and n >= 3 and not tags = y order id limit 50"),
            ("after", after.as_str()),
            ("count_equality", "count k = fr"),
            ("count_prefix", "count k = gb-*"),
            ("count_all", "count"),
            ("group_k", "count group by k"),
            ("group_k_tags", "count group by k, tags"),
            ("text", "text ~ \"paris\" order id limit 50"),
        ];
        let mut cold = Vec::new();
        for (_, q) in cases {
            let t = Instant::now();
            exec::run(&*snap, "edge", q, &ctx).expect("run");
            cold.push(t.elapsed().as_micros());
        }
        let mut samples = vec![Vec::new(); cases.len()];
        for _ in 0..21 {
            for (i, (_, q)) in cases.iter().enumerate() {
                let t = Instant::now();
                exec::run(&*snap, "edge", q, &ctx).expect("run");
                samples[i].push(t.elapsed());
            }
        }
        for (i, (name, q)) in cases.iter().enumerate() {
            let e = plan::explain(&*snap, "edge", q, &ctx).expect("explain");
            assert_eq!(e.path, Path::Index, "{q}");
            let raw: Vec<u128> = samples[i].iter().map(|d| d.as_micros()).collect();
            let (p50, ub, p95) = stats(&mut samples[i]);
            let b50 = if n <= 10_000 {
                let mut v = Vec::new();
                for _ in 0..21 {
                    let t = Instant::now();
                    exec::owner::run(&*snap, "edge", q, &ctx, &BruteVis(ReplayHolds)).expect("brute");
                    v.push(t.elapsed());
                }
                stats(&mut v).0
            } else {
                0
            };
            println!(
                "n={n} {name}: p50_us {p50} ub_us {ub} p95_us {p95} cold_us {} brute_p50_us {b50} segments {} raw {raw:?}",
                cold[i], e.segments
            );
        }
    }
}

// ---------------------------------------------------------------- deliberate bugs

#[cfg(feature = "fault-injection")]
#[test]
fn deliberate_bugs_are_caught() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let names = [
        (101, "not takes the whole segment instead of the candidates (dead rows return)"),
        (102, "after keeps the cursor id (>= instead of >)"),
        (103, "prefix drops its last byte"),
        (104, "range low end exclusive"),
        (105, "valid_at treats a non-date end as unbounded"),
        (106, "has_hidden always false"),
        (107, "count of the whole table counts dead rows"),
        (108, "ungrouped rows not counted"),
        (109, "pages from several segments are not merged by id"),
        (110, "coverage not checked (stale index used)"),
        (111, "text reads only the first text field"),
        (112, "in uses only its first value"),
        (113, "as-of snapshot index ignores the held set"),
        (114, "each segment offers limit ids instead of limit + 1"),
        (115, "or evaluates only its first two terms"),
        (116, "brute-force EXPLAIN counts hidden records"),
        (117, "a page takes the id at the same place in the next block"),
        (118, "after skips the block before the directory's block (cursor inside a block)"),
        (119, "two-field groups count a row missing one field as grouped"),
        (120, "group route counts dictionary keys instead of keys among the hits"),
        (121, "intersection groups keep only the first value of a multi-valued row"),
        (123, "a page stops at the end of its first block"),
        (124, "two-field route checks the larger key count instead of the pair count"),
        (125, "group route limit is 8191 keys instead of 8192"),
    ];
    let mut missed = Vec::new();
    for (n, what) in names {
        let how = catch_unwind(AssertUnwindSafe(|| {
            ix::set_fault(n);
            let r = edges()
                .and_then(|_| as_of_holds())
                .and_then(|_| single_segment_paging())
                .and_then(|_| multi_block_paging())
                .and_then(|_| group_routes())
                .and_then(|_| explain_hides_hidden_rows())
                .and_then(|_| fallbacks())
                .and_then(|_| corpus_run(300, 150, 1).map(|_| ()));
            r.err()
        }))
        .unwrap_or_else(|_| Some("panic".to_owned()));
        ix::set_fault(0);
        let caught = how.is_some();
        let line = how.unwrap_or_else(|| "MISSED".to_owned());
        println!("fault {n} ({what}): {}", line.lines().next().unwrap_or(""));
        if !caught {
            missed.push(n);
        }
    }
    assert!(missed.is_empty(), "missed faults: {missed:?}");
}
