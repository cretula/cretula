// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! SimHash buckets and `near_dups`.
//!
//! The engine answers through [`oracle::SimEngine`] adapters and must give
//! the same set as the brute-force [`oracle::Corpus`] at distances 0..=3:
//! in memory with pinned fingerprints (the fixture plus one pair per
//! part that shares only that part), and on a store with fragments, dead,
//! masked, and held rows, both on the stored index and on an index built in
//! memory. 10,000 random texts and their known rewrites: every rewrite at
//! distance ≤ 3 is found and the expanded id pairs equal an independent
//! pairwise Hamming scan. A damaged id block whose last id reaches the next
//! block's first id fails the query. Speed at 10,000 and 100,000
//! rows is an ignored test; deliberate bugs 131..=143 need
//! `fault-injection`.

#![cfg(feature = "store")]

#[allow(dead_code)]
#[path = "v06/simhash_oracle.rs"]
mod oracle;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::index::dups::{self, DupInput, Near, NearAnswer, fingerprint_pinned};
use cretula::index::maint::{self as ix, IndexConfig};
use cretula::index::plan::Path;
use cretula::index::{BLOCK_ROWS, ProjRow, Segment};
use cretula::prolly;
use cretula::query::exec::{self, Context, NoProviders, ReplayHolds, Visibility};
use cretula::query::{ErrorKind, Failure, FieldType, FixedSpecs, IndexSpec, fingerprint_record};
use cretula::record::{self, Field, Record};
use cretula::session::{Session, SessionKind};
use cretula::simhash;
use cretula::storage::mem::MemBackend;
use cretula::storage::{
    Backend, ReadStore, BackendRead, Durability, KeyRange, Kv, LocalChange, ObjKind, SpaceBudget, UpperKind, UpperTable,
    WriteClass,
};
use cretula::systables::SystemRecord;
use cretula::text;
use oracle::{Corpus, DupRow, IdRange, NearError, NearReq, Sight, SimEngine, distance, segment, shares_segment};

const BASE: u64 = 0x1111_2222_3333_4444;
const SKEW: u64 = 0xAAAA_AAAA_AAAA_0001;
const GOLDEN: u64 = 0x53c3_87d4_8544_ced5;
const ID4_FP: u64 = BASE ^ (1u64 << 8);
const HIDDEN_ONLY: u64 = BASE ^ (1u64 << 40);
const TWIN: u64 = 0x0101_0000_0000_0000;
const PINNED_ABC: u64 = 0x7777_0000_7777_0000;
// One pair per part, sharing only that part, at distance 3. Each other
// part differs in one bit. Bits 15, 31/32, and 48 also break a
// `part * 15` shift for parts 1..=3.
const SEG0_A: u64 = 0x0F0F_0F0F_0F0F_C3C3;
const SEG0_B: u64 = SEG0_A ^ (1u64 << 16) ^ (1u64 << 32) ^ (1u64 << 48);
const SEG1_A: u64 = 0x3C3C_3C3C_E1E1_3C3C;
const SEG1_B: u64 = SEG1_A ^ (1u64 << 15) ^ (1u64 << 32) ^ (1u64 << 48);
const SEG2_A: u64 = 0x5A5A_7E7E_5A5A_5A5A;
const SEG2_B: u64 = SEG2_A ^ (1u64 << 15) ^ (1u64 << 31) ^ (1u64 << 48);
const SEG3_A: u64 = 0xABCD_0000_0000_0000;
const SEG3_B: u64 = SEG3_A ^ 1u64 ^ (1u64 << 16) ^ (1u64 << 45);
const SEG_PAIRS: [(u64, u64, u32); 4] = [(SEG0_A, SEG0_B, 0), (SEG1_A, SEG1_B, 1), (SEG2_A, SEG2_B, 2), (SEG3_A, SEG3_B, 3)];

type Check = Result<(), String>;

fn ordered(a: u64, b: u64) -> (u64, u64) {
    if a < b { (a, b) } else { (b, a) }
}

fn title_spec() -> IndexSpec {
    let s = IndexSpec::new(&[("title", FieldType::Str)]).texts(&["title"]);
    s.validate().expect("spec");
    s
}

fn fld(name: &str, value: Value) -> Field {
    Field { name: name.to_owned(), nonce: [0; 16], value }
}

fn key_range(range: &IdRange) -> KeyRange<'_> {
    KeyRange::new(range.lo.as_deref().map(str::as_bytes), range.hi.as_deref().map(str::as_bytes))
}

/// Engine answer in the oracle's shape.
fn convert(r: Result<Near, Failure>, table: &str) -> Result<oracle::NearDups, NearError> {
    match r {
        Ok(Near::Dups(d)) => Ok(oracle::NearDups {
            classes: d
                .classes
                .into_iter()
                .map(|c| oracle::FpClass {
                    fingerprint: c.fingerprint,
                    ids: c.ids.into_iter().map(|i| String::from_utf8(i).expect("utf-8 id")).collect(),
                })
                .collect(),
            near: d.near.iter().map(|p| oracle::NearPair { a: p.a, b: p.b, distance: p.distance }).collect(),
        }),
        Ok(Near::Incomplete { count, limit }) => Err(NearError::Incomplete { count, limit }),
        Err(Failure::Query(q)) if q.kind == ErrorKind::Param => Err(NearError::Param(q.msg)),
        Err(Failure::Query(q)) if q.kind == ErrorKind::UnknownTable && q.msg == format!("no table {table:?}") => {
            Err(NearError::UnknownTable(table.to_owned()))
        }
        Err(e) => Err(NearError::Param(format!("unexpected failure: {e}"))),
    }
}

// ---------------------------------------------------------------- memory adapter

/// The rows as records: the columns are the elements of a `title` list.
struct MemEngine {
    spec: IndexSpec,
    tables: BTreeMap<String, Vec<(Record, dups::Sight, Option<u64>)>>,
}

impl MemEngine {
    fn new(rows: &[(&str, DupRow)], tables: &[&str]) -> Self {
        let mut out: BTreeMap<String, Vec<(Record, dups::Sight, Option<u64>)>> =
            tables.iter().map(|t| ((*t).to_owned(), Vec::new())).collect();
        for (table, row) in rows {
            let record = Record {
                table: (*table).to_owned(),
                id: row.id.clone(),
                fields: vec![fld("title", Value::List(row.columns.iter().map(|c| Value::Str(c.clone())).collect()))],
            };
            let sight = match row.sight {
                Sight::Live => dups::Sight::Live,
                Sight::Masked => dups::Sight::Masked,
                Sight::PurgeHeld => dups::Sight::Held,
            };
            out.get_mut(*table).expect("table").push((record, sight, row.pin));
        }
        Self { spec: title_spec(), tables: out }
    }
}

impl SimEngine for MemEngine {
    fn near_dups(&mut self, req: &NearReq<'_>) -> Result<oracle::NearDups, NearError> {
        let rows: Option<Vec<DupInput<'_>>> = self
            .tables
            .get(req.table)
            .map(|rs| rs.iter().map(|(record, sight, pin)| DupInput { record, sight: *sight, pin: *pin }).collect());
        let r = dups::near_dups_mem(req.table, rows.as_deref(), &self.spec, key_range(req.range), req.max_distance, req.limit);
        convert(r, req.table)
    }
}

fn pin(id: &str, sight: Sight, fp: u64) -> DupRow {
    DupRow { id: id.to_owned(), sight, columns: Vec::new(), pin: Some(fp) }
}

fn text_row(id: &str, cols: &[&str]) -> DupRow {
    DupRow { id: id.to_owned(), sight: Sight::Live, columns: cols.iter().map(|s| (*s).to_owned()).collect(), pin: None }
}

/// The fixture, plus the pairs of parts 0..=2 and a pinned row whose
/// text is `abc`.
fn fixture_rows() -> Vec<(&'static str, DupRow)> {
    let mut v: Vec<DupRow> = vec![
        pin("id10", Sight::Live, BASE),
        pin("id2", Sight::Live, BASE),
        pin("id3", Sight::Live, BASE),
        pin("zzz", Sight::Live, BASE),
        pin("mask-1", Sight::Masked, BASE),
        pin("held-1", Sight::PurgeHeld, BASE),
        pin("id4", Sight::Live, ID4_FP),
        pin("mask-only", Sight::Masked, HIDDEN_ONLY),
        pin("held-only", Sight::PurgeHeld, HIDDEN_ONLY),
        pin("twin", Sight::Live, TWIN),
        pin("twin-mask", Sight::Masked, TWIN),
        pin("d1", Sight::Live, BASE ^ (1u64 << 5)),
        pin("d1b", Sight::Live, BASE ^ (1u64 << 16)),
        pin("d2", Sight::Live, BASE ^ (0b11u64 << 20)),
        pin("d3", Sight::Live, BASE ^ 0x7),
        pin("d4s", Sight::Live, BASE ^ 0xf),
        pin("d4x", Sight::Live, BASE ^ 0x0001_0001_0001_0001),
    ];
    for (a, b, part) in SEG_PAIRS {
        v.push(pin(&format!("s{part}a"), Sight::Live, a));
        v.push(pin(&format!("s{part}b"), Sight::Live, b));
    }
    for i in 0..40 {
        v.push(pin(&format!("s{i:02}"), Sight::Live, SKEW));
    }
    for i in 1..=16u64 {
        v.push(pin(&format!("c{i:02}"), Sight::Live, 0x00AB | (i << 16) | (i << 32) | (i << 48)));
    }
    v.push(text_row("ta", &["abc"]));
    v.push(text_row("tb", &["abc"]));
    v.push(text_row("tc", &["abcd"]));
    v.push(text_row("td", &["ab", "cd"]));
    v.push(text_row("te", &["東京"]));
    v.push(text_row("tf", &["東", "京"]));
    v.push(text_row("empty", &[]));
    v.push(text_row("punct", &["---"]));
    v.push(DupRow { id: "pa".to_owned(), sight: Sight::Live, columns: vec!["abc".to_owned()], pin: Some(PINNED_ABC) });
    let mut out: Vec<(&'static str, DupRow)> = v.into_iter().map(|r| ("t", r)).collect();
    out.push(("other", pin("nope", Sight::Live, BASE)));
    out
}

fn corpus_of(rows: &[(&str, DupRow)], tables: &[&str]) -> Corpus {
    let mut c = Corpus::new();
    for t in tables {
        c.add_table(*t).expect("table");
    }
    for (t, r) in rows {
        c.push(t, r.clone()).expect("row");
    }
    c
}

fn ask(engine: &mut dyn SimEngine, table: &str, range: &IdRange, max_distance: u32, limit: u64) -> Result<oracle::NearDups, NearError> {
    engine.near_dups(&NearReq { table, range, max_distance, limit })
}

fn range(lo: Option<&str>, hi: Option<&str>) -> IdRange {
    IdRange { lo: lo.map(str::to_owned), hi: hi.map(str::to_owned) }
}

/// Same answer as the corpus at 0..=3 for every table and range, the
/// limit edge, and `Param` at 4 and 5.
fn same_as_corpus(label: &str, engine: &mut dyn SimEngine, corpus: &mut Corpus, tables: &[&str], ranges: &[IdRange]) -> Check {
    for table in tables {
        for r in ranges {
            for d in 0..=3 {
                let want = ask(corpus, table, r, d, u64::MAX);
                let got = ask(engine, table, r, d, u64::MAX);
                if got != want {
                    return Err(format!("{label}: {table} {r:?} distance {d}:\n engine {got:?}\n corpus {want:?}"));
                }
            }
        }
        let all = IdRange::all();
        if let Ok(full) = ask(corpus, table, &all, 3, u64::MAX) {
            let n = full.len();
            if ask(engine, table, &all, 3, n) != Ok(full.clone()) {
                return Err(format!("{label}: {table}: limit = n = {n} is not the full answer"));
            }
            if n > 0 {
                match ask(engine, table, &all, 3, n - 1) {
                    Err(NearError::Incomplete { count, limit }) if limit == n - 1 && count > limit => {}
                    other => return Err(format!("{label}: {table}: limit n - 1 = {} gave {other:?}", n - 1)),
                }
            }
        }
        for d in [4, 5] {
            if !matches!(ask(engine, table, &all, d, 10), Err(NearError::Param(_))) {
                return Err(format!("{label}: {table}: distance {d} is not Param"));
            }
        }
    }
    Ok(())
}

/// The four acceptance points on the fixture, one by one.
fn fixture_points(engine: &mut dyn SimEngine) -> Check {
    let all = IdRange::all();
    let ans = ask(engine, "t", &all, 3, u64::MAX).map_err(|e| format!("distance 3: {e}"))?;
    let base = ans.classes.iter().find(|c| c.fingerprint == BASE).ok_or("no BASE class")?;
    if base.ids != ["id10", "id2", "id3", "zzz"] {
        return Err(format!("BASE class ids {:?}", base.ids));
    }
    let abc = simhash::fingerprint(&["abc".to_owned()]).ok_or("abc")?;
    let words = ans.classes.iter().find(|c| c.fingerprint == abc).ok_or("no abc class")?;
    if words.ids != ["ta", "tb"] {
        return Err(format!("abc class ids {:?}", words.ids));
    }
    for (a, b, part) in SEG_PAIRS {
        if distance(a, b) != 3 || (0..4).filter(|&p| segment(a, p) == segment(b, p)).collect::<Vec<_>>() != [part] {
            return Err(format!("fixture pair of part {part} does not share only that part"));
        }
        if !ans.near.iter().any(|p| (p.a, p.b) == ordered(a, b) && p.distance == 3) {
            return Err(format!("pair sharing only part {part} not found"));
        }
    }
    for fp in [BASE ^ 0xf, BASE ^ 0x0001_0001_0001_0001] {
        if ans.near.iter().any(|p| (p.a, p.b) == ordered(BASE, fp)) {
            return Err(format!("distance 4 pair {fp:016x} at distance 3"));
        }
    }
    if !shares_segment(BASE, BASE ^ 0xf) || shares_segment(BASE, BASE ^ 0x0001_0001_0001_0001) {
        return Err("d4s / d4x are not the two kinds of distance 4".into());
    }
    for fp in [HIDDEN_ONLY, TWIN] {
        if ans.classes.iter().any(|c| c.fingerprint == fp) || ans.near.iter().any(|p| p.a == fp || p.b == fp) {
            return Err(format!("{fp:016x} has only one visible row but is in the answer"));
        }
    }
    let hidden = ["mask-1", "held-1", "mask-only", "held-only", "twin-mask"];
    if ans.classes.iter().any(|c| c.ids.iter().any(|id| hidden.contains(&id.as_str()))) {
        return Err("a hidden row is in a class".into());
    }
    let part = ask(engine, "t", &range(Some("id2"), Some("id4")), 3, u64::MAX).map_err(|e| e.to_string())?;
    if part.classes.len() != 1 || part.classes[0].ids != ["id2", "id3"] || !part.near.is_empty() {
        return Err(format!("range id2..id4: {part:?}"));
    }
    let empty = ask(engine, "t", &range(Some("id2"), Some("id2")), 3, 0).map_err(|e| e.to_string())?;
    if !empty.classes.is_empty() || !empty.near.is_empty() {
        return Err("lo == hi is not empty".into());
    }
    let n = ans.len();
    match ask(engine, "t", &all, 3, n - 1) {
        Err(NearError::Incomplete { count, .. }) if count > n - 1 => {}
        other => return Err(format!("limit n - 1: {other:?}")),
    }
    if ask(engine, "t", &all, 3, n) != Ok(ans.clone()) {
        return Err("limit n is not the full answer".into());
    }
    for d in [4, 5] {
        if !matches!(ask(engine, "t", &all, d, u64::MAX), Err(NearError::Param(_))) {
            return Err(format!("distance {d} is not Param"));
        }
    }
    if ask(engine, "missing", &all, 3, 10) != Err(NearError::UnknownTable("missing".to_owned())) {
        return Err("missing table".into());
    }
    Ok(())
}

fn mem_checks() -> Check {
    let rows = fixture_rows();
    let tables = ["t", "other"];
    let mut corpus = corpus_of(&rows, &tables);
    corpus.self_check()?;
    let mut engine = MemEngine::new(&rows, &tables);
    fixture_points(&mut engine)?;
    let ranges = [
        IdRange::all(),
        range(Some("id2"), Some("id4")),
        range(Some("id2"), Some("id2")),
        range(Some("id3"), Some("id2")),
        range(None, Some("s")),
        range(Some("s"), None),
        range(Some("c05"), Some("td")),
    ];
    same_as_corpus("memory", &mut engine, &mut corpus, &["t", "other", "missing"], &ranges)
}

fn golden_record() -> (Record, IndexSpec) {
    let list = Value::List(vec![
        Value::Str("ＡＢＣ Café".to_owned()),
        Value::Int(5),
        Value::Str("東京".to_owned()),
        Value::Str("ｶﾞ".to_owned()),
    ]);
    let record = Record {
        table: "t".to_owned(),
        id: "x".to_owned(),
        fields: vec![fld("name", list), fld("other", Value::Str("ignored".to_owned()))],
    };
    let spec = IndexSpec::new(&[("name", FieldType::Str), ("other", FieldType::Str)]).texts(&["name"]);
    (record, spec)
}

fn pin_checks() -> Check {
    let spec = title_spec();
    let one = |id: &str, title: &str| Record {
        table: "t".to_owned(),
        id: id.to_owned(),
        fields: vec![fld("title", Value::Str(title.to_owned()))],
    };
    let (a, b) = (one("a", "hello world"), one("a", "goodbye moon and stars"));
    for fp in [0u64, BASE, u64::MAX] {
        if fingerprint_pinned(&a, &spec, Some(fp)) != Some(fp) || fingerprint_pinned(&b, &spec, Some(fp)) != Some(fp) {
            return Err(format!("pin {fp:016x} is not the fingerprint"));
        }
    }
    if fingerprint_pinned(&one("e", ""), &spec, Some(7)) != Some(7) {
        return Err("a pin on a row without features is not the fingerprint".into());
    }
    if fingerprint_pinned(&a, &spec, None) != fingerprint_record(&a, &spec) || fingerprint_pinned(&a, &spec, None).is_none() {
        return Err("no pin is not version 1".into());
    }
    if fingerprint_pinned(&a, &spec, None) == fingerprint_pinned(&b, &spec, None) {
        return Err("two texts hash alike".into());
    }
    for t in ["", "---", "   "] {
        if fingerprint_pinned(&one("e", t), &spec, None).is_some() {
            return Err(format!("{t:?} has a fingerprint"));
        }
    }
    let (g, gspec) = golden_record();
    if fingerprint_pinned(&g, &gspec, None) != Some(GOLDEN) {
        return Err("golden fingerprint".into());
    }
    Ok(())
}

#[test]
fn pin_replaces_the_text_hash() {
    pin_checks().expect("pin");
}

#[test]
fn memory_index_equals_the_corpus() {
    mem_checks().expect("memory");
}

#[test]
fn every_part_has_a_pair_sharing_only_it() {
    let rows = fixture_rows();
    let mut engine = MemEngine::new(&rows, &["t", "other"]);
    let ans = ask(&mut engine, "t", &IdRange::all(), 3, u64::MAX).expect("near");
    for (a, b, part) in SEG_PAIRS {
        for p in 0..4 {
            assert_eq!(segment(a, p) == segment(b, p), p == part, "part {p} of the part-{part} pair");
            assert_eq!(dups::segment(a, p), segment(a, p));
        }
        assert!(ans.near.iter().any(|x| (x.a, x.b) == ordered(a, b) && x.distance == 3), "part {part}");
    }
}

// ---------------------------------------------------------------- store

type Edit = (String, String, Option<Record>);

const HOLD: u16 = 900;

struct UpperHolds;

impl Visibility for UpperHolds {
    fn id(&self) -> &str {
        "e3t5-upper/1"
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

/// The same held set under a provider id no stamp carries: coverage never
/// holds, so the table is indexed in memory.
struct BruteVis<V>(V);

impl<V: Visibility> Visibility for BruteVis<V> {
    fn id(&self) -> &str {
        "e3t5-brute"
    }

    fn held(&self, r: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        self.0.held(r)
    }
}

fn session() -> (Hash, Record) {
    let s = Session {
        actor: "e3t5".to_string(),
        parent: None,
        kind: SessionKind::Work,
        grant: None,
        instruction_ref: "test:e3t5".to_string(),
        instruction_hash: Hash(sha256(b"e3t5")),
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
            let d = sha256(format!("e3t5-nonce/{i}").as_bytes());
            let mut n = [0u8; 16];
            n.copy_from_slice(&d[..16]);
            Ok(n)
        })
        .expect("session record");
    (id, rec)
}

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
}

impl Store {
    fn new(tables: &[&str], vis: Arc<dyn Visibility + Send + Sync>) -> Self {
        let fixed = FixedSpecs(tables.iter().map(|t| ((*t).to_owned(), title_spec())).collect());
        let ic = IndexConfig::new(Arc::new(fixed.clone()), vis);
        let mut cfg = history::engine_config([0x45; 16], Hash::ZERO);
        cfg.upper.push(UpperTable { id: HOLD, name: "test-held", kind: UpperKind::Authoritative });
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
        }
    }

    fn put(&mut self, table: &str, id: &str, title: &str) -> Edit {
        let mut n = self.nonce;
        let r = Record::from_values(table, id, vec![("title".to_owned(), Value::Str(title.to_owned()))], None, &mut || {
            n += 1;
            let d = sha256(&n.to_be_bytes());
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            Ok(out)
        })
        .expect("record");
        self.nonce = n;
        (table.to_owned(), id.to_owned(), Some(r))
    }

    fn version(&self, table: &str, id: &str) -> Hash {
        self.versions[&(table.to_owned(), id.to_owned())]
    }

    /// One sealed transaction with one commit of `edits`, then `masks` and
    /// `holds`.
    fn txn(&mut self, mut edits: Vec<Edit>, masks: &[Hash], holds: &[Hash]) {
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
        }
        for h in masks {
            let m = record::mask_bytes(&self.bytes[h]).expect("mask bytes");
            txn.mask_object(h, &m).expect("mask");
        }
        for h in holds {
            txn.set_local(LocalChange::PutUpper { table: HOLD, key: h.0.to_vec(), value: Vec::new() }).expect("hold");
        }
        let head = txn.head();
        ix::finish(txn, head, Durability::Full, &self.ic).expect("finish");
    }
}

/// The store through `near_dups_with`.
struct StoreEngine<'a> {
    st: &'a Store,
    vis: &'a dyn Visibility,
}

impl StoreEngine<'_> {
    fn answer(&self, table: &str, r: &IdRange, max_distance: u32, limit: u64) -> Result<NearAnswer, Failure> {
        let snap = self.st.b.snapshot().map_err(Failure::Store)?;
        let ctx = Context { specs: &self.st.specs, providers: &NoProviders };
        dups::near_dups_with(&*snap, &ctx, table, key_range(r), max_distance, limit, self.vis)
    }
}

impl SimEngine for StoreEngine<'_> {
    fn near_dups(&mut self, req: &NearReq<'_>) -> Result<oracle::NearDups, NearError> {
        convert(self.answer(req.table, req.range, req.max_distance, req.limit).map(|a| a.near), req.table)
    }
}

fn norm_fp(t: &str) -> Option<u64> {
    simhash::fingerprint(&[text::normalize(t)])
}

/// A one-letter change of `t` at distance 1..=3, first in position and
/// letter order.
fn close_variant(t: &str) -> Option<String> {
    let base = norm_fp(t)?;
    let chars: Vec<char> = t.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if !c.is_ascii_lowercase() {
            continue;
        }
        for n in b'a'..=b'z' {
            let mut v = chars.clone();
            v[i] = char::from(n);
            let s: String = v.into_iter().collect();
            if norm_fp(&s).is_some_and(|f| (1..=3).contains(&distance(base, f))) {
                return Some(s);
            }
        }
    }
    None
}

/// Final visible state of the store scenario: id → (title, sight).
type Rows = BTreeMap<String, (String, Sight)>;

/// Two sealed transactions on `doc`: a base with classes, a near pair,
/// rows without features, and fillers; then an update that leaves a dead
/// base row, a delete, a new row that joins a base class from the
/// fragment, a masked row, and a held row. `blank` has a spec and no rows.
fn scenario() -> Result<(Store, Rows), String> {
    let mut st = Store::new(&["doc", "blank"], Arc::new(UpperHolds));
    let near_b = close_variant("neighbor neighbor neighbor").ok_or("no close variant")?;
    let mut rows: Rows = BTreeMap::new();
    let mut base = vec![
        ("a1", "alpha beta gamma".to_owned()),
        ("a2", "alpha beta gamma".to_owned()),
        ("a3", "alpha beta gamma".to_owned()),
        ("id10", "same words here".to_owned()),
        ("id2", "same words here".to_owned()),
        ("id3", "same words here".to_owned()),
        ("u1", "uniq shared text".to_owned()),
        ("u2", "uniq shared text".to_owned()),
        ("m1", "masked twin text".to_owned()),
        ("m2", "masked twin text".to_owned()),
        ("h1", "held twin text".to_owned()),
        ("h2", "held twin text".to_owned()),
        ("n1", "neighbor neighbor neighbor".to_owned()),
        ("n2", near_b),
        ("e1", String::new()),
        ("p1", "---".to_owned()),
    ];
    let fillers: Vec<(String, String)> = (0..30).map(|i| (format!("f{i:02}"), format!("filler number {i} and {}", i * 7))).collect();
    let mut edits = Vec::new();
    for (id, t) in base.drain(..) {
        edits.push(st.put("doc", id, &t));
        rows.insert(id.to_owned(), (t, Sight::Live));
    }
    for (id, t) in &fillers {
        edits.push(st.put("doc", id, t));
        rows.insert(id.clone(), (t.clone(), Sight::Live));
    }
    st.txn(edits, &[], &[]);
    let (m1, h1) = (st.version("doc", "m1"), st.version("doc", "h1"));
    let edits = vec![
        st.put("doc", "u1", "entirely new words"),
        ("doc".to_owned(), "a3".to_owned(), None),
        st.put("doc", "z1", "alpha beta gamma"),
    ];
    st.txn(edits, &[m1], &[h1]);
    rows.insert("u1".into(), ("entirely new words".into(), Sight::Live));
    rows.remove("a3");
    rows.insert("z1".into(), ("alpha beta gamma".into(), Sight::Live));
    rows.get_mut("m1").ok_or("m1")?.1 = Sight::Masked;
    rows.get_mut("h1").ok_or("h1")?.1 = Sight::PurgeHeld;
    Ok((st, rows))
}

fn store_corpus(rows: &Rows) -> Corpus {
    let mut c = Corpus::new();
    c.add_table("doc").expect("doc");
    c.add_table("blank").expect("blank");
    for (id, (t, sight)) in rows {
        c.push("doc", DupRow { id: id.clone(), sight: *sight, columns: vec![text::normalize(t)], pin: None }).expect("row");
    }
    c
}

fn store_checks() -> Check {
    let (st, rows) = scenario()?;
    let mut corpus = store_corpus(&rows);
    corpus.self_check()?;
    let ranges = [
        IdRange::all(),
        range(Some("a2"), Some("id3")),
        range(Some("id2"), Some("id2")),
        range(None, Some("m")),
        range(Some("n"), None),
        range(Some("a1"), Some("z1")),
    ];
    let brute = BruteVis(UpperHolds);
    let engines: [(&str, &dyn Visibility, Path); 2] =
        [("stored index", &UpperHolds, Path::Index), ("memory index", &brute, Path::SnapshotIndex)];
    for (label, vis, path) in engines {
        let mut engine = StoreEngine { st: &st, vis };
        let a = engine.answer("doc", &IdRange::all(), 3, u64::MAX).map_err(|e| format!("{label}: {e}"))?;
        if a.path != path {
            return Err(format!("{label}: path {:?}", a.path));
        }
        same_as_corpus(label, &mut engine, &mut corpus, &["doc", "blank", "missing"], &ranges)?;
        let Near::Dups(d) = a.near else { return Err(format!("{label}: incomplete")) };
        let alpha = norm_fp("alpha beta gamma").ok_or("alpha")?;
        let class = d.classes.iter().find(|c| c.fingerprint == alpha).ok_or("no alpha class")?;
        if class.ids != [b"a1".to_vec(), b"a2".to_vec(), b"z1".to_vec()] {
            return Err(format!("{label}: alpha class across segments {:?}", class.ids));
        }
        for gone in ["uniq shared text", "masked twin text", "held twin text"] {
            let fp = norm_fp(gone).ok_or("fp")?;
            if d.classes.iter().any(|c| c.fingerprint == fp) {
                return Err(format!("{label}: class of {gone:?} has a dead or hidden row"));
            }
        }
        if d.near.is_empty() {
            return Err(format!("{label}: no near pair"));
        }
    }
    let snap = st.b.snapshot().map_err(|e| e.to_string())?;
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let mine = dups::near_dups(&*snap, &ctx, "missing", KeyRange::all(), 3, 10);
    let exec_err = exec::run(&*snap, "missing", "count", &ctx);
    match (mine, exec_err) {
        (Err(Failure::Query(a)), Err(Failure::Query(b))) if a == b && a.kind == ErrorKind::UnknownTable && a.msg == "no table \"missing\"" => {}
        (a, b) => return Err(format!("unknown table: {a:?} vs {b:?}")),
    }
    Ok(())
}

#[test]
fn store_index_equals_the_corpus() {
    store_checks().expect("store");
}

// ----------------------------------------------------------------

fn blob_key(table: &str, seg: u32, i: u32) -> Vec<u8> {
    let mut k = vec![0x05];
    k.extend_from_slice(table.as_bytes());
    k.push(0);
    k.extend_from_slice(&seg.to_be_bytes());
    k.extend_from_slice(&i.to_be_bytes());
    k
}

fn corrupt_what(r: Result<impl std::fmt::Debug, Failure>) -> Option<&'static str> {
    match r {
        Err(Failure::Store(cretula::Error::Corrupt { what, .. })) => Some(what),
        _ => None,
    }
}

/// Block 0's ids are rewritten to a valid block whose last id is block 1's
/// first id. The directory is untouched, so only the cross-block check of
/// the lazy reader can see it: a page and `near_dups` must fail.
#[test]
fn id_block_reaching_the_next_block_fails_the_query() {
    let rows = BLOCK_ROWS + 76;
    let mut st = Store::new(&["blk"], Arc::new(ReplayHolds));
    let edits: Vec<Edit> = (0..rows).map(|i| st.put("blk", &format!("r{i:06}"), &format!("row {i} text"))).collect();
    st.txn(edits, &[], &[]);
    let mut ids: Vec<Vec<u8>> = (0..BLOCK_ROWS - 1).map(|i| format!("r{i:06}").into_bytes()).collect();
    ids.push(format!("r{BLOCK_ROWS:06}").into_bytes());
    let proj: Vec<ProjRow> = ids.into_iter().map(|id| ProjRow { id, scans: Vec::new(), texts: Vec::new(), simhash: None }).collect();
    let fake = Segment::build(&proj, 0, 0).expect("build").encode().expect("encode");
    assert_eq!(fake.blobs.len(), 2);
    {
        let mut txn = st.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        ix::seal(&mut *txn, &st.ic).expect("seal");
        let key = blob_key("blk", 0, 0);
        assert!(txn.kv_get(Kv::IndexMeta, &key).expect("get").is_some());
        txn.kv_put(Kv::IndexMeta, &key, &fake.blobs[0]).expect("put");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }
    let snap = st.b.snapshot().expect("snap");
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    let e = cretula::index::plan::explain(&*snap, "blk", "count", &ctx).expect("explain");
    assert_eq!(e.path, Path::Index);
    assert_eq!(corrupt_what(exec::run(&*snap, "blk", "order id limit 5000", &ctx)), Some("column id order"));
    assert_eq!(corrupt_what(exec::run(&*snap, "blk", "order id limit 5", &ctx)), Some("column id order"));
    let tail = format!("order id after r{:06} limit 5", BLOCK_ROWS + 3);
    assert!(exec::run(&*snap, "blk", &tail, &ctx).is_ok(), "a page in block 1 only does not read block 0");
    assert_eq!(corrupt_what(dups::near_dups(&*snap, &ctx, "blk", KeyRange::all(), 3, u64::MAX)), Some("column id order"));
    assert!(matches!(ix::verify(&*snap, &st.ic).expect("verify").health, ix::Health::Damaged(_)));
}

// ---------------------------------------------------------------- 10,000 random texts

struct Mix64(u64);

impl Mix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const CJK: [char; 20] = [
    '漢', '字', '東', '京', '資', '料', '語', '山', '川', '海', '空', '雨', '花', '鳥', '風', '月', '日', '本', '中', '文',
];

fn latin_word(rng: &mut Mix64) -> String {
    let len = 4 + rng.below(4);
    (0..len).map(|_| char::from(b'a' + rng.below(26) as u8)).collect()
}

fn original(rng: &mut Mix64, i: usize) -> String {
    if i.is_multiple_of(7) {
        let len = 5 + rng.below(5);
        (0..len).map(|_| CJK[rng.below(CJK.len())]).collect()
    } else {
        let w = latin_word(rng);
        format!("{w} {w} {w}")
    }
}

/// One random scalar replaced; up to 32 tries for distance 1..=3.
fn rewrite(rng: &mut Mix64, orig: &str) -> String {
    let base = norm_fp(orig);
    let chars: Vec<char> = orig.chars().collect();
    let slots: Vec<usize> = (0..chars.len()).filter(|&i| chars[i] != ' ').collect();
    let mut best = String::new();
    let mut best_d = u32::MAX;
    for _ in 0..32 {
        let mut v = chars.clone();
        let at = slots[rng.below(slots.len())];
        v[at] = if v[at].is_ascii_lowercase() { char::from(b'a' + rng.below(26) as u8) } else { CJK[rng.below(CJK.len())] };
        let s: String = v.into_iter().collect();
        let d = match (base, norm_fp(&s)) {
            (Some(a), Some(b)) => distance(a, b),
            _ => u32::MAX,
        };
        let rank = |d: u32| if (1..=3).contains(&d) { 0 } else { d.saturating_add(1) };
        if rank(d) < rank(best_d) || best.is_empty() {
            best = s;
            best_d = d;
        }
        if (1..=3).contains(&d) {
            break;
        }
    }
    best
}

/// `n` originals (a dense run, or one Latin word three times) and one
/// rewrite each: a third repeat the whole text (same features, distance 0),
/// the rest change one scalar.
fn pairs(n: usize, seed: u64) -> Vec<(String, String)> {
    let mut rng = Mix64(seed);
    (0..n)
        .map(|i| {
            let o = original(&mut rng, i);
            let w = if i.is_multiple_of(3) { format!("{o} {o}") } else { rewrite(&mut rng, &o) };
            (o, w)
        })
        .collect()
}

/// Originals in one sealed transaction and rewrites in a second (two
/// segments).
fn rewrite_store(texts: &[(String, String)]) -> Store {
    let mut st = Store::new(&["rand"], Arc::new(ReplayHolds));
    let a: Vec<Edit> = texts.iter().enumerate().map(|(i, (o, _))| st.put("rand", &format!("o{i:06}"), o)).collect();
    st.txn(a, &[], &[]);
    let b: Vec<Edit> = texts.iter().enumerate().map(|(i, (_, w))| st.put("rand", &format!("w{i:06}"), w)).collect();
    st.txn(b, &[], &[]);
    st
}

type IdPairs = BTreeSet<(String, String)>;

fn pair_of(a: &str, b: &str) -> (String, String) {
    if a < b { (a.to_owned(), b.to_owned()) } else { (b.to_owned(), a.to_owned()) }
}

/// Every id pair of the answer: inside each class, and across each pair
/// of fingerprints.
fn expand(d: &dups::NearDups, holders: &BTreeMap<u64, Vec<String>>) -> Result<IdPairs, String> {
    let mut out = IdPairs::new();
    for c in &d.classes {
        let ids: Vec<String> = c.ids.iter().map(|i| String::from_utf8(i.clone()).expect("utf-8")).collect();
        if holders.get(&c.fingerprint) != Some(&ids) {
            return Err(format!("class {:016x} is not its holders", c.fingerprint));
        }
        for (i, a) in ids.iter().enumerate() {
            for b in &ids[i + 1..] {
                out.insert(pair_of(a, b));
            }
        }
    }
    for p in &d.near {
        let (Some(xa), Some(xb)) = (holders.get(&p.a), holders.get(&p.b)) else {
            return Err(format!("pair {:016x} {:016x} names a fingerprint no row has", p.a, p.b));
        };
        for a in xa {
            for b in xb {
                out.insert(pair_of(a, b));
            }
        }
    }
    Ok(out)
}

/// Independent scan: every two visible fingerprinted rows within 3.
fn brute_pairs(rows: &[(u64, String)]) -> IdPairs {
    let mut out = IdPairs::new();
    for (i, (fa, a)) in rows.iter().enumerate() {
        for (fb, b) in &rows[i + 1..] {
            if (fa ^ fb).count_ones() <= 3 {
                out.insert(pair_of(a, b));
            }
        }
    }
    out
}

fn fingerprints(texts: &[(String, String)]) -> Vec<(u64, String)> {
    let mut rows = Vec::new();
    for (i, (o, w)) in texts.iter().enumerate() {
        for (id, t) in [(format!("o{i:06}"), o), (format!("w{i:06}"), w)] {
            if let Some(fp) = norm_fp(t) {
                rows.push((fp, id));
            }
        }
    }
    rows
}

fn run_store(st: &Store) -> NearAnswer {
    let snap = st.b.snapshot().expect("snap");
    let ctx = Context { specs: &st.specs, providers: &NoProviders };
    dups::near_dups(&*snap, &ctx, "rand", KeyRange::all(), 3, u64::MAX).expect("near")
}

fn recall(texts: &[(String, String)], st: &Store) {
    let ans = run_store(st);
    assert_eq!(ans.path, Path::Index);
    let Near::Dups(d) = ans.near else { panic!("incomplete") };
    let rows = fingerprints(texts);
    let mut holders: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (fp, id) in &rows {
        holders.entry(*fp).or_default().push(id.clone());
    }
    for ids in holders.values_mut() {
        ids.sort();
    }
    let got = expand(&d, &holders).expect("expand");
    let want = brute_pairs(&rows);
    let extra: Vec<_> = got.difference(&want).take(3).collect();
    let missing: Vec<_> = want.difference(&got).take(3).collect();
    assert!(extra.is_empty() && missing.is_empty(), "extra {extra:?} missing {missing:?}");
    let (mut known, mut known_near, mut far) = (0usize, 0usize, 0usize);
    for (i, (o, w)) in texts.iter().enumerate() {
        let (Some(a), Some(b)) = (norm_fp(o), norm_fp(w)) else { continue };
        let dist = distance(a, b);
        if dist > 3 {
            far += 1;
            continue;
        }
        known += 1;
        if dist > 0 {
            known_near += 1;
        }
        assert!(got.contains(&pair_of(&format!("o{i:06}"), &format!("w{i:06}"))), "rewrite {i} at distance {dist} not found");
    }
    let other = got.len() - known;
    println!(
        "rewrites n={} found={known} (distance 0: {}, 1..=3: {known_near}) farther={far} classes={} near={} id_pairs={} not_a_known_rewrite={other} rate={:.4}",
        texts.len(),
        known - known_near,
        d.classes.len(),
        d.near.len(),
        got.len(),
        other as f64 / got.len().max(1) as f64
    );
    assert!(known_near > texts.len() / 3, "{known_near}");
}

#[test]
fn ten_thousand_rewrites_are_all_found() {
    let texts = pairs(10_000, 0x5435_0000_0000_0001);
    let st = rewrite_store(&texts);
    recall(&texts, &st);
}

/// speed: the whole of one table, distance 3, no limit, on the
/// stored index (two segments). Run alone on the reference machine:
/// `cargo test --release --test e3_t5_near -- --ignored measure_near_dups --nocapture --test-threads=1`.
/// The store is built in this process, so its pages are warm. `cold` is
/// the first run; then 21 runs, sorted: p50 is the 11th, p95 the 20th.
/// Fails when p50 is not under 200 ms (10,000 rows) or 3 s (100,000 rows).
#[test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
fn measure_near_dups() {
    for (rows, target) in [(10_000usize, Duration::from_millis(200)), (100_000, Duration::from_secs(3))] {
        let texts = pairs(rows / 2, 0x5435_0000_0000_0002 + rows as u64);
        let st = rewrite_store(&texts);
        let t = Instant::now();
        let first = run_store(&st);
        let cold = t.elapsed();
        assert_eq!(first.path, Path::Index);
        let mut v = Vec::with_capacity(21);
        for _ in 0..21 {
            let t = Instant::now();
            let a = run_store(&st);
            v.push(t.elapsed());
            assert_eq!(a, first);
        }
        let raw: Vec<u128> = v.iter().map(Duration::as_micros).collect();
        v.sort();
        let Near::Dups(d) = &first.near else { panic!("incomplete") };
        println!(
            "near_dups rows={rows} classes={} near={} p50_us={} p95_us={} cold_us={} raw={raw:?}",
            d.classes.len(),
            d.near.len(),
            v[10].as_micros(),
            v[19].as_micros(),
            cold.as_micros()
        );
        assert!(v[10] < target, "rows {rows}: p50 {:?} is not under {target:?}", v[10]);
    }
}

// ---------------------------------------------------------------- deliberate bugs

#[cfg(feature = "fault-injection")]
#[test]
fn deliberate_dup_bugs_are_caught() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let names = [
        (131, "a pinned row hashes its text"),
        (132, "the upper id bound is inclusive"),
        (133, "parts are shifted by 15 bits"),
        (134, "max_distance 3 keeps distance 4 pairs that share a part"),
        (135, "PurgeHeld rows are live"),
        (136, "over the limit returns a truncated Ok"),
        (137, "class ids sorted by length first"),
        (138, "max_distance 4 is answered"),
        (139, "dead rows are not subtracted"),
        (140, "no part 0 buckets"),
        (141, "no part 1 buckets"),
        (142, "no part 2 buckets"),
        (143, "no part 3 buckets"),
    ];
    let mut missed = Vec::new();
    for (n, what) in names {
        let how = catch_unwind(AssertUnwindSafe(|| {
            ix::set_fault(n);
            let r = pin_checks().and_then(|_| mem_checks()).and_then(|_| store_checks());
            r.err()
        }))
        .unwrap_or_else(|_| Some("panic".to_owned()));
        ix::set_fault(0);
        let caught = how.is_some();
        let line = how.unwrap_or_else(|| "MISSED".to_owned());
        let first: String = line.lines().next().unwrap_or("").chars().take(160).collect();
        println!("fault {n} ({what}): {first}");
        if !caught {
            missed.push(n);
        }
    }
    assert!(missed.is_empty(), "missed faults: {missed:?}");
}
