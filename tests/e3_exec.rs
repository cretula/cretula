// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! the brute-force executor on a memory store: predicates, counts,
//! groups, paging, as-of, `session =`, visibility, and providers.

#![cfg(feature = "store")]

use std::collections::{BTreeMap, BTreeSet};

use cretula::Hash;
use cretula::ce::Value;
use cretula::commit::{self, Commit, DbRoot};
use cretula::hash::sha256::sha256;
use cretula::hashing::{StoreNodes, write_nodes};
use cretula::history;
use cretula::prolly;
use cretula::query::exec::{
    self, Answer, Context, NoHolds, NoProviders, Providers, ReplayHolds, Snapshot, Visibility,
};
use cretula::query::{
    Arg, ArgToken, At, Capability, ErrorKind, Failure, FieldType, FixedSpecs, IndexSpec, Key, QueryError, parse,
};
use cretula::record::{self, Record};
use cretula::storage::mem::MemBackend;
use cretula::storage::{Backend, ReadStore, BackendRead, Durability, ObjKind, SpaceBudget, WriteClass};

mod headers;

const T: &str = "item";

struct Store {
    b: MemBackend,
    bytes: BTreeMap<Hash, Vec<u8>>,
    nonce: u64,
}

fn s(x: &str) -> Value {
    Value::Str(x.to_owned())
}

fn list(xs: &[&str]) -> Value {
    Value::List(xs.iter().map(|x| s(x)).collect())
}

fn head_db(r: &dyn BackendRead) -> DbRoot {
    let h = r.head();
    if h.commit == Hash::ZERO {
        return DbRoot::default();
    }
    commit::read_db(r, &h.db_root).expect("db")
}

impl Store {
    fn new() -> Self {
        let b = MemBackend::new(history::engine_config([31; 16], Hash::ZERO)).expect("backend");
        Self {
            b,
            bytes: BTreeMap::new(),
            nonce: 0,
        }
    }

    fn rec(&mut self, id: &str, fields: Vec<(&str, Value)>) -> Record {
        let values = fields.into_iter().map(|(n, v)| (n.to_owned(), v)).collect();
        let mut n = self.nonce;
        let r = Record::from_values(T, id, values, None, &mut || {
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

    /// One commit by `session` at `time`; `step` false leaves it off the
    /// head (a side commit).
    fn commit(&mut self, session: &str, time: i64, edits: Vec<(&str, String, Option<Record>)>, step: bool) -> Hash {
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
        let db = head_db(&*txn);
        let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
        for (t, id, r) in &edits {
            let v = r.as_ref().map(|r| {
                let bytes = r.encode().expect("encode");
                let h = txn.put_object(ObjKind::RECORD, &bytes).expect("put");
                self.bytes.insert(h, bytes);
                h
            });
            per.entry((*t).to_owned()).or_default().insert(id.as_bytes().to_vec(), v);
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
        let head = txn.head();
        let c = Commit {
            parents: if head.commit == Hash::ZERO { Vec::new() } else { vec![head.commit] },
            db_root,
            level_roots: Vec::new(),
            time_ms: time,
            session: headers::session_id(session),
            attribution: None,
            proposal: None,
            impact: None,
            git: None,
        };
        let new = commit::write_commit(&mut *txn, &c).expect("write commit");
        if step {
            history::step(&mut *txn, new).expect("step");
        }
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        new.commit
    }

    fn mask(&mut self, h: &Hash) {
        let masked = record::mask_bytes(&self.bytes[h]).expect("mask bytes");
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        txn.mask_object(h, &masked).expect("mask");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }

    fn set_tag(&mut self, name: &str, target: Hash) {
        let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
        commit::set_ref(&mut *txn, name, target).expect("ref");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
    }

    fn version(&self, id: &str) -> Hash {
        let snap = self.b.snapshot().expect("snapshot");
        let root = head_db(&*snap).get(T).expect("table");
        prolly::get(&StoreNodes(&*snap), &root, id.as_bytes()).expect("get").expect("present")
    }
}

fn spec() -> IndexSpec {
    IndexSpec::new(&[
        ("region", FieldType::Str),
        ("tags", FieldType::Str),
        ("n", FieldType::Int),
        ("d", FieldType::Date),
        ("name", FieldType::Str),
        ("from", FieldType::Date),
        ("until", FieldType::Date),
        ("code", FieldType::Ref),
        ("ok", FieldType::Bool),
    ])
    .facets(&["region", "tags", "n", "code", "ok"])
    .scans(&["n", "d"])
    .texts(&["name"])
    .valid("from", "until")
}

struct World {
    st: Store,
    c1: Hash,
    c2: Hash,
    side: Hash,
}

fn world() -> World {
    let mut st = Store::new();
    let mut edits: Vec<(&str, String, Option<Record>)> = ["S", "T"]
        .iter()
        .map(|n| (commit::SESSIONS_TABLE, headers::session_id(n).to_hex(), Some(headers::header_record(n))))
        .collect();
    let rows = vec![
        st.rec("a1", vec![
            ("region", s("gb-lon")),
            ("tags", list(&["x", "y"])),
            ("n", Value::Int(5)),
            ("d", s("2024-01-10")),
            ("name", s("Café Paris")),
            ("from", s("2024-01-01")),
            ("until", s("2024-02-01")),
        ]),
        st.rec("a2", vec![
            ("region", s("gb-man")),
            ("tags", list(&["y"])),
            ("n", Value::Int(10)),
            ("d", s("2024-02-29")),
            ("name", s("東京タワー")),
            ("from", s("2024-01-01")),
        ]),
        st.rec("a3", vec![("region", s("us-ny")), ("n", s("5")), ("name", s("banana"))]),
        st.rec("a4", vec![("tags", list(&[])), ("n", Value::Int(7)), ("name", s("an apple"))]),
        st.rec("a5", vec![("region", Value::Null), ("n", Value::Int(-3))]),
        st.rec("b1", vec![("region", s("gb-lon")), ("code", Value::Ref("a1".to_owned())), ("name", list(&["first line", "second"]))]),
        st.rec("b2", vec![("region", s("GB-LON")), ("ok", Value::Bool(true))]),
    ];
    for r in rows {
        edits.push((T, r.id.clone(), Some(r)));
    }
    let c1 = st.commit("S", 1000, edits, true);
    let a1 = st.rec("a1", vec![
        ("region", s("gb-lon")),
        ("tags", list(&["x", "y"])),
        ("n", Value::Int(6)),
        ("d", s("2024-01-10")),
        ("name", s("Café Paris")),
        ("from", s("2024-01-01")),
        ("until", s("2024-02-01")),
    ]);
    let c1row = st.rec("c1", vec![("region", s("fr")), ("tags", list(&["z"]))]);
    let c2 = st.commit("T", 2000, vec![(T, "a1".to_owned(), Some(a1)), (T, "c1".to_owned(), Some(c1row))], true);
    let side = st.commit("S", 3000, vec![(T, "z9".to_owned(), None)], false);
    st.set_tag("tag/v1", c1);
    World { st, c1, c2, side }
}

struct Holds(BTreeSet<Hash>);

impl Visibility for Holds {
    fn id(&self) -> &str {
        "test-holds"
    }

    fn held(&self, _: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        Ok(self.0.clone())
    }
}

struct Broken;

impl Visibility for Broken {
    fn id(&self) -> &str {
        "broken"
    }

    fn held(&self, _: &dyn BackendRead) -> cretula::Result<BTreeSet<Hash>> {
        Err(cretula::Error::NotFound)
    }
}

struct Fake {
    ids: BTreeSet<String>,
    seal: Hash,
}

impl Providers for Fake {
    fn supports(&self, cap: Capability) -> bool {
        matches!(cap, Capability::Claim | Capability::AsOfSeal)
    }

    fn ids(
        &self,
        _: &dyn BackendRead,
        _: &Snapshot,
        table: &str,
        cap: Capability,
        args: &[Arg],
        _: &BTreeSet<Hash>,
    ) -> Result<BTreeSet<String>, Failure> {
        assert_eq!((table, cap), (T, Capability::Claim));
        // The provider checks its own arguments: exactly one word `kind`.
        for a in args {
            let ok = matches!(&a.tokens[..], [ArgToken::Word(w)] if w.text == "kind");
            if !ok {
                return Err(Failure::Query(QueryError::new(ErrorKind::Param, a.span, "claim takes one argument: kind")));
            }
        }
        Ok(self.ids.clone())
    }

    fn resolve(&self, _: &dyn BackendRead, at: &At, _: (usize, usize)) -> Result<Hash, Failure> {
        assert!(matches!(at, At::Seal(_)));
        Ok(self.seal)
    }
}

struct Q<'a> {
    specs: FixedSpecs,
    vis: Option<&'a dyn Visibility>,
    prov: &'a dyn Providers,
}

impl<'a> Q<'a> {
    /// `vis` `None` uses the public query entry (authoritative visibility);
    /// `Some` uses the owner interface with that provider.
    fn new(vis: Option<&'a dyn Visibility>, prov: &'a dyn Providers) -> Self {
        let mut specs = FixedSpecs::default();
        specs.0.insert(T.to_owned(), spec());
        specs.0.insert("empty".to_owned(), IndexSpec::new(&[]));
        Self { specs, vis, prov }
    }

    fn ctx(&self) -> Context<'_> {
        Context {
            specs: &self.specs,
            providers: self.prov,
        }
    }

    fn run(&self, st: &Store, table: &str, q: &str) -> Result<Answer, Failure> {
        match self.vis {
            None => exec::query(&st.b, table, q, &self.ctx()),
            Some(vis) => {
                let snap = st.b.snapshot().expect("snapshot");
                exec::owner::run(&*snap, table, q, &self.ctx(), vis).map(|c| c.answer)
            }
        }
    }

    fn hidden(&self, st: &Store, q: &str) -> u64 {
        let snap = st.b.snapshot().expect("snapshot");
        exec::owner::run(&*snap, T, q, &self.ctx(), self.vis.unwrap_or(&ReplayHolds)).expect(q).hidden_rows
    }

    fn ids(&self, st: &Store, q: &str) -> Vec<String> {
        match self.run(st, T, q).unwrap_or_else(|e| panic!("{q}: {e}")) {
            Answer::Rows(p) => p.rows.into_iter().map(|r| r.id).collect(),
            other => panic!("{q}: {other:?}"),
        }
    }

    fn count(&self, st: &Store, q: &str) -> (u64, bool) {
        match self.run(st, T, q).unwrap_or_else(|e| panic!("{q}: {e}")) {
            Answer::Count(c) => (c.count, c.has_hidden),
            other => panic!("{q}: {other:?}"),
        }
    }

    fn fail(&self, st: &Store, q: &str) -> &'static str {
        self.run(st, T, q).expect_err(q).code()
    }
}

fn v(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn predicates() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    let cases: &[(&str, &[&str])] = &[
        ("", &["a1", "a2", "a3", "a4", "a5", "b1", "b2", "c1"]),
        ("region = gb-*", &["a1", "a2", "b1"]),
        ("region = \"gb-*\"", &[]),
        ("region = \"\"*", &["a1", "a2", "a3", "b1", "b2", "c1"]),
        ("not region = gb-*", &["a3", "a4", "a5", "b2", "c1"]),
        ("region = gb-lon or tags = z", &["a1", "b1", "c1"]),
        ("tags = y", &["a1", "a2"]),
        ("tags in (x, z)", &["a1", "c1"]),
        ("not tags = y", &["a3", "a4", "a5", "b1", "b2", "c1"]),
        ("n >= 5", &["a1", "a2", "a4"]),
        ("n = 5", &[]),
        ("n < 0", &["a5"]),
        ("n between 6 and 7", &["a1", "a4"]),
        ("d between 2024-01-10 and 2024-02-29", &["a1", "a2"]),
        ("d > 2024-02-29", &[]),
        // Rows without validity fields are unbounded at both ends.
        ("valid_at(2024-01-01)", &["a1", "a2", "a3", "a4", "a5", "b1", "b2", "c1"]),
        ("valid_at(2024-01-31) and n >= 5", &["a1", "a2", "a4"]),
        ("valid_at(2024-02-01) and n >= 5", &["a2", "a4"]),
        ("valid_at(2023-12-31)", &["a3", "a4", "a5", "b1", "b2", "c1"]),
        ("text ~ \"CAFÉ\"", &["a1"]),
        ("text ~ \"東京\"", &["a2"]),
        ("text ~ \"an\"", &["a4"]),
        ("text ~ \"nan\"", &["a3"]),
        ("text ~ \"first second\"", &["b1"]),
        ("text ~ \"linese\"", &[]),
        ("code = a1", &["b1"]),
        ("code = \"a1\"", &["b1"]),
        ("ok = true", &["b2"]),
        ("u = 1", &[]),
        ("not u = 1", &["a1", "a2", "a3", "a4", "a5", "b1", "b2", "c1"]),
        ("(region = gb-* or n > 6) and not tags = y", &["a4", "b1"]),
    ];
    for (text, want) in cases {
        assert_eq!(q.ids(st, text), v(want), "{text}");
    }
}

#[test]
fn counts_and_groups() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    assert_eq!(q.count(st, "count"), (8, false));
    assert_eq!(q.count(st, "count region = gb-*"), (3, false));
    let groups = |text: &str| match q.run(st, T, text).expect(text) {
        Answer::Groups(g) => g,
        other => panic!("{other:?}"),
    };
    let g = groups("count group by tags");
    let got: Vec<(Vec<Key>, u64)> = g.groups.iter().map(|g| (g.keys.clone(), g.count)).collect();
    let k = |x: &str| Key::Str(x.to_owned());
    assert_eq!(got, vec![(vec![k("x")], 1), (vec![k("y")], 2), (vec![k("z")], 1)]);
    assert_eq!((g.total, g.ungrouped), (8, 5));
    let g = groups("count region = gb-* group by region, tags");
    let got: Vec<(Vec<Key>, u64)> = g.groups.iter().map(|g| (g.keys.clone(), g.count)).collect();
    assert_eq!(got, vec![
        (vec![k("gb-lon"), k("x")], 1),
        (vec![k("gb-lon"), k("y")], 1),
        (vec![k("gb-man"), k("y")], 1),
    ]);
    assert_eq!((g.total, g.ungrouped), (3, 1));
    let g = groups("count group by n");
    let got: Vec<(Vec<Key>, u64)> = g.groups.iter().map(|g| (g.keys.clone(), g.count)).collect();
    assert_eq!(got, vec![(vec![Key::Int(-3)], 1), (vec![Key::Int(6)], 1), (vec![Key::Int(7)], 1), (vec![Key::Int(10)], 1)]);
    assert_eq!(g.ungrouped, 4, "a3's str \"5\" is not an int; b1, b2, c1 have none");
}

#[test]
fn paging() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    let all = q.ids(st, "limit 10000");
    let page = |text: &str| match q.run(st, T, text).expect(text) {
        Answer::Rows(p) => p,
        other => panic!("{other:?}"),
    };
    let mut joined = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let text = match &after {
            Some(a) => format!("after \"{a}\" limit 3"),
            None => "limit 3".to_owned(),
        };
        let p = page(&text);
        assert_eq!(p.snapshot, w.c2);
        assert!(p.rows.len() <= 3);
        joined.extend(p.rows.iter().map(|r| r.id.clone()));
        match p.next_after {
            Some(n) => {
                assert_eq!(Some(&n), p.rows.last().map(|r| &r.id));
                after = Some(n);
            }
            None => break,
        }
    }
    assert_eq!(joined, all);
    assert_eq!(q.ids(st, "after a55"), v(&["b1", "b2", "c1"]), "the cursor id need not exist");
    assert_eq!(q.ids(st, "after a15 limit 1"), v(&["a2"]), "byte order: a2 > a15");
    assert_eq!(q.ids(st, "after a2 limit 2"), v(&["a3", "a4"]), "strictly greater");
    assert_eq!(page("limit 8").next_after, None, "exactly limit rows: no next page");
    assert_eq!(page("limit 7").next_after.as_deref(), Some("b2"));
    assert_eq!(page("region = gb-* limit 2").next_after.as_deref(), Some("a2"));
    // Pages of a fixed commit stay put while the head moves.
    let fixed = format!("after a1 limit 3 as of commit {}", w.c1.to_hex());
    assert_eq!(q.ids(st, &fixed), v(&["a2", "a3", "a4"]));
}

#[test]
fn as_of() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    let c1 = w.c1.to_hex();
    assert_eq!(q.ids(st, &format!("n = 5 as of commit {c1}")), v(&["a1"]));
    assert_eq!(q.count(st, &format!("count as of commit {c1}")), (7, false));
    assert_eq!(q.ids(st, "n = 5 as of tag v1"), v(&["a1"]));
    assert_eq!(q.ids(st, "n = 5 as of time 1970-01-01T00:00:01.500Z"), v(&["a1"]));
    assert_eq!(q.ids(st, "n = 6 as of time 1970-01-01T00:00:02Z"), v(&["a1"]));
    assert_eq!(q.fail(st, "as of time 1970-01-01T00:00:00.500Z"), "NotFound");
    assert_eq!(q.fail(st, "as of tag nope"), "NotFound");
    assert_eq!(q.fail(st, &format!("as of commit {}", "ab".repeat(32))), "NotFound");
    assert_eq!(q.fail(st, &format!("as of seal {c1}")), "Unsupported");
    assert_eq!(q.fail(st, "as of git main"), "Unsupported");
    let side = w.side.to_hex();
    assert_eq!(q.count(st, &format!("count as of commit {side}")), (8, false), "side commits are readable");
}

#[test]
fn session_predicate() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    let (s_, t_) = (headers::session_id("S").to_hex(), headers::session_id("T").to_hex());
    assert_eq!(q.ids(st, &format!("session = {s_}")), v(&["a2", "a3", "a4", "a5", "b1", "b2"]));
    assert_eq!(q.ids(st, &format!("session = {t_}")), v(&["a1", "c1"]));
    assert_eq!(q.ids(st, &format!("not session = {t_}")), v(&["a2", "a3", "a4", "a5", "b1", "b2"]));
    assert_eq!(
        q.ids(st, &format!("session = {s_} as of commit {}", w.c1.to_hex())),
        v(&["a1", "a2", "a3", "a4", "a5", "b1", "b2"])
    );
    assert_eq!(q.ids(st, &format!("session = {t_} and tags = y")), v(&["a1"]));
    assert_eq!(q.fail(st, &format!("session = {s_} as of commit {}", w.side.to_hex())), "Unsupported");
    let other = "cd".repeat(32);
    assert!(q.ids(st, &format!("session = {other}")).is_empty());
    // An empty table (spec, no root): on the chain it is empty, off the
    // chain it is still Unsupported.
    match q.run(st, "empty", &format!("session = {s_}")) {
        Ok(Answer::Rows(p)) => assert!(p.rows.is_empty()),
        other => panic!("{other:?}"),
    }
    match q.run(st, "empty", &format!("session = {s_} as of commit {}", w.side.to_hex())) {
        Err(Failure::Query(e)) => assert_eq!((e.kind, e.span), (ErrorKind::Unsupported, (0, 74))),
        other => panic!("side commit, empty table: {other:?}"),
    }
}

#[test]
fn masked_and_held_rows_are_hidden() {
    let mut w = world();
    let a1 = w.st.version("a1");
    let a2 = w.st.version("a2");
    w.st.mask(&a2);
    {
        let q = Q::new(None, &NoProviders);
        let st = &w.st;
        assert_eq!(q.count(st, "count"), (7, true));
        assert_eq!(q.count(st, "count region = gb-*"), (2, true));
        assert_eq!(q.count(st, "count region = nowhere"), (0, true), "has_hidden does not depend on the condition");
        assert_eq!(q.hidden(st, "count"), 1, "the owner sees the exact number");
        assert_eq!(q.ids(st, "region = gb-*"), v(&["a1", "b1"]));
        assert_eq!(q.ids(st, "not region = gb-lon"), v(&["a3", "a4", "a5", "b2", "c1"]), "not leaves hidden rows out");
        assert!(q.ids(st, "text ~ \"東京\"").is_empty());
        assert_eq!(q.count(st, &format!("count as of commit {}", w.c1.to_hex())), (6, true), "as-of uses visibility of now");
        match q.run(st, T, "count group by tags").expect("groups") {
            Answer::Groups(g) => {
                assert_eq!(g.groups.iter().map(|g| g.count).collect::<Vec<_>>(), vec![1, 1, 1]);
                assert_eq!((g.total, g.has_hidden), (7, true));
            }
            other => panic!("{other:?}"),
        }
        match q.run(st, T, "limit 2").expect("page") {
            Answer::Rows(p) => assert!(p.has_hidden),
            other => panic!("{other:?}"),
        }
        let snap = st.b.snapshot().expect("snapshot");
        let head = exec::head_snapshot(&*snap);
        assert_eq!(exec::read_one(&*snap, &head, T, "a2").map(|_| ()).map_err(|e| e.code()), Err("Purged"));
        let shown = exec::read_one(&*snap, &head, T, "a1").expect("read").expect("present");
        assert!(!shown.held);
        assert!(exec::read_one(&*snap, &head, T, "zz").expect("read").is_none());
        let none = Q::new(Some(&NoHolds), &NoProviders);
        assert_eq!(none.count(st, "count"), (7, true), "masked rows stay hidden whatever the provider");
    }
    let holds = Holds([a1].into_iter().collect());
    let q = Q::new(Some(&holds), &NoProviders);
    let st = &w.st;
    assert_eq!(q.count(st, "count"), (6, true));
    assert_eq!(q.hidden(st, "count"), 2);
    assert_eq!(q.ids(st, "region = gb-*"), v(&["b1"]));
    assert_eq!(q.ids(st, "not tags = y"), v(&["a3", "a4", "a5", "b1", "b2", "c1"]));
    let snap = st.b.snapshot().expect("snapshot");
    let head = exec::head_snapshot(&*snap);
    let shown = exec::owner::read_one(&*snap, &head, T, "a1", &holds).expect("read").expect("present");
    assert!(shown.held, "a direct read returns a held version, marked");
    let broken = Q::new(Some(&Broken), &NoProviders);
    assert_eq!(broken.fail(st, "count"), "NotFound", "a failing visibility provider fails the query");
}

#[test]
fn providers_and_tables() {
    let w = world();
    let q = Q::new(None, &NoProviders);
    let st = &w.st;
    match q.run(st, T, "region = x and claim(kind)") {
        Err(Failure::Query(e)) => assert_eq!((e.kind, e.span), (ErrorKind::Unsupported, (15, 26))),
        other => panic!("{other:?}"),
    }
    let fake = Fake {
        ids: ["a1", "b2", "zz"].iter().map(|s| (*s).to_owned()).collect(),
        seal: w.c1,
    };
    let q = Q::new(None, &fake);
    assert_eq!(q.ids(st, "claim(kind) and region = gb-*"), v(&["a1"]));
    assert_eq!(q.ids(st, "not claim(kind)"), v(&["a2", "a3", "a4", "a5", "b1", "c1"]));
    match q.run(st, T, "claim(kind, result==ok)") {
        Err(Failure::Query(e)) => assert_eq!((e.kind, e.span), (ErrorKind::Param, (12, 22)), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(q.fail(st, "ref_status(ns, x)"), "Unsupported");
    assert_eq!(q.ids(st, &format!("n = 5 as of seal {}", w.c2.to_hex())), v(&["a1"]));
    match q.run(st, "nope", "count") {
        Err(Failure::Query(e)) => assert_eq!(e.kind, ErrorKind::UnknownTable),
        other => panic!("{other:?}"),
    }
    match q.run(st, "nope", "valid_at(2024-01-01)") {
        Err(Failure::Query(e)) => assert_eq!(e.kind, ErrorKind::UnknownTable, "the table is checked before bind"),
        other => panic!("{other:?}"),
    }
    match q.run(st, "empty", "") {
        Ok(Answer::Rows(p)) => assert!(p.rows.is_empty() && p.next_after.is_none()),
        other => panic!("{other:?}"),
    }
    let snap = st.b.snapshot().expect("snapshot");
    let with = |specs: &FixedSpecs, text: &str| {
        let ctx = Context {
            specs,
            providers: &NoProviders,
        };
        exec::run(&*snap, T, text, &ctx).map(|_| ()).map_err(|e| e.code())
    };
    let mut strict = FixedSpecs::default();
    strict.0.insert(T.to_owned(), spec().strict(true));
    assert_eq!(with(&strict, "zz = 1"), Err("UnknownField"));
    assert_eq!(with(&strict, "n = abc"), Err("Type"));
    // A spec that breaks its own rules, or of another version, does not run.
    let mut bad = FixedSpecs::default();
    bad.0.insert(T.to_owned(), IndexSpec::new(&[("name", FieldType::Int)]).texts(&["name"]));
    assert_eq!(with(&bad, "text ~ \"cafe\""), Err("Invalid"));
    let mut newer = spec();
    newer.normalize_version += 1;
    let mut other = FixedSpecs::default();
    other.0.insert(T.to_owned(), newer);
    assert_eq!(with(&other, "count"), Err("Unsupported"));
    let mut newer = spec();
    newer.simhash_version += 1;
    other.0.insert(T.to_owned(), newer);
    assert_eq!(with(&other, "count"), Err("Unsupported"));
    // A query bound to another spec than the snapshot's is refused.
    let specs = FixedSpecs([(T.to_owned(), spec())].into_iter().collect());
    let ctx = Context {
        specs: &specs,
        providers: &NoProviders,
    };
    let head = exec::head_snapshot(&*snap);
    let wrong = parse("count").expect("p").bind(Some(&spec().strict(true))).expect("b");
    assert_eq!(exec::execute(&*snap, &head, T, &wrong, &ctx).map(|_| ()).map_err(|e| e.code()), Err("Param"));
    let right = parse("count").expect("p").bind(Some(&spec())).expect("b");
    assert!(exec::execute(&*snap, &head, T, &right, &ctx).is_ok());
}

fn one_table(rows: Vec<(&str, Vec<(&str, Value)>)>) -> Store {
    let mut st = Store::new();
    let mut edits: Vec<(&str, String, Option<Record>)> =
        vec![(commit::SESSIONS_TABLE, headers::session_id("S").to_hex(), Some(headers::header_record("S")))];
    for (id, fields) in rows {
        let r = st.rec(id, fields);
        edits.push((T, id.to_owned(), Some(r)));
    }
    st.commit("S", 1000, edits, true);
    st
}

fn many(prefix: &str, n: usize) -> Value {
    Value::List((0..n).map(|i| s(&format!("{prefix}{i}"))).collect())
}

fn groups_of(q: &Q<'_>, st: &Store, text: &str) -> Result<(usize, u64, u64), &'static str> {
    match q.run(st, T, text) {
        Ok(Answer::Groups(g)) => Ok((g.groups.len(), g.total, g.ungrouped)),
        Ok(other) => panic!("{other:?}"),
        Err(e) => Err(e.code()),
    }
}

#[test]
fn group_limit() {
    let q = Q::new(None, &NoProviders);
    let st = one_table(vec![("r1", vec![("a", many("a", 20)), ("b", many("b", 20)), ("c", many("c", 20)), ("w", many("w", 20))])]);
    assert_eq!(groups_of(&q, &st, "count group by a, b, c, w"), Err("Limit"), "20^4 in one row");
    assert_eq!(groups_of(&q, &st, "count group by a, b, c"), Ok((8000, 1, 0)));
    let st = one_table(vec![("r1", vec![("a", many("a", 317)), ("b", many("b", 317))])]);
    assert_eq!(groups_of(&q, &st, "count group by a, b"), Err("Limit"), "317 x 317");
    assert_eq!(groups_of(&q, &st, "count group by a, b, c"), Ok((0, 1, 1)), "a missing field wins over the size");
    match q.run(&st, T, "count group by a, b") {
        Err(Failure::Query(e)) => assert_eq!(e.span, (15, 19)),
        other => panic!("{other:?}"),
    }
    let st = one_table(vec![("r1", vec![("a", many("a", 250)), ("b", many("b", 400))])]);
    assert_eq!(groups_of(&q, &st, "count group by a, b"), Ok((100_000, 1, 0)), "exactly the limit");
    let st = one_table(vec![
        ("r1", vec![("a", many("a", 250)), ("b", many("b", 400))]),
        ("r2", vec![("a", s("a0")), ("b", s("b0"))]),
        ("r3", vec![("a", s("z")), ("b", s("b0"))]),
    ]);
    assert_eq!(groups_of(&q, &st, "count r = 1 or a = z group by a, b"), Ok((1, 1, 0)));
    assert_eq!(groups_of(&q, &st, "count group by a, b"), Err("Limit"), "over the limit across rows");
}

#[test]
fn mixed_types_and_edges() {
    let q = Q::new(None, &NoProviders);
    let st = one_table(vec![
        ("m1", vec![("u", Value::Int(1))]),
        ("m2", vec![("u", s("1"))]),
        ("m3", vec![("u", Value::Num("1.0".to_owned()))]),
        ("m4", vec![("u", Value::Ref("1".to_owned()))]),
        ("m5", vec![("u", Value::Num("1.00".to_owned()))]),
        ("k1", vec![("n", Value::Int(i64::MIN))]),
        ("k2", vec![("n", Value::Int(i64::MAX))]),
        ("k3", vec![("n", Value::List(vec![Value::Int(3)]))]),
        ("p1", vec![("code", Value::Ref("é-x".to_owned()))]),
        ("p2", vec![("code", s("é-x"))]),
        ("p3", vec![("name", s("é-x"))]),
        ("p4", vec![("name", s("e\u{301}-x"))]),
        ("v1", vec![("from", s("2024-01-01")), ("until", s("2024-01-01"))]),
        ("v2", vec![("from", s("2024-02-30"))]),
        ("v3", vec![("until", Value::Int(5))]),
        ("v4", vec![("from", s("2024-01-01")), ("until", s("2024-01-02")), ("n", Value::Int(0))]),
    ]);
    assert_eq!(q.ids(&st, "u = 1"), v(&["m1"]));
    assert_eq!(q.ids(&st, "u = \"1\""), v(&["m2"]));
    assert_eq!(q.ids(&st, "u = 1.0"), v(&[]), "a literal never makes a num key");
    assert_eq!(q.ids(&st, "u in (1, \"1\")"), v(&["m1", "m2"]));
    assert_eq!(q.ids(&st, "not u = 1 and u = \"\"*"), v(&["m2"]));
    match q.run(&st, T, "count group by u").expect("groups") {
        Answer::Groups(g) => {
            let keys: Vec<Key> = g.groups.iter().map(|g| g.keys[0].clone()).collect();
            assert_eq!(keys, vec![
                Key::Str("1".to_owned()),
                Key::Ref("1".to_owned()),
                Key::Int(1),
                Key::Num("1.0".to_owned()),
                Key::Num("1.00".to_owned()),
            ]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(q.ids(&st, "n > 9223372036854775806"), v(&["k2"]));
    assert_eq!(q.ids(&st, "n >= 9223372036854775807"), v(&["k2"]));
    assert_eq!(q.ids(&st, "n > 9223372036854775807"), v(&[]));
    assert_eq!(q.ids(&st, "n < -9223372036854775807"), v(&["k1"]));
    assert_eq!(q.ids(&st, "n <= -9223372036854775808"), v(&["k1"]));
    assert_eq!(q.ids(&st, "n between -9223372036854775808 and 9223372036854775807"), v(&["k1", "k2", "v4"]));
    assert_eq!(q.ids(&st, "n = 3"), v(&["k3"]), "equality looks into lists");
    assert_eq!(q.ids(&st, "n >= 3"), v(&["k2"]), "comparisons take one scalar only");
    assert_eq!(q.ids(&st, "code = é-*"), v(&["p1"]), "ref prefix hits ref values only");
    assert_eq!(q.ids(&st, "code = \"\"*"), v(&["p1"]));
    assert_eq!(q.ids(&st, "name = é*"), v(&["p3"]), "prefix compares raw bytes");
    assert_eq!(q.ids(&st, "name = e*"), v(&["p4"]));
    let valid = q.ids(&st, "valid_at(2024-01-01)");
    for id in ["v1", "v2", "v3"] {
        assert!(!valid.contains(&id.to_owned()), "{id}: empty range or bad bound never matches");
    }
    assert!(valid.contains(&"v4".to_owned()));
    assert!(!q.ids(&st, "valid_at(2024-01-02)").contains(&"v4".to_owned()), "until is excluded");
    assert!(valid.contains(&"m1".to_owned()), "no validity fields: unbounded");
}

/// Brute-force timings on the memory backend (`--ignored`; measurement,
/// not a gate).
#[test]
#[ignore = "measurement"]
fn brute_force_timings() {
    for n in [10_000u32, 100_000] {
        let mut st = Store::new();
        let mut edits: Vec<(&str, String, Option<Record>)> =
            vec![(commit::SESSIONS_TABLE, headers::session_id("S").to_hex(), Some(headers::header_record("S")))];
        let words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"];
        for i in 0..n {
            let id = format!("id-{:08}", (u64::from(i) * 2_654_435_761) % 4_294_967_296);
            let name = format!(
                "{} {} {} record number {i} of the test corpus",
                words[(i % 10) as usize],
                words[((i / 10) % 10) as usize],
                words[((i / 100) % 10) as usize]
            );
            let r = st.rec(&id, vec![
                ("region", s(["gb-lon", "gb-man", "us-ny", "fr", "jp"][(i % 5) as usize])),
                ("tags", list(&[["x", "y", "z"][(i % 3) as usize]])),
                ("n", Value::Int(i64::from(i % 1000))),
                ("name", s(&name)),
            ]);
            edits.push((T, id, Some(r)));
        }
        st.commit("S", 1000, edits, true);
        let q = Q::new(None, &NoProviders);
        for text in ["count", "count region = gb-* and n < 500", "region = gb-lon and tags = y limit 50", "text ~ \"hotel india\" limit 50", "count group by region, tags"] {
            let mut samples = Vec::new();
            for _ in 0..5 {
                let t = std::time::Instant::now();
                q.run(&st, T, text).expect(text);
                samples.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            samples.sort_by(f64::total_cmp);
            println!("n={n} {text:?}: median {:.1} ms (min {:.1}, max {:.1})", samples[2], samples[0], samples[4]);
        }
    }
}

#[test]
fn pages_cover_the_count() {
    let mut st = Store::new();
    let mut edits: Vec<(&str, String, Option<Record>)> =
        vec![(commit::SESSIONS_TABLE, headers::session_id("S").to_hex(), Some(headers::header_record("S")))];
    for i in 0..300u32 {
        let id = format!("r{:04}-{}", (i * 7919) % 1000, i);
        let r = st.rec(&id, vec![("n", Value::Int(i64::from(i % 13))), ("region", s(if i % 3 == 0 { "gb-x" } else { "us" }))]);
        edits.push((T, id, Some(r)));
    }
    st.commit("S", 1000, edits, true);
    let q = Q::new(None, &NoProviders);
    for cond in ["", "region = gb-*", "n >= 4 and not region = us", "n in (1, 2, 3) or region = gb-x"] {
        let total = q.count(&st, &format!("count {cond}")).0;
        let mut seen: Vec<String> = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let text = match &after {
                Some(a) => format!("{cond} after \"{a}\" limit 17"),
                None => format!("{cond} limit 17"),
            };
            let p = match q.run(&st, T, &text).expect(&text) {
                Answer::Rows(p) => p,
                other => panic!("{other:?}"),
            };
            seen.extend(p.rows.iter().map(|r| r.id.clone()));
            match p.next_after {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        assert_eq!(seen.len() as u64, total, "{cond}");
        assert!(seen.windows(2).all(|w| w[0].as_bytes() < w[1].as_bytes()), "{cond}: strictly ascending");
    }
}
