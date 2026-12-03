// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Seeded multi-table corpus. Events record insert, replace, delete, mask,
//! and purge-held. The snapshot keeps the final row only. A deleted id is
//! not a hidden row. Masked and held rows are both hidden.

use super::{Cell, Field, Row, Scalar, Spec, Table, Ty, GENERATOR_VERSION, PROJECTION_VERSION};

/// One visibility or edit event. The snapshot keeps only the final row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Insert = 1,
    Replace = 2,
    Delete = 3,
    Mask = 4,
    PurgeHeld = 5,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: EventKind,
    pub table: String,
    pub id: String,
}

/// The in-memory snapshot the oracle scans.
#[derive(Clone, Debug)]
pub struct Corpus {
    pub snapshot: String,
    pub generator_version: u32,
    pub projection_version: u32,
    pub seed: u64,
    pub tables: Vec<Table>,
    pub events: Vec<Event>,
    ready: bool,
}

/// A filter the harness wraps as a list, a count, and a group-by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    pub table: String,
    /// The `or` expression, or empty for the whole visible table.
    pub text: String,
    /// Fields after `group by`, in order.
    pub group_fields: Vec<String>,
    /// Every group field is a required scalar, so group counts sum to the row count.
    pub scalar_groups: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableStats {
    pub name: String,
    pub rows: u64,
    pub visible: u64,
    pub hidden: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub seed: u64,
    pub generator_version: u32,
    pub projection_version: u32,
    pub rows: u64,
    pub visible: u64,
    pub hidden: u64,
    pub deleted: u64,
    pub replace_events: u64,
    pub mask_events: u64,
    pub purge_held: u64,
    pub tables: Vec<TableStats>,
    pub event_count: usize,
    pub rerun: String,
}

/// Corpus, the queries to check, and the summary a rerun prints.
pub struct Generated {
    pub corpus: Corpus,
    pub filters: Vec<Filter>,
    pub summary: Summary,
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }

    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.below(den) < num
    }
}

impl Corpus {
    pub fn new(snapshot: impl Into<String>) -> Self {
        Self {
            snapshot: snapshot.into(),
            generator_version: GENERATOR_VERSION,
            projection_version: PROJECTION_VERSION,
            seed: 0,
            tables: Vec::new(),
            events: Vec::new(),
            ready: false,
        }
    }

    pub fn add_table(&mut self, table: Table) {
        self.ready = false;
        self.tables.push(table);
    }

    pub fn finish(&mut self) {
        for table in &mut self.tables {
            table.finish();
        }
        self.ready = true;
    }

    /// Prepare text columns once. Later [`QueryEngine::execute`] calls this.
    pub fn ensure(&mut self) {
        if !self.ready {
            self.finish();
        }
    }

    pub fn summary(&self, queries: u32) -> Summary {
        let mut visible = 0u64;
        let mut hidden = 0u64;
        let mut tables = Vec::new();
        for table in &self.tables {
            let h = table.rows.iter().filter(|r| r.hidden).count() as u64;
            let n = table.rows.len() as u64;
            hidden += h;
            visible += n - h;
            tables.push(TableStats { name: table.name.clone(), rows: n, visible: n - h, hidden: h });
        }
        let deleted = self.events.iter().filter(|e| e.kind == EventKind::Delete).count() as u64;
        let replace_events = self.events.iter().filter(|e| e.kind == EventKind::Replace).count() as u64;
        let mask_events = self.events.iter().filter(|e| e.kind == EventKind::Mask).count() as u64;
        let purge_held = self.events.iter().filter(|e| e.kind == EventKind::PurgeHeld).count() as u64;
        Summary {
            seed: self.seed,
            generator_version: self.generator_version,
            projection_version: self.projection_version,
            rows: visible + hidden,
            visible,
            hidden,
            deleted,
            replace_events,
            mask_events,
            purge_held,
            tables,
            event_count: self.events.len(),
            rerun: format!("v06::generate(0x{:x}, {}, {queries})", self.seed, visible + hidden),
        }
    }
}

impl std::fmt::Display for Summary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seed={:#x} gen={} proj={} rows={} visible={} hidden={} deleted={} replace_events={} mask_events={} purge_held={} events={} rerun={}",
            self.seed,
            self.generator_version,
            self.projection_version,
            self.rows,
            self.visible,
            self.hidden,
            self.deleted,
            self.replace_events,
            self.mask_events,
            self.purge_held,
            self.event_count,
            self.rerun
        )?;
        for t in &self.tables {
            write!(f, "\n  {} rows={} visible={} hidden={}", t.name, t.rows, t.visible, t.hidden)?;
        }
        Ok(())
    }
}

/// FNV-1a over the snapshot, events, and row ids. It identifies a rerun.
pub fn digest(corpus: &Corpus) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    let mut feed = |b: &[u8]| {
        for x in b {
            h ^= u64::from(*x);
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    feed(corpus.snapshot.as_bytes());
    for ev in &corpus.events {
        feed(&[ev.kind as u8]);
        feed(ev.table.as_bytes());
        feed(ev.id.as_bytes());
    }
    for table in &corpus.tables {
        feed(table.name.as_bytes());
        for row in &table.rows {
            feed(row.id.as_bytes());
            feed(&[u8::from(row.hidden)]);
        }
    }
    h
}

const EN: &[&str] = &[
    "banana split",
    "an apple",
    "the engine query",
    "Cafe au lait",
    "plain text",
    "x-an token",
    "use c++ here",
    "abcd token",
];

const CJK: &[&str] = &["漢字查詢", "全文測試", "資料列", "カバナ", "ＡＢＣ欄", "hello 世界", "ｶﾞス"];

const REGIONS: &[&str] = &["gb-north", "gb-south", "jp-east", "us", "gb-*", ""];

/// `SEED_10K` is the harness seed. Any other seed is deterministic too.
pub fn generate(seed: u64, rows: u32, queries: u32) -> Generated {
    let mut corpus = Corpus::new(format!("{seed:064x}"));
    corpus.seed = seed;
    corpus.add_table(Table::new("alpha", spec_alpha()));
    corpus.add_table(Table::new("beta", spec_beta()));
    corpus.add_table(Table::new("gamma", spec_gamma()));
    let mut kept = plant(&mut corpus, rows);
    let mut rng = Rng::new(seed);
    let mut seq = 1000u64;
    let mut guard = 0u32;
    while kept < rows && guard < rows.saturating_mul(4) + 8 {
        guard += 1;
        seq += 1;
        let ti = (seq as usize) % 3;
        let id = random_id(seq);
        let mut row = make_row(&id, ti, &mut rng);
        push_event(&mut corpus, EventKind::Insert, ti, &id);
        if rng.chance(15, 100) {
            mutate(&mut row, ti, &mut rng);
            push_event(&mut corpus, EventKind::Replace, ti, &id);
            if rng.chance(30, 100) {
                mutate(&mut row, ti, &mut rng);
                push_event(&mut corpus, EventKind::Replace, ti, &id);
            }
        }
        if rng.chance(6, 100) {
            push_event(&mut corpus, EventKind::Delete, ti, &id);
            continue;
        }
        if rng.chance(4, 100) {
            row.hidden = true;
            push_event(&mut corpus, EventKind::PurgeHeld, ti, &id);
        } else if rng.chance(8, 100) {
            row.hidden = true;
            push_event(&mut corpus, EventKind::Mask, ti, &id);
        }
        corpus.tables[ti].push(row);
        kept += 1;
        if id.starts_with("same-") && kept < rows {
            let other = (ti + 1) % 3;
            if !corpus.tables[other].rows.iter().any(|r| r.id == id) {
                let twin = make_row(&id, other, &mut rng);
                push_event(&mut corpus, EventKind::Insert, other, &id);
                corpus.tables[other].push(twin);
                kept += 1;
            }
        }
    }
    corpus.finish();
    let filters = build_filters(&corpus, queries, &mut rng);
    let summary = corpus.summary(queries);
    Generated { corpus, filters, summary }
}

fn plant(corpus: &mut Corpus, rows: u32) -> u32 {
    let mut kept = 0u32;
    let add = |corpus: &mut Corpus, ti: usize, row: Row, kept: &mut u32, rows: u32| {
        if *kept >= rows {
            return;
        }
        push_event(corpus, EventKind::Insert, ti, &row.id);
        if row.hidden {
            let kind = if row.id == "held-1" { EventKind::PurgeHeld } else { EventKind::Mask };
            push_event(corpus, kind, ti, &row.id);
        }
        corpus.tables[ti].push(row);
        *kept += 1;
    };
    add(corpus, 0, planted("a\"b", 0, "gb-north", "banana split", "漢字查詢", false), &mut kept, rows);
    add(corpus, 0, planted("a\\b", 1, "jp-east", "Café au lait", "ｶﾞス", false), &mut kept, rows);
    add(corpus, 0, planted("id*1", 0, "gb-*", "an apple", "全文測試", false), &mut kept, rows);
    add(corpus, 0, planted("列0001", 2, "us", "plain text", "資料列", false), &mut kept, rows);
    add(corpus, 0, planted("same-0001", 0, "gb-south", "x-an token", "hello 世界", false), &mut kept, rows);
    add(corpus, 1, beta_row("same-0001", "zz", "資料列", false), &mut kept, rows);
    add(corpus, 0, planted("hid-1", 3, "only-hidden", "secret", "漢字", true), &mut kept, rows);
    add(corpus, 0, planted("held-1", 0, "held", "held title", "漢字", true), &mut kept, rows);
    let mut edge = planted("edge-day", 0, "gb-north", "banana split", "邊界日", false);
    if let (Some(a), Some(b)) = (super::date_to_days(2020, 1, 1), super::date_to_days(2020, 1, 3)) {
        edge.cells.insert("opened".into(), Cell::One(Scalar::Date(a)));
        edge.cells.insert("valid_from".into(), Cell::One(Scalar::Date(a)));
        edge.cells.insert("valid_until".into(), Cell::One(Scalar::Date(b)));
    }
    add(corpus, 0, edge, &mut kept, rows);
    add(
        corpus,
        0,
        planted("empty-reg", 0, "", "abcd token", "カバナ", false),
        &mut kept,
        rows,
    );
    let mut null_reg = planted("null-reg", 1, "us", "an apple", "ＡＢＣ欄", false);
    null_reg.cells.insert("region".to_string(), Cell::Null);
    add(corpus, 0, null_reg, &mut kept, rows);
    if kept < rows {
        push_event(corpus, EventKind::Insert, 0, "gone-1");
        push_event(corpus, EventKind::Delete, 0, "gone-1");
    }
    kept
}

fn planted(id: &str, bucket: usize, region: &str, title: &str, body: &str, hidden: bool) -> Row {
    let buckets = ["a", "b", "c", "d"];
    let mut row = Row::new(id)
        .set("bucket", str_cell(buckets[bucket]))
        .set("region", str_cell(region))
        .set("n", Cell::One(Scalar::Int(i64::from(bucket as u32) + 3)))
        .set("flag", Cell::One(Scalar::Bool(bucket.is_multiple_of(2))))
        .set("title", str_cell(title))
        .set("body", str_cell(body))
        .set("tags", Cell::List(vec![Scalar::Str("an".into()), Scalar::Str("banana".into())]))
        .set("blurbs", Cell::List(vec![Scalar::Str("hello".into()), Scalar::Str("world".into())]));
    if hidden {
        row.hidden = true;
    }
    row
}

fn beta_row(id: &str, code: &str, note: &str, hidden: bool) -> Row {
    let mut row = Row::new(id)
        .set("bucket", str_cell("b"))
        .set("code", str_cell(code))
        .set("n", Cell::One(Scalar::Int(9)))
        .set("flag", Cell::One(Scalar::Bool(true)))
        .set("note", str_cell(note))
        .set("labels", Cell::List(vec![Scalar::Str("red".into())]));
    if hidden {
        row.hidden = true;
    }
    row
}

fn make_row(id: &str, ti: usize, rng: &mut Rng) -> Row {
    let buckets = ["a", "b", "c", "d"];
    let bucket = buckets[rng.below(4) as usize];
    let n = rng.below(400) as i64;
    let flag = rng.chance(1, 2);
    let mut row = Row::new(id)
        .set("bucket", str_cell(bucket))
        .set("n", Cell::One(Scalar::Int(n)))
        .set("flag", Cell::One(Scalar::Bool(flag)));
    match ti {
        0 => fill_alpha(&mut row, rng),
        1 => fill_beta(&mut row, rng, n),
        _ => fill_gamma(&mut row, rng),
    }
    row
}

fn fill_alpha(row: &mut Row, rng: &mut Rng) {
    match rng.below(20) {
        0..=13 => {
            row.cells.insert("region".into(), str_cell(REGIONS[rng.below(REGIONS.len() as u64) as usize]));
        }
        14..=16 => {
            row.cells.insert("region".into(), Cell::Null);
        }
        _ => {}
    }
    if rng.chance(1, 2) {
        let y = 2016 + rng.below(12) as i32;
        let m = 1 + rng.below(12) as u32;
        let d = 1 + rng.below(28) as u32;
        if let Some(days) = super::date_to_days(y, m, d) {
            row.cells.insert("opened".into(), Cell::One(Scalar::Date(days)));
        }
    }
    if rng.chance(2, 5) {
        let y1 = 2018 + rng.below(6) as i32;
        let y2 = y1 + 1 + rng.below(3) as i32;
        if let (Some(a), Some(b)) = (super::date_to_days(y1, 1, 1), super::date_to_days(y2, 1, 1)) {
            row.cells.insert("valid_from".into(), Cell::One(Scalar::Date(a)));
            row.cells.insert("valid_until".into(), Cell::One(Scalar::Date(b)));
        }
    }
    row.cells.insert("title".into(), str_cell(EN[rng.below(EN.len() as u64) as usize]));
    row.cells.insert("body".into(), str_cell(CJK[rng.below(CJK.len() as u64) as usize]));
    row.cells.insert("tags".into(), str_list(rng, &["red", "blue", "an", "banana"]));
    row.cells.insert("blurbs".into(), str_list(rng, &["hello", "world", "漢字"]));
}

fn fill_beta(row: &mut Row, rng: &mut Rng, n: i64) {
    row.cells.insert("code".into(), str_cell(&format!("k{n}")));
    row.cells.insert("note".into(), str_cell(CJK[rng.below(CJK.len() as u64) as usize]));
    row.cells.insert("labels".into(), str_list(rng, &["red", "blue", "an"]));
}

fn fill_gamma(row: &mut Row, rng: &mut Rng) {
    let n = match row.cells.get("n") {
        Some(Cell::One(Scalar::Int(n))) => *n,
        _ => 0,
    };
    row.cells.insert("name".into(), str_cell(&format!("nm{n}")));
    row.cells.insert("body".into(), str_cell(CJK[rng.below(CJK.len() as u64) as usize]));
    if rng.chance(1, 2) {
        row.cells.insert("qty".into(), Cell::One(Scalar::Int(rng.below(200) as i64)));
    }
}

fn str_list(rng: &mut Rng, words: &[&str]) -> Cell {
    let n = rng.below(4) as usize;
    let mut xs = Vec::new();
    for _ in 0..n {
        xs.push(Scalar::Str(words[rng.below(words.len() as u64) as usize].to_string()));
    }
    Cell::List(xs)
}

fn mutate(row: &mut Row, ti: usize, rng: &mut Rng) {
    let n = rng.below(400) as i64;
    row.cells.insert("n".into(), Cell::One(Scalar::Int(n)));
    let text = EN[rng.below(EN.len() as u64) as usize];
    let cjk = CJK[rng.below(CJK.len() as u64) as usize];
    match ti {
        0 => {
            row.cells.insert("title".into(), str_cell(text));
            row.cells.insert("body".into(), str_cell(cjk));
        }
        1 => {
            row.cells.insert("note".into(), str_cell(cjk));
        }
        _ => {
            row.cells.insert("body".into(), str_cell(cjk));
        }
    }
}

fn random_id(seq: u64) -> String {
    match seq % 17 {
        0 => format!("id*{seq:04x}"),
        1 => format!("列{seq:04x}"),
        2 => format!("same-{seq:04x}"),
        3 => format!("a\"b{seq:04x}"),
        4 => format!("a\\b{seq:04x}"),
        _ => format!("r{seq:08x}"),
    }
}

fn build_filters(corpus: &Corpus, queries: u32, rng: &mut Rng) -> Vec<Filter> {
    let mut out = Vec::with_capacity(queries as usize);
    for i in 0..queries {
        let table = &corpus.tables[i as usize % corpus.tables.len()];
        let text = if table.name == "alpha" && i == 12 {
            "valid_at(2020-01-03)".to_string()
        } else if table.name == "alpha" && i == 15 {
            "valid_at(2020-01-02)".to_string()
        } else if table.name == "alpha" && i == 18 {
            "valid_at(2020-01-01)".to_string()
        } else {
            filter_text(table, i, rng)
        };
        let (group_fields, scalar_groups) = group_plan(table, i);
        out.push(Filter { table: table.name.clone(), text, group_fields, scalar_groups });
    }
    out
}

fn group_plan(table: &Table, i: u32) -> (Vec<String>, bool) {
    match i % 7 {
        0 => (vec!["bucket".to_string(), "flag".to_string()], true),
        1 => {
            if table.spec.field("tags").is_some() {
                (vec!["tags".to_string()], false)
            } else if table.spec.field("labels").is_some() {
                (vec!["labels".to_string()], false)
            } else {
                (vec!["bucket".to_string()], true)
            }
        }
        2 => {
            if table.spec.field("region").is_some() {
                (vec!["region".to_string()], false)
            } else if table.spec.field("qty").is_some() {
                (vec!["qty".to_string()], false)
            } else if table.spec.field("opened").is_some() {
                (vec!["opened".to_string()], false)
            } else {
                (vec!["bucket".to_string()], true)
            }
        }
        _ => (vec!["bucket".to_string()], true),
    }
}

fn filter_text(table: &Table, i: u32, rng: &mut Rng) -> String {
    let stratum = if i < 2500 {
        0
    } else if i < 4500 {
        1
    } else if i < 6000 {
        2
    } else if i < 8000 {
        3
    } else if i < 9000 {
        4
    } else {
        5
    };
    if stratum == 5 && i.is_multiple_of(5) {
        return String::new();
    }
    let bucket = ["a", "b", "c", "d", "no-such"][i as usize % 5];
    let flag = if i.is_multiple_of(2) { "true" } else { "false" };
    let n = 10 + (i % 80) as i64;
    match stratum {
        0 => match i % 4 {
            0 => format!("bucket = \"{bucket}\""),
            1 => "bucket in (\"a\", \"c\")".to_string(),
            2 => "bucket = \"a\"*".to_string(),
            _ => format!("flag = {flag}"),
        },
        1 => match i % 3 {
            0 => format!("(bucket = \"a\" or bucket = \"b\") and not flag = {flag}"),
            1 => "not not bucket = \"a\"".to_string(),
            _ => format!("bucket = \"{bucket}\" or flag = {flag}"),
        },
        2 => num_filter(table, i, n),
        3 => text_filter(i),
        4 => match i % 2 {
            0 => format!("bucket = \"{bucket}\""),
            _ => format!("n >= {n}"),
        },
        _ => match i % 4 {
            0 => format!("bucket = \"{bucket}\""),
            1 => "bucket = \"\"*".to_string(),
            2 => format!("n = {}", 900_000 + i),
            _ => prefix_filter(table, rng),
        },
    }
}

fn num_filter(table: &Table, i: u32, n: i64) -> String {
    let lo = n;
    let hi = n + 15;
    if table.spec.field("opened").is_some() && i.is_multiple_of(5) {
        return "valid_at(2020-06-15)".to_string();
    }
    if table.spec.field("opened").is_some() && i % 5 == 1 {
        return "opened >= 2018-01-01 and opened < 2030-01-01".to_string();
    }
    if table.spec.field("opened").is_some() && i % 5 == 2 {
        return format!("n between {lo} and {hi} and flag = true");
    }
    match i % 3 {
        0 => format!("n between {lo} and {hi}"),
        1 => format!("n >= {lo}"),
        _ => format!("n < {hi}"),
    }
}

fn text_filter(i: u32) -> String {
    let term = ["an", "banana", "漢", "漢字", "cafe", "c++", "abc", "ab", "ガ", "nope"][i as usize % 10];
    let quoted = super::norm::quote(term);
    if i.is_multiple_of(4) {
        format!("text ~ {quoted} and bucket = \"a\"")
    } else {
        format!("text ~ {quoted}")
    }
}

fn prefix_filter(table: &Table, rng: &mut Rng) -> String {
    if table.spec.field("region").is_some() && rng.chance(1, 2) {
        "region = \"gb-\"*".to_string()
    } else if table.spec.field("code").is_some() {
        "code = \"k\"*".to_string()
    } else if table.spec.field("name").is_some() {
        "name = \"nm\"*".to_string()
    } else {
        "bucket = \"b\"*".to_string()
    }
}

fn push_event(corpus: &mut Corpus, kind: EventKind, ti: usize, id: &str) {
    let table = corpus.tables[ti].name.clone();
    corpus.events.push(Event { kind, table, id: id.to_string() });
}

fn str_cell(s: &str) -> Cell {
    Cell::One(Scalar::Str(s.to_string()))
}

fn spec_alpha() -> Spec {
    Spec::new(vec![
        Field::new("bucket", Ty::Str, false, false),
        Field::new("region", Ty::Str, false, false),
        Field::new("n", Ty::Int, false, false),
        Field::new("flag", Ty::Bool, false, false),
        Field::new("opened", Ty::Date, false, false),
        Field::new("title", Ty::Str, false, true),
        Field::new("body", Ty::Str, false, true),
        Field::new("tags", Ty::Str, true, false),
        Field::new("blurbs", Ty::Str, true, true),
        Field::new("valid_from", Ty::Date, false, false),
        Field::new("valid_until", Ty::Date, false, false),
    ])
    .validity("valid_from", "valid_until")
}

fn spec_beta() -> Spec {
    Spec::new(vec![
        Field::new("bucket", Ty::Str, false, false),
        Field::new("code", Ty::Str, false, false),
        Field::new("n", Ty::Int, false, false),
        Field::new("flag", Ty::Bool, false, false),
        Field::new("note", Ty::Str, false, true),
        Field::new("labels", Ty::Str, true, false),
    ])
}

fn spec_gamma() -> Spec {
    Spec::new(vec![
        Field::new("bucket", Ty::Str, false, false),
        Field::new("name", Ty::Str, false, false),
        Field::new("n", Ty::Int, false, false),
        Field::new("flag", Ty::Bool, false, false),
        Field::new("body", Ty::Str, false, true),
        Field::new("qty", Ty::Int, false, false),
    ])
}


