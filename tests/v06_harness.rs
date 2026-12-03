// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Query oracle harness. The ignored test builds 10_000 rows and 10_000 queries and
//! checks the oracle against itself. `v06_engine_compare_200` calls
//! `exec::run` on 200 rows and 500 queries.

#![forbid(unsafe_code)]

#[path = "v06/mod.rs"]
mod v06;

use v06::{
    date_to_days, days_to_civil, format_date, generate, quote, term_matches, Answer, Cell, Corpus, ErrorKind, Field,
    Key, OracleError, QueryEngine, QueryError, Row, Scalar, Spec, Table, Ty, SEED_10K,
};

fn str_cell(s: &str) -> Cell {
    Cell::One(Scalar::Str(s.into()))
}

fn int_cell(n: i64) -> Cell {
    Cell::One(Scalar::Int(n))
}

fn bool_cell(v: bool) -> Cell {
    Cell::One(Scalar::Bool(v))
}

fn date_cell(y: i32, m: u32, d: u32) -> Cell {
    Cell::One(Scalar::Date(date_to_days(y, m, d).unwrap()))
}

fn list_cell(xs: &[&str]) -> Cell {
    Cell::List(xs.iter().map(|s| Scalar::Str((*s).into())).collect())
}

fn alpha_spec() -> Spec {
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

fn plain_spec() -> Spec {
    Spec::new(vec![Field::new("bucket", Ty::Str, false, false), Field::new("n", Ty::Int, false, false)])
}

fn beta_spec() -> Spec {
    Spec::new(vec![
        Field::new("bucket", Ty::Str, false, false),
        Field::new("code", Ty::Str, false, false),
        Field::new("n", Ty::Int, false, false),
        Field::new("flag", Ty::Bool, false, false),
        Field::new("note", Ty::Str, false, true),
    ])
}

fn base_row(id: &str, bucket: &str) -> Row {
    Row::new(id)
        .set("bucket", str_cell(bucket))
        .set("n", int_cell(1))
        .set("flag", bool_cell(true))
        .set("title", str_cell("zz"))
        .set("body", str_cell("zz"))
}

fn sample() -> Corpus {
    let mut corpus = Corpus::new(format!("{:064x}", 1u64));
    let mut alpha = Table::new("alpha", alpha_spec());
    alpha.push(
        base_row("ban", "a")
            .set("region", str_cell("gb-north"))
            .set("n", int_cell(3))
            .set("flag", bool_cell(true))
            .set("opened", date_cell(2020, 1, 2))
            .set("valid_from", date_cell(2020, 1, 1))
            .set("valid_until", date_cell(2020, 1, 3))
            .set("title", str_cell("banana split"))
            .set("body", str_cell("zz"))
            .set("tags", list_cell(&["red", "blue"])),
    );
    alpha.push(
        base_row("an", "a")
            .set("region", str_cell("gb-*"))
            .set("n", int_cell(5))
            .set("flag", bool_cell(false))
            .set("title", str_cell("an apple"))
            .set("tags", list_cell(&["red", "red"])),
    );
    alpha.push(base_row("cafe", "b").set("region", str_cell("")).set("title", str_cell("Café")));
    alpha.push(base_row("cjk", "a").set("body", str_cell("漢字查詢")));
    alpha.push(base_row("kana", "c").set("body", str_cell("ｶﾞス")));
    alpha.push(base_row("fw", "a").set("title", str_cell("ＡＢＣ")));
    alpha.push(base_row("cross", "b").set("title", str_cell("ba")).set("body", str_cell("nana")));
    alpha.push(base_row("plus", "a").set("title", str_cell("use c++ here")));
    alpha.push(base_row("abcd", "d").set("title", str_cell("abcd token")));
    alpha.push(base_row("nullr", "a").set("region", Cell::Null));
    alpha.push(base_row("miss", "b"));
    alpha.push(base_row("bad", "a").set("region", int_cell(1)));
    alpha.push(base_row("hid", "d").set("region", str_cell("only-hidden")).set("title", str_cell("secret")).hide());
    alpha.push(base_row("bare", "a"));
    alpha.push(base_row("future", "c").set("valid_from", date_cell(2099, 1, 1)));
    alpha.push(
        base_row("quote", "a").set("region", str_cell("a\"b\\c\n")).set("blurbs", list_cell(&["hello", "world"])),
    );
    corpus.add_table(alpha);
    let mut beta = Table::new("beta", beta_spec());
    beta.push(
        Row::new("an")
            .set("bucket", str_cell("a"))
            .set("code", str_cell("zz"))
            .set("n", int_cell(1))
            .set("flag", bool_cell(true))
            .set("note", str_cell("資料列")),
    );
    corpus.add_table(beta);
    let mut plain = Table::new("plain", plain_spec());
    plain.push(Row::new("p").set("bucket", str_cell("a")).set("n", int_cell(1)));
    corpus.add_table(plain);
    corpus
}

fn ids(corpus: &mut Corpus, table: &str, query: &str) -> Vec<String> {
    match corpus.execute(table, query).unwrap_or_else(|e| panic!("{e} in {query}")) {
        Answer::Rows(p) => {
            assert_eq!(p.has_hidden, hidden(corpus, table) > 0, "{query}");
            p.ids
        }
        other => panic!("expected rows, got {other:?}"),
    }
}

fn hidden(corpus: &Corpus, table: &str) -> u64 {
    corpus.tables.iter().find(|t| t.name == table).unwrap().hidden_rows
}

fn kind(err: OracleError) -> ErrorKind {
    match err {
        OracleError::Query(e) => e.kind,
        OracleError::MissingCommit => panic!("missing commit"),
    }
}

fn query_err(corpus: &mut Corpus, table: &str, query: &str) -> QueryError {
    match corpus.execute(table, query).unwrap_err() {
        OracleError::Query(e) => e,
        other => panic!("{other} in {query}"),
    }
}

#[test]
fn dates_and_text() {
    assert_eq!(date_to_days(1970, 1, 1), Some(0));
    assert_eq!(date_to_days(1969, 12, 31), Some(-1));
    assert_eq!(days_to_civil(0), (1970, 1, 1));
    assert!(date_to_days(2024, 2, 29).is_some());
    assert!(date_to_days(2023, 2, 29).is_none());
    assert!(date_to_days(1900, 2, 29).is_none());
    assert!(date_to_days(2000, 2, 29).is_some());
    assert!(date_to_days(1, 1, 1).and_then(|d| {
        let (y, m, day) = days_to_civil(d);
        (y == 1 && m == 1 && day == 1).then_some(d)
    }).is_some());
    assert_eq!(v06::normalize("Café"), "cafe");
    assert_eq!(v06::normalize("ＡＢＣ"), "abc");
    assert_eq!(v06::normalize("ｶﾞ"), "ガ");
    assert_eq!(v06::normalize("e\u{0301}"), "e");
    assert_eq!(v06::normalize("  a \t b  "), "a b");
    assert!(term_matches("an", "an apple"));
    assert!(!term_matches("an", "banana"));
    assert!(!term_matches("ab", "abcd"));
    assert!(term_matches("abc", "abcd"));
    assert!(term_matches("漢", "漢字"));
    assert!(term_matches("c++", "use c++ here"));
    assert_eq!(v06::normalize("ē"), "e");
    assert_eq!(v06::normalize("ł"), "l");
    assert_eq!(v06::normalize("œ"), "oe");
    assert_eq!(v06::latin_entries().len(), 276);
    let dig = cretula::hash::sha256::sha256(v06::latin_table_text().as_bytes());
    let hex: String = dig.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "2c66fb73e9594387e7f15541b940b0c7ff57ad7f25164e3a2630acd99212e0b4");
    let col = v06::prepare("Café");
    assert_eq!(col.norm, "cafe");
    assert!(v06::prepared_matches("cafe", &col));
}

#[test]
fn predicates_pages_and_groups() {
    let mut corpus = sample();
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"an\""), vec!["an".to_string()]);
    assert!(ids(&mut corpus, "alpha", "text ~ \"banana\"").contains(&"ban".into()));
    assert!(!ids(&mut corpus, "alpha", "text ~ \"an\"").contains(&"ban".into()));
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"漢\""), vec!["cjk".to_string()]);
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"漢字\""), vec!["cjk".to_string()]);
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"cafe\""), vec!["cafe".to_string()]);
    assert!(ids(&mut corpus, "alpha", "text ~ \"e\"").is_empty());
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"ガ\""), vec!["kana".to_string()]);
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"abc\""), vec!["abcd".to_string(), "fw".to_string()]);
    assert!(ids(&mut corpus, "alpha", "text ~ \"ab\"").is_empty());
    assert!(ids(&mut corpus, "alpha", "text ~ \"banana\"").iter().all(|id| id != "cross"));
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"ba\""), vec!["cross".to_string()]);
    assert_eq!(ids(&mut corpus, "alpha", "text ~ \"c++\""), vec!["plus".to_string()]);
    assert_eq!(
        ids(&mut corpus, "alpha", "text ~ \"hello world\""),
        vec!["quote".to_string()]
    );
    assert!(ids(&mut corpus, "alpha", "text ~ \"helloworld\"").is_empty());

    let both = ids(&mut corpus, "alpha", "region = gb-*");
    assert!(both.contains(&"ban".into()) && both.contains(&"an".into()));
    assert_eq!(ids(&mut corpus, "alpha", "region = \"gb-*\""), vec!["an".to_string()]);
    let any_str = ids(&mut corpus, "alpha", "region = \"\"*");
    assert!(any_str.contains(&"cafe".into()));
    assert!(any_str.contains(&"ban".into()));
    assert!(!any_str.contains(&"nullr".into()));
    assert!(!any_str.contains(&"miss".into()));
    assert!(!any_str.contains(&"bad".into()));
    assert!(!any_str.contains(&"hid".into()));

    let not_gb = ids(&mut corpus, "alpha", "not region = \"gb-north\"");
    assert!(!not_gb.contains(&"ban".into()));
    assert!(not_gb.contains(&"nullr".into()));
    assert!(not_gb.contains(&"miss".into()));
    assert!(not_gb.contains(&"bad".into()));
    assert!(!not_gb.contains(&"hid".into()));
    assert!(ids(&mut corpus, "alpha", "region = \"only-hidden\"").is_empty());

    assert_eq!(
        ids(&mut corpus, "alpha", "n between 3 and 5"),
        vec!["an".to_string(), "ban".to_string()]
    );
    assert!(ids(&mut corpus, "alpha", "n between 3 and 3") == vec!["ban".to_string()]);
    assert_eq!(
        ids(&mut corpus, "alpha", "valid_at(2020-01-01)"),
        {
            let mut v = ids(&mut corpus, "alpha", "bucket = \"a\" or bucket = \"b\" or bucket = \"c\" or bucket = \"d\"");
            v.retain(|id| id != "future");
            v
        }
    );
    assert!(!ids(&mut corpus, "alpha", "valid_at(2020-01-03)").contains(&"ban".into()));
    assert!(!ids(&mut corpus, "alpha", "valid_at(2020-01-01)").contains(&"future".into()));

    assert_eq!(
        ids(&mut corpus, "alpha", &format!("region = {}", quote("a\"b\\c\n"))),
        vec!["quote".to_string()]
    );
    assert_eq!(ids(&mut corpus, "alpha", "region = \"a\u{3000}b\"").len(), 0);
    assert_eq!(ids(&mut corpus, "alpha", "region = \"\\u{61}bc\"").len(), 0);

    assert_eq!(
        ids(&mut corpus, "alpha", "tags = \"red\""),
        vec!["an".to_string(), "ban".to_string()]
    );
    assert_eq!(ids(&mut corpus, "beta", "code = \"zz\""), vec!["an".to_string()]);
    assert_eq!(ids(&mut corpus, "alpha", "bucket = \"a\" and flag = false"), vec!["an".to_string()]);

    match corpus.execute("alpha", "count bucket = \"a\"").unwrap() {
        Answer::Count(c) => {
            let listed = ids(&mut corpus, "alpha", "bucket = \"a\" limit 10000");
            assert_eq!(c.count, listed.len() as u64);
            assert!(c.has_hidden);
        }
        other => panic!("{other:?}"),
    }

    match corpus.execute("alpha", "count group by tags").unwrap() {
        Answer::Groups(g) => {
            let red = g.groups.iter().find(|gr| gr.keys == vec![Key::Str("red".into())]).unwrap();
            let blue = g.groups.iter().find(|gr| gr.keys == vec![Key::Str("blue".into())]).unwrap();
            assert_eq!(red.count, 2);
            assert_eq!(blue.count, 1);
            assert!(g.ungrouped >= 1);
            assert!(g.groups.iter().map(|gr| gr.count).sum::<u64>() != g.total);
        }
        other => panic!("{other:?}"),
    }

    match corpus.execute("alpha", "count group by bucket, flag").unwrap() {
        Answer::Groups(g) => {
            let sum: u64 = g.groups.iter().map(|gr| gr.count).sum();
            assert_eq!(sum, g.total);
            assert_eq!(g.ungrouped, 0);
            let keys: Vec<_> = g.groups.iter().map(|gr| gr.keys.clone()).collect();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted);
        }
        other => panic!("{other:?}"),
    }

    assert_eq!(ids(&mut corpus, "alpha", "after \"b\" limit 100"), {
        let mut all = ids(&mut corpus, "alpha", "limit 100");
        all.retain(|id| id.as_bytes() > b"b");
        all
    });
    assert!(!ids(&mut corpus, "alpha", "after \"an\" limit 100").contains(&"an".into()));
    assert!(!ids(&mut corpus, "alpha", "after \"no-such-id\" limit 100").is_empty());

    let snap = format!("{:064x}", 1u64);
    let plain = ids(&mut corpus, "alpha", "bucket = \"d\" limit 10");
    let same = ids(&mut corpus, "alpha", &format!("bucket = \"d\" limit 10 as of commit {snap}"));
    assert_eq!(plain, same);
}

#[test]
fn default_limit_and_strict_pages() {
    let mut corpus = Corpus::new(format!("{:064x}", 2u64));
    let mut many = Table::new("many", plain_spec());
    for i in 0..60 {
        many.push(Row::new(format!("r{i:02}")).set("bucket", str_cell("a")).set("n", int_cell(i)));
    }
    corpus.add_table(many);
    match corpus.execute("many", "").unwrap() {
        Answer::Rows(p) => {
            assert_eq!(p.ids.len(), 50);
            assert_eq!(p.next_after.as_deref(), Some(p.ids[49].as_str()));
            let rest = ids(&mut corpus, "many", &format!("after {} limit 50", quote(&p.ids[49])));
            assert_eq!(rest.len(), 10);
        }
        other => panic!("{other:?}"),
    }

    let mut ord = Corpus::new(format!("{:064x}", 3u64));
    let mut t = Table::new("ord", plain_spec());
    for id in ["a", "c", "e"] {
        t.push(Row::new(id).set("bucket", str_cell("a")).set("n", int_cell(1)));
    }
    ord.add_table(t);
    assert_eq!(ids(&mut ord, "ord", "limit 1"), vec!["a".to_string()]);
    assert_eq!(ids(&mut ord, "ord", "after \"a\" limit 1"), vec!["c".to_string()]);
    assert_eq!(ids(&mut ord, "ord", "after \"b\" limit 1"), vec!["c".to_string()]);
    assert_eq!(ids(&mut ord, "ord", "after \"c\" limit 10"), vec!["e".to_string()]);
    assert!(ids(&mut ord, "ord", "after \"e\" limit 10").is_empty());
    assert!(ids(&mut ord, "ord", "after \"z\" limit 10").is_empty());
}

#[test]
fn errors_and_limits() {
    let mut corpus = sample();
    let snap = format!("{:064x}", 1u64);
    let bad = format!("{:064x}", 2u64);
    assert!(matches!(
        corpus.execute("alpha", &format!("bucket = \"a\" as of commit {bad}")),
        Err(OracleError::MissingCommit)
    ));
    assert_eq!(
        kind(corpus.execute("nope", "bucket = \"a\"").unwrap_err()),
        ErrorKind::UnknownTable
    );
    assert_eq!(kind(corpus.execute("alpha", "nope = \"a\"").unwrap_err()), ErrorKind::UnknownField);
    assert_eq!(kind(corpus.execute("alpha", "n = \"1\"").unwrap_err()), ErrorKind::Type);
    assert!(ids(&mut corpus, "alpha", "bucket = 1").is_empty());
    assert_eq!(kind(corpus.execute("alpha", "flag = \"true\"").unwrap_err()), ErrorKind::Type);
    assert_eq!(kind(corpus.execute("alpha", "n between 5 and 1").unwrap_err()), ErrorKind::Param);
    assert_eq!(kind(corpus.execute("alpha", "count limit 1").unwrap_err()), ErrorKind::Param);
    assert_eq!(kind(corpus.execute("alpha", "group by bucket").unwrap_err()), ErrorKind::Param);
    assert_eq!(kind(corpus.execute("alpha", "opened = 2023-02-29").unwrap_err()), ErrorKind::Type);
    let bad_date = query_err(&mut corpus, "alpha", "opened > 2023-02-29");
    assert_eq!(bad_date.kind, ErrorKind::Type);
    assert_eq!(bad_date.span, (9, 19));
    assert!(bad_date.msg.contains("no such date"));
    assert_eq!(kind(corpus.execute("alpha", "valid_at(2023-02-29)").unwrap_err()), ErrorKind::Syntax);
    assert_eq!(kind(corpus.execute("alpha", "n > none").unwrap_err()), ErrorKind::Type);
    assert_eq!(
        kind(corpus.execute("alpha", "n = 99999999999999999999").unwrap_err()),
        ErrorKind::Type
    );
    let big = query_err(&mut corpus, "alpha", "n > 99999999999999999999");
    assert_eq!(big.kind, ErrorKind::Type);
    assert_eq!(big.span, (4, 24));
    assert!(big.msg.contains("integer outside the i64 range"));
    assert_eq!(kind(corpus.execute("alpha", "text ~ \"   \"").unwrap_err()), ErrorKind::Param);
    assert_eq!(kind(corpus.execute("plain", "text ~ \"a\"").unwrap_err()), ErrorKind::Unsupported);
    assert_eq!(kind(corpus.execute("beta", "valid_at(2020-01-01)").unwrap_err()), ErrorKind::Type);
    let hash = "ab".repeat(32);
    assert_eq!(
        kind(corpus.execute("alpha", &format!("session = {hash}")).unwrap_err()),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(corpus.execute("alpha", &format!("as of seal {hash}")).unwrap_err()),
        ErrorKind::Unsupported
    );
    assert_eq!(
        kind(corpus.execute("alpha", "claim(x)").unwrap_err()),
        ErrorKind::Unsupported
    );
    let lim = query_err(&mut corpus, "alpha", "limit 0");
    assert_eq!(lim.kind, ErrorKind::Param);
    assert_eq!(lim.span, (6, 7));
    assert!(lim.msg.contains("limit must be at least 1"));
    assert_eq!(kind(corpus.execute("alpha", "limit 10001").unwrap_err()), ErrorKind::Limit);
    let quoted = query_err(&mut corpus, "alpha", "limit = 5");
    assert_eq!(quoted.kind, ErrorKind::Syntax);
    assert!(quoted.msg.contains("quote a field with this name: \"limit\""));
    assert_eq!(
        kind(corpus.execute("alpha", "as of git \"main~3\"").unwrap_err()),
        ErrorKind::Unsupported
    );
    assert_eq!(kind(corpus.execute("alpha", "as of git main").unwrap_err()), ErrorKind::Unsupported);
    let q = "bucket =\u{3000}\"a\"".to_string();
    let err = match corpus.execute("alpha", &q).unwrap_err() {
        OracleError::Query(e) => e,
        other => panic!("{other}"),
    };
    assert_eq!(err.kind, ErrorKind::Syntax);
    let at = q.find('\u{3000}').unwrap();
    assert!(err.span.0 <= at && at < err.span.1);
    assert_eq!(ids(&mut corpus, "alpha", "region = \"a\u{3000}b\" limit 5").len(), 0);

    let mut deep = String::new();
    for _ in 0..32 {
        deep.push('(');
    }
    deep.push_str("bucket = \"a\"");
    for _ in 0..32 {
        deep.push(')');
    }
    assert!(corpus.execute("alpha", &deep).is_ok());
    deep.insert(0, '(');
    deep.push(')');
    assert_eq!(kind(corpus.execute("alpha", &deep).unwrap_err()), ErrorKind::Limit);

    let mut inn = String::from("bucket in (");
    for i in 0..1025 {
        if i > 0 {
            inn.push_str(", ");
        }
        inn.push_str("\"a\"");
    }
    inn.push(')');
    assert_eq!(kind(corpus.execute("alpha", &inn).unwrap_err()), ErrorKind::Limit);

    let long = format!("bucket = \"{}\"", "a".repeat(17_000));
    assert_eq!(kind(corpus.execute("alpha", &long).unwrap_err()), ErrorKind::Limit);

    assert_eq!(
        ids(&mut corpus, "alpha", &format!("not not bucket = \"d\" as of commit {snap}")),
        ids(&mut corpus, "alpha", "bucket = \"d\" limit 10")
    );

    let mut loose = Corpus::new(format!("{:064x}", 4u64));
    let mut loose_spec = plain_spec();
    loose_spec.reject_unknown = false;
    let mut lt = Table::new("loose", loose_spec);
    lt.push(Row::new("r").set("bucket", str_cell("a")).set("n", int_cell(1)).set("extra", str_cell("hi")));
    loose.add_table(lt);
    assert_eq!(ids(&mut loose, "loose", "extra = \"hi\""), vec!["r".to_string()]);
    assert!(ids(&mut loose, "loose", "extra = 1").is_empty());
    assert_eq!(ids(&mut loose, "loose", "extra = hi"), vec!["r".to_string()]);
    assert_eq!(kind(loose.execute("loose", "extra > 1").unwrap_err()), ErrorKind::Type);
    assert_eq!(kind(loose.execute("loose", "bucket > 1").unwrap_err()), ErrorKind::Type);

    let mut lists = Corpus::new(format!("{:064x}", 5u64));
    let mut ns = Table::new(
        "ns",
        Spec::new(vec![Field::new("ns", Ty::Int, true, false), Field::new("n", Ty::Int, false, false)]),
    );
    ns.push(
        Row::new("one").set("n", int_cell(1)).set(
            "ns",
            Cell::List(vec![Scalar::Int(1), Scalar::Int(5)]),
        ),
    );
    lists.add_table(ns);
    assert_eq!(ids(&mut lists, "ns", "ns = 5"), vec!["one".to_string()]);
    assert!(ids(&mut lists, "ns", "ns > 4").is_empty());
    assert!(ids(&mut lists, "ns", "ns between 0 and 9").is_empty());
    assert_eq!(ids(&mut lists, "ns", "n > 0"), vec!["one".to_string()]);
}

#[test]
fn small_corpus_is_self_consistent() {
    let mut generated = generate(0x1111, 200, 40);
    assert_eq!(generated.summary.rows, 200);
    assert_eq!(generated.filters.len(), 40);
    assert!(generated.summary.hidden > 0);
    assert!(generated.summary.deleted > 0);
    assert!(generated.summary.replace_events > 0);
    assert!(generated.summary.purge_held > 0);
    assert_eq!(
        generated.summary.hidden,
        generated.summary.mask_events + generated.summary.purge_held
    );
    assert!(generated.filters.iter().any(|f| f.group_fields.len() > 1));
    assert!(generated.filters.iter().any(|f| f.group_fields.iter().any(|n| n == "tags" || n == "labels")));
    assert!(generated.filters.iter().any(|f| !f.scalar_groups));
    v06::check_valid_until_open(&mut generated.corpus).unwrap();
    assert_eq!(generated.summary.tables.len(), 3);
    assert!(generated.summary.tables.iter().all(|t| t.rows > 0));
    let mut seen = std::collections::BTreeMap::<String, usize>::new();
    let mut ids = Vec::new();
    for table in &generated.corpus.tables {
        for row in &table.rows {
            *seen.entry(row.id.clone()).or_insert(0) += 1;
            ids.push(row.id.clone());
        }
    }
    assert!(seen.values().any(|n| *n >= 2));
    assert!(ids.iter().any(|id| id.contains('*')));
    assert!(ids.iter().any(|id| id.contains('"')));
    assert!(ids.iter().any(|id| id.contains('\\')));
    assert!(ids.iter().any(|id| !id.is_ascii()));
    println!("{}", generated.summary);
    println!("digest={:016x}", v06::digest(&generated.corpus));
    v06::self_check(&mut generated.corpus, &generated.filters).unwrap();
}

#[test]
#[ignore = "10_000 rows and 10_000 queries; debug exceeds 120s, run: cargo test --release --test v06_harness -- --ignored v06_10k_self_check"]
fn v06_10k_self_check() {
    let mut generated = generate(SEED_10K, 10_000, 10_000);
    assert_eq!(generated.summary.rows, 10_000);
    assert_eq!(generated.filters.len(), 10_000);
    assert!(generated.summary.hidden > 0);
    assert!(generated.summary.deleted > 0);
    println!("{}", generated.summary);
    println!("digest={:016x}", v06::digest(&generated.corpus));
    v06::self_check(&mut generated.corpus, &generated.filters).unwrap();
}

#[test]
fn v06_engine_compare_200() {
    use std::collections::BTreeMap;

    use cretula::ce::Value;
    use cretula::commit::{self, Commit};
    use cretula::hash::sha256::sha256;
    use cretula::hashing::{write_nodes, StoreNodes};
    use cretula::history;
    use cretula::prolly;
    use cretula::query::exec::{self, Context, NoProviders};
    use cretula::query::{Failure, FieldType, FixedSpecs, IndexSpec};
    use cretula::record::{self, Record};
    use cretula::session::{Session, SessionKind};
    use cretula::storage::mem::MemBackend;
    use cretula::storage::{Backend, ReadStore, BackendRead, Durability, ObjKind, SpaceBudget, WriteClass};
    use cretula::systables::SystemRecord;
    use cretula::Hash;

    let mut generated = generate(0x1111, 200, 500);
    v06::check_valid_until_open(&mut generated.corpus).unwrap();
    let mut specs = BTreeMap::new();
    for table in &generated.corpus.tables {
        specs.insert(table.name.clone(), index_spec(&table.spec));
    }
    let fixed = FixedSpecs(specs);
    let providers = NoProviders;
    let loaded = load_corpus(&generated.corpus);
    let snap = loaded.b.snapshot().expect("snapshot");
    let ctx = Context { specs: &fixed, providers: &providers };
    let mut mismatches = 0usize;
    let mut shown = 0usize;
    let mut total = 0usize;
    for filter in &generated.filters {
        for q in [
            list_q(&filter.text, 64),
            list_q(&filter.text, 10_000),
            count_q(&filter.text),
            group_q(&filter.text, &filter.group_fields),
        ] {
            total += 1;
            if !same(&mut generated.corpus, &*snap, &ctx, &filter.table, &q, &mut shown) {
                mismatches += 1;
            }
        }
    }
    for q in ["opened > 2023-02-29", "n > 99999999999999999999", "limit 0"] {
        let oracle = query_err(&mut generated.corpus, "alpha", q);
        let engine = match exec::run(&*snap, "alpha", q, &ctx).expect_err(q) {
            Failure::Query(e) => e,
            Failure::Store(e) => panic!("store error on {q}: {e}"),
        };
        assert_eq!(oracle.kind.name(), engine.kind.name(), "{q}");
        assert_eq!(oracle.span, engine.span, "{q}");
    }
    println!("total_queries={total}, mismatches={mismatches}");
    assert_eq!(mismatches, 0);

    fn same(
        corpus: &mut Corpus,
        snap: &dyn BackendRead,
        ctx: &Context<'_>,
        table: &str,
        q: &str,
        shown: &mut usize,
    ) -> bool {
        let oracle = corpus.execute(table, q);
        let engine = exec::run(snap, table, q, ctx);
        let mut bad = |detail: String| -> bool {
            if *shown < 12 {
                println!("mismatch {table}: {detail} :: {q}");
                *shown += 1;
            }
            false
        };
        match (oracle, engine) {
            (Ok(Answer::Rows(p)), Ok(exec::Answer::Rows(e))) => {
                let ids: Vec<String> = e.rows.iter().map(|r| r.id.clone()).collect();
                if p.ids == ids && p.next_after == e.next_after && p.has_hidden == e.has_hidden {
                    true
                } else {
                    bad(format!(
                        "rows oracle {}/{:?}/{} engine {}/{:?}/{}",
                        p.ids.len(),
                        p.next_after,
                        p.has_hidden,
                        ids.len(),
                        e.next_after,
                        e.has_hidden
                    ))
                }
            }
            (Ok(Answer::Count(c)), Ok(exec::Answer::Count(e))) => {
                if c.count == e.count && c.has_hidden == e.has_hidden {
                    true
                } else {
                    bad(format!("count {}/{} vs {}/{}", c.count, c.has_hidden, e.count, e.has_hidden))
                }
            }
            (Ok(Answer::Groups(g)), Ok(exec::Answer::Groups(e))) => {
                let og: Vec<_> =
                    g.groups.iter().map(|gr| (gr.keys.iter().map(ora_key).collect::<Vec<_>>(), gr.count)).collect();
                let eg: Vec<_> = e
                    .groups
                    .iter()
                    .map(|gr| (gr.keys.iter().map(eng_key).collect::<Vec<_>>(), gr.count))
                    .collect();
                if og == eg && g.total == e.total && g.ungrouped == e.ungrouped && g.has_hidden == e.has_hidden {
                    true
                } else {
                    bad(format!(
                        "groups {} ungrouped {} vs {} ungrouped {}",
                        g.groups.len(),
                        g.ungrouped,
                        e.groups.len(),
                        e.ungrouped
                    ))
                }
            }
            (Err(OracleError::Query(o)), Err(Failure::Query(e))) => {
                if o.kind.name() == e.kind.name() && o.span == e.span {
                    true
                } else {
                    bad(format!("error {} {:?} vs {} {:?}", o.kind.name(), o.span, e.kind.name(), e.span))
                }
            }
            (Ok(a), Ok(_)) => bad(format!("answer shape {a:?}")),
            (Ok(_), Err(e)) => bad(format!("engine err {e}")),
            (Err(e), Ok(_)) => bad(format!("oracle err {e}")),
            (Err(e), Err(other)) => bad(format!("oracle {e} engine {other}")),
        }
    }

    fn ora_key(k: &Key) -> String {
        match k {
            Key::Str(s) => format!("s:{s}"),
            Key::Int(n) => format!("i:{n}"),
            Key::Bool(b) => format!("b:{}", u8::from(*b)),
            Key::Date(d) => format!("d:{d}"),
        }
    }

    fn eng_key(k: &cretula::query::Key) -> String {
        use cretula::query::Key as K;
        match k {
            K::Str(s) => format!("s:{s}"),
            K::Ref(s) => format!("r:{s}"),
            K::Int(n) => format!("i:{n}"),
            K::Bool(b) => format!("b:{}", u8::from(*b)),
            K::Date(d) => format!("d:{d}"),
            K::Num(s) => format!("n:{s}"),
        }
    }

    fn list_q(filter: &str, limit: u32) -> String {
        let mut s = String::new();
        if !filter.is_empty() {
            s.push_str(filter);
            s.push(' ');
        }
        s.push_str(&format!("order id limit {limit}"));
        s
    }

    fn count_q(filter: &str) -> String {
        if filter.is_empty() { "count".to_string() } else { format!("count {filter}") }
    }

    fn group_q(filter: &str, fields: &[String]) -> String {
        let fields = fields.join(", ");
        if filter.is_empty() { format!("count group by {fields}") } else { format!("count {filter} group by {fields}") }
    }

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
        let texts: Vec<&str> = spec.fields.iter().filter(|f| f.text).map(|f| f.name.as_str()).collect();
        let scans: Vec<&str> = spec
            .fields
            .iter()
            .filter(|f| matches!(f.ty, Ty::Int | Ty::Date))
            .map(|f| f.name.as_str())
            .collect();
        let mut ix = IndexSpec::new(&refs).strict(true).texts(&texts).scans(&scans);
        if let (Some(a), Some(b)) = (&spec.valid_from, &spec.valid_until) {
            ix = ix.valid(a, b);
        }
        ix.validate().expect("index spec");
        ix
    }

    struct Loaded {
        b: MemBackend,
        bytes: BTreeMap<Hash, Vec<u8>>,
        versions: BTreeMap<(String, String), Hash>,
    }

    fn load_corpus(corpus: &Corpus) -> Loaded {
        let b = MemBackend::new(history::engine_config([0x11; 16], Hash::ZERO)).expect("backend");
        let mut loaded = Loaded { b, bytes: BTreeMap::new(), versions: BTreeMap::new() };
        let (sid, header) = work_session();
        let mut nonce = 0u64;
        let mut edits = vec![(commit::SESSIONS_TABLE.to_string(), sid.to_hex(), Some(header))];
        for table in &corpus.tables {
            for row in &table.rows {
                edits.push((table.name.clone(), row.id.clone(), Some(record_of(&mut nonce, &table.name, row))));
            }
        }
        loaded.commit(sid, 1_000, edits);
        let hidden: Vec<(String, String)> = corpus
            .tables
            .iter()
            .flat_map(|t| t.rows.iter().filter(|r| r.hidden).map(|r| (t.name.clone(), r.id.clone())))
            .collect();
        for (table, id) in hidden {
            let h = loaded.versions.get(&(table, id)).expect("hidden version").to_owned();
            loaded.mask(&h);
        }
        loaded
    }

    fn work_session() -> (Hash, Record) {
        let s = Session {
            actor: "v06".to_string(),
            parent: None,
            kind: SessionKind::Work,
            grant: None,
            instruction_ref: "test:v06".to_string(),
            instruction_hash: Hash(sha256(b"v06")),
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
                let d = sha256(format!("v06-nonce/{i}").as_bytes());
                let mut n = [0u8; 16];
                n.copy_from_slice(&d[..16]);
                Ok(n)
            })
            .expect("session record");
        (id, rec)
    }

    fn record_of(nonce: &mut u64, table: &str, row: &Row) -> Record {
        let values = row.cells.iter().map(|(n, c)| (n.clone(), cell_value(c))).collect();
        let mut n = *nonce;
        let rec = Record::from_values(table, &row.id, values, None, &mut || {
            n += 1;
            let d = sha256(&n.to_be_bytes());
            let mut out = [0u8; 16];
            out.copy_from_slice(&d[..16]);
            Ok(out)
        })
        .expect("record");
        *nonce = n;
        rec
    }

    fn cell_value(cell: &Cell) -> Value {
        match cell {
            Cell::Null => Value::Null,
            Cell::One(s) => scalar_value(s),
            Cell::List(xs) => Value::List(xs.iter().map(scalar_value).collect()),
        }
    }

    fn scalar_value(s: &Scalar) -> Value {
        match s {
            Scalar::Str(v) => Value::Str(v.clone()),
            Scalar::Int(n) => Value::Int(*n),
            Scalar::Bool(b) => Value::Bool(*b),
            Scalar::Date(d) => Value::Str(format_date(*d)),
        }
    }

    impl Loaded {
        fn commit(&mut self, session: Hash, time: i64, edits: Vec<(String, String, Option<Record>)>) {
            let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 30)).expect("begin");
            let head0 = txn.head();
            let db = if head0.commit == Hash::ZERO {
                commit::DbRoot::default()
            } else {
                commit::read_db(&*txn, &head0.db_root).expect("db")
            };
            let mut per: BTreeMap<String, BTreeMap<Vec<u8>, Option<Hash>>> = BTreeMap::new();
            for (t, id, r) in &edits {
                let v = r.as_ref().map(|r| {
                    let bytes = r.encode().expect("encode");
                    let h = txn.put_object(ObjKind::RECORD, &bytes).expect("put");
                    self.bytes.insert(h, bytes);
                    self.versions.insert((t.clone(), id.clone()), h);
                    h
                });
                per.entry(t.clone()).or_default().insert(id.as_bytes().to_vec(), v);
            }
            let mut tables: BTreeMap<String, Hash> = db.tables.iter().cloned().collect();
            for (t, e) in per {
                let root = tables.get(&t).copied().unwrap_or_else(prolly::empty_root);
                let up = prolly::apply(&StoreNodes(&*txn), &root, &e).expect("apply");
                write_nodes(&mut *txn, &up.nodes).expect("nodes");
                tables.insert(t, up.root);
            }
            let pairs: Vec<(String, Hash)> = tables
                .iter()
                .filter(|(_, h)| **h != prolly::empty_root())
                .map(|(n, h)| (n.clone(), *h))
                .collect();
            let pair_refs: Vec<(&str, Hash)> = pairs.iter().map(|(n, h)| (n.as_str(), *h)).collect();
            let db_root = commit::write_db(&mut *txn, &pair_refs).expect("db");
            let parents = if head0.commit == Hash::ZERO { Vec::new() } else { vec![head0.commit] };
            let c = Commit {
                parents,
                db_root,
                level_roots: Vec::new(),
                time_ms: time,
                session,
                attribution: None,
                proposal: None,
                impact: None,
                git: None,
            };
            let new = commit::write_commit(&mut *txn, &c).expect("write commit");
            history::step(&mut *txn, new).expect("step");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }

        fn mask(&mut self, h: &Hash) {
            let masked = record::mask_bytes(&self.bytes[h]).expect("mask bytes");
            let mut txn = self.b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("begin");
            txn.mask_object(h, &masked).expect("mask");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }
    }
}
