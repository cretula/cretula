// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! the query lexer, parser, type binding, and index specs.

#![cfg(feature = "build")]

use cretula::query::lit;
use cretula::query::{
    ArgToken, At, BoundExpr, BoundPred, Capability, ErrorKind, Expr, FieldType, IndexSpec, Key, LitKind, PredKind,
    RangeOp, Shape, parse,
};

const H: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn kind(q: &str) -> (ErrorKind, (usize, usize)) {
    let e = parse(q).expect_err(q);
    (e.kind, e.span)
}

fn pred(q: &str) -> PredKind {
    match parse(q).expect(q).expr {
        Some(Expr::Pred(p)) => p.kind,
        other => panic!("{q}: not one predicate: {other:?}"),
    }
}

#[test]
fn prefix_and_quotes() {
    match pred("region = gb-*") {
        PredKind::Prefix { field, prefix } => assert_eq!((field.text.as_str(), prefix.text.as_str()), ("region", "gb-")),
        other => panic!("{other:?}"),
    }
    match pred("region = \"gb-*\"") {
        PredKind::Eq { value, .. } => assert_eq!((value.text.as_str(), value.kind), ("gb-*", LitKind::Quoted)),
        other => panic!("{other:?}"),
    }
    match pred("f = \"\"*") {
        PredKind::Prefix { prefix, .. } => assert_eq!(prefix.text, ""),
        other => panic!("{other:?}"),
    }
    match pred("\"session\" = x") {
        PredKind::Eq { field, .. } => assert_eq!((field.text.as_str(), field.kind), ("session", LitKind::Quoted)),
        other => panic!("{other:?}"),
    }
    match pred(&format!("session = {H}")) {
        PredKind::Session(h) => assert_eq!(h.to_hex(), H),
        other => panic!("{other:?}"),
    }
    match pred("\"名 字\" = \"東京 タワー\"") {
        PredKind::Eq { field, value } => assert_eq!((field.text.as_str(), value.text.as_str()), ("名 字", "東京 タワー")),
        other => panic!("{other:?}"),
    }
    assert_eq!(kind("a = b *"), (ErrorKind::Syntax, (6, 7)), "a `*` after a space is not a prefix");
}

#[test]
fn precedence_and_between() {
    let ast = parse("a between 1 and 2 and b = c").expect("parse");
    match ast.expr {
        Some(Expr::And(parts)) => {
            assert_eq!(parts.len(), 2);
            assert!(matches!(&parts[0], Expr::Pred(p) if matches!(p.kind, PredKind::Between { .. })));
            assert!(matches!(&parts[1], Expr::Pred(p) if matches!(p.kind, PredKind::Eq { .. })));
        }
        other => panic!("{other:?}"),
    }
    match parse("a = 1 or b = 2 and c = 3").expect("parse").expr {
        Some(Expr::Or(parts)) => assert!(matches!(&parts[1], Expr::And(x) if x.len() == 2)),
        other => panic!("{other:?}"),
    }
    match parse("not not a = 1").expect("parse").expr {
        Some(Expr::Not(x)) => assert!(matches!(*x, Expr::Not(_))),
        other => panic!("{other:?}"),
    }
    match parse("(a = 1 or b = 2) and not c >= 3").expect("parse").expr {
        Some(Expr::And(p)) => {
            assert!(matches!(&p[0], Expr::Or(_)));
            assert!(matches!(&p[1], Expr::Not(x) if matches!(&**x, Expr::Pred(q) if matches!(q.kind, PredKind::Range { op: RangeOp::Ge, .. }))));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn spans_of_errors() {
    // U+3000 is three bytes at offset 3.
    assert_eq!(kind("a =\u{3000}b"), (ErrorKind::Syntax, (3, 6)));
    assert!(parse("a = \"x\u{3000}y\"").is_ok(), "inside quotes it is text");
    assert_eq!(kind("a = \u{A0}b"), (ErrorKind::Syntax, (4, 6)));
    assert_eq!(kind("a = \u{1}"), (ErrorKind::Syntax, (4, 5)));
    assert_eq!(kind("a = \"x\ny\""), (ErrorKind::Syntax, (6, 7)));
    assert_eq!(kind("a = \"x\\qy\""), (ErrorKind::Syntax, (6, 8)));
    assert_eq!(kind("a = \"abc"), (ErrorKind::Syntax, (4, 8)));
    assert_eq!(kind("a = "), (ErrorKind::Syntax, (4, 4)));
    assert_eq!(kind("(a = 1"), (ErrorKind::Syntax, (6, 6)));
    assert_eq!(kind("a != b"), (ErrorKind::Syntax, (2, 4)));
    assert_eq!(kind("a!=b"), (ErrorKind::Syntax, (1, 3)), "no `!=`, even glued to the field");
    assert_eq!(kind("a!= b"), (ErrorKind::Syntax, (1, 3)));
    assert!(matches!(pred("\"a!\" = b"), PredKind::Eq { field, .. } if field.text == "a!"));
    assert!(matches!(pred("\"a!\"=b"), PredKind::Eq { .. }));
    assert_eq!(parse("f in (abc*)").expect_err("in prefix").span, (9, 10));
    assert!(parse("f in (abc*)").expect_err("in prefix").msg.contains("only after `=`"));
    assert_eq!(kind("valid_at(yesterday)"), (ErrorKind::Syntax, (9, 18)));
    assert_eq!(kind("valid_at(2023-02-29)"), (ErrorKind::Syntax, (9, 19)));
    assert!(parse("n > none").is_ok(), "num is any BARE at parse; bind checks it");
    assert_eq!(kind("limit 9223372036854775808"), (ErrorKind::Syntax, (6, 25)));
    assert_eq!(kind("limit = 5"), (ErrorKind::Syntax, (0, 5)));
    assert!(parse("limit = 5").expect_err("hint").msg.contains("\"limit\""));
    assert_eq!(kind("count = 1"), (ErrorKind::Syntax, (0, 5)));
    assert!(parse("count = 1").expect_err("hint").msg.contains("\"count\""));
    assert!(parse("\"count\" = 1").is_ok());
    assert_eq!(kind("as of branch x"), (ErrorKind::Syntax, (6, 12)));
    // A length error never starts inside a scalar.
    let q = format!("a = \"{}é\"", "x".repeat(16_378));
    assert_eq!(q.len(), 16_386);
    let e = parse(&q).expect_err("long");
    assert_eq!((e.kind, e.span), (ErrorKind::Limit, (16_383, 16_386)));
    assert!(q.is_char_boundary(e.span.0));
    assert_eq!(kind("a = 1 b = 2"), (ErrorKind::Syntax, (6, 7)));
    assert_eq!(kind("text ~ foo"), (ErrorKind::Syntax, (7, 10)));
    assert_eq!(kind("session = ABC"), (ErrorKind::Syntax, (10, 13)));
    match pred("a = \"\\u{1F600}\\t\\\"\\\\\"") {
        PredKind::Eq { value, .. } => assert_eq!(value.text, "\u{1F600}\t\"\\"),
        other => panic!("{other:?}"),
    }
    for bad in ["a = \"\\u{D800}\"", "a = \"\\u{}\"", "a = \"\\u{1234567}\"", "a = \"\\u1234\"", "a = \"\\u{110000}\""] {
        assert_eq!(parse(bad).expect_err(bad).kind, ErrorKind::Syntax, "{bad}");
    }
}

#[test]
fn tails() {
    let ast = parse(&format!("a = 1 order id after \"x y\" limit 7 as of commit {H}")).expect("parse");
    assert!(ast.order_id);
    assert_eq!(ast.after.as_ref().map(|a| a.text.as_str()), Some("x y"));
    assert_eq!(ast.limit.map(|l| l.0), Some(7));
    assert!(matches!(ast.at, Some((At::Commit(_), _))));
    let ast = parse("count group by region, \"tags\"").expect("parse");
    assert!(ast.count && ast.expr.is_none() && ast.group_by.len() == 2);
    assert!(parse("").expect("empty").expr.is_none());
    assert!(parse("limit 3").expect("tail only").expr.is_none());
    assert_eq!(kind("count a = 1 limit 5"), (ErrorKind::Param, (12, 19)));
    assert_eq!(kind("count after x").0, ErrorKind::Param);
    assert_eq!(kind("count order id").0, ErrorKind::Param);
    assert_eq!(kind("a = 1 group by a"), (ErrorKind::Param, (6, 16)));
    assert_eq!(kind("a = 1 limit 0"), (ErrorKind::Param, (12, 13)));
    assert_eq!(kind("a = 1 limit 10001"), (ErrorKind::Limit, (12, 17)));
    assert_eq!(parse("a = 1 limit 10000").expect("max").limit.map(|l| l.0), Some(10_000));
    assert_eq!(kind("a = 1 limit 5 after x"), (ErrorKind::Syntax, (14, 19)));
    assert_eq!(kind("a = 1 limit 5 limit 6"), (ErrorKind::Syntax, (14, 19)));
    assert_eq!(kind("limit = 5").0, ErrorKind::Syntax, "a tail keyword wins where `or` may start");
    assert!(parse("\"limit\" = 5").is_ok());
    assert!(parse("x = 1 and limit = 5").is_ok(), "inside a condition it is a field");
    assert_eq!(kind("count group by a, b, c, d, e").0, ErrorKind::Limit);
}

#[test]
fn as_of_forms() {
    let at = |q: &str| parse(q).expect(q).at.expect("at").0;
    assert_eq!(at("as of time 2024-02-29T12:00:00Z"), At::Time(1_709_208_000_000));
    assert_eq!(at("as of time 1970-01-01T00:00:01.250Z"), At::Time(1250));
    assert_eq!(at("as of tag v1.2"), At::Tag("v1.2".to_owned()));
    assert_eq!(at("as of git main^2"), At::Git("main^2".to_owned()));
    assert_eq!(kind("as of git main~3").0, ErrorKind::Syntax, "`~` is punctuation");
    assert_eq!(at("as of git \"main~3\""), At::Git("main~3".to_owned()), "quote a revision with punctuation");
    assert_eq!(kind("as of tag \"v1\"").0, ErrorKind::Syntax, "tags are bare names");
    assert!(matches!(at(&format!("as of seal {H}")), At::Seal(_)));
    assert_eq!(kind("as of time 2023-02-29T00:00:00Z").0, ErrorKind::Syntax);
    assert_eq!(kind("as of time 2024-01-01T24:00:00Z").0, ErrorKind::Syntax);
    assert_eq!(kind("as of time 2024-01-01 00:00:00").0, ErrorKind::Syntax);
    assert_eq!(kind("as of commit 123").0, ErrorKind::Syntax);
    assert_eq!(kind("as of branch x").0, ErrorKind::Syntax);
}

#[test]
fn provider_calls() {
    match pred("claim(kind, result = ok, family = writer)") {
        PredKind::Call { cap, args } => {
            assert_eq!(cap, Capability::Claim);
            assert_eq!(args.len(), 3);
            assert_eq!(args[1].tokens.len(), 3);
            assert!(matches!(args[1].tokens[1], ArgToken::Eq));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(kind("same_family()"), (ErrorKind::Syntax, (12, 13)), "a provider call needs an argument");
    assert_eq!(kind("claim(a,)").0, ErrorKind::Syntax);
    match pred("claim(kind, result==ok)") {
        PredKind::Call { args, .. } => assert_eq!(args[1].tokens.len(), 4, "the provider sees `result`, `=`, `=`, `ok`"),
        other => panic!("{other:?}"),
    }
    match (pred("claim(\"\\u{4a}\")"), pred("claim(\"\\u{4A}\")")) {
        (PredKind::Call { args: a, .. }, PredKind::Call { args: b, .. }) => assert_eq!(a, b, "decoded tokens and spans"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(pred("same_family(x)"), PredKind::Call { cap: Capability::SameFamily, .. }));
    assert!(matches!(pred("ref_status(ns, \"x\", since:30d)"), PredKind::Call { cap: Capability::RefStatus, .. }));
    assert_eq!(kind("claim(a, (b))").0, ErrorKind::Syntax);
}

#[test]
fn limits() {
    let values: Vec<String> = (0..1024).map(|i| i.to_string()).collect();
    assert!(parse(&format!("a in ({})", values.join(","))).is_ok());
    assert_eq!(kind(&format!("a in ({},x)", values.join(","))).0, ErrorKind::Limit);
    let deep = |n: usize| format!("{}a = 1{}", "(".repeat(n), ")".repeat(n));
    assert!(parse(&deep(32)).is_ok());
    assert_eq!(kind(&deep(33)).0, ErrorKind::Limit);
    assert_eq!(kind(&format!("{}a = 1", "not ".repeat(33))).0, ErrorKind::Limit);
    let long = format!("a = \"{}\"", "x".repeat(16 << 10));
    assert_eq!(kind(&long), (ErrorKind::Limit, (16 << 10, long.len())));
    let fits = format!("a = \"{}\"", "x".repeat((16 << 10) - 6));
    assert!(parse(&fits).is_ok());
}

#[test]
fn literals() {
    assert_eq!(lit::parse_date("1970-01-01"), Some(0));
    assert_eq!(lit::parse_date("2000-03-01"), Some(11_017));
    assert_eq!(lit::parse_date("0001-01-01"), Some(-719_162));
    assert_eq!(lit::parse_date("9999-12-31"), Some(2_932_896));
    assert_eq!(lit::parse_date("2024-02-29"), Some(19_782));
    for bad in ["2023-02-29", "1900-02-29", "0000-01-01", "2024-13-01", "2024-04-31", "2024-1-01", "+2024-01-01"] {
        assert_eq!(lit::parse_date(bad), None, "{bad}");
    }
    assert_eq!(lit::parse_date("2000-02-29"), Some(11_016));
    for d in [-719_162, -1, 0, 19_782, 2_932_896] {
        assert_eq!(lit::parse_date(&lit::format_date(d)), Some(d));
    }
    assert_eq!(lit::parse_int("-9223372036854775808"), Some(i64::MIN));
    assert_eq!(lit::parse_int("9223372036854775808"), None);
    assert!(lit::is_int_shape("9223372036854775808"));
    assert_eq!(lit::parse_int("+1"), None);
    assert_eq!(lit::parse_hash(&H.to_uppercase()), None);
}

fn spec() -> IndexSpec {
    IndexSpec::new(&[
        ("name", FieldType::Str),
        ("code", FieldType::Ref),
        ("n", FieldType::Int),
        ("ok", FieldType::Bool),
        ("d", FieldType::Date),
        ("x", FieldType::Num),
        ("from", FieldType::Date),
        ("until", FieldType::Date),
    ])
    .facets(&["code", "name", "n", "ok"])
    .scans(&["n", "d"])
    .texts(&["name"])
    .valid("from", "until")
}

fn bind(q: &str, s: Option<&IndexSpec>) -> Result<BoundPred, (ErrorKind, (usize, usize))> {
    let b = parse(q).expect(q).bind(s).map_err(|e| (e.kind, e.span))?;
    match b.expr {
        Some(BoundExpr::Pred(p)) => Ok(p),
        other => panic!("{q}: {other:?}"),
    }
}

fn keys(q: &str, s: Option<&IndexSpec>) -> Vec<Key> {
    match bind(q, s) {
        Ok(BoundPred::In { keys, .. }) => keys,
        other => panic!("{q}: {other:?}"),
    }
}

#[test]
fn type_table() {
    let s = spec();
    let s = Some(&s);
    assert_eq!(keys("n = 5", s), vec![Key::Int(5)]);
    assert_eq!(keys("n in (7, -2, 7)", s), vec![Key::Int(-2), Key::Int(7)]);
    assert_eq!(bind("n = \"5\"", s), Err((ErrorKind::Type, (4, 7))));
    assert_eq!(bind("n = abc", s).map(|_| ()), Err((ErrorKind::Type, (4, 7))));
    assert_eq!(bind("n = 99999999999999999999", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert_eq!(keys("ok = true", s), vec![Key::Bool(true)]);
    assert_eq!(bind("ok = yes", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert_eq!(bind("ok = \"true\"", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert_eq!(keys("d = 2024-02-29", s), vec![Key::Date(19_782)]);
    assert_eq!(bind("d = 2023-02-29", s).map(|_| ()), Err((ErrorKind::Type, (4, 14))));
    assert_eq!(bind("d = 2024-2-1", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert_eq!(keys("code = abc", s), vec![Key::Ref("abc".to_owned())]);
    assert_eq!(keys("name = 5", s), vec![Key::Str("5".to_owned())]);
    assert_eq!(bind("x = 1.0", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Unsupported));
    assert_eq!(bind("x > 1", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Unsupported));
    assert_eq!(bind("name > 3", s).map(|_| ()), Err((ErrorKind::Type, (0, 4))));
    assert_eq!(bind("other > 3", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert_eq!(bind("n between 5 and 1", s).map(|_| ()), Err((ErrorKind::Param, (10, 17))));
    assert!(matches!(bind("n > 9223372036854775807", s), Ok(BoundPred::Range { lo: 1, hi: 0, .. })));
    assert!(matches!(bind("n < 3", s), Ok(BoundPred::Range { lo: i64::MIN, hi: 2, .. })));
    assert!(matches!(bind("d >= 1970-01-02", s), Ok(BoundPred::Range { ty: FieldType::Date, lo: 1, hi: i64::MAX, .. })));
    assert!(matches!(bind("code = ab*", s), Ok(BoundPred::Prefix { ty: FieldType::Ref, .. })));
    assert_eq!(bind("d = 2024*", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    // Undeclared fields.
    assert_eq!(keys("u = 5", s), vec![Key::Int(5)]);
    assert_eq!(keys("u = \"5\"", s), vec![Key::Str("5".to_owned())]);
    assert_eq!(keys("u = true", s), vec![Key::Bool(true)]);
    assert_eq!(keys("u = abc", s), vec![Key::Str("abc".to_owned())]);
    assert_eq!(keys("u = 99999999999999999999", None), vec![Key::Str("99999999999999999999".to_owned())]);
    // Strict specs reject unknown fields.
    let strict = spec().strict(true);
    assert_eq!(bind("zz = 1", Some(&strict)).map(|_| ()), Err((ErrorKind::UnknownField, (0, 2))));
    // Text and validity need declarations.
    assert_eq!(bind("text ~ \"x\"", None).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Unsupported));
    assert_eq!(bind("text ~ \" \u{3000} \"", s).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Param));
    assert!(matches!(bind("text ~ \"Café  東京\"", s), Ok(BoundPred::Text { terms }) if terms == ["cafe", "東京"]));
    assert_eq!(bind("valid_at(2024-01-01)", None).map(|_| ()).map_err(|e| e.0), Err(ErrorKind::Type));
    assert!(matches!(bind("valid_at(2024-01-01)", s), Ok(BoundPred::ValidAt { day: 19_723 })));
}

#[test]
fn bind_shapes() {
    let s = spec();
    let b = parse("count group by name, n").expect("parse").bind(Some(&s)).expect("bind");
    assert_eq!(
        b.shape,
        Shape::Groups(vec![("name".to_owned(), Some(FieldType::Str)), ("n".to_owned(), Some(FieldType::Int))])
    );
    assert_eq!(parse("count group by x").expect("p").bind(Some(&s)).map_err(|e| e.kind).err(), Some(ErrorKind::Unsupported));
    assert_eq!(parse("count group by n, n").expect("p").bind(Some(&s)).map_err(|e| e.kind).err(), Some(ErrorKind::Param));
    let b = parse("a = 1").expect("p").bind(None).expect("bind");
    assert_eq!(b.shape, Shape::Rows { after: None, limit: 50 });
}

#[test]
fn spec_encoding() {
    let s = spec();
    let bytes = s.encode().expect("encode");
    let back = IndexSpec::decode(&bytes).expect("decode");
    assert_eq!(back.hash().expect("hash"), s.hash().expect("hash"));
    assert_eq!(back.encode().expect("encode"), bytes);
    // An explicit near-duplicate list equal to the texts hashes alike.
    let explicit = spec().near_dups(&["name"]);
    assert_eq!(explicit.hash().expect("h"), s.hash().expect("h"));
    // Any change of content changes the hash.
    for other in [spec().strict(true), spec().facets(&["d"]), spec().texts(&[]), spec().scans(&["d"]).facets(&["from"])] {
        assert_ne!(other.hash().expect("h"), s.hash().expect("h"));
    }
    let mut v = s.clone();
    v.normalize_version += 1;
    assert_ne!(v.hash().expect("h"), s.hash().expect("h"));
    let mut v = s.clone();
    v.unicode_version.2 = v.unicode_version.2.wrapping_add(1);
    assert_ne!(v.hash().expect("h"), s.hash().expect("h"));
    // Truncations and trailing bytes are rejected.
    for n in 0..bytes.len() {
        assert!(IndexSpec::decode(&bytes[..n]).is_err(), "prefix {n}");
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(IndexSpec::decode(&long).is_err());
    // Bad roles.
    for bad in [
        IndexSpec::new(&[("x", FieldType::Num)]).facets(&["x"]),
        IndexSpec::new(&[("x", FieldType::Str)]).scans(&["x"]),
        IndexSpec::new(&[("x", FieldType::Int)]).texts(&["x"]),
        IndexSpec::new(&[]).texts(&["x"]),
        IndexSpec::new(&[("a", FieldType::Date)]).valid("a", "a"),
        IndexSpec::new(&[("_k", FieldType::Str)]),
        IndexSpec::new(&[("s", FieldType::Str)]).texts(&["s", "s"]),
    ] {
        assert!(bad.encode().is_err(), "{bad:?}");
    }
}
