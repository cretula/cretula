// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! `.vtx` round trips, golden files, and parser rejection.
//!
//! R1 and R3 use 10_000 values from SplitMix64. R2 reads the files in
//! `tests/data/vtx`. R4 and R5 check line numbers.

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use cretula::ce::{self, Value};
use cretula::digest::Hash;
use cretula::rand::SplitMix64;
use cretula::record::{self, Field};
use cretula::{vtx, vtp};

const NONCE: &str = "0123456789abcdef0123456789abcdef";

const ROUND_TRIPS: usize = 10_000;

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/vtx")
}

fn read_text(name: &str) -> String {
    let path = data_dir().join(name);
    let bytes = fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    String::from_utf8(bytes).unwrap_or_else(|_| panic!("{} is not utf-8", path.display()))
}

fn keys(value: &Value) -> Vec<&str> {
    match value {
        Value::Map(pairs) => pairs.iter().map(|(key, _)| key.as_str()).collect(),
        other => panic!("expected a map, got {other:?}"),
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    match value {
        Value::Map(pairs) => pairs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, child)| child)
            .unwrap_or_else(|| panic!("missing {key}")),
        other => panic!("expected a map, got {other:?}"),
    }
}

fn test_nonce(index: usize) -> record::Nonce {
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&(index as u64).to_le_bytes());
    nonce[15] = 0x5a;
    nonce
}

fn fields_of(value: &Value) -> Vec<Field> {
    let Value::Map(pairs) = value else {
        panic!("record value must be a map, got {value:?}");
    };
    pairs
        .iter()
        .enumerate()
        .map(|(index, (name, child))| Field {
            name: name.clone(),
            nonce: test_nonce(index),
            value: child.clone(),
        })
        .collect()
}

fn live_fields<'a>(dump: &'a vtx::Dump, id: &str) -> &'a [Field] {
    dump.records
        .iter()
        .find_map(|record| match record {
            vtx::Record::Live { id: have, fields } if have == id => Some(fields.as_slice()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing record {id}"))
}

fn live(dump: &vtx::Dump, id: &str) -> Value {
    Value::Map(
        live_fields(dump, id)
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect(),
    )
}

fn record_hash(table: &str, id: &str, fields: &[Field]) -> Hash {
    record::Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields.to_vec(),
    }
    .hash()
    .unwrap_or_else(|error| panic!("record hash: {error}"))
}

fn dump_of(id: &str, value: Value) -> vtx::Dump {
    vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Live {
            id: id.to_owned(),
            fields: fields_of(&value),
        }],
    }
}

fn round_trip(value: &Value) -> vtx::Dump {
    let dump = dump_of("r", value.clone());
    let first = vtx::write(&dump).unwrap_or_else(|error| panic!("write: {error}"));
    let second = vtx::write(&dump).unwrap_or_else(|error| panic!("write again: {error}"));
    assert_eq!(first, second, "two writes differ");
    let loaded = vtx::parse(&first).unwrap_or_else(|error| panic!("parse: {error}\n{first}"));
    let third = vtx::write(&loaded).unwrap_or_else(|error| panic!("rewrite: {error}"));
    assert_eq!(first, third, "dump is not stable");
    let back = live(&loaded, "r");
    assert_eq!(
        ce::encode(value).unwrap(),
        ce::encode(&back).unwrap(),
        "canonical encoding changed"
    );
    assert_eq!(value, &back);
    let original = live_fields(&dump, "r");
    let parsed = live_fields(&loaded, "r");
    assert_eq!(original, parsed, "nonces changed");
    assert_eq!(record_hash("t", "r", original), record_hash("t", "r", parsed));
    loaded
}

fn nested_maps(levels: usize) -> Value {
    let mut value = Value::Int(1);
    for _ in 0..levels {
        value = Value::Map(vec![("n".to_owned(), value)]);
    }
    value
}

struct Gen {
    rng: SplitMix64,
    serial: u64,
}

fn gen_text(rng: &mut SplitMix64) -> String {
    match rng.next_below(12) {
        0 => String::new(),
        1 => "   ".to_owned(),
        2 => "\n".to_owned(),
        3 => "a\n".to_owned(),
        4 => "\n\n".to_owned(),
        5 => "a\nb\n".to_owned(),
        6 => "end \n  ".to_owned(),
        7 => "\t\r\u{0000}\u{0001}\u{007f}".to_owned(),
        8 => "\u{2028}x\u{2029}".to_owned(),
        9 => "\"\\".to_owned(),
        10 => " \n ".to_owned(),
        _ => {
            let count = rng.next_below(24) as usize;
            (0..count)
                .map(|_| char::from(b'a' + rng.next_below(26) as u8))
                .collect()
        }
    }
}

fn gen_scalar(state: &mut Gen) -> Value {
    match state.rng.next_below(10) {
        0 => Value::Null,
        1 => Value::Bool(state.rng.next_below(2) == 0),
        2 => match state.rng.next_below(6) {
            0 => Value::Int(0),
            1 => Value::Int(1),
            2 => Value::Int(-1),
            3 => Value::Int(i64::MAX),
            4 => Value::Int(i64::MIN),
            _ => Value::Int(state.rng.next_u64() as i64),
        },
        3 => {
            let nums = [
                "0.0",
                "1.5",
                "1.50",
                "-0",
                "1e3",
                "1E+2",
                "1E-2",
                "9223372036854775808",
                "-9223372036854775809",
            ];
            Value::Num(nums[state.rng.next_below(nums.len() as u64) as usize].to_owned())
        }
        4 => Value::Str(gen_text(&mut state.rng)),
        5 => {
            let count = state.rng.next_below(9) as usize;
            let bytes = (0..count)
                .map(|_| state.rng.next_below(256) as u8)
                .collect();
            Value::Bytes(bytes)
        }
        6 => match state.rng.next_below(3) {
            0 => Value::Ref(String::new()),
            1 => Value::Ref(format!("id-{}", state.rng.next_below(1000))),
            _ => Value::Ref("a.b:c".to_owned()),
        },
        7 => Value::List(Vec::new()),
        _ => Value::Map(Vec::new()),
    }
}

fn gen_key(rng: &mut SplitMix64, index: u64) -> String {
    match rng.next_below(8) {
        0 => format!("k{index}"),
        1 => format!("k{index}_x"),
        2 => format!("a.b{index}"),
        3 => format!("sp {index}"),
        4 => format!("q\"{index}"),
        5 => format!("bs\\{index}"),
        6 => format!("tab\t{index}"),
        _ => format!("u{index}\u{200B}"),
    }
}

fn gen_map(state: &mut Gen, depth: u32) -> Value {
    let count = state.rng.next_below(4);
    let mut pairs = Vec::new();
    for index in 0..count {
        pairs.push((gen_key(&mut state.rng, index), gen_value(state, depth)));
    }
    Value::Map(pairs)
}

fn gen_scalar_list(state: &mut Gen) -> Value {
    let count = state.rng.next_below(4) as usize;
    let items = (0..count)
        .map(|_| loop {
            let value = gen_scalar(state);
            if !matches!(value, Value::Map(_)) {
                return value;
            }
        })
        .collect();
    Value::List(items)
}

fn element_key(state: &mut Gen) -> String {
    state.serial += 1;
    format!(
        "{:012x}-{}",
        state.rng.next_u64() & 0x0000_FFFF_FFFF_FFFF,
        state.serial
    )
}

fn gen_elem(state: &mut Gen, depth: u32) -> Value {
    let mut pairs = vec![("_k".to_owned(), Value::Str(element_key(state)))];
    let extra = state.rng.next_below(3);
    for index in 0..extra {
        pairs.push((format!("f{index}"), gen_value(state, depth)));
    }
    Value::Map(pairs)
}

fn gen_elem_list(state: &mut Gen, depth: u32) -> Value {
    let count = state.rng.next_below(3) as usize + 1;
    let items = (0..count).map(|_| gen_elem(state, depth)).collect();
    Value::List(items)
}

fn gen_value(state: &mut Gen, depth: u32) -> Value {
    if depth == 0 || state.rng.next_below(3) == 0 {
        return gen_scalar(state);
    }
    match state.rng.next_below(3) {
        0 => gen_map(state, depth - 1),
        1 => gen_scalar_list(state),
        _ => gen_elem_list(state, depth - 1),
    }
}

fn gen_record(state: &mut Gen) -> Value {
    let mut pairs = vec![
        (
            "note".to_owned(),
            Value::Str("line\n\t\u{0001}\u{2028}end ".to_owned()),
        ),
        (
            "tags".to_owned(),
            Value::List(vec![Value::Str("ie".to_owned()), Value::Int(1)]),
        ),
        ("rows".to_owned(), gen_elem_list(state, 1)),
    ];
    let count = state.rng.next_below(4);
    for index in 0..count {
        pairs.push((gen_key(&mut state.rng, index + 10), gen_value(state, 2)));
    }
    Value::Map(pairs)
}

fn assert_rejected(text: &str, needle: &str) {
    let error = vtx::parse(text).expect_err("strict parse accepted bad input");
    assert!(error.line >= 1, "line {}", error.line);
    assert!(
        error.message.contains(needle),
        "message {} does not contain {needle}",
        error.message
    );
    let loose = vtx::fmt(text);
    if let Ok(canonical) = loose {
        let again = vtx::parse(&canonical).unwrap_or_else(|error| panic!("fmt: {error}"));
        assert_eq!(vtx::write(&again).unwrap(), canonical);
        assert_eq!(vtx::fmt(&canonical).unwrap(), canonical);
    } else {
        let error = loose.expect_err("fmt");
        assert!(error.line >= 1, "fmt line {}", error.line);
    }
}

fn must_not_panic(bytes: &[u8]) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = vtx::parse_bytes(bytes);
        let _ = vtx::parse_loose_bytes(bytes);
        let _ = vtp::parse_bytes(bytes);
        if let Ok(text) = std::str::from_utf8(bytes) {
            let _ = vtx::parse(text);
            let _ = vtx::parse_loose(text);
            let _ = vtx::fmt(text);
        }
    }));
    assert!(outcome.is_ok(), "parser panicked");
}

#[test]
fn r1_r3_ten_thousand_round_trips() {
    let mut state = Gen {
        rng: SplitMix64::new(0xE5A0_0001),
        serial: 0,
    };
    for index in 0..ROUND_TRIPS {
        let value = gen_record(&mut state);
        let id = format!("r{index:05}");
        let dump = dump_of(&id, value.clone());
        let text = vtx::write(&dump).unwrap_or_else(|error| panic!("{index} write: {error}"));
        assert_eq!(vtx::write(&dump).unwrap(), text, "{index} write differs");
        let loaded = vtx::parse(&text).unwrap_or_else(|error| panic!("{index} parse: {error}"));
        assert_eq!(vtx::write(&loaded).unwrap(), text, "{index} bytes differ");
        let back = live(&loaded, &id);
        assert_eq!(ce::encode(&value).unwrap(), ce::encode(&back).unwrap());
        assert_eq!(value, back, "{index} value differs");
        let original = live_fields(&dump, &id);
        let parsed = live_fields(&loaded, &id);
        assert_eq!(
            record_hash("t", &id, original),
            record_hash("t", &id, parsed),
            "{index} record hash differs"
        );
    }
}

#[test]
fn r2_golden_files_are_canonical() {
    let mut paths: Vec<PathBuf> = fs::read_dir(data_dir())
        .expect("tests/data/vtx")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("vtx"))
        .collect();
    paths.sort();
    assert!(paths.len() >= 40, "found {} golden files", paths.len());
    for path in &paths {
        let text = fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert!(text.ends_with('\n') && !text.contains('\r'), "{}", path.display());
        let dump = vtx::parse(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(vtx::write(&dump).unwrap(), text, "{}", path.display());
    }
}

#[test]
fn r2_spec_example_and_inserted_field_order() {
    let spec = vtx::parse(&read_text("spec_10_1.vtx")).expect("spec");
    assert_eq!(spec.table, "stall");
    assert_eq!(spec.scope, "gb-ie");
    let record = live(&spec, "stall.snag:gb-ie:s001");
    assert_eq!(field(&record, "weight"), &Value::Int(3));
    assert_eq!(field(&record, "ratio"), &Value::Num("1.50".to_owned()));
    assert_eq!(
        field(&record, "body"),
        &Value::Map(vec![(
            "text".to_owned(),
            Value::Str("Hang on, the code went to my old phone.\nLet me find it.".to_owned()),
        )])
    );
    let sources = field(&record, "sources");
    let Value::List(items) = sources else {
        panic!("sources is not a list");
    };
    assert_eq!(
        keys(&items[0]),
        vec!["_k", "url", "supports"]
    );
    match &spec.records[1] {
        vtx::Record::Masked {
            id,
            record_hash,
            leaves,
        } => {
            assert_eq!(id, "stall.snag:gb-ie:s002");
            assert_eq!(record_hash.len(), 64);
            assert!(leaves.iter().all(|leaf| leaf.name != "_salt"));
            assert!(leaves.iter().any(|leaf| leaf.name == "body"));
        }
        other => panic!("expected a masked record, got {other:?}"),
    }

    let expected = vtx::parse(&read_text("a02_expected.vtx")).expect("a02");
    assert_eq!(
        keys(&live(&expected, "stall.snag:gb-ie:s001")),
        vec!["x", "y", "w", "z"]
    );
}

#[test]
fn r4_noncanonical_input_names_a_line_and_fmt_repairs_it() {
    let crlf = "cretula-text 1 table=t scope=s\r\n\r\nrecord a\r\nend\r\n";
    assert_rejected(crlf, "autocrlf");
    let fixed = vtx::fmt(crlf).expect("crlf fmt");
    assert_eq!(fixed, "cretula-text 1 table=t scope=s\n\nrecord a\nend\n");

    let blanks = "cretula-text 1 table=t scope=s\n\n\nrecord a\nend\n";
    assert_rejected(blanks, "blank");
    assert!(vtx::fmt(blanks).unwrap().ends_with("end\n"));

    let spaced = "cretula-text 1 table=t scope=s\n\nrecord a\n@ x \n~ 0123456789abcdef0123456789abcdef\n= \"x0\"\n/ x\nend\n";
    assert_rejected(spaced, "trailing whitespace");
    assert_eq!(
        vtx::fmt(spaced).unwrap(),
        "cretula-text 1 table=t scope=s\n\nrecord a\n@ x\n~ 0123456789abcdef0123456789abcdef\n= \"x0\"\n/ x\nend\n"
    );

    let reversed = "\
cretula-text 1 table=t scope=s

record b
@ x
~ 0123456789abcdef0123456789abcdef
= \"1\"
/ x
end

record a
@ x
~ 0123456789abcdef0123456789abcdef
= \"0\"
/ x
end
";
    assert_rejected(reversed, "out of order");
    let ordered = vtx::fmt(reversed).unwrap();
    assert!(ordered.find("record a").unwrap() < ordered.find("record b").unwrap());

    let interleaved = "\
cretula-text 1 table=t scope=s

record a
@ a.b
~ 0123456789abcdef0123456789abcdef
= \"1\"
/ a.b
@ c
~ 0123456789abcdef0123456789abcdee
= \"2\"
/ c
@ a.d
= \"3\"
/ a.d
end
";
    assert_rejected(interleaved, "not canonical");
    let grouped = vtx::fmt(interleaved).unwrap();
    let b_at = grouped.find("@ a.b").unwrap();
    let d_at = grouped.find("@ a.d").unwrap();
    let c_at = grouped.find("@ c\n").unwrap();
    assert!(b_at < d_at && d_at < c_at);

    let orphan = "\
cretula-text 1 table=t scope=s

record a
@ sources[k=0123456789ab-1].url
~ 0123456789abcdef0123456789abcdef
= \"x\"
/ sources[k=0123456789ab-1].url
end
";
    let missing = vtx::parse(orphan).expect_err("orphan");
    assert!(missing.line >= 1);
    assert!(missing.message.contains("no start"));
    let fmt_missing = vtx::fmt(orphan).expect_err("fmt orphan");
    assert!(fmt_missing.line >= 1);

    let duplicate = "\
cretula-text 1 table=t scope=s

record a
@ sources[k=0123456789ab-1]
~ 0123456789abcdef0123456789abcdef
= {}
/ sources[k=0123456789ab-1]
@ sources[k=0123456789ab-1]
= {}
/ sources[k=0123456789ab-1]
end
";
    let dup = vtx::parse(duplicate).expect_err("duplicate key");
    assert!(dup.message.contains("duplicate element key"));
    assert!(vtx::fmt(duplicate).unwrap_err().line >= 1);

    let escaped = "\
cretula-text 1 table=t scope=s

record a
@ x
~ 0123456789abcdef0123456789abcdef
= \"\\q\"
/ x
end
";
    let unknown = vtx::parse(escaped).expect_err("escape");
    assert!(unknown.message.contains("unknown escape"));
    assert!(vtx::fmt(escaped).unwrap_err().message.contains("unknown escape"));

    let marker = "cretula-text 1 table=t scope=s\n<<<<<<< ours\n";
    let conflict = vtx::parse(marker).expect_err("marker");
    assert!(conflict.message.contains("conflict"));
    assert!(conflict.line >= 1);
}

#[test]
fn r5_bom_cr_and_tab_mention_autocrlf() {
    let bom = "\u{feff}cretula-text 1 table=t scope=s\n";
    let bom_error = vtx::parse(bom).expect_err("bom");
    assert!(bom_error.message.contains("autocrlf"));
    assert_eq!(bom_error.line, 1);

    let cr = "cretula-text 1 table=t scope=s\r\n";
    let cr_error = vtx::parse(cr).expect_err("cr");
    assert!(cr_error.message.contains("autocrlf"));
    assert!(cr_error.line >= 1);

    let tab = "cretula-text 1 table=t scope=s\n\nrecord a\n\t@ x\n= \"1\"\n/ x\nend\n";
    let tab_error = vtx::parse(tab).expect_err("tab");
    assert!(tab_error.message.contains("autocrlf"));
    assert!(tab_error.line >= 1);
    assert!(vtx::fmt(tab).unwrap_err().message.contains("autocrlf"));
}

#[test]
fn fuzz_random_bytes_and_shuffled_lines_do_not_panic() {
    let mut rng = SplitMix64::new(0xE5A0_F422);
    for _ in 0..100_000 {
        let len = rng.next_below(49) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.next_below(256) as u8).collect();
        must_not_panic(&bytes);
    }
    let mut big = vec![0u8; 100_000];
    for byte in &mut big {
        *byte = rng.next_below(256) as u8;
    }
    must_not_panic(&big);

    let seed = "\
cretula-text 1 table=t scope=s

record a
@ x
= \"x0\"
/ x
@ y
= \"y0\"
/ y
end
";
    let mut lines: Vec<&str> = seed.split('\n').collect();
    for _ in 0..100_000 {
        for index in (1..lines.len()).rev() {
            let swap = rng.next_below(index as u64 + 1) as usize;
            lines.swap(index, swap);
        }
        let shuffled = lines.join("\n");
        must_not_panic(shuffled.as_bytes());
    }
}

#[test]
fn element_path_int_num_and_depth_round_trip() {
    let value = Value::Map(vec![
        (
            "items".to_owned(),
            Value::List(vec![Value::Map(vec![
                ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
                ("name".to_owned(), Value::Str("n".to_owned())),
                (
                    "tags".to_owned(),
                    Value::List(vec![Value::Str("a".to_owned()), Value::Str("b".to_owned())]),
                ),
            ])]),
        ),
        ("n".to_owned(), Value::Int(3)),
        ("q".to_owned(), Value::Num("3".to_owned())),
        ("z".to_owned(), Value::Num("-0".to_owned())),
    ]);
    round_trip(&value);
    assert_ne!(ce::encode(&Value::Int(3)).unwrap(), ce::encode(&Value::Num("3".to_owned())).unwrap());

    round_trip(&nested_maps(64));
    let too_deep = dump_of("r", nested_maps(65));
    assert!(vtx::write(&too_deep).is_err());
    assert!(ce::encode(&nested_maps(65)).is_err());
}

#[test]
fn field_order_follows_the_stored_map_unless_reordered() {
    let mut first = Value::Map(vec![
        ("z".to_owned(), Value::Int(1)),
        ("w".to_owned(), Value::Int(2)),
        ("y".to_owned(), Value::Int(3)),
        ("x".to_owned(), Value::Int(4)),
        (
            "m".to_owned(),
            Value::Map(vec![
                ("b".to_owned(), Value::Int(1)),
                ("a".to_owned(), Value::Int(2)),
            ]),
        ),
    ]);
    let second = Value::Map(vec![
        ("w".to_owned(), Value::Int(2)),
        ("x".to_owned(), Value::Int(4)),
        ("m".to_owned(), first_nested()),
        ("z".to_owned(), Value::Int(1)),
        ("y".to_owned(), Value::Int(3)),
    ]);
    let raw_first = vtx::write(&dump_of("r", first.clone())).unwrap();
    let raw_second = vtx::write(&dump_of("r", second.clone())).unwrap();
    assert_ne!(raw_first, raw_second);

    let root_order = [vtx::FieldOrder {
        path: &[],
        keys: &["x", "y", "z"],
    }];
    vtx::reorder_fields(&mut first, &root_order);
    let mut other = second;
    vtx::reorder_fields(&mut other, &root_order);
    assert_eq!(keys(&first), vec!["x", "y", "z", "m", "w"]);
    assert_eq!(keys(field(&first, "m")), vec!["a", "b"]);
    assert_eq!(
        vtx::write(&dump_of("r", first)).unwrap(),
        vtx::write(&dump_of("r", other)).unwrap()
    );

    let mut bare = Value::Map(vec![
        ("b".to_owned(), Value::Int(1)),
        ("a".to_owned(), Value::Int(2)),
    ]);
    vtx::reorder_fields(&mut bare, &[]);
    assert_eq!(keys(&bare), vec!["a", "b"]);

    let swapped = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![
            vtx::Record::Live {
                id: "b".to_owned(),
                fields: Vec::new(),
            },
            vtx::Record::Live {
                id: "a".to_owned(),
                fields: Vec::new(),
            },
        ],
    };
    let forward = vtx::Dump {
        records: swapped.records.iter().rev().cloned().collect(),
        ..swapped.clone()
    };
    assert_eq!(vtx::write(&swapped).unwrap(), vtx::write(&forward).unwrap());
}

fn first_nested() -> Value {
    Value::Map(vec![
        ("b".to_owned(), Value::Int(1)),
        ("a".to_owned(), Value::Int(2)),
    ])
}

#[test]
fn long_multiline_string_round_trips() {
    let mut text = String::new();
    for index in 0..20_000 {
        if index % 40 == 0 {
            text.push('\n');
        } else if index % 40 == 1 {
            text.push('\u{2028}');
        } else {
            text.push(char::from(b'a' + (index % 26) as u8));
        }
    }
    text.push(' ');
    round_trip(&Value::Map(vec![("body".to_owned(), Value::Str(text))]));
}

#[test]
fn nested_field_order_template_leaves_other_maps_in_byte_order() {
    let mut value = Value::Map(vec![
        ("z".to_owned(), Value::Int(1)),
        (
            "m".to_owned(),
            Value::Map(vec![
                ("b".to_owned(), Value::Int(1)),
                ("c".to_owned(), Value::Int(2)),
                ("a".to_owned(), Value::Int(3)),
            ]),
        ),
        (
            "s".to_owned(),
            Value::Map(vec![
                ("b".to_owned(), Value::Int(1)),
                ("a".to_owned(), Value::Int(2)),
            ]),
        ),
        (
            "rows".to_owned(),
            Value::List(vec![Value::Map(vec![
                ("a".to_owned(), Value::Int(1)),
                ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
                ("b".to_owned(), Value::Int(2)),
            ])]),
        ),
    ]);
    vtx::reorder_fields(
        &mut value,
        &[
            vtx::FieldOrder {
                path: &["m"],
                keys: &["c", "a"],
            },
            vtx::FieldOrder {
                path: &["rows"],
                keys: &["_k", "b", "a"],
            },
        ],
    );
    assert_eq!(keys(&value), vec!["m", "rows", "s", "z"]);
    assert_eq!(keys(field(&value, "m")), vec!["c", "a", "b"]);
    assert_eq!(keys(field(&value, "s")), vec!["a", "b"]);
    let Value::List(items) = field(&value, "rows") else {
        panic!("rows");
    };
    assert_eq!(keys(&items[0]), vec!["_k", "b", "a"]);
}

#[test]
fn write_rejects_duplicate_element_keys() {
    let item = Value::Map(vec![
        ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
        ("n".to_owned(), Value::Int(1)),
    ]);
    let value = Value::Map(vec![(
        "sources".to_owned(),
        Value::List(vec![item.clone(), item]),
    )]);
    let error = vtx::write(&dump_of("r", value)).expect_err("duplicate");
    assert!(error.message.contains("duplicate element key"), "{error}");
}

#[test]
fn masked_path_must_start_with_a_name_and_hash_is_lowercase() {
    let zeros = "0".repeat(64);
    let upper = "A".repeat(64);
    let leaf_plus = format!(
        "cretula-text 1 table=t scope=s\n\nmasked r1 v1:{zeros}\nleaf [+] {zeros}\nend\n"
    );
    let path_error = vtx::parse(&leaf_plus).expect_err("leaf path");
    assert!(path_error.line >= 1);
    assert!(
        path_error.message.contains("top-level"),
        "{path_error}"
    );
    let dotted = format!(
        "cretula-text 1 table=t scope=s\n\nmasked r1 v1:{zeros}\nleaf a.b {zeros}\nend\n"
    );
    let dotted_error = vtx::parse(&dotted).expect_err("dotted leaf");
    assert!(dotted_error.message.contains("top-level"), "{dotted_error}");

    let upper_text = format!("cretula-text 1 table=t scope=s\n\nmasked r1 v1:{upper}\nend\n");
    let hash_error = vtx::parse(&upper_text).expect_err("upper hash");
    assert!(hash_error.message.contains("hex"), "{hash_error}");

    let upper_hash = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "r1".to_owned(),
            record_hash: upper,
            leaves: Vec::new(),
        }],
    };
    let hash_write = vtx::write(&upper_hash).expect_err("write hash");
    assert!(hash_write.message.contains("hex"), "{hash_write}");

    let bad_path = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "r1".to_owned(),
            record_hash: zeros,
            leaves: vec![vtx::Leaf {
                name: "a.b".to_owned(),
                hash: "0".repeat(64),
            }],
        }],
    };
    let path_write = vtx::write(&bad_path).expect_err("write path");
    assert!(path_write.message.contains("record hash does not match"), "{path_write}");
}

#[test]
fn empty_container_counts_toward_max_depth() {
    let mut empty_map = Value::Map(Vec::new());
    let mut empty_list = Value::List(Vec::new());
    for _ in 0..64 {
        empty_map = Value::Map(vec![("n".to_owned(), empty_map)]);
        empty_list = Value::Map(vec![("n".to_owned(), empty_list)]);
    }
    assert!(ce::encode(&empty_map).is_err());
    assert!(ce::encode(&empty_list).is_err());
    assert!(vtx::write(&dump_of("r", empty_map)).is_err());
    assert!(vtx::write(&dump_of("r", empty_list)).is_err());

    let elem = format!("{}[k=0123456789ab-1]", ["n"; 63].join("."));
    let text = format!("cretula-text 1 table=t scope=s\n\nrecord r\n@ {elem}\n~ {NONCE}\n= {{}}\n/ {elem}\nend\n");
    let error = vtx::parse(&text).expect_err("element depth");
    assert!(error.message.contains("deeper than 64"), "{error}");
}

#[test]
fn element_field_at_max_depth_round_trips() {
    fn element_chain(maps_above: usize) -> Value {
        let mut value = Value::Map(vec![(
            "a".to_owned(),
            Value::List(vec![Value::Map(vec![
                ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
                ("x".to_owned(), Value::Int(1)),
            ])]),
        )]);
        for _ in 0..maps_above {
            value = Value::Map(vec![("n".to_owned(), value)]);
        }
        value
    }
    let deepest = element_chain(61);
    assert!(ce::encode(&deepest).is_ok(), "64 containers is the limit, not past it");
    round_trip(&deepest);
    let too_deep = element_chain(62);
    assert!(ce::encode(&too_deep).is_err());
    assert!(vtx::write(&dump_of("r", too_deep)).is_err());
}

#[test]
fn element_key_is_lower_hex_and_u64() {
    let max = format!("0123456789ab-{}", u64::MAX);
    round_trip(&Value::Map(vec![(
        "rows".to_owned(),
        Value::List(vec![Value::Map(vec![
            ("_k".to_owned(), Value::Str(max.clone())),
            ("n".to_owned(), Value::Int(1)),
        ])]),
    )]));
    round_trip(&Value::Map(vec![(
        "rows".to_owned(),
        Value::List(vec![Value::Map(vec![
            ("_k".to_owned(), Value::Str("0123456789ab-0".to_owned())),
            ("n".to_owned(), Value::Int(1)),
        ])]),
    )]));
    for bad in [
        "0123456789AB-1",
        "0123456789ab-01",
        "0123456789ab-18446744073709551616",
        "0123456789ab-100000000000000000000",
    ] {
        let value = Value::Map(vec![(
            "rows".to_owned(),
            Value::List(vec![Value::Map(vec![
                ("_k".to_owned(), Value::Str(bad.to_owned())),
                ("n".to_owned(), Value::Int(1)),
            ])]),
        )]);
        let write_error = vtx::write(&dump_of("r", value)).expect_err(bad);
        assert!(
            write_error.message.contains("invalid element key"),
            "{bad}: {write_error}"
        );
        let text = format!(
            "cretula-text 1 table=t scope=s\n\nrecord r\n@ rows[k={bad}]\n= {{}}\n/ rows[k={bad}]\nend\n"
        );
        let parse_error = vtx::parse(&text).expect_err(bad);
        assert!(
            parse_error.message.contains("invalid element key"),
            "{bad}: {parse_error}"
        );
    }
    let placeholder = "cretula-text 1 table=t scope=s\n\nrecord r\n@ rows[k=new-1]\n= {}\n/ rows[k=new-1]\nend\n";
    let rejected = vtx::parse(placeholder).expect_err("placeholder");
    assert!(rejected.message.contains("invalid element key"), "{rejected}");
}

#[test]
fn nested_map_keeps_stored_order_and_mixed_lists_round_trip() {
    let value = Value::Map(vec![
        (
            "m".to_owned(),
            Value::Map(vec![
                ("b".to_owned(), Value::Int(1)),
                ("a".to_owned(), Value::Int(2)),
            ]),
        ),
        (
            "mix".to_owned(),
            Value::List(vec![
                Value::Int(1),
                Value::Map(vec![
                    ("_k".to_owned(), Value::Str("0123456789ab-1".to_owned())),
                    ("n".to_owned(), Value::Str("row".to_owned())),
                ]),
                Value::List(vec![Value::Int(3), Value::Int(4)]),
                Value::List(Vec::new()),
            ]),
        ),
    ]);
    let text = vtx::write(&dump_of("r", value.clone())).unwrap();
    let b_at = text.find("@ m.b").unwrap();
    let a_at = text.find("@ m.a").unwrap();
    assert!(b_at < a_at, "stored key order was sorted");
    let nonce_at = text.find("~ ").unwrap();
    assert!(text.find("@ m.b").unwrap() < nonce_at && nonce_at < text.find("= 1").unwrap());
    round_trip(&value);
    let loaded = vtx::parse(&text).unwrap();
    assert_eq!(keys(field(&live(&loaded, "r"), "m")), vec!["b", "a"]);
}

#[test]
fn missing_nonce_changed_nonce_and_renamed_leaf_fail() {
    let dump = dump_of(
        "r",
        Value::Map(vec![
            ("y".to_owned(), Value::Int(1)),
            (
                "cc".to_owned(),
                Value::List(vec![Value::Str("ie".to_owned()), Value::Str("gb".to_owned())]),
            ),
        ]),
    );
    let text = vtx::write(&dump).unwrap();
    let nonce_line = text
        .lines()
        .find(|line| line.starts_with("~ "))
        .expect("nonce")
        .to_owned();
    let dropped = text.replacen(&format!("{nonce_line}\n"), "", 1);
    let missing = vtx::parse(&dropped).expect_err("missing nonce");
    assert!(missing.line >= 1, "{missing}");
    assert!(missing.message.contains("missing nonce"), "{missing}");

    let bad_digit = nonce_line.replace('a', "g");
    assert_ne!(bad_digit, nonce_line);
    let garbled = text.replacen(&nonce_line, &bad_digit, 1);
    let garbled_error = vtx::parse(&garbled).expect_err("bad nonce char");
    assert!(garbled_error.line >= 1, "{garbled_error}");
    assert!(garbled_error.message.contains("nonce"), "{garbled_error}");

    let flipped = {
        let mut chars: Vec<char> = nonce_line.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        chars.into_iter().collect::<String>()
    };
    let changed = text.replacen(&nonce_line, &flipped, 1);
    let loaded = vtx::parse(&changed).unwrap_or_else(|error| panic!("flipped nonce: {error}"));
    assert_ne!(
        record_hash("t", "r", live_fields(&dump, "r")),
        record_hash("t", "r", live_fields(&loaded, "r"))
    );

    let second = text.replacen("= \"gb\"\n", "~ 0123456789abcdef0123456789abcdef\n= \"gb\"\n", 1);
    let extra = vtx::parse(&second).expect_err("second nonce");
    assert!(extra.message.contains("two nonce"), "{extra}");

    let live = dump.records[0].to_record("t").expect("live");
    let masked = live.mask().expect("mask");
    let hash = record::hash_masked(&masked.encode().expect("encode"))
        .expect("hash")
        .to_hex();
    let leaves: Vec<vtx::Leaf> = masked
        .fields
        .iter()
        .map(|(name, commit)| vtx::Leaf {
            name: name.clone(),
            hash: commit.to_hex(),
        })
        .collect();
    let file = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "r".to_owned(),
            record_hash: hash.clone(),
            leaves: leaves.clone(),
        }],
    };
    let masked_text = vtx::write(&file).expect("masked write");
    vtx::parse(&masked_text).expect("masked round trip");

    // A leaf name given twice is refused, on the second leaf line.
    let first_leaf = leaves[0].name.clone();
    let second_leaf = leaves[1].name.clone();
    let dup_line = masked_text
        .lines()
        .position(|line| line.starts_with(&format!("leaf {second_leaf} ")))
        .expect("second leaf line") as u32
        + 1;
    let dup_text = masked_text.replacen(&format!("leaf {second_leaf} "), &format!("leaf {first_leaf} "), 1);
    let dup_error = vtx::parse(&dup_text).expect_err("duplicate leaf in parse");
    assert!(dup_error.message.contains("duplicate leaf name"), "{dup_error}");
    assert_eq!(dup_error.line, dup_line, "{dup_error}");
    let mut dup_leaves = leaves.clone();
    dup_leaves[1].name = first_leaf;
    let dup_dump = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "r".to_owned(),
            record_hash: hash.clone(),
            leaves: dup_leaves,
        }],
    };
    let dup_write = vtx::write(&dup_dump).expect_err("duplicate leaf in write");
    assert!(dup_write.message.contains("duplicate leaf name"), "{dup_write}");

    let mut renamed = leaves;
    renamed[0].name = "other".to_owned();
    let renamed_dump = vtx::Dump {
        table: "t".to_owned(),
        scope: "s".to_owned(),
        records: vec![vtx::Record::Masked {
            id: "r".to_owned(),
            record_hash: hash,
            leaves: renamed,
        }],
    };
    let renamed_error = vtx::write(&renamed_dump).expect_err("renamed leaf");
    assert!(
        renamed_error.message.contains("record hash does not match"),
        "{renamed_error}"
    );
}
