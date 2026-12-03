// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Deterministic corruption of CE values and of full and masked records.
//!
//! Seeds are fixed [`SplitMix64`] streams. A variant is one legal value or
//! one mutated buffer. Legal inputs re-encode to the same bytes. CE failures
//! are [`ce::Error`]. A stored record is [`Error::Corrupt`] or [`Error::Limit`];
//! a caller encode is [`Error::Invalid`] or [`Error::Limit`]. A limit reports
//! the ceiling that was configured, and a ceiling above `MAX_*` is rejected.
//!
//! Corruption loops: 36_000 CE, 34_000 full records, 34_000 masked records.
//! With the legal input that each iteration starts from, that is 208_000 variants.

#![cfg(feature = "build")]
#![forbid(unsafe_code)]

use std::hint::black_box;

use cretula::ce::{self, Error as CeError, Value, MAX_DEPTH};
use cretula::rand::SplitMix64;
use cretula::record::{
    self, Field, Limits, Masked, Record, MAX_ID_LEN, MAX_MASKED_LEN, MAX_NAME_LEN, MAX_RECORD_LEN, MAX_STR_LEN,
    MAX_TABLE_LEN, NONCE_LEN,
};
use cretula::varint;
use cretula::Error;

const SEED_CE: u64 = 0xCEF0_2200_0001;
const SEED_FULL: u64 = 0xCEF0_2200_0002;
const SEED_MASK: u64 = 0xCEF0_2200_0003;

const CE_LOOP: u64 = 36_000;
const FULL_LOOP: u64 = 34_000;
const MASK_LOOP: u64 = 34_000;

const NUMS: [&str; 6] = ["0", "-0", "10", "1.5", "1e3", "-1.25E+10"];

fn ce_class(err: CeError) -> &'static str {
    match err {
        CeError::Truncated => "truncated",
        CeError::TrailingBytes => "trailing",
        CeError::UnknownType(_) => "unknown",
        CeError::NonCanonicalVarint => "noncanonical",
        CeError::VarintOverflow => "overflow",
        CeError::VarintTooLong => "too-long",
        CeError::InvalidUtf8 => "utf8",
        CeError::DuplicateKey => "duplicate",
        CeError::InvalidNum => "num",
        CeError::DepthLimit => "depth",
    }
}

fn stored_fault(what: &str) -> bool {
    matches!(
        what,
        "record is truncated"
            | "record text is not utf-8"
            | "bad length varint"
            | "length does not fit"
            | "not a full record object"
            | "table name must be 1 to 128 bytes without NUL"
            | "record id must be non-empty without NUL"
            | "record field count is too large"
            | "field name must be 1 to 255 bytes without NUL"
            | "field name is reserved"
            | "field name appears twice"
            | "record value has trailing bytes"
            | "record has trailing bytes"
            | "not a masked record object"
            | "masked field count is too large"
            | "masked record has trailing bytes"
            | "value is truncated"
            | "text is not utf-8"
            | "num is not a json number"
            | "bad integer"
            | "unknown value type"
            | "value is nested too deep"
            | "element key repeats in a list"
            | "element key outside a list element"
            | "element key is not a str"
            | "element key is malformed"
            | "map key repeats"
            | "map in a list has no element key"
    )
}

fn corrupt_what(err: &Error) -> &'static str {
    match err {
        Error::Corrupt { page: None, what } if stored_fault(what) => what,
        Error::Corrupt { page: None, what } => panic!("unlisted corrupt: {what}"),
        Error::Corrupt { page: Some(page), what } => panic!("page {page}: {what}"),
        _ => panic!("class {}", err.code()),
    }
}

fn limit_pair(err: &Error) -> (&str, u64) {
    match err {
        Error::Limit { what, max } => (what, *max),
        _ => panic!("class {}", err.code()),
    }
}

fn assert_invalid(err: &Error, what: &str) {
    match err {
        Error::Invalid { what: got } => assert_eq!(got, what),
        _ => panic!("class {}", err.code()),
    }
}

fn expect_ce(input: &[u8]) {
    match ce::decode(black_box(input)) {
        Ok(value) => assert_eq!(ce::encode(&value).expect("decoded value encodes"), input),
        Err(err) => {
            let _ = black_box(ce_class(err));
        }
    }
}

fn expect_full(input: &[u8]) {
    match Record::decode(black_box(input)) {
        Ok(rec) => assert_eq!(rec.encode().expect("re-encode"), input),
        Err(Error::Corrupt { page: None, what: "record value" }) => {
            panic!("walk accepted bytes ce::decode rejected ({len} bytes)", len = input.len());
        }
        Err(err) => {
            let _ = black_box(corrupt_what(&err));
        }
    }
    match record::hash_full(black_box(input)) {
        Ok(hash) => {
            let _ = black_box(hash);
            assert!(Record::decode(input).is_ok(), "hash accepted bytes decode rejected");
        }
        Err(err) => {
            let _ = black_box(corrupt_what(&err));
        }
    }
}

fn expect_masked(input: &[u8]) {
    match Masked::decode(black_box(input)) {
        Ok(masked) => assert_eq!(masked.encode().expect("re-encode"), input),
        Err(err) => {
            let _ = black_box(corrupt_what(&err));
        }
    }
    match record::hash_masked(black_box(input)) {
        Ok(hash) => {
            let _ = black_box(hash);
            assert!(Masked::decode(input).is_ok(), "hash accepted bytes decode rejected");
        }
        Err(err) => {
            let _ = black_box(corrupt_what(&err));
        }
    }
}

fn as_usize(n: u64) -> usize {
    usize::try_from(n).expect("usize")
}

fn as_u64(n: usize) -> u64 {
    u64::try_from(n).expect("u64")
}

fn byte_below(rng: &mut SplitMix64, n: u64) -> u8 {
    u8::try_from(rng.next_below(n)).expect("byte")
}

fn draw_letters(rng: &mut SplitMix64, len: usize) -> String {
    (0..len).map(|_| char::from(b'a' + byte_below(rng, 26))).collect()
}

fn draw_raw(rng: &mut SplitMix64, max: usize) -> Vec<u8> {
    let n = as_usize(rng.next_below(as_u64(max) + 1));
    (0..n).map(|_| byte_below(rng, 256)).collect()
}

fn draw_scalar(rng: &mut SplitMix64) -> Value {
    match rng.next_below(7) {
        0 => Value::Null,
        1 => Value::Bool(rng.next_below(2) == 0),
        2 => match rng.next_below(6) {
            0 => Value::Int(0),
            1 => Value::Int(-1),
            2 => Value::Int(1),
            3 => Value::Int(i64::MAX),
            4 => Value::Int(i64::MIN),
            _ => Value::Int(rng.next_u64() as i64),
        },
        3 => Value::Num(NUMS[as_usize(rng.next_below(NUMS.len() as u64))].to_owned()),
        4 => {
            let len = as_usize(rng.next_below(5));
            Value::Str(draw_letters(rng, len))
        }
        5 => Value::Bytes(draw_raw(rng, 4)),
        _ => {
            let len = as_usize(rng.next_below(5));
            Value::Ref(draw_letters(rng, len))
        }
    }
}

fn draw_ce(rng: &mut SplitMix64, depth: usize) -> Value {
    if depth >= 3 {
        return draw_scalar(rng);
    }
    match rng.next_below(10) {
        0..=6 => draw_scalar(rng),
        7 => {
            let n = as_usize(rng.next_below(3));
            Value::List((0..n).map(|_| draw_ce(rng, depth + 1)).collect())
        }
        _ => {
            let n = as_usize(rng.next_below(3));
            let mut pairs: Vec<(String, Value)> = (0..n).map(|i| (format!("k{i}"), draw_ce(rng, depth + 1))).collect();
            pairs.reverse();
            Value::Map(pairs)
        }
    }
}

fn draw_record_value(rng: &mut SplitMix64) -> Value {
    match rng.next_below(8) {
        0..=5 => draw_scalar(rng),
        6 => {
            let n = as_usize(rng.next_below(3));
            Value::List((0..n).map(|_| draw_scalar(rng)).collect())
        }
        _ => {
            let n = as_usize(rng.next_below(3));
            Value::Map((0..n).map(|i| (format!("p{i}"), draw_scalar(rng))).collect())
        }
    }
}

fn element_list(rng: &mut SplitMix64, seq: u64) -> Value {
    let origin = format!("{:012x}", rng.next_u64() & 0x0000_FFFF_FFFF_FFFF);
    Value::List(vec![
        Value::Map(vec![
            ("_k".into(), Value::Str(format!("{origin}-{seq}"))),
            ("n".into(), Value::Null),
        ]),
        Value::Map(vec![
            ("_k".into(), Value::Str(format!("{origin}-{}", seq + 1))),
            ("n".into(), Value::Int(1)),
        ]),
    ])
}

fn nonce_of(rng: &mut SplitMix64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
    nonce[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
    nonce
}

fn draw_record(rng: &mut SplitMix64, round: u64) -> Record {
    let table_len = 1 + as_usize(rng.next_below(8));
    let table = draw_letters(rng, table_len);
    let id_len = 1 + as_usize(rng.next_below(8));
    let id = draw_letters(rng, id_len);
    let n = as_usize(rng.next_below(3));
    let mut fields = Vec::with_capacity(n + 1);
    for i in 0..n {
        fields.push(Field {
            name: format!("f{i}"),
            nonce: nonce_of(rng),
            value: draw_record_value(rng),
        });
    }
    if round.is_multiple_of(16) {
        fields.push(Field {
            name: "els".into(),
            nonce: nonce_of(rng),
            value: element_list(rng, round),
        });
    }
    Record { table, id, fields }
}

fn bounded(mut buf: Vec<u8>) -> Vec<u8> {
    buf.truncate(480);
    buf
}

fn flipped(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut out = buf.to_vec();
    if out.is_empty() {
        out.push(0x10);
        return out;
    }
    let at = as_usize(rng.next_below(as_u64(out.len())));
    out[at] ^= 1u8 << byte_below(rng, 8);
    out
}

fn truncated(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let n = as_usize(rng.next_below(as_u64(buf.len())));
    buf[..n].to_vec()
}

fn inserted(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let at = as_usize(rng.next_below(as_u64(buf.len()) + 1));
    let mut out = Vec::with_capacity(buf.len() + 1);
    out.extend_from_slice(&buf[..at]);
    out.push(byte_below(rng, 256));
    out.extend_from_slice(&buf[at..]);
    out
}

fn duplicated(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    if buf.is_empty() || rng.next_below(2) == 0 {
        let mut out = Vec::with_capacity(buf.len() * 2 + 1);
        out.extend_from_slice(buf);
        out.extend_from_slice(buf);
        if out.is_empty() {
            out.push(0);
        }
        return out;
    }
    let start = as_usize(rng.next_below(as_u64(buf.len())));
    let span = as_usize(rng.next_below(as_u64(buf.len() - start)));
    let mut out = Vec::with_capacity(buf.len() + span.max(1));
    out.extend_from_slice(buf);
    if span == 0 {
        out.extend_from_slice(buf);
    } else {
        out.extend_from_slice(&buf[start..start + span]);
    }
    out
}

fn length_changed(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut out = buf.to_vec();
    if out.is_empty() {
        out.extend_from_slice(&[0x80, 0x00]);
        return out;
    }
    let at = as_usize(rng.next_below(as_u64(out.len())));
    match rng.next_below(3) {
        0 => {
            out[at] = 0x80;
            out.insert(at + 1, 0x00);
        }
        1 => out[at] = 0x7F,
        _ => {
            out[at] = 0x80;
            out.insert(at + 1, 0x01);
        }
    }
    out
}

fn noncanonical(buf: &[u8], rng: &mut SplitMix64) -> Vec<u8> {
    let mut out = buf.to_vec();
    if out.is_empty() {
        return vec![0x03, 0x80, 0x00];
    }
    let at = as_usize(rng.next_below(as_u64(out.len())));
    let low = out[at] & 0x7F;
    out[at] = low | 0x80;
    out.insert(at + 1, 0x00);
    out
}

fn push_raw(out: &mut Vec<u8>, bytes: &[u8]) {
    varint::encode_u64(as_u64(bytes.len()), out);
    out.extend_from_slice(bytes);
}

fn push_text(out: &mut Vec<u8>, text: &str) {
    push_raw(out, text.as_bytes());
}

fn write_full(table: &str, id: &str, fields: &[(&str, [u8; NONCE_LEN], &[u8])]) -> Vec<u8> {
    let mut out = vec![0x01];
    push_text(&mut out, table);
    push_text(&mut out, id);
    varint::encode_u64(as_u64(fields.len()), &mut out);
    for &(name, ref nonce, value) in fields {
        push_text(&mut out, name);
        out.extend_from_slice(nonce);
        varint::encode_u64(as_u64(value.len()), &mut out);
    }
    for &(_, _, value) in fields {
        out.extend_from_slice(value);
    }
    out
}

fn write_masked(table: &str, id: &str, fields: &[(&str, &[u8; 32])]) -> Vec<u8> {
    let mut out = vec![0x81];
    push_text(&mut out, table);
    push_text(&mut out, id);
    varint::encode_u64(as_u64(fields.len()), &mut out);
    for &(name, commit) in fields {
        push_text(&mut out, name);
        out.extend_from_slice(commit);
    }
    out
}

fn count_bomb(tag: u8, count: u64) -> Vec<u8> {
    let mut out = vec![tag];
    push_text(&mut out, "t");
    push_text(&mut out, "i");
    varint::encode_u64(count, &mut out);
    out
}

fn one_string_record(text: &str) -> Record {
    Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![Field {
            name: "s".into(),
            nonce: [7; NONCE_LEN],
            value: Value::Str(text.to_owned()),
        }],
    }
}

fn stored_string(n: usize) -> Vec<u8> {
    let mut ce = vec![0x05];
    push_raw(&mut ce, &vec![b'a'; n]);
    write_full("t", "i", &[("s", [7; NONCE_LEN], &ce)])
}

fn nested_lists(depth: usize) -> Vec<u8> {
    let mut v = vec![0x00];
    for _ in 0..depth {
        let mut wrap = vec![0x07, 0x01];
        wrap.append(&mut v);
        v = wrap;
    }
    v
}

fn nested_maps(depth: usize) -> Vec<u8> {
    let mut v = vec![0x00];
    for _ in 0..depth {
        let mut wrap = vec![0x08, 0x01, 0x01, b'a'];
        wrap.append(&mut v);
        v = wrap;
    }
    v
}

fn name_at(i: usize) -> String {
    let mut n = i;
    let mut bytes = [0u8; 3];
    for slot in &mut bytes {
        *slot = u8::try_from(n % 127).expect("digit") + 1;
        n /= 127;
    }
    String::from_utf8(bytes.to_vec()).expect("ascii name")
}

fn wide_full(n: usize) -> Vec<u8> {
    let names: Vec<String> = (0..n).map(name_at).collect();
    let nonce = [0u8; NONCE_LEN];
    let mut out = vec![0x01];
    push_text(&mut out, "t");
    push_text(&mut out, "i");
    varint::encode_u64(as_u64(n), &mut out);
    for name in &names {
        push_text(&mut out, name);
        out.extend_from_slice(&nonce);
        varint::encode_u64(1, &mut out);
    }
    out.extend(std::iter::repeat_n(0x00, n));
    out
}

fn masked_cap_boundary() -> usize {
    let mut lo = 1usize;
    let mut hi = 40_000usize;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match Record::decode(&wide_full(mid)) {
            Ok(_) => lo = mid + 1,
            Err(err) => {
                assert_eq!(
                    limit_pair(&err),
                    ("masked record length", as_u64(MAX_MASKED_LEN)),
                    "wide record {mid}"
                );
                hi = mid;
            }
        }
    }
    lo
}

fn corrupt_ce(buf: &[u8], round: u64, rng: &mut SplitMix64, deep_list: &[u8], deep_map: &[u8]) -> Vec<u8> {
    let out = match round % 7 {
        0 => truncated(buf, rng),
        1 => flipped(buf, rng),
        2 => length_changed(buf, rng),
        3 => inserted(buf, rng),
        4 => duplicated(buf, rng),
        5 => {
            if round.is_multiple_of(2) {
                deep_list.to_vec()
            } else {
                deep_map.to_vec()
            }
        }
        _ => noncanonical(buf, rng),
    };
    bounded(out)
}

#[test]
fn ce_hand_values_round_trip_byte_for_byte() {
    let cases = [
        (Value::Null, vec![0x00]),
        (Value::Bool(false), vec![0x01]),
        (Value::Bool(true), vec![0x02]),
        (Value::Int(0), vec![0x03, 0x00]),
        (Value::Int(-1), vec![0x03, 0x01]),
        (Value::Int(i64::MIN), {
            let mut bytes = vec![0x03];
            bytes.extend(std::iter::repeat_n(0xFF, 9));
            bytes.push(0x01);
            bytes
        }),
        (Value::Str("你".into()), vec![0x05, 0x03, 0xE4, 0xBD, 0xA0]),
        (
            Value::Map(vec![("b".into(), Value::Int(1)), ("a".into(), Value::Int(2))]),
            vec![0x08, 0x02, 0x01, b'b', 0x03, 0x02, 0x01, b'a', 0x03, 0x04],
        ),
    ];
    for (value, bytes) in cases {
        assert_eq!(ce::encode(&value).expect("encode"), bytes);
        assert_eq!(ce::decode(&bytes).expect("decode"), value);
        assert_eq!(ce::encode(&ce::decode(&bytes).expect("decode")).expect("re"), bytes);
    }
}

#[test]
fn ce_directed_corruption_is_classified() {
    assert_eq!(ce::decode(&[]), Err(CeError::Truncated));
    assert_eq!(ce::decode(&[0x03]), Err(CeError::Truncated));
    let hello = ce::encode(&Value::Str("hello".into())).expect("hello");
    assert_eq!(ce::decode(&hello[..hello.len() - 1]), Err(CeError::Truncated));

    assert_eq!(ce::decode(&[0x10]), Err(CeError::UnknownType(0x10)));
    let mut bit = vec![0x00];
    bit[0] ^= 0x10;
    assert_eq!(ce::decode(&bit), Err(CeError::UnknownType(0x10)));

    assert_eq!(ce::decode(&[0x05, 0x03, b'a', b'b']), Err(CeError::Truncated));
    assert_eq!(ce::decode(&[0x05, 0x01, b'a', b'b']), Err(CeError::TrailingBytes));
    assert_eq!(ce::decode(&[0x03, 0x80, 0x00]), Err(CeError::NonCanonicalVarint));
    assert_eq!(ce::decode(&[0x07, 0x80, 0x00]), Err(CeError::NonCanonicalVarint));

    let mut too_long = vec![0x03];
    too_long.extend(std::iter::repeat_n(0x80, 10));
    assert_eq!(ce::decode(&too_long), Err(CeError::VarintTooLong));
    let mut overflow = vec![0x03];
    overflow.extend(std::iter::repeat_n(0x80, 9));
    overflow.push(0x02);
    assert_eq!(ce::decode(&overflow), Err(CeError::VarintOverflow));

    assert_eq!(ce::decode(&[0x00, 0x00]), Err(CeError::TrailingBytes));
    let mut inserted_null = ce::encode(&Value::Null).expect("null");
    inserted_null.insert(0, 0x01);
    expect_ce(&inserted_null);
    let mut doubled = ce::encode(&Value::Bool(true)).expect("true");
    doubled.extend_from_slice(&[0x02]);
    assert_eq!(ce::decode(&doubled), Err(CeError::TrailingBytes));

    assert_eq!(ce::decode(&[0x05, 0x01, 0xFF]), Err(CeError::InvalidUtf8));
    assert_eq!(ce::decode(&[0x04, 0x02, b'0', b'1']), Err(CeError::InvalidNum));
    assert_eq!(ce::decode(&[0x04, 0x00]), Err(CeError::InvalidNum));
    assert_eq!(
        ce::decode(&[0x08, 0x02, 0x01, b'a', 0x00, 0x01, b'a', 0x02]),
        Err(CeError::DuplicateKey)
    );

    let mut legal = ce::encode(&Value::Bytes(vec![1, 2, 3, 4])).expect("bytes");
    legal[2] ^= 0x01;
    expect_ce(&legal);
}

#[test]
fn ce_nesting_past_64_is_depth_limit() {
    assert_eq!(MAX_DEPTH, 64);
    let deep = nested_lists(MAX_DEPTH);
    let value = ce::decode(&deep).expect("64 lists");
    assert_eq!(ce::encode(&value).expect("re"), deep);
    let deep_map = nested_maps(MAX_DEPTH);
    let value = ce::decode(&deep_map).expect("64 maps");
    assert_eq!(ce::encode(&value).expect("re"), deep_map);

    assert_eq!(ce::decode(&nested_lists(MAX_DEPTH + 1)), Err(CeError::DepthLimit));
    assert_eq!(ce::decode(&nested_maps(MAX_DEPTH + 1)), Err(CeError::DepthLimit));

    let mut built = Value::Null;
    for _ in 0..MAX_DEPTH {
        built = Value::List(vec![built]);
    }
    let encoded = ce::encode(&built).expect("encode 64");
    assert_eq!(ce::decode(&encoded).expect("decode 64"), built);
    assert_eq!(ce::encode(&Value::List(vec![built])), Err(CeError::DepthLimit));
}

#[test]
fn ce_random_corruption_returns() {
    let mut rng = SplitMix64::new(SEED_CE);
    let deep_list = nested_lists(MAX_DEPTH + 1);
    let deep_map = nested_maps(MAX_DEPTH + 1);
    let mut variants = 0u64;
    for round in 0..CE_LOOP {
        let value = draw_ce(&mut rng, 0);
        let legal = ce::encode(&value).expect("encode");
        assert_eq!(ce::decode(&legal).expect("decode"), value);
        assert_eq!(ce::encode(&ce::decode(&legal).expect("decode")).expect("re"), legal);
        variants += 1;
        let corrupted = corrupt_ce(&legal, round, &mut rng, &deep_list, &deep_map);
        if round % 7 == 5 {
            assert_eq!(ce::decode(black_box(&corrupted)), Err(CeError::DepthLimit));
        } else {
            expect_ce(&corrupted);
        }
        variants += 1;
    }
    assert!(variants >= CE_LOOP * 2, "{variants}");
}

#[test]
fn configured_limits_cannot_rise_and_lowered_ceilings_bind() {
    assert!(Limits::default().validate().is_ok());
    assert!(Limits {
        max_id_len: 0,
        max_record_len: 0,
        max_str_len: 0,
    }
    .validate()
    .is_ok());
    let raised = [
        Limits {
            max_id_len: MAX_ID_LEN + 1,
            ..Limits::default()
        },
        Limits {
            max_record_len: MAX_RECORD_LEN + 1,
            ..Limits::default()
        },
        Limits {
            max_str_len: MAX_STR_LEN + 1,
            ..Limits::default()
        },
    ];
    for limits in raised {
        assert_invalid(&limits.validate().expect_err("raised"), "record limit is above its maximum");
        assert_invalid(
            &Record::new("t", "i").encode_with(&limits).expect_err("encode raised"),
            "record limit is above its maximum",
        );
    }

    let rec = Record::new("t", "ab");
    let low_id = Limits {
        max_id_len: 1,
        ..Limits::default()
    };
    assert_eq!(limit_pair(&rec.encode_with(&low_id).expect_err("id")), ("record id length", 1));
    let at_id = Limits {
        max_id_len: 2,
        ..Limits::default()
    };
    let (bytes, _) = rec.encode_with(&at_id).expect("id at cap");
    assert_eq!(Record::decode(&bytes).expect("decode").encode().expect("re"), bytes);

    let long_id = "a".repeat(MAX_ID_LEN + 1);
    assert_eq!(
        limit_pair(&Record::decode(&write_full("t", &long_id, &[])).expect_err("stored id")),
        ("record id length", as_u64(MAX_ID_LEN))
    );
    let at = "a".repeat(MAX_ID_LEN);
    let at_bytes = write_full("t", &at, &[]);
    assert_eq!(Record::decode(&at_bytes).expect("id cap").encode().expect("re"), at_bytes);
}

#[test]
fn record_string_past_the_configured_limit_is_limit() {
    let over = one_string_record("abcd");
    let low = Limits {
        max_str_len: 3,
        ..Limits::default()
    };
    assert_eq!(limit_pair(&over.encode_with(&low).expect_err("str")), ("string length", 3));
    let nested = Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![Field {
            name: "s".into(),
            nonce: [7; NONCE_LEN],
            value: Value::List(vec![Value::Str("abcd".into())]),
        }],
    };
    assert_eq!(limit_pair(&nested.encode_with(&low).expect_err("nested")), ("string length", 3));
    let edge = Limits {
        max_str_len: 4,
        ..Limits::default()
    };
    let (bytes, _) = over.encode_with(&edge).expect("at cap");
    assert_eq!(Record::decode(&bytes).expect("decode").encode().expect("re"), bytes);

    let empty_ok = one_string_record("");
    let zero = Limits {
        max_str_len: 0,
        ..Limits::default()
    };
    assert!(empty_ok.encode_with(&zero).is_ok(), "empty string is within a zero ceiling");
    assert_eq!(
        limit_pair(&one_string_record("a").encode_with(&zero).expect_err("one")),
        ("string length", 0)
    );

    assert_eq!(
        limit_pair(&Record::decode(&stored_string(MAX_STR_LEN + 1)).expect_err("past max")),
        ("string length", as_u64(MAX_STR_LEN))
    );
    let at = stored_string(MAX_STR_LEN);
    assert_eq!(Record::decode(&at).expect("max str").encode().expect("re"), at);
}

#[test]
fn record_past_the_configured_length_is_limit() {
    let rec = Record::new("t", "i");
    let bytes = rec.encode().expect("tiny");
    assert_eq!(bytes.len(), 6);
    let low = Limits {
        max_record_len: bytes.len() - 1,
        ..Limits::default()
    };
    assert_eq!(
        limit_pair(&rec.encode_with(&low).expect_err("len")),
        ("record length", as_u64(bytes.len() - 1))
    );
    let edge = Limits {
        max_record_len: bytes.len(),
        ..Limits::default()
    };
    assert_eq!(rec.encode_with(&edge).expect("at").0, bytes);

    let huge = vec![0x01; MAX_RECORD_LEN + 1];
    assert_eq!(
        limit_pair(&Record::decode(&huge).expect_err("past max")),
        ("record length", as_u64(MAX_RECORD_LEN))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn record_directed_corruption_is_classified() {
    let tiny = Record::new("t", "i");
    let legal = tiny.encode().expect("encode");
    assert_eq!(write_full("t", "i", &[]), legal);
    assert_eq!(corrupt_what(&Record::decode(&[]).expect_err("empty")), "record is truncated");
    assert_eq!(
        corrupt_what(&Record::decode(&legal[..legal.len() - 1]).expect_err("cut")),
        "bad length varint"
    );

    let mut tag = legal.clone();
    tag[0] = 0x02;
    assert_eq!(corrupt_what(&Record::decode(&tag).expect_err("tag")), "not a full record object");
    let mut trail = legal.clone();
    trail.push(0x00);
    assert_eq!(corrupt_what(&Record::decode(&trail).expect_err("trail")), "record has trailing bytes");
    expect_full(&flipped(&legal, &mut SplitMix64::new(1)));
    expect_full(&inserted(&legal, &mut SplitMix64::new(2)));

    let mut bad_len = vec![0x01, 0x80, 0x00];
    push_text(&mut bad_len, "i");
    varint::encode_u64(0, &mut bad_len);
    assert_eq!(corrupt_what(&Record::decode(&bad_len).expect_err("varint")), "bad length varint");
    assert_eq!(
        corrupt_what(&Record::decode(&count_bomb(0x01, 1000)).expect_err("count")),
        "record field count is too large"
    );

    assert_invalid(
        &Record::new("", "i").encode().expect_err("empty table"),
        "table name must be 1 to 128 bytes without NUL",
    );
    assert_eq!(
        corrupt_what(&Record::decode(&write_full("", "i", &[])).expect_err("empty table")),
        "table name must be 1 to 128 bytes without NUL"
    );
    assert_eq!(
        corrupt_what(&Record::decode(&write_full(&"a".repeat(MAX_TABLE_LEN + 1), "i", &[])).expect_err("table")),
        "table name must be 1 to 128 bytes without NUL"
    );
    let table_ok = write_full(&"a".repeat(MAX_TABLE_LEN), "i", &[]);
    assert_eq!(Record::decode(&table_ok).expect("table cap").encode().expect("re"), table_ok);

    let mut utf8 = vec![0x01];
    push_raw(&mut utf8, &[0xFF]);
    push_text(&mut utf8, "i");
    varint::encode_u64(0, &mut utf8);
    assert_eq!(corrupt_what(&Record::decode(&utf8).expect_err("utf8")), "record text is not utf-8");

    let dup = Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![
            Field {
                name: "f".into(),
                nonce: [1; NONCE_LEN],
                value: Value::Null,
            },
            Field {
                name: "f".into(),
                nonce: [2; NONCE_LEN],
                value: Value::Null,
            },
        ],
    };
    assert_invalid(&dup.encode().expect_err("dup"), "field name appears twice");
    let null = [0x00];
    let dup_bytes = write_full("t", "i", &[("f", [1; NONCE_LEN], &null), ("f", [2; NONCE_LEN], &null)]);
    assert_eq!(corrupt_what(&Record::decode(&dup_bytes).expect_err("dup")), "field name appears twice");

    let reserved = write_full("t", "i", &[("_k", [1; NONCE_LEN], &null)]);
    assert_eq!(corrupt_what(&Record::decode(&reserved).expect_err("reserved")), "field name is reserved");
    let long_name = "n".repeat(MAX_NAME_LEN + 1);
    let long_bytes = write_full("t", "i", &[(&long_name, [1; NONCE_LEN], &null)]);
    assert_eq!(
        corrupt_what(&Record::decode(&long_bytes).expect_err("name")),
        "field name must be 1 to 255 bytes without NUL"
    );
    let name_ok = "n".repeat(MAX_NAME_LEN);
    let name_bytes = write_full("t", "i", &[(&name_ok, [1; NONCE_LEN], &null)]);
    assert_eq!(Record::decode(&name_bytes).expect("name cap").encode().expect("re"), name_bytes);

    let bare = Value::List(vec![Value::Map(vec![("n".into(), Value::Int(1))])]);
    let ce_bytes = ce::encode(&bare).expect("ce");
    let rec = Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![Field {
            name: "f".into(),
            nonce: [1; NONCE_LEN],
            value: bare,
        }],
    };
    assert_invalid(&rec.encode().expect_err("element"), "map in a list has no element key");
    let stored = write_full("t", "i", &[("f", [1; NONCE_LEN], &ce_bytes)]);
    assert_eq!(
        corrupt_what(&Record::decode(&stored).expect_err("element")),
        "map in a list has no element key"
    );

    let dup_key = [0x08, 0x02, 0x01, b'a', 0x00, 0x01, b'a', 0x00];
    let wrapped = write_full("t", "i", &[("f", [1; NONCE_LEN], &dup_key)]);
    assert_eq!(corrupt_what(&Record::decode(&wrapped).expect_err("map")), "map key repeats");
    let bad_int = [0x03, 0x80, 0x00];
    let wrapped = write_full("t", "i", &[("f", [1; NONCE_LEN], &bad_int)]);
    assert_eq!(corrupt_what(&Record::decode(&wrapped).expect_err("int")), "bad integer");

    let mut deep = nested_lists(MAX_DEPTH + 1);
    let stored = write_full("t", "i", &[("f", [1; NONCE_LEN], &deep)]);
    assert_eq!(corrupt_what(&Record::decode(&stored).expect_err("deep")), "value is nested too deep");
    deep = nested_lists(MAX_DEPTH);
    let stored = write_full("t", "i", &[("f", [1; NONCE_LEN], &deep)]);
    assert_eq!(Record::decode(&stored).expect("64").encode().expect("re"), stored);

    let ordered = Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![
            Field {
                name: "b".into(),
                nonce: [1; NONCE_LEN],
                value: Value::Int(1),
            },
            Field {
                name: "a".into(),
                nonce: [2; NONCE_LEN],
                value: Value::Int(2),
            },
        ],
    };
    let bytes = ordered.encode().expect("order");
    let back = Record::decode(&bytes).expect("order");
    assert_eq!(back.fields[0].name, "b");
    assert_eq!(back.fields[1].name, "a");
    assert_eq!(back.encode().expect("re"), bytes);

    let n = masked_cap_boundary();
    assert!(n > 1000, "{n}");
    let under = wide_full(n - 1);
    assert_eq!(Record::decode(&under).expect("under mask cap").encode().expect("re"), under);
    assert_eq!(
        limit_pair(&Record::decode(&wide_full(n)).expect_err("over mask cap")),
        ("masked record length", as_u64(MAX_MASKED_LEN))
    );
}

#[test]
fn record_random_corruption_returns() {
    let mut rng = SplitMix64::new(SEED_FULL);
    let mut variants = 0u64;
    for round in 0..FULL_LOOP {
        let rec = draw_record(&mut rng, round);
        let (bytes, hash) = rec.encode_with(&Limits::default()).expect("legal");
        assert_eq!(Record::decode(&bytes).expect("decode").encode().expect("re"), bytes);
        assert_eq!(record::hash_full(&bytes).expect("hash"), hash);
        variants += 1;
        if round % 7 == 5 {
            let cap = as_usize(rng.next_below(as_u64(rec.id.len())));
            let limits = Limits {
                max_id_len: cap,
                ..Limits::default()
            };
            assert_eq!(
                limit_pair(&rec.encode_with(&limits).expect_err("id cap")),
                ("record id length", as_u64(cap))
            );
            let bomb = count_bomb(0x01, 64 + rng.next_below(64));
            assert_eq!(corrupt_what(&Record::decode(&bomb).expect_err("bomb")), "record field count is too large");
        } else {
            let corrupted = bounded(match round % 7 {
                0 => truncated(&bytes, &mut rng),
                1 => flipped(&bytes, &mut rng),
                2 => length_changed(&bytes, &mut rng),
                3 => inserted(&bytes, &mut rng),
                4 => duplicated(&bytes, &mut rng),
                _ => noncanonical(&bytes, &mut rng),
            });
            expect_full(&corrupted);
        }
        variants += 1;
    }
    assert!(variants >= FULL_LOOP * 2, "{variants}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn masked_corruption_is_classified_and_random_inputs_return() {
    let rec = Record {
        table: "t".into(),
        id: "i".into(),
        fields: vec![Field {
            name: "b".into(),
            nonce: [4; NONCE_LEN],
            value: Value::Str("v".into()),
        }],
    };
    let full = rec.encode().expect("full");
    let masked = record::mask_bytes(&full).expect("mask");
    assert_eq!(Masked::decode(&masked).expect("decode").encode().expect("re"), masked);
    assert_eq!(record::hash_masked(&masked).expect("hash"), record::hash_full(&full).expect("full hash"));
    assert_eq!(write_masked("t", "i", &[]), Record::new("t", "i").mask().expect("mask").encode().expect("enc"));

    assert_eq!(corrupt_what(&Masked::decode(&[]).expect_err("empty")), "record is truncated");
    assert_eq!(
        corrupt_what(&Masked::decode(&masked[..masked.len() - 1]).expect_err("cut")),
        "masked field count is too large"
    );
    let mut tag = masked.clone();
    tag[0] = 0x01;
    assert_eq!(corrupt_what(&Masked::decode(&tag).expect_err("tag")), "not a masked record object");
    let mut trail = masked.clone();
    trail.push(0x00);
    assert_eq!(
        corrupt_what(&Masked::decode(&trail).expect_err("trail")),
        "masked record has trailing bytes"
    );
    let zero = [0u8; 32];
    let dup = write_masked("t", "i", &[("f", &zero), ("f", &zero)]);
    assert_eq!(corrupt_what(&Masked::decode(&dup).expect_err("dup")), "field name appears twice");
    assert_eq!(
        corrupt_what(&Masked::decode(&count_bomb(0x81, 1000)).expect_err("count")),
        "masked field count is too large"
    );
    let mut bad_len = vec![0x81, 0x80, 0x00];
    push_text(&mut bad_len, "i");
    varint::encode_u64(0, &mut bad_len);
    assert_eq!(corrupt_what(&Masked::decode(&bad_len).expect_err("varint")), "bad length varint");
    let long_id = "a".repeat(MAX_ID_LEN + 1);
    assert_eq!(
        limit_pair(&Masked::decode(&write_masked("t", &long_id, &[])).expect_err("id")),
        ("record id length", as_u64(MAX_ID_LEN))
    );
    let huge = vec![0x81; MAX_MASKED_LEN + 1];
    assert_eq!(
        limit_pair(&Masked::decode(&huge).expect_err("cap")),
        ("masked record length", as_u64(MAX_MASKED_LEN))
    );

    let mut rng = SplitMix64::new(SEED_MASK);
    let mut variants = 1u64;
    for round in 0..MASK_LOOP {
        let rec = draw_record(&mut rng, round);
        let full = rec.encode().expect("legal");
        let masked = record::mask_bytes(&full).expect("mask");
        assert_eq!(Masked::decode(&masked).expect("decode").encode().expect("re"), masked);
        assert_eq!(record::hash_masked(&masked).expect("hash"), rec.hash().expect("record hash"));
        variants += 1;
        if round % 7 == 5 {
            let bomb = count_bomb(0x81, 64 + rng.next_below(64));
            assert_eq!(
                corrupt_what(&Masked::decode(&bomb).expect_err("bomb")),
                "masked field count is too large"
            );
        } else {
            let corrupted = bounded(match round % 7 {
                0 => truncated(&masked, &mut rng),
                1 => flipped(&masked, &mut rng),
                2 => length_changed(&masked, &mut rng),
                3 => inserted(&masked, &mut rng),
                4 => duplicated(&masked, &mut rng),
                _ => noncanonical(&masked, &mut rng),
            });
            expect_masked(&corrupted);
        }
        variants += 1;
    }
    assert!(variants >= MASK_LOOP * 2, "{variants}");
}
