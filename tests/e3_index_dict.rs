// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Segment dictionary: prefix, overflow, storage keys, and bad bytes.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use cretula::index::{
    decode_key, decode_posting, encode_key, encode_posting, order_i64, prefix_end, unorder_i64,
    Bitmap, Dict, FacetValue, TypeTag, DICT_INLINE_MAX, MAX_DICT_KEY, MAX_SEGMENT_ROWS,
};
use cretula::rand::SplitMix64;
use cretula::Error;

fn assert_corrupt(err: Error, what: &str) {
    match err {
        Error::Corrupt { what: got, .. } => assert_eq!(got, what),
        other => panic!("expected corrupt {what}, got {other}"),
    }
}

fn assert_limit(err: Error, what: &str) {
    match err {
        Error::Limit { what: got, max } => {
            assert_eq!(got, what);
            assert!(max > 0);
        }
        other => panic!("expected limit {what}, got {other}"),
    }
}

#[test]
fn tags_and_integer_order() {
    assert_eq!(TypeTag::Str.as_u8(), 1);
    assert_eq!(TypeTag::Ref.as_u8(), 2);
    assert_eq!(TypeTag::Int.as_u8(), 3);
    assert_eq!(TypeTag::Bool.as_u8(), 4);
    assert_eq!(TypeTag::Date.as_u8(), 5);
    assert_eq!(TypeTag::from_u8(6), None);
    let samples = [i64::MIN, -1, 0, 1, i64::MAX];
    for window in samples.windows(2) {
        assert!(order_i64(window[0]) < order_i64(window[1]));
    }
    for n in samples {
        assert_eq!(unorder_i64(&order_i64(n)), Some(n));
    }
    let (tag, bytes) = FacetValue::Bool(true).canonical();
    assert_eq!((tag, bytes.as_slice()), (TypeTag::Bool, &[1][..]));
    let (tag, bytes) = FacetValue::Bool(false).canonical();
    assert_eq!((tag, bytes.as_slice()), (TypeTag::Bool, &[0][..]));
}

#[test]
fn utf8_prefix() {
    let mut dict = Dict::new();
    dict.add("region", &FacetValue::Str("écho".into()), &[1]).unwrap();
    dict.add("region", &FacetValue::Str("é".into()), &[2]).unwrap();
    dict.add("region", &FacetValue::Str("echo".into()), &[3]).unwrap();
    dict.add("region", &FacetValue::Str("éd".into()), &[4]).unwrap();
    dict.add("other", &FacetValue::Str("écho".into()), &[9]).unwrap();
    dict.add("region", &FacetValue::Int(7), &[8]).unwrap();

    let hit = dict.prefix("region", "é").unwrap();
    let texts: Vec<String> = hit
        .by_value
        .iter()
        .map(|(b, _)| String::from_utf8(b.clone()).unwrap())
        .collect();
    assert_eq!(texts, vec!["é".to_owned(), "écho".to_owned(), "éd".to_owned()]);
    assert_eq!(hit.union.cardinality(), 3);
    assert!(!hit.overflow_scan);
    assert!(dict.prefix("region", "echo").unwrap().by_value.len() == 1);
    let all = dict.prefix("region", "").unwrap();
    assert_eq!(all.by_value.len(), 4);
    assert_eq!(prefix_end(b""), None);
    assert_eq!(prefix_end(&[0xff, 0xff]), None);
    assert_eq!(prefix_end(&[0x00]), Some(vec![0x01]));
    assert_eq!(prefix_end("é".as_bytes()), Some(vec![0xc3, 0xaa]));
    assert!(dict.get("region", &FacetValue::Int(7)).unwrap().unwrap().contains(8));
    assert!(dict.prefix("", "é").is_err());
    assert!(dict.add("bad\0name", &FacetValue::Str("a".into()), &[0]).is_err());
}

#[test]
fn prefix_keeps_ascii_and_non_ascii_case() {
    let mut dict = Dict::new();
    dict.add("region", &FacetValue::Str("GB".into()), &[1]).unwrap();
    dict.add("region", &FacetValue::Str("Gb".into()), &[2]).unwrap();
    dict.add("region", &FacetValue::Str("gb".into()), &[3]).unwrap();
    dict.add("region", &FacetValue::Str("Écho".into()), &[4]).unwrap();
    dict.add("region", &FacetValue::Str("écho".into()), &[5]).unwrap();

    let upper = names(&dict.prefix("region", "G").unwrap());
    assert_eq!(upper, vec!["GB".to_owned(), "Gb".to_owned()]);
    let lower = names(&dict.prefix("region", "g").unwrap());
    assert_eq!(lower, vec!["gb".to_owned()]);
    let exact = names(&dict.prefix("region", "GB").unwrap());
    assert_eq!(exact, vec!["GB".to_owned()]);

    let accent_upper = names(&dict.prefix("region", "É").unwrap());
    assert_eq!(accent_upper, vec!["Écho".to_owned()]);
    let accent_lower = names(&dict.prefix("region", "é").unwrap());
    assert_eq!(accent_lower, vec!["écho".to_owned()]);
}

fn names(hit: &cretula::index::PrefixHit) -> Vec<String> {
    hit.by_value
        .iter()
        .map(|(bytes, _)| String::from_utf8(bytes.clone()).unwrap())
        .collect()
}

#[test]
fn inline_512_and_overflow_513() {
    let short = "a".repeat(DICT_INLINE_MAX);
    let long = "b".repeat(DICT_INLINE_MAX + 1);
    let mut dict = Dict::new();
    dict.add("name", &FacetValue::Str(short.clone()), &[1, 1, 4]).unwrap();
    dict.add("name", &FacetValue::Str(long.clone()), &[2]).unwrap();
    assert!(dict.str_overflow("name"));
    assert!(!dict.str_overflow("missing"));
    let got = dict.get("name", &FacetValue::Str(long.clone())).unwrap().unwrap();
    assert!(got.contains(2));
    assert_eq!(got.cardinality(), 1);
    let short_bm = dict.get("name", &FacetValue::Str(short.clone())).unwrap().unwrap();
    assert_eq!(short_bm.cardinality(), 2);

    let pairs = dict.storage_pairs("people", 7).unwrap();
    assert_eq!(pairs.len(), 2);
    for (key, posting) in &pairs {
        let decoded_key = decode_key(key).unwrap();
        assert_eq!(decoded_key.table, "people");
        assert_eq!(decoded_key.segment, 7);
        assert_eq!(decoded_key.facet, "name");
        assert_eq!(decoded_key.tag, TypeTag::Str);
        let post = decode_posting(posting).unwrap();
        cretula::index::consistent(&decoded_key.tail, &post).unwrap();
        if decoded_key.tail.first() == Some(&0x00) {
            assert!(post.value.is_none());
            assert_eq!(&decoded_key.tail[1..], short.as_bytes());
        } else {
            assert_eq!(decoded_key.tail.len(), 33);
            assert_eq!(decoded_key.tail[0], 0xff);
            assert_eq!(post.value.as_deref(), Some(long.as_bytes()));
        }
    }
    let prefixed = dict.prefix("name", "a").unwrap();
    assert!(prefixed.overflow_scan);
    assert_eq!(prefixed.by_value.len(), 1);
    let wide = dict.prefix("name", "").unwrap();
    assert_eq!(wide.by_value.len(), 2);
    assert!(wide.overflow_scan);
}

#[test]
fn hash_shaped_inline_does_not_share_a_key() {
    let long = vec![0x11u8; DICT_INLINE_MAX + 1];
    let hashed = encode_key("t", 1, "f", TypeTag::Str, &long).unwrap();
    let hashed_tail = decode_key(&hashed).unwrap().tail;
    assert_eq!(hashed_tail.len(), 33);
    assert_eq!(hashed_tail[0], 0xff);
    let inline = encode_key("t", 1, "f", TypeTag::Str, &hashed_tail).unwrap();
    assert_ne!(inline, hashed);
    let inline_tail = decode_key(&inline).unwrap().tail;
    assert_eq!(inline_tail[0], 0x00);
    assert_eq!(&inline_tail[1..], hashed_tail.as_slice());
    let other = vec![0x22u8; DICT_INLINE_MAX + 1];
    assert_ne!(encode_key("t", 1, "f", TypeTag::Str, &other).unwrap(), hashed);
}

#[test]
fn two_segments_do_not_share_a_key() {
    let value = FacetValue::Str("gb".into());
    let mut left = Dict::new();
    let mut right = Dict::new();
    left.add("region", &value, &[0]).unwrap();
    right.add("region", &value, &[0]).unwrap();
    let a = left.storage_pairs("t", 1).unwrap();
    let b = right.storage_pairs("t", 2).unwrap();
    assert_ne!(a[0].0, b[0].0);
    assert_eq!(decode_key(&a[0].0).unwrap().segment, 1);
    assert_eq!(decode_key(&b[0].0).unwrap().segment, 2);
}

#[test]
fn row_limit() {
    let mut dict = Dict::new();
    assert_eq!(MAX_SEGMENT_ROWS, 1 << 24);
    dict.add("n", &FacetValue::Int(1), &[(1 << 24) - 1]).unwrap();
    assert_limit(
        dict.add("n", &FacetValue::Int(1), &[1 << 24]).unwrap_err(),
        "segment rows",
    );
    let table = "t".repeat(400);
    let facet = "f".repeat(700);
    let mut wide = Dict::new();
    wide.add(&facet, &FacetValue::Bool(false), &[0]).unwrap();
    assert!(wide.len() == 1);
    assert_limit(wide.storage_pairs(&table, 0).unwrap_err(), "dict key");
    let key = encode_key("t", 0, "f", TypeTag::Bool, &[0]).unwrap();
    assert!(key.len() <= MAX_DICT_KEY);
    let huge = vec![1u8; DICT_INLINE_MAX];
    let inline = encode_key(&table, 0, &facet, TypeTag::Str, &huge);
    assert_limit(inline.unwrap_err(), "dict key");
}

#[test]
fn posting_cardinality_and_truncated() {
    let bm = Bitmap::from_values([1, 2, 9]);
    let bytes = encode_posting(&bm, b"ab");
    let post = decode_posting(&bytes).unwrap();
    assert_eq!(post.bitmap, bm);
    assert!(post.value.is_none());
    let mut bad = bytes.clone();
    bad[4] = bad[4].wrapping_add(1);
    assert_corrupt(decode_posting(&bad).unwrap_err(), "dict cardinality");
    assert!(decode_posting(&bytes[..8]).is_err());
    assert_corrupt(decode_key(b"noseparator").unwrap_err(), "dict key");
    assert_corrupt(decode_posting(b"XXXX").unwrap_err(), "dict value");
}

#[test]
fn prop_matches_value_map() {
    let mut rng = SplitMix64::new(0xE3_0002);
    let mut dict = Dict::new();
    let mut oracle: BTreeMap<(String, Vec<u8>), BTreeSet<u32>> = BTreeMap::new();
    for _ in 0..40 {
        let facet = format!("f{}", rng.next_below(3));
        let text = format!("v{}", rng.next_below(12));
        let row = rng.next_below(50) as u32;
        dict.add(&facet, &FacetValue::Str(text.clone()), &[row]).unwrap();
        oracle.entry((facet, text.into_bytes())).or_default().insert(row);
    }
    for ((facet, text), rows) in &oracle {
        let value = FacetValue::Str(String::from_utf8(text.clone()).unwrap());
        let got = dict.get(facet, &value).unwrap().unwrap();
        assert_eq!(got.cardinality(), rows.len() as u64);
        for row in rows {
            assert!(got.contains(*row));
        }
    }
    for facet in ["f0", "f1", "f2"] {
        let hit = dict.prefix(facet, "v").unwrap();
        let mut expect = BTreeSet::new();
        for ((name, _), rows) in &oracle {
            if name == facet {
                expect.extend(rows.iter().copied());
            }
        }
        assert_eq!(hit.union.cardinality(), expect.len() as u64);
    }
}

#[test]
fn fuzz_decode_does_not_panic() {
    let mut rng = SplitMix64::new(0xE3_0002);
    for _ in 0..100_000 {
        let len = rng.next_below(48) as usize;
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }
        let _ = decode_key(&buf);
        let _ = decode_posting(&buf);
    }
}

#[cfg(feature = "build")]
#[test]
fn canonical_matches_binder() {
    use cretula::query::Key;
    let pairs = [
        (FacetValue::Bool(false), Key::Bool(false)),
        (FacetValue::Bool(true), Key::Bool(true)),
        (FacetValue::Int(i64::MIN), Key::Int(i64::MIN)),
        (FacetValue::Int(-2), Key::Int(-2)),
        (FacetValue::Int(0), Key::Int(0)),
        (FacetValue::Int(i64::MAX), Key::Int(i64::MAX)),
        (FacetValue::Date(i64::MIN), Key::Date(i64::MIN)),
        (FacetValue::Date(-1), Key::Date(-1)),
        (FacetValue::Date(20_000), Key::Date(20_000)),
        (FacetValue::Str("é".into()), Key::Str("é".into())),
        (FacetValue::Ref("id-1".into()), Key::Ref("id-1".into())),
    ];
    for (facet, key) in pairs {
        let (tag, bytes) = facet.canonical();
        assert_eq!(tag.as_u8(), key.tag());
        assert_eq!(bytes, key.canonical());
    }
}
