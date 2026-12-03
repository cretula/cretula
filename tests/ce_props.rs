// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Canonical encoding: hand-written vectors, identical bytes for one value,
//! and decode that returns instead of panicking.

#![forbid(unsafe_code)]

use std::hint::black_box;

use cretula::ce::{self, Error, Value, MAX_DEPTH};
use cretula::rand::SplitMix64;

fn list_wrapping(levels: usize) -> Value {
    let mut value = Value::Null;
    for _ in 0..levels {
        value = Value::List(vec![value]);
    }
    value
}

#[test]
fn handwritten_bytes_for_every_type() {
    let cases = [
        (Value::Null, vec![0x00]),
        (Value::Bool(false), vec![0x01]),
        (Value::Bool(true), vec![0x02]),
        (Value::Int(0), vec![0x03, 0x00]),
        (Value::Int(-1), vec![0x03, 0x01]),
        (Value::Int(1), vec![0x03, 0x02]),
        (Value::Int(64), vec![0x03, 0x80, 0x01]),
        (Value::Int(-65), vec![0x03, 0x81, 0x01]),
        (Value::Num("1.0".to_owned()), vec![0x04, 0x03, b'1', b'.', b'0']),
        (Value::Num("-0".to_owned()), vec![0x04, 0x02, b'-', b'0']),
        (Value::Num("1e3".to_owned()), vec![0x04, 0x03, b'1', b'e', b'3']),
        (Value::Str(String::new()), vec![0x05, 0x00]),
        (Value::Str("a".to_owned()), vec![0x05, 0x01, b'a']),
        (Value::Str("你".to_owned()), vec![0x05, 0x03, 0xE4, 0xBD, 0xA0]),
        (Value::Bytes(vec![]), vec![0x06, 0x00]),
        (Value::Bytes(vec![0x00, 0xFF]), vec![0x06, 0x02, 0x00, 0xFF]),
        (Value::List(vec![]), vec![0x07, 0x00]),
        (Value::List(vec![Value::Null, Value::Bool(true)]), vec![0x07, 0x02, 0x00, 0x02]),
        (Value::Map(vec![]), vec![0x08, 0x00]),
        (
            Value::Map(vec![
                ("a".to_owned(), Value::Null),
                ("b".to_owned(), Value::Bool(true)),
            ]),
            vec![0x08, 0x02, 0x01, b'a', 0x00, 0x01, b'b', 0x02],
        ),
        (Value::Ref(String::new()), vec![0x09, 0x00]),
        (Value::Ref("id".to_owned()), vec![0x09, 0x02, b'i', b'd']),
    ];
    for (value, bytes) in cases {
        assert_eq!(ce::encode(&value).unwrap(), bytes, "{value:?}");
        assert_eq!(ce::decode(&bytes).unwrap(), value, "{bytes:?}");
    }

    let mut long_text = vec![0x05, 0x80, 0x01];
    long_text.extend(std::iter::repeat_n(b'a', 128));
    let long_value = Value::Str("a".repeat(128));
    assert_eq!(ce::encode(&long_value).unwrap(), long_text);
    assert_eq!(ce::decode(&long_text).unwrap(), long_value);

    let mut min_bytes = vec![0x03];
    min_bytes.extend(std::iter::repeat_n(0xFF, 9));
    min_bytes.push(0x01);
    assert_eq!(ce::encode(&Value::Int(i64::MIN)).unwrap(), min_bytes);
    assert_eq!(ce::decode(&min_bytes).unwrap(), Value::Int(i64::MIN));

    let max_bytes = vec![0x03, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    assert_eq!(ce::encode(&Value::Int(i64::MAX)).unwrap(), max_bytes);
    assert_eq!(ce::decode(&max_bytes).unwrap(), Value::Int(i64::MAX));
}

#[test]
fn map_order_is_kept() {
    let forward = Value::Map(vec![
        ("b".to_owned(), Value::Int(1)),
        ("a".to_owned(), Value::Int(2)),
        ("c".to_owned(), Value::Num("-0".to_owned())),
    ]);
    let reverse = Value::Map(vec![
        ("c".to_owned(), Value::Num("-0".to_owned())),
        ("a".to_owned(), Value::Int(2)),
        ("b".to_owned(), Value::Int(1)),
    ]);
    let encoded = ce::encode(&forward).unwrap();
    assert_ne!(encoded, ce::encode(&reverse).unwrap());
    assert_eq!(
        encoded,
        vec![
            0x08, 0x03, 0x01, b'b', 0x03, 0x02, 0x01, b'a', 0x03, 0x04, 0x01, b'c', 0x04, 0x02,
            b'-', b'0',
        ]
    );
    assert_eq!(ce::decode(&encoded).unwrap(), forward);
    assert_eq!(ce::decode(&ce::encode(&reverse).unwrap()).unwrap(), reverse);

    let nested_left = Value::Map(vec![
        (
            "b".to_owned(),
            Value::Map(vec![
                ("z".to_owned(), Value::Null),
                ("m".to_owned(), Value::Bool(true)),
            ]),
        ),
        (
            "a".to_owned(),
            Value::List(vec![Value::Ref("r".to_owned()), Value::Num("1e3".to_owned())]),
        ),
    ]);
    let nested_right = Value::Map(vec![
        (
            "a".to_owned(),
            Value::List(vec![Value::Ref("r".to_owned()), Value::Num("1e3".to_owned())]),
        ),
        (
            "b".to_owned(),
            Value::Map(vec![
                ("m".to_owned(), Value::Bool(true)),
                ("z".to_owned(), Value::Null),
            ]),
        ),
    ]);
    assert_ne!(ce::encode(&nested_left).unwrap(), ce::encode(&nested_right).unwrap());

    for value in [&nested_left, &nested_right] {
        let once = ce::encode(value).unwrap();
        let back = ce::decode(&once).unwrap();
        assert_eq!(&back, value);
        assert_eq!(ce::encode(&back).unwrap(), once);
    }

    assert_ne!(
        ce::encode(&Value::List(vec![Value::Int(1), Value::Int(2)])).unwrap(),
        ce::encode(&Value::List(vec![Value::Int(2), Value::Int(1)])).unwrap(),
    );
}

#[test]
fn rejects_noncanonical_input() {
    assert_eq!(ce::decode(&[0x03, 0x80, 0x00]), Err(Error::NonCanonicalVarint));
    assert_eq!(ce::decode(&[0x05, 0x80, 0x00]), Err(Error::NonCanonicalVarint));
    assert_eq!(ce::decode(&[0x07, 0x80, 0x00]), Err(Error::NonCanonicalVarint));
    assert_eq!(
        ce::decode(&[0x08, 0x01, 0x80, 0x00, 0x00]),
        Err(Error::NonCanonicalVarint)
    );

    let mut overflow = vec![0x03];
    overflow.extend(std::iter::repeat_n(0x80, 9));
    overflow.push(0x02);
    assert_eq!(ce::decode(&overflow), Err(Error::VarintOverflow));

    let mut too_long = vec![0x03];
    too_long.extend(std::iter::repeat_n(0x80, 10));
    assert_eq!(ce::decode(&too_long), Err(Error::VarintTooLong));

    assert_eq!(
        ce::decode(&[0x08, 0x02, 0x01, b'b', 0x00, 0x01, b'a', 0x00]),
        Ok(Value::Map(vec![("b".to_owned(), Value::Null), ("a".to_owned(), Value::Null)]))
    );
    assert_eq!(
        ce::decode(&[0x08, 0x02, 0x01, b'a', 0x00, 0x01, b'a', 0x02]),
        Err(Error::DuplicateKey)
    );
    assert_eq!(
        ce::decode(&[0x08, 0x03, 0x01, b'a', 0x00, 0x01, b'b', 0x00, 0x01, b'a', 0x00]),
        Err(Error::DuplicateKey)
    );
    assert_eq!(
        ce::encode(&Value::Map(vec![
            ("a".to_owned(), Value::Null),
            ("a".to_owned(), Value::Bool(true)),
        ])),
        Err(Error::DuplicateKey)
    );

    assert_eq!(ce::decode(&[0x00, 0x00]), Err(Error::TrailingBytes));
    assert_eq!(ce::decode(&[0x07, 0x00, 0xFF]), Err(Error::TrailingBytes));
    assert_eq!(ce::decode(&[]), Err(Error::Truncated));
    assert_eq!(ce::decode(&[0x05]), Err(Error::Truncated));
    assert_eq!(ce::decode(&[0x05, 0x02, b'a']), Err(Error::Truncated));
    assert_eq!(ce::decode(&[0x0A]), Err(Error::UnknownType(0x0A)));
    assert_eq!(ce::decode(&[0x05, 0x01, 0xFF]), Err(Error::InvalidUtf8));
    assert_eq!(ce::decode(&[0x04, 0x02, b'0', b'1']), Err(Error::InvalidNum));
    assert_eq!(ce::decode(&[0x04, 0x02, b'+', b'1']), Err(Error::InvalidNum));
    assert_eq!(ce::decode(&[0x04, 0x02, b'1', b'.']), Err(Error::InvalidNum));
    assert_eq!(ce::encode(&Value::Num("01".to_owned())), Err(Error::InvalidNum));
    assert_eq!(ce::encode(&Value::Num(String::new())), Err(Error::InvalidNum));

    assert!(ce::encode(&list_wrapping(MAX_DEPTH)).is_ok());
    assert_eq!(ce::encode(&list_wrapping(MAX_DEPTH + 1)), Err(Error::DepthLimit));

    let mut deep = Vec::new();
    for _ in 0..MAX_DEPTH {
        deep.push(0x07);
        deep.push(0x01);
    }
    deep.push(0x00);
    assert!(ce::decode(&deep).is_ok());
    deep.splice(0..0, [0x07, 0x01]);
    assert_eq!(ce::decode(&deep), Err(Error::DepthLimit));
}

fn gen_text(rng: &mut SplitMix64) -> String {
    let n = rng.next_below(9) as usize;
    let mut text = String::new();
    for _ in 0..n {
        match rng.next_below(4) {
            0 => text.push(char::from(b'a' + rng.next_below(26) as u8)),
            1 => text.push(char::from(b'0' + rng.next_below(10) as u8)),
            2 => text.push(' '),
            _ => text.push('你'),
        }
    }
    text
}

fn gen_num(rng: &mut SplitMix64) -> String {
    match rng.next_below(8) {
        0 => "0".to_owned(),
        1 => "-0".to_owned(),
        2 => format!("{}", rng.next_below(1_000_000)),
        3 => format!("-{}", rng.next_below(1_000_000) + 1),
        4 => format!("{}.{}", rng.next_below(1_000), rng.next_below(1_000)),
        5 => format!("{}e{}", rng.next_below(1_000), rng.next_below(30)),
        6 => format!("{}E+{}", rng.next_below(1_000), rng.next_below(30)),
        _ => format!("-{}e-{}", rng.next_below(1_000) + 1, rng.next_below(20) + 1),
    }
}

fn gen_key(rng: &mut SplitMix64, index: usize) -> String {
    let mut key = format!("{index:02}");
    let extra = rng.next_below(6) as usize;
    for _ in 0..extra {
        let n = rng.next_below(27);
        if n == 26 {
            key.push('你');
        } else {
            key.push(char::from(b'a' + n as u8));
        }
    }
    key
}

fn gen_value(rng: &mut SplitMix64, depth: usize) -> Value {
    let span = if depth >= 3 { 7 } else { 9 };
    match rng.next_below(span) {
        0 => Value::Null,
        1 => Value::Bool(rng.next_below(2) == 0),
        2 => Value::Int(rng.next_u64() as i64),
        3 => Value::Num(gen_num(rng)),
        4 => Value::Str(gen_text(rng)),
        5 => {
            let n = rng.next_below(9) as usize;
            let mut bytes = vec![0u8; n];
            for byte in &mut bytes {
                *byte = rng.next_u64() as u8;
            }
            Value::Bytes(bytes)
        }
        6 => Value::Ref(gen_text(rng)),
        7 => {
            let n = rng.next_below(4) as usize;
            let items = (0..n).map(|_| gen_value(rng, depth + 1)).collect();
            Value::List(items)
        }
        _ => {
            let n = rng.next_below(4) as usize;
            let mut pairs = Vec::with_capacity(n);
            for i in 0..n {
                pairs.push((gen_key(rng, i), gen_value(rng, depth + 1)));
            }
            for i in (1..n).rev() {
                let j = rng.next_below(i as u64 + 1) as usize;
                pairs.swap(i, j);
            }
            Value::Map(pairs)
        }
    }
}

#[test]
fn random_values_roundtrip_100k() {
    let mut rng = SplitMix64::new(0xCE00_0001);
    for _ in 0..100_000 {
        let value = gen_value(&mut rng, 0);
        let first = ce::encode(&value).unwrap();
        let decoded = ce::decode(&first).unwrap();
        let second = ce::encode(&decoded).unwrap();
        assert_eq!(first, second);
        assert_eq!(decoded, value, "map order survives a round trip");
    }
}

#[test]
fn random_bytes_decode_100k_does_not_panic() {
    let mut rng = SplitMix64::new(0xCE00_F022);
    let mut buf = [0u8; 128];
    for _ in 0..100_000 {
        let len = rng.next_below(buf.len() as u64 + 1) as usize;
        for byte in &mut buf[..len] {
            *byte = rng.next_u64() as u8;
        }
        let _ = black_box(ce::decode(black_box(&buf[..len])));
    }

    let hostile: [&[u8]; 4] = [
        &[],
        &[0x80; 32],
        &[0x07; 80],
        &[0x05, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
    ];
    for sample in hostile {
        let _ = black_box(ce::decode(black_box(sample)));
    }
}
