// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! The purge scan opens bytes that are a whole canonical value inside the
//! same depth budget as the outer value. A value it cannot open to the end
//! is an error, never a value with fewer contents; bytes that are not a
//! canonical value are an opaque scalar, compared as they are.

#![cfg(feature = "build")]

use std::collections::BTreeSet;

use cretula::Hash;
use cretula::ce::{self, MAX_DEPTH, Value};
use cretula::error::Error;
use cretula::guard::erase::{self, PURGE_TARGET_REINTRODUCED, ScanCredential};
use cretula::record::{Field, Record};

const SECRET: &str = "secret_pii_alice_12345";

fn nest(levels: usize, inner: Value) -> Value {
    (0..levels).fold(inner, |v, _| Value::List(vec![v]))
}

fn bytes_of(v: &Value) -> Value {
    Value::Bytes(ce::encode(v).expect("inner value encodes"))
}

fn record(table: &str, id: &str, value: Value, nonce: u8) -> Record {
    Record { table: table.to_owned(), id: id.to_owned(), fields: vec![Field { name: "x".to_owned(), nonce: [nonce; 16], value }] }
}

/// A record that stores: it encodes and decodes back to itself. Its nonce
/// is not the target's, so only its value can hit.
fn stored(table: &str, id: &str, value: Value) -> Record {
    let rec = record(table, id, value, 0x5a);
    let bytes = rec.encode().expect("the record encodes");
    assert_eq!(Record::decode(&bytes).expect("the record decodes"), rec);
    rec
}

fn credential_over(value: Value) -> ScanCredential {
    let target = record("people", "alice", value, 0x11);
    ScanCredential::new(Hash([1; 32]), [7; 32], &[target], &["x".to_owned()], BTreeSet::new()).expect("credential")
}

fn credential() -> ScanCredential {
    credential_over(Value::Str(SECRET.to_owned()))
}

fn is_depth_limit(e: &Error) -> bool {
    matches!(e, Error::Limit { what: "purge scan depth", max } if *max == MAX_DEPTH as u64)
}

fn reintroduced(e: &Error) -> bool {
    matches!(e, Error::Invalid { what } if what.starts_with(PURGE_TARGET_REINTRODUCED))
}

/// A legal value that used to pass because the scan stopped at depth 64:
/// it is now an error at every entry, never "no hit".
#[test]
fn bytes_nested_past_the_budget_fail_closed_at_every_entry() {
    let cred = credential();
    // 64 lists inside a bytes value at the top: legal CE, legal record.
    let deep_inner = stored("other", "r1", bytes_of(&nest(MAX_DEPTH, Value::Str(SECRET.to_owned()))));
    // 64 lists outside, the bytes value with the secret at the bottom.
    let deep_outer = stored("other", "r2", nest(MAX_DEPTH, bytes_of(&Value::Str(SECRET.to_owned()))));
    for rec in [&deep_inner, &deep_outer] {
        let e = cred.hit_fields(rec).expect_err("the scan cannot open it: an error, not no hit");
        assert!(is_depth_limit(&e), "{e:?}");
        let e = erase::write_gate(&cred, std::slice::from_ref(rec), None).expect_err("the write gate fails closed");
        assert!(is_depth_limit(&e), "{e:?}");
        let e = cred.hits_value(&rec.fields[0].value).expect_err("hits_value fails closed");
        assert!(is_depth_limit(&e), "{e:?}");
    }
    // A target that hides its value the same way cannot make a credential
    // that lacks it.
    let e = ScanCredential::new(Hash([2; 32]), [7; 32], &[deep_inner], &["x".to_owned()], BTreeSet::new())
        .expect_err("a target the scan cannot open");
    assert!(is_depth_limit(&e), "{e:?}");
}

/// Within the shared budget the secret is found, wherever the bytes sit.
#[test]
fn bytes_inside_the_budget_are_opened_and_hit() {
    let cred = credential();
    let s = Value::Str(SECRET.to_owned());
    let cases = [
        // Bytes under 63 lists, a plain string inside: the string is at 64.
        nest(MAX_DEPTH - 1, bytes_of(&s)),
        // Bytes at the top, 63 lists inside.
        bytes_of(&nest(MAX_DEPTH - 1, s.clone())),
        // Split across: 30 lists, bytes, 33 lists.
        nest(30, bytes_of(&nest(MAX_DEPTH - 31, s.clone()))),
        // Bytes in bytes.
        bytes_of(&bytes_of(&s)),
    ];
    for (i, v) in cases.into_iter().enumerate() {
        let rec = stored("other", &format!("ok{i}"), v);
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "case {i}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "case {i}: {e:?}");
    }
}

/// One level more than the budget, by each route, is the error.
#[test]
fn one_level_past_the_budget_is_an_error_by_every_route() {
    let cred = credential();
    let s = Value::Str(SECRET.to_owned());
    let cases = [
        nest(30, bytes_of(&nest(MAX_DEPTH - 30, s.clone()))),
        // Bytes under 64 lists that are a canonical value.
        nest(MAX_DEPTH, bytes_of(&Value::Int(1))),
        // A chain of bytes: each opening is a level.
        (0..=MAX_DEPTH).fold(s.clone(), |v, _| bytes_of(&v)),
    ];
    for (i, v) in cases.into_iter().enumerate() {
        let rec = stored("other", &format!("deep{i}"), v);
        let e = cred.hit_fields(&rec).expect_err("past the budget");
        assert!(is_depth_limit(&e), "case {i}: {e:?}");
    }
}

/// Bytes that are not one whole canonical value are an opaque scalar at any
/// depth: a list or map tag with nothing after it, or a complete container
/// followed by more bytes. They are compared as they are, never opened,
/// and never an error.
#[test]
fn bytes_that_are_not_a_whole_value_are_opaque_at_any_depth() {
    let cred = credential();
    let blobs: [&[u8]; 4] = [&[0x07], &[0x08], &[0x07, 0x00, 0x00], &[0xff, 0x00, 0x13]];
    for blob in blobs {
        assert!(ce::decode(blob).is_err(), "{blob:?} is not one canonical value");
        for depth in [0, MAX_DEPTH - 1, MAX_DEPTH] {
            let rec = stored("other", &format!("opaque{depth}"), nest(depth, Value::Bytes(blob.to_vec())));
            assert!(cred.hit_fields(&rec).expect("scans").is_empty(), "{blob:?} at {depth}");
            erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect("a clean write passes");
        }
    }
    // Opaque bytes are still compared as they are: the same bytes as a
    // target value hit.
    let target_blob = Value::Bytes(vec![0x07, 0x00, 0x00]);
    let by_bytes = credential_over(target_blob.clone());
    let rec = stored("other", "same-bytes", nest(MAX_DEPTH - 1, target_blob));
    assert_eq!(by_bytes.hit_fields(&rec).expect("scans"), vec!["x".to_owned()]);
}

/// Values with nothing to open still pass.
#[test]
fn clean_values_still_pass() {
    let cred = credential();
    let rec = stored("other", "clean", bytes_of(&nest(10, Value::Str("harmless".to_owned()))));
    assert!(cred.hit_fields(&rec).expect("scans").is_empty());
    erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect("a clean write passes");
}

/// Encodes `v` as a non-canonical unsigned LEB128 with `extra_zero_bytes`
/// redundant high zero groups (at least 1).
fn overlong_u64(v: u64, extra_zero_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut x = v;
    loop {
        let mut b = (x & 0x7F) as u8;
        x >>= 7;
        if x != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
    if extra_zero_bytes > 0 {
        if let Some(last) = out.last_mut() {
            *last |= 0x80;
        }
        out.extend(std::iter::repeat_n(0x80, extra_zero_bytes - 1));
        out.push(0x00);
    }
    out
}

fn zigzag(v: i64) -> u64 {
    ((v as u64) << 1) ^ ((v >> 63) as u64)
}

fn with_trailing(v: &Value, tail: &[u8]) -> Vec<u8> {
    let mut b = ce::encode(v).expect("inner value encodes");
    b.extend_from_slice(tail);
    b
}

fn deterministic_noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

#[test]
fn malformed_trailing_bytes_are_caught_by_write_gate() {
    let secret_str = Value::Str(SECRET.to_owned());
    let secret_int = Value::Int(987_654_321);
    let secret_num = Value::Num("3.1415926535".to_owned());
    let secret_ref = Value::Ref("rec-secret-42".to_owned());
    let secret_raw = Value::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

    // Build credentials per target type so each type is tested cleanly.
    let cred_str = credential();
    let cred_int = credential_over(secret_int.clone());
    let cred_num = credential_over(secret_num.clone());
    let cred_ref = credential_over(secret_ref.clone());
    let cred_raw = credential_over(secret_raw.clone());

    let mut leading_junk = vec![0xFF, 0xFE];
    leading_junk.extend_from_slice(&ce::encode(&secret_str).expect("enc"));
    leading_junk.push(0xFD);

    let mut concat = ce::encode(&Value::Int(1)).expect("enc");
    concat.extend_from_slice(&ce::encode(&secret_str).expect("enc"));

    let mut nested_bytes_trailing = Vec::new();
    let inner_trailing = with_trailing(&secret_str, &[0xFF]);
    nested_bytes_trailing.push(0x06); // TAG_BYTES
    nested_bytes_trailing.extend_from_slice(&overlong_u64(inner_trailing.len() as u64, 0));
    nested_bytes_trailing.extend_from_slice(&inner_trailing);
    nested_bytes_trailing.push(0xAA);

    let str_cases: Vec<(&str, Vec<u8>)> = vec![
        ("str+0xff", with_trailing(&secret_str, &[0xFF])),
        ("str+0x00", with_trailing(&secret_str, &[0x00])),
        ("leading+str+tail", leading_junk),
        ("concat-values", concat),
        ("normalized-str+tail", with_trailing(&Value::Str(SECRET.to_uppercase()), &[0xFF])),
        ("raw-utf8-in-tag-bytes+tail", with_trailing(&Value::Bytes(SECRET.as_bytes().to_vec()), &[0xFF])),
        ("nested-tag-bytes-both-trailing", nested_bytes_trailing),
    ];
    for (label, blob) in str_cases {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred_str.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        assert!(cred_str.hits_value(&rec.fields[0].value).expect("hits_value"), "{label}");
        let e = erase::write_gate(&cred_str, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    let typed_cases: [(&str, &ScanCredential, Vec<u8>); 4] = [
        ("int+tail", &cred_int, with_trailing(&secret_int, &[0xAA])),
        ("num+tail", &cred_num, with_trailing(&secret_num, &[0xBB])),
        ("ref+tail", &cred_ref, with_trailing(&secret_ref, &[0xCC])),
        ("bytes+tail", &cred_raw, with_trailing(&secret_raw, &[0xDD])),
    ];
    for (label, cred, blob) in typed_cases {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(cred, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }
}

#[test]
fn malformed_truncated_containers_and_bad_maps_are_caught() {
    let cred = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // Truncated list claiming 2 items, holding only 1.
    let mut trunc_list_2 = vec![0x07, 0x02];
    trunc_list_2.extend_from_slice(&enc_secret);

    // Truncated list claiming u64::MAX items (must NOT preallocate).
    let mut trunc_list_huge = vec![0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
    trunc_list_huge.extend_from_slice(&enc_secret);

    // Truncated list with secret first, truncated string second.
    let mut trunc_list_tail_cut = vec![0x07, 0x02];
    trunc_list_tail_cut.extend_from_slice(&enc_secret);
    trunc_list_tail_cut.extend_from_slice(&[0x05, 0x10, b'a', b'b']);

    // Truncated map claiming 2 entries, holding only 1.
    let mut trunc_map = vec![0x08, 0x02, 0x01, b'k'];
    trunc_map.extend_from_slice(&enc_secret);

    // Map with duplicate keys (DuplicateKey error in strict ce::decode).
    let mut dup_key_map = vec![0x08, 0x02, 0x01, b'k'];
    dup_key_map.extend_from_slice(&ce::encode(&Value::Int(1)).expect("enc"));
    dup_key_map.extend_from_slice(&[0x01, b'k']);
    dup_key_map.extend_from_slice(&enc_secret);

    // Map with invalid UTF-8 key followed by secret value.
    let mut bad_utf8_key_map = vec![0x08, 0x01, 0x01, 0xFF];
    bad_utf8_key_map.extend_from_slice(&enc_secret);

    // Truncated TAG_BYTES claiming 200 bytes, followed immediately by encoded secret.
    let mut trunc_bytes = vec![0x06, 0xC8, 0x01];
    trunc_bytes.extend_from_slice(&enc_secret);

    let cases: [(&str, Vec<u8>); 7] = [
        ("trunc-list-2", trunc_list_2),
        ("trunc-list-u64-max", trunc_list_huge),
        ("trunc-list-tail-cut", trunc_list_tail_cut),
        ("trunc-map", trunc_map),
        ("dup-key-map", dup_key_map),
        ("bad-utf8-key-map", bad_utf8_key_map),
        ("trunc-bytes-prefix", trunc_bytes),
    ];
    for (label, blob) in cases {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }
}

#[test]
fn malformed_non_canonical_varint_is_caught() {
    let cred_str = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // Overlong 2-byte varint length on TAG_STR.
    let mut overlong_str = vec![0x05];
    overlong_str.extend_from_slice(&overlong_u64(SECRET.len() as u64, 1));
    overlong_str.extend_from_slice(SECRET.as_bytes());

    // Overlong 11-byte zero-padded varint length on TAG_STR (VarintTooLong).
    let mut overlong_str_11 = vec![0x05];
    overlong_str_11.extend_from_slice(&overlong_u64(SECRET.len() as u64, 10));
    overlong_str_11.extend_from_slice(SECRET.as_bytes());

    // Overlong varint length on TAG_BYTES carrying raw UTF-8 secret.
    let mut overlong_bytes = vec![0x06];
    overlong_bytes.extend_from_slice(&overlong_u64(SECRET.len() as u64, 2));
    overlong_bytes.extend_from_slice(SECRET.as_bytes());

    // Overlong varint count on TAG_LIST wrapping secret.
    let mut overlong_list = vec![0x07];
    overlong_list.extend_from_slice(&overlong_u64(1, 1));
    overlong_list.extend_from_slice(&enc_secret);

    // Overlong varint count and key length on TAG_MAP wrapping secret.
    let mut overlong_map = vec![0x08];
    overlong_map.extend_from_slice(&overlong_u64(1, 1));
    overlong_map.extend_from_slice(&overlong_u64(1, 1));
    overlong_map.push(b'k');
    overlong_map.extend_from_slice(&enc_secret);

    for (label, blob) in [
        ("overlong-str", overlong_str),
        ("overlong-str-11", overlong_str_11),
        ("overlong-bytes", overlong_bytes),
        ("overlong-list", overlong_list),
        ("overlong-map", overlong_map),
    ] {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred_str.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(&cred_str, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    // Non-canonical varint on TAG_INT, TAG_NUM, TAG_REF.
    let secret_int = Value::Int(987_654_321);
    let mut overlong_int = vec![0x03];
    overlong_int.extend_from_slice(&overlong_u64(zigzag(987_654_321), 1));
    let cred_int = credential_over(secret_int);

    let secret_num = Value::Num("3.1415926535".to_owned());
    let mut overlong_num = vec![0x04];
    overlong_num.extend_from_slice(&overlong_u64("3.1415926535".len() as u64, 1));
    overlong_num.extend_from_slice(b"3.1415926535");
    let cred_num = credential_over(secret_num);

    let secret_ref = Value::Ref("rec-secret-42".to_owned());
    let mut overlong_ref = vec![0x09];
    overlong_ref.extend_from_slice(&overlong_u64("rec-secret-42".len() as u64, 1));
    overlong_ref.extend_from_slice(b"rec-secret-42");
    let cred_ref = credential_over(secret_ref);

    for (label, cred, blob) in [
        ("overlong-int", &cred_int, overlong_int),
        ("overlong-num", &cred_num, overlong_num),
        ("overlong-ref", &cred_ref, overlong_ref),
    ] {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(cred, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }
}

#[test]
fn malformed_nested_past_depth_64_fails_closed() {
    let cred = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // Leading junk byte + 64 nested lists (plus outer Value::Bytes = 65 levels).
    let mut leading_65 = vec![0xFF];
    for _ in 0..MAX_DEPTH {
        leading_65.extend_from_slice(&[0x07, 0x01]);
    }
    leading_65.extend_from_slice(&enc_secret);

    // Non-canonical varint 64 nested lists (plus outer Value::Bytes = 65 levels).
    let mut noncanon_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        noncanon_65.extend_from_slice(&[0x07, 0x81, 0x00]);
    }
    noncanon_65.extend_from_slice(&enc_secret);

    // Truncated huge-count 64 nested lists (plus outer Value::Bytes = 65 levels).
    let mut trunc_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        trunc_65.extend_from_slice(&[0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
    }
    trunc_65.extend_from_slice(&enc_secret);

    // 64 nested maps + trailing byte (plus outer Value::Bytes = 65 levels).
    let mut maps_65 = Vec::new();
    for _ in 0..MAX_DEPTH {
        maps_65.extend_from_slice(&[0x08, 0x01, 0x01, b'k']);
    }
    maps_65.extend_from_slice(&enc_secret);
    maps_65.push(0xFF);

    // Split across outer legal lists (30) + bytes (1) + 34 malformed lists = 65.
    let mut inner_34 = Vec::new();
    for _ in 0..(MAX_DEPTH - 30) {
        inner_34.extend_from_slice(&[0x07, 0x01]);
    }
    inner_34.extend_from_slice(&enc_secret);
    inner_34.push(0xFF);

    // 65 nested TAG_BYTES each with a trailing byte.
    let mut bytes_chain_65 = enc_secret.clone();
    bytes_chain_65.push(0xFF);
    for _ in 0..MAX_DEPTH {
        let mut wrapped = Vec::with_capacity(bytes_chain_65.len() + 12);
        wrapped.push(0x06);
        wrapped.extend_from_slice(&overlong_u64(bytes_chain_65.len() as u64, 0));
        wrapped.extend_from_slice(&bytes_chain_65);
        wrapped.push(0xFF);
        bytes_chain_65 = wrapped;
    }

    let deep_cases: [(&str, Value); 6] = [
        ("leading-65", Value::Bytes(leading_65)),
        ("noncanon-65", Value::Bytes(noncanon_65)),
        ("trunc-65", Value::Bytes(trunc_65)),
        ("maps-65", Value::Bytes(maps_65)),
        ("split-30-1-34", nest(30, Value::Bytes(inner_34))),
        ("bytes-chain-65", Value::Bytes(bytes_chain_65)),
    ];
    // Per-offset tolerant scanning finds the embedded secret directly without recursion,
    // blocking reintroduction even past 64 malformed nesting levels.
    for (label, val) in deep_cases {
        let rec = stored("other", label, val);
        assert_eq!(cred.hit_fields(&rec).expect("per-offset scan finds secret"), vec!["x".to_owned()], "{label}");
        assert!(cred.hits_value(&rec.fields[0].value).expect("hits_value"), "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("write_gate refuses");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    // Strict 65-level CE (triggers ce::Error::DepthLimit) still fails closed with Error::Limit.
    let mut strict_65 = Vec::new();
    for _ in 0..=MAX_DEPTH {
        strict_65.extend_from_slice(&[0x07, 0x01]);
    }
    strict_65.extend_from_slice(&enc_secret);
    let rec_strict_65 = stored("other", "strict-65", Value::Bytes(strict_65));
    let e = cred.hit_fields(&rec_strict_65).expect_err("strict DepthLimit fails closed");
    assert!(is_depth_limit(&e), "strict-65: {e:?}");
    let e = erase::write_gate(&cred, std::slice::from_ref(&rec_strict_65), None).expect_err("write_gate fails closed");
    assert!(is_depth_limit(&e), "strict-65: {e:?}");

    // Boundary check: 30 outer + 1 bytes + 33 inner malformed lists = 64 levels -> hits!
    let mut inner_33 = Vec::new();
    for _ in 0..(MAX_DEPTH - 31) {
        inner_33.extend_from_slice(&[0x07, 0x01]);
    }
    inner_33.extend_from_slice(&enc_secret);
    inner_33.push(0xFF);
    let rec_64 = stored("other", "split-30-1-33", nest(30, Value::Bytes(inner_33)));
    assert_eq!(cred.hit_fields(&rec_64).expect("64 levels scans"), vec!["x".to_owned()]);
    let e = erase::write_gate(&cred, std::slice::from_ref(&rec_64), None).expect_err("refused");
    assert!(reintroduced(&e), "{e:?}");
}

#[test]
fn malformed_bytes_inside_legal_containers_are_caught() {
    let cred = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");
    let mut trailing = enc_secret.clone();
    trailing.push(0xFF);

    let mut noncanon = vec![0x05];
    noncanon.extend_from_slice(&overlong_u64(SECRET.len() as u64, 1));
    noncanon.extend_from_slice(SECRET.as_bytes());

    let mut truncated = vec![0x07, 0x05];
    truncated.extend_from_slice(&enc_secret);

    let cases: [(&str, Value); 4] = [
        ("list-of-trailing", Value::List(vec![Value::Str("ok".to_owned()), Value::Bytes(trailing.clone())])),
        ("map-of-noncanon", Value::Map(vec![("a".to_owned(), Value::Int(1)), ("b".to_owned(), Value::Bytes(noncanon))])),
        ("bytes-of-map-of-truncated", bytes_of(&Value::Map(vec![("nested".to_owned(), Value::Bytes(truncated))]))),
        ("nested-map-list-trailing", Value::Map(vec![("k".to_owned(), Value::List(vec![Value::Bytes(trailing)]))])),
    ];
    for (label, v) in cases {
        let rec = stored("other", label, v);
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("refused");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    // Same container shape with harmless malformed bytes passes.
    let harmless = Value::Map(vec![("k".to_owned(), Value::Bytes(with_trailing(&Value::Str("harmless".to_owned()), &[0xFF])))]);
    let clean = stored("other", "clean-container", harmless);
    assert!(cred.hit_fields(&clean).expect("scans").is_empty());
    erase::write_gate(&cred, std::slice::from_ref(&clean), None).expect("clean passes");
}

#[test]
fn large_random_and_adversarial_blobs_stay_bounded_and_clean_data_passes() {
    // Composite credential containing Str, Bool(true/false), Int(0), and empty Str
    // to ensure random binary blobs do not trigger false positives.
    let composite_target = Value::List(vec![
        Value::Str(SECRET.to_owned()),
        Value::Bool(true),
        Value::Bool(false),
        Value::Int(0),
        Value::Str(String::new()),
    ]);
    let cred = credential_over(composite_target);

    // 128 KiB pseudo-random blob with a non-CE leading byte.
    let mut random_blob = vec![0x89, 0x50, 0x4E, 0x47];
    random_blob.extend_from_slice(&deterministic_noise(128 * 1024, 0xCAFE_BABE_1234_5678));
    let clean_rand = stored("other", "random-128k", Value::Bytes(random_blob.clone()));
    assert!(cred.hit_fields(&clean_rand).expect("bounded scan of 128 KiB random blob").is_empty());
    erase::write_gate(&cred, std::slice::from_ref(&clean_rand), None).expect("clean random blob passes");

    // Adversarial anti-quadratic inputs: fail closed linearly via work budget.
    // 1) Repeated 4-byte valid UTF-8 sequences that look like TAG_STR with 3-byte varint length 16450, ending in 0xFF.
    let mut quad_utf8 = Vec::with_capacity(40_004);
    for _ in 0..10_000 {
        quad_utf8.extend_from_slice(&[0x05, 0xC2, 0x80, 0x01]);
    }
    quad_utf8.push(0xFF);
    let rec_quad = stored("other", "quad-utf8", Value::Bytes(quad_utf8));
    let e = cred.hit_fields(&rec_quad).expect_err("quadratic utf8 hits work limit");
    assert!(is_work_limit(&e), "quad-utf8: {e:?}");

    // 2) Long run of continuation bytes after TAG_STR.
    let mut long_varint = Vec::with_capacity(40_000);
    long_varint.push(0x05);
    long_varint.resize(40_000, 0x80);
    let rec_varint = stored("other", "long-varint", Value::Bytes(long_varint));
    let e = cred.hit_fields(&rec_varint).expect_err("long continuation run hits work limit");
    assert!(is_work_limit(&e), "long-varint: {e:?}");

    // 3) Repeated huge declared list counts (must never preallocate or panic).
    let mut huge_counts = Vec::with_capacity(42_000);
    for _ in 0..6_000 {
        huge_counts.extend_from_slice(&[0xFF, 0x07, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
    }
    let rec_huge = stored("other", "huge-counts", Value::Bytes(huge_counts));
    assert!(cred.hit_fields(&rec_huge).expect("bounded huge counts").is_empty());

    // A credential built from a random binary target starting with 0x01 (TAG_FALSE) or 0x02 (TAG_TRUE)
    // must not pollute digests with Bool(false)/Bool(true) and block unrelated records.
    let mut binary_target = vec![0x01, 0xFF, 0xFE, 0xFD];
    binary_target.extend_from_slice(&deterministic_noise(4096, 0x1122_3344));
    let binary_cred = credential_over(Value::Bytes(binary_target));
    let normal_bool = stored("other", "normal-bool", Value::Bool(false));
    assert!(binary_cred.hit_fields(&normal_bool).expect("scans").is_empty());
    erase::write_gate(&binary_cred, std::slice::from_ref(&normal_bool), None).expect("unrelated bool passes");

    // Appending the encoded secret to the 128 KiB random blob MUST be caught.
    random_blob.extend_from_slice(&ce::encode(&Value::Str(SECRET.to_owned())).expect("enc"));
    let poisoned = stored("other", "random-128k-poisoned", Value::Bytes(random_blob));
    assert_eq!(cred.hit_fields(&poisoned).expect("scans"), vec!["x".to_owned()]);
    let e = erase::write_gate(&cred, std::slice::from_ref(&poisoned), None).expect_err("refused");
    assert!(reintroduced(&e), "{e:?}");
}

fn is_work_limit(e: &Error) -> bool {
    matches!(e, Error::Limit { what, .. } if *what == erase::SCAN_WORK || *what == erase::GATE_WORK)
}

#[test]
fn h1_tag_eating_prefixes_cannot_bypass_write_gate() {
    let secret_str = Value::Str(SECRET.to_owned());
    let secret_int = Value::Int(987_654_321);
    let secret_num = Value::Num("3.1415926535".to_owned());
    let secret_ref = Value::Ref("rec-secret-42".to_owned());
    let secret_raw = Value::Bytes(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);

    let cred_str = credential();
    let cred_int = credential_over(secret_int.clone());
    let cred_num = credential_over(secret_num.clone());
    let cred_ref = credential_over(secret_ref.clone());
    let cred_raw = credential_over(secret_raw.clone());

    let prefix = |pre: &[u8], v: &Value| {
        let mut out = pre.to_vec();
        out.extend_from_slice(&ce::encode(v).expect("enc"));
        out
    };

    let cases: [(&str, &ScanCredential, Vec<u8>); 5] = [
        ("0x03+Str", &cred_str, prefix(&[0x03], &secret_str)),
        ("0x03+Int", &cred_int, prefix(&[0x03], &secret_int)),
        ("0x03+Num", &cred_num, prefix(&[0x03], &secret_num)),
        ("0x03+Ref", &cred_ref, prefix(&[0x03], &secret_ref)),
        ("0x05_0x02+Bytes", &cred_raw, prefix(&[0x05, 0x02], &secret_raw)),
    ];
    for (label, cred, blob) in cases {
        assert!(ce::decode(&blob).is_err(), "{label}: must be malformed CE");
        let rec = stored("other", label, Value::Bytes(blob));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(cred, std::slice::from_ref(&rec), None).expect_err("must block tag-eating bypass");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }
}

#[test]
fn h2_depth_63_64_nested_bytes_with_junk_prefix_cannot_bypass() {
    let cred = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    let mut inner = vec![0xFF];
    inner.extend_from_slice(&enc_secret);
    inner.push(0xFF);
    let mut wrap1 = vec![0x06];
    wrap1.extend_from_slice(&overlong_u64(inner.len() as u64, 0));
    wrap1.extend_from_slice(&inner);
    wrap1.push(0xFF); // Malformed outer bytes: forces tolerant scan (Hydrogen H2 probe).

    let mut wrap2 = vec![0x06];
    wrap2.extend_from_slice(&overlong_u64(wrap1.len() as u64, 0));
    wrap2.extend_from_slice(&wrap1);
    wrap2.push(0xFF);

    for (label, val) in [
        ("outer-63-bytes-junk", nest(MAX_DEPTH - 1, Value::Bytes(wrap1.clone()))),
        ("outer-64-bytes-junk", nest(MAX_DEPTH, Value::Bytes(wrap1))),
        ("outer-62-double-bytes-junk", nest(MAX_DEPTH - 2, Value::Bytes(wrap2))),
    ] {
        let rec = stored("other", label, val);
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("must refuse");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    // Strict empty containers at depth 65 still fail closed with Error::Limit.
    for (label, val) in [
        ("strict-empty-list-63", nest(MAX_DEPTH - 1, bytes_of(&Value::List(vec![])))),
        ("strict-empty-list-64", nest(MAX_DEPTH, bytes_of(&Value::List(vec![])))),
        ("strict-empty-map-63", nest(MAX_DEPTH - 1, bytes_of(&Value::Map(vec![])))),
        ("strict-empty-map-64", nest(MAX_DEPTH, bytes_of(&Value::Map(vec![])))),
    ] {
        let rec = stored("other", label, val);
        let e = cred.hit_fields(&rec).expect_err("strict empty container at depth 65 fails closed");
        assert!(is_depth_limit(&e), "{label}: {e:?}");
    }
}

#[test]
fn h3_map_keys_and_truncated_map_keys_are_scanned() {
    let cred = credential();
    let enc_secret = ce::encode(&Value::Str(SECRET.to_owned())).expect("enc");

    // 1) Legal Value::Map whose key is the erased secret.
    let legal_map_key = Value::Map(vec![(SECRET.to_owned(), Value::Null)]);
    // 2) Strict CE-encoded Map inside Value::Bytes whose key is the secret.
    let strict_bytes_map_key = bytes_of(&Value::Map(vec![(SECRET.to_owned(), Value::Int(1))]));
    // 3) Truncated TAG_MAP with a fake UTF-8 key holding CE(SECRET).
    let mut trunc_fake_key = vec![0x08, 0x01];
    trunc_fake_key.extend_from_slice(&overlong_u64(enc_secret.len() as u64, 0));
    trunc_fake_key.extend_from_slice(&enc_secret);
    // 4) Truncated TAG_MAP with raw secret as untagged key (EOF right after key).
    let mut trunc_raw_key = vec![0x08, 0x01];
    trunc_raw_key.extend_from_slice(&overlong_u64(SECRET.len() as u64, 0));
    trunc_raw_key.extend_from_slice(SECRET.as_bytes());
    // 5) Truncated TAG_MAP with raw secret as untagged key + 0xFF trailing byte.
    let mut trunc_raw_key_tail = trunc_raw_key.clone();
    trunc_raw_key_tail.push(0xFF);

    for (label, val) in [
        ("legal-map-key", legal_map_key),
        ("strict-bytes-map-key", strict_bytes_map_key),
        ("trunc-fake-map-key", Value::Bytes(trunc_fake_key)),
        ("trunc-raw-map-key", Value::Bytes(trunc_raw_key)),
        ("trunc-raw-map-key-tail", Value::Bytes(trunc_raw_key_tail)),
    ] {
        let rec = stored("other", label, val);
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("must block map key");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }
}

#[test]
fn h4_deep_quadratic_utf8_input_is_bounded_and_fast() {
    let cred = credential();
    // Hydrogen H4 probe: nest(63, Bytes(TAG_MAP + long key full of [0x05, 0xC2, 0x80, 0x7F] + trailing 0xFF)).
    let k = 16_000usize;
    let key_len = k * 4;
    let mut blob = Vec::with_capacity(key_len + 16 + 1_048_576);
    blob.extend_from_slice(&[0x08, 0x01]);
    blob.extend_from_slice(&overlong_u64(key_len as u64, 0));
    for _ in 0..k {
        blob.extend_from_slice(&[0x05, 0xC2, 0x80, 0x7F]);
    }
    blob.push(0x05);
    blob.extend_from_slice(&overlong_u64(1_048_576, 0));
    blob.resize(blob.len() + 1_048_575, b'a');
    blob.push(0xFF);

    let rec = stored("other", "h4-quad", nest(MAX_DEPTH - 1, Value::Bytes(blob)));
    let started = std::time::Instant::now();
    let res = erase::write_gate(&cred, std::slice::from_ref(&rec), None);
    let elapsed = started.elapsed();
    let e = res.expect_err("adversarial quadratic UTF-8 must fail closed on work budget");
    assert!(is_work_limit(&e), "expected work limit, got {e:?}");
    assert!(elapsed.as_secs_f64() < 1.0, "took too long: {elapsed:?}");
}

#[test]
fn h5_malformed_target_credential_and_binary_false_positive_guards() {
    // Part 1: credential built over a malformed CE target extracts embedded scalars.
    let malformed_target = Value::Bytes(with_trailing(&Value::Str(SECRET.to_owned()), &[0xFF]));
    let cred_from_malformed = credential_over(malformed_target);
    let plain_copy = stored("other", "plain-copy", Value::Str(SECRET.to_owned()));
    assert_eq!(cred_from_malformed.hit_fields(&plain_copy).expect("scans"), vec!["x".to_owned()]);
    let e = erase::write_gate(&cred_from_malformed, std::slice::from_ref(&plain_copy), None).expect_err("refused");
    assert!(reintroduced(&e), "{e:?}");

    // Part 2: normal binary blobs starting with 0x01..=0x03 or 0x05 0x00 must not false-positive
    // even when the credential includes Bool(false/true), Int(0), and empty Str.
    let composite = credential_over(Value::List(vec![
        Value::Str(SECRET.to_owned()),
        Value::Bool(false),
        Value::Bool(true),
        Value::Int(0),
        Value::Str(String::new()),
        Value::Bytes(Vec::new()),
    ]));
    let tail = deterministic_noise(4096, 0x0102_0304);
    for (label, prefix) in [
        ("lead-0x01", &[0x01u8][..]),
        ("lead-0x02", &[0x02][..]),
        ("lead-0x03-0x00", &[0x03, 0x00][..]),
        ("lead-0x05-0x00", &[0x05, 0x00][..]),
        ("lead-0x06-0x00", &[0x06, 0x00][..]),
        ("lead-0x09-0x00", &[0x09, 0x00][..]),
    ] {
        let mut blob = prefix.to_vec();
        blob.extend_from_slice(&tail);
        let rec = stored("other", label, Value::Bytes(blob));
        assert!(composite.hit_fields(&rec).expect("scans").is_empty(), "{label} false positive");
        erase::write_gate(&composite, std::slice::from_ref(&rec), None).expect("clean binary passes");
    }

    // Part 3: 64 KiB random binary at depth 63 and 64 must not false-positive or hit Error::Limit.
    let rand64k = deterministic_noise(64 * 1024, 0x6464_6464);
    for depth in [MAX_DEPTH - 1, MAX_DEPTH] {
        let rec = stored("other", &format!("deep-rand-{depth}"), nest(depth, Value::Bytes(rand64k.clone())));
        assert!(composite.hit_fields(&rec).expect("deep 64 KiB random must not Error::Limit").is_empty());
        erase::write_gate(&composite, std::slice::from_ref(&rec), None).expect("deep 64 KiB random passes");
    }
}

#[test]
fn s1_large_16mib_tag_dense_and_random_stay_within_budget_and_time() {
    let cred = credential();
    let size = 15 * 1024 * 1024; // Within MAX_RECORD_LEN (16 MiB) with record envelope.

    // 1) Sonnet S1 tag-dense malformed (05 00 06 00 03 02 01 repeated + 0xFF):
    // must finish cleanly or fail closed on work budget within 1s (was 11.88s in 979fec5).
    let pattern = [0x05u8, 0x00, 0x06, 0x00, 0x03, 0x02, 0x01];
    let mut dense = Vec::with_capacity(size + 8);
    while dense.len() + pattern.len() < size {
        dense.extend_from_slice(&pattern);
    }
    dense.push(0xFF);
    let rec_dense = record("other", "s1-dense", Value::Bytes(dense), 0x5a);
    let t0 = std::time::Instant::now();
    match erase::write_gate(&cred, std::slice::from_ref(&rec_dense), None) {
        Ok(()) => {}
        Err(ref e) if is_work_limit(e) => {}
        Err(e) => panic!("unexpected error on tag-dense: {e:?}"),
    }
    let d_dense = t0.elapsed();
    assert!(d_dense.as_secs_f64() < 1.0, "15 MiB tag-dense took {d_dense:?}");

    // 2) 15 MiB random binary: passes cleanly within 1s.
    let rand15m = deterministic_noise(size, 0x5151_5151);
    let rec_rand = record("other", "s1-rand", Value::Bytes(rand15m), 0x5a);
    let t1 = std::time::Instant::now();
    erase::write_gate(&cred, std::slice::from_ref(&rec_rand), None).expect("15 MiB random passes");
    let d_rand = t1.elapsed();
    assert!(d_rand.as_secs_f64() < 1.0, "15 MiB random took {d_rand:?}");

    // 3) Adversarial 6-byte tag-dense (05 04 "abcd" repeated + 0xFF): hits work budget fast (< 1s).
    let pat6 = [0x05u8, 0x04, b'a', b'b', b'c', b'd'];
    let mut dense6 = Vec::with_capacity(size + 8);
    while dense6.len() + pat6.len() < size {
        dense6.extend_from_slice(&pat6);
    }
    dense6.push(0xFF);
    let rec_dense6 = record("other", "s1-dense6", Value::Bytes(dense6), 0x5a);
    let t2 = std::time::Instant::now();
    let e = erase::write_gate(&cred, std::slice::from_ref(&rec_dense6), None)
        .expect_err("adversarial 6-byte tag-dense must fail closed on work budget");
    let d_dense6 = t2.elapsed();
    assert!(is_work_limit(&e), "expected work limit, got {e:?}");
    assert!(d_dense6.as_secs_f64() < 1.0, "15 MiB dense6 took {d_dense6:?}");

    // 4) Adversarial continuation-byte flood (0x80 repeated): hits work budget fast (< 1s).
    let flood80 = vec![0x80u8; 256 * 1024];
    let rec_flood = record("other", "s1-flood80", Value::Bytes(flood80), 0x5a);
    let t3 = std::time::Instant::now();
    let e = erase::write_gate(&cred, std::slice::from_ref(&rec_flood), None)
        .expect_err("0x80 flood must fail closed on work budget");
    let d_flood = t3.elapsed();
    assert!(is_work_limit(&e), "expected work limit, got {e:?}");
    assert!(d_flood.as_secs_f64() < 1.0, "0x80 flood took {d_flood:?}");
}

/// `CE(v)` with its last byte (the last map value, `Null`) turned into
/// `0xFF`: no tag follows the last key.
fn last_byte_ff(v: &Value) -> Vec<u8> {
    let mut b = ce::encode(v).expect("inner value encodes");
    *b.last_mut().expect("not empty") = 0xFF;
    b
}

/// An untagged map key: `varint(len) || utf8`.
fn untagged_key(s: &str) -> Vec<u8> {
    let mut out = overlong_u64(s.len() as u64, 0);
    out.extend_from_slice(s.as_bytes());
    out
}

fn map_of(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Hydrogen recheck H3: a map key after the first, or after the header of
/// an empty map, followed by a byte that is no tag. Each offset stands on
/// its own: the key is found whatever the earlier keys and values are.
#[test]
fn h3_later_untagged_map_keys_followed_by_any_byte_are_scanned() {
    let cred = credential();
    let upper = SECRET.to_uppercase();

    // Recheck probe H3_map_2nd_key_0xFF.
    let second_key = last_byte_ff(&map_of(vec![("a", Value::Null), (SECRET, Value::Null)]));
    // Recheck probe H3_map0_key_0xFF: [0x08, 0x00, varint(len), SECRET, 0xFF].
    let mut map0_key = vec![0x08, 0x00];
    map0_key.extend_from_slice(&untagged_key(SECRET));
    map0_key.push(0xFF);
    // The map says 1 entry; a second one follows anyway.
    let mut count_lies = vec![0x08, 0x01, 0x01, b'a', 0x00];
    count_lies.extend_from_slice(&untagged_key(SECRET));
    count_lies.push(0xFF);
    // The first key is not UTF-8: the second key does not depend on it.
    let mut bad_first_key = vec![0x08, 0x02, 0x01, 0xFF, 0x00];
    bad_first_key.extend_from_slice(&untagged_key(SECRET));
    bad_first_key.push(0xFF);
    // The byte after the key is 0x0A, the first byte above the tags.
    let mut before_0a = second_key.clone();
    *before_0a.last_mut().expect("not empty") = 0x0A;

    let cases: Vec<(&str, Value)> = vec![
        ("map-2nd-key-0xff", Value::Bytes(second_key.clone())),
        ("map0-key-0xff", Value::Bytes(map0_key)),
        ("map-count-lies", Value::Bytes(count_lies)),
        ("map-bad-first-key", Value::Bytes(bad_first_key)),
        ("map-2nd-key-0x0a", Value::Bytes(before_0a)),
        (
            "map-3rd-key",
            Value::Bytes(last_byte_ff(&map_of(vec![
                ("a", Value::Int(1)),
                ("b", Value::Str("zz".to_owned())),
                (SECRET, Value::Null),
            ]))),
        ),
        (
            "after-list-value",
            Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::List(vec![Value::Str("q".to_owned())])), (SECRET, Value::Null)]))),
        ),
        ("after-empty-list", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::List(vec![])), (SECRET, Value::Null)])))),
        ("after-empty-map", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Map(vec![])), (SECRET, Value::Null)])))),
        ("after-bool", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Bool(true)), (SECRET, Value::Null)])))),
        ("after-num", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Num("1.5".to_owned())), (SECRET, Value::Null)])))),
        ("after-ref", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Ref("r-1".to_owned())), (SECRET, Value::Null)])))),
        (
            "after-large-bytes",
            Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Bytes(vec![0xAB; 300])), (SECRET, Value::Null)]))),
        ),
        (
            "nested-map-in-list",
            Value::Bytes(last_byte_ff(&Value::List(vec![map_of(vec![("a", Value::Null), (SECRET, Value::Null)])]))),
        ),
        ("normalized-key", Value::Bytes(last_byte_ff(&map_of(vec![("A", Value::Null), (upper.as_str(), Value::Null)])))),
        ("inside-legal-list", Value::List(vec![Value::Str("ok".to_owned()), Value::Bytes(second_key)])),
    ];
    for (label, val) in cases {
        if let Value::Bytes(b) = &val {
            assert!(ce::decode(b).is_err(), "{label}: must be malformed CE");
        }
        let rec = stored("other", label, val);
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{label}");
        assert!(cred.hits_value(&rec.fields[0].value).expect("hits_value"), "{label}");
        let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("must block the later map key");
        assert!(reintroduced(&e), "{label}: {e:?}");
    }

    // The same shapes with a harmless key pass.
    let harmless = last_byte_ff(&map_of(vec![("a", Value::Null), ("harmless_key_text", Value::Null)]));
    let mut harmless0 = vec![0x08, 0x00];
    harmless0.extend_from_slice(&untagged_key("harmless_key_text"));
    harmless0.push(0xFF);
    for (label, blob) in [("harmless-2nd", harmless), ("harmless-map0", harmless0)] {
        let rec = stored("other", label, Value::Bytes(blob));
        assert!(cred.hit_fields(&rec).expect("scans").is_empty(), "{label}");
        erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect("a harmless key passes");
    }
}

/// A target equal to a fixed schema map key of the engine's own records
/// (`actor`, `policy`, `version`, `budget` of the report) is no hit in a
/// record the engine alone writes; a user record, a control table, and
/// malformed bytes still hit on it.
#[test]
fn engine_schema_map_keys_are_key_positions_only_in_engine_tables() {
    for word in ["actor", "policy", "Actor", "version", "budget"] {
        let cred = credential_over(Value::Str(word.to_owned()));
        let key = word.to_lowercase();
        let schema_map = map_of(vec![(key.as_str(), Value::Int(1))]);
        // The engine's own records: no hit, the write gate passes.
        for table in ["_reports", "_claims", "_sessions", "_grants", "_reverts"] {
            for val in [schema_map.clone(), bytes_of(&schema_map)] {
                let rec = stored(table, "sys", val);
                assert!(cred.hit_fields(&rec).expect("scans").is_empty(), "{word} in {table}");
                erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect("a schema key of an engine record passes");
            }
        }
        // A user record, a control table a local write may change: hit.
        for table in ["other", "_policy", "_guard", "_schema", "_actors"] {
            let rec = stored(table, "user", schema_map.clone());
            assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()], "{word} in {table}");
            let e = erase::write_gate(&cred, std::slice::from_ref(&rec), None).expect_err("a user map key hits");
            assert!(reintroduced(&e), "{word} in {table}: {e:?}");
        }
        // A string value equal to the word still hits in an engine record.
        let value_rec = stored("_reports", "value", map_of(vec![("note", Value::Str(key.clone()))]));
        assert_eq!(cred.hit_fields(&value_rec).expect("scans"), vec!["x".to_owned()], "{word} as a value");
        // A key read from malformed bytes is no schema key: hit.
        let malformed = stored("_reports", "malformed", Value::Bytes(last_byte_ff(&map_of(vec![("a", Value::Null), (key.as_str(), Value::Null)]))));
        assert_eq!(cred.hit_fields(&malformed).expect("scans"), vec!["x".to_owned()], "{word} in malformed bytes");
        // Without a table, a map key is compared like any string.
        assert!(cred.hits_value(&schema_map).expect("hits_value"), "{word}");
    }

    // A key outside the fixed schema hits even in an engine record.
    let cred = credential();
    let rec = stored("_reports", "other-key", map_of(vec![(SECRET, Value::Int(1))]));
    assert_eq!(cred.hit_fields(&rec).expect("scans"), vec!["x".to_owned()]);
}

/// Structured binary of the four shapes of the second recheck, cut to
/// `len` bytes and ended by `0xFF` so it is never a whole `CE` value.
fn structured(shape: &str, len: usize) -> Vec<u8> {
    let mut b = Vec::with_capacity(len + 32);
    let mut i: u32 = 0;
    while b.len() < len {
        match shape {
            "counters" => b.extend_from_slice(&(i % 100).to_le_bytes()),
            "index" => b.extend_from_slice(&i.to_le_bytes()),
            "strings" => {
                b.extend_from_slice(format!("name-{i}").as_bytes());
                b.push(0);
            }
            _ => {
                let mut block = [0u8; 16];
                block[i as usize % 16] = (i % 50) as u8 + 1;
                b.extend_from_slice(&block);
            }
        }
        i += 1;
    }
    b.truncate(len - 1);
    b.push(0xFF);
    b
}

const SHAPES: [&str; 4] = ["counters", "index", "strings", "sparse"];

/// Small counters, an index, a NUL-terminated string table, and sparse
/// zero-filled data, 1 KiB to 15 MiB: the write gate passes them, the
/// residue scan proves them clean, and each can be a target.
#[test]
fn structured_binaries_stay_within_the_work_budget() {
    let cred = credential();
    for shape in SHAPES {
        for len in [1 << 10, 2 << 10, 4 << 10, 64 << 10, 1 << 20, 15 << 20] {
            let blob = structured(shape, len);
            assert!(ce::decode(&blob).is_err(), "{shape} {len}: must be malformed CE");
            let rec = record("other", shape, Value::Bytes(blob.clone()), 0x5a);
            let t = std::time::Instant::now();
            erase::write_gate(&cred, std::slice::from_ref(&rec), None).unwrap_or_else(|e| panic!("{shape} {len}: {e:?}"));
            let took = t.elapsed();
            assert!(took.as_secs_f64() < 2.0, "{shape} {len} took {took:?}");
            assert_eq!(cred.residue_fields(&rec).expect("scans"), (vec![], vec![]), "{shape} {len}");
            if len <= 1 << 20 {
                credential_over(Value::Bytes(blob));
            }
        }
    }
}

/// Adversarial 15 MiB inputs finish or fail closed within 2 seconds; the
/// write gate names what to do.
#[test]
fn adversarial_blobs_fail_closed_within_two_seconds() {
    let cred = credential();
    let size = 15 << 20;
    let pattern = |pat: &[u8]| {
        let mut v = Vec::with_capacity(size + 1);
        while v.len() + pat.len() < size {
            v.extend_from_slice(pat);
        }
        v.push(0xFF);
        v
    };
    let mut under_cap = vec![0x06, 0x7F];
    under_cap.extend_from_slice(&[0xFF; 127]);
    let mut str_cap = vec![0x05, 0x7F];
    str_cap.extend(std::iter::repeat_n(b'a', 127));
    let mut gray = Vec::new();
    for i in 0..64u8 {
        gray.push(1 + i % 40);
    }
    for (label, blob) in [
        ("dense6", pattern(&[0x05, 0x04, b'a', b'b', b'c', b'd'])),
        ("null-key-ff", pattern(&[0x00, 0x05, b'a', b'b', b'c', b'd', b'e', 0xFF])),
        ("tag-dense", pattern(&[0x05, 0x00, 0x06, 0x00, 0x03, 0x02, 0x01])),
        ("bytes-127", pattern(&under_cap)),
        ("str-127", pattern(&str_cap)),
        ("dark-gray", pattern(&gray)),
        ("utf8-quad", pattern(&[0x05, 0xC2, 0x80, 0x01])),
    ] {
        let rec = record("other", label, Value::Bytes(blob), 0x5a);
        let t = std::time::Instant::now();
        let res = erase::write_gate(&cred, std::slice::from_ref(&rec), None);
        let took = t.elapsed();
        assert!(took.as_secs_f64() < 2.0, "{label} took {took:?}");
        match res {
            Ok(()) => {}
            Err(Error::Limit { what, .. }) => {
                assert_eq!(what, erase::GATE_WORK, "{label}");
                assert!(what.contains("finish the purge"), "{label}: {what}");
            }
            Err(e) => panic!("{label}: {e:?}"),
        }
    }
}

/// Third recheck N1: a target too costly to scan still gives a credential:
/// its whole value and the scalars read within the budget, not the ones
/// past it.
#[test]
fn a_target_too_costly_to_scan_still_gives_a_credential() {
    let mut padded = Vec::new();
    while padded.len() < 1 << 20 {
        padded.extend_from_slice(&[0x05, 0x04, b'a', b'b', b'c', b'd']);
    }
    padded.extend_from_slice(&ce::encode(&Value::Str(SECRET.to_owned())).expect("enc"));
    padded.push(0xFF);
    let cred = credential_over(Value::Bytes(padded.clone()));
    let copy = stored("other", "copy", Value::Bytes(padded));
    let e = erase::write_gate(&cred, std::slice::from_ref(&copy), None).expect_err("the whole value is recorded");
    assert!(reintroduced(&e), "{e:?}");
    let early = stored("other", "early", Value::Str("abcd".to_owned()));
    assert_eq!(cred.hit_fields(&early).expect("scans"), vec!["x".to_owned()], "a scalar read within the budget");
    let late = stored("other", "late", Value::Str(SECRET.to_owned()));
    assert!(cred.hit_fields(&late).expect("scans").is_empty(), "a scalar past the budget is not recorded (module docs)");
}

/// A one-field record of `table` that stores, its field named `field`.
fn stored_in(table: &str, field: &str, value: Value) -> Record {
    let rec = Record { table: table.to_owned(), id: "sys".to_owned(), fields: vec![Field { name: field.to_owned(), nonce: [0x5a; 16], value }] };
    let bytes = rec.encode().expect("the record encodes");
    assert_eq!(Record::decode(&bytes).expect("the record decodes"), rec);
    rec
}

/// Fourth recheck N2-a: a confirmation's `max_severity`, a reserved actor
/// as a session's, grant's, suspension's, or adoption's actor, and the kind
/// of a suspension or adoption are key positions; the same word elsewhere
/// still hits.
#[test]
fn confirmation_severity_reserved_actors_and_kinds_are_key_positions() {
    let two = |table: &str, a: (&str, Value), b: (&str, Value)| Record {
        table: table.to_owned(),
        id: "sys".to_owned(),
        fields: vec![
            Field { name: a.0.to_owned(), nonce: [0x5a; 16], value: a.1 },
            Field { name: b.0.to_owned(), nonce: [0x5b; 16], value: b.1 },
        ],
    };
    let sv = |t: &str| Value::Str(t.to_owned());
    let severity = |kind: &str| two("_claims", ("kind", sv(kind)), ("body", Value::Map(vec![("max_severity".to_owned(), sv("high"))])));
    let none: Vec<String> = Vec::new();
    let cases: Vec<(&str, Record, Vec<String>)> = vec![
        ("high", severity("confirm"), none.clone()),
        ("High", severity("confirm"), none.clone()),
        ("high", severity("note"), vec!["body".to_owned()]),
        ("owner", stored_in("_sessions", "actor", sv("owner")), none.clone()),
        ("owner", stored_in("_grants", "actor", sv("owner")), none.clone()),
        ("owner", stored_in("_grants", "issued_by", sv("owner")), none.clone()),
        ("owner", stored_in("_suspends", "by", sv("owner")), none.clone()),
        ("owner", stored_in("_adopts", "by", sv("owner")), none.clone()),
        ("suspend", stored_in("_suspends", "kind", sv("suspend")), none.clone()),
        ("write", stored_in("_adopts", "kind", sv("write")), none.clone()),
        ("owner", stored_in("_grants", "scope", sv("owner")), vec!["scope".to_owned()]),
        ("suspend", stored_in("_suspends", "reason", sv("suspend")), vec!["reason".to_owned()]),
        ("write", stored_in("_adopts", "field", sv("write")), vec!["field".to_owned()]),
        ("suspend", stored_in("other", "kind", sv("suspend")), vec!["kind".to_owned()]),
        ("alice-ops", stored_in("_sessions", "actor", sv("alice-ops")), vec!["actor".to_owned()]),
    ];
    for (word, rec, want) in cases {
        let cred = credential_over(Value::Str(word.to_owned()));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), want, "{word} in {}", rec.table);
    }
}

/// Engine codes are key positions only where the engine writes them: a
/// session header's `kind`; a claim's engine `kind`, reserved `actor`, and
/// subject tag. The same word in any other field of the same records, in
/// a user record, or in a control table still hits.
#[test]
fn engine_codes_are_key_positions_only_at_their_fixed_fields() {
    let tag_subject = |tag: &str| Value::List(vec![Value::Str(tag.to_owned()), Value::Bytes(vec![7; 32])]);
    let cases: [(&str, &str, &str, Value); 5] = [
        ("maintenance", "_sessions", "kind", Value::Str("maintenance".to_owned())),
        ("purge", "_claims", "kind", Value::Str("purge".to_owned())),
        ("Purge", "_claims", "kind", Value::Str("purge".to_owned())),
        ("owner", "_claims", "actor", Value::Str("owner".to_owned())),
        ("change", "_claims", "subject", tag_subject("change")),
    ];
    for (word, table, field, value) in cases {
        let cred = credential_over(Value::Str(word.to_owned()));
        let at_code = stored_in(table, field, value.clone());
        assert!(cred.hit_fields(&at_code).expect("scans").is_empty(), "{word} at {table}.{field}");
        let lower = Value::Str(word.to_lowercase());
        let hit = vec!["x".to_owned()];
        for (t, f, v) in [
            (table, "x", lower.clone()),
            ("_sessions", "scope", lower.clone()),
            ("_sessions", "instruction_ref", lower.clone()),
            ("_claims", "body", Value::Map(vec![("reason".to_owned(), lower.clone())])),
            ("other", field, value.clone()),
            ("_policy", field, value.clone()),
        ] {
            let rec = stored_in(t, f, v);
            let want: Vec<String> = if f == "x" { hit.clone() } else { vec![f.to_owned()] };
            assert_eq!(cred.hit_fields(&rec).expect("scans"), want, "{word} at {t}.{f}");
        }
        // Raw bytes holding the word, and the word read from malformed bytes, still hit.
        let raw = stored_in(table, field, Value::Bytes(word.to_lowercase().into_bytes()));
        assert_eq!(cred.hit_fields(&raw).expect("scans"), vec![field.to_owned()], "{word} as raw bytes");
        let mut malformed = ce::encode(&lower).expect("enc");
        malformed.push(0xFF);
        let rec = stored_in(table, field, Value::Bytes(malformed));
        assert_eq!(cred.hit_fields(&rec).expect("scans"), vec![field.to_owned()], "{word} in malformed bytes");
    }
}

// ---------------------------------------------------------------- table names and record ids at their places

/// A target value that is also a table name or record id.
const KEY: &str = "zq-key-place-77";

/// A credential over the target value [`KEY`] that records [`KEY`] as a
/// table name or record id when `keyed`.
fn key_credential(keyed: bool) -> ScanCredential {
    let mut c = credential_over(Value::Str(KEY.to_owned()));
    if keyed {
        c.add_key(KEY).expect("key");
    }
    c
}

fn sv(t: &str) -> Value {
    Value::Str(t.to_owned())
}

fn row(table: &str, id: &str, fields: Vec<(&str, Value)>) -> Record {
    let rec = Record {
        table: table.to_owned(),
        id: id.to_owned(),
        fields: fields
            .into_iter()
            .zip(0x60u8..)
            .map(|((name, value), n)| Field { name: name.to_owned(), nonce: [n; 16], value })
            .collect(),
    };
    let bytes = rec.encode().expect("the record encodes");
    assert_eq!(Record::decode(&bytes).expect("the record decodes"), rec);
    rec
}

/// Checks `rec` against [`KEY`]: with the key recorded it hits exactly in
/// `want`; without it, every case hits somewhere (the place is scanned,
/// and only the recorded key exempts it).
fn check_key_case(label: &str, rec: &Record, want: &[&str]) {
    let want: Vec<String> = want.iter().map(|s| (*s).to_owned()).collect();
    assert_eq!(key_credential(true).hit_fields(rec).expect("scans"), want, "{label}: with the key recorded");
    assert!(!key_credential(false).hit_fields(rec).expect("scans").is_empty(), "{label}: without the key the place hits");
}

/// The `_guard` rows that keep table names (`groups`, `protected`, and an
/// invariant rule's `table` and `target`) do not hit at those places when
/// the table name is a recorded key; their field names, a lexicon term,
/// and the same shape in another row or control table still hit.
#[test]
fn guard_rows_keep_table_names_at_their_table_places_only() {
    let l = Value::List;
    let cases: Vec<(&str, Record, Vec<&str>)> = vec![
        ("groups table", row("_guard", "groups", vec![("tables", l(vec![l(vec![sv(KEY), l(vec![sv("f")])])]))]), vec![]),
        ("protected table", row("_guard", "protected", vec![("fields", l(vec![l(vec![sv(KEY), sv("f")])]))]), vec![]),
        (
            "rule table and target",
            row(
                "_guard",
                "inv-r1",
                vec![("field", sv("f")), ("kind", sv("ref_exists")), ("strength", sv("soft")), ("table", sv(KEY)), ("target", sv(KEY))],
            ),
            vec![],
        ),
        ("groups field", row("_guard", "groups", vec![("tables", l(vec![l(vec![sv("t"), l(vec![sv(KEY)])])]))]), vec!["tables"]),
        ("protected field", row("_guard", "protected", vec![("fields", l(vec![l(vec![sv("t"), sv(KEY)])]))]), vec!["fields"]),
        (
            "rule field",
            row("_guard", "inv-r1", vec![("field", sv(KEY)), ("kind", sv("not_empty")), ("strength", sv("soft")), ("table", sv("t"))]),
            vec!["field"],
        ),
        ("lexicon term", row("_guard", "lexicon", vec![("terms", l(vec![sv(KEY)]))]), vec!["terms"]),
        ("tables of another row", row("_guard", "detectors", vec![("tables", l(vec![l(vec![sv(KEY), l(vec![])])]))]), vec!["tables"]),
        ("table of a non-rule row", row("_guard", "limits", vec![("table", sv(KEY))]), vec!["table"]),
        ("groups shape in _policy", row("_policy", "groups", vec![("tables", l(vec![l(vec![sv(KEY), l(vec![])])]))]), vec!["tables"]),
    ];
    for (label, rec, want) in cases {
        check_key_case(label, &rec, &want);
    }
}

/// Every place of a report body that holds a table name or record id
/// (module docs of `guard::erase`) is a key place: with the key recorded
/// it does not hit. The report's data places (actor, instruction
/// reference, a fields row's field name, a sample's field, a reason
/// object's field target) still hit.
#[test]
fn report_keys_are_key_places_and_report_data_still_hits() {
    use cretula::guard::{
        Drift, DriftRow, Entry, FieldRow, GroupKey, GroupRow, Op, OpArgs, OpKind, PolicyRoots, ReasonInstance, ReasonRow, Report,
        Sample, Severity, decode_report, encode_report,
    };
    let h = |b: u8| Hash([b; 32]);
    let body = |f: &dyn Fn(&mut Report)| {
        let mut r = Report::new(Op::plain(OpKind::Work, Entry::Commit), h(3), "actor-a", "test:ref", PolicyRoots::default(), h(4), h(5), h(6));
        f(&mut r);
        let b = encode_report(&r).expect("the report encodes");
        decode_report(&b).expect("the report decodes");
        stored_in("_reports", "body", Value::Bytes(b))
    };
    let group = |t: &str| GroupRow {
        group: GroupKey::new(t, Some(Vec::new())),
        before: 0,
        inserted: 1,
        changed: 0,
        removed: 0,
        moved_in: 0,
        after: 1,
    };
    let reason = |code: &str, table: &str, target: Option<&str>, raw: Severity, samples: Vec<Sample>| ReasonRow {
        instance: ReasonInstance::new(code, Some(table), None, target).expect("instance"),
        raw,
        waived: raw,
        effective: raw,
        count: 1,
        samples,
    };
    let field_row = |table: &str, field: &str| FieldRow {
        table: table.to_owned(),
        field: field.to_owned(),
        baseline: 1,
        cleared: 1,
        shrunk: 0,
        changed: 0,
    };
    let op = |kind: OpKind, params: Vec<Hash>, entry: Entry, args: OpArgs| Op { kind, params, entry, args };
    type Edit = Box<dyn Fn(&mut Report)>;
    let keys: Vec<(&str, Edit)> = vec![
        ("groups table", Box::new(move |r: &mut Report| r.groups = vec![group(KEY)])),
        ("fields table", Box::new(move |r: &mut Report| r.fields = vec![field_row(KEY, "f")])),
        (
            "drift groups table",
            Box::new(move |r: &mut Report| {
                r.drift = Some(Drift {
                    baseline: h(8),
                    groups: vec![DriftRow {
                        group: GroupKey::new(KEY, Some(Vec::new())),
                        base_count: 1,
                        cumulative: 1,
                    }],
                });
            }),
        ),
        ("reason table", Box::new(move |r: &mut Report| r.reasons = vec![reason("a5-duplicate-exact", KEY, None, Severity::Low, Vec::new())])),
        (
            "reason control target",
            Box::new(move |r: &mut Report| r.reasons = vec![reason("a10-rule-tightened", "_actors", Some(KEY), Severity::High, Vec::new())]),
        ),
        (
            "sample table",
            Box::new(move |r: &mut Report| r.reasons = vec![reason("a5-duplicate-exact", "t", None, Severity::Low, vec![Sample::new(KEY, "i", None)])]),
        ),
        (
            "sample id",
            Box::new(move |r: &mut Report| r.reasons = vec![reason("a5-duplicate-exact", "t", None, Severity::Low, vec![Sample::new("t", KEY, None)])]),
        ),
        (
            "restore-at table",
            Box::new(move |r: &mut Report| {
                r.op = op(OpKind::Work, Vec::new(), Entry::RestoreAt, OpArgs::RestoreAt { at_ms: 1, keys: vec![(KEY.to_owned(), "i".to_owned())] });
            }),
        ),
        (
            "restore-at id",
            Box::new(move |r: &mut Report| {
                r.op = op(OpKind::Work, Vec::new(), Entry::RestoreAt, OpArgs::RestoreAt { at_ms: 1, keys: vec![("t".to_owned(), KEY.to_owned())] });
            }),
        ),
        (
            "undelete id",
            Box::new(move |r: &mut Report| r.op = op(OpKind::Work, Vec::new(), Entry::Undelete, OpArgs::Undelete(vec![("t".to_owned(), KEY.to_owned(), h(9))]))),
        ),
        (
            "revert batch id",
            Box::new(move |r: &mut Report| {
                r.op = op(
                    OpKind::Revert,
                    vec![h(9)],
                    Entry::RevertSessions,
                    OpArgs::RevertBatch {
                        sessions: vec![h(9)],
                        records: vec![("t".to_owned(), KEY.to_owned())],
                        last: true,
                    },
                );
            }),
        ),
    ];
    for (label, f) in &keys {
        check_key_case(label, &body(f.as_ref()), &[]);
    }
    let data: Vec<(&str, Edit)> = vec![
        ("actor", Box::new(|r: &mut Report| r.actor = KEY.to_owned())),
        ("instruction reference", Box::new(|r: &mut Report| r.instruction_ref = KEY.to_owned())),
        ("fields field", Box::new(move |r: &mut Report| r.fields = vec![field_row("t", KEY)])),
        (
            "sample field",
            Box::new(move |r: &mut Report| r.reasons = vec![reason("a5-duplicate-exact", "t", None, Severity::Low, vec![Sample::new("t", "i", Some(KEY))])]),
        ),
        ("reason field target", Box::new(move |r: &mut Report| r.reasons = vec![reason("a3-fields-cleared", "t", Some(KEY), Severity::Low, Vec::new())])),
    ];
    for (label, f) in &data {
        check_key_case(label, &body(f.as_ref()), &["body"]);
    }
}
