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
