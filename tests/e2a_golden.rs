// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Golden vectors for candidate format 1. A change to any hash rule, the
//! record encoding, the masked form, the node encoding, or the tree shape
//! turns this test red. Change the vectors only together with the format
//! version.

#![cfg(feature = "build")]

use cretula::Hash;
use cretula::ce::{self, Value};
use cretula::hash::sha256::sha256;
use cretula::hashing::{self, db_root, level};
use cretula::prolly;
use cretula::record::{self, Field, Record};

fn hex(b: &[u8]) -> String {
    Hash(sha256(b)).to_hex()
}

fn nonce(seed: u8) -> [u8; 16] {
    let mut n = [0u8; 16];
    for (i, b) in n.iter_mut().enumerate() {
        *b = seed.wrapping_mul(16).wrapping_add(i as u8);
    }
    n
}

fn sample() -> Record {
    let values: Vec<(&str, Value)> = vec![
        ("_origin", Value::Str("9c1e2b7a04d1".into())),
        ("kind", Value::Str("stall.snag".into())),
        ("cc", Value::List(vec![Value::Str("ie".into())])),
        ("weight", Value::Int(3)),
        ("ratio", Value::Num("1.50".into())),
        ("body.text", Value::Str("Hang on, the code went to my old phone.\nLet me find it.".into())),
        (
            "sources",
            Value::List(vec![
                Value::Map(vec![
                    ("_k".into(), Value::Str("9c1e2b7a04d1-1".into())),
                    ("url".into(), Value::Str("https://example.org/guide".into())),
                    ("supports".into(), Value::Str("yes".into())),
                ]),
                Value::Str("loose".into()),
            ]),
        ),
        ("flags", Value::Map(vec![("b".into(), Value::Bool(true)), ("a".into(), Value::Null)])),
        ("raw", Value::Bytes(vec![0, 255])),
        ("see", Value::Ref("stall.snag:gb-ie:s002".into())),
    ];
    let mut r = Record::new("stall", "stall.snag:gb-ie:s001");
    for (i, (name, value)) in values.into_iter().enumerate() {
        r.fields.push(Field {
            name: name.into(),
            nonce: nonce(i as u8),
            value,
        });
    }
    r
}

fn tree_entries(n: u32) -> Vec<(Vec<u8>, Hash)> {
    (0..n).map(|i| (format!("k{i:05}").into_bytes(), Hash(sha256(&i.to_le_bytes())))).collect()
}

/// 1,500 keys of level 0 from a fixed prefix: one run with forced cuts.
fn forced_run() -> Vec<(Vec<u8>, Hash)> {
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < 1500 {
        let k = format!("low{i:08}").into_bytes();
        i += 1;
        if level(&k) == 0 {
            out.push((k, Hash(sha256(&i.to_le_bytes()))));
        }
    }
    out
}

#[test]
fn golden_vectors() {
    // Spelled-out preimages, independent of the hashing module.
    let n0 = nonce(0);
    let mut pre = Vec::from(&b"cretula/v1/vcommit\0"[..]);
    pre.extend_from_slice(&n0);
    pre.extend_from_slice(&[0x05, 0x05]);
    pre.extend_from_slice(b"hello");
    let commit = Hash(sha256(&pre));
    assert_eq!(hashing::vcommit_value(&n0, &Value::Str("hello".into())).expect("v"), commit);
    let mut pre = Vec::from(&b"cretula/v1/field\0\x04name"[..]);
    pre.extend_from_slice(&commit.0);
    let leaf = Hash(sha256(&pre));
    assert_eq!(hashing::field_leaf("name", &commit), leaf);
    let mut pre = Vec::from(&b"cretula/v1/record\0t\0i\0\x01"[..]);
    pre.extend_from_slice(&leaf.0);
    assert_eq!(hashing::record_hash("t", "i", &[leaf]), Hash(sha256(&pre)));
    let mut pre = Vec::from(&b"cretula/v1/record\0t\0i\0\x00"[..]);
    pre.extend_from_slice(&[0; 32]);
    assert_eq!(Record::new("t", "i").hash().expect("empty"), Hash(sha256(&pre)));
    assert_eq!(prolly::empty_root(), Hash(sha256(b"cretula/v1/node\0\x00")));

    let r = sample();
    let full = r.encode().expect("encode");
    let masked = r.mask().expect("mask").encode().expect("masked");
    let small = prolly::build(&tree_entries(3)).expect("small");
    let big = prolly::build(&tree_entries(5000)).expect("big");
    let other = prolly::build(&tree_entries(40)).expect("other");
    let run = prolly::build(&forced_run()).expect("run");
    let actual: Vec<(&str, String)> = vec![
        ("vcommit(nonce 0, str hello)", commit.to_hex()),
        ("level(stall.snag:gb-ie:s001)", level(b"stall.snag:gb-ie:s001").to_string()),
        ("ce of {b, a} keeps order", hex(&ce::encode(&r.fields[7].value).expect("ce"))),
        ("record full bytes sha256", hex(&full)),
        ("record full bytes len", full.len().to_string()),
        ("record hash", r.hash().expect("hash").to_hex()),
        ("record masked bytes sha256", hex(&masked)),
        ("record masked bytes len", masked.len().to_string()),
        ("content hash without _origin", r.content_hash(&|n: &str| n != "_origin").expect("c").to_hex()),
        ("merge nonce of nonce 1 and 2", Hash(sha256(&record::merge_nonce(&nonce(1), &nonce(2)))).to_hex()),
        ("empty root", prolly::empty_root().to_hex()),
        ("3-entry leaf bytes sha256", hex(&small.nodes[0].1)),
        ("3-entry root", small.root.to_hex()),
        ("5000-entry root", big.root.to_hex()),
        ("5000-entry node count", big.nodes.len().to_string()),
        ("1500-entry forced run root", run.root.to_hex()),
        ("1500-entry forced run node count", run.nodes.len().to_string()),
        (
            "db root",
            db_root(&[("b", other.root), ("a", big.root), ("empty", prolly::empty_root())])
                .expect("db")
                .to_hex(),
        ),
    ];
    let expected: &[(&str, &str)] = &[
        ("vcommit(nonce 0, str hello)", "ac7ca13d9a67c2e3210dab5a7c06b4b281babed72418b27452d844044c644e6f"),
        ("level(stall.snag:gb-ie:s001)", "0"),
        ("ce of {b, a} keeps order", "cb89d3178940a2c01da675a8f2086004f6304d18234cc90e1af4eb1c3e00055d"),
        ("record full bytes sha256", "cdc9c7ac58e663b40f780b668b4a2dc6613ceb005ff3c12f0699ceb9c2efb12a"),
        ("record full bytes len", "468"),
        ("record hash", "395046c98bc056be2726fa254412b80e79c990c4956b185295314d1c8fbabfbb"),
        ("record masked bytes sha256", "8c94efc35616e69122a2f5a90f167284c38d346c97472fc7b99342b96424001d"),
        ("record masked bytes len", "411"),
        ("content hash without _origin", "e7161233b0f49069626565de249e1da445a977feb0d1897349ad74c1563d2408"),
        ("merge nonce of nonce 1 and 2", "c322cc77e7230ab064b0c53722cbf97f610d87fb430ede779c25e6cc23a131c4"),
        ("empty root", "8a30a23ee4b8887b81f48fda2188bd0087907b343d78d2fb4e56f1a8e51ef7fc"),
        ("3-entry leaf bytes sha256", "b7bc2e72abf45823266657fc14e4a1da0af7f5292ec13a8192005629b9336a07"),
        ("3-entry root", "12d9bc1bee123387ab3b1bf514c1bc5255d519393db939d1fa4241d9b53ab407"),
        ("5000-entry root", "9144447c63f660ba0221570677da6a5cff61ec1fb810e49c30d920ddfc83b4ee"),
        ("5000-entry node count", "170"),
        ("1500-entry forced run root", "08c60ef3c45cd2f4adf48b25ca34e35ee75bb77d92072f02f84ed2d75af8f772"),
        ("1500-entry forced run node count", "4"),
        ("db root", "fb7a5065805abfc5ec04de994d45681df23c55b96f9a4a276eca05d2137a4eb1"),
    ];
    assert_eq!(actual.len(), expected.len());
    let mut bad = Vec::new();
    for ((name, got), (ename, want)) in actual.iter().zip(expected) {
        assert_eq!(name, ename);
        if got != want {
            bad.push(format!("        (\"{name}\", \"{got}\"),"));
        }
    }
    assert!(bad.is_empty(), "golden vectors differ; actual values:\n{}", bad.join("\n"));
}
