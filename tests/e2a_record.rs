// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Record encoding, nonces, element keys, the masked form, and the storage
//! glue.

#![cfg(feature = "build")]

use cretula::ce::{self, Value};
use cretula::hashing;
use cretula::rand::SplitMix64;
use cretula::record::{self, Field, Limits, Masked, Nonce, Record};
use cretula::{Error, Hash};

fn nonce(rng: &mut SplitMix64) -> Nonce {
    let mut s = [0u8; 16];
    s[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
    s[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
    s
}

fn field(name: &str, nonce: Nonce, value: Value) -> Field {
    Field {
        name: name.into(),
        nonce,
        value,
    }
}

fn secret(rng: &mut SplitMix64) -> String {
    format!("SECRET-{:016x}", rng.next_u64())
}

pub fn random_value(rng: &mut SplitMix64, depth: u32, seq: &mut u64) -> Value {
    let pick = if depth > 2 { rng.next_below(7) } else { rng.next_below(11) };
    match pick {
        0 => Value::Null,
        1 => Value::Bool(rng.next_below(2) == 0),
        2 => Value::Int(rng.next_u64() as i64),
        3 => Value::Num("-12.50e+3".into()),
        4 => Value::Str(secret(rng)),
        5 => Value::Bytes(secret(rng).into_bytes()),
        6 => Value::Ref(secret(rng)),
        7 => Value::List(vec![
            Value::Int(rng.next_u64() as i64),
            Value::Str(secret(rng)),
            Value::List(vec![Value::Null]),
        ]),
        8 | 9 => {
            // A list of maps, possibly mixed with scalars: every map element
            // carries its element key.
            let items = (0..rng.next_below(4))
                .map(|_| {
                    if rng.next_below(4) == 0 {
                        return Value::Int(1);
                    }
                    *seq += 1;
                    Value::Map(vec![
                        ("url".into(), random_value(rng, depth + 1, seq)),
                        ("_k".into(), Value::Str(record::element_key("9c1e2b7a04d1", *seq).expect("key"))),
                    ])
                })
                .collect();
            Value::List(items)
        }
        _ => Value::Map(vec![
            ("b".into(), random_value(rng, depth + 1, seq)),
            ("a".into(), random_value(rng, depth + 1, seq)),
        ]),
    }
}

pub fn random_record(rng: &mut SplitMix64) -> Record {
    let mut r = Record::new("stall", &format!("stall.snag:{}", rng.next_below(1000)));
    let mut seq = 0;
    for i in 0..rng.next_below(12) {
        let n = nonce(rng);
        r.fields.push(field(&format!("f{i}"), n, random_value(rng, 0, &mut seq)));
    }
    r
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The masked form hashes like the full form, through every path, and
/// keeps no value bytes and no nonce. Decoding keeps map order.
#[test]
fn masked_hash_equals_full() {
    let mut rng = SplitMix64::new(11);
    for _ in 0..2000 {
        let r = random_record(&mut rng);
        let full = r.encode().expect("encode");
        let h = r.hash().expect("hash");
        assert_eq!(record::hash_full(&full).expect("hash_full"), h);
        assert_eq!(Record::decode(&full).expect("decode"), r);
        let m = r.mask().expect("mask");
        assert_eq!(m.hash(), h);
        let mbytes = m.encode().expect("encode masked");
        assert_eq!(record::mask_bytes(&full).expect("mask_bytes"), mbytes);
        assert_eq!(record::hash_masked(&mbytes).expect("hash_masked"), h);
        assert_eq!(Masked::decode(&mbytes).expect("decode masked"), m);
        assert!(!contains(&mbytes, b"SECRET-"));
        for f in &r.fields {
            assert!(!contains(&mbytes, &f.nonce));
            assert!(contains(&full, &f.nonce));
        }
        let is_content = |n: &str| n != "f0";
        assert_eq!(r.content_hash(&is_content).expect("content"), m.content_hash(&is_content));
        assert!(record::hash_masked(&full).is_err());
        assert!(record::hash_full(&mbytes).is_err());
    }
}

/// A masked form with a renamed field, a dropped field, or inner Merkle
/// hashes passed off as leaves does not verify against the record hash.
#[test]
fn masked_names_and_count_are_bound() {
    let mut rng = SplitMix64::new(4);
    let mut r = Record::new("t", "id");
    for name in ["a", "b", "c", "d"] {
        r.fields.push(field(name, nonce(&mut rng), Value::Str(name.into())));
    }
    let h = r.hash().expect("hash");
    let m = r.mask().expect("mask");
    let mut renamed = m.clone();
    renamed.fields[1].0 = "z".into();
    assert_ne!(renamed.hash(), h);
    let mut dropped = m.clone();
    dropped.fields.pop();
    assert_ne!(dropped.hash(), h);
    let leaves: Vec<Hash> = m.fields.iter().map(|(n, c)| hashing::field_leaf(n, c)).collect();
    let inner = |a: &Hash, b: &Hash| {
        let mut x = Vec::from(hashing::DOMAIN_MERKLE);
        x.extend_from_slice(&a.0);
        x.extend_from_slice(&b.0);
        Hash(cretula::hash::sha256::sha256(&x))
    };
    let (l, rr) = (inner(&leaves[0], &leaves[1]), inner(&leaves[2], &leaves[3]));
    assert_eq!(hashing::merkle_root(&[l, rr]), hashing::merkle_root(&leaves), "same Merkle root");
    assert_ne!(hashing::record_hash("t", "id", &[l, rr]), h, "leaf count tells them apart");
}

/// Nonce rules: unchanged values keep their nonce, changed and new fields
/// get fresh ones, so changing a meta field leaves the content hash alone.
#[test]
fn nonce_rules() {
    let mut counter = 0u8;
    let mut fresh = || {
        counter += 1;
        Ok([counter; 16])
    };
    let v1 = Record::from_values(
        "t",
        "id",
        vec![("body".into(), Value::Str("x".into())), ("note".into(), Value::Str("meta".into()))],
        None,
        &mut fresh,
    )
    .expect("v1");
    assert_eq!(v1.fields[0].nonce, [1; 16]);
    assert_eq!(v1.fields[1].nonce, [2; 16]);
    let v2 = Record::from_values(
        "t",
        "id",
        vec![
            ("body".into(), Value::Str("x".into())),
            ("note".into(), Value::Str("meta changed".into())),
            ("extra".into(), Value::Int(1)),
        ],
        Some(&v1),
        &mut fresh,
    )
    .expect("v2");
    assert_eq!(v2.fields[0].nonce, [1; 16], "unchanged value keeps its nonce");
    assert_eq!(v2.fields[1].nonce, [3; 16], "changed value gets a new nonce");
    assert_eq!(v2.fields[2].nonce, [4; 16], "new field gets a new nonce");
    let content = |n: &str| n == "body";
    assert_eq!(v1.content_hash(&content).expect("c"), v2.content_hash(&content).expect("c"));
    assert_ne!(v1.hash().expect("h"), v2.hash().expect("h"));
    // The same value with another nonce is another record version.
    let mut other = v1.clone();
    other.fields[0].nonce = [9; 16];
    assert_ne!(other.content_hash(&content).expect("c"), v1.content_hash(&content).expect("c"));
    // A fresh-nonce failure is passed on.
    let mut failing = || Err(Error::invalid("no random"));
    assert!(Record::from_values("t", "id", vec![("a".into(), Value::Null)], None, &mut failing).is_err());
    #[cfg(unix)]
    {
        let a = record::os_nonce().expect("os nonce");
        let b = record::os_nonce().expect("os nonce");
        assert_ne!(a, b);
    }
    // A missing or short random source is an error, never a fallback value.
    let missing = std::env::temp_dir().join("cretula-no-such-random-source");
    assert!(record::nonce_from_source(&missing).is_err());
    let short = std::env::temp_dir().join(format!("cretula-short-random-{}", std::process::id()));
    std::fs::write(&short, [7u8; 8]).expect("write short source");
    let result = record::nonce_from_source(&short);
    let _ = std::fs::remove_file(&short);
    assert!(result.is_err());
}

/// Merged nonces follow the rule and do not depend on which side is which.
#[test]
fn merged_nonce_rule() {
    let (na, nb) = ([1u8; 16], [2u8; 16]);
    let (va, vb) = (Value::Int(1), Value::Int(2));
    let both = Value::List(vec![Value::Int(1), Value::Int(2)]);
    let pick = |a: (&Nonce, &Value), b: (&Nonce, &Value), m: &Value| {
        let x = record::merged_nonce(a, b, m).expect("merge");
        assert_eq!(x, record::merged_nonce(b, a, m).expect("merge"), "commutative");
        x
    };
    assert_eq!(pick((&na, &va), (&nb, &vb), &va), na, "whole value from one side");
    assert_eq!(pick((&na, &va), (&nb, &vb), &vb), nb);
    assert_eq!(pick((&nb, &va), (&na, &va), &va), na, "same value, smaller nonce");
    let combined = pick((&na, &va), (&nb, &vb), &both);
    assert_eq!(combined, record::merge_nonce(&na, &nb));
    assert_eq!(combined, record::merge_nonce(&nb, &na));
    assert_ne!(combined, na);
    assert_ne!(combined, nb);
}

#[test]
fn hash_depends_on_order_table_id_and_map_order() {
    let mut rng = SplitMix64::new(1);
    let mut r = Record::new("t", "id1");
    r.fields.push(field("a", nonce(&mut rng), Value::Int(1)));
    r.fields.push(field("b", nonce(&mut rng), Value::Int(2)));
    let h = r.hash().expect("hash");
    let mut swapped = r.clone();
    swapped.fields.swap(0, 1);
    assert_ne!(swapped.hash().expect("hash"), h, "field order is content");
    let mut other_table = r.clone();
    other_table.table = "u".into();
    assert_ne!(other_table.hash().expect("hash"), h);
    let mut other_id = r.clone();
    other_id.id = "id2".into();
    assert_ne!(other_id.hash().expect("hash"), h);
    // Nested map order is kept and is content.
    let n = nonce(&mut rng);
    let mut m1 = r.clone();
    m1.fields.push(field("m", n, Value::Map(vec![("x".into(), Value::Null), ("y".into(), Value::Null)])));
    let mut m2 = r.clone();
    m2.fields.push(field("m", n, Value::Map(vec![("y".into(), Value::Null), ("x".into(), Value::Null)])));
    assert_ne!(m1.hash().expect("hash"), m2.hash().expect("hash"));
    assert_eq!(Record::decode(&m2.encode().expect("e")).expect("d"), m2);
    let empty = Record::new("t", "id1");
    assert_eq!(empty.hash().expect("hash"), hashing::record_hash("t", "id1", &[]));
}

fn invalid(r: &Record) -> bool {
    matches!(r.encode(), Err(Error::Invalid { .. }))
}

fn element(k: &str) -> Value {
    Value::Map(vec![("_k".into(), Value::Str(k.into())), ("v".into(), Value::Int(1))])
}

#[test]
fn element_key_rules() {
    let with = |v: Value| {
        let mut r = Record::new("t", "id");
        r.fields.push(field("list", [0; 16], v));
        r
    };
    assert!(with(Value::List(vec![element("0123456789ab-1"), element("0123456789ab-2")])).encode().is_ok());
    assert!(with(Value::List(vec![Value::Int(1), element("0123456789ab-1"), Value::Str("x".into())])).encode().is_ok());
    assert!(with(Value::List(vec![element(&format!("0123456789ab-{}", u64::MAX))])).encode().is_ok());
    assert!(invalid(&with(Value::List(vec![element("0123456789ab-18446744073709551616")]))));
    assert!(invalid(&with(Value::List(vec![element("0123456789ab-99999999999999999999")]))));
    assert!(invalid(&with(Value::List(vec![Value::List(vec![Value::Map(vec![])])]))));
    assert!(invalid(&with(Value::List(vec![Value::Map(vec![("v".into(), Value::Int(1))])]))));
    assert!(invalid(&with(Value::List(vec![element("0123456789ab-1"), element("0123456789ab-1")]))));
    for bad in ["0123456789AB-1", "0123456789ab-01", "0123456789ab-", "0123456789a-1", "x", "0123456789ab-+1"] {
        assert!(invalid(&with(Value::List(vec![element(bad)]))), "{bad}");
    }
    let int_key = Value::Map(vec![("_k".into(), Value::Int(1))]);
    assert!(invalid(&with(Value::List(vec![int_key]))));
    assert!(invalid(&with(Value::Map(vec![("_k".into(), Value::Str("0123456789ab-1".into()))]))));
    assert!(record::element_key("0123456789ab", u64::MAX).is_ok());
    assert!(record::element_key("0123456789", 7).is_err());
    assert!(record::is_element_key("0123456789ab-0"));
}

#[test]
fn names_ids_and_limits() {
    let one = |name: &str| {
        let mut r = Record::new("t", "id");
        r.fields.push(field(name, [0; 16], Value::Null));
        r
    };
    for bad in ["", "_k", "a\0b"] {
        assert!(invalid(&one(bad)), "{bad:?}");
    }
    assert!(one("_salt").encode().is_ok(), "_salt is an ordinary name now");
    assert!(invalid(&one(&"n".repeat(256))));
    let mut dup = one("a");
    dup.fields.push(field("a", [1; 16], Value::Int(1)));
    assert!(invalid(&dup));
    assert!(invalid(&Record::new("", "id")));
    assert!(invalid(&Record::new("t", "")));
    assert!(invalid(&Record::new("t", "a\0")));
    assert!(invalid(&Record::new(&"t".repeat(129), "id")));
    assert!(matches!(Record::new("t", &"i".repeat(513)).encode(), Err(Error::Limit { .. })));
    let mut long = one("s");
    long.fields[0].value = Value::Str("x".repeat(100));
    let tight = Limits {
        max_str_len: 99,
        ..Limits::default()
    };
    assert!(matches!(long.encode_with(&tight), Err(Error::Limit { .. })));
    assert!(long.encode_with(&Limits::default()).is_ok());
    let loose = Limits {
        max_str_len: usize::MAX,
        ..Limits::default()
    };
    assert!(long.encode_with(&loose).is_err());
}

/// Records whose masked form would pass 1 MiB are refused when the full
/// form is admitted, so every admitted record can be masked.
#[test]
fn masked_size_is_checked_at_admission() {
    // Each field: name "f" + 5 digits (1 + 6 bytes) + 32 = 39 bytes masked.
    let build = |n: usize| {
        let mut r = Record::new("t", "id");
        for i in 0..n {
            r.fields.push(field(&format!("f{i:05}"), [0; 16], Value::Null));
        }
        r
    };
    let header = 1 + 2 + 3 + 3;
    let fits = (record::MAX_MASKED_LEN - header) / 39;
    let ok = build(fits);
    let full = ok.encode().expect("fits");
    let masked = record::mask_bytes(&full).expect("mask");
    assert!(masked.len() <= record::MAX_MASKED_LEN);
    assert!(masked.len() > record::MAX_MASKED_LEN - 39, "close to the limit: {}", masked.len());
    assert!(masked.len() > full.len(), "masked form is larger than the full form here");
    assert!(matches!(build(fits + 1).encode(), Err(Error::Limit { .. })));
}

/// Random corruption of record objects never panics, and anything still
/// accepted decodes and re-encodes to the same bytes.
#[test]
fn corrupt_objects_are_rejected_or_canonical() {
    let mut rng = SplitMix64::new(23);
    for _ in 0..3000 {
        let r = random_record(&mut rng);
        let full = r.encode().expect("encode");
        let masked = record::mask_bytes(&full).expect("mask");
        for src in [&full, &masked] {
            let mut b = src.clone();
            let i = rng.next_below(b.len() as u64) as usize;
            match rng.next_below(3) {
                0 => b[i] ^= 1 << rng.next_below(8),
                1 => b.truncate(i),
                _ => b.insert(i, rng.next_below(256) as u8),
            }
            if record::hash_full(&b).is_ok() {
                assert_eq!(Record::decode(&b).expect("decode").encode().expect("encode"), b);
            }
            if record::hash_masked(&b).is_ok() {
                assert_eq!(Masked::decode(&b).expect("decode").encode().expect("encode"), b);
            }
        }
    }
}

#[test]
fn leaves_follow_the_rule() {
    let mut r = Record::new("t", "id");
    r.fields.push(field("a", [5; 16], Value::Int(1)));
    r.fields.push(field("b", [6; 16], Value::Str("x".into())));
    r.fields.push(field("c", [7; 16], Value::Null));
    let leaf = |n: &str, nonce: &Nonce, v: &Value| {
        hashing::field_leaf(n, &hashing::vcommit(nonce, &ce::encode(v).expect("ce")))
    };
    let leaves = [
        leaf("a", &[5; 16], &Value::Int(1)),
        leaf("b", &[6; 16], &Value::Str("x".into())),
        leaf("c", &[7; 16], &Value::Null),
    ];
    let m = r.mask().expect("mask");
    let commits: Vec<Hash> = m.fields.iter().map(|(_, c)| *c).collect();
    assert_eq!(commits[0], hashing::vcommit_value(&[5; 16], &Value::Int(1)).expect("v"));
    assert_eq!(r.hash().expect("hash"), hashing::record_hash("t", "id", &leaves));
    assert_eq!(
        r.content_hash(&|n: &str| n != "b").expect("c"),
        hashing::content_hash("t", "id", &[leaves[0], leaves[2]])
    );
}

#[cfg(feature = "store")]
mod store {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::sync::Arc;

    use cretula::Hash;
    use cretula::ce::Value;
    use cretula::hashing::{ObjectRules, StoreNodes, WalkerWith, write_nodes};
    use cretula::prolly;
    use cretula::rand::SplitMix64;
    use cretula::record::{self, Record};
    use cretula::storage::mem::MemBackend;
    use cretula::storage::{
        Backend, ReadStore, BackendConfig, Durability, LeafWalker, ObjKind, ObjectWalker, Repr, SpaceBudget, WriteClass,
    };

    use super::{field, random_record};

    fn backend() -> MemBackend {
        let mut cfg = BackendConfig::new([1; 16], Hash::ZERO);
        cfg.hasher = Arc::new(ObjectRules);
        MemBackend::new(cfg).expect("backend")
    }

    /// Records and tree nodes through the memory backend with the real
    /// hasher: same hashes, masking keeps the hash, the walker reaches
    /// every record from the root.
    #[test]
    fn memory_backend_with_object_rules() {
        let mut be = backend();
        let mut rng = SplitMix64::new(77);
        let records: Vec<Record> = (0..300).map(|_| random_record(&mut rng)).collect();
        let mut edits = BTreeMap::new();
        let root;
        let masked_one;
        {
            let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
            for r in &records {
                let h = txn.put_object(ObjKind::RECORD, &r.encode().expect("encode")).expect("put");
                assert_eq!(h, r.hash().expect("hash"));
                edits.insert(r.id.clone().into_bytes(), Some(h));
            }
            let up = prolly::apply(&StoreNodes(&*txn), &prolly::empty_root(), &edits).expect("apply");
            write_nodes(&mut *txn, &up.nodes).expect("write nodes");
            root = up.root;
            let first = &records[0];
            let h = first.hash().expect("hash");
            let mbytes = record::mask_bytes(&first.encode().expect("encode")).expect("mask");
            txn.mask_object(&h, &mbytes).expect("mask_object");
            masked_one = (h, mbytes);
            assert!(txn.put_object(ObjKind::NODE, b"\x01").is_err(), "bad node bytes");
            let head = txn.head();
            txn.commit(head, Durability::Full).expect("commit");
        }
        let snap = be.snapshot().expect("snapshot");
        let obj = snap.object(&masked_one.0).expect("read").expect("present");
        assert_eq!(obj.repr, Repr::Masked);
        assert_eq!(&*obj.bytes, masked_one.1.as_slice());
        for (k, v) in &edits {
            assert_eq!(prolly::get(&StoreNodes(&*snap), &root, k).expect("get"), *v);
        }
        let walker = WalkerWith { upper: &LeafWalker };
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([root]);
        while let Some(h) = queue.pop_front() {
            if !seen.insert(h) {
                continue;
            }
            let o = snap.object(&h).expect("read").expect("present");
            queue.extend(walker.children(o.kind, o.repr, &o.bytes).expect("children"));
        }
        let reached: BTreeSet<Hash> = edits.values().flatten().copied().filter(|h| seen.contains(h)).collect();
        assert_eq!(reached.len(), edits.len());
        assert!(ObjectRules.children(ObjKind::COMMIT, Repr::Full, b"x").is_err());
    }

    /// A record whose masked form is just under the limit: stored full,
    /// masked in place, then rebuilt into a fresh store from the masked
    /// bytes alone (the dump path), always with the same hash.
    #[test]
    fn near_limit_store_mask_rebuild() {
        let header = 1 + 2 + 3 + 3;
        let n = (record::MAX_MASKED_LEN - header) / 39;
        let mut r = Record::new("t", "id");
        for i in 0..n {
            r.fields.push(field(&format!("f{i:05}"), [i as u8; 16], Value::Null));
        }
        let full = r.encode().expect("encode");
        let h = r.hash().expect("hash");
        let masked = record::mask_bytes(&full).expect("mask");
        assert!(masked.len() > record::MAX_MASKED_LEN - 39);

        let mut be = backend();
        let mut txn = be.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
        assert_eq!(txn.put_object(ObjKind::RECORD, &full).expect("put"), h);
        txn.mask_object(&h, &masked).expect("mask_object");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        let snap = be.snapshot().expect("snapshot");
        let obj = snap.object(&h).expect("read").expect("present");
        assert_eq!(obj.repr, Repr::Masked);

        let mut fresh = backend();
        let mut txn = fresh.begin(WriteClass::Normal, SpaceBudget::new(64 << 20)).expect("begin");
        txn.put_masked(ObjKind::RECORD, &obj.bytes, &h).expect("put_masked");
        let head = txn.head();
        txn.commit(head, Durability::Full).expect("commit");
        let snap2 = fresh.snapshot().expect("snapshot");
        let again = snap2.object(&h).expect("read").expect("present");
        assert_eq!(again.repr, Repr::Masked);
        assert_eq!(record::hash_masked(&again.bytes).expect("hash"), h);
    }
}
