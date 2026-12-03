// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
//! Frozen pack: build, open, point lookup, and rejection of damaged bytes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU64, Ordering};

use cretula::build::{
    BundleKey, BundlePick, BundleSpec, DumpSource, FreezeProfile, GroupSpec, LetterSpec, PoolSpec,
    TrieSpec, build_pack, build_pack_report,
};
use cretula::ce::Value;
use cretula::crc32c::crc32c;
use cretula::frozen::pack::{Frozen, OpenCheck, PartKey, ProofField, ValueRef};
use cretula::hash::sha256::sha256;
use cretula::hashing::{self, db_root};
use cretula::prolly;
use cretula::rand::SplitMix64;
use cretula::record::{self, Field};
use cretula::vtx::{Dump, Leaf, Record};

struct CountAlloc;

static ALLOCS: AtomicU64 = AtomicU64::new(0);

unsafe impl GlobalAlloc for CountAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountAlloc = CountAlloc;

fn nonce(byte: u8) -> [u8; 16] {
    [byte; 16]
}

fn field(name: &str, byte: u8, value: Value) -> Field {
    Field {
        name: name.to_owned(),
        nonce: nonce(byte),
        value,
    }
}

fn a1_fields() -> Vec<Field> {
    vec![
        field("title", 1, Value::Str("hello".to_owned())),
        field("n", 2, Value::Int(7)),
        field("ok", 3, Value::Bool(true)),
        field("ratio", 4, Value::Num("1.50".to_owned())),
        field("blob", 5, Value::Bytes(vec![1, 2, 3])),
        field("link", 6, Value::Ref("a1".to_owned())),
        field(
            "tags",
            7,
            Value::List(vec![Value::Str("x".to_owned()), Value::Null]),
        ),
        field(
            "meta",
            8,
            Value::Map(vec![("k".to_owned(), Value::Str("v".to_owned()))]),
        ),
        field("secret", 9, Value::Str("hidden".to_owned())),
        field("cc", 10, Value::Str("tw".to_owned())),
        field("digits", 11, Value::Str("886".to_owned())),
        field("bucket", 12, Value::Str("east".to_owned())),
        field("weight", 13, Value::Int(3)),
    ]
}

fn a2_fields() -> Vec<Field> {
    vec![
        field("title", 21, Value::Str("cold-text".to_owned())),
        field("cc", 22, Value::Str("us".to_owned())),
        field("digits", 23, Value::Str("1".to_owned())),
        field("bucket", 24, Value::Str("west".to_owned())),
        field("weight", 25, Value::Int(1)),
    ]
}

fn live(id: &str, fields: Vec<Field>) -> Record {
    Record::Live {
        id: id.to_owned(),
        fields,
    }
}

fn masked_a3() -> Record {
    let rec = record::Record {
        table: "cards".to_owned(),
        id: "a3".to_owned(),
        fields: vec![field("note", 30, Value::Str("gone".to_owned()))],
    };
    let masked = rec.mask().expect("mask");
    let record_hash = masked.hash().to_hex();
    Record::Masked {
        id: masked.id,
        record_hash,
        leaves: masked
            .fields
            .into_iter()
            .map(|(name, hash)| Leaf {
                name,
                hash: hash.to_hex(),
            })
            .collect(),
    }
}

fn source() -> DumpSource {
    let mut src = DumpSource::new();
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "east".to_owned(),
        records: vec![live("a1", a1_fields()), masked_a3()],
    })
    .expect("east");
    src.add_dump(Dump {
        table: "cards".to_owned(),
        scope: "west".to_owned(),
        records: vec![live("a2", a2_fields())],
    })
    .expect("west");
    src
}

fn profile() -> FreezeProfile {
    let mut profile = FreezeProfile::default();
    profile.cold = vec![("cards".to_owned(), "west".to_owned())];
    profile.drop_fields = vec![("cards".to_owned(), vec!["secret".to_owned()])];
    profile.bundles = vec![BundleSpec {
        name: "meal".to_owned(),
        keys: vec![BundleKey {
            key: "east".to_owned(),
            items: vec![
                BundlePick {
                    table: "cards".to_owned(),
                    id: "a1".to_owned(),
                    field: "title".to_owned(),
                },
                BundlePick {
                    table: "cards".to_owned(),
                    id: "a1".to_owned(),
                    field: "title".to_owned(),
                },
            ],
        }],
    }];
    profile.letters = vec![LetterSpec {
        name: "cc".to_owned(),
        table: "cards".to_owned(),
        field: "cc".to_owned(),
    }];
    profile.pools = vec![PoolSpec {
        name: "draw".to_owned(),
        table: "cards".to_owned(),
        key_field: "bucket".to_owned(),
        weight_field: "weight".to_owned(),
    }];
    profile.tries = vec![TrieSpec {
        name: "nums".to_owned(),
        table: "cards".to_owned(),
        field: "digits".to_owned(),
    }];
    profile.groups = vec![GroupSpec {
        name: "by".to_owned(),
        table: "cards".to_owned(),
        field: "bucket".to_owned(),
    }];
    profile
}

fn same(got: ValueRef<'_>, expect: &Value) -> bool {
    match (got, expect) {
        (ValueRef::Null, Value::Null) => true,
        (ValueRef::Bool(got), Value::Bool(expect)) => got == *expect,
        (ValueRef::Int(got), Value::Int(expect)) => got == *expect,
        (ValueRef::Num(got), Value::Num(expect)) => got == expect,
        (ValueRef::Str(got), Value::Str(expect)) => got == expect,
        (ValueRef::Bytes(got), Value::Bytes(expect)) => got == expect.as_slice(),
        (ValueRef::Ref(got), Value::Ref(expect)) => got == expect,
        (ValueRef::List(list), Value::List(items)) => {
            list.len() as usize == items.len()
                && items.iter().enumerate().all(|(index, item)| {
                    matches!(list.get(index as u32), Ok(Some(value)) if same(value, item))
                })
        }
        (ValueRef::Map(map), Value::Map(pairs)) => {
            map.len() as usize == pairs.len()
                && pairs.iter().all(|(key, item)| {
                    matches!(map.get(key), Ok(Some(value)) if same(value, item))
                })
        }
        _ => false,
    }
}

fn section_at(file: &[u8], kind: u16) -> (usize, usize) {
    let count = u32::from_le_bytes(file[84..88].try_into().unwrap()) as usize;
    for index in 0..count {
        let at = 96 + index * 32;
        let found = u16::from_le_bytes(file[at..at + 2].try_into().unwrap());
        if found == kind {
            let off = u64::from_le_bytes(file[at + 8..at + 16].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(file[at + 16..at + 24].try_into().unwrap()) as usize;
            return (off, len);
        }
    }
    panic!("missing section {kind}");
}

fn resign(buf: &mut [u8]) {
    let count = u32::from_le_bytes(buf[84..88].try_into().unwrap()) as usize;
    let body_len = buf.len() - 32;
    for index in 0..count {
        let at = 96 + index * 32;
        let off = u64::from_le_bytes(buf[at + 8..at + 16].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(buf[at + 16..at + 24].try_into().unwrap()) as usize;
        let crc = crc32c(&buf[off..off + len]);
        buf[at + 24..at + 28].copy_from_slice(&crc.to_le_bytes());
    }
    let header = crc32c(&buf[..88]);
    buf[88..92].copy_from_slice(&header.to_le_bytes());
    let hash = sha256(&buf[..body_len]);
    buf[body_len..].copy_from_slice(&hash);
}

fn put_u16(buf: &mut [u8], at: usize, value: u16) {
    buf[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], at: usize, value: u64) {
    buf[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn with_extra(pack: &[u8], kind: u16, flags: u16) -> Vec<u8> {
    with_section(pack, kind, flags, b"opt")
}

/// Appends one directory entry and its payload after every existing section.
fn with_section(pack: &[u8], kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
    let count = u32::from_le_bytes(pack[84..88].try_into().unwrap()) as usize;
    let body_len = pack.len() - 32;
    let dir_end = 96 + count * 32;
    let shift = 32usize;
    let mut body = vec![0u8; body_len + shift + payload.len()];
    body[..96].copy_from_slice(&pack[..96]);
    for index in 0..count {
        let src = 96 + index * 32;
        let dst = src;
        body[dst..dst + 32].copy_from_slice(&pack[src..src + 32]);
        let off = u64::from_le_bytes(body[dst + 8..dst + 16].try_into().unwrap()) + shift as u64;
        put_u64(&mut body, dst + 8, off);
    }
    let entry = 96 + count * 32;
    put_u16(&mut body, entry, kind);
    put_u16(&mut body, entry + 2, flags);
    put_u64(&mut body, entry + 8, (body_len + shift) as u64);
    put_u64(&mut body, entry + 16, payload.len() as u64);
    put_u32(&mut body, entry + 24, crc32c(payload));
    let sections = &pack[dir_end..body_len];
    let new_dir_end = dir_end + shift;
    body[new_dir_end..new_dir_end + sections.len()].copy_from_slice(sections);
    let payload_at = new_dir_end + sections.len();
    body[payload_at..payload_at + payload.len()].copy_from_slice(payload);
    put_u32(&mut body, 84, (count + 1) as u32);
    let header = crc32c(&body[..88]);
    put_u32(&mut body, 88, header);
    let hash = sha256(&body);
    body.extend_from_slice(&hash);
    body
}

fn damage_checks(bytes: &[u8]) {
    let mut hash_slot = bytes.to_vec();
    let (hash_off, _) = section_at(&hash_slot, 5);
    put_u32(&mut hash_slot, hash_off + 8, 0x00ff_fffe);
    resign(&mut hash_slot);
    assert_eq!(err_code(Frozen::from_bytes(&hash_slot, OpenCheck::Full)), "Corrupt");

    let mut proof = bytes.to_vec();
    let (proof_off, proof_len) = section_at(&proof, 7);
    assert!(proof_len > 0);
    proof[proof_off + proof_len - 1] ^= 0x5a;
    resign(&mut proof);
    let proof_code = err_code(Frozen::from_bytes(&proof, OpenCheck::Full));
    assert!(proof_code == "Corrupt" || proof_code == "Tampered", "{proof_code}");

    for kind in [6u16, 9, 11] {
        let mut accel = bytes.to_vec();
        let (off, _) = section_at(&accel, kind);
        let key_count = u32::from_le_bytes(accel[off + 8..off + 12].try_into().unwrap());
        put_u32(&mut accel, off + 16, key_count);
        resign(&mut accel);
        assert_eq!(err_code(Frozen::from_bytes(&accel, OpenCheck::Full)), "Corrupt", "kind {kind}");
    }

    let mut body = bytes.to_vec();
    let (recs, _) = section_at(&body, 4);
    let rows_off = u32::from_le_bytes(body[recs + 20..recs + 24].try_into().unwrap()) as usize;
    put_u32(&mut body, recs + rows_off + 8, 0);
    resign(&mut body);
    assert_eq!(err_code(Frozen::from_bytes(&body, OpenCheck::Full)), "Corrupt");

    // A second, byte-identical SELFTEST section after the first: every
    // required section is present and nothing overlaps, so only the rule
    // that kinds strictly increase can refuse it.
    let count = u32::from_le_bytes(bytes[84..88].try_into().unwrap()) as usize;
    let last = 96 + (count - 1) * 32;
    let last_kind = u16::from_le_bytes(bytes[last..last + 2].try_into().unwrap());
    let last_flags = u16::from_le_bytes(bytes[last + 2..last + 4].try_into().unwrap());
    let (last_off, last_len) = section_at(bytes, last_kind);
    let dup = with_section(bytes, last_kind, last_flags, &bytes[last_off..last_off + last_len]);
    assert_eq!(err_code(Frozen::from_bytes(&dup, OpenCheck::Full)), "Corrupt");

    // A tampered SELFTEST (re-signed so every checksum holds) must fail.
    let mut st = bytes.to_vec();
    let (st_off, st_len) = section_at(&st, 12);
    assert!(st_len > 0);
    st[st_off + st_len - 1] ^= 0x01;
    resign(&mut st);
    let st_result = Frozen::from_bytes(&st, OpenCheck::Full).and_then(|pack| pack.selftest());
    assert!(st_result.is_err(), "a tampered self-test was accepted");

    let mut overlap = bytes.to_vec();
    let prev_off = u64::from_le_bytes(overlap[last - 24..last - 16].try_into().unwrap());
    let prev_len = u64::from_le_bytes(overlap[last - 16..last - 8].try_into().unwrap());
    put_u64(&mut overlap, last + 8, prev_off);
    put_u64(&mut overlap, last + 16, prev_len);
    resign(&mut overlap);
    assert_eq!(err_code(Frozen::from_bytes(&overlap, OpenCheck::Full)), "Corrupt");

    let required = with_extra(bytes, 20, 1);
    assert_eq!(err_code(Frozen::from_bytes(&required, OpenCheck::Full)), "Unsupported");
    let optional = with_extra(bytes, 20, 0);
    let opened = Frozen::from_bytes(&optional, OpenCheck::Full).expect("optional section");
    opened.selftest().expect("selftest");

    let mut rng = SplitMix64::new(0x0E6A_75C0);
    for step in 0..100 {
        let len = (rng.next_u64() as usize) % bytes.len();
        let result = Frozen::from_bytes(&bytes[..len], OpenCheck::Full);
        assert!(result.is_err(), "truncation {step} len {len} was accepted");
    }
}

fn err_code<T>(result: cretula::Result<T>) -> &'static str {
    match result {
        Err(err) => err.code(),
        Ok(_) => panic!("expected an error"),
    }
}

fn kept_a1() -> record::Record {
    let mut fields = a1_fields();
    fields.retain(|field| field.name != "secret");
    record::Record {
        table: "cards".to_owned(),
        id: "a1".to_owned(),
        fields,
    }
}

#[test]
fn e6a_pack_round_trip() {
    let src = source();
    let profile = profile();
    let (bytes, report) = build_pack_report(&src, &profile).expect("build");
    let again = build_pack(&src, &profile).expect("rebuild");
    assert_eq!(bytes, again);

    let pack = Frozen::from_bytes(&bytes, OpenCheck::Full).expect("open");
    assert_eq!(pack.generation(), 1);
    assert_eq!(pack.pack_hash(), report.pack_hash);
    assert_eq!(pack.len(), bytes.len());
    assert!(pack.selftest().is_ok());

    let h1 = kept_a1().hash().expect("a1 hash");
    let h2 = record::Record {
        table: "cards".to_owned(),
        id: "a2".to_owned(),
        fields: a2_fields(),
    }
    .hash()
    .expect("a2 hash");
    let h3 = record::Record {
        table: "cards".to_owned(),
        id: "a3".to_owned(),
        fields: vec![field("note", 30, Value::Str("gone".to_owned()))],
    }
    .mask()
    .expect("mask a3")
    .hash();
    let entries = vec![
        (b"a1".to_vec(), h1),
        (b"a2".to_vec(), h2),
        (b"a3".to_vec(), h3),
    ];
    let root = db_root(&[("cards", prolly::build(&entries).expect("prolly").root)]).expect("root");
    assert_eq!(pack.root(), root);

    let a1 = pack.get("cards", "a1").expect("get a1").expect("a1");
    assert_eq!(a1.id().expect("id"), "a1");
    assert!(!a1.is_masked());
    assert_eq!(a1.record_hash().expect("hash"), Some(h1));
    assert!(a1.field("secret").expect("secret").is_none());
    for field in &kept_a1().fields {
        let value = a1.field(&field.name).expect("field").expect("present");
        assert!(same(value, &field.value), "field {}", field.name);
        assert_eq!(a1.nonce(&field.name).expect("nonce"), Some(field.nonce));
    }
    let proof = a1.proof().expect("proof").expect("proof row");
    assert_eq!(proof.record_hash().expect("proof hash"), h1);
    let secret = a1_fields().into_iter().find(|field| field.name == "secret").expect("secret field");
    let commit = hashing::vcommit_value(&secret.nonce, &secret.value).expect("commit");
    let dropped = proof
        .fields()
        .expect("proof fields")
        .into_iter()
        .find(|field| matches!(field, ProofField::Dropped { name: "secret", .. }))
        .expect("dropped secret");
    match dropped {
        ProofField::Dropped { commitment, .. } => assert_eq!(commitment, commit.0),
        ProofField::Kept { .. } => panic!("secret was kept"),
    }

    let a3 = pack.get("cards", "a3").expect("get a3").expect("a3");
    assert!(a3.is_masked());
    assert!(a3.field("note").expect("masked field").is_none());
    assert_eq!(a3.record_hash().expect("a3 hash"), Some(h3));
    let leaves = a3.proof().expect("a3 proof").expect("row").fields().expect("leaves");
    assert!(matches!(
        leaves.as_slice(),
        [ProofField::Dropped { name: "note", commitment }] if commitment.len() == 32
    ));

    let cold = pack.get("cards", "a2").expect("get a2").expect("a2");
    assert_eq!(err_code(cold.field("title")), "Invalid");

    let cx = pack
        .call_cx(&[PartKey {
            table: "cards",
            partition: "west",
        }])
        .expect("call");
    let a2 = cx.get("cards", "a2").expect("cx get").expect("a2");
    assert!(same(
        a2.field("title").expect("title").expect("value"),
        &Value::Str("cold-text".to_owned())
    ));

    assert_eq!(pack.lookup2("cc", *b"tw"), Some(0));
    assert_eq!(pack.lookup2("cc", *b"us"), Some(1));
    assert_eq!(pack.lookup2("cc", *b"zz"), None);
    assert_eq!(pack.lookup2("cc", *b"TW"), None);
    let east = pack.pool("draw", "east").expect("pool").expect("east");
    assert_eq!(east.total(), 3);
    assert_eq!(east.pick(0), Some(0));
    assert_eq!(east.pick(2), Some(0));
    let trie = pack.digit_trie("nums").expect("trie");
    assert_eq!(trie.find("886"), Some(0));
    assert_eq!(trie.find("88612"), Some(0));
    assert_eq!(trie.find("1"), Some(1));
    assert_eq!(trie.find("9"), None);
    assert_eq!(pack.group("by", "east").expect("group").expect("rows"), &[0]);
    let meal = pack.bundle("meal", "east").expect("bundle").expect("key");
    assert_eq!(meal.len(), 1);
    assert_eq!(meal.field_name(0), Some("title"));
    assert_eq!(meal.record(0).expect("item").expect("row").id().expect("id"), "a1");
    assert!(pack.get("missing", "a1").expect("missing table").is_none());
    assert!(pack.get("cards", "missing").expect("missing id").is_none());
    assert_eq!(err_code(pack.get_budget("cards", "a1", 0)), "Truncated");
    let long = "k".repeat(65);
    assert_eq!(err_code(pack.bundle("meal", &long)), "Truncated");

    let leaked: &'static [u8] = Box::leak(bytes.clone().into_boxed_slice());
    let frozen = Frozen::from_static(leaked, OpenCheck::Full).expect("static");
    let title = frozen.get("cards", "a1").expect("static get").expect("a1");
    let ValueRef::Str(text) = title.field("title").expect("static title").expect("value") else {
        panic!("title type");
    };
    let base = leaked.as_ptr() as usize;
    let ptr = text.as_ptr() as usize;
    assert!(ptr >= base && ptr + text.len() <= base + leaked.len());
    assert_eq!(text, "hello");

    let mut magic = bytes.clone();
    magic[0] ^= 0xff;
    assert_eq!(err_code(Frozen::from_bytes(&magic, OpenCheck::Crc)), "Corrupt");
    let mut major = bytes.clone();
    major[4] = 2;
    assert_eq!(err_code(Frozen::from_bytes(&major, OpenCheck::Crc)), "Unsupported");
    assert_eq!(err_code(Frozen::from_bytes(&bytes[..10], OpenCheck::Full)), "Corrupt");
    let mut flipped = bytes.clone();
    let at = bytes.len() / 2;
    assert!(at > 8);
    flipped[at] ^= 0x5a;
    assert_eq!(err_code(Frozen::from_bytes(&flipped, OpenCheck::Full)), "Tampered");

    let mut rng = SplitMix64::new(0xE6A);
    let mut buf = bytes.clone();
    for step in 0..100_000 {
        let draw = rng.next_u64();
        let index = (draw as usize) % buf.len();
        let old = buf[index];
        buf[index] ^= ((draw >> 32) as u8) | 1;
        match Frozen::from_bytes(&buf, OpenCheck::Crc) {
            Err(err) => {
                let _ = err.code();
            }
            Ok(_) => panic!("mutation {step} was accepted"),
        }
        buf[index] = old;
    }

    damage_checks(&bytes);

    let before = ALLOCS.load(Ordering::SeqCst);
    let got = std::hint::black_box(cx.get("cards", "a2"));
    let titled = std::hint::black_box(got.expect("alloc get").expect("alloc row").field("title"));
    let bundled = std::hint::black_box(cx.bundle("meal", "east"));
    let after = ALLOCS.load(Ordering::SeqCst);
    assert!(matches!(titled.expect("alloc field"), Some(ValueRef::Str("cold-text"))));
    assert_eq!(bundled.expect("alloc bundle").expect("alloc key").len(), 1);
    assert_eq!(before, after, "allocations during one read");
}
